//! Bounded transactions on systemd's system bus.

use std::{future::Future, ops::Deref, sync::{Arc, Mutex, Weak}};
use std::time::Duration;

use futures_util::{future, StreamExt};
use tokio::sync::mpsc;
use zbus::zvariant::{OwnedObjectPath, Value};
use zbus::{Error as BusError, Proxy};

use crate::error::{Error, Result};

const SERVICE: &str = "org.freedesktop.systemd1";
const MANAGER: &str = "org.freedesktop.systemd1.Manager";
const TIMEOUT: Duration = Duration::from_secs(10);

pub(super) type Property<'a> = (&'a str, Value<'a>);

/// Bound connection, subscription, method calls, and the job signal by the
/// same deadline, even if systemd is blocked in a cgroup operation.
pub(super) fn transact<T>(task: impl Future<Output = Result<T>>) -> Result<T> {
    bounded(task, TIMEOUT)
}

fn bounded<T>(task: impl Future<Output = Result<T>>, timeout: Duration) -> Result<T> {
    async_io::block_on(async {
        let timeout = async_io::Timer::after(timeout);
        futures_util::pin_mut!(task, timeout);
        match future::select(timeout, task).await {
            future::Either::Left(_) => Err(Error::agent("VM scope", "systemd operation timed out")),
            future::Either::Right((result, _)) => result,
        }
    })
}

pub(super) fn failed(method: &str, error: BusError) -> Error {
    Error::agent("VM scope", format!("systemd {method} failed: {error}"))
}

pub(super) fn missing(error: &BusError) -> bool {
    matches!(error, BusError::MethodError(name, _, _) if name.as_str() == "org.freedesktop.systemd1.NoSuchUnit")
}

pub(super) fn collided(error: &BusError) -> bool {
    matches!(error, BusError::MethodError(name, _, _) if name.as_str() == "org.freedesktop.systemd1.UnitExists")
}

type Job = (OwnedObjectPath, String);
type Subscribers = Mutex<Vec<(String, mpsc::UnboundedSender<Job>)>>;

#[derive(Clone)]
pub(super) struct Manager {
    proxy: Proxy<'static>,
    subscribers: Weak<Subscribers>,
}

impl Deref for Manager {
    type Target = Proxy<'static>;
    fn deref(&self) -> &Self::Target { &self.proxy }
}

pub(super) async fn manager() -> Result<Manager> {
    static BUS: tokio::sync::Mutex<Option<Manager>> = tokio::sync::Mutex::const_new(None);
    let mut cache = BUS.lock().await;
    if let Some(manager) = cache.as_ref().filter(|m| m.subscribers.strong_count() != 0) {
        return Ok(manager.clone());
    }
    let connection = zbus::Connection::system().await.map_err(|e| failed("system bus", e))?;
    let proxy = Proxy::new(&connection, SERVICE, "/org/freedesktop/systemd1", MANAGER)
        .await.map_err(|e| failed("manager proxy", e))?;
    let mut owner = proxy.receive_owner_changed().await.map_err(|e| failed("manager owner", e))?;
    let mut jobs = proxy.receive_signal("JobRemoved").await.map_err(|e| failed("JobRemoved", e))?;
    proxy.call::<_, _, ()>("Subscribe", &()).await.map_err(|e| failed("Subscribe", e))?;
    let subscribers = Arc::new(Subscribers::default());
    let manager = Manager { proxy, subscribers: Arc::downgrade(&subscribers) };
    connection.executor().spawn(async move {
        // A lost connection or systemd owner drops the senders for every in-flight job.
        loop {
            let signal = tokio::select! {
                _ = owner.next() => break,
                signal = jobs.next() => match signal { Some(signal) => signal, None => break },
            };
            let Ok((_, path, unit, outcome)) = signal.body().deserialize::<(u32, OwnedObjectPath, String, String)>() else { break };
            dispatch(&subscribers, &unit, (path, outcome));
        }
    }, "systemd scope jobs").detach();
    *cache = Some(manager.clone());
    Ok(manager)
}

fn dispatch(subscribers: &Subscribers, unit: &str, job: Job) {
    subscribers.lock().unwrap().retain(|(name, tx)| !tx.is_closed() && (name != unit || tx.send(job.clone()).is_ok()));
}

pub(super) async fn set_properties(unit: &str, properties: &[Property<'_>]) -> Result<()> {
    manager()
        .await?
        .call("SetUnitProperties", &(unit, true, properties))
        .await
        .map_err(|e| failed("SetUnitProperties", e))
}

pub(super) async fn unit_proxy(
    manager: &Proxy<'_>,
    unit: &str,
    interface: &'static str,
) -> zbus::Result<Proxy<'static>> {
    let path: OwnedObjectPath = manager.call("GetUnit", &(unit,)).await?;
    Proxy::new(manager.connection(), SERVICE, path, interface).await
}

/// Subscribe before the method call so a fast job can finish before its
/// method reply without losing the JobRemoved notification.
pub(super) async fn unit_job<B>(
    manager: &Manager,
    method: &str,
    unit: &str,
    body: &B,
) -> zbus::Result<std::result::Result<(), String>>
where
    B: serde::Serialize + zbus::zvariant::DynamicType,
{
    let (tx, mut jobs) = mpsc::unbounded_channel();
    let Some(subscribers) = manager.subscribers.upgrade() else {
        return Ok(Err("systemd connection closed".into()));
    };
    {
        let mut waiting = subscribers.lock().unwrap();
        waiting.retain(|(_, tx)| !tx.is_closed());
        waiting.push((unit.into(), tx));
    }
    drop(subscribers);
    let path: OwnedObjectPath = manager.call(method, body).await?;
    while let Some((actual, outcome)) = jobs.recv().await {
        if actual == path {
            return Ok(if outcome == "done" { Ok(()) } else { Err(format!("{method} {unit} ended with {outcome}")) });
        }
    }
    Ok(Err(format!("systemd disconnected during {method} {unit}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simultaneous_jobs_receive_their_unit_even_before_the_method_replies() {
        let (a, mut first) = mpsc::unbounded_channel();
        let (b, mut second) = mpsc::unbounded_channel();
        let listeners = Mutex::new(vec![("a.scope".into(), a), ("b.scope".into(), b)]);
        let job = |id: &str| OwnedObjectPath::try_from(format!("/jobs/{id}")).unwrap();
        dispatch(&listeners, "b.scope", (job("2"), "failed".into()));
        dispatch(&listeners, "a.scope", (job("1"), "done".into()));
        assert_eq!(first.try_recv().unwrap(), (job("1"), "done".into()));
        assert_eq!(second.try_recv().unwrap(), (job("2"), "failed".into()));
        drop(listeners);
        assert!(async_io::block_on(first.recv()).is_none());
        assert!(async_io::block_on(second.recv()).is_none());
    }

    #[test]
    fn a_missing_job_notification_cannot_block_forever() {
        let result = bounded(future::pending::<Result<()>>(), Duration::from_millis(20));
        assert!(result.unwrap_err().to_string().contains("timed out"));
    }
}
