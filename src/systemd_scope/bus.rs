//! Bounded transactions on systemd's system bus.

use std::future::Future;
use std::time::Duration;

use futures_util::{future, StreamExt};
use zbus::connection::Builder;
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

pub(super) async fn manager() -> Result<Proxy<'static>> {
    let connection = Builder::system()
        .map_err(|e| failed("system bus address", e))?
        .build()
        .await
        .map_err(|e| failed("system bus connection", e))?;
    Proxy::new(&connection, SERVICE, "/org/freedesktop/systemd1", MANAGER)
        .await
        .map_err(|e| failed("manager proxy", e))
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
    manager: &Proxy<'_>,
    method: &str,
    unit: &str,
    body: &B,
) -> zbus::Result<std::result::Result<(), String>>
where
    B: serde::Serialize + zbus::zvariant::DynamicType,
{
    let mut jobs = manager
        .receive_signal_with_args("JobRemoved", &[(2, unit)])
        .await?;
    match manager.call::<_, _, ()>("Subscribe", &()).await {
        Ok(()) => (),
        Err(BusError::MethodError(name, _, _))
            if name.as_str() == "org.freedesktop.systemd1.AlreadySubscribed" =>
        {
            ()
        }
        Err(error) => return Err(error),
    }
    let path: OwnedObjectPath = manager.call(method, body).await?;
    while let Some(signal) = jobs.next().await {
        let (id, actual_path, actual_unit, outcome): (u32, OwnedObjectPath, String, String) =
            signal.body().deserialize()?;
        if actual_path == path && actual_unit == unit {
            return Ok(if outcome == "done" {
                Ok(())
            } else {
                Err(format!("{method} {unit} job {id} ended with {outcome}"))
            });
        }
    }
    Ok(Err(format!(
        "systemd job notification ended before {method} {unit} completed"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_job_notification_cannot_block_forever() {
        let result = bounded(future::pending::<Result<()>>(), Duration::from_millis(20));
        assert!(result.unwrap_err().to_string().contains("timed out"));
    }
}
