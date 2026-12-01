//! Filesystem work for the Worker administrator's bulk operations.
//!
//! An actor owns at most one job. The thread receives only owned inputs and
//! returns evidence for publication by the Worker; it never opens the catalog.

use crate::ipc::{Fault, Result};
use rusqlite::{Transaction, params};
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc::{self, Receiver, TryRecvError},
};
use std::time::{Duration, Instant};

pub(crate) const DEFERRED: &str = "E_INTERNAL_BULK_DEFERRED";
pub(crate) const MAX_AGE: Duration = Duration::from_secs(30 * 60);

pub(crate) fn deferred() -> Fault {
    Fault::new(DEFERRED, "waiting for local bulk I/O")
}

pub(crate) fn wait_exit(pidfd: OwnedFd) -> Fault {
    let mut fault = deferred();
    fault.exit_fd = Some(pidfd);
    fault
}

pub(crate) fn busy() -> Fault {
    Fault::new(
        "E_OPERATION_IN_PROGRESS",
        "another local bulk operation is running",
    )
}

pub(crate) fn hold_immutable(
    tx: &Transaction<'_>,
    kind: &str,
    owner: &str,
    operation: &str,
    resources: impl IntoIterator<Item = impl AsRef<str>>,
) -> Result<()> {
    for id in resources {
        if tx.execute(
            "INSERT INTO root_refs
                SELECT ?1,?2,resource_id,'active',1,?3 FROM resources
                WHERE resource_id=?4 AND state='available' AND durability='durable' AND immutable=1
             ON CONFLICT(owner_kind,owner_id,resource_id) DO UPDATE
                SET state='active',revision=root_refs.revision+(root_refs.state='dropped')
                WHERE root_refs.created_by_operation=excluded.created_by_operation",
            params![kind, owner, operation, id.as_ref()],
        )? != 1
        {
            return Err(Fault::new(
                "E_RESOURCE_UNAVAILABLE",
                "local bulk operation lost an immutable resource",
            ));
        }
    }
    Ok(())
}

pub(crate) fn verify_pins(
    tx: &Transaction<'_>,
    kind: &str,
    owner: &str,
    operation: &str,
    count: usize,
) -> Result<()> {
    let present: i64 = tx.query_row(
        "SELECT COUNT(*) FROM root_refs p JOIN resources r USING(resource_id)
         WHERE p.owner_kind=? AND p.owner_id=? AND p.created_by_operation=? AND p.state='active'
           AND r.state='available' AND r.durability='durable' AND r.immutable=1",
        params![kind, owner, operation],
        |row| row.get(0),
    )?;
    if present != count as i64 {
        return Err(Fault::new(
            "E_RESOURCE_UNAVAILABLE",
            "local bulk operation lost its required pins",
        ));
    }
    Ok(())
}

pub(crate) fn drop_pins(tx: &Transaction<'_>, kind: &str, owner: &str) -> Result<()> {
    tx.execute(
        "UPDATE root_refs SET state='dropped',revision=revision+1
         WHERE owner_kind=? AND owner_id=? AND state='active'",
        params![kind, owner],
    )?;
    Ok(())
}

#[derive(Clone)]
pub(crate) struct Cancel {
    flag: Arc<AtomicBool>,
    deadline: Option<Instant>,
}

impl Default for Cancel {
    fn default() -> Self {
        Self {
            flag: Arc::new(AtomicBool::new(false)),
            deadline: Some(Instant::now() + MAX_AGE),
        }
    }
}

impl Cancel {
    pub(crate) fn without_deadline() -> Self {
        Self { flag: Arc::new(AtomicBool::new(false)), deadline: None }
    }

    pub(crate) fn cancel(&self) {
        self.flag.store(true, Ordering::Relaxed);
    }

    pub(crate) fn check(&self) -> io::Result<()> {
        if self.flag.load(Ordering::Relaxed) {
            // Read::read_exact and io::copy retry Interrupted automatically.
            return Err(io::Error::other("local bulk operation cancelled"));
        }
        if self.deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "local bulk operation expired",
            ));
        }
        Ok(())
    }

    pub(crate) fn reader<'a, R: Read + 'a>(&'a self, reader: R) -> impl Read + 'a {
        CancellableReader {
            reader,
            cancel: self,
        }
    }
}

struct CancellableReader<'a, R> {
    reader: R,
    cancel: &'a Cancel,
}

impl<R: Read> Read for CancellableReader<'_, R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.cancel.check()?;
        self.reader.read(output)
    }
}

pub(crate) struct Job<T> {
    result: Receiver<Result<T>>,
    cancel: Cancel,
}

impl<T: Send + 'static> Job<T> {
    pub(crate) fn start(
        name: &str,
        work: impl FnOnce(&Cancel) -> Result<T> + Send + 'static,
    ) -> Result<Self> {
        Self::start_with_timeout(name, MAX_AGE, None, work)
    }

    pub(crate) fn start_with_timeout(
        name: &str,
        timeout: Duration,
        wake: Option<crate::capture_wake::Wake>,
        work: impl FnOnce(&Cancel) -> Result<T> + Send + 'static,
    ) -> Result<Self> {
        let (sender, result) = mpsc::sync_channel(1);
        let cancel = Cancel { deadline: Some(Instant::now() + timeout), ..Cancel::default() };
        let task_cancel = cancel.clone();
        std::thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                if sender.send(work(&task_cancel)).is_ok() {
                    if let Some(wake) = wake {
                        wake.notify();
                    }
                }
            })
            .map_err(|error| Fault::new("E_HOST_IO", error.to_string()))?;
        Ok(Self { result, cancel })
    }

    pub(crate) fn poll(&self) -> Option<Result<T>> {
        match self.result.try_recv() {
            Ok(value) => Some(value),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(Err(Fault::new(
                "E_HOST_IO",
                "local bulk worker ended without a result",
            ))),
        }
    }

    pub(crate) fn cancel(&self) {
        self.cancel.cancel();
    }
}
