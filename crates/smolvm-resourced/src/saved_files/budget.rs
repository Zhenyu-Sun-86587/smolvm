use super::{host, unavailable};
use crate::ipc::{Fault, Result};
use std::{
    cell::Cell,
    ffi::CString,
    fs::{self, DirBuilder},
    io,
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt},
    },
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    time::{Duration, Instant},
};

const DEFAULT_LIMIT: u64 = 32 << 30;
const FILESYSTEM_RESERVE: u64 = 128 << 20;

struct Usage {
    pending: u64,
    allocated: u64,
}

static USAGE: Mutex<Usage> = Mutex::new(Usage { pending: 0, allocated: 0 });

#[cfg(test)]
pub(super) static SCRATCH_TEST: Mutex<()> = Mutex::new(());

pub(super) struct Control {
    cancelled: AtomicBool,
    deadline: Instant,
}

impl Control {
    pub(super) fn new() -> Self {
        Self {
            cancelled: AtomicBool::new(false),
            deadline: Instant::now() + Duration::from_secs(110),
        }
    }

    pub(super) fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub(super) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub(super) fn check(&self) -> Result<()> {
        if self.is_cancelled() {
            return Err(Fault::new(
                "E_SAVED_FILE_CANCELLED",
                "saved file request was cancelled",
            ));
        }
        if Instant::now() >= self.deadline {
            return Err(Fault::new(
                "E_SAVED_FILE_TIMEOUT",
                "saved file reader exceeded its deadline",
            ));
        }
        Ok(())
    }

    pub(super) fn check_io(&self) -> io::Result<()> {
        self.check()
            .map_err(|error| io::Error::other(error.message))
    }
}

pub(super) struct Scratch {
    pub(super) root: PathBuf,
    path: CString,
    limit: u64,
    allocated: Cell<u64>,
}

impl Scratch {
    pub(super) fn new(root: PathBuf) -> Result<Self> {
        match DirBuilder::new().mode(0o700).create(&root) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
            result => result.map_err(host)?,
        }
        let metadata = fs::symlink_metadata(&root).map_err(host)?;
        if !metadata.is_dir()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
        {
            return Err(unavailable(
                "saved file scratch directory must be private to the Worker",
            ));
        }
        let limit = match std::env::var("SMOLVM_WORKER_SAVED_FILES_SCRATCH_BYTES") {
            Ok(value) => value
                .parse::<u64>()
                .ok()
                .filter(|size| *size > 0)
                .ok_or_else(|| unavailable("invalid saved file scratch budget"))?,
            Err(std::env::VarError::NotPresent) => DEFAULT_LIMIT,
            Err(error) => return Err(unavailable(error)),
        };
        let path = CString::new(root.as_os_str().as_bytes()).map_err(unavailable)?;
        Ok(Self {
            root,
            path,
            limit,
            allocated: Cell::new(0),
        })
    }

    fn available(&self) -> io::Result<u64> {
        let mut info = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::statvfs(self.path.as_ptr(), info.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let info = unsafe { info.assume_init() };
        Ok(info.f_bavail.saturating_mul(info.f_frsize))
    }

    #[cfg(test)]
    pub(super) fn with_limit(mut self, limit: u64) -> Self {
        self.limit = limit;
        self
    }

    pub(super) fn reserve(&self, bytes: u64) -> io::Result<Reservation<'_>> {
        let mut usage = USAGE
            .lock()
            .map_err(|_| io::Error::other("saved file scratch budget unavailable"))?;
        // statvfs already counts allocations made by finished writes.
        let headroom = self
            .available()?
            .saturating_sub(FILESYSTEM_RESERVE.saturating_add(usage.pending));
        let total = usage.allocated.saturating_add(usage.pending);
        if bytes > self.limit.saturating_sub(total) || bytes > headroom {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "saved file scratch budget exhausted",
            ));
        }
        usage.pending += bytes;
        Ok(Reservation { scratch: self, bytes })
    }
}

pub(super) struct Reservation<'a> {
    scratch: &'a Scratch,
    bytes: u64,
}

impl Reservation<'_> {
    fn settle(&mut self, allocated: u64) {
        if let Ok(mut usage) = USAGE.lock() {
            usage.pending -= self.bytes;
            usage.allocated += allocated;
            self.scratch.allocated.set(self.scratch.allocated.get() + allocated);
        }
        self.bytes = 0;
    }

    pub(super) fn commit(mut self, allocated: u64) {
        assert!(allocated <= self.bytes);
        self.settle(allocated);
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        // A failed write may have allocated some blocks. Until scratch is
        // cleaned up, keep its full reservation charged.
        if self.bytes != 0 {
            self.settle(self.bytes);
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Ok(mut usage) = USAGE.lock() {
            usage.allocated -= self.allocated.get();
        }
    }
}

pub(super) fn scratch_error(error: io::Error) -> Fault {
    if error.kind() == io::ErrorKind::StorageFull {
        Fault::new("E_RESOURCE_LIMIT", error.to_string())
    } else {
        host(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scratch_admits_work_only_within_the_shared_budget() {
        let _guard = SCRATCH_TEST.lock().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let mut first = Scratch::new(directory.path().join("first")).unwrap();
        let mut second = Scratch::new(directory.path().join("second")).unwrap();
        first.limit = 1024;
        second.limit = 1024;
        let pending = first.reserve(600).unwrap();
        assert_eq!(
            second.reserve(600).err().unwrap().kind(), io::ErrorKind::StorageFull
        );
        pending.commit(300);
        second.reserve(600).unwrap().commit(0);
        drop(first);
        second.reserve(600).unwrap().commit(600);
    }

    #[test]
    fn cancellation_and_the_deadline_stop_work() {
        let mut control = Control::new();
        control.check().unwrap();
        control.deadline = Instant::now();
        assert_eq!(control.check().unwrap_err().code, "E_SAVED_FILE_TIMEOUT");
        control.cancel();
        assert_eq!(control.check().unwrap_err().code, "E_SAVED_FILE_CANCELLED");
    }
}
