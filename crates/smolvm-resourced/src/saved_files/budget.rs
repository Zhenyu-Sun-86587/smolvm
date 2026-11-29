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
static RESERVED: Mutex<u64> = Mutex::new(0);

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
    reserved: Cell<u64>,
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
            reserved: Cell::new(0),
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

    pub(super) fn reserve(&self, bytes: u64) -> io::Result<()> {
        let mut total = RESERVED
            .lock()
            .map_err(|_| io::Error::other("saved file scratch budget unavailable"))?;
        let headroom = self
            .available()?
            .saturating_sub(FILESYSTEM_RESERVE.saturating_add(*total));
        if bytes > self.limit.saturating_sub(*total) || bytes > headroom {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "saved file scratch budget exhausted",
            ));
        }
        *total += bytes;
        self.reserved.set(self.reserved.get() + bytes);
        Ok(())
    }

    pub(super) fn check_space(&self, bytes: u64) -> io::Result<()> {
        if bytes > self.available()?.saturating_sub(FILESYSTEM_RESERVE) {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "saved file scratch filesystem is too full",
            ));
        }
        Ok(())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Ok(mut total) = RESERVED.lock() {
            *total -= self.reserved.get();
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
        let directory = tempfile::tempdir().unwrap();
        let mut first = Scratch::new(directory.path().join("first")).unwrap();
        let mut second = Scratch::new(directory.path().join("second")).unwrap();
        first.limit = 1024;
        second.limit = 1024;
        first.reserve(600).unwrap();
        assert_eq!(
            second.reserve(600).unwrap_err().kind(),
            io::ErrorKind::StorageFull
        );
        drop(first);
        second.reserve(600).unwrap();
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
