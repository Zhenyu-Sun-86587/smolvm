use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// A coalescing notification from capture threads to the catalog owner.
#[derive(Clone)]
pub struct Wake(Arc<OwnedFd>);

impl Wake {
    pub fn new() -> io::Result<Self> {
        // SAFETY: successful eventfd calls transfer ownership of a fresh fd.
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(Arc::new(unsafe { OwnedFd::from_raw_fd(fd) })))
    }

    pub fn fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }

    pub fn notify(&self) {
        let value = 1_u64;
        // SAFETY: eventfd requires an eight-byte native-endian counter.
        while unsafe { libc::write(self.fd(), (&value as *const u64).cast(), 8) } < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                // A saturated counter is already readable.
                break;
            }
        }
    }

    pub fn take(&self) -> io::Result<bool> {
        let mut value = 0_u64;
        // SAFETY: eventfd reads one eight-byte native-endian counter.
        while unsafe { libc::read(self.fd(), (&mut value as *mut u64).cast(), 8) } < 0 {
            let error = io::Error::last_os_error();
            match error.kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => return Ok(false),
                _ => return Err(error),
            }
        }
        Ok(true)
    }

    pub(crate) fn from_fd(fd: OwnedFd) -> Self {
        Self(Arc::new(fd))
    }

    pub(crate) fn duplicate_fd(&self) -> io::Result<OwnedFd> {
        self.0.try_clone()
    }
}

/// A continuously advancing capture may take another pass without waiting.
#[derive(Default)]
pub(crate) struct Burst {
    started: Option<Instant>,
    passes: u8,
}

impl Burst {
    pub(crate) fn has_progress(&self) -> bool {
        self.started.is_some()
    }

    pub(crate) fn continue_after(&mut self, advanced: bool, started: Instant, now: Instant) -> bool {
        if advanced {
            let start = *self.started.get_or_insert(started);
            self.passes += 1;
            if self.passes < 8 && now.duration_since(start) < Duration::from_millis(20) {
                return true;
            }
        }
        *self = Self::default();
        false
    }
}

/// The output is ready before the event. JoinHandle::is_finished alone can
/// still be false when the catalog owner handles a completion notification.
pub(crate) struct Job<T> {
    thread: JoinHandle<T>,
    ready: Arc<AtomicBool>,
}

struct Notify {
    ready: Arc<AtomicBool>,
    wake: Option<Wake>,
}

impl Drop for Notify {
    fn drop(&mut self) {
        self.ready.store(true, Ordering::Release);
        if let Some(wake) = &self.wake {
            wake.notify();
        }
    }
}

impl<T: Send + 'static> Job<T> {
    pub(crate) fn spawn(
        name: &str,
        wake: Option<Wake>,
        action: impl FnOnce() -> T + Send + 'static,
    ) -> io::Result<Self> {
        let ready = Arc::new(AtomicBool::new(false));
        let notify = Notify { ready: ready.clone(), wake };
        let thread = thread::Builder::new().name(name.to_owned()).spawn(move || {
            let _notify = notify;
            action()
        })?;
        Ok(Self { thread, ready })
    }

    pub(crate) fn is_finished(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    pub(crate) fn join(self) -> thread::Result<T> {
        self.thread.join()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn continuations_yield_at_async_work_and_at_both_limits() {
        let mut burst = Burst::default();
        let now = Instant::now();
        for _ in 0..7 {
            assert!(burst.continue_after(true, now, now));
        }
        assert!(!burst.continue_after(true, now, now));
        assert!(burst.continue_after(true, now, now));
        assert!(!burst.continue_after(false, now, now));
        assert!(burst.continue_after(true, now, now));
        assert!(!burst.continue_after(true, now, now + Duration::from_millis(20)));
    }

    #[test]
    fn a_job_is_ready_when_its_completion_wakes_the_consumer() {
        let wake = Wake::new().unwrap();
        let job = Job::spawn("test", Some(wake.clone()), || 42).unwrap();
        let mut poll = libc::pollfd { fd: wake.fd(), events: libc::POLLIN, revents: 0 };
        assert_eq!(unsafe { libc::poll(&mut poll, 1, 2000) }, 1);
        assert!(wake.take().unwrap());
        assert!(job.is_finished());
        assert_eq!(job.join().unwrap(), 42);
    }

    #[test]
    fn cross_thread_notifications_coalesce_and_clear_poll_readiness() {
        let wake = Wake::new().unwrap();
        assert!(!wake.take().unwrap());
        let sender = wake.clone();
        std::thread::spawn(move || {
            sender.notify();
            sender.notify();
        }).join().unwrap();
        let mut poll = libc::pollfd { fd: wake.fd(), events: libc::POLLIN, revents: 0 };
        assert_eq!(unsafe { libc::poll(&mut poll, 1, 0) }, 1);
        assert!(wake.take().unwrap());
        assert_eq!(unsafe { libc::poll(&mut poll, 1, 0) }, 0);
        assert!(!wake.take().unwrap());
    }
}
