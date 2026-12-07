//! A machine's detached workload: where its output goes and how it is stopped.
//!
//! Output. A detached workload's stdout and stderr are a pipe the agent drains
//! into a bounded queue, and a sender thread writes that queue to the host over
//! the [`ports::WORKLOAD_LOGS`] vsock port, where the boot process appends it to
//! the machine's `workload.log`. The workload never waits on the host: a full
//! queue drops output (and says how much once the host catches up), and a lost
//! connection, as after a restore or a branch, is simply dialled again.
//!
//! Stop. Each launched workload is remembered with its stop signal and timeout.
//! On shutdown the agent signals every live one, waits for them to exit for at
//! most their timeout, kills what is left, and only then quiesces storage, so a
//! workload gets to save its state before the machine goes away.

use serde::{Deserialize, Serialize};
use smolvm_protocol::{guest_env, ports};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tracing::{info, warn};

/// Chunks of output waiting for the host before newer output is dropped.
const LOG_QUEUE_CHUNKS: usize = 128;
/// Largest chunk read from a workload's output pipe.
const LOG_CHUNK_BYTES: usize = 16 * 1024;
/// Wait between attempts to reach the host's log listener.
const LOG_RECONNECT_DELAY: Duration = Duration::from_secs(1);
/// A write the host has not taken within this long counts as a lost connection.
const LOG_SEND_TIMEOUT: Duration = Duration::from_secs(5);
/// How often a stop checks whether the signalled workloads have exited.
const STOP_POLL: Duration = Duration::from_millis(50);

/// Output bytes dropped because the queue to the host was full.
static DROPPED_BYTES: AtomicU64 = AtomicU64::new(0);

static LOG_WRITER: OnceLock<OwnedFd> = OnceLock::new();

/// Whether workload output reaches the host.
pub fn logs_enabled() -> bool {
    LOG_WRITER.get().is_some()
}

/// The write end of a pipe whose output is forwarded to the host's workload
/// log, to hand to a workload as both stdout and stderr; `None` when workload
/// logs are off, in which case the caller discards the output as before.
pub fn output_pipe() -> Option<OwnedFd> {
    LOG_WRITER.get()?.try_clone().ok()
}

/// Keep stdout and stderr connected across changes of the management process.
/// The supervisor owns the reader and a separate process drains it.
pub fn prepare_log_pipe() -> io::Result<Option<OwnedFd>> {
    if std::env::var(guest_env::WORKLOAD_LOGS).as_deref() != Ok(guest_env::VALUE_ON) {
        return Ok(None);
    }
    let mut fds = [0; 2];
    // SAFETY: pipe2 writes two descriptors into the array on success.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both descriptors were just created and are owned only here.
    let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    LOG_WRITER
        .set(write)
        .map_err(|_| io::Error::other("workload log pipe already initialized"))?;
    Ok(Some(read))
}

pub fn relay_logs(reader: OwnedFd) -> ! {
    let (queue, pending) = mpsc::sync_channel(LOG_QUEUE_CHUNKS);
    if let Err(error) = std::thread::Builder::new()
        .name("workload-log-send".into())
        .spawn(move || send_logs(pending))
    {
        warn!(%error, "could not start the workload log sender");
        std::process::exit(1);
    }
    drain_output(std::fs::File::from(reader), queue);
    std::process::exit(0);
}

/// Move a workload's output into the queue until every writer has closed the
/// pipe. Never blocks on the host: output that does not fit is counted and
/// dropped.
fn drain_output(mut pipe: std::fs::File, queue: SyncSender<Vec<u8>>) {
    let mut buffer = vec![0u8; LOG_CHUNK_BYTES];
    loop {
        let read = match pipe.read(&mut buffer) {
            Ok(0) => return,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                warn!(error = %e, "reading workload output failed");
                return;
            }
        };
        match queue.try_send(buffer[..read].to_vec()) {
            Ok(()) => {}
            Err(TrySendError::Full(chunk)) => {
                DROPPED_BYTES.fetch_add(chunk.len() as u64, Ordering::Relaxed);
            }
            Err(TrySendError::Disconnected(_)) => return,
        }
    }
}

/// Write queued output to the host, dialling it again whenever the connection
/// is lost.
fn send_logs(queue: Receiver<Vec<u8>>) {
    let mut connection: Option<crate::vsock::VsockStream> = None;
    for chunk in queue {
        // A chunk is retried once on a fresh connection, so the one in flight
        // when a restore cut the old connection is not lost.
        for _ in 0..2 {
            if connection.is_none() {
                connection = connect_to_host();
            }
            let Some(stream) = connection.as_mut() else {
                break;
            };
            let dropped = DROPPED_BYTES.swap(0, Ordering::Relaxed);
            let notice = (dropped > 0)
                .then(|| format!("[smolvm: {dropped} bytes of workload output dropped]\n"));
            let sent = notice
                .as_deref()
                .map_or(Ok(()), |notice| stream.write_all(notice.as_bytes()))
                .and_then(|()| stream.write_all(&chunk));
            match sent {
                Ok(()) => break,
                Err(_) => {
                    DROPPED_BYTES.fetch_add(dropped, Ordering::Relaxed);
                    connection = None;
                }
            }
        }
        if connection.is_none() {
            DROPPED_BYTES.fetch_add(chunk.len() as u64, Ordering::Relaxed);
            std::thread::sleep(LOG_RECONNECT_DELAY);
        }
    }
}

fn connect_to_host() -> Option<crate::vsock::VsockStream> {
    let stream = crate::vsock::connect(ports::WORKLOAD_LOGS).ok()?;
    let timeout = libc::timeval {
        tv_sec: LOG_SEND_TIMEOUT.as_secs() as _,
        tv_usec: 0,
    };
    // SAFETY: setsockopt reads `timeout` for the duration of the call only.
    unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            &timeout as *const libc::timeval as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    Some(stream)
}

/// What a stop signals: the workload process itself, or the init of a
/// container whose init is the workload.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum StopTarget {
    Process(crate::CrunProcessIdentity),
    Container(String),
}

impl StopTarget {
    /// The target's pid while it is running.
    fn alive(&self) -> Option<u32> {
        match self {
            StopTarget::Process(identity) => {
                let stat = std::fs::read_to_string(format!("/proc/{}/stat", identity.pid)).ok()?;
                crate::validate_crun_process_identity(*identity, &stat)
            }
            StopTarget::Container(id) => crate::crun_container_pid(id),
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
struct Workload {
    target: StopTarget,
    signal: i32,
    timeout: Duration,
    stop_on_exit: bool,
}

#[derive(Clone, Deserialize, Serialize)]
struct WorkloadState {
    workloads: Vec<Workload>,
    stopping: bool,
}

static WORKLOADS: Mutex<WorkloadState> = Mutex::new(WorkloadState {
    workloads: Vec::new(),
    stopping: false,
});
static STATE_PATH: OnceLock<PathBuf> = OnceLock::new();
static STOPPING: AtomicBool = AtomicBool::new(false);

/// Allocate the state directory once in the VM's supervisor. All management
/// incarnations inherit this path, including those started after a crash.
pub fn prepare_state() -> io::Result<()> {
    let root = tempfile::Builder::new()
        .prefix("smolvm-workloads-")
        .tempdir_in("/tmp")?;
    // /tmp can be on the post-pivot root. Put the state on captured Guest
    // RAM even if that root is supplied by a host shared filesystem.
    crate::storage::mount_private_tmpfs(root.path(), c"mode=0700")?;
    STATE_PATH
        .set(root.keep().join("registry.json"))
        .map_err(|_| io::Error::other("workload state already initialized"))
}

fn state_path() -> io::Result<&'static PathBuf> {
    STATE_PATH
        .get()
        .ok_or_else(|| io::Error::other("workload state is unavailable"))
}

fn save(state: &WorkloadState) -> io::Result<()> {
    let path = state_path()?;
    let mut temporary = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    serde_json::to_writer(temporary.as_file_mut(), state)?;
    temporary.persist(path).map_err(|error| error.error)?;
    Ok(())
}

pub fn restore() -> io::Result<()> {
    let state: WorkloadState = match std::fs::read(state_path()?) {
        Ok(bytes) => serde_json::from_slice(&bytes)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    STOPPING.store(state.stopping, Ordering::SeqCst);
    if !state.stopping {
        for entry in state.workloads.iter().filter(|entry| entry.stop_on_exit) {
            watch_exit(entry.target.clone());
        }
    }
    *WORKLOADS.lock().unwrap_or_else(|error| error.into_inner()) = state;
    Ok(())
}

/// Remember the exact workload and its stop contract before acknowledging launch.
pub fn register(
    target: StopTarget,
    signal: i32,
    timeout: Duration,
    stop_on_exit: bool,
) -> io::Result<()> {
    let mut state = WORKLOADS.lock().unwrap_or_else(|error| error.into_inner());
    if state.stopping {
        return Err(io::Error::other("workload shutdown already began"));
    }
    let mut updated = state.clone();
    updated
        .workloads
        .retain(|entry| entry.stop_on_exit || entry.target.alive().is_some());
    updated.workloads.push(Workload {
        target: target.clone(),
        signal,
        timeout,
        stop_on_exit,
    });
    save(&updated)?;
    *state = updated;
    if stop_on_exit {
        watch_exit(target);
    }
    Ok(())
}

/// Whether a shutdown has begun stopping the workloads, so a workload exiting
/// now is being stopped rather than ending on its own.
fn stopping() -> bool {
    STOPPING.load(Ordering::SeqCst)
}

fn watch_exit(target: StopTarget) {
    let spawned = std::thread::Builder::new()
        .name("stop-on-exit".into())
        .spawn(move || {
            while let Some(pid) = target.alive() {
                if !crate::wait_for_pid_exit(pid) {
                    std::thread::sleep(Duration::from_millis(500));
                }
            }
            if stopping() {
                return;
            }
            info!("workload exited; stopping the machine (stop_on_exit)");
            if let Err(error) = crate::shutdown_freeze::freeze_internal_filesystems() {
                warn!(%error, "stop_on_exit: flushing storage before power-off failed");
                // Perform a best-effort flush after the coordinated freeze
                // failed. SAFETY: sync takes no pointers.
                unsafe { libc::sync() };
            }
            // libkrun's init uses RB_AUTOBOOT to exit the VMM. Use the same
            // reset route after flushing storage so the host observes exit.
            // SAFETY: this is the configured stop-on-exit action in the guest.
            unsafe { libc::reboot(libc::RB_AUTOBOOT) };
            warn!(error = %io::Error::last_os_error(), "stop_on_exit: guest reset returned");
        });
    if let Err(error) = spawned {
        warn!(%error, "stop_on_exit: could not start the workload watcher");
    }
}

/// Signal every live workload, wait for them to exit for at most their
/// timeouts (or `timeout_override`), then kill whatever is still running.
pub fn stop_all(timeout_override: Option<Duration>) -> io::Result<()> {
    let mut state = WORKLOADS.lock().unwrap_or_else(|error| error.into_inner());
    if !state.stopping {
        let mut updated = state.clone();
        updated.stopping = true;
        save(&updated)?;
        state.stopping = true;
        STOPPING.store(true, Ordering::SeqCst);
    }
    let workloads = std::mem::take(&mut state.workloads);
    let result = stop_with_pidfd(
        workloads
            .into_iter()
            .map(|workload| Workload {
                timeout: timeout_override.unwrap_or(workload.timeout),
                ..workload
            })
            .collect(),
        |pid, pidfd, signal| {
            #[cfg(target_os = "linux")]
            if let Some(fd) = pidfd {
                // SAFETY: pidfd_send_signal targets the verified kernel process handle
                // directly, preventing PID-reuse delivery races.
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        fd.as_raw_fd(),
                        signal as libc::c_int,
                        std::ptr::null::<libc::siginfo_t>(),
                        0 as libc::c_uint,
                    )
                };
                if rc == 0 {
                    return Ok(());
                }
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ESRCH) {
                    return Ok(());
                }
                if err.raw_os_error() != Some(libc::ENOSYS) {
                    return Err(err);
                }
            }
            #[cfg(not(target_os = "linux"))]
            let _ = pidfd;
            // SAFETY: kill takes no pointers; reached only when pidfd_open or
            // pidfd_send_signal returns ENOSYS on the host kernel.
            let rc = unsafe { libc::kill(pid as libc::pid_t, signal) };
            if rc == 0 {
                Ok(())
            } else {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ESRCH) {
                    Ok(())
                } else {
                    Err(err)
                }
            }
        },
    );
    if let Err((remaining, error)) = result {
        state.workloads = remaining;
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
fn stop(workloads: Vec<Workload>, send: impl Fn(u32, i32)) {
    let _ = stop_with_pidfd(workloads, |pid, _pidfd, signal| {
        send(pid, signal);
        Ok(())
    });
}

fn open_verified_target(target: &StopTarget) -> std::io::Result<Option<(u32, Option<OwnedFd>)>> {
    let Some(pid) = target.alive() else {
        return Ok(None);
    };
    match open_pidfd(pid) {
        PidfdOpen::Opened(fd) => {
            // Re-verify identity after opening pidfd; if the original process
            // exited or the PID was reused, drop the handle and do NOT signal.
            if target.alive() == Some(pid) {
                Ok(Some((pid, Some(fd))))
            } else {
                Ok(None)
            }
        }
        PidfdOpen::Gone => Ok(None),
        PidfdOpen::Unsupported => {
            if target.alive() == Some(pid) {
                Ok(Some((pid, None)))
            } else {
                Ok(None)
            }
        }
        PidfdOpen::Failed(err) => {
            if target.alive() == Some(pid) {
                Err(err)
            } else {
                Ok(None)
            }
        }
    }
}

const KILL_EXIT_WAIT: Duration = Duration::from_millis(500);

fn wait_for_kill_exit(target: &StopTarget, pidfd: Option<&OwnedFd>, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    let mut poll_fd = pidfd.is_some();
    loop {
        if target.alive().is_none() {
            return true;
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return target.alive().is_none();
        };
        if poll_fd {
            if let Some(fd) = pidfd {
                let mut pfd = libc::pollfd {
                    fd: fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                let wait_ms = remaining
                    .as_millis()
                    .clamp(1, i32::MAX as u128) as libc::c_int;
                // SAFETY: pfd references a live OwnedFd for the duration of poll.
                let rc = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
                if rc > 0 && pfd.revents != 0 {
                    poll_fd = false;
                }
                continue;
            }
        }
        let wait_ms = remaining
            .min(Duration::from_millis(10))
            .as_millis()
            .clamp(1, i32::MAX as u128) as libc::c_int;
        // SAFETY: null pollfd with 0 count sleeps for at most wait_ms.
        unsafe { libc::poll(std::ptr::null_mut(), 0, wait_ms) };
    }
}

fn stop_with_pidfd(
    workloads: Vec<Workload>,
    send: impl Fn(u32, Option<&OwnedFd>, i32) -> std::io::Result<()>,
) -> std::result::Result<(), (Vec<Workload>, io::Error)> {
    struct WaitingWorkload {
        workload: Workload,
        pid: u32,
        pidfd: Option<OwnedFd>,
        poll_pidfd: bool,
    }

    let started = Instant::now();
    let mut waiting = Vec::new();
    let mut failed_workloads = Vec::new();
    let mut first_error: Option<io::Error> = None;
    for workload in workloads {
        let target = match open_verified_target(&workload.target) {
            Ok(Some(target)) => target,
            Ok(None) => continue,
            Err(err) => {
                if first_error.is_none() {
                    first_error = Some(io::Error::other(format!(
                        "failed to open verified pidfd for workload: {err}"
                    )));
                }
                failed_workloads.push(workload);
                continue;
            }
        };
        let (pid, pidfd) = target;
        if workload.timeout.is_zero() {
            let kill_err = send(pid, pidfd.as_ref(), libc::SIGKILL).err();
            if kill_err.is_some() || !wait_for_kill_exit(&workload.target, pidfd.as_ref(), KILL_EXIT_WAIT) {
                if workload.target.alive().is_some() {
                    if first_error.is_none() {
                        first_error = Some(io::Error::other(match kill_err {
                            Some(err) => format!("failed to SIGKILL workload pid {pid}: {err}"),
                            None => format!("workload pid {pid} remained alive after SIGKILL"),
                        }));
                    }
                    failed_workloads.push(workload);
                }
            }
            continue;
        }
        info!(
            pid,
            signal = workload.signal,
            timeout_secs = workload.timeout.as_secs(),
            "stopping the workload"
        );
        if let Err(err) = send(pid, pidfd.as_ref(), workload.signal) {
            if workload.target.alive().is_some() {
                if first_error.is_none() {
                    first_error = Some(io::Error::other(format!(
                        "failed to signal workload pid {pid}: {err}"
                    )));
                }
                failed_workloads.push(workload);
                continue;
            }
        }
        let poll_pidfd = pidfd.is_some();
        waiting.push(WaitingWorkload {
            workload,
            pid,
            pidfd,
            poll_pidfd,
        });
    }
    while !waiting.is_empty() {
        let mut next_waiting = Vec::with_capacity(waiting.len());
        for entry in waiting {
            match entry.workload.target.alive() {
                None => {}
                Some(pid) if started.elapsed() >= entry.workload.timeout => {
                    warn!(
                        pid,
                        timeout_secs = entry.workload.timeout.as_secs(),
                        "workload did not exit after its stop signal; killing it"
                    );
                    let (kill_result, kill_fd) = if pid == entry.pid {
                        (send(pid, entry.pidfd.as_ref(), libc::SIGKILL), entry.pidfd)
                    } else {
                        match open_verified_target(&entry.workload.target) {
                            Ok(Some((fresh_pid, fresh_fd))) => {
                                (send(fresh_pid, fresh_fd.as_ref(), libc::SIGKILL), fresh_fd)
                            }
                            Ok(None) => (Ok(()), None),
                            Err(err) => (Err(err), None),
                        }
                    };
                    if kill_result.is_err()
                        || !wait_for_kill_exit(&entry.workload.target, kill_fd.as_ref(), KILL_EXIT_WAIT)
                    {
                        if entry.workload.target.alive().is_some() {
                            if first_error.is_none() {
                                first_error = Some(io::Error::other(match kill_result {
                                    Err(err) => format!("failed to escalate SIGKILL for workload pid {pid}: {err}"),
                                    Ok(()) => format!("workload pid {pid} remained alive after escalated SIGKILL"),
                                }));
                            }
                            failed_workloads.push(entry.workload);
                        }
                    }
                }
                Some(_) => next_waiting.push(entry),
            }
        }
        waiting = next_waiting;
        if waiting.is_empty() {
            break;
        }
        let elapsed = started.elapsed();
        let remaining = waiting
            .iter()
            .map(|entry| entry.workload.timeout.saturating_sub(elapsed))
            .min()
            .unwrap_or_default();
        if remaining.is_zero() {
            continue;
        }
        let mut pollfds: Vec<libc::pollfd> = waiting
            .iter()
            .filter_map(|entry| entry.poll_pidfd.then_some(entry.pidfd.as_ref()).flatten())
            .map(|fd| libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        if pollfds.len() == waiting.len() {
            let timeout_ms = remaining
                .as_millis()
                .clamp(1, i32::MAX as u128) as libc::c_int;
            // SAFETY: pollfds points to a live slice of initialized pollfd entries.
            let rc = unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, timeout_ms) };
            if rc > 0 {
                for (entry, pfd) in waiting.iter_mut().zip(pollfds.iter()) {
                    if pfd.revents != 0 {
                        // Stop polling this pidfd so a lingering zombie cannot spin, while
                        // keeping the verified handle for escalation if needed.
                        entry.poll_pidfd = false;
                    }
                }
            }
        } else {
            let timeout_ms = remaining.min(STOP_POLL).as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
            // SAFETY: null pollfd with 0 count sleeps for at most timeout_ms.
            unsafe { libc::poll(std::ptr::null_mut(), 0, timeout_ms) };
        }
    }
    let elapsed = started.elapsed();
    if elapsed > STOP_POLL {
        info!(elapsed_ms = elapsed.as_millis(), "workloads stopped");
    }
    if let Some(error) = first_error {
        return Err((failed_workloads, error));
    }
    Ok(())
}

enum PidfdOpen {
    Opened(OwnedFd),
    Gone,
    Unsupported,
    Failed(std::io::Error),
}

fn open_pidfd(pid: u32) -> PidfdOpen {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: pidfd_open takes a pid and flags word and returns a fresh fd or -1.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0 as libc::c_uint) };
        if fd >= 0 {
            // SAFETY: fd is a freshly opened descriptor owned exclusively here.
            return PidfdOpen::Opened(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) });
        }
        let err = std::io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ESRCH) => PidfdOpen::Gone,
            Some(libc::ENOSYS) => PidfdOpen::Unsupported,
            _ => PidfdOpen::Failed(err),
        };
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        PidfdOpen::Unsupported
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn identity(child: &std::process::Child) -> crate::CrunProcessIdentity {
        let stat = std::fs::read_to_string(format!("/proc/{}/stat", child.id())).unwrap();
        crate::CrunProcessIdentity {
            pid: child.id(),
            start_time: crate::proc_stat_start_time(&stat).unwrap(),
        }
    }

    fn workload(child: &std::process::Child, timeout: Duration) -> Workload {
        Workload {
            target: StopTarget::Process(identity(child)),
            signal: libc::SIGTERM,
            timeout,
            stop_on_exit: false,
        }
    }

    fn reap_in_background(mut child: std::process::Child) {
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }

    fn kill(pid: u32, signal: i32) {
        unsafe { libc::kill(pid as libc::pid_t, signal) };
    }

    #[test]
    fn a_workload_that_handles_its_stop_signal_gets_to_finish() {
        let marker = tempfile::NamedTempFile::new().unwrap();
        let path = marker.path().to_path_buf();
        let child = Command::new("sh")
            .arg("-c")
            .arg(format!(
                "trap 'sleep 0.3; echo saved > {}; exit 0' TERM; while :; do sleep 0.05; done",
                path.display()
            ))
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(200));
        let started = Instant::now();
        let target = workload(&child, Duration::from_secs(5));
        reap_in_background(child);
        stop(vec![target], kill);
        assert_eq!(std::fs::read_to_string(&path).unwrap().trim(), "saved");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_workload_that_ignores_its_stop_signal_is_killed_at_the_timeout() {
        let child = Command::new("sh")
            .arg("-c")
            .arg("trap '' TERM; while :; do sleep 0.05; done")
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(200));
        let target = workload(&child, Duration::from_millis(400));
        let probe = target.target.clone();
        reap_in_background(child);
        let started = Instant::now();
        stop(vec![target], kill);
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_millis(400), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(probe.alive(), None);
    }

    #[test]
    fn a_zero_timeout_kills_without_waiting() {
        let child = Command::new("sh")
            .arg("-c")
            .arg("trap '' TERM; while :; do sleep 0.05; done")
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let target = workload(&child, Duration::ZERO);
        let probe = target.target.clone();
        reap_in_background(child);
        let started = Instant::now();
        stop(vec![target], kill);
        assert!(started.elapsed() < Duration::from_millis(200));
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(probe.alive(), None);
    }

    #[test]
    fn a_workload_that_survives_sigkill_returns_error_and_is_retained() {
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        let target = workload(&child, Duration::ZERO);
        let result = stop_with_pidfd(vec![target], |_pid, _pidfd, _signal| Ok(()));
        let (remaining, err) = result.expect_err("surviving workload must fail stop");
        assert_eq!(remaining.len(), 1);
        assert!(err.to_string().contains("remained alive"), "{err}");
        let _ = child.kill();
        let _ = child.wait();
    }
}
