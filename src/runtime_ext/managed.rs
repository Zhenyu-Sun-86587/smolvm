//! Dispatch persisted Worker launch intents independently of HTTP clients.
use super::boot_environment;
use crate::agent::KrunFunctions;
use crate::{deep_state, process, systemd_scope, Error, Result};
use smolvm_resourced::LaunchEvent;
use smolvm_resourced::managed::Plan;
use smolvm_resourced::migration_preparation::Preparation;
use smolvm_resourced::native_client::{Client, ExecutionRef, ManagedLaunchWatch};
use smolvm_resourced::network_client::WorkerNetworkScope;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, Once, OnceLock, atomic::{AtomicBool, Ordering}};
use std::thread;
use std::time::{Duration, Instant};

fn failed(e: impl ToString) -> Error {
    Error::agent("managed block launch", e.to_string())
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Boot {
    plan: Plan,
    worker: PathBuf,
    bundle: String,
    permit: String,
    control: PathBuf,
    helper: [u8; 32],
    uid: u32,
    gid: u32,
    scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    environment: Option<smolvm_resourced::boot_environment::Delivery>,
}

const MAX_MANAGED_LAUNCHES: usize = 8;
const RETRY_UNAVAILABLE: Duration = Duration::from_secs(2);

#[derive(Default)]
struct LaunchSlots {
    active: HashMap<String, bool>,
    attempted: HashSet<(String, bool)>,
    generation: u64,
    waiting_for_slot: bool,
}

impl LaunchSlots {
    fn begin_scan(&mut self, generation: u64) {
        self.waiting_for_slot = false;
        if self.generation != generation {
            self.generation = generation;
            self.attempted.clear();
        }
    }

    fn try_start(&mut self, id: &str, preparing: bool) -> bool {
        let attempt = (id.to_owned(), preparing);
        if self.active.contains_key(id) || self.attempted.contains(&attempt) {
            return false;
        }
        if self.active.len() >= MAX_MANAGED_LAUNCHES {
            self.waiting_for_slot = true;
            return false;
        }
        self.attempted.insert(attempt);
        self.active.insert(id.to_owned(), preparing);
        true
    }

    fn complete(&mut self, id: &str) -> bool {
        let preparing = self.active.remove(id).expect("completed active launch");
        self.waiting_for_slot || !self.attempted.contains(&(id.to_owned(), preparing))
    }
}

struct ParkedLaunch {
    preparation: Preparation,
    child: Option<Child>,
    pid_start: i64,
}

impl Drop for ParkedLaunch {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            // Closing stdin lets an inert bootstrap exit even if SIGKILL is
            // unnecessary. Always reap this Serve process's own child.
            drop(child.stdin.take());
            let _ = child.kill();
            let preparation = self.preparation.clone();
            let start = self.pid_start;
            thread::spawn(move || {
                if child.wait().is_ok() {
                    if let Ok(Some(lock)) = preparation.try_lock() {
                        let _ = lock.clear_process(child.id() as i32, start);
                    }
                }
            });
        }
    }
}

type PreparedLaunches = Arc<Mutex<HashMap<String, ParkedLaunch>>>;

enum LaunchWork {
    Run(Plan),
    Prepare(Preparation),
}

impl LaunchWork {
    fn id(&self) -> &str {
        match self {
            Self::Run(plan) => &plan.launch.operation_id,
            Self::Prepare(prep) => &prep.operation_id,
        }
    }

    fn run(self, client: &Client<'_>, host: &LaunchHost, prepared: &PreparedLaunches) -> Result<()> {
        match self {
            Self::Run(plan) => drive(client, &plan, host, prepared),
            Self::Prepare(prep) => {
                if prepare_launch(client, host, prep, prepared)? {
                    notify_launch_delivery();
                }
                Ok(())
            }
        }
    }
}

static DISPATCH: Once = Once::new();
static LOCAL_WAKE: OnceLock<LaunchEvent> = OnceLock::new();
static LOCAL_CHANGE: AtomicBool = AtomicBool::new(false);
static RETRY_NEEDED: AtomicBool = AtomicBool::new(false);

pub(super) fn notify_launch_delivery() {
    LOCAL_CHANGE.store(true, Ordering::Release);
    if let Some(wake) = LOCAL_WAKE.get() {
        wake.notify();
    }
}

pub(super) fn dispatch(socket: PathBuf) {
    DISPATCH.call_once(move || {
        let wake = LOCAL_WAKE.get_or_init(|| LaunchEvent::new().expect("managed launch event"));
        thread::Builder::new()
            .name("managed-launches".into())
            .spawn(move || {
                let slots = Arc::new(Mutex::new(LaunchSlots::default()));
                let prepared = PreparedLaunches::default();
                let mut watch: Option<ManagedLaunchWatch> = None;
                let mut host = None;
                let mut generation = 1;
                let mut retry = None;
                loop {
                    boot_environment::reap();
                    let next = (|| -> Result<_> {
                        if host.is_none() {
                            host = Some(Arc::new(LaunchHost::open()?));
                        }
                        let host = host.as_ref().unwrap();
                        let client = super::launch::verified_client(&socket).map_err(failed)?;
                        if watch.is_none() {
                            watch = Some(client.watch_managed_launches().map_err(failed)?);
                        }
                        // Subscribe before the scan. A commit or a materialization
                        // during the scan remains readable on the eventfd.
                        let preparing = slots.lock().unwrap().active.values().any(|active| *active);
                        let parked = !prepared.lock().unwrap().is_empty();
                        let migrations = || client.migration_preparations(&host.serve).map_err(failed);
                        // If a bootstrap exists, read migrations first. A target
                        // promoted between the two reads is then visible in either.
                        let candidates = (preparing || parked).then(migrations).transpose()?;
                        let plans = client.managed_pending(&host.serve).map_err(failed)?;
                        let next_expiry = plans.iter().filter_map(|plan| {
                            let remaining = plan.boot_environment.as_ref()?.expires_ms
                                - smolvm_resourced::boot_environment::wall_ms();
                            (remaining > 0).then(|| Instant::now() + Duration::from_millis(remaining as u64))
                        }).min();
                        slots.lock().unwrap().begin_scan(generation);
                        let start = |work: LaunchWork| {
                            let id = work.id().to_owned();
                            let preparing = matches!(work, LaunchWork::Prepare(_));
                            let mut open = slots.lock().unwrap();
                            if preparing {
                                let parked = prepared.lock().unwrap();
                                if parked.len() + open.active.values().filter(|v| **v).count() >= MAX_MANAGED_LAUNCHES {
                                    open.waiting_for_slot = true;
                                    return;
                                }
                                if parked.contains_key(&id) {
                                    return;
                                }
                            }
                            if !open.try_start(&id, preparing) {
                                return;
                            }
                            drop(open);
                            let slots = Arc::clone(&slots);
                            let prepared = Arc::clone(&prepared);
                            let socket = socket.clone();
                            let bundle = client.bundle.to_string();
                            let host = Arc::clone(host);
                            thread::spawn(move || {
                                let client = Client { socket: &socket, bundle: &bundle };
                                let retry = if let Err(error) = work.run(&client, &host, &prepared) {
                                    tracing::warn!(operation_id=%id,%error,"Managed launch reconciliation");
                                    RETRY_NEEDED.store(true, Ordering::Release);
                                    true
                                } else {
                                    false
                                };
                                if slots.lock().unwrap().complete(&id) || retry {
                                    wake.notify();
                                }
                            });
                        };
                        // With no parked migration, start authorized plans before the secondary scan.
                        let live_plans: HashSet<_> = plans.iter().map(|p| p.launch.operation_id.clone()).collect();
                        plans.into_iter().map(LaunchWork::Run).for_each(&start);
                        let candidates = candidates.map_or_else(migrations, Ok)?;
                        let live: HashSet<_> = candidates.iter().map(|p| &p.operation_id).collect();
                        prepared.lock().unwrap().retain(|id, _| live_plans.contains(id) || live.contains(id));
                        candidates.into_iter().map(LaunchWork::Prepare).for_each(start);
                        Ok(next_expiry)
                    })();
                    if RETRY_NEEDED.swap(false, Ordering::AcqRel) {
                        retry.get_or_insert_with(|| Instant::now() + RETRY_UNAVAILABLE);
                    }
                    let deadline = match next {
                        Ok(expiry) => expiry.into_iter().chain(retry).min(),
                        Err(error) => {
                            tracing::debug!(%error, "Managed launch discovery unavailable");
                            watch = None;
                            Some(Instant::now() + RETRY_UNAVAILABLE)
                        }
                    };
                    let mut poll = [
                        poll_fd(wake.fd(), libc::POLLIN),
                        poll_fd(watch.as_ref().map_or(-1, |w| w.event.fd()), libc::POLLIN),
                        poll_fd(watch.as_ref().map_or(-1, ManagedLaunchWatch::connection), 0),
                    ];
                    let timed_out = match poll_until(&mut poll, deadline) {
                        Ok(ready) => !ready,
                        Err(error) => {
                            tracing::warn!(%error, "Managed launch watch failed");
                            watch = None;
                            thread::sleep(RETRY_UNAVAILABLE);
                            true
                        }
                    };
                    if poll[2].revents != 0 {
                        watch = None;
                    }
                    let worker_changed = watch.as_ref().is_some_and(|w| w.event.take().unwrap_or(false));
                    let _ = wake.take();
                    let local_changed = LOCAL_CHANGE.swap(false, Ordering::AcqRel);
                    if timed_out || worker_changed || poll[2].revents != 0 || local_changed {
                        generation += 1;
                    }
                    if retry.is_some_and(|due| Instant::now() >= due) {
                        retry = None;
                    }
                }
            })
            .expect("managed launch dispatcher");
    });
}

fn poll_fd(fd: i32, events: i16) -> libc::pollfd {
    libc::pollfd { fd, events, revents: 0 }
}

fn poll_until(poll: &mut [libc::pollfd], deadline: Option<Instant>) -> std::io::Result<bool> {
    loop {
        let timeout = deadline.map_or(-1, |due| {
            let now = Instant::now();
            if due <= now { 0 } else { due.duration_since(now).as_millis().clamp(1, i32::MAX as u128) as i32 }
        });
        let count = unsafe { libc::poll(poll.as_mut_ptr(), poll.len() as libc::nfds_t, timeout) };
        if count >= 0 {
            return Ok(count != 0);
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn directory(path: &Path, mode: u32, uid: u32, gid: u32) -> Result<()> {
    let created = match fs::DirBuilder::new().mode(mode).create(path) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(e) => return Err(e.into()),
    };
    let fd = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)?;
    if created && uid != 0 && unsafe { libc::fchown(fd.as_raw_fd(), uid, gid) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let meta = fd.metadata()?;
    if meta.uid() != uid || meta.gid() != gid || meta.mode() & 0o022 != 0 {
        return Err(failed(
            "unexpected managed directory ownership or permissions",
        ));
    }
    Ok(())
}

struct LaunchHost {
    serve: String,
    logs: PathBuf,
    namespace: PathBuf,
}

impl LaunchHost {
    fn open() -> Result<Self> {
        let serve = deep_state::require_instance()?;
        let logs = PathBuf::from(std::env::var_os("SMOLVM_DATA_DIR")
            .ok_or_else(|| failed("missing state directory"))?).join("managed");
        deep_state::require_private_path(&logs)?;
        directory(&logs, 0o700, 0, 0)?;
        let namespace = runtime_namespace(&serve)?;
        Ok(Self { serve, logs, namespace })
    }

    fn scope(&self, machine: &str) -> String {
        smolvm_runtime_protocol::managed_scope_name(&self.serve, machine)
    }
}

fn valid_incarnation(incarnation: &str) -> Result<()> {
    if !incarnation
        .strip_prefix("vmm-")
        .is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(failed("invalid registered incarnation identifier"));
    }
    Ok(())
}

pub(crate) const READY_BELL: &str = "r.sock";
pub(super) fn pending_path(work: &Path, execution: &ExecutionRef) -> PathBuf {
    use sha2::{Digest, Sha256};
    let key = format!("{}:{}", execution.instance_id, execution.execution_epoch);
    work.join(format!("p-{:x}", Sha256::digest(key)))
}

fn pending_writer(path: &Path) -> std::io::Result<File> {
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: name is a NUL-terminated absolute path under the private VMM leaf.
    if unsafe { libc::mkfifoat(libc::AT_FDCWD, name.as_ptr(), 0o600) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    OpenOptions::new().read(true).write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)
}

pub(super) fn start_guest_ready(work: &Path, execution: &ExecutionRef, restored: bool) -> std::io::Result<()> {
    use std::os::unix::net::UnixListener;
    let bell_path = work.join(READY_BELL);
    let bell = UnixListener::bind(&bell_path)?;
    let mut pending_path = pending_path(work, execution);
    if restored { pending_path.set_extension("warm"); }
    let pending = pending_writer(&pending_path)?;
    // Nothing is written. Closing the only writer broadcasts EOF to all
    // subscribers, including on VMM exit. Cancelling a reader frees it immediately.
    thread::Builder::new().name("guest-ready".into()).spawn(move || {
        loop {
            match bell.accept() {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                _ => break,
            }
        }
        drop(pending);
        let _ = fs::remove_file(pending_path);
        let _ = fs::remove_file(bell_path);
    })?;
    Ok(())
}

pub(super) fn guest_pending(expected: &ExecutionRef) -> Result<Option<PathBuf>> {
    let Some(incarnation) = expected.incarnation_id.as_deref() else { return Ok(None) };
    valid_incarnation(incarnation)?;
    let namespace = runtime_namespace(&deep_state::require_instance()?)?;
    Ok(Some(pending_path(&namespace.join(incarnation), expected)))
}

fn pin_gate(path: &Path) -> std::io::Result<Option<File>> {
    match OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_NOFOLLOW).open(path) {
        Ok(file) => Ok(Some(file)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

pub(super) struct WarmBell(File);

impl WarmBell {
    pub(super) fn open(pending: &Path) -> std::io::Result<Option<Self>> {
        use std::os::unix::fs::FileTypeExt;
        let Some(mode) = pin_gate(&pending.with_extension("warm"))? else { return Ok(None) };
        if !mode.metadata()?.file_type().is_fifo() {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid restored Guest FIFO"));
        }
        // The scoped FIFO marks a restored incarnation. Keep its bell pinned
        // across the real Ping so a later rebind cannot redirect confirmation.
        let Some(file) = pin_gate(&pending.with_file_name(READY_BELL))? else { return Ok(None) };
        if !file.metadata()?.file_type().is_socket() {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid restored Guest bell"));
        }
        Ok(Some(Self(file)))
    }

    pub(super) async fn confirm(&self) -> std::io::Result<()> {
        match tokio::net::UnixStream::connect(format!("/proc/self/fd/{}", self.0.as_raw_fd())).await {
            Ok(_) => Ok(()),
            Err(e) if matches!(e.kind(), std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

pub(super) async fn wait_pending(path: &Path) -> std::io::Result<()> {
    use std::io::ErrorKind;
    use std::os::unix::fs::FileTypeExt;
    let Some(pending) = pin_gate(path)? else { return Ok(()) };
    if !pending.metadata()?.file_type().is_fifo() {
        return Err(std::io::Error::new(ErrorKind::InvalidData, "invalid Guest readiness FIFO"));
    }
    let mut fifo = OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK)
        .open(format!("/proc/self/fd/{}", pending.as_raw_fd()))?;
    // A FIFO reopened after its writer was killed already reads EOF. In this
    // case Linux need not send a new POLLHUP to a later subscriber.
    match fifo.read(&mut [0]) {
        Err(e) if e.kind() == ErrorKind::WouldBlock => {
            tokio::net::unix::pipe::Receiver::from_file(fifo)?.readable().await
        }
        result => result.map(|_| ()),
    }
}

fn runtime_namespace(serve: &str) -> Result<PathBuf> {
    // Long deployment state paths can exceed sockaddr_un. Each namespace gets
    // its own root-owned directory under /run; VMMs can only write their leaf.
    let top = Path::new("/run/smolvm-custom");
    directory(top, 0o755, 0, 0)?;
    let run = top.join("managed");
    directory(&run, 0o711, 0, 0)?;
    let ns = run.join(serve);
    directory(&ns, 0o711, 0, 0)?;
    Ok(ns)
}

fn prepare_workdir(work: &Path, uid_key: &Path) -> Result<(u32, u32)> {
    directory(uid_key, 0o700, 0, 0)?;
    let (uid, gid) =
        process::vm_drop_ids(Path::new(deep_state::UID_REGISTRY), uid_key, None, None)
            .ok_or_else(|| failed("a dedicated VMM UID is required"))??;
    if uid == 0 || gid == 0 {
        return Err(failed("invalid VMM UID"));
    }
    directory(work, 0o700, uid, gid)?;
    Ok((uid, gid))
}

fn launch_lock(logs: &Path, scope: &str) -> Result<Option<File>> {
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(logs.join(format!("{scope}.lock")))?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::WouldBlock {
            return Ok(None);
        }
        return Err(error.into());
    }
    Ok(Some(lock))
}

fn prepare_launch(
    client: &Client<'_>, host: &LaunchHost, preparation: Preparation, prepared: &PreparedLaunches,
) -> Result<bool> {
    let scope = host.scope(&preparation.machine_name);
    let Some(_launch_lock) = launch_lock(&host.logs, &scope)? else { return Ok(false) };
    let Some(lock) = preparation.try_lock()? else { return Ok(false) };
    // A scan can race an abort or the real target launch. Recheck the live
    // durable intent while both sides share the preparation lock.
    if !client.migration_preparations(&host.serve).map_err(failed)?.contains(&preparation) {
        return Ok(false);
    }
    valid_incarnation(&preparation.incarnation_id)?;
    let log = host.logs.join(format!("{}.log", preparation.incarnation_id));
    let mut child = spawn_scoped(&preparation.operation_id, &preparation.machine_name, &scope,
        preparation.cpus, preparation.memory_mib, &log)?;
    let pid_start = match lock.record(child.id() as i32) {
        Ok(start) => start,
        Err(error) => {
            discard_child(&mut child, &preparation.machine_name, &scope);
            return Err(error.into());
        }
    };
    let parked = ParkedLaunch { preparation, child: Some(child), pid_start };
    tracing::info!(operation_id=%parked.preparation.operation_id, "Fenced migration bootstrap parked");
    // Publish while holding the same launch lock the consumer uses.
    prepared.lock().unwrap().insert(parked.preparation.operation_id.clone(), parked);
    Ok(true)
}

fn spawn_scoped(operation: &str, machine: &str, scope: &str, cpus: u8, memory_mib: u32, log: &Path) -> Result<Child> {
    let file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(log)?;
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.arg("_boot-managed")
        .stdin(Stdio::piped())
        .stdout(file.try_clone()?)
        .stderr(file)
        .env("SMOLVM_FORKABLE", "1");
    for (key, _) in std::env::vars_os() {
        if key.to_str().is_some_and(|k| {
            k.starts_with("SMOLVM_RESTORE")
                || k.starts_with("SMOLVM_SNAPSHOT")
                || k == "SMOLVM_DEEP_ENROLL_FD"
        }) {
            cmd.env_remove(key);
        }
    }
    let spawning = Instant::now();
    let mut child = cmd.spawn()?;
    let mib = u64::from(memory_mib);
    let caps = systemd_scope::ScopeCaps {
        memory_max_bytes: Some((mib + 256) << 20),
        memory_high_bytes: Some((mib + 192) << 20),
        cpu_quota_usec_per_sec: Some(u64::from(cpus) * 1_000_000),
        tasks_max: Some(256),
    };
    if let Err(error) = systemd_scope::adopt_managed_scope(machine, scope, &mut child, &caps) {
        discard_child(&mut child, machine, scope);
        return Err(error);
    }
    tracing::info!(operation_id=%operation, machine=%machine,
        spawn_to_scope_ready_us=spawning.elapsed().as_micros() as u64, "Managed launch scope ready");
    Ok(child)
}

fn discard_child(child: &mut Child, machine: &str, scope: &str) {
    drop(child.stdin.take());
    let _ = child.kill();
    if child.wait().is_ok() {
        repair_empty_scope(machine, scope);
    }
}

fn drive(client: &Client<'_>, plan: &Plan, host: &LaunchHost, prepared: &PreparedLaunches) -> Result<()> {
    let launch = &plan.launch;
    let machine = &plan.machine.name;
    let scope = host.scope(machine);
    let Some(_scope_lock) = launch_lock(&host.logs, &scope)? else { return Ok(()) };
    let binding = client.binding(&launch.execution.instance_id).map_err(failed)?;
    if binding.active_operation_id.as_deref() != Some(&launch.operation_id) {
        return Ok(());
    }
    let prior = binding.expected();
    let incarnation = launch.execution.incarnation_id.as_deref().ok_or_else(|| failed("missing incarnation"))?;
    valid_incarnation(incarnation)?;
    let work = host.namespace.join(incarnation);
    let control = work.join("c.sock");
    if binding.incarnation_id.is_some() {
        if prior != launch.execution {
            return Err(failed("active incarnation differs from pending launch"));
        }
        let watch = client.watch_managed_launches().map_err(failed)?;
        return confirm(client, plan, &scope, &control, &watch, None);
    }
    if prior.execution_epoch == launch.execution.execution_epoch {
        return abort_launch(client, plan, &scope, &prior);
    }
    match client.managed_launch_claimed(launch) {
        Ok(true) => return Ok(()),
        Ok(false) => (),
        Err(error) if error.code == "E_CAPTURE_LOST" => return abort_launch(client, plan, &scope, &prior),
        Err(error) => return Err(failed(error)),
    }
    if let Some(attempt) = &plan.boot_environment {
        if attempt.expired() {
            return abort_launch(client, plan, &scope, &prior);
        }
        if !boot_environment::received(plan) {
            return Ok(());
        }
    }

    let preparation = prepared.lock().unwrap().get(&launch.operation_id)
        .map(|parked| parked.preparation.clone());
    let prep_lock = match &preparation {
        Some(preparation) => match preparation.try_lock()? {
            Some(lock) => Some(lock),
            None => return Ok(()), // Abort holds this lock while fencing the parked process.
        },
        None => None,
    };
    let mut parked = prepared.lock().unwrap().remove(&launch.operation_id);
    let mut proc = None;
    if let Some(parked) = &mut parked {
        let mut child = parked.child.take().unwrap();
        let candidate = Preparation {
            operation_id: launch.operation_id.clone(),
            request_digest: launch.request_digest.clone(),
            instance_id: launch.execution.instance_id.clone(),
            incarnation_id: incarnation.into(),
            execution_epoch: launch.execution.execution_epoch,
            machine_name: machine.clone(),
            cpus: plan.machine.cpus,
            memory_mib: plan.machine.memory_mib,
        };
        if parked.preparation == candidate && systemd_scope::verify_managed_adoption(&scope, &mut child).is_ok() {
            tracing::info!(operation_id=%launch.operation_id, "Using fenced migration bootstrap");
            proc = Some(child);
        } else {
            discard_child(&mut child, machine, &scope);
            prep_lock.as_ref().unwrap().clear()?;
        }
    }

    let prepare = || -> Result<_> {
        // Subscribe before the first materialization check and keep the same
        // subscription through control publication.
        let watch = client.watch_managed_launches().map_err(failed)?;
        let pending = plan.restore.as_ref().is_some_and(|restore| restore.durable.is_some())
            && !client.prepare_state_restore(launch, &prior).map_err(failed)?;
        let ids = prepare_workdir(&work, &host.logs.join(incarnation))?;
        Ok((watch, pending, ids))
    };
    let (mut proc, assets) = if let Some(proc) = proc {
        (proc, prepare())
    } else {
        let log = host.logs.join(format!("{incarnation}.log"));
        // The persisted plan supplied the exact cgroup and quota. Its child
        // has only stdio until both scope placement and the Worker are ready.
        thread::scope(|threads| -> Result<_> {
            let spawn = threads.spawn(|| spawn_scoped(&launch.operation_id, machine, &scope,
                plan.machine.cpus, plan.machine.memory_mib, &log));
            let assets = prepare();
            Ok((spawn.join().expect("managed bootstrap thread")?, assets))
        })?
    };
    let startup = (|| -> Result<_> {
        let (watch, mut pending, (uid, gid)) = assets?;
        let deadline = Instant::now() + Duration::from_secs(120);
        while pending {
            wait_launch_event(&watch, -1, deadline)?;
            pending = !client.prepare_state_restore(launch, &prior).map_err(failed)?;
        }
        let permit = match client.issue_permit(launch, proc.id() as i32, uid) {
            Ok(permit) => permit,
            Err(error) => {
                if plan.restore.is_none() && plan.network_attachment_id().is_some() && matches!(error.code.as_str(),
                    "E_RESOURCE_LIMIT" | "E_INVALID_REQUEST" | "E_NETWORK_ATTACHMENT_CONFLICT" | "E_HOST_IO") {
                    client.abort_managed_launch(launch, &prior).map_err(failed)?;
                }
                return Err(failed(error));
            }
        };
        if let Some(lock) = &prep_lock {
            lock.clear()?; // The Worker now owns the exact launch claim.
        }
        let boot = Boot {
            plan: plan.clone(), worker: client.socket.into(), bundle: client.bundle.into(),
            permit, control: control.clone(), helper: super::launch::measured_helper()?,
            uid, gid, scope: scope.clone(),
            environment: if plan.boot_environment.is_some() {
                Some(boot_environment::take(plan).ok_or_else(|| failed("boot environment attempt is unavailable"))?)
            } else {
                None
            },
        };
        let mut body = serde_json::to_vec(&boot).map_err(failed)?;
        let result = proc.stdin.take().ok_or_else(|| failed("lost launch channel"))
            .and_then(|mut channel| channel.write_all(&body).map_err(Into::into));
        body.fill(0);
        result?;
        Ok(watch)
    })();
    let watch = match startup {
        Ok(watch) => watch,
        Err(error) => {
            discard_child(&mut proc, machine, &scope);
            if let Some(lock) = &prep_lock {
                let _ = lock.clear();
            }
            return Err(error);
        }
    };
    drop(prep_lock);
    let result = confirm(client, plan, &scope, &control, &watch, Some(&mut proc));
    thread::spawn(move || { let _ = proc.wait(); });
    result
}

fn confirm(
    client: &Client<'_>, plan: &Plan, scope: &str, control: &Path,
    watch: &ManagedLaunchWatch, mut child: Option<&mut Child>,
) -> Result<()> {
    let launch = &plan.launch;
    let deadline = Instant::now() + Duration::from_secs(120);
    let pidfd = child.as_ref().map(|c| {
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, c.id(), 0u32) };
        if fd < 0 { return Err(std::io::Error::last_os_error()) }
        Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
    }).transpose()?;
    let pidfd = pidfd.as_ref().map_or(-1, AsRawFd::as_raw_fd);
    // A surviving VMM may have listened before it could publish to its Worker.
    if child.is_none() && control.exists() {
        match client.publish_launch_control(launch, control) {
            Ok(()) => (),
            Err(error) if matches!(error.code.as_str(), "E_OPERATION_FINALIZED" | "E_STALE_EXECUTION" | "E_NATIVE_UNAVAILABLE" | "E_HOST_IO") => (),
            Err(error) => return Err(failed(error)),
        }
    }
    if child.is_some() {
        wait_launch_event(watch, pidfd, deadline)?;
    }
    loop {
        let binding = client.binding(&launch.execution.instance_id).map_err(failed)?;
        if binding.active_operation_id.as_deref() != Some(&launch.operation_id) { return Ok(()); }
        let exited = child.as_mut().map(|p| p.try_wait()).transpose()?.flatten().is_some();
        if exited || child.is_none() {
            if binding.incarnation_id.is_none() { return abort_launch(client, plan, scope, &binding.expected()); }
            if binding.expected() == launch.execution && client.fence_exit(&launch.execution).is_ok() {
                let current = client.binding(&launch.execution.instance_id).map_err(failed)?;
                return abort_launch(client, plan, scope, &current.expected());
            }
            if exited { return Err(failed("execution exit not yet fenced")); }
        }
        wait_launch_event(watch, pidfd, deadline)?;
    }
}

fn wait_launch_event(watch: &ManagedLaunchWatch, pidfd: i32, deadline: Instant) -> Result<()> {
    let mut poll = [poll_fd(watch.event.fd(), libc::POLLIN), poll_fd(watch.connection(), 0), poll_fd(pidfd, libc::POLLIN)];
    if Instant::now() >= deadline || !poll_until(&mut poll, Some(deadline))? {
        return Err(failed("timed out waiting for managed launch"));
    }
    if poll[1].revents != 0 { return Err(failed("Worker disconnected during managed launch")); }
    watch.event.take()?;
    Ok(())
}

fn abort_launch(client: &Client<'_>, plan: &Plan, scope: &str, expected: &ExecutionRef) -> Result<()> {
    client.abort_managed_launch(&plan.launch, expected).map_err(failed)?;
    repair_empty_scope(&plan.machine.name, scope);
    Ok(())
}

fn repair_empty_scope(machine: &str, scope: &str) {
    if let Err(error) = systemd_scope::stop_empty_managed_scope(machine, scope) {
        tracing::warn!(%machine, %error, "Empty managed scope cleanup");
    }
}

/// Internal VMM entry point. The parent sends the permit after systemd adopts this PID.
pub fn boot() -> Result<()> {
    // A prepared bootstrap may wait here while the source is still running.
    // Its private stdin pipe and log streams are the only inherited handles it
    // needs until the validated launch supplies scoped resources.
    process::close_inherited_fds_from(3);
    let mut msg = Vec::new();
    const MAX_BOOT: usize = smolvm_resourced::boot_environment::MAX_WIRE_BYTES + 131072;
    std::io::stdin().take(MAX_BOOT as u64 + 1).read_to_end(&mut msg)?;
    if msg.len() > MAX_BOOT {
        return Err(failed("oversize boot manifest"));
    }
    let parsed = serde_json::from_slice(&msg).map_err(|_| failed("invalid boot manifest"));
    msg.fill(0);
    let mut boot: Boot = parsed?;
    let delivery = match (boot.plan.boot_environment.as_ref(), boot.environment.take()) {
        (Some(attempt), Some(delivery)) if attempt.revision == delivery.revision && !attempt.expired() => Some(delivery),
        (None, None) => None,
        _ => return Err(failed("boot environment does not match the launch attempt")),
    };
    if boot.uid == 0 || boot.gid == 0 {
        return Err(failed("per-VM identity required"));
    }
    systemd_scope::verify_boot_scope(&boot.scope)?;
    if let Err(error) = process::set_own_oom_score_adj(500) {
        tracing::warn!(%error, "could not set the managed VMM OOM score");
    }
    // Guest RAM overlays need this VMM's own page map to capture private pages
    // on a recursive fork. Open it before dropping the execution identity.
    let pagemap = File::open("/proc/self/pagemap")?;
    std::env::set_var("KRUN_PAGEMAP_FD", pagemap.as_raw_fd().to_string());
    let null = File::open("/dev/null")?;
    if unsafe { libc::dup2(null.as_raw_fd(), 0) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    drop(null);
    let lib_dir = std::env::current_exe()?
        .parent()
        .ok_or_else(|| failed("missing installed bundle"))?
        .join("lib");
    let work = boot
        .control
        .parent()
        .ok_or_else(|| failed("missing control directory"))?;
    std::env::set_current_dir(work)?;
    let client = Client {
        socket: &boot.worker,
        bundle: &boot.bundle,
    };
    let launch = &boot.plan.launch;
    let incarnation_id = launch.execution.incarnation_id.as_ref().ok_or_else(|| failed("missing incarnation"))?;
    let network_scope = boot.plan.network_attachment_id().map(|attachment_id| WorkerNetworkScope {
        socket: boot.worker.clone(), bundle_digest: boot.bundle.clone(),
        operation_id: launch.operation_id.clone(), request_digest: launch.request_digest.clone(),
        instance_id: launch.execution.instance_id.clone(),
        incarnation_id: incarnation_id.clone(),
        execution_epoch: launch.execution.execution_epoch, attachment_id,
    });
    let kernel = boot.plan.machine.kernel_cow();
    let mut imported = None;
    if let Some(restore) = boot.plan.restore.as_ref().filter(|_| kernel) {
        if restore.durable.is_some() {
            return Err(failed("a durable checkpoint must use its portable RAM reader"));
        }
        let k = unsafe { KrunFunctions::load_managed(&lib_dir) }.map_err(failed)?;
        let ctx = create_context(&k)?;
        let memory = client.kernel_fork_memory(&boot.plan.launch, restore, &boot.permit).map_err(failed)?;
        let start = Instant::now();
        if let Err(error) = k.import_managed_kernel_cow(ctx, memory, boot.uid, boot.gid) {
            unsafe { (k.free_ctx)(ctx) };
            return Err(failed(error));
        }
        tracing::info!(operation_id=%boot.plan.launch.operation_id, duration_us=start.elapsed().as_micros(),
            "Kernel CoW target RAM imported");
        imported = Some((k, ctx));
    } else {
        process::drop_privileges(boot.uid, boot.gid).map_err(failed)?;
    }
    if std::env::var("SMOLVM_LANDLOCK").as_deref() == Ok("enforce") {
        let mut read_exec: Vec<PathBuf> = ["/usr", "/lib", "/lib64", "/etc", "/proc", "/sys"]
            .iter()
            .map(PathBuf::from)
            .collect();
        read_exec.push(lib_dir.clone());
        let mut writable: Vec<PathBuf> = ["/dev/kvm", "/dev/null", "/dev/zero", "/dev/urandom"]
            .iter()
            .map(PathBuf::from)
            .collect();
        writable.push(work.to_owned());
        process::restrict_filesystem(&read_exec, &writable).map_err(failed)?;
    }
    let (k, ctx) = match imported {
        Some(context) => context,
        None => {
            let k = unsafe { KrunFunctions::load_managed(&lib_dir) }.map_err(failed)?;
            let ctx = create_context(&k)?;
            (k, ctx)
        }
    };
    let configured = (|| -> Result<()> {
        if kernel && boot.plan.restore.is_none() {
            k.enable_managed_kernel_cow(ctx).map_err(failed)?;
        }
        let disks = client
            .managed_disks(&boot.plan, &boot.permit, k.supports_managed_storage_floor())
            .map_err(failed)?;
        let network = network_scope
            .as_ref()
            .map(|scope| k.attach_prepared_worker_network(ctx, scope))
            .transpose()
            .map_err(failed)?;
        k.managed_boot(
            ctx,
            &boot.plan,
            &disks,
            &boot.helper,
            &boot.control,
            &boot.worker,
            &boot.bundle,
            network.as_ref().map(|lease| &lease.attachment),
        )
        .map_err(failed)?;
        if let Some(restore) = &boot.plan.restore {
            if restore.durable.is_some() || kernel {
                if let Some(durable) = &restore.durable {
                    k.managed_statepoint(ctx, &boot.plan, restore, durable).map_err(failed)?;
                }
                let authority = client.restore_authority(&boot.plan.launch, restore).map_err(failed)?;
                k.managed_target_authority(ctx, &boot.plan, restore, &authority).map_err(failed)?;
            } else {
                let memory = client.fork_memory(&boot.plan, restore).map_err(failed)?;
                k.managed_restore(ctx, &boot.plan, restore, &memory, work).map_err(failed)?;
            }
        }
        let (mut ready, signal) = std::os::unix::net::UnixStream::pair()?;
        let register = k.set_control_ready_fd.ok_or_else(|| failed("missing managed control readiness capability"))?;
        if unsafe { register(ctx, signal.as_raw_fd()) } != 0 { return Err(failed("cannot arm native control readiness")); }
        let (worker, bundle, launch, path) = (boot.worker.clone(), boot.bundle.clone(), boot.plan.launch.clone(), boot.control.clone());
        process::install_configured_seccomp_filter(false).map_err(failed)?;
        thread::Builder::new().name("managed-control".into()).spawn(move || {
            let mut byte = [0];
            if ready.read_exact(&mut byte).is_ok() && byte == [1] {
                if let Err(error) = (Client { socket: &worker, bundle: &bundle }).publish_launch_control(&launch, &path) {
                    tracing::warn!(operation_id=%launch.operation_id,%error,"Native control publication");
                }
            }
        })?;
        if boot.plan.machine.boot_profile == "system-debian-v1" {
            // Bind before start_enter can publish the native control socket or run Guest init.
            start_guest_ready(work, &boot.plan.launch.execution, boot.plan.restore.is_some())?;
        }
        // A cold Guest starts with carrier. The restore path opens its TAP
        // only after the Worker records the Guest identity release.
        if boot.plan.restore.is_none() {
            if let Some((scope, lease)) = network_scope.as_ref().zip(network.as_ref()) {
                scope.publish_initial(lease).map_err(failed)?;
            }
        }
        Ok(())
    })();
    if let Err(e) = configured {
        unsafe { (k.free_ctx)(ctx) };
        return Err(e);
    }
    if let Some((attempt, delivery)) = boot.plan.boot_environment.as_ref().zip(delivery) {
        if let Err(error) = boot_environment::start(&client, &boot.plan.launch, attempt, delivery, &boot.control) {
            unsafe { (k.free_ctx)(ctx) };
            return Err(error.into());
        }
    }
    let rc = unsafe { (k.start_enter)(ctx) };
    if rc != 0 {
        return Err(failed(format!(
            "KVM returned {rc}: {}",
            k.last_error_message().unwrap_or_default()
        )));
    }
    Ok(())
}

fn create_context(k: &KrunFunctions) -> Result<u32> {
    let ctx = unsafe { (k.create_ctx)() };
    u32::try_from(ctx).map_err(|_| failed(format!("create VMM returned {ctx}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cold_guest_doorbell_wakes_current_and_late_subscribers() {
        use std::os::unix::net::UnixStream;
        use std::task::Poll;
        let work = tempfile::tempdir().unwrap();
        let mut execution = ExecutionRef { instance_id: "machine".into(), incarnation_id: Some("cold".into()), execution_epoch: 2 };
        let pending = pending_path(work.path(), &execution);
        start_guest_ready(work.path(), &execution, false).unwrap();
        execution.execution_epoch -= 1;
        wait_pending(&pending_path(work.path(), &execution)).await.unwrap();
        let mut first = Box::pin(wait_pending(&pending));
        let mut second = Box::pin(wait_pending(&pending));
        std::future::poll_fn(|cx| {
            use std::future::Future;
            assert!(first.as_mut().poll(cx).is_pending());
            assert!(second.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        }).await;
        drop(first);
        UnixStream::connect(work.path().join(READY_BELL)).unwrap();
        second.await.unwrap();
        wait_pending(&pending).await.unwrap();
    }

    #[tokio::test]
    async fn guest_ready_gate_handles_exit_hot_target_and_tamper() {
        use std::os::unix::fs::symlink;
        let work = tempfile::tempdir().unwrap();
        let pending = work.path().join("p.sock");
        wait_pending(&pending).await.unwrap();
        drop(pending_writer(&pending).unwrap()); // A killed VMM leaves the FIFO inode.
        wait_pending(&pending).await.unwrap();
        fs::remove_file(&pending).unwrap();
        symlink(work.path().join(READY_BELL), &pending).unwrap();
        assert_eq!(wait_pending(&pending).await.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn completion_releases_a_slot_without_restarting_the_same_pending_launch() {
        let mut slots = LaunchSlots::default();
        slots.begin_scan(1);
        assert!(slots.try_start("only-launch", false));
        assert!(!slots.complete("only-launch"));
        assert!(slots.try_start("finishes", false));
        for index in 1..MAX_MANAGED_LAUNCHES {
            assert!(slots.try_start(&format!("running-{index}"), false));
        }

        assert!(!slots.try_start("queued", true));
        assert!(slots.complete("finishes"));
        slots.begin_scan(1);
        assert!(!slots.try_start("finishes", false));
        assert!(slots.try_start("queued", true));
        assert!(!slots.try_start("queued", false));
        assert_eq!(slots.active.len(), MAX_MANAGED_LAUNCHES);

        assert!(!slots.complete("queued"));
        assert!(slots.try_start("queued", false));
        assert!(!slots.complete("queued"));
        slots.begin_scan(2);
        assert!(slots.try_start("finishes", false));
        slots.begin_scan(3);
        assert!(slots.complete("finishes"));
        assert!(slots.try_start("finishes", false));
    }
}
