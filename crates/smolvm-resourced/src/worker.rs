use crate::activation_runtime::ActivationRuntime;
use crate::catalog::{Catalog, Execution, NewExecution, VolumeHead};
use crate::escrow::Escrow;
use crate::grants::{fence_unproven, prove_live_ofd, GrantRequest};
use crate::ipc::{self, valid_digest, valid_id, Expected, Fault, Request, Result, PROTOCOL};
use crate::statepoint_capture::Purpose;
use crate::statepoint_catalog::Record as StatePoint;
use crate::statepoints::{Lookup as StatePointLookup, StatePoints, Stop as StatePointStop};
use clap::{Parser, Subcommand};
use rusqlite::OptionalExtension;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use socket2::{SockAddr, Socket};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[path = "live_recovery.rs"]
mod live_recovery;

#[path = "managed_cpu_limits.rs"]
mod managed_cpu_limits;
pub(crate) use managed_cpu_limits::{abort_cpu_limits_for_exit, reconcile_cpu_limit_after_resize};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Serve {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        socket: PathBuf,
        #[arg(long)]
        socket_gid: Option<u32>,
        #[arg(long)]
        admin_uid: Option<u32>,
        /// Read the operator's optional PrivateNetworkPeering/1 JSON policy.
        #[arg(long)]
        private_network_peering_config: Option<PathBuf>,
        /// Enable the explicitly configured Worker overlay in its isolated namespace.
        #[arg(long)]
        private_network_overlay_config: Option<PathBuf>,
    },
    Call {
        #[arg(long)]
        socket: PathBuf,
    },
    RecoverBackupClosure {
        #[arg(long)]
        archive: PathBuf,
        #[arg(long)]
        manifest_digest: String,
        #[arg(long)]
        bundle_digest: String,
        #[arg(long)]
        state_reader_id: String,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, requires = "executable_sha256")]
        bundle_manifest: Option<PathBuf>,
        #[arg(long, requires = "bundle_manifest")]
        executable_sha256: Option<String>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    executable_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Begin {
    kind: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Finish {
    abort: bool,
    expected_revision: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    pid: i32,
    uid: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Token {
    launch_permit: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Session {
    broker_session_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Resource {
    resource_id: String,
    durability: String,
    descriptor: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourceId {
    resource_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Edge {
    owner_resource_id: String,
    child_resource_id: String,
    role: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Owner {
    owner_kind: String,
    owner_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RootRef {
    owner_kind: String,
    owner_id: String,
    resource_id: String,
    expected_revision: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Gc {
    resource_id: String,
    expected_revision: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Heads {
    heads: Vec<VolumeHead>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    expected_revision: i64,
}

struct Permit {
    operation: String,
    expected: Expected,
    uid: u32,
    pid: i32,
    start: i64,
    pidfd: OwnedFd,
    expires: Instant,
    kernel_import: Option<crate::managed_kernel_cow::Import>,
}

pub(crate) struct Worker {
    pub(crate) catalog: Catalog,
    last_gc_row: i64,
    pub(crate) objects: File,
    pub(crate) boot: String,
    admin_uid: u32,
    native_signal: std::sync::mpsc::SyncSender<()>,
    permits: HashMap<String, Permit>,
    pub(crate) executions: HashMap<String, OwnedFd>,
    launch_observations: HashMap<String, Value>,
    lifecycle_requested: bool,
    reserved: HashMap<String, Vec<File>>,
    escrow: Escrow,
    pub(crate) network: crate::network_runtime::NetworkRuntime,
    pub(crate) activation: ActivationRuntime,
    pub(crate) statepoints: StatePoints,
    forks: crate::managed_fork::Actor,
    lifecycle:crate::lifecycle_controller::Controller,
    resize: crate::resource_resize::Controller,
    bucket: crate::bucket_online::Actor,
    backup_closures: crate::backup_closure::Actor,
    pub(crate) closure_imports: crate::disk_closure_import::Actor,
    pub(crate) precopy_target: crate::machine_migration::precopy::TargetPrecopyStore,
}

struct Reply {
    result: Value,
    table: Vec<ipc::FdEntry>,
    descriptors: Vec<OwnedFd>,
    delivered: Option<(String, usize)>,
}

impl From<Value> for Reply {
    fn from(result: Value) -> Self {
        Self {
            result,
            table: Vec::new(),
            descriptors: Vec::new(),
            delivered: None,
        }
    }
}

fn idempotency_fault() -> Fault {
    Fault::new(
        "E_IDEMPOTENCY_CONFLICT",
        "writer reservation already has a different head set",
    )
}

fn stale_execution() -> Fault {
    Fault::new(
        "E_STALE_EXECUTION",
        "execution ID, epoch or process identity changed",
    )
}

fn unsafe_fence() -> Fault {
    Fault::new(
        "E_FENCE_UNPROVEN",
        "execution exit has not been established",
    )
}

fn broker_error(error: io::Error) -> Fault {
    eprintln!("resourced host error: {error}");
    Fault::new("E_HOST_IO", "worker host operation failed")
}

fn token() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|_| Fault::new("E_HOST_IO", "could not generate random worker credentials"))?;
    Ok(hex::encode(bytes))
}

pub(crate) fn pid_start(pid: i32) -> io::Result<i64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    stat.rsplit_once(") ")
        .and_then(|(_, fields)| fields.split_whitespace().nth(19))
        .and_then(|token| token.parse::<i64>().ok())
        .filter(|start| *start > 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid process start time"))
}

pub(crate) fn pid_exited(pidfd: &OwnedFd) -> io::Result<bool> {
    let mut entry = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let result = unsafe { libc::poll(&mut entry, 1, 0) };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else if entry.revents & (libc::POLLNVAL | libc::POLLERR) != 0 {
        Err(io::Error::other("invalid pidfd"))
    } else {
        Ok(entry.revents & (libc::POLLIN | libc::POLLHUP) != 0)
    }
}

pub(crate) fn observe_pid(pid: i32) -> Result<(i64, OwnedFd)> {
    if pid <= 0 {
        return Err(Fault::invalid("pid must be positive"));
    }
    let before = pid_start(pid).map_err(|_| stale_execution())?;
    let pidfd = process_fd(pid).map_err(broker_error)?;
    if pid_start(pid).ok() != Some(before) || pid_exited(&pidfd).map_err(broker_error)? {
        return Err(stale_execution());
    }
    Ok((before, pidfd))
}

pub(crate) fn process_fd(pid: i32) -> io::Result<OwnedFd> {
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
    }
}

pub(crate) fn recorded_process_exited(pid: i32, start: i64) -> io::Result<bool> {
    // The original process may have exited before the replacement broker
    // obtained its pidfd. A reused PID or a zombie cannot retain ownership.
    let pidfd = match process_fd(pid) {
        Ok(fd) => fd,
        Err(error) if error.raw_os_error() == Some(libc::ESRCH) => return Ok(true),
        Err(error) => return Err(error),
    };
    match pid_start(pid) {
        Ok(observed) if observed == start => pid_exited(&pidfd),
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error),
    }
}

struct MeasuredExecutable {
    file: File,
    digest: String,
    ctime: (i64,i64),
    size: u64,
}

thread_local! {
    static MEASURED_EXECUTABLE: std::cell::RefCell<Option<MeasuredExecutable>> = const { std::cell::RefCell::new(None) };
}

pub(crate) fn verify_executable(
    pid: i32,
    start: i64,
    pidfd: &OwnedFd,
    wanted: &str,
) -> Result<(u64, u64)> {
    let path = format!("/proc/{pid}/exe");
    let mut file = File::open(&path).map_err(broker_error)?;
    let original = file.metadata().map_err(broker_error)?;
    let ctime = (original.ctime(), original.ctime_nsec());
    let cacheable = original.is_file() && original.uid() == 0 && original.mode() & 0o022 == 0;
    // Keep the inode open to exclude inode reuse. Only root-owned executable
    // images are eligible; every call revalidates the proc link and the pidfd.
    let cached = cacheable && MEASURED_EXECUTABLE.with_borrow(|entry| entry.as_ref().is_some_and(|e| {
        e.digest == wanted && e.ctime == ctime && e.size == original.len()
           && e.file.metadata().is_ok_and(|m| m.dev() == original.dev() && m.ino() == original.ino())
    }));
    if !cached {
        let mut digest = Sha256::new();
        io::copy(&mut file, &mut digest).map_err(broker_error)?;
        if format!("sha256:{:x}", digest.finalize()) != wanted {
            return Err(Fault::new("E_BUNDLE_UNAVAILABLE", "peer executable does not match registered bundle"));
        }
    }
    let current = fs::metadata(path).map_err(broker_error)?;
    if original.dev() != current.dev() || original.ino() != current.ino()
        || original.len() != current.len() || ctime != (current.ctime(),current.ctime_nsec())
        || pid_start(pid).ok() != Some(start) || pid_exited(pidfd).map_err(broker_error)? {
        return Err(stale_execution());
    }
    if cacheable && !cached {
        MEASURED_EXECUTABLE.with_borrow_mut(|entry| *entry=Some(MeasuredExecutable {
            file, digest:wanted.to_owned(), ctime, size:original.len()
        }));
    }
    Ok((original.dev(), original.ino()))
}

pub(crate) fn openat(parent: &File, name: &str, flags: i32) -> io::Result<File> {
    let name = CString::new(name)?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

pub(crate) fn ofd_lock(file: &File) -> Result<()> {
    let lock = libc::flock {
        l_type: libc::F_WRLCK as i16,
        l_whence: libc::SEEK_SET as i16,
        l_start: 0,
        l_len: 0,
        l_pid: 0,
    };
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_OFD_SETLK, &lock) } < 0 {
        let error = io::Error::last_os_error();
        return Err(
            if matches!(error.raw_os_error(), Some(libc::EAGAIN | libc::EACCES)) {
                Fault::new(
                    "E_VOLUME_WRITER_CONFLICT",
                    "an open file description already locks this backing",
                )
            } else {
                broker_error(error)
            },
        );
    }
    Ok(())
}

impl Worker {
    fn collect_resource(&mut self, resource: &str, revision: i64) -> Result<Value> {
        let objects = &self.objects;
        let escrow = &mut self.escrow;
        let points = self.statepoints.directory();
        self.catalog.collect_gc(resource, revision, |catalog| {
            crate::kernel_mm_anchor::collect(catalog, resource)?;
            crate::blocks::collect(catalog, objects, resource)?;
            let statepoint: bool = catalog.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM statepoints WHERE representation_id=? AND manifest_digest IS NOT NULL)",
                [resource], |row| row.get(0),
            )?;
            if statepoint {
                crate::statepoint_store::collect(points, resource).map_err(broker_error)?;
            }
            escrow.collect(resource);
            Ok(())
        })
    }

    fn resume_gc(&mut self) -> Result<()> {
        if self.catalog.ready().is_err() {
            return Ok(());
        }
        let pending = self.catalog.pending_gc(self.last_gc_row)?;
        if pending.is_empty() {
            self.last_gc_row = 0;
        }
        for (row, resource, revision, needs_mark) in pending {
            self.last_gc_row = row;
            let revision = if needs_mark {
                match self.catalog.mark_gc(&resource, revision) {
                    Ok(_) => revision + 1,
                    Err(error) if error.code == "E_RESOURCE_PINNED" => continue,
                    Err(error) => return Err(error),
                }
            } else {
                revision
            };
            if let Err(error) = self.collect_resource(&resource, revision) {
                eprintln!("resourced resource collection {resource}: {error}");
            }
        }
        Ok(())
    }

    fn collect_unused_fork_ram(&mut self) -> Result<()> {
        if self.catalog.ready().is_err() {
            return Ok(());
        }
        for (resource, state, revision) in self.catalog.unused_fork_ram()? {
            let revision = if state == "available" {
                self.catalog.mark_gc(&resource, revision)?;
                revision + 1
            } else {
                revision
            };
            self.collect_resource(&resource, revision)?;
        }
        Ok(())
    }

    fn managed_devices(&mut self, r: &Request, execution: &Execution) -> Result<Reply> {
        let op = self.catalog.active_operation(r)?;
        let plan = crate::managed::plan(&self.catalog, &op)?
            .ok_or_else(|| Fault::invalid("missing managed launch"))?;
        if !execution.matches(&op.route_id, &op.bundle_digest, &plan.launch.execution) {
            return Err(stale_execution());
        }
        let heads = plan.heads();
        let storage_floor = if heads.is_empty() { None } else { crate::admission::storage_floor_policy()? };
        if storage_floor.is_some() && r.payload::<Value>()?["storage_floor_v1"] != true {
            return Err(Fault::new("E_CAPABILITY_UNSUPPORTED", "managed writable disks require the Worker storage floor reader"));
        }
        let mut layouts = Vec::new();
        for (slot, device) in plan.machine.disks.iter().zip(&plan.devices) {
            if let Some(volume) = slot.volume_id.as_deref() {
                let (current, layers) = crate::product_volumes::launch_device(
                    &self.catalog,
                    &execution.route_id,
                    &execution.bundle_digest,
                    &execution.instance_id,
                    execution.execution_epoch,
                    slot,
                    volume,
                )?;
                if &current != device {
                    return Err(Fault::new(
                        "E_STALE_REVISION",
                        "allocated volume changed after the launch was reserved",
                    ));
                }
                layouts.push(crate::managed::DiskSet {
                    device: current,
                    layers,
                });
                continue;
            }
            let id = if let Some(id) = &device.head_id {
                let spec = plan
                    .head_spec(id)
                    .ok_or_else(|| Fault::invalid("unknown managed head"))?;
                if device.reattach {
                    let head = VolumeHead {
                        volume_id: device.volume_id.clone(),
                        head_resource_id: id.clone(),
                    };
                    self.catalog.volume_identity(&head)?;
                    self.catalog.require_unsealed_head(id)?;
                } else {
                    crate::blocks::create(
                        &mut self.catalog,
                        &self.objects,
                        &r.derived("CreateVolumeHead", json!(spec)),
                        None,
                        false,
                    )?;
                }
                id
            } else {
                &device.disk.generation_id
            };
            let layers = self.catalog.block_closure(id)?;
            layouts.push(crate::managed::DiskSet {
                device: device.clone(),
                layers,
            });
        }
        let mut ranges = crate::bucket_bases::launch(&self.catalog, &self.objects, &op.bundle_digest, &layouts, self.admin_uid)?;
        ranges.append(&mut self.bucket.launch(&self.catalog, &execution.instance_id, &op.bundle_digest,
            &op.operation_id, &layouts, self.admin_uid)?);
        let mut packet = if heads.is_empty() {
            Reply {
                result: Value::Null,
                descriptors: Vec::new(),
                table: Vec::new(),
                delivered: None,
            }
        } else {
            self.reserve(&r.derived("ReserveWriterSet", json!({"heads":heads})))?;
            self.acquire_writer_set(
                &r.derived(
                    "AcquireWriterSet",
                    json!({"grant_id":plan.grant_id,"expected_revision":1}),
                ),
                execution,
            )?
        };
        let mut provided: HashSet<String> =
            packet.table.iter().map(|e| e.resource_id.clone()).collect();
        for set in &layouts {
            if !set.device.disk.read_only {
                continue;
            }
            for layer in &set.layers {
                if provided.insert(layer.spec.resource_id.clone()) {
                    packet.table.push(ipc::FdEntry {
                        index: packet.descriptors.len(),
                        resource_id: layer.spec.resource_id.clone(),
                        role: "block_ancestor".into(),
                    });
                    packet
                        .descriptors
                        .push(crate::blocks::open_object(&self.objects, layer, false)?.into());
                }
            }
        }
        if packet.descriptors.len() + ranges.len() > ipc::MAX_FDS {
            return Err(Fault::new("E_RESOURCE_LIMIT", "managed block capability descriptors exceed Worker limits"));
        }
        let mut bucket_ranges = std::collections::BTreeMap::new();
        for (resource, (bytes, descriptor)) in ranges {
            bucket_ranges.insert(resource.clone(), bytes);
            packet.table.push(ipc::FdEntry {
                index: packet.descriptors.len(), resource_id: resource, role: "bucket_range".into(),
            });
            packet.descriptors.push(descriptor);
        }
        packet.result = json!({"bucket_ranges":bucket_ranges,"devices":layouts,"grant":packet.result.get("grant"),"incarnation_id":execution.incarnation_id,"execution_epoch":execution.execution_epoch,"storage_floor":storage_floor});
        Ok(packet)
    }
    fn reconnect_native_endpoints(&mut self) -> Result<()> {
        let ids = {
            let mut q = self.catalog.db.prepare(
                "SELECT e.incarnation_id FROM executions e
                JOIN native_endpoints n USING(incarnation_id)
                WHERE e.phase='unknown' AND e.host_boot_id=?",
            )?;
            let ids = q
                .query_map([&self.boot], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            ids
        };
        for id in ids {
            let attempt =
                crate::native_control::Endpoint::recovery_peer(&self.catalog.db, &id, &self.boot)
                    .and_then(|peer| {
                        self.confirm_execution_identity(self.catalog.execution(&id)?, peer)
                    });
            if let Err(fault) = attempt {
                eprintln!(
                    "native execution {id} awaits reconciliation: {}",
                    fault.message
                );
            }
        }
        Ok(())
    }

    fn live_launch_observation(
        &self, route: &str, bundle: &str, instance: &str, incarnation: &str, epoch: i64, op: &str,
    ) -> Result<Option<&Value>> {
        let Some(proof) = self.launch_observations.get(incarnation) else {
            return Ok(None);
        };
        let Some(pidfd) = self.executions.get(incarnation) else {
            return Ok(None);
        };
        if pid_exited(pidfd).map_err(broker_error)?
            || proof["execution"]["last_operation_id"] != op
            || proof["execution"]["bundle_digest"] != bundle
            || proof["inventory"]["source_disposition"] != "RUNNING"
            || !proof["memory_fork"].is_object()
        {
            return Ok(None);
        }
        let (current_epoch, current, active) = crate::catalog::binding(&self.catalog.db, route, instance)?;
        let standby: bool = self.catalog.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM native_standby WHERE incarnation_id=?)",
            [incarnation], |row| row.get(0),
        )?;
        Ok((current_epoch == epoch && current.as_deref() == Some(incarnation)
            && active.is_none() && !standby).then_some(proof))
    }

    fn attach_launch_observations(&self, op: &mut crate::catalog::Operation) -> Result<()> {
        if op.phase == "COMPLETED" {
            if let Some(expected) = &op.execution {
                if let Some(incarnation) = &expected.incarnation_id {
                    op.launch_observation = self.live_launch_observation(&op.route_id, &op.bundle_digest,
                        &op.instance_id, incarnation, expected.execution_epoch, &op.operation_id)?.cloned();
                }
            }
        }
        Ok(())
    }

    fn fork_evidence_page(&self, request: &Request, op: &crate::catalog::Operation) -> Result<Value> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Query {
            operation_id: String,
            revision: i64,
            after: usize,
        }
        let page: Query = request.payload()?;
        if page.operation_id != op.operation_id || page.revision != op.revision {
            return Err(Fault::new("E_STALE_REVISION", "fork evidence journal advanced"));
        }
        if !matches!(op.kind.as_str(), "fork_batch" | "independent_fork") {
            return Err(Fault::invalid("evidence requires a managed fork batch"));
        }
        let children = op.fork.as_ref().and_then(|fork| fork["children"].as_array())
            .ok_or_else(|| Fault::invalid("fork has no child journal"))?;
        if page.after >= children.len() {
            return Err(Fault::invalid("fork evidence cursor is out of range"));
        }
        let mut next = page.after;
        let mut proven = Vec::new();
        let mut bytes = 1024;
        for child in children.iter().skip(page.after).take(8) {
            if child["phase"] == "COMPLETED" {
                if let Some(witness) = self.fork_child_witness(op, child, next)? {
                    let size = witness.to_string().len();
                    if bytes + size >= ipc::MAX_PACKET - 1024 {
                        if next == page.after {
                            return Err(Fault::new("E_RESOURCE_LIMIT", "individual fork witness exceeds transport limit"));
                        }
                        break;
                    }
                    bytes += size + 1;
                    proven.push(witness);
                }
            }
            next += 1;
        }
        Ok(json!({"operation_id":op.operation_id,"request_digest":op.request_digest,"instance_id":op.instance_id,
            "bundle_digest":op.bundle_digest,"revision":op.revision,"next":if next < children.len() { next } else { 0 },
            "children":proven}))
    }

    fn fork_child_witness(&self, op: &crate::catalog::Operation, child: &Value, ordinal: usize) -> Result<Option<Value>> {
        let (Some(id), Some(instance), Some(incarnation), Some(epoch)) = (
            child["operation_id"].as_str(), child["instance_id"].as_str(),
            child["incarnation_id"].as_str(), child["execution_epoch"].as_i64(),
        ) else { return Err(Fault::invalid("completed fork child lacks an execution")); };
        let (current_epoch, current, active) = crate::catalog::binding(&self.catalog.db, &op.route_id, instance)?;
        if current_epoch != epoch || current.as_deref() != Some(incarnation) || active.is_some() {
            return Ok(None);
        }
        let execution = self.catalog.execution(incarnation)?;
        if execution.last_operation_id != id || execution.bundle_digest != op.bundle_digest {
            return Err(stale_execution());
        }
        let mut proof = if let Some(proof) =
            self.live_launch_observation(&op.route_id, &op.bundle_digest, instance, incarnation, epoch, id)?
        {
            proof.clone()
        } else {
            self.verify_live_execution(&execution)?;
            let endpoint = crate::native_control::Endpoint::load(&self.catalog.db, incarnation, &self.boot)?;
            let inventory = endpoint.inventory()?;
            let memory_fork = crate::managed_fork::memory_fork_inventory(&self.catalog, &execution, &inventory)?;
            json!({"execution":execution,"inventory":inventory,"memory_fork":memory_fork})
        };
        if proof["inventory"]["source_disposition"] != "RUNNING" {
            return Ok(None);
        }
        let activation = self.catalog.activation(id)?;
        if !activation.matches(&execution) || activation.phase != "released" || activation.decision != "commit" {
            return Err(fence_unproven("fork publication has no committed target activation"));
        }
        if child["has_product_volumes"] == true {
            let receipt = self.catalog.operation(id)?.fork.ok_or_else(stale_execution)?;
            proof["product_attachments"] = receipt["product_attachments"].clone();
            proof["volume_map"] = receipt["volume_map"].clone();
        }
        Ok(Some(json!({"ordinal":ordinal,"operation_id":id,"observation":proof})))
    }

    fn packet(
        &mut self,
        request: &Request,
        peer: libc::ucred,
        descriptors: Vec<OwnedFd>,
    ) -> Result<Reply> {
        request.check()?;
        if !matches!(
            request.method.as_str(),
            "RegisterGenerationBatch"
                | "ReconcileExecutionExports"
                | "ImportImmutableBlock"
                | "ImportImmutableClosure"
                | "MachineMigrationStep"
                | "MigrationPrecopyRound"
                | "ReceiveMigrationPrecopy"
                | "ReconcileWriterSet"
                | "CommitWriterPivot"
                | "FinalizeWriterPivot"
                | "VerifyGuestTransport"
                | "ValidateRestoreWriterSet"
        ) && (!descriptors.is_empty() || !request.fd_table.is_empty())
        {
            return Err(Fault::new(
                "E_CAPABILITY_UNSUPPORTED",
                "this method does not accept descriptors",
            ));
        }
        let result = match request.method.as_str() {
            "OpenMigrationTemplateRoot" => {
                if peer.uid != self.admin_uid && peer.uid != unsafe { libc::geteuid() } {
                    return Err(Fault::new("E_PERMISSION_DENIED", "migration requires the Worker administrator"));
                }
                let (id, bytes, file) = self.open_migration_root(request)?;
                return Ok(Reply {
                    result: json!({"generation_id":id,"bytes":bytes}),
                    table: vec![ipc::FdEntry { index: 0, resource_id: id, role: "migration_template_root".into() }],
                    descriptors: vec![file.into()],
                    delivered: None,
                });
            }
            "MachineMigrationStep" => {
                if peer.uid != self.admin_uid && peer.uid != unsafe { libc::geteuid() } {
                    return Err(Fault::new("E_PERMISSION_DENIED", "migration requires the Worker administrator"));
                }
                self.machine_migration(request, descriptors).map_err(|fault| {
                    crate::machine_migration::with_operation_change(&self.catalog, request, fault)
                })
            }
            "MigrationPrecopyRound" => {
                if peer.uid != self.admin_uid && peer.uid != unsafe { libc::geteuid() } {
                    return Err(Fault::new("E_PERMISSION_DENIED", "migration requires the Worker administrator"));
                }
                self.migration_precopy_round(request, descriptors)
            }
            "ReceiveMigrationPrecopy" => {
                if peer.uid != self.admin_uid && peer.uid != unsafe { libc::geteuid() } {
                    return Err(Fault::new("E_PERMISSION_DENIED", "migration requires the Worker administrator"));
                }
                self.receive_migration_precopy(request, descriptors)
            }
            "MigrationPrecopyAbort" => {
                if peer.uid != self.admin_uid && peer.uid != unsafe { libc::geteuid() } {
                    return Err(Fault::new("E_PERMISSION_DENIED", "migration requires the Worker administrator"));
                }
                self.migration_precopy_abort(request)
            }
            "QueryMigrationPrecopy" => {
                if peer.uid != self.admin_uid && peer.uid != unsafe { libc::geteuid() } {
                    return Err(Fault::new("E_PERMISSION_DENIED", "migration requires the Worker administrator"));
                }
                self.query_migration_precopy(request)
            }
            "ImportImmutableClosure" => {
                if peer.uid != self.admin_uid && peer.uid != unsafe { libc::geteuid() } {
                    return Err(Fault::new("E_PERMISSION_DENIED", "disk closure import requires the Worker administrator"));
                }
                self.closure_imports.import(
                    &mut self.catalog,
                    &self.objects,
                    request,
                    descriptors,
                    None,
                )
            }
            "RegisterBucketBase" => {
                if peer.uid != self.admin_uid && peer.uid != unsafe { libc::geteuid() } {
                    return Err(Fault::new("E_PERMISSION_DENIED", "Bucket bases require the Worker administrator"));
                }
                crate::bucket_bases::register(&self.catalog, &self.objects, request, self.admin_uid)
            }
            "BucketStatus" | "BucketConfigure" => {
                if peer.uid != self.admin_uid && peer.uid != unsafe { libc::geteuid() } {
                    return Err(Fault::new("E_PERMISSION_DENIED", "Bucket storage requires the Worker administrator"));
                }
                if request.method == "BucketStatus" {
                    self.bucket.status(&self.catalog, request, self.admin_uid)
                } else {
                    self.bucket.configure(&self.catalog, request, self.admin_uid)
                }
            }
            "DiskBackup" => {
                if peer.uid != self.admin_uid && peer.uid != unsafe { libc::geteuid() } {
                    return Err(Fault::new("E_PERMISSION_DENIED", "disk backup requires the Worker administrator"));
                }
                crate::disk_backup::apply(&mut self.catalog, &self.objects, request)
            }
            "PrepareSavedFiles" | "ReadSavedFiles" | "CancelSavedFiles" => {
                if peer.uid != self.admin_uid && peer.uid != unsafe { libc::geteuid() } {
                    return Err(Fault::new("E_PERMISSION_DENIED", "saved files require the Worker administrator"));
                }
                if request.method == "PrepareSavedFiles" {
                    crate::saved_files::prepare(&self.catalog, &self.objects, self.statepoints.directory(), request)
                } else if request.method == "CancelSavedFiles" {
                    crate::saved_files::cancel(&self.catalog, request)
                } else {
                    let (result, file) = crate::saved_files::read(&self.catalog, request)?;
                    let id = result["capture_id"].as_str().ok_or_else(|| Fault::invalid("missing saved capture ID"))?;
                    return Ok(Reply { result: result.clone(), table: vec![ipc::FdEntry {
                        index: 0, resource_id: id.into(), role: "saved_files".into(),
                    }], descriptors: vec![file.into()], delivered: None });
                }
            }
            "PrepareBackupClosure" | "ReadBackupMember" => {
                if peer.uid != self.admin_uid && peer.uid != unsafe { libc::geteuid() } {
                    return Err(Fault::new("E_PERMISSION_DENIED", "native backups require the Worker administrator"));
                }
                let prepare = request.method == "PrepareBackupClosure";
                let (result, file) = if prepare {
                    self.backup_closures.prepare(
                        &mut self.catalog,
                        self.statepoints.directory(),
                        &self.objects,
                        request,
                    )?
                } else {
                    crate::backup_closure::read(&self.catalog, self.statepoints.directory(), &self.objects, request)?
                };
                let id = result["backup_id"].as_str().ok_or_else(|| Fault::invalid("missing backup transfer ID"))?;
                return Ok(Reply { result: result.clone(), table: vec![ipc::FdEntry {index:0, resource_id:id.into(),
                    role: if prepare {"backup_manifest".into()} else {"backup_member".into()} }], descriptors:vec![file.into()], delivered:None });
            }
            "AcquireStatePointRestore" => {
                let execution = self.authenticated_execution(request, peer)?;
                let restore =
                    self.statepoints
                        .acquire_restore(&mut self.catalog, &self.objects, request, &execution)?;
                return Ok(Reply {
                    result: restore.result,
                    table: restore.table,
                    descriptors: restore.descriptors,
                    delivered: Some(restore.delivered),
                });
            }
            "AckStatePointAttached" => {
                let execution = self.authenticated_execution(request, peer)?;
                let (input, lease) = Escrow::scoped_lease(&self.catalog, request, &execution)?;
                let point: bool = self.catalog.db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM statepoints
                    WHERE representation_id=? AND phase IN ('durable','hibernated'))",
                    [&lease.resource_id],
                    |row| row.get(0),
                )?;
                if !point || lease.delivered != 2 {
                    return Err(Fault::new(
                        "E_INCOMPLETE_TRANSFER",
                        "StatePoint lease has undelivered artifacts",
                    ));
                }
                let lease = self
                    .catalog
                    .update_lease(&lease, input.expected_revision, false)?;
                self.statepoints.finish_restore(&self.catalog, &lease)?;
                Ok(json!(lease))
            }
            "AcquireManagedForkMetadata" => {
                self.authenticated_execution(request, peer)?;
                let op = self.catalog.active_operation(request)?;
                let (result, table, descriptors) =
                    crate::managed_fork::metadata(&self.catalog, &op)?;
                return Ok(Reply {
                    result,
                    table,
                    descriptors,
                    delivered: None,
                });
            }
            "AcquireManagedKernelCow" => return self.acquire_managed_kernel_cow(request, peer),
            "AcquireManagedForkAuthority" => {
                let execution = self.authenticated_execution(request, peer)?;
                let op = self.catalog.active_operation(request)?;
                let input = match crate::managed_state_restore::plan(&self.catalog, &op)? {
                    Some(restore) => crate::managed_state_restore::activation_input(&self.catalog, &op, &restore)?,
                    None => crate::managed_fork::activation_input(&self.catalog, &op)?,
                };
                let (record, descriptors) = self.activation.acquire(
                    &self.catalog, &execution, request, input,
                )?;
                return Ok(Reply {
                    table: ["target_authority", "target_event"].into_iter().enumerate()
                        .map(|(index, role)| ipc::FdEntry {
                            index, resource_id: execution.incarnation_id.clone(), role: role.into(),
                        }).collect(),
                    result: json!(record), descriptors: descriptors.into(), delivered: None,
                });
            }
            "AckBootEnvironment" => {
                let execution = self.authenticated_execution(request, peer)?;
                crate::boot_environment::acknowledge(&self.catalog, request, &execution)?;
                Ok(json!({"applied":true}))
            }
            "AcquireManagedLaunchDisks" => {
                let execution = self.authenticated_execution(request, peer)?;
                return self.managed_devices(request, &execution);
            }
            "AckManagedLaunchDisks" => {
                let execution = self.authenticated_execution(request, peer)?;
                let op = self.catalog.active_operation(request)?;
                let plan = crate::managed::plan(&self.catalog, &op)?
                    .ok_or_else(|| Fault::invalid("missing managed launch"))?;
                if !execution.matches(&op.route_id, &op.bundle_digest, &plan.launch.execution) {
                    return Err(stale_execution());
                }
                if !plan.heads().is_empty() {
                    self.attach_writer_set(
                        &request.derived(
                            "AckWriterSetAttached",
                            json!({"grant_id":plan.grant_id,"expected_revision":1}),
                        ),
                        &execution,
                        Vec::new(),
                    )?;
                }
                self.catalog.db.execute(
                    "UPDATE managed_launches SET disks_attached=1 WHERE operation_id=?",
                    [&op.operation_id],
                )?;
                Ok(
                    json!({"disks_attached":true,"incarnation_id":execution.incarnation_id,"execution_epoch":execution.execution_epoch}),
                )
            }
            "ValidateRestoreWriterSet" => {
                let execution = self.authenticated_execution(request, peer)?;
                crate::grants::verify_restore_writer(
                    &self.catalog,
                    &self.objects,
                    request,
                    &execution,
                    descriptors,
                )
            }
            "QueryWriterPivot"
                if peer.uid != self.admin_uid && peer.uid != unsafe { libc::geteuid() } =>
            {
                let execution = self.authenticated_execution(request, peer)?;
                crate::pivots::query_execution(&self.catalog, request, &execution)
            }
            "PrepareWriterPivot" => {
                let execution = self.authenticated_execution(request, peer)?;
                let mut offer = crate::pivots::prepare(
                    &mut self.catalog,
                    &self.objects,
                    &mut self.reserved,
                    request,
                    &execution,
                )?;
                let ranges = self.bucket.ranges(&self.catalog, &execution.instance_id, &execution.bundle_digest,
                    request.operation()?.0, offer.table.iter().filter(|entry| entry.role == "block_ancestor")
                    .map(|entry| entry.resource_id.as_str()), self.admin_uid)?;
                if offer.descriptors.len() + ranges.len() > ipc::MAX_FDS {
                    return Err(Fault::new("E_RESOURCE_LIMIT", "writer pivot exceeds Worker descriptor limits"));
                }
                let mut index = std::collections::BTreeMap::new();
                for (resource_id, (bytes, descriptor)) in ranges {
                    index.insert(resource_id.clone(), bytes);
                    offer.table.push(ipc::FdEntry {
                        index: offer.descriptors.len(), resource_id, role: "bucket_range".into(),
                    });
                    offer.descriptors.push(descriptor);
                }
                if !index.is_empty() {
                    offer.result["bucket_ranges"] = json!(index);
                }
                return Ok(Reply {
                    result: offer.result,
                    table: offer.table,
                    descriptors: offer.descriptors,
                    delivered: None,
                });
            }
            "CommitWriterPivot" | "FinalizeWriterPivot" | "AbortWriterPivot" => {
                let execution = self.authenticated_execution(request, peer)?;
                crate::pivots::update(
                    &mut self.catalog,
                    &self.objects,
                    &mut self.reserved,
                    request,
                    &execution,
                    descriptors,
                )
            }
            "AcquireNetworkAttachment" => {
                let execution = self.authenticated_execution(request, peer)?;
                let (lease, fd) = self
                    .network
                    .acquire(&mut self.catalog, request, &execution)?;
                return Ok(Reply {
                    table: vec![ipc::FdEntry {
                        index: 0,
                        resource_id: lease.attachment.attachment_id.clone(),
                        role: "network_tap".to_owned(),
                    }],
                    result: json!(lease),
                    descriptors: vec![fd],
                    delivered: None,
                });
            }
            "AckNetworkAttachment" => {
                let execution = self.authenticated_execution(request, peer)?;
                self.network
                    .acknowledge(&self.catalog, request, &execution)
                    .map(|lease| json!(lease))
            }
            "VerifyGuestTransport" => {
                if peer.uid != self.admin_uid && peer.uid != unsafe { libc::geteuid() } {
                    return Err(Fault::new(
                        "E_PERMISSION_DENIED",
                        "trusted Guest relay control peer required",
                    ));
                }
                let execution = self.scoped_execution(request)?;
                if descriptors.len() != 1
                    || request.fd_table.len() != 1
                    || request.fd_table[0].role != "guest_transport"
                    || request.fd_table[0].resource_id != execution.incarnation_id
                {
                    return Err(Fault::invalid(
                        "one accepted Guest transport descriptor is required",
                    ));
                }
                self.verify_live_execution(&execution)?;
                let connection = descriptors
                    .into_iter()
                    .next()
                    .expect("one checked descriptor");
                crate::guest_transport::verify(&self.catalog, &execution, connection)?;
                self.verify_live_execution(&execution)?;
                Ok(json!(execution))
            }
            "OpenGuestAgent" => {
                if peer.uid != self.admin_uid && peer.uid != unsafe { libc::geteuid() } {
                    return Err(Fault::new(
                        "E_PERMISSION_DENIED",
                        "Worker control peer required for Guest Agent access",
                    ));
                }
                if request.payload != json!({}) {
                    return Err(Fault::invalid(
                        "Guest Agent endpoint is chosen by the Worker",
                    ));
                }
                let execution = self.scoped_execution(request)?;
                if crate::managed_fork::source_is_pivoting(
                    &self.catalog.db,
                    &execution.route_id,
                    &execution.instance_id,
                    &execution.incarnation_id,
                )? {
                    return Err(Fault::new(
                        "E_STATE_CONFLICT",
                        "Guest management requires a running execution",
                    ));
                }
                let endpoint = crate::native_control::Endpoint::load(
                    &self.catalog.db,
                    &execution.incarnation_id,
                    &self.boot,
                )?;
                let fd = endpoint.connect_guest_agent()?;
                return Ok(Reply {
                    table: vec![ipc::FdEntry {
                        index: 0,
                        resource_id: execution.incarnation_id.clone(),
                        role: "guest_agent".to_owned(),
                    }],
                    result: json!(execution),
                    descriptors: vec![fd],
                    delivered: None,
                });
            }
            "DialNetworkAttachment" => {
                if peer.uid != self.admin_uid && peer.uid != unsafe { libc::geteuid() } {
                    return Err(Fault::new(
                        "E_PERMISSION_DENIED",
                        "Worker control peer required for a service dial",
                    ));
                }
                let execution = self.scoped_execution(request)?;
                self.verify_live_execution(&execution)?;
                let (lease, role, fd) = self.network.dial(&self.catalog, request, &execution)?;
                self.verify_live_execution(&execution)?;
                return Ok(Reply {
                    table: vec![ipc::FdEntry {
                        index: 0,
                        resource_id: lease.attachment.attachment_id.clone(),
                        role: role.to_owned(),
                    }],
                    result: json!(lease),
                    descriptors: vec![fd],
                    delivered: None,
                });
            }
            "PublishInitialNetworkAttachment" => {
                let execution =
                    if peer.uid == self.admin_uid || peer.uid == unsafe { libc::geteuid() } {
                        let execution = self.scoped_execution(request)?;
                        self.verify_live_execution(&execution)?;
                        execution
                    } else {
                        self.authenticated_execution(request, peer)?
                    };
                Ok(json!(self.network.publish_initial(
                    &self.catalog,
                    request,
                    &execution,
                    || { self.verify_live_execution(&execution) }
                )?))
            }
            "AcquireWriterSet" => {
                let execution = self.authenticated_execution(request, peer)?;
                return self.acquire_writer_set(request, &execution);
            }
            "AckWriterSetAttached" | "ReconcileWriterSet" => {
                let execution = self.authenticated_execution(request, peer)?;
                self.attach_writer_set(request, &execution, descriptors)
            }
            "ImportImmutableBlock" => {
                if peer.uid != self.admin_uid && peer.uid != unsafe { libc::geteuid() } {
                    return Err(Fault::new(
                        "E_PERMISSION_DENIED",
                        "block import requires the Worker administrator",
                    ));
                }
                if descriptors.len() != 1
                    || request.fd_table.len() != 1
                    || request.fd_table[0].role != "block_import"
                    || request.payload.get("resource_id").and_then(Value::as_str)
                        != Some(&request.fd_table[0].resource_id)
                {
                    return Err(Fault::invalid(
                        "block import requires one matching descriptor",
                    ));
                }
                crate::blocks::create(
                    &mut self.catalog,
                    &self.objects,
                    request,
                    descriptors.into_iter().next(),
                    true,
                )
            }
            "RegisterGenerationBegin"
            | "RegisterGenerationBatch"
            | "RegisterGenerationCommit"
            | "AbortGenerationTransfer"
            | "AcquireResourceLease"
            | "AckAttached"
            | "ReconcileExecutionExports"
            | "ReleaseResourceLease" => {
                let execution = self.authenticated_execution(request, peer)?;
                match request.method.as_str() {
                    "RegisterGenerationBegin" => {
                        self.escrow.begin(&self.catalog, request, &execution)
                    }
                    "RegisterGenerationBatch" => {
                        self.escrow
                            .batch(&self.catalog, request, &execution, descriptors)
                    }
                    "RegisterGenerationCommit" => {
                        self.escrow.commit(&mut self.catalog, request, &execution)
                    }
                    "ReconcileExecutionExports" => {
                        if self.lease_is_block(request)? {
                            crate::blocks::reconcile_read(
                                &mut self.catalog,
                                &self.objects,
                                request,
                                &execution,
                                descriptors,
                            )
                        } else {
                            self.escrow.reexport(
                                &mut self.catalog,
                                request,
                                &execution,
                                descriptors,
                            )
                        }
                    }
                    "AbortGenerationTransfer" => {
                        self.escrow.abort(&self.catalog, request, &execution)
                    }
                    "AcquireResourceLease" => {
                        let input: crate::escrow::Acquire = request.payload()?;
                        let lease = if self.catalog.has_managed_block(&input.resource_id)? {
                            crate::blocks::acquire_read(
                                &mut self.catalog,
                                &self.objects,
                                request,
                                &execution,
                            )?
                        } else {
                            self.escrow
                                .acquire(&mut self.catalog, request, &execution)?
                        };
                        return Ok(Reply {
                            result: lease.result,
                            table: lease.fd_table,
                            descriptors: lease.fds,
                            delivered: Some(lease.delivered),
                        });
                    }
                    "AckAttached" if self.lease_is_block(request)? => {
                        crate::blocks::ack_read(&mut self.catalog, request, &execution)
                    }
                    _ => self.escrow.update_lease(
                        &mut self.catalog,
                        request,
                        &execution,
                        request.method == "ReleaseResourceLease",
                    ),
                }
            }
            _ => self.handle(request, peer),
        }?;
        Ok(result.into())
    }

    fn lease_is_block(&self, request: &Request) -> Result<bool> {
        if request.payload.get("lease_id").is_none() {
            return Ok(false);
        }
        let input: crate::escrow::LeaseUpdate = request.payload()?;
        let lease = self.catalog.lease(&input.lease_id)?;
        self.catalog.has_managed_block(&lease.resource_id)
    }

    fn handle(&mut self, request: &Request, peer: libc::ucred) -> Result<Value> {
        match request.method.as_str() {
            "RegisterExecution" => return self.register_execution(request, peer),
            "ReconcileExecution" => return self.reconcile_execution(request, peer),
            _ => {}
        }
        if peer.uid != self.admin_uid && peer.uid != unsafe { libc::geteuid() } {
            return Err(Fault::new(
                "E_PERMISSION_DENIED",
                "registered worker control UID required",
            ));
        }
        match request.method.as_str() {
            "Health" => self.catalog.health(),
            "QueryKernelCowBoot" => {
                self.catalog.ready()?;
                if request.payload != json!({}) {
                    return Err(Fault::invalid("Kernel CoW probe requires an empty payload"));
                }
                let bundle = request.bundle_digest.as_deref()
                    .ok_or_else(|| Fault::invalid("Kernel CoW probe requires a bundle identity"))?;
                Ok(crate::managed_kernel_cow::capability(bundle))
            }
            "QueryOverlayStatus" => self.network.overlay().status(&self.catalog, request.payload()?, None),
            "QueryOverlayProofStatus" => self.network.overlay().status(
                &self.catalog,
                request.payload()?,
                Some(&|execution| self.verify_live_execution(execution).is_ok()),
            ),
            "ApplyOverlayRoutes" => self.network.apply_overlay_routes(&self.catalog, request.payload()?),
            "FenceOverlayTransfer" => {
                let execution = self.scoped_execution(request)?;
                let proof = crate::network_transfer::fence_source(
                    &self.catalog, &execution, &mut self.network, request.payload()?,
                )?;
                Ok(json!(proof))
            }
            "QueryPrivateNetworkPeering" => {
                self.catalog.ready()?;
                self.network.peering_status(request)
            }
            crate::managed_retirement::METHOD => {
                Ok(json!(crate::managed_retirement::submit(&mut self.catalog, request)?))
            }
            "QueryNativeResources" => {
                if request.payload != json!({}) {
                    return Err(Fault::invalid("native resource query requires an empty payload"));
                }
                crate::resource_resize::query(&self.catalog, &self.boot, request)
            }
            "SubmitNativeResize" => crate::resource_resize::submit(&mut self.catalog, &self.boot, request)
                .map(|receipt| json!(receipt)),
            "ApplyPrivatePacketWakeRule" | "QueryPrivatePacketWakeRule" | "QueryPrivatePacketWakeEndpoint" =>
                self.network.packet_rule(&mut self.catalog, request),
            "QueryLifecycleEvents"|"ApplyLifecyclePolicy"|"GetLifecycleStatus"|"ReportActivity"|"AcquireActivityHold"|"ReleaseActivityHold"|"AcquireRunningLease"|"RenewRunningLease"|
            "ReleaseRunningLease"|"AuthorizeWakeActivation"|"CancelWakeDemand"|"CloseAccessProtection"|"QueryProtection" =>
                crate::lifecycle_controller::handle(&mut self.catalog,request),
            "RequestWake" => {
                let receipt = crate::lifecycle_controller::handle(&mut self.catalog,request)?;
                self.lifecycle_requested |= receipt["kind"] == "wake" && receipt["state"] == "pending";
                Ok(receipt)
            }
            "QueryHostActivity" => {
                let source=self.scoped_execution(request)?;
                if source.phase!="registered" || source.host_boot_id!=self.boot{return Err(stale_execution())}
                self.network.activity(&self.catalog,&source)
            }
            "QueryWorkerBudget" => crate::admission::status(&self.catalog.db),
            "ReleaseBackupClosure" => {
                if peer.uid != self.admin_uid && peer.uid != unsafe { libc::geteuid() } {
                    return Err(Fault::new(
                        "E_PERMISSION_DENIED",
                        "native backup release requires the Worker administrator",
                    ));
                }
                self.backup_closures.release(&mut self.catalog, request)
            }
            "ReleaseImmutableClosure" => {
                if peer.uid != self.admin_uid && peer.uid != unsafe { libc::geteuid() } {
                    return Err(Fault::new("E_PERMISSION_DENIED", "disk closure release requires the Worker administrator"));
                }
                self.closure_imports
                    .release(&mut self.catalog, request, None)
            }
            "ReleaseStatePoint" => self.statepoints.release_root(&mut self.catalog, request),
            "QueryProductVolume" => crate::product_volumes::query(&self.catalog, request),
            "ApplyProductVolume" => {
                crate::product_volumes::mutate(&mut self.catalog, &self.objects, request)
            }
            "BeginStatePointExport" => {
                let execution = self.scoped_execution(request)?;
                let anchor = self.forks.prepared(request.operation()?.0);
                Ok(json!(self.statepoints.begin(
                    &mut self.catalog,
                    &self.objects,
                    &self.boot,
                    request,
                    &execution,
                    anchor,
                )?))
            }
            "QueryStatePoint" => {
                let input: StatePointLookup = request.payload()?;
                let record = self.statepoints.query(
                    &mut self.catalog,
                    &self.objects,
                    request,
                    &input.capture_id,
                )?;
                self.release_checkpoint_export(&record);
                Ok(json!(if record.phase == "stop_committed" {
                    self.drive_statepoint_stop(record)?
                } else {
                    record
                }))
            }
            "PrepareStatePointRestore" => {
                self.statepoints
                    .prepare_restore(&self.catalog, &self.objects, request)
            }
            "PrepareManagedStateRestore" => {
                let op = self.catalog.active_operation(request)?;
                let restore = crate::managed_state_restore::plan(&self.catalog, &op)?
                    .ok_or_else(|| Fault::invalid("missing managed durable restore"))?;
                let durable = restore.durable.ok_or_else(|| Fault::invalid("missing durable representation"))?;
                let prepare = request.derived("PrepareStatePointRestore", json!({
                    "capture_id":restore.capture_id,"volume_restore_policy":durable.mode
                }));
                match self.statepoints.prepare_restore(&self.catalog, &self.objects, &prepare) {
                    Err(error) if crate::statepoints::terminal_backing_fault(&error)
                        || matches!(error.code, "E_STATEPOINT_CORRUPT" | "E_VOLUME_GENERATION_MISMATCH"
                            | "E_RESOURCE_UNAVAILABLE" | "E_BUNDLE_UNAVAILABLE" | "E_FENCE_UNPROVEN") => {
                        crate::managed_state_restore::fail(&self.catalog, &op.operation_id, &error)?;
                        self.catalog.finish(request, true, op.revision)?;
                        Ok(json!({"phase":"aborted"}))
                    }
                    result => result,
                }
            }
            "StopCommit" | "AbortStatePoint" => {
                crate::machine_migration::reject_source_command(&self.catalog, request.operation()?.0)?;
                if request.method=="StopCommit" {self.stop_statepoint(request)} else {self.abort_statepoint(request)}
            },
            "ProgressManagedForkTarget" => {
                let phase = self.progress_managed_target(request)?;
                Ok(json!({"phase":phase,"execution":request.scope()?.2}))
            }
            "SubmitManagedFork" | "SubmitManagedStatePoint" => {
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Submit {
                    kind: String,
                    parameters: crate::managed_fork::Input,
                }
                let input: Submit = request.payload()?;
                Ok(json!(crate::managed_fork::submit(
                    &mut self.catalog,
                    &self.boot,
                    request,
                    &input.kind,
                    input.parameters
                )?))
            }
            "QueryBootEnvironment" => {
                if request.payload != json!({}) {
                    return Err(Fault::invalid("boot environment probe requires an empty payload"));
                }
                Ok(json!({"contract_version":1,"migration_contract_version":1}))
            }
            "QueryMigrationBootEnvironment" => {
                crate::machine_migration::query_boot_environment(&self.catalog, request)
            }
            "SubmitBootEnvironment" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    machine: crate::managed::Machine,
                    environment: crate::boot_environment::Attempt,
                }
                let input: Input = request.payload()?;
                Ok(json!(crate::managed::submit_with_environment(&mut self.catalog, request, input.machine, Some(input.environment))?))
            }
            "SubmitManagedLaunch" => Ok(json!(crate::managed::submit(
                &mut self.catalog,
                request,
                request.payload()?
            )?)),
            "SubmitManagedStateRestore" => Ok(json!(crate::managed_state_restore::submit(
                &mut self.catalog, request, request.payload()?
            )?)),
            "PendingManagedLaunches" | "PendingFencedMigrationLaunches" => {
                let namespace = request
                    .payload
                    .get("serve_instance")
                    .and_then(Value::as_str)
                    .ok_or_else(|| Fault::invalid("missing Serve identity"))?;
                let bundle = request
                    .bundle_digest
                    .as_deref()
                    .ok_or_else(|| Fault::invalid("missing bundle"))?;
                if request.method == "PendingFencedMigrationLaunches" {
                    return Ok(json!(crate::migration_preparation::pending(&self.catalog, namespace, bundle)?));
                }
                Ok(json!(crate::managed::pending(
                    &self.catalog,
                    namespace,
                    bundle
                )?))
            }
            "CheckManagedLaunch" => self.check_managed_launch(request),
            "QueryInstanceBinding" => self.catalog.query_binding(request),
            "BindNativeControl" => {
                let binding: crate::native_control::Binding = request.payload()?;
                let mut execution = self.scoped_execution(request)?;
                if execution.phase == "unknown" {
                    let probe = std::os::unix::net::UnixStream::connect(&binding.control_socket)
                        .map_err(broker_error)?;
                    let socket = socket2::Socket::from(probe);
                    let peer = ipc::peer(&socket).map_err(broker_error)?;
                    execution = self.confirm_execution_identity(execution, peer)?;
                }
                let inventory = crate::native_control::Endpoint::bind(
                    &self.catalog,
                    &execution,
                    &binding.control_socket,
                    &self.boot,
                )?;
                let observation = json!({"execution":execution,"inventory":inventory});
                self.launch_observations.insert(execution.incarnation_id, observation.clone());
                Ok(observation)
            }
            "QueryNativeInventory" => {
                let execution = self.scoped_execution(request)?;
                let ep = crate::native_control::Endpoint::load(
                    &self.catalog.db,
                    &execution.incarnation_id,
                    &self.boot,
                )?;
                let inventory = ep.inventory()?;
                let memory_fork = crate::managed_fork::memory_fork_inventory(&self.catalog, &execution, &inventory)?;
                Ok(json!({"execution":execution,"inventory":inventory,"memory_fork":memory_fork}))
            }
            "SubmitNativeOperation" => {
                let op = crate::native_operations::submit(
                    &mut self.catalog,
                    &self.boot,
                    request,
                    request.payload()?,
                )?;
                let _ = self.native_signal.try_send(());
                Ok(json!(op))
            }
            "RetryManagedFork" => Ok(json!(crate::managed_fork::retry(&mut self.catalog,request,request.payload()?)?)),
            "CancelNativeOperation" => {
                let op=self.catalog.matching_operation(request)?;
                crate::machine_migration::reject_source_command(&self.catalog,&op.operation_id)?;
                if matches!(op.kind.as_str(),"independent_fork"|"fork_batch"|"hibernate"|"vm_rollback"|"vm_snapshot") {
                    return Ok(json!(crate::managed_fork::cancel(&mut self.catalog, request, request.payload()?)?));
                }
                let op = crate::native_operations::cancel(
                    &mut self.catalog,
                    request,
                    request.payload()?,
                )?;
                let _ = self.native_signal.try_send(());
                Ok(json!(op))
            }
            "RegisterPrivateNetwork" => {
                self.catalog.register_private_network(&request.payload()?)?;
                Ok(json!({"registered": true}))
            }
            "ReserveNetworkAttachment" => Ok(json!(self
                .catalog
                .reserve_network_with_overlay(request, &request.payload()?, self.network.overlay())?)),
            "QueryNetworkReservation" => Ok(json!(self
                .catalog
                .get_network_reservation(request, &request.payload()?)?)),
            "ReleaseNetworkReservation" => Ok(json!(self
                .catalog
                .release_network_reservation(request, &request.payload()?)?)),
            "PrepareTransfer" | "CheckReady" | "CommitTransfer" | "AbortTransfer" => {
                let execution = self.scoped_execution(request)?;
                let catalog = &self.catalog;
                let verify = || Self::verify_live_execution_at(catalog, &self.boot, &self.executions, &execution);
                verify()?;
                let receipt = crate::network_transfer::handle(
                    catalog, &execution, request, &mut self.network, &self.activation, verify,
                )?;
                verify()?;
                Ok(json!(receipt))
            }
            "PrepareNetworkAttachment" => self
                .network
                .prepare(&self.catalog, request)
                .map(|lease| json!(lease)),
            "PrepareManagedLaunchNetwork" => {
                self.catalog.ready()?;
                let op = self.catalog.active_operation(request)?;
                let plan = crate::managed::plan(&self.catalog, &op)?
                    .ok_or_else(|| Fault::invalid("managed launch intent is required"))?;
                let attachment_id = plan
                    .network_attachment_id()
                    .ok_or_else(|| Fault::invalid("managed launch has no network intent"))?;
                let network = plan
                    .machine
                    .network
                    .as_ref()
                    .expect("network attachment ID");
                let dns = format!("{}.private", crate::managed::key(&op.instance_id, "vm", 0));
                self.catalog
                    .reserve_managed_network(request, &attachment_id, &dns, network, self.network.overlay())?;
                let fixed = network.fixed_route();
                let prepare = request.derived(
                    "PrepareNetworkAttachment",
                    json!({
                        "attachment_id":attachment_id,
                        "guest_gateway_ipv4":fixed.map(|(_, gateway, _)| gateway),
                        "guest_prefix":fixed.map(|(_, _, prefix)| prefix),
                    }),
                );
                self.network
                    .prepare(&self.catalog, &prepare)
                    .map(|lease| json!(lease))
            }
            "ApplyHostBoundDelivery" => {
                let execution = self.scoped_execution(request)?;
                self.verify_live_execution(&execution)?;
                self.network.apply_host_bound(&self.catalog, &execution, request.payload()?)?;
                self.verify_live_execution(&execution)?;
                Ok(json!({"instance_id":execution.instance_id,"incarnation_id":execution.incarnation_id,
                    "execution_epoch":execution.execution_epoch}))
            }
            "ApplyMachineNetworkMembership" => {
                let (route, _, expected) = request.scope()?;
                let binding = self.catalog.query_binding(&request.derived(
                    "QueryInstanceBinding",
                    json!({"instance_id":expected.instance_id}),
                ))?;
                if route != "deep"
                    || binding["execution_epoch"] != expected.execution_epoch
                    || binding["incarnation_id"] != json!(expected.incarnation_id)
                    || binding["active_operation_id"] != Value::Null
                {
                    return Err(stale_execution());
                }
                if expected.incarnation_id.is_some() {
                    let execution = self.scoped_execution(request)?;
                    self.verify_live_execution(&execution)?;
                }
                let desired: crate::network_memberships::Membership = request.payload()?;
                self.network.apply_membership(&self.catalog, &expected.instance_id, &desired)?;
                Ok(json!(desired))
            }
            "QueryNetworkAttachment" => {
                crate::network_runtime::NetworkRuntime::query(&self.catalog, request)
                    .map(|lease| json!(lease))
            }
            "QueryExecutionNetworkAttachment" => {
                let execution = self.scoped_execution(request)?;
                self.verify_live_execution(&execution)?;
                let leases = self.catalog.tap_leases_for_execution(&execution)?;
                if leases.is_empty() {
                    return Err(Fault::new(
                        "E_NOT_FOUND",
                        "execution has no managed network attachment",
                    ));
                }
                let [lease] = leases.as_slice() else {
                    return Err(Fault::new(
                        "E_CAPABILITY_UNSUPPORTED",
                        "service dial requires one managed uplink",
                    ));
                };
                let operation = self.catalog.operation(&execution.last_operation_id)?;
                let (network_id, dns_name) = self.catalog.tap_network_metadata(lease)?;
                let policy = crate::network_memberships::lookup(&self.catalog.db, &execution.instance_id)?;
                Ok(
                    json!({"lease": lease, "request_digest": operation.request_digest, "network_id": network_id, "dns_name": dns_name, "policy_revision": policy.policy_revision}),
                )
            }
            "FenceNetworkAttachment" => {
                self.network.fence(&self.catalog, request)?;
                Ok(json!({"fenced": true}))
            }
            "RegisterBundle" => {
                let bundle = request
                    .bundle_digest
                    .as_deref()
                    .ok_or_else(|| Fault::invalid("bundle_digest is required"))?;
                let info: Bundle = request.payload()?;
                if !valid_digest(&info.executable_sha256) {
                    return Err(Fault::invalid("invalid executable digest"));
                }
                self.catalog
                    .register_bundle(bundle, &info.executable_sha256)
            }
            "BeginOperation" => {
                let data: Begin = request.payload()?;
                if !matches!(
                    data.kind.as_str(),
                    "catalog"
                        | "launch"
                        | "restore_target"
                        | "writer_reservation"
                        | "generation"
                        | "resource_lease"
                        | "network_reservation"
                        | "writer_pivot"
                        | "statepoint"
                ) {
                    return Err(Fault::new(
                        "E_CAPABILITY_UNSUPPORTED",
                        "operation kind is unavailable",
                    ));
                }
                Ok(json!(self.catalog.begin(request, &data.kind)?))
            }
            "QueryOperation" | "QueryForkEvidence" => {
                let route = request
                    .route_id
                    .as_deref()
                    .ok_or_else(|| Fault::invalid("route_id is required"))?;
                let bundle = request
                    .bundle_digest
                    .as_deref()
                    .ok_or_else(|| Fault::invalid("bundle_digest is required"))?;
                let mut operation = self.catalog.operation(required_operation_id(request)?)?;
                if operation.route_id != route || operation.bundle_digest != bundle {
                    return Err(Fault::new(
                        "E_NOT_FOUND",
                        "operation does not exist in this runtime route and bundle",
                    ));
                }
                if request.method == "QueryForkEvidence" {
                    return Ok(self.fork_evidence_page(request, &operation)?.into());
                }
                self.attach_launch_observations(&mut operation)?;
                Ok(json!(operation))
            }
            "FinishOperation" => {
                let outcome: Finish = request.payload()?;
                Ok(json!(self.finish_operation(request, outcome.abort, outcome.expected_revision)?))
            }
            "IssueLaunchPermit" => self.issue_permit(request),
            "QueryExecution" => Ok(json!(self.scoped_execution(request)?)),
            "SetManagedCPULimit" => self.set_managed_cpu_limit(request),
            "QueryManagedCPULimit" => self.query_managed_cpu_limit(request),
            "FinalizeExecutionExit" => self.finalize_execution(request),
            "CompleteRecovery" => {
                let session: Session = request.payload()?;
                self.catalog.complete_recovery(&session.broker_session_id)
            }
            "RegisterResource" => {
                let data: Resource = request.payload()?;
                self.catalog.register_resource(
                    request,
                    &data.resource_id,
                    &data.durability,
                    data.descriptor,
                )
            }
            "QueryResource" => {
                let data: ResourceId = request.payload()?;
                self.catalog.resource(&data.resource_id)
            }
            "AddResourceEdge" => {
                let data: Edge = request.payload()?;
                self.catalog.add_edge(
                    request,
                    &data.owner_resource_id,
                    &data.child_resource_id,
                    &data.role,
                )
            }
            "AddOwnerRef" | "DropOwnerRef" => {
                let data: RootRef = request.payload()?;
                let add = request.method == "AddOwnerRef";
                let result = self.catalog.set_ref(
                    request,
                    &data.owner_kind,
                    &data.owner_id,
                    &data.resource_id,
                    data.expected_revision,
                    add,
                )?;
                if !add && data.owner_kind == "operation" {
                    self.escrow
                        .forget_provider(&data.owner_id, &data.resource_id);
                }
                Ok(result)
            }
            "QueryOwnerClosure" => {
                let data: Owner = request.payload()?;
                self.catalog.closure(&data.owner_kind, &data.owner_id)
            }
            "MarkResourceForGC" | "CollectResource" => {
                let data: Gc = request.payload()?;
                if request.method == "CollectResource" {
                    self.collect_resource(&data.resource_id, data.expected_revision)
                } else {
                    self.catalog.mark_gc(&data.resource_id, data.expected_revision)
                }
            }
            "RegisterVolumeHead" => {
                self.catalog.ready()?;
                let head: VolumeHead = request.payload()?;
                let (_, identity) = self.open_backing(&head.head_resource_id)?;
                self.catalog.register_volume(request, &head, &identity)
            }
            "CreateVolumeHead" => {
                crate::blocks::create(&mut self.catalog, &self.objects, request, None, false)
            }
            "AbortBlockCreation" => crate::blocks::abort(&self.catalog, &self.objects, request),
            "SealVolumeHeads" => {
                let data: Heads = request.payload()?;
                crate::blocks::seal_heads(&mut self.catalog, &self.objects, request, data.heads)
            }
            "QueryBlockClosure" => {
                let data: ResourceId = request.payload()?;
                Ok(json!({"layers":self.catalog.block_closure(&data.resource_id)?}))
            }
            "ReserveWriterSet" => self.reserve(request),
            "QueryWriterSet" => self.writer_status(required_operation_id(request)?),
            "QueryWriterPivot" => crate::pivots::query(&self.catalog, request),
            "ReleaseWriterReservation" => {
                let operation = self.catalog.matching_operation(request)?;
                let (_, _, expected) = request.scope()?;
                let revision: Revision = request.payload()?;
                if operation.expected_execution_epoch != expected.execution_epoch
                    || operation.expected_incarnation_id != expected.incarnation_id
                {
                    return Err(stale_execution());
                }
                self.catalog
                    .release_reservation(&operation.operation_id, revision.expected_revision)?;
                self.reserved.remove(&operation.operation_id);
                self.writer_status(&operation.operation_id)
            }
            _ => Err(Fault::new(
                "E_CAPABILITY_UNSUPPORTED",
                "worker resource method is unavailable",
            )),
        }
    }

    fn check_managed_launch(&self, r: &Request) -> Result<Value> {
        let (_, _, expected) = r.scope()?;
        let op = self.catalog.matching_operation(r)?;
        self.catalog.verify_launch(&op, expected)?;
        let plan = crate::managed::plan(&self.catalog, &op)?
            .ok_or_else(|| Fault::invalid("missing managed launch intent"))?;
        if crate::managed::live_claim(&self.catalog, &op.operation_id)?.is_some() {
            return Ok(json!({"claimed": true}));
        }
        if let Some(restore) = plan.restore.as_ref()
            .filter(|restore| plan.machine.kernel_cow() && restore.durable.is_none())
        {
            crate::kernel_mm_anchor::require_pinned(&self.catalog, &restore.batch_id, &restore.capture_id)?;
        }
        Ok(json!({"claimed": false}))
    }

    fn issue_permit(&mut self, r: &Request) -> Result<Value> {
        let (_, bundle, expected) = r.scope()?;
        let op = self.catalog.matching_operation(r)?;
        if !op.launches_execution() {
            return Err(Fault::invalid("launch permits require a launch operation"));
        }
        self.catalog.verify_launch(&op, expected)?;
        let target: Target = r.payload()?;
        let now = Instant::now();
        self.permits.retain(|_, p| p.expires > now && !pid_exited(&p.pidfd).unwrap_or(false));
        if let Some((credential, prior)) = self
            .permits
            .iter()
            .find(|(_, permit)| permit.operation == op.operation_id)
        {
            if prior.expected != *expected || prior.uid != target.uid || prior.pid != target.pid {
                return Err(Fault::new(
                    "E_IDEMPOTENCY_CONFLICT",
                    "launch permit already names a different target",
                ));
            }
            return Ok(json!({"launch_permit":credential, "pid_start_time":prior.start}));
        }
        if self.permits.len() >= 256 {
            return Err(Fault::new(
                "E_RESOURCE_LIMIT",
                "too many pending launch permits",
            ));
        }
        let (start, pidfd) = observe_pid(target.pid)?;
        verify_executable(target.pid, start, &pidfd, &self.catalog.bundle(bundle)?)?;
        self.verify_execution_scope(&op.operation_id, target.pid)?;
        crate::managed::claim(
            &self.catalog,
            &op.operation_id,
            &self.boot,
            target.pid,
            start,
        )?;
        let credential = token()?;
        self.permits.insert(
            credential.clone(),
            Permit {
                operation: op.operation_id,
                expected: expected.clone(),
                uid: target.uid,
                pid: target.pid,
                start,
                pidfd,
                expires: Instant::now() + Duration::from_secs(60),
                kernel_import: None,
            },
        );
        Ok(json!({"launch_permit":credential, "pid_start_time":start}))
    }

    fn acquire_managed_kernel_cow(&mut self, request: &Request, peer: libc::ucred) -> Result<Reply> {
        if peer.uid != 0 {
            return Err(Fault::new("E_PERMISSION_DENIED", "Kernel CoW requires the privileged launch process"));
        }
        let supplied: Token = request.payload()?;
        let (_, bundle, expected) = request.scope()?;
        let op = self.catalog.matching_operation(request)?;
        self.catalog.verify_launch(&op, expected)?;
        let plan = crate::managed::plan(&self.catalog, &op)?
            .filter(|plan| plan.machine.kernel_cow() && plan.restore.as_ref().is_some_and(|restore| restore.durable.is_none()))
            .ok_or_else(|| Fault::invalid("Kernel CoW requires an admitted volatile fork target"))?;
        if op.kind != "restore_target" || plan.launch.execution != *expected {
            return Err(stale_execution());
        }
        crate::managed_kernel_cow::require_worker(bundle)?;
        let permit = self.permits.get_mut(&supplied.launch_permit).filter(|permit| {
            permit.operation == op.operation_id && permit.expected == *expected
                && permit.pid == peer.pid && permit.uid != 0 && permit.expires > Instant::now()
                && permit.kernel_import.is_none()
        }).ok_or_else(|| Fault::new("E_LAUNCH_PERMIT", "an unused launch permit for this process is required"))?;
        verify_executable(peer.pid, permit.start, &permit.pidfd, &self.catalog.bundle(bundle)?)?;
        let start = permit.start;
        self.verify_execution_scope(&op.operation_id, peer.pid)?;
        let (result, table, descriptors, kernel_import) = crate::managed_fork::kernel_metadata(&self.catalog, &op)?;
        let permit = self.permits.get_mut(&supplied.launch_permit).expect("validated permit exists");
        if pid_start(peer.pid).ok() != Some(start) || pid_exited(&permit.pidfd).map_err(broker_error)? {
            return Err(stale_execution());
        }
        // Charge this exact process before handing out the donor. An
        // ambiguous delivery may only be recovered by a new process claim.
        permit.kernel_import = Some(kernel_import);
        Ok(Reply { result, table, descriptors, delivered: None })
    }

    fn register_execution(&mut self, r: &Request, peer: libc::ucred) -> Result<Value> {
        let (route, bundle, expected) = r.scope()?;
        let op = self.catalog.matching_operation(r)?;
        let supplied: Token = r.payload()?;
        let permit_digest = format!(
            "sha256:{:x}",
            Sha256::digest(supplied.launch_permit.as_bytes())
        );
        let id = expected
            .incarnation_id
            .as_deref()
            .ok_or_else(stale_execution)?;
        if let Some(execution) = self.catalog.execution_by_permit(id, &permit_digest)? {
            if !execution.matches(route, bundle, expected)
                || execution.last_operation_id != op.operation_id
            {
                return Err(stale_execution());
            }
            let execution = self.confirm_execution_identity(execution, peer)?;
            return Ok(
                json!({"execution":execution,"network_state":"closed","network_enforcement_observed":false}),
            );
        }
        let permit = self
            .permits
            .get(&supplied.launch_permit)
            .filter(|p| {
                p.operation == op.operation_id
                    && p.expected == *expected
                    && p.pid == peer.pid
                    && p.uid == peer.uid
                    && p.expires > Instant::now()
            })
            .ok_or_else(|| {
                Fault::new(
                    "E_LAUNCH_PERMIT",
                    "valid launch permit and matching peer required",
                )
            })?;
        verify_executable(
            peer.pid,
            permit.start,
            &permit.pidfd,
            &self.catalog.bundle(bundle)?,
        )?;
        self.verify_execution_scope(&op.operation_id, peer.pid)?;
        if permit.kernel_import.is_none() && crate::managed::plan(&self.catalog, &op)?
            .is_some_and(|plan| plan.machine.kernel_cow() && plan.restore.is_some())
        {
            return Err(Fault::new("E_LAUNCH_PERMIT", "Kernel CoW target has no authorized RAM import"));
        }
        self.restore_managed_cpu_limit(&op, peer.pid, permit.start, &permit.pidfd)?;
        let execution = self.catalog.register_execution(
            &op,
            NewExecution {
                route,
                bundle,
                expected,
                boot: &self.boot,
                pid: peer.pid,
                start: permit.start,
                uid: peer.uid,
                permit_digest: &permit_digest,
                kernel_import: permit.kernel_import.as_ref(),
            },
        )?;
        let permit = self
            .permits
            .remove(&supplied.launch_permit)
            .expect("validated permit exists");
        self.executions
            .insert(execution.incarnation_id.clone(), permit.pidfd);
        Ok(
            json!({"execution":execution,"network_state":"closed","network_enforcement_observed":false}),
        )
    }

    pub(crate) fn progress_managed_target(&mut self, request: &Request) -> Result<String> {
        let (route, bundle, expected) = request.scope()?;
        let op = self.catalog.matching_operation(request)?;
        if op.phase == "COMPLETED" && op.kind == "restore_target" {
            let execution = self.catalog.activation(&op.operation_id)?;
            if execution.phase == "released" && execution.binding.execution.route_id == route
                && execution.binding.execution.bundle_digest == bundle
                && execution.binding.execution.instance_id == expected.instance_id
                && Some(&execution.binding.execution.incarnation_id) == expected.incarnation_id.as_ref()
                && execution.binding.execution.epoch == expected.execution_epoch
            {
                return Ok(execution.phase);
            }
            return Err(stale_execution());
        }
        let execution = self.scoped_execution(request)?;
        self.verify_registered_handle(&execution)?;
        let op = self.catalog.active_operation(request)?;
        let durable = crate::managed_state_restore::plan(&self.catalog, &op)?.is_some();
        if !durable && crate::managed_fork::restore(&self.catalog, &op.operation_id)?.is_none() {
            return Err(Fault::invalid("missing managed target"));
        }
        if crate::managed_fork::target_cancelled(&self.catalog, &op.operation_id)? {
            return Err(Fault::new("E_CANCELLED","the batch cancelled this unpublished target"));
        }
        let record = self.activation.current(&self.catalog, &execution, request)?;
        let outcome = match record.phase.as_str() {
            "offered" => {
                let frame = if durable {
                    crate::managed_state_restore::identity_frame(&self.catalog, &op, &record)?
                } else {
                    crate::managed_fork::identity_frame(&self.catalog, &op, &record)?
                };
                self.activation.begin(
                    &self.catalog,
                    &execution,
                    record,
                    &frame,
                )?
            }
            "applying" | "policy_armed" | "committing" => self.activation.poll(
                &self.catalog,
                &self.network,
                &execution,
                request,
                || self.verify_live_execution(&execution),
            )?,
            "identity_ready" | "released" | "failed_held" => record,
            _ => {
                return Err(Fault::new(
                    "E_FENCE_UNPROVEN",
                    "target has no releasable scoped authority",
                ))
            }
        };
        // A durable identity-ready receipt can authorize the next
        // local step immediately. Applying and releasing still wait
        // for the measured VMM, and migration waits for its owner CAS.
        let revision = match outcome.phase.as_str() {
            "identity_ready" => Some(outcome.revision),
            "committing" | "policy_armed" => outcome.commit_revision,
            _ => None,
        };
        let may_commit = revision.is_some()
            && !crate::network_transfer::awaiting_owner(&self.catalog, &op.operation_id)?
            && !crate::machine_migration::requires_owner(&self.catalog, &op.operation_id)?;
        let outcome = if let Some(revision) = revision.filter(|_| may_commit) {
            if crate::managed_fork::target_cancelled(&self.catalog, &op.operation_id)? {
                return Err(Fault::new("E_CANCELLED","the batch cancelled this unpublished target"));
            }
            self.activation.commit(
                &self.catalog,
                &self.network,
                &execution,
                request, revision,
                || self.verify_live_execution(&execution),
            )?
        } else {
            outcome
        };
        if outcome.phase == "released" {
            self.verify_live_execution(&execution)?;
            self.finish_operation(request, false, op.revision)?;
            eprintln!("resourced activation operation={} phase=worker_complete unix_ms={}",
                op.operation_id, crate::boot_environment::wall_ms());
        }
        Ok(outcome.phase)
    }

    fn finish_operation(&mut self, request: &Request, abort: bool, revision: i64) -> Result<crate::catalog::Operation> {
        let operation =
            self.catalog
                .finish(request, abort, revision)?;
        self.catalog.capture_wakeup |= operation.kind == "restore_target";
        if operation.launches_execution() {
            self.lifecycle_requested |= self.catalog.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM lifecycle_decisions WHERE id=? AND origin='wake' AND stage IN ('running','dispatching'))",
                [&operation.operation_id], |row| row.get::<_,bool>(0),
            )?;
        }
        if operation.launches_execution() && operation.phase == "COMPLETED" {
            if let Some(incarnation) = operation.execution.as_ref().and_then(|ref_| ref_.incarnation_id.as_ref()) {
                if let Some(proof) = self.launch_observations.get_mut(incarnation) {
                    if operation.kind == "restore_target" {
                        // Finish checked the released activation and its endpoints and writers.
                        proof["inventory"]["source_disposition"] = json!("RUNNING");
                    }
                    // Fork admission requires a completed managed source. The inventory
                    // taken during BindNativeControl cannot attest that boundary by itself.
                    if let (Ok(inventory), Ok(execution)) = (
                        serde_json::from_value(proof["inventory"].clone()), self.catalog.execution(incarnation),
                    ) {
                        if let Ok(evidence) = crate::managed_fork::memory_fork_inventory(&self.catalog, &execution, &inventory) {
                            proof["memory_fork"] = evidence;
                        }
                    }
                }
                if operation.kind == "restore_target" {
                    self.activation.forget_operation(&operation.operation_id);
                }
            }
        }
        self.permits
            .retain(|_, permit| permit.operation != operation.operation_id);
        Ok(operation)
    }

    fn progress_activation_event(&mut self, id: String) -> Result<()> {
        let op = self.catalog.operation(&id)?;
        if op.kind != "restore_target" || op.phase != "NEW" {
            return Ok(());
        }
        let activation = self.catalog.activation(&id)?;
        let execution = activation.binding.execution;
        let request = Request {
            protocol: PROTOCOL.into(), method: "ProgressManagedForkTarget".into(),
            request_id: "worker-target-event".into(), operation_id: Some(id),
            request_digest: Some(op.request_digest), route_id: Some(execution.route_id),
            bundle_digest: Some(execution.bundle_digest), fd_table: Vec::new(), payload: json!({}),
            expected: Some(crate::ipc::Expected {
                instance_id: execution.instance_id, incarnation_id: Some(execution.incarnation_id),
                execution_epoch: execution.epoch,
            }),
        };
        self.progress_managed_target(&request)?;
        Ok(())
    }

    pub(crate) fn scoped_execution(&self, r: &Request) -> Result<Execution> {
        let (route, bundle, expected) = r.scope()?;
        let id = expected
            .incarnation_id
            .as_deref()
            .ok_or_else(stale_execution)?;
        let execution = self.catalog.execution(id)?;
        if !execution.matches(route, bundle, expected) {
            return Err(stale_execution());
        }
        Ok(execution)
    }

    fn authenticated_execution(&self, request: &Request, peer: libc::ucred) -> Result<Execution> {
        let execution = self.scoped_execution(request)?;
        if execution.phase != "registered"
            || execution.host_boot_id != self.boot
            || execution.pid != peer.pid
            || execution.uid != peer.uid
        {
            return Err(Fault::new(
                "E_PERMISSION_DENIED",
                "descriptor operation requires the recorded execution peer",
            ));
        }
        self.verify_live_execution(&execution)?;
        Ok(execution)
    }

    fn verify_execution_scope(&self, operation: &str, pid: i32) -> Result<()> {
        Self::verify_execution_scope_at(&self.catalog, operation, pid)
    }

    fn verify_execution_scope_at(catalog: &Catalog, operation: &str, pid: i32) -> Result<()> {
        let managed: Option<(String, String)> = catalog.db
            .query_row(
                "SELECT serve_instance,machine_name FROM managed_launches WHERE operation_id=?",
                [operation],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((serve, machine)) = managed {
            if !crate::worker_scope::contains_process(pid, &serve, &machine).map_err(broker_error)? {
                return Err(Fault::new(
                    "E_FENCE_UNPROVEN",
                    "managed VMM is outside the scope of its Serve and machine",
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn verify_live_execution(&self, execution: &Execution) -> Result<()> {
        Self::verify_live_execution_at(&self.catalog, &self.boot, &self.executions, execution)
    }

    fn verify_registered_handle(&self, execution: &Execution) -> Result<()> {
        if execution.phase != "registered" || execution.host_boot_id != self.boot {
            return Err(stale_execution());
        }
        let pidfd = self.executions.get(&execution.incarnation_id).ok_or_else(stale_execution)?;
        if pid_exited(pidfd).map_err(broker_error)? {
            return Err(stale_execution());
        }
        Ok(())
    }

    pub(crate) fn verify_live_execution_at(
        catalog: &Catalog,
        boot: &str,
        executions: &HashMap<String, OwnedFd>,
        execution: &Execution,
    ) -> Result<()> {
        if execution.phase != "registered" || execution.host_boot_id != boot {
            return Err(stale_execution());
        }
        let pidfd = executions
            .get(&execution.incarnation_id)
            .ok_or_else(stale_execution)?;
        verify_executable(
            execution.pid,
            execution.pid_start_time,
            pidfd,
            &catalog.bundle(&execution.bundle_digest)?,
        )?;
        Self::verify_execution_scope_at(catalog, &execution.last_operation_id, execution.pid)
    }

    fn reconcile_execution(&mut self, r: &Request, peer: libc::ucred) -> Result<Value> {
        let execution = self.scoped_execution(r)?;
        Ok(json!(self.confirm_execution_identity(execution, peer)?))
    }

    fn confirm_execution_identity(
        &mut self,
        execution: Execution,
        peer: libc::ucred,
    ) -> Result<Execution> {
        if execution.phase == "exited"
            || execution.host_boot_id != self.boot
            || execution.pid != peer.pid
            || execution.uid != peer.uid
        {
            return Err(stale_execution());
        }
        let (start, pidfd) = observe_pid(peer.pid)?;
        if start != execution.pid_start_time {
            return Err(stale_execution());
        }
        verify_executable(
            peer.pid,
            start,
            &pidfd,
            &self.catalog.bundle(&execution.bundle_digest)?,
        )?;
        self.verify_execution_scope(&execution.last_operation_id, execution.pid)?;
        let result = self
            .catalog
            .reconcile_execution(&execution.incarnation_id)?;
        self.executions.insert(execution.incarnation_id, pidfd);
        Ok(result)
    }

    fn finalize_execution(&mut self, r: &Request) -> Result<Value> {
        let execution = self.scoped_execution(r)?;
        self.finalize_scoped_execution(execution)
    }

    pub(crate) fn exit_observed(&self, execution: &Execution) -> Result<bool> {
        if execution.host_boot_id != self.boot {
            return Ok(true);
        }
        if let Some(pidfd) = self.executions.get(&execution.incarnation_id) {
            return pid_exited(pidfd).map_err(broker_error);
        }
        recorded_process_exited(execution.pid, execution.pid_start_time).map_err(broker_error)
    }

    pub(crate) fn finalize_scoped_execution(&mut self, execution: Execution) -> Result<Value> {
        if execution.phase == "exited" {
            return Ok(json!(execution));
        }
        if !self.exit_observed(&execution)? {
            return Err(unsafe_fence());
        }
        crate::pivots::reconcile_dead(
            &mut self.catalog,
            &self.objects,
            &mut self.reserved,
            &execution,
        )?;
        for grant in self.catalog.grants_for_execution(&execution)? {
            let set = self
                .catalog
                .writer_set(&grant.operation_id)?
                .ok_or_else(|| fence_unproven("recorded writer reservation is missing"))?;
            // Closing any broker copy first lets a fresh description test for a
            // surviving external holder, including a forked child of the VMM.
            self.catalog.forget_offered_writer(&grant)?;
            self.reserved.remove(&grant.operation_id);
            let mut proof = Vec::new();
            for head in set.heads {
                let closure = self.catalog.block_closure(&head.head_resource_id)?;
                let file = crate::blocks::open_object(&self.objects, &closure[0], true)?;
                ofd_lock(&file)
                    .map_err(|_| fence_unproven("a writer OFD still locks the recorded backing"))?;
                file.sync_all().map_err(broker_error)?;
                proof.push(file);
            }
            self.catalog.release_confirmed_grant(&grant)?;
        }
        self.network
            .fence_execution(&self.catalog, &execution, &self.boot)?;
        let result = self.catalog.finalize_execution(&execution)?;
        self.executions.remove(&execution.incarnation_id);
        self.launch_observations.remove(&execution.incarnation_id);
        self.escrow.forget_execution(&execution.incarnation_id);
        self.activation.forget(&execution);
        Ok(json!(result))
    }

    fn reconcile_capture_source_exits(&mut self) -> Result<()> {
        let sources = {
            let mut query = self.catalog.db.prepare(
                "SELECT DISTINCT b.source_incarnation FROM managed_fork_batches b
                 JOIN operations o USING(operation_id)
                 JOIN executions e ON e.incarnation_id=b.source_incarnation
                 WHERE o.phase='NEW' AND e.phase!='exited'",
            )?;
            let rows = query.query_map([], |r| r.get::<_, String>(0))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        for incarnation in sources {
            let execution = self.catalog.execution(&incarnation)?;
            if self.exit_observed(&execution)? {
                if let Err(error) = self.finalize_scoped_execution(execution) {
                    eprintln!("resourced capture source fence {incarnation}: {error}");
                }
            }
        }
        Ok(())
    }

    fn stop_statepoint(&mut self, request: &Request) -> Result<Value> {
        let input: StatePointStop = request.payload()?;
        let mut record =
            self.statepoints
                .query(&mut self.catalog, &self.objects, request, &input.capture_id)?;
        if record.export.purpose != Purpose::Hibernate {
            return Err(Fault::invalid(
                "a checkpoint does not authorize stopping its source",
            ));
        }
        if !matches!(record.phase.as_str(), "stop_committed" | "hibernated") {
            if record.phase != "durable" || record.revision != input.expected_revision {
                return Err(Fault::new(
                    "E_STALE_REVISION",
                    "STOP_COMMIT requires this durable StatePoint revision",
                ));
            }
            let operation = self.catalog.active_operation(request)?;
            let source = self.scoped_execution(request)?;
            if record.point.incarnation_id != source.incarnation_id
                || record.point.execution_epoch != source.execution_epoch
            {
                return Err(stale_execution());
            }
            let demand:bool=self.catalog.db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_protections WHERE instance_id=? AND
                (kind='wake' AND state='pending' OR incarnation_id=? AND kind='hold' AND state IN ('active','suspect')))",
                rusqlite::params![source.instance_id,source.incarnation_id],|r|r.get(0))?;
            if demand {
                let mut cancel=crate::managed_statepoint::request(&operation,json!({"expected_revision":operation.revision}));
                cancel.method="CancelNativeOperation".into();
                crate::managed_fork::cancel(&mut self.catalog,&cancel,cancel.payload()?)?;
                return Err(Fault::new("E_OPERATION_IN_PROGRESS","an authorized access arrived before STOP_COMMIT"));
            }
            let endpoint = crate::native_control::Endpoint::load(
                &self.catalog.db,
                &source.incarnation_id,
                &self.boot,
            )?;
            endpoint.command(&format!(
                "CAPTURE_STOP_RESERVE {} {}",
                record.export.session, record.export.hold_token
            ))?;
            record = self
                .catalog
                .statepoint_stop(&record)?;
        }
        Ok(json!(if record.phase == "stop_committed" {
            self.drive_statepoint_stop(record)?
        } else {
            record
        }))
    }

    pub(crate) fn stop_vmm(&mut self, source: &Execution) -> Result<bool> {
        self.signal_stop_vmm(source, libc::SIGTERM)
    }

    fn signal_stop_vmm(&mut self, source: &Execution, signal: i32) -> Result<bool> {
        if source.host_boot_id == self.boot && source.phase != "exited" {
            if let Some(pidfd) = self.executions.get(&source.incarnation_id) {
                if !pid_exited(pidfd).map_err(broker_error)? {
                    let result = unsafe {
                        libc::syscall(
                            libc::SYS_pidfd_send_signal,
                            pidfd.as_raw_fd(),
                            signal,
                            std::ptr::null::<libc::siginfo_t>(),
                            0u32,
                        )
                    };
                    if result < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
                    {
                        return Err(broker_error(io::Error::last_os_error()));
                    }
                    return Ok(false);
                }
            } else if pid_start(source.pid).ok() == Some(source.pid_start_time) {
                match process_fd(source.pid) {
                    Ok(pidfd) if pid_start(source.pid).ok() == Some(source.pid_start_time) => {
                        if !pid_exited(&pidfd).map_err(broker_error)? {
                            if let Err(error) = verify_executable(
                                source.pid,
                                source.pid_start_time,
                                &pidfd,
                                &self.catalog.bundle(&source.bundle_digest)?,
                            ) {
                                if !pid_exited(&pidfd).map_err(broker_error)? {
                                    return Err(error);
                                }
                            }
                        }
                        self.executions.insert(source.incarnation_id.clone(), pidfd);
                        return self.signal_stop_vmm(source, signal);
                    }
                    Ok(_) => (),
                    Err(error) if error.raw_os_error() == Some(libc::ESRCH) => (),
                    Err(error) => return Err(broker_error(error)),
                }
            }
        }
        Ok(true)
    }

    pub(crate) fn drive_statepoint_stop(&mut self, record: StatePoint) -> Result<StatePoint> {
        let source = self.catalog.execution(&record.point.incarnation_id)?;
        if !self.stop_vmm(&source)? {
            return Ok(record);
        }
        self.finalize_scoped_execution(source)?;
        self.catalog.finish_statepoint_stop(&record)
    }

    fn reconcile_native_stops(&mut self) -> Result<()> {
        for id in crate::native_operations::committed_stops(&self.catalog.db)? {
            if let Err(fault) = self.drive_native_stop(&id) {
                let detail = format!("{}: {}", fault.code, fault.message);
                self.catalog.db.execute("UPDATE native_transitions SET last_error=? WHERE operation_id=? AND last_error IS NOT ?",
                    rusqlite::params![detail,id,detail])?;
            }
        }
        Ok(())
    }

    fn drive_native_stop(&mut self, id: &str) -> Result<()> {
        let op = self.catalog.operation(id)?;
        let request = crate::managed_statepoint::request(&op, json!({}));
        let source = self.scoped_execution(&request)?;
        let binding = self.catalog.query_binding(
            &request.derived("QueryBinding", json!({"instance_id": op.instance_id})),
        )?;
        if binding["active_operation_id"] != id
            || binding["execution_epoch"] != source.execution_epoch
            || (binding["incarnation_id"] != source.incarnation_id
                && !(binding["incarnation_id"].is_null() && source.phase == "exited"))
        {
            return Err(stale_execution());
        }
        let force = crate::native_operations::pressure_grace_expired(&self.catalog.db, id)?;
        if force && !self.exit_observed(&source)? {
            self.verify_execution_scope(&source.last_operation_id, source.pid)?;
            eprintln!("Worker pressure evict operation={id} incarnation={}", source.incarnation_id);
        }
        if self.signal_stop_vmm(&source, if force { libc::SIGKILL } else { libc::SIGTERM })? {
            self.finalize_scoped_execution(source)?;
            crate::native_operations::complete_stop(&mut self.catalog, id)?;
        }
        Ok(())
    }

    fn abort_statepoint(&mut self, request: &Request) -> Result<Value> {
        let input: StatePointLookup = request.payload()?;
        let record = match self.statepoints
            .query(&mut self.catalog, &self.objects, request, &input.capture_id) {
            Ok(record) => record,
            Err(fault) if fault.code == "E_CAPTURE_LOST" => self.catalog.require_statepoint(&input.capture_id)?,
            Err(fault) => return Err(fault),
        };
        if record.phase == "aborted" {
            return Ok(json!(record));
        }
        if matches!(record.phase.as_str(), "stop_committed" | "hibernated")
            || (record.phase == "durable" && record.export.purpose == Purpose::Checkpoint)
            || self.statepoints.export_in_progress(&input.capture_id)
        {
            return Err(Fault::new(
                "E_OPERATION_HAS_EFFECTS",
                "StatePoint cannot abort while exporting or after its durable decision",
            ));
        }
        let kernel: bool = self.catalog.db.query_row(
            "SELECT selected_memory_fork_backend='kernel_cow' FROM managed_fork_batches WHERE operation_id=?",
            [&record.operation_id], |row| row.get(0),
        ).optional()?.unwrap_or(false);
        self.catalog.active_operation(request)?;
        let source = self.scoped_execution(request)?;
        if source.incarnation_id != record.point.incarnation_id
            || source.execution_epoch != record.point.execution_epoch
        {
            return Err(stale_execution());
        }
        let endpoint = crate::native_control::Endpoint::load(
            &self.catalog.db,
            &source.incarnation_id,
            &self.boot,
        )?;
        let token = format!("{} {}", record.export.session, record.export.hold_token);
        let command = |verb: &str| -> Result<Value> {
            serde_json::from_str(&endpoint.command(verb)?)
                .map_err(|_| Fault::invalid("invalid native capture state"))
        };
        let mut state = command(&format!("CAPTURE_QUERY {token}"))?;
        if state["phase"] == "prepared" {
            if !kernel || state["stop_reserved"] == true {
                endpoint.command(&format!("CAPTURE_STOP_UNRESERVE {token}"))?;
            }
            if kernel {
                endpoint.command(&format!("CAPTURE_KERNEL_ABANDON {token}"))?;
            }
            let disposition = if state["from_standby"] == true {
                "RETURN_STANDBY"
            } else {
                "CONTINUE"
            };
            state = command(&format!("CAPTURE_FINISH {token} {disposition}"))?;
        }
        if state["phase"] == "finishing" {
            return Err(Fault::new(
                "E_OPERATION_IN_PROGRESS",
                "source Guest thaw is still pending",
            ));
        }
        if state["phase"] != "finished" {
            return Err(Fault::new(
                "E_CAPTURE_NOT_HELD",
                "source does not have a safely releasable capture",
            ));
        }
        Ok(json!(self.catalog.abort_statepoint(&record)?))
    }

    fn release_checkpoint_export(&self, record: &StatePoint) {
        if record.phase == "durable" && record.export.purpose == Purpose::Checkpoint {
            if let Ok(endpoint) = crate::native_control::Endpoint::load(
                &self.catalog.db,
                &record.point.incarnation_id,
                &self.boot,
            ) {
                let _ = endpoint.command(&format!(
                    "CAPTURE_DROP_EXPORT {} {}",
                    record.export.session, record.export.hold_token
                ));
            }
        }
    }

    fn reconcile_fork_cancellations(&mut self) -> Result<()> {
        let ids = {
            let mut q=self.catalog.db.prepare("SELECT o.operation_id FROM managed_fork_children ch
                JOIN operations o ON o.operation_id=ch.operation_id WHERE ch.cancelled=1 AND o.phase='NEW'
                AND NOT EXISTS (SELECT 1 FROM target_activations a WHERE a.operation_id=o.operation_id AND a.decision='commit')")?;
            let rows=q.query_map([],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        for id in ids {
            let op=self.catalog.operation(&id)?;
            let plan=crate::managed::plan(&self.catalog,&op)?.ok_or_else(||Fault::invalid("cancelled target has no launch plan"))?;
            let inc=plan.launch.execution.incarnation_id.as_deref().ok_or_else(stale_execution)?;
            let mut epoch=op.expected_execution_epoch;
            match self.catalog.execution(inc) {
                Ok(execution) => {
                    epoch=execution.execution_epoch;
                    if execution.phase!="exited" {
                        if execution.host_boot_id==self.boot && pid_start(execution.pid).ok()==Some(execution.pid_start_time) {
                            let pidfd=process_fd(execution.pid).map_err(broker_error)?;
                            if !pid_exited(&pidfd).map_err(broker_error)? && pid_start(execution.pid).ok()==Some(execution.pid_start_time) {
                                verify_executable(execution.pid,execution.pid_start_time,&pidfd,&self.catalog.bundle(&op.bundle_digest)?)?;
                            let rc=unsafe{libc::syscall(libc::SYS_pidfd_send_signal,pidfd.as_raw_fd(),libc::SIGTERM,std::ptr::null::<libc::siginfo_t>(),0u32)};
                            if rc<0 && io::Error::last_os_error().raw_os_error()!=Some(libc::ESRCH) {return Err(broker_error(io::Error::last_os_error()))}
                                continue;
                            }
                        }
                        self.finalize_scoped_execution(execution)?;
                    }
                }
                Err(e) if e.code=="E_NOT_FOUND" => (),
                Err(e) => return Err(e),
            }
            let expected=crate::ipc::Expected { instance_id:op.instance_id.clone(), incarnation_id:None, execution_epoch:epoch };
            let request=crate::ipc::Request {
                protocol:crate::ipc::PROTOCOL.into(),method:"FinishOperation".into(),request_id:"cancel-parked-target".into(),
                route_id:Some(op.route_id.clone()),bundle_digest:Some(op.bundle_digest.clone()),
                operation_id:Some(id),request_digest:Some(op.request_digest.clone()),expected:Some(expected),
                fd_table:Vec::new(),payload:Value::Null
            };
            if let Some(attachment)=plan.network_attachment_id() {
                let mut prior=request.derived("FenceNetworkAttachment",json!({"attachment_id":attachment}));
                prior.expected=Some(crate::ipc::Expected{instance_id:op.instance_id.clone(),incarnation_id:None,execution_epoch:op.expected_execution_epoch});
                if let Err(e)=self.network.fence(&self.catalog,&prior) {
                    if e.code!="E_NOT_FOUND" {return Err(e)}
                }
            }
            self.catalog.finish(&request,true,op.revision)?;
        }
        Ok(())
    }

    fn reconcile_failed_managed_targets(&mut self) -> Result<()> {
        let targets = {
            let mut query = self.catalog.db.prepare(
                "SELECT o.operation_id,e.incarnation_id FROM target_activations a
                 JOIN operations o USING(operation_id)
                 JOIN managed_launches m ON m.operation_id=o.operation_id AND m.incarnation_id=a.incarnation_id
                 JOIN executions e ON e.incarnation_id=m.incarnation_id AND e.last_operation_id=o.operation_id
                 JOIN instance_bindings b ON b.route_id=e.route_id AND b.instance_id=e.instance_id
                   AND b.execution_epoch=e.execution_epoch AND b.active_operation_id=o.operation_id
                 WHERE a.phase='failed_held' AND o.kind='restore_target' AND o.phase='NEW'
                   AND a.execution_epoch=e.execution_epoch AND a.instance_id=e.instance_id
                   AND a.bundle_digest=e.bundle_digest AND a.host_boot_id=e.host_boot_id
                   AND ((e.phase='exited' AND b.incarnation_id IS NULL) OR b.incarnation_id=e.incarnation_id)",
            )?;
            let rows = query.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        for (operation, incarnation) in targets {
            if let Err(error) = self.finish_failed_managed_target(&operation, &incarnation) {
                eprintln!("resourced failed managed target {operation}: {error}");
            }
        }
        Ok(())
    }

    fn finish_failed_managed_target(&mut self, operation: &str, incarnation: &str) -> Result<()> {
        let op = self.catalog.operation(operation)?;
        let execution = self.catalog.execution(incarnation)?;
        if !self.stop_vmm(&execution)? {
            return Ok(());
        }
        let expected = crate::ipc::Expected {
            instance_id: execution.instance_id.clone(),
            incarnation_id: None,
            execution_epoch: execution.execution_epoch,
        };
        // The exact VMM must exit and release its writer OFDs and TAP before
        // the operation may abort. Keep the activation decision for receipts.
        self.finalize_scoped_execution(execution)?;
        crate::managed_state_restore::fail(
            &self.catalog,
            operation,
            &Fault::new("E_IDENTITY_REJECTED", "target Guest identity failed while held"),
        )?;
        let request = Request {
            protocol: crate::ipc::PROTOCOL.into(),
            method: "FinishOperation".into(),
            request_id: "failed-managed-target".into(),
            route_id: Some(op.route_id),
            bundle_digest: Some(op.bundle_digest),
            operation_id: Some(op.operation_id),
            request_digest: Some(op.request_digest),
            expected: Some(expected),
            fd_table: Vec::new(),
            payload: Value::Null,
        };
        self.catalog.finish(&request, true, op.revision)?;
        Ok(())
    }

    fn reconcile_statepoints(&mut self) -> Result<bool> {
        for record in self
            .statepoints
            .complete_exports(&mut self.catalog, &self.objects)?
        {
            self.release_checkpoint_export(&record);
        }
        self.statepoints.abort_orphaned_kernel_exports(&mut self.catalog)?;
        let rollback_cuts = {
            let mut query = self.catalog.db.prepare(
                "SELECT b.source_incarnation FROM managed_fork_batches b JOIN operations o USING(operation_id)
                 JOIN instance_bindings i ON i.route_id=o.route_id AND i.instance_id=o.instance_id
                 WHERE o.kind='vm_rollback' AND o.phase='NEW' AND b.stage='rollback_cut'
                   AND i.active_operation_id=o.operation_id AND i.incarnation_id=b.source_incarnation
                   AND i.execution_epoch=o.expected_execution_epoch",
            )?;
            let rows = query.query_map([], |row| row.get::<_, String>(0))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        let cutting = !rollback_cuts.is_empty();
        for incarnation in rollback_cuts {
            let source = self.catalog.execution(&incarnation)?;
            let outcome = self.stop_vmm(&source).and_then(|exited| {
                if exited {
                    self.finalize_scoped_execution(source)?;
                    self.catalog.capture_wakeup = true;
                }
                Ok(())
            });
            if let Err(error) = outcome {
                eprintln!("resourced rollback source fence: {} {}", error.code, error.message);
            }
        }
        let cancellations = {
            let mut q=self.catalog.db.prepare("SELECT operation_id,capture_id,original,error,selected_memory_fork_backend='kernel_cow'
                FROM managed_fork_batches WHERE stage='abort_export'")?;
            let rows=q.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,
                r.get::<_,Option<String>>(3)?,r.get::<_,bool>(4)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        let cancelling = !cancellations.is_empty();
        for (id,capture,original,reason,kernel) in cancellations {
            let op=self.catalog.operation(&id)?;
            let request=crate::managed_statepoint::request(&op,json!({"capture_id":capture}));
            match self.abort_statepoint(&request) {
                Ok(_) if original=="STANDBY" => crate::managed_fork::finish_abort(&mut self.catalog,&id,if kernel { reason.as_deref() } else { None })?,
                Ok(_) if kernel && reason.is_some() => {
                    self.catalog.db.execute("UPDATE managed_fork_batches SET stage='kernel_abandon' WHERE operation_id=?",[id])?;
                }
                Ok(_) => {self.catalog.db.execute("UPDATE managed_fork_batches SET stage='waking',error=NULL WHERE operation_id=?",[id])?;},
                Err(error) if !kernel || reason.is_none() => {
                    self.catalog.db.execute("UPDATE managed_fork_batches SET error=? WHERE operation_id=?",rusqlite::params![error.message,id])?;
                }
                Err(_) => {}
            }
        }
        let (stops, active) = crate::managed_statepoint::tick(
            &mut self.catalog, &mut self.statepoints, &self.objects, &self.boot, &mut self.forks,
        )?;
        let stopping = !stops.is_empty();
        for stop in stops {
            if let Err(error)=self.stop_statepoint(&stop) {
                self.catalog.db.execute("UPDATE managed_fork_batches SET error=? WHERE operation_id=? AND error IS NOT ?",rusqlite::params![error.message,stop.operation_id,error.message])?;
            }
        }
        let pending_stops = self.catalog.pending_statepoint_stops()?;
        let awaiting_stop = !pending_stops.is_empty();
        for record in pending_stops {
            if let Err(fault) = self.drive_statepoint_stop(record) {
                eprintln!(
                    "resourced StatePoint recovery: {} {}",
                    fault.code, fault.message
                );
            }
        }
        Ok(cutting || cancelling || active || stopping || awaiting_stop || self.statepoints.has_pending_exports())
    }

    fn open_backing(&self, resource: &str) -> Result<(File, String)> {
        if !valid_id(resource) {
            return Err(Fault::invalid("invalid head resource identifier"));
        }
        let directory = openat(&self.objects, resource, libc::O_RDONLY | libc::O_DIRECTORY)
            .map_err(broker_error)?;
        let file =
            openat(&directory, "data", libc::O_RDWR | libc::O_NONBLOCK).map_err(broker_error)?;
        let metadata = file.metadata().map_err(broker_error)?;
        if !metadata.is_file() {
            return Err(Fault::invalid(
                "volume backing must be a managed regular file",
            ));
        }
        Ok((file, format!("inode:{}:{}", metadata.dev(), metadata.ino())))
    }

    fn reserve(&mut self, r: &Request) -> Result<Value> {
        let op = self.catalog.active_operation(r)?;
        let Heads { mut heads } = r.payload()?;
        heads.sort();
        if !matches!(op.kind.as_str(), "writer_reservation" | "restore_target")
            && !crate::managed::plan(&self.catalog, &op)?.is_some_and(|p| {
                let mut approved = p.heads();
                approved.sort();
                approved == heads
            })
        {
            return Err(Fault::invalid(
                "writer reservation requires a writer_reservation operation",
            ));
        }
        if heads.is_empty() || heads.len() > 64 {
            return Err(Fault::invalid(
                "writer reservation must contain 1 to 64 heads",
            ));
        }
        if heads
            .windows(2)
            .any(|pair| pair[0].volume_id == pair[1].volume_id)
        {
            return Err(Fault::invalid("duplicate volume in writer reservation"));
        }
        if let Some(prior) = self.catalog.writer_set(&op.operation_id)? {
            if prior.heads == heads {
                return self.writer_status(&op.operation_id);
            }
            return Err(idempotency_fault());
        }
        self.catalog.ready()?;
        let execution = self.scoped_execution(r)?;
        let live = self
            .executions
            .get(&execution.incarnation_id)
            .ok_or_else(stale_execution)?;
        if execution.phase != "registered" || pid_exited(live).map_err(broker_error)? {
            return Err(stale_execution());
        }
        let mut locks = Vec::with_capacity(heads.len());
        let mut registered = Vec::with_capacity(heads.len());
        for head in heads {
            crate::product_volumes::require_writer(&self.catalog, &head.volume_id, &execution)?;
            self.catalog.require_unsealed_head(&head.head_resource_id)?;
            let wanted = self.catalog.volume_identity(&head)?;
            let file = if self.catalog.has_managed_block(&head.head_resource_id)? {
                let layers = self.catalog.block_closure(&head.head_resource_id)?;
                if layers[0].spec.volume_id.as_deref() != Some(&head.volume_id)
                    || layers[0].backing_identity != wanted
                {
                    return Err(fence_unproven("volume reservation does not match the managed head"));
                }
                crate::blocks::lock_writer(&self.objects, &layers[0])?
            } else {
                // Preserve registered aliases of unmanaged files. They can
                // reserve an OFD but cannot obtain a managed WriterSet grant.
                let (file, identity) = self.open_backing(&head.head_resource_id)?;
                if identity != wanted {
                    return Err(Fault::new("E_STALE_REVISION", "volume backing identity changed"));
                }
                ofd_lock(&file)?;
                file
            };
            locks.push(file);
            registered.push((head, wanted));
        }
        self.catalog.reserve_writers(&op, &execution, &registered)?;
        self.reserved.insert(op.operation_id.clone(), locks);
        self.writer_status(&op.operation_id)
    }

    fn acquire_writer_set(&mut self, request: &Request, execution: &Execution) -> Result<Reply> {
        let operation = self.catalog.active_operation(request)?;
        let input: GrantRequest = request.payload()?;
        let set = self
            .catalog
            .writer_set(&operation.operation_id)?
            .ok_or_else(|| Fault::new("E_NOT_FOUND", "writer reservation does not exist"))?;
        let parked = self.reserved.get(&operation.operation_id).ok_or_else(|| {
            fence_unproven("worker no longer holds the original reservation descriptors")
        })?;
        if parked.len() != set.heads.len() {
            return Err(fence_unproven(
                "worker reservation descriptor set is incomplete",
            ));
        }
        let mut descriptors = Vec::new();
        let mut table = Vec::new();
        let mut provided = HashSet::new();
        let mut layouts = Vec::new();
        for (head, lock) in set.heads.iter().zip(parked) {
            let layers = self
                .catalog
                .block_closure(&head.head_resource_id)
                .map_err(|error| {
                    if error.code == "E_NOT_FOUND" {
                        Fault::new(
                            "E_CAPABILITY_UNSUPPORTED",
                            "writer grants require broker-created managed heads",
                        )
                    } else {
                        error
                    }
                })?;
            if layers[0].spec.volume_id.as_ref() != Some(&head.volume_id) {
                return Err(fence_unproven(
                    "writer reservation does not match the managed head",
                ));
            }
            let expected = crate::blocks::open_object(&self.objects, &layers[0], true)?;
            prove_live_ofd(&expected, lock)?;
            for (index, layer) in layers.iter().enumerate() {
                if !provided.insert(layer.spec.resource_id.clone()) {
                    if index == 0 {
                        return Err(fence_unproven("writer grant repeats a writable head"));
                    }
                    continue;
                }
                if descriptors.len() == ipc::MAX_FDS {
                    return Err(Fault::new(
                        "E_RESOURCE_LIMIT",
                        "complete block closure exceeds one descriptor packet",
                    ));
                }
                let fd = if index == 0 {
                    lock.try_clone().map_err(broker_error)?
                } else {
                    crate::blocks::open_object(&self.objects, layer, false)?
                };
                table.push(ipc::FdEntry {
                    index: descriptors.len(),
                    resource_id: layer.spec.resource_id.clone(),
                    role: if index == 0 {
                        "block_writer"
                    } else {
                        "block_ancestor"
                    }
                    .into(),
                });
                descriptors.push(OwnedFd::from(fd));
            }
            layouts.push(json!({"head":head, "layers":layers}));
        }
        let grant = self
            .catalog
            .offer_writer_grant(&operation.operation_id, &input, execution)?;
        Ok(Reply {
            result: json!({"grant":grant,"block_sets":layouts}),
            table,
            descriptors,
            delivered: None,
        })
    }

    fn attach_writer_set(
        &mut self,
        request: &Request,
        execution: &Execution,
        descriptors: Vec<OwnedFd>,
    ) -> Result<Value> {
        let operation = self.catalog.matching_operation(request)?;
        let input: GrantRequest = request.payload()?;
        let grant = self
            .catalog
            .writer_grant(&input.grant_id)?
            .ok_or_else(|| Fault::new("E_NOT_FOUND", "writer grant does not exist"))?;
        if !grant.belongs_to(&operation.operation_id, execution) {
            return Err(Fault::new(
                "E_PERMISSION_DENIED",
                "writer grant belongs to another execution",
            ));
        }
        let reconcile = request.method == "ReconcileWriterSet";
        if reconcile {
            let set = self
                .catalog
                .writer_set(&grant.operation_id)?
                .ok_or_else(|| fence_unproven("recorded writer reservation is missing"))?;
            if descriptors.len() != set.heads.len() || descriptors.len() != request.fd_table.len() {
                return Err(fence_unproven(
                    "writer re-export requires every writable head",
                ));
            }
            for ((head, entry), fd) in set.heads.iter().zip(&request.fd_table).zip(descriptors) {
                if entry.role != "block_writer" || entry.resource_id != head.head_resource_id {
                    return Err(fence_unproven(
                        "writer re-export descriptor order or identity changed",
                    ));
                }
                let closure = self.catalog.block_closure(&head.head_resource_id)?;
                let expected = crate::blocks::open_object(&self.objects, &closure[0], true)?;
                prove_live_ofd(&expected, &File::from(fd))?;
            }
        } else if grant.state == "offered" && !self.reserved.contains_key(&grant.operation_id) {
            return Err(fence_unproven(
                "offered writer set must be reconciled after broker restart",
            ));
        }
        let attached =
            self.catalog
                .attach_writer_grant(&grant, input.expected_revision, reconcile)?;
        self.reserved.remove(&grant.operation_id);
        Ok(json!(attached))
    }

    fn writer_status(&self, id: &str) -> Result<Value> {
        let Some(set) = self.catalog.writer_set(id)? else {
            return Ok(
                json!({"operation_id":id,"heads":[],"state":"absent","revision":0,"writer_authority":false}),
            );
        };
        if let Some(grant) = self.catalog.grant_for_operation(id)? {
            return Ok(json!({
                "operation_id":id,"heads":set.heads,"state":grant.state,"revision":grant.revision,
                "writer_authority":grant.state=="attached","grant":grant
            }));
        }
        let state = if set.state == "reserved" && !self.reserved.contains_key(id) {
            "unknown"
        } else {
            &set.state
        };
        Ok(
            json!({"operation_id":id,"heads":set.heads,"state":state,"revision":set.revision,"writer_authority":false}),
        )
    }
}

fn required_operation_id(r: &Request) -> Result<&str> {
    r.operation_id
        .as_deref()
        .ok_or_else(|| Fault::invalid("operation_id is required"))
}

fn private_dir(path: &Path) -> io::Result<()> {
    if !path.exists() {
        DirBuilder::new().mode(0o700).create(path)?;
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "catalog directory must be private and owned by the broker",
        ));
    }
    Ok(())
}

fn process_lock(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.mode() & 0o077 != 0
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "lock file is not a private broker file",
        ));
    }
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

fn check_socket_parent(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let metadata = fs::symlink_metadata(parent)?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o022 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket parent must be broker-controlled",
        ));
    }
    Ok(())
}

fn check_socket_path(path: &Path) -> io::Result<()> {
    if let Ok(existing) = fs::symlink_metadata(path) {
        if !existing.file_type().is_socket() || existing.uid() != unsafe { libc::geteuid() } {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "socket path has a foreign entry",
            ));
        }
        match ipc::connect(path) {
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                fs::remove_file(path)?
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "worker control socket already in use",
                ))
            }
        }
    }
    Ok(())
}

fn serve(
    state: &Path,
    socket_path: &Path,
    socket_gid: Option<u32>,
    admin_uid: Option<u32>,
    private_network_peering_config: Option<PathBuf>,
    private_network_overlay_config: Option<PathBuf>,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    crate::worker_scope::configured_slice()?;
    let tiered_pressure = crate::lifecycle_controller::tiered_pressure()?;
    if tiered_pressure {
        crate::worker_scope::verify_pressure_scope()?;
    }
    if let Err(error) = fs::write("/proc/self/oom_score_adj", "-900") {
        eprintln!("Worker could not lower its OOM score: {error}");
    }
    check_socket_parent(socket_path)?;
    let address = SockAddr::unix(socket_path)?;
    let control_path = socket_path.with_extension("resourced.lock");
    if control_path == socket_path {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid socket filename").into());
    }
    let _socket_lock = process_lock(&control_path)?;
    check_socket_path(socket_path)?;
    private_dir(state)?;
    let _catalog_lock = process_lock(&state.join("catalog.lock"))?;
    let objects = state.join("objects");
    private_dir(&objects)?;
    let statepoints = state.join("statepoints");
    private_dir(&statepoints)?;
    let migration_intake = state.join("migration-receive");
    private_dir(&migration_intake)?;
    let network_namespaces = state.join("network-namespaces");
    private_dir(&network_namespaces)?;
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned();
    if boot.is_empty() {
        return Err(
            io::Error::new(io::ErrorKind::InvalidData, "Linux host boot ID is empty").into(),
        );
    }
    let session = token()?;
    let precopy_target = crate::machine_migration::precopy::TargetPrecopyStore::open(&statepoints)?;
    let capture_signal = crate::capture_wake::Wake::new()?;
    let mut closure_imports = crate::disk_closure_import::Actor::with_intake(&migration_intake, capture_signal.clone())?;
    closure_imports.set_precopy_store(precopy_target.clone());
    let operation_wake = crate::capture_wake::Wake::new()?;
    let mut worker = Worker {
        catalog: Catalog::open(&state.join("catalog.sqlite"), &boot, &session)?,
        last_gc_row: 0,
        native_signal: crate::native_operations::start(
            &state.join("catalog.sqlite"), &boot, operation_wake.clone(),
        )?,
        objects: File::open(objects)?,
        boot,
        admin_uid: admin_uid.unwrap_or_else(|| unsafe { libc::geteuid() }),
        permits: HashMap::new(),
        executions: HashMap::new(),
        launch_observations: HashMap::new(),
        lifecycle_requested: false,
        reserved: HashMap::new(),
        escrow: Escrow::default(),
        network: crate::network_runtime::NetworkRuntime::new(
            network_namespaces,
            private_network_peering_config,
            private_network_overlay_config.as_deref(),
        )?,
        activation: ActivationRuntime::default(),
        statepoints: StatePoints::new(statepoints.clone()).with_wake(capture_signal.clone()),
        forks: crate::managed_fork::Actor::new(capture_signal.clone()),
        lifecycle: Default::default(),
        resize: Default::default(),
        bucket: crate::bucket_online::Actor::new(),
        backup_closures: Default::default(),
        closure_imports,
        precopy_target,
    };
    worker.network.overlay().configure_catalog(&worker.catalog)?;
    worker
        .network
        .cleanup_namespace_pins(&worker.catalog)
        .map_err(|fault| io::Error::other(fault.message))?;
    worker
        .reconnect_native_endpoints()
        .map_err(|f| io::Error::other(f.message))?;
    crate::kernel_mm_anchor::reconcile(&worker.catalog)
        .map_err(|fault| io::Error::other(fault.message))?;
    worker
        .reconcile_statepoints()
        .map_err(|fault| io::Error::other(fault.message))?;

    let socket = ipc::new_socket()?;
    // Restrict the initial filesystem socket before applying an optional group.
    let previous = unsafe { libc::umask(0o177) };
    let bound = socket.bind(&address);
    unsafe { libc::umask(previous) };
    bound?;
    if admin_uid.is_some() || socket_gid.is_some() {
        std::os::unix::fs::chown(socket_path, admin_uid, socket_gid)?;
    }
    if socket_gid.is_some() {
        fs::set_permissions(socket_path, fs::Permissions::from_mode(0o660))?;
    }
    socket.listen(32)?;
    let maintenance_interval = Duration::from_secs(1);
    let guard_interval = if tiered_pressure { Duration::from_millis(250) } else { maintenance_interval };
    let capture_interval = Duration::from_millis(40);
    let mut capture_delay = capture_interval;
    let mut capture_burst = crate::capture_wake::Burst::default();
    let mut anchor_ready = false;
    let mut next_stop_check = Instant::now() + maintenance_interval;
    let mut next_guard_check = Instant::now();
    let mut next_capture_check = Instant::now();
    let mut next_bulk_check = Instant::now();
    let mut deferred = Vec::<DeferredReply>::new();
    let mut operation_waiters = crate::operation_wait::Waiters::default();
    let mut launch_watches = crate::managed_events::Watches::default();
    let mut prior_operation_changes = worker.catalog.db.total_changes();
    loop {
        let capture_notified = capture_signal.take()?;
        let activation_events = worker.activation.take_events()?;
        let activation_notified = !activation_events.is_empty();
        for operation in activation_events {
            if let Err(error) = worker.progress_activation_event(operation) {
                eprintln!("resourced target activation: {}", error.message);
            }
        }
        let capture_wakeup = std::mem::take(&mut worker.catalog.capture_wakeup)
            | capture_notified | std::mem::take(&mut anchor_ready);
        let capture_pass_started = Instant::now();
        if capture_wakeup || capture_pass_started >= next_capture_check {
            let forks = worker.forks
                .tick(&mut worker.catalog, &worker.objects, &mut worker.escrow, &mut worker.reserved, &worker.boot)
                .map_err(|fault| io::Error::other(fault.message))?;
            let points_active = worker.reconcile_statepoints()
                .map_err(|fault| io::Error::other(fault.message))?;
            let advanced = forks.advanced | std::mem::take(&mut worker.catalog.capture_wakeup);
            let now = Instant::now();
            let continued = capture_burst.has_progress();
            next_capture_check = if capture_burst.continue_after(advanced, capture_pass_started, now) {
                // Poll the control socket without waiting between durable
                // stages so a queued cancellation can be processed first.
                capture_delay = capture_interval;
                now
            } else if advanced {
                // Yield to queued control traffic without parking an already
                // advancing capture for the asynchronous retry interval.
                capture_delay = capture_interval;
                now + Duration::from_millis(1)
            } else if forks.active || points_active {
                capture_delay = if advanced || capture_wakeup || continued {
                    capture_interval
                } else {
                    (capture_delay * 2).min(Duration::from_millis(240))
                };
                now + capture_delay
            } else {
                capture_delay = capture_interval;
                now + maintenance_interval
            };
        }
        if (worker.backup_closures.active()
            || worker.closure_imports.active()
            || !deferred.is_empty())
            && (capture_notified || Instant::now() >= next_bulk_check)
        {
            // Complete admitted work independently of the client socket.
            // A failed, disconnected or stale reply cannot hold either lane.
            worker.backup_closures.reap(&mut worker.catalog);
            if let Some(point) = worker
                .closure_imports
                .reap(&mut worker.catalog, &worker.objects)
            {
                worker.statepoints.remember_imported_restore(point);
            }
            deferred.retain(|reply| match reply.progress(&mut worker) {
                Ok(pending) => pending,
                Err(error) => {
                    eprintln!("resourced bulk reply: {error}");
                    false
                }
            });
            next_bulk_check = Instant::now() + Duration::from_millis(50);
        }
        if std::mem::take(&mut worker.lifecycle_requested) || Instant::now() >= next_guard_check {
            if let Err(e) = worker.lifecycle.tick(&mut worker.catalog, &worker.boot) {
                eprintln!("resourced lifecycle controller: {} {}", e.code, e.message);
            }
            if tiered_pressure {
                let _ = worker.native_signal.try_send(());
                if let Err(error) = crate::native_operations::commit_expired_pressure_stops(&mut worker.catalog) {
                    eprintln!("resourced pressure stop commit: {error}");
                }
            }
            if let Err(error) = worker.reconcile_native_stops() {
                eprintln!("resourced native stop: {error}");
            }
            next_guard_check = Instant::now() + guard_interval;
        }
        if Instant::now() >= next_stop_check {
            worker.statepoints.expire_unissued_import();
            if let Err(error) = worker.reconcile_capture_source_exits() {
                eprintln!("resourced capture source recovery: {error}");
            }
            if let Err(error) = crate::kernel_mm_anchor::reconcile(&worker.catalog) {
                eprintln!("resourced Kernel CoW anchor recovery: {error}");
            }
            if let Err(error) = worker.recover_live_descriptors() {
                eprintln!("resourced native recovery: {error}");
            }
            if let Err(error) = worker.reconcile_managed_cpu_limits() {
                eprintln!("resourced managed CPU limit recovery: {error}");
            }
            if let Err(error) = worker.network.poll(&mut worker.catalog) {
                eprintln!("resourced private packet wake: {error}");
            }
            if let Err(error) = worker.resize.tick(&mut worker.catalog, &worker.boot) {
                eprintln!("resourced live resize: {error}");
            }
            if let Err(error) = worker.bucket.tick(&mut worker.catalog, &worker.objects, &worker.boot, worker.admin_uid) {
                eprintln!("resourced Bucket storage: {}", error.message);
            }
            if let Err(error) = worker.reconcile_failed_managed_targets() {
                eprintln!("resourced managed target failure recovery: {error}");
            }
            if let Err(error)=worker.reconcile_fork_cancellations() {
                eprintln!("resourced fork cancellation: {error}");
            }
            if let Err(error) = crate::managed_retirement::reconcile(&mut worker.catalog, &worker.objects) {
                eprintln!("resourced instance retirement: {error}");
            }
            if let Err(error) = worker.collect_unused_fork_ram() {
                eprintln!("resourced fork RAM collection: {error}");
            }
            if let Err(error) = worker.resume_gc() {
                eprintln!("resourced resource collection: {error}");
            }
            next_stop_check = Instant::now() + maintenance_interval;
        }
        let native_operation_changed = operation_wake.take()?;
        let operation_changes = worker.catalog.db.total_changes();
        let operation_changed = native_operation_changed || operation_changes != prior_operation_changes;
        operation_waiters.progress(&worker.catalog, operation_changed);
        if operation_changed || capture_notified || activation_notified {
            launch_watches.notify();
        }
        prior_operation_changes = operation_changes;
        let mut pending = vec![
            libc::pollfd { fd: socket.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: capture_signal.fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: operation_wake.fd(), events: libc::POLLIN, revents: 0 },
        ];
        let first_anchor_fd = pending.len();
        pending.extend(worker.forks.import_fds());
        let end_anchor_fd = pending.len();
        pending.extend(worker.activation.events().map(|event| libc::pollfd {
            fd: event.fd(), events: libc::POLLIN, revents: 0,
        }));
        let maintenance_due = next_stop_check.min(next_capture_check).min(next_guard_check);
        let deadline = if worker.backup_closures.active()
            || worker.closure_imports.active()
            || !deferred.is_empty()
        {
            maintenance_due.min(next_bulk_check)
        } else {
            maintenance_due
        };
        let deadline = operation_waiters.deadline().map_or(deadline, |due| deadline.min(due));
        let now = Instant::now();
        let wait = if next_capture_check <= now {
            0
        } else {
            deadline.saturating_duration_since(now).as_millis().max(1) as i32
        };
        match unsafe { libc::poll(pending.as_mut_ptr(), pending.len() as libc::nfds_t, wait) } {
            0 => continue,
            result if result < 0 => {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error.into());
            }
            _ => (),
        }
        anchor_ready = pending[first_anchor_fd..end_anchor_fd].iter().any(|fd| fd.revents != 0);
        if pending[0].revents & libc::POLLIN == 0 {
            continue;
        }
        let (client, _) = match socket.accept() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if let Err(error) = serve_packet(&mut worker, client, &mut deferred, &mut operation_waiters, &mut launch_watches) {
            eprintln!("resourced connection: {error}");
        }
    }
}

const MAX_DEFERRED_BULK: usize = 8;
const RESERVED_BULK_RELEASES: usize = 2;

struct DeferredReply {
    socket: Socket,
    request: Request,
    peer: libc::ucred,
    descriptors: Vec<OwnedFd>,
}

impl DeferredReply {
    fn progress(&self, worker: &mut Worker) -> io::Result<bool> {
        // Retain the original reply so the wire contract remains synchronous
        // for callers. Actor publication advances independently of this reply.
        let descriptors = self
            .descriptors
            .iter()
            .map(OwnedFd::try_clone)
            .collect::<io::Result<Vec<_>>>()?;
        let result = worker.packet(&self.request, self.peer, descriptors);
        if result
            .as_ref()
            .is_err_and(|fault| fault.code == crate::bulk_work::DEFERRED)
        {
            return Ok(true);
        }
        send_worker_reply(worker, &self.socket, &self.request.request_id, result)?;
        Ok(false)
    }
}

fn serve_packet(
    worker: &mut Worker,
    socket: Socket,
    deferred: &mut Vec<DeferredReply>,
    operation_waiters: &mut crate::operation_wait::Waiters,
    launch_watches: &mut crate::managed_events::Watches,
) -> io::Result<()> {
    let peer = ipc::peer(&socket)?;
    ipc::set_timeout(&socket)?;
    let (request, descriptors) = match ipc::receive_packet(&socket).and_then(|packet| {
        serde_json::from_slice::<Request>(&packet.body)
            .map(|request| (request, packet.descriptors))
            .map_err(|e| Fault::invalid(e.to_string()))
    }) {
        Ok(parsed) => parsed,
        Err(error) => return send_fault(&socket, error.response(None)),
    };
    let admin = peer.uid == worker.admin_uid || peer.uid == unsafe { libc::geteuid() };
    if request.method == crate::operation_wait::METHOD {
        return operation_waiters.add(&worker.catalog, socket, request, descriptors.is_empty(), admin);
    }
    if request.method == crate::managed_events::METHOD {
        return launch_watches.subscribe(socket, request, admin, descriptors.is_empty());
    }
    let step = request.payload["request"]["step"].as_str();
    let release = matches!(
        request.method.as_str(),
        "ReleaseBackupClosure" | "ReleaseImmutableClosure"
    ) || request.method == "MachineMigrationStep"
        && matches!(step, Some("abort_target" | "finalize_target"));
    let bulk = release
        || matches!(
            request.method.as_str(),
            "PrepareBackupClosure" | "ImportImmutableClosure"
        )
        || request.method == "MachineMigrationStep" && matches!(step, Some("prepare_target" | "prewarm_target"));
    if bulk && descriptors.len() <= 1 {
        let capacity = MAX_DEFERRED_BULK + if release { RESERVED_BULK_RELEASES } else { 0 };
        if deferred.len() >= capacity {
            return send_fault(
                &socket,
                crate::bulk_work::busy().response(Some(&request.request_id)),
            );
        }
        // A client that stops reading cannot stall the control loop when its
        // bulk result, including any descriptor, is ready to send.
        socket.set_nonblocking(true)?;
        let reply = DeferredReply {
            socket,
            request,
            peer,
            descriptors,
        };
        if reply.progress(worker)? {
            deferred.push(reply);
        }
        return Ok(());
    }
    let result = worker.packet(&request, peer, descriptors);
    send_worker_reply(worker, &socket, &request.request_id, result)
}

fn send_worker_reply(
    worker: &mut Worker,
    socket: &Socket,
    request_id: &str,
    result: Result<Reply>,
) -> io::Result<()> {
    let response = match result {
        Ok(reply) => {
            let mut message =
                json!({"protocol":PROTOCOL,"request_id":request_id,"result":reply.result});
            if !reply.table.is_empty() {
                message["fd_table"] = json!(reply.table);
            }
            let serialized = message.to_string();
            if serialized.len() <= ipc::MAX_PACKET {
                ipc::send_packet(socket, serialized.as_bytes(), &reply.descriptors)?;
                if let Some((id, count)) = reply.delivered {
                    worker
                        .catalog
                        .delivered(&id, count)
                        .map_err(io::Error::other)?;
                }
                return Ok(());
            }
            Fault::new("E_RESOURCE_LIMIT", "response exceeds transport limit")
                .response(Some(request_id))
        }
        Err(error) => error.response(Some(request_id)),
    };
    send_fault(socket, response)
}

fn send_fault(socket: &Socket, response: Value) -> io::Result<()> {
    let serialized = response.to_string();
    if serialized.len() > ipc::MAX_PACKET {
        return ipc::send(
            socket,
            Fault::new("E_RESOURCE_LIMIT", "response exceeds transport limit")
                .response(response["request_id"].as_str())
                .to_string()
                .as_bytes(),
        );
    }
    ipc::send(socket, serialized.as_bytes())
}

pub fn run() -> std::result::Result<(), Box<dyn std::error::Error>> {
    match Cli::parse().command {
        Command::Serve {
            state_dir,
            socket,
            socket_gid,
            admin_uid,
            private_network_peering_config,
            private_network_overlay_config,
        } => serve(
            &state_dir,
            &socket,
            socket_gid,
            admin_uid,
            private_network_peering_config,
            private_network_overlay_config,
        ),
        Command::RecoverBackupClosure {archive,manifest_digest,bundle_digest,state_reader_id,output,bundle_manifest,executable_sha256} => {
            let registered_bundle=bundle_manifest.as_deref().zip(executable_sha256.as_deref());
            let receipt = crate::backup_closure::restore(&archive, &manifest_digest, &bundle_digest, &state_reader_id, output.as_deref(),registered_bundle)?;
            println!("{}",receipt);
            Ok(())
        }
        Command::Call { socket } => {
            let mut bytes = Vec::new();
            io::stdin()
                .take((ipc::MAX_PACKET + 1) as u64)
                .read_to_end(&mut bytes)?;
            let client = ipc::connect(&socket)?;
            ipc::send(&client, &bytes)?;
            let response = ipc::receive(&client)?;
            println!("{}", std::str::from_utf8(&response)?);
            if let Some(error) = serde_json::from_slice::<Value>(&response)?.get("error") {
                return Err(io::Error::other(format!("worker returned {}", error["code"])).into());
            }
            Ok(())
        }
    }
}
