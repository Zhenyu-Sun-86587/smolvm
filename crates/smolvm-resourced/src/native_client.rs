//! Typed Worker operations used by the local Serve and registered VMM processes.
use crate::client::{OperationReceipt, QueryError};
pub use crate::admission::StorageFloor;
pub use crate::ipc::Expected as ExecutionRef;
use crate::ipc::{self, valid_digest, valid_id, PROTOCOL};
use crate::network_client::{TapLease, WorkerNetworkScope};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::Path;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Submission {
    pub operation_id: String,
    pub request_digest: String,
    pub expected: ExecutionRef,
    pub kind: String,
    #[serde(default = "empty")]
    pub parameters: Value,
}
fn empty() -> Value {
    json!({})
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Cancellation {
    pub request_digest: String,
    pub expected: ExecutionRef,
    pub expected_revision: i64,
}

#[derive(Serialize, Deserialize)]
pub struct Binding {
    pub instance_id: String,
    pub incarnation_id: Option<String>,
    pub execution_epoch: i64,
    pub active_operation_id: Option<String>,
}
impl Binding {
    pub fn expected(&self) -> ExecutionRef {
        ExecutionRef {
            instance_id: self.instance_id.clone(),
            incarnation_id: self.incarnation_id.clone(),
            execution_epoch: self.execution_epoch,
        }
    }
}
pub struct Client<'a> {
    pub socket: &'a Path,
    pub bundle: &'a str,
}

pub struct ManagedLaunchWatch {
    socket: socket2::Socket,
    pub event: crate::LaunchEvent,
}

impl ManagedLaunchWatch {
    pub fn connection(&self) -> RawFd {
        self.socket.as_raw_fd()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductVolumeMutation {
    pub operation_id: String,
    pub request_digest: String,
    pub volume_id: String,
    pub owner_id: String,
    pub expected_revision: i64,
    pub command: Value,
}
pub struct ManagedLaunchDisks {
    pub sets: Vec<crate::managed::DiskSet>,
    pub files: BTreeMap<String, OwnedFd>,
    pub ranges: BTreeMap<String, (u64, OwnedFd)>,
    pub storage_floor: Option<StorageFloor>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Launch {
    pub operation_id: String,
    pub request_digest: String,
    pub execution: ExecutionRef,
}

#[derive(Deserialize)]
struct Permit {
    launch_permit: String,
}
fn fault(code: &str, msg: impl ToString) -> QueryError {
    QueryError {
        code: code.into(),
        message: msg.to_string(),
    }
}

fn boot_environment_error(error: QueryError) -> QueryError {
    match error.code.as_str() {
        "E_CAPABILITY_UNSUPPORTED" | "E_PROTOCOL_UNSUPPORTED" => fault("E_BOOT_ENVIRONMENT_UNSUPPORTED", "Worker does not support boot environment delivery"),
        _ => error,
    }
}

fn sealed_bytes(fd: OwnedFd, size: &Value, limit: u64) -> Result<Vec<u8>, QueryError> {
    use std::io::Read;
    use std::os::fd::AsRawFd;

    let protocol = || fault("E_PROTOCOL_UNSUPPORTED", "invalid captured memory descriptor");
    let size = size.as_u64().filter(|size| *size > 0 && *size <= limit).ok_or_else(protocol)?;
    let file = std::fs::File::from(fd);
    let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
    let required = libc::F_SEAL_WRITE | libc::F_SEAL_SEAL | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK;
    if seals < 0
        || seals & required != required
        || file.metadata().map_err(|e| fault("E_HOST_IO", e))?.len() != size
    {
        return Err(protocol());
    }
    let mut value = Vec::new();
    file.take(size).read_to_end(&mut value).map_err(|e| fault("E_HOST_IO", e))?;
    if value.len() as u64 != size {
        return Err(protocol());
    }
    Ok(value)
}

impl Client<'_> {
    pub fn register_bundle(&self, exe_hash: &str) -> Result<(), QueryError> {
        let r: Value = self.call(
            "RegisterBundle",
            None,
            None,
            json!({"executable_sha256":exe_hash}),
        )?;
        if r["bundle_digest"] != self.bundle || r["executable_sha256"] != exe_hash {
            return Err(fault("E_PROTOCOL_UNSUPPORTED", "wrong registered bundle"));
        }
        Ok(())
    }
    pub fn begin_launch(
        &self,
        prior: &ExecutionRef,
        launch: &Launch,
    ) -> Result<OperationReceipt, QueryError> {
        let begin = || {
            self.receipt(
                "BeginOperation",
                &launch.operation_id,
                &launch.request_digest,
                prior,
                json!({"kind":"launch"}),
            )
        };
        self.recover_and_retry(begin)
    }
    fn recover_and_retry<T>(
        &self,
        perform: impl Fn() -> Result<T, QueryError>,
    ) -> Result<T, QueryError> {
        match perform() {
            Err(e) if e.code == "E_RECOVERING" => {
                let health: Value = self.call("Health", None, None, empty())?;
                let session = health["broker_session_id"]
                    .as_str()
                    .ok_or_else(|| fault("E_PROTOCOL_UNSUPPORTED", "missing recovery session"))?;
                let _: Value = self.call(
                    "CompleteRecovery",
                    None,
                    None,
                    json!({"broker_session_id":session}),
                )?;
                perform()
            }
            outcome => outcome,
        }
    }
    pub fn issue_permit(&self, launch: &Launch, pid: i32, uid: u32) -> Result<String, QueryError> {
        let permit: Permit = self.call(
            "IssueLaunchPermit",
            Some(&launch.execution),
            Some((&launch.operation_id, &launch.request_digest)),
            json!({"pid":pid,"uid":uid}),
        )?;
        Ok(permit.launch_permit)
    }
    pub fn managed_launch_claimed(&self, launch: &Launch) -> Result<bool, QueryError> {
        #[derive(Deserialize)]
        struct Claim {
            claimed: bool,
        }
        let claim: Claim = self.call(
            "CheckManagedLaunch",
            Some(&launch.execution),
            Some((&launch.operation_id, &launch.request_digest)),
            empty(),
        )?;
        Ok(claim.claimed)
    }
    pub fn register(&self, launch: &Launch, permit: &str) -> Result<(), QueryError> {
        let r: Value = self.call(
            "RegisterExecution",
            Some(&launch.execution),
            Some((&launch.operation_id, &launch.request_digest)),
            json!({"launch_permit":permit}),
        )?;
        let execution = &r["execution"];
        if execution["pid"] != std::process::id()
            || execution["uid"] != unsafe { libc::geteuid() }
            || execution["bundle_digest"] != self.bundle
            || execution["instance_id"] != launch.execution.instance_id
            || execution["incarnation_id"].as_str() != launch.execution.incarnation_id.as_deref()
            || execution["execution_epoch"] != launch.execution.execution_epoch
        {
            return Err(fault(
                "E_PROTOCOL_UNSUPPORTED",
                "wrong registered execution",
            ));
        }
        Ok(())
    }
    pub fn bind_control(&self, launch: &Launch, path: &Path) -> Result<(), QueryError> {
        let r: Value = self.call(
            "BindNativeControl",
            Some(&launch.execution),
            None,
            json!({"control_socket":path}),
        )?;
        if r["execution"]["incarnation_id"].as_str() != launch.execution.incarnation_id.as_deref()
            || r["inventory"]["protocol"] != "CaptureControl/1"
        {
            return Err(fault(
                "E_PROTOCOL_UNSUPPORTED",
                "wrong native control binding",
            ));
        }
        Ok(())
    }
    pub fn fence_exit(&self, expected: &ExecutionRef) -> Result<(), QueryError> {
        let r: Value = self.call("FinalizeExecutionExit", Some(expected), None, empty())?;
        if r["incarnation_id"].as_str() != expected.incarnation_id.as_deref()
            || r["phase"] != "exited"
        {
            return Err(fault(
                "E_FENCE_UNPROVEN",
                "Worker could not confirm execution exit",
            ));
        }
        Ok(())
    }
    pub fn finish_launch(
        &self,
        launch: &Launch,
        binding: &ExecutionRef,
        abort: bool,
        revision: i64,
    ) -> Result<(), QueryError> {
        let r: OperationReceipt = self.call(
            "FinishOperation",
            Some(binding),
            Some((&launch.operation_id, &launch.request_digest)),
            json!({"abort":abort,"expected_revision":revision}),
        )?;
        if r.operation_id != launch.operation_id
            || r.request_digest != launch.request_digest
            || r.bundle_digest != self.bundle
            || r.phase != if abort { "ABORTED" } else { "COMPLETED" }
        {
            return Err(fault("E_PROTOCOL_UNSUPPORTED", "wrong launch decision"));
        }
        Ok(())
    }
    fn call<T: DeserializeOwned>(
        &self,
        method: &str,
        expected: Option<&ExecutionRef>,
        id: Option<(&str, &str)>,
        payload: Value,
    ) -> Result<T, QueryError> {
        let (result, table, fds) = self.exchange(method, expected, id, payload)?;
        if !table.is_empty() || !fds.is_empty() {
            return Err(fault(
                "E_PROTOCOL_UNSUPPORTED",
                "unexpected Worker descriptors",
            ));
        }
        Ok(result)
    }
    fn exchange<T: DeserializeOwned>(
        &self,
        method: &str,
        expected: Option<&ExecutionRef>,
        id: Option<(&str, &str)>,
        payload: Value,
    ) -> Result<(T, Vec<ipc::FdEntry>, Vec<OwnedFd>), QueryError> {
        self.exchange_with_socket(method, expected, id, payload)
            .map(|(result, table, fds, _)| (result, table, fds))
    }

    fn exchange_with_socket<T: DeserializeOwned>(
        &self,
        method: &str,
        expected: Option<&ExecutionRef>,
        id: Option<(&str, &str)>,
        payload: Value,
    ) -> Result<(T, Vec<ipc::FdEntry>, Vec<OwnedFd>, socket2::Socket), QueryError> {
        if !self.socket.is_absolute() || !valid_digest(self.bundle) {
            return Err(fault(
                "E_INVALID_REQUEST",
                "invalid Worker endpoint or bundle",
            ));
        }
        if id.is_some_and(|(id, digest)| !valid_id(id) || !valid_digest(digest)) {
            return Err(fault("E_INVALID_REQUEST", "invalid operation identity"));
        }
        let packet = json!({"protocol":PROTOCOL,"request_id":method,"method":method,"route_id":"deep","bundle_digest":self.bundle,"expected":expected,
            "operation_id":id.map(|v|v.0),"request_digest":id.map(|v|v.1),"payload":payload});
        let bytes = serde_json::to_vec(&packet).map_err(|e| fault("E_INVALID_REQUEST", e))?;
        if bytes.len() > ipc::MAX_PACKET {
            return Err(fault(
                "E_RESOURCE_LIMIT",
                "Worker request exceeds packet limit",
            ));
        }
        let transport = |e| fault("E_RESOURCED_UNAVAILABLE", e);
        let socket = ipc::connect(self.socket).map_err(transport)?;
        // Disk reattachment and volume mutation can hash a complete backing.
        let seconds = match method {
            "QueryKernelCowBoot" | "QueryBootEnvironment" => 1,
            "AckBootEnvironment" => 2,
            "ApplyProductVolume" => 120,
            "AcquireManagedLaunchDisks" => 90,
            _ => 20,
        };
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(seconds)))
            .map_err(transport)?;
        if ipc::peer(&socket).map_err(transport)?.uid != 0 {
            return Err(fault(
                "E_PERMISSION_DENIED",
                "native operations require the privileged Worker endpoint",
            ));
        }
        ipc::send(&socket, &bytes).map_err(transport)?;
        let raw = ipc::receive_packet(&socket)
            .map_err(|e| fault(e.code, format!("{method}: {}", e.message)))?;
        #[derive(Deserialize)]
        struct Answer<T> {
            protocol: String,
            request_id: Option<String>,
            result: Option<T>,
            error: Option<QueryError>,
            #[serde(default)]
            fd_table: Vec<ipc::FdEntry>,
        }
        let reply: Answer<T> =
            serde_json::from_slice(&raw.body).map_err(|e| fault("E_PROTOCOL_UNSUPPORTED", e))?;
        if reply.protocol != PROTOCOL || reply.request_id.as_deref() != Some(method) {
            return Err(fault(
                "E_PROTOCOL_UNSUPPORTED",
                "wrong Worker response envelope",
            ));
        }
        match (reply.result, reply.error) {
            (Some(result), None)
                if reply.fd_table.len() == raw.descriptors.len()
                    && reply
                        .fd_table
                        .iter()
                        .enumerate()
                        .all(|(i, e)| i == e.index && valid_id(&e.resource_id)) =>
            {
                Ok((result, reply.fd_table, raw.descriptors, socket))
            }
            (None, Some(error)) => Err(error),
            _ => Err(fault("E_PROTOCOL_UNSUPPORTED", "invalid Worker result")),
        }
    }
    pub fn watch_managed_launches(&self) -> Result<ManagedLaunchWatch, QueryError> {
        let (_, table, mut fds, socket) = self.exchange_with_socket::<Value>(
            crate::managed_events::METHOD, None, None, empty(),
        )?;
        if table.len() != 1 || table[0].resource_id != "managed-launch-events" || table[0].role != "event" {
            return Err(fault("E_PROTOCOL_UNSUPPORTED", "invalid managed launch watch descriptor"));
        }
        Ok(ManagedLaunchWatch { socket, event: crate::LaunchEvent::from_fd(fds.remove(0)) })
    }
    pub fn native_resources(&self, expected: &ExecutionRef) -> Result<Value, QueryError> {
        self.call("QueryNativeResources", Some(expected), None, empty())
    }
    pub fn kernel_cow_boot(&self) -> Result<smolvm_runtime_protocol::Capability, QueryError> {
        self.call("QueryKernelCowBoot", None, None, empty())
    }
    pub fn submit_resize(&self, input: &Submission) -> Result<OperationReceipt, QueryError> {
        self.recover_and_retry(|| self.receipt("SubmitNativeResize", &input.operation_id,
            &input.request_digest, &input.expected, input.parameters.clone()))
    }
    pub fn submit_fork(&self, input: &Submission) -> Result<OperationReceipt, QueryError> {
        self.recover_and_retry(|| {
            self.receipt(
                if matches!(input.kind.as_str(),"independent_fork"|"fork_batch") {"SubmitManagedFork"} else {"SubmitManagedStatePoint"},
                &input.operation_id,
                &input.request_digest,
                &input.expected,
                json!({"kind":input.kind,"parameters":input.parameters}),
            )
        })
    }
    pub fn managed_submit(&self, input: &Submission) -> Result<OperationReceipt, QueryError> {
        self.recover_and_retry(|| {
            self.receipt(
                "SubmitManagedLaunch",
                &input.operation_id,
                &input.request_digest,
                &input.expected,
                input.parameters.clone(),
            )
        })
    }
    pub fn boot_environment(&self) -> Result<Value, QueryError> {
        self.call("QueryBootEnvironment", None, None, empty()).map_err(boot_environment_error)
    }
    pub fn submit_boot_environment(&self, input: &Submission, attempt: &crate::boot_environment::Attempt) -> Result<OperationReceipt, QueryError> {
        self.recover_and_retry(|| self.receipt("SubmitBootEnvironment", &input.operation_id,
            &input.request_digest, &input.expected, json!({"machine":input.parameters,"environment":attempt})))
            .map_err(boot_environment_error)
    }
    pub fn query_migration_boot_environment(
        &self,
        operation: &str,
        digest: &str,
        expected: &ExecutionRef,
        attempt: &crate::boot_environment::Attempt,
    ) -> Result<OperationReceipt, QueryError> {
        self.receipt("QueryMigrationBootEnvironment", operation, digest, expected, json!(attempt))
            .map_err(boot_environment_error)
    }

    pub fn acknowledge_boot_environment(&self, launch: &Launch, revision: crate::boot_environment::Revision) -> Result<(), QueryError> {
        let reply: Value = self.call("AckBootEnvironment", Some(&launch.execution),
            Some((&launch.operation_id, &launch.request_digest)), json!(revision))?;
        if reply["applied"] != true {
            return Err(fault("E_PROTOCOL_UNSUPPORTED", "invalid boot environment acknowledgement"));
        }
        Ok(())
    }
    pub fn managed_pending(&self, serve: &str) -> Result<Vec<crate::managed::Plan>, QueryError> {
        self.call(
            "PendingManagedLaunches",
            None,
            None,
            json!({"serve_instance":serve}),
        )
    }
    pub fn migration_preparations(&self, serve: &str) -> Result<Vec<crate::migration_preparation::Preparation>, QueryError> {
        self.call("PendingFencedMigrationLaunches", None, None, json!({"serve_instance":serve}))
    }
    pub fn submit_state_restore(&self, input: &Submission) -> Result<OperationReceipt, QueryError> {
        self.recover_and_retry(|| {
            self.receipt(
                "SubmitManagedStateRestore",
                &input.operation_id,
                &input.request_digest,
                &input.expected,
                input.parameters.clone(),
            )
        })
    }
    pub fn prepare_state_restore(
        &self,
        launch: &Launch,
        scope: &ExecutionRef,
    ) -> Result<bool, QueryError> {
        let value: Value = self.call(
            "PrepareManagedStateRestore",
            Some(scope),
            Some((&launch.operation_id, &launch.request_digest)),
            empty(),
        )?;
        Ok(value["phase"] == "prepared")
    }
    pub fn fork_memory(
        &self,
        plan: &crate::managed::Plan,
        restore: &crate::managed::Restore,
    ) -> Result<ForkMemory, QueryError> {
        let launch = &plan.launch;
        let expected = Some(&launch.execution);
        let intent = Some((launch.operation_id.as_str(), launch.request_digest.as_str()));
        let protocol = || fault("E_PROTOCOL_UNSUPPORTED", "invalid captured memory receipt");
        let (meta, table, mut files): (Value, _, _) =
            self.exchange("AcquireManagedForkMetadata", expected, intent, empty())?;
        if meta["capture_id"] != restore.capture_id
            || files.len() != 2
            || table.len() != 2
            || table[0].role != "checkpoint"
            || table[1].role != "ram_descriptor"
            || table.iter().any(|f| f.resource_id != restore.capture_id)
        {
            return Err(protocol());
        }
        let descriptor = sealed_bytes(
            files.pop().ok_or_else(protocol)?,
            &meta["descriptor_bytes"],
            4 << 20,
        )?;
        let checkpoint = sealed_bytes(
            files.pop().ok_or_else(protocol)?,
            &meta["checkpoint_bytes"],
            64 << 20,
        )?;
        let json: Value = serde_json::from_slice(&descriptor).map_err(|_| protocol())?;
        let ordered: Vec<_> = json["backing_sizes"]
            .as_object()
            .ok_or_else(protocol)?
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        if ordered.is_empty() || ordered.len() > 512 {
            return Err(protocol());
        }
        let lease_id = crate::managed::key(&launch.operation_id, "ram-lease", 0);
        let mut ram = Vec::new();
        while ram.len() < ordered.len() {
            let offset = ram.len();
            let (batch,table,fds):(Value,_,_)=self.exchange("AcquireResourceLease",expected,intent,json!({"lease_id":lease_id,"resource_id":restore.capture_id,"access":"ro","offset":offset}))?;
            if batch["lease"]["lease_id"] != lease_id
                || batch["lease"]["resource_id"] != restore.capture_id
                || batch["offset"] != offset
                || batch["total"] != ordered.len()
                || fds.is_empty()
                || table.len() != fds.len()
                || offset + fds.len() > ordered.len()
                || table.iter().enumerate().any(|(i, f)| {
                    f.index != i
                        || f.resource_id != ordered[offset + i]
                        || f.role != "immutable_backing"
                })
            {
                return Err(protocol());
            }
            ram.extend(fds);
        }
        let ack: Value = self.call(
            "AckAttached",
            expected,
            intent,
            json!({"lease_id":lease_id,"expected_revision":1}),
        )?;
        if ack["state"] != "attached" || ack["lease_id"] != lease_id {
            return Err(protocol());
        }
        Ok(ForkMemory {
            descriptor,
            checkpoint,
            ram,
            authority: self.restore_authority(launch, restore)?,
        })
    }

    pub fn kernel_fork_memory(
        &self,
        launch: &Launch,
        restore: &crate::managed::Restore,
        permit: &str,
    ) -> Result<KernelForkMemory, QueryError> {
        let protocol = || fault("E_PROTOCOL_UNSUPPORTED", "invalid Kernel CoW import receipt");
        let (meta, table, files): (Value, _, _) = self.exchange(
            "AcquireManagedKernelCow",
            Some(&launch.execution),
            Some((&launch.operation_id, &launch.request_digest)),
            json!({"launch_permit":permit}),
        )?;
        if meta["capture_id"] != restore.capture_id
            || table.len() != 2
            || table[0].role != "kernel_mm_anchor"
            || table[1].role != "checkpoint"
            || table.iter().any(|entry| entry.resource_id != restore.capture_id)
        {
            return Err(protocol());
        }
        let [donor, checkpoint] = files.try_into().map_err(|_| protocol())?;
        let regions = serde_json::from_value::<Vec<_>>(meta["regions"].clone()).map_err(|_| protocol())?;
        smolvm_runtime_protocol::kernel_cow::packed_size(&regions).map_err(|_| protocol())?;
        Ok(KernelForkMemory {
            donor,
            regions,
            checkpoint: sealed_bytes(checkpoint, &meta["checkpoint_bytes"], 64 << 20)?,
        })
    }

    pub fn restore_authority(
        &self,
        launch: &Launch,
        restore: &crate::managed::Restore,
    ) -> Result<TargetAuthority, QueryError> {
        let protocol = || fault("E_PROTOCOL_UNSUPPORTED", "invalid Worker restore authority");
        let expected = Some(&launch.execution);
        let intent = Some((launch.operation_id.as_str(), launch.request_digest.as_str()));
        let resource = restore
            .durable
            .as_ref()
            .map_or(restore.capture_id.as_str(), |point| {
                &point.representation_id
            });
        let (offer, table, fds) = match self.exchange::<Value>(
            "AcquireManagedForkAuthority", expected, intent, empty(),
        ) {
            Ok(packet) => packet,
            Err(error) if error.code == "E_CAPABILITY_UNSUPPORTED" => {
                let ready: Value = self.call("PrepareManagedForkAuthority", expected, intent, empty())?;
                let (offer, table, fds): (Value, _, _) = self.exchange(
                    "AcquireTargetAuthority", expected, intent, json!({"expected_revision":ready["revision"]}),
                )?;
                if ready["context_digest"] != offer["context_digest"] {
                    return Err(protocol());
                }
                (offer, table, fds)
            }
            Err(error) => return Err(error),
        };
        let scope = launch.execution.incarnation_id.as_deref();
        if !matches!(table.as_slice(), [authority] | [authority, _] if authority.role == "target_authority")
            || table.iter().any(|entry| Some(entry.resource_id.as_str()) != scope)
            || table.get(1).is_some_and(|entry| entry.role != "target_event")
            || offer["binding"]["input"]["capture_resource_id"] != resource
            || offer["binding"]["input"]["capture_anchor"] != restore.anchor
            || offer["binding"]["input"]["helper_digest"] != restore.helper_digest
        {
            return Err(protocol());
        }
        let mut context = [0; 32];
        hex::decode_to_slice(
            offer["context_digest"].as_str().ok_or_else(protocol)?,
            &mut context,
        )
        .map_err(|_| protocol())?;
        let mut anchor = [0; 16];
        hex::decode_to_slice(&restore.anchor, &mut anchor).map_err(|_| protocol())?;
        let mut fds = fds.into_iter();
        Ok(TargetAuthority {
            context,
            anchor,
            authority: fds.next().ok_or_else(protocol)?,
            event: fds.next(),
        })
    }
    pub fn progress_fork_target(&self, launch: &Launch) -> Result<bool, QueryError> {
        let v: Value = self.call(
            "ProgressManagedForkTarget",
            Some(&launch.execution),
            Some((&launch.operation_id, &launch.request_digest)),
            empty(),
        )?;
        if v["execution"]["incarnation_id"].as_str() != launch.execution.incarnation_id.as_deref()
            || v["execution"]["execution_epoch"] != launch.execution.execution_epoch
        {
            return Err(fault("E_STALE_EXECUTION", "fork target changed"));
        }
        Ok(v["phase"] == "released")
    }

    pub fn prepare_managed_network(
        &self,
        prior: &ExecutionRef,
        plan: &crate::managed::Plan,
    ) -> Result<Option<WorkerNetworkScope>, QueryError> {
        let Some(attachment_id) = plan.network_attachment_id() else {
            return Ok(None);
        };
        let launch = &plan.launch;
        let lease: TapLease = self.call(
            "PrepareManagedLaunchNetwork",
            Some(prior),
            Some((&launch.operation_id, &launch.request_digest)),
            empty(),
        )?;
        let incarnation = launch
            .execution
            .incarnation_id
            .clone()
            .filter(|id| valid_id(id));
        if lease.attachment.attachment_id != attachment_id
            || lease.attachment.schema != "NetworkAttachment/1"
            || lease.route_id != "deep"
            || lease.bundle_digest != self.bundle
            || lease.operation_id != launch.operation_id
            || lease.instance_id != launch.execution.instance_id
            || lease.state != "quarantined"
            || lease.gate != "closed"
            || lease.revision < 1
            || !valid_id(&lease.lease_id)
            || lease.incarnation_id.is_some()
            || lease.execution_epoch.is_some()
        {
            return Err(fault(
                "E_PROTOCOL_UNSUPPORTED",
                "incorrect network preparation",
            ));
        }
        Ok(Some(WorkerNetworkScope {
            socket: self.socket.into(),
            bundle_digest: self.bundle.into(),
            operation_id: launch.operation_id.clone(),
            request_digest: launch.request_digest.clone(),
            instance_id: launch.execution.instance_id.clone(),
            incarnation_id: incarnation
                .ok_or_else(|| fault("E_INVALID_REQUEST", "missing launch incarnation"))?,
            execution_epoch: launch.execution.execution_epoch,
            attachment_id,
        }))
    }

    pub fn fence_managed_network(&self, plan: &crate::managed::Plan) -> Result<(), QueryError> {
        let Some(attachment_id) = plan.network_attachment_id() else {
            return Ok(());
        };
        let launch = &plan.launch;
        let expected = ExecutionRef {
            instance_id: launch.execution.instance_id.clone(),
            incarnation_id: None,
            execution_epoch: launch.execution.execution_epoch - 1,
        };
        let result: Result<Value, _> = self.call(
            "FenceNetworkAttachment",
            Some(&expected),
            Some((&launch.operation_id, &launch.request_digest)),
            json!({"attachment_id":attachment_id}),
        );
        match result {
            Ok(result) if result["fenced"] == true => Ok(()),
            Ok(_) => Err(fault("E_PROTOCOL_UNSUPPORTED", "incorrect network fence")),
            Err(error) if error.code == "E_NOT_FOUND" => Ok(()),
            Err(error) => Err(error),
        }
    }
    pub fn managed_disks(
        &self,
        plan: &crate::managed::Plan,
        storage_floor_v1: bool,
    ) -> Result<ManagedLaunchDisks, QueryError> {
        #[derive(Deserialize)]
        struct Disks {
            devices: Vec<crate::managed::DiskSet>,
            incarnation_id: String,
            execution_epoch: i64,
            grant: Option<Value>,
            #[serde(default)]
            bucket_ranges: BTreeMap<String, u64>,
            #[serde(default)]
            storage_floor: Option<StorageFloor>,
        }
        let launch = &plan.launch;
        let (packet, table, fds): (Disks, _, _) = self.exchange(
            "AcquireManagedLaunchDisks",
            Some(&launch.execution),
            Some((&launch.operation_id, &launch.request_digest)),
            json!({"storage_floor_v1":storage_floor_v1}),
        )?;
        let protocol = || {
            fault(
                "E_PROTOCOL_UNSUPPORTED",
                "received a different managed disk set",
            )
        };
        if Some(&packet.incarnation_id) != launch.execution.incarnation_id.as_ref()
            || packet.execution_epoch != launch.execution.execution_epoch
            || !packet
                .devices
                .iter()
                .map(|set| &set.device)
                .eq(plan.devices.iter())
        {
            return Err(protocol());
        }
        let writes = plan
            .devices
            .iter()
            .filter_map(|d| d.head_id.as_deref())
            .collect::<std::collections::HashSet<_>>();
        if writes.is_empty() != packet.grant.is_none()
            || packet.grant.as_ref().is_some_and(|g| {
                g["grant_id"] != plan.grant_id
                    || g["incarnation_id"] != packet.incarnation_id
                    || g["execution_epoch"] != packet.execution_epoch
                    || g["state"] != "offered"
            })
        {
            return Err(protocol());
        }
        let required: std::collections::HashSet<_> = packet
            .devices
            .iter()
            .flat_map(|d| d.layers.iter().map(|l| l.spec.resource_id.as_str()))
            .collect();
        let mut files = BTreeMap::new();
        let mut ranges = BTreeMap::new();
        for (entry, fd) in table.into_iter().zip(fds) {
            if entry.role == "bucket_range" {
                let id = entry.resource_id;
                let bytes = packet.bucket_ranges.get(&id).copied()
                    .filter(|bytes| *bytes > 0 && *bytes <= i64::MAX as u64)
                    .ok_or_else(protocol)?;
                if writes.contains(id.as_str()) || !required.contains(id.as_str())
                    || ranges.insert(id, (bytes, fd)).is_some() {
                    return Err(protocol());
                }
                continue;
            }
            let role = if writes.contains(entry.resource_id.as_str()) {
                "block_writer"
            } else {
                "block_ancestor"
            };
            if entry.role != role
                || !required.contains(entry.resource_id.as_str())
                || files.insert(entry.resource_id, fd).is_some()
            {
                return Err(protocol());
            }
        }
        if files.len() != required.len() || ranges.len() != packet.bucket_ranges.len() {
            return Err(protocol());
        }
        if packet.storage_floor.is_some_and(|floor| !storage_floor_v1 || writes.is_empty() || floor.percent > 100) {
            return Err(protocol());
        }
        Ok(ManagedLaunchDisks {
            sets: packet.devices,
            files,
            ranges,
            storage_floor: packet.storage_floor,
        })
    }
    pub fn ack_managed_disks(&self, launch: &Launch) -> Result<(), QueryError> {
        let result: Value = self.call(
            "AckManagedLaunchDisks",
            Some(&launch.execution),
            Some((&launch.operation_id, &launch.request_digest)),
            empty(),
        )?;
        if result["disks_attached"] != true
            || result["incarnation_id"].as_str() != launch.execution.incarnation_id.as_deref()
            || result["execution_epoch"] != launch.execution.execution_epoch
        {
            return Err(fault(
                "E_PROTOCOL_UNSUPPORTED",
                "incorrect disk acknowledgement",
            ));
        }
        Ok(())
    }
    pub fn open_guest_agent(&self, expected: &ExecutionRef) -> Result<OwnedFd, QueryError> {
        let incarnation = expected
            .incarnation_id
            .as_deref()
            .filter(|id| valid_id(id))
            .ok_or_else(|| {
                fault(
                    "E_INVALID_REQUEST",
                    "Guest Agent requires an execution incarnation",
                )
            })?;
        if expected.execution_epoch < 1 || !valid_id(&expected.instance_id) {
            return Err(fault(
                "E_INVALID_REQUEST",
                "Guest Agent requires a live execution",
            ));
        }
        let (execution, table, mut descriptors): (Value, _, _) =
            self.exchange("OpenGuestAgent", Some(expected), None, empty())?;
        if execution["route_id"] != "deep"
            || execution["bundle_digest"] != self.bundle
            || execution["instance_id"] != expected.instance_id
            || execution["incarnation_id"] != incarnation
            || execution["execution_epoch"] != expected.execution_epoch
            || execution["phase"] != "registered"
            || descriptors.len() != 1
            || table.len() != 1
            || table[0].index != 0
            || table[0].role != "guest_agent"
            || table[0].resource_id != incarnation
        {
            return Err(fault(
                "E_PROTOCOL_UNSUPPORTED",
                "Guest Agent descriptor scope differs from the verified execution",
            ));
        }
        Ok(descriptors.pop().expect("one checked descriptor"))
    }
    pub fn binding(&self, instance: &str) -> Result<Binding, QueryError> {
        let r: Binding = self.call(
            "QueryInstanceBinding",
            None,
            None,
            json!({"instance_id":instance}),
        )?;
        if r.instance_id != instance || r.execution_epoch < 0 {
            return Err(fault("E_PROTOCOL_UNSUPPORTED", "wrong Worker instance"));
        }
        Ok(r)
    }
    pub fn inventory(&self, expected: &ExecutionRef) -> Result<Value, QueryError> {
        let r: Value = self.call("QueryNativeInventory", Some(expected), None, empty())?;
        if r["execution"]["bundle_digest"] != self.bundle
            || r["execution"]["instance_id"] != expected.instance_id
            || r["execution"]["execution_epoch"] != expected.execution_epoch
            || r["execution"]["incarnation_id"].as_str() != expected.incarnation_id.as_deref()
            || r["inventory"]["protocol"] != "CaptureControl/1"
        {
            return Err(fault("E_PROTOCOL_UNSUPPORTED", "inventory scope mismatch"));
        }
        Ok(r)
    }
    pub fn submit(&self, input: &Submission) -> Result<OperationReceipt, QueryError> {
        self.receipt(
            "SubmitNativeOperation",
            &input.operation_id,
            &input.request_digest,
            &input.expected,
            json!({"kind":input.kind,"parameters":input.parameters}),
        )
    }

    pub fn product_volume(&self, volume: &str, owner: &str) -> Result<Value, QueryError> {
        if !valid_id(volume) || !valid_id(owner) {
            return Err(fault("E_INVALID_REQUEST", "invalid volume scope"));
        }
        let expected = ExecutionRef {
            instance_id: volume.into(),
            incarnation_id: None,
            execution_epoch: 0,
        };
        let result: Value = self.call(
            "QueryProductVolume",
            Some(&expected),
            None,
            json!({"volume_id":volume,"owner_id":owner}),
        )?;
        self.verify_volume(&result, volume, owner)?;
        Ok(result)
    }

    pub fn apply_product_volume(&self, input: &ProductVolumeMutation) -> Result<Value, QueryError> {
        if !valid_id(&input.volume_id) || !valid_id(&input.owner_id) || input.expected_revision < 0
        {
            return Err(fault("E_INVALID_REQUEST", "invalid volume operation scope"));
        }
        let expected = ExecutionRef {
            instance_id: input.volume_id.clone(),
            incarnation_id: None,
            execution_epoch: 0,
        };
        let result: Value = self.call("ApplyProductVolume", Some(&expected), Some((&input.operation_id, &input.request_digest)),
            json!({"volume_id":input.volume_id,"owner_id":input.owner_id,"expected_revision":input.expected_revision,
                "command":input.command}))?;
        self.verify_volume(&result["volume"], &input.volume_id, &input.owner_id)?;
        if result["schema"] != "VolumeOperation/1" || result["operation_id"] != input.operation_id {
            return Err(fault(
                "E_PROTOCOL_UNSUPPORTED",
                "wrong volume operation receipt",
            ));
        }
        Ok(result)
    }

    fn verify_volume(&self, result: &Value, volume: &str, owner: &str) -> Result<(), QueryError> {
        if result["schema"] != "Volume/1"
            || result["volume_id"] != volume
            || result["owner_id"] != owner
            || result["bundle_digest"] != self.bundle
            || result["route_id"] != "deep"
        {
            return Err(fault(
                "E_PROTOCOL_UNSUPPORTED",
                "wrong Worker volume receipt",
            ));
        }
        Ok(())
    }
    pub fn retry_fork(
        &self,
        id: &str,
        input: &Cancellation,
    ) -> Result<OperationReceipt, QueryError> {
        self.receipt(
            "RetryManagedFork",
            id,
            &input.request_digest,
            &input.expected,
            json!({"expected_revision":input.expected_revision}),
        )
    }
    pub fn cancel(&self, id: &str, input: &Cancellation) -> Result<OperationReceipt, QueryError> {
        self.receipt(
            "CancelNativeOperation",
            id,
            &input.request_digest,
            &input.expected,
            json!({"expected_revision":input.expected_revision}),
        )
    }
    fn receipt(
        &self,
        method: &str,
        id: &str,
        digest: &str,
        expected: &ExecutionRef,
        payload: Value,
    ) -> Result<OperationReceipt, QueryError> {
        let r: OperationReceipt = self.call(method, Some(expected), Some((id, digest)), payload)?;
        if r.operation_id != id
            || r.request_digest != digest
            || r.bundle_digest != self.bundle
            || r.route_id != "deep"
            || r.instance_id != expected.instance_id
            || r.expected_execution_epoch != expected.execution_epoch
            || r.expected_incarnation_id != expected.incarnation_id
        {
            return Err(fault(
                "E_PROTOCOL_UNSUPPORTED",
                "Worker operation scope mismatch",
            ));
        }
        Ok(r)
    }
}

pub struct ForkMemory {
    pub descriptor: Vec<u8>,
    pub checkpoint: Vec<u8>,
    pub ram: Vec<OwnedFd>,
    pub authority: TargetAuthority,
}

pub struct KernelForkMemory {
    pub donor: OwnedFd,
    pub regions: Vec<smolvm_runtime_protocol::kernel_cow::Region>,
    pub checkpoint: Vec<u8>,
}

pub struct TargetAuthority {
    pub context: [u8; 32],
    pub anchor: [u8; 16],
    pub authority: OwnedFd,
    pub event: Option<OwnedFd>,
}
