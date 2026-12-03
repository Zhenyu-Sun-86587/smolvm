//! Exact-attempt Worker authority for a cross-Worker transfer.

use crate::activation_runtime::ActivationRuntime;
use crate::backup_closure;
use crate::boot_environment;
use crate::catalog::{Catalog, Execution, Operation};
use crate::ipc::{sha256_digest as digest, valid_digest, valid_id, Expected, Fault, Request, Result};
use crate::managed::{self, Device, Machine};
use crate::migration_product_volumes as products;
use crate::native_control::Endpoint as NativeEndpoint;
use crate::network_lease_catalog::TapLease;
use crate::network_memberships::{self, Membership};
use crate::network_runtime::NetworkRuntime;
use crate::network_transfer::{self, OwnerDecision, SourceFence, Transfer};
use crate::statepoint_catalog::Record;
use crate::statepoints::StatePoints;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs::File;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::Mutex;

#[path = "machine_migration_stream.rs"]
pub(crate) mod stream;
#[path = "machine_migration_ram.rs"]
pub(crate) mod ram;
#[path = "machine_migration_prewarm.rs"]
mod prewarm;
#[path = "machine_migration_precopy.rs"]
pub(crate) mod precopy;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Endpoint {
    worker_id: String,
    runtime_instance_id: String,
    local_instance_id: String,
    runtime_name: String,
    bundle_id: String,
    bundle_digest: String,
    reader_id: String,
    binding_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    binding_incarnation_id: String,
    generation: i64,
    owner_epoch: i64,
    #[serde(deserialize_with = "deserialize_execution")]
    execution: Expected,
}

fn deserialize_execution<'de, D>(deserializer: D) -> std::result::Result<Expected, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let mut execution = Expected::deserialize(deserializer)?;
    if execution.incarnation_id.as_deref() == Some("") {
        execution.incarnation_id = None;
    }
    Ok(execution)
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Ticket {
    id: String,
    machine_id: String,
    mode: String,
    source: Endpoint,
    target: Endpoint,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Input {
    request: Step,
    ticket_digest: String,
    bundle_manifest: Value,
    #[serde(default)]
    import: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StreamRequest {
    source: Input,
    #[serde(default)]
    roots: BTreeSet<String>,
    #[serde(default)]
    full_ram: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    ticket: Ticket,
    step: String,
    hold: Option<Value>,
    ready: Option<Value>,
    fence: Option<Value>,
    abort: Option<Value>,
    decision: Option<Decision>,
    network: Option<MigrationNetwork>,
    boot_environment: Option<boot_environment::Attempt>,
    #[serde(default)]
    precopy_acked_round: u32,
}

#[derive(Deserialize)]
struct MigrationNetwork {
    source_attachment: Attachment,
    membership: Membership,
    overlay_fence: Option<SourceFence>,
    target_abort: Option<network_transfer::Receipt>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Attachment {
    lease: TapLease,
    request_digest: String,
    network_id: String,
    dns_name: Option<String>,
    policy_revision: i64,
}

#[derive(Default, Serialize)]
struct ResumedNetwork {
    #[serde(skip_serializing_if = "Option::is_none")]
    reopened_attachment: Option<Attachment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovered_tap: Option<RecoveredTap>,
}

#[derive(Serialize)]
struct RecoveredTap {
    original_revision: i64,
    closed_revision: i64,
    broker_session_id: String,
}

#[derive(Deserialize, Serialize)]
struct ReadyNetwork {
    transfer: Transfer,
    operation_id: String,
    request_digest: String,
}

#[derive(Serialize)]
struct HistoricalNetwork {
    published_revision: i64,
    retired_revision: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    migration_id: String,
    ticket_digest: String,
    source: Endpoint,
    target: Endpoint,
    source_fence_proof: String,
    target_ready_proof: String,
}

#[derive(Deserialize, Serialize)]
struct HeldDetails {
    generation_ids: Vec<String>,
    capture_operation_id: String,
    machine: Machine,
    devices: Vec<Device>,
    profile: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    product_volumes: Vec<products::Volume>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cut_manifest_digest: Option<String>,
}

pub(crate) fn plan_live_cut(
    catalog: &Catalog, operation: &Operation, record: &Record,
) -> Result<Option<backup_closure::LiveCut>> {
    let scope: Option<(String, String, u32)> = catalog.db.query_row(
        "SELECT m.migration_id, json_extract(m.ticket_json,'$.source.reader_id'), coalesce(json_extract(r.result,'$'),0)
         FROM machine_migrations m LEFT JOIN machine_migration_receipts r
           ON r.migration_id=m.migration_id AND r.step='source_precopy_ack'
         WHERE m.native_operation_id=? AND m.side='source' AND json_extract(m.ticket_json,'$.mode')='live'",
        [&operation.operation_id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    ).optional()?;
    let Some((migration_id, reader, acknowledged)) = scope else { return Ok(None) };
    let blocks = cut_blocks(catalog, &record.point.disk_generations)?;
    let origin = crate::backup_import::describe(catalog, record, operation)?;
    Ok(Some(backup_closure::LiveCut { migration_id, reader, blocks, origin, acknowledged }))
}

fn cut_blocks(catalog: &Catalog, roots: &[String]) -> Result<std::collections::BTreeMap<String, crate::blocks::BlockSpec>> {
    let mut blocks = std::collections::BTreeMap::new();
    for root in roots {
        for layer in catalog.block_closure(root)? {
            if layer.spec.mutable() {
                return Err(fenced("Live cut contains a mutable block"));
            }
            blocks.insert(layer.spec.resource_id.clone(), layer.spec);
        }
    }
    Ok(blocks)
}

fn product_volumes(
    catalog: &Catalog,
    input: &Input,
    devices: &[Device],
) -> Result<Vec<products::Volume>> {
    let source = &input.ticket().source;
    products::source(
        catalog,
        &source.bundle_digest,
        &source.execution.instance_id,
        devices,
    )
}

fn conflict(message: &str) -> Fault {
    Fault::new("E_STATE_CONFLICT", message)
}

fn unsupported(message: &str) -> Fault {
    Fault::new("E_CAPABILITY_UNSUPPORTED", message)
}

pub(crate) fn pending(message: &str) -> Fault {
    Fault::new("E_OPERATION_IN_PROGRESS", message)
}

pub(crate) fn with_operation_change(catalog: &Catalog, request: &Request, mut fault: Fault) -> Fault {
    if fault.code == "E_OPERATION_IN_PROGRESS" {
        if let Ok(input) = request.payload::<Input>() {
            let endpoint = input.endpoint();
            let op = input.op();
            let instance = &endpoint.execution.instance_id;
            if let Ok(cursor) = crate::operation_wait::migration_cursor(catalog, &endpoint.bundle_digest, instance, &op) {
                fault.operation_change = Some(json!({
                    "operation_id": op,
                    "instance_id": instance,
                    "after_revision": 0,
                    "after_migration_cursor": cursor,
                }));
            }
        }
    }
    fault
}

fn fenced(message: &str) -> Fault {
    Fault::new("E_FENCE_UNPROVEN", message)
}

fn encode(value: impl Serialize) -> Result<String> {
    serde_json::to_string(&value).map_err(|error| Fault::invalid(error.to_string()))
}

fn native_id(id: &str, side: &str) -> String {
    format!("migration-{side}-{}", &digest(id.as_bytes())[7..39])
}

fn proof_payload(receipt: &Value) -> Result<String> {
    let mut body = receipt.clone();
    let fields = body.as_object_mut().ok_or_else(|| Fault::invalid("migration receipt must be an object"))?;
    fields.remove("proof");
    // All scope fields are derived from the checked ticket, side and result.
    fields.remove("proof_scope");
    Ok(digest(encode(body)?.as_bytes()))
}

#[derive(Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ProofScope {
    side: String,
    owner_epoch: i64,
    binding_revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    manifest_digest: Option<String>,
}

impl ProofScope {
    fn new(side: &str, endpoint: &Endpoint, result: &Value) -> Self {
        Self { side: side.into(), owner_epoch: endpoint.owner_epoch, binding_revision: endpoint.generation,
            manifest_digest: result["manifest_digest"].as_str().map(str::to_owned) }
    }
}

impl Input {
    fn ticket(&self) -> &Ticket {
        &self.request.ticket
    }

    fn target(&self) -> bool {
        matches!(
            self.request.step.as_str(),
            "preflight_target"
                | "prewarm_target"
                | "prepare_target"
                | "activate_target"
                | "abort_target"
                | "finalize_target"
        )
    }

    fn endpoint(&self) -> &Endpoint {
        if self.target() {
            &self.ticket().target
        } else {
            &self.ticket().source
        }
    }

    fn op(&self) -> String {
        native_id(
            &self.ticket().id,
            if self.target() { "target" } else { "source" },
        )
    }

    fn validate(&self, catalog: &Catalog, request: &Request) -> Result<()> {
        let ticket = self.ticket();
        let endpoint = self.endpoint();
        let bundle = &endpoint.bundle_digest;
        if request.route_id.as_deref() != Some("deep")
            || request.bundle_digest.as_deref() != Some(bundle)
            || !matches!(ticket.mode.as_str(), "cold" | "live")
            || !valid_digest(&self.ticket_digest)
            || !valid_id(&ticket.id)
            || !valid_id(&ticket.machine_id)
            || ticket.source.worker_id == ticket.target.worker_id
            || ticket.source.bundle_digest != ticket.target.bundle_digest
            || ticket.source.reader_id != ticket.target.reader_id
            || ticket.source.owner_epoch < 1
            || ticket.source.owner_epoch.checked_add(1) != Some(ticket.target.owner_epoch)
            || ticket.target.execution.incarnation_id.as_deref()
                != Some(&managed::key(&native_id(&ticket.id, "target"), "vmm", 0))
        {
            return Err(Fault::invalid(
                "invalid migration ticket or unmatched Worker route",
            ));
        }
        for side in [&ticket.source, &ticket.target] {
            let local = managed::serve_id(&side.execution.instance_id, &side.runtime_name)?;
            if local != side.local_instance_id
                || side.generation < 1
                || side.execution.execution_epoch < 1
                || side.execution.execution_epoch == i64::MAX
                || side
                    .execution
                    .incarnation_id
                    .as_deref()
                    .is_some_and(|id| !valid_id(id))
            {
                return Err(Fault::invalid("invalid migration Worker execution"));
            }
        }
        let executable = catalog.bundle(bundle)?;
        let executable = executable
            .strip_prefix("sha256:")
            .ok_or_else(|| Fault::invalid("invalid executable measure"))?;
        verify_bundle_handshake(&self.bundle_manifest, executable, bundle, &endpoint.reader_id)?;
        if self.request.boot_environment.is_some()
            && (ticket.mode != "cold"
                || !matches!(
                    self.request.step.as_str(),
                    "preflight_target" | "prepare_target" | "activate_target"
                ))
        {
            return Err(Fault::invalid(
                "boot environment is only valid for a new cold target",
            ));
        }
        if let Some(network) = &self.request.network {
            let lease = &network.source_attachment.lease;
            let expected = &ticket.source.execution;
            let incarnation = expected
                .incarnation_id
                .as_deref()
                .unwrap_or(&ticket.source.binding_incarnation_id);
            if lease.route_id != "deep"
                || lease.bundle_digest != ticket.source.bundle_digest
                || lease.instance_id != expected.instance_id
                || lease.execution_epoch != Some(expected.execution_epoch)
                || lease.incarnation_id.as_deref() != Some(incarnation)
                || lease.revision < 1
                || lease.state != "attached"
                || lease.gate != "open"
                || !valid_id(&lease.lease_id)
                || !valid_id(&lease.operation_id)
                || !valid_digest(&network.source_attachment.request_digest)
                || !network.membership.valid()
                || network.membership.policy_revision
                    != network.source_attachment.policy_revision.max(1)
            {
                return Err(fenced(
                    "network intent differs from the exact source execution or policy",
                ));
            }
        }
        Ok(())
    }

    fn native(&self, expected: Expected, payload: Value) -> Request {
        Request::for_operation(
            "MachineMigrationStep",
            Some(self.op()),
            Some(self.ticket_digest.clone()),
            "deep".into(),
            self.endpoint().bundle_digest.clone(),
            Some(expected),
            payload,
        )
    }

    fn native_current(&self) -> Request {
        self.native(self.endpoint().execution.clone(), json!({}))
    }

    fn check(&self, received: Option<&Value>, step: &str, endpoint: &Endpoint) -> Result<String> {
        let receipt = received.ok_or_else(|| fenced("missing prerequisite migration receipt"))?;
        let actual = receipt["proof"]
            .as_str()
            .filter(|value| valid_digest(value))
            .ok_or_else(|| fenced("invalid migration proof"))?;
        let scope = ProofScope::deserialize(&receipt["proof_scope"])
            .map_err(|_| fenced("invalid structured migration proof"))?;
        let side = if self.ticket().target == *endpoint { "target" } else { "source" };
        if receipt["migration_id"] != self.ticket().id
            || receipt["step"] != step
            || receipt["ticket_digest"] != self.ticket_digest
            || receipt["execution"] != execution_json(&endpoint.execution)
            || scope != ProofScope::new(side, endpoint, receipt)
            || proof_payload(receipt)? != actual
        {
            return Err(fenced(
                "migration receipt belongs to another attempt or execution",
            ));
        }
        Ok(actual.into())
    }

    fn decision(&self) -> Result<String> {
        let decision = self
            .request
            .decision
            .as_ref()
            .ok_or_else(|| fenced("missing committed owner decision"))?;
        let source = self.check(
            self.request.fence.as_ref(),
            "fence_source",
            &self.ticket().source,
        )?;
        let target = self.check(
            self.request.ready.as_ref(),
            "prepare_target",
            &self.ticket().target,
        )?;
        if decision.migration_id != self.ticket().id
            || decision.ticket_digest != self.ticket_digest
            || decision.source != self.ticket().source
            || decision.target != self.ticket().target
            || decision.source_fence_proof != source
            || decision.target_ready_proof != target
        {
            return Err(fenced(
                "committed owner decision differs from the exact fence and ready receipts",
            ));
        }
        encode(decision)
    }
}

pub(crate) fn verify_bundle_handshake(manifest: &Value, executable: &str, bundle: &str, reader: &str) -> Result<()> {
    struct Verified {
        executable: String,
        bundle: String,
        reader: String,
        manifest: Value,
    }
    static INSTALLED: Mutex<Option<Verified>> = Mutex::new(None);
    let mut installed = INSTALLED.lock().unwrap();
    if installed.as_ref().is_some_and(|cached| cached.executable == executable && cached.bundle == bundle
        && cached.reader == reader && cached.manifest == *manifest) {
        return Ok(());
    }
    let checked = smolvm_runtime_protocol::handshake(manifest.clone(), executable)
        .map_err(|error| Fault::new("E_BUNDLE_UNAVAILABLE", error))?;
    if checked.bundle_digest != bundle || checked.state_reader_id != reader {
        return Err(Fault::new("E_BUNDLE_UNAVAILABLE", "migration requires the exact original Bundle and reader"));
    }
    *installed = Some(Verified { executable: executable.into(), bundle: bundle.into(),
        reader: reader.into(), manifest: manifest.clone() });
    Ok(())
}

fn execution_json(expected: &Expected) -> Value {
    json!({"instance_id":expected.instance_id, "execution_epoch":expected.execution_epoch,
        "incarnation_id":expected.incarnation_id.as_deref().unwrap_or("")})
}

pub(crate) fn requires_owner(catalog: &Catalog, operation: &str) -> Result<bool> {
    Ok(catalog.db.query_row(
        "SELECT EXISTS(SELECT 1 FROM machine_migrations WHERE side='target'
         AND native_operation_id=? AND decision_json IS NULL)",
        [operation],
        |row| row.get(0),
    )?)
}

pub(crate) fn guard_operation(
    db: &rusqlite::Connection,
    route: &str,
    instance: &str,
    operation: &str,
) -> Result<()> {
    let held = route == "deep" && db.query_row(
        "SELECT EXISTS(SELECT 1 FROM machine_migrations WHERE instance_id=? AND native_operation_id<>?
         AND state NOT IN ('aborted','resumed') AND (side='source' OR state<>'complete'))", params![instance, operation], |row| row.get::<_, bool>(0))?;
    if held {
        return Err(fenced("machine is reserved for a cross-Worker migration"));
    }
    Ok(())
}

fn state(catalog: &Catalog, input: &Input) -> Result<Option<(String, Option<String>)>> {
    let row: Option<(String, String, String, String, Option<String>)> = catalog.db.query_row(
        "SELECT ticket_digest,ticket_json,side,state,decision_json FROM machine_migrations WHERE migration_id=?",
        [&input.ticket().id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))).optional()?;
    row.map(|(hash, ticket, side, state, decision)| {
        if hash != input.ticket_digest
            || ticket != encode(input.ticket())?
            || side != if input.target() { "target" } else { "source" }
        {
            return Err(Fault::new(
                "E_IDEMPOTENCY_CONFLICT",
                "migration ID scope changed",
            ));
        }
        Ok((state, decision))
    })
    .transpose()
}

fn reserve(catalog: &Catalog, input: &Input) -> Result<()> {
    catalog.ready()?;
    catalog.db.execute(
        "INSERT INTO machine_migrations (migration_id,ticket_digest,ticket_json,side,instance_id,native_operation_id,state)
         VALUES(?,?,?,?,?,?,'reserved') ON CONFLICT(migration_id) DO NOTHING",
        params![input.ticket().id,input.ticket_digest,encode(input.ticket())?,
            if input.target() {"target"} else {"source"},input.endpoint().execution.instance_id,input.op()])?;
    state(catalog, input)?;
    let intent = network_intent(input)?;
    catalog.db.execute(
        "INSERT OR IGNORE INTO machine_migration_network_intents VALUES(?,?)",
        params![input.ticket().id, intent],
    )?;
    verify_network_intent(catalog, input)
}

fn network_intent(input: &Input) -> Result<String> {
    encode(
        input
            .request
            .network
            .as_ref()
            .map(|net| (&net.source_attachment, &net.membership)),
    )
}

fn verify_network_intent(catalog: &Catalog, input: &Input) -> Result<()> {
    let prior: Option<String> = catalog
        .db
        .query_row(
            "SELECT intent_json FROM machine_migration_network_intents WHERE migration_id=?",
            [&input.ticket().id],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(prior) = prior {
        if prior != network_intent(input)? {
            return Err(Fault::new(
                "E_IDEMPOTENCY_CONFLICT",
                "migration network scope changed",
            ));
        }
    }
    Ok(())
}

fn previous(catalog: &Catalog, input: &Input, step: &str) -> Result<Option<Value>> {
    let raw: Option<String> = catalog
        .db
        .query_row(
            "SELECT result FROM machine_migration_receipts WHERE migration_id=? AND step=?",
            params![input.ticket().id, step],
            |row| row.get(0),
        )
        .optional()?;
    raw.map(|raw| {
        serde_json::from_str(&raw).map_err(|error| Fault::new("E_CATALOG", error.to_string()))
    })
    .transpose()
}

fn make_receipt(input: &Input, mut result: Value) -> Result<Value> {
    result
        .as_object_mut()
        .unwrap()
        .retain(|_, value| !value.is_null());
    result["migration_id"] = json!(input.ticket().id);
    result["ticket_digest"] = json!(input.ticket_digest);
    result["step"] = json!(input.request.step);
    result["execution"] = execution_json(&input.endpoint().execution);
    result["proof_scope"] = json!(ProofScope::new(if input.target() { "target" } else { "source" }, input.endpoint(), &result));
    result["proof"] = json!(proof_payload(&result)?);
    Ok(result)
}

fn remember(catalog: &mut Catalog, input: &Input, phase: &str, result: Value) -> Result<Value> {
    remember_with(catalog, input, phase, result, |_| Ok(()))
}

fn remember_with(
    catalog: &mut Catalog,
    input: &Input,
    phase: &str,
    result: Value,
    update: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<()>,
) -> Result<Value> {
    let result = make_receipt(input, result)?;
    let tx = catalog.db.transaction()?;
    update(&tx)?;
    tx.execute(
        "UPDATE machine_migrations SET state=? WHERE migration_id=?",
        params![phase, input.ticket().id],
    )?;
    tx.execute(
        "INSERT INTO machine_migration_receipts VALUES(?,?,?)",
        params![input.ticket().id, input.request.step, encode(&result)?],
    )?;
    tx.commit()?;
    Ok(result)
}

const AMD_CPU_PROFILE: &str = "amd-zen4-migrate-v1:";

fn cpu_clock_profile(boot: &str, cpuid: Option<&[u8; 32]>) -> Result<String> {
    static CLOCK: Mutex<Option<(String, bool, i32)>> = Mutex::new(None);
    let mut clock = CLOCK.lock().unwrap();
    if !clock.as_ref().is_some_and(|(measured_boot, _, _)| measured_boot == boot) {
        let cpuinfo = std::fs::read_to_string("/proc/cpuinfo")
            .map_err(|_| unsupported("host TSC stability is unavailable"))?;
        let mut flags = cpuinfo.lines().filter_map(|line| {
            let (key, flags) = line.split_once(':')?;
            (key.trim() == "flags").then_some(flags)
        }).peekable();
        if flags.peek().is_none() || !valid_id(boot) {
            return Err(unsupported("held migration requires a calibrated host clock"));
        }
        let constant = flags.clone().all(|flags| has_flags(flags, &["constant_tsc"]));
        let invariant = constant && flags.clone().all(|flags| has_flags(flags, &["nonstop_tsc"]));
        let nested = flags.all(|flags| has_flags(flags, &["hypervisor", "tsc_known_freq"]))
            && std::fs::read_to_string("/sys/devices/system/clocksource/clocksource0/current_clocksource")
                .is_ok_and(|value| value.trim() == "kvm-clock");
        if !constant && !nested {
            return Err(unsupported("held migration requires invariant TSC or a calibrated KVM clock within one boot"));
        }
        *clock = Some((boot.into(), invariant, measured_kvm_tsc_rate()?));
    }
    let (_, invariant, rate) = clock.as_ref().unwrap();
    match cpuid {
        Some(cpuid) if *invariant => Ok(format!("{AMD_CPU_PROFILE}{}:{rate}", hex::encode(cpuid))),
        Some(_) => Err(unsupported("AMD cross-host Live requires invariant TSC")),
        None => Ok(digest(format!("host-boot:{boot}:{rate}").as_bytes())),
    }
}

fn has_flags(flags: &str, names: &[&str]) -> bool {
    names.iter().all(|name| flags.split_ascii_whitespace().any(|flag| flag == *name))
}

fn verify_target_cpu(boot: &str, bundle: &str, source: &str) -> Result<()> {
    let cpuid = source.starts_with(AMD_CPU_PROFILE).then(|| probe_amd_cpu(bundle)).transpose()?;
    if source != cpu_clock_profile(boot, cpuid.as_ref())? {
        return Err(unsupported("held migration requires the same Guest CPU and KVM clock contract"));
    }
    Ok(())
}

fn probe_amd_cpu(bundle: &str) -> Result<[u8; 32]> {
    #[cfg(target_arch = "x86_64")]
    {
        use crate::kernel_mm_anchor_process::{verified_assets, with_verified_vmm};
        static PROBE: Mutex<Option<(String, [u8; 32])>> = Mutex::new(None);
        let mut cache = PROBE.lock().unwrap();
        if let Some((_, cpuid)) = cache.as_ref().filter(|(measured_bundle, _)| measured_bundle == bundle) {
            return Ok(*cpuid);
        }
        let result = verified_assets(bundle, None).ok().and_then(|(_, assets)| {
            with_verified_vmm(&assets, |vmm| unsafe {
                let probe = vmm.get::<unsafe extern "C" fn(*mut [u8; 32]) -> i32>(b"krun_probe_amd_migration_cpu_v1\0").ok()?;
                let mut cpuid = [0; 32];
                (probe(&mut cpuid) == 0).then_some(cpuid)
            })
        });
        if let Some(cpuid) = result {
            *cache = Some((bundle.into(), cpuid));
            return Ok(cpuid);
        }
    }
    Err(unsupported("target Bundle or KVM does not support the AMD Zen 4 migration CPU profile"))
}

fn measured_kvm_tsc_rate() -> Result<i32> {
    use std::os::fd::{AsRawFd, FromRawFd};
    const GET_API_VERSION: libc::c_ulong = 0xae00;
    const CREATE_VM: libc::c_ulong = 0xae01;
    const CHECK_EXTENSION: libc::c_ulong = 0xae03;
    const CREATE_VCPU: libc::c_ulong = 0xae41;
    const GET_TSC_KHZ: libc::c_ulong = 0xaea3;
    const CLOCK_CAPABILITIES: [libc::c_ulong; 3] = [39, 60, 61]; // clock adjust, TSC control, TSC query
    let kvm = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .map_err(|_| unsupported("KVM is unavailable"))?;
    if unsafe { libc::ioctl(kvm.as_raw_fd(), GET_API_VERSION) } != 12
        || CLOCK_CAPABILITIES
            .into_iter()
            .any(|cap| unsafe { libc::ioctl(kvm.as_raw_fd(), CHECK_EXTENSION, cap) } <= 0)
    {
        return Err(unsupported(
            "KVM cannot measure and restore the guest clock and TSC frequency",
        ));
    }
    let create = |fd, command| -> Result<OwnedFd> {
        let result = unsafe { libc::ioctl(fd, command, 0 as libc::c_ulong) };
        if result < 0 {
            return Err(unsupported(
                "KVM cannot provision a vCPU to measure its default TSC frequency",
            ));
        }
        // KVM_CREATE_VM and KVM_CREATE_VCPU return fresh, owned descriptors.
        Ok(unsafe { OwnedFd::from_raw_fd(result) })
    };
    let vm = create(kvm.as_raw_fd(), CREATE_VM)?;
    let vcpu = create(vm.as_raw_fd(), CREATE_VCPU)?;
    let khz = unsafe { libc::ioctl(vcpu.as_raw_fd(), GET_TSC_KHZ) };
    if khz <= 0 {
        return Err(unsupported(
            "KVM did not report a measurable virtual TSC frequency",
        ));
    }
    Ok(khz)
}

fn source_plan(catalog: &Catalog, input: &Input) -> Result<(Execution, managed::Plan)> {
    let ep = &input.ticket().source;
    let execution = match ep.execution.incarnation_id.as_deref() {
        Some(incarnation) => {
            let execution = catalog.execution(incarnation)?;
            if !execution.matches("deep", &ep.bundle_digest, &ep.execution) {
                return Err(fenced("source execution differs from the migration ticket"));
            }
            execution
        }
        None if input.ticket().mode == "cold" => {
            let (epoch, incarnation, _) =
                crate::catalog::binding(&catalog.db, "deep", &ep.execution.instance_id)?;
            if epoch != ep.execution.execution_epoch
                || incarnation.is_some()
                || !valid_id(&ep.binding_incarnation_id)
            {
                return Err(fenced(
                    "stopped source slot differs from the migration ticket",
                ));
            }
            let execution = catalog.execution(&ep.binding_incarnation_id)?;
            if execution.instance_id != ep.execution.instance_id
                || execution.route_id != "deep"
                || execution.bundle_digest != ep.bundle_digest
                || execution.execution_epoch != epoch
                || execution.phase != "exited"
            {
                return Err(fenced(
                    "stopped source lacks a confirmed historical execution",
                ));
            }
            execution
        }
        None => return Err(unsupported("a held migration requires a live source")),
    };
    let op = catalog.operation(&execution.last_operation_id)?;
    let plan = managed::plan(catalog, &op)?
        .filter(|_| op.phase == "COMPLETED")
        .ok_or_else(|| unsupported("source has no complete managed disk provenance"))?;
    if plan.machine.name != ep.runtime_name {
        return Err(fenced(
            "source managed launch differs from the migration ticket",
        ));
    }
    Ok((execution, plan))
}

fn source_attachment(
    catalog: &Catalog,
    execution: &Execution,
    plan: &managed::Plan,
    stopped: bool,
) -> Result<Option<(Attachment, Option<HistoricalNetwork>)>> {
    let Some(spec) = plan.machine.network.as_ref() else {
        return Ok(None);
    };
    let id = plan.network_attachment_id().unwrap();
    let (lease, history) = if stopped {
        let row = catalog
            .db
            .query_row(
                "SELECT t.lease_id,t.operation_id,t.route_id,t.bundle_digest,t.instance_id,
                    t.incarnation_id,t.execution_epoch,t.host_boot_id,t.broker_session_id,
                    t.revision,k.published_revision,t.descriptor_json
             FROM network_tap_leases t JOIN network_kernel_receipts k USING(lease_id)
             WHERE t.attachment_id=?1 AND t.incarnation_id=?2 AND t.execution_epoch=?3
               AND t.operation_id=?4 AND t.instance_id=?5 AND t.state='retired'
               AND t.revision>k.published_revision
               AND NOT EXISTS(SELECT 1 FROM network_tap_leases active
                 WHERE active.attachment_id=t.attachment_id AND active.state<>'retired')",
                params![
                    id,
                    execution.incarnation_id,
                    execution.execution_epoch,
                    execution.last_operation_id,
                    execution.instance_id
                ],
                |r| {
                    Ok((
                        TapLease {
                            lease_id: r.get(0)?,
                            operation_id: r.get(1)?,
                            route_id: r.get(2)?,
                            bundle_digest: r.get(3)?,
                            instance_id: r.get(4)?,
                            incarnation_id: r.get(5)?,
                            execution_epoch: r.get(6)?,
                            host_boot_id: r.get(7)?,
                            broker_session_id: r.get(8)?,
                            revision: r.get::<_, i64>(9)? - 1,
                            state: "attached".into(),
                            gate: "open".into(),
                            attachment: serde_json::from_str(&r.get::<_, String>(11)?)
                                .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        },
                        HistoricalNetwork {
                            published_revision: r.get(10)?,
                            retired_revision: r.get(9)?,
                        },
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| fenced("stopped source has no exact retired published TAP"))?;
        (row.0, Some(row.1))
    } else {
        let leases = catalog.tap_leases_for_execution(execution)?;
        let [lease] = leases.as_slice() else {
            return Err(fenced("migration requires exactly one managed source TAP"));
        };
        if lease.gate != "open"
            || lease.state != "attached"
            || catalog.network_kernel_proof(lease)?.is_none()
        {
            return Err(fenced("source TAP has no exact kernel publication proof"));
        }
        (lease.clone(), None)
    };
    let (network_id, dns_name) = catalog.tap_network_metadata(&lease)?;
    if id != lease.attachment.attachment_id
        || !lease.matches(execution)
        || network_id != spec.network_id
        || lease.attachment.route_domain_id != spec.route_domain_id
        || lease.attachment.device_id != "net0"
        || lease.attachment.mode
            != if spec.fixed_route().is_some() {
                "fixed_internal"
            } else {
                "native"
            }
    {
        return Err(fenced("source attachment differs from the managed launch"));
    }
    let policy_revision =
        network_memberships::lookup(&catalog.db, &lease.instance_id)?.policy_revision;
    let request_digest = catalog.operation(&lease.operation_id)?.request_digest;
    Ok(Some((
        Attachment {
            lease,
            request_digest,
            network_id,
            dns_name,
            policy_revision,
        },
        history,
    )))
}

fn expected_source_attachment(
    catalog: &Catalog,
    input: &Input,
    execution: &Execution,
    plan: &managed::Plan,
) -> Result<()> {
    let observed = source_attachment(
        catalog,
        execution,
        plan,
        input.endpoint().execution.incarnation_id.is_none(),
    )?;
    match (observed, input.request.network.as_ref()) {
        (None, None) => Ok(()),
        (Some((attachment, _)), Some(network)) => {
            // Older lookup clients omit or use zero for the default policy.
            let mut submitted = network.source_attachment.clone();
            submitted.policy_revision = submitted.policy_revision.max(1);
            if attachment != submitted
                || network_memberships::lookup(&catalog.db, &execution.instance_id)?
                    != network.membership
            {
                return Err(fenced(
                    "source TAP or network policy changed during migration",
                ));
            }
            Ok(())
        }
        _ => Err(fenced(
            "migration intent differs from the source network topology",
        )),
    }
}

fn validate_network_domain(
    network: &NetworkRuntime,
    input: &Input,
    spec: &managed::Network,
) -> Result<()> {
    let intent = input
        .request
        .network
        .as_ref()
        .ok_or_else(|| fenced("source network intent is missing"))?;
    let a = &intent.source_attachment.lease.attachment;
    let target = &input.ticket().target.worker_id;
    let source = &input.ticket().source.worker_id;
    let (local, peer) = if input.target() {
        (target, source)
    } else {
        (source, target)
    };
    let valid_mode = match spec.fixed_route() {
        Some((guest, gateway, prefix)) => {
            a.mode == "fixed_internal"
                && a.guest_ipv4 == guest
                && a.gateway_ipv4 == gateway
                && a.guest_prefix == prefix
        }
        None => {
            a.mode == "native"
                && a.guest_ipv4 == a.private_ipv4
                && a.guest_prefix == 32
                && network.overlay().has_peer(&a.route_domain_id, local, peer)
                && network.overlay().allocation().is_some_and(|pool| {
                    pool.network_id == spec.network_id && pool.cidr == spec.cidr
                })
        }
    };
    if !valid_mode
        || intent.source_attachment.network_id != spec.network_id
        || a.route_domain_id != spec.route_domain_id
        || a.device_id != "net0"
    {
        return Err(Fault::new(
            "E_OVERLAY_UNAVAILABLE",
            "migration requires the same managed route domain, mode and guest route",
        ));
    }
    Ok(())
}

fn source_network_expected(input: &Input) -> Expected {
    let mut expected = input.ticket().source.execution.clone();
    if expected.incarnation_id.is_none() {
        expected.incarnation_id = Some(input.ticket().source.binding_incarnation_id.clone());
    }
    expected
}

fn source_pin_id(input: &Input) -> String {
    let source = &input.ticket().source;
    let route = digest(format!("{}\0{}", source.runtime_instance_id, source.bundle_digest).as_bytes());
    let ticket = digest(input.ticket_digest.as_bytes());
    format!("migration-{}-{}", &ticket[7..39], &route[7..31])
}

fn source_point(catalog: &Catalog, input: &Input) -> Result<Record> {
    catalog.require_statepoint(&managed::key(&input.op(), "point", 0))
}

fn read_source_cut(points: &Path, input: &Input, record: &Record) -> Result<(String, backup_closure::Manifest, Vec<u8>)> {
    let resolved = backup_closure::read_live_cut(
        points, &record.point.representation_id, &input.ticket().id,
        &input.endpoint().bundle_digest, &input.endpoint().reader_id,
    )?;
    check_cut_capture(&resolved.1, record)?;
    let expected = record.manifest_digest.as_deref().ok_or_else(|| fenced("held StatePoint has no manifest"))?;
    let manifest = crate::statepoint_store::read_verified(
        points, &record.point, &input.endpoint().bundle_digest, &record.operation_id, expected)
        .map_err(crate::statepoint_capture::host_io)?;
    crate::statepoint_store::verify_held_ram(&manifest, resolved.1.ram.as_ref().unwrap())
        .map_err(crate::statepoint_capture::host_io)?;
    Ok(resolved)
}

fn check_cut_capture(cut: &backup_closure::Manifest, record: &Record) -> Result<()> {
    let [capture] = cut.captures.as_slice() else {
        return Err(fenced("Live cut must cover exactly one captured StatePoint"));
    };
    if capture.point != record.point || capture.commit_id != record.operation_id
        || Some(&capture.manifest_digest) != record.manifest_digest.as_ref()
        || cut.generations != record.point.disk_generations
    {
        return Err(fenced("Live cut differs from the durable source StatePoint"));
    }
    Ok(())
}

fn source_hold_scope(catalog: &Catalog, operation: &str) -> Result<(u32, String)> {
    Ok(catalog.db.query_row(
        "SELECT session,token FROM managed_fork_batches WHERE operation_id=? AND stage='cold_hold'",
        [operation], |row| Ok((row.get(0)?, row.get(1)?)),
    )?)
}

fn require_held_reply(reply: &str, session: u32, token: &str, reserved: bool) -> Result<()> {
    let state: Value = serde_json::from_str(reply).map_err(|_| fenced("invalid source hold receipt"))?;
    if state["source_disposition"] != "HELD" || state["phase"] != "prepared"
        || state["session"] != session || state["hold_token"] != token
        || reserved && state["stop_reserved"] != true
    {
        return Err(fenced("source no longer owns the exact final writer cut"));
    }
    Ok(())
}

fn cold_source_disks(
    catalog: &Catalog, objects: &File, execution: &Execution, operation: &str, token: &str,
    devices: Vec<Device>,
) -> Result<Vec<Device>> {
    let mut heads = if devices.iter().all(|device| device.disk.read_only) {
        std::collections::BTreeMap::new()
    } else {
        crate::pivots::captured_heads(catalog, execution, operation, token)?
            .into_iter().map(|head| (head.volume_id, head.head_resource_id)).collect()
    };
    let disks = devices.into_iter().map(|mut device| {
        let root = if device.disk.read_only {
            device.disk.generation_id.clone()
        } else {
            heads.remove(&device.volume_id)
                .ok_or_else(|| fenced("disk cut omits a managed volume"))?
        };
        let layers = catalog.block_closure(&root)?;
        if layers[0].spec.mutable() || layers[0].spec.capacity_bytes != device.capacity_bytes {
            return Err(fenced("disk cut does not match its sealed generation"));
        }
        crate::blocks::open_object(objects, &layers[0], false)?;
        device.disk.generation_id = root;
        device.disk.volume_id = None;
        device.head_id = None;
        device.reattach = false;
        Ok(device)
    }).collect::<Result<Vec<_>>>()?;
    if !heads.is_empty() {
        return Err(fenced("disk cut contains an extra writer"));
    }
    Ok(disks)
}

fn hold_source(
    catalog: &mut Catalog,
    objects: &File,
    boot: &str,
    input: &Input,
    network: &NetworkRuntime,
    points: &Path,
) -> Result<Value> {
    let (execution, plan) = source_plan(catalog, input)?;
    expected_source_attachment(catalog, input, &execution, &plan)?;
    if let Some(spec) = &plan.machine.network {
        validate_network_domain(network, input, spec)?;
    }
    if input.endpoint().execution.incarnation_id.is_none() {
        return hold_stopped_source(catalog, objects, input, plan);
    }
    if execution.phase != "registered" || execution.host_boot_id != boot {
        return Err(fenced(
            "source execution is not registered on this Worker boot",
        ));
    }
    let selected = product_volumes(catalog, input, &plan.devices)?;
    reserve(catalog, input)?;
    if input.ticket().mode == "live" {
        let acknowledged = json!(input.request.precopy_acked_round);
        catalog.db.execute(
            "INSERT OR IGNORE INTO machine_migration_receipts VALUES(?,'source_precopy_ack',?)",
            params![input.ticket().id, acknowledged.to_string()],
        )?;
        if previous(catalog, input, "source_precopy_ack")? != Some(acknowledged) {
            return Err(fenced("source retry changed its acknowledged target round"));
        }
    }
    products::reserve_source(catalog, &input.ticket().id, &selected)?;
    let request = input.native(input.endpoint().execution.clone(), json!({}));
    let capture = managed::key(&input.op(), "point", 0);
    let op = crate::managed_fork::submit(
        catalog,
        boot,
        &request,
        "hibernate",
        crate::managed_fork::Input {
            children: Vec::new(),
            child_hostnames: None,
            capture_id: Some(capture.clone()),
            mode: None,
            admission: None,
            memory_fork_backend: None,
        },
    )?;
    if op.phase == "ABORTED" {
        return Err(fenced("source could not reach the held capture boundary"));
    }
    let stage: String = catalog.db.query_row(
        "SELECT stage FROM managed_fork_batches WHERE operation_id=?",
        [&op.operation_id],
        |row| row.get(0),
    )?;
    let mut cut_manifest_digest = None;
    let (generation_ids, devices, capture_id, manifest_digest, paused_at, profile) = if input.ticket().mode == "cold" {
        if stage != "cold_hold" {
            return Err(pending("source is still entering the disk-only capture boundary"));
        }
        let (session, token) = source_hold_scope(catalog, &op.operation_id)?;
        let endpoint = NativeEndpoint::load(&catalog.db, &execution.incarnation_id, boot)?;
        require_held_reply(&endpoint.command(&format!("CAPTURE_QUERY {session} {token}"))?, session, &token, false)?;
        let devices = cold_source_disks(catalog, objects, &execution, &op.operation_id, &token, plan.devices)?;
        let generation_ids: Vec<_> = devices.iter().map(|d| d.disk.generation_id.clone())
            .collect::<BTreeSet<_>>().into_iter().collect();
        if !crate::bucket_online::require_commit(catalog, &op, &generation_ids)? {
            return Err(pending("the complete held Bucket writer set is awaiting its remote commit"));
        }
        (generation_ids, devices, None, None, None, None)
    } else {
        if stage != "durable_hold" {
            return Err(pending("source is still entering the held capture boundary"));
        }
        let record = source_point(catalog, input)?;
        if record.phase != "durable" {
            return Err(pending("source StatePoint bytes are being exported"));
        }
        if !crate::bucket_online::require_capture_commit(catalog, &op, &record)? {
            return Err(pending("the complete held Bucket writer set is awaiting its remote commit"));
        }
        let endpoint = NativeEndpoint::load(&catalog.db, &execution.incarnation_id, boot)?;
        let profile = Some(cpu_clock_profile(boot, endpoint.inventory()?.amd_migration_cpu.as_ref())?);
        let reply = endpoint.command(&format!("CAPTURE_QUERY {} {}", record.export.session, record.export.hold_token))?;
        require_held_reply(&reply, record.export.session, &record.export.hold_token, false)?;
        let mut devices = Vec::new();
        for (slot, device) in record.point.devices.iter().filter_map(|d| d.block()).enumerate() {
            let generation = device.writable_head_id.as_ref().unwrap_or(&device.generation_id);
            let disk = plan.machine.disks.get(slot)
                .ok_or_else(|| fenced("captured disk slot is absent from managed launch"))?;
            if disk.attachment_id != device.attachment_id || disk.device_id != device.device_id || disk.role != device.role {
                return Err(fenced("captured disk differs from managed launch"));
            }
            devices.push(Device {
                disk: managed::Disk { generation_id: generation.clone(), volume_id: None, ..disk.clone() },
                volume_id: device.volume_id.clone(), head_id: None, capacity_bytes: device.capacity_bytes, reattach: false,
            });
        }
        if devices.len() != plan.machine.disks.len() {
            return Err(fenced("captured writable device set differs from managed launch"));
        }
        if record.point.devices.iter().filter(|d| d.is_network()).count() != usize::from(plan.machine.network.is_some()) {
            return Err(fenced("captured network inventory differs from the managed launch"));
        }
        let parked_at: Option<i64> = catalog.db.query_row(
            "SELECT parked_at_unix_ms FROM machine_migrations WHERE migration_id=?",
            [&input.ticket().id],
            |row| row.get(0),
        )?;
        let (manifest, contents, _) = read_source_cut(points, input, &record)?;
        if cut_blocks(catalog, &record.point.disk_generations)? != contents.blocks {
            return Err(fenced("Live cut differs from the sealed source disk ancestry"));
        }
        if contents.captures[0].origin.as_ref() != Some(&crate::backup_import::describe(catalog, &record, &op)?) {
            return Err(fenced("Live cut launch or TAP differs from the sealed StatePoint"));
        }
        cut_manifest_digest = Some(manifest);
        (record.point.disk_generations, devices, Some(capture), Some(record.manifest_digest), parked_at, profile)
    };
    let product_volumes = product_volumes(catalog, input, &devices)?;
    products::check_held(catalog, &input.ticket().id, &product_volumes)?;
    let details = HeldDetails {
        generation_ids,
        capture_operation_id: op.operation_id,
        machine: plan.machine,
        devices,
        profile,
        product_volumes,
        cut_manifest_digest,
    };
    let mut body = json!({
        "manifest_digest": match manifest_digest { Some(d) => json!(d), None => json!(digest(encode(&details)?.as_bytes())) },
        "details": details,
    });
    if let Some(id) = capture_id {
        body["capture_id"] = json!(id);
        body["paused_at_unix_ms"] = json!(paused_at);
    }
    remember(catalog, input, "held", body)
}

fn inspect(catalog: &mut Catalog, input: &Input, boot: &str) -> Result<Value> {
    let (execution, plan) = source_plan(catalog, input)?;
    let inventory = if input.endpoint().execution.incarnation_id.is_some() {
        if execution.phase != "registered" || execution.host_boot_id != boot {
            return Err(fenced("source execution is unavailable"));
        }
        let inventory = NativeEndpoint::load(&catalog.db, &execution.incarnation_id, boot)?.inventory()?;
        if !inventory.target_event_v1 || input.ticket().mode == "live" && inventory.ram_regions.is_empty() {
            return Err(unsupported("source VMM does not support the incoming KVM ABI"));
        }
        Some(inventory)
    } else { None };
    let profile = if input.ticket().mode == "live" {
        if plan.machine.live_compute_growth {
            return Err(unsupported(
                "the StatePoint reader cannot restore live compute growth",
            ));
        }
        Some(cpu_clock_profile(boot, inventory.as_ref().and_then(|value| value.amd_migration_cpu.as_ref()))?)
    } else {
        None
    };
    let (attachment, history) = source_attachment(
        catalog,
        &execution,
        &plan,
        input.endpoint().execution.incarnation_id.is_none(),
    )?
    .map_or((None, None), |(attachment, history)| {
        (Some(attachment), history)
    });
    let product_volumes = product_volumes(catalog, input, &plan.devices)?;
    let storage = plan
        .devices
        .iter()
        .filter(|device| !device.disk.read_only)
        .try_fold(0u64, |sum, device| sum.checked_add(device.capacity_bytes))
        .ok_or_else(|| Fault::invalid("source disk capacity overflow"))?;
    let root = if input.ticket().mode == "live" {
        prewarm::inspect(catalog, &plan)
    } else {
        None
    };
    let live_inventory = inventory.as_ref().filter(|_| input.ticket().mode == "live");
    let precopy_cap = live_inventory.and_then(precopy::inspect_source_capability);
    make_receipt(
        input,
        json!({"details":{"profile":profile,
        "vcpus":plan.machine.cpus,"memory_mib":plan.machine.memory_mib,"storage_bytes":storage,
        "product_volumes":product_volumes,"reversible_network":attachment.is_some(),
        "source_attachment":attachment, "historical_network":history,
        "network_topology":plan.machine.network,"prewarm_template_root":root,
        "ram_regions":live_inventory.map(|inventory| &inventory.ram_regions), "precopy_ram_v1":precopy_cap}}),
    )
}

fn preflight(
    catalog: &mut Catalog,
    input: &Input,
    boot: &str,
    network: &NetworkRuntime,
) -> Result<Value> {
    let endpoint = input.endpoint();
    let (epoch, incarnation, active) =
        crate::catalog::binding(&catalog.db, "deep", &endpoint.execution.instance_id)?;
    if epoch + 1 != endpoint.execution.execution_epoch || incarnation.is_some() || active.is_some()
    {
        return Err(fenced(
            "target slot is not empty at the admitted execution epoch",
        ));
    }
    if let Some(source) = input.request.hold.as_ref() {
        input.check(Some(source), "inspect_source", &input.ticket().source)?;
        let source_spec: Option<managed::Network> =
            serde_json::from_value(source["details"]["network_topology"].clone())
                .map_err(|_| fenced("source network topology receipt is malformed"))?;
        match (source_spec.as_ref(), input.request.network.as_ref()) {
            (Some(spec), Some(_)) => validate_network_domain(network, input, spec)?,
            (None, None) => (),
            _ => {
                return Err(fenced(
                    "target preflight is missing the exact source network intent",
                ))
            }
        }
        let capacity = crate::admission::status(&catalog.db)?;
        for dimension in ["vcpus", "memory_mib", "storage_bytes"] {
            let required = source["details"][dimension]
                .as_u64()
                .ok_or_else(|| Fault::invalid("source receipt lacks its managed capacity"))?;
            let total = capacity["capacity"][dimension].as_u64().unwrap_or_default();
            let used = capacity["allocated"][dimension]
                .as_u64()
                .unwrap_or_default();
            if required > total.saturating_sub(used) {
                return Err(Fault::new(
                    "E_RESOURCE_LIMIT",
                    format!("target lacks enough {dimension} for the admitted source"),
                ));
            }
        }
        if input.ticket().mode == "live" {
            verify_target_cpu(boot, &endpoint.bundle_digest, source["details"]["profile"].as_str()
                .ok_or_else(|| fenced("source did not prove its Guest CPU contract"))?)?;
            crate::admission::require_capture_space(
                &catalog.db,
                source["details"]["memory_mib"].as_u64().unwrap_or_default(),
            )?;
        }
    } else if input.ticket().mode == "live" {
        return Err(fenced(
            "held target preflight requires CPU, clock and geometry from the exact source",
        ));
    }
    make_receipt(
        input,
        json!({"details":{"boot_environment_migration":true,"prewarm_template_root_v1":true,
            "precopy_ram_v1":precopy::target_preflight_supported()}}),
    )
}

fn preflight_target(
    catalog: &mut Catalog,
    input: &Input,
    boot: &str,
    network: &mut NetworkRuntime,
    precopy: &precopy::TargetPrecopyStore,
) -> Result<Value> {
    let checked = preflight(catalog, input, boot, network)?;
    if input.ticket().mode != "live" {
        return Ok(checked);
    }
    let source = input.request.hold.as_ref().unwrap();
    let endpoint = input.endpoint();
    let ram_regions: Vec<crate::native_control::VmmPrecopyRegion> =
        serde_json::from_value(source["details"]["ram_regions"].clone()).map_err(|_| unsupported("source does not expose exact incoming RAM geometry"))?;
    let mut end = 0;
    let mut bytes = 0u64;
    for region in &ram_regions {
        if region.gpa < end || region.length == 0 || region.gpa % 4096 != 0 || region.length % 4096 != 0 {
            return Err(fenced("incoming RAM regions are not aligned and disjoint"));
        }
        end = region.gpa.checked_add(region.length).ok_or_else(|| Fault::invalid("RAM geometry overflow"))?;
        bytes = bytes.checked_add(region.length).ok_or_else(|| Fault::invalid("RAM geometry overflow"))?;
    }
    let memory_mib = source["details"]["memory_mib"].as_u64().and_then(|size| u32::try_from(size).ok())
        .filter(|size| *size >= 64).ok_or_else(|| Fault::invalid("invalid source memory size"))?;
    // Native block boot includes a sparse 512 MiB bootstrap virtio-fs window.
    const BOOTSTRAP_DAX_BYTES: u64 = 1 << 29;
    if ram_regions.is_empty() || ram_regions.len() > 32 ||
        bytes > crate::admission::capture_storage(u64::from(memory_mib)) + BOOTSTRAP_DAX_BYTES {
        return Err(fenced("incoming RAM exceeds the authorized memory geometry"));
    }
    reserve(catalog, input)?;
    if let Some(spec) = serde_json::from_value(source["details"]["network_topology"].clone())
        .map_err(|_| Fault::invalid("invalid source network topology"))?
    {
        network.prewarm_migration_router(catalog, &spec)?;
    }
    prewarm::reserve_budget(catalog, input, source)?;
    let environment = crate::migration_preparation::Preparation {
        operation_id: input.op(),
        request_digest: input.ticket_digest.clone(),
        instance_id: endpoint.execution.instance_id.clone(),
        incarnation_id: endpoint.execution.incarnation_id.clone().unwrap(),
        execution_epoch: endpoint.execution.execution_epoch,
        machine_name: endpoint.runtime_name.clone(),
        cpus: source["details"]["vcpus"].as_u64().and_then(|count| count.try_into().ok())
            .filter(|count| *count > 0).ok_or_else(|| Fault::invalid("invalid source CPU count"))?,
        memory_mib,
        ram_path: precopy.reserve_ram(&input.ticket().id, bytes)?,
        ram_regions,
    };
    let mut details = checked["details"].clone();
    details["source_proof"] = source["proof"].clone();
    details["fenced_launch_preparation"] = json!(environment);
    remember(catalog, input, "reserved", json!({"details": details}))?;
    Err(pending("waiting for the target KVM to register its stopped memory"))
}

fn import_spec(input: &Input, id: &str) -> Result<Value> {
    let mut spec = input.import.clone().ok_or_else(|| {
        Fault::new(
            "E_MIGRATION_TRANSFER_REQUIRED",
            "verified transfer has not arrived",
        )
    })?;
    if spec["import_id"] != id
        || spec["state_reader_id"] != input.endpoint().reader_id
        || !spec["worker_manifest_digest"]
            .as_str()
            .is_some_and(valid_digest)
        || !spec["closure_digest"].as_str().is_some_and(valid_digest)
    {
        return Err(fenced(
            "transferred closure differs from the migration ticket",
        ));
    }
    spec["bundle_manifest"] = input.bundle_manifest.clone();
    Ok(spec)
}

fn requested_transfer(input: &Input) -> Option<Transfer> {
    input.request.network.as_ref().map(|network| {
        make_transfer(
            input.ticket(),
            &network.source_attachment,
            network.membership.policy_revision,
        )
    })
}

fn make_transfer(ticket: &Ticket, source: &Attachment, policy_revision: i64) -> Transfer {
    let lease = &source.lease;
    let a = &lease.attachment;
    Transfer {
        machine_id: ticket.machine_id.clone(),
        source_worker_id: ticket.source.worker_id.clone(),
        target_worker_id: ticket.target.worker_id.clone(),
        expected_owner_epoch: ticket.source.owner_epoch,
        target_execution_epoch: ticket.target.execution.execution_epoch,
        attachment_id: a.attachment_id.clone(),
        attachment_revision: lease.revision,
        target_attachment_id: managed::key(&ticket.target.execution.instance_id, "net", 0),
        // The stable reservation is a new lease: quarantined, offered, attached.
        target_attachment_revision: 3,
        policy_revision,
        migration_id: ticket.id.clone(),
        network_mode: a.mode.clone(),
        private_ipv4: a.private_ipv4,
        guest_ipv4: a.guest_ipv4,
        guest_gateway_ipv4: a.gateway_ipv4,
        guest_prefix: a.guest_prefix,
        guest_mac: a.mac,
        route_domain_id: a.route_domain_id.clone(),
    }
}

pub(crate) fn live_network_transfer(
    catalog: &Catalog,
    operation: &str,
    lease: &TapLease,
) -> Result<Option<Transfer>> {
    let data: Option<(String, String)> = catalog.db.query_row(
        "SELECT m.ticket_json,n.intent_json FROM machine_migrations m
         JOIN machine_migration_network_intents n USING(migration_id)
         JOIN network_transfer_guards g ON g.migration_id=m.migration_id AND g.operation_id=m.native_operation_id
         WHERE m.side='target' AND m.native_operation_id=?1 AND g.attachment_id=?2",
        params![operation,lease.attachment.attachment_id], |r| Ok((r.get(0)?,r.get(1)?)),
    ).optional()?;
    let Some((ticket, scope)) = data else {
        return Ok(None);
    };
    let ticket: Ticket =
        serde_json::from_str(&ticket).map_err(|_| fenced("invalid migration ticket"))?;
    let (source, membership): (Attachment, Membership) = serde_json::from_str(&scope)
        .map_err(|_| fenced("invalid sealed migration network intent"))?;
    let transfer = make_transfer(&ticket, &source, membership.policy_revision);
    if ticket.mode != "live"
        || lease.lease_id == source.lease.lease_id
        || lease.revision != transfer.target_attachment_revision
        || lease.instance_id != ticket.target.execution.instance_id
        || lease.incarnation_id != ticket.target.execution.incarnation_id
        || lease.execution_epoch != Some(ticket.target.execution.execution_epoch)
    {
        return Err(fenced(
            "migration target TAP is outside its execution or transfer revision",
        ));
    }
    Ok(Some(transfer))
}

fn reserve_target_tap(
    catalog: &mut Catalog,
    network: &mut NetworkRuntime,
    input: &Input,
    native: &Request,
    spec: &managed::Network,
    transfer: &Transfer,
) -> Result<TapLease> {
    validate_network_domain(network, input, spec)?;
    catalog.ensure_private_network(&crate::network_catalog::RegisterNetwork {
        network_id: spec.network_id.clone(),
        route_domain_id: spec.route_domain_id.clone(),
        cidr: spec.cidr.clone(),
    })?;
    let fixed = spec.fixed_route();
    let (_, _, expected) = native.scope()?;
    let dns_name = input
        .request
        .network
        .as_ref()
        .unwrap()
        .source_attachment
        .dns_name
        .clone()
        .unwrap_or_else(|| format!("{}.private", managed::key(&expected.instance_id, "vm", 0)));
    let data = serde_json::from_value(json!({
        "attachment_id":transfer.target_attachment_id, "network_id":spec.network_id,
        "device_id":"net0", "mode":transfer.network_mode, "guest_ipv4":fixed.map(|(guest,_,_)|guest),
        "preferred_private_ipv4":transfer.private_ipv4, "transfer_id":input.ticket().id,
        "dns_name":dns_name,
    })).map_err(|_|Fault::invalid("invalid transfer reservation"))?;
    catalog.reserve_migration_network(native, &data, network.overlay(), transfer)?;
    let lease = match catalog.tap_lease(&transfer.target_attachment_id) {
        Ok(lease) if lease.operation_id == input.op() && lease.gate == "closed" => {
            let expected = &input.ticket().target.execution;
            let ready = match lease.state.as_str() {
                "quarantined" => lease.incarnation_id.is_none() && lease.execution_epoch.is_none(),
                "offered" | "attached" => {
                    lease.incarnation_id == expected.incarnation_id
                        && lease.execution_epoch == Some(expected.execution_epoch)
                }
                _ => false,
            };
            if !ready || lease.instance_id != expected.instance_id {
                return Err(fenced("target TAP no longer owns the held execution lease"));
            }
            lease
        }
        Ok(_) => {
            return Err(fenced(
                "target TAP belongs to a different operation or gate",
            ))
        }
        Err(error) if error.code == "E_NOT_FOUND" => network.prepare(
            catalog,
            &native.derived(
                "PrepareNetworkAttachment",
                json!({
                    "attachment_id":transfer.target_attachment_id,
                    "guest_gateway_ipv4":fixed.map(|(_,gateway,_)|gateway),
                    "guest_prefix":fixed.map(|(_,_,prefix)|prefix),
                }),
            ),
        )?,
        Err(error) => return Err(error),
    };
    if !network_transfer::target_descriptor(transfer, &lease.attachment) {
        return Err(fenced(
            "target TAP cannot preserve the original IP, MAC and gateway",
        ));
    }
    Ok(lease)
}

#[allow(clippy::too_many_arguments)]
fn prepare_target(
    catalog: &mut Catalog,
    objects: &File,
    imports: &mut crate::disk_closure_import::Actor,
    points: &mut StatePoints,
    boot: &str,
    input: &Input,
    wire: &Request,
    descriptors: Vec<OwnedFd>,
    network: &mut NetworkRuntime,
    activations: &ActivationRuntime,
    verify_process: impl Fn(&Catalog, &Execution) -> Result<()>,
) -> Result<Value> {
    input.check(
        input.request.hold.as_ref(),
        "hold_source",
        &input.ticket().source,
    )?;
    let hold = input.request.hold.as_ref().unwrap();
    let details: HeldDetails = serde_json::from_value(hold["details"].clone())
        .map_err(|error| Fault::invalid(error.to_string()))?;
    if details.generation_ids.is_empty() || details.devices.is_empty() {
        return Err(fenced("source hold has no eligible immutable disk closure"));
    }
    let live = input.ticket().mode == "live";
    let cut = match (live, details.cut_manifest_digest.as_deref()) {
        (true, Some(manifest)) if valid_digest(manifest) => Some(manifest),
        (false, None) => None,
        (true, None) => return Err(Fault::new("E_CAPTURE_LOST", "source hold has no transferable Live cut")),
        _ => return Err(fenced("target import does not carry the source's exact Live cut")),
    };
    let transfer = requested_transfer(input);
    let network_spec = details.machine.network.clone();
    match (network_spec.as_ref(), transfer.as_ref()) {
        (Some(spec), Some(_)) => validate_network_domain(network, input, spec)?,
        (None, None) => (),
        _ => {
            return Err(fenced(
                "target intent differs from the held source network topology",
            ))
        }
    }
    // The same request is polled while its private intake is receiving. Check
    // the KVM profile when admitting it and again before preparing the target.
    let receiving = wire.fd_table.first().is_some_and(|fd| {
        fd.role == crate::disk_closure_import::STREAM_ROLE
            && imports.receiving_stream(&input.ticket().id)
    });
    if live && !receiving {
        verify_target_cpu(boot, &input.endpoint().bundle_digest, details.profile.as_deref()
            .ok_or_else(|| fenced("held source did not prove its Guest CPU contract"))?)?;
    }
    reserve(catalog, input)?;
    let endpoint = input.endpoint();
    let op = input.op();
    let (import_state, saved_import): (String, Option<String>) = catalog.db.query_row(
        "SELECT state,import_json FROM machine_migrations WHERE migration_id=?",
        [&input.ticket().id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if import_state == "imported" {
        if !descriptors.is_empty()
            && saved_import.as_deref()
                != Some(encode(import_spec(input, &input.ticket().id)?)?.as_str())
        {
            return Err(fenced(
                "target import receipt differs from the original transferred closure",
            ));
        }
    } else {
        if descriptors.is_empty() && imports.copying(&input.ticket().id) {
            return Err(pending(
                "waiting for already admitted target closure verification",
            ));
        }
        let spec = import_spec(input, &input.ticket().id)?;
        if spec["generation_ids"] != json!(details.generation_ids) || descriptors.len() != 1 {
            return Err(fenced(
                "target import differs from the exact selected generations",
            ));
        }
        if cut.is_some_and(|closure| spec["worker_manifest_digest"] != closure) {
            return Err(fenced("target import does not carry the source's exact Live cut"));
        }
        let encoded = encode(&spec)?;
        if saved_import
            .as_deref()
            .is_some_and(|saved| saved != encoded)
        {
            return Err(fenced("transfer retry changed its original closure digest"));
        }
        if import_state != "importing" {
            catalog.db.execute(
                "UPDATE machine_migrations SET state='importing',import_json=?
                WHERE migration_id=? AND decision_json IS NULL",
                params![encoded, input.ticket().id],
            )?;
        }
        let mut request = input.native(endpoint.execution.clone(), spec);
        request.fd_table = wire.fd_table.clone();
        let capture = if let Some(closure) = cut {
            Some(crate::disk_closure_import::MigrationCapture {
                migration_id: input.ticket().id.clone(),
                points: points.directory().to_owned(),
                capture_id: hold["capture_id"]
                    .as_str()
                    .ok_or_else(|| Fault::invalid("missing capture ID"))?
                    .into(),
                operation_id: details.capture_operation_id.clone(),
                manifest_digest: hold["manifest_digest"]
                    .as_str()
                    .ok_or_else(|| Fault::invalid("missing capture digest"))?
                    .into(),
                source: input.ticket().source.execution.clone(),
                cut_digest: closure.into(),
            })
        } else {
            None
        };
        imports.import(
            catalog,
            objects,
            &request,
            descriptors,
            Some(crate::disk_closure_import::Migration::Target {
                import_json: encoded,
                capture,
            }),
        )?;
    }

    let expected = Expected {
        instance_id: endpoint.execution.instance_id.clone(),
        incarnation_id: None,
        execution_epoch: endpoint.execution.execution_epoch - 1,
    };
    let native = input.native(expected, json!({}));
    products::install_target(
        catalog,
        objects,
        &native,
        &input.ticket().id,
        &details.product_volumes,
        &details.devices,
    )?;
    if live {
        let restore = crate::managed_state_restore::Input {
            name: endpoint.runtime_name.clone(),
            hostname: None,
            capture_id: hold["capture_id"].as_str().unwrap().into(),
            mode: crate::managed_state_restore::RestoreMode::CloneConflicts,
            network_id: None,
        };
        let restore = crate::managed_state_restore::submit_migration(catalog, &native, restore)?;
        let aborted = restore.phase == "ABORTED";
        if aborted {
            if let Some(error) = crate::managed_state_restore::receipt(catalog, &restore)? {
                let message = error["error"].as_str().unwrap_or("target image rejected");
                match error["error_code"].as_str() {
                    Some("E_STATEPOINT_CORRUPT") => return Err(Fault::new("E_STATEPOINT_CORRUPT", message)),
                    Some("E_CAPTURE_LOST") => return Err(Fault::new("E_CAPTURE_LOST", message)),
                    _ => (),
                }
            }
        }
        if !crate::migration_preparation::ready(catalog, &op, boot)? {
            return Err(Fault::new("E_CAPTURE_LOST", "target import has no confirmed migration KVM"));
        }
        if aborted {
            return Err(fenced("target rejected the prepared StatePoint"));
        }
        if let Some((transfer, spec)) = transfer.as_ref().zip(network_spec.as_ref()) {
            reserve_target_tap(catalog, network, input, &native, spec, transfer)?;
        }
        let activation = catalog.activation(&op).map_err(|error| {
            if error.code == "E_NOT_FOUND" {
                pending("restored target has not reached its held activation gate")
            } else {
                error
            }
        })?;
        if activation.phase == "failed_held" {
            return Err(fenced("target failed while held"));
        }
        if activation.phase != "identity_ready" {
            return Err(pending(
                "target Guest identity is still being prepared while held",
            ));
        }
    } else {
        queue_cold(
            catalog,
            &native,
            details,
            &endpoint.runtime_name,
            input.request.boot_environment.as_ref(),
        )?;
        if let Some((transfer, spec)) = transfer.as_ref().zip(network_spec.as_ref()) {
            reserve_target_tap(catalog, network, input, &native, spec, transfer)?;
        }
    }
    let prepared_network = if let Some(transfer) = &transfer {
        let membership = &input.request.network.as_ref().unwrap().membership;
        Some(if live {
            let execution =
                catalog.execution(endpoint.execution.incarnation_id.as_deref().unwrap())?;
            verify_process(catalog, &execution)?;
            let request = input.native(endpoint.execution.clone(), json!({})).derived(
                "PrepareTransfer",
                json!({"transfer":transfer, "membership":membership}),
            );
            let result = network_transfer::handle(
                catalog,
                &execution,
                &request,
                network,
                activations,
                || verify_process(catalog, &execution),
            )?;
            verify_process(catalog, &execution)?;
            result
        } else {
            network_transfer::prepare_cold(catalog, network, &op, transfer, membership)?
        })
    } else {
        None
    };
    let ready_network = transfer.map(|transfer| ReadyNetwork {
        transfer,
        operation_id: op.clone(),
        request_digest: input.ticket_digest.clone(),
    });
    let product_volumes = products::observations(catalog, &native, &input.ticket().id)?;
    remember(
        catalog,
        input,
        "prepared",
        json!({"details":{"native_operation_id":op,
        "request_digest":input.ticket_digest, "held_live":live,"product_volumes":product_volumes,
        "network":ready_network, "network_prepared":prepared_network},
        "capture_id":hold["capture_id"], "manifest_digest":hold["manifest_digest"]}),
    )
}

fn queue_cold(
    catalog: &mut Catalog,
    native: &Request,
    details: HeldDetails,
    name: &str,
    environment: Option<&boot_environment::Attempt>,
) -> Result<Operation> {
    let (id, _) = native.operation()?;
    match catalog.operation(id) {
        Ok(_) if boot_environment::attempt(&catalog.db, id)?.as_ref() != environment => {
            return Err(conflict("cold migration boot environment changed"));
        }
        Ok(_) => (),
        Err(error) if error.code == "E_NOT_FOUND" => (),
        Err(error) => return Err(error),
    }
    let (_, _, expected) = native.scope()?;
    let namespace = managed::serve_id(&expected.instance_id, name)?;
    let mut machine = details.machine;
    machine.name = name.into();
    if environment.is_some() && machine.boot_profile != "system-debian-v1" {
        return Err(unsupported(
            "cold migration Boot environment requires the managed System profile",
        ));
    }
    if machine.disks.len() != details.devices.len() {
        return Err(fenced("target disk set differs from the held source"));
    }
    let mut devices = details.devices;
    let mut selected = BTreeSet::new();
    let mut storage_bytes = 0u64;
    for (index, (disk, device)) in machine.disks.iter_mut().zip(&mut devices).enumerate() {
        if disk.attachment_id != device.disk.attachment_id
            || disk.device_id != device.disk.device_id
            || disk.read_only != device.disk.read_only
            || !valid_id(&device.volume_id)
            || !details.generation_ids.contains(&device.disk.generation_id)
            || !selected.insert(device.volume_id.clone())
        {
            return Err(fenced(
                "target disk or logical volume identity differs from the source",
            ));
        }
        let closure = catalog.block_closure(&device.disk.generation_id)?;
        if closure[0].spec.mutable() || closure[0].spec.capacity_bytes != device.capacity_bytes {
            return Err(fenced(
                "target disk generation does not match the source capacity",
            ));
        }
        if !disk.read_only {
            storage_bytes = storage_bytes
                .checked_add(device.capacity_bytes)
                .ok_or_else(|| Fault::invalid("migrated storage capacity overflow"))?;
            device.head_id = Some(managed::key(id, "head", index));
        }
        *disk = device.disk.clone();
    }
    let capacity = crate::admission::Capacity {
        vcpus: machine.cpus.into(),
        memory_mib: machine.memory_mib.into(),
        storage_bytes,
    };
    let incarnation = managed::key(id, "vmm", 0);
    let spec = encode(&machine)?;
    let encoded = encode(&devices)?;
    catalog.begin_with(native, "launch", |tx| {
        if let Some(environment) = environment {
            boot_environment::record(tx, id, environment)?;
        }
        crate::admission::reserve(tx,id,&expected.instance_id,capacity)?;
        for device in &devices {
            let exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM volume_heads WHERE volume_id=?)", [&device.volume_id], |row| row.get(0))?;
            if exists {
                return Err(fenced("target already has a head for a migrated logical volume"));
            }
        }
        tx.execute("INSERT INTO managed_launches(operation_id,incarnation_id,serve_instance,machine_name,spec_json,devices_json,vcpus,memory_mib)
            VALUES(?,?,?,?,?,?,?,?)",params![id,incarnation,namespace,machine.name,spec,encoded,machine.cpus,machine.memory_mib])?;
        for device in &devices {
            tx.execute("INSERT OR IGNORE INTO root_refs(owner_kind,owner_id,resource_id,state,revision,created_by_operation)
                VALUES('operation',?,?,'active',1,?)",params![id,device.disk.generation_id,id])?;
        }
        Ok(())
    })
}

fn check_ready_network(input: &Input, transfer: Option<&Transfer>) -> Result<()> {
    let ready = input
        .request
        .ready
        .as_ref()
        .ok_or_else(|| fenced("target readiness is missing"))?;
    match transfer {
        None if ready["details"]["network"].is_null() => Ok(()),
        Some(transfer) => {
            let network: ReadyNetwork = serde_json::from_value(ready["details"]["network"].clone())
                .map_err(|_| fenced("stable target network readiness is missing"))?;
            let prepared: network_transfer::Receipt =
                serde_json::from_value(ready["details"]["network_prepared"].clone())
                    .map_err(|_| fenced("target TAP preparation is missing"))?;
            if network.transfer != *transfer
                || network.operation_id != native_id(&input.ticket().id, "target")
                || network.request_digest != input.ticket_digest
                || prepared.transfer != *transfer
                || prepared.state != "prepared"
                || prepared.published
                || prepared.activation_revision < 1
            {
                return Err(fenced(
                    "target TAP preparation does not match the exact transfer",
                ));
            }
            Ok(())
        }
        _ => Err(fenced("target readiness has another network topology")),
    }
}

fn close_source_tap(
    catalog: &Catalog,
    input: &Input,
    network: &NetworkRuntime,
    execution: &Execution,
    transfer: &Transfer,
) -> Result<Option<SourceFence>> {
    if transfer.network_mode == "native"
        && (!network.overlay().has_peer(
            &transfer.route_domain_id,
            &transfer.source_worker_id,
            &transfer.target_worker_id,
        ) || !network.overlay().permits_source_fence(transfer, execution))
    {
        return Err(fenced(
            "source overlay ownership belongs to another Worker or execution",
        ));
    }
    if network_memberships::lookup(&catalog.db, &execution.instance_id)?
        != input.request.network.as_ref().unwrap().membership
    {
        return Err(fenced("source network membership changed"));
    }
    if execution.phase == "exited" {
        let (_, plan) = source_plan(catalog, input)?;
        expected_source_attachment(catalog, input, execution, &plan)?;
    } else {
        let lease = catalog.tap_lease(&transfer.attachment_id)?;
        let original = &input
            .request
            .network
            .as_ref()
            .unwrap()
            .source_attachment
            .lease;
        let transfer_json = encode(transfer)?;
        let prior: Option<(String, i64, String, String)> = catalog.db.query_row(
            "SELECT lease_id,lease_revision,transfer_json,phase FROM machine_migration_source_taps WHERE migration_id=?",
            [&input.ticket().id], |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)),
        ).optional()?;
        if lease.lease_id != original.lease_id
            || !lease.matches(execution)
            || lease.state != "attached"
            || !network_transfer::source_descriptor(&lease.attachment, transfer)
            || catalog.network_kernel_proof(&lease)?.is_none()
        {
            return Err(fenced("source TAP no longer has the exact published lease"));
        }
        match prior {
            None if lease.gate == "open" && lease.revision == transfer.attachment_revision => {
                let scope = network.migration_source_proof(&lease)?;
                catalog.db.execute(
                    "INSERT INTO machine_migration_source_taps VALUES(?,?,?,?,?,'closing')",
                    params![
                        transfer.migration_id,
                        lease.lease_id,
                        lease.revision,
                        transfer_json,
                        encode(scope)?,
                    ],
                )?;
            }
            Some((id, rev, scope, phase))
                if id == lease.lease_id
                    && rev == lease.revision
                    && scope == transfer_json
                    && matches!(phase.as_str(), "closing" | "closed") =>
            {
                ()
            }
            _ => return Err(fenced("source TAP fence intent changed")),
        }
        network.close_migration_source(&lease)?;
        catalog.db.execute(
            "UPDATE machine_migration_source_taps SET phase='closed' WHERE migration_id=?",
            [&transfer.migration_id],
        )?;
    }
    Ok((transfer.network_mode == "native")
        .then(|| network_transfer::source_receipt(execution, transfer)))
}

fn reopen_source_tap(
    catalog: &Catalog,
    input: &Input,
    network: &NetworkRuntime,
    execution: &Execution,
) -> Result<ResumedNetwork> {
    let row: Option<(String,i64,String,String,String)> = catalog.db.query_row(
        "SELECT lease_id,lease_revision,transfer_json,phase,kernel_scope_json FROM machine_migration_source_taps WHERE migration_id=?",
        [&input.ticket().id], |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)),
    ).optional()?;
    let Some((id, revision, scope, phase, kernel_scope)) = row else {
        let (_, plan) = source_plan(catalog, input)?;
        expected_source_attachment(catalog, input, execution, &plan)?;
        return Ok(ResumedNetwork {
            reopened_attachment: source_attachment(catalog, execution, &plan, false)?
                .map(|(a, _)| a),
            recovered_tap: None,
        });
    };
    let transfer =
        requested_transfer(input).ok_or_else(|| fenced("source network scope is missing"))?;
    let mut reopened = input
        .request
        .network
        .as_ref()
        .unwrap()
        .source_attachment
        .clone();
    let target_abort = input
        .request
        .network
        .as_ref()
        .and_then(|net| net.target_abort.as_ref())
        .ok_or_else(|| fenced("source TAP reopen requires the exact target network abort"))?;
    let abort_details = &input.request.abort.as_ref().unwrap()["details"]["network_aborted"];
    if target_abort.transfer != transfer
        || target_abort.state != "aborted"
        || target_abort.published
        || *abort_details != json!(target_abort)
        || scope != encode(&transfer)?
    {
        return Err(fenced(
            "target network abort differs from the source TAP fence",
        ));
    }
    let lease = catalog.tap_lease(&transfer.attachment_id)?;
    let reopened_revision = revision
        .checked_add(1)
        .ok_or_else(|| fenced("source TAP reopen revision is exhausted"))?;
    let revision_now = if phase == "reopened" {
        reopened_revision
    } else {
        revision
    };
    if lease.lease_id != id
        || lease.lease_id != reopened.lease.lease_id
        || lease.broker_session_id != reopened.lease.broker_session_id
        || revision < transfer.attachment_revision
        || lease.revision != revision_now
        || !lease.matches(execution)
        || lease.state != "attached"
        || !network_transfer::source_descriptor(&lease.attachment, &transfer)
        || network_memberships::lookup(&catalog.db, &execution.instance_id)?
            != input.request.network.as_ref().unwrap().membership
    {
        return Err(fenced("source TAP reopen would change the original lease"));
    }
    let recovered_tap = if revision > transfer.attachment_revision {
        let broker_session_id = catalog
            .db
            .query_row(
                "SELECT w.broker_session_id FROM network_kernel_receipts k
             JOIN network_tap_leases l USING(lease_id)
             JOIN worker_state w ON w.singleton=1 AND w.host_boot_id=l.host_boot_id
             WHERE l.lease_id=?1 AND l.broker_session_id=?2
               AND k.adopted_session_id=w.broker_session_id
               AND w.broker_session_id<>l.broker_session_id",
                params![id, reopened.lease.broker_session_id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| {
                fenced("source TAP revision advanced without the exact broker recovery proof")
            })?;
        Some(RecoveredTap {
            original_revision: transfer.attachment_revision,
            closed_revision: revision,
            broker_session_id,
        })
    } else {
        None
    };
    if phase != "reopened" {
        catalog.db.execute(
            "UPDATE machine_migration_source_taps SET phase='reopening' WHERE migration_id=?",
            [&input.ticket().id],
        )?;
        let kernel_scope = serde_json::from_str(&kernel_scope)
            .map_err(|_| fenced("invalid persisted migration TAP kernel scope"))?;
        network.reopen_migration_source(&lease, &kernel_scope)?;
        let tx = catalog.db.unchecked_transaction()?;
        if tx.execute(
            "UPDATE network_tap_leases SET revision=revision+1 WHERE lease_id=? AND revision=? AND state='attached'",
            params![id,revision],
        )? != 1 {
            return Err(fenced("source TAP revision changed during the exact reopen"));
        }
        tx.execute(
            "UPDATE private_packet_wake_rules SET source_lease_revision=?1+1
             WHERE source_lease=?2 AND source_lease_revision=?1 AND source_attachment=?3
               AND source_incarnation=?4 AND source_epoch=?5",
            params![
                revision,
                id,
                transfer.attachment_id,
                execution.incarnation_id,
                execution.execution_epoch
            ],
        )?;
        tx.execute(
            "UPDATE machine_migration_source_taps SET phase='reopened' WHERE migration_id=?",
            [&input.ticket().id],
        )?;
        tx.commit()?;
    }
    reopened.lease = catalog.tap_lease(&transfer.attachment_id)?;
    if reopened.lease.gate != "open"
        || reopened.lease.lease_id != id
        || reopened.lease.revision != reopened_revision
    {
        return Err(fenced(
            "reopened source TAP has no exact publication receipt",
        ));
    }
    Ok(ResumedNetwork {
        reopened_attachment: Some(reopened),
        recovered_tap,
    })
}

fn source_fence(
    catalog: &mut Catalog,
    objects: &File,
    points: &mut StatePoints,
    input: &Input,
    boot: &str,
    network: &NetworkRuntime,
) -> Result<Value> {
    let ready = input.check(
        input.request.ready.as_ref(),
        "prepare_target",
        &input.ticket().target,
    )?;
    let hold =
        previous(catalog, input, "hold_source")?.ok_or_else(|| fenced("source hold is absent"))?;
    if input.request.ready.as_ref().unwrap()["manifest_digest"] != hold["manifest_digest"] {
        return Err(fenced(
            "target readiness does not match the captured manifest",
        ));
    }
    let transfer = requested_transfer(input);
    check_ready_network(input, transfer.as_ref())?;
    let (execution, capture_id, manifest_digest, writer_gate, relay_gate, tap_gate) =
        if input.endpoint().execution.incarnation_id.is_none() {
            let (epoch, incarnation, active) =
                crate::catalog::binding(&catalog.db, "deep", &input.endpoint().execution.instance_id)?;
            if epoch != input.endpoint().execution.execution_epoch
                || incarnation.is_some()
                || active.as_deref() != Some(&input.op())
            {
                return Err(fenced("stopped writer slot or migration operation changed"));
            }
            let (execution, _) = source_plan(catalog, input)?;
            let details: HeldDetails = serde_json::from_value(hold["details"].clone())
                .map_err(|_| fenced("stopped source hold receipt is malformed"))?;
            for device in details.devices.iter().filter(|d| !d.disk.read_only) {
                let head: String = catalog.db.query_row(
                    "SELECT head_resource_id FROM volume_heads WHERE volume_id=?",
                    [&device.volume_id],
                    |r| r.get(0),
                )?;
                let closure = catalog.block_closure(&head)?;
                crate::blocks::fence_head_for_seal(objects, &closure[0], false)?;
            }
            (execution, None, hold["manifest_digest"].clone(), "confirmed_stopped", "exited", "retired")
        } else {
            let (execution, session, token, capture_id, manifest_digest) = if input.ticket().mode == "cold" {
                let (execution, plan) = source_plan(catalog, input)?;
                let (session, token) = source_hold_scope(catalog, &input.op())?;
                let details: HeldDetails = serde_json::from_value(hold["details"].clone())
                    .map_err(|_| fenced("cold source hold receipt is malformed"))?;
                let current = cold_source_disks(catalog, objects, &execution, &input.op(), &token, plan.devices)?;
                if encode(current)? != encode(&details.devices)? {
                    return Err(fenced("cold migration writer cut changed"));
                }
                (execution, session, token, None, hold["manifest_digest"].clone())
            } else {
                let record = source_point(catalog, input)?;
                if record.phase != "durable" {
                    return Err(fenced("source StatePoint no longer owns the exact held writer pivot"));
                }
                let execution = catalog.execution(&record.point.incarnation_id)?;
                let operation = catalog.operation(&record.operation_id)?;
                let sealed = points.migration_disk_roots(catalog, objects, &record, &operation, &execution)?;
                if sealed != record.point.disk_generations
                    || record.point.devices.iter().filter(|d| d.is_network()).count() != usize::from(transfer.is_some())
                {
                    return Err(fenced("source writer set or measured network inventory changed"));
                }
                (execution, record.export.session, record.export.hold_token, Some(record.export.capture_id), json!(record.manifest_digest))
            };
            let endpoint = NativeEndpoint::load(&catalog.db, &execution.incarnation_id, boot)?;
            require_held_reply(&endpoint.command(&format!("CAPTURE_STOP_RESERVE {session} {token}"))?, session, &token, true)?;
            (execution, capture_id, manifest_digest, "capture_stop_reserved", "parked", "closed")
        };
    let overlay_fence = transfer
        .as_ref()
        .map(|transfer| close_source_tap(catalog, input, network, &execution, transfer))
        .transpose()?
        .flatten();
    let mut body = json!({
        "manifest_digest": manifest_digest,
        "details": {
            "ready_proof": ready,
            "writer_gate": writer_gate,
            "relay_gate": relay_gate,
            "tap_gate": transfer.as_ref().map(|_| tap_gate),
            "overlay_fence": overlay_fence,
        }
    });
    if let Some(id) = capture_id {
        body["capture_id"] = json!(id);
    }
    remember(catalog, input, "fenced", body)
}

fn require_local(
    catalog: &Catalog,
    input: &Input,
    step: &str,
    supplied: Option<&Value>,
) -> Result<()> {
    input.check(supplied, step, input.endpoint())?;
    if previous(catalog, input, step)?.as_ref() != supplied {
        return Err(fenced(
            "decision does not cite this Worker’s durable receipt",
        ));
    }
    Ok(())
}

fn record_decision(catalog: &Catalog, input: &Input, prior: Option<&str>) -> Result<()> {
    let decision = input.decision()?;
    if prior.is_some_and(|prior| prior != decision) {
        return Err(fenced(
            "owner decision changed after the Worker accepted it",
        ));
    }
    catalog.db.execute("UPDATE machine_migrations SET decision_json=? WHERE migration_id=? AND decision_json IS NULL",
        params![decision,input.ticket().id])?;
    Ok(())
}

fn release_saved_import(
    catalog: &mut Catalog,
    imports: &mut crate::disk_closure_import::Actor,
    input: &Input,
    raw: &str,
    migration_id: Option<&str>,
) -> Result<()> {
    let spec: Value =
        serde_json::from_str(raw).map_err(|error| Fault::invalid(error.to_string()))?;
    let request = input.native(
        input.endpoint().execution.clone(),
        json!({
            "import_id": spec["import_id"],
            "closure_digest": spec["closure_digest"],
            "worker_manifest_digest": spec["worker_manifest_digest"]
        }),
    );
    match imports.release(catalog, &request, migration_id) {
        Err(error) if error.code != "E_NOT_FOUND" => Err(error),
        _ => Ok(()),
    }
}

fn release_import(
    catalog: &mut Catalog,
    imports: &mut crate::disk_closure_import::Actor,
    points: &Path,
    input: &Input,
) -> Result<()> {
    let present: Option<String> = catalog.db.query_row(
        "SELECT import_json FROM machine_migrations WHERE migration_id=?",
        [&input.ticket().id],
        |row| row.get(0),
    )?;
    if let Some(raw) = present {
        release_saved_import(catalog, imports, input, &raw, Some(&input.ticket().id))?;
    }
    if input.ticket().mode == "live" {
        // An interrupted StatePoint import can have published the verified
        // directory before its catalog transaction. The migration-scoped
        // representation has no owner in that case.
        let source = native_id(&input.ticket().id, "source");
        let representation = managed::key(&source, "representation", 0);
        match catalog.resource(&representation) {
            Ok(_) => (),
            Err(error) if error.code == "E_NOT_FOUND" => {
                crate::statepoint_store::collect(points, &representation)
                    .map_err(crate::statepoint_capture::host_io)?;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn validate_boot_intent(catalog: &Catalog, input: &Input) -> Result<()> {
    if input.ticket().mode == "cold"
        && boot_environment::attempt(&catalog.db, &input.op())? != input.request.boot_environment
    {
        return Err(conflict("cold migration boot environment changed"));
    }
    Ok(())
}

fn abort_receipt(input: &Input) -> Result<()> {
    input.check(
        input.request.abort.as_ref(),
        "abort_target",
        &input.ticket().target,
    )?;
    let details = &input.request.abort.as_ref().unwrap()["details"];
    if !["writer_closed", "tap_closed", "relay_closed"]
        .iter()
        .all(|key| details[*key] == true)
    {
        return Err(fenced(
            "target has not corroborated writer, TAP and relay retirement",
        ));
    }
    Ok(())
}

fn source_overlay_fence(input: &Input, transfer: &Transfer) -> Result<Option<SourceFence>> {
    let scope = input.request.network.as_ref().unwrap();
    let fence = input
        .request
        .fence
        .as_ref()
        .ok_or_else(|| fenced("missing exact source fence"))?;
    let details = &fence["details"];
    let stopped = input.ticket().source.execution.incarnation_id.is_none();
    let tap_gate = if stopped { "retired" } else { "closed" };
    let writer_gate = if stopped {
        "confirmed_stopped"
    } else {
        "capture_stop_reserved"
    };
    let relay_gate = if stopped { "exited" } else { "parked" };
    if details["tap_gate"] != tap_gate
        || details["writer_gate"] != writer_gate
        || details["relay_gate"] != relay_gate
        || details["overlay_fence"] != json!(scope.overlay_fence)
        || (transfer.network_mode == "native") != scope.overlay_fence.is_some()
        || scope
            .overlay_fence
            .as_ref()
            .is_some_and(|proof| !proof.binds(&source_network_expected(input)))
    {
        return Err(fenced(
            "committed network transfer lacks the exact source TAP, writer and relay gates",
        ));
    }
    Ok(scope.overlay_fence.clone())
}

pub(crate) fn cold_target(
    db: &rusqlite::Connection,
    operation: &str,
    migration: &str,
) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM machine_migrations WHERE side='target' AND native_operation_id=?
         AND migration_id=? AND json_extract(ticket_json,'$.mode')='cold')",
        params![operation,migration], |r|r.get(0),
    )?)
}

pub(crate) fn query_boot_environment(catalog: &Catalog, request: &Request) -> Result<Value> {
    let operation = catalog.matching_operation(request)?;
    let (_, _, expected) = request.scope()?;
    let attempt: boot_environment::Attempt = request.payload()?;
    let id = &operation.operation_id;
    let eligible = catalog.exists(
        "SELECT EXISTS(SELECT 1 FROM machine_migrations WHERE side='target' AND native_operation_id=?
         AND ticket_digest=? AND json_extract(ticket_json,'$.mode')='cold'
         AND state IN ('prepared','active','complete'))",
        params![id, operation.request_digest],
    )?;
    if !eligible
        || operation.kind != "launch"
        || expected.incarnation_id.is_some()
        || expected.execution_epoch != operation.expected_execution_epoch
        || boot_environment::attempt(&catalog.db, id)?.as_ref() != Some(&attempt)
        || operation.phase == "ABORTED"
    {
        return Err(fenced(
            "boot environment requires the original queued cold migration",
        ));
    }
    Ok(json!(operation))
}

fn seal_aborted_target_heads(catalog: &mut Catalog, objects: &File, input: &Input) -> Result<()> {
    let native = input.native_current();
    let operation = match catalog.matching_operation(&native) {
        Ok(operation) => operation,
        Err(error) if error.code == "E_NOT_FOUND" => return Ok(()),
        Err(error) => return Err(error),
    };
    let op = &operation.operation_id;
    if !operation.launches_execution()
        || operation.phase != "ABORTED"
        || operation.expected_incarnation_id.is_some()
        || operation.expected_execution_epoch.checked_add(1)
            != Some(input.endpoint().execution.execution_epoch)
    {
        return Err(fenced(
            "target disk cleanup requires the exact aborted launch",
        ));
    }
    let plan = managed::plan(catalog, &operation)?
        .filter(|plan| plan.launch.execution == input.endpoint().execution)
        .ok_or_else(|| fenced("aborted target launch lost its exact disk plan"))?;
    let tx = catalog.db.unchecked_transaction()?;
    let has_authority: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM machine_migrations WHERE migration_id=?1 AND side='target'
                        AND native_operation_id=?2 AND state='aborting' AND decision_json IS NULL)
             AND NOT EXISTS(SELECT 1 FROM executions WHERE last_operation_id=?2 AND phase<>'exited')
             AND NOT EXISTS(SELECT 1 FROM writer_reservations WHERE operation_id=?2)
             AND NOT EXISTS(SELECT 1 FROM writer_grants WHERE operation_id=?2 AND state<>'released')",
        params![input.ticket().id,op], |row|row.get(0),
    )?;
    if !has_authority {
        return Err(fenced(
            "aborted target retains an execution or writer, or its migration decision changed",
        ));
    }
    let mut locks = Vec::new();
    let mut sealed = Vec::new();
    for device in &plan.devices {
        let Some(head) = device.head_id.as_deref() else {
            continue;
        };
        if device.reattach || device.disk.read_only {
            return Err(fenced(
                "aborted migration launch does not own one of its disk heads",
            ));
        }
        let before: Option<(String, String)> = tx
            .query_row(
                "SELECT head_resource_id,backing_identity FROM volume_heads WHERE volume_id=?",
                [&device.volume_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((registered, identity)) = before else {
            if let Some((owner, spec, _)) = catalog.block_intent(head)? {
                if owner != *op || !spec.sealed {
                    return Err(fenced("aborted migration has an unaccounted disk head"));
                }
                sealed.push(head);
            }
            continue;
        };
        let (owner, spec, saved_identity) = catalog
            .block_intent(head)?
            .ok_or_else(|| fenced("aborted target head has no managed backing"))?;
        let expected = plan
            .head_spec(head)
            .ok_or_else(|| fenced("aborted target disk head changed"))?;
        let writer: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM writer_reservations WHERE volume_id=?1 OR head_resource_id=?2)
                OR EXISTS(SELECT 1 FROM root_refs WHERE owner_kind='block_seal' AND resource_id=?2 AND state='active')",
            params![device.volume_id,head], |row|row.get(0),
        )?;
        if registered != head
            || owner != *op
            || spec != expected
            || !spec.mutable()
            || saved_identity.as_deref() != Some(&identity)
            || writer
        {
            return Err(fenced(
                "aborted target head or writer authority differs from its exact launch",
            ));
        }
        let mut object = catalog.block_closure(head)?.remove(0);
        let (directory, file) = crate::blocks::fence_head_for_seal(objects, &object, true)?;
        crate::blocks::seal_fenced_head(&directory, &file, &mut object)?;
        if tx.execute(
            "DELETE FROM volume_heads WHERE volume_id=?1 AND head_resource_id=?2 AND backing_identity=?3",
            params![device.volume_id,head,identity],
        )? != 1 {
            return Err(fenced("aborted target disk head changed while being discarded"));
        }
        crate::blocks::publish_seal_record(&tx, op, &object)?;
        tx.execute(
            "UPDATE root_refs SET state='dropped',revision=revision+1
             WHERE owner_kind='operation' AND owner_id=?1 AND resource_id=?2 AND state='active'",
            params![op, head],
        )?;
        locks.push(file);
        sealed.push(head);
    }
    tx.commit()?;
    drop(locks);
    // The target heads are immutable staging garbage after the transaction.
    // If collection is interrupted, the Worker resumes from 'deleting'.
    for head in sealed {
        let resource = catalog.resource(head)?;
        if resource["state"] == "available" {
            let revision = resource["revision"]
                .as_i64()
                .ok_or_else(|| fenced("aborted target disk has no catalog revision"))?;
            match catalog.mark_gc(head, revision) {
                Ok(_) => (),
                Err(error) if error.code == "E_RESOURCE_PINNED" => (),
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

fn abort_target_tap(catalog: &Catalog, network: &mut NetworkRuntime, input: &Input) -> Result<()> {
    let Some(transfer) = requested_transfer(input) else {
        return Ok(());
    };
    match catalog.tap_lease(&transfer.target_attachment_id) {
        Ok(lease) if lease.operation_id == input.op() && lease.state == "quarantined" => {
            network.retire_port(catalog, &lease)?;
        }
        Ok(_) => return Err(fenced("target TAP effects have not been retired")),
        Err(error) if error.code == "E_NOT_FOUND" => (),
        Err(error) => return Err(error),
    }
    if catalog.exists(
        "SELECT EXISTS(SELECT 1 FROM network_attachments WHERE operation_id=? AND state='unknown')",
        [&input.op()],
    )? {
        return Err(fenced(
            "target network preparation must be reconciled before abort",
        ));
    }
    catalog.db.execute(
        "UPDATE network_attachments SET state='released',revision=revision+1
         WHERE operation_id=? AND attachment_id=? AND state='reserved'",
        params![input.op(), transfer.target_attachment_id],
    )?;
    Ok(())
}

impl crate::worker::Worker {
    pub(crate) fn migration_stream(&mut self, wire: &Request) -> Result<(Value, std::os::unix::net::UnixStream)> {
        let StreamRequest { source: input, roots, full_ram } = wire.payload()?;
        input.validate(&self.catalog, wire)?;
        if input.import.is_some() || roots.len() > 128 || roots.iter().any(|id| !valid_id(id))
            || full_ram && (input.ticket().mode != "live" || input.request.step != "hold_source")
        {
            return Err(Fault::invalid("invalid source stream selection"));
        }
        let ticket = input.ticket();
        let mut reader = None;
        let (cut, raw) = match (input.request.step.as_str(), ticket.mode.as_str()) {
            ("inspect_source", "live") => {
                let cut = self.migration_template(&input)?;
                let raw = serde_json::to_vec(&cut).map_err(|e| Fault::invalid(e.to_string()))?;
                (cut, raw)
            }
            ("hold_source", mode) => {
                if state(&self.catalog, &input)? != Some(("held".into(), None)) {
                    return Err(fenced("migration stream requires the undecided original hold"));
                }
                require_local(&self.catalog, &input, "hold_source", input.request.hold.as_ref())?;
                verify_network_intent(&self.catalog, &input)?;
                let details = &input.request.hold.as_ref().unwrap()["details"];
                if mode == "live" {
                    let record = source_point(&self.catalog, &input)?;
                    if record.phase != "durable" || !self.catalog.exists(
                        "SELECT EXISTS(SELECT 1 FROM root_refs WHERE owner_kind='statepoint_hibernate'
                            AND owner_id=? AND resource_id=? AND created_by_operation=? AND state='active')",
                        params![record.point.capture_id, record.point.representation_id, record.operation_id],
                    )? {
                        return Err(fenced("source lost its held StatePoint"));
                    }
                    let (hash, cut, raw) = read_source_cut(self.statepoints.directory(), &input, &record)?;
                    if details["cut_manifest_digest"] != hash {
                        return Err(fenced("Live stream differs from held cut"));
                    }
                    reader = Some(held_ram_reader(&self.catalog, &self.boot, &record)?);
                    (cut, raw)
                } else {
                    let request = input.native(input.endpoint().execution.clone(), json!({
                        "backup_id":source_pin_id(&input), "state_reader_id":input.endpoint().reader_id,
                        "capture_ids":[], "generation_ids":details["generation_ids"],
                        "bundle_manifest":input.bundle_manifest, "require_member_digests":true,
                    }));
                    let (_, file) = self.backup_closures.prepare(&mut self.catalog, self.statepoints.directory(),
                        &self.objects, &request)?;
                    backup_closure::disk_transfer(file)?
                }
            }
            _ => return Err(Fault::invalid("invalid source stream step")),
        };
        let hash = digest(&raw);
        let body = stream::open(&self.catalog, &self.objects, self.statepoints.directory(), cut, raw,
            &roots, reader, full_ram)?;
        Ok((json!({"migration_id":ticket.id,"manifest_digest":hash}), body))
    }

    fn release_source_pin(&mut self, input: &Input) -> Result<()> {
        if previous(&self.catalog, input, "hold_source")?.is_some_and(|hold|
            hold["details"]["cut_manifest_digest"].as_str().is_some_and(valid_digest)) {
            return Ok(());
        }
        let request = input.native(input.endpoint().execution.clone(), json!({"backup_id":source_pin_id(input)}));
        match self.backup_closures.release(&mut self.catalog, &request) {
            Err(fault) if fault.code != "E_NOT_FOUND" => Err(fault),
            _ => Ok(()),
        }
    }

    fn cold_migration_source_exited(&mut self, input: &Input) -> Result<bool> {
        let source = &input.ticket().source;
        if input.ticket().mode != "cold" || source.execution.incarnation_id.is_none() {
            return Ok(false);
        }
        let native = input.native(source.execution.clone(), json!({}));
        let execution = self.scoped_execution(&native)?;
        if !self.exit_observed(&execution)? {
            return Ok(false);
        }
        let incarnation = execution.incarnation_id.clone();
        self.finalize_scoped_execution(execution)?;
        if !self.catalog.exists(
            "SELECT EXISTS(SELECT 1 FROM instance_bindings b JOIN executions e
                ON e.instance_id=b.instance_id AND e.route_id=b.route_id AND e.execution_epoch=b.execution_epoch
                WHERE e.incarnation_id=?1 AND e.execution_epoch=?2 AND e.bundle_digest=?3
                    AND e.phase='exited' AND b.incarnation_id IS NULL)
            AND NOT EXISTS(SELECT 1 FROM writer_reservations WHERE incarnation_id=?1)
            AND NOT EXISTS(SELECT 1 FROM writer_grants WHERE incarnation_id=?1 AND state<>'released')
            AND NOT EXISTS(SELECT 1 FROM network_tap_leases WHERE incarnation_id=?1 AND state<>'retired')",
            params![incarnation, source.execution.execution_epoch, source.bundle_digest],
        )? {
            return Err(crate::grants::fence_unproven("cold migration source exit still has unsettled authority"));
        }
        Ok(true)
    }

    pub(crate) fn machine_migration(
        &mut self,
        request: &Request,
        descriptors: Vec<OwnedFd>,
    ) -> Result<Value> {
        let input: Input = request.payload()?;
        input.validate(&self.catalog, request)?;
        let step = input.request.step.as_str();
        if !matches!(step, "prepare_target" | "prewarm_target") && !descriptors.is_empty() {
            return Err(Fault::invalid("unexpected migration transfer descriptor"));
        }
        if matches!(step, "hold_source" | "fence_source") && self.cold_migration_source_exited(&input)? {
            return Err(Fault::new("E_MIGRATION_COLD_SOURCE_EXITED", "cold migration source exited before the owner decision"));
        }
        let mut current = state(&self.catalog, &input)?;
        if current.is_none() {
            if !matches!(
                step,
                "inspect_source"
                    | "preflight_target"
                    | "prewarm_target"
                    | "hold_source"
                    | "prepare_target"
                    | "abort_target"
                    | "resume_source"
            ) {
                return Err(fenced("migration side was not admitted"));
            }
            if step == "abort_target" || step == "resume_source" {
                if step == "resume_source" {
                    input.check(
                        input.request.abort.as_ref(),
                        "abort_target",
                        &input.ticket().target,
                    )?;
                    source_plan(&self.catalog, &input)?;
                }
                reserve(&self.catalog, &input)?;
                current = Some(("reserved".into(), None));
            }
        }
        verify_network_intent(&self.catalog, &input)?;
        if let Some(result) = previous(&self.catalog, &input, step)? {
            let (phase, decision) = current.as_ref().expect("recorded step has migration state");
            if (phase == "aborted" && step != "abort_target")
                || (phase == "resumed" && step != "resume_source")
                || (step == "hold_source" && phase != "held")
            {
                return Err(fenced("migration step no longer has the claimed authority"));
            }
            match step {
                "preflight_target" if input.ticket().mode == "live" => {
                    let proof = input.check(input.request.hold.as_ref(), "inspect_source", &input.ticket().source)?;
                    if result["details"]["source_proof"] != proof {
                        return Err(fenced("preflight replay changed the original source inspection"));
                    }
                    if phase == "reserved" && (!self.precopy_target.has_ram(&input.ticket().id) ||
                        !crate::migration_preparation::ready(&self.catalog, &input.op(), &self.boot)?) {
                        return if self.precopy_target.has_ram(&input.ticket().id) {
                            Err(pending("waiting for the target KVM to register its stopped memory"))
                        } else {
                            Err(Fault::new("E_CAPTURE_LOST", "target Worker lost incoming RAM"))
                        };
                    }
                }
                "prewarm_target" => prewarm::replay(&input, &result)?,
                "activate_target" | "finalize_source" | "finalize_target" => {
                    if decision.as_deref() != Some(input.decision()?.as_str()) {
                        return Err(fenced("owner decision changed on replay"));
                    }
                    if step == "activate_target" {
                        validate_boot_intent(&self.catalog, &input)?;
                        let execution = self.scoped_execution(&input.native_current())?;
                        self.verify_live_execution(&execution)?;
                    }
                }
                "hold_source"
                    if input
                        .request
                        .hold
                        .as_ref()
                        .is_some_and(|hold| hold["step"] == "hold_source") =>
                {
                    require_local(
                        &self.catalog,
                        &input,
                        "hold_source",
                        input.request.hold.as_ref(),
                    )?;
                }
                "prepare_target" => {
                    input.check(
                        input.request.hold.as_ref(),
                        "hold_source",
                        &input.ticket().source,
                    )?;
                    validate_boot_intent(&self.catalog, &input)?;
                    let hold = input.request.hold.as_ref().unwrap();
                    if result["manifest_digest"] != hold["manifest_digest"]
                        || result["capture_id"] != hold["capture_id"]
                    {
                        return Err(fenced(
                            "target prepare retry changed the original source hold",
                        ));
                    }
                    if input.ticket().mode == "live" {
                        self.verify_live_execution(&self.scoped_execution(&input.native_current())?)?;
                    }
                }
                "fence_source" => {
                    let ready = input.check(
                        input.request.ready.as_ref(),
                        "prepare_target",
                        &input.ticket().target,
                    )?;
                    if result["details"]["ready_proof"] != ready {
                        return Err(fenced("target ready proof changed on source fence replay"));
                    }
                }
                "resume_source" => abort_receipt(&input)?,
                _ => (),
            }
            if matches!(step, "resume_source" | "finalize_source") {
                self.release_source_pin(&input)?;
            }
            return Ok(result);
        }
        let (phase, decision) = current.unwrap_or_else(|| ("new".into(), None));
        match (step, phase.as_str()) {
            ("inspect_source", "new") => inspect(&mut self.catalog, &input, &self.boot),
            ("preflight_target", "new" | "reserved") => {
                preflight_target(&mut self.catalog, &input, &self.boot, &mut self.network, &self.precopy_target)
            }
            ("prewarm_target", "new" | "reserved") => prewarm::target(
                &mut self.catalog,
                &self.objects,
                &self.boot,
                &self.network,
                &mut self.closure_imports,
                &input,
                request,
                descriptors,
            ),
            ("hold_source", "new" | "reserved") => hold_source(
                &mut self.catalog,
                &self.objects,
                &self.boot,
                &input,
                &self.network,
                self.statepoints.directory(),
            ),
            ("prepare_target", "new" | "reserved" | "importing" | "imported") => {
                let verify = |catalog: &Catalog, execution: &Execution| {
                    Self::verify_live_execution_at(catalog, &self.boot, &self.executions, execution)
                };
                prepare_target(
                    &mut self.catalog,
                    &self.objects,
                    &mut self.closure_imports,
                    &mut self.statepoints,
                    &self.boot,
                    &input,
                    request,
                    descriptors,
                    &mut self.network,
                    &self.activation,
                    verify,
                )
            }
            ("fence_source", "held") => source_fence(
                &mut self.catalog,
                &self.objects,
                &mut self.statepoints,
                &input,
                &self.boot,
                &self.network,
            ),
            ("activate_target", "prepared") => {
                require_local(
                    &self.catalog,
                    &input,
                    "prepare_target",
                    input.request.ready.as_ref(),
                )?;
                validate_boot_intent(&self.catalog, &input)?;
                let transfer = requested_transfer(&input);
                let source_fence = transfer
                    .as_ref()
                    .map(|transfer| source_overlay_fence(&input, transfer))
                    .transpose()?
                    .flatten();
                record_decision(&self.catalog, &input, decision.as_deref())?;
                let mut published = None;
                if let Some(transfer) = transfer.as_ref() {
                    let owner =
                        OwnerDecision::migration(transfer, input.ticket().target.owner_epoch);
                    if input.ticket().mode == "cold" {
                        if network_transfer::awaiting_owner(&self.catalog, &input.op())?
                            && transfer.network_mode == "native"
                        {
                            network_transfer::authorize_overlay_commit(
                                self.network.overlay(),
                                transfer,
                                source_fence.as_ref(),
                            )?;
                        }
                        network_transfer::authorize_cold(
                            &self.catalog,
                            &input.op(),
                            transfer,
                            &owner,
                        )?;
                    } else {
                        let native = input.native(input.endpoint().execution.clone(), json!({}))
                            .derived("CommitTransfer",json!({"transfer":transfer,"owner_decision":owner,"source_fence":source_fence}));
                        let execution = self.scoped_execution(&native)?;
                        let verify = || {
                            Self::verify_live_execution_at(
                                &self.catalog,
                                &self.boot,
                                &self.executions,
                                &execution,
                            )
                        };
                        verify()?;
                        let receipt = network_transfer::handle(
                            &self.catalog,
                            &execution,
                            &native,
                            &mut self.network,
                            &self.activation,
                            verify,
                        )?;
                        if !receipt.published {
                            return Err(pending("committed target TAP publication is in progress"));
                        }
                        published = Some(receipt);
                    }
                }
                let native = input.native_current();
                if input.ticket().mode == "live" && self.catalog.operation(&input.op())?.phase == "NEW" {
                    self.progress_managed_target(&native)?;
                }
                let op = self.catalog.operation(&input.op())?;
                if op.phase == "ABORTED" {
                    return Err(fenced("committed target launch failed"));
                }
                if op.phase != "COMPLETED" {
                    return Err(pending("committed target activation is in progress"));
                }
                let execution = self.scoped_execution(&native)?;
                self.verify_live_execution(&execution)?;
                if let Some(transfer) = transfer.as_ref().filter(|_| input.ticket().mode == "cold")
                {
                    published = Some(network_transfer::observe_cold(
                        &self.catalog,
                        &input.op(),
                        transfer,
                        &execution,
                    )?);
                }
                let product_volumes =
                    products::observations(&self.catalog, &native, &input.ticket().id)?;
                remember(
                    &mut self.catalog,
                    &input,
                    "active",
                    json!({"details":{"product_volumes":product_volumes,"network_published":published,
                        "boot_environment":op.boot_environment}}),
                )
            }
            ("abort_target", "reserved" | "importing" | "imported" | "prepared" | "aborting")
                if decision.is_none() =>
            {
                self.catalog.db.execute(
                    "UPDATE machine_migrations SET state='aborting' WHERE migration_id=? AND state<>'aborting'",
                    [&input.ticket().id],
                )?;
                if let Some(preparation) = crate::migration_preparation::lookup(&self.catalog, &input.op())? {
                    crate::migration_preparation::fence(
                        &self.catalog, &self.boot, &input.endpoint().bundle_digest, &preparation,
                    )?;
                }
                match self.catalog.operation(&input.op()) {
                    Ok(operation) if operation.phase == "NEW" => {
                        let execution = match self.catalog.execution(
                            input
                                .endpoint()
                                .execution
                                .incarnation_id
                                .as_deref()
                                .unwrap(),
                        ) {
                            Ok(execution) => Some(execution),
                            Err(error) if error.code == "E_NOT_FOUND" => None,
                            Err(error) => return Err(error),
                        };
                        let epoch = if let Some(execution) = execution {
                            if !self.stop_vmm(&execution)? {
                                return Err(self.wait_migration_exit(&execution.incarnation_id));
                            }
                            self.finalize_scoped_execution(execution)?;
                            input.endpoint().execution.execution_epoch
                        } else {
                            input.endpoint().execution.execution_epoch - 1
                        };
                        abort_target_tap(&self.catalog, &mut self.network, &input)?;
                        let native = input.native(
                            Expected {
                                instance_id: input.endpoint().execution.instance_id.clone(),
                                incarnation_id: None,
                                execution_epoch: epoch,
                            },
                            json!({}),
                        );
                        self.catalog.finish(&native, true, operation.revision)?;
                    }
                    Ok(operation) if operation.phase != "ABORTED" => {
                        return Err(fenced("target operation has effects"));
                    }
                    Ok(_) => (),
                    Err(error) if error.code == "E_NOT_FOUND" => (),
                    Err(error) => return Err(error),
                }
                abort_target_tap(&self.catalog, &mut self.network, &input)?;
                let prepared = previous(&self.catalog, &input, "prepare_target")?;
                let aborted = if prepared
                    .as_ref()
                    .is_some_and(|receipt| !receipt["details"]["network_prepared"].is_null())
                {
                    Some(network_transfer::abort_migration(
                        &self.catalog,
                        &requested_transfer(&input).unwrap(),
                        &input.op(),
                    )?)
                } else {
                    None
                };
                let cancelled_capture: Option<String> = self.catalog.db.query_row(
                    "SELECT r.capture_id FROM managed_state_restores r JOIN operations o USING(operation_id)
                     WHERE r.operation_id=? AND o.phase='ABORTED'",
                    [&input.op()],
                    |row| row.get(0),
                ).optional()?;
                if cancelled_capture.as_deref().is_some_and(|capture| {
                    !self.statepoints.discard_restore_preparation(capture)
                }) {
                    return Err(crate::bulk_work::deferred());
                }
                self.precopy_target.remove(&input.ticket().id);
                seal_aborted_target_heads(&mut self.catalog, &self.objects, &input)?;
                release_import(
                    &mut self.catalog,
                    &mut self.closure_imports,
                    self.statepoints.directory(),
                    &input,
                )?;
                prewarm::release(&mut self.catalog, &mut self.closure_imports, &input)?;
                // A retry must never mistake restored historical heads for provisional target heads.
                remember_with(
                    &mut self.catalog,
                    &input,
                    "aborted",
                    json!({"details":{
                    "writer_closed":true,"tap_closed":true,"relay_closed":true,"network_aborted":aborted}}),
                    |tx| products::remove_aborted_target(tx, &input.ticket().id),
                )
            }
            ("resume_source", "reserved" | "held" | "fenced" | "resuming")
                if decision.is_none() =>
            {
                self.abort_source_precopy_if_any(Some(&input.ticket().id));
                abort_receipt(&input)?;
                self.statepoints.take_migration_cut(&input.op());
                if self.cold_migration_source_exited(&input)? {
                    self.release_source_pin(&input)?;
                    return remember(&mut self.catalog, &input, "resumed",
                        json!({"details":{"stopped_execution":execution_json(&input.ticket().source.execution)}}));
                }
                self.catalog.db.execute(
                    "UPDATE machine_migrations SET state='resuming' WHERE migration_id=?",
                    [&input.ticket().id],
                )?;
                match self.catalog.operation(&input.op()) {
                    Ok(operation)
                        if operation.phase == "NEW" && operation.kind == "migration_copy" =>
                    {
                        finish_stopped_source(&mut self.catalog, &self.objects, &input)?;
                    }
                    Ok(operation) if operation.phase == "NEW" => {
                        let native = input.native_current();
                        crate::managed_fork::cancel(
                            &mut self.catalog,
                            &native,
                            crate::managed_fork::Control {
                                expected_revision: operation.revision,
                            },
                        )?;
                        return Err(pending("waiting for the original source gate to return"));
                    }
                    Ok(operation)
                        if operation.phase != "ABORTED" && operation.kind != "migration_copy" =>
                    {
                        return Err(fenced("source already crossed the irreversible stop"));
                    }
                    Ok(_) => (),
                    Err(error) if error.code == "E_NOT_FOUND" => (),
                    Err(error) => return Err(error),
                }
                self.release_source_pin(&input)?;
                let reopened = if input.endpoint().execution.incarnation_id.is_some() {
                    let native = input.native_current();
                    let execution = self.scoped_execution(&native)?;
                    self.verify_live_execution(&execution)?;
                    let reopened =
                        reopen_source_tap(&self.catalog, &input, &self.network, &execution)?;
                    self.verify_live_execution(&execution)?;
                    reopened
                } else {
                    let (execution, plan) = source_plan(&self.catalog, &input)?;
                    expected_source_attachment(&self.catalog, &input, &execution, &plan)?;
                    ResumedNetwork::default()
                };
                remember(
                    &mut self.catalog,
                    &input,
                    "resumed",
                    json!({"details":reopened}),
                )
            }
            ("finalize_source", "fenced") => {
                require_local(
                    &self.catalog,
                    &input,
                    "fence_source",
                    input.request.fence.as_ref(),
                )?;
                record_decision(&self.catalog, &input, decision.as_deref())?;
                if input.endpoint().execution.incarnation_id.is_none() {
                    finish_stopped_source(&mut self.catalog, &self.objects, &input)?;
                    self.release_source_pin(&input)?;
                    return remember(&mut self.catalog, &input, "complete", json!({}));
                }
                if input.ticket().mode == "cold" {
                    let operation = self.catalog.operation(&input.op())?;
                    if operation.phase == "NEW" {
                        let native = input.native_current();
                        let execution = self.scoped_execution(&native)?;
                        self.catalog.db.execute(
                            "UPDATE managed_fork_batches SET stage='cold_retiring' WHERE operation_id=? AND stage='cold_hold'",
                            [&operation.operation_id],
                        )?;
                        if !self.catalog.exists(
                            "SELECT EXISTS(SELECT 1 FROM managed_fork_batches WHERE operation_id=? AND stage='cold_retiring')",
                            [&operation.operation_id],
                        )? {
                            return Err(fenced("source cannot retire without its exact stopped cut"));
                        }
                        if !self.stop_vmm(&execution)? {
                            return Err(self.wait_migration_exit(&execution.incarnation_id));
                        }
                        self.finalize_scoped_execution(execution)?;
                    }
                    if self.catalog.operation(&input.op())?.phase != "COMPLETED" {
                        return Err(fenced("the disk-only migration source did not retire"));
                    }
                    self.release_source_pin(&input)?;
                    return remember(&mut self.catalog, &input, "complete", json!({}));
                }
                let mut record = source_point(&self.catalog, &input)?;
                if record.phase == "durable" {
                    record = self.catalog.statepoint_stop(&record)?;
                }
                if record.phase == "stop_committed" {
                    record = self.drive_statepoint_stop(record)?;
                    if record.phase == "stop_committed" {
                        return Err(self.wait_migration_exit(&record.point.incarnation_id));
                    }
                }
                if record.phase != "hibernated" {
                    return Err(fenced("source StatePoint is not retired"));
                }
                self.catalog.db.execute("UPDATE root_refs SET state='dropped',revision=revision+1
                    WHERE owner_kind='statepoint_hibernate' AND owner_id=? AND resource_id=? AND state='active'",
                    params![record.point.capture_id,record.point.representation_id])?;
                self.abort_source_precopy_if_any(Some(&input.ticket().id));
                self.release_source_pin(&input)?;
                remember(&mut self.catalog, &input, "complete", json!({}))
            }
            ("finalize_target", "active") => {
                require_local(
                    &self.catalog,
                    &input,
                    "prepare_target",
                    input.request.ready.as_ref(),
                )?;
                record_decision(&self.catalog, &input, decision.as_deref())?;
                self.precopy_target.remove(&input.ticket().id);
                release_import(
                    &mut self.catalog,
                    &mut self.closure_imports,
                    self.statepoints.directory(),
                    &input,
                )?;
                prewarm::release(&mut self.catalog, &mut self.closure_imports, &input)?;
                products::finish_target(&self.catalog, &self.objects, &input.ticket().id)?;
                remember(&mut self.catalog, &input, "complete", json!({}))
            }
            _ => Err(conflict(
                "migration step is outside its durable Worker state",
            )),
        }
    }
}

fn held_ram_reader(catalog: &Catalog, boot: &str, record: &Record) -> Result<ram::ReadRam> {
    if catalog.exists("SELECT EXISTS(SELECT 1 FROM kernel_statepoint_checkpoints WHERE capture_id=?)",
        [&record.point.capture_id])? {
        let (proof, mut reader) = crate::kernel_mm_anchor::open_export(catalog, &record.operation_id, &record.point.capture_id)?;
        if proof.layout_digest != record.point.source_ram_digest {
            return Err(fenced("held Kernel CoW RAM differs from its capture"));
        }
        let mut written = 0;
        return Ok(Box::new(move |offset, bytes| {
            use std::io::{self, Read};
            if offset != written {
                return Err(io::Error::other("held Kernel CoW source requires full coverage"));
            }
            reader.read_exact(bytes)?;
            written += bytes.len() as u64;
            Ok(())
        }));
    }
    let endpoint = NativeEndpoint::load(&catalog.db, &record.point.incarnation_id, boot)?;
    let capture = crate::statepoint_capture::acquire(&endpoint, &record.export)?;
    let execution = catalog.execution(&record.point.incarnation_id)?;
    if crate::statepoint_store::Point::new(&execution, &record.export, &capture, record.point.disk_generations.clone()) != record.point {
        return Err(fenced("held RAM descriptors differ from the original capture"));
    }
    let source = crate::statepoint_store::RamReader::new(capture.descriptor, capture.backings);
    Ok(Box::new(move |offset, bytes| source.read_at(offset, bytes)))
}

pub(crate) fn consume_prewarm_budget(
    tx: &rusqlite::Transaction<'_>,
    operation: &str,
    needed: crate::admission::Capacity,
) -> Result<()> {
    prewarm::consume_budget(tx, operation, needed)
}

pub(crate) fn source_operation(catalog: &Catalog, op: &str) -> Result<bool> {
    catalog.exists(
        "SELECT EXISTS(SELECT 1 FROM machine_migrations WHERE side='source' AND native_operation_id=?)",
        [op],
    )
}

pub(crate) fn cold_source_operation(catalog: &Catalog, op: &str) -> Result<bool> {
    catalog.exists(
        "SELECT EXISTS(SELECT 1 FROM machine_migrations WHERE side='source' AND native_operation_id=?
         AND json_extract(ticket_json,'$.mode')='cold')",
        [op],
    )
}

pub(crate) fn is_held_source(catalog: &Catalog, op: &str) -> Result<bool> {
    catalog.exists(
        "SELECT EXISTS(SELECT 1 FROM machine_migrations WHERE side='source' AND native_operation_id=? AND state='held')",
        [op],
    )
}

pub(crate) fn reject_source_command(catalog: &Catalog, op: &str) -> Result<()> {
    if source_operation(catalog, op)? {
        return Err(fenced(
            "source migration gates require the exact migration decision",
        ));
    }
    Ok(())
}

// A migrated cold launch can have a captured root layered on top of the
// original installed base. Later managed starts must preserve that root slot.
pub(crate) fn has_committed_target(catalog: &Catalog, operation: &str) -> Result<bool> {
    catalog.exists(
        "SELECT EXISTS(SELECT 1 FROM machine_migrations WHERE side='target'
         AND native_operation_id=? AND decision_json IS NOT NULL AND state IN ('active','complete'))",
        [operation],
    )
}

pub(crate) fn permit_target_process(catalog: &Catalog, operation: &Operation) -> Result<()> {
    if catalog.exists(
        "SELECT EXISTS(SELECT 1 FROM machine_migrations WHERE side='target' AND native_operation_id=?
          AND (state IN ('aborting','aborted') OR (? AND decision_json IS NULL)))",
        params![operation.operation_id, operation.kind == "launch"],
    )? {
        return Err(fenced(
            "migration target process does not have launch authority",
        ));
    }
    if operation.kind == "launch"
        && network_transfer::awaiting_owner(catalog, &operation.operation_id)?
    {
        return Err(fenced(
            "migration target TAP does not have the committed owner decision",
        ));
    }
    Ok(())
}

pub(crate) fn permit_target_abort(catalog: &Catalog, operation: &str) -> Result<()> {
    if catalog.exists(
        "SELECT EXISTS(SELECT 1 FROM machine_migrations WHERE side='target'
         AND native_operation_id=? AND decision_json IS NOT NULL)",
        [operation],
    )? {
        return Err(fenced("a committed target cannot be aborted"));
    }
    Ok(())
}

pub(crate) fn permit_target_activation(catalog: &Catalog, operation: &str) -> Result<()> {
    if requires_owner(catalog, operation)? {
        return Err(fenced("held target requires the committed owner decision"));
    }
    Ok(())
}

fn clone_fenced_disk(mut source: File, target: &File) -> Result<()> {
    let fault = crate::statepoint_capture::host_io;
    let bytes = source.metadata().map_err(fault)?.len();
    crate::blocks::copy_sparse(&mut source, Some(target), bytes, |_| Ok(()), fault)?;
    Ok(())
}

fn hold_stopped_source(
    catalog: &mut Catalog,
    objects: &File,
    input: &Input,
    plan: managed::Plan,
) -> Result<Value> {
    let product_volumes = product_volumes(catalog, input, &plan.devices)?;
    reserve(catalog, input)?;
    products::reserve_source(catalog, &input.ticket().id, &product_volumes)?;
    let expected = &input.endpoint().execution;
    let request = input.native(expected.clone(), json!({}));
    let operation = catalog.begin(&request, "migration_copy")?;
    let op = &operation.operation_id;
    let mut devices = plan.devices;
    for (slot, device) in devices.iter_mut().enumerate() {
        if device.disk.read_only {
            let closure = catalog.block_closure(&device.disk.generation_id)?;
            if closure[0].spec.mutable() {
                return Err(fenced(
                    "read-only migration disk is not an immutable generation",
                ));
            }
            continue;
        }
        let head: String = catalog.db.query_row(
            "SELECT head_resource_id FROM volume_heads WHERE volume_id=?",
            [&device.volume_id],
            |row| row.get(0),
        )?;
        let closure = catalog.block_closure(&head)?;
        let object = &closure[0];
        if !object.spec.mutable() || object.spec.volume_id.as_deref() != Some(&device.volume_id) {
            return Err(fenced(
                "stopped machine no longer has the original writable volume head",
            ));
        }
        let (_, file) = crate::blocks::fence_head_for_seal(objects, object, false)?;
        let id = managed::key(op, "migration-cut", slot);
        let mut spec = object.spec.clone();
        spec.resource_id = id.clone();
        spec.sealed = true;
        let prior = catalog.block_intent(&id)?;
        if let Some((owner, recorded, _)) = &prior {
            if owner != op || recorded != &spec {
                return Err(fenced("stopped disk copy scope changed"));
            }
        } else {
            catalog.db.execute(
                "INSERT INTO managed_blocks VALUES(?,?,?,NULL)",
                params![id, op, encode(&spec)?],
            )?;
        }
        if prior
            .as_ref()
            .is_none_or(|(_, _, backing)| backing.is_none())
        {
            let frozen = crate::blocks::materialize_with(objects, op, spec, |_, target| {
                clone_fenced_disk(file, target)
            })?;
            let tx = catalog.db.transaction()?;
            crate::blocks::publish_block_record(&tx, op, &frozen)?;
            tx.execute(
                "INSERT INTO root_refs VALUES('migration_cut',?,?,'active',1,?)",
                params![op, id, op],
            )?;
            tx.commit()?;
        }
        device.disk.generation_id = id;
        device.disk.volume_id = None;
        device.head_id = None;
        device.reattach = false;
    }
    let generation_ids: Vec<_> = devices
        .iter()
        .map(|device| device.disk.generation_id.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if !crate::bucket_online::require_commit(catalog, &operation, &generation_ids)? {
        return Err(pending("the complete stopped Bucket writer set is awaiting its remote commit"));
    }
    let details = HeldDetails {
        generation_ids,
        capture_operation_id: op.clone(),
        machine: plan.machine,
        devices,
        profile: None,
        product_volumes,
        cut_manifest_digest: None,
    };
    let manifest_digest = digest(encode(&details)?.as_bytes());
    remember(
        catalog,
        input,
        "held",
        json!({"details":details,"manifest_digest":manifest_digest}),
    )
}

fn finish_stopped_source(catalog: &mut Catalog, objects: &File, input: &Input) -> Result<()> {
    let operation = catalog.operation(&input.op())?;
    if operation.phase == "NEW" {
        crate::blocks::discard_operation_staged(catalog, objects, &operation.operation_id)?;
        catalog.finish(&input.native_current(), false, operation.revision)?;
    }
    catalog.db.execute(
        "UPDATE root_refs SET state='dropped',revision=revision+1
        WHERE owner_kind='migration_cut' AND owner_id=? AND state='active'",
        [&input.op()],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(side: &str, epoch: i64) -> Endpoint {
        let local = if side == "source" {
            "1".repeat(32)
        } else {
            "2".repeat(32)
        };
        let name = format!("machine-{side}");
        Endpoint {
            worker_id: side.into(),
            runtime_instance_id: format!("runtime-{side}"),
            local_instance_id: local.clone(),
            runtime_name: name.clone(),
            bundle_id: "bundle".into(),
            bundle_digest: digest(b"bundle"),
            reader_id: "reader".into(),
            binding_id: format!("binding-{side}"),
            binding_incarnation_id: String::new(),
            generation: epoch,
            owner_epoch: epoch,
            execution: Expected {
                instance_id: managed::machine_id(&local, &name),
                incarnation_id: Some(managed::key(&native_id("migration-one", side), "vmm", 0)),
                execution_epoch: 1,
            },
        }
    }

    fn input(step: &str) -> Input {
        Input {
            request: Step {
                ticket: Ticket {
                    id: "migration-one".into(),
                    machine_id: "machine".into(),
                    mode: "cold".into(),
                    source: endpoint("source", 1),
                    target: endpoint("target", 2),
                },
                step: step.into(),
                hold: None,
                ready: None,
                fence: None,
                abort: None,
                decision: None,
                network: None,
                boot_environment: None,
                precopy_acked_round: 0,
            },
            ticket_digest: digest(b"matching controller ticket"),
            bundle_manifest: Value::Null,
            import: None,
        }
    }

    #[test]
    fn stream_selection_requires_an_exact_source_and_known_fields() {
        let input = input("hold_source");
        let source = json!({"request":{"ticket":input.ticket(),"step":"hold_source"},
            "ticket_digest":input.ticket_digest,"bundle_manifest":input.bundle_manifest});
        let request = json!({"source":source,"roots":["base"]});
        let parsed: StreamRequest = serde_json::from_value(request).unwrap();
        assert_eq!(parsed.source.ticket().id, "migration-one");
        assert_eq!(parsed.source.ticket_digest, input.ticket_digest);
        assert_eq!(parsed.roots, BTreeSet::from(["base".into()]));
        assert!(serde_json::from_value::<StreamRequest>(json!({"source":source,"member":"other"})).is_err());
    }

    #[test]
    fn migration_wait_cursor_matches_only_the_exact_reserved_operation() {
        let directory = tempfile::tempdir().unwrap();
        let catalog = Catalog::open(&directory.path().join("catalog.sqlite"), "boot", "serve").unwrap();
        let input = input("prepare_target");
        reserve(&catalog, &input).unwrap();
        let bundle = &input.endpoint().bundle_digest;
        let instance = &input.endpoint().execution.instance_id;
        let op = input.op();
        let read = |bundle, instance| crate::operation_wait::migration_cursor(&catalog, bundle, instance, &op);
        let first = read(bundle, instance).unwrap();
        assert_eq!(read(bundle, "other-target").unwrap_err().code, "E_NOT_FOUND");
        assert_eq!(read("foreign-bundle", instance).unwrap_err().code, "E_NOT_FOUND");
        catalog.db.execute("UPDATE machine_migrations SET state='imported' WHERE native_operation_id=?", [&op]).unwrap();
        assert_ne!(read(bundle, instance).unwrap(), first);
    }

    #[test]
    fn prewarm_capacity_is_scoped_and_consumed_transactionally() {
        use crate::admission::{Capacity, status};
        let directory = tempfile::tempdir().unwrap();
        let mut catalog =
            Catalog::open(&directory.path().join("catalog.sqlite"), "boot", "serve").unwrap();
        let mut input = input("prewarm_target");
        input.request.ticket.mode = "live".into();
        reserve(&catalog, &input).unwrap();
        catalog.db.execute(
            "INSERT INTO machine_migration_prewarms
             VALUES(?, ?, 1, 256, 4096, unixepoch()+60, NULL)",
            params![input.ticket().id, digest(b"inspect")],
        ).unwrap();
        let capacity = Capacity { vcpus: 1, memory_mib: 256, storage_bytes: 4096 };
        let allocated = |db: &rusqlite::Connection| {
            status(db).unwrap()["allocated"]["memory_mib"].as_u64().unwrap()
        };
        assert_eq!(allocated(&catalog.db), 256);
        {
            let tx = catalog.db.transaction().unwrap();
            consume_prewarm_budget(&tx, "different-operation", capacity).unwrap();
            let wrong = Capacity { memory_mib: 128, ..capacity };
            assert!(consume_prewarm_budget(&tx, &input.op(), wrong).is_err());
            assert_eq!(allocated(&tx), 256);
            consume_prewarm_budget(&tx, &input.op(), capacity).unwrap();
            assert_eq!(allocated(&tx), 0);
        }
        assert_eq!(allocated(&catalog.db), 256);
        let tx = catalog.db.transaction().unwrap();
        consume_prewarm_budget(&tx, &input.op(), capacity).unwrap();
        tx.commit().unwrap();
        assert_eq!(allocated(&catalog.db), 0);
        catalog.db.execute(
            "UPDATE machine_migration_prewarms SET reserved_until=unixepoch()-1",
            [],
        ).unwrap();
        assert_eq!(allocated(&catalog.db), 0);
    }

    #[test]
    fn speculative_bootstrap_obeys_target_route_capacity_and_abort_fence() {
        use crate::migration_preparation::{self, Preparation};

        let directory = tempfile::tempdir().unwrap();
        let mut catalog = Catalog::open(&directory.path().join("catalog.sqlite"), "boot", "serve").unwrap();
        let mut input = input("preflight_target");
        input.request.ticket.mode = "live".into();
        let endpoint = input.endpoint();
        let serve = &endpoint.local_instance_id;
        let bundle = &endpoint.bundle_digest;
        let recipe = Preparation {
            operation_id: input.op(), request_digest: input.ticket_digest.clone(),
            instance_id: endpoint.execution.instance_id.clone(),
            incarnation_id: endpoint.execution.incarnation_id.clone().unwrap(),
            execution_epoch: endpoint.execution.execution_epoch,
            machine_name: endpoint.runtime_name.clone(), cpus: 1, memory_mib: 256,
            ram_path: directory.path().join("memory.raw"), ram_regions: Vec::new(),
        };
        reserve(&catalog, &input).unwrap();
        catalog.db.execute(
            "INSERT INTO machine_migration_prewarms VALUES(?,?,1,256,4096,unixepoch()+60,NULL)",
            params![input.ticket().id, digest(b"inspect")],
        ).unwrap();
        remember(&mut catalog, &input, "reserved", json!({"details":{"fenced_launch_preparation":recipe}})).unwrap();
        assert!(catalog.operation(&input.op()).is_err(), "preparation must not grant a launch permit");
        assert!(migration_preparation::pending(&catalog, &"e".repeat(32), bundle).unwrap().is_empty());
        assert!(migration_preparation::pending(&catalog, serve, &digest(b"other-bundle")).unwrap().is_empty());
        assert_eq!(migration_preparation::pending(&catalog, serve, bundle).unwrap(), [recipe.clone()]);
        assert_eq!(migration_preparation::require_process(&catalog, &recipe.operation_id, "boot", 7, 8)
            .unwrap_err().code, "E_CAPTURE_LOST");
        catalog.db.execute(
            "INSERT INTO machine_migration_receipts VALUES(?,'target_kvm',?)",
            params![input.ticket().id, json!({"boot":"boot","pid":7,"start":8,"ready":true}).to_string()],
        ).unwrap();
        assert_eq!(migration_preparation::pending(&catalog, serve, bundle).unwrap(), [recipe.clone()]);
        assert!(migration_preparation::require_process(&catalog, &recipe.operation_id, "boot", 7, 8).is_ok());
        for (boot, pid, start) in [("other", 7, 8), ("boot", 9, 8), ("boot", 7, 9)] {
            assert_eq!(migration_preparation::require_process(&catalog, &recipe.operation_id, boot, pid, start)
                .unwrap_err().code, "E_CAPTURE_LOST");
        }
        catalog.db.execute("DELETE FROM machine_migration_receipts WHERE step='target_kvm'", []).unwrap();
        catalog.db.execute("UPDATE machine_migration_prewarms SET reserved_until=0", []).unwrap();
        assert!(migration_preparation::pending(&catalog, serve, bundle).unwrap().is_empty());
        catalog.db.execute("UPDATE machine_migration_prewarms SET reserved_until=unixepoch()+60", []).unwrap();
        catalog.db.execute("UPDATE machine_migrations SET state='aborting'", []).unwrap();
        assert!(migration_preparation::pending(&catalog, serve, bundle).unwrap().is_empty());
        assert_eq!(migration_preparation::lookup(&catalog, &recipe.operation_id).unwrap(), Some(recipe));
    }

    #[test]
    fn target_tombstone_blocks_delayed_prepare_after_restart() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("catalog.sqlite");
        let mut catalog = Catalog::open(&path, "boot", "serve").unwrap();
        let abort = input("abort_target");
        reserve(&catalog, &abort).unwrap();
        let proof = remember(&mut catalog, &abort, "aborted", json!({})).unwrap();
        drop(catalog);
        let catalog = Catalog::open(&path, "boot", "restart").unwrap();
        let prepare = input("prepare_target");
        assert_eq!(state(&catalog, &prepare).unwrap().unwrap().0, "aborted");
        assert_eq!(
            previous(&catalog, &abort, "abort_target").unwrap(),
            Some(proof)
        );
        assert!(requires_owner(&catalog, &abort.op()).unwrap());
    }

    #[test]
    fn target_abort_fences_all_exact_provisional_heads_and_retries_partial_sealing() {
        let directory = tempfile::tempdir().unwrap();
        let objects = directory.path().join("objects");
        std::fs::create_dir(&objects).unwrap();
        let objects = File::open(objects).unwrap();
        let mut catalog =
            Catalog::open(&directory.path().join("catalog.sqlite"), "boot", "serve").unwrap();
        let input = input("abort_target");
        let endpoint = input.endpoint();
        catalog
            .register_bundle(&endpoint.bundle_digest, &"c".repeat(64))
            .unwrap();
        reserve(&catalog, &input).unwrap();

        let expected = Expected {
            instance_id: endpoint.execution.instance_id.clone(),
            incarnation_id: None,
            execution_epoch: 0,
        };
        let base = Request {
            operation_id: Some("make-base".into()),
            expected: Some(Expected {
                instance_id: "base-slot".into(),
                ..expected.clone()
            }),
            ..input.native(expected.clone(), json!({}))
        };
        catalog.begin(&base, "catalog").unwrap();
        let immutable = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
        immutable.as_file().set_len(4096).unwrap();
        crate::blocks::create(
            &mut catalog,
            &objects,
            &base.derived(
                "ImportImmutableBlock",
                json!({"resource_id":"base","capacity_bytes":4096,"content_sha256":digest(&[0;4096])}),
            ),
            Some(File::open(immutable.path()).unwrap().into()),
            true,
        )
        .unwrap();
        catalog.finish(&base, false, 1).unwrap();

        let native = input.native(expected, json!({}));
        let devices = ["root", "data"]
            .into_iter()
            .map(|id| Device {
                disk: managed::Disk {
                    attachment_id: format!("{id}-attachment"),
                    device_id: id.into(),
                    role: id.into(),
                    generation_id: "base".into(),
                    volume_id: None,
                    read_only: false,
                },
                volume_id: format!("{id}-volume"),
                head_id: Some(format!("{id}-head")),
                capacity_bytes: 4096,
                reattach: false,
            })
            .collect::<Vec<_>>();
        let machine: Machine = serde_json::from_value(json!({
            "name":endpoint.runtime_name,"boot_profile":"system-debian-v1","cpus":1,"memory_mib":64,
            "init":"/sbin/init","disks":devices.iter().map(|device|&device.disk).collect::<Vec<_>>(),
        })).unwrap();
        let op = catalog.begin_with(&native, "launch", |tx| {
            tx.execute("INSERT INTO managed_launches
                (operation_id,incarnation_id,serve_instance,machine_name,spec_json,devices_json,vcpus,memory_mib)
                VALUES(?,?,?,?,?,?,1,64)", params![input.op(),endpoint.execution.incarnation_id,
                    endpoint.local_instance_id,endpoint.runtime_name,encode(&machine)?,encode(&devices)?])?;
            Ok(())
        }).unwrap();
        let plan = managed::plan(&catalog, &op).unwrap().unwrap();
        for head in plan.heads() {
            crate::blocks::create(
                &mut catalog,
                &objects,
                &native.derived(
                    "CreateVolumeHead",
                    json!(plan.head_spec(&head.head_resource_id).unwrap()),
                ),
                None,
                false,
            )
            .unwrap();
        }
        catalog.finish(&native, true, op.revision).unwrap();
        catalog
            .db
            .execute(
                "UPDATE machine_migrations SET state='aborting' WHERE migration_id=?",
                [&input.ticket().id],
            )
            .unwrap();

        let data = catalog.block_closure("data-head").unwrap().remove(0);
        let lock = crate::blocks::lock_writer(&objects, &data).unwrap();
        assert_eq!(
            seal_aborted_target_heads(&mut catalog, &objects, &input)
                .unwrap_err()
                .code,
            "E_FENCE_UNPROVEN"
        );
        assert_eq!(
            catalog
                .db
                .query_row("SELECT count(*) FROM volume_heads", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            2
        );
        drop(lock);
        for _ in 0..2 {
            seal_aborted_target_heads(&mut catalog, &objects, &input).unwrap();
            assert_eq!(
                catalog
                    .db
                    .query_row("SELECT count(*) FROM volume_heads", [], |row| row
                        .get::<_, i64>(0))
                    .unwrap(),
                0
            );
            assert_eq!(catalog.resource("root-head").unwrap()["state"], "deleting");
            assert_eq!(catalog.resource("data-head").unwrap()["state"], "deleting");
        }
    }

    #[test]
    fn source_never_reacquires_writer_after_committed_retirement() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("catalog.sqlite");
        let mut catalog = Catalog::open(&path, "boot", "serve").unwrap();
        let source = input("finalize_source");
        reserve(&catalog, &source).unwrap();
        remember(&mut catalog, &source, "complete", json!({})).unwrap();
        drop(catalog);
        let catalog = Catalog::open(&path, "boot", "restart").unwrap();
        assert_eq!(
            guard_operation(
                &catalog.db,
                "deep",
                &source.endpoint().execution.instance_id,
                "old-wake"
            )
            .unwrap_err()
            .code,
            "E_FENCE_UNPROVEN"
        );
        assert!(guard_operation(
            &catalog.db,
            "deep",
            &source.ticket().target.execution.instance_id,
            "new-wake"
        )
        .is_ok());
    }

    #[test]
    fn owner_decision_requires_the_exact_ready_and_source_fence() {
        let mut activate = input("activate_target");
        let fence = make_receipt(
            &input("fence_source"),
            json!({"manifest_digest":digest(b"final-cut")}),
        )
        .unwrap();
        let ready = make_receipt(
            &input("prepare_target"),
            json!({"manifest_digest":digest(b"final-cut")}),
        )
        .unwrap();
        activate.request.fence = Some(fence.clone());
        activate.request.ready = Some(ready.clone());
        activate.request.decision = Some(Decision {
            migration_id: activate.ticket().id.clone(),
            ticket_digest: activate.ticket_digest.clone(),
            source: activate.ticket().source.clone(),
            target: activate.ticket().target.clone(),
            source_fence_proof: fence["proof"].as_str().unwrap().into(),
            target_ready_proof: ready["proof"].as_str().unwrap().into(),
        });
        assert!(activate.decision().is_ok());
        activate.request.fence.as_mut().unwrap()["execution"]["execution_epoch"] = json!(2);
        assert_eq!(activate.decision().unwrap_err().code, "E_FENCE_UNPROVEN");
    }
}
