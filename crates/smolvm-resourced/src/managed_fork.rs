//! One held source cut per admitted batch, independent of the HTTP connection.
use crate::activation_authority::{FRAME_SIZE, NETWORK_START_HEADER, START_HEADER};
use crate::admission::{self, Capacity};
use crate::capture_wake::Wake;
use crate::catalog::{Catalog, Execution, Operation, VolumeHead};
use crate::escrow::Escrow;
use crate::ipc::{self, sha256_digest, valid_id, Fault, Request, Result};
use crate::kernel_mm_anchor::{self, Prepared};
use crate::managed::{key, machine_id, valid_hostname, Machine, Restore};
use crate::native_control::{Endpoint, Inventory};
use crate::pivots::{self, CapturePivotDecision};
use crate::statepoint_capture::{self, Export, Purpose};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use smolvm_runtime_protocol::kernel_cow::PROFILE;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::File,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Input {
    #[serde(default)]
    pub children: Vec<String>,
    pub child_hostnames: Option<Vec<String>>,
    pub child_network_policies: Option<Vec<Option<crate::network_memberships::Membership>>>,
    pub capture_id: Option<String>,
    pub mode: Option<String>,
    pub admission: Option<String>,
    pub memory_fork_backend: Option<MemoryForkBackend>,
}

impl Input {
    fn hostnames(&self) -> Result<Vec<Option<&str>>> {
        let Some(names) = &self.child_hostnames else {
            return Ok(vec![None; self.children.len()]);
        };
        if names.len() != self.children.len() {
            return Err(invalid("child_hostnames must have one entry per fork child"));
        }
        if names.iter().any(|name| !name.is_empty() && !valid_hostname(name)) {
            return Err(invalid("invalid fork child hostname"));
        }
        Ok(names
            .iter()
            .map(|name| (!name.is_empty()).then_some(name.as_str()))
            .collect())
    }
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MemoryForkBackend {
    #[default]
    Native,
    KernelCow,
    Auto,
}

impl MemoryForkBackend {
    fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::KernelCow => "kernel_cow",
            Self::Auto => "auto",
        }
    }

    fn select(self, fork: bool, native: bool, kernel: bool) -> Result<&'static str> {
        match self {
            _ if !fork && kernel => Ok("kernel_cow"),
            Self::Auto | Self::KernelCow if kernel => Ok("kernel_cow"),
            Self::Auto | Self::Native if native => Ok("native"),
            Self::KernelCow => Err(unsupported("this execution cannot fork with Kernel CoW")),
            _ => Err(unsupported("this execution has no compatible RAM capture backend")),
        }
    }
}

fn unsupported(reason: &str) -> Fault {
    Fault::new("E_CAPABILITY_UNSUPPORTED", reason)
}

fn parkable(inv: &Inventory) -> bool {
    inv.measured_helper
        && inv.standby_blocker.is_none()
        && !inv.devices.iter().any(|dev| dev["virtio_type"] == 19 && dev["parked_vsock_rebind"] != true)
}

fn memory_fork_backends(inv: &Inventory, machine: Option<&Machine>, bundle: &str) -> (bool, bool, &'static str) {
    let Some(machine) = machine.filter(|machine| !machine.live_compute_growth) else {
        return (false, false, "source_managed_profile_unverified");
    };
    if !parkable(inv) {
        return (false, false, "source_capture_ineligible");
    }
    match (inv.memory_fork_profile.as_deref(), machine.kernel_cow()) {
        (None, false) => (true, false, "source_native_ram_profile"),
        (Some(PROFILE), true) =>
            if crate::managed_kernel_cow::worker_available(bundle) {
                (false, true, "")
            } else {
                (false, false, crate::managed_kernel_cow::UNAVAILABLE)
            },
        _ => (false, false, "source_memory_profile_unverified"),
    }
}

pub(crate) fn memory_fork_inventory(c: &Catalog, operation: &str, bundle: &str, inv: &Inventory) -> Result<Value> {
    let machine = crate::managed::machine(c, operation, "COMPLETED")?;
    let (native, kernel, reason) = memory_fork_backends(inv, machine.as_ref(), bundle);
    let mut observed = json!({
        "profile": inv.memory_fork_profile.as_deref().unwrap_or("native"),
        "native_supported": native,
        "kernel_cow_supported": kernel,
    });
    if !reason.is_empty() {
        observed["unavailable_reason"] = json!(reason);
    }
    if kernel {
        observed["kernel_cow_abi_digest"] = json!(crate::managed_kernel_cow::ABI_DIGEST);
    }
    Ok(observed)
}
fn conflict(reason: impl ToString) -> Fault {
    Fault::new("E_STATE_CONFLICT", reason.to_string())
}
fn invalid(e: impl ToString) -> Fault {
    Fault::invalid(e.to_string())
}
fn nonce() -> Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|e| Fault::new("E_HOST_IO", e.to_string()))?;
    Ok(hex::encode(bytes))
}
fn standby_scope(c: &Catalog, incarnation: &str) -> Result<(u32, String, String)> {
    c.db.query_row(
        "SELECT n.session,n.token,n.anchor FROM native_standby s
         JOIN native_transitions n USING(operation_id) WHERE s.incarnation_id=? AND n.mode='managed'",
         [incarnation], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    ).optional()?.ok_or_else(|| conflict("source requires managed standby"))
}

fn active_credential_relay_hold(
    db: &Connection,
    source: &Execution,
) -> Result<Option<String>> {
    if source.phase != "registered" {
        return Ok(None);
    }
    Ok(db.query_row(
        "SELECT id FROM lifecycle_protections WHERE instance_id=?1 AND incarnation_id=?2 AND epoch=?3
         AND kind='hold' AND state='active' AND reason='credential_proxy'
         AND id GLOB 'access-*' ORDER BY id LIMIT 1",
        params![source.instance_id, source.incarnation_id, source.execution_epoch],
        |row| row.get(0),
    ).optional()?)
}

fn credential_relay_fork_eligible(kind: &str, inventory: &Inventory) -> bool {
    matches!(kind, "independent_fork" | "fork_batch")
        && inventory.source_disposition == "RUNNING"
        && inventory.credential_relay_fork == Some(true)
}

pub(crate) fn source_is_pivoting(
    db: &Connection,
    route: &str,
    instance: &str,
    incarnation: &str,
) -> Result<bool> {
    // A held VMM waits on this Worker during the pivot. Callers can observe
    // the hold without waiting for that VMM's native control socket.
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM instance_bindings b
           JOIN managed_fork_batches f ON f.operation_id=b.active_operation_id
           WHERE b.route_id=?1 AND b.instance_id=?2
             AND f.source_incarnation=?3 AND f.stage='pivoting')",
        params![route, instance, incarnation],
        |row| row.get(0),
    )?)
}

pub(crate) fn restore(c: &Catalog, child: &str) -> Result<Option<Restore>> {
    let row: Option<(String, String, String, String, bool, Option<String>)> = c.db.query_row(
        "SELECT b.operation_id,b.capture_id,b.anchor,b.helper_digest,b.pivot_json IS NOT NULL,b.hotplug_slots_json FROM managed_fork_children ch JOIN managed_fork_batches b ON b.operation_id=ch.batch_id WHERE ch.operation_id=? AND b.source_released=1",
        [child],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
    ).optional()?;
    row.map(|(batch_id, capture_id, anchor, helper_digest, source_pivot, slots_json)| {
        let hotplug_slots = match slots_json {
            Some(raw) => serde_json::from_str(&raw)
                .map_err(|e| Fault::new("E_CATALOG", e.to_string()))?,
            None => Vec::new(),
        };
        Ok(Restore {
            batch_id,
            capture_id,
            anchor,
            helper_digest,
            source_pivot,
            durable: None,
            hotplug_slots,
        })
    })
    .transpose()
}
pub(crate) fn receipt(c: &Catalog, id: &str) -> Result<Option<Value>> {
    let Some((stage,capture,original,released,error,admission,requested,selected,relay_hold))=c.db.query_row(
        "SELECT stage,capture_id,original,source_released,error,admission_mode,
                memory_fork_backend,selected_memory_fork_backend,credential_relay_hold
         FROM managed_fork_batches WHERE operation_id=?",[id],
        |r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,bool>(3)?,
               r.get::<_,Option<String>>(4)?,r.get::<_,String>(5)?,r.get::<_,String>(6)?,r.get::<_,String>(7)?,
               r.get::<_,Option<String>>(8)?))).optional()? else {return Ok(None)};
    let mut stmt = c.db.prepare(
        "SELECT ch.name,ch.instance_id,ch.operation_id,
             CASE WHEN (ch.cancelled=1 OR ch.capture_lost=1 OR ch.admission_error IS NOT NULL) AND o.operation_id IS NULL
                 THEN 'ABORTED' ELSE COALESCE(o.phase,'RESERVED') END,
             m.incarnation_id,ch.prior_epoch,ch.attempt,ch.cancelled,
             CASE WHEN ch.capture_lost=1 THEN 'E_CAPTURE_LOST' ELSE ch.admission_error END,
             CASE WHEN o.phase='COMPLETED' THEN EXISTS(
                SELECT 1 FROM product_volume_attachments a
                WHERE a.instance_id=ch.instance_id AND a.declared_epoch=ch.prior_epoch
             ) ELSE 0 END, activation.decision
         FROM managed_fork_children ch LEFT JOIN operations o ON o.operation_id=ch.operation_id
         LEFT JOIN managed_launches m ON m.operation_id=ch.operation_id
         LEFT JOIN target_activations activation ON activation.operation_id=o.operation_id
           AND activation.incarnation_id=m.incarnation_id AND activation.instance_id=ch.instance_id
           AND activation.execution_epoch=ch.prior_epoch+1 AND activation.bundle_digest=o.bundle_digest
           AND (o.phase<>'COMPLETED' OR activation.phase='released')
         WHERE ch.batch_id=? ORDER BY ch.ordinal")?;
    let rows = stmt.query_map([id], |r| {
        let mut child = json!({
            "name":r.get::<_,String>(0)?, "instance_id":r.get::<_,String>(1)?, "operation_id":r.get::<_,String>(2)?,
            "phase":r.get::<_,String>(3)?, "incarnation_id":r.get::<_,Option<String>>(4)?,
            "execution_epoch":r.get::<_,i64>(5)?+1, "attempt":r.get::<_,i64>(6)?, "cancelled":r.get::<_,bool>(7)?,
            "admission_error":r.get::<_,Option<String>>(8)?,
            "has_product_volumes":r.get::<_,bool>(9)?
        });
        if let Some(decision) = r.get::<_, Option<String>>(10)? {
            child["activation_decision"] = json!(decision);
        }
        Ok(child)
    })?.collect::<rusqlite::Result<Vec<_>>>()?;
    let successful = rows.iter().filter(|r|r["phase"] == "COMPLETED").count();
    let failed = rows.iter().filter(|r|r["phase"] == "ABORTED").count();
    let outcome = match (stage.as_str(), successful, failed) {
        ("aborted", _, _) => "cancelled",
        ("complete", _, 0) => "applied",
        ("complete", 0, _) => "failed",
        ("complete", _, _) => "partial",
        _ => "pending",
    };
    let profile = if selected == "kernel_cow" { PROFILE } else { "native" };
    let mut receipt = json!({"stage":stage, "capture_id":capture, "original_source_disposition":original, "admission":admission,
        "requested_memory_fork_backend":requested, "selected_memory_fork_backend":selected, "memory_fork_profile":profile,
        "source_released":released, "children":rows, "completed_count":successful,
        "failed_count":failed, "outcome":outcome, "error":error});
    if selected == "kernel_cow" {
        receipt["kernel_cow_abi_digest"] = json!(crate::managed_kernel_cow::ABI_DIGEST);
    }
    if relay_hold.is_some() {
        receipt["source_relay_retention_applied"] = json!(released && stage != "aborted");
    }
    Ok(Some(receipt))
}
pub(crate) fn submit(
    c: &mut Catalog,
    boot: &str,
    r: &Request,
    kind: &str,
    input: Input,
) -> Result<Operation> {
    submit_with(c, boot, r, kind, input, |_| Ok(()))
}

pub(crate) fn submit_with(
    c: &mut Catalog,
    boot: &str,
    r: &Request,
    kind: &str,
    input: Input,
    record: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<()>,
) -> Result<Operation> {
    let (id, _) = r.operation()?;
    let (route, bundle, expected) = r.scope()?;
    let unique: HashSet<_> = input.children.iter().collect();
    let fork = matches!(kind,"independent_fork"|"fork_batch");
    let rollback = kind == "vm_rollback";
    let requested = input.memory_fork_backend.unwrap_or_default();
    let admission = input.admission.as_deref().unwrap_or("all_or_reject");
    if !matches!(admission, "all_or_reject" | "best_effort") || input.admission.is_some() && kind != "fork_batch" {
        return Err(invalid("admission mode is supported only for fork batches"));
    }
    if fork {
        if input.children.is_empty() || input.children.len()>32
            || (kind=="independent_fork" && input.children.len()!=1)
            || unique.len()!=input.children.len() || input.children.iter().any(|n| !valid_id(n)|| n.len()>63)
            || input.capture_id.is_some() || input.mode.is_some() {
            return Err(invalid("invalid fork parameters or child set"));
        }
    } else if !matches!(kind,"vm_snapshot"|"hibernate"|"vm_rollback"|crate::disk_backup::LIVE_KIND)
        || input.child_hostnames.is_some()
        || input.child_network_policies.is_some()
        || input.memory_fork_backend.is_some() || !input.children.is_empty() || input.capture_id.as_deref().is_some_and(|id|!valid_id(id))
        || rollback && input.capture_id.is_none() || !rollback && input.mode.is_some()
        || input.mode.as_deref().is_some_and(|m| !matches!(m,"exact"|"clone_conflicts")) {
        return Err(invalid("invalid StatePoint operation parameters"));
    }
    let hostnames = input.hostnames()?;
    if input.child_network_policies.as_ref().is_some_and(|policies| {
        policies.len() != input.children.len() || policies.iter().flatten().any(|policy| !policy.valid())
    }) {
        return Err(invalid("child_network_policies must describe the target children"));
    }
    let names = serde_json::to_string(&input.children).map_err(invalid)?;
    let capture = if fork {key(id,"ram",0)} else if rollback {key(id,"rollback-source",0)}
        else {input.capture_id.clone().unwrap_or_else(||key(id,"point",0))};
    let target = if rollback {input.capture_id.as_deref()} else {None};
    let mode = if rollback {Some(input.mode.as_deref().unwrap_or("clone_conflicts"))} else {None};
    if let Some(prior) = c.db.query_row(
        "SELECT children,capture_id,restore_capture_id,volume_restore_policy,admission_mode,memory_fork_backend FROM managed_fork_batches WHERE operation_id=?",
        [id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,Option<String>>(3)?,r.get::<_,String>(4)?,r.get::<_,String>(5)?)) ).optional()? {
        if prior.0!=names || (prior.1!=capture && !(rollback && prior.1==key(id,"rescue",0)))
            || prior.2.as_deref()!=target || prior.3.as_deref()!=mode || prior.4!=admission || prior.5!=requested.as_str() {
            return Err(Fault::new("E_IDEMPOTENCY_CONFLICT","capture parameters changed"));
        }
        if fork {
            let stored = c.query_vec(
                "SELECT hostname FROM managed_fork_children WHERE batch_id=? ORDER BY ordinal",
                [id], |row| row.get::<_, Option<String>>(0),
            )?;
            if stored.iter().map(Option::as_deref).ne(hostnames.iter().copied()) {
                return Err(Fault::new("E_IDEMPOTENCY_CONFLICT", "fork child hostnames changed"));
            }
        }
        return c.begin(r,kind);
    }
    if route!="deep" {return Err(invalid("managed capture requires the deep route"))}
    if !fork && (c.statepoint(&capture)?.is_some() || c.db.query_row(
        "SELECT EXISTS(SELECT 1 FROM managed_fork_batches WHERE capture_id=?)",[&capture],|r|r.get::<_,bool>(0))?) {
        return Err(conflict("capture ID is already allocated"));
    }
    let target_root = if let Some(target)=target {
        let record=c.require_statepoint(target)?;
        let original=c.operation(&record.operation_id)?;
        if original.instance_id!=expected.instance_id || original.bundle_digest!=bundle || original.route_id!=route
            || record.phase!="durable" || record.export.purpose!=Purpose::Checkpoint {
            return Err(conflict("rollback requires a durable checkpoint of this instance and bundle"));
        }
        Some(record.point.representation_id)
    } else { None };
    let incarnation = expected
        .incarnation_id
        .as_deref()
        .ok_or_else(|| invalid("fork requires a live source"))?;
    let source = c.execution(incarnation)?;
    if !source.matches(route, bundle, expected)
        || source.phase != "registered"
        || source.host_boot_id != boot
    {
        return Err(Fault::new("E_STALE_EXECUTION", "fork source changed"));
    }
    crate::product_volumes::require_capture_policy(c, &source, fork)?;
    let start = c.operation(&source.last_operation_id)?;
    let template = crate::managed::plan(c, &start)?.ok_or_else(|| {
        Fault::new(
            "E_CAPABILITY_UNSUPPORTED",
            "source lacks managed block provenance",
        )
    })?;
    if template.machine.live_compute_growth && kind != crate::disk_backup::LIVE_KIND {
        return Err(Fault::new(
            "E_CAPABILITY_UNSUPPORTED",
            "the managed StatePoint reader cannot preserve this live CPU and RAM topology",
        ));
    }
    if start.phase != "COMPLETED" {
        return Err(conflict("source launch is incomplete"));
    }
    let ep = Endpoint::load(&c.db, incarnation, boot)?;
    let inv = ep.inventory()?;
    if !inv.measured_helper
        || inv.standby_blocker.is_some()
        || !matches!(inv.source_disposition.as_str(), "RUNNING" | "STANDBY")
    {
        return Err(Fault::new(
            "E_CAPABILITY_UNSUPPORTED",
            "source inventory is ineligible for parked capture",
        ));
    }
    if kind != crate::disk_backup::LIVE_KIND &&
        inv.devices.iter().any(|dev|dev["virtio_type"]==19 && dev["parked_vsock_rebind"]!=true) {
        return Err(Fault::new("E_CAPABILITY_UNSUPPORTED","this source vsock has no verified parked rebind contract"));
    }
    let (native, kernel, _) = memory_fork_backends(&inv, Some(&template.machine), bundle);
    let disk_only = rollback || kind == crate::disk_backup::LIVE_KIND ||
        crate::machine_migration::cold_source_operation(c, id)?;
    let selected = if disk_only { "native" } else { requested.select(fork, native, kernel)? };
    let (session, token, anchor) = if inv.source_disposition == "STANDBY" {
        let (standby_session, standby_token, anchor) = standby_scope(c, incarnation)?;
        // Keep the Guest parked under its original token while assigning a
        // fresh transaction to each capture. A previous capture can finish
        // while the same Guest Standby remains active.
        if selected == "kernel_cow" || inv.separate_native_standby_scope == Some(true) {
            let last = inv.last_session.max(standby_session);
            (crate::native_operations::next_session(c, incarnation, last)?, nonce()?, anchor)
        } else {
            (standby_session, standby_token, anchor)
        }
    } else {
        (
            crate::native_operations::next_session(c, incarnation, inv.last_session)?,
            nonce()?,
            nonce()?,
        )
    };
    let namespace = c.db.query_row(
        "SELECT serve_instance FROM managed_launches WHERE operation_id=?",
        [&source.last_operation_id],
        |r| r.get::<_, String>(0),
    )?;
    let template_bytes = serde_json::to_string(&template.machine).map_err(invalid)?;
    let mut dest = BTreeMap::new();
    let mut grants = HashSet::new();
    let mut observed_heads = Vec::new();
    for disk in &inv.devices {
        let item = &disk["block"]["managed_attachment"];
        if let Some(v) = item["writable_head_id"].as_str() {
            if !valid_id(v) {
                return Err(conflict("invalid observed writable head"));
            }
            let vol = item["volume_id"]
                .as_str()
                .ok_or_else(|| conflict("missing observed volume"))?
                .to_string();
            let g = item["grant_id"]
                .as_str()
                .ok_or_else(|| conflict("missing observed writer grant"))?;
            grants.insert(g);
            observed_heads.push(VolumeHead { volume_id: vol.clone(), head_resource_id: v.into() });
            dest.insert(vol, key(id, "next", dest.len()));
        }
    }
    if grants.len() > 1 {
        return Err(conflict("incomplete writer set"));
    }
    let pivot=grants.iter().next().map(|grant|->Result<String>{
        let previous=c.writer_grant(grant)?.ok_or_else(||conflict("missing current writer grant"))?;
        if previous.incarnation_id!=incarnation || previous.execution_epoch!=source.execution_epoch || previous.state!="attached"{return Err(conflict("source writer epoch changed"))}
        observed_heads.sort_unstable();
        let writers = c.writer_set(&previous.operation_id)?.ok_or_else(||conflict("missing writer heads"))?;
        if observed_heads != writers.heads {
            return Err(conflict("source inventory differs from the current writer heads"));
        }
        pivots::check_capture_budget(c, &writers.heads)?;
        Ok(json!({"operation_id":id,"request_digest":r.operation()?.1,"previous_grant_revision":previous.revision,
            "admitted_grant_id":previous.grant_id,"next_grant_id":key(id,"grant",0),"destinations":dest}).to_string())
    }).transpose()?;
    let network = inv.devices.iter().any(|dev| dev["virtio_type"] == 1);
    let initial = if rollback { "restore_preflight" } else if inv.source_disposition == "STANDBY" {
        "holding"
    } else {
        "arming"
    };
    let storage = template
        .devices
        .iter()
        .filter(|d| !d.disk.read_only)
        .try_fold(0u64, |sum, d| sum.checked_add(d.capacity_bytes))
        .ok_or_else(|| invalid("storage reservation overflow"))?;
    let capacity = Capacity {
        vcpus: template.machine.cpus.into(),
        memory_mib: template.machine.memory_mib.into(),
        storage_bytes: storage,
    };
    let operation = c.begin_with(r,kind,|tx|{
        if let Some(root) = &target_root {
            tx.execute("INSERT INTO root_refs VALUES('rollback_target',?,?,'active',1,?)", params![id,root,id])?;
        } else if !fork && selected == "kernel_cow" {
            admission::require_kernel_capture_space(tx, capacity.memory_mib)?;
        } else if !fork && !disk_only {
            admission::require_capture_space(tx, capacity.memory_mib)?;
        }
        if selected == "kernel_cow" {
            admission::require_kernel_anchor_room(tx, capacity.memory_mib)?;
        }
        let relay_hold = if credential_relay_fork_eligible(kind, &inv) {
            active_credential_relay_hold(tx, &source)?
        } else {
            None
        };
        tx.execute("INSERT INTO managed_fork_batches(operation_id,source_incarnation,serve_instance,capture_id,
            template,children,session,token,anchor,network_gate,original,stage,pivot_json,restore_capture_id,
            volume_restore_policy,admission_mode,memory_fork_backend,selected_memory_fork_backend,credential_relay_hold)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![id,incarnation,namespace,capture,template_bytes,names,session,token,anchor,network,
                inv.source_disposition,initial,pivot,target,mode,admission,requested.as_str(),selected,relay_hold])?;
        if fork {
            let source_policy = crate::network_memberships::lookup(tx, &expected.instance_id)?;
            let instances: Vec<_> = input.children.iter().map(|name| machine_id(&namespace, name)).collect();
            for instance in &instances {
                let present: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM instance_bindings WHERE route_id=? AND instance_id=?)",
                    params![route, instance], |row| row.get(0),
                )?;
                if present || instance == &expected.instance_id {
                    return Err(conflict("fork child name is already allocated"));
                }
            }
            let refusal = admission::reserve_forks(tx, id, &instances, capacity, admission == "best_effort")?;
            for (ordinal, (name, instance)) in input.children.iter().zip(instances).enumerate() {
                let code = refusal.and_then(|(admitted, code)| (ordinal >= admitted).then_some(code));
                let policy = input.child_network_policies.as_ref().and_then(|values| values[ordinal].as_ref())
                    .or((source_policy.isolated || !source_policy.networks.is_empty()).then_some(&source_policy));
                if source_policy.isolated && policy.is_some_and(|value| !value.isolated) {
                    return Err(invalid("fork cannot remove the source's isolation"));
                }
                let policy = policy.map(serde_json::to_string).transpose().map_err(invalid)?;
                tx.execute("INSERT INTO managed_fork_children(batch_id,ordinal,name,hostname,instance_id,operation_id,prior_epoch,admission_error,network_policy) VALUES(?,?,?,?,?,?,0,?,?)",
                    params![id, ordinal as i64, name, hostnames[ordinal], instance, key(id,"fork",ordinal), code, policy])?;
            }
        }
        record(tx)
    })?;
    c.capture_wakeup = true;
    Ok(operation)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Control {
    pub(crate) expected_revision: i64,
}

fn control_scope(c: &Catalog, r: &Request) -> Result<Operation> {
    let op = c.matching_operation(r)?;
    let expected = r.scope()?.2;
    if !matches!(op.kind.as_str(), "fork_batch" | "independent_fork" | "vm_snapshot" | "hibernate" | "vm_rollback")
        || op.expected_execution_epoch != expected.execution_epoch
        || op.expected_incarnation_id != expected.incarnation_id {
        return Err(Fault::new("E_STALE_EXECUTION","request differs from the admitted fork source"));
    }
    Ok(op)
}

pub(crate) fn retry(c: &mut Catalog, r: &Request, control: Control) -> Result<Operation> {
    let op = control_scope(c,r)?;
    if !matches!(op.kind.as_str(),"fork_batch"|"independent_fork") {return Err(conflict("only failed fork children can be retried"))}
    let id = &op.operation_id;
    let replay = c.exists(
        "SELECT EXISTS(SELECT 1 FROM managed_fork_retries WHERE batch_id=? AND prior_revision=?)",
        params![id, control.expected_revision],
    )?;
    if replay {
        return Ok(op);
    }
    if op.revision != control.expected_revision {
        return Err(Fault::new("E_STALE_REVISION","batch retry revision changed"));
    }
    if op.phase != "COMPLETED" {
        return Err(conflict("wait for the existing target attempts to settle"));
    }
    c.ready()?;
    let (capture, selected, lost_child): (String, String, bool) = c.db.query_row(
        "SELECT capture_id,selected_memory_fork_backend,EXISTS(SELECT 1 FROM managed_fork_children ch
           WHERE ch.batch_id=b.operation_id AND ch.capture_lost=1)
         FROM managed_fork_batches b WHERE operation_id=?",
        [id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    let failed = c.query_vec(
        "SELECT ch.ordinal,ch.attempt,ch.instance_id,b.execution_epoch,
            h.vcpus,h.memory_mib,h.storage_bytes
         FROM managed_fork_children ch JOIN operations o ON ch.operation_id=o.operation_id
         JOIN managed_budget_holds h ON h.operation_id=o.operation_id AND h.instance_id=ch.instance_id
         JOIN instance_bindings b ON b.route_id=o.route_id AND b.instance_id=ch.instance_id
         WHERE ch.batch_id=? AND ch.cancelled=0 AND ch.capture_lost=0 AND o.phase='ABORTED' AND h.state='released'
           AND b.incarnation_id IS NULL AND b.active_operation_id IS NULL",
        [id],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                Capacity {
                    vcpus: row.get::<_, i64>(4)? as u64,
                    memory_mib: row.get::<_, i64>(5)? as u64,
                    storage_bytes: row.get::<_, i64>(6)? as u64,
                },
            ))
        },
    )?;
    if selected == "kernel_cow" && (lost_child || !failed.is_empty()) {
        crate::kernel_mm_anchor::acquire(c, id, &capture)?;
    }
    if failed.is_empty() {
        return Err(conflict("batch has no fenced failed targets to retry"));
    }
    let tx = c.db.transaction()?;
    for (ordinal, prior_attempt, instance, epoch, capacity) in failed {
        admission::reserve_fork(&tx,id,&instance,capacity)?;
        let attempt=prior_attempt+1;
        let child=key(&format!("{id}/{ordinal}"),"attempt",attempt as usize);
        tx.execute("UPDATE managed_fork_children SET operation_id=?,prior_epoch=?,attempt=?,frame_hex=NULL
            WHERE batch_id=? AND ordinal=? AND attempt=?",params![child,epoch,attempt,id,ordinal,prior_attempt])?;
    }
    tx.execute("INSERT INTO managed_fork_retries VALUES(?,?)",params![id,op.revision])?;
    tx.execute("UPDATE managed_fork_batches SET stage='children',error=NULL,cancel_requested=0 WHERE operation_id=? AND source_released=1",[id])?;
    tx.execute("UPDATE operations SET phase='NEW',revision=revision+1 WHERE operation_id=?",[id])?;
    tx.commit()?;
    c.capture_wakeup = true;
    c.operation(id)
}

pub(crate) fn cancel(c: &mut Catalog, r: &Request, control: Control) -> Result<Operation> {
    let op=control_scope(c,r)?;
    let id=&op.operation_id;
    let prior:bool=c.db.query_row("SELECT cancel_requested FROM managed_fork_batches WHERE operation_id=?",[id],|r|r.get(0))?;
    if prior {return Ok(op)}
    if control.expected_revision!=op.revision {return Err(Fault::new("E_STALE_REVISION","batch cancellation revision changed"))}
    if op.phase!="NEW" {return Err(Fault::new("E_ALREADY_COMMITTED","batch already has a terminal result"))}
    let durable=matches!(op.kind.as_str(),"vm_snapshot"|"hibernate"|"vm_rollback");
    if durable {
        let (stage,point):(String,Option<String>)=c.db.query_row("SELECT b.stage,p.phase FROM managed_fork_batches b LEFT JOIN statepoints p USING(capture_id) WHERE b.operation_id=?",[id],|r|Ok((r.get(0)?,r.get(1)?)))?;
        if matches!(point.as_deref(),Some("stop_committed"|"hibernated"))
            || matches!(stage.as_str(), "rollback_cut" | "rollback_target" | "rollback_activating")
            || op.kind=="vm_snapshot" && (point.is_some() || matches!(stage.as_str(),"source_return"|"waking"|"checkpoint_export")) {
            return Err(Fault::new("E_OPERATION_HAS_EFFECTS","the durable capture has passed its cancellation boundary"));
        }
    }
    let tx=c.db.transaction()?;
    tx.execute("UPDATE managed_fork_batches SET cancel_requested=1,
        stage=CASE WHEN stage IN ('arming','parking') THEN 'cancel_gate' WHEN stage='restore_preflight' THEN 'cancel_preflight' ELSE stage END WHERE operation_id=?",[id])?;
    tx.execute("UPDATE managed_fork_children AS ch SET cancelled=1 WHERE batch_id=? AND ch.capture_lost=0 AND ch.admission_error IS NULL
         AND NOT EXISTS(SELECT 1 FROM operations o WHERE o.operation_id=ch.operation_id AND o.phase IN ('ABORTED','COMPLETED'))
         AND NOT EXISTS(SELECT 1 FROM target_activations a WHERE a.operation_id=ch.operation_id AND a.decision='commit')", [id])?;
    tx.execute("UPDATE operations SET revision=revision+1 WHERE operation_id=?",[id])?;
    tx.commit()?;
    c.capture_wakeup = true;
    c.operation(id)
}

pub(crate) fn target_cancelled(c: &Catalog, id: &str) -> Result<bool> {
    c.exists(
        "SELECT EXISTS(SELECT 1 FROM managed_fork_children WHERE operation_id=? AND cancelled=1)",
        [id],
    )
}

pub(crate) fn kernel_export_expired(c: &Catalog, id: &str) -> Result<bool> {
    Ok(c.db.query_row(
        "UPDATE managed_fork_batches
         SET kernel_export_deadline=coalesce(kernel_export_deadline,unixepoch()+45)
         WHERE operation_id=? RETURNING kernel_export_deadline<=unixepoch()",
        [id],
        |row| row.get(0),
    )?)
}

fn batch_error(c: &Catalog, id: &str) -> Result<Option<String>> {
    Ok(c.db.query_row(
        "SELECT error FROM managed_fork_batches WHERE operation_id=?",
        [id],
        |row| row.get(0),
    )?)
}

fn set_batch_error(c: &Catalog, id: &str, message: &str) -> Result<()> {
    c.db.execute(
        "UPDATE managed_fork_batches SET error=? WHERE operation_id=? AND error IS NOT ?",
        params![message, id, message],
    )?;
    Ok(())
}

pub(crate) fn capture_span(id: &str, capture: &str, phase: &str, started: Instant) {
    let mut stamp = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut stamp) } == 0 {
        let monotonic_us = (stamp.tv_sec as u64) * 1_000_000 + stamp.tv_nsec as u64 / 1_000;
        eprintln!("resourced managed capture operation={id} capture={capture} phase={phase} monotonic_us={monotonic_us} duration_us={}",
            started.elapsed().as_micros());
    }
}

#[derive(Clone)]
pub(crate) struct Job {
    pub(crate) id: String,
    inc: String,
    pub(crate) resource: String,
    pub(crate) session: u32,
    pub(crate) token: String,
    anchor: String,
    pub(crate) stage: String,
    pub(crate) original: String,
    kind: String,
    network: bool,
    pivot: Option<String>,
    pub(crate) kernel_cow: bool,
    pub(crate) cancel_requested: bool,
    credential_relay_hold: Option<String>,
    pub(crate) target: Option<String>,
    pub(crate) mode: Option<String>,
}
impl Job {
    fn scope(&self) -> String {
        format!("{} {}", self.session, self.token)
    }
    fn capture_timing(&self, phase: &str, started: Instant) {
        capture_span(&self.id, &self.resource, phase, started);
    }
    pub(crate) fn advance(&self, c: &Catalog, next: &str) -> Result<()> {
        c.db.execute(
            "UPDATE managed_fork_batches SET stage=?,error=NULL WHERE operation_id=? AND stage=?",
            params![next, self.id, self.stage],
        )?;
        Ok(())
    }
    fn durable_step(&self) -> bool {
        matches!(self.kind.as_str(), "vm_snapshot" | "hibernate" | "vm_rollback")
            && matches!(self.stage.as_str(), "restore_preflight" | "exporting" | "checkpoint_export"
                | "durable_hold" | "cold_hold" | "rollback_target" | "rollback_activating")
    }
    fn fail_capture(&self, c: &Catalog, reason: &str) -> Result<()> {
        c.db.execute(
            "UPDATE managed_fork_batches SET stage='failure_return',error=? WHERE operation_id=? AND stage=?",
            params![reason, self.id, self.stage],
        )?;
        Ok(())
    }
    fn gate(&self, ep: &Endpoint, verb: &str, tail: &str) -> Result<String> {
        let reply = ep.command(&format!("GUEST_GATE_{verb} {} {tail}", self.scope()))?;
        let fields: Vec<_> = reply.split_whitespace().collect();
        if fields.len() != 4
            || fields[0].parse::<u32>() != Ok(self.session)
            || fields[1] != self.token
            || (fields[3] != "0" && !matches!(fields[2],"failed_thawed"|"expired_thawed"|"aborted"))
        {
            return Err(conflict(format!("unexpected Guest gate result {reply}")));
        }
        Ok(fields[2].to_owned())
    }
    fn await_source(&self, ep: &Endpoint) -> Result<String> {
        let phase = match self.stage.as_str() {
            "arming" => self.gate(ep, "PREPARE", "2500 15000")?,
            "parking" => {
                let phase = self.gate(ep, "QUERY", "")?;
                if phase == "armed" {
                    self.gate(ep, if self.network { "PARK_NETWORK" } else { "PARK" }, &self.anchor)?
                } else {
                    phase
                }
            }
            "source_return" | "waking" => {
                let scope = self.scope();
                let status = if self.stage == "waking" {
                    ep.command(&format!("STANDBY_WAKE_WAIT {scope}"))?
                } else {
                    let disposition = if self.original == "STANDBY" { "RETURN_STANDBY" } else { "CONTINUE" };
                    ep.command(&format!("CAPTURE_FINISH {scope} {disposition}"))?
                };
                let status: Value = serde_json::from_str(&status).map_err(invalid)?;
                if status["session"] != self.session || status["hold_token"] != self.token {
                    return Err(conflict("source wake receipt differs from the reserved standby"));
                }
                return status["source_disposition"].as_str().map(str::to_owned)
                    .ok_or_else(|| conflict("missing source wake disposition"));
            }
            _ => return Err(conflict("source transition is not awaitable")),
        };
        if matches!(phase.as_str(), "preparing" | "parking") {
            self.gate(ep, "WAIT", "")
        } else {
            Ok(phase)
        }
    }
    fn finishes_in_standby(&self) -> bool {
        self.original == "STANDBY"
    }

    fn enters_standby(&self) -> bool {
        self.credential_relay_hold.is_some() || !matches!(self.kind.as_str(), "independent_fork" | "fork_batch")
    }
    fn capture(&self, c: &Catalog, objects: &File, escrow: &mut Escrow, ep: &Endpoint,
               prepared: Option<&mut Prepared>) -> Result<()> {
        let started = Instant::now();
        let op = c.operation(&self.id)?;
        let source = c.execution(&self.inc)?;
        let export = Export {
            capture_id: self.resource.clone(),
            representation_id: key(&self.id, "metadata", 0),
            purpose: Purpose::Checkpoint,
            session: self.session,
            hold_token: self.token.clone(),
        };
        let (checkpoint, helper_digest, roots, disks, hotplug_slots) = if self.kernel_cow {
            let capture = statepoint_capture::acquire_kernel(ep, &export)?;
            self.check_anchor(&capture.anchor)?;
            let roots = statepoint_capture::disk_roots(c, objects, &op, &source, &export, &capture.devices)?;
            let disks = Self::capture_disks(&capture.devices);
            let hotplug_slots = statepoint_capture::empty_hotplug_slots(&capture.devices);
            let import_started = Instant::now();
            crate::kernel_mm_anchor::register(
                c, &self.id, &self.resource, &source, capture.source_pidfd, &capture.regions, prepared,
            )?;
            self.capture_timing("anchor_ready", import_started);
            (capture.checkpoint, capture.helper_digest, roots, disks, hotplug_slots)
        } else {
            let mut capture = statepoint_capture::acquire(ep, &export)?;
            self.check_anchor(&capture.anchor)?;
            let roots = statepoint_capture::disk_roots(c, objects, &op, &source, &export, &capture.devices)?;
            let disks = Self::capture_disks(&capture.devices);
            let hotplug_slots = statepoint_capture::empty_hotplug_slots(&capture.devices);
            escrow.import_native(c, &self.resource, &op, &source, &mut capture)?;
            (capture.checkpoint, capture.helper_digest, roots, disks, hotplug_slots)
        };
        let tx = c.db.unchecked_transaction()?;
        crate::activation_catalog::pin_source_tap(c, &self.resource, &source, self.network)?;
        for root in roots {
            tx.execute(
                "INSERT OR IGNORE INTO root_refs VALUES('fork_capture',?,?,'active',1,?)",
                params![self.id, root, self.id],
            )?;
        }
        let next = if self.kernel_cow { "kernel_confirming" } else { "source_return" };
        let hotplug_slots_json = if hotplug_slots.is_empty() {
            None
        } else {
            Some(serde_json::to_string(&hotplug_slots).map_err(invalid)?)
        };
        tx.execute("UPDATE managed_fork_batches SET stage=?,checkpoint=?,disk_json=?,helper_digest=?,hotplug_slots_json=?,error=NULL WHERE operation_id=? AND stage='exporting'",
            params![next,checkpoint,serde_json::to_string(&disks).map_err(invalid)?,helper_digest,hotplug_slots_json,self.id])?;
        tx.commit()?;
        self.capture_timing("exported", started);
        Ok(())
    }
    fn check_anchor(&self, anchor: &str) -> Result<()> {
        if anchor != self.anchor {
            return Err(conflict("observed capture anchor changed"));
        }
        Ok(())
    }
    fn capture_disks(devices: &[statepoint_capture::Device]) -> BTreeMap<String, (String, String)> {
        devices
            .iter()
            .filter_map(|d| d.managed_source())
            .map(|(d, (g,v))| (d.to_string(), (g.to_string(),v.to_string())))
            .collect()
    }
    fn kernel_export(&self, c: &Catalog, objects: &File, escrow: &mut Escrow, ep: &Endpoint,
                     prepared: Option<&mut Prepared>) -> Result<()> {
        // Allow rediscovery of the same paused point after a broker restart.
        // The deadline starts after the writer transition is reconciled.
        let expired = kernel_export_expired(c, &self.id)?;
        let result = if expired {
            Err(Fault::new("E_CAPTURE_TIMEOUT", "Kernel CoW anchor import did not settle while the source was held"))
        } else if self.stage == "exporting" {
            self.capture(c, objects, escrow, ep, prepared)
        } else {
            let started = Instant::now();
            crate::kernel_mm_anchor::acquire(c, &self.id, &self.resource)
                .and_then(|_| ep.command(&format!("CAPTURE_KERNEL_IMPORTED {}", self.scope())))
                .and_then(|_| {
                    self.capture_timing("anchor_confirmed", started);
                    self.advance(c, "source_return")
                })
        };
        match result {
            Err(error) if expired || matches!(error.code,
                "E_CAPTURE_LOST" | "E_KERNEL_ANCHOR_UNAVAILABLE" | "E_FENCE_UNPROVEN" | "E_INVALID_REQUEST" | "E_STATE_CONFLICT" | "E_STALE_EXECUTION") =>
            {
                c.db.execute(
                    "UPDATE managed_fork_batches SET stage='kernel_abandon',error=? WHERE operation_id=? AND stage=?",
                    params![error.message, self.id, self.stage],
                )?;
                Ok(())
            }
            result => result,
        }
    }
    fn kernel_abandon(&self, c: &mut Catalog, ep: &Endpoint) -> Result<()> {
        let scope = self.scope();
        let inv = ep.inventory()?;
        match inv.source_disposition.as_str() {
            "HELD" => {
                let status: Value = serde_json::from_str(&ep.command(&format!("CAPTURE_QUERY {scope}"))?).map_err(invalid)?;
                if status["phase"] == "prepared" {
                    crate::kernel_mm_anchor::quiesce_unpublished(c, &self.id, &self.resource)?;
                    ep.command(&format!("CAPTURE_KERNEL_ABANDON {scope}"))?;
                }
                let disposition = if self.finishes_in_standby() { "RETURN_STANDBY" } else { "CONTINUE" };
                ep.command(&format!("CAPTURE_FINISH {scope} {disposition}"))?;
            }
            "STANDBY" | "WAKING" if self.original == "RUNNING" => {
                ep.command(&format!("STANDBY_WAKE_WAIT {scope}"))?;
            }
            current if current == self.original => {
                let reason = batch_error(c, &self.id)?;
                finish_abort(c, &self.id, reason.as_deref())?;
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod backend_tests {
    use super::{retry, Catalog, Control, MemoryForkBackend, Request};
    use serde_json::json;

    #[test]
    fn requested_backend_is_chosen_before_capture() {
        let default = MemoryForkBackend::default();
        assert_eq!(default.select(true, true, false).unwrap(), "native");
        assert_eq!(
            default.select(true, false, true).unwrap_err().code,
            "E_CAPABILITY_UNSUPPORTED"
        );
        assert_eq!(
            MemoryForkBackend::KernelCow.select(true, true, false).unwrap_err().code,
            "E_CAPABILITY_UNSUPPORTED"
        );
        let auto = MemoryForkBackend::Auto;
        assert_eq!(auto.select(true, true, false).unwrap(), "native");
        assert_eq!(auto.select(true, false, true).unwrap(), "kernel_cow");
        assert!(auto.select(true, false, false).is_err());
        assert_eq!(default.select(false, false, true).unwrap(), "kernel_cow");
    }

    #[test]
    fn retry_records_original_anchor_loss_before_reserving_a_new_attempt() {
        let dir = tempfile::tempdir().unwrap();
        let mut catalog = Catalog::open(&dir.path().join("catalog.sqlite"), "boot", "session").unwrap();
        let bundle = format!("sha256:{}", "3".repeat(64));
        let digest = format!("sha256:{}", "1".repeat(64));
        catalog.register_bundle(&bundle, &digest).unwrap();
        catalog.db.execute_batch(
            "INSERT INTO operations
               SELECT 'batch','fork_batch',executable_sha256,'deep','source-vm',bundle_digest,
                      1,'source-inc','COMPLETED','NONE',2 FROM runtime_bundles;
             INSERT INTO operations
               SELECT 'child-attempt','restore_target',executable_sha256,'deep','child-vm',bundle_digest,
                      0,NULL,'ABORTED','ABORT',2 FROM runtime_bundles;
             INSERT INTO executions(incarnation_id,route_id,instance_id,execution_epoch,bundle_digest,host_boot_id,
                                    pid,pid_start_time,uid,phase,last_operation_id)
               SELECT 'source-inc','deep','source-vm',1,bundle_digest,'boot',123,1,1001,'exited','batch'
               FROM runtime_bundles;
             INSERT INTO managed_fork_batches(operation_id,source_incarnation,serve_instance,capture_id,template,children,
               session,token,anchor,network_gate,original,stage,source_released,memory_fork_backend,selected_memory_fork_backend)
               VALUES('batch','source-inc','serve','cut','{}','[]',1,'hold','gate',0,'RUNNING','complete',1,'auto','kernel_cow');
             INSERT INTO instance_bindings VALUES('deep','child-vm',0,NULL,NULL);
             INSERT INTO managed_fork_children(batch_id,ordinal,name,instance_id,operation_id,prior_epoch)
               VALUES('batch',0,'child','child-vm','child-attempt',0);
             INSERT INTO managed_budget_holds(instance_id,operation_id,vcpus,memory_mib,storage_bytes,state)
               VALUES('child-vm','child-attempt',1,64,1,'released');
             INSERT INTO resources VALUES('cut','descriptor','available','volatile',1,'{}','sha256:ram','batch',1);
             INSERT INTO root_refs VALUES('fork_capture','batch','cut','active',1,'batch');
             INSERT INTO kernel_mm_anchors(capture_id,operation_id,source_incarnation,source_epoch,source_session,
               host_boot_id,regions_json,layout_digest,helper_id,helper_pid,helper_start,executable_dev,executable_ino,resource_id)
               VALUES('cut','batch','source-inc',1,1,'boot','[{\x22guest_start\x22:0,\x22size\x22:4096}]','layout',
                      '1234567890abcdef1234567890abcdef',2147483647,1,1,1,'cut');"
        ).unwrap();
        let request: Request = serde_json::from_value(json!({
            "protocol":"WorkerResource/1","method":"RetryManagedFork","request_id":"retry",
            "route_id":"deep","operation_id":"batch","request_digest":digest,"bundle_digest":bundle,
            "expected":{"instance_id":"source-vm","incarnation_id":"source-inc","execution_epoch":1},
        })).unwrap();
        let error = retry(&mut catalog, &request, Control { expected_revision: 2 }).unwrap_err();
        assert_eq!(error.code, "E_CAPTURE_LOST");
        assert_eq!(catalog.resource("cut").unwrap()["state"], "lost");
        let operation = catalog.operation("batch").unwrap();
        assert_eq!(operation.phase, "COMPLETED");
        assert_eq!(operation.fork.unwrap()["children"][0]["attempt"], 0);
    }
}

#[cfg(test)]
mod relay_tests {
    use super::{
        active_credential_relay_hold, batch_error, credential_relay_fork_eligible, current_stage, finish_abort,
        record_pivot_reply, source_exited, Catalog, Execution, Fault, Inventory, PivotCommand,
    };
    use serde_json::json;

    #[test]
    fn credential_relay_fork_requires_a_running_source_and_its_original_active_hold() {
        let mut inventory: Inventory = serde_json::from_value(json!({
            "protocol":"CaptureControl/1", "devices":[], "source_disposition":"RUNNING",
            "last_session":1, "guest_gate":"idle", "measured_helper":true,
        })).unwrap();
        assert!(!credential_relay_fork_eligible("independent_fork", &inventory));
        inventory.credential_relay_fork = Some(true);
        for operation in ["independent_fork", "fork_batch"] {
            assert!(credential_relay_fork_eligible(operation, &inventory));
        }
        for operation in ["vm_snapshot", "hibernate", "vm_rollback"] {
            assert!(!credential_relay_fork_eligible(operation, &inventory));
        }
        inventory.source_disposition = "STANDBY".into();
        assert!(!credential_relay_fork_eligible("independent_fork", &inventory));

        let dir = tempfile::tempdir().unwrap();
        let catalog = Catalog::open(&dir.path().join("catalog.sqlite"), "boot", "session").unwrap();
        let bundle = format!("sha256:{}", "3".repeat(64));
        let digest = format!("sha256:{}", "1".repeat(64));
        catalog.register_bundle(&bundle, &digest).unwrap();
        catalog.db.execute_batch(
            "INSERT INTO lifecycle_policies(instance_id,bundle_digest,revision,policy_json)
               SELECT 'source-vm',bundle_digest,1,'{}' FROM runtime_bundles;
             INSERT INTO lifecycle_protections(instance_id,id,kind,principal,incarnation_id,epoch,revision,state,reason) VALUES
               ('source-vm','access-0-ssh','hold','grant','source-inc',2,1,'active','ssh'),
               ('source-vm','access-1-suspect','hold','grant','source-inc',2,1,'suspect','credential_proxy'),
               ('source-vm','access-2-epoch','hold','grant','source-inc',1,1,'active','credential_proxy'),
               ('source-vm','access-3-other','hold','grant','other-inc',2,1,'active','credential_proxy'),
               ('source-vm','access-4-lease','lease','grant','source-inc',2,1,'active','credential_proxy'),
               ('source-vm','access-5-current','hold','grant','source-inc',2,1,'active','credential_proxy'),
               ('source-vm','access-6-current','hold','other-grant','source-inc',2,1,'active','credential_proxy');"
        ).unwrap();
        let mut source = Execution {
            incarnation_id: "source-inc".into(), instance_id: "source-vm".into(),
            route_id: "deep".into(), execution_epoch: 2, bundle_digest: bundle,
            host_boot_id: "boot".into(), pid: 123, pid_start_time: 1, uid: 1001,
            phase: "registered".into(), last_operation_id: "launch".into(),
        };
        let hold = active_credential_relay_hold(&catalog.db, &source).unwrap().unwrap();
        assert_eq!(hold, "access-5-current");
        assert_eq!(active_credential_relay_hold(&catalog.db, &source).unwrap(), Some(hold.clone()));
        catalog.db.execute("UPDATE lifecycle_protections SET state='released' WHERE id=?", [&hold]).unwrap();
        assert_eq!(active_credential_relay_hold(&catalog.db, &source).unwrap().unwrap(), "access-6-current");
        source.phase = "unknown".into();
        assert!(active_credential_relay_hold(&catalog.db, &source).unwrap().is_none());
    }

    #[test]
    fn a_relay_preserving_fork_cannot_succeed_if_the_original_execution_exits() {
        let dir = tempfile::tempdir().unwrap();
        let mut catalog = Catalog::open(&dir.path().join("catalog.sqlite"), "boot", "session").unwrap();
        let bundle = format!("sha256:{}", "3".repeat(64));
        let digest = format!("sha256:{}", "1".repeat(64));
        catalog.register_bundle(&bundle, &digest).unwrap();
        catalog.db.execute_batch(
            "INSERT INTO operations
               SELECT 'batch','independent_fork',executable_sha256,'deep','source-vm',bundle_digest,
                      1,'source-inc','NEW','NONE',2 FROM runtime_bundles;
             INSERT INTO executions(incarnation_id,route_id,instance_id,execution_epoch,bundle_digest,host_boot_id,
                                    pid,pid_start_time,uid,phase,last_operation_id)
               SELECT 'source-inc','deep','source-vm',1,bundle_digest,'boot',123,1,1001,'exited','batch'
                      FROM runtime_bundles;
             INSERT INTO managed_fork_batches(operation_id,source_incarnation,serve_instance,capture_id,template,children,
               session,token,anchor,network_gate,original,stage,checkpoint,credential_relay_hold)
               VALUES('batch','source-inc','serve','cut','{}','[]',1,'hold','gate',0,'RUNNING','waking',X'01','access-held');
             INSERT INTO resources VALUES('cut','descriptor','available','volatile',1,'{}','sha256:ram','batch',1);
             INSERT INTO root_refs VALUES('fork_capture','batch','cut','active',1,'batch');"
        ).unwrap();
        let tx = catalog.db.transaction().unwrap();
        source_exited(&tx, "source-inc").unwrap();
        tx.commit().unwrap();
        let op = catalog.operation("batch").unwrap();
        assert_eq!(op.phase, "ABORTED");
        let receipt = op.fork.unwrap();
        assert_eq!(receipt["source_relay_retention_applied"], false);
        assert_eq!(receipt["error"], "original execution exited before its credential relay returned");
        let capture_pin: String = catalog.db.query_row(
            "SELECT state FROM root_refs WHERE owner_kind='fork_capture' AND owner_id='batch'",
            [],
            |row| row.get(0),
        ).unwrap();
        assert_eq!(capture_pin, "dropped");
    }

    #[test]
    fn writer_pivot_refusal_only_releases_an_uncommitted_capture() {
        let dir = tempfile::tempdir().unwrap();
        let mut catalog = Catalog::open(&dir.path().join("catalog.sqlite"), "boot", "session").unwrap();
        catalog.db.execute_batch(
            "INSERT INTO runtime_bundles VALUES('bundle','reader',1);
             INSERT INTO operations VALUES
               ('launch','launch','digest','deep','machine','bundle',0,NULL,'COMPLETED','NONE',1),
               ('capture-op','disk_backup_live','digest','deep','machine','bundle',1,'source','NEW','NONE',1);
             INSERT INTO executions(incarnation_id,route_id,instance_id,execution_epoch,bundle_digest,host_boot_id,
                 pid,pid_start_time,uid,phase,last_operation_id) VALUES
                ('source','deep','machine',1,'bundle','boot',10,10,1000,'registered','launch');
             INSERT INTO instance_bindings(route_id,instance_id,execution_epoch,incarnation_id,active_operation_id)
                 VALUES('deep','machine',1,'source','capture-op');
             INSERT INTO managed_fork_batches(operation_id,source_incarnation,serve_instance,capture_id,template,children,
                 session,token,anchor,network_gate,original,stage)
                 VALUES('capture-op','source','serve','capture','{}','[]',1,'hold','gate',0,'RUNNING','pivoting');",
        ).unwrap();
        let stage = |catalog: &Catalog| current_stage(catalog, "capture-op").unwrap();
        let invalid = || Err(Fault::new("E_NATIVE_REFUSED", "E_INVALID_REQUEST held pivot requires a writer_pivot operation"));
        record_pivot_reply(&catalog, "capture-op", PivotCommand::Drive, invalid()).unwrap();
        assert_eq!(stage(&catalog), "failure_return");
        catalog.db.execute("UPDATE managed_fork_batches SET stage='pivoting'", []).unwrap();
        let refuse = || Err(Fault::new("E_NATIVE_REFUSED", "E_RESOURCE_LIMIT writer pivot closure exceeds one descriptor packet"));
        record_pivot_reply(&catalog, "capture-op", PivotCommand::Drive, refuse()).unwrap();
        assert_eq!(stage(&catalog), "pivot_aborting");
        let missing = || Err(Fault::new("E_NATIVE_REFUSED", "ESTALE no writer pivot is in progress"));
        record_pivot_reply(&catalog, "capture-op", PivotCommand::Abort, missing()).unwrap();
        assert_eq!(stage(&catalog), "failure_return");

        catalog.db.execute_batch(
            "INSERT INTO writer_sets VALUES ('launch','[]','reserved',1);
             INSERT INTO writer_grants VALUES ('old-grant','launch','source',1,'attached',1);
             INSERT INTO writer_pivots VALUES ('capture-op','source',1,'old-grant','next-grant','hold','{}','offered',1);
             UPDATE managed_fork_batches SET stage='pivot_aborting';",
        ).unwrap();
        record_pivot_reply(&catalog, "capture-op", PivotCommand::Abort, missing()).unwrap();
        assert_eq!(stage(&catalog), "pivot_aborting");
        record_pivot_reply(&catalog, "capture-op", PivotCommand::Drive, invalid()).unwrap();
        assert_eq!(stage(&catalog), "pivot_aborting");
        catalog.db.execute_batch(
            "UPDATE writer_pivots SET state='preparing';
             UPDATE managed_fork_batches SET stage='pivoting';",
        ).unwrap();
        record_pivot_reply(&catalog, "capture-op", PivotCommand::Drive, invalid()).unwrap();
        assert_eq!(stage(&catalog), "failure_return");
        catalog.db.execute_batch(
            "UPDATE writer_pivots SET state='commit';
             UPDATE managed_fork_batches SET stage='pivot_aborting';",
        ).unwrap();
        record_pivot_reply(&catalog, "capture-op", PivotCommand::Abort, missing()).unwrap();
        assert_eq!(stage(&catalog), "pivoting");
        record_pivot_reply(&catalog, "capture-op", PivotCommand::Drive, refuse()).unwrap();
        assert_eq!(stage(&catalog), "pivoting");

        catalog.db.execute_batch(
            "UPDATE writer_pivots SET state='preparing';
             UPDATE managed_fork_batches SET stage='pivoting';",
        ).unwrap();
        record_pivot_reply(&catalog, "capture-op", PivotCommand::Drive, invalid()).unwrap();
        let before = crate::catalog::binding(&catalog.db, "deep", "machine").unwrap();
        assert_eq!(before, (1, Some("source".into()), Some("capture-op".into())));
        // The actor calls finish_abort only after the VMM confirms its
        // original disposition. This must release the slot, not the writer.
        let reason = batch_error(&catalog, "capture-op").unwrap();
        finish_abort(&mut catalog, "capture-op", reason.as_deref()).unwrap();
        assert_eq!(stage(&catalog), "aborted");
        assert_eq!(catalog.operation("capture-op").unwrap().phase, "ABORTED");
        assert_eq!(crate::catalog::binding(&catalog.db, "deep", "machine").unwrap(),
                   (1, Some("source".into()), None));
        assert_eq!(catalog.execution("source").unwrap().phase, "registered");
        assert_eq!(catalog.writer_grant("old-grant").unwrap().unwrap().state, "attached");
    }
}

#[derive(Clone, Copy)]
enum PivotCommand {
    Drive,
    Abort,
}

enum Completion {
    Pivot(String, PivotCommand, Result<String>),
    Anchor(String, Result<Prepared>),
    Source(Job, Instant, Result<String>),
}

enum Anchor {
    Preparing,
    Prepared(Prepared),
    Failed(Fault),
}

#[derive(Default)]
pub(crate) struct Progress {
    pub active: bool,
    pub advanced: bool,
    pub stops: Vec<Request>,
}

pub(crate) struct Actor {
    active: HashSet<String>,
    pivot_backoff: HashMap<String, (Instant, Duration)>,
    anchors: HashMap<String, Anchor>,
    wake: Wake,
    tx: mpsc::Sender<Completion>,
    rx: mpsc::Receiver<Completion>,
}

impl Actor {
    pub(crate) fn new(wake: Wake) -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            active: HashSet::new(),
            pivot_backoff: HashMap::new(),
            anchors: HashMap::new(),
            wake,
            tx,
            rx,
        }
    }

    pub(crate) fn import_fds(&self) -> impl Iterator<Item = libc::pollfd> + '_ {
        self.anchors.values().filter_map(|entry| match entry {
            Anchor::Prepared(helper) => helper.import_fd().map(|fd| libc::pollfd {
                fd, events: libc::POLLIN, revents: 0,
            }),
            _ => None,
        })
    }

    pub(crate) fn prepared(&mut self, id: &str) -> Option<&mut Prepared> {
        match self.anchors.get_mut(id) {
            Some(Anchor::Prepared(helper)) => Some(helper),
            _ => None,
        }
    }

    fn spawn(
        &self,
        name: &str,
        error_code: &'static str,
        work: impl FnOnce() -> Completion + Send + 'static,
    ) -> Result<()> {
        let tx = self.tx.clone();
        let wake = self.wake.clone();
        thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                if tx.send(work()).is_ok() {
                    wake.notify();
                }
            })
            .map_err(|error| Fault::new(error_code, error.to_string()))?;
        Ok(())
    }

    fn prepare_anchor(&mut self, c: &Catalog, j: &Job, ep: &Endpoint) -> Result<bool> {
        if let Some(entry) = self.anchors.get_mut(&j.id) {
            return match entry {
                Anchor::Preparing => Ok(false),
                Anchor::Prepared(helper) => helper.alive(),
                Anchor::Failed(error) => Err(Fault::new(error.code, error.message.clone())),
            };
        }
        // After a broker restart the previously issued hold could already be
        // effective. The new broker resumes the exact held capture and never
        // prewarms or transfers a replacement for a journaled donor.
        if j.stage == "holding" && ep.inventory()?.source_disposition == "HELD" {
            return Ok(true);
        }
        if self.anchors.values().filter(|a| matches!(a, Anchor::Preparing)).count() >= 4 {
            return Ok(false);
        }
        let preparation = kernel_mm_anchor::prepare(c, &j.resource, c.execution(&j.inc)?)?;
        let id = j.id.clone();
        self.spawn("capture-anchor", "E_KERNEL_ANCHOR_UNAVAILABLE", move || {
            Completion::Anchor(id, preparation.start())
        })?;
        self.anchors.insert(j.id.clone(), Anchor::Preparing);
        Ok(false)
    }
}

fn uses_prepared_anchor(stage: &str) -> bool {
    matches!(stage, "arming" | "parking" | "standby" | "holding" |
        "pivoting" | "pivot_aborting" | "exporting")
}

fn current_stage(c: &Catalog, id: &str) -> Result<String> {
    Ok(c.db.query_row(
        "SELECT coalesce((SELECT stage FROM managed_fork_batches WHERE operation_id=?),'')",
        [id], |row| row.get(0),
    )?)
}

fn record_pivot_reply(
    catalog: &Catalog,
    id: &str,
    action: PivotCommand,
    reply: Result<String>,
) -> Result<()> {
    let started = Instant::now();
    let state = reply
        .as_ref()
        .ok()
        .and_then(|body| serde_json::from_str::<Value>(body).ok());
    let matches = |expected: &str| {
        state.as_ref().is_some_and(|receipt| receipt["state"] == expected && receipt["operation_id"] == id)
    };
    let fault = reply.as_ref().err();
    let refused = fault.filter(|fault| fault.code == "E_NATIVE_REFUSED");
    match action {
        PivotCommand::Drive if matches("complete") => {
            catalog.db.execute(
                "UPDATE managed_fork_batches SET stage='exporting',error=NULL
                 WHERE operation_id=? AND stage='pivoting'",
                [id],
            )?;
        }
        PivotCommand::Drive => {
            let code = refused.and_then(|fault| fault.message.split_ascii_whitespace().next());
            let next = match code {
                Some("E_INVALID_REQUEST" | "E_CAPABILITY_UNSUPPORTED" | "E_IDEMPOTENCY_CONFLICT") => {
                    match pivots::capture_decision(catalog, id)? {
                        // The VMM has never received a replacement writer FD.
                        CapturePivotDecision::NoActivePivot | CapturePivotDecision::Unoffered => "failure_return",
                        CapturePivotDecision::Offered => "pivot_aborting",
                        CapturePivotDecision::Committed => "pivoting",
                    }
                }
                Some("E_RESOURCE_LIMIT" | "E_HOST_IO" | "ENOSPC")
                    if pivots::capture_decision(catalog, id)? != CapturePivotDecision::Committed => "pivot_aborting",
                _ => "pivoting",
            };
            let detail = fault.map_or("writer pivot returned an incomplete receipt", |fault| fault.message.as_str());
            catalog.db.execute(
                "UPDATE managed_fork_batches SET stage=?,error=? WHERE operation_id=? AND stage='pivoting'",
                params![next, detail, id],
            )?;
        }
        PivotCommand::Abort => {
            let decision = pivots::capture_decision(catalog, id)?;
            if decision == CapturePivotDecision::Committed {
                // The original command may have committed immediately before
                // the abort reached the VMM. Finish publishing that writer.
                catalog.db.execute(
                    "UPDATE managed_fork_batches SET stage='pivoting' WHERE operation_id=? AND stage='pivot_aborting'",
                    [id],
                )?;
            } else if matches!(decision, CapturePivotDecision::NoActivePivot | CapturePivotDecision::Unoffered)
                && (matches("aborted")
                    || refused.is_some_and(|fault| fault.message == "ESTALE no writer pivot is in progress"))
            {
                catalog.db.execute(
                    "UPDATE managed_fork_batches SET stage='failure_return' WHERE operation_id=? AND stage='pivot_aborting'",
                    [id],
                )?;
            }
        }
    }
    pivots::pivot_timing(catalog, id, "pivot_reply", started);
    Ok(())
}

impl Actor {
    pub(crate) fn tick(&mut self, c: &mut Catalog, objects: &File, escrow: &mut Escrow,
                       parked: &mut HashMap<String, Vec<File>>, points: &mut crate::statepoints::StatePoints,
                       boot: &str) -> Result<Progress> {
        let mut progress = Progress::default();
        while let Ok(completion) = self.rx.try_recv() {
            match completion {
                Completion::Source(job, started, result) => {
                    self.active.remove(&job.id);
                    if current_stage(c, &job.id)? != job.stage {
                        continue;
                    }
                    let advanced = match result {
                        Ok(status) => match (job.stage.as_str(), status.as_str()) {
                            ("arming", "armed") => {
                                job.capture_timing("source_armed", started);
                                job.advance(c, "parking")?;
                                true
                            }
                            ("parking", "parked") => {
                                job.capture_timing("guest_gate_parked", started);
                                job.advance(c, if job.enters_standby() { "standby" } else { "holding" })?;
                                true
                            }
                            ("source_return", "STANDBY" | "RUNNING") | ("waking", "RUNNING")
                                if status == job.original => {
                                let phase = if status == "RUNNING" { "source_returned_to_running" }
                                    else { "source_returned_to_standby" };
                                job.capture_timing(phase, started);
                                release(c, &job)?;
                                true
                            }
                            ("arming" | "parking", "failed_thawed" | "expired_thawed" | "aborted") => {
                                finish_abort(c, &job.id, Some(&status))?;
                                true
                            }
                            _ => false,
                        },
                        Err(error) => {
                            set_batch_error(c, &job.id, &error.message)?;
                            let delay = Duration::from_millis(240);
                            self.pivot_backoff.insert(job.id.clone(), (Instant::now() + delay, delay));
                            false
                        }
                    };
                    if advanced {
                        self.pivot_backoff.remove(&job.id);
                        progress.advanced = true;
                    }
                }
                Completion::Pivot(id, action, result) => {
                    self.active.remove(&id);
                    let stage = current_stage(c, &id)?;
                    record_pivot_reply(c, &id, action, result)?;
                    let next = current_stage(c, &id)?;
                    if next != stage || !matches!(next.as_str(), "pivoting" | "pivot_aborting") {
                        self.pivot_backoff.remove(&id);
                        progress.advanced |= next != stage;
                    } else {
                        let delay = self.pivot_backoff.get(&id).map_or(Duration::from_millis(40), |(_, delay)| {
                            (*delay * 2).min(Duration::from_millis(240))
                        });
                        self.pivot_backoff.insert(id, (Instant::now() + delay, delay));
                    }
                }
                Completion::Anchor(id, result) => {
                    if let Some(entry @ Anchor::Preparing) = self.anchors.get_mut(&id) {
                        *entry = match result {
                            Ok(helper) => Anchor::Prepared(helper),
                            Err(error) => Anchor::Failed(error),
                        };
                    }
                }
            }
        }
        let mut discard = Vec::new();
        for (id, entry) in &mut self.anchors {
            if !uses_prepared_anchor(&current_stage(c, id)?) {
                discard.push(id.clone());
            } else if let Anchor::Prepared(helper) = entry {
                helper.consume_import_notice();
            }
        }
        for id in discard {
            self.anchors.remove(&id);
        }
        let jobs = c.query_vec(
            // Keep the original command stable across reconnects. The running
            // VMM may already have accepted it even before the first catalog write.
            "SELECT operation_id,source_incarnation,capture_id,session,token,anchor,stage,original,network_gate,
                json_remove(pivot_json,'$.admitted_grant_id','$.reconciled_writer'),o.kind,
                selected_memory_fork_backend='kernel_cow',credential_relay_hold,cancel_requested,restore_capture_id,volume_restore_policy
                FROM managed_fork_batches b JOIN operations o USING(operation_id)
                WHERE stage IN ('failure_return','cancel_preflight','children','cancel_gate','arming','parking','standby','holding',
                                'pivoting','pivot_aborting','source_return','waking','kernel_confirming','kernel_abandon')
                OR (stage='exporting' AND o.kind IN ('independent_fork','fork_batch','disk_backup_live'))
                OR (o.kind IN ('vm_snapshot','hibernate','vm_rollback') AND stage IN ('restore_preflight','exporting',
                        'checkpoint_export','durable_hold','cold_hold','rollback_target','rollback_activating'))
                ORDER BY CASE
                    WHEN stage IN ('kernel_abandon','failure_return','source_return','waking') THEN 0
                    WHEN stage IN ('standby','holding','pivoting','pivot_aborting','exporting','kernel_confirming') THEN 1
                    WHEN stage='children' THEN 3 ELSE 2 END, b.rowid",
            [],
            |r| {
                Ok(Job {
                    id: r.get(0)?, inc: r.get(1)?, resource: r.get(2)?, session: r.get(3)?,
                    token: r.get(4)?, anchor: r.get(5)?, stage: r.get(6)?, original: r.get(7)?,
                    network: r.get(8)?, pivot: r.get(9)?, kind: r.get(10)?, kernel_cow: r.get(11)?,
                    credential_relay_hold: r.get(12)?, cancel_requested: r.get(13)?,
                    target: r.get(14)?, mode: r.get(15)?,
                })
            },
        )?;
        for job in jobs {
            let durable = job.durable_step();
            // The capture can stay parked while a transfer or Bucket commit owns the next action.
            progress.active |= !durable || !matches!(job.stage.as_str(), "checkpoint_export" | "durable_hold" | "cold_hold");
            let result = if durable {
                job.step_durable(c, points, objects, boot, self.prepared(&job.id)).map(|stop| {
                    progress.stops.extend(stop);
                })
            } else {
                self.step(c, objects, escrow, parked, boot, &job)
            };
            if let Err(error) = result {
                if job.stage == "kernel_abandon" {
                    eprintln!("resourced Kernel CoW source return {}: {}", job.id, error.message);
                } else {
                    set_batch_error(c, &job.id, &error.message)?;
                }
                if durable {
                    job.reconcile_durable_failure(c, error)?;
                }
            }
            let next = current_stage(c, &job.id)?;
            progress.advanced |= next != job.stage;
            if !uses_prepared_anchor(&next) {
                self.anchors.remove(&job.id);
            }
            if !matches!(next.as_str(), "pivoting" | "pivot_aborting" | "arming" | "parking" | "source_return" | "waking") {
                self.pivot_backoff.remove(&job.id);
            }
        }
        if let Err(fault) = pivots::discard_unoffered(c, objects, parked) {
            eprintln!("resourced preparing writer cleanup: {}", fault.message);
        }
        Ok(progress)
    }

    fn step(&mut self, c: &mut Catalog, objects: &File, escrow: &mut Escrow,
            parked: &mut HashMap<String, Vec<File>>, boot: &str, j: &Job) -> Result<()> {
        if j.stage == "children" {
            return dispatch_children(c, j);
        }
        if j.stage=="cancel_preflight" {return finish_abort(c,&j.id,None)}
        if matches!(j.stage.as_str(), "arming" | "parking" | "source_return" | "waking") &&
            (self.active.contains(&j.id)
                || self.pivot_backoff.get(&j.id).is_some_and(|(due, _)| Instant::now() < *due))
        {
            return Ok(());
        }
        let ep = Endpoint::load(&c.db, &j.inc, boot)?;
        if j.pivot.is_some() && !j.cancel_requested &&
            (j.stage == "arming" || j.stage == "holding" && j.original == "STANDBY")
        {
            let execution = c.execution(&j.inc)?;
            pivots::prestage_capture(c, objects, parked, &j.id, &execution, &j.token)?;
        }
        let scope = j.scope();
        if j.kernel_cow && matches!(j.stage.as_str(), "arming" | "holding") {
            // A cancelled standby capture has not issued a hold in this broker
            // when the only state is an empty helper.
            if j.original == "STANDBY" && j.cancel_requested
                && ep.inventory()?.source_disposition == "STANDBY"
            {
                return finish_abort(c, &j.id, None);
            }
            match self.prepare_anchor(c, j, &ep) {
                Ok(true) => (),
                Ok(false) => return Ok(()),
                Err(error) if j.stage == "arming" => {
                    c.db.execute("UPDATE managed_fork_batches SET stage='cancel_gate',error=?
                        WHERE operation_id=? AND stage='arming'", params![error.message,j.id])?;
                    return Ok(());
                }
                Err(error) => {
                    c.db.execute("UPDATE managed_fork_batches SET stage='kernel_abandon',error=?
                        WHERE operation_id=? AND stage='holding'", params![error.message,j.id])?;
                    return Ok(());
                }
            }
        }
        if matches!(j.stage.as_str(), "standby" | "holding") && j.credential_relay_hold.is_some() {
            let source = c.execution(&j.inc)?;
            if active_credential_relay_hold(&c.db, &source)?.is_none() {
                return j.fail_capture(c, "credential relay holds ended before the source cut");
            }
        }
        match j.stage.as_str() {
            "cancel_gate" => {
                let inv=ep.inventory()?;
                let done = if inv.source_disposition=="RUNNING" && inv.last_session<j.session {
                    true
                } else {
                    let phase=j.gate(&ep,"QUERY","")?;
                    match phase.as_str() {
                        "preparing" | "armed" | "parked" => {
                            j.gate(&ep,"ABORT","")?;
                            false
                        }
                        "aborted" | "expired_thawed" | "failed_thawed" => true,
                        _ => false,
                    }
                };
                if done {
                    let reason = batch_error(c, &j.id)?;
                    finish_abort(c, &j.id, reason.as_deref())?;
                }
            }
            "arming" | "parking" | "source_return" | "waking" => {
                if j.stage == "arming" && matches!(j.kind.as_str(), "vm_snapshot" | "hibernate")
                    && !crate::machine_migration::source_operation(c, &j.id)? {
                    crate::saved_files::record_mounts(c, &ep, &j.id)?;
                }
                let job = j.clone();
                let started = Instant::now();
                self.spawn("capture-source-gate", "E_RESOURCED_UNAVAILABLE", move || {
                    let reply = job.await_source(&ep);
                    Completion::Source(job, started, reply)
                })?;
                self.active.insert(j.id.clone());
            }
            "standby" => {
                let started = Instant::now();
                let verb = if j.credential_relay_hold.is_some() {
                    "STANDBY_FORK_ENTER"
                } else {
                    "STANDBY_ENTER"
                };
                let status = match ep.command(&format!("{verb} {scope} managed")) {
                    Err(fault) if j.credential_relay_hold.is_some() && fault.code == "E_NATIVE_REFUSED" => {
                        return j.fail_capture(c, &fault.message);
                    }
                    result => result?,
                };
                if serde_json::from_str::<Value>(&status).map_err(invalid)?["source_disposition"]
                    == "STANDBY"
                {
                    j.capture_timing("source_parked", started);
                    j.advance(c, "holding")?
                }
            }
            "failure_return" => {
                let inv=ep.inventory()?;
                if matches!(inv.source_disposition.as_str(), "HELD" | "FAILED_HELD") {
                    ep.command(&format!("CAPTURE_CANCEL {scope}"))?;
                    return Ok(());
                }
                if matches!(inv.source_disposition.as_str(), "STANDBY" | "WAKING") && j.original == "RUNNING" {
                    ep.command(&format!("STANDBY_WAKE {scope}"))?;
                    return Ok(());
                }
                if inv.source_disposition == "GUEST_HELD" {
                    j.gate(&ep, "ABORT", "")?;
                    return Ok(());
                }
                if inv.source_disposition == j.original {
                    let reason = batch_error(c, &j.id)?;
                    let reason = reason.as_deref().or((!j.cancel_requested).then_some("native capture refused"));
                    finish_abort(c, &j.id, reason)?;
                }
            }
            "holding" => {
                let started = Instant::now();
                let mut command = if j.kernel_cow {
                    format!("CAPTURE_KERNEL_PREPARE {scope}")
                } else if matches!(j.kind.as_str(), "vm_rollback" | crate::disk_backup::LIVE_KIND) ||
                    crate::machine_migration::cold_source_operation(c, &j.id)? {
                    format!("CAPTURE_PREPARE {scope} parked-disks")
                } else {
                    format!("CAPTURE_PREPARE {scope} parked")
                };
                if j.original == "STANDBY" {
                    let (session, token, anchor) = standby_scope(c, &j.inc)?;
                    j.check_anchor(&anchor)?;
                    if j.kernel_cow || j.session != session {
                        command.push_str(&format!(" {session} {token}"));
                    }
                }
                if !j.finishes_in_standby() && !j.enters_standby() {
                    j.capture_timing("source_parked", started);
                }
                let status = match ep.command(&command) {
                    Err(fault) if fault.code == "E_NATIVE_REFUSED" && (j.credential_relay_hold.is_some()
                        || fault.message.starts_with("ENOTSUP") || fault.message.starts_with("EIO held capture:")) => {
                        return j.fail_capture(c, &fault.message);
                    }
                    result=>result?
                };
                let status = serde_json::from_str::<Value>(&status).map_err(invalid)?;
                if status["phase"] == "failed" {
                    let reason = status["error"].as_str().unwrap_or("native source failed to reach the capture boundary");
                    j.fail_capture(c, reason)?;
                } else if status["source_disposition"] == "HELD" {
                    j.capture_timing("held_prepare", started);
                    if j.credential_relay_hold.is_some() && status["credential_relay_fork"] != true {
                        return j.fail_capture(c, "VMM did not confirm source credential relay retention");
                    }
                    j.advance(
                        c,
                        if j.pivot.is_some() {
                            "pivoting"
                        } else {
                            "exporting"
                        },
                    )?
                }
            }
            "pivoting" | "pivot_aborting" => {
                if self.active.contains(&j.id) {
                    return Ok(());
                }
                if j.stage == "pivoting" && j.cancel_requested
                    && pivots::capture_decision(c, &j.id)? != CapturePivotDecision::Committed
                {
                    self.pivot_backoff.remove(&j.id);
                    return j.advance(c, "pivot_aborting");
                }
                if self.pivot_backoff.get(&j.id).is_some_and(|(deadline, _)| Instant::now() < *deadline) {
                    return Ok(());
                }
                let (action, verb) = if j.stage == "pivot_aborting" {
                    (PivotCommand::Abort, "CAPTURE_BLOCK_PIVOT_ABORT")
                } else {
                    (PivotCommand::Drive, "CAPTURE_BLOCK_PIVOT")
                };
                let plan = j.pivot.as_deref().ok_or_else(|| conflict("missing pivot plan"))?;
                let command = format!("{verb} {scope} {plan}");
                let id = j.id.clone();
                self.spawn("capture-pivot", "E_RESOURCED_UNAVAILABLE", move || {
                    let reply = ep.command_with_timeout(&command, Duration::from_secs(90));
                    Completion::Pivot(id, action, reply)
                })?;
                self.active.insert(j.id.clone());
            }
            "exporting" | "kernel_confirming" if j.kernel_cow => j.kernel_export(c, objects, escrow, &ep, self.prepared(&j.id))?,
            "kernel_abandon" => j.kernel_abandon(c, &ep)?,
            "exporting" if j.kind == crate::disk_backup::LIVE_KIND => {
                if let Err(error) = crate::disk_backup::pin_live_cut(c, &j.id, &j.inc, &j.token) {
                    j.fail_capture(c, &error.message)?;
                }
            }
            "exporting" => j.capture(c, objects, escrow, &ep, None)?,
            _ => return Err(conflict("unknown source capture stage")),
        }
        Ok(())
    }
}
/// A source pivot is one step in a managed operation. The fenced source exit
/// may release the parent, but only its actor can publish the terminal result.
pub(crate) fn source_exited(tx:&rusqlite::Transaction<'_>,inc:&str)->Result<()> {
    let mut q=tx.prepare("SELECT b.operation_id,o.kind,b.checkpoint IS NOT NULL AND b.stage!='kernel_abandon',
        p.phase,b.credential_relay_hold IS NOT NULL,b.stage FROM managed_fork_batches b JOIN operations o USING(operation_id)
        LEFT JOIN statepoints p USING(capture_id) WHERE b.source_incarnation=? AND b.source_released=0 AND o.phase='NEW'")?;
    let jobs=q.query_map([inc],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,bool>(2)?,r.get::<_,Option<String>>(3)?,r.get::<_,bool>(4)?,r.get::<_,String>(5)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
    drop(q);
    for (id,kind,volatile,phase,preserve_relay,stage) in jobs {
        if phase.as_deref()==Some("stop_committed") {continue}
        if kind == "vm_rollback" && stage == "rollback_cut" {
            tx.execute("UPDATE managed_fork_batches SET stage='rollback_target',source_released=1,error=NULL
                WHERE operation_id=? AND stage='rollback_cut'", [&id])?;
            continue;
        }
        if stage == "cold_retiring" {
            tx.execute("UPDATE managed_fork_batches SET stage='complete',source_released=1,error=NULL
                WHERE operation_id=? AND stage='cold_retiring'", [&id])?;
            tx.execute("UPDATE operations SET phase='COMPLETED',revision=revision+1 WHERE operation_id=? AND phase='NEW'", [&id])?;
            tx.execute("UPDATE root_refs SET state='dropped',revision=revision+1 WHERE owner_kind='operation' AND owner_id=? AND state='active'", [&id])?;
            tx.execute("UPDATE instance_bindings SET active_operation_id=NULL WHERE active_operation_id=?", [&id])?;
            continue;
        }
        let next=match kind.as_str() {
            "independent_fork"|"fork_batch" if volatile && !preserve_relay=>"children",
            "vm_snapshot" if matches!(phase.as_deref(),Some("exporting"|"durable"))=>"checkpoint_export",
            _=>"aborted"
        };
        let error = if next == "aborted" {
            Some(if preserve_relay { "original execution exited before its credential relay returned" }
                else { "source exited before the managed capture was committed" })
        } else {
            None
        };
        tx.execute("UPDATE managed_fork_batches SET stage=?,source_released=1,error=? WHERE operation_id=?",params![next,error,id])?;
        if next=="aborted" {
            drop_capture_pins(tx, &id)?;
            tx.execute("UPDATE operations SET phase='ABORTED',decision='ABORT',revision=revision+1 WHERE operation_id=?",[&id])?;
            tx.execute("UPDATE managed_budget_holds SET state='released' WHERE operation_id=? AND state='reserved'",[&id])?;
        }
        tx.execute("UPDATE instance_bindings SET active_operation_id=NULL WHERE active_operation_id=?",[&id])?;
    }
    Ok(())
}
pub(crate) fn abort_batch(
    c: &mut Catalog,
    id: &str,
    stage: &str,
    release_source: bool,
    error: Option<&str>,
    release_budget: bool,
) -> Result<()> {
    let tx = c.db.transaction()?;
    tx.execute(
        "UPDATE managed_fork_batches SET stage=?, source_released=CASE WHEN ? THEN 1 ELSE source_released END,
         error=CASE WHEN ? IS NOT NULL OR ? THEN ? ELSE error END WHERE operation_id=?",
        params![stage, release_source, error, release_budget, error, id],
    )?;
    drop_capture_pins(&tx, id)?;
    tx.execute("UPDATE operations SET phase='ABORTED',decision='ABORT',revision=revision+1 WHERE operation_id=? AND phase='NEW'", [id])?;
    if release_budget {
        tx.execute("UPDATE managed_budget_holds SET state='released' WHERE operation_id=? AND state='reserved'", [id])?;
    }
    tx.execute("UPDATE instance_bindings SET active_operation_id=NULL WHERE active_operation_id=?", [id])?;
    tx.commit()?;
    Ok(())
}

pub(crate) fn finish_abort(c: &mut Catalog, id: &str, error: Option<&str>) -> Result<()> {
    abort_batch(c, id, "aborted", true, error, true)
}
pub(crate) fn drop_capture_pins(tx: &rusqlite::Transaction<'_>, id: &str) -> Result<()> {
    tx.execute("UPDATE root_refs SET state='dropped',revision=revision+1 WHERE owner_kind IN ('fork_capture','kernel_anchor_export','rollback_target') AND owner_id=? AND state='active'", [id])?;
    Ok(())
}
fn release(c: &mut Catalog, j: &Job) -> Result<()> {
    if matches!(j.kind.as_str(),"vm_snapshot"|"hibernate"|"vm_rollback") &&
        c.db.query_row("SELECT cancel_requested FROM managed_fork_batches WHERE operation_id=?",[&j.id],|r|r.get::<_,bool>(0))? {
        return finish_abort(c,&j.id,None);
    }
    let tx = c.db.transaction()?;
    tx.execute(
        "UPDATE instance_bindings SET active_operation_id=NULL WHERE active_operation_id=?",
        [&j.id],
    )?;
    let next = match j.kind.as_str() {
        "vm_snapshot" => "checkpoint_export",
        crate::disk_backup::LIVE_KIND => {
            tx.execute("UPDATE operations SET phase='COMPLETED',revision=revision+1 WHERE operation_id=? AND phase='NEW'", [&j.id])?;
            "complete"
        }
        _ => "children",
    };
    tx.execute("UPDATE managed_fork_batches SET source_released=1,stage=?,error=NULL WHERE operation_id=?",params![next,j.id])?;
    tx.commit()?;
    Ok(())
}
fn dispatch_children(c: &mut Catalog, j: &Job) -> Result<()> {
    let mut pending = c.query_vec(
        "SELECT ch.operation_id,ch.name,ch.hostname,ch.instance_id,ch.prior_epoch,ch.network_policy FROM managed_fork_children ch
         LEFT JOIN operations o ON o.operation_id=ch.operation_id
         WHERE ch.batch_id=? AND o.operation_id IS NULL AND ch.cancelled=0 AND ch.capture_lost=0
           AND ch.admission_error IS NULL ORDER BY ch.ordinal",
        [&j.id],
        |r| Ok((
            r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?,
            r.get::<_, String>(3)?, r.get::<_, i64>(4)?, r.get::<_, Option<String>>(5)?,
        )),
    )?;
    if j.kernel_cow && !pending.is_empty() {
        if let Err(error) = crate::kernel_mm_anchor::acquire(c, &j.id, &j.resource) {
            if error.code != "E_CAPTURE_LOST" {
                return Err(error);
            }
            let tx = c.db.transaction()?;
            tx.execute(
                "UPDATE managed_fork_children AS ch SET capture_lost=1
                 WHERE batch_id=? AND cancelled=0 AND capture_lost=0 AND admission_error IS NULL
                   AND NOT EXISTS(SELECT 1 FROM operations o WHERE o.operation_id=ch.operation_id)",
                [&j.id],
            )?;
            tx.execute(
                "UPDATE managed_fork_batches SET error=? WHERE operation_id=?",
                params![error.message, j.id],
            )?;
            tx.commit()?;
            pending.clear();
        }
    }
    if !pending.is_empty() {
        match c.ready() {
            Ok(()) => (),
            Err(error) if error.code == "E_RECOVERING" => return Ok(()),
            Err(error) => return Err(error),
        }
        let parent = c.operation_head(&j.id)?;
        let (template, disks, namespace, source_devices): (String, String, String, String) = c.db.query_row(
            "SELECT b.template,b.disk_json,b.serve_instance,m.devices_json FROM managed_fork_batches b
             JOIN managed_launches m ON m.incarnation_id=b.source_incarnation WHERE b.operation_id=?",
            [&j.id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        let mut base: Machine = serde_json::from_str(&template).map_err(invalid)?;
        let source_devices: Vec<crate::managed::Device> = serde_json::from_str(&source_devices).map_err(invalid)?;
        base.use_attached_root_id(&source_devices);
        let disks: BTreeMap<String, (String, String)> = serde_json::from_str(&disks).map_err(invalid)?;
        base.memory_fork_profile = j.kernel_cow.then(|| PROFILE.to_owned());
        if !j.kernel_cow {
            base.select_memory_options(&c.db, &namespace, None)?;
        }
        for disk in &mut base.disks {
            disk.volume_id = None;
            disk.generation_id = disks.get(&disk.device_id)
                .ok_or_else(|| conflict("capture omits declared disk"))?.0.clone();
        }
        let mut launches = Vec::with_capacity(pending.len());
        for (op, name, hostname, instance, epoch, policy) in pending {
            base.name = name.clone();
            base.hostname = hostname;
            base.network_policy = policy.as_ref().map(|value| serde_json::from_str(value)).transpose().map_err(invalid)?;
            let expected = crate::ipc::Expected { instance_id: instance.clone(), incarnation_id: None, execution_epoch: epoch };
            let mut devices = base.devices(c, &op, &parent.route_id, &parent.bundle_digest, &expected)?;
            for device in devices.iter_mut().filter(|device| device.disk.read_only) {
                device.volume_id = disks.get(&device.disk.device_id)
                    .ok_or_else(|| conflict("captured read-only volume missing"))?.1.clone();
            }
            let inc = key(&op, "vmm", 0);
            let digest = sha256_digest(format!("{}:{}:{name}", parent.request_digest, j.resource).as_bytes());
            launches.push((op, name, instance, epoch, inc, digest, base.network_policy.clone(),
                serde_json::to_string(&base).map_err(invalid)?, serde_json::to_string(&devices).map_err(invalid)?));
        }
        let mut tx = c.db.transaction()?;
        for (op, name, instance, epoch, inc, digest, policy, spec, devices) in launches {
            let child = tx.savepoint()?;
            child.execute(
                "INSERT INTO operations VALUES(?,'restore_target',?,?,?,?,?,NULL,'NEW','NONE',1)",
                params![op, digest, parent.route_id, instance, parent.bundle_digest, epoch],
            )?;
            let exact_binding = child.execute(
                "INSERT INTO instance_bindings(route_id,instance_id,execution_epoch,active_operation_id)
                 VALUES(?,?,?,?) ON CONFLICT(route_id,instance_id) DO UPDATE SET active_operation_id=excluded.active_operation_id
                 WHERE incarnation_id IS NULL AND active_operation_id IS NULL AND execution_epoch=excluded.execution_epoch",
                params![parent.route_id, instance, epoch, op],
            )? == 1;
            if !exact_binding {
                child.finish()?;
                tx.execute(
                    "UPDATE managed_fork_children SET admission_error='E_STALE_EXECUTION'
                     WHERE batch_id=? AND operation_id=?",
                    params![j.id, op],
                )?;
                tx.execute(
                    "UPDATE managed_budget_holds SET state='released'
                     WHERE operation_id=? AND instance_id=? AND state='reserved'",
                    params![j.id, instance],
                )?;
                continue;
            }
            if let Some(policy) = policy.as_ref() {
                crate::network_memberships::seed(&child, &instance, policy)?;
            }
            child.execute(
                "INSERT INTO managed_launches(operation_id,incarnation_id,serve_instance,machine_name,spec_json,devices_json,vcpus,memory_mib)
                 VALUES(?,?,?,?,?,?,?,?)",
                params![op, inc, namespace, name, spec, devices, base.cpus, base.memory_mib],
            )?;
            child.execute(
                "UPDATE managed_budget_holds SET operation_id=? WHERE operation_id=? AND instance_id=? AND state='reserved'",
                params![op, j.id, instance],
            )?;
            child.execute(
                "INSERT OR IGNORE INTO root_refs SELECT 'operation',?,resource_id,'active',1,?
                 FROM root_refs WHERE owner_kind='fork_capture' AND owner_id=? AND state='active'",
                params![op, op, j.id],
            )?;
            child.commit()?;
        }
        tx.commit()?;
    }
    let (total, done, failed, retryable): (i64,i64,i64,i64) = c.db.query_row(
        "SELECT COUNT(*),COUNT(CASE WHEN o.phase IN ('COMPLETED','ABORTED') OR (o.phase IS NULL AND (ch.cancelled=1 OR ch.capture_lost=1 OR ch.admission_error IS NOT NULL)) THEN 1 END),
             COUNT(CASE WHEN o.phase='ABORTED' OR ch.cancelled=1 OR ch.capture_lost=1 OR ch.admission_error IS NOT NULL THEN 1 END),
             COUNT(CASE WHEN o.phase='ABORTED' AND ch.cancelled=0 AND ch.capture_lost=0 THEN 1 END)
         FROM managed_fork_children ch LEFT JOIN operations o ON o.operation_id=ch.operation_id WHERE ch.batch_id=?",
         [&j.id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
    if total == done && total > 0 {
        let tx = c.db.transaction()?;
        tx.execute("UPDATE managed_fork_batches SET stage='complete' WHERE operation_id=?", [&j.id])?;
        tx.execute("UPDATE operations SET phase='COMPLETED',revision=revision+1 WHERE operation_id=? AND phase='NEW'",[&j.id])?;
        if retryable == 0 {
            drop_capture_pins(&tx, &j.id)?;
        }
        if failed > 0 {
            tx.execute("UPDATE managed_budget_holds SET state='released' WHERE operation_id=? AND state='reserved'",[&j.id])?;
        }
        tx.commit()?;
    }
    Ok(())
}

pub(crate) fn sealed_file(bytes: &[u8]) -> Result<std::os::fd::OwnedFd> {
    use std::{
        fs::File,
        io::{Seek, Write},
        os::fd::{AsRawFd, FromRawFd},
    };
    let fd = unsafe {
        libc::memfd_create(
            c"smolvm-capture".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if fd < 0 {
        return Err(statepoint_capture::host_io(std::io::Error::last_os_error()));
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(bytes)
        .and_then(|_| file.rewind())
        .map_err(statepoint_capture::host_io)?;
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
        return Err(statepoint_capture::host_io(std::io::Error::last_os_error()));
    }
    Ok(file.into())
}
pub(crate) fn metadata(
    c: &Catalog,
    op: &Operation,
) -> Result<(Value, Vec<crate::ipc::FdEntry>, Vec<std::os::fd::OwnedFd>)> {
    let spec = restore(c, &op.operation_id)?.ok_or_else(|| invalid("missing fork source"))?;
    let (checkpoint,descriptor):(Vec<u8>,String)=c.db.query_row(
        "SELECT b.checkpoint,t.descriptor_json FROM managed_fork_batches b JOIN fd_transfers t ON t.resource_id=b.capture_id WHERE b.operation_id=? AND b.source_released=1 AND t.state='committed'",
        [&spec.batch_id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?.ok_or_else(||Fault::new("E_RESOURCE_UNAVAILABLE","capture metadata or RAM unavailable"))?;
    let files = vec![
        sealed_file(&checkpoint)?,
        sealed_file(descriptor.as_bytes())?,
    ];
    let table = ipc::fd_entries(&spec.capture_id, &["checkpoint", "ram_descriptor"]);
    Ok((
        json!({"capture_id":spec.capture_id,"checkpoint_bytes":checkpoint.len(),"descriptor_bytes":descriptor.len()}),
        table,
        files,
    ))
}
pub(crate) fn kernel_metadata(
    c: &Catalog,
    op: &Operation,
) -> Result<(Value, Vec<crate::ipc::FdEntry>, Vec<std::os::fd::OwnedFd>, crate::managed_kernel_cow::Import)> {
    let target = &op.operation_id;
    let restore = restore(c, target)?.ok_or_else(|| invalid("missing fork source"))?;
    let checkpoint: Vec<u8> = c.db.query_row(
        "SELECT b.checkpoint FROM managed_fork_batches b JOIN managed_fork_children ch ON ch.batch_id=b.operation_id
         WHERE b.operation_id=? AND ch.operation_id=? AND ch.cancelled=0 AND b.source_released=1
           AND b.selected_memory_fork_backend='kernel_cow' AND b.checkpoint IS NOT NULL",
        params![restore.batch_id, target],
        |row| row.get(0),
    ).optional()?.ok_or_else(|| conflict("target has no authorized Kernel CoW capture"))?;
    let (anchor, donor) = crate::kernel_mm_anchor::acquire(c, &restore.batch_id, &restore.capture_id)?;
    let checkpoint_digest = sha256_digest(&checkpoint);
    let import = crate::managed_kernel_cow::Import {
        capture_id: restore.capture_id.clone(),
        proof_digest: sha256_digest(
            format!(
                "KernelCowImport/1\0{}\0{target}\0{}\0{checkpoint_digest}",
                restore.capture_id, anchor.layout_digest,
            )
            .as_bytes(),
        ),
    };
    let descriptors = vec![donor, sealed_file(&checkpoint)?];
    let table = ipc::fd_entries(&restore.capture_id, &["kernel_mm_anchor", "checkpoint"]);
    Ok((
        json!({"capture_id":restore.capture_id, "checkpoint_bytes":checkpoint.len(), "regions":anchor.regions}),
        table,
        descriptors,
        import,
    ))
}
pub(crate) fn activation_input(c: &Catalog, op: &Operation) -> Result<Value> {
    let mut preserve_identity = false;
    let (resource, spec, profile, has_network) = if let Some(spec) = crate::managed_state_restore::plan(c, op)? {
        let durable = spec.durable.as_ref().ok_or_else(|| invalid("missing durable restore"))?;
        let point = c.require_statepoint(&spec.capture_id)?;
        preserve_identity = durable.mode == crate::managed_state_restore::RestoreMode::Exact && point.export.purpose == Purpose::Hibernate;
        if preserve_identity && (crate::statepoint_catalog::retained_statepoint(&c.db, &op.route_id, &op.instance_id, op.expected_execution_epoch)?.as_ref() != Some(&spec.capture_id)
            || !c.exists("SELECT EXISTS(SELECT 1 FROM operations o JOIN executions e ON e.incarnation_id=o.expected_incarnation_id
                WHERE o.operation_id=?2 AND o.kind='hibernate' AND o.phase='COMPLETED' AND e.incarnation_id=?3 AND e.phase='exited'
                AND NOT EXISTS(SELECT 1 FROM machine_migrations WHERE native_operation_id IN (?1,?2)))",
                params![op.operation_id, point.operation_id, point.point.incarnation_id])?) {
            return Err(Fault::new("E_FENCE_UNPROVEN", "exact Wake requires its retained hibernation and fenced local owner"));
        }
        (durable.representation_id.clone(), spec, "durable", point.point.devices.iter().any(|d| d.is_network()))
    } else {
        let spec = restore(c, &op.operation_id)?.ok_or_else(|| invalid("missing fork activation"))?;
        let selected: String = c.db.query_row("SELECT selected_memory_fork_backend FROM managed_fork_batches WHERE operation_id=?",
            [&spec.batch_id], |row| row.get(0))?;
        (spec.capture_id.clone(), spec, if selected == "kernel_cow" { PROFILE } else { "parked" }, true)
    };
    let digest = sha256_digest(format!("{}:{profile}:{}", op.bundle_digest, spec.helper_digest).as_bytes());
    let mut input = json!({"capture_resource_id":resource,"capture_anchor":spec.anchor,"profile_digest":digest,"helper_digest":spec.helper_digest,"preserve_identity":preserve_identity});
    if !has_network { return Ok(input); }
    if let Some(network) = crate::activation_catalog::captured_network_input(c, &resource, op)? {
        input["network"] = network;
    }
    Ok(input)
}

pub(crate) fn identity_frame(c: &Catalog, op: &Operation, record: &crate::activation_catalog::ActivationReceipt) -> Result<String> {
    let (name, hostname, old, durable): (String, Option<String>, Option<String>, bool) = c.db.query_row(
        "SELECT m.machine_name,json_extract(m.spec_json,'$.hostname'),s.frame_hex,1
         FROM managed_state_restores s JOIN managed_launches m USING(operation_id) WHERE s.operation_id=?1
         UNION ALL SELECT name,hostname,frame_hex,0 FROM managed_fork_children WHERE operation_id=?1 LIMIT 1",
        [&op.operation_id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )?;
    if let Some(frame) = old { return Ok(frame); }
    let frame = build_identity_frame(&op.operation_id, &name, hostname.as_deref(), record)?;
    let update = if durable {
        "UPDATE managed_state_restores SET frame_hex=? WHERE operation_id=? AND frame_hex IS NULL"
    } else {
        "UPDATE managed_fork_children SET frame_hex=? WHERE operation_id=? AND frame_hex IS NULL"
    };
    c.db.execute(update, params![frame, op.operation_id])?;
    Ok(frame)
}

fn build_identity_frame(
    operation_id: &str,
    name: &str,
    hostname: Option<&str>,
    record: &crate::activation_catalog::ActivationReceipt,
) -> Result<String> {
    let network = record.binding.network.as_ref();
    let mut frame = vec![0u8; FRAME_SIZE];
    frame[..8].copy_from_slice(if network.is_some() {
        NETWORK_START_HEADER
    } else {
        START_HEADER
    });
    hex::decode_to_slice(&record.challenge, &mut frame[8..24]).map_err(invalid)?;
    frame[24..32].copy_from_slice(&(record.binding.execution.epoch as u64).to_le_bytes());
    hex::decode_to_slice(&record.context_digest, &mut frame[32..64]).map_err(invalid)?;
    getrandom::fill(&mut frame[64..112]).map_err(invalid)?;
    let host = match hostname {
        Some(host) if valid_hostname(host) => host.to_owned(),
        _ => {
            let host = name.to_ascii_lowercase();
            if valid_hostname(&host) {
                host
            } else {
                key(operation_id, "vm", 0)
            }
        }
    };
    frame[112] = host.len() as u8;
    frame[113..113 + host.len()].copy_from_slice(host.as_bytes());
    frame[191] = u8::from(record.binding.input.preserve_identity);
    if let Some(network) = network {
        frame.extend_from_slice(&network.identity_bytes()?)
    }
    Ok(hex::encode(frame))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::Expected;
    use crate::statepoint_store::Point;

    #[test]
    fn child_hostnames_match_fork_ordinals_and_allow_individual_defaults() {
        let input = |hostnames: Value| serde_json::from_value::<Input>(json!({
            "children": ["sbox_a", "sbox_b"], "child_hostnames": hostnames,
        })).unwrap();
        assert_eq!(input(Value::Null).hostnames().unwrap(), [None, None]);
        assert_eq!(input(json!(["", "brisk-ridge-fork"])).hostnames().unwrap(), [None, Some("brisk-ridge-fork")]);
        for invalid in [json!(["one"]), json!(["one", "two", "three"]), json!(["one", "sbox_b"])] {
            assert!(input(invalid).hostnames().is_err());
        }
    }

    fn activation_receipt() -> crate::activation_catalog::ActivationReceipt {
        serde_json::from_value(json!({
            "challenge": "01".repeat(16), "context_digest": "02".repeat(32), "binding": {
                "input": {"capture_resource_id":"ram","capture_anchor":"anchor","profile_digest":"profile","helper_digest":"helper"},
                "source_capture": {"descriptor_digest":"ram","incarnation_id":"source","execution_epoch":1},
                "execution": {"route_id":"deep","bundle_digest":"bundle","operation_id":"child","instance_id":"vm",
                              "incarnation_id":"target","epoch":1,"host_boot_id":"boot","pid":1,"pid_start_time":1,"uid":1},
                "writer_set_digest":"writers"
            }, "phase":"offered","decision":"none","revision":1,"prior_revision":0
        })).unwrap()
    }

    #[test]
    fn identity_frame_prefers_the_guest_hostname_then_the_lowercase_slot_then_the_operation_hash() {
        let record = activation_receipt();
        let fallback = key("child", "vm", 0);
        for (slot, hostname, expected) in [
            ("sbox_child", Some("brisk-ridge-fork"), "brisk-ridge-fork"),
            ("Legacy-Child", None, "legacy-child"),
            ("Legacy-Child", Some("bad_name"), "legacy-child"),
            ("sbox_child", None, fallback.as_str()),
        ] {
            let frame = hex::decode(build_identity_frame("child", slot, hostname, &record).unwrap()).unwrap();
            assert_eq!(frame.len(), FRAME_SIZE);
            assert_eq!(&frame[..8], START_HEADER);
            assert_eq!(usize::from(frame[112]), expected.len());
            assert_eq!(&frame[113..113 + expected.len()], expected.as_bytes());
        }
    }

    fn insert_hibernated_source_and_pending_wake(catalog: &Catalog) {
        catalog.db.execute_batch(
            "INSERT INTO runtime_bundles VALUES('bundle','reader',1);
             INSERT INTO operations VALUES
              ('launch','launch','digest','deep','machine','bundle',0,NULL,'COMPLETED','NONE',1),
              ('sleep','hibernate','digest','deep','machine','bundle',1,'source','COMPLETED','NONE',1),
              ('wake','restore_target','digest','deep','machine','bundle',2,NULL,'NEW','NONE',1);
             INSERT INTO executions(incarnation_id,route_id,instance_id,execution_epoch,bundle_digest,host_boot_id,
                pid,pid_start_time,uid,phase,last_operation_id)
                VALUES('source','deep','machine',1,'bundle','boot',10,10,1000,'exited','launch');
             INSERT INTO resources VALUES('volatile','descriptor','lost','volatile',1,'{}','digest','sleep',1);",
        ).unwrap();
        let export = Export {
            capture_id: "saved".into(), representation_id: "representation".into(), purpose: Purpose::Hibernate,
            session: 1, hold_token: "01".repeat(16),
        };
        let point = Point {
            schema: "StatePoint/1".into(), capture_id: export.capture_id.clone(), representation_id: export.representation_id.clone(),
            incarnation_id: "source".into(), execution_epoch: 1, source_ram_digest: "ram".into(),
            checkpoint_digest: "state".into(), checkpoint_bytes: 1, capture_anchor: "02".repeat(16),
            helper_digest: "helper".into(), regions: vec![], devices: vec![], disk_generations: vec![],
        };
        catalog.db.execute(
            "INSERT INTO statepoints VALUES('saved','representation','volatile','sleep','source',?1,?2,'hibernated','manifest',NULL,NULL,1)",
            params![serde_json::to_string(&export).unwrap(), serde_json::to_string(&point).unwrap()],
        ).unwrap();
        catalog.db.execute(
            "INSERT INTO managed_state_restores(operation_id,capture_id,mode,volume_map_json) VALUES('wake','saved','exact','{}')", [],
        ).unwrap();
    }

    #[test]
    fn restored_identity_uses_the_recorded_hostname_and_rejects_a_changed_retry() {
        let dir = tempfile::tempdir().unwrap();
        let mut catalog = Catalog::open(&dir.path().join("catalog.sqlite"), "boot", "session").unwrap();
        insert_hibernated_source_and_pending_wake(&catalog);
        let name = "sbox_slot";
        let namespace = "a".repeat(32);
        let instance = machine_id(&namespace, name);
        catalog.db.execute("UPDATE operations SET instance_id=?", [&instance]).unwrap();
        catalog.db.execute("UPDATE executions SET instance_id=?", [&instance]).unwrap();
        for (op, inc) in [("launch", "source"), ("wake", "target")] {
            catalog.db.execute(
                "INSERT INTO managed_launches(operation_id,incarnation_id,serve_instance,machine_name,spec_json,devices_json,vcpus,memory_mib)
                 VALUES(?,?,?,?,json_object('hostname','brisk-ridge'),'[]',1,64)",
                params![op, inc, namespace, name],
            ).unwrap();
        }
        let request = Request::for_operation(
            "SubmitManagedStateRestore", Some("wake".into()), Some("digest".into()), "deep".into(), "bundle".into(),
            Some(Expected { instance_id: instance, incarnation_id: None, execution_epoch: 2 }), Value::Null,
        );
        let mut payload = json!({"name": name, "capture_id": "saved", "mode": "exact"});
        let wake = crate::managed_state_restore::submit(&mut catalog, &request, serde_json::from_value(payload.clone()).unwrap()).unwrap();
        let record = activation_receipt();
        let frame = identity_frame(&catalog, &wake, &record).unwrap();
        let bytes = hex::decode(&frame).unwrap();
        assert_eq!(&bytes[113..113 + usize::from(bytes[112])], b"brisk-ridge");
        assert_eq!(identity_frame(&catalog, &wake, &record).unwrap(), frame);

        payload["hostname"] = json!("different");
        let changed = serde_json::from_value(payload).unwrap();
        assert_eq!(crate::managed_state_restore::submit(&mut catalog, &request, changed).unwrap_err().code, "E_IDEMPOTENCY_CONFLICT");
    }

    #[test]
    fn exact_wake_requires_retained_local_hibernation_and_rollback_cannot_use_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut catalog = Catalog::open(&dir.path().join("catalog.sqlite"), "boot", "session").unwrap();
        insert_hibernated_source_and_pending_wake(&catalog);
        let wake = catalog.operation("wake").unwrap();
        assert_eq!(activation_input(&catalog, &wake).unwrap()["preserve_identity"], true);

        for change in [
            "UPDATE statepoints SET phase='durable' WHERE capture_id='saved'",
            "UPDATE executions SET phase='unknown' WHERE incarnation_id='source'",
            "INSERT INTO machine_migrations VALUES('move','ticket','{}','source','machine','sleep','complete',NULL,'{}',NULL)",
        ] {
            catalog.db.execute_batch("SAVEPOINT invalid_wake").unwrap();
            catalog.db.execute_batch(change).unwrap();
            assert_eq!(activation_input(&catalog, &wake).unwrap_err().code, "E_FENCE_UNPROVEN", "{change}");
            catalog.db.execute_batch("ROLLBACK TO invalid_wake; RELEASE invalid_wake").unwrap();
        }

        let request = Request::for_operation(
            "ManagedStatePoint", Some("rollback".into()), Some("digest".into()), "deep".into(), "bundle".into(),
            Some(Expected { instance_id: "machine".into(), incarnation_id: Some("source".into()), execution_epoch: 1 }), Value::Null,
        );
        let input = serde_json::from_value(json!({"capture_id":"saved", "mode":"exact"})).unwrap();
        let error = submit(&mut catalog, "boot", &request, "vm_rollback", input).unwrap_err();
        assert_eq!(error.message, "rollback requires a durable checkpoint of this instance and bundle");
    }
}
