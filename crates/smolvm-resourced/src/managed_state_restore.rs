//! Launch an isolated VMM from a committed StatePoint and its exact disk closure.

use crate::catalog::{Catalog, Operation, VolumeHead};
use crate::ipc::{sha256_digest, valid_id, wire_payload, Expected, Fault, Request, Result};
use crate::managed::{self, key, Device, Disk, Restore};
use crate::statepoint_capture::Purpose;
use crate::statepoint_catalog::Record;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreMode {
    Exact,
    #[default]
    CloneConflicts,
}

impl RestoreMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::CloneConflicts => "clone_conflicts",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Durable {
    pub representation_id: String,
    pub mode: RestoreMode,
    pub lease_id: String,
}

wire_payload! {
    pub(crate) struct Input {
        pub name: String,
        #[serde(default, deserialize_with = "managed::optional_hostname")]
        pub hostname: Option<String>,
        pub capture_id: String,
        #[serde(default)]
        pub mode: RestoreMode,
        #[serde(default)]
        pub network_id: Option<String>,
        #[serde(default)]
        pub network_policy: Option<crate::network_memberships::Membership>,
    }
}

fn invalid(error: impl ToString) -> Fault { Fault::invalid(error.to_string()) }
fn unavailable(message: &str) -> Fault { Fault::new("E_RESOURCE_UNAVAILABLE", message) }

pub(crate) fn source(
    catalog: &Catalog,
    route: &str,
    bundle: &str,
    capture: &str,
) -> Result<(Record, Operation)> {
    source_with_backup_pin(catalog, route, bundle, capture, None)
}

pub(crate) fn source_with_backup_pin(
    catalog: &Catalog,
    route: &str,
    bundle: &str,
    capture: &str,
    pending_backup: Option<&str>,
) -> Result<(Record, Operation)> {
    let record = catalog.require_statepoint(capture)?;
    let operation = catalog.operation(&record.operation_id)?;
    if operation.route_id != route || operation.bundle_digest != bundle {
        return Err(Fault::new(
            "E_BUNDLE_UNAVAILABLE",
            "restore requires the original StatePoint reader",
        ));
    }
    if !matches!(
        (record.export.purpose, record.phase.as_str()),
        (Purpose::Checkpoint, "durable")
            | (Purpose::Hibernate, "hibernated")
    ) && !(record.export.purpose == Purpose::Hibernate && record.phase == "durable"
        && crate::machine_migration::is_held_source(catalog, &operation.operation_id)?) {
        return Err(unavailable(
            "StatePoint has no available durable restore root",
        ));
    }
    let resource = catalog.resource(&record.point.representation_id)?;
    if record.manifest_digest.is_none()
        || resource["state"] != "available"
        || resource["durability"] != "durable"
        || resource["immutable"] != true
    {
        return Err(unavailable("StatePoint representation is unavailable"));
    }
    if !crate::statepoint_catalog::has_root(&catalog.db, &record)? {
        let held = match pending_backup {
            Some(operation) => crate::backup_closure::has_pending_pin(
                catalog,
                operation,
                &record.point.representation_id,
            )?,
            None => false,
        };
        if !held {
            return Err(unavailable("StatePoint representation is unavailable"));
        }
    }
    Ok((record, operation))
}

pub(crate) fn exact_heads(
    catalog: &Catalog,
    record: &Record,
    source: &Operation,
    target_instance: &str,
    current_operation: Option<&str>,
) -> Result<Vec<VolumeHead>> {
    if !record
        .point
        .devices
        .iter()
        .filter_map(|device| device.block())
        .any(|disk| disk.writable_head_id.is_some())
    {
        return Ok(Vec::new());
    }
    if record.export.purpose != Purpose::Hibernate || source.instance_id != target_instance
    {
        return Err(crate::pivots::generation_mismatch());
    }
    crate::pivots::exact_successors(catalog, &source.operation_id, current_operation)
}

pub(crate) fn submit(catalog: &mut Catalog, request: &Request, input: Input) -> Result<Operation> {
    queue(catalog, request, input, None, false)
}

pub(crate) fn submit_migration(
    catalog: &mut Catalog, request: &Request, input: Input,
) -> Result<Operation> {
    queue(catalog, request, input, None, true)
}

pub(crate) fn queue_rollback(
    catalog: &mut Catalog,
    parent: &Operation,
    name: &str,
    restore_capture_id: &str,
    mode: RestoreMode,
) -> Result<Operation> {
    let source = parent.expected_incarnation_id.as_deref().ok_or_else(|| invalid("missing rollback source"))?;
    let source = catalog.execution(source)?;
    if source.phase != "exited" || source.execution_epoch != parent.expected_execution_epoch
        || source.instance_id != parent.instance_id || source.route_id != parent.route_id
        || source.bundle_digest != parent.bundle_digest
    {
        return Err(Fault::new("E_FENCE_UNPROVEN", "rollback source execution is not fenced"));
    }
    if !catalog.exists(
        "SELECT EXISTS(SELECT 1 FROM managed_fork_batches b JOIN statepoints p ON p.capture_id=b.restore_capture_id
         JOIN root_refs r ON r.owner_id=b.operation_id AND r.resource_id=p.representation_id
         WHERE b.operation_id=? AND b.source_incarnation=? AND b.restore_capture_id=? AND b.source_released=1
           AND b.stage IN ('rollback_target','rollback_activating') AND r.owner_kind='rollback_target' AND r.state='active')",
        params![parent.operation_id, source.incarnation_id, restore_capture_id],
    )? {
        return Err(Fault::new("E_FENCE_UNPROVEN", "rollback has no pinned target and fenced source"));
    }
    let request = Request::for_operation(
        "SubmitManagedStateRestore",
        Some(key(&parent.operation_id, "restore", 0)),
        Some(sha256_digest(
            format!(
                "{}\0{}\0{}\0{}",
                parent.request_digest,
                restore_capture_id,
                source.incarnation_id,
                mode.as_str(),
            )
            .as_bytes(),
        )),
        parent.route_id.clone(),
        parent.bundle_digest.clone(),
        Some(Expected {
            instance_id: parent.instance_id.clone(),
            incarnation_id: None,
            execution_epoch: parent.expected_execution_epoch,
        }),
        json!({}),
    );
    queue(catalog, &request, Input { name: name.into(), hostname: None, capture_id: restore_capture_id.into(), mode, network_id: None, network_policy: None }, Some(&parent.operation_id), false)
}

pub(crate) fn retained_hibernation_branch(
    catalog: &Catalog,
    original: &Operation,
    capture_id: &str,
    target_epoch: i64,
    mode: RestoreMode,
    predecessor: Option<&str>,
) -> Result<bool> {
    if mode != RestoreMode::CloneConflicts || target_epoch != 0 || predecessor.is_some()
        || original.kind != "hibernate" || original.phase != "COMPLETED"
    {
        return Ok(false);
    }
    let (source_epoch, incarnation, active) =
        crate::catalog::binding(&catalog.db, &original.route_id, &original.instance_id)?;
    if incarnation.is_some() || active.is_some() || source_epoch < original.expected_execution_epoch {
        return Ok(false);
    }
    Ok(crate::statepoint_catalog::retained_statepoint(
        &catalog.db, &original.route_id, &original.instance_id, source_epoch,
    )?.as_deref() == Some(capture_id))
}

fn queue(
    catalog: &mut Catalog,
    request: &Request,
    input: Input,
    predecessor: Option<&str>,
    migration: bool,
) -> Result<Operation> {
    let (id, _) = request.operation()?;
    let (route, bundle, expected) = request.scope()?;
    if route != "deep"
        || expected.incarnation_id.is_some()
        || expected.execution_epoch == i64::MAX
        || !valid_id(&input.name)
        || input.name.len() > 63
    {
        return Err(invalid(
            "restore needs a stopped target slot and its exact epoch",
        ));
    }
    let namespace = managed::serve_id(&expected.instance_id, &input.name)?;
    let imported = crate::backup_import::imported(catalog, &input.capture_id)?;
    if !imported && input.network_id.is_some() {
        return Err(Fault::invalid(
            "target network selection requires an imported backup",
        ));
    }
    if let Some((capture, mode, same_hostname)) = catalog.db.query_row(
        "SELECT s.capture_id,s.mode,json_extract(m.spec_json,'$.hostname')
             IS coalesce(?2,json_extract(source.spec_json,'$.hostname'))
         FROM managed_state_restores s JOIN managed_launches m USING(operation_id)
         JOIN statepoints p ON p.capture_id=s.capture_id
         LEFT JOIN managed_launches source ON source.incarnation_id=p.source_incarnation_id
         WHERE s.operation_id=?1",
        params![id, input.hostname],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, bool>(2)?)),
    ).optional()? {
        if capture != input.capture_id || mode != input.mode.as_str() || !same_hostname {
            return Err(Fault::new("E_IDEMPOTENCY_CONFLICT", "durable restore parameters changed"));
        }
        if imported && !migration {
            let recorded: Option<String>=catalog.db.query_row("SELECT json_extract(spec_json,'$.network.network_id') FROM managed_launches WHERE operation_id=?",
                [id],|row|row.get(0))?;
            if recorded != input.network_id {
                return Err(Fault::new("E_IDEMPOTENCY_CONFLICT", "backup target network selection changed"));
            }
        }
        return catalog.begin(request, "restore_target");
    }
    let (point, original) = source(catalog, route, bundle, &input.capture_id)?;
    if !imported && !original.instance_id.starts_with(&format!("i-{namespace}-")) {
        return Err(Fault::new(
            "E_PERMISSION_DENIED",
            "StatePoint belongs to a different Serve",
        ));
    }
    let same_machine = original.instance_id == expected.instance_id;
    let archived_target = imported
        && !same_machine
        && expected.execution_epoch == 0
        && predecessor.is_none()
        && input.mode == RestoreMode::CloneConflicts;
    let allowed = if imported {
        archived_target
    } else if point.export.purpose == Purpose::Hibernate && !same_machine {
        point.phase == "hibernated" && retained_hibernation_branch(
            catalog, &original, &input.capture_id, expected.execution_epoch, input.mode, predecessor,
        )?
    } else {
        (point.export.purpose == Purpose::Checkpoint && same_machine) == predecessor.is_some()
            && (same_machine || expected.execution_epoch == 0)
    };
    if !allowed {
        return Err(Fault::new(
            "E_FENCE_UNPROVEN",
            "capture cannot restore to this target slot",
        ));
    }
    let execution = catalog.execution(&point.point.incarnation_id)?;
    let start = catalog.operation(&execution.last_operation_id)?;
    let source_plan = managed::plan(catalog, &start)?
        .ok_or_else(|| unavailable("StatePoint has no managed launch provenance"))?;
    if start.phase != "COMPLETED" {
        return Err(unavailable("StatePoint source launch was not completed"));
    }
    let exact: BTreeMap<_, _> = if input.mode == RestoreMode::Exact {
        exact_heads(catalog, &point, &original, &expected.instance_id, None)?
            .into_iter()
            .map(|head| (head.volume_id, head.head_resource_id))
            .collect()
    } else {
        BTreeMap::new()
    };
    let mut machine = source_plan.machine;
    machine.use_attached_root_id(&source_plan.devices);
    if let Some(policy) = input.network_policy {
        if machine.network_policy.as_ref().is_some_and(|source| source.isolated) && !policy.isolated {
            return Err(invalid("restore cannot remove the captured isolation"));
        }
        machine.network_policy = Some(policy);
    } else if machine.network_policy.as_ref().is_some_and(|source| !source.isolated) {
        machine.network_policy = None;
    }
    let seed_policy = !migration && expected.execution_epoch == 0;
    if let Some(hostname) = input.hostname {
        if input.mode == RestoreMode::Exact && point.export.purpose == Purpose::Hibernate
            && machine.hostname.as_ref() != Some(&hostname)
        {
            return Err(invalid("exact wake preserves the captured guest hostname"));
        }
        machine.hostname = Some(hostname);
    }
    machine.memory_fork_profile = None;
    if imported {
        machine.trusted_memory_merge = false;
    }
    machine.select_memory_options(&catalog.db, &namespace, None)?;
    if imported && !migration {
        machine.network = match (machine.network.as_ref(), input.network_id.as_deref()) {
            (Some(archived), Some(target)) => {
                Some(catalog.archived_network_target(target, archived)?)
            }
            (None, None) => None,
            (None, Some(_)) => {
                return Err(crate::network_catalog::network_recovery_fault(
                    "cannot attach a NIC to an archived no-network topology",
                ));
            }
            (Some(_), None) => {
                return Err(crate::network_catalog::network_recovery_fault(
                    "backup restore requires a registered isolated target network",
                ));
            }
        }
    }
    machine.name = input.name;
    let mut devices = Vec::with_capacity(machine.disks.len());
    let mut volume_map = BTreeMap::new();
    let mut roots = HashSet::from([point.point.representation_id.clone()]);
    let mut layers = HashSet::new();
    let mut storage_bytes = 0u64;
    let captured: Vec<_> = point
        .point
        .devices
        .iter()
        .filter_map(|device| device.block())
        .collect();
    if captured.len() != machine.disks.len() || captured.is_empty() {
        return Err(unavailable(
            "captured disks differ from the measured source topology",
        ));
    }
    for (index, (disk, captured)) in machine.disks.iter_mut().zip(captured).enumerate() {
        let read_only = captured.writable_head_id.is_none();
        if disk.attachment_id != captured.attachment_id
            || disk.device_id != captured.device_id
            || disk.role != captured.role
            || disk.read_only != read_only
        {
            return Err(unavailable(
                "capture disk identity differs from its launch provenance",
            ));
        }
        let generation = captured
            .writable_head_id
            .as_ref()
            .unwrap_or(&captured.generation_id);
        if !point.point.disk_generations.contains(generation) {
            return Err(unavailable("capture has an unpinned disk generation"));
        }
        roots.insert(generation.clone());
        let closure = catalog.block_closure(generation)?;
        if closure[0].spec.mutable() || closure[0].spec.capacity_bytes != captured.capacity_bytes {
            return Err(unavailable(
                "pinned capture generation has incompatible capacity or access",
            ));
        }
        layers.extend(closure.into_iter().map(|layer| layer.spec.resource_id));
        let (volume, head, reattach) = if read_only {
            (captured.volume_id.clone(), None, false)
        } else {
            storage_bytes = storage_bytes
                .checked_add(captured.capacity_bytes)
                .ok_or_else(|| invalid("restored disk budget overflow"))?;
            if input.mode == RestoreMode::Exact {
                let head = exact
                    .get(&captured.volume_id)
                    .ok_or_else(crate::pivots::generation_mismatch)?;
                roots.insert(head.clone());
                (captured.volume_id.clone(), Some(head.clone()), true)
            } else {
                (
                    if migration { captured.volume_id.clone() } else { key(id, "volume", index) },
                    Some(key(id, "head", index)),
                    false,
                )
            }
        };
        if let Some(head) = &head {
            layers.insert(head.clone());
        }
        volume_map.insert(captured.volume_id.clone(), volume.clone());
        let requested_volume = disk.volume_id.take();
        let normalized = Disk {
            generation_id: generation.clone(),
            volume_id: None,
            ..disk.clone()
        };
        *disk = normalized.clone();
        if reattach || read_only && same_machine {
            disk.volume_id = requested_volume;
            if disk.volume_id.is_some() {
                disk.generation_id.clear();
            }
        }
        devices.push(Device {
            disk: normalized,
            volume_id: volume,
            head_id: head,
            capacity_bytes: captured.capacity_bytes,
            reattach,
        });
    }
    if layers.len() > crate::ipc::MAX_FDS {
        return Err(Fault::new(
            "E_RESOURCE_LIMIT",
            "restored block descriptor limit exceeded",
        ));
    }
    let capacity = crate::admission::Capacity {
        vcpus: machine.cpus.into(),
        memory_mib: machine.memory_mib.into(),
        storage_bytes,
    };
    let incarnation = key(id, "vmm", 0);
    let machine_json = serde_json::to_string(&machine).map_err(invalid)?;
    let devices_json = serde_json::to_string(&devices).map_err(invalid)?;
    let volume_map_json = serde_json::to_string(&volume_map).map_err(invalid)?;
    catalog.begin_with_handoff(request, "restore_target", predecessor, |tx| {
        if let Some(policy) = machine.network_policy.as_ref().filter(|_| seed_policy) {
            crate::network_memberships::seed(tx, &expected.instance_id, policy)?;
        }
        if migration {
            crate::machine_migration::consume_prewarm_budget(tx, id, capacity)?;
        }
        crate::admission::reserve(tx, id, &expected.instance_id, capacity)?;
        if migration {
            for device in &devices {
                let exists: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM volume_heads WHERE volume_id=?)",
                    [&device.volume_id], |row| row.get(0))?;
                if exists {
                    return Err(Fault::new("E_VOLUME_CONFLICT", "target already has the migrated logical volume"));
                }
            }
        }
        tx.execute("INSERT INTO managed_launches(operation_id,incarnation_id,serve_instance,machine_name,spec_json,devices_json,vcpus,memory_mib)
            VALUES(?,?,?,?,?,?,?,?)", params![id,incarnation,namespace,machine.name,machine_json,devices_json,machine.cpus,machine.memory_mib])?;
        tx.execute("INSERT INTO managed_state_restores(operation_id,capture_id,mode,volume_map_json)
            VALUES(?,?,?,?)", params![id,input.capture_id,input.mode.as_str(),volume_map_json])?;
        for resource in &roots {
            tx.execute("INSERT OR IGNORE INTO root_refs(owner_kind,owner_id,resource_id,state,revision,created_by_operation)
                VALUES('operation',?,?,'active',1,?)", params![id,resource,id])?;
        }
        Ok(())
    })
}

pub(crate) fn plan(catalog: &Catalog, operation: &Operation) -> Result<Option<Restore>> {
    let restore: Option<(String, String)> = catalog
        .db
        .query_row(
            "SELECT capture_id,mode FROM managed_state_restores WHERE operation_id=?",
            [&operation.operation_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((capture_id, mode)) = restore else {
        return Ok(None);
    };
    let record = catalog.require_statepoint(&capture_id)?;
    let mode = match mode.as_str() {
        "exact" => RestoreMode::Exact,
        "clone_conflicts" => RestoreMode::CloneConflicts,
        _ => return Err(invalid("stored restore policy is unknown")),
    };
    Ok(Some(Restore {
        batch_id: record.operation_id,
        capture_id,
        anchor: record.point.capture_anchor,
        helper_digest: record.point.helper_digest,
        source_pivot: record
            .point
            .devices
            .iter()
            .filter_map(|device| device.block())
            .any(|disk| disk.writable_head_id.is_some()),
        durable: Some(Durable {
            representation_id: record.point.representation_id,
            mode,
            lease_id: key(&operation.operation_id, "statepoint-lease", 0),
        }),
        hotplug_slots: crate::statepoint_capture::empty_hotplug_slots(&record.point.devices),
    }))
}

pub(crate) fn receipt(catalog: &Catalog, op: &Operation) -> Result<Option<Value>> {
    let Some((capture, volumes, code, error, representation, manifest)) = catalog.db.query_row(
        "SELECT r.capture_id,r.volume_map_json,r.error_code,r.error_message,p.representation_id,p.manifest_digest
         FROM managed_state_restores r JOIN statepoints p USING(capture_id) WHERE r.operation_id=?",
        [&op.operation_id],
        |row| Ok((row.get::<_, String>(0)?,row.get::<_, String>(1)?,row.get::<_, Option<String>>(2)?,
            row.get::<_, Option<String>>(3)?,row.get::<_, String>(4)?,row.get::<_, String>(5)?)),
    ).optional()? else { return Ok(None) };
    let volume_map: Value = serde_json::from_str(&volumes).map_err(invalid)?;
    let authorization: Option<(String, String)> = catalog
        .db
        .query_row(
            "SELECT phase,decision FROM target_activations WHERE operation_id=?",
            [&op.operation_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let stage = match op.phase.as_str() {
        "ABORTED" => "aborted",
        "COMPLETED" => "released",
        _ => authorization
            .as_ref()
            .map_or("preparing", |(phase, _)| phase),
    };
    let mut value = json!({"stage":stage,"capture_id":capture,"representation_id":representation,
        "manifest_digest":manifest,"target_operation_id":op.operation_id,"volume_map":volume_map,"error_code":code,"error":error,
        "activation_decision":authorization.as_ref().map(|(_, decision)| decision)});
    if op.phase == "COMPLETED" {
        let attachments = crate::product_volumes::restore_attachment_receipt(catalog, op)?;
        if !attachments.is_empty() {
            value["product_attachments"] = json!(attachments);
        }
    }
    if op.phase == "COMPLETED" && crate::backup_import::imported(catalog, &capture)? {
        if let Some(network) = crate::activation_catalog::archived_network_receipt(catalog, op)? {
            value["network_recovery"] = network;
        }
    }
    Ok(Some(value))
}

pub(crate) fn fail(catalog: &Catalog, id: &str, fault: &Fault) -> Result<()> {
    catalog.db.execute(
        "UPDATE managed_state_restores SET error_code=?,error_message=? WHERE operation_id=? AND error_code IS NULL",
        params![fault.code, fault.message, id],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hibernated_branch_requires_the_retained_cut_and_a_fresh_target() {
        let dir = tempfile::tempdir().unwrap();
        let catalog = Catalog::open(&dir.path().join("catalog.sqlite"), "boot", "session").unwrap();
        let bundle = format!("sha256:{}", "2".repeat(64));
        let digest = format!("sha256:{}", "3".repeat(64));
        catalog.register_bundle(&bundle, &digest).unwrap();
        catalog.db.execute_batch(
            "INSERT INTO operations SELECT 'sleep','hibernate',executable_sha256,'deep','source',
                    bundle_digest,1,'old-vmm','COMPLETED','NONE',2 FROM runtime_bundles;
             INSERT INTO executions(incarnation_id,route_id,instance_id,execution_epoch,bundle_digest,
                    host_boot_id,pid,pid_start_time,uid,phase,last_operation_id)
             SELECT 'old-vmm','deep','source',1,bundle_digest,'boot',123,1,1001,
                    'exited','sleep' FROM runtime_bundles;
             INSERT INTO instance_bindings VALUES('deep','source',1,NULL,NULL);
             INSERT INTO resources VALUES('point-object','descriptor','available','durable',1,'{}','digest','sleep',1);
             INSERT INTO statepoints VALUES('point','point-object','point-object','sleep','old-vmm',
                    '{\"purpose\":\"hibernate\"}','{}','hibernated','digest',NULL,NULL,1);",
        ).unwrap();
        let sleep = catalog.operation("sleep").unwrap();
        let allowed = |capture, epoch, mode, predecessor| {
            retained_hibernation_branch(&catalog, &sleep, capture, epoch, mode, predecessor).unwrap()
        };
        let clone = RestoreMode::CloneConflicts;
        assert!(allowed("point", 0, clone, None));
        assert!(!allowed("old-point", 0, clone, None));
        assert!(!allowed("point", 1, clone, None));
        assert!(!allowed("point", 0, RestoreMode::Exact, None));
        assert!(!allowed("point", 0, clone, Some("rollback")));
        catalog.db.execute("UPDATE instance_bindings SET active_operation_id='sleep'", []).unwrap();
        assert!(!allowed("point", 0, clone, None));
        catalog.db.execute("UPDATE instance_bindings SET active_operation_id=NULL,incarnation_id='old-vmm'", []).unwrap();
        assert!(!allowed("point", 0, clone, None));
        catalog.db.execute_batch(
            "INSERT INTO operations SELECT 'woke','restore_target',executable_sha256,'deep','source',
                    bundle_digest,1,NULL,'COMPLETED','NONE',2 FROM runtime_bundles;
             INSERT INTO executions(incarnation_id,route_id,instance_id,execution_epoch,bundle_digest,
                    host_boot_id,pid,pid_start_time,uid,phase,last_operation_id)
             SELECT 'new-vmm','deep','source',2,bundle_digest,'boot',124,1,1001,
                    'exited','woke' FROM runtime_bundles;
             UPDATE instance_bindings SET execution_epoch=2,incarnation_id=NULL;",
        ).unwrap();
        assert!(!allowed("point", 0, clone, None));
    }
}
