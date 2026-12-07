//! Worker-owned product volumes and offline attachment declarations.

use crate::blocks::{self, BlockObject, BlockSpec};
use crate::catalog::{Catalog, Execution, Operation, VolumeHead};
use crate::ipc::{valid_id, wire_payload, Fault, FdEntry, Request, Result};
use crate::managed::{Device, Disk, Machine};
use crate::native_control::{Endpoint, Inventory};
use imago::{file::File as ImageFile, qcow2::Qcow2, raw::Raw, DynStorage, FormatAccess};
use rusqlite::{params, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::File;
use std::os::fd::OwnedFd;
use std::os::unix::fs::FileExt;
use std::sync::Arc;

pub(crate) struct HotplugRuntime<'a> {
    pub boot: &'a str,
    pub bucket: &'a mut crate::bucket_online::Actor,
    pub admin_uid: u32,
}

enum TargetExecution {
    Stopped,
    Running {
        execution: Execution,
        endpoint: Endpoint,
        inventory: Inventory,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct HotplugPlan {
    incarnation_id: String,
    execution_epoch: i64,
    device_key: String,
    mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    head_resource_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    backing_identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    grant_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    writer_op_id: Option<String>,
}

struct LiveHotplugCommit {
    execution: Execution,
    device_key: String,
    mode: String,
    /// Ordered list of all block device_ids from the live VMM inventory so
    /// `managed_launches` stays aligned with exact MMIO block enumeration order.
    mmio_order: Vec<String>,
    /// Populated on live attach only.
    attach: Option<LiveAttachState>,
}

struct LiveAttachState {
    disk: Disk,
    device: Device,
    writer: Option<(String, String, String)>, // (writer_op_id, head_resource_id, backing_identity)
}

wire_payload! {
    pub(crate) struct Lookup { volume_id: String, owner_id: String }
    struct Mutation { volume_id: String, owner_id: String, expected_revision: i64, command: Action }
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Create {
        capacity_bytes: u64,
        lifecycle: String,
        source_snapshot_id: Option<String>,
    },
    Snapshot {
        snapshot_id: String,
    },
    DropSnapshot {
        snapshot_id: String,
    },
    Grow {
        capacity_bytes: u64,
    },
    Delete,
    Attach {
        attachment_id: String,
        instance_id: String,
        execution_epoch: i64,
        device_key: String,
        mode: String,
        snapshot_id: Option<String>,
        fork_policy: String,
        #[serde(default = "include")]
        capture_policy: String,
    },
    Detach {
        attachment_id: String,
        instance_id: String,
        execution_epoch: i64,
    },
}

impl Action {
    fn reads_original(&self) -> bool {
        matches!(self, Self::Attach { mode, snapshot_id: None, .. } if mode == "ro")
    }
}

fn include() -> String { "include".into() }
fn missing() -> Fault { Fault::new("E_NOT_FOUND", "product volume does not exist in this scope") }
fn busy(message: &str) -> Fault { Fault::new("E_VOLUME_BUSY", message) }
fn mismatch(message: &str) -> Fault { Fault::new("E_STALE_REVISION", message) }

fn head(catalog: &Catalog, volume_id: &str) -> Result<Option<BlockObject>> {
    let id: Option<String> = catalog
        .db
        .query_row(
            "SELECT head_resource_id FROM volume_heads WHERE volume_id=?",
            [volume_id],
            |r| r.get(0),
        )
        .optional()?;
    id.map(|id| {
        catalog
            .block_closure(&id)
            .map(|layers| layers.into_iter().next().unwrap())
    })
    .transpose()
}

fn pending_change(catalog: &Catalog, volume: &str) -> Result<bool> {
    catalog.exists(
        "SELECT EXISTS(SELECT 1 FROM product_volume_operations
            WHERE volume_id=?1 AND result_json IS NULL)
         OR EXISTS(SELECT 1 FROM product_machine_volumes m JOIN product_volumes v USING(volume_id)
            JOIN operations o ON o.instance_id=m.instance_id AND o.route_id=v.route_id AND o.bundle_digest=v.bundle_digest
            WHERE m.volume_id=?1 AND o.kind='retire_instance' AND o.phase='NEW')",
        [volume],
    )
}

fn metadata(
    catalog: &Catalog,
    route: &str,
    bundle: &str,
    volume: &Lookup,
) -> Result<(String, i64, String, Option<String>)> {
    catalog
        .db
        .query_row(
            "SELECT CASE WHEN m.volume_id IS NULL THEN v.lifecycle ELSE 'machine' END,
                v.revision,v.state,m.instance_id
            FROM product_volumes v LEFT JOIN product_machine_volumes m USING(volume_id)
            WHERE v.volume_id=? AND v.route_id=? AND v.bundle_digest=? AND v.owner_id=?",
            params![volume.volume_id, route, bundle, volume.owner_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?
        .ok_or_else(missing)
}

pub(crate) fn query(catalog: &Catalog, request: &Request) -> Result<Value> {
    let (route, bundle, _) = request.scope()?;
    let input: Lookup = request.payload()?;
    describe(catalog, route, bundle, &input)
}

fn describe(catalog: &Catalog, route: &str, bundle: &str, input: &Lookup) -> Result<Value> {
    let (lifecycle, revision, mut state, machine) = metadata(catalog, route, bundle, input)?;
    let object = if state == "deleted" {
        None
    } else {
        head(catalog, &input.volume_id)?
    };
    if pending_change(catalog, &input.volume_id)? && state != "deleted" {
        state = "changing".into();
    }
    let snapshots = catalog.query_vec(
        "SELECT snapshot_id,generation_id,source_revision,capacity_bytes
        FROM product_volume_snapshots WHERE volume_id=? AND state='available' ORDER BY snapshot_id",
        [&input.volume_id],
        |row| {
            Ok(json!({
                "snapshot_id":row.get::<_,String>(0)?,"generation_id":row.get::<_,String>(1)?,
                "source_revision":row.get::<_,i64>(2)?,"capacity_bytes":row.get::<_,i64>(3)?,
            }))
        },
    )?;
    let attachments = catalog.query_vec(
        "SELECT a.attachment_id,a.instance_id,a.device_key,a.mode,a.generation_id,
        a.fork_policy,a.capture_policy,a.revision,CASE WHEN g.state='attached' OR (a.mode='ro'
          AND e.phase='registered' AND m.disks_attached=1 AND EXISTS (
              SELECT 1 FROM json_each(m.devices_json) d
              WHERE json_extract(d.value,'$.device_id')=a.device_key
                AND json_extract(d.value,'$.volume_id')=a.volume_id
                AND json_extract(d.value,'$.generation_id')=a.generation_id
                AND json_extract(d.value,'$.read_only')=1
          )) THEN 'attached'
        WHEN g.state IS NOT NULL OR (b.incarnation_id IS NOT NULL AND e.phase='unknown') THEN 'unknown'
        ELSE 'reserved' END
        FROM product_volume_attachments a LEFT JOIN instance_bindings b
            ON b.route_id=? AND b.instance_id=a.instance_id
        LEFT JOIN executions e ON e.incarnation_id=b.incarnation_id
        LEFT JOIN managed_launches m ON m.incarnation_id=b.incarnation_id
        LEFT JOIN writer_reservations wr ON wr.volume_id=a.volume_id AND a.mode='rw' AND wr.incarnation_id=b.incarnation_id
        LEFT JOIN writer_grants g ON g.operation_id=wr.operation_id
        WHERE a.volume_id=? AND a.state='reserved' ORDER BY a.attachment_id",
        params![route, input.volume_id],
        |row| Ok(json!({
            "attachment_id":row.get::<_,String>(0)?,"instance_id":row.get::<_,String>(1)?,
            "device_key":row.get::<_,String>(2)?,"mode":row.get::<_,String>(3)?,
            "generation_id":row.get::<_,Option<String>>(4)?,"fork_policy":row.get::<_,String>(5)?,
            "capture_policy":row.get::<_,String>(6)?,"revision":row.get::<_,i64>(7)?,"state":row.get::<_,String>(8)?,
        })),
    )?;
    let mut observation =
        json!({"schema":"Volume/1","volume_id":input.volume_id,"owner_id":input.owner_id,
        "bundle_digest":bundle,"route_id":route,"lifecycle":lifecycle,"revision":revision,"state":state,
        "head_resource_id":object.as_ref().map(|object| &object.spec.resource_id),
        "generation_id":object.as_ref().and_then(|object| object.spec.backing_id.as_ref()),
        "capacity_bytes":object.as_ref().map(|object| object.spec.capacity_bytes),
        "snapshots":snapshots,"attachments":attachments});
    if let Some(machine) = machine {
        observation["machine_instance_id"] = json!(machine);
    }
    Ok(observation)
}

fn insert_volume(
    tx: &Transaction<'_>,
    volume: &str,
    route: &str,
    bundle: &str,
    owner: &str,
    lifecycle: &str,
    machine: Option<&str>,
) -> Result<()> {
    // An explicit machine lifetime has an ownership record. Historical ephemeral
    // volumes retain the lifetime established by their original catalog.
    let stored = if lifecycle == "machine" { "ephemeral" } else { lifecycle };
    tx.execute("INSERT INTO product_volumes VALUES(?,?,?,?,?,1,'available')",
               params![volume, route, bundle, owner, stored])?;
    if lifecycle == "machine" {
        tx.execute("INSERT INTO product_machine_volumes VALUES(?,?)", params![volume, machine])?;
    }
    Ok(())
}

pub(crate) struct RestoredProduct {
    volume: String,
    owner: String,
    lifecycle: String,
    attachment: String,
    device: String,
    generation: Option<String>,
    fork: String,
    capture: String,
}

struct CapturedProductDisk {
    attachment: String,
    device: String,
    volume: String,
    generation: Option<String>,
}

struct ForkBlockCut {
    incarnation: String,
    machine: crate::managed::Machine,
    disks: BTreeMap<String, (String, String)>,
}

fn fork_block_cut(catalog: &Catalog, target: &str) -> Result<Option<ForkBlockCut>> {
    let cut: Option<(String, String, String)> = catalog.db.query_row(
        "SELECT b.source_incarnation,b.template,b.disk_json FROM managed_fork_children ch
         JOIN managed_fork_batches b ON b.operation_id=ch.batch_id
         WHERE ch.operation_id=? AND b.source_released=1",
        [target], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    ).optional()?;
    cut.map(|(incarnation, machine, disks)| {
        let decode = |error: serde_json::Error| Fault::new("E_CATALOG", error.to_string());
        Ok(ForkBlockCut {
            incarnation,
            machine: serde_json::from_str(&machine).map_err(decode)?,
            disks: serde_json::from_str(&disks).map_err(decode)?,
        })
    }).transpose()
}

/// Preserve the captured disk's wire attachment ID for the parked reader. The
/// independent machine gets a distinct, durable product attachment ID.
pub(crate) fn independent_restore_products(
    catalog: &Catalog,
    op: &Operation,
) -> Result<Vec<RestoredProduct>> {
    let restore: Option<String> = catalog.db.query_row(
        "SELECT capture_id FROM managed_state_restores WHERE operation_id=?",
        [&op.operation_id], |row| row.get(0),
    ).optional()?;
    let (source, captured): (_, Vec<CapturedProductDisk>) = if let Some(capture) = restore {
        let point = catalog.require_statepoint(&capture)?.point;
        let disks = point.devices.iter().filter_map(|d| d.block()).map(|disk| CapturedProductDisk {
            attachment: disk.attachment_id.clone(),
            device: disk.device_id.clone(),
            volume: disk.volume_id.clone(),
            generation: disk.writable_head_id.is_none().then(|| disk.generation_id.clone()),
        }).collect();
        (catalog.execution(&point.incarnation_id)?, disks)
    } else if let Some(cut) = fork_block_cut(catalog, &op.operation_id)? {
        let disks = cut.machine.disks.into_iter().map(|disk| {
            let (generation, volume) = cut.disks.get(&disk.device_id)
                .ok_or_else(|| Fault::new("E_CATALOG", "fork capture omits a declared block device"))?;
            Ok(CapturedProductDisk {
                attachment: disk.attachment_id,
                device: disk.device_id,
                volume: volume.clone(),
                generation: disk.read_only.then(|| generation.clone()),
            })
        }).collect::<Result<Vec<_>>>()?;
        (catalog.execution(&cut.incarnation)?, disks)
    } else {
        return Ok(Vec::new());
    };
    if source.instance_id == op.instance_id {
        return Ok(Vec::new());
    }
    let restored = target_devices(catalog, &op.operation_id)?;
    if captured.len() != restored.len() {
        return Err(Fault::new("E_CATALOG", "restore volume plan differs from its captured disk set"));
    }
    let mut products = Vec::new();
    for (index, (old, new)) in captured.into_iter().zip(restored).enumerate() {
        let row: Option<(String, String, String, String)> = catalog.db.query_row(
            "SELECT v.owner_id,CASE WHEN m.volume_id IS NULL THEN v.lifecycle ELSE 'machine' END,
                a.fork_policy,a.capture_policy FROM product_volumes v
             JOIN product_volume_attachments a USING(volume_id)
             LEFT JOIN product_machine_volumes m USING(volume_id)
             WHERE v.volume_id=?1 AND v.route_id=?2 AND v.bundle_digest=?3
               AND a.instance_id=?4 AND a.device_key=?5
               AND ( (?6 IS NULL AND a.mode='rw')
                 OR (?6 IS NOT NULL AND a.mode='ro' AND a.generation_id=?6
                     AND (v.state='available' OR m.volume_id IS NOT NULL)) )
             ORDER BY a.attachment_id=?7 DESC, a.state='reserved' DESC, a.attachment_id LIMIT 1",
            params![old.volume, op.route_id, op.bundle_digest, source.instance_id, old.device, old.generation, old.attachment],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        ).optional()?;
        if let Some((owner, lifecycle, fork, capture)) = row {
            if old.device != new.disk.device_id
                || old.attachment != new.disk.attachment_id
                || new.disk.read_only != old.generation.is_some()
                || new.disk.read_only != (old.volume == new.volume_id)
            {
                return Err(Fault::new("E_CATALOG", "restore product volume has inconsistent disk provenance"));
            }
            products.push(RestoredProduct {
                volume: new.volume_id,
                owner,
                lifecycle,
                attachment: crate::managed::key(&op.operation_id, "product-attachment", index),
                device: new.disk.device_id,
                generation: old.generation,
                fork,
                capture,
            });
        }
    }
    Ok(products)
}

fn target_devices(catalog: &Catalog, operation: &str) -> Result<Vec<crate::managed::Device>> {
    let raw: String = catalog.db.query_row(
        "SELECT devices_json FROM managed_launches WHERE operation_id=?",
        [operation], |row| row.get(0),
    )?;
    serde_json::from_str(&raw).map_err(|error| Fault::new("E_CATALOG", error.to_string()))
}

pub(crate) fn fork_volume_receipt(catalog: &Catalog, op: &Operation) -> Result<Option<Value>> {
    let Some(cut) = fork_block_cut(catalog, &op.operation_id)? else { return Ok(None) };
    let attachments = restore_attachment_receipt(catalog, op)?;
    if attachments.is_empty() {
        return Ok(None);
    }
    let mut volumes = BTreeMap::new();
    for device in target_devices(catalog, &op.operation_id)? {
        if attachments.contains_key(&device.volume_id) {
            let (_, source) = cut.disks.get(&device.disk.device_id)
                .ok_or_else(|| Fault::new("E_CATALOG", "fork volume receipt lacks its source device"))?;
            volumes.insert(source.clone(), device.volume_id);
        }
    }
    Ok(Some(json!({"volume_map": volumes, "product_attachments": attachments})))
}

pub(crate) fn publish_restore_products(
    tx: &Transaction<'_>,
    op: &Operation,
    products: Vec<RestoredProduct>,
) -> Result<()> {
    for item in products {
        let mode = if item.generation.is_some() { "ro" } else { "rw" };
        if mode == "rw" {
            insert_volume(tx, &item.volume, &op.route_id, &op.bundle_digest, &item.owner, &item.lifecycle, Some(&op.instance_id))?;
        }
        tx.execute("INSERT INTO product_volume_attachments VALUES(?,?,?,?,?,?,?,?,?,'reserved',1)",
            params![item.attachment, item.volume, op.instance_id, item.device, mode,
                item.generation, item.fork, item.capture, op.expected_execution_epoch],
        )?;
        if let Some(generation) = item.generation {
            insert_pin(tx, "product_attachment", &item.attachment, &generation, &op.operation_id)?;
            tx.execute("UPDATE product_volumes SET revision=revision+1 WHERE volume_id=?", [&item.volume])?;
        }
    }
    Ok(())
}

pub(crate) fn restore_attachment_receipt(
    catalog: &Catalog,
    op: &Operation,
) -> Result<std::collections::BTreeMap<String, String>> {
    let devices: u32 = catalog.db.query_row(
        "SELECT json_array_length(devices_json) FROM managed_launches WHERE operation_id=?",
        [&op.operation_id], |row| row.get(0),
    )?;
    let mut attachments = std::collections::BTreeMap::new();
    let mut query = catalog.db.prepare(
        "SELECT volume_id FROM product_volume_attachments WHERE instance_id=? AND attachment_id=?",
    )?;
    for index in 0..devices {
        let id = crate::managed::key(&op.operation_id, "product-attachment", index as usize);
        if let Some(volume) = query.query_row(params![op.instance_id, id], |row| row.get(0)).optional()? {
            attachments.insert(volume, id);
        }
    }
    Ok(attachments)
}

fn snapshot(
    catalog: &Catalog,
    route: &str,
    bundle: &str,
    owner: &str,
    id: &str,
) -> Result<(String, String, u64)> {
    catalog
        .db
        .query_row(
            "SELECT s.volume_id,s.generation_id,s.capacity_bytes FROM product_volume_snapshots s
        JOIN product_volumes v USING(volume_id) WHERE s.snapshot_id=? AND s.state='available'
            AND v.route_id=? AND v.bundle_digest=? AND v.owner_id=?",
            params![id, route, bundle, owner],
            |row| Ok((row.get(0)?, row.get(1)?, row.get::<_, i64>(2)? as u64)),
        )
        .optional()?
        .ok_or_else(missing)
}

fn exclusive(catalog: &Catalog, id: &str, route: &str, deleting: bool) -> Result<()> {
    if catalog.exists(
        "SELECT EXISTS(SELECT 1 FROM writer_reservations WHERE volume_id=?1)
        OR EXISTS(SELECT 1 FROM product_volume_attachments a
        LEFT JOIN instance_bindings b ON b.instance_id=a.instance_id AND b.route_id=?2
        WHERE a.volume_id=?1 AND a.state='reserved'
          AND (?3 OR (a.mode='rw' AND (b.incarnation_id IS NOT NULL OR b.active_operation_id IS NOT NULL))))",
        params![id, route, deleting],
    )? {
        return Err(busy("volume has an attached, hibernated or unconfirmed writer"));
    }
    let writer: Option<(String, i64)> = catalog.db.query_row(
        "SELECT a.instance_id,b.execution_epoch FROM product_volume_attachments a
         JOIN instance_bindings b ON b.instance_id=a.instance_id AND b.route_id=?
         WHERE a.volume_id=? AND a.state='reserved' AND a.mode='rw'",
        params![route,id], |row| Ok((row.get(0)?,row.get(1)?)),
    ).optional()?;
    if let Some((instance, epoch)) = writer {
        if crate::statepoint_catalog::retained_statepoint(&catalog.db, route, &instance, epoch)?.is_some() {
            return Err(busy("volume has a hibernated writer"));
        }
    }
    Ok(())
}

fn resolve_target(
    catalog: &Catalog,
    route: &str,
    instance: &str,
    epoch: i64,
    boot: Option<&str>,
) -> Result<TargetExecution> {
    if !valid_id(instance) || epoch < 0 {
        return Err(Fault::invalid("invalid attachment execution scope"));
    }
    let (bound_epoch, incarnation, active_op) =
        crate::catalog::binding(&catalog.db, route, instance)?;
    if bound_epoch != epoch || active_op.is_some() {
        return Err(busy(
            "attachment changes require an idle execution at the exact epoch",
        ));
    }
    let Some(incarnation_id) = incarnation else {
        if crate::statepoint_catalog::retained_statepoint(&catalog.db, route, instance, epoch)?
            .is_some()
        {
            return Err(busy("hibernated volume topology is immutable"));
        }
        return Ok(TargetExecution::Stopped);
    };
    let Some(boot) = boot else {
        return Err(busy("attachment changes require the exact stopped execution"));
    };
    let execution = catalog.execution(&incarnation_id)?;
    if execution.phase != "registered"
        || execution.host_boot_id != boot
        || execution.route_id != route
        || execution.execution_epoch != epoch
    {
        return Err(busy(
            "live volume hotplug requires a registered running execution",
        ));
    }
    let endpoint = Endpoint::load(&catalog.db, &incarnation_id, boot)?;
    let inventory = endpoint.inventory()?;
    if inventory.source_disposition != "RUNNING" {
        return Err(busy(
            "live volume hotplug requires a running unheld execution",
        ));
    }
    Ok(TargetExecution::Running {
        execution,
        endpoint,
        inventory,
    })
}

fn resolve_target_for_plan(
    catalog: &Catalog,
    route: &str,
    instance: &str,
    plan: &HotplugPlan,
    boot: Option<&str>,
) -> Result<TargetExecution> {
    if !valid_id(instance) || plan.execution_epoch < 0 {
        return Err(Fault::invalid("invalid hotplug target plan"));
    }
    let (bound_epoch, incarnation, active_op) =
        crate::catalog::binding(&catalog.db, route, instance)?;
    if bound_epoch != plan.execution_epoch
        || incarnation.as_deref() != Some(plan.incarnation_id.as_str())
        || active_op.is_some()
    {
        return Err(busy(
            "live volume hotplug reconciliation requires the original running execution",
        ));
    }
    let Some(boot) = boot else {
        return Err(busy(
            "live volume hotplug reconciliation requires runtime host context",
        ));
    };
    let execution = catalog.execution(&plan.incarnation_id)?;
    if execution.phase != "registered"
        || execution.host_boot_id != boot
        || execution.route_id != route
        || execution.execution_epoch != plan.execution_epoch
    {
        return Err(busy(
            "live volume hotplug requires a registered running execution",
        ));
    }
    let endpoint = Endpoint::load(&catalog.db, &plan.incarnation_id, boot)?;
    let inventory = endpoint.inventory()?;
    if inventory.source_disposition != "RUNNING" {
        return Err(busy(
            "live volume hotplug requires a running unheld execution",
        ));
    }
    Ok(TargetExecution::Running {
        execution,
        endpoint,
        inventory,
    })
}

fn slot_device<'a>(inventory: &'a Inventory, device_key: &str) -> Option<&'a Value> {
    inventory.devices.iter().find(|dev| {
        dev["virtio_type"].as_u64() == Some(2) && dev["device_id"].as_str() == Some(device_key)
    })
}

fn slot_is_empty(inventory: &Inventory, device_key: &str) -> bool {
    slot_device(inventory, device_key)
        .is_some_and(|dev| dev["block"]["managed_attachment"].is_null())
}

fn slot_holds_attachment(inventory: &Inventory, device_key: &str, attachment_id: &str) -> bool {
    slot_device(inventory, device_key).is_some_and(|dev| {
        dev["block"]["managed_attachment"]["attachment_id"].as_str() == Some(attachment_id)
    })
}

fn slot_matches_attach(
    inventory: &Inventory,
    device_key: &str,
    attachment_id: &str,
    volume_id: &str,
    execution_epoch: i64,
) -> bool {
    slot_device(inventory, device_key).is_some_and(|dev| {
        let att = &dev["block"]["managed_attachment"];
        att["attachment_id"].as_str() == Some(attachment_id)
            && att["volume_id"].as_str() == Some(volume_id)
            && att["execution_epoch"].as_i64() == Some(execution_epoch)
    })
}

fn mmio_block_order(inventory: &Inventory) -> Vec<String> {
    inventory
        .devices
        .iter()
        .filter(|dev| dev["virtio_type"].as_u64() == Some(2))
        .filter_map(|dev| dev["device_id"].as_str().map(str::to_owned))
        .collect()
}

fn select_running_hotplug_slot(
    inventory: &Inventory,
    requested: &str,
    read_only: bool,
) -> Result<String> {
    for dev in &inventory.devices {
        if dev["virtio_type"].as_u64() != Some(2) {
            continue;
        }
        let Some(dev_id) = dev["device_id"].as_str() else {
            continue;
        };
        let block = &dev["block"];
        let is_hotplug = block["hotplug_slot"].as_bool().unwrap_or(false);
        let is_empty = block["managed_attachment"].is_null();
        let slot_ro = block["read_only"].as_bool().unwrap_or(false);
        if requested == "auto" {
            if is_hotplug && is_empty && slot_ro == read_only {
                return Ok(dev_id.to_owned());
            }
        } else if dev_id == requested {
            if !is_hotplug {
                return Err(Fault::new(
                    "E_VOLUME_REQUIRES_STOPPED",
                    "requested device slot does not support live hotplug",
                ));
            }
            if !is_empty {
                return Err(busy("requested hotplug slot is already occupied"));
            }
            if slot_ro != read_only {
                return Err(Fault::invalid(
                    "requested hotplug slot access mode does not match volume mode",
                ));
            }
            return Ok(dev_id.to_owned());
        }
    }
    if requested == "auto" {
        Err(Fault::new(
            "E_RESOURCE_LIMIT",
            "no free hotplug block slot available on the running machine",
        ))
    } else {
        Err(Fault::new(
            "E_VOLUME_REQUIRES_STOPPED",
            "requested hotplug block slot is not present on the running machine",
        ))
    }
}

fn select_stopped_device_key(
    catalog: &Catalog,
    instance_id: &str,
    requested: &str,
    read_only: bool,
) -> Result<String> {
    if requested != "auto" {
        return Ok(requested.to_owned());
    }
    let prefix = if read_only { "hotplug-ro-" } else { "hotplug-rw-" };
    let limit = if read_only { 2 } else { 4 };
    for idx in 0..limit {
        let candidate = format!("{prefix}{idx}");
        if !catalog.exists(
            "SELECT EXISTS(SELECT 1 FROM product_volume_attachments WHERE instance_id=? AND device_key=? AND state='reserved')",
            params![instance_id, candidate],
        )? {
            return Ok(candidate);
        }
    }
    for idx in 0..16 {
        let candidate = format!("data-{idx:02}");
        if !catalog.exists(
            "SELECT EXISTS(SELECT 1 FROM product_volume_attachments WHERE instance_id=? AND device_key=? AND state='reserved')",
            params![instance_id, candidate],
        )? {
            return Ok(candidate);
        }
    }
    Err(Fault::new(
        "E_RESOURCE_LIMIT",
        "no free data device slot available on this machine",
    ))
}

fn check_capacity(capacity: u64) -> Result<()> {
    if capacity == 0 || capacity > i64::MAX as u64 || capacity % 512 != 0 {
        return Err(Fault::invalid("volume capacity must be a positive whole number of sectors"));
    }
    Ok(())
}

fn replacement(volume: &str, op: &str, capacity: u64, backing: Option<String>) -> BlockSpec {
    BlockSpec {
        resource_id: format!("{op}-head"),
        capacity_bytes: capacity,
        volume_id: Some(volume.into()),
        backing_id: backing,
        content_sha256: None,
        sealed: false,
    }
}

fn insert_pin(
    tx: &Transaction<'_>,
    kind: &str,
    owner: &str,
    resource: &str,
    operation: &str,
) -> Result<()> {
    tx.execute(
        "INSERT INTO root_refs VALUES(?,?,?,'active',1,?)",
        params![kind, owner, resource, operation],
    )?;
    Ok(())
}

fn drop_pin(tx: &Transaction<'_>, kind: &str, owner: &str, resource: &str) -> Result<()> {
    if tx.execute(
        "UPDATE root_refs SET state='dropped',revision=revision+1
        WHERE owner_kind=? AND owner_id=? AND resource_id=? AND state='active'",
        params![kind, owner, resource],
    )? != 1
    {
        return Err(Fault::new(
            "E_FENCE_UNPROVEN",
            "volume generation has no matching root to release",
        ));
    }
    Ok(())
}

fn grow_image(
    catalog: &Catalog,
    objects: &File,
    generation: &str,
    fenced_writer: Option<&File>,
    target: &File,
    capacity: u64,
) -> Result<()> {
    type Storage = Box<dyn DynStorage>;
    let closure = catalog.block_closure(generation)?;
    let old = closure[0].spec.capacity_bytes;
    let mut prior: Option<(String, String, Arc<FormatAccess<Storage>>)> = None;
    for object in closure.iter().rev() {
        let file = match fenced_writer {
            Some(writer) if object.spec.resource_id == generation => writer.try_clone().map_err(Fault::host_io)?,
            _ => blocks::open_object(objects, object, false)?,
        };
        let storage: Storage = Box::new(ImageFile::try_from(file).map_err(Fault::host_io)?);
        let access = if object.format == "raw" && prior.is_none() {
            FormatAccess::new(Raw::open_image_sync(storage, false).map_err(Fault::host_io)?)
        } else if object.format == "qcow2" {
            let mut image = Qcow2::open_image_sync(storage, false).map_err(Fault::host_io)?;
            let (id, format, backing) = prior
                .take()
                .ok_or_else(|| Fault::invalid("missing volume backing"))?;
            if image.requires_external_data_file()
                || image.implicit_external_data_file().is_some()
                || image.implicit_backing_file().map(String::as_str) != Some(id.as_str())
                || image.implicit_backing_format().map(String::as_str) != Some(format.as_str())
            {
                return Err(Fault::invalid(
                    "volume image header differs from its Worker backing closure",
                ));
            }
            image.set_backing(Some(backing));
            FormatAccess::new(image)
        } else {
            return Err(Fault::invalid("unrecognized managed volume image format"));
        };
        prior = Some((
            object.spec.resource_id.clone(),
            object.format.clone(),
            Arc::new(access),
        ));
    }
    let (_, _, read) = prior.unwrap();
    target.set_len(capacity).map_err(Fault::host_io)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .map_err(Fault::host_io)?;
    let mut buffer = vec![0; 1024 * 1024];
    let mut offset = 0;
    while offset < old {
        let count = (old - offset).min(buffer.len() as u64) as usize;
        let bytes = &mut buffer[..count];
        runtime
            .block_on(read.read(&mut *bytes, offset))
            .map_err(Fault::host_io)?;
        if bytes.iter().any(|&byte| byte != 0) {
            crate::admission::require_storage_write(target, count as u64)?;
            target.write_all_at(bytes, offset).map_err(Fault::host_io)?;
        }
        offset += count as u64;
    }
    target.sync_all().map_err(Fault::host_io)
}

fn grow(
    catalog: &mut Catalog,
    objects: &File,
    request: &Request,
    volume: &str,
    old: &str,
    capacity: u64,
) -> Result<()> {
    let (op, _) = request.operation()?;
    let spec = replacement(volume, op, capacity, None);
    let intent = catalog.block_intent(&spec.resource_id)?;
    if let Some((owner, previous, committed)) = &intent {
        if owner != op || previous != &spec {
            return Err(Fault::conflict("volume growth intent changed"));
        }
        if committed.is_some() {
            return Ok(());
        }
    }
    let original = catalog.block_closure(old)?.into_iter().next()
        .ok_or_else(|| Fault::new("E_CATALOG", "missing original volume head"))?;
    let recovering = catalog.exists(
        "SELECT EXISTS(SELECT 1 FROM root_refs WHERE owner_kind='block_seal'
          AND owner_id=? AND resource_id=? AND state='active')",
        params![op, old],
    )?;
    let fence = if original.spec.mutable() {
        Some(blocks::fence_head_for_seal(objects, &original, recovering)?)
    } else {
        None
    };
    let object = blocks::materialize_with(objects, op, spec.clone(), |_, file| {
        grow_image(catalog, objects, old, fence.as_ref().map(|(_, writer)| writer), file, capacity)
    });
    let object = match object {
        Ok(object) => object,
        Err(error) if matches!(error.code, "E_HOST_IO" | "E_RESOURCE_LIMIT") && fence.is_some() && !recovering && intent.is_none() => {
            return reject_storage(catalog, objects, request, &spec, error);
        }
        Err(error) => return Err(error),
    };
    drop(fence);

    // Until the replacement bytes are durable, the old head remains writable
    // and has an unchanged catalog identity. The seal journal owns recovery
    // from here, including when the old descriptor was only partly sealed.
    blocks::seal_heads(catalog, objects, request, vec![VolumeHead {
        volume_id: volume.to_owned(),
        head_resource_id: old.to_owned(),
    }])?;
    if intent.is_none() {
        catalog.begin_block(op, &spec)?;
    }
    catalog.commit_block(op, &object)?;
    Ok(())
}

const STORAGE_NOT_APPLIED: &str = "E_VOLUME_STORAGE_NOT_APPLIED";

fn reject_storage<T>(
    catalog: &mut Catalog,
    objects: &File,
    request: &Request,
    spec: &BlockSpec,
    error: Fault,
) -> Result<T> {
    let (op, _) = request.operation()?;
    blocks::abort(catalog, objects, &request.derived(&request.method, json!({"resource_id":spec.resource_id})))?;
    blocks::discard_staged(objects, op, spec)?;
    let message = format!("volume backing could not be staged: {}", error.message);
    catalog.db.execute(
        "UPDATE product_volume_operations SET result_json=? WHERE operation_id=? AND result_json IS NULL",
        params![json!({"storage_not_applied":message}).to_string(), op],
    )?;
    let operation = catalog.active_operation(request)?;
    catalog.finish(request, true, operation.revision)?;
    Err(Fault::new(STORAGE_NOT_APPLIED, message))
}

#[cfg(test)]
pub(crate) fn mutate(catalog: &mut Catalog, objects: &File, request: &Request) -> Result<Value> {
    mutate_with_runtime(catalog, objects, None, request)
}

pub(crate) fn mutate_with_runtime(
    catalog: &mut Catalog,
    objects: &File,
    mut runtime: Option<HotplugRuntime<'_>>,
    request: &Request,
) -> Result<Value> {
    let input: Mutation = request.payload()?;
    let (route, bundle, expected) = request.scope()?;
    let (op, _) = request.operation()?;
    if !valid_id(&input.volume_id)
        || !valid_id(&input.owner_id)
        || input.volume_id != expected.instance_id
        || expected.execution_epoch != 0
        || expected.incarnation_id.is_some()
        || op.len() > 120
    {
        return Err(Fault::invalid("invalid product volume operation scope"));
    }
    let wanted = request.payload.to_string();
    let prior: Option<(String, Option<String>, Option<u64>, Option<String>, Option<String>)> =
        catalog
            .db
            .query_row(
                "SELECT command_json,prior_head,prior_capacity,result_json,hotplug_plan_json FROM product_volume_operations WHERE operation_id=?",
                [op],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get::<_, Option<i64>>(2)?.map(|size| size as u64),
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()?;
    let lookup = Lookup {
        volume_id: input.volume_id.clone(),
        owner_id: input.owner_id.clone(),
    };
    let boot = runtime.as_ref().map(|rt| rt.boot);
    let mut target = TargetExecution::Stopped;
    let mut resolved_device_key: Option<String> = None;
    let mut detach_info: Option<(String, String)> = None;
    let mut hotplug_plan: Option<HotplugPlan> = None;
    let (old, prior_capacity) = if let Some((command, old, capacity, result, plan_raw)) = prior {
        let operation = catalog.matching_operation(request)?;
        if command != wanted {
            return Err(Fault::new(
                "E_IDEMPOTENCY_CONFLICT",
                "volume operation parameters changed",
            ));
        }
        if let Some(result) = result {
            let reply: Value = serde_json::from_str(&result)
                .map_err(|_| Fault::new("E_CATALOG", "invalid stored volume receipt"))?;
            let rejected = reply["storage_not_applied"].as_str();
            if operation.phase == "NEW" {
                catalog.finish(request, rejected.is_some(), operation.revision)?;
            }
            return match rejected {
                Some(message) => Err(Fault::new(STORAGE_NOT_APPLIED, message)),
                None => Ok(reply),
            };
        }
        crate::migration_product_volumes::guard_mutation(catalog, &input.volume_id)?;
        catalog.active_operation(request)?;
        let saved_plan: Option<HotplugPlan> = plan_raw
            .as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(|_| Fault::new("E_CATALOG", "invalid stored hotplug plan"))?;
        match &input.command {
            Action::Attach { instance_id, execution_epoch, device_key, mode, .. } => {
                if let Some(plan) = saved_plan {
                    target = resolve_target_for_plan(catalog, route, instance_id, &plan, boot)?;
                    resolved_device_key = Some(plan.device_key.clone());
                    hotplug_plan = Some(plan);
                } else {
                    target = resolve_target(catalog, route, instance_id, *execution_epoch, boot)?;
                    if !matches!(target, TargetExecution::Stopped) {
                        return Err(busy(
                            "stopped volume attach cannot replay against a running execution",
                        ));
                    }
                    resolved_device_key = Some(select_stopped_device_key(
                        catalog,
                        instance_id,
                        device_key,
                        mode == "ro",
                    )?);
                }
            }
            Action::Detach { attachment_id, instance_id, execution_epoch } => {
                if let Some(plan) = saved_plan {
                    target = resolve_target_for_plan(catalog, route, instance_id, &plan, boot)?;
                    detach_info = Some((plan.device_key.clone(), plan.mode.clone()));
                    hotplug_plan = Some(plan);
                } else {
                    target = resolve_target(catalog, route, instance_id, *execution_epoch, boot)?;
                    if !matches!(target, TargetExecution::Stopped) {
                        return Err(busy(
                            "stopped volume detach cannot replay against a running execution",
                        ));
                    }
                    let row: (String, String) = catalog.db.query_row(
                        "SELECT device_key, mode FROM product_volume_attachments WHERE attachment_id=? AND instance_id=? AND volume_id=? AND state='reserved'",
                        params![attachment_id, instance_id, input.volume_id],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )?;
                    detach_info = Some(row);
                }
            }
            _ => (),
        }
        (old, capacity)
    } else {
        crate::migration_product_volumes::guard_mutation(catalog, &input.volume_id)?;
        let current = if matches!(input.command, Action::Create { .. }) {
            if input.expected_revision != 0
                || catalog.exists("SELECT EXISTS(SELECT 1 FROM product_volumes WHERE volume_id=?)", [&input.volume_id])?
            {
                return Err(mismatch("duplicate volume or nonzero initial revision"));
            }
            None
        } else {
            let (lifecycle, revision, state, _) = metadata(catalog, route, bundle, &lookup)?;
            let drop_snapshot = matches!(input.command, Action::DropSnapshot { .. });
            let detach = matches!(input.command, Action::Detach { .. });
            let attach_immutable = matches!(&input.command, Action::Attach { mode, snapshot_id: Some(_), .. } if mode == "ro");
            let preserves_snapshot = drop_snapshot || (lifecycle == "machine" && (detach || attach_immutable));
            if input.expected_revision != revision || (state != "available" && !preserves_snapshot) {
                return Err(mismatch("volume has a different current revision"));
            }
            if drop_snapshot || detach || attach_immutable {
                None
            } else {
                Some(head(catalog, &input.volume_id)?.ok_or_else(|| busy("volume head is changing"))?)
            }
        };
        if pending_change(catalog, &input.volume_id)? {
            return Err(Fault::new(
                "E_OPERATION_IN_PROGRESS",
                "the volume has a durable operation awaiting reconciliation",
            ));
        }
        let (resolved_target, chosen_key, chosen_detach, chosen_plan) =
            preflight(catalog, route, bundle, boot, &input, current.as_ref())?;
        target = resolved_target;
        resolved_device_key = chosen_key;
        detach_info = chosen_detach;
        hotplug_plan = chosen_plan;
        let old = current.as_ref().map(|object| object.spec.resource_id.clone());
        let capacity = current.as_ref().map(|object| object.spec.capacity_bytes);
        if catalog.operation(op).is_ok() {
            return Err(Fault::conflict("operation is owned by another handler"));
        }
        let plan_json = hotplug_plan
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| Fault::new("E_CATALOG", e.to_string()))?;
        catalog.begin_with(request, "catalog", |transaction| {
            transaction.execute(
                "INSERT INTO product_volume_operations(operation_id,volume_id,command_json,prior_head,prior_capacity,result_json,hotplug_plan_json) VALUES(?,?,?,?,?,NULL,?)",
                params![op, input.volume_id, wanted, old, capacity.map(|size| size as i64), plan_json],
            )?;
            Ok(())
        })?;
        (old, capacity)
    };

    let seal = |catalog: &mut Catalog, old: &str| -> Result<()> {
        blocks::seal_heads(
            catalog,
            objects,
            request,
            vec![VolumeHead { volume_id: input.volume_id.clone(), head_resource_id: old.to_owned() }],
        )?;
        Ok(())
    };
    match &input.command {
        Action::Create { capacity_bytes, source_snapshot_id, .. } => {
            let parent = source_snapshot_id
                .as_deref()
                .map(|id| snapshot(catalog, route, bundle, &input.owner_id, id))
                .transpose()?
                .map(|(_, generation, _)| generation);
            let spec = replacement(&input.volume_id, op, *capacity_bytes, parent);
            if let Err(error) = blocks::create(catalog, objects, &request.derived(&request.method, json!(spec)), None, false) {
                if error.code == "E_HOST_IO" && catalog.block_intent(&spec.resource_id)?
                    .is_none_or(|(_, _, identity)| identity.is_none())
                {
                    return reject_storage(catalog, objects, request, &spec, error);
                }
                return Err(error);
            }
        }
        action if matches!(action, Action::Snapshot { .. }) || action.reads_original() => {
            let old = old.as_deref().unwrap();
            seal(catalog, old)?;
            let spec = replacement(&input.volume_id, op, prior_capacity.unwrap(), Some(old.into()));
            blocks::create(catalog, objects, &request.derived(&request.method, json!(spec)), None, false)?;
        }
        Action::Grow { capacity_bytes } => grow(catalog, objects, request, &input.volume_id, old.as_deref().unwrap(), *capacity_bytes)?,
        Action::Delete => seal(catalog, old.as_deref().unwrap())?,
        _ => (),
    }

    let live_commit = match (&input.command, target) {
        (
            Action::Attach {
                attachment_id,
                mode,
                snapshot_id,
                ..
            },
            TargetExecution::Running {
                execution,
                endpoint,
                inventory,
            },
        ) => {
            let plan = hotplug_plan
                .as_ref()
                .ok_or_else(|| Fault::new("E_CATALOG", "running attach is missing durable hotplug plan"))?;
            match execute_live_hotplug_attach(
                catalog,
                objects,
                runtime.as_mut().expect("running target requires runtime"),
                op,
                route,
                bundle,
                &input.owner_id,
                &input.volume_id,
                attachment_id,
                plan,
                mode,
                snapshot_id.as_deref(),
                input.command.reads_original(),
                old.as_deref(),
                execution,
                &endpoint,
                &inventory,
            ) {
                Ok(commit) => Some(commit),
                Err((error, vmm_dispatched)) => {
                    let proven_unapplied = !vmm_dispatched
                        || (error.code == "E_NATIVE_REFUSED"
                            && endpoint
                                .inventory()
                                .is_ok_and(|inv| slot_is_empty(&inv, &plan.device_key)));
                    if !input.command.reads_original() && proven_unapplied {
                        abort_hotplug_operation(catalog, request, op, &error.message)?;
                    }
                    return Err(error);
                }
            }
        }
        (
            Action::Detach { attachment_id, .. },
            TargetExecution::Running {
                execution,
                endpoint,
                inventory,
            },
        ) => {
            let (device_key, mode) = detach_info.expect("validated detach attachment");
            if !slot_is_empty(&inventory, &device_key) {
                if !slot_holds_attachment(&inventory, &device_key, attachment_id) {
                    return Err(busy(
                        "running VMM slot attachment differs from the requested detach",
                    ));
                }
                let cmd = format!(
                    "BLOCK_HOTPLUG_DETACH {}",
                    json!({ "attachment_id": attachment_id, "device_id": device_key })
                );
                if let Err(error) =
                    endpoint.command_with_timeout(&cmd, std::time::Duration::from_secs(10))
                {
                    let proven_unapplied = error.code == "E_NATIVE_REFUSED"
                        && endpoint.inventory().is_ok_and(|inv| {
                            slot_holds_attachment(&inv, &device_key, attachment_id)
                        });
                    if proven_unapplied {
                        abort_hotplug_operation(catalog, request, op, &error.message)?;
                    }
                    return Err(error);
                }
            }
            Some(LiveHotplugCommit {
                execution,
                device_key,
                mode,
                mmio_order: mmio_block_order(&inventory),
                attach: None,
            })
        }
        _ => None,
    };

    let tx = catalog.db.unchecked_transaction()?;
    apply_metadata(
        &tx,
        &input,
        route,
        bundle,
        op,
        old.as_deref(),
        prior_capacity,
        resolved_device_key.as_deref(),
        live_commit.as_ref(),
    )?;
    if let Some(live) = &live_commit {
        apply_live_hotplug_catalog(&tx, &input.volume_id, live)?;
    }
    // The heads and lease changes are already durable. Store a stable receipt
    // with their metadata before releasing the serialized catalog operation.
    tx.execute(
        "UPDATE product_volume_operations SET result_json='null' WHERE operation_id=?",
        [op],
    )?;
    let receipt = json!({"schema":"VolumeOperation/1","operation_id":op,"volume":describe(catalog,route,bundle,&lookup)?,
        "block_capacity_applied":matches!(input.command,Action::Grow { .. }),
        "filesystem_resize_status":if matches!(input.command,Action::Grow { .. }) { "not_requested" } else { "not_applicable" }});
    tx.execute(
        "UPDATE product_volume_operations SET result_json=? WHERE operation_id=?",
        params![receipt.to_string(), op],
    )?;
    tx.commit()?;
    let operation = catalog.active_operation(request)?;
    catalog.finish(request, false, operation.revision)?;
    Ok(receipt)
}

fn abort_hotplug_operation(
    catalog: &mut Catalog,
    request: &Request,
    op: &str,
    message: &str,
) -> Result<()> {
    catalog.db.execute(
        "UPDATE product_volume_operations SET result_json=? WHERE operation_id=? AND result_json IS NULL",
        params![json!({"storage_not_applied": message}).to_string(), op],
    )?;
    let operation = catalog.active_operation(request)?;
    catalog.finish(request, true, operation.revision)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn execute_live_hotplug_attach(
    catalog: &Catalog,
    objects: &File,
    runtime: &mut HotplugRuntime<'_>,
    op: &str,
    route: &str,
    bundle: &str,
    owner_id: &str,
    volume_id: &str,
    attachment_id: &str,
    plan: &HotplugPlan,
    mode: &str,
    snapshot_id: Option<&str>,
    reads_original: bool,
    prior_head: Option<&str>,
    execution: Execution,
    endpoint: &Endpoint,
    inventory: &Inventory,
) -> std::result::Result<LiveHotplugCommit, (Fault, bool)> {
    let device_key = plan.device_key.as_str();
    let read_only = mode == "ro";
    let (top_id, head_id, grant_id, writer) = if read_only {
        let top = if reads_original {
            prior_head
                .ok_or_else(|| (Fault::new("E_CATALOG", "original read has no sealed generation"), false))?
                .to_owned()
        } else {
            let snap = snapshot_id
                .ok_or_else(|| (Fault::invalid("immutable attachment requires a snapshot"), false))?;
            snapshot(catalog, route, bundle, owner_id, snap)
                .map_err(|e| (e, false))?
                .1
        };
        (top, None, None, None)
    } else {
        let grant_id = plan
            .grant_id
            .clone()
            .ok_or_else(|| (Fault::new("E_CATALOG", "hotplug plan missing writer grant"), false))?;
        let writer_op_id = plan
            .writer_op_id
            .clone()
            .ok_or_else(|| (Fault::new("E_CATALOG", "hotplug plan missing writer operation"), false))?;
        let head_res = plan
            .head_resource_id
            .clone()
            .ok_or_else(|| (Fault::new("E_CATALOG", "hotplug plan missing writable head"), false))?;
        let backing_identity = plan
            .backing_identity
            .clone()
            .ok_or_else(|| (Fault::new("E_CATALOG", "hotplug plan missing backing identity"), false))?;
        catalog
            .require_unsealed_head(&head_res)
            .map_err(|e| (e, false))?;
        (
            head_res.clone(),
            Some(head_res.clone()),
            Some(grant_id),
            Some((writer_op_id, head_res, backing_identity)),
        )
    };
    let closure = catalog.block_closure(&top_id).map_err(|e| (e, false))?;
    let top_spec = &closure[0].spec;
    if top_spec.mutable() == read_only
        || (!read_only && top_spec.volume_id.as_deref() != Some(volume_id))
    {
        return Err((
            busy("allocated volume does not match requested hotplug access"),
            false,
        ));
    }
    let generation_id = if read_only {
        top_id.clone()
    } else {
        top_spec.backing_id.as_ref().unwrap_or(&top_id).clone()
    };
    if !slot_matches_attach(
        inventory,
        device_key,
        attachment_id,
        volume_id,
        execution.execution_epoch,
    ) {
        if !slot_is_empty(inventory, device_key) {
            return Err((busy("requested hotplug slot is already occupied"), false));
        }
        let mut fd_table = Vec::new();
        let mut descriptors = Vec::new();
        let mut layers = Vec::with_capacity(closure.len());
        for (index, object) in closure.iter().enumerate() {
            let writable = index == 0 && !read_only;
            let file = if writable {
                blocks::lock_writer(objects, object).map_err(|e| (e, false))?
            } else {
                blocks::open_object(objects, object, false).map_err(|e| (e, false))?
            };
            fd_table.push(FdEntry {
                index: descriptors.len(),
                resource_id: object.spec.resource_id.clone(),
                role: if writable {
                    "block_writer".into()
                } else {
                    "block_ancestor".into()
                },
            });
            descriptors.push(OwnedFd::from(file));
            layers.push(json!({
                "resource_id": object.spec.resource_id,
                "backing_id": object.spec.backing_id,
                "format": object.format,
                "capacity_bytes": object.spec.capacity_bytes,
            }));
        }
        let ranges = runtime
            .bucket
            .ranges(
                catalog,
                &execution.instance_id,
                &execution.bundle_digest,
                op,
                fd_table
                    .iter()
                    .filter(|e| e.role == "block_ancestor")
                    .map(|e| e.resource_id.as_str()),
                runtime.admin_uid,
            )
            .map_err(|e| (e, false))?;
        let mut bucket_ranges = BTreeMap::new();
        for (resource_id, (bytes, stream)) in ranges {
            if descriptors.len() >= crate::ipc::MAX_FDS {
                return Err((
                    Fault::new(
                        "E_RESOURCE_LIMIT",
                        "hotplug volume exceeds Worker descriptor limit",
                    ),
                    false,
                ));
            }
            fd_table.push(FdEntry {
                index: descriptors.len(),
                resource_id: resource_id.clone(),
                role: "bucket_range".into(),
            });
            descriptors.push(stream);
            bucket_ranges.insert(resource_id, bytes);
        }
        let offer = json!({
            "attachment_id": attachment_id,
            "device_id": device_key,
            "volume_id": volume_id,
            "generation_id": generation_id,
            "writable_head_id": head_id,
            "grant_id": grant_id,
            "execution_epoch": execution.execution_epoch,
            "capacity_bytes": top_spec.capacity_bytes,
            "layers": layers,
            "fd_table": fd_table,
            "bucket_ranges": bucket_ranges,
        });
        endpoint
            .hotplug_attach(&offer.to_string(), &descriptors)
            .map_err(|e| (e, true))?;
    }
    let disk = Disk {
        attachment_id: attachment_id.to_owned(),
        device_id: device_key.to_owned(),
        role: "data".into(),
        generation_id: generation_id.clone(),
        volume_id: Some(volume_id.to_owned()),
        read_only,
    };
    let mut resolved_disk = disk.clone();
    resolved_disk.volume_id = None;
    let device = Device {
        disk: resolved_disk,
        volume_id: volume_id.to_owned(),
        head_id,
        capacity_bytes: top_spec.capacity_bytes,
        reattach: !read_only,
    };
    Ok(LiveHotplugCommit {
        execution,
        device_key: device_key.to_owned(),
        mode: mode.to_owned(),
        mmio_order: mmio_block_order(inventory),
        attach: Some(LiveAttachState {
            disk,
            device,
            writer,
        }),
    })
}

fn apply_live_hotplug_catalog(
    tx: &Transaction<'_>,
    volume_id: &str,
    live: &LiveHotplugCommit,
) -> Result<()> {
    let (spec_json, devices_json): (String, String) = tx.query_row(
        "SELECT spec_json, devices_json FROM managed_launches WHERE operation_id=?",
        [&live.execution.last_operation_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let mut machine: Machine =
        serde_json::from_str(&spec_json).map_err(|e| Fault::new("E_CATALOG", e.to_string()))?;
    let mut devices: Vec<Device> =
        serde_json::from_str(&devices_json).map_err(|e| Fault::new("E_CATALOG", e.to_string()))?;
    let slot_rank = |dev_id: &str| -> usize {
        live.mmio_order
            .iter()
            .position(|id| id == dev_id)
            .unwrap_or(usize::MAX)
    };
    if let Some(attach) = &live.attach {
        if let Some((writer_op_id, head_res, backing_identity)) = &attach.writer {
            tx.execute(
                "INSERT OR IGNORE INTO writer_reservations VALUES(?,?,?,?,?,?)",
                params![
                    volume_id,
                    head_res,
                    backing_identity,
                    writer_op_id,
                    live.execution.incarnation_id,
                    live.execution.execution_epoch
                ],
            )?;
            let raw_heads: String = tx.query_row(
                "SELECT heads_json FROM writer_sets WHERE operation_id=?",
                [writer_op_id],
                |row| row.get(0),
            )?;
            let mut heads: Vec<VolumeHead> = serde_json::from_str(&raw_heads)
                .map_err(|e| Fault::new("E_CATALOG", e.to_string()))?;
            heads.push(VolumeHead {
                volume_id: volume_id.to_owned(),
                head_resource_id: head_res.clone(),
            });
            heads.sort_unstable();
            heads.dedup();
            let updated_heads =
                serde_json::to_string(&heads).map_err(|e| Fault::new("E_CATALOG", e.to_string()))?;
            tx.execute(
                "UPDATE writer_sets SET heads_json=?, revision=revision+1 WHERE operation_id=?",
                params![updated_heads, writer_op_id],
            )?;
        }
        machine.disks.retain(|d| d.device_id != live.device_key);
        devices.retain(|d| d.disk.device_id != live.device_key);
        machine.disks.push(attach.disk.clone());
        devices.push(attach.device.clone());
        machine.disks.sort_by_key(|d| slot_rank(&d.device_id));
        devices.sort_by_key(|d| slot_rank(&d.disk.device_id));
    } else {
        if live.mode == "rw" {
            let writer_op_id: Option<String> = tx
                .query_row(
                    "SELECT operation_id FROM writer_reservations WHERE volume_id=? AND incarnation_id=?",
                    params![volume_id, live.execution.incarnation_id],
                    |row| row.get(0),
                )
                .optional()?;
            tx.execute(
                "DELETE FROM writer_reservations WHERE volume_id=? AND incarnation_id=?",
                params![volume_id, live.execution.incarnation_id],
            )?;
            if let Some(writer_op_id) = writer_op_id {
                let raw_heads: String = tx.query_row(
                    "SELECT heads_json FROM writer_sets WHERE operation_id=?",
                    [&writer_op_id],
                    |row| row.get(0),
                )?;
                let mut heads: Vec<VolumeHead> = serde_json::from_str(&raw_heads)
                    .map_err(|e| Fault::new("E_CATALOG", e.to_string()))?;
                heads.retain(|head| head.volume_id != volume_id);
                let updated_heads = serde_json::to_string(&heads)
                    .map_err(|e| Fault::new("E_CATALOG", e.to_string()))?;
                tx.execute(
                    "UPDATE writer_sets SET heads_json=?, revision=revision+1 WHERE operation_id=?",
                    params![updated_heads, writer_op_id],
                )?;
            }
        }
        machine.disks.retain(|d| d.device_id != live.device_key);
        devices.retain(|d| d.disk.device_id != live.device_key);
    }
    let updated_spec =
        serde_json::to_string(&machine).map_err(|e| Fault::new("E_CATALOG", e.to_string()))?;
    let updated_devices =
        serde_json::to_string(&devices).map_err(|e| Fault::new("E_CATALOG", e.to_string()))?;
    tx.execute(
        "UPDATE managed_launches SET spec_json=?, devices_json=? WHERE operation_id=?",
        params![updated_spec, updated_devices, live.execution.last_operation_id],
    )?;
    Ok(())
}

fn preflight(
    catalog: &Catalog,
    route: &str,
    bundle: &str,
    boot: Option<&str>,
    input: &Mutation,
    current: Option<&BlockObject>,
) -> Result<(
    TargetExecution,
    Option<String>,
    Option<(String, String)>,
    Option<HotplugPlan>,
)> {
    let mut target = TargetExecution::Stopped;
    let mut resolved_key = None;
    let mut detach_info = None;
    let mut hotplug_plan = None;
    match &input.command {
        Action::Create {
            capacity_bytes,
            lifecycle,
            source_snapshot_id,
        } => {
            check_capacity(*capacity_bytes)?;
            if !matches!(lifecycle.as_str(), "persistent" | "ephemeral" | "machine") {
                return Err(Fault::invalid("invalid volume lifecycle"));
            }
            if let Some(id) = source_snapshot_id.as_deref() {
                let (_, _, bytes) = snapshot(catalog, route, bundle, &input.owner_id, id)?;
                if *capacity_bytes != bytes {
                    return Err(Fault::invalid(
                        "clone capacity differs from its immutable snapshot",
                    ));
                }
            }
        }
        Action::Snapshot { snapshot_id } => {
            if !valid_id(snapshot_id)
                || catalog.exists("SELECT EXISTS(SELECT 1 FROM product_volume_snapshots WHERE snapshot_id=?)", [snapshot_id])?
            {
                return Err(Fault::invalid("invalid or duplicate volume snapshot"));
            }
            exclusive(catalog, &input.volume_id, route, false)?;
        }
        Action::Grow { capacity_bytes } => {
            check_capacity(*capacity_bytes)?;
            if *capacity_bytes <= current.unwrap().spec.capacity_bytes {
                return Err(Fault::invalid("volume capacity can only increase"));
            }
            exclusive(catalog, &input.volume_id, route, false).map_err(|error| {
                if error.code == "E_VOLUME_BUSY" {
                    return Fault::new("E_VOLUME_REQUIRES_STOPPED",
                        "volume growth requires a fenced stopped writer. Wake any saved execution and stop it first");
                }
                error
            })?;
        }
        Action::Delete => exclusive(catalog, &input.volume_id, route, true)?,
        Action::Attach {
            attachment_id, instance_id, execution_epoch, device_key, mode, snapshot_id, fork_policy, capture_policy,
        } => {
            target = resolve_target(catalog, route, instance_id, *execution_epoch, boot)?;
            if !valid_id(attachment_id)
                || (device_key != "auto" && !valid_id(device_key))
                || !matches!(capture_policy.as_str(), "include" | "external")
                || !matches!(
                    (mode.as_str(), snapshot_id, fork_policy.as_str()),
                    ("rw", None, "clone" | "reject") | ("ro", None, "reject") |
                    ("ro", Some(_), "share_immutable" | "reject")
                )
            {
                return Err(Fault::invalid("unsupported volume attachment configuration"));
            }
            let chosen_key = match &target {
                TargetExecution::Running {
                    execution,
                    inventory,
                    ..
                } => {
                    let key = select_running_hotplug_slot(inventory, device_key, mode == "ro")?;
                    if !catalog.exists(
                        "SELECT EXISTS(SELECT 1 FROM managed_launches WHERE operation_id=? AND disks_attached=1)",
                        [&execution.last_operation_id],
                    )? {
                        return Err(busy("running machine launch has not finished attaching disks"));
                    }
                    let (head_resource_id, backing_identity, grant_id, writer_op_id) = if mode == "rw" {
                        let (grant_id, writer_op_id): (String, String) = catalog
                            .db
                            .query_row(
                                "SELECT grant_id, operation_id FROM writer_grants WHERE incarnation_id=? AND state='attached'",
                                [&execution.incarnation_id],
                                |row| Ok((row.get(0)?, row.get(1)?)),
                            )
                            .optional()?
                            .ok_or_else(|| busy("running machine has no active writer grant"))?;
                        let object = current
                            .ok_or_else(|| busy("volume has no allocated writable head"))?;
                        let head_res = object.spec.resource_id.clone();
                        let backing_id = catalog.volume_identity(&VolumeHead {
                            volume_id: input.volume_id.clone(),
                            head_resource_id: head_res.clone(),
                        })?;
                        catalog.require_unsealed_head(&head_res)?;
                        (
                            Some(head_res),
                            Some(backing_id),
                            Some(grant_id),
                            Some(writer_op_id),
                        )
                    } else {
                        (None, None, None, None)
                    };
                    hotplug_plan = Some(HotplugPlan {
                        incarnation_id: execution.incarnation_id.clone(),
                        execution_epoch: execution.execution_epoch,
                        device_key: key.clone(),
                        mode: mode.clone(),
                        head_resource_id,
                        backing_identity,
                        grant_id,
                        writer_op_id,
                    });
                    key
                }
                TargetExecution::Stopped => {
                    select_stopped_device_key(catalog, instance_id, device_key, mode == "ro")?
                }
            };
            if let Some(id) = snapshot_id {
                let (volume, _, _) = snapshot(catalog, route, bundle, &input.owner_id, id)?;
                if volume != input.volume_id {
                    return Err(missing());
                }
            }
            let reads_original = input.command.reads_original();
            if reads_original {
                let (lifecycle, _, _, _) = metadata(catalog, route, bundle, &Lookup {
                    volume_id: input.volume_id.clone(), owner_id: input.owner_id.clone(),
                })?;
                if lifecycle != "persistent" {
                    return Err(Fault::invalid("an original read-only attachment needs a persistent volume"));
                }
                exclusive(catalog, &input.volume_id, route, false)?;
            }
            if catalog.exists(
                "SELECT EXISTS(SELECT 1 FROM product_volume_attachments a
                 LEFT JOIN product_volume_original_reads r USING(attachment_id)
                 WHERE a.attachment_id=?1 OR (a.state='reserved' AND ((a.instance_id=?2 AND a.device_key=?3)
                 OR (a.volume_id=?4 AND (a.mode='rw' OR r.attachment_id IS NOT NULL) AND ?5))))",
                params![attachment_id, instance_id, chosen_key, input.volume_id, mode == "rw" || reads_original],
            )? {
                return Err(busy("device slot or original volume already reserved"));
            }
            if mode == "rw"
                && catalog.exists(
                    "SELECT EXISTS(SELECT 1 FROM product_machine_volumes WHERE volume_id=? AND instance_id<>?)",
                    params![input.volume_id, instance_id],
                )?
            {
                return Err(busy("machine volume belongs to a different instance"));
            }
            resolved_key = Some(chosen_key);
        }
        Action::Detach { attachment_id, instance_id, execution_epoch } => {
            target = resolve_target(catalog, route, instance_id, *execution_epoch, boot)?;
            let row: Option<(String, String)> = catalog.db.query_row(
                "SELECT a.device_key, a.mode FROM product_volume_attachments a JOIN product_volumes v USING(volume_id)
                WHERE a.attachment_id=? AND a.instance_id=? AND a.volume_id=? AND a.state='reserved'
                    AND (v.state='available' OR a.mode='ro')",
                params![attachment_id, instance_id, input.volume_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            ).optional()?;
            let Some((device_key, mode)) = row else {
                return Err(missing());
            };
            if let TargetExecution::Running {
                execution,
                inventory,
                ..
            } = &target
            {
                let Some(dev) = slot_device(inventory, &device_key) else {
                    return Err(Fault::new(
                        "E_VOLUME_REQUIRES_STOPPED",
                        "attached volume slot was not found in the running VMM inventory",
                    ));
                };
                if !dev["block"]["hotplug_slot"].as_bool().unwrap_or(false) {
                    return Err(Fault::new(
                        "E_VOLUME_REQUIRES_STOPPED",
                        "volume slot does not support live hot-detach; stop the machine first",
                    ));
                }
                if !slot_holds_attachment(inventory, &device_key, attachment_id) {
                    return Err(busy(
                        "running VMM slot attachment differs from the requested detach",
                    ));
                }
                hotplug_plan = Some(HotplugPlan {
                    incarnation_id: execution.incarnation_id.clone(),
                    execution_epoch: execution.execution_epoch,
                    device_key: device_key.clone(),
                    mode: mode.clone(),
                    head_resource_id: None,
                    backing_identity: None,
                    grant_id: None,
                    writer_op_id: None,
                });
            }
            detach_info = Some((device_key, mode));
        }
        Action::DropSnapshot { snapshot_id } => {
            let (volume, _, _) = snapshot(catalog, route, bundle, &input.owner_id, snapshot_id)?;
            if volume != input.volume_id {
                return Err(missing());
            }
        }
    }
    Ok((target, resolved_key, detach_info, hotplug_plan))
}

#[allow(clippy::too_many_arguments)]
fn apply_metadata(
    tx: &Transaction<'_>,
    input: &Mutation,
    route: &str,
    bundle: &str,
    op: &str,
    prior: Option<&str>,
    capacity: Option<u64>,
    resolved_device_key: Option<&str>,
    live_commit: Option<&LiveHotplugCommit>,
) -> Result<()> {
    let id = &input.volume_id;
    match &input.command {
        Action::Create { lifecycle, .. } => {
            insert_volume(tx, id, route, bundle, &input.owner_id, lifecycle, None)?;
            return Ok(());
        }
        Action::Snapshot { snapshot_id } => {
            let prior = prior.unwrap();
            tx.execute(
                "INSERT INTO product_volume_snapshots VALUES(?,?,?,?,?,'available')",
                params![
                    snapshot_id,
                    id,
                    prior,
                    input.expected_revision,
                    capacity.unwrap() as i64
                ],
            )?;
            insert_pin(tx, "product_snapshot", snapshot_id, prior, op)?;
            drop_pin(tx, "operation", op, prior)?;
        }
        Action::Grow { .. } | Action::Delete => {
            drop_pin(tx, "operation", op, prior.unwrap())?;
            if matches!(input.command, Action::Delete) {
                tx.execute(
                    "UPDATE product_volumes SET state='deleted' WHERE volume_id=?",
                    [id],
                )?;
            }
        }
        Action::DropSnapshot { snapshot_id } => {
            let generation: String = tx.query_row(
                "SELECT generation_id FROM product_volume_snapshots WHERE snapshot_id=?",
                [snapshot_id],
                |row| row.get(0),
            )?;
            drop_pin(tx, "product_snapshot", snapshot_id, &generation)?;
            tx.execute(
                "UPDATE product_volume_snapshots SET state='deleted' WHERE snapshot_id=?",
                [snapshot_id],
            )?;
        }
        Action::Attach {
            attachment_id,
            instance_id,
            device_key,
            mode,
            snapshot_id,
            fork_policy,
            capture_policy,
            execution_epoch,
            ..
        } => {
            let effective_device_key = resolved_device_key.unwrap_or(device_key);
            let declared_epoch = if let Some(live) = live_commit {
                live.execution.execution_epoch.saturating_sub(1)
            } else {
                *execution_epoch
            };
            let reads_original = input.command.reads_original();
            let generation: Option<String> = if reads_original {
                Some(prior.ok_or_else(|| Fault::new("E_CATALOG", "original read has no sealed generation"))?.into())
            } else {
                snapshot_id.as_ref().map(|snapshot| tx.query_row(
                    "SELECT generation_id FROM product_volume_snapshots WHERE snapshot_id=? AND state='available'", [snapshot], |row| row.get(0),
                )).transpose()?
            };
            tx.execute(
                "INSERT INTO product_volume_attachments VALUES(?,?,?,?,?,?,?,?,?,'reserved',1)",
                params![
                    attachment_id,
                    id,
                    instance_id,
                    effective_device_key,
                    mode,
                    generation,
                    fork_policy,
                    capture_policy,
                    declared_epoch
                ],
            )?;
            if mode == "rw" {
                tx.execute("UPDATE product_machine_volumes SET instance_id=? WHERE volume_id=? AND instance_id IS NULL",
                    params![instance_id, id])?;
            }
            if let Some(generation) = generation {
                insert_pin(tx, "product_attachment", attachment_id, &generation, op)?;
                if reads_original {
                    tx.execute("INSERT INTO product_volume_original_reads VALUES(?)", [attachment_id])?;
                    drop_pin(tx, "operation", op, &generation)?;
                }
            }
        }
        Action::Detach { attachment_id, .. } => {
            let generation: Option<String> = tx.query_row(
                "SELECT generation_id FROM product_volume_attachments WHERE attachment_id=?",
                [attachment_id],
                |row| row.get(0),
            )?;
            if let Some(generation) = generation {
                drop_pin(tx, "product_attachment", attachment_id, &generation)?;
            }
            tx.execute("UPDATE product_volume_attachments SET state='detached',revision=revision+1 WHERE attachment_id=?", [attachment_id])?;
        }
    }
    tx.execute(
        "UPDATE product_volumes SET revision=revision+1 WHERE volume_id=? AND revision=?",
        params![id, input.expected_revision],
    )?;
    Ok(())
}

pub(crate) fn require_writer(catalog: &Catalog, volume: &str, execution: &Execution) -> Result<()> {
    if !catalog.exists("SELECT EXISTS(SELECT 1 FROM product_volumes WHERE volume_id=?)", [volume])? {
        return Ok(());
    }
    if catalog.exists(
        "SELECT EXISTS(SELECT 1 FROM product_volume_attachments a
        JOIN product_volumes v USING(volume_id) WHERE a.volume_id=? AND a.instance_id=? AND a.mode='rw'
        AND a.state='reserved' AND v.state='available' AND a.declared_epoch<? AND v.route_id=? AND v.bundle_digest=?
        AND NOT EXISTS(SELECT 1 FROM product_volume_operations p WHERE p.volume_id=a.volume_id AND p.result_json IS NULL))",
        params![volume, execution.instance_id, execution.execution_epoch, execution.route_id, execution.bundle_digest],
    )? {
        Ok(())
    } else {
        Err(busy("execution has no authorized product volume attachment"))
    }
}

pub(crate) fn require_launch_set(
    catalog: &Catalog,
    route: &str,
    instance: &str,
    count: usize,
) -> Result<()> {
    let reserved: i64 = catalog.db.query_row(
        "SELECT count(*) FROM product_volume_attachments a JOIN product_volumes v USING(volume_id)
        WHERE a.instance_id=? AND v.route_id=? AND a.state='reserved'",
        params![instance, route],
        |row| row.get(0),
    )?;
    if usize::try_from(reserved).ok() != Some(count) {
        return Err(busy(
            "managed launch must include every reserved attachment",
        ));
    }
    Ok(())
}

pub(crate) fn launch_device(
    catalog: &Catalog,
    route: &str,
    bundle: &str,
    instance: &str,
    epoch: i64,
    disk: &Disk,
    volume: &str,
) -> Result<(Device, Vec<BlockObject>)> {
    let reservation: Option<Option<String>> = catalog.db.query_row(
        "SELECT a.generation_id FROM product_volume_attachments a JOIN product_volumes v USING(volume_id)
        LEFT JOIN product_machine_volumes m USING(volume_id)
        WHERE a.attachment_id=? AND a.volume_id=? AND a.instance_id=? AND a.device_key=? AND a.declared_epoch<?
        AND a.mode=? AND a.state='reserved' AND (v.state='available' OR (a.mode='ro' AND m.volume_id IS NOT NULL))
        AND v.route_id=? AND v.bundle_digest=?
        AND NOT EXISTS (SELECT 1 FROM product_volume_operations p WHERE p.volume_id=v.volume_id AND p.result_json IS NULL)",
        params![disk.attachment_id, volume, instance, disk.device_id, epoch,
            if disk.read_only { "ro" } else { "rw" }, route, bundle],
        |row| row.get(0),
    ).optional()?;
    let generation = reservation.ok_or_else(|| {
        busy("link does not match the reserved volume consumer, slot, mode or epoch")
    })?;
    let (top, head_id) = if disk.read_only {
        (
            generation.ok_or_else(|| Fault::invalid("immutable attachment has no generation"))?,
            None,
        )
    } else {
        let object = head(catalog, volume)?.ok_or_else(|| busy("volume has no allocated head"))?;
        let id = object.spec.resource_id;
        catalog.volume_identity(&VolumeHead {
            volume_id: volume.into(),
            head_resource_id: id.clone(),
        })?;
        catalog.require_unsealed_head(&id)?;
        (id.clone(), Some(id))
    };
    let closure = catalog.block_closure(&top)?;
    let object = &closure[0].spec;
    if object.mutable() == disk.read_only
        || (!disk.read_only && object.volume_id.as_deref() != Some(volume))
    {
        return Err(busy("allocated volume does not match the reserved access"));
    }
    let mut resolved = disk.clone();
    resolved.volume_id = None;
    resolved.generation_id = object.backing_id.as_ref().unwrap_or(&top).clone();
    if disk.read_only {
        resolved.generation_id = top;
    }
    let device = Device {
        disk: resolved,
        volume_id: volume.into(),
        head_id,
        capacity_bytes: object.capacity_bytes,
        reattach: !disk.read_only,
    };
    Ok((device, closure))
}

pub(crate) fn require_capture_policy(
    catalog: &Catalog,
    execution: &Execution,
    fork: bool,
) -> Result<()> {
    let blocked: bool = catalog.db.query_row(
        "SELECT EXISTS(SELECT 1 FROM product_volume_attachments a JOIN product_volumes v USING(volume_id)
        WHERE a.instance_id=? AND a.state='reserved' AND a.declared_epoch<? AND v.route_id=? AND v.bundle_digest=?
        AND (a.capture_policy='external' OR (? AND a.fork_policy='reject')))",
        params![execution.instance_id, execution.execution_epoch,
            execution.route_id, execution.bundle_digest, fork],
        |row| row.get(0),
    )?;
    if blocked {
        return Err(Fault::new(
            "E_CAPABILITY_UNSUPPORTED",
            "an attached volume policy excludes this capture",
        ));
    }
    Ok(())
}
