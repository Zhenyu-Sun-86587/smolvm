//! Prepare the immutable template base and budget of one held migration.

use super::{Input, conflict, fenced, import_spec, native_id, preflight, remember, reserve};
use crate::admission::{self, Capacity};
use crate::blocks::{self, BlockObject, BlockSpec};
use crate::catalog::Catalog;
use crate::disk_closure_import::Actor;
use crate::ipc::{Fault, Request, Result};
use crate::managed;
use crate::network_runtime::NetworkRuntime;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs::File;
use std::os::fd::OwnedFd;

const LEASE_SECONDS: i64 = 15 * 60;

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct Root {
    id: String,
    digest: String,
    bytes: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    sealed: bool,
}

impl Root {
    fn matches(&self, spec: &BlockSpec) -> bool {
        spec.resource_id == self.id
            && !spec.mutable()
            && spec.backing_id.is_none()
            && spec.volume_id.is_none()
            && spec.capacity_bytes == self.bytes
            && spec.content_sha256.as_ref() == Some(&self.digest)
            && spec.sealed == self.sealed
    }
}

fn base(catalog: &Catalog, plan: &managed::Plan) -> Option<(Root, BlockObject)> {
    let disk = plan
        .devices
        .iter()
        .find(|device| device.disk.role == "root")?;
    let object = catalog
        .block_closure(&disk.disk.generation_id)
        .ok()?
        .pop()?;
    let root = Root {
        id: object.spec.resource_id.clone(),
        digest: object.spec.content_sha256.clone()?,
        bytes: object.spec.capacity_bytes,
        sealed: object.spec.sealed,
    };
    (object.format == "raw" && root.matches(&object.spec)).then_some((root, object))
}

pub(super) fn inspect(catalog: &Catalog, plan: &managed::Plan) -> Option<Root> {
    base(catalog, plan).map(|(root, _)| root)
}

fn inspection<'a>(input: &'a Input) -> Result<(&'a Value, Root)> {
    input.check(
        input.request.hold.as_ref(),
        "inspect_source",
        &input.ticket().source,
    )?;
    let source = input.request.hold.as_ref().unwrap();
    let root: Root = serde_json::from_value(source["details"]["prewarm_template_root"].clone())
        .map_err(|_| Fault::invalid("source inspection has no immutable template root"))?;
    if input.ticket().mode != "live"
        || !crate::ipc::valid_id(&root.id)
        || !crate::ipc::valid_digest(&root.digest)
        || root.bytes == 0
        || root.bytes > i64::MAX as u64
        || root.bytes % 512 != 0
    {
        return Err(Fault::invalid("invalid live migration template root"));
    }
    Ok((source, root))
}

impl crate::worker::Worker {
    pub(crate) fn open_migration_root(&self, request: &Request) -> Result<(String, u64, File)> {
        let input: Input = request.payload()?;
        input.validate(&self.catalog, request)?;
        if input.request.step != "inspect_source" || !request.fd_table.is_empty() {
            return Err(Fault::invalid(
                "template root export requires the source inspection",
            ));
        }
        let (_, selected) = inspection(&input)?;
        let (execution, plan) = super::source_plan(&self.catalog, &input)?;
        self.verify_live_execution(&execution)?;
        let (root, object) = base(&self.catalog, &plan)
            .filter(|(root, _)| *root == selected)
            .ok_or_else(|| fenced("template root changed after source inspection"))?;
        let file = blocks::open_object(&self.objects, &object, false)?;
        if file
            .metadata()
            .map_err(crate::statepoint_capture::host_io)?
            .len()
            != root.bytes
        {
            return Err(fenced("source template root length changed"));
        }
        Ok((root.id, root.bytes, file))
    }
}

pub(super) fn reserve_budget(catalog: &mut Catalog, input: &Input, source: &Value) -> Result<()> {
    let id = &input.ticket().id;
    let proof = source["proof"].as_str().unwrap();
    let needed: Capacity = serde_json::from_value(source["details"].clone())
        .map_err(|_| Fault::invalid("source inspection lacks managed capacity"))?;
    let (Ok(vcpus), Ok(memory_mib), Ok(storage_bytes)) = (
        i64::try_from(needed.vcpus),
        i64::try_from(needed.memory_mib),
        i64::try_from(needed.storage_bytes),
    ) else {
        return Err(Fault::invalid("invalid source managed capacity"));
    };
    if vcpus == 0 || memory_mib == 0 {
        return Err(Fault::invalid("invalid source compute capacity"));
    }
    let tx = catalog.db.transaction()?;
    let previous = tx.query_row(
        "SELECT source_proof,reserved_until>unixepoch() FROM machine_migration_prewarms WHERE migration_id=?",
        [id],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, bool>(1)?)),
    ).optional()?;
    if let Some((saved, active)) = previous {
        if saved != proof {
            return Err(fenced("prewarm source inspection changed"));
        }
        if active {
            return Ok(());
        }
    }
    admission::check_room(&tx, needed)?;
    tx.execute(
        "INSERT INTO machine_migration_prewarms(migration_id,source_proof,vcpus,memory_mib,storage_bytes,reserved_until)
         VALUES(?,?,?,?,?,unixepoch()+?) ON CONFLICT(migration_id) DO UPDATE SET reserved_until=excluded.reserved_until",
        params![id, proof, vcpus, memory_mib, storage_bytes, LEASE_SECONDS],
    )?;
    tx.commit()?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn target(
    catalog: &mut Catalog,
    objects: &File,
    boot: &str,
    network: &NetworkRuntime,
    imports: &mut Actor,
    input: &Input,
    wire: &Request,
    descriptors: Vec<OwnedFd>,
) -> Result<Value> {
    let (source, root) = inspection(input)?;
    let id = &input.ticket().id;
    let known: bool = catalog.db.query_row(
        "SELECT EXISTS(SELECT 1 FROM machine_migration_prewarms WHERE migration_id=?)",
        [id],
        |row| row.get(0),
    )?;
    if !known {
        preflight(catalog, input, boot, network)?;
        reserve(catalog, input)?;
    }
    reserve_budget(catalog, input, source)?;

    let sid = native_id(id, "warm");
    if descriptors.is_empty() {
        if imports.copying(&sid) {
            return Err(super::pending(
                "waiting for prewarmed template verification",
            ));
        }
        let local = catalog
            .block_closure(&root.id)
            .ok()
            .and_then(|mut chain| (chain.len() == 1).then(|| chain.pop().unwrap()));
        if let Some(object) = local {
            if object.format != "raw" || !root.matches(&object.spec) {
                return Err(conflict(
                    "local template root differs from the inspected source",
                ));
            }
            blocks::open_object(objects, &object, false)?;
        } else {
            return Err(Fault::new(
                "E_MIGRATION_TRANSFER_REQUIRED",
                "missing immutable template root",
            ));
        }
    } else {
        let spec = import_spec(input, &sid)?;
        if descriptors.len() != 1
            || spec["generation_ids"] != json!([&root.id])
            || wire.fd_table.len() != 1
            || wire.fd_table[0].resource_id != sid
            || wire.fd_table[0].role != "closure_directory"
        {
            return Err(Fault::invalid(
                "prewarm requires exactly the inspected template root",
            ));
        }
        // The Worker verifies the input manifest against the source receipt
        // before granting the generic immutable importer an exact digest.
        let archive = File::from(descriptors.into_iter().next().unwrap());
        let (manifest, _) = crate::backup_closure::load(
            &archive,
            spec["worker_manifest_digest"].as_str().unwrap(),
            &input.endpoint().bundle_digest,
            &input.endpoint().reader_id,
        )
        .map_err(|error| Fault::new("E_BACKUP_CLOSURE_INVALID", error.to_string()))?;
        if manifest.backup_id != sid
            || !manifest.captures.is_empty()
            || manifest.generations != [root.id.clone()]
            || manifest.blocks.len() != 1
            || manifest.block_digests.len() != 1
            || manifest.members.len() != 1
            || !manifest
                .blocks
                .get(&root.id)
                .is_some_and(|block| root.matches(block))
            || manifest.block_digests.get(&root.id) != Some(&root.digest)
            || manifest.members.get(&format!("blocks/{}/data", root.id)) != Some(&root.bytes)
        {
            return Err(Fault::new(
                "E_BACKUP_CLOSURE_INVALID",
                "prewarm closure differs from source inspection",
            ));
        }
        let stored: Option<String> = catalog.db.query_row(
            "SELECT import_json FROM machine_migration_prewarms WHERE migration_id=?",
            [id],
            |row| row.get(0),
        )?;
        let encoded = super::encode(&spec)?;
        if stored
            .as_deref()
            .is_some_and(|previous| previous != encoded)
        {
            return Err(fenced("prewarm retry changed the original import"));
        }
        catalog.db.execute(
            "UPDATE machine_migration_prewarms SET import_json=? WHERE migration_id=? AND import_json IS NULL",
            params![encoded, id],
        )?;
        let mut request = input.native(input.endpoint().execution.clone(), spec);
        request.fd_table = vec![crate::ipc::FdEntry {
            index: 0,
            resource_id: sid,
            role: "closure_directory".into(),
        }];
        imports.import(catalog, objects, &request, vec![archive.into()], None)?;
    }

    let transferred: bool = catalog.db.query_row(
        "SELECT import_json IS NOT NULL FROM machine_migration_prewarms WHERE migration_id=?",
        [id],
        |row| row.get(0),
    )?;
    remember(
        catalog,
        input,
        "reserved",
        json!({"details":{
            "source_proof":source["proof"],"root":root,"transferred":transferred
        }}),
    )
}

pub(super) fn replay(input: &Input, result: &Value) -> Result<()> {
    let (source, _) = inspection(input)?;
    if result["details"]["source_proof"] != source["proof"] {
        return Err(fenced(
            "prewarm replay changed the original source inspection",
        ));
    }
    Ok(())
}

pub(super) fn release(catalog: &mut Catalog, imports: &mut Actor, input: &Input) -> Result<()> {
    let id = &input.ticket().id;
    let prior: Option<Option<String>> = catalog
        .db
        .query_row(
            "SELECT import_json FROM machine_migration_prewarms WHERE migration_id=?",
            [id],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(raw) = prior.flatten() {
        let spec: Value = serde_json::from_str(&raw)
            .map_err(|error| Fault::new("E_CATALOG", error.to_string()))?;
        let request = input.native(
            input.endpoint().execution.clone(),
            json!({
                "import_id":spec["import_id"], "closure_digest":spec["closure_digest"],
                "worker_manifest_digest":spec["worker_manifest_digest"]
            }),
        );
        if let Err(error) = imports.release(catalog, &request, None) {
            if error.code != "E_NOT_FOUND" {
                return Err(error);
            }
        }
    }
    catalog.db.execute(
        "UPDATE machine_migration_prewarms SET reserved_until=0 WHERE migration_id=?",
        [id],
    )?;
    Ok(())
}

/// Consume the preliminary charge in the same transaction as the ordinary
/// managed admission, which measures capacity and pressure again.
pub(super) fn consume_budget(
    tx: &rusqlite::Transaction<'_>,
    operation: &str,
    needed: Capacity,
) -> Result<()> {
    let prepared = tx
        .query_row(
            "SELECT w.migration_id,w.vcpus,w.memory_mib,w.storage_bytes
         FROM machine_migration_prewarms w JOIN machine_migrations m USING(migration_id)
         WHERE m.native_operation_id=? AND m.side='target' AND w.reserved_until!=0",
            [operation],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    Capacity {
                        vcpus: row.get::<_, i64>(1)? as u64,
                        memory_mib: row.get::<_, i64>(2)? as u64,
                        storage_bytes: row.get::<_, i64>(3)? as u64,
                    },
                ))
            },
        )
        .optional()?;
    if let Some((id, reserved)) = prepared {
        if needed != reserved {
            return Err(fenced(
                "held source capacity differs from its target reservation",
            ));
        }
        tx.execute(
            "UPDATE machine_migration_prewarms SET reserved_until=0 WHERE migration_id=?",
            [id],
        )?;
    }
    Ok(())
}
