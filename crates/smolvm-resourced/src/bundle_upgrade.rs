//! Offline handoff of a fenced System disk to a new local Serve bundle.
//! Execution rows and receipts continue to identify the binary that produced them.
use crate::ipc::{Fault, Result};
use rusqlite::{params, Connection, OpenFlags, TransactionBehavior};
use serde_json::Value;
use std::path::Path;

pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS stopped_bundle_owners (
    incarnation_id TEXT PRIMARY KEY REFERENCES executions(incarnation_id),
    bundle_digest TEXT NOT NULL REFERENCES runtime_bundles(bundle_digest))";

pub(crate) fn stopped_owner(
    db: &Connection,
    route: &str,
    instance: &str,
    epoch: i64,
) -> Result<String> {
    Ok(db.query_row(
        "SELECT coalesce(u.bundle_digest,e.bundle_digest) FROM executions e
        LEFT JOIN stopped_bundle_owners u USING(incarnation_id)
        WHERE e.route_id=? AND e.instance_id=? AND e.execution_epoch=? AND e.phase='exited'",
        params![route, instance, epoch],
        |r| r.get(0),
    )?)
}

fn blocked(reason: &str) -> Fault {
    Fault::new("E_BUNDLE_UPGRADE_BLOCKED", reason)
}

pub(crate) fn run(
    state: &Path,
    serve: &str,
    old: &str,
    directory: &Path,
    check: bool,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    if serve.len() != 32
        || !serve.bytes().all(|c| c.is_ascii_hexdigit())
        || !crate::ipc::valid_digest(old)
    {
        return Err(Fault::invalid("expected Serve ID and installed bundle digest").into());
    }
    let executable = crate::ipc::sha256_digest(&std::fs::read(directory.join("smolvm-bin"))?);
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(directory.join("runtime-bundle.json"))?)?;
    let next = smolvm_runtime_protocol::handshake(manifest, &executable[7..])
        .map_err(Fault::invalid)?
        .bundle_digest;
    if old == next {
        return Err(Fault::invalid("expected a different target bundle").into());
    }
    let _lock = if check {
        None
    } else {
        Some(crate::worker::process_lock(&state.join("catalog.lock"))?)
    };
    let mut db = Connection::open_with_flags(
        state.join("catalog.sqlite"),
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(std::time::Duration::from_secs(5))?;
    db.pragma_update(None, "foreign_keys", true)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    handoff(&tx, serve, old, &next, &executable)?;
    if !check {
        tx.commit()?;
    }
    Ok(())
}

pub(crate) fn handoff(
    tx: &rusqlite::Transaction<'_>,
    serve: &str,
    old: &str,
    next: &str,
    executable: &str,
) -> Result<()> {
    crate::catalog::bundle_executable(tx, old)?;
    tx.execute_batch(SCHEMA)?;
    // Self-host owns a dedicated broker. Refuse ambiguous/shared volume ownership.
    let busy: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM executions WHERE phase!='exited')
        OR EXISTS(SELECT 1 FROM operations WHERE phase='NEW')
        OR EXISTS(SELECT 1 FROM writer_reservations)
        OR EXISTS(SELECT 1 FROM machine_migrations WHERE state NOT IN ('aborted','resumed','complete'))
        OR EXISTS(SELECT 1 FROM statepoints WHERE phase IN ('exporting','stop_committed'))
        OR EXISTS(SELECT 1 FROM managed_budget_holds WHERE state!='released')
        OR EXISTS(SELECT 1 FROM instance_bindings WHERE incarnation_id IS NOT NULL OR active_operation_id IS NOT NULL)
        OR EXISTS(SELECT 1 FROM lifecycle_decisions WHERE stage IN ('queued','dispatching','running'))
        OR EXISTS(SELECT 1 FROM bucket_storage_attempts WHERE phase NOT IN ('ready','failed'))
        OR EXISTS(SELECT 1 FROM network_tap_leases WHERE state!='retired')", [], |r| r.get(0))?;
    if busy {
        return Err(blocked(
            "stop live machines, drain warm slots and finish Worker operations before upgrading",
        ));
    }
    let prefix = format!("i-{serve}-%");
    let shared: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM managed_launches WHERE serve_instance<>?1)
        OR EXISTS(SELECT 1 FROM lifecycle_policies WHERE instance_id NOT LIKE ?2)
        OR EXISTS(SELECT 1 FROM product_volume_attachments WHERE state='reserved' AND instance_id NOT LIKE ?2)
        OR EXISTS(SELECT 1 FROM bucket_machine_storage WHERE backend='bucket')
        OR EXISTS(SELECT 1 FROM bucket_online_bases) OR EXISTS(SELECT 1 FROM bucket_block_bases)", params![serve,prefix], |r| r.get(0))?;
    if shared {
        return Err(blocked(
            "upgrade requires a dedicated Serve catalog with local disk backings",
        ));
    }
    tx.execute(
        "INSERT OR IGNORE INTO runtime_bundles VALUES(?,?,1)",
        [next, executable],
    )?;
    if crate::catalog::bundle_executable(tx, next)? != executable {
        return Err(blocked("target bundle already pins another executable"));
    }
    let mut q = tx.prepare("SELECT b.instance_id,b.execution_epoch,e.incarnation_id,coalesce(u.bundle_digest,e.bundle_digest),
        m.serve_instance,json_extract(m.spec_json,'$.boot_profile')
        FROM instance_bindings b JOIN executions e USING(route_id,instance_id,execution_epoch)
        LEFT JOIN stopped_bundle_owners u ON u.incarnation_id=e.incarnation_id
        LEFT JOIN managed_launches m ON m.incarnation_id=e.incarnation_id
        WHERE b.route_id='deep' AND b.execution_epoch>0")?;
    let rows = q
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (id, epoch, incarnation, owner, local, profile) in rows {
        if owner != old
            || local.as_deref() != Some(serve)
            || profile.as_deref() != Some("system-debian-v1")
            || crate::statepoint_catalog::retained_statepoint(tx, "deep", &id, epoch)?.is_some()
        {
            return Err(blocked(&format!(
                "restore and cold-stop {id} on its original System bundle first"
            )));
        }
        tx.execute(
            "INSERT INTO stopped_bundle_owners VALUES(?,?) ON CONFLICT(incarnation_id)
            DO UPDATE SET bundle_digest=excluded.bundle_digest",
            [&incarnation, next],
        )?;
    }
    tx.execute("UPDATE product_volumes SET bundle_digest=? WHERE route_id='deep' AND bundle_digest=? AND state='available'", [next,old])?;
    tx.execute("UPDATE lifecycle_policies SET bundle_digest=? WHERE bundle_digest=? AND instance_id LIKE ?", params![next,old,prefix])?;
    Ok(())
}
