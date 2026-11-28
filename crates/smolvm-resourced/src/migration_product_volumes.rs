//! Preserve disk and persistent product volume identities during migration.

use crate::catalog::Catalog;
use crate::ipc::{Fault, Request, Result, valid_id};
use crate::managed::Device;
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Volume {
    volume_id: String,
    owner_id: String,
    revision: i64,
    attachment_id: String,
    attachment_revision: i64,
    device_key: String,
    fork_policy: String,
    capacity_bytes: u64,
}

#[derive(Deserialize, Serialize)]
struct PriorProduct {
    bundle: String,
    revision: i64,
    attachment_id: String,
    instance: String,
    declared_epoch: i64,
    attachment_revision: i64,
}

struct Departure {
    id: String,
    instance: String,
    bundle: String,
}

fn unsupported(message: &str) -> Fault {
    Fault::new("E_CAPABILITY_UNSUPPORTED", message)
}

fn invalid(message: &str) -> Fault {
    Fault::new("E_FENCE_UNPROVEN", message)
}

fn check_device(volume: &Volume, devices: &[Device]) -> Result<()> {
    let valid = valid_id(&volume.volume_id)
        && valid_id(&volume.owner_id)
        && valid_id(&volume.attachment_id)
        && valid_id(&volume.device_key)
        && matches!(volume.fork_policy.as_str(), "clone" | "reject")
        && volume.revision > 0
        && volume.attachment_revision > 0
        && volume.capacity_bytes > 0
        && devices.iter().any(|device| {
            device.volume_id == volume.volume_id
                && device.disk.attachment_id == volume.attachment_id
                && device.disk.device_id == volume.device_key
                && !device.disk.read_only
                && device.capacity_bytes == volume.capacity_bytes
        });
    if valid {
        Ok(())
    } else {
        Err(invalid(
            "migrating product volume does not match the exact writable disk slot",
        ))
    }
}

pub(crate) fn source(
    catalog: &Catalog,
    bundle: &str,
    instance: &str,
    devices: &[Device],
) -> Result<Vec<Volume>> {
    let mut query = catalog.db.prepare(
        "SELECT v.volume_id,v.owner_id,v.revision,a.attachment_id,a.revision,a.device_key,a.fork_policy,
                v.lifecycle,v.state,m.instance_id IS NOT NULL,a.mode,a.capture_policy,
                EXISTS(SELECT 1 FROM product_volume_attachments peer
                       WHERE peer.volume_id=v.volume_id AND peer.state='reserved'
                         AND peer.attachment_id<>a.attachment_id),
                EXISTS(SELECT 1 FROM product_volume_snapshots point
                       WHERE point.volume_id=v.volume_id AND point.state='available'),
                EXISTS(SELECT 1 FROM product_volume_operations op
                       WHERE op.volume_id=v.volume_id AND op.result_json IS NULL)
         FROM product_volume_attachments a JOIN product_volumes v USING(volume_id)
         LEFT JOIN product_machine_volumes m USING(volume_id)
         WHERE a.instance_id=? AND a.state='reserved' AND v.route_id='deep' AND v.bundle_digest=?
         ORDER BY v.volume_id",
    )?;
    let mut rows = query.query(params![instance, bundle])?;
    let mut volumes = Vec::new();
    while let Some(row) = rows.next()? {
        if row.get::<_, String>(7)? != "persistent"
            || row.get::<_, String>(8)? != "available"
            || row.get::<_, bool>(9)?
            || row.get::<_, String>(10)? != "rw"
            || row.get::<_, String>(11)? != "include"
            || row.get::<_, bool>(12)?
            || row.get::<_, bool>(13)?
            || row.get::<_, bool>(14)?
        {
            return Err(unsupported(
                "migration requires exclusive persistent writable volumes with included data, no active volume snapshots and no unfinished volume changes",
            ));
        }
        let volume_id: String = row.get(0)?;
        let capacity_bytes = devices
            .iter()
            .find(|device| device.volume_id == volume_id)
            .ok_or_else(|| {
                invalid("reserved product volume is missing from the measured disk set")
            })?
            .capacity_bytes;
        let volume = Volume {
            volume_id,
            owner_id: row.get(1)?,
            revision: row.get(2)?,
            attachment_id: row.get(3)?,
            attachment_revision: row.get(4)?,
            device_key: row.get(5)?,
            fork_policy: row.get(6)?,
            capacity_bytes,
        };
        check_device(&volume, devices)?;
        volumes.push(volume);
    }
    for device in devices {
        let product: bool = catalog.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM product_volumes WHERE volume_id=?)",
            [&device.volume_id],
            |row| row.get(0),
        )?;
        if product
            && !volumes
                .iter()
                .any(|volume| volume.volume_id == device.volume_id)
        {
            return Err(unsupported(
                "a measured product volume has no exclusive migrating attachment",
            ));
        }
    }
    Ok(volumes)
}

fn read(tx: &rusqlite::Connection, migration: &str) -> Result<Vec<Volume>> {
    let mut statement = tx.prepare(
        "SELECT metadata_json FROM migration_product_volumes WHERE migration_id=? ORDER BY volume_id",
    )?;
    let values = statement
        .query_map([migration], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    values
        .into_iter()
        .map(|raw| {
            serde_json::from_str(&raw)
                .map_err(|_| invalid("stored product volume migration metadata is invalid"))
        })
        .collect()
}

fn insert(tx: &Transaction<'_>, migration: &str, volume: &Volume) -> Result<()> {
    let metadata = serde_json::to_string(volume)
        .map_err(|_| invalid("cannot encode product volume migration metadata"))?;
    tx.execute(
        "INSERT INTO migration_product_volumes(migration_id,volume_id,metadata_json) VALUES(?,?,?)",
        params![migration, volume.volume_id, metadata],
    )?;
    Ok(())
}

pub(crate) fn reserve_source(catalog: &Catalog, migration: &str, volumes: &[Volume]) -> Result<()> {
    let tx = catalog.db.unchecked_transaction()?;
    let existing = read(&tx, migration)?;
    if existing.is_empty() {
        for volume in volumes {
            insert(&tx, migration, volume)?;
        }
    } else {
        check_selection(&existing, volumes)?;
    }
    tx.commit()?;
    Ok(())
}

pub(crate) fn check_held(catalog: &Catalog, migration: &str, volumes: &[Volume]) -> Result<()> {
    let reserved = read(&catalog.db, migration)?;
    check_selection(&reserved, volumes)
}

fn check_selection(reserved: &[Volume], volumes: &[Volume]) -> Result<()> {
    if reserved.len() != volumes.len() {
        return Err(invalid(
            "held product volume selection differs from the source reservation",
        ));
    }
    for (before, after) in reserved.iter().zip(volumes) {
        // The authorized WriterPivot advances the volume revision as it
        // replaces the source head. All product topology stays fixed.
        let mut identity = after.clone();
        identity.revision = before.revision;
        if &identity != before || before.revision > after.revision {
            return Err(invalid(
                "held product volume metadata changed outside the capture",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{Expected, PROTOCOL};
    use sha2::{Digest, Sha256};

    #[test]
    fn held_writer_pivot_can_advance_only_the_volume_revision() {
        let original = Volume {
            volume_id: "volume".into(),
            owner_id: "owner".into(),
            revision: 2,
            attachment_id: "attachment".into(),
            attachment_revision: 1,
            device_key: "slot".into(),
            fork_policy: "clone".into(),
            capacity_bytes: 32 << 20,
        };
        let before = [original.clone()];
        let mut observed = [original];
        observed[0].revision = 3;
        assert!(check_selection(&before, &observed).is_ok());
        observed[0].attachment_revision = 2;
        assert!(check_selection(&before, &observed).is_err());
        observed[0].attachment_revision = 1;
        observed[0].revision = 1;
        assert!(check_selection(&before, &observed).is_err());
    }

    fn scoped_request(operation: &str, instance: &str, bundle: &str) -> Request {
        Request {
            protocol: PROTOCOL.into(),
            method: "MachineMigrationStep".into(),
            request_id: operation.into(),
            operation_id: Some(operation.into()),
            request_digest: Some(format!("sha256:{:x}", Sha256::digest(operation))),
            route_id: Some("deep".into()),
            bundle_digest: Some(bundle.into()),
            expected: Some(Expected {
                instance_id: instance.into(),
                incarnation_id: None,
                execution_epoch: 0,
            }),
            fd_table: Vec::new(),
            payload: json!({}),
        }
    }

    fn incoming(catalog: &Catalog, id: &str, bundle: &str) -> Request {
        let request = scoped_request(id, "new-instance", bundle);
        let ticket = json!({"machine_id":"machine","source":{"owner_epoch":2},"target":{"worker_id":"local"}});
        catalog.db.execute(
            "INSERT INTO machine_migrations(migration_id,ticket_digest,ticket_json,side,instance_id,native_operation_id,state)
             VALUES(?,?,?,'target','new-instance',?,'imported')",
            params![id, request.request_digest, ticket.to_string(), id],
        ).unwrap();
        request
    }

    #[test]
    fn returning_disks_reject_writers_and_restore_exact_prior_state_after_restart() {
        let work = tempfile::tempdir().unwrap();
        let object_path = work.path().join("objects");
        std::fs::create_dir(&object_path).unwrap();
        let objects = File::open(object_path).unwrap();
        let path = work.path().join("catalog.sqlite");
        let mut catalog = Catalog::open(&path, "boot", "session").unwrap();
        let bundle = format!("sha256:{:x}", Sha256::digest(b"bundle"));
        catalog.register_bundle(&bundle, &"c".repeat(64)).unwrap();
        let source = scoped_request("old-heads", "old-instance", &bundle);
        let op = catalog.begin(&source, "catalog").unwrap();
        let immutable = tempfile::NamedTempFile::new_in(work.path()).unwrap();
        immutable.as_file().set_len(4096).unwrap();
        let base = source.derived(
            "ImportImmutableBlock",
            json!({
                "resource_id":"base","capacity_bytes":4096,
                "content_sha256":format!("sha256:{:x}", Sha256::digest([0;4096])),
            }),
        );
        crate::blocks::create(
            &mut catalog,
            &objects,
            &base,
            Some(File::open(immutable.path()).unwrap().into()),
            true,
        )
        .unwrap();
        let devices = ["root", "data"].map(|name| Device {
            disk: crate::managed::Disk {
                attachment_id: format!("{name}-attachment"),
                device_id: name.into(),
                role: name.into(),
                generation_id: "base".into(),
                volume_id: None,
                read_only: false,
            },
            volume_id: format!("{name}-volume"),
            head_id: Some(format!("{name}-head")),
            capacity_bytes: 4096,
            reattach: false,
        });
        for device in &devices {
            let create = source.derived(
                "CreateVolumeHead",
                json!({
                    "resource_id":device.head_id,"capacity_bytes":4096,
                    "volume_id":device.volume_id,"backing_id":"base",
                }),
            );
            crate::blocks::create(&mut catalog, &objects, &create, None, false).unwrap();
        }
        catalog.finish(&source, false, op.revision).unwrap();

        let prior = Volume {
            volume_id: "data-volume".into(),
            owner_id: "owner".into(),
            revision: 2,
            attachment_id: "data-attachment".into(),
            attachment_revision: 1,
            device_key: "data".into(),
            fork_policy: "clone".into(),
            capacity_bytes: 4096,
        };
        catalog.db.execute(
            "INSERT INTO product_volumes VALUES('data-volume','deep',?,'owner','persistent',2,'available')",
            [&bundle],
        ).unwrap();
        catalog.db.execute_batch(
            "INSERT INTO product_volume_attachments
             VALUES('data-attachment','data-volume','old-instance','data','rw',NULL,'clone','include',7,'reserved',1);",
        ).unwrap();
        let ticket = json!({"machine_id":"machine","source":{"worker_id":"local","bundle_digest":bundle},"target":{"owner_epoch":2}});
        let decision = json!({"migration_id":"departure","ticket_digest":"prior-digest"});
        catalog.db.execute(
            "INSERT INTO machine_migrations(migration_id,ticket_digest,ticket_json,side,instance_id,native_operation_id,state,decision_json)
             VALUES('departure','prior-digest',?,'source','old-instance','old-native','complete',?)",
            params![ticket.to_string(), decision.to_string()],
        ).unwrap();
        catalog
            .db
            .execute(
                "INSERT INTO migration_product_volumes VALUES('departure','data-volume',?)",
                [serde_json::to_string(&prior).unwrap()],
            )
            .unwrap();
        let held = json!({"ticket_digest":"prior-digest", "details":{"devices":devices}});
        let exited = json!({"ticket_digest":"prior-digest","proof":"durable",
            "execution":{"instance_id":"old-instance"}});
        catalog.db.execute(
            "INSERT INTO machine_migration_receipts VALUES('departure','hold_source',?),('departure','finalize_source',?)",
            params![held.to_string(), exited.to_string()],
        ).unwrap();
        catalog
            .db
            .execute_batch("DROP TABLE migration_volume_returns; PRAGMA user_version=39")
            .unwrap();
        drop(catalog);
        let catalog = Catalog::open(&path, "boot", "upgrade").unwrap();

        let request = incoming(&catalog, "return-abort", &bundle);
        let returning = [Volume {
            revision: 3,
            attachment_revision: 2,
            ..prior
        }];
        let assert_heads = |db: &Catalog, expected: i64| {
            assert_eq!(
                db.db
                    .query_row("SELECT count(*) FROM volume_heads", [], |row| row
                        .get::<_, i64>(0))
                    .unwrap(),
                expected
            );
        };
        let assert_binding = |db: &Catalog, expected: (&str, i64, i64, i64)| {
            let current: (String, i64, i64, i64) = db
                .db
                .query_row(
                    "SELECT a.instance_id,a.declared_epoch,v.revision,a.revision
                 FROM product_volumes v JOIN product_volume_attachments a USING(volume_id)",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .unwrap();
            assert_eq!(
                (current.0.as_str(), current.1, current.2, current.3),
                expected
            );
        };
        catalog
            .db
            .execute(
                "UPDATE machine_migrations SET state='fenced' WHERE migration_id='departure'",
                [],
            )
            .unwrap();
        assert!(
            install_target(
                &catalog,
                &objects,
                &request,
                "return-abort",
                &returning,
                &devices
            )
            .is_err()
        );
        catalog
            .db
            .execute(
                "UPDATE machine_migrations SET state='complete' WHERE migration_id='departure'",
                [],
            )
            .unwrap();
        let lock =
            crate::blocks::lock_writer(&objects, &catalog.block_closure("data-head").unwrap()[0])
                .unwrap();
        assert_eq!(
            install_target(
                &catalog,
                &objects,
                &request,
                "return-abort",
                &returning,
                &devices
            )
            .unwrap_err()
            .code,
            "E_FENCE_UNPROVEN"
        );
        assert_heads(&catalog, 2);
        assert_binding(&catalog, ("old-instance", 7, 2, 1));
        drop(lock);

        for _ in 0..2 {
            install_target(
                &catalog,
                &objects,
                &request,
                "return-abort",
                &returning,
                &devices,
            )
            .unwrap();
        }
        assert_heads(&catalog, 0);
        assert_binding(&catalog, ("new-instance", 0, 4, 3));
        assert!(guard_mutation(&catalog, "data-volume").is_err());
        assert_eq!(catalog.db.query_row(
            "SELECT count(*) FROM root_refs WHERE owner_kind='migration_volume_return' AND state='active'",
            [], |row| row.get::<_, i64>(0),
        ).unwrap(), 2);
        drop(catalog);

        let mut catalog = Catalog::open(&path, "boot", "retry").unwrap();
        catalog
            .db
            .execute(
                "UPDATE machine_migrations SET state='aborting' WHERE migration_id='return-abort'",
                [],
            )
            .unwrap();
        {
            let tx = catalog.db.unchecked_transaction().unwrap();
            remove_aborted_target(&tx, "return-abort").unwrap();
            // An interrupted receipt write must roll back the recovered heads as well.
        }
        assert_heads(&catalog, 0);
        assert_binding(&catalog, ("new-instance", 0, 4, 3));
        let tx = catalog.db.unchecked_transaction().unwrap();
        remove_aborted_target(&tx, "return-abort").unwrap();
        tx.execute(
            "UPDATE machine_migrations SET state='aborted' WHERE migration_id='return-abort'",
            [],
        )
        .unwrap();
        tx.commit().unwrap();
        assert_heads(&catalog, 2);
        assert_binding(&catalog, ("old-instance", 7, 2, 1));
        assert!(guard_mutation(&catalog, "data-volume").is_err());
        catalog.complete_recovery("retry").unwrap();
        let request = incoming(&catalog, "return-commit", &bundle);
        install_target(
            &catalog,
            &objects,
            &request,
            "return-commit",
            &returning,
            &devices,
        )
        .unwrap();
        let op = catalog.begin(&request, "catalog").unwrap();
        for (index, device) in devices.iter().enumerate() {
            let spec = crate::blocks::BlockSpec {
                resource_id: format!("returned-head-{index}"),
                capacity_bytes: device.capacity_bytes,
                volume_id: Some(device.volume_id.clone()),
                backing_id: Some("base".into()),
                content_sha256: None,
                sealed: false,
            };
            assert_eq!(
                catalog.begin_block("unrelated", &spec).unwrap_err().code,
                "E_IDEMPOTENCY_CONFLICT"
            );
            let create = request.derived("CreateVolumeHead", json!(spec));
            crate::blocks::create(&mut catalog, &objects, &create, None, false).unwrap();
        }
        catalog.finish(&request, false, op.revision).unwrap();
        catalog.db.execute("UPDATE machine_migrations SET state='active',decision_json='{}' WHERE migration_id='return-commit'", []).unwrap();
        for _ in 0..2 {
            finish_target(&catalog, &objects, "return-commit").unwrap();
        }
        for head in ["root-head", "data-head"] {
            let old = catalog.block_closure(head).unwrap().remove(0);
            assert!(old.spec.sealed);
            crate::blocks::open_object(&objects, &old, false).unwrap();
        }
        assert_heads(&catalog, 2);
        assert!(guard_mutation(&catalog, "data-volume").is_err());
        catalog
            .db
            .execute(
                "UPDATE machine_migrations SET state='complete' WHERE migration_id='return-commit'",
                [],
            )
            .unwrap();
        assert!(guard_mutation(&catalog, "data-volume").is_ok());
        assert_eq!(catalog.db.query_row(
            "SELECT count(*) FROM root_refs WHERE owner_kind='migration_volume_return' AND state='active'",
            [], |row| row.get::<_, i64>(0),
        ).unwrap(), 0);
    }
}

fn completed_departure(
    tx: &Transaction<'_>,
    migration: &str,
    device: &Device,
    head: &str,
) -> Result<Departure> {
    // The same logical machine sent this exact disk away from this Worker.
    // Only its committed, finalized, and not yet reclaimed departure counts.
    let mut statement = tx.prepare(
        "SELECT old.migration_id,old.instance_id,json_extract(old.ticket_json,'$.source.bundle_digest')
         FROM machine_migrations incoming
         JOIN machine_migrations old ON old.side='source' AND old.state='complete'
         JOIN machine_migration_receipts held ON held.migration_id=old.migration_id AND held.step='hold_source'
         JOIN machine_migration_receipts exited ON exited.migration_id=old.migration_id AND exited.step='finalize_source'
         WHERE incoming.migration_id=?1 AND incoming.side='target' AND incoming.state='imported'
           AND incoming.decision_json IS NULL AND old.decision_json IS NOT NULL
           AND json_extract(old.ticket_json,'$.machine_id')=json_extract(incoming.ticket_json,'$.machine_id')
           AND json_extract(old.ticket_json,'$.source.worker_id')=json_extract(incoming.ticket_json,'$.target.worker_id')
           AND json_extract(old.ticket_json,'$.target.owner_epoch')<=json_extract(incoming.ticket_json,'$.source.owner_epoch')
           AND json_extract(old.decision_json,'$.migration_id')=old.migration_id
           AND json_extract(old.decision_json,'$.ticket_digest')=old.ticket_digest
           AND json_extract(held.result,'$.ticket_digest')=old.ticket_digest
           AND json_extract(exited.result,'$.ticket_digest')=old.ticket_digest
           AND json_extract(exited.result,'$.execution.instance_id')=old.instance_id
           AND json_extract(exited.result,'$.proof')<>''
           AND EXISTS(SELECT 1 FROM json_each(held.result,'$.details.devices') d
                      WHERE json_extract(d.value,'$.volume_id')=?2
                        AND json_extract(d.value,'$.attachment_id')=?3
                        AND json_extract(d.value,'$.device_id')=?4
                        AND json_extract(d.value,'$.read_only')=0)
           AND NOT EXISTS(SELECT 1 FROM migration_volume_returns r WHERE r.departure_id=old.migration_id AND r.volume_id=?2)
           AND NOT EXISTS(SELECT 1 FROM executions e WHERE e.instance_id=old.instance_id AND e.phase<>'exited')
           AND NOT EXISTS(SELECT 1 FROM writer_reservations w WHERE w.volume_id=?2 OR w.head_resource_id=?5)
           AND NOT EXISTS(SELECT 1 FROM product_volume_operations p WHERE p.volume_id=?2 AND p.result_json IS NULL)
         LIMIT 2",
    )?;
    let matches = statement
        .query_map(
            params![
                migration,
                device.volume_id,
                device.disk.attachment_id,
                device.disk.device_id,
                head,
            ],
            |row| {
                Ok(Departure {
                    id: row.get(0)?,
                    instance: row.get(1)?,
                    bundle: row.get(2)?,
                })
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let [departure] = matches.try_into().map_err(|_| {
        invalid("target disk ID has no unique finalized departure with its writer released")
    })?;
    Ok(departure)
}

fn prior_product(
    tx: &Transaction<'_>,
    volume: &Volume,
    departure: &Departure,
) -> Result<PriorProduct> {
    tx.query_row(
        "SELECT v.bundle_digest,v.revision,a.attachment_id,a.instance_id,a.declared_epoch,a.revision
         FROM product_volumes v JOIN product_volume_attachments a USING(volume_id)
         WHERE v.volume_id=?1 AND v.owner_id=?2 AND v.route_id='deep' AND v.bundle_digest=?3
           AND v.state='available' AND v.lifecycle='persistent' AND v.revision<?4
           AND a.attachment_id=?5 AND a.instance_id=?6 AND a.device_key=?7 AND a.fork_policy=?8
           AND a.state='reserved' AND a.mode='rw' AND a.capture_policy='include'
           AND a.generation_id IS NULL AND a.revision<?9
           AND EXISTS(SELECT 1 FROM migration_product_volumes p
                      WHERE p.migration_id=?10 AND p.volume_id=v.volume_id)
           AND NOT EXISTS(SELECT 1 FROM product_volume_attachments p WHERE p.volume_id=v.volume_id
                          AND p.state='reserved' AND p.attachment_id<>a.attachment_id)
           AND NOT EXISTS(SELECT 1 FROM product_volume_snapshots s WHERE s.volume_id=v.volume_id AND s.state='available')
           AND NOT EXISTS(SELECT 1 FROM product_machine_volumes m WHERE m.volume_id=v.volume_id)",
        params![
            volume.volume_id, volume.owner_id, departure.bundle, volume.revision, volume.attachment_id,
            departure.instance, volume.device_key, volume.fork_policy, volume.attachment_revision, departure.id,
        ],
        |row| Ok(PriorProduct {
            bundle: row.get(0)?, revision: row.get(1)?, attachment_id: row.get(2)?,
            instance: row.get(3)?, declared_epoch: row.get(4)?, attachment_revision: row.get(5)?,
        }),
    ).optional()?.ok_or_else(|| invalid("target product volume does not match its retired attachment and older revision"))
}

fn reserve_return(
    catalog: &Catalog,
    tx: &Transaction<'_>,
    objects: &File,
    migration: &str,
    device: &Device,
    product: Option<&Volume>,
) -> Result<Option<File>> {
    let busy: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM migration_volume_returns WHERE volume_id=? AND migration_id<>? AND prior_head IS NOT NULL)",
        params![device.volume_id, migration], |row| row.get(0),
    )?;
    if busy {
        return Err(invalid(
            "target disk is reserved by another returning migration",
        ));
    }
    let head: Option<(String, String)> = tx
        .query_row(
            "SELECT head_resource_id,backing_identity FROM volume_heads WHERE volume_id=?",
            [&device.volume_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let product_exists: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM product_volumes WHERE volume_id=?)",
        [&device.volume_id],
        |row| row.get(0),
    )?;
    let Some((head, identity)) = head else {
        let occupied = product_exists
            || if let Some(volume) = product {
                tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM product_volume_attachments WHERE attachment_id=?)",
                    [&volume.attachment_id],
                    |row| row.get::<_, bool>(0),
                )?
            } else {
                false
            };
        return if occupied {
            Err(invalid(
                "target already has the migrated product volume or attachment ID",
            ))
        } else {
            Ok(None)
        };
    };
    if device.disk.read_only || product_exists != product.is_some() {
        return Err(invalid(
            "target disk ID is occupied by a different kind of volume",
        ));
    }
    let departure = completed_departure(tx, migration, device, &head)?;
    let prior = product
        .map(|volume| prior_product(tx, volume, &departure))
        .transpose()?;
    let prior = prior
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|_| invalid("cannot record the prior product attachment"))?;
    let closure = catalog.block_closure(&head)?;
    let object = &closure[0];
    if object.spec.volume_id.as_deref() != Some(&device.volume_id)
        || !object.spec.mutable()
        || object.backing_identity != identity
    {
        return Err(invalid(
            "retired disk head does not match its registered backing",
        ));
    }
    let (_, locked) = crate::blocks::fence_head_for_seal(objects, object, false)?;
    tx.execute(
        "INSERT INTO migration_volume_returns VALUES(?,?,?,?,?,?)",
        params![
            migration,
            device.volume_id,
            departure.id,
            head,
            identity,
            prior
        ],
    )?;
    if tx.execute(
        "INSERT INTO root_refs(owner_kind,owner_id,resource_id,state,revision,created_by_operation)
         SELECT 'migration_volume_return',?,resource_id,'active',1,created_by_operation
         FROM resources WHERE resource_id=? AND state='available'",
        params![migration, head],
    )? != 1 || tx.execute(
        "DELETE FROM volume_heads WHERE volume_id=? AND head_resource_id=? AND backing_identity=?",
        params![device.volume_id, head, identity],
    )? != 1 {
        return Err(invalid("retired disk head changed while preparing its return"));
    }
    Ok(Some(locked))
}

pub(crate) fn install_target(
    catalog: &Catalog,
    objects: &File,
    request: &Request,
    migration: &str,
    volumes: &[Volume],
    devices: &[Device],
) -> Result<()> {
    let (route, bundle, expected) = request.scope()?;
    let mut selected = BTreeMap::new();
    for volume in volumes {
        check_device(volume, devices)?;
        if selected.insert(volume.volume_id.as_str(), volume).is_some() {
            return Err(invalid("duplicate logical product volume in migration"));
        }
    }
    let mut ids = BTreeSet::new();
    if devices
        .iter()
        .any(|device| !ids.insert(device.volume_id.as_str()))
    {
        return Err(invalid("duplicate disk volume ID in migration"));
    }
    let tx = catalog.db.unchecked_transaction()?;
    let existing = read(&tx, migration)?;
    let already_reserved: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM migration_volume_returns WHERE migration_id=?)",
        [migration],
        |row| row.get(0),
    )?;
    let launched = match catalog.matching_operation(request) {
        Ok(_) => true,
        Err(error) if error.code == "E_NOT_FOUND" => false,
        Err(error) => return Err(error),
    };
    if already_reserved || !existing.is_empty() || launched {
        if existing != volumes {
            return Err(invalid(
                "target already reserved different product volumes for this migration",
            ));
        }
        return Ok(());
    }
    let mut locks = BTreeMap::new();
    for device in devices {
        if let Some(file) = reserve_return(
            catalog,
            &tx,
            objects,
            migration,
            device,
            selected.get(device.volume_id.as_str()).copied(),
        )? {
            locks.insert(device.volume_id.as_str(), file);
        }
    }
    for volume in volumes {
        let revision = volume
            .revision
            .checked_add(1)
            .ok_or_else(|| invalid("product volume revision is exhausted"))?;
        let attachment_revision = volume
            .attachment_revision
            .checked_add(1)
            .ok_or_else(|| invalid("product volume attachment revision is exhausted"))?;
        if locks.contains_key(volume.volume_id.as_str()) {
            tx.execute(
                "UPDATE product_volumes SET bundle_digest=?,revision=? WHERE volume_id=?",
                params![bundle, revision, volume.volume_id],
            )?;
            tx.execute(
                "UPDATE product_volume_attachments SET instance_id=?,declared_epoch=?,revision=?
                 WHERE attachment_id=? AND volume_id=?",
                params![
                    expected.instance_id,
                    expected.execution_epoch,
                    attachment_revision,
                    volume.attachment_id,
                    volume.volume_id
                ],
            )?;
        } else {
            tx.execute(
                "INSERT INTO product_volumes(volume_id,route_id,bundle_digest,owner_id,lifecycle,revision,state)
                 VALUES(?,?,?,?,'persistent',?,'available')",
                params![volume.volume_id, route, bundle, volume.owner_id, revision],
            )?;
            tx.execute(
                "INSERT INTO product_volume_attachments(attachment_id,volume_id,instance_id,device_key,
                   mode,generation_id,fork_policy,capture_policy,declared_epoch,state,revision)
                 VALUES(?,?,?,?,'rw',NULL,?,'include',?,'reserved',?)",
                params![volume.attachment_id,volume.volume_id,expected.instance_id,volume.device_key,
                        volume.fork_policy,expected.execution_epoch,attachment_revision],
            )?;
        }
        insert(&tx, migration, volume)?;
    }
    tx.commit()?;
    drop(locks);
    Ok(())
}

fn release_return_pins(tx: &Transaction<'_>, migration: &str) -> Result<()> {
    tx.execute(
        "UPDATE root_refs SET state='dropped',revision=revision+1
         WHERE owner_kind='migration_volume_return' AND owner_id=? AND state='active'",
        [migration],
    )?;
    Ok(())
}

pub(crate) fn finish_target(catalog: &Catalog, objects: &File, migration: &str) -> Result<()> {
    let tx = catalog.db.unchecked_transaction()?;
    let op: String = tx.query_row(
        "SELECT native_operation_id FROM machine_migrations WHERE migration_id=? AND side='target'
           AND state='active' AND decision_json IS NOT NULL",
        [migration], |row| row.get(0),
    ).optional()?.ok_or_else(|| invalid("only a committed, active target can finalize returning disks"))?;
    let priors = {
        let mut statement = tx.prepare(
            "SELECT volume_id,prior_head,prior_identity FROM migration_volume_returns
             WHERE migration_id=? AND prior_head IS NOT NULL ORDER BY volume_id",
        )?;
        let rows = statement
            .query_map([migration], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };
    let mut locks = Vec::new();
    for (volume, head, identity) in priors {
        let replaced: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM volume_heads h JOIN managed_blocks b ON b.resource_id=h.head_resource_id
                           WHERE h.volume_id=?1 AND h.head_resource_id<>?2 AND b.operation_id=?3)
                 AND NOT EXISTS(SELECT 1 FROM writer_reservations WHERE head_resource_id=?2)",
            params![volume, head, op], |row| row.get(0),
        )?;
        let mut object = catalog.block_closure(&head)?.remove(0);
        if !replaced
            || !object.spec.mutable()
            || object.backing_identity != identity
            || object.spec.volume_id.as_deref() != Some(&volume)
        {
            return Err(invalid(
                "committed return did not replace the exact historical disk head",
            ));
        }
        // Once ownership commits, the old local head can never be reopened as a writer.
        let (directory, file) = crate::blocks::fence_head_for_seal(objects, &object, true)?;
        crate::blocks::seal_fenced_head(&directory, &file, &mut object)?;
        crate::blocks::publish_seal_record(&tx, &op, &object)?;
        tx.execute(
            "UPDATE root_refs SET state='dropped',revision=revision+1
             WHERE owner_kind='operation' AND owner_id=? AND resource_id=? AND state='active'",
            params![op, head],
        )?;
        locks.push(file);
    }
    tx.execute(
        "UPDATE migration_volume_returns SET prior_head=NULL,prior_identity=NULL,prior_product=NULL WHERE migration_id=?",
        [migration],
    )?;
    release_return_pins(&tx, migration)?;
    tx.commit()?;
    drop(locks);
    Ok(())
}

fn restore_returns(tx: &Transaction<'_>, migration: &str) -> Result<BTreeSet<String>> {
    let mut statement = tx.prepare(
        "SELECT volume_id,prior_head,prior_identity,prior_product FROM migration_volume_returns WHERE migration_id=?",
    )?;
    let rows = statement
        .query_map([migration], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, Option<String>>(3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut restored = BTreeSet::new();
    for (volume, head, identity, product) in rows {
        let (Some(head), Some(identity)) = (head, identity) else {
            return Err(invalid("cannot restore a finalized returning disk"));
        };
        if tx.execute(
            "INSERT INTO volume_heads(volume_id,head_resource_id,backing_identity) VALUES(?,?,?)
             ON CONFLICT(volume_id) DO NOTHING",
            params![volume, head, identity],
        )? != 1
        {
            return Err(invalid(
                "aborting returning disk still has a target writer head",
            ));
        }
        if let Some(raw) = product {
            let prior: PriorProduct = serde_json::from_str(&raw)
                .map_err(|_| invalid("stored prior product attachment is invalid"))?;
            if tx.execute(
                "UPDATE product_volumes SET bundle_digest=?,revision=? WHERE volume_id=?",
                params![prior.bundle, prior.revision, volume],
            )? != 1 || tx.execute(
                "UPDATE product_volume_attachments SET instance_id=?,declared_epoch=?,revision=?
                 WHERE attachment_id=? AND volume_id=?",
                params![prior.instance, prior.declared_epoch, prior.attachment_revision, prior.attachment_id, volume],
            )? != 1 {
                return Err(invalid("aborting returning disk lost its reserved product attachment"));
            }
            restored.insert(volume);
        }
    }
    release_return_pins(tx, migration)?;
    tx.execute(
        "DELETE FROM migration_volume_returns WHERE migration_id=?",
        [migration],
    )?;
    Ok(restored)
}

pub(crate) fn remove_aborted_target(tx: &Transaction<'_>, migration: &str) -> Result<()> {
    let aborting: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM machine_migrations WHERE migration_id=? AND side='target'
                       AND state='aborting' AND decision_json IS NULL)",
        [migration],
        |row| row.get(0),
    )?;
    if !aborting {
        return Err(invalid(
            "only an undecided target can restore retired disk heads",
        ));
    }
    let volumes = read(tx, migration)?;
    for volume in &volumes {
        let active: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM writer_reservations r JOIN writer_grants g USING(operation_id)
                           WHERE r.volume_id=?1 AND g.state<>'released')
                 OR EXISTS(SELECT 1 FROM volume_heads WHERE volume_id=?1)",
            [&volume.volume_id], |row| row.get(0),
        )?;
        if active {
            return Err(invalid(
                "aborting product volume still has a target writer or published head",
            ));
        }
    }
    let restored = restore_returns(tx, migration)?;
    for volume in volumes {
        if restored.contains(&volume.volume_id) {
            continue;
        }
        tx.execute(
            "DELETE FROM product_volume_attachments WHERE attachment_id=? AND volume_id=?",
            params![volume.attachment_id, volume.volume_id],
        )?;
        tx.execute(
            "DELETE FROM product_volumes WHERE volume_id=?",
            [&volume.volume_id],
        )?;
    }
    tx.execute(
        "DELETE FROM migration_product_volumes WHERE migration_id=?",
        [migration],
    )?;
    Ok(())
}

pub(crate) fn observations(
    catalog: &Catalog,
    request: &Request,
    migration: &str,
) -> Result<Vec<Value>> {
    read(&catalog.db, migration)?
        .iter()
        .map(|volume| {
            crate::product_volumes::query(
                catalog,
                &request.derived(
                    "QueryProductVolume",
                    json!({"volume_id":volume.volume_id,"owner_id":volume.owner_id}),
                ),
            )
        })
        .collect()
}

pub(crate) fn guard_mutation(catalog: &Catalog, volume: &str) -> Result<()> {
    let blocked: Option<String> = catalog.db.query_row(
        "SELECT m.migration_id FROM migration_product_volumes v JOIN machine_migrations m USING(migration_id)
         WHERE v.volume_id=?
           AND (m.side='source' AND m.state NOT IN ('aborted','resumed')
               AND NOT EXISTS(SELECT 1 FROM migration_volume_returns r
                   JOIN machine_migrations arrival ON arrival.migration_id=r.migration_id
                   WHERE r.departure_id=m.migration_id AND r.volume_id=v.volume_id
                     AND arrival.side='target' AND arrival.state='complete' AND arrival.decision_json IS NOT NULL)
             OR m.side='target' AND m.state NOT IN ('aborted','complete'))
         LIMIT 1",
        [volume], |row| row.get(0),
    ).optional()?;
    if blocked.is_some() {
        return Err(Fault::new(
            "E_VOLUME_BUSY",
            "product volume authority is reserved by migration",
        ));
    }
    Ok(())
}
