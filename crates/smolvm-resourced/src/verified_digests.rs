//! Verified immutable block digest proofs bound to generation, capacity,
//! Bundle/spec, backing identity, and protection state.
//!
//! Two proof tiers are maintained:
//! - Persistent (SQLite `verified_block_digests`): ONLY written and consulted
//!   when the filesystem provides a durable kernel file handle (`handle-v1:`).
//! - Process-local (`Cache`): kept only in Worker memory for the current
//!   broker process (never persisted across Worker restart) and bound to exact
//!   mount ID, inode, size, and kernel ctime/mtime stamps.
//!
//! Any missing, stale, or mismatched proof returns `Ok(None)` so the caller
//! executes full SHA-256 verification.

use crate::backing_identity;
use crate::blocks::{self, BlockObject, BlockSpec};
use crate::catalog::Catalog;
use crate::ipc::{Result, valid_digest};
use crate::statepoint_store::{self, DiskStamp};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::File;
use std::os::unix::fs::MetadataExt;

/// A verified immutable disk digest bound to the exact opened file stamp.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct VerifiedDigest {
    pub resource_id: String,
    pub bytes: u64,
    pub digest: String,
    pub stamp: DiskStamp,
}

#[derive(Clone, Debug)]
struct VolatileProof {
    bundle_digest: String,
    spec_digest: String,
    descriptor_digest: String,
    capacity_bytes: u64,
    file_bytes: u64,
    content_sha256: String,
    backing_identity: String,
    durable_identity: Option<String>,
    mount_id: Option<u64>,
    stamp: DiskStamp,
}

#[derive(Default)]
pub(crate) struct Cache {
    entries: RefCell<HashMap<String, VolatileProof>>,
}

impl Cache {
    pub(crate) fn remove(&self, resource_id: &str) {
        self.entries.borrow_mut().remove(resource_id);
    }

    #[cfg(test)]
    pub(crate) fn clear(&self) {
        self.entries.borrow_mut().clear();
    }
}

pub(crate) fn spec_digest(spec: &BlockSpec) -> Result<String> {
    let encoded = serde_json::to_vec(spec)
        .map_err(|e| crate::ipc::Fault::new("E_CATALOG", e.to_string()))?;
    Ok(format!("sha256:{:x}", Sha256::digest(&encoded)))
}

struct LiveCatalogRow {
    descriptor_digest: String,
    creator_bundle: String,
    spec: BlockSpec,
    backing_identity: String,
}

fn live_protected_block(
    catalog: &Catalog,
    resource_id: &str,
    reader_bundle: &str,
    allow_new_op: bool,
) -> Result<Option<LiveCatalogRow>> {
    let row: Option<(String, String, String, String)> = catalog
        .db
        .query_row(
            "SELECT r.descriptor_digest, o.bundle_digest, m.spec_json, m.backing_identity
             FROM resources r
             JOIN operations o ON o.operation_id = r.created_by_operation
             JOIN managed_blocks m USING (resource_id)
             JOIN runtime_bundles reader ON reader.bundle_digest = ?3
             WHERE r.resource_id = ?1
               AND r.kind = 'descriptor'
               AND r.state = 'available'
               AND r.immutable = 1
               AND r.durability = 'durable'
               AND o.route_id = 'deep'
               AND (o.phase = 'COMPLETED' OR (?2 = 1 AND o.phase = 'NEW'))
               AND o.decision = 'NONE'
               AND m.backing_identity IS NOT NULL
               AND NOT EXISTS (SELECT 1 FROM volume_heads WHERE head_resource_id = ?1)
               AND NOT EXISTS (SELECT 1 FROM writer_reservations WHERE head_resource_id = ?1)
               AND NOT EXISTS (
                   SELECT 1 FROM root_refs
                   WHERE owner_kind = 'block_seal' AND resource_id = ?1 AND state = 'active'
               )",
            params![resource_id, i64::from(allow_new_op), reader_bundle],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?;
    let Some((descriptor_digest, creator_bundle, spec_json, backing_identity)) = row else {
        return Ok(None);
    };
    let Ok(spec) = serde_json::from_str::<BlockSpec>(&spec_json) else {
        return Ok(None);
    };
    // A raw template root is identified by its imported content hash. Later
    // bundles can use that same disk, but its proof always belongs to the
    // original import. Writable heads and sealed overlays remain bundle-local.
    if creator_bundle != reader_bundle && (allow_new_op || !spec.is_imported_root()) {
        return Ok(None);
    }
    Ok(Some(LiveCatalogRow {
        descriptor_digest,
        creator_bundle,
        spec,
        backing_identity,
    }))
}

fn live_fd_verified(objects: &File, object: &BlockObject, file: &File) -> Option<(DiskStamp, Option<String>, Option<u64>)> {
    let meta = file.metadata().ok()?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o7777 != 0o400
        || meta.nlink() != 1
        || meta.len() == 0
        || (object.format == "raw" && meta.len() != object.spec.capacity_bytes)
        || !backing_identity::same_mount(objects, file, &meta).ok()?
    {
        return None;
    }
    let recorded = object
        .verified_identity
        .as_deref()
        .unwrap_or(&object.backing_identity);
    if blocks::verify_recorded_identity(file, recorded).is_err() {
        return None;
    }
    let stamp = statepoint_store::file_stamp(file).ok()?;
    let durable = backing_identity::durable(file).ok()?;
    let mount = backing_identity::mount_id(file).ok()?;
    Some((stamp, durable, mount))
}

/// Look up a reusable verified digest for an immutable catalog block.
/// Returns `Ok(None)` on any missing, incomplete, or mismatched proof so the
/// caller executes full SHA-256 verification.
pub(crate) fn lookup(
    catalog: &Catalog,
    objects: &File,
    object: &BlockObject,
    file: &File,
    expected_bundle: &str,
) -> Result<Option<VerifiedDigest>> {
    if object.spec.mutable()
        || object.spec.capacity_bytes == 0
        || !object.spec.capacity_bytes.is_multiple_of(512)
        || !valid_digest(expected_bundle)
    {
        return Ok(None);
    }
    let Some(live) = live_protected_block(catalog, &object.spec.resource_id, expected_bundle, false)? else {
        return Ok(None);
    };
    if live.spec != object.spec || live.backing_identity != object.backing_identity {
        return Ok(None);
    }
    let Some((stamp, live_durable, live_mount)) = live_fd_verified(objects, object, file) else {
        return Ok(None);
    };
    let expected_spec = spec_digest(&object.spec)?;
    let expected_identity = object
        .verified_identity
        .as_deref()
        .unwrap_or(&object.backing_identity);

    // Tier A: durable proof in SQLite bound to a live kernel handle-v1: identity.
    if let Some(ref actual_durable) = live_durable {
        if actual_durable.starts_with("handle-v1:") && expected_identity == actual_durable {
            let stored: Option<(String, String, String, i64, i64, String, String, i64, i64, i64, i64)> =
                catalog
                    .db
                    .query_row(
                        "SELECT bundle_digest, spec_digest, descriptor_digest, capacity_bytes,
                                file_bytes, content_sha256, durable_identity,
                                ctime_sec, ctime_nsec, mtime_sec, mtime_nsec
                         FROM verified_block_digests
                         WHERE resource_id = ?",
                        [&object.spec.resource_id],
                        |row| {
                            Ok((
                                row.get(0)?,
                                row.get(1)?,
                                row.get(2)?,
                                row.get(3)?,
                                row.get(4)?,
                                row.get(5)?,
                                row.get(6)?,
                                row.get(7)?,
                                row.get(8)?,
                                row.get(9)?,
                                row.get(10)?,
                            ))
                        },
                    )
                    .optional()?;
            if let Some((
                bundle,
                spec,
                desc,
                cap,
                file_bytes,
                content_sha256,
                durable_id,
                ctime_sec,
                ctime_nsec,
                mtime_sec,
                mtime_nsec,
            )) = stored
            {
                if bundle == live.creator_bundle
                    && spec == expected_spec
                    && desc == live.descriptor_digest
                    && cap as u64 == object.spec.capacity_bytes
                    && file_bytes as u64 == stamp.bytes
                    && durable_id == *actual_durable
                    && (ctime_sec, ctime_nsec) == stamp.changed
                    && (mtime_sec, mtime_nsec) == stamp.modified
                    && valid_digest(&content_sha256)
                    && object
                        .spec
                        .content_sha256
                        .as_ref()
                        .is_none_or(|d| d == &content_sha256)
                {
                    return Ok(Some(VerifiedDigest {
                        resource_id: object.spec.resource_id.clone(),
                        bytes: stamp.bytes,
                        digest: content_sha256,
                        stamp,
                    }));
                }
            }
        }
    }

    // Tier B: process-local volatile proof bound to live mount, inode, and stamps.
    let cache = catalog.verified_digests.entries.borrow();
    if let Some(entry) = cache.get(&object.spec.resource_id) {
        if entry.bundle_digest == live.creator_bundle
            && entry.spec_digest == expected_spec
            && entry.descriptor_digest == live.descriptor_digest
            && entry.capacity_bytes == object.spec.capacity_bytes
            && entry.file_bytes == stamp.bytes
            && entry.backing_identity == expected_identity
            && entry.durable_identity == live_durable
            && entry.mount_id == live_mount
            && entry.stamp == stamp
            && valid_digest(&entry.content_sha256)
            && object
                .spec
                .content_sha256
                .as_ref()
                .is_none_or(|d| d == &entry.content_sha256)
        {
            return Ok(Some(VerifiedDigest {
                resource_id: object.spec.resource_id.clone(),
                bytes: stamp.bytes,
                digest: entry.content_sha256.clone(),
                stamp,
            }));
        }
    }

    Ok(None)
}

/// Record a freshly computed SHA-256 digest for an immutable catalog block.
/// Persists to `verified_block_digests` ONLY when a live `handle-v1:` durable
/// kernel file handle is available; always populates the process-local cache
/// when all protection and metadata bindings pass.
pub(crate) fn record(
    catalog: &Catalog,
    objects: &File,
    object: &BlockObject,
    file: &File,
    bundle_digest: &str,
    bytes: u64,
    content_sha256: &str,
    allow_new_op: bool,
) -> Result<()> {
    if object.spec.mutable()
        || object.spec.capacity_bytes == 0
        || !object.spec.capacity_bytes.is_multiple_of(512)
        || bytes == 0
        || bytes > i64::MAX as u64
        || !valid_digest(bundle_digest)
        || !valid_digest(content_sha256)
        || object
            .spec
            .content_sha256
            .as_deref()
            .is_some_and(|expected| expected != content_sha256)
    {
        return Ok(());
    }
    let Some(live) = live_protected_block(catalog, &object.spec.resource_id, bundle_digest, allow_new_op)? else {
        return Ok(());
    };
    if live.spec != object.spec || live.backing_identity != object.backing_identity {
        return Ok(());
    }
    let Some((stamp, live_durable, live_mount)) = live_fd_verified(objects, object, file) else {
        return Ok(());
    };
    if stamp.bytes != bytes {
        return Ok(());
    }
    let spec_hash = spec_digest(&object.spec)?;
    let expected_identity = object
        .verified_identity
        .as_deref()
        .unwrap_or(&object.backing_identity)
        .to_owned();

    // Persist durable proof only when backed by a live handle-v1: kernel handle.
    if let Some(ref durable) = live_durable {
        if durable.starts_with("handle-v1:") && expected_identity == *durable {
            let tx = Transaction::new_unchecked(&catalog.db, TransactionBehavior::Immediate)?;
            tx.execute(
                "INSERT INTO verified_block_digests (
                     resource_id, bundle_digest, spec_digest, descriptor_digest,
                     capacity_bytes, file_bytes, content_sha256, durable_identity,
                     ctime_sec, ctime_nsec, mtime_sec, mtime_nsec
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                 ON CONFLICT(resource_id) DO UPDATE SET
                     bundle_digest = excluded.bundle_digest,
                     spec_digest = excluded.spec_digest,
                     descriptor_digest = excluded.descriptor_digest,
                     capacity_bytes = excluded.capacity_bytes,
                     file_bytes = excluded.file_bytes,
                     content_sha256 = excluded.content_sha256,
                     durable_identity = excluded.durable_identity,
                     ctime_sec = excluded.ctime_sec,
                     ctime_nsec = excluded.ctime_nsec,
                     mtime_sec = excluded.mtime_sec,
                     mtime_nsec = excluded.mtime_nsec",
                params![
                    object.spec.resource_id,
                    live.creator_bundle,
                    spec_hash,
                    live.descriptor_digest,
                    object.spec.capacity_bytes as i64,
                    bytes as i64,
                    content_sha256,
                    durable,
                    stamp.changed.0,
                    stamp.changed.1,
                    stamp.modified.0,
                    stamp.modified.1,
                ],
            )?;
            tx.commit()?;
        }
    }

    catalog.verified_digests.entries.borrow_mut().insert(
        object.spec.resource_id.clone(),
        VolatileProof {
            bundle_digest: live.creator_bundle,
            spec_digest: spec_hash,
            descriptor_digest: live.descriptor_digest,
            capacity_bytes: object.spec.capacity_bytes,
            file_bytes: bytes,
            content_sha256: content_sha256.to_owned(),
            backing_identity: expected_identity,
            durable_identity: live_durable,
            mount_id: live_mount,
            stamp,
        },
    );
    Ok(())
}

/// Best-effort recording of a freshly hashed disk after verifying its live FD
/// still matches the exact stamp captured during hashing.
pub(crate) fn record_if_unchanged(
    catalog: &Catalog,
    objects: &File,
    resource_id: &str,
    bundle_digest: &str,
    expected_stamp: &DiskStamp,
    bytes: u64,
    content_sha256: &str,
) {
    let Ok(closure) = catalog.block_closure(resource_id) else {
        return;
    };
    let Some(object) = closure.into_iter().next() else {
        return;
    };
    let Ok(file) = blocks::open_object(objects, &object, false) else {
        return;
    };
    let Ok(live_stamp) = statepoint_store::file_stamp(&file) else {
        return;
    };
    if &live_stamp != expected_stamp {
        return;
    }
    let _ = record(
        catalog,
        objects,
        &object,
        &file,
        bundle_digest,
        bytes,
        content_sha256,
        false,
    );
}

pub(crate) fn record_all(
    catalog: &Catalog,
    objects: &File,
    bundle_digest: &str,
    proofs: &[VerifiedDigest],
) {
    for proof in proofs {
        record_if_unchanged(
            catalog,
            objects,
            &proof.resource_id,
            bundle_digest,
            &proof.stamp,
            proof.bytes,
            &proof.digest,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::Catalog;
    use std::fs::{self, OpenOptions, Permissions};
    use std::os::unix::fs::{FileExt, PermissionsExt};

    fn setup_catalog(dir: &std::path::Path, bundle: &str) -> (Catalog, File, BlockObject, String) {
        let catalog = Catalog::open(&dir.join("catalog.sqlite"), "boot-1", "sess-1").unwrap();
        let objects_path = dir.join("objects");
        fs::create_dir(&objects_path).unwrap();
        let objects = File::open(&objects_path).unwrap();

        let exe_digest = format!("sha256:{}", "a".repeat(64));
        let req_digest = format!("sha256:{}", "b".repeat(64));
        catalog
            .db
            .execute(
                "INSERT INTO runtime_bundles VALUES (?, ?, 1)",
                params![bundle, exe_digest],
            )
            .unwrap();
        catalog
            .db
            .execute(
                "INSERT INTO operations VALUES ('op-import','catalog',?,'deep','template',?,0,NULL,'COMPLETED','NONE',1)",
                params![req_digest, bundle],
            )
            .unwrap();

        let payload = vec![0x5au8; 4096];
        let content_digest = format!("sha256:{:x}", Sha256::digest(&payload));
        let src_path = dir.join("source.raw");
        fs::write(&src_path, &payload).unwrap();
        let src = File::open(&src_path).unwrap();
        let spec = BlockSpec {
            resource_id: "root-gen".into(),
            capacity_bytes: 4096,
            volume_id: None,
            backing_id: None,
            content_sha256: Some(content_digest.clone()),
            sealed: false,
        };
        catalog.begin_block("op-import", &spec).unwrap();
        let object = blocks::materialize(&objects, "op-import", spec, Some(src.into()), None).unwrap();
        let mut catalog = catalog;
        catalog.commit_block("op-import", &object).unwrap();
        (catalog, objects, object, content_digest)
    }

    #[test]
    fn digest_proof_requires_exact_bindings_and_falls_back_on_any_violation() {
        let temp = tempfile::tempdir().unwrap();
        let bundle = format!("sha256:{}", "1".repeat(64));
        let other_bundle = format!("sha256:{}", "2".repeat(64));
        let (catalog, objects, object, content_digest) = setup_catalog(temp.path(), &bundle);

        let file = blocks::open_object(&objects, &object, false).unwrap();
        // Proof missing before record -> falls back (None).
        assert!(lookup(&catalog, &objects, &object, &file, &bundle).unwrap().is_none());

        // Record proof and verify exact hit.
        record(&catalog, &objects, &object, &file, &bundle, 4096, &content_digest, false).unwrap();
        let hit = lookup(&catalog, &objects, &object, &file, &bundle).unwrap().unwrap();
        assert_eq!(hit.bytes, 4096);
        assert_eq!(hit.digest, content_digest);

        // An unregistered bundle cannot reuse a proof.
        assert!(lookup(&catalog, &objects, &object, &file, &other_bundle).unwrap().is_none());

        // Changed spec/capacity -> falls back (None).
        let mut wrong_cap = object.clone();
        wrong_cap.spec.capacity_bytes = 8192;
        assert!(lookup(&catalog, &objects, &wrong_cap, &file, &bundle).unwrap().is_none());

        // Mutable spec -> falls back (None).
        let mut mutable = object.clone();
        mutable.spec.volume_id = Some("vol-1".into());
        assert!(lookup(&catalog, &objects, &mutable, &file, &bundle).unwrap().is_none());

        // Active volume_heads row -> falls back (None).
        catalog
            .db
            .execute(
                "INSERT INTO volume_heads VALUES ('vol-active','root-gen',?)",
                [&object.backing_identity],
            )
            .unwrap();
        assert!(lookup(&catalog, &objects, &object, &file, &bundle).unwrap().is_none());
        catalog
            .db
            .execute("DELETE FROM volume_heads WHERE volume_id='vol-active'", [])
            .unwrap();
        assert!(lookup(&catalog, &objects, &object, &file, &bundle).unwrap().is_some());

        // Active block_seal pin -> falls back (None).
        catalog
            .db
            .execute(
                "INSERT INTO root_refs VALUES ('block_seal','op-seal','root-gen','active',1,'op-import')",
                [],
            )
            .unwrap();
        assert!(lookup(&catalog, &objects, &object, &file, &bundle).unwrap().is_none());
        catalog
            .db
            .execute("DELETE FROM root_refs WHERE owner_kind='block_seal'", [])
            .unwrap();
        assert!(lookup(&catalog, &objects, &object, &file, &bundle).unwrap().is_some());

        // Resource state no longer available -> falls back (None).
        catalog
            .db
            .execute("UPDATE resources SET state='deleting' WHERE resource_id='root-gen'", [])
            .unwrap();
        assert!(lookup(&catalog, &objects, &object, &file, &bundle).unwrap().is_none());
        catalog
            .db
            .execute("UPDATE resources SET state='available' WHERE resource_id='root-gen'", [])
            .unwrap();
        assert!(lookup(&catalog, &objects, &object, &file, &bundle).unwrap().is_some());

        // Simulated Worker restart: volatile cache cleared.
        // On ext4/btrfs (handle-v1:), durable SQLite proof still hits;
        // on non-durable fs (tmpfs), no SQLite row was stored -> falls back (None).
        let is_durable = backing_identity::durable(&file).unwrap().is_some();
        catalog.verified_digests.clear();
        let after_restart = lookup(&catalog, &objects, &object, &file, &bundle).unwrap();
        assert_eq!(after_restart.is_some(), is_durable);

        // Deleting SQLite durable row forces fallback even on durable fs.
        catalog.db.execute("DELETE FROM verified_block_digests", []).unwrap();
        assert!(lookup(&catalog, &objects, &object, &file, &bundle).unwrap().is_none());

        // Re-record and verify hard-link (nlink > 1) invalidates proof.
        record(&catalog, &objects, &object, &file, &bundle, 4096, &content_digest, false).unwrap();
        assert!(lookup(&catalog, &objects, &object, &file, &bundle).unwrap().is_some());
        let data_path = temp.path().join("objects/root-gen/data");
        let extra_link = temp.path().join("extra-link");
        fs::hard_link(&data_path, &extra_link).unwrap();
        assert!(lookup(&catalog, &objects, &object, &file, &bundle).unwrap().is_none());
        fs::remove_file(&extra_link).unwrap();
        // Removing the hard link changed ctime too, so re-record before testing in-place tamper.
        assert!(lookup(&catalog, &objects, &object, &file, &bundle).unwrap().is_none());
        record(&catalog, &objects, &object, &file, &bundle, 4096, &content_digest, false).unwrap();
        assert!(lookup(&catalog, &objects, &object, &file, &bundle).unwrap().is_some());

        // Test in-place tamper (chmod 600 -> write -> chmod 400).
        fs::set_permissions(&data_path, Permissions::from_mode(0o600)).unwrap();
        let writable = OpenOptions::new().read(true).write(true).open(&data_path).unwrap();
        writable.write_all_at(b"TAMPER", 0).unwrap();
        drop(writable);
        fs::set_permissions(&data_path, Permissions::from_mode(0o400)).unwrap();
        let reopened = blocks::open_object(&objects, &object, false).unwrap();
        // ctime/mtime changed -> BOTH Tier A and Tier B reject and force full SHA fallback!
        assert!(lookup(&catalog, &objects, &object, &reopened, &bundle).unwrap().is_none());
    }

    #[test]
    fn upgraded_bundle_uses_the_import_proof_for_capture_and_restore() {
        let temp = tempfile::tempdir().unwrap();
        let original = format!("sha256:{}", "1".repeat(64));
        let current = format!("sha256:{}", "2".repeat(64));
        let (catalog, objects, root, digest) = setup_catalog(temp.path(), &original);
        catalog.register_bundle(&current, &format!("sha256:{}", "c".repeat(64))).unwrap();
        let file = blocks::open_object(&objects, &root, false).unwrap();
        record(&catalog, &objects, &root, &file, &original, 4096, &digest, false).unwrap();
        let ids = [root.spec.resource_id.clone()];
        let (_, capture) = crate::statepoint_capture::open_disks_verified(&catalog, &objects, &ids, &current).unwrap();
        let (_, _, restore) = crate::statepoint_capture::open_restore_disks(&catalog, &objects, &ids, &current).unwrap();
        assert_eq!(capture[&ids[0]].digest, digest);
        assert_eq!(restore[&ids[0]], capture[&ids[0]]);

        // A full verification by the new reader can repair a missing proof,
        // without changing the bundle recorded as the owner of the proof.
        catalog.verified_digests.clear();
        catalog.db.execute("DELETE FROM verified_block_digests", []).unwrap();
        assert!(lookup(&catalog, &objects, &root, &file, &current).unwrap().is_none());
        record_all(&catalog, &objects, &current, &[capture[&ids[0]].clone()]);
        assert!(lookup(&catalog, &objects, &root, &file, &original).unwrap().is_some());
        assert!(lookup(&catalog, &objects, &root, &file, &current).unwrap().is_some());
        catalog.verified_digests.clear();
        let durable = backing_identity::durable(&file).unwrap().is_some();
        assert_eq!(lookup(&catalog, &objects, &root, &file, &current).unwrap().is_some(), durable);
        if durable {
            catalog.db.execute("UPDATE verified_block_digests SET bundle_digest=?", [&current]).unwrap();
            assert!(lookup(&catalog, &objects, &root, &file, &current).unwrap().is_none());
        }

        // A sealed machine disk with the same bytes has no imported content
        // pin. Its proof remains usable only by its own bundle.
        let mut sealed = root;
        sealed.spec.volume_id = Some("machine-volume".into());
        sealed.spec.content_sha256 = None;
        sealed.spec.sealed = true;
        catalog.db.execute(
            "UPDATE managed_blocks SET spec_json=? WHERE resource_id=?",
            params![serde_json::to_string(&sealed.spec).unwrap(), ids[0]],
        ).unwrap();
        record(&catalog, &objects, &sealed, &file, &original, 4096, &digest, false).unwrap();
        assert!(lookup(&catalog, &objects, &sealed, &file, &original).unwrap().is_some());
        assert!(lookup(&catalog, &objects, &sealed, &file, &current).unwrap().is_none());
    }

    #[test]
    fn sqlite_schema_rejects_legacy_inode_identity_in_verified_block_digests() {
        let temp = tempfile::tempdir().unwrap();
        let bundle = format!("sha256:{}", "3".repeat(64));
        let (catalog, _, _, content_digest) = setup_catalog(temp.path(), &bundle);
        let err = catalog
            .db
            .execute(
                "INSERT INTO verified_block_digests VALUES ('root-gen', ?, 'sha256:aa', 'sha256:bb', 4096, 4096, ?, 'inode:1:2', 1, 0, 1, 0)",
                params![bundle, content_digest],
            )
            .unwrap_err();
        assert!(err.to_string().contains("CHECK constraint failed"), "{err}");
    }
}
