//! Enroll an already transferred immutable disk closure in a running Worker.

use crate::backup_closure::{self, Manifest};
use crate::blocks::{self, BlockObject, BlockSpec};
use crate::bulk_work::{self, Cancel, Job};
use crate::catalog::Catalog;
use crate::ipc::{Fault, Request, Result, valid_digest, valid_id};
use crate::statepoint_store::{self, DiskStamp};
use crate::verified_digests::{self, VerifiedDigest};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Seek, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[path = "disk_closure_receive.rs"]
mod receive;

pub(crate) const KIND: &str = "disk_closure_import";
pub(crate) const STREAM_ROLE: &str = "migration_closure_stream";
const PENDING_PIN: &str = "disk_closure_pending";

#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Import {
    import_id: String,
    closure_digest: String,
    worker_manifest_digest: String,
    state_reader_id: String,
    generation_ids: Vec<String>,
    bundle_manifest: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    import_id: String,
    closure_digest: String,
    worker_manifest_digest: String,
}

fn invalid(message: impl ToString) -> Fault {
    Fault::new("E_BACKUP_CLOSURE_INVALID", message.to_string())
}

fn conflict(message: &str) -> Fault {
    Fault::new("E_IDEMPOTENCY_CONFLICT", message)
}

fn attempt_digest(closure: &str, native: &str) -> String {
    format!("sha256:{:x}", Sha256::digest(format!("{closure}:{native}")))
}

fn bundle<'a>(catalog: &Catalog, request: &'a Request) -> Result<(&'a str, String)> {
    let id = request
        .bundle_digest
        .as_deref()
        .filter(|id| valid_digest(id) && request.route_id.as_deref() == Some("deep"))
        .ok_or_else(|| Fault::invalid("disk closure requires the registered deep RuntimeBundle"))?;
    Ok((id, catalog.bundle(id)?))
}

fn ordered_blocks<'a>(
    manifest: &'a Manifest,
    generations: &[String],
    migration: bool,
) -> Result<Vec<&'a BlockSpec>> {
    let mut ordered = Vec::new();
    let mut visited = std::collections::BTreeMap::new();
    if manifest.generations != generations
        || (if migration {manifest.captures.len() != 1} else {!manifest.captures.is_empty()})
        || manifest.blocks.len() > backup_closure::MAX_CLOSURE
        || (!migration && manifest.members.len() != manifest.blocks.len())
        || manifest.block_digests.len() != manifest.blocks.len()
    {
        return Err(invalid("expected an exact disk-only closure"));
    }
    for root in generations {
        let mut chain = Vec::new();
        let mut seen = BTreeSet::new();
        let mut current = Some(root.as_str());
        let mut depth = 0;
        while let Some(id) = current {
            if let Some(known) = visited.get(id) {
                depth = *known;
                break;
            }
            if !valid_id(id) || !seen.insert(id) || seen.len() > 64 {
                return Err(invalid("invalid immutable disk ancestry"));
            }
            let spec = manifest
                .blocks
                .get(id)
                .ok_or_else(|| invalid("missing disk ancestor"))?;
            if spec.resource_id != id
                || spec.mutable()
                || spec.capacity_bytes == 0
                || spec.capacity_bytes > i64::MAX as u64
                || spec.capacity_bytes % 512 != 0
                || spec.volume_id.as_deref().is_some_and(|id| !valid_id(id))
                || !manifest
                    .block_digests
                    .get(id)
                    .is_some_and(|value| valid_digest(value))
            {
                return Err(invalid("invalid immutable block descriptor"));
            }
            let bytes = manifest
                .members
                .get(&format!("blocks/{id}/data"))
                .ok_or_else(|| invalid("missing immutable disk member"))?;
            if *bytes == 0
                || *bytes > i64::MAX as u64
                || (spec.backing_id.is_none() && *bytes != spec.capacity_bytes)
                || spec
                    .content_sha256
                    .as_ref()
                    .is_some_and(|value| value != &manifest.block_digests[id])
            {
                return Err(invalid("invalid immutable disk member length or digest"));
            }
            if let Some(parent) = &spec.backing_id {
                if manifest
                    .blocks
                    .get(parent)
                    .is_none_or(|backing| backing.capacity_bytes != spec.capacity_bytes)
                {
                    return Err(invalid("disk and backing capacities differ"));
                }
            }
            chain.push(spec);
            current = spec.backing_id.as_deref();
        }
        if chain.len() + depth > 64 {
            return Err(invalid(
                "immutable disk ancestry exceeds its supported depth",
            ));
        }
        for spec in chain.into_iter().rev() {
            depth += 1;
            visited.insert(spec.resource_id.as_str(), depth);
            ordered.push(spec);
        }
    }
    if ordered.len() != manifest.blocks.len() {
        return Err(invalid("closure contains unrelated disk members"));
    }
    Ok(ordered)
}

fn verify_bytes(
    mut source: File,
    mut output: Option<&File>,
    bytes: u64,
    digest: &str,
    cancel: &Cancel,
) -> Result<u64> {
    if source.metadata().map_err(invalid)?.len() != bytes {
        return Err(invalid("disk member length changed"));
    }
    let (mut remaining, mut written) = (bytes, 0);
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 20];
    while remaining > 0 {
        cancel.check().map_err(invalid)?;
        let size = remaining.min(buffer.len() as u64) as usize;
        let chunk = &mut buffer[..size];
        source.read_exact(chunk).map_err(invalid)?;
        hasher.update(&*chunk);
        if let Some(output) = &mut output {
            if chunk.iter().all(|byte| *byte == 0) {
                output
                    .seek(io::SeekFrom::Current(size as i64))
                    .map_err(invalid)?;
            } else {
                crate::admission::require_storage_write(output, size as u64)?;
                output.write_all(chunk).map_err(invalid)?;
                written += size as u64;
            }
        }
        remaining -= size as u64;
    }
    cancel.check().map_err(invalid)?;
    if source.read(&mut [0]).map_err(invalid)? != 0
        || format!("sha256:{:x}", hasher.finalize()) != digest
    {
        return Err(invalid("disk member digest changed"));
    }
    if let Some(output) = output {
        output.set_len(bytes).map_err(invalid)?;
        output
            .set_permissions(Permissions::from_mode(0o400))
            .map_err(invalid)?;
        output.sync_all().map_err(invalid)?;
    }
    Ok(written)
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct MigrationCapture {
    pub points: PathBuf,
    pub capture_id: String,
    pub operation_id: String,
    pub manifest_digest: String,
    pub source: crate::ipc::Expected,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Migration {
    Target { import_json: String, capture: Option<MigrationCapture> },
    Template { migration_id: String, import_json: String, root: TemplateRoot },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct TemplateRoot {
    pub id: String,
    pub digest: String,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sealed: bool,
}

impl TemplateRoot {
    pub(crate) fn matches(&self, spec: &BlockSpec) -> bool {
        spec.resource_id == self.id
            && !spec.mutable()
            && spec.backing_id.is_none()
            && spec.volume_id.is_none()
            && spec.capacity_bytes == self.bytes
            && spec.content_sha256.as_ref() == Some(&self.digest)
            && spec.sealed == self.sealed
    }

    fn verify(&self, manifest: &Manifest, import_id: &str) -> Result<()> {
        if manifest.backup_id != import_id || manifest.blocks.len() != 1
            || manifest.generations.as_slice() != [self.id.as_str()]
            || !manifest.blocks.get(&self.id).is_some_and(|block| self.matches(block))
            || manifest.block_digests.get(&self.id) != Some(&self.digest)
            || manifest.members.get(&format!("blocks/{}/data", self.id)) != Some(&self.bytes)
        {
            return Err(invalid("prewarm closure differs from source inspection"));
        }
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct Actor {
    wake: Option<crate::capture_wake::Wake>,
    intake: Option<PathBuf>,
    precopy: Option<crate::machine_migration::precopy::TargetPrecopyStore>,
    receiving: Option<Receiving>,
    copying: Option<Copying>,
    cleaning: Option<Cleaning>,
    copy_failure: Option<(String, Fault)>,
    release_failure: Option<(String, Fault)>,
}

struct Receiving {
    id: String,
    digest: String,
    bundle: String,
    state: ReceiveState,
}

enum ReceiveState {
    Reading(Job<receive::Received>),
    Finished(Instant, Result<receive::Received>),
}

impl Receiving {
    fn update(&mut self) {
        if let ReceiveState::Reading(job) = &self.state {
            if let Some(result) = job.poll() {
                self.state = ReceiveState::Finished(Instant::now(), result);
            }
        }
    }
}

struct Archive {
    directory: File,
    received: Option<receive::Received>,
}

struct Copying {
    input: Import,
    bundle: String,
    migration: Option<Migration>,
    existing_count: usize,
    job: Job<Prepared>,
}

struct Cleaning {
    id: String,
    operation: String,
    job: Option<Job<()>>,
}

struct Prepared {
    objects: Vec<BlockObject>,
    verified_to_record: Vec<VerifiedDigest>,
    capture: Option<(Manifest, VerifiedStatePoint)>,
}

pub(crate) struct ImportedStatePoint {
    pub migration_id: String,
    pub verified: VerifiedStatePoint,
}

pub(crate) struct VerifiedStatePoint {
    pub manifest: statepoint_store::Manifest,
    pub manifest_digest: String,
    pub checkpoint: File,
    pub ram: File,
    pub disks: BTreeMap<String, DiskStamp>,
}

struct Plan {
    archive: Archive,
    objects: File,
    manifest: Manifest,
    existing: Vec<BlockObject>,
    verified_existing: BTreeMap<String, VerifiedDigest>,
    incoming: Vec<BlockSpec>,
    operation: String,
    migration: Option<MigrationCapture>,
}

impl Plan {
    fn execute(self, cancel: &Cancel) -> Result<Prepared> {
        let mut verified_to_record = Vec::new();
        let mut verified_for_capture = self.verified_existing.clone();
        if self.migration.is_none() {
            let (mut hashed_count, mut hashed_bytes, mut reused_count, mut reused_bytes) =
                (0usize, 0u64, 0usize, 0u64);
            for object in &self.existing {
                cancel.check().map_err(invalid)?;
                let id = &object.spec.resource_id;
                let bytes = self.manifest.members[&format!("blocks/{id}/data")];
                let digest = &self.manifest.block_digests[id];
                let file = blocks::open_object(&self.objects, object, false)?;
                let reused = self
                    .verified_existing
                    .get(id)
                    .is_some_and(|proof| {
                        proof.bytes == bytes
                            && proof.digest == *digest
                            && statepoint_store::file_stamp(&file)
                                .is_ok_and(|live| live == proof.stamp)
                    });
                if reused {
                    reused_count += 1;
                    reused_bytes = reused_bytes.saturating_add(bytes);
                    continue;
                }
                let before = statepoint_store::file_stamp(&file).map_err(invalid)?;
                verify_bytes(file, None, bytes, digest, cancel)?;
                let reopened = blocks::open_object(&self.objects, object, false)?;
                let after = statepoint_store::file_stamp(&reopened).map_err(invalid)?;
                if before != after {
                    return Err(invalid("existing disk changed during verification"));
                }
                hashed_count += 1;
                hashed_bytes = hashed_bytes.saturating_add(bytes);
                verified_to_record.push(VerifiedDigest {
                    resource_id: id.clone(),
                    bytes,
                    digest: digest.clone(),
                    stamp: after,
                });
            }
            if !self.existing.is_empty() {
                eprintln!(
                    "resourced existing_block_digests hashed_count={hashed_count} hashed_bytes={hashed_bytes} reused_count={reused_count} reused_bytes={reused_bytes}",
                );
            }
        }
        let (mut disk_copy, mut disk_moves) = (0, 0);
        let mut prepared = Vec::new();
        for spec in self.incoming {
            cancel.check().map_err(invalid)?;
            let name = format!("blocks/{}/data", spec.resource_id);
            let bytes = self.manifest.members[&name];
            let digest = &self.manifest.block_digests[&spec.resource_id];
            let (object, verified_stamp) = if let Some(published) = blocks::read_published(&self.objects, &spec)? {
                let file = blocks::open_object(&self.objects, &published, false)?;
                let before = statepoint_store::file_stamp(&file).map_err(invalid)?;
                verify_bytes(file, None, bytes, digest, cancel)?;
                // Re-sync the parent after replay of a pre-catalog publication.
                self.objects.sync_all().map_err(invalid)?;
                let reopened = blocks::open_object(&self.objects, &published, false)?;
                let after = statepoint_store::file_stamp(&reopened).map_err(invalid)?;
                (published, (before == after).then_some(after))
            } else if let Some((object, post_stamp)) = adopt_block(&self.archive, &self.objects, &self.operation, &spec, &name, bytes, digest)? {
                disk_moves += 1;
                let stamp = post_stamp.filter(|expected| {
                    blocks::open_object(&self.objects, &object, false)
                        .ok()
                        .and_then(|file| statepoint_store::file_stamp(&file).ok())
                        .is_some_and(|live| live == *expected)
                });
                (object, stamp)
            } else {
                let file = backup_closure::open_member(&self.archive.directory, &name).map_err(invalid)?;
                let object = blocks::materialize_with(&self.objects, &self.operation, spec, |_, data| {
                    disk_copy += verify_bytes(file, Some(data), bytes, digest, cancel)?;
                    Ok(())
                })?;
                let stamp = blocks::open_object(&self.objects, &object, false)
                    .ok()
                    .and_then(|file| statepoint_store::file_stamp(&file).ok());
                (object, stamp)
            };
            if let Some(stamp) = verified_stamp {
                let proof = VerifiedDigest {
                    resource_id: object.spec.resource_id.clone(),
                    bytes,
                    digest: digest.clone(),
                    stamp,
                };
                verified_for_capture.insert(object.spec.resource_id.clone(), proof.clone());
                verified_to_record.push(proof);
            }
            prepared.push(object);
        }
        let (mut point_copy, mut point_moved) = (0, false);
        let capture = if let Some(migration) = &self.migration {
            let disks = self
                .existing
                .iter()
                .chain(&prepared)
                .map(|object| {
                    Ok((
                        object.spec.resource_id.clone(),
                        blocks::open_object(&self.objects, object, false)?,
                    ))
                })
                .collect::<Result<BTreeMap<_, _>>>()?;
            let (verified, copied, moved, computed) = publish_capture(
                &self.archive,
                &self.manifest,
                &migration.points,
                disks,
                &verified_for_capture,
                cancel,
            )?;
            for item in computed {
                verified_to_record.push(VerifiedDigest {
                    resource_id: item.resource_id,
                    bytes: item.bytes,
                    digest: item.digest,
                    stamp: item.stamp,
                });
            }
            point_copy = copied;
            point_moved = moved;
            Some((self.manifest, verified))
        } else {
            None
        };
        cancel.check().map_err(invalid)?;
        if self.migration.is_some() || self.archive.received.is_some() {
            eprintln!(
                "resourced migration closure import transport={} receive_write_bytes={} block_copy_write_bytes={} point_copy_write_bytes={} moved_blocks={} moved_point={}",
                if self.archive.received.is_some() { "stream" } else { "directory" },
                self.archive.received.as_ref().map_or(0, |received| received.written),
                disk_copy, point_copy, disk_moves, point_moved,
            );
        }
        Ok(Prepared {
            objects: prepared,
            verified_to_record,
            capture,
        })
    }
}

fn adopt_block(
    archive: &Archive,
    objects: &File,
    operation: &str,
    spec: &BlockSpec,
    member: &str,
    bytes: u64,
    digest: &str,
) -> Result<Option<(BlockObject, Option<DiskStamp>)>> {
    let Some(received) = &archive.received else { return Ok(None) };
    let Some(expected_stamp) = received.verified_stamp(member, bytes, digest) else {
        return Err(invalid("received disk differs from its native closure digest"));
    };
    let source = File::open(received.path().join("blocks").join(&spec.resource_id)).map_err(invalid)?;
    blocks::adopt_received(objects, operation, spec, &source, Some(expected_stamp))
}

fn identity(input: &Import) -> String {
    attempt_digest(&input.closure_digest, &input.worker_manifest_digest)
}

fn imported(input: &Import) -> Value {
    json!({"import_id":input.import_id,"closure_digest":input.closure_digest,
        "generation_ids":input.generation_ids,"phase":"imported"})
}

fn verify_migration(catalog: &Catalog, id: &str, migration: Option<&Migration>) -> Result<()> {
    if let Some(Migration::Template { migration_id, import_json, .. }) = migration {
        let scoped: bool = catalog.db.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM machine_migration_prewarms w JOIN machine_migrations m USING(migration_id)
                WHERE w.migration_id=? AND w.import_json=? AND w.reserved_until>unixepoch()
                    AND m.side='target' AND m.state='reserved' AND m.decision_json IS NULL
            )",
            params![migration_id, import_json], |row| row.get(0),
        )?;
        return if scoped { Ok(()) } else { Err(conflict("prewarm import lost its migration scope")) };
    }
    let local: Option<(String, Option<String>, Option<String>)> = catalog
        .db
        .query_row(
            "SELECT state,import_json,decision_json FROM machine_migrations
         WHERE migration_id=? AND side='target'",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    match (migration, local) {
        (None, None) => Ok(()),
        (Some(Migration::Target { import_json, .. }), Some((phase, Some(intent), None)))
            if phase == "importing" && *import_json == intent =>
        {
            Ok(())
        }
        _ => Err(conflict(
            "disk closure import lost its exact target migration scope",
        )),
    }
}

fn plan(
    catalog: &mut Catalog,
    objects: &File,
    input: &Import,
    bundle: &str,
    operation: String,
    archive: Archive,
    manifest: Manifest,
    layers: &[BlockSpec],
    migration: Option<MigrationCapture>,
) -> Result<Plan> {
    let mut existing = Vec::new();
    let mut incoming = Vec::new();
    for spec in layers {
        let id = &spec.resource_id;
        if let Some((owner, prior, identity)) = catalog.block_intent(id)? {
            if prior != *spec || (identity.is_none() && owner != operation) {
                return Err(conflict(
                    "disk generation is already registered with different content",
                ));
            }
            if let Some(identity) = identity {
                existing.push(catalog.block_object(prior, identity)?);
            } else {
                incoming.push(spec.clone());
            }
        } else {
            match catalog.resource(id) {
                Ok(_) => {
                    return Err(conflict(
                        "disk generation conflicts with an existing resource",
                    ));
                }
                Err(error) if error.code == "E_NOT_FOUND" => (),
                Err(error) => return Err(error),
            }
            incoming.push(spec.clone());
        }
    }
    // A StatePoint import can omit an advertised immutable template root
    // from the stage. If that root disappeared before the pending pins were
    // installed, let the Controller retry the same closure with all bytes.
    if migration.is_some() {
        for spec in &incoming {
            if spec.content_sha256.is_some()
                && spec.backing_id.is_none()
                && spec.volume_id.is_none()
                && backup_closure::open_member(&archive.directory, &format!("blocks/{}/data", spec.resource_id))
                    .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
            {
                return Err(Fault::new(
                    "E_MIGRATION_TEMPLATE_ROOT_UNAVAILABLE",
                    "the staged closure omitted a template root that is no longer local",
                ));
            }
        }
    }
    let mut verified_existing = BTreeMap::new();
    for object in &existing {
        if let Ok(file) = blocks::open_object(objects, object, false) {
            if let Some(proof) = verified_digests::lookup(catalog, objects, object, &file, bundle)? {
                verified_existing.insert(object.spec.resource_id.clone(), proof);
            }
        }
    }
    let objects = objects.try_clone().map_err(invalid)?;
    let tx = catalog
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
        "INSERT OR IGNORE INTO operations VALUES(?, ?, ?, 'deep', ?, ?, 0, NULL, 'NEW', 'NONE', 1)",
        params![operation, KIND, identity(input), input.import_id, bundle],
    )?;
    bulk_work::hold_immutable(
        &tx,
        PENDING_PIN,
        &input.import_id,
        &operation,
        existing.iter().map(|object| &object.spec.resource_id),
    )?;
    for spec in &incoming {
        tx.execute(
            "INSERT OR IGNORE INTO managed_blocks VALUES(?,?,?,NULL)",
            params![
                spec.resource_id,
                operation,
                serde_json::to_string(spec).map_err(invalid)?
            ],
        )?;
    }
    tx.commit()?;
    Ok(Plan {
        archive,
        objects,
        manifest,
        existing,
        verified_existing,
        incoming,
        operation,
        migration,
    })
}

fn publish(
    catalog: &mut Catalog,
    objects: &File,
    copy: &Copying,
    op: &str,
    prepared: Prepared,
) -> Result<Option<ImportedStatePoint>> {
    let input = &copy.input;
    catalog.ready()?;
    verify_migration(catalog, &input.import_id, copy.migration.as_ref())?;
    let tx = catalog.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    bulk_work::verify_pins(&tx, PENDING_PIN, &input.import_id, op, copy.existing_count)?;
    let applied = tx.execute(
        "UPDATE operations SET phase='COMPLETED',revision=revision+1
         WHERE operation_id=? AND kind=? AND bundle_digest=? AND request_digest=?
           AND phase='NEW' AND decision='NONE'",
        params![op, KIND, copy.bundle, identity(input)],
    )?;
    if applied != 1 {
        return Err(conflict("disk closure scope changed before publication"));
    }
    for object in &prepared.objects {
        let admitted: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM managed_blocks WHERE resource_id=? AND operation_id=?
                           AND spec_json=? AND backing_identity IS NULL)",
            params![
                object.spec.resource_id,
                op,
                serde_json::to_string(&object.spec).map_err(invalid)?
            ],
            |row| row.get(0),
        )?;
        if !admitted {
            return Err(conflict(
                "disk generation intent changed before publication",
            ));
        }
        blocks::publish_block_record(&tx, op, object)?;
    }
    bulk_work::hold_immutable(&tx, KIND, &input.import_id, op, &input.generation_ids)?;
    if let Some((manifest, _)) = &prepared.capture {
        let capture = &manifest.captures[0];
        crate::backup_import::capture(&tx, manifest, capture)?;
        // The captured frame is a migration staging root, owned by this attempt.
        tx.execute("DELETE FROM root_refs WHERE owner_kind='backup_import' AND owner_id=? AND resource_id=?",
            params![manifest.backup_id,capture.point.representation_id])?;
        bulk_work::hold_immutable(
            &tx,
            KIND,
            &input.import_id,
            op,
            [&capture.point.representation_id],
        )?;
    }
    if let Some(Migration::Target { import_json, .. }) = &copy.migration {
        let applied = tx.execute(
            "UPDATE machine_migrations SET state='imported'
             WHERE migration_id=? AND side='target' AND state='importing' AND import_json=?
               AND decision_json IS NULL",
            params![input.import_id, import_json],
        )?;
        if applied != 1 {
            return Err(conflict(
                "target migration changed before import publication",
            ));
        }
    }
    bulk_work::drop_pins(&tx, PENDING_PIN, &input.import_id)?;
    tx.commit()?;
    for proof in &prepared.verified_to_record {
        verified_digests::record_if_unchanged(
            catalog,
            objects,
            &proof.resource_id,
            &copy.bundle,
            &proof.stamp,
            proof.bytes,
            &proof.digest,
        );
    }
    Ok(prepared.capture.map(|(_, verified)| ImportedStatePoint {
        migration_id: input.import_id.clone(),
        verified,
    }))
}

impl Actor {
    pub(crate) fn with_intake(root: &Path, wake: crate::capture_wake::Wake) -> io::Result<Self> {
        receive::clear_interrupted(root)?;
        Ok(Self { intake: Some(root.to_owned()), wake: Some(wake), ..Self::default() })
    }

    pub(crate) fn set_precopy_store(
        &mut self,
        store: crate::machine_migration::precopy::TargetPrecopyStore,
    ) {
        self.precopy = Some(store);
    }

    pub(crate) fn active(&self) -> bool {
        self.receiving.is_some() || self.copying.is_some() || self.cleaning.is_some()
    }

    pub(crate) fn reap(
        &mut self,
        catalog: &mut Catalog,
        objects: &File,
    ) -> Option<ImportedStatePoint> {
        if let Some(receiving) = &mut self.receiving {
            receiving.update();
            if matches!(&receiving.state, ReceiveState::Finished(at, _) if at.elapsed() >= Duration::from_secs(60)) {
                self.receiving.take();
            }
        }
        let mut verified = None;
        if let Some(result) = self.copying.as_ref().and_then(|copy| copy.job.poll()) {
            let copy = self.copying.take().unwrap();
            let id = &copy.input.import_id;
            let op = crate::managed::key(id, KIND, 0);
            match result.and_then(|prepared| publish(catalog, objects, &copy, &op, prepared)) {
                Ok(published) => verified = published,
                Err(fault) => {
                    let cleanup = (|| {
                        let tx = catalog
                            .db
                            .transaction_with_behavior(TransactionBehavior::Immediate)?;
                        bulk_work::drop_pins(&tx, PENDING_PIN, id)?;
                        tx.commit()?;
                        Ok(())
                    })();
                    self.copy_failure = Some((op, cleanup.err().unwrap_or(fault)));
                }
            }
        }
        if self.copying.is_none() {
            if let Some(cleaning) = &mut self.cleaning {
                if let Some(result) = cleaning.reap(catalog, objects) {
                    let cleaning = self.cleaning.take().unwrap();
                    if let Err(fault) = result {
                        self.release_failure = Some((cleaning.operation, fault));
                    } else if self
                        .copy_failure
                        .as_ref()
                        .is_some_and(|(op, _)| *op == cleaning.operation)
                    {
                        self.copy_failure.take();
                    }
                }
            }
        }
        verified
    }

    pub(crate) fn copying(&self, id: &str) -> bool {
        self.receiving.as_ref().is_some_and(|op| op.id == id) || self.copying
            .as_ref()
            .is_some_and(|copy| copy.input.import_id == id)
    }

    pub(crate) fn receiving_stream(&self, id: &str) -> bool {
        self.receiving.as_ref().is_some_and(|op| {
            op.id == id && matches!(op.state, ReceiveState::Reading(_))
        })
    }

    fn archive(&mut self, descriptor: OwnedFd, stream: bool, input: &Import, bundle: &str) -> Result<Archive> {
        if let Some(receiving) = &mut self.receiving {
            if receiving.id != input.import_id || !stream {
                return Err(bulk_work::busy());
            }
            if receiving.bundle != bundle || receiving.digest != identity(input) {
                return Err(conflict("in-flight receive scope changed"));
            }
            receiving.update();
            if matches!(receiving.state, ReceiveState::Reading(_)) {
                return Err(bulk_work::deferred());
            }
            let Some(Receiving { state: ReceiveState::Finished(_, result), .. }) = self.receiving.take() else {
                unreachable!("the receiver just completed");
            };
            let received = result?;
            let directory = File::open(received.path()).map_err(invalid)?;
            return Ok(Archive { directory, received: Some(received) });
        }
        if stream {
            let root = self.intake.clone().ok_or_else(|| {
                Fault::new("E_CAPABILITY_UNSUPPORTED", "migration intake unavailable")
            })?;
            let socket = receive::socket(descriptor)?;
            let native_digest = input.worker_manifest_digest.clone();
            let import_id = input.import_id.clone();
            let precopy_store = self.precopy.clone();
            self.receiving = Some(Receiving {
                id: input.import_id.clone(),
                digest: identity(input),
                bundle: bundle.to_owned(),
                state: ReceiveState::Reading(Job::start_with_timeout("receive-migration", Duration::from_secs(3600), self.wake.clone(), move |cancel| {
                    receive::receive_with_precopy(
                        &root,
                        socket,
                        &native_digest,
                        cancel,
                        precopy_store.as_ref().map(|s| (import_id.as_str(), s)),
                    )
                })?),
            });
            return Err(bulk_work::deferred());
        }
        let directory = File::from(descriptor);
        let flags = unsafe { libc::fcntl(directory.as_raw_fd(), libc::F_GETFL) };
        if flags < 0
            || flags & (libc::O_ACCMODE | libc::O_PATH) != libc::O_RDONLY
            || !directory.metadata().map_err(invalid)?.is_dir()
        {
            return Err(Fault::invalid("disk closure requires a readable directory descriptor"));
        }
        Ok(Archive { directory, received: None })
    }

    pub(crate) fn import(
        &mut self,
        catalog: &mut Catalog,
        objects: &File,
        request: &Request,
        descriptors: Vec<OwnedFd>,
        migration: Option<Migration>,
    ) -> Result<Value> {
        let (bundle, executable) = bundle(catalog, request)?;
        let input: Import = request.payload()?;
        let generation_set: BTreeSet<_> = input.generation_ids.iter().collect();
        if !valid_id(&input.import_id)
            || !valid_digest(&input.closure_digest)
            || !valid_digest(&input.worker_manifest_digest)
            || generation_set.is_empty()
            || generation_set.len() != input.generation_ids.len()
            || generation_set.len() > backup_closure::MAX_CLOSURE
            || request.fd_table.len() != 1
            || descriptors.len() != 1
            || request.fd_table[0].resource_id != input.import_id
            || request.fd_table[0].role != if migration.is_some() { STREAM_ROLE } else { "closure_directory" }
        {
            return Err(Fault::invalid(
                "invalid disk closure import scope or descriptor",
            ));
        }
        verify_migration(catalog, &input.import_id, migration.as_ref())?;
        let op = crate::managed::key(&input.import_id, KIND, 0);
        let completed = match catalog.operation(&op) {
            Ok(previous)
                if previous.kind != KIND
                    || previous.bundle_digest != bundle
                    || previous.request_digest != identity(&input)
                    || previous.decision != "NONE" =>
            {
                return Err(conflict(
                    "disk closure import was released or its scope changed",
                ));
            }
            Ok(previous) => previous.phase == "COMPLETED",
            Err(error) if error.code == "E_NOT_FOUND" => false,
            Err(error) => return Err(error),
        };
        if completed && matches!(migration, Some(Migration::Template { .. })) {
            let tx = catalog.db.transaction_with_behavior(TransactionBehavior::Deferred)?;
            bulk_work::verify_pins(&tx, KIND, &input.import_id, &op, 1)?;
            return Ok(imported(&input));
        }
        if !completed {
            if let Some(copy) = &self.copying {
                if copy.input.import_id != input.import_id {
                    return Err(bulk_work::busy());
                }
                if copy.bundle != bundle || copy.input != input || copy.migration != migration {
                    return Err(conflict("in-flight import scope changed"));
                }
                return Err(bulk_work::deferred());
            }
            if self
                .copy_failure
                .as_ref()
                .is_some_and(|(failed, _)| *failed == op)
            {
                return Err(self.copy_failure.take().unwrap().1);
            }
            if self.cleaning.is_some() {
                return Err(bulk_work::busy());
            }
        }
        let executable = executable
            .strip_prefix("sha256:")
            .ok_or_else(|| invalid("invalid registered Worker hash"))?;
        let handshake =
            smolvm_runtime_protocol::handshake(input.bundle_manifest.clone(), executable)
                .map_err(invalid)?;
        if handshake.bundle_digest != bundle || handshake.state_reader_id != input.state_reader_id {
            return Err(Fault::new(
                "E_BUNDLE_UNAVAILABLE",
                "import requires the original Bundle and reader",
            ));
        }
        let stream = request.fd_table[0].role == STREAM_ROLE;
        let archive = self.archive(descriptors.into_iter().next().unwrap(), stream, &input, bundle)?;
        let (manifest, _) = backup_closure::load(
            &archive.directory,
            &input.worker_manifest_digest,
            bundle,
            &input.state_reader_id,
        )
        .map_err(invalid)?;
        if let Some(received) = &archive.received {
            received.check_manifest(&manifest)?;
        }
        let capture = match &migration {
            Some(Migration::Template { root, .. }) => {
                root.verify(&manifest, &input.import_id)?;
                None
            }
            Some(Migration::Target { capture, .. }) => capture.as_ref(),
            None => None,
        };
        let layers = ordered_blocks(&manifest, &input.generation_ids, capture.is_some())?
            .into_iter()
            .cloned()
            .collect::<Vec<_>>();
        if let Some(capture) = capture {
            let archived = &manifest.captures[0];
            if archived.commit_id != capture.operation_id
                || archived.manifest_digest != capture.manifest_digest
                || archived.point.capture_id != capture.capture_id
                || Some(&archived.point.incarnation_id) != capture.source.incarnation_id.as_ref()
                || archived.point.execution_epoch != capture.source.execution_epoch
                || archived.point.disk_generations != input.generation_ids
            {
                return Err(invalid(
                    "archive does not carry the ticket's final held StatePoint",
                ));
            }
        }
        if completed {
            let tx = catalog
                .db
                .transaction_with_behavior(TransactionBehavior::Deferred)?;
            let expect = input.generation_ids.len() + usize::from(capture.is_some());
            if bulk_work::verify_pins(&tx, KIND, &input.import_id, &op, expect).is_err() {
                return Err(conflict("disk closure import was released"));
            }
            return Ok(imported(&input));
        }
        catalog.ready()?;
        let plan = plan(
            catalog,
            objects,
            &input,
            bundle,
            op,
            archive,
            manifest,
            &layers,
            capture.cloned(),
        )?;
        let existing_count = plan.existing.len();
        self.copying = Some(Copying {
            input,
            bundle: bundle.to_owned(),
            migration,
            existing_count,
            job: Job::start_with_timeout("import-closure", bulk_work::MAX_AGE, self.wake.clone(), move |cancel| plan.execute(cancel))?,
        });
        Err(bulk_work::deferred())
    }
}

fn publish_capture(
    archive: &Archive,
    manifest: &Manifest,
    points: &std::path::Path,
    disks: BTreeMap<String, File>,
    verified_disks: &BTreeMap<String, VerifiedDigest>,
    cancel: &Cancel,
) -> Result<(VerifiedStatePoint, u64, bool, Vec<statepoint_store::ComputedDiskDigest>)> {
    let item = &manifest.captures[0];
    let representation = &item.point.representation_id;
    let prefix = format!("statepoints/{representation}/");
    let stage = tempfile::Builder::new().prefix(".migrate-point-").tempdir_in(points).map_err(invalid)?;
    let destination = points.join(representation);
    let existing = destination.exists();
    let moved = if existing { false } else { stage_received_point(archive, &prefix, manifest, stage.path(), representation)? };
    let mut copied = 0;
    if !existing && !moved {
        for (member, bytes) in manifest.members.iter().filter(|(name, _)| !name.starts_with("blocks/")) {
            cancel.check().map_err(invalid)?;
            let path = member.strip_prefix(&prefix).ok_or_else(|| invalid("unexpected migration StatePoint member"))?;
            // The backup member reader validates every relative component and
            // refuses symlinks. Check it before creating the destination path.
            let source = backup_closure::open_member(&archive.directory, member).map_err(invalid)?;
            let target = stage.path().join(representation).join(path);
            fs::create_dir_all(target.parent().ok_or_else(|| invalid("missing StatePoint member directory"))?).map_err(invalid)?;
            let output = OpenOptions::new().write(true).create_new(true).mode(0o400).open(target).map_err(invalid)?;
            if source.metadata().map_err(invalid)?.len() != *bytes {
                return Err(invalid("StatePoint member length changed"));
            }
            crate::admission::require_storage_write(&output, *bytes)?;
            // The StatePoint reader verifies the manifest, exact chunk digests,
            // checkpoint, RAM, and immutable disk hashes before catalog publication.
            let mut source = cancel.reader(source.take(bytes.saturating_add(1)));
            if io::copy(&mut source, &mut &output).map_err(invalid)? != *bytes {
                return Err(invalid("StatePoint member changed during transfer"));
            }
            copied += *bytes;
            output.sync_all().map_err(invalid)?;
        }
    }
    let root = if existing { points } else { stage.path() };
    let stored = statepoint_store::read(root, &item.point, &manifest.bundle_digest, &item.commit_id)
        .map_err(invalid)?;
    let manifest_digest = stored.digest().map_err(invalid)?;
    if stored.is_local() || manifest_digest != item.manifest_digest {
        return Err(invalid("imported capture does not match the final StatePoint digest"));
    }
    let closure_disks = manifest.block_digests.iter().map(|(id, digest)| {
        (id.as_str(), digest.as_str(), manifest.members[&format!("blocks/{id}/data")])
    });
    if !stored.disk_hashes().eq(closure_disks) {
        return Err(invalid("StatePoint disk digests differ from the migration closure"));
    }
    // Verify both manifests in one pass over the immutable objects that
    // will back the launch, including any omitted during transport.
    let stamps = statepoint_store::disk_stamps(&disks).map_err(invalid)?;
    let inputs = disks.iter().map(|(id, file)| {
        file.try_clone().map(|fd| (id.clone(), fd))
    }).collect::<io::Result<_>>().map_err(invalid)?;
    let start = Instant::now();
    let (checkpoint, ram, computed) = statepoint_store::materialize_in_verified(
        root,
        &stored,
        inputs,
        stage.path(),
        cancel,
        verified_disks,
        "import",
    )
    .map_err(invalid)?;
    if statepoint_store::disk_stamps(&disks).map_err(invalid)? != stamps {
        return Err(invalid("immutable StatePoint disk changed during import verification"));
    }
    eprintln!(
        "resourced statepoint materialized capture={} stage=import duration_us={} disk_bytes={} ram_bytes={}",
        item.point.capture_id, start.elapsed().as_micros(),
        stored.disk_hash_bytes(), item.point.memory_bytes().map_err(invalid)?,
    );
    cancel.check().map_err(invalid)?;
    if !existing {
        let from = stage.path().join(representation);
        if moved {
            archive.received.as_ref().expect("moved received StatePoint")
                .sync_adopted_chunks(&prefix, &from, cancel)?;
        }
        backup_closure::sync_directories(&from).map_err(invalid)?;
        fs::rename(from, &destination).map_err(invalid)?;
        File::open(points).and_then(|file| file.sync_all()).map_err(invalid)?;
    }
    Ok((
        VerifiedStatePoint { manifest: stored, manifest_digest, checkpoint, ram, disks: stamps },
        copied,
        moved,
        computed,
    ))
}

fn stage_received_point(archive: &Archive, prefix: &str, manifest: &Manifest, stage: &Path, representation: &str) -> Result<bool> {
    let Some(received) = &archive.received else { return Ok(false) };
    for (member, bytes) in manifest.members.iter().filter(|(name, _)| !name.starts_with("blocks/")) {
        if !member.starts_with(prefix)
            || backup_closure::open_member(&archive.directory, member).and_then(|file| file.metadata()).map_err(invalid)?.len() != *bytes
        {
            return Err(invalid("received StatePoint differs from its native member list"));
        }
    }
    let parent = received.path().join("statepoints");
    match fs::rename(parent.join(representation), stage.join(representation)) {
        Ok(()) => {
            File::open(parent).and_then(|dir| dir.sync_all()).map_err(invalid)?;
            Ok(true)
        }
        Err(error) if error.raw_os_error() == Some(libc::EXDEV) => Ok(false),
        Err(error) => Err(invalid(error)),
    }
}

impl Actor {
    pub(crate) fn release(
        &mut self,
        catalog: &mut Catalog,
        request: &Request,
        migration_id: Option<&str>,
    ) -> Result<Value> {
        let (bundle, _) = bundle(catalog, request)?;
        let input: Release = request.payload()?;
        if !valid_id(&input.import_id)
            || !valid_digest(&input.closure_digest)
            || !valid_digest(&input.worker_manifest_digest)
        {
            return Err(Fault::invalid("invalid disk closure release scope"));
        }
        if let Some(receiving) = self.receiving.as_mut().filter(|op| op.id == input.import_id) {
            if receiving.bundle != bundle
                || receiving.digest != attempt_digest(&input.closure_digest, &input.worker_manifest_digest)
                || migration_id != Some(input.import_id.as_str())
            {
                return Err(conflict("release differs from the active migration receive"));
            }
            receiving.update();
            if let ReceiveState::Reading(job) = &receiving.state {
                job.cancel();
                return Err(bulk_work::deferred());
            }
            // Drop any completed stage before acknowledging abort. No catalog
            // pins or block publication have been admitted during this receive.
            self.receiving.take();
        }
        let op = crate::managed::key(&input.import_id, KIND, 0);
        let record = catalog.operation(&op)?;
        let migration: bool = catalog.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM machine_migrations WHERE migration_id=? AND side='target')",
            [&input.import_id], |row| row.get(0),
        )?;
        if record.kind != KIND
            || record.bundle_digest != bundle
            || record.request_digest
                != attempt_digest(&input.closure_digest, &input.worker_manifest_digest)
            || (migration && migration_id != Some(input.import_id.as_str()))
        {
            return Err(conflict("disk closure differs from the original import"));
        }
        if record.phase == "NEW" {
            if self
                .release_failure
                .as_ref()
                .is_some_and(|(failed, _)| *failed == op)
            {
                return Err(self.release_failure.take().unwrap().1);
            }
            if let Some(cleaning) = &self.cleaning {
                return Err(if cleaning.operation == op {
                    bulk_work::deferred()
                } else {
                    bulk_work::busy()
                });
            }
            if self
                .copying
                .as_ref()
                .is_some_and(|copy| copy.input.import_id != input.import_id)
            {
                return Err(bulk_work::busy());
            }
            catalog.db.execute(
                "UPDATE operations SET decision='ABORT',revision=revision+1
                 WHERE operation_id=? AND phase='NEW' AND decision='NONE'",
                [&op],
            )?;
            if let Some(copy) = &self.copying {
                copy.job.cancel();
            }
            self.cleaning = Some(Cleaning {
                id: input.import_id,
                operation: op,
                job: None,
            });
            return Err(bulk_work::deferred());
        }
        let tx = catalog
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        bulk_work::drop_pins(&tx, PENDING_PIN, &input.import_id)?;
        bulk_work::drop_pins(&tx, KIND, &input.import_id)?;
        tx.commit()?;
        Ok(
            json!({"import_id":input.import_id,"closure_digest":input.closure_digest,"phase":"released"}),
        )
    }
}

impl Cleaning {
    fn reap(&mut self, catalog: &mut Catalog, objects: &File) -> Option<Result<()>> {
        if let Some(job) = &self.job {
            return job
                .poll()
                .map(|result| result.and_then(|()| self.finish(catalog)));
        }
        match self.start(catalog, objects) {
            Ok(Some(job)) => {
                self.job = Some(job);
                None
            }
            Ok(None) => Some(self.finish(catalog)),
            Err(error) => Some(Err(error)),
        }
    }

    fn start(&self, catalog: &Catalog, objects: &File) -> Result<Option<Job<()>>> {
        let mut query = catalog.db.prepare(
            "SELECT spec_json FROM managed_blocks WHERE operation_id=? AND backing_identity IS NULL")?;
        let rows = query.query_map([&self.operation], |row| row.get::<_, String>(0))?;
        let staged = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        if staged.is_empty() {
            return Ok(None);
        }
        let objects = objects.try_clone().map_err(invalid)?;
        let operation = self.operation.clone();
        Job::start("discard-closure", move |cancel| {
            for raw in staged {
                cancel.check().map_err(invalid)?;
                let spec = serde_json::from_str(&raw).map_err(invalid)?;
                blocks::discard_staged(&objects, &operation, &spec)?;
            }
            Ok(())
        })
        .map(Some)
    }

    fn finish(&self, catalog: &mut Catalog) -> Result<()> {
        let tx = catalog
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let cancelled = tx.execute(
            "UPDATE operations SET phase='ABORTED',revision=revision+1
             WHERE operation_id=? AND kind=? AND phase='NEW' AND decision='ABORT'",
            params![self.operation, KIND],
        )?;
        if cancelled != 1 {
            return Err(conflict(
                "disk closure cancellation no longer owns its original intent",
            ));
        }
        tx.execute(
            "DELETE FROM managed_blocks WHERE operation_id=? AND backing_identity IS NULL",
            [&self.operation],
        )?;
        bulk_work::drop_pins(&tx, PENDING_PIN, &self.id)?;
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{FdEntry, PROTOCOL};
    use std::fs;

    fn digest(data: &[u8]) -> String {
        format!("sha256:{:x}", Sha256::digest(data))
    }

    fn request(method: &str, bundle: &str, payload: Value) -> Request {
        Request {
            protocol: PROTOCOL.into(),
            method: method.into(),
            request_id: "fixture".into(),
            operation_id: None,
            request_digest: None,
            route_id: Some("deep".into()),
            bundle_digest: Some(bundle.into()),
            expected: None,
            fd_table: Vec::new(),
            payload,
        }
    }

    #[test]
    fn corrupt_member_keeps_catalog_unpublished_and_retry_survives_restart() {
        let scratch = tempfile::tempdir().unwrap();
        let catalog_path = scratch.path().join("catalog.sqlite");
        let stage = scratch.path().join("closure");
        let objects = scratch.path().join("objects");
        fs::create_dir(&objects).unwrap();
        let objects = File::open(objects).unwrap();
        let mut catalog = Catalog::open(&catalog_path, "host", "session").unwrap();
        let executable = "1".repeat(64);
        let mut bundle_manifest = json!({
            "schema":"RuntimeBundle/1","platform":"linux-x86_64",
            "artifacts":[{"path":"smolvm-bin","sha256":executable}],
            "contracts":{"state_reader_id":"reader:fixture","worker_resource":1,
                "capture_control":1,"statepoint":1,"guest_identity":1,
                "block_attachment":1,"network_attachment":1}
        });
        bundle_manifest.sort_all_objects();
        let bundle = digest(&serde_json::to_vec(&bundle_manifest).unwrap());
        bundle_manifest["bundle_digest"] = json!(&bundle);
        catalog
            .register_bundle(&bundle, &format!("sha256:{executable}"))
            .unwrap();

        let first = vec![11; 512];
        let second = vec![22; 512];
        fs::create_dir_all(stage.join("blocks/root")).unwrap();
        fs::create_dir_all(stage.join("blocks/attached")).unwrap();
        fs::write(stage.join("blocks/root/data"), &first).unwrap();
        fs::write(stage.join("blocks/attached/data"), &first).unwrap();
        let spec = |id: &str| {
            json!({
                "resource_id":id,"capacity_bytes":512,"volume_id":format!("volume-{id}"),
                "backing_id":null,"content_sha256":null,"sealed":true
            })
        };
        let manifest = serde_json::to_vec(&json!({
            "schema":"NativeBackupClosure/1","backup_id":"source",
            "bundle_digest":bundle,"state_reader_id":"reader:fixture","captures":[],
            "generations":["root","attached"],
            "blocks":{"root":spec("root"),"attached":spec("attached")},
            "block_digests":{"root":digest(&first),"attached":digest(&second)},
            "members":{"blocks/root/data":512,"blocks/attached/data":512}
        }))
        .unwrap();
        fs::write(stage.join("closure.json"), &manifest).unwrap();
        let outer = digest(b"externally verified outer manifest");
        let native = digest(&manifest);
        let mut envelope = request(
            "ImportImmutableClosure",
            &bundle,
            json!({
                "import_id":"destination","closure_digest":outer,"worker_manifest_digest":native,
                "state_reader_id":"reader:fixture","generation_ids":["root","attached"],"bundle_manifest":bundle_manifest
            }),
        );
        envelope.fd_table.push(FdEntry {
            index: 0,
            resource_id: "destination".into(),
            role: "closure_directory".into(),
        });
        let open_stage = || vec![File::open(&stage).unwrap().into()];

        let mut actor = Actor::default();
        let run = |actor: &mut Actor, catalog: &mut Catalog| loop {
            assert!(actor.reap(catalog, &objects).is_none());
            match actor.import(catalog, &objects, &envelope, open_stage(), None) {
                Err(error) if error.code == bulk_work::DEFERRED => {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                result => break result,
            }
        };
        let error = run(&mut actor, &mut catalog).unwrap_err();
        assert_eq!(error.code, "E_BACKUP_CLOSURE_INVALID");
        assert!(catalog.resource("root").is_err());
        assert!(catalog.resource("attached").is_err());

        drop(catalog);
        let mut catalog = Catalog::open(&catalog_path, "host", "after-restart").unwrap();
        catalog.complete_recovery("after-restart").unwrap();
        fs::write(stage.join("blocks/attached/data"), &second).unwrap();
        let receipt = run(&mut actor, &mut catalog).unwrap();
        assert_eq!(receipt["generation_ids"], json!(["root", "attached"]));
        assert_eq!(receipt, run(&mut actor, &mut catalog).unwrap());
        let mutable: bool = catalog
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM volume_heads UNION SELECT 1 FROM executions)",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!mutable);
        for (id, bytes) in [("root", first), ("attached", second)] {
            let chain = catalog.block_closure(id).unwrap();
            let mut data = blocks::open_object(&objects, &chain[0], false).unwrap();
            let mut actual = Vec::new();
            data.read_to_end(&mut actual).unwrap();
            assert_eq!(actual, bytes);
        }

        let release_request = request(
            "ReleaseImmutableClosure",
            &bundle,
            json!({
                "import_id":"destination","closure_digest":outer,"worker_manifest_digest":native
            }),
        );
        assert_eq!(
            actor.release(&mut catalog, &release_request, None).unwrap()["phase"],
            "released"
        );
        let error = run(&mut actor, &mut catalog).unwrap_err();
        assert_eq!(error.code, "E_IDEMPOTENCY_CONFLICT");
    }
}
