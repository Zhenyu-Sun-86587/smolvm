//! Pin and transfer immutable backup members through the Worker administrator socket.

use crate::blocks::{self, BlockObject, BlockSpec};
use crate::bulk_work::{self, Cancel, Job};
use crate::catalog::Catalog;
use crate::ipc::{Fault, Request, Result, sha256_digest as digest, sha256_reader, valid_digest, valid_id, wire_payload};
use crate::statepoint_store::{self, Point};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

const MAX_MANIFEST: usize = 16 << 20;
pub(crate) const MAX_CLOSURE: usize = 1024;
const SCHEMA: &str = "NativeBackupClosure/1";
const TRANSFER_SCHEMA: &str = "NativeBackupTransfer/1";
const LIVE_CUT_SCHEMA: &str = "LiveMigrationCut/1";
pub(crate) const LIVE_CUT_FILE: &str = ".live-migration-cut.json";
pub(crate) const PREPARE_KIND: &str = "backup_closure_prepare";
const PENDING_PIN: &str = "backup_pending";
const PIN: &str = "backup";

fn disabled(value: &bool) -> bool {
    !value
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    backup_id: String,
    state_reader_id: String,
    capture_ids: Vec<String>,
    generation_ids: Vec<String>,
    bundle_manifest: Value,
    #[serde(default, skip_serializing_if = "disabled")]
    require_member_digests: bool,
}

wire_payload! {
    struct Locate { backup_id: String, #[serde(default)] member: Option<String> }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Capture {
    pub point: Point,
    pub commit_id: String,
    pub manifest_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<crate::backup_import::Origin>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manifest {
    schema: String,
    pub backup_id: String,
    pub bundle_digest: String,
    pub state_reader_id: String,
    pub captures: Vec<Capture>,
    pub generations: Vec<String>,
    pub blocks: BTreeMap<String, BlockSpec>,
    #[serde(default)]
    pub block_digests: BTreeMap<String, String>,
    pub members: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub member_digests: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) ram: Option<crate::machine_migration::ram::Cut>,
}

impl Manifest {
    fn new(schema: &str, id: String, bundle: String, reader: String, generations: Vec<String>) -> Self {
        Self {
            schema: schema.into(), backup_id: id, bundle_digest: bundle,
            state_reader_id: reader, generations, captures: Vec::new(),
            blocks: BTreeMap::new(), block_digests: BTreeMap::new(), members: BTreeMap::new(),
            member_digests: BTreeMap::new(), ram: None,
        }
    }

    pub(crate) fn template(id: String, bundle: String, reader: String, spec: BlockSpec) -> Result<Self> {
        let hash = spec.content_sha256.clone().ok_or_else(|| invalid("template has no immutable digest"))?;
        let mut manifest = Self::new(SCHEMA, id, bundle, reader, vec![spec.resource_id.clone()]);
        let capacity = spec.capacity_bytes;
        manifest.add_block(spec, hash, capacity, &mut None);
        Ok(manifest)
    }

    fn add_block(&mut self, spec: BlockSpec, digest: String, bytes: u64, digests: &mut Option<BTreeMap<String, String>>) {
        let id = spec.resource_id.clone();
        let name = format!("blocks/{id}/data");
        if let Some(digests) = digests {
            digests.insert(name.clone(), digest.clone());
        }
        self.members.insert(name, bytes);
        self.block_digests.insert(id.clone(), digest);
        self.blocks.insert(id, spec);
    }

    fn encode(&self, digests: Option<BTreeMap<String, String>>) -> io::Result<String> {
        let closure = serde_json::to_string(self)?;
        let raw = match digests {
            Some(member_digests) => serde_json::to_string(&TransferManifest {
                schema: TRANSFER_SCHEMA.into(), closure, member_digests,
            })?,
            None => closure,
        };
        if raw.len() > MAX_MANIFEST {
            return Err(io::Error::new(io::ErrorKind::FileTooLarge, "closure manifest exceeds its supported size"));
        }
        Ok(raw)
    }
}

// The original closure is an opaque string so it keeps the exact digest and
// encoding expected by every already-installed NativeBackupClosure/1 reader.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TransferManifest {
    schema: String,
    closure: String,
    member_digests: BTreeMap<String, String>,
}

fn invalid(message: &str) -> Fault { Fault::new("E_BACKUP_CLOSURE_INVALID", message) }
fn corrupt(error: impl ToString) -> Fault { Fault::new("E_BACKUP_CLOSURE_INVALID", error.to_string()) }

fn bundle<'a>(catalog: &Catalog, request: &'a Request) -> Result<&'a str> {
    let id = request
        .bundle_digest
        .as_deref()
        .filter(|id| valid_digest(id))
        .ok_or_else(|| invalid("backup requires a registered runtime bundle"))?;
    if request.route_id.as_deref() != Some("deep") {
        return Err(invalid("backup requires the deep runtime route"));
    }
    catalog.bundle(id)?;
    Ok(id)
}

pub(crate) fn open_member(root: &File, path: &str) -> io::Result<File> {
    let parts: Vec<_> = Path::new(path).components().collect();
    if parts.is_empty()
        || parts.len() > 8
        || path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        || parts
            .iter()
            .any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err(io::Error::other("unsafe backup member"));
    }
    let mut directory = root.try_clone()?;
    for part in &parts[..parts.len() - 1] {
        let name = part
            .as_os_str()
            .to_str()
            .ok_or_else(|| io::Error::other("invalid backup member"))?;
        directory = crate::worker::openat(&directory, name, libc::O_RDONLY | libc::O_DIRECTORY)?;
    }
    let name = parts
        .last()
        .and_then(|part| part.as_os_str().to_str())
        .ok_or_else(|| io::Error::other("invalid backup member"))?;
    let file = crate::worker::openat(&directory, name, libc::O_RDONLY | libc::O_NONBLOCK)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("backup member is not a regular file"));
    }
    Ok(file)
}

fn enumerate(
    directory: &Path,
    sub: &Path,
    depth: usize,
    members: &mut BTreeMap<String, u64>,
    cancel: &Cancel,
) -> io::Result<()> {
    if depth > 6 {
        return Err(io::Error::other("StatePoint representation is too deeply nested"));
    }
    for entry in fs::read_dir(directory)? {
        cancel.check()?;
        let entry = entry?;
        if depth == 0 && entry.file_name() == LIVE_CUT_FILE {
            continue;
        }
        let name = sub.join(entry.file_name());
        let mode = entry.file_type()?;
        if mode.is_dir() {
            enumerate(&entry.path(), &name, depth + 1, members, cancel)?;
        } else if mode.is_file() {
            let name = name.to_str().ok_or_else(|| io::Error::other("non-UTF8 StatePoint member"))?;
            members.insert(format!("statepoints/{name}"), entry.metadata()?.len());
        } else {
            return Err(io::Error::other("unexpected type in StatePoint representation"));
        }
    }
    Ok(())
}

fn digest_members(root: &File, members: &BTreeMap<String, u64>, cancel: &Cancel) -> io::Result<BTreeMap<String, String>> {
    let members: Vec<_> = members.iter().collect();
    let hash = |entries: &[(&String, &u64)]| {
        entries.iter().map(|&(name, bytes)| {
            let mut file = open_member(root, name.strip_prefix("statepoints/").unwrap())?;
            let hash = hash_file(&mut file, Some(cancel))?;
            if file.stream_position()? != *bytes || file.metadata()?.len() != *bytes {
                return Err(io::Error::other("StatePoint member changed while pinning"));
            }
            Ok((name.clone(), hash))
        }).collect::<io::Result<BTreeMap<_, _>>>()
    };
    std::thread::scope(|threads| {
        let (first, rest) = members.split_at(members.len() / 2);
        let early = threads.spawn(|| hash(first));
        let mut digests = hash(rest)?;
        digests.extend(early.join().map_err(|_| io::Error::other("StatePoint checksum worker exited"))??);
        Ok(digests)
    })
}

/// Reuse the authenticated transfer encoding, with a distinct inner schema.
/// The held StatePoint already pins every member of this cut.
pub(crate) struct LiveCut {
    pub migration_id: String,
    pub reader: String,
    pub blocks: BTreeMap<String, BlockSpec>,
    pub origin: crate::backup_import::Origin,
    pub acknowledged: u32,
}

impl LiveCut {
    pub(crate) fn write(
        mut self, staging: &Path, point: &statepoint_store::Manifest, encoded: &[u8],
        has_mounts: bool, ram: crate::machine_migration::ram::Cut,
    ) -> io::Result<()> {
        use statepoint_store::{CHECKPOINT, MANIFEST, TRANSFER_ASSETS};
        let representation = &point.statepoint.representation_id;
        let mut closure = Manifest::new(
            LIVE_CUT_SCHEMA, self.migration_id, point.required_bundle.clone(), self.reader, point.statepoint.disk_generations.clone(),
        );
        let point_digest = digest(encoded);
        let mut digests = BTreeMap::new();
        for asset in TRANSFER_ASSETS {
            let (bytes, hash) = match asset {
                MANIFEST => (encoded.len() as u64, point_digest.clone()),
                CHECKPOINT => (point.statepoint.checkpoint_bytes, point.statepoint.checkpoint_digest.clone()),
                _ if has_mounts => {
                    let mut file = open_member(&File::open(staging)?, asset)?;
                    (file.metadata()?.len(), sha256_reader(&mut file)?)
                }
                _ => continue,
            };
            let name = format!("statepoints/{representation}/{asset}");
            closure.members.insert(name.clone(), bytes);
            digests.insert(name, hash);
        }
        let mut digests = Some(digests);
        for (id, hash, bytes) in point.disk_hashes() {
            let spec = self.blocks.remove(id).ok_or_else(|| io::Error::other("verified disk is outside the Live cut"))?;
            closure.add_block(spec, hash.to_owned(), bytes, &mut digests);
        }
        if !self.blocks.is_empty() {
            return Err(io::Error::other("Live cut contains a disk absent from the verified StatePoint"));
        }
        closure.captures.push(Capture {
            point: point.statepoint.clone(), commit_id: point.commit_id.clone(),
            manifest_digest: point_digest, origin: Some(self.origin),
        });
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o400)
            .open(staging.join(LIVE_CUT_FILE))?;
        closure.ram = Some(ram);
        closure.member_digests = digests.unwrap();
        let raw = closure.encode(None)?;
        statepoint_store::check_export_write(&file, raw.len() as u64)?;
        file.write_all(raw.as_bytes())?;
        file.sync_all()
    }
}

pub(crate) fn read_live_cut(
    points: &Path,
    representation: &str,
    migration: &str,
    bundle: &str,
    reader: &str,
) -> Result<(String, Manifest, Vec<u8>)> {
    let mut file = open_member(&File::open(points).map_err(corrupt)?,
        &format!("{representation}/{LIVE_CUT_FILE}")).map_err(corrupt)?;
    let mut raw = Vec::new();
    (&mut file).take(MAX_MANIFEST as u64 + 1).read_to_end(&mut raw).map_err(corrupt)?;
    if raw.len() > MAX_MANIFEST {
        return Err(invalid("Live migration manifest exceeds its supported size"));
    }
    let closure = decode_live_cut(&raw, bundle, reader, migration).map_err(corrupt)?;
    Ok((digest(&raw), closure, raw))
}

pub(crate) fn disk_transfer(file: File) -> Result<(Manifest, Vec<u8>)> {
    let transfer: TransferManifest = serde_json::from_reader(file.take(MAX_MANIFEST as u64 + 1)).map_err(corrupt)?;
    let mut manifest: Manifest = serde_json::from_str(&transfer.closure).map_err(corrupt)?;
    if transfer.schema != TRANSFER_SCHEMA || manifest.schema != SCHEMA || !manifest.captures.is_empty() {
        return Err(invalid("cold migration requires a disk-only native backup"));
    }
    manifest.member_digests = transfer.member_digests;
    Ok((manifest, transfer.closure.into_bytes()))
}

fn pinned_manifest(catalog: &Catalog, backup: &str, bundle: &str) -> Result<String> {
    if !valid_id(backup) {
        return Err(invalid("invalid backup ID"));
    }
    catalog.db.query_row("SELECT manifest_json FROM native_backup_exports WHERE backup_id=? AND bundle_digest=? AND phase='pinned'",
        params![backup,bundle], |row| row.get(0)).optional()?.ok_or_else(|| Fault::new("E_NOT_FOUND", "native backup is not pinned"))
}

fn manifest_file(raw: &str) -> Result<File> {
    let mut temp = tempfile::NamedTempFile::new().map_err(corrupt)?;
    temp.write_all(raw.as_bytes()).map_err(corrupt)?;
    File::open(temp.path()).map_err(corrupt)
}

#[derive(Default)]
pub(crate) struct Actor {
    pending: Option<Pending>,
    last: Option<Completed>,
    wake: Option<crate::capture_wake::Wake>,
}

struct Pending {
    operation: String,
    id: String,
    bundle: String,
    inputs: String,
    identity: String,
    pins: BTreeSet<String>,
    job: Job<Prepared>,
}

struct Completed {
    operation: String,
    identity: String,
    result: Result<(Value, File)>,
}

struct Prepared {
    raw: String,
    digest: String,
    file: File,
}

struct Plan {
    points: PathBuf,
    objects: File,
    manifest: Manifest,
    layers: Vec<BlockObject>,
    verified_layers: BTreeMap<String, crate::verified_digests::VerifiedDigest>,
    require_member_digests: bool,
}

impl Plan {
    fn execute(mut self, cancel: &Cancel) -> Result<Prepared> {
        let started = crate::boot_environment::wall_ms();
        let mut hashes = BTreeMap::new();
        let mut member_digests = self.require_member_digests.then(BTreeMap::new);
        for capture in &mut self.manifest.captures {
            cancel.check().map_err(corrupt)?;
            let state = statepoint_store::read(
                &self.points,
                &capture.point,
                &self.manifest.bundle_digest,
                &capture.commit_id,
            )
            .map_err(corrupt)?;
            if state.digest().map_err(corrupt)? != capture.manifest_digest {
                return Err(invalid("StatePoint digest differs from the catalog"));
            }
            if state.is_held() {
                return Err(invalid("the transient Live cut cannot be exported as a backup"));
            }
            let portable;
            let point_store = if state.is_local() {
                capture.manifest_digest = statepoint_store::portable(&self.points, &state, cancel)
                    .and_then(|point| point.digest()).map_err(corrupt)?;
                portable = self.points.join(statepoint_store::PORTABLE_CACHE);
                &portable
            } else {
                &self.points
            };
            for (disk, digest, bytes) in state.disk_hashes() {
                if hashes
                    .insert(disk.to_owned(), (digest.to_owned(), bytes))
                    .is_some_and(|prior| prior != (digest.to_owned(), bytes))
                {
                    return Err(invalid("durable captures disagree on a disk digest"));
                }
            }
            let mut members = BTreeMap::new();
            enumerate(&point_store.join(&capture.point.representation_id),
                Path::new(&capture.point.representation_id), 0, &mut members, cancel)
                .map_err(corrupt)?;
            if let Some(digests) = &mut member_digests {
                let root = File::open(point_store).map_err(corrupt)?;
                digests.extend(digest_members(&root, &members, cancel).map_err(corrupt)?);
            }
            self.manifest.members.extend(members);
        }
        for layer in self.layers {
            cancel.check().map_err(corrupt)?;
            let id = layer.spec.resource_id.clone();
            let mut file = blocks::open_object(&self.objects, &layer, false)?;
            let bytes = file.metadata().map_err(corrupt)?.len();
            let hash = if let Some((digest, length)) = hashes.get(&id) {
                if *length != bytes {
                    return Err(invalid(
                        "backup ancestor length differs from the original capture",
                    ));
                }
                digest.clone()
            } else if let Some(proof) = self.verified_layers.get(&id).filter(|proof| {
                proof.bytes == bytes
                    && statepoint_store::file_stamp(&file)
                        .is_ok_and(|live| live == proof.stamp)
            }) {
                proof.digest.clone()
            } else {
                hash_file(&mut file, Some(cancel)).map_err(corrupt)?
            };
            self.manifest.add_block(layer.spec, hash, bytes, &mut member_digests);
        }
        let raw = self.manifest.encode(member_digests).map_err(|error| {
            if error.kind() == io::ErrorKind::FileTooLarge {
                Fault::new("E_RESOURCE_LIMIT", error.to_string())
            } else {
                corrupt(error)
            }
        })?;
        let file = manifest_file(&raw)?;
        if self.manifest.backup_id.starts_with("migration-") {
            eprintln!(
                "resourced migration pin backup={} started_unix_ms={started} unix_ms={}",
                self.manifest.backup_id, crate::boot_environment::wall_ms(),
            );
        }
        Ok(Prepared {
            digest: digest(raw.as_bytes()),
            raw,
            file,
        })
    }
}

fn plan(
    catalog: &Catalog,
    points: &Path,
    objects: &File,
    bundle: &str,
    selection: &Selection,
    operation: &str,
) -> Result<(Plan, BTreeSet<String>)> {
    let mut captures = Vec::new();
    let mut roots: BTreeSet<String> = selection.generation_ids.iter().cloned().collect();
    let mut pins = BTreeSet::new();
    for id in &selection.capture_ids {
        let (record, operation) = crate::managed_state_restore::source_with_backup_pin(
            catalog,
            "deep",
            bundle,
            id,
            Some(operation),
        )?;
        let origin = crate::backup_import::describe(catalog, &record, &operation)?;
        pins.insert(record.point.representation_id.clone());
        roots.extend(record.point.disk_generations.iter().cloned());
        captures.push(Capture {
            point: record.point,
            commit_id: operation.operation_id,
            manifest_digest: record
                .manifest_digest
                .ok_or_else(|| invalid("missing capture hash"))?,
            origin: Some(origin),
        });
    }
    let mut layers = Vec::new();
    let mut verified_layers = BTreeMap::new();
    for root in roots {
        for layer in catalog.block_closure(&root)? {
            if layer.spec.mutable() {
                return Err(invalid("backup closure contains a live block object"));
            }
            if pins.insert(layer.spec.resource_id.clone()) {
                if let Ok(file) = blocks::open_object(objects, &layer, false) {
                    if let Some(proof) =
                        crate::verified_digests::lookup(catalog, objects, &layer, &file, bundle)?
                    {
                        verified_layers.insert(layer.spec.resource_id.clone(), proof);
                    }
                }
                layers.push(layer);
            }
        }
    }
    let mut manifest = Manifest::new(
        SCHEMA, selection.backup_id.clone(), bundle.into(), selection.state_reader_id.clone(), selection.generation_ids.clone(),
    );
    manifest.captures = captures;
    let plan = Plan {
        points: points.to_owned(),
        objects: objects.try_clone().map_err(corrupt)?,
        layers,
        verified_layers,
        manifest,
        require_member_digests: selection.require_member_digests,
    };
    Ok((plan, pins))
}

fn changed() -> Fault { Fault::conflict("backup scope changed or its roots were released") }
fn attempt(id: &str) -> String { crate::managed::key(id, PREPARE_KIND, 0) }

pub(crate) fn has_pending_pin(catalog: &Catalog, operation: &str, resource_id: &str) -> Result<bool> {
    catalog.exists(
        "SELECT EXISTS(SELECT 1 FROM root_refs WHERE owner_kind=? AND resource_id=?
                       AND created_by_operation=? AND state='active')",
        params![PENDING_PIN, resource_id, operation],
    )
}

impl Actor {
    pub(crate) fn with_wake(wake: crate::capture_wake::Wake) -> Self {
        Self { wake: Some(wake), ..Self::default() }
    }

    pub(crate) fn reap(&mut self, catalog: &mut Catalog) {
        let Some(result) = self.pending.as_ref().and_then(|pending| pending.job.poll()) else {
            return;
        };
        let pending = self.pending.take().unwrap();
        let result = result.and_then(|prepared| publish(catalog, &pending, prepared));
        let result = if result.is_err() {
            let cleanup = (|| {
                let tx = catalog
                    .db
                    .transaction_with_behavior(TransactionBehavior::Immediate)?;
                let cancelled = tx.execute(
                    "UPDATE operations SET phase='ABORTED',revision=revision+1
                     WHERE operation_id=? AND phase='NEW' AND decision='ABORT'",
                    [&pending.operation],
                )?;
                bulk_work::drop_pins(&tx, PENDING_PIN, &pending.id)?;
                tx.commit()?;
                if cancelled != 0 {
                    return Err(changed());
                }
                Ok(())
            })();
            cleanup.and(result)
        } else {
            result
        };
        self.last = Some(Completed {
            operation: pending.operation,
            identity: pending.identity,
            result,
        });
    }

    fn take_result(&mut self, op: &str, identity: &str) -> Option<Result<(Value, File)>> {
        if self
            .last
            .as_ref()
            .is_some_and(|item| item.operation == op && item.identity == identity)
        {
            return self.last.take().map(|item| item.result);
        }
        None
    }

    pub(crate) fn prepare(
        &mut self,
        catalog: &mut Catalog,
        points: &Path,
        objects: &File,
        request: &Request,
    ) -> Result<(Value, File)> {
        let bundle = bundle(catalog, request)?;
        let selection: Selection = request.payload()?;
        let requested = selection.capture_ids.len() + selection.generation_ids.len();
        if !valid_id(&selection.backup_id)
            || requested > MAX_CLOSURE
            || requested == 0
            || selection
                .capture_ids
                .iter()
                .chain(&selection.generation_ids)
                .any(|id| !valid_id(id))
        {
            return Err(invalid("invalid native backup selection"));
        }
        let id = &selection.backup_id;
        let inputs = serde_json::to_string(&selection).map_err(corrupt)?;
        let identity = digest(inputs.as_bytes());
        let op = attempt(id);
        if let Some((old_bundle, old_input, raw, phase)) = catalog.db.query_row(
            "SELECT bundle_digest,selection_json,manifest_json,phase FROM native_backup_exports WHERE backup_id=?",
            [id], |row| Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?,row.get::<_,String>(2)?,row.get::<_,String>(3)?)),
        ).optional()? {
            if old_bundle != bundle || old_input != inputs || phase != "pinned" {
                return Err(changed());
            }
            if let Some(result) = self.take_result(&op, &identity) {
                return result;
            }
            return Ok((json!({"backup_id":id,"manifest_digest":digest(raw.as_bytes())}), manifest_file(&raw)?));
        }
        check_attempt(catalog, &op, bundle, &identity)?;
        if let Some(result) = self.take_result(&op, &identity) {
            return result;
        }
        if let Some(pending) = &self.pending {
            if pending.operation != op {
                return Err(bulk_work::busy());
            }
            if pending.identity != identity {
                return Err(changed());
            }
            return Err(bulk_work::deferred());
        }
        // A committed backup can be replayed during recovery. Admission of a
        // new job requires current Worker authority and pins every ancestor.
        catalog.ready()?;
        let executable = catalog.bundle(bundle)?;
        let executable = executable
            .strip_prefix("sha256:")
            .ok_or_else(|| invalid("invalid registered executable digest"))?;
        crate::machine_migration::verify_bundle_handshake(
            &selection.bundle_manifest,
            executable,
            bundle,
            &selection.state_reader_id,
        )
        .map_err(|e| invalid(&e.message))?;
        let (plan, pins) = plan(catalog, points, objects, bundle, &selection, &op)?;
        let tx = catalog
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR IGNORE INTO operations VALUES(?,?,?,'deep',?,?,0,NULL,'NEW','NONE',1)",
            params![op, PREPARE_KIND, identity, id, bundle],
        )?;
        bulk_work::hold_immutable(&tx, PENDING_PIN, id, &op, &pins)?;
        tx.commit()?;
        let job = Job::start("backup-closure", bulk_work::MAX_AGE, self.wake.clone(), move |cancel| plan.execute(cancel))?;
        self.pending = Some(Pending {
            operation: op,
            id: selection.backup_id,
            bundle: bundle.into(),
            inputs,
            identity,
            pins,
            job,
        });
        Err(bulk_work::deferred())
    }

    pub(crate) fn release(&mut self, catalog: &mut Catalog, request: &Request) -> Result<Value> {
        let bundle = bundle(catalog, request)?;
        let selection: Locate = request.payload()?;
        if !valid_id(&selection.backup_id) || selection.member.is_some() {
            return Err(invalid("invalid native backup release"));
        }
        let id = &selection.backup_id;
        let op = attempt(id);
        let attempt = match catalog.operation(&op) {
            Ok(attempt) => Some(attempt),
            Err(error) if error.code == "E_NOT_FOUND" => None,
            Err(error) => return Err(error),
        };
        let owns_attempt = attempt
            .as_ref()
            .is_some_and(|attempt| attempt.kind == PREPARE_KIND && attempt.bundle_digest == bundle);
        if owns_attempt && attempt.is_some_and(|attempt| attempt.phase == "NEW") {
            let tx = catalog
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "UPDATE operations SET decision='ABORT',revision=revision+1
                 WHERE operation_id=? AND phase='NEW' AND decision='NONE'",
                [&op],
            )?;
            // Older Workers also recognize a released backup ID after a
            // restart in the middle of cancellation.
            tx.execute(
                "INSERT OR IGNORE INTO native_backup_exports VALUES(?,?,'{}','{}','released')",
                params![id, bundle],
            )?;
            tx.commit()?;
            if let Some(pending) = self
                .pending
                .as_ref()
                .filter(|pending| pending.operation == op)
            {
                pending.job.cancel();
                return Err(bulk_work::deferred());
            }
        }
        let tx = catalog
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let owns_export: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM native_backup_exports WHERE backup_id=? AND bundle_digest=?)",
            params![id, bundle],
            |row| row.get(0),
        )?;
        if !owns_attempt && !owns_export {
            return Err(Fault::new(
                "E_NOT_FOUND",
                "native backup does not belong to this bundle",
            ));
        }
        bulk_work::drop_pins(&tx, PENDING_PIN, id)?;
        bulk_work::drop_pins(&tx, PIN, id)?;
        if owns_attempt {
            tx.execute(
                "UPDATE operations SET phase='ABORTED',revision=revision+1
                 WHERE operation_id=? AND phase='NEW' AND decision='ABORT'",
                [&op],
            )?;
        }
        tx.execute(
            "UPDATE native_backup_exports SET phase='released' WHERE backup_id=? AND bundle_digest=?",
            params![id, bundle],
        )?;
        tx.commit()?;
        Ok(json!({"backup_id":id,"phase":"released"}))
    }
}

fn publish(catalog: &mut Catalog, pending: &Pending, prepared: Prepared) -> Result<(Value, File)> {
    catalog.ready()?;
    let tx = catalog
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    let op = &pending.operation;
    let id = &pending.id;
    bulk_work::verify_pins(&tx, PENDING_PIN, id, op, pending.pins.len())?;
    let applied = tx.execute(
        "UPDATE operations SET phase='COMPLETED',revision=revision+1
         WHERE operation_id=? AND kind=? AND bundle_digest=? AND request_digest=?
           AND phase='NEW' AND decision='NONE'",
        params![op, PREPARE_KIND, pending.bundle, pending.identity],
    )?;
    if applied != 1 {
        return Err(changed());
    }
    bulk_work::hold_immutable(&tx, PIN, id, op, &pending.pins)?;
    tx.execute(
        "INSERT INTO native_backup_exports VALUES(?,?,?,?,'pinned')",
        params![id, pending.bundle, pending.inputs, prepared.raw],
    )?;
    bulk_work::drop_pins(&tx, PENDING_PIN, id)?;
    tx.commit()?;
    Ok((
        json!({"backup_id":id,"manifest_digest":prepared.digest}),
        prepared.file,
    ))
}

fn check_attempt(catalog: &Catalog, op: &str, bundle: &str, identity: &str) -> Result<()> {
    match catalog.operation(op) {
        Ok(old)
            if old.kind == PREPARE_KIND
                && old.bundle_digest == bundle
                && old.request_digest == identity
                && old.phase == "NEW"
                && old.decision == "NONE" =>
        {
            Ok(())
        }
        Ok(_) => Err(changed()),
        Err(error) if error.code == "E_NOT_FOUND" => Ok(()),
        Err(error) => Err(error),
    }
}

pub(crate) fn read(
    catalog: &Catalog,
    points: &Path,
    objects: &File,
    request: &Request,
) -> Result<(Value, File)> {
    let bundle = bundle(catalog, request)?;
    let selection: Locate = request.payload()?;
    let raw = pinned_manifest(catalog, &selection.backup_id, bundle)?;
    let manifest = decode_pinned(&raw).map_err(corrupt)?;
    let member = selection
        .member
        .ok_or_else(|| invalid("backup member is missing"))?;
    let bytes = manifest
        .members
        .get(&member)
        .ok_or_else(|| invalid("member is outside the pinned backup closure"))?;
    let file = if let Some(path) = member.strip_prefix("statepoints/") {
        let rep = path.split('/').next().filter(|id| valid_id(id))
            .ok_or_else(|| invalid("invalid pinned StatePoint representation"))?;
        let cache = points.join(statepoint_store::PORTABLE_CACHE);
        let root = if cache.join(rep).is_dir() { cache.as_path() } else { points };
        open_member(&File::open(root).map_err(corrupt)?, path).map_err(corrupt)?
    } else {
        let id = member
            .strip_prefix("blocks/")
            .and_then(|v| v.strip_suffix("/data"))
            .ok_or_else(|| invalid("unknown backup member"))?;
        open_block_member(catalog, objects, id, manifest.blocks.get(id))?
    };
    if file.metadata().map_err(corrupt)?.len() != *bytes {
        return Err(invalid("pinned backup member length changed"));
    }
    Ok((
        json!({"backup_id":selection.backup_id,"member":member,"bytes":bytes}),
        file,
    ))
}

pub(crate) fn open_block_member(
    catalog: &Catalog, objects: &File, id: &str, expected: Option<&BlockSpec>,
) -> Result<File> {
    let layer = catalog.block_closure(id)?.into_iter().next()
        .ok_or_else(|| invalid("closure block object disappeared"))?;
    if layer.spec.mutable() || expected != Some(&layer.spec) {
        return Err(invalid("pinned block resource changed"));
    }
    blocks::open_object(objects, &layer, false)
}

fn decode_pinned(raw: &str) -> io::Result<Manifest> {
    #[derive(Deserialize)]
    struct PinnedTransfer {
        schema: String,
        closure: String,
    }

    if let Ok(manifest) = serde_json::from_str(raw) {
        return Ok(manifest);
    }
    let transfer: PinnedTransfer = serde_json::from_str(raw)?;
    if transfer.schema != TRANSFER_SCHEMA {
        return Err(io::Error::other("unknown backup transfer schema"));
    }
    Ok(serde_json::from_str(&transfer.closure)?)
}

pub(crate) fn load(
    archive: &File,
    expected: &str,
    bundle: &str,
    reader: &str,
) -> io::Result<(Manifest, Vec<u8>)> {
    let mut raw = Vec::new();
    open_member(archive, "closure.json")?
        .take(MAX_MANIFEST as u64 + 1)
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_MANIFEST || digest(&raw) != expected {
        return Err(io::Error::other("backup closure digest mismatch"));
    }
    let manifest = decode_closure(&raw, bundle, reader, None)?;
    Ok((manifest, raw))
}

pub(crate) fn decode_live_cut(raw: &[u8], bundle: &str, reader: &str, migration: &str) -> io::Result<Manifest> {
    let manifest = decode_closure(raw, bundle, reader, Some(migration))?;
    let [capture] = manifest.captures.as_slice() else {
        return Err(io::Error::other("Live cut must contain one StatePoint"));
    };
    manifest.ram.as_ref().ok_or_else(|| io::Error::other("Live cut has no final RAM coverage"))?
        .validate(capture.point.memory_bytes()?)?;
    if !manifest.members.keys().eq(manifest.member_digests.keys())
        || !manifest.member_digests.values().all(|hash| valid_digest(hash))
    {
        return Err(io::Error::other("Live cut has an incomplete member digest set"));
    }
    Ok(manifest)
}

fn decode_closure(raw: &[u8], bundle: &str, reader: &str, migration: Option<&str>) -> io::Result<Manifest> {
    let manifest: Manifest = serde_json::from_slice(raw)?;
    if manifest.schema != if migration.is_some() { LIVE_CUT_SCHEMA } else { SCHEMA }
        || manifest.bundle_digest != bundle
        || manifest.state_reader_id != reader
        || !valid_digest(bundle)
        || !valid_id(&manifest.backup_id)
        || migration.is_some_and(|id| manifest.backup_id != id)
        || migration.is_none() && (!manifest.member_digests.is_empty() || manifest.ram.is_some())
        // Reader contracts are opaque manifest values. Released readers use
        // colons between the family and source revisions.
        || reader.trim().is_empty()
    {
        return Err(io::Error::other(
            "backup closure requires the original reader and bundle",
        ));
    }
    for capture in &manifest.captures {
        if !valid_id(&capture.point.capture_id)
            || !valid_id(&capture.point.representation_id)
            || !valid_id(&capture.point.incarnation_id)
            || !valid_id(&capture.commit_id)
            || !valid_digest(&capture.manifest_digest)
        {
            return Err(io::Error::other("invalid archived StatePoint identity"));
        }
    }
    Ok(manifest)
}

pub(crate) fn disk_set(
    root: &File,
    blocks: &BTreeMap<String, BlockSpec>,
    generations: &[String],
) -> io::Result<BTreeMap<String, File>> {
    let mut result = BTreeMap::new();
    for id in generations {
        let mut seen = BTreeSet::new();
        let mut next = Some(id);
        while let Some(id) = next {
            if !valid_id(id) || !seen.insert(id) || seen.len() > 64 {
                return Err(io::Error::other("invalid backup block graph"));
            }
            let spec = blocks
                .get(id)
                .ok_or_else(|| io::Error::other("backup closure omits a block ancestor"))?;
            if &spec.resource_id != id || spec.mutable() {
                return Err(io::Error::other(
                    "backup closure substitutes a different block",
                ));
            }
            if !result.contains_key(id) {
                result.insert(id.clone(), open_member(root, &format!("blocks/{id}/data"))?);
            }
            next = spec.backing_id.as_ref();
        }
    }
    Ok(result)
}

fn hash_file(file: &mut File, cancel: Option<&Cancel>) -> io::Result<String> {
    file.rewind()?;
    match cancel {
        Some(cancel) => sha256_reader(&mut cancel.reader(file)),
        None => sha256_reader(file),
    }
}

/// Revalidate all captured RAM, checkpoint, and disk digests with the same
/// reader used by a normal StatePoint restore. Optionally publish an isolated
/// immutable recovery directory using an atomic non-replacing rename.
pub(crate) fn restore(
    archive: &Path,
    expected: &str,
    bundle: &str,
    reader: &str,
    output: Option<&Path>,
    registered_bundle: Option<(&Path, &str)>,
) -> io::Result<Value> {
    let original = File::open(archive)?;
    let (manifest, raw) = load(&original, expected, bundle, reader)?;
    if registered_bundle.is_some() && output.is_none() {
        return Err(io::Error::other(
            "Worker catalog import requires an independent output directory",
        ));
    }
    let stage = output
        .map(|path| {
            let parent = path
                .parent()
                .filter(|value| !value.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let directory = tempfile::Builder::new()
                .prefix(".native-recovery-")
                .tempdir_in(parent)?;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
            Ok::<_, io::Error>(directory)
        })
        .transpose()?;
    for (name, bytes) in &manifest.members {
        let mut file = open_member(&original, name)?;
        if file.metadata()?.len() != *bytes {
            return Err(io::Error::other("backup member length changed"));
        }
        if let Some(stage) = &stage {
            let target = stage.path().join(name);
            fs::create_dir_all(
                target
                    .parent()
                    .ok_or_else(|| io::Error::other("invalid member path"))?,
            )?;
            let mut copy = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o400)
                .open(target)?;
            if io::copy(&mut file, &mut copy)? != *bytes {
                return Err(io::Error::other("backup member changed during import"));
            }
            copy.sync_all()?;
        }
    }
    let path = stage.as_ref().map(|dir| dir.path()).unwrap_or(archive);
    let root = File::open(path)?;
    let mut all = disk_set(&root, &manifest.blocks, &manifest.generations)?;
    for capture in &manifest.captures {
        let disks = disk_set(&root, &manifest.blocks, &capture.point.disk_generations)?;
        all.extend(
            disks
                .iter()
                .map(|(id, file)| Ok((id.clone(), file.try_clone()?)))
                .collect::<io::Result<BTreeMap<_, _>>>()?,
        );
        let points = path.join("statepoints");
        let point = statepoint_store::read(&points, &capture.point, bundle, &capture.commit_id)?;
        if point.is_local() || point.digest()? != capture.manifest_digest {
            return Err(io::Error::other(
                "backup no longer has the original StatePoint manifest digest",
            ));
        }
        let _ = statepoint_store::materialize_in(
            &points,
            &point,
            disks,
            &std::env::temp_dir(),
            None,
            &BTreeMap::new(),
            "backup",
        )?;
    }
    if all.len() != manifest.blocks.len() {
        return Err(io::Error::other(
            "backup block catalog has members outside the selected closure",
        ));
    }
    for (id, mut file) in all {
        let expected = manifest
            .block_digests
            .get(&id)
            .or(manifest.blocks[&id].content_sha256.as_ref());
        if expected.is_some_and(|value| !valid_digest(value))
            || (expected.is_none() && manifest.captures.is_empty())
        {
            return Err(io::Error::other(
                "backup lacks an immutable generation digest",
            ));
        }
        if let Some(expected) = expected {
            if hash_file(&mut file, None)? != *expected {
                return Err(io::Error::other("immutable block digest changed"));
            }
        }
    }
    if let (Some(stage), Some(output)) = (stage, output) {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .open(stage.path().join("closure.json"))?;
        file.write_all(&raw)?;
        file.sync_all()?;
        if let Some((bundle_manifest, executable_hash)) = registered_bundle {
            crate::backup_import::catalog(
                stage.path(),
                &manifest,
                bundle_manifest,
                executable_hash,
            )
            .map_err(io::Error::other)?;
        }
        sync_directories(stage.path())?;
        let from = CString::new(stage.path().as_os_str().as_encoded_bytes())?;
        let to = CString::new(output.as_os_str().as_encoded_bytes())?;
        let status = unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                from.as_ptr(),
                libc::AT_FDCWD,
                to.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if status != 0 {
            return Err(io::Error::last_os_error());
        }
        let parent = output
            .parent()
            .filter(|value| !value.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        File::open(parent)?.sync_all()?;
    }
    Ok(
        json!({"schema":SCHEMA,"backup_id":manifest.backup_id,"manifest_digest":expected,
        "captures":manifest.captures.len(),"block_generations":manifest.blocks.len(),"bundle_digest":bundle,"state_reader_id":reader}),
    )
}

pub(crate) fn sync_directories(path: &Path) -> io::Result<()> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            sync_directories(&entry.path())?;
        }
    }
    File::open(path)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_digests_keep_the_original_closure_reader_compatible() {
        let root = tempfile::tempdir().unwrap();
        let points = root.path().join("statepoints");
        fs::create_dir_all(points.join("p1/pack")).unwrap();
        fs::write(points.join("p1/pack/ram"), b"ram").unwrap();
        fs::write(points.join("p1/statepoint.json"), b"point").unwrap();
        fs::write(points.join("p1").join(LIVE_CUT_FILE), b"internal").unwrap();
        let bundle = digest(b"bundle");
        let mut manifest = Manifest {
            schema: SCHEMA.into(),
            backup_id: "backup".into(),
            bundle_digest: bundle.clone(),
            state_reader_id: "reader:v1".into(),
            captures: Vec::new(),
            generations: Vec::new(),
            blocks: BTreeMap::new(),
            block_digests: BTreeMap::new(),
            members: BTreeMap::new(),
            member_digests: BTreeMap::new(),
            ram: None,
        };
        let cancel = Cancel::default();
        enumerate(
            &points.join("p1"),
            Path::new("p1"),
            0,
            &mut manifest.members,
            &cancel,
        )
        .unwrap();
        let closure = serde_json::to_string(&manifest).unwrap();
        let digest_map = digest_members(&File::open(&points).unwrap(), &manifest.members, &cancel).unwrap();
        assert_eq!(manifest.members.len(), 2);
        let member = "statepoints/p1/pack/ram";
        assert_eq!(manifest.members[member], 3);
        assert_eq!(digest_map[member], digest(b"ram"));
        assert_eq!(
            digest_map["statepoints/p1/statepoint.json"],
            digest(b"point")
        );

        let transfer = serde_json::to_string(&TransferManifest {
            schema: TRANSFER_SCHEMA.into(),
            closure: closure.clone(),
            member_digests: digest_map,
        })
        .unwrap();
        assert_eq!(decode_pinned(&transfer).unwrap().members, manifest.members);
        assert_eq!(decode_pinned(&closure).unwrap().members, manifest.members);
        fs::write(root.path().join("closure.json"), &closure).unwrap();
        let (archived, original) = load(
            &File::open(root.path()).unwrap(),
            &digest(closure.as_bytes()),
            &bundle,
            "reader:v1",
        )
        .unwrap();
        assert_eq!(original, closure.as_bytes());
        assert_eq!(archived.members, manifest.members);
    }
}
