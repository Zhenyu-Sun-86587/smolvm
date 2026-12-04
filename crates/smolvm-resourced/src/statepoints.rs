//! Native durable state publication and restore preparation on the Worker.

use crate::blocks::{self, VerifiedBacking};
use crate::bulk_work::Cancel;
use crate::capture_wake::{Job, Wake};
use crate::catalog::{Catalog, Execution, Operation};
use crate::disk_closure_import;
use crate::escrow_catalog::LeaseRecord;
use crate::ipc::{self, Fault, FdEntry, Request, Result, valid_id};
use crate::kernel_mm_anchor;
use crate::managed_state_restore::{self, RestoreMode as VolumePolicy};
use crate::native_control::Endpoint;
use crate::statepoint_capture::{self, Export, Purpose, host_io};
use crate::statepoint_catalog::Record;
use crate::statepoint_store::{self, Manifest, MemoryOutput, Point};
use crate::verified_digests::{self, VerifiedDigest};
use rusqlite::OptionalExtension;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Instant;

ipc::wire_payload! {
    pub(crate) struct Lookup { pub capture_id: String }
    struct Acquire {
        capture_id: String,
        lease_id: String,
        #[serde(default)]
        volume_restore_policy: VolumePolicy,
    }
    struct Prepare {
        capture_id: String,
        #[serde(default)]
        volume_restore_policy: VolumePolicy,
    }
    struct Release { capture_id: String, manifest_digest: String }
    pub(crate) struct Stop { pub capture_id: String, pub expected_revision: i64 }
}

pub(crate) struct Prepared {
    pub table: Vec<FdEntry>,
    pub descriptors: Vec<OwnedFd>,
    pub result: Value,
    pub delivered: (String, usize),
}

type Materialized = (String, File, File);
type ExportOutcome = (Manifest, Vec<VerifiedDigest>);
type VerifiedRestore = (Materialized, Vec<VerifiedBacking>, Vec<VerifiedDigest>);

struct RestoreJob {
    thread: Job<io::Result<VerifiedRestore>>,
    cancel: Cancel,
}

pub(crate) struct StatePoints {
    directory: PathBuf,
    exports: HashMap<String, Job<io::Result<ExportOutcome>>>,
    wake: Option<Wake>,
    restores: HashMap<String, RestoreJob>,
    prepared: Option<(String, Materialized)>,
    migration_cut: Option<(String, statepoint_capture::DiskCut)>,
    pub(crate) precopy: crate::machine_migration::precopy::SourcePrecopyState,
}

fn conflict(detail: &str) -> Fault {
    Fault::new("E_IDEMPOTENCY_CONFLICT", detail)
}

fn limits() -> Fault {
    Fault::new(
        "E_RESOURCE_LIMIT",
        "Worker already has an in-progress StatePoint job",
    )
}

fn integrity(error: io::Error) -> Fault {
    Fault::new("E_STATEPOINT_CORRUPT", error.to_string())
}

fn local_hibernate(catalog: &Catalog, operation: &Operation, export: &Export) -> Result<bool> {
    if export.purpose != Purpose::Hibernate {
        return Ok(false);
    }
    // Migration chooses its RAM representation from the held transfer contract.
    Ok(!catalog.exists(
        "SELECT EXISTS(SELECT 1 FROM machine_migrations WHERE native_operation_id=?)",
        [&operation.operation_id],
    )?)
}

pub(crate) fn terminal_backing_fault(error: &Fault) -> bool {
    matches!(
        error.code,
        "E_BLOCK_BACKING_CHANGED" | "E_BLOCK_BACKING_MISSING" | "E_BACKING_IDENTITY_UNPROVEN"
    )
}

pub(crate) fn terminal_restore_fault(error: &Fault) -> bool {
    terminal_backing_fault(error) || matches!(error.code,
        "E_STATEPOINT_CORRUPT" | "E_VOLUME_GENERATION_MISMATCH" | "E_RESOURCE_UNAVAILABLE" |
        "E_BUNDLE_UNAVAILABLE" | "E_FENCE_UNPROVEN" | "E_IDEMPOTENCY_CONFLICT")
}

fn statepoint_backing_fault(error: Fault) -> Fault {
    if matches!(error.code, "E_BLOCK_BACKING_CHANGED" | "E_BLOCK_BACKING_MISSING" | "E_NOT_FOUND") {
        Fault::new("E_STATEPOINT_CORRUPT", &error.message)
    } else {
        error
    }
}

impl StatePoints {
    pub(crate) fn directory(&self) -> &Path {
        &self.directory
    }
    pub fn new(directory: PathBuf) -> Self {
        Self {
            directory,
            exports: HashMap::new(),
            wake: None,
            restores: HashMap::new(),
            prepared: None,
            migration_cut: None,
            precopy: Default::default(),
        }
    }

    pub(crate) fn migration_disk_roots(&mut self, catalog: &Catalog, objects: &File,
        record: &Record, operation: &Operation, source: &Execution) -> Result<Vec<String>> {
        if let Some(cut) = self.take_migration_cut(&operation.operation_id) {
            return cut.verify(catalog, operation, source, &record.export);
        }
        // Broker restart, concurrent exports, and older receipts reconstruct the cut.
        statepoint_capture::disk_roots(catalog, objects, operation, source, &record.export, &record.point.devices)
    }

    pub(crate) fn take_migration_cut(&mut self, operation: &str) -> Option<statepoint_capture::DiskCut> {
        if self.migration_cut.as_ref().is_some_and(|(id, _)| id == operation) {
            return self.migration_cut.take().map(|(_, cut)| cut);
        }
        None
    }

    pub(crate) fn with_wake(mut self, wake: Wake) -> Self {
        self.wake = Some(wake);
        self
    }

    fn incoming_restore(
        &self, catalog: &Catalog, objects: &File, operation_id: &str, record: &Record,
    ) -> Result<Option<(Materialized, BTreeMap<String, File>)>> {
        let row: Option<(String, Option<String>)> = catalog.db.query_row(
            "SELECT m.migration_id,json_extract(i.result,'$.disks') FROM machine_migrations m
             LEFT JOIN machine_migration_receipts i ON i.migration_id=m.migration_id AND i.step='target_image'
                 AND json_extract(i.result,'$.capture_id')=? AND json_extract(i.result,'$.manifest_digest')=?
             WHERE m.side='target' AND m.native_operation_id=?",
            rusqlite::params![record.point.capture_id, record.manifest_digest, operation_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).optional()?;
        let Some((id, sealed)) = row else { return Ok(None) };
        let stamps: BTreeMap<String, statepoint_store::DiskStamp> = serde_json::from_str(
            sealed.as_deref().ok_or_else(|| integrity(io::Error::other("prepared migration image is missing")))?,
        ).map_err(|err| integrity(err.into()))?;
        let pinned = catalog.exists(
            "SELECT EXISTS(SELECT 1 FROM machine_migrations m
                JOIN managed_state_restores r ON r.operation_id=m.native_operation_id
                JOIN operations o ON o.operation_id=r.operation_id
                JOIN root_refs p ON p.owner_id=m.migration_id
                WHERE m.migration_id=? AND m.state IN ('imported','prepared','active') AND o.phase='NEW'
                  AND p.owner_kind=? AND p.created_by_operation=? AND p.resource_id=? AND p.state='active'
                  AND r.capture_id=?)",
            rusqlite::params![id, disk_closure_import::KIND, crate::managed::key(&id, disk_closure_import::KIND, 0),
                record.point.representation_id, record.point.capture_id],
        )?;
        if !pinned {
            return Err(Fault::new("E_FENCE_UNPROVEN", "prepared migration image lost its operation pin"));
        }
        let disks = statepoint_capture::open_disks(catalog, objects, &record.point.disk_generations)
            .map_err(statepoint_backing_fault)?;
        if let Err(error) = statepoint_store::verify_disk_stamps(&disks, &stamps) {
            eprintln!("resourced incoming StatePoint disk stamp changed capture={}", record.point.capture_id);
            return Err(integrity(error));
        }
        let digest = record.manifest_digest.as_ref()
            .ok_or_else(|| integrity(io::Error::other("prepared migration image has no manifest")))?;
        let manifest = statepoint_store::read_verified(&self.directory, &record.point,
            &catalog.operation(&record.operation_id)?.bundle_digest, &record.operation_id, digest).map_err(integrity)?;
        let (checkpoint, ram) = statepoint_store::local_migration_assets(&self.directory, &manifest).map_err(integrity)?;
        Ok(Some(((digest.clone(), checkpoint, ram), disks)))
    }

    pub fn begin(
        &mut self,
        catalog: &mut Catalog,
        objects: &File,
        boot: &str,
        request: &Request,
        source: &Execution,
        prepared_anchor: Option<&mut kernel_mm_anchor::Prepared>,
    ) -> Result<Record> {
        let export: Export = request.payload()?;
        export.validate()?;
        let operation = catalog.matching_operation(request)?;
        let prior = catalog.statepoint(&export.capture_id)?;
        if let Some(prior) = prior.as_ref() {
            if prior.export != export || prior.operation_id != operation.operation_id {
                return Err(conflict("StatePoint export scope changed"));
            }
            let status = self.query(catalog, objects, request, &export.capture_id)?;
            if status.phase != "exporting" || self.exports.contains_key(&export.capture_id) {
                return Ok(status);
            }
        }
        catalog.ready()?;
        if prior.is_none() || operation.kind != "vm_snapshot" {
            catalog.active_operation(request)?;
        }
        if !self.exports.is_empty() {
            return Err(limits());
        }
        if !matches!(
            operation.kind.as_str(),
            "statepoint" | "writer_pivot" | "vm_snapshot" | "hibernate" | "vm_rollback"
        ) {
            return Err(Fault::invalid(
                "StatePoint requires its own capture operation",
            ));
        }
        let kernel: bool = catalog.db.query_row(
            "SELECT selected_memory_fork_backend='kernel_cow' FROM managed_fork_batches WHERE operation_id=?",
            [&operation.operation_id], |row| row.get(0),
        ).optional()?.unwrap_or(false);
        if kernel {
            return self.begin_kernel(catalog, objects, boot, source, operation, export, prior, prepared_anchor);
        }

        crate::product_volumes::require_capture_policy(catalog, source, false)?;
        let endpoint = Endpoint::load(&catalog.db, &source.incarnation_id, boot)?;
        if export.purpose != Purpose::Checkpoint {
            let query = format!("CAPTURE_QUERY {} {}", export.session, export.hold_token);
            let state: Value = serde_json::from_str(&endpoint.command(&query)?)
                .map_err(|_| Fault::invalid("invalid native capture state"))?;
            if state["phase"] != "prepared" || state["source_disposition"] != "HELD" {
                return Err(Fault::new(
                    "E_CAPTURE_NOT_HELD",
                    "stop capture requires a held source",
                ));
            }
        }
        let capture = statepoint_capture::acquire(&endpoint, &export)?;
        let local = local_hibernate(catalog, &operation, &export)?;
        let retain = export.purpose == Purpose::Hibernate && !local;
        let cut = statepoint_capture::disk_cut(catalog, objects, &operation, source, &export, &capture.devices, retain)?;
        let (opened, verified_disks) =
            statepoint_capture::open_disks_verified(catalog, objects, &cut.roots, &operation.bundle_digest)?;
        let point = Point::new(source, &export, &capture, cut.roots.clone());
        let record = match prior {
            Some(prior) if prior.point == point => {
                catalog.require_statepoint(&export.capture_id)?
            }
            Some(_) => return Err(conflict("held capture bytes changed on export replay")),
            None => catalog.start_statepoint(&operation, &export, &point, None)?,
        };
        crate::activation_catalog::pin_statepoint_tap(
            catalog,
            &record,
            source,
            record
                .point
                .devices
                .iter()
                .any(|device| device.is_network()),
        )?;
        let live_cut = crate::machine_migration::plan_live_cut(catalog, &operation, &record)?;
        let directory = self.directory.clone();
        let mounts = crate::saved_files::mounts(&catalog.db, &operation.operation_id)?;
        let bundle = operation.bundle_digest;
        let commit_id = operation.operation_id;
        let output = self.memory_output(local, live_cut, &point, capture.precopy_final.as_ref())?;
        let job = Job::spawn("statepoint-export", self.wake.clone(), move || {
            statepoint_store::write_capture(
                &directory, point, bundle, commit_id, &capture.checkpoint,
                &mut statepoint_store::RamReader::new(capture.descriptor, capture.backings), opened, &verified_disks, mounts, output,
            )
        })
            .map_err(host_io)?;
        if retain {
            self.migration_cut = Some((record.operation_id.clone(), cut));
        }
        self.exports.insert(export.capture_id, job);
        Ok(record)
    }

    fn memory_output(
        &mut self,
        local: bool,
        live_cut: Option<crate::backup_closure::LiveCut>,
        point: &Point,
        final_delta: Option<&statepoint_capture::PrecopyFinal>,
    ) -> Result<MemoryOutput> {
        let Some(cut) = live_cut else { return Ok(MemoryOutput::capture(local)) };
        let size = point.memory_bytes().map_err(host_io)?;
        let ram = self.precopy.take_verified_for_capture(
            &cut.migration_id, point, cut.acknowledged, final_delta,
        ).unwrap_or_else(|| crate::machine_migration::ram::Cut::full(size));
        Ok(MemoryOutput::Live(cut, ram))
    }

    fn begin_kernel(
        &mut self,
        catalog: &mut Catalog,
        objects: &File,
        boot: &str,
        source: &Execution,
        operation: Operation,
        export: Export,
        prior: Option<Record>,
        prepared_anchor: Option<&mut kernel_mm_anchor::Prepared>,
    ) -> Result<Record> {
        let (released, gate): (bool, String) = catalog.db.query_row(
            "SELECT source_released,anchor FROM managed_fork_batches WHERE operation_id=?",
            [&operation.operation_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let endpoint = if released {
            None
        } else {
            Some(Endpoint::load(&catalog.db, &source.incarnation_id, boot)?)
        };
        let (record, checkpoint, precopy_final) = if let Some(record) = prior {
            let checkpoint = catalog.kernel_statepoint_checkpoint(&export.capture_id)?;
            record.point.validate_checkpoint(&checkpoint).map_err(integrity)?;
            // A replay has only the durable checkpoint, without its online dirty epoch.
            (record, checkpoint, None)
        } else {
            crate::product_volumes::require_capture_policy(catalog, source, false)?;
            let ep = endpoint.as_ref().ok_or_else(|| Fault::new(
                "E_CAPTURE_LOST", "kernel CoW StatePoint has no verified held capture",
            ))?;
            let capture = statepoint_capture::acquire_kernel(ep, &export)?;
            if capture.anchor != gate {
                return Err(Fault::new("E_STATE_CONFLICT", "observed StatePoint gate changed"));
            }
            let disks = statepoint_capture::disk_roots(
                catalog, objects, &operation, source, &export, &capture.devices,
            )?;
            let receipt = kernel_mm_anchor::register(
                catalog,
                &operation.operation_id,
                &export.capture_id,
                source,
                capture.source_pidfd.try_clone().map_err(host_io)?,
                &capture.regions,
                prepared_anchor,
            )?;
            let point = Point::new_kernel(source, &export, &capture, receipt.layout_digest, disks);
            let record = catalog.start_statepoint(&operation, &export, &point, Some(&capture.checkpoint))?;
            (record, capture.checkpoint, capture.precopy_final)
        };

        crate::activation_catalog::pin_statepoint_tap(
            catalog, &record, source, record.point.devices.iter().any(|device| device.is_network()),
        )?;
        let live_cut = crate::machine_migration::plan_live_cut(catalog, &operation, &record)?;
        if let Some(endpoint) = endpoint {
            endpoint.command(&format!("CAPTURE_KERNEL_IMPORTED {} {}", export.session, export.hold_token))?;
        }
        let (opened, verified_disks) = statepoint_capture::open_disks_verified(
            catalog,
            objects,
            &record.point.disk_generations,
            &operation.bundle_digest,
        )?;
        let (receipt, mut ram): (_, Box<dyn std::io::Read + Send>) = if live_cut.is_some() {
            let (receipt, _) = kernel_mm_anchor::acquire(catalog, &operation.operation_id, &export.capture_id)?;
            (receipt, Box::new(std::io::empty()))
        } else {
            let (receipt, ram) = kernel_mm_anchor::open_export(catalog, &operation.operation_id, &export.capture_id)?;
            (receipt, Box::new(ram))
        };
        if receipt.layout_digest != record.point.source_ram_digest {
            return Err(integrity(io::Error::other("kernel CoW StatePoint layout changed")));
        }
        let local = local_hibernate(catalog, &operation, &export)?;
        let directory = self.directory.clone();
        let point = record.point.clone();
        let mounts = crate::saved_files::mounts(&catalog.db, &operation.operation_id)?;
        let output = self.memory_output(local, live_cut, &point, precopy_final.as_ref())?;
        let job = Job::spawn("statepoint-export", self.wake.clone(), move || {
            statepoint_store::write_capture(
                &directory, point, operation.bundle_digest, operation.operation_id,
                &checkpoint, &mut ram, opened, &verified_disks, mounts, output,
            )
        }).map_err(host_io)?;
        self.exports.insert(export.capture_id, job);
        Ok(record)
    }

    pub fn query(
        &mut self,
        catalog: &mut Catalog,
        objects: &File,
        request: &Request,
        capture_id: &str,
    ) -> Result<Record> {
        let operation = catalog.matching_operation(request)?;
        let record = catalog.require_statepoint(capture_id)?;
        if operation.operation_id != record.operation_id {
            return Err(Fault::new(
                "E_NOT_FOUND",
                "StatePoint belongs to another capture operation",
            ));
        }
        self.complete_export(catalog, objects, record, &operation)
    }

    fn complete_export(
        &mut self,
        catalog: &mut Catalog,
        objects: &File,
        record: Record,
        operation: &Operation,
    ) -> Result<Record> {
        if record.phase != "exporting" {
            return Ok(record);
        }
        let capture_id = &record.export.capture_id;
        let (manifest, computed) = if let Some(job) = self.exports.get(capture_id) {
            if !job.is_finished() {
                return Ok(record);
            }
            match self.exports.remove(capture_id).unwrap().join() {
                Ok(Ok(outcome)) => outcome,
                Ok(Err(error)) => {
                    return catalog.statepoint_export_failure(&record, &error.to_string());
                }
                Err(_) => {
                    return catalog
                        .statepoint_export_failure(&record, "durable export worker exited");
                }
            }
        } else {
            // A completed rename could precede the previous Worker's SQL commit.
            match statepoint_store::read(
                &self.directory,
                &record.point,
                &operation.bundle_digest,
                &record.operation_id,
            ) {
                Ok(manifest) => {
                    let disks = statepoint_capture::open_disks(
                        catalog,
                        objects,
                        &record.point.disk_generations,
                    )?;
                    statepoint_store::verify_replay(&self.directory, &manifest, disks)
                        .map_err(integrity)?;
                    (manifest, Vec::new())
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    crate::kernel_mm_anchor::require_volatile_export(catalog, capture_id)?;
                    return Ok(record);
                }
                Err(error) => return Err(integrity(error)),
            }
        };
        let digest = manifest.digest().map_err(host_io)?;
        let published = catalog.publish_statepoint(&record, &manifest, &digest)?;
        verified_digests::record_all(catalog, objects, &operation.bundle_digest, &computed);
        Ok(published)
    }

    pub fn complete_exports(
        &mut self,
        catalog: &mut Catalog,
        objects: &File,
    ) -> Result<Vec<Record>> {
        let finished: Vec<_> = self
            .exports
            .iter()
            .filter(|(_, job)| job.is_finished())
            .map(|(capture, _)| capture.clone())
            .collect();
        finished
            .into_iter()
            .map(|capture| {
                let record = catalog.require_statepoint(&capture)?;
                let operation = catalog.operation(&record.operation_id)?;
                self.complete_export(catalog, objects, record, &operation)
            })
            .collect()
    }

    pub fn export_in_progress(&self, capture_id: &str) -> bool {
        self.exports.contains_key(capture_id)
    }

    pub(crate) fn has_pending_exports(&self) -> bool {
        !self.exports.is_empty()
    }

    pub(crate) fn abort_orphaned_kernel_exports(&mut self, catalog: &mut Catalog) -> Result<()> {
        for capture in catalog.query_vec(
            "SELECT p.capture_id FROM statepoints p JOIN operations o USING(operation_id)
             JOIN kernel_statepoint_checkpoints k USING(capture_id)
             WHERE o.phase='ABORTED' AND p.phase IN ('exporting','durable')",
            [],
            |row| row.get::<_, String>(0),
        )? {
            if !self.export_in_progress(&capture) {
                let record = catalog.require_statepoint(&capture)?;
                if record.phase == "exporting" {
                    // A previous Worker can have finished renaming just before
                    // the source exit aborted the operation in the catalog.
                    statepoint_store::collect(&self.directory, &record.point.representation_id).map_err(host_io)?;
                }
                catalog.abort_statepoint(&record)?;
            }
        }
        Ok(())
    }

    pub fn release_root(&mut self, catalog: &mut Catalog, request: &Request) -> Result<Value> {
        catalog.ready()?;
        let input: Release = request.payload()?;
        let record = catalog.require_statepoint(&input.capture_id)?;
        if self.restores.get(&input.capture_id).is_some_and(|job| !job.thread.is_finished()) {
            return Err(Fault::new("E_RESOURCE_PINNED", "StatePoint is being materialized"));
        }
        crate::statepoint_catalog::release_root(
            catalog,
            &record,
            request.route_id.as_deref(),
            request.bundle_digest.as_deref(),
            &input.manifest_digest,
        )?;
        self.discard_restore_preparation(&input.capture_id);
        Ok(json!({"capture_id": input.capture_id, "manifest_digest": input.manifest_digest, "phase": "released"}))
    }

    pub(crate) fn discard_restore_preparation(&mut self, capture_id: &str) -> bool {
        if let Some(job) = self.restores.get(capture_id) {
            job.cancel.cancel();
            if !job.thread.is_finished() {
                return false;
            }
        }
        self.restores.remove(capture_id);
        if self.prepared.as_ref().is_some_and(|(id, _)| id == capture_id) {
            self.prepared = None;
        }
        true
    }

    fn valid_restore(
        &self,
        catalog: &Catalog,
        request: &Request,
        capture_id: &str,
    ) -> Result<(Record, Operation)> {
        let (route, bundle, _) = request.scope()?;
        managed_state_restore::source(catalog, route, bundle, capture_id)
    }

    pub fn prepare_restore(
        &mut self,
        catalog: &Catalog,
        objects: &File,
        request: &Request,
    ) -> Result<Value> {
        let input: Prepare = request.payload()?;
        let (record, source) = self.valid_restore(catalog, request, &input.capture_id)?;
        let exact_heads = if input.volume_restore_policy == VolumePolicy::Exact {
            managed_state_restore::exact_heads(
                catalog,
                &record,
                &source,
                &request.scope()?.2.instance_id,
                request.operation_id.as_deref(),
            )?
        } else {
            Vec::new()
        };
        // Exact restore reattaches the existing writable successors. They are
        // outside the captured disk digest, so a historical identity on a
        // changed device cannot be checked using the immutable StatePoint.
        for head in &exact_heads {
            let layers = catalog.block_closure(&head.head_resource_id)?;
            blocks::open_object(objects, &layers[0], true)?;
        }
        let ready = json!({"phase":"prepared", "capture_id":input.capture_id, "manifest_digest":record.manifest_digest,
            "volume_restore_policy":input.volume_restore_policy.as_str(),"exact_heads":exact_heads});
        if let Some(operation_id) = request.operation_id.as_deref() {
            if self.incoming_restore(catalog, objects, operation_id, &record)?.is_some() {
                return Ok(ready);
            }
        }
        if let Some(job) = self.restores.get(&input.capture_id) {
            if !job.thread.is_finished() {
                return Ok(json!({"phase":"preparing", "capture_id":input.capture_id}));
            }
            let (materialized, proofs, computed) = self
                .restores
                .remove(&input.capture_id)
                .unwrap()
                .thread
                .join()
                .map_err(|_| Fault::new("E_HOST_IO", "StatePoint materialization worker exited"))?
                .map_err(integrity)?;
            catalog.commit_verified_backings(&proofs).map_err(statepoint_backing_fault)?;
            verified_digests::record_all(catalog, objects, &source.bundle_digest, &computed);
            self.prepared = Some((input.capture_id, materialized));
            return Ok(ready);
        }
        if self.prepared.as_ref().is_some_and(|(id, artifact)| {
            id == &input.capture_id && record.manifest_digest.as_ref() == Some(&artifact.0)
        }) {
            return Ok(ready);
        }
        if !self.restores.is_empty() {
            return Err(limits());
        }
        let directory = self.directory.clone();
        let (disks, proofs, verified_disks) = statepoint_capture::open_restore_disks(
            catalog, objects, &record.point.disk_generations, &source.bundle_digest,
        ).map_err(statepoint_backing_fault)?;
        let cancel = Cancel::without_deadline();
        let task_cancel = cancel.clone();
        let thread = Job::spawn("statepoint-restore", self.wake.clone(), move || {
                let manifest = statepoint_store::read(
                    &directory,
                    &record.point,
                    &source.bundle_digest,
                    &source.operation_id,
                )?;
                let digest = manifest.digest()?;
                if record.manifest_digest.as_ref() != Some(&digest) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "StatePoint manifest differs from the committed catalog digest",
                    ));
                }
                let start = Instant::now();
                let (checkpoint, ram, computed) = statepoint_store::materialize_in(
                    &directory, &manifest, disks, &directory, Some(&task_cancel), &verified_disks, "restore",
                )?;
                eprintln!(
                    "resourced statepoint materialized capture={} stage=restore duration_us={} disk_bytes={} ram_bytes={}",
                    record.point.capture_id, start.elapsed().as_micros(), manifest.disk_hash_bytes(),
                    record.point.memory_bytes()?,
                );
                Ok(((digest, checkpoint, ram), proofs, computed))
            })
            .map_err(host_io)?;
        self.restores.insert(input.capture_id.clone(), RestoreJob { thread, cancel });
        Ok(json!({"phase":"preparing", "capture_id":input.capture_id}))
    }

    pub fn acquire_restore(
        &self,
        catalog: &mut Catalog,
        objects: &File,
        request: &Request,
        target: &Execution,
    ) -> Result<Prepared> {
        let input: Acquire = request.payload()?;
        let (point, source) = self.valid_restore(catalog, request, &input.capture_id)?;
        let operation = catalog.active_operation(request)?;
        let imported = crate::backup_import::imported(catalog, &input.capture_id)?;
        let changes_instance = source.instance_id != target.instance_id;
        if !valid_id(&input.lease_id)
            || operation.kind != "restore_target"
            || operation.operation_id != target.last_operation_id
            || target.incarnation_id == point.point.incarnation_id
            || (imported
                && (!changes_instance
                    || target.execution_epoch != 1
                    || input.volume_restore_policy != VolumePolicy::CloneConflicts))
        {
            return Err(Fault::new(
                "E_FENCE_UNPROVEN",
                "StatePoint restore requires an authorized replacement execution",
            ));
        }
        let managed = managed_state_restore::plan(catalog, &operation)?;
        if let Some(restore) = &managed {
            if restore.capture_id != input.capture_id
                || restore
                    .durable
                    .as_ref()
                    .is_none_or(|durable| durable.mode != input.volume_restore_policy)
                || input.lease_id
                    != crate::managed::key(&operation.operation_id, "statepoint-lease", 0)
            {
                return Err(conflict(
                    "managed restore capture, volume policy or lease changed",
                ));
            }
        }
        if !imported && changes_instance && point.export.purpose == Purpose::Hibernate
            && (managed.is_none() || target.execution_epoch != 1 || !managed_state_restore::retained_hibernation_branch(
                catalog, &source, &input.capture_id, operation.expected_execution_epoch, input.volume_restore_policy, None,
            )?)
        {
            return Err(Fault::new("E_FENCE_UNPROVEN", "hibernated StatePoint requires a managed, fresh fork target and the retained stopped source"));
        }
        if input.volume_restore_policy == VolumePolicy::Exact {
            managed_state_restore::exact_heads(
                catalog,
                &point,
                &source,
                &target.instance_id,
                Some(&operation.operation_id),
            )?;
        }
        if source.instance_id == target.instance_id && point.export.purpose == Purpose::Checkpoint {
            let parents = catalog.query_vec(
                "SELECT b.operation_id FROM managed_fork_batches b JOIN operations parent USING(operation_id)
                 JOIN executions e ON e.incarnation_id=b.source_incarnation
                 WHERE b.restore_capture_id=? AND b.source_released=1 AND e.phase='exited'
                   AND parent.kind='vm_rollback' AND parent.phase='NEW' AND b.stage IN ('rollback_target','rollback_activating')
                   AND e.instance_id=? AND e.route_id=? AND e.execution_epoch=? AND e.bundle_digest=?",
                rusqlite::params![input.capture_id, target.instance_id, target.route_id, target.execution_epoch - 1, target.bundle_digest],
                |row| row.get::<_, String>(0),
            )?;
            if !parents.iter().any(|parent| crate::managed::key(parent, "restore", 0) == operation.operation_id) {
                return Err(Fault::new("E_FENCE_UNPROVEN", "same-instance checkpoint restore requires a fenced rollback source"));
            }
        }
        let incoming = self.incoming_restore(catalog, objects, &operation.operation_id, &point)?;
        let reused = incoming.is_some();
        let ((digest, checkpoint, ram), disks) = match incoming {
            Some((ref artifact, disks)) => (artifact, disks),
            None => {
                let (_, artifact) = self.prepared.as_ref()
                    .filter(|(id, _)| *id == input.capture_id)
                    .ok_or_else(|| Fault::new(
                        "E_RESOURCE_UNAVAILABLE", "verified StatePoint restore preparation is missing",
                    ))?;
                let disks = statepoint_capture::open_disks(catalog, objects, &point.point.disk_generations)
                    .map_err(statepoint_backing_fault)?;
                (artifact, disks)
            }
        };
        if point.manifest_digest.as_ref() != Some(digest) {
            return Err(integrity(io::Error::other("prepared StatePoint no longer matches the catalog")));
        }
        let resource = &point.point.representation_id;
        // The target compares this proof to its attached read-only FDs.
        let disk_identities = disks.into_iter().map(|(id, file)| {
            let (dev, ino) = crate::backing_identity::live(&file).map_err(host_io)?;
            Ok((id, format!("inode:{dev}:{ino}")))
        }).collect::<Result<HashMap<_, _>>>()?;
        let lease = catalog.acquire_lease(&LeaseRecord {
            lease_id: input.lease_id,
            resource_id: resource.clone(),
            incarnation_id: target.incarnation_id.clone(),
            operation_id: operation.operation_id,
            state: "pending".into(),
            delivered: 0,
            revision: 1,
        })?;
        if lease.state != "pending" {
            return Err(Fault::new(
                "E_STALE_REVISION",
                "StatePoint lease was already attached or fenced",
            ));
        }
        let open = |file: &File| {
            File::open(format!("/proc/self/fd/{}", file.as_raw_fd())).map_err(host_io)
        };
        let checkpoint = open(checkpoint)?;
        let ram = open(ram)?;
        let stamp = statepoint_store::file_stamp(&ram).map_err(host_io)?;
        let identity = serde_json::to_string(&stamp).map_err(|error| Fault::new("E_CATALOG", error.to_string()))?;
        if catalog.db.execute(
            "INSERT INTO statepoint_restore_leases(lease_id,capture_id,volume_policy,reader_identity)
             VALUES(?,?,?,?)
             ON CONFLICT(lease_id) DO UPDATE SET capture_id=excluded.capture_id
             WHERE capture_id=excluded.capture_id AND volume_policy=excluded.volume_policy
                 AND reader_identity=excluded.reader_identity",
            rusqlite::params![lease.lease_id, point.export.capture_id, input.volume_restore_policy.as_str(), identity],
        )? != 1 {
            return Err(conflict("StatePoint restore lease, policy or RAM file changed"));
        }
        if reused && lease.delivered == 0 {
            eprintln!("resourced statepoint reused capture={} operation={}", input.capture_id, lease.operation_id);
        }
        let descriptors = vec![checkpoint.into(), ram.into()];
        Ok(Prepared {
            table: ipc::fd_entries(resource, &["statepoint_checkpoint", "statepoint_ram"]),
            descriptors,
            result: json!({"lease":lease,"capture_id":point.export.capture_id,"source_operation_id":source.operation_id,
                "checkpoint_digest":point.point.checkpoint_digest,"checkpoint_bytes":point.point.checkpoint_bytes,
                "regions":point.point.regions,"manifest_digest":digest,"volume_restore_policy":input.volume_restore_policy.as_str(),
                "disk_identities":disk_identities}),
            delivered: (lease.lease_id, 2),
        })
    }

    pub fn finish_restore(&mut self, catalog: &Catalog, lease: &LeaseRecord) -> Result<()> {
        let unused: Option<String> = catalog
            .db
            .query_row(
                "SELECT s.capture_id FROM statepoint_restore_leases s
            JOIN fd_leases f USING(lease_id) WHERE s.lease_id=? AND NOT EXISTS
            (SELECT 1 FROM fd_leases p WHERE p.resource_id=f.resource_id AND p.state='pending')",
                [&lease.lease_id],
                |row| row.get(0),
            )
            .optional()?;
        if self
            .prepared
            .as_ref()
            .is_some_and(|(id, _)| Some(id) == unused.as_ref())
        {
            self.prepared = None;
        }
        Ok(())
    }

    pub fn require_rollback_target(
        &self,
        catalog: &Catalog,
        request: &Request,
        source: &Operation,
        target: &str,
    ) -> Result<()> {
        let (record, operation) = self.valid_restore(catalog, request, target)?;
        if operation.instance_id != source.instance_id
            || record.export.purpose != Purpose::Checkpoint
        {
            return Err(Fault::new(
                "E_FENCE_UNPROVEN",
                "rollback target is not a checkpoint of this instance",
            ));
        }
        if self.prepared.as_ref().is_none_or(|(id, (digest, _, _))| {
            id != target || record.manifest_digest.as_ref() != Some(digest)
        }) {
            return Err(Fault::new(
                "E_RESOURCE_UNAVAILABLE",
                "rollback target has not passed durable preflight",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, thread};

    #[test]
    fn cancelled_restore_releases_only_its_finished_preparation() {
        let mut points = StatePoints::new(PathBuf::new());
        let (allow_finish, running) = mpsc::channel();
        let cancel = Cancel::default();
        let task_cancel = cancel.clone();
        points.restores.insert("cancelled".into(), RestoreJob { cancel, thread: Job::spawn("test-restore", None, move || {
            running.recv().unwrap();
            task_cancel.check()?;
            panic!("discard did not cancel the materializer");
        }).unwrap() });
        points.prepared = Some((
            "unrelated".into(),
            ("digest".into(), tempfile::tempfile().unwrap(), tempfile::tempfile().unwrap()),
        ));
        assert!(!points.discard_restore_preparation("cancelled"));
        allow_finish.send(()).unwrap();
        assert!(points.restores["cancelled"].cancel.check().is_err());
        while !points.restores["cancelled"].thread.is_finished() {
            thread::yield_now();
        }
        assert!(points.discard_restore_preparation("cancelled"));
        assert!(points.restores.is_empty());
        assert_eq!(points.prepared.as_ref().unwrap().0, "unrelated");
        assert!(points.discard_restore_preparation("unrelated"));
        assert!(points.prepared.is_none());
    }
}
