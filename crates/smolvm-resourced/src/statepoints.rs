//! Native durable state publication and restore preparation on the Worker.

use crate::blocks::{self, VerifiedBacking};
use crate::bulk_work::Cancel;
use crate::capture_wake::{Job, Wake};
use crate::catalog::{Catalog, Execution, Operation};
use crate::disk_closure_import::{self, ImportedStatePoint};
use crate::escrow_catalog::LeaseRecord;
use crate::ipc::{Fault, FdEntry, Request, Result, valid_id};
use crate::kernel_mm_anchor;
use crate::managed_state_restore::{self, RestoreMode as VolumePolicy};
use crate::native_control::Endpoint;
use crate::statepoint_capture::{self, Export, Purpose, host_io};
use crate::statepoint_catalog::Record;
use crate::statepoint_store::{self, Manifest, Point};
use rusqlite::OptionalExtension;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Lookup {
    pub capture_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Acquire {
    capture_id: String,
    lease_id: String,
    #[serde(default)]
    volume_restore_policy: VolumePolicy,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Prepare {
    capture_id: String,
    #[serde(default)]
    volume_restore_policy: VolumePolicy,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    capture_id: String,
    manifest_digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Stop {
    pub capture_id: String,
    pub expected_revision: i64,
}

pub(crate) struct Prepared {
    pub table: Vec<FdEntry>,
    pub descriptors: Vec<OwnedFd>,
    pub result: Value,
    pub delivered: (String, usize),
}

type Materialized = (String, File, File);
type ExportOutcome = (Manifest, Vec<statepoint_store::ComputedDiskDigest>);
type VerifiedRestore = (
    Materialized,
    Vec<VerifiedBacking>,
    Vec<statepoint_store::ComputedDiskDigest>,
);

struct RestoreJob {
    thread: Job<io::Result<VerifiedRestore>>,
    cancel: Cancel,
}

struct ImportedRestore {
    point: ImportedStatePoint,
    verified_at: Instant,
    issued_to: Option<String>,
}

pub(crate) struct StatePoints {
    directory: PathBuf,
    exports: HashMap<String, Job<io::Result<ExportOutcome>>>,
    wake: Option<Wake>,
    restores: HashMap<String, RestoreJob>,
    prepared: Option<(String, Materialized)>,
    imported: Option<ImportedRestore>,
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
    // A migration hold is exported over the wire and keeps the portable
    // chunk representation so it can consume pre-copied pages.
    let migrating: bool = catalog.db.query_row(
        "SELECT EXISTS(SELECT 1 FROM machine_migrations WHERE native_operation_id=?)",
        [&operation.operation_id], |row| row.get(0),
    )?;
    Ok(!migrating)
}

pub(crate) fn terminal_backing_fault(error: &Fault) -> bool {
    matches!(
        error.code,
        "E_BLOCK_BACKING_CHANGED" | "E_BLOCK_BACKING_MISSING" | "E_BACKING_IDENTITY_UNPROVEN"
    )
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
            imported: None,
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

    pub(crate) fn remember_imported_restore(&mut self, point: ImportedStatePoint) {
        // Keep at most one process-local import. Once issued, Serve may
        // already be starting its VMM and must still be able to acquire it.
        if self.imported.as_ref().is_none_or(|prior| prior.issued_to.is_none()) {
            self.imported = Some(ImportedRestore { point, verified_at: Instant::now(), issued_to: None });
        }
    }

    pub(crate) fn expire_unissued_import(&mut self) {
        if self.imported.as_ref().is_some_and(|prior| {
            prior.issued_to.is_none() && prior.verified_at.elapsed() >= Duration::from_secs(60)
        }) {
            self.imported = None;
        }
    }

    pub(crate) fn discard_imported_restore(&mut self, migration_id: &str) {
        if self.imported.as_ref().is_some_and(|p| p.point.migration_id == migration_id) {
            self.imported = None;
        }
    }

    pub(crate) fn discard_unissued_import(&mut self, migration_id: &str) -> bool {
        if self.imported.as_ref().is_some_and(|prior| {
            prior.point.migration_id == migration_id && prior.issued_to.is_none()
        }) {
            self.imported = None;
            return true;
        }
        false
    }

    fn verified_import(
        &self,
        catalog: &Catalog,
        operation_id: &str,
        record: &Record,
        source: &Operation,
    ) -> Result<Option<&ImportedRestore>> {
        let Some(imported) = &self.imported else { return Ok(None) };
        let verified = &imported.point.verified;
        if verified.manifest.statepoint != record.point
            || verified.manifest.commit_id != source.operation_id
            || verified.manifest.required_bundle != source.bundle_digest
            || record.manifest_digest.as_ref() != Some(&verified.manifest_digest)
        {
            return Ok(None);
        }
        let migration_id = &imported.point.migration_id;
        let import_operation = crate::managed::key(migration_id, disk_closure_import::KIND, 0);
        let pinned: bool = catalog.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM machine_migrations m
                JOIN managed_state_restores r ON r.operation_id=m.native_operation_id
                JOIN operations o ON o.operation_id=r.operation_id
                JOIN root_refs p ON p.owner_id=m.migration_id
                WHERE m.migration_id=? AND m.side='target' AND m.state IN ('imported','prepared','active')
                  AND p.owner_kind=? AND p.created_by_operation=? AND p.resource_id=? AND p.state='active'
                  AND o.operation_id=? AND o.phase='NEW' AND r.capture_id=?)",
            rusqlite::params![
                migration_id, disk_closure_import::KIND, import_operation,
                record.point.representation_id, operation_id, record.point.capture_id,
            ],
            |row| row.get(0),
        )?;
        Ok(pinned.then_some(imported))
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
        let directory = self.directory.clone();
        let mounts = crate::saved_files::mounts(&catalog.db, &operation.operation_id)?;
        let bundle = operation.bundle_digest;
        let commit_id = operation.operation_id;
        let precopy_plan = self.precopy.take_verified_for_capture(
            &source.incarnation_id,
            source.execution_epoch,
            capture.precopy_final.as_ref(),
            &point.regions,
        );
        let job = Job::spawn("statepoint-export", self.wake.clone(), move || {
            if local {
                statepoint_store::write_local(&directory, point, bundle, commit_id,
                    &capture.checkpoint, &mut statepoint_store::RamReader::new(&capture),
                    opened, &verified_disks, mounts)
            } else {
                statepoint_store::write_native_with_precopy(
                    &directory,
                    point,
                    bundle,
                    commit_id,
                    capture,
                    opened,
                    &verified_disks,
                    mounts,
                    precopy_plan,
                )
            }
        })
            .map_err(host_io)?;
        if retain {
            self.migration_cut = Some((record.operation_id.clone(), cut));
        }
        self.exports.insert(export.capture_id, job);
        Ok(record)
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
        let (record, checkpoint) = if let Some(record) = prior {
            let checkpoint = catalog.kernel_statepoint_checkpoint(&export.capture_id)?;
            record.point.validate_checkpoint(&checkpoint).map_err(integrity)?;
            (record, checkpoint)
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
            (record, capture.checkpoint)
        };

        crate::activation_catalog::pin_statepoint_tap(
            catalog, &record, source, record.point.devices.iter().any(|device| device.is_network()),
        )?;
        if let Some(endpoint) = endpoint {
            endpoint.command(&format!("CAPTURE_KERNEL_IMPORTED {} {}", export.session, export.hold_token))?;
        }
        let (opened, verified_disks) = statepoint_capture::open_disks_verified(
            catalog,
            objects,
            &record.point.disk_generations,
            &operation.bundle_digest,
        )?;
        let (receipt, mut ram) = kernel_mm_anchor::open_export(catalog, &operation.operation_id, &export.capture_id)?;
        if receipt.layout_digest != record.point.source_ram_digest {
            return Err(integrity(io::Error::other("kernel CoW StatePoint layout changed")));
        }
        let local = local_hibernate(catalog, &operation, &export)?;
        let directory = self.directory.clone();
        let point = record.point.clone();
        let mounts = crate::saved_files::mounts(&catalog.db, &operation.operation_id)?;
        let job = Job::spawn("statepoint-export", self.wake.clone(), move || {
            let publish = if local { statepoint_store::write_local } else { statepoint_store::write_verified };
            publish(
                &directory,
                point,
                operation.bundle_digest,
                operation.operation_id,
                &checkpoint,
                &mut ram,
                opened,
                &verified_disks,
                mounts,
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
        for item in &computed {
            crate::verified_digests::record_if_unchanged(
                catalog,
                objects,
                &item.resource_id,
                &operation.bundle_digest,
                &item.stamp,
                item.bytes,
                &item.digest,
            );
        }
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
        let captures = {
            let mut query = catalog.db.prepare(
                "SELECT p.capture_id FROM statepoints p JOIN operations o USING(operation_id)
                 JOIN kernel_statepoint_checkpoints k USING(capture_id)
                 WHERE o.phase='ABORTED' AND p.phase IN ('exporting','durable')",
            )?;
            let rows = query.query_map([], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        for capture in captures {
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
            for item in &computed {
                crate::verified_digests::record_if_unchanged(
                    catalog,
                    objects,
                    &item.resource_id,
                    &source.bundle_digest,
                    &item.stamp,
                    item.bytes,
                    &item.digest,
                );
            }
            self.prepared = Some((input.capture_id, materialized));
            return Ok(ready);
        }
        if self.prepared.as_ref().is_some_and(|(id, artifact)| {
            id == &input.capture_id && record.manifest_digest.as_ref() == Some(&artifact.0)
        }) {
            return Ok(ready);
        }
        if let Some(operation_id) = request.operation_id.as_deref() {
            if let Some(imported) = self.verified_import(catalog, operation_id, &record, &source)? {
                let disks = statepoint_capture::open_disks(catalog, objects, &record.point.disk_generations);
                if disks.is_ok_and(|disks| {
                    statepoint_store::disk_stamps(&disks)
                        .is_ok_and(|stamps| stamps == imported.point.verified.disks)
                }) {
                    let imported = self.imported.as_mut().unwrap();
                    if imported.issued_to.is_none() {
                        eprintln!(
                            "resourced statepoint reused capture={} migration={} operation={operation_id}",
                            input.capture_id, imported.point.migration_id,
                        );
                        imported.issued_to = Some(operation_id.to_owned());
                    }
                    return Ok(ready);
                }
                self.imported = None;
            }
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
                let (checkpoint, ram, computed) = statepoint_store::materialize_in_verified(
                    &directory, &manifest, disks, &directory, &task_cancel, &verified_disks, "restore",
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
        if !valid_id(&input.lease_id)
            || operation.kind != "restore_target"
            || target.incarnation_id == point.point.incarnation_id
            || (!imported
                && point.export.purpose != Purpose::Checkpoint
                && source.instance_id != target.instance_id)
            || (imported
                && (source.instance_id == target.instance_id
                    || target.execution_epoch != 1
                    || input.volume_restore_policy != VolumePolicy::CloneConflicts))
        {
            return Err(Fault::new(
                "E_FENCE_UNPROVEN",
                "StatePoint restore requires an authorized replacement execution",
            ));
        }
        if let Some(restore) = managed_state_restore::plan(catalog, &operation)? {
            if restore.capture_id != input.capture_id
                || restore
                    .durable
                    .is_none_or(|durable| durable.mode != input.volume_restore_policy)
                || input.lease_id
                    != crate::managed::key(&operation.operation_id, "statepoint-lease", 0)
            {
                return Err(conflict(
                    "managed restore capture, volume policy or lease changed",
                ));
            }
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
            let mut query = catalog.db.prepare(
                "SELECT b.operation_id FROM managed_fork_batches b JOIN operations parent USING(operation_id)
                 JOIN executions e ON e.incarnation_id=b.source_incarnation
                 WHERE b.restore_capture_id=? AND b.source_released=1 AND e.phase='exited'
                   AND parent.kind='vm_rollback' AND parent.phase='NEW' AND b.stage IN ('rollback_target','rollback_activating')
                   AND e.instance_id=? AND e.route_id=? AND e.execution_epoch=? AND e.bundle_digest=?",
            )?;
            let parents = query.query_map(
                rusqlite::params![input.capture_id, target.instance_id, target.route_id, target.execution_epoch - 1, target.bundle_digest],
                |row| row.get::<_, String>(0),
            )?;
            let mut authorized = false;
            for parent in parents {
                authorized |= crate::managed::key(&parent?, "restore", 0) == operation.operation_id;
            }
            if !authorized {
                return Err(Fault::new("E_FENCE_UNPROVEN", "same-instance checkpoint restore requires a fenced rollback source"));
            }
        }
        let imported = self.verified_import(catalog, &operation.operation_id, &point, &source)?
            .filter(|p| p.issued_to.as_ref() == Some(&operation.operation_id));
        let (digest, checkpoint, ram) = match imported {
            Some(p) => {
                let verified = &p.point.verified;
                (&verified.manifest_digest, &verified.checkpoint, &verified.ram)
            }
            None => {
                let (_, (digest, checkpoint, ram)) = self.prepared.as_ref()
                    .filter(|(id, _)| *id == input.capture_id)
                    .ok_or_else(|| Fault::new(
                        "E_RESOURCE_UNAVAILABLE", "verified StatePoint restore preparation is missing",
                    ))?;
                (digest, checkpoint, ram)
            }
        };
        if point.manifest_digest.as_ref() != Some(digest) {
            return Err(Fault::new(
                "E_STATEPOINT_CORRUPT",
                "prepared StatePoint no longer matches the catalog",
            ));
        }
        let resource = &point.point.representation_id;
        let disks = statepoint_capture::open_disks(catalog, objects, &point.point.disk_generations)
            .map_err(statepoint_backing_fault)?;
        if let Some(imported) = imported {
            if statepoint_store::disk_stamps(&disks).map_err(host_io)? != imported.point.verified.disks {
                return Err(Fault::new("E_STATEPOINT_CORRUPT",
                    "an imported StatePoint disk changed before restore attachment"));
            }
        }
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
        let descriptors = vec![checkpoint.into(), ram.into()];
        Ok(Prepared {
            table: ["statepoint_checkpoint", "statepoint_ram"]
                .into_iter()
                .enumerate()
                .map(|(index, role)| FdEntry {
                    index,
                    role: role.into(),
                    resource_id: resource.clone(),
                })
                .collect(),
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
        if self.imported.as_ref().is_some_and(|p|
            p.issued_to.as_ref() == Some(&lease.operation_id)
            && Some(&p.point.verified.manifest.statepoint.capture_id) == unused.as_ref()
        ) {
            self.imported = None;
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
