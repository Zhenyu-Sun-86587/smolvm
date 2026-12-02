//! Local sparse and portable chunk representations of a parked StatePoint.

use crate::catalog::Execution;
use crate::ipc::sha256_digest as digest;
use crate::statepoint_capture::{Capture, Device, Export, KernelCapture, MAX_CHECKPOINT_BYTES};
use crate::verified_digests::VerifiedDigest;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use smolvm_checkpoint::{Writer, format::PackManifest, store::{self, ChunkedFile}};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Cursor, Read, Seek, Write};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::Instant;

const MANIFEST: &str = "CaptureManifest.json";
const CHECKPOINT: &str = "checkpoint.bin";
const MEMORY: &str = "memory.bin";
const MAX_MANIFEST_BYTES: u64 = 128 * 1024;
const PORTABLE: &str = "smolvm-checkpoint-zstd-sha256-v1";
const LOCAL: &str = "smolvm-statepoint-sparse-ram-v1";
pub(crate) const PORTABLE_CACHE: &str = ".portable";

pub(crate) fn is_transfer_asset(name: &str) -> bool {
    matches!(name, MANIFEST | "checkpoint.json" | crate::saved_files::SIDECAR)
        || name.strip_prefix("objects/").is_some_and(|hash| hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Region {
    pub gpa: u64,
    pub length: u64,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Point {
    pub schema: String,
    pub capture_id: String,
    pub representation_id: String,
    pub incarnation_id: String,
    pub execution_epoch: i64,
    pub source_ram_digest: String,
    pub checkpoint_digest: String,
    pub checkpoint_bytes: u64,
    pub capture_anchor: String,
    pub helper_digest: String,
    pub regions: Vec<Region>,
    pub devices: Vec<Device>,
    pub disk_generations: Vec<String>,
}

impl Point {
    #[allow(clippy::too_many_arguments)]
    fn build(
        source: &Execution,
        export: &Export,
        source_ram_digest: String,
        checkpoint: &[u8],
        capture_anchor: String,
        helper_digest: String,
        regions: Vec<Region>,
        devices: Vec<Device>,
        disk_generations: Vec<String>,
    ) -> Self {
        Self {
            schema: "StatePoint/1".into(),
            capture_id: export.capture_id.clone(),
            representation_id: export.representation_id.clone(),
            incarnation_id: source.incarnation_id.clone(),
            execution_epoch: source.execution_epoch,
            source_ram_digest,
            checkpoint_digest: digest(checkpoint),
            checkpoint_bytes: checkpoint.len() as u64,
            capture_anchor,
            helper_digest,
            regions,
            devices,
            disk_generations,
        }
    }

    pub fn new(
        source: &Execution,
        export: &Export,
        capture: &Capture,
        disk_generations: Vec<String>,
    ) -> Self {
        let regions = capture
            .descriptor
            .regions
            .iter()
            .map(|r| Region { gpa: r.gpa, length: r.length })
            .collect();
        Self::build(
            source,
            export,
            digest(capture.descriptor_json.to_string().as_bytes()),
            &capture.checkpoint,
            capture.anchor.clone(),
            capture.helper_digest.clone(),
            regions,
            capture.devices.clone(),
            disk_generations,
        )
    }

    pub fn new_kernel(
        source: &Execution,
        export: &Export,
        capture: &KernelCapture,
        layout_digest: String,
        disk_generations: Vec<String>,
    ) -> Self {
        let regions = capture
            .regions
            .iter()
            .map(|r| Region { gpa: r.guest_start, length: r.size })
            .collect();
        Self::build(
            source,
            export,
            layout_digest,
            &capture.checkpoint,
            capture.anchor.clone(),
            capture.helper_digest.clone(),
            regions,
            capture.devices.clone(),
            disk_generations,
        )
    }

    pub fn validate_checkpoint(&self, bytes: &[u8]) -> io::Result<()> {
        if bytes.len() as u64 != self.checkpoint_bytes || digest(bytes) != self.checkpoint_digest {
            return Err(invalid("checkpoint bytes differ from StatePoint"));
        }
        Ok(())
    }

    pub fn memory_bytes(&self) -> io::Result<u64> {
        self.regions.iter().try_fold(0u64, |total, region| {
            total
                .checked_add(region.length)
                .ok_or_else(|| invalid("StatePoint RAM size overflow"))
        })
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manifest {
    schema: String,
    pub statepoint: Point,
    pub required_bundle: String,
    pub commit_id: String,
    encoding: String,
    durability: String,
    closure_digest: String,
    chunk_index_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local_memory: Option<DiskStamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    migration_source: Option<String>,
    disk_assets: Vec<DiskAsset>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct DiskAsset {
    resource_id: String,
    bytes: u64,
    digest: String,
}

impl Manifest {
    pub fn digest(&self) -> io::Result<String> {
        Ok(digest(&serde_json::to_vec(self)?))
    }

    pub(crate) fn disk_hashes(&self) -> impl Iterator<Item = (&str, &str, u64)> {
        self.disk_assets
            .iter()
            .map(|disk| (disk.resource_id.as_str(), disk.digest.as_str(), disk.bytes))
    }

    pub(crate) fn disk_hash_bytes(&self) -> u64 {
        self.disk_assets.iter().fold(0, |total, disk| total.saturating_add(disk.bytes))
    }

    pub(crate) fn is_local(&self) -> bool {
        self.encoding == LOCAL
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DiskStamp {
    pub(crate) device: u64,
    pub(crate) inode: u64,
    pub(crate) bytes: u64,
    pub(crate) changed: (i64, i64),
    pub(crate) modified: (i64, i64),
}

pub(crate) fn file_stamp(file: &File) -> io::Result<DiskStamp> {
    let meta = file.metadata()?;
    Ok(DiskStamp {
        device: meta.dev(),
        inode: meta.ino(),
        bytes: meta.len(),
        changed: (meta.ctime(), meta.ctime_nsec()),
        modified: (meta.mtime(), meta.mtime_nsec()),
    })
}

pub(crate) fn disk_stamps(
    disks: &BTreeMap<String, File>,
) -> io::Result<BTreeMap<String, DiskStamp>> {
    disks
        .iter()
        .map(|(id, file)| Ok((id.clone(), file_stamp(file)?)))
        .collect()
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn require_export_space(directory: &Path, point: &Point) -> io::Result<()> {
    let bytes = point
        .memory_bytes()?
        .saturating_add(point.checkpoint_bytes)
        .saturating_add(4 * (1 << 20));
    check_export_write(&File::open(directory)?, bytes)
}

pub(crate) fn check_export_write(file: &File, bytes: u64) -> io::Result<()> {
    crate::admission::require_storage_write(file, bytes)
        .map_err(|fault| io::Error::new(io::ErrorKind::StorageFull, fault.message))
}

fn writer(directory: &Path, staging: &Path) -> io::Result<Writer> {
    Writer::new_with_write_check(
        &directory.join(".chunks"),
        staging,
        store::WriteOptions::default(),
        Some(check_export_write),
    )
}

fn can_reuse_verified_disk(file: &File, proof: &VerifiedDigest) -> io::Result<bool> {
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o7777 != 0o400
        || meta.nlink() != 1
        || meta.len() != proof.bytes
    {
        return Ok(false);
    }
    Ok(file_stamp(file)? == proof.stamp)
}

fn hash_file_streaming(
    file: &mut File,
    cancel: Option<&crate::bulk_work::Cancel>,
) -> io::Result<(u64, String)> {
    file.rewind()?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 256 << 10];
    let mut bytes = 0u64;
    loop {
        if let Some(cancel) = cancel {
            cancel.check()?;
        }
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        bytes = bytes
            .checked_add(read as u64)
            .ok_or_else(|| invalid("captured disk length overflow"))?;
    }
    Ok((bytes, format!("sha256:{:x}", hasher.finalize())))
}

fn disk_digests_verified(
    disks: BTreeMap<String, File>,
    flush: bool,
    cancel: Option<&crate::bulk_work::Cancel>,
    verified: &BTreeMap<String, VerifiedDigest>,
    stage: &str,
) -> io::Result<(Vec<DiskAsset>, Vec<VerifiedDigest>)> {
    let start = Instant::now();
    let mut assets = Vec::with_capacity(disks.len());
    let mut computed = Vec::new();
    let (mut hashed_count, mut hashed_bytes, mut reused_count, mut reused_bytes) =
        (0usize, 0u64, 0usize, 0u64);
    for (resource_id, mut file) in disks {
        if let Some(proof) = verified.get(&resource_id) {
            if can_reuse_verified_disk(&file, proof)? {
                reused_count += 1;
                reused_bytes = reused_bytes.saturating_add(proof.bytes);
                assets.push(DiskAsset {
                    resource_id,
                    bytes: proof.bytes,
                    digest: proof.digest.clone(),
                });
                continue;
            }
        }
        if flush {
            file.sync_all()?;
        }
        let before = file_stamp(&file)?;
        let (bytes, digest) = hash_file_streaming(&mut file, cancel)?;
        let after = file_stamp(&file)?;
        if bytes != after.bytes || before != after {
            return Err(invalid("captured disk length or metadata changed"));
        }
        hashed_count += 1;
        hashed_bytes = hashed_bytes.saturating_add(bytes);
        computed.push(VerifiedDigest {
            resource_id: resource_id.clone(),
            bytes,
            digest: digest.clone(),
            stamp: after,
        });
        assets.push(DiskAsset {
            resource_id,
            bytes,
            digest,
        });
    }
    eprintln!(
        "resourced disk_digests stage={stage} hashed_count={hashed_count} hashed_bytes={hashed_bytes} reused_count={reused_count} reused_bytes={reused_bytes} duration_us={}",
        start.elapsed().as_micros(),
    );
    Ok((assets, computed))
}

pub(crate) struct RamReader<'a> {
    capture: &'a Capture,
    extents: std::vec::IntoIter<&'a crate::escrow::Extent>,
    current: Option<&'a crate::escrow::Extent>,
    cursor: u64,
}

impl<'a> RamReader<'a> {
    pub(crate) fn new(capture: &'a Capture) -> Self {
        let mut extents = capture
            .descriptor
            .regions
            .iter()
            .flat_map(|region| &region.extents)
            .collect::<Vec<_>>()
            .into_iter();
        let current = extents.next();
        Self {
            capture,
            extents,
            current,
            cursor: 0,
        }
    }
}

impl Read for RamReader<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let Some(extent) = self.current else {
            return Ok(0);
        };
        let count = (extent.length - self.cursor).min(output.len() as u64) as usize;
        self.capture.backings[&extent.backing_id].file
            .read_exact_at(&mut output[..count], extent.backing_offset + self.cursor)?;
        self.cursor += count as u64;
        if self.cursor == extent.length {
            self.current = self.extents.next();
            self.cursor = 0;
        }
        Ok(count)
    }
}

struct FlatRamMap<'a> {
    capture: &'a Capture,
    extents: Vec<(u64, u64, &'a crate::escrow::Extent)>,
}

impl<'a> FlatRamMap<'a> {
    fn new(capture: &'a Capture) -> Self {
        let mut extents = Vec::new();
        let mut offset = 0u64;
        for region in &capture.descriptor.regions {
            for extent in &region.extents {
                let end = offset + extent.length;
                extents.push((offset, end, extent));
                offset = end;
            }
        }
        Self { capture, extents }
    }

    fn read_at(&self, mut flat_offset: u64, out: &mut [u8]) -> io::Result<()> {
        let mut remaining = out.len();
        let mut dst = 0usize;
        let mut idx = self
            .extents
            .partition_point(|&(_, end, _)| end <= flat_offset);
        while remaining > 0 {
            let &(start, end, extent) = self.extents.get(idx).ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "flat RAM offset out of range")
            })?;
            if flat_offset < start || flat_offset >= end {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "non-contiguous flat RAM extent map",
                ));
            }
            let within = flat_offset - start;
            let count = ((end - flat_offset) as usize).min(remaining);
            self.capture.backings[&extent.backing_id].file
                .read_exact_at(&mut out[dst..dst + count], extent.backing_offset + within)?;
            dst += count;
            flat_offset += count as u64;
            remaining -= count;
            idx += 1;
        }
        Ok(())
    }
}

pub(crate) type PrecopyPlan = crate::machine_migration::precopy::SourcePrecopyPlan;

pub(crate) enum MemoryOutput<'a> {
    Local,
    Portable(Option<(&'a Capture, &'a PrecopyPlan)>),
    Live(Option<(&'a Capture, &'a PrecopyPlan)>, crate::backup_closure::LiveCut),
}

impl<'a> MemoryOutput<'a> {
    pub(crate) fn capture(
        local: bool, live: Option<crate::backup_closure::LiveCut>, precopy: Option<(&'a Capture, &'a PrecopyPlan)>,
    ) -> Self {
        match (local, live) {
            (_, Some(cut)) => Self::Live(precopy, cut),
            (true, None) => Self::Local,
            (false, None) => Self::Portable(precopy),
        }
    }
}

#[cfg(test)]
pub(crate) fn write(
    directory: &Path,
    point: Point,
    required_bundle: String,
    commit_id: String,
    checkpoint: &[u8],
    ram: &mut impl Read,
    disks: BTreeMap<String, File>,
    mountinfo: Option<Vec<u8>>,
) -> io::Result<Manifest> {
    let (manifest, _) = write_capture(
        directory, point, required_bundle, commit_id, checkpoint, ram,
        disks, &BTreeMap::new(), mountinfo, MemoryOutput::Portable(None),
    )?;
    Ok(manifest)
}

fn write_portable(
    directory: &Path,
    staging: &Path,
    required_bundle: &str,
    checkpoint: &[u8],
    size: u64,
    mut ram: &mut dyn Read,
    precopy: Option<(&Capture, &PrecopyPlan)>,
) -> io::Result<Option<Vec<String>>> {
    let mut writer = writer(directory, staging)?;
    let cpu = writer.ingest(CHECKPOINT, checkpoint.len() as u64, 0o400, &mut Cursor::new(checkpoint))?;
    let memory = match precopy {
        Some((capture, plan)) => {
            let map = FlatRamMap::new(capture);
            match writer.ingest_precopied(
                MEMORY, size, 0o400, &plan.chunks, &plan.dirty_chunks,
                |chunk, buf| map.read_at(chunk as u64 * store::CHUNK_SIZE as u64, buf),
            ) {
                Ok(memory) => memory,
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(err),
            }
        }
        None => writer.ingest(MEMORY, size, 0o400, &mut ram)?,
    };
    let index = PackManifest::new(
        "StatePoint/1".into(), required_bundle.into(), "linux/amd64".into(), "linux/amd64".into(),
    );
    let precopied = precopy.map_or_else(Vec::new, |(_, plan)| {
        matching_precopy_hashes(&plan.chunks, memory.hashes(), cpu.hashes())
    });
    writer.finish(staging, index, vec![cpu, memory])?;
    Ok(Some(precopied))
}

fn matching_precopy_hashes(
    previous: &[Option<String>], memory: &[Option<String>], checkpoint: &[Option<String>],
) -> Vec<String> {
    let mut present = BTreeMap::new();
    for (old, current) in previous.iter().zip(memory) {
        if let Some(hash) = current {
            *present.entry(hash).or_insert(true) &= old == current;
        }
    }
    // A checkpoint object must travel even when its hash also occurs in RAM.
    for hash in checkpoint.iter().flatten() {
        present.remove(hash);
    }
    present.into_iter().filter_map(|(hash, verified)| verified.then(|| hash.clone()))
        .take(65_536).collect()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn write_capture(
    directory: &Path,
    point: Point,
    required_bundle: String,
    commit_id: String,
    checkpoint: &[u8],
    ram: &mut dyn Read,
    disks: BTreeMap<String, File>,
    verified: &BTreeMap<String, VerifiedDigest>,
    mountinfo: Option<Vec<u8>>,
    output: MemoryOutput<'_>,
) -> io::Result<(Manifest, Vec<VerifiedDigest>)> {
    let started = Instant::now();
    point.validate_checkpoint(checkpoint)?;
    require_export_space(directory, &point)?;
    let size = point.memory_bytes()?;
    let make_stage = || tempfile::Builder::new().prefix(".statepoint-").tempdir_in(directory);
    let (staging, image, used_precopy, (disk_assets, computed)) = std::thread::scope(|tasks| {
        let disk_hashes = tasks.spawn(move || disk_digests_verified(disks, true, None, verified, "export"));
        let mut staging = make_stage()?;
        let mut used_precopy = None;
        let image = match &output {
            MemoryOutput::Local => {
                let stamp = write_sparse(staging.path(), checkpoint, size, ram)?;
                (LOCAL, digest(&serde_json::to_vec(&stamp)?), Some(stamp))
            }
            MemoryOutput::Portable(precopy) | MemoryOutput::Live(precopy, _) => {
                if let Some(reused) = write_portable(directory, staging.path(), &required_bundle, checkpoint, size, ram, *precopy)? {
                    used_precopy = precopy.map(|(_, plan)| (plan, reused));
                } else {
                    eprintln!("resourced statepoint precopy_fallback capture={} reason=missing_cached_chunk",
                        point.capture_id);
                    staging.close()?;
                    staging = make_stage()?;
                    let _ = write_portable(directory, staging.path(), &required_bundle, checkpoint, size, ram, None)?;
                }
                (PORTABLE, store::index_digest(staging.path())?, None)
            }
        };
        let disks = disk_hashes.join().map_err(|_| io::Error::other("StatePoint disk verifier exited"))??;
        Ok::<_, io::Error>((staging, image, used_precopy, disks))
    })?;
    let (encoding, chunk_index_digest, local_memory) = image;
    let manifest = Manifest {
        schema: "CaptureManifest/1".into(),
        closure_digest: digest(&serde_json::to_vec(&point)?),
        chunk_index_digest,
        local_memory,
        migration_source: None,
        encoding: encoding.into(),
        durability: "durable".into(),
        disk_assets,
        statepoint: point,
        required_bundle,
        commit_id,
    };
    write_manifest(staging.path(), &manifest, mountinfo)?;
    let (used_precopy, reused) = used_precopy.unzip();
    if let MemoryOutput::Live(_, cut) = output {
        cut.write(staging.path(), &manifest, reused.unwrap_or_default())?;
    }
    publish_artifact(directory, staging.path(), &manifest)?;
    if let Some(plan) = used_precopy {
        let chunks = plan.chunks.len();
        let dirty = plan.dirty_chunks.len();
        eprintln!(
            "resourced statepoint precopy_export capture={} session={} epoch={} total_chunks={chunks} dirty_chunks={dirty} reused_chunks={} duration_us={} unix_ms={}",
            manifest.statepoint.capture_id, plan.session, plan.epoch,
            chunks.saturating_sub(dirty), started.elapsed().as_micros(), crate::boot_environment::wall_ms(),
        );
    }
    Ok((manifest, computed))
}

fn publish_manifest(
    directory: &Path,
    staging: &Path,
    manifest: &Manifest,
    mountinfo: Option<Vec<u8>>,
) -> io::Result<()> {
    write_manifest(staging, manifest, mountinfo)?;
    publish_artifact(directory, staging, manifest)
}

fn write_manifest(staging: &Path, manifest: &Manifest, mountinfo: Option<Vec<u8>>) -> io::Result<()> {
    let mut header = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(staging.join(MANIFEST))?;
    let encoded = serde_json::to_vec(manifest)?;
    check_export_write(&header, encoded.len() as u64)?;
    header.write_all(&encoded)?;
    header.sync_all()?;
    if let Some(raw) = mountinfo {
        crate::saved_files::write_mounts(staging, manifest, raw)?;
    }
    Ok(())
}

fn publish_artifact(directory: &Path, staging: &Path, manifest: &Manifest) -> io::Result<()> {
    File::open(staging)?.sync_all()?;
    store::publish(staging, &directory.join(&manifest.statepoint.representation_id))
}

fn write_sparse(staging: &Path, checkpoint: &[u8], size: u64, ram: &mut dyn Read) -> io::Result<DiskStamp> {
    let create = |name| OpenOptions::new().create_new(true).write(true)
        .mode(0o400).open(staging.join(name));
    let mut cpu = create(CHECKPOINT)?;
    cpu.write_all(checkpoint)?;
    cpu.sync_all()?;
    let memory = create(MEMORY)?;
    let mut buffer = vec![0; 1 << 20];
    let mut offset = 0;
    while offset < size {
        let read = (size - offset).min(buffer.len() as u64) as usize;
        ram.read_exact(&mut buffer[..read])?;
        check_export_write(&memory, read as u64)?;
        let pages: Vec<_> = buffer[..read].chunks(4096).collect();
        let mut index = 0;
        while index < pages.len() {
            if pages[index].iter().all(|byte| *byte == 0) {
                index += 1;
                continue;
            }
            let first = index * 4096;
            index += 1;
            while index < pages.len() && pages[index].iter().any(|byte| *byte != 0) {
                index += 1;
            }
            let bytes = &buffer[first..read.min(index * 4096)];
            memory.write_all_at(bytes, offset + first as u64)?;
        }
        offset += read as u64;
    }
    memory.set_len(size)?;
    memory.set_permissions(fs::Permissions::from_mode(0o400))?;
    memory.sync_all()?;
    file_stamp(&memory)
}

fn open_immutable(path: &Path, len: u64) -> io::Result<File> {
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() != len || metadata.nlink() != 1
        || metadata.mode() & 0o7777 != 0o400 || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err(invalid("local StatePoint asset is not the expected immutable file"));
    }
    Ok(file)
}

pub(crate) fn local_ram(directory: &Path, manifest: &Manifest) -> io::Result<Option<File>> {
    let Some(stamp) = &manifest.local_memory else {
        return Ok(None);
    };
    let file = open_immutable(
        &directory.join(&manifest.statepoint.representation_id).join(MEMORY),
        manifest.statepoint.memory_bytes()?,
    )?;
    if &file_stamp(&file)? != stamp {
        return Err(invalid("local StatePoint RAM inode changed"));
    }
    Ok(Some(file))
}

fn local_checkpoint(directory: &Path, manifest: &Manifest) -> io::Result<File> {
    let mut file = open_immutable(
        &directory.join(&manifest.statepoint.representation_id).join(CHECKPOINT),
        manifest.statepoint.checkpoint_bytes,
    )?;
    let mut bytes = Vec::new();
    (&mut file).take(MAX_CHECKPOINT_BYTES as u64 + 1).read_to_end(&mut bytes)?;
    manifest.statepoint.validate_checkpoint(&bytes)?;
    file.rewind()?;
    Ok(file)
}

pub(crate) fn portable(
    directory: &Path,
    manifest: &Manifest,
    cancel: &crate::bulk_work::Cancel,
) -> io::Result<Manifest> {
    if !manifest.is_local() {
        return Ok(manifest.clone());
    }
    let point = &manifest.statepoint;
    let cache = directory.join(PORTABLE_CACHE);
    fs::create_dir_all(&cache)?;
    match read(&cache, point, &manifest.required_bundle, &manifest.commit_id) {
        Ok(ready) if !ready.is_local() && ready.disk_assets == manifest.disk_assets => return Ok(ready),
        Ok(_) => return Err(invalid("cached portable StatePoint differs")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    let ram = local_ram(directory, manifest)?.ok_or_else(|| invalid("missing local RAM"))?;
    let cpu = local_checkpoint(directory, manifest)?;
    let mounts = crate::saved_files::portable_mounts(directory, &point.representation_id, manifest)?;
    require_export_space(&cache, point)?;
    let stage = tempfile::Builder::new().prefix(".statepoint-").tempdir_in(&cache)?;
    let mut writer = writer(&cache, stage.path())?;
    let cpu = writer.ingest(CHECKPOINT, point.checkpoint_bytes, 0o400, &mut cancel.reader(cpu))?;
    let memory = writer.ingest(MEMORY, point.memory_bytes()?, 0o400, &mut cancel.reader(&ram))?;
    if manifest.local_memory.as_ref() != Some(&file_stamp(&ram)?) {
        return Err(invalid("local StatePoint RAM changed during portable export"));
    }
    writer.finish(stage.path(), PackManifest::new(
        "StatePoint/1".into(), manifest.required_bundle.clone(), "linux/amd64".into(), "linux/amd64".into()
    ), vec![cpu, memory])?;
    drop(writer);
    let mut portable = manifest.clone();
    portable.encoding = PORTABLE.into();
    portable.local_memory = None;
    portable.migration_source = None;
    portable.chunk_index_digest = store::index_digest(stage.path())?;
    cancel.check()?;
    // Readers of a committed backup may reuse this conversion after reboot.
    File::open(directory)?.sync_all()?;
    publish_manifest(&cache, stage.path(), &portable, mounts)?;
    Ok(portable)
}

pub(crate) fn read(
    directory: &Path,
    expected: &Point,
    bundle: &str,
    commit_id: &str,
) -> io::Result<Manifest> {
    let artifact = directory.join(&expected.representation_id);
    let file = File::open(artifact.join(MANIFEST))?;
    let mut bytes = Vec::new();
    file.take(MAX_MANIFEST_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(invalid("StatePoint manifest is oversized"));
    }
    let manifest: Manifest = serde_json::from_slice(&bytes)?;
    if &manifest.statepoint != expected
        || manifest.schema != "CaptureManifest/1"
        || manifest.commit_id != commit_id
        || manifest.required_bundle != bundle
        || manifest.closure_digest != digest(&serde_json::to_vec(expected)?)
        || manifest.durability != "durable"
    {
        return Err(invalid(
            "StatePoint manifest, closure or required reader changed",
        ));
    }
    let valid = match (manifest.encoding.as_str(), &manifest.local_memory) {
        (PORTABLE, None) => manifest.migration_source.is_none()
            && manifest.chunk_index_digest == store::index_digest(&artifact)?,
        (LOCAL, Some(stamp)) => manifest.chunk_index_digest == digest(&serde_json::to_vec(stamp)?)
            && manifest.migration_source.as_deref().is_none_or(crate::ipc::valid_digest)
            && local_ram(directory, &manifest)?.is_some(),
        _ => false,
    };
    if !valid {
        return Err(invalid("StatePoint memory representation changed"));
    }
    Ok(manifest)
}

#[cfg(test)]
pub(crate) fn materialize(
    directory: &Path,
    manifest: &Manifest,
    disks: BTreeMap<String, File>,
) -> io::Result<(File, File)> {
    let (checkpoint, memory, _) = materialize_in(
        directory,
        manifest,
        disks,
        directory,
        None,
        &BTreeMap::new(),
        "materialize",
    )?;
    Ok((checkpoint, memory))
}

/// Validate a surviving Restore RAM file against the verified durable index.
pub(crate) fn verify_retained_ram(
    directory: &Path,
    manifest: &Manifest,
    file: &File,
) -> io::Result<()> {
    if let Some(stamp) = &manifest.local_memory {
        return if file_stamp(file)? == *stamp {
            Ok(())
        } else {
            Err(invalid("retained local StatePoint RAM inode changed"))
        };
    }
    let ram = ChunkedFile::open(&directory.join(&manifest.statepoint.representation_id), MEMORY)?;
    let chunk_size = ChunkedFile::chunk_size();
    let size = ram.size();
    if size != manifest.statepoint.memory_bytes()?
        || file.metadata()?.len() != size
        || ram.chunks() as u64 != size.div_ceil(chunk_size)
    {
        return Err(invalid("retained StatePoint RAM has a different layout"));
    }
    let mut buffer = vec![0; chunk_size as usize];
    for index in 0..ram.chunks() {
        let offset = index as u64 * chunk_size;
        let current = &mut buffer[..(size - offset).min(chunk_size) as usize];
        file.read_exact_at(current, offset)?;
        let matches = match ram.read(index)? {
            Some(stored) => stored == current,
            None => current.iter().all(|byte| *byte == 0),
        };
        if !matches {
            return Err(invalid("retained StatePoint RAM differs from the durable image"));
        }
    }
    Ok(())
}

pub(crate) fn local_migration_assets(directory: &Path, manifest: &Manifest) -> io::Result<(File, File)> {
    let memory = local_ram(directory, manifest)?.filter(|_| manifest.migration_source.is_some())
        .ok_or_else(|| invalid("missing verified migration RAM"))?;
    Ok((local_checkpoint(directory, manifest)?, memory))
}

pub(crate) fn migration_chunk_files(staging: &Path, manifest: &Manifest) -> io::Result<(ChunkedFile, ChunkedFile)> {
    let artifact = staging.join(&manifest.statepoint.representation_id);
    let ram = ChunkedFile::open(&artifact, MEMORY)?;
    let checkpoint = ChunkedFile::open(&artifact, CHECKPOINT)?;
    if ram.bundle() != manifest.required_bundle || ram.size() != manifest.statepoint.memory_bytes()?
        || checkpoint.size() != manifest.statepoint.checkpoint_bytes
        || checkpoint.size() > MAX_CHECKPOINT_BYTES as u64
    {
        return Err(invalid("incoming RAM or checkpoint layout differs from StatePoint"));
    }
    Ok((ram, checkpoint))
}

pub(crate) fn finish_migration_import(
    directory: &Path,
    staging: &Path,
    mut manifest: Manifest,
    (image, data): (&ChunkedFile, &ChunkedFile),
    apply_ram: impl FnOnce(&ChunkedFile, &Path) -> crate::ipc::Result<()>,
) -> crate::ipc::Result<Manifest> {
    let invalid_import = |error: io::Error| crate::ipc::Fault::new("E_BACKUP_CLOSURE_INVALID", error.to_string());
    let origin = manifest.digest().map_err(invalid_import)?;
    match read(directory, &manifest.statepoint, &manifest.required_bundle, &manifest.commit_id) {
        Ok(existing) if existing.migration_source.as_ref() == Some(&origin) => {
            local_migration_assets(directory, &existing).map_err(invalid_import)?;
            File::open(directory).and_then(|dir| dir.sync_all()).map_err(invalid_import)?;
            return Ok(existing);
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        _ => return Err(invalid_import(invalid("the existing target image differs from the source capture"))),
    }
    let representation = &manifest.statepoint.representation_id;
    let mut bytes = Vec::with_capacity(data.size() as usize);
    for idx in 0..data.chunks() {
        if let Some(chunk) = data.read(idx).map_err(invalid_import)? {
            bytes.extend(chunk);
        } else {
            let left = data.size() - bytes.len() as u64;
            bytes.resize(bytes.len() + left.min(ChunkedFile::chunk_size()) as usize, 0);
        }
    }
    manifest.statepoint.validate_checkpoint(&bytes).map_err(invalid_import)?;
    let mounts = crate::saved_files::portable_mounts(staging, representation, &manifest).map_err(invalid_import)?;
    let stage = tempfile::Builder::new().prefix(".statepoint-").tempdir_in(directory).map_err(invalid_import)?;
    let mut checkpoint = OpenOptions::new().write(true).create_new(true).mode(0o400)
        .open(stage.path().join(CHECKPOINT)).map_err(invalid_import)?;
    checkpoint.write_all(&bytes).and_then(|()| checkpoint.sync_all()).map_err(invalid_import)?;
    let ram_path = stage.path().join(MEMORY);
    apply_ram(image, &ram_path)?;
    let file = open_immutable(&ram_path, image.size()).map_err(invalid_import)?;
    let stamp = file_stamp(&file).map_err(invalid_import)?;
    manifest.chunk_index_digest = digest(&serde_json::to_vec(&stamp).map_err(|err| invalid_import(err.into()))?);
    manifest.local_memory = Some(stamp);
    manifest.migration_source = Some(origin);
    manifest.encoding = LOCAL.into();
    publish_manifest(directory, stage.path(), &manifest, mounts).map_err(invalid_import)?;
    Ok(manifest)
}

pub(crate) fn materialize_in(
    directory: &Path,
    manifest: &Manifest,
    disks: BTreeMap<String, File>,
    scratch_dir: &Path,
    cancel: Option<&crate::bulk_work::Cancel>,
    verified: &BTreeMap<String, VerifiedDigest>,
    stage: &str,
) -> io::Result<(File, File, Vec<VerifiedDigest>)> {
    let (assets, computed) = disk_digests_verified(disks, false, cancel, verified, stage)?;
    if assets != manifest.disk_assets {
        return Err(invalid("StatePoint disk generation length or hash changed"));
    }
    if let Some(memory) = local_ram(directory, manifest)? {
        return Ok((local_checkpoint(directory, manifest)?, memory, computed));
    }
    let artifact = directory.join(&manifest.statepoint.representation_id);
    let scratch = tempfile::Builder::new()
        .prefix(".restore-")
        .tempdir_in(scratch_dir)?;
    let output = scratch.path().join("materialized");
    let pack = match cancel {
        Some(cancel) => store::materialize_cancellable(&artifact, &output, &|| cancel.check())?,
        None => store::materialize(&artifact, &output)?,
    };
    if pack.digest != manifest.required_bundle {
        return Err(invalid("checkpoint store requires a different bundle"));
    }
    let mut checkpoint = File::open(output.join(CHECKPOINT))?;
    let memory = File::open(output.join(MEMORY))?;
    let mut bytes = Vec::new();
    (&mut checkpoint)
        .take(MAX_CHECKPOINT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    manifest.statepoint.validate_checkpoint(&bytes)?;
    checkpoint.rewind()?;
    if memory.metadata()?.len() != manifest.statepoint.memory_bytes()? {
        return Err(invalid(
            "materialized checkpoint or RAM layout differs from StatePoint",
        ));
    }
    scratch.close()?;
    Ok((checkpoint, memory, computed))
}

/// An interrupted publication can replay only once every dependency is read
/// and validated. Sync the parent again in case the previous Worker stopped
/// after the atomic rename and before its directory flush.
pub(crate) fn verify_replay(
    directory: &Path,
    manifest: &Manifest,
    disks: BTreeMap<String, File>,
) -> io::Result<()> {
    let _ = materialize_in(
        directory,
        manifest,
        disks,
        directory,
        None,
        &BTreeMap::new(),
        "replay",
    )?;
    fs::File::open(directory)?.sync_all()
}

pub(crate) fn collect(directory: &Path, resource: &str) -> io::Result<()> {
    if !crate::ipc::valid_id(resource) {
        return Err(invalid("invalid StatePoint representation ID"));
    }
    collect_representation(directory, resource)?;
    let cache = directory.join(PORTABLE_CACHE);
    if cache.is_dir() {
        collect_representation(&cache, resource)?;
    }
    Ok(())
}

fn collect_representation(directory: &Path, resource: &str) -> io::Result<()> {
    let artifact = directory.join(resource);
    let tombstone = directory.join(format!(".gc-{resource}"));
    match fs::symlink_metadata(&artifact) {
        Ok(meta) if meta.is_dir() => store::publish(&artifact, &tombstone)?,
        Ok(_) => return Err(invalid("StatePoint representation is not a directory")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    match fs::symlink_metadata(&tombstone) {
        Ok(meta) if meta.is_dir() => fs::remove_dir_all(&tombstone)?,
        Ok(_) => return Err(invalid("StatePoint tombstone is not a directory")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    File::open(directory)?.sync_all()?;
    store::prune_in_batches(&directory.join(".chunks"), 128)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{backing_identity, blocks, catalog::Catalog};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn omission_requires_the_same_verified_hash_at_every_final_offset() {
        let chunks = |hashes: &[&str]| hashes.iter().map(|hash| {
            (!hash.is_empty()).then(|| (*hash).to_owned())
        }).collect::<Vec<_>>();
        let old = chunks(&["all", "moved", "all", "", "cpu", "duplicate"]);
        let memory = chunks(&["all", "duplicate", "all", "moved", "cpu", "duplicate"]);
        assert_eq!(matching_precopy_hashes(&old, &memory, &chunks(&["cpu"])), vec!["all"]);
    }

    #[test]
    fn local_sparse_restore_uses_same_inode_and_exports_portable_chunks() {
        let temp = tempfile::tempdir().unwrap();
        let checkpoint = b"checkpoint";
        let mut ram = vec![0; 2 << 20];
        ram[7 << 12] = 0x79;
        ram[(2 << 20) - 1] = 0x81;
        let point = Point {
            schema: "StatePoint/1".into(),
            capture_id: "hibernate".into(),
            representation_id: "sparse".into(),
            incarnation_id: "source".into(),
            execution_epoch: 1,
            source_ram_digest: digest(b"layout"),
            checkpoint_digest: digest(checkpoint),
            checkpoint_bytes: checkpoint.len() as u64,
            capture_anchor: "anchor".into(),
            helper_digest: digest(b"helper"),
            regions: vec![Region { gpa: 0, length: ram.len() as u64 }],
            devices: Vec::new(),
            disk_generations: Vec::new(),
        };
        let bundle = digest(b"bundle");
        let (local, _) = write_capture(temp.path(), point.clone(), bundle.clone(), "commit".into(),
            checkpoint, &mut Cursor::new(&ram), BTreeMap::new(), &BTreeMap::new(), None, MemoryOutput::Local).unwrap();
        let local_path = temp.path().join("sparse/memory.bin");
        let before = fs::metadata(&local_path).unwrap();
        assert!(local.is_local());
        assert!(before.blocks() * 512 < before.len() / 2);
        let (_, mut restored) = materialize(temp.path(), &local, BTreeMap::new()).unwrap();
        assert_eq!(restored.metadata().unwrap().ino(), before.ino());
        let mut bytes = Vec::new();
        restored.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, ram);

        let converted = portable(temp.path(), &local, &crate::bulk_work::Cancel::without_deadline()).unwrap();
        let cached = temp.path().join(PORTABLE_CACHE);
        let read = read(&cached, &point, &bundle, "commit").unwrap();
        assert!(!read.is_local());
        assert_eq!(read.digest().unwrap(), converted.digest().unwrap());
        let (_, mut restored) = materialize(&cached, &converted, BTreeMap::new()).unwrap();
        bytes.clear();
        restored.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, ram);

        let target = tempfile::tempdir().unwrap();
        let prepared = target.path().join("prepared");
        fs::copy(&local_path, &prepared).unwrap();
        let inode = fs::metadata(&prepared).unwrap().ino();
        let (memory, checkpoint) = migration_chunk_files(&cached, &converted).unwrap();
        let received = finish_migration_import(target.path(), &cached, converted.clone(), (&memory, &checkpoint), |index, destination| {
            assert_eq!(index.size(), ram.len() as u64);
            fs::rename(&prepared, destination).unwrap();
            Ok(())
        }).unwrap();
        assert_eq!(received.migration_source, Some(converted.digest().unwrap()));
        assert!(!target.path().join("sparse/objects").exists());
        let (_, received_ram) = local_migration_assets(target.path(), &received).unwrap();
        assert_eq!(received_ram.metadata().unwrap().ino(), inode);
        let replay = finish_migration_import(target.path(), &cached, converted, (&memory, &checkpoint), |_, _| {
            panic!("replay must reuse the prepared RAM")
        }).unwrap();
        assert_eq!(received, replay);

        let incoming = crate::machine_migration::precopy::TargetPrecopyStore::open(target.path()).unwrap();
        let pending = incoming.reserve_ram("migration", ram.len() as u64).unwrap();
        let expected_inode = fs::metadata(&pending).unwrap().ino();
        let index = ChunkedFile::open(&cached.join("sparse"), MEMORY).unwrap();
        let hash = index.hashes()[0].as_deref().unwrap();
        let object = cached.join("sparse/objects").join(hash);
        let encoded = fs::read(&object).unwrap();
        incoming.store_verified("migration", hash, &encoded, &digest(&encoded), store::CHUNK_SIZE, &[1]).unwrap();
        let cancel = crate::bulk_work::Cancel::default();
        let final_ram = target.path().join("final-ram");
        assert_eq!(incoming.finish_ram("migration", &index, &cancel, &final_ram).unwrap_err().code,
            "E_MIGRATION_PRECOPY_UNAVAILABLE");
        for (slot, hash) in index.hashes().iter().enumerate() {
            let hash = hash.as_deref().unwrap();
            let encoded = fs::read(cached.join("sparse/objects").join(hash)).unwrap();
            incoming.store_verified("migration", hash, &encoded, &digest(&encoded), store::CHUNK_SIZE, &[slot]).unwrap();
        }
        incoming.finish_ram("migration", &index, &cancel, &final_ram).unwrap();
        assert_eq!(fs::metadata(&final_ram).unwrap().ino(), expected_inode);
        assert_eq!(fs::read(final_ram).unwrap(), ram);

        fs::set_permissions(&local_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(local_ram(temp.path(), &local).is_err());
    }

    #[test]
    fn live_cut_is_published_with_the_statepoint_and_scoped_to_its_migration() {
        let root = tempfile::tempdir().unwrap();
        let mut bytes = vec![42; store::CHUNK_SIZE];
        bytes.extend(std::iter::repeat_n(14, 8192));
        let cpu = b"checkpoint";
        let bundle = digest(b"bundle");
        let point = Point {
            schema: "StatePoint/1".into(),
            capture_id: "capture".into(),
            representation_id: "image".into(),
            incarnation_id: "source".into(),
            execution_epoch: 1,
            source_ram_digest: digest(b"layout"),
            checkpoint_digest: digest(cpu),
            checkpoint_bytes: cpu.len() as u64,
            capture_anchor: "anchor".into(),
            helper_digest: digest(b"helper"),
            regions: vec![Region { gpa: 0, length: bytes.len() as u64 }],
            devices: Vec::new(),
            disk_generations: Vec::new(),
        };
        let (manifest, _) = write_capture(
            root.path(), point.clone(), bundle.clone(), "commit".into(), cpu,
            &mut bytes.as_slice(), BTreeMap::new(), &BTreeMap::new(), None,
            MemoryOutput::Live(None, crate::backup_closure::LiveCut {
                migration_id: "migration".into(), reader: "reader:1".into(), blocks: BTreeMap::new(),
                origin: serde_json::from_value(serde_json::json!({
                    "purpose": "hibernate", "instance_id": "instance", "launch_id": "launch",
                    "capture_request_digest": digest(b"capture-request"),
                    "launch_request_digest": digest(b"launch-request"), "hold_token_digest": digest(b"hold"),
                    "machine": {"name": "guest", "boot_profile": "system-debian-v1",
                        "cpus": 1, "memory_mib": 64, "disks": [], "init": "/sbin/init"},
                    "devices": [],
                })).unwrap(),
            }),
        ).unwrap();
        let (cut_digest, closure, encoded) = crate::backup_closure::read_live_cut(
            root.path(), "image", "migration", &bundle, "reader:1",
        ).unwrap();
        assert_eq!(cut_digest, digest(&encoded));
        assert_eq!(closure.captures[0].point, point);
        assert_eq!(closure.captures[0].manifest_digest, manifest.digest().unwrap());
        assert!(closure.captures[0].origin.is_some());
        let source = File::open(root.path()).unwrap();
        assert!(root.path().join("image/.capture-owner").is_file());
        for (name, length) in &closure.members {
            let path = name.strip_prefix("statepoints/image/").unwrap();
            assert!(is_transfer_asset(path), "{name}");
            let member = crate::backup_closure::open_member(&source, &format!("image/{path}")).unwrap();
            assert_eq!(member.metadata().unwrap().len(), *length);
        }
        fs::write(root.path().join("closure.json"), &encoded).unwrap();
        let archive = File::open(root.path()).unwrap();
        assert!(crate::backup_closure::load(&archive, &cut_digest, &bundle, "reader:1").is_err());
        assert!(crate::backup_closure::decode_live_cut(&encoded, &bundle, "reader:1", "migration").is_ok());
        assert!(crate::backup_closure::decode_live_cut(&encoded, &bundle, "reader:1", "other").is_err());
        crate::disk_closure_import::check_live_ram_receive(root.path(), &closure, &encoded, &bytes);
    }

    #[test]
    fn historical_layer_requires_the_committed_bytes_before_adopting_its_identity() {
        let temp = tempfile::tempdir().unwrap();
        let root = File::open(temp.path()).unwrap();
        fs::create_dir(temp.path().join("disk")).unwrap();
        let data = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(temp.path().join("disk/data"))
            .unwrap();
        data.set_len(512).unwrap();
        data.set_permissions(fs::Permissions::from_mode(0o400)).unwrap();
        let (dev, ino) = backing_identity::live(&data).unwrap();
        let durable = backing_identity::durable(&data).unwrap();
        let recorded_dev = if durable.is_some() { dev ^ 1 } else { dev };
        let mut object = blocks::BlockObject {
            spec: blocks::BlockSpec {
                resource_id: "disk".into(),
                capacity_bytes: 512,
                volume_id: Some("volume".into()),
                backing_id: None,
                content_sha256: None,
                sealed: true,
            },
            format: "raw".into(),
            backing_identity: format!("inode:{recorded_dev}:{ino}"),
            verified_identity: None,
        };
        let checkpoint = b"checkpoint";
        let point = Point {
            schema: "StatePoint/1".into(),
            capture_id: "point".into(),
            representation_id: "artifact".into(),
            incarnation_id: "source".into(),
            execution_epoch: 1,
            source_ram_digest: digest(b"ram-layout"),
            checkpoint_digest: digest(checkpoint),
            checkpoint_bytes: checkpoint.len() as u64,
            capture_anchor: "anchor".into(),
            helper_digest: digest(b"helper"),
            regions: vec![Region { gpa: 0, length: 4096 }],
            devices: Vec::new(),
            disk_generations: vec!["disk".into()],
        };
        let disk = |file| BTreeMap::from([("disk".to_string(), file)]);
        let manifest = write(
            temp.path(),
            point.clone(),
            digest(b"bundle"),
            "commit".into(),
            checkpoint,
            &mut io::repeat(0),
            disk(data.try_clone().unwrap()),
            None,
        ).unwrap();
        let committed = manifest.digest().unwrap();
        let manifest = read(temp.path(), &point, &digest(b"bundle"), "commit").unwrap();
        assert_eq!(committed, manifest.digest().unwrap());
        let (file, proof) = blocks::open_for_statepoint_verification(&root, &object).unwrap();
        assert_eq!(proof.is_some(), durable.is_some());
        let before = disk_stamps(&disk(file.try_clone().unwrap())).unwrap();
        data.write_all_at(b"changed", 0).unwrap();
        let alternate_time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1);
        data.set_times(fs::FileTimes::new().set_modified(alternate_time)).unwrap();
        assert!(disk_stamps(&disk(file.try_clone().unwrap())).unwrap() != before);
        assert_eq!(
            materialize(temp.path(), &manifest, disk(file)).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        data.write_all_at(b"\0\0\0\0\0\0\0", 0).unwrap();
        let (file, _) = blocks::open_for_statepoint_verification(&root, &object).unwrap();
        materialize(temp.path(), &manifest, disk(file)).unwrap();

        if let Some(proof) = proof {
            use rusqlite::{params, Connection};
            let catalog = Catalog {
                db: Connection::open_in_memory().unwrap(),
                capture_wakeup: false,
                verified_digests: Default::default(),
            };
            catalog.db.execute_batch(
                "CREATE TABLE managed_blocks(resource_id TEXT PRIMARY KEY, backing_identity TEXT);
                 CREATE TABLE resources(resource_id TEXT PRIMARY KEY, immutable INTEGER, state TEXT);"
            ).unwrap();
            catalog.db.execute_batch(include_str!("schema_backing_identities.sql")).unwrap();
            catalog.db.execute(
                "INSERT INTO managed_blocks VALUES (?,?)",
                params![proof.resource_id, proof.legacy_identity],
            ).unwrap();
            catalog.db.execute(
                "INSERT INTO resources VALUES (?,1,'available')", [&proof.resource_id],
            ).unwrap();
            let wire = serde_json::to_vec(&object).unwrap();
            assert_eq!(
                blocks::open_object(&root, &object, false).unwrap_err().code,
                "E_BACKING_IDENTITY_UNPROVEN"
            );
            catalog.commit_verified_backings(&[proof]).unwrap();
            object.verified_identity = catalog.db.query_row(
                "SELECT durable_identity FROM verified_block_backings WHERE resource_id='disk'",
                [],
                |row| row.get(0),
            ).unwrap();
            assert_eq!(wire, serde_json::to_vec(&object).unwrap());
            blocks::open_object(&root, &object, false).unwrap();
        }
        assert_eq!(committed, manifest.digest().unwrap());
    }

    #[test]
    fn verified_disk_digest_reuses_exact_stamp_and_falls_back_on_tamper() {
        let temp = tempfile::tempdir().unwrap();
        let disk_path = temp.path().join("disk.raw");
        let data = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&disk_path)
            .unwrap();
        data.write_all_at(&[0x42u8; 4096], 0).unwrap();
        data.set_permissions(fs::Permissions::from_mode(0o400)).unwrap();
        data.sync_all().unwrap();
        let stamp = file_stamp(&data).unwrap();
        let expected_digest = digest(&[0x42u8; 4096]);

        let checkpoint = b"checkpoint";
        let point = Point {
            schema: "StatePoint/1".into(),
            capture_id: "point-reuse".into(),
            representation_id: "artifact-reuse".into(),
            incarnation_id: "source".into(),
            execution_epoch: 1,
            source_ram_digest: digest(b"ram-layout"),
            checkpoint_digest: digest(checkpoint),
            checkpoint_bytes: checkpoint.len() as u64,
            capture_anchor: "anchor".into(),
            helper_digest: digest(b"helper"),
            regions: vec![Region { gpa: 0, length: 4096 }],
            devices: Vec::new(),
            disk_generations: vec!["disk".into()],
        };
        let verified = BTreeMap::from([(
            "disk".to_string(),
            VerifiedDigest {
                resource_id: "disk".into(),
                bytes: 4096,
                digest: expected_digest.clone(),
                stamp: stamp.clone(),
            },
        )]);

        // Export reuses verified digest -> computed (hashed) list is empty.
        let ro = File::open(&disk_path).unwrap();
        let (manifest, computed) = write_capture(
            temp.path(),
            point.clone(),
            digest(b"bundle"),
            "commit".into(),
            checkpoint,
            &mut io::repeat(0),
            BTreeMap::from([("disk".to_string(), ro)]),
            &verified,
            None,
            MemoryOutput::Portable(None),
        )
        .unwrap();
        assert!(computed.is_empty());
        assert_eq!(manifest.disk_assets[0].digest, expected_digest);

        // Materialize reuses verified digest -> computed list is empty.
        let ro = File::open(&disk_path).unwrap();
        let (_, _, mat_computed) = materialize_in(
            temp.path(),
            &manifest,
            BTreeMap::from([("disk".to_string(), ro)]),
            temp.path(),
            Some(&crate::bulk_work::Cancel::default()),
            &verified,
            "import",
        )
        .unwrap();
        assert!(mat_computed.is_empty());

        // Missing proof -> falls back to full SHA-256 and returns computed entry.
        let ro = File::open(&disk_path).unwrap();
        let (_, _, fallback_computed) = materialize_in(
            temp.path(),
            &manifest,
            BTreeMap::from([("disk".to_string(), ro)]),
            temp.path(),
            Some(&crate::bulk_work::Cancel::default()),
            &BTreeMap::new(),
            "restore",
        )
        .unwrap();
        assert_eq!(fallback_computed.len(), 1);
        assert_eq!(fallback_computed[0].digest, expected_digest);

        // Tamper in-place (chmod 600 -> write -> chmod 400): stamp changes even
        // though the caller passes the stale VerifiedDigest -> falls back to
        // full SHA-256 and rejects with InvalidData.
        fs::set_permissions(&disk_path, fs::Permissions::from_mode(0o600)).unwrap();
        let rw = OpenOptions::new().read(true).write(true).open(&disk_path).unwrap();
        rw.write_all_at(b"corrupt", 0).unwrap();
        drop(rw);
        fs::set_permissions(&disk_path, fs::Permissions::from_mode(0o400)).unwrap();
        let ro = File::open(&disk_path).unwrap();
        let err = materialize_in(
            temp.path(),
            &manifest,
            BTreeMap::from([("disk".to_string(), ro)]),
            temp.path(),
            Some(&crate::bulk_work::Cancel::default()),
            &verified,
            "import",
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
