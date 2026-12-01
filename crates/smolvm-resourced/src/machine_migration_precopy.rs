//! Bounded x86_64 KVM dirty-epoch RAM precopy for live cross-Worker migration.
//!
//! - Source Worker drives `PRECOPY_START` / `PRECOPY_READ_ROUND` / `PRECOPY_ABORT`
//!   over the process-authenticated native VMM control socket, caches compressed
//!   1 MiB chunks directly in `statepoints/.chunks/objects/<uncompressed_sha256>`,
//!   streams compressed dirty chunks over a Unix stream FD to Source Node, and
//!   reuses clean chunks at `hold_source` when `precopy_final.coverage_verified`
//!   holds.
//! - Target Worker receives compressed chunks over a Unix stream FD, verifies
//!   BOTH compressed SHA-256 and decompressed zstd + uncompressed SHA-256, stores
//!   them under `<statepoints>/.precopy/<migration_id>/<hash>`, advertises them
//!   via `QueryMigrationPrecopy`, and hard-links verified chunks into the final
//!   `StatePoint` receive stage (returning `E_MIGRATION_PRECOPY_UNAVAILABLE` on
//!   any miss so Controller retries full transfer cleanly).

use super::{Input, fenced, source_plan, state};
use crate::ipc::{Fault, Request, Result, valid_digest, valid_id};
use crate::native_control::{Endpoint as NativeEndpoint, VmmPrecopyRegion};
use crate::statepoint_capture::PrecopyFinal;
use crate::statepoint_store::{self, DiskStamp, Region};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use smolvm_checkpoint::store::{self as checkpoint_store, CHUNK_SIZE};
use socket2::{Domain, Socket, Type};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub(crate) const PRECOPY_STREAM_ROLE: &str = "migration_precopy_stream";
const PRECOPY_END_MARKER: u8 = 0xa6;
const MAX_ROUND_HEADER_BYTES: usize = 4 << 20;
const MAX_ROUND_CHUNKS: usize = 1024;
const DEFAULT_ROUND_MAX_BYTES: usize = 256 << 20;
const MAX_ROUND_MAX_BYTES: usize = 512 << 20;

fn valid_chunk_hash(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn sha256_prefixed(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

fn precopy_unavailable(msg: impl ToString) -> Fault {
    Fault::new("E_MIGRATION_PRECOPY_UNAVAILABLE", msg.to_string())
}

fn precopy_invalid(msg: impl ToString) -> Fault {
    Fault::new("E_BACKUP_CLOSURE_INVALID", msg.to_string())
}

/// Plan handed to `statepoint_store::write_native_with_precopy` when
/// `precopy_final.coverage_verified == true` and all invariants match.
#[derive(Clone, Debug)]
pub(crate) struct SourcePrecopyPlan {
    pub chunks: Vec<Option<String>>,
    pub dirty_chunks: BTreeSet<usize>,
    pub session: u32,
    pub epoch: u32,
}

#[derive(Clone, Debug)]
struct ActiveSourcePrecopy {
    migration_id: String,
    ticket_digest: String,
    incarnation_id: String,
    execution_epoch: i64,
    session: u32,
    hold_token: String,
    regions: Vec<Region>,
    total_ram_bytes: u64,
    total_chunks: usize,
    round: u32,
    chunks: Vec<Option<String>>,
    tainted: bool,
}

/// Source-side in-memory precopy state held inside `StatePoints`.
#[derive(Default)]
pub(crate) struct SourcePrecopyState {
    active: Option<ActiveSourcePrecopy>,
}

impl SourcePrecopyState {
    pub(crate) fn clear(&mut self) -> Option<(String, u32, String)> {
        self.active
            .take()
            .map(|a| (a.incarnation_id, a.session, a.hold_token))
    }

    pub(crate) fn clear_for_migration(&mut self, migration_id: &str) -> Option<(String, u32, String)> {
        if self
            .active
            .as_ref()
            .is_some_and(|a| a.migration_id == migration_id)
        {
            self.clear()
        } else {
            None
        }
    }

    /// Consume and validate the source precopy chunk map against the frozen
    /// `precopy_final` delta from `CAPTURE_EXPORT`. Returns `None` on any
    /// mismatch or taint so caller falls back cleanly to full capture.
    pub(crate) fn take_verified_for_capture(
        &mut self,
        incarnation_id: &str,
        execution_epoch: i64,
        final_delta: Option<&PrecopyFinal>,
        point_regions: &[Region],
    ) -> Option<SourcePrecopyPlan> {
        let active = self.active.take()?;
        let Some(final_delta) = final_delta else {
            eprintln!(
                "resourced statepoint precopy_skip migration={} reason=missing_precopy_final",
                active.migration_id
            );
            return None;
        };
        let final_regions: Vec<Region> = final_delta
            .regions
            .iter()
            .map(|r| Region {
                gpa: r.gpa,
                length: r.length,
            })
            .collect();
        let reject = if active.tainted {
            Some("active_tainted".to_string())
        } else if !final_delta.coverage_verified || final_delta.taint_reason.is_some() {
            Some(format!(
                "unverified_final:{:?}",
                final_delta.taint_reason
            ))
        } else if active.incarnation_id != incarnation_id
            || active.execution_epoch != execution_epoch
        {
            Some(format!(
                "execution_mismatch:active=({},{}) capture=({},{})",
                active.incarnation_id, active.execution_epoch, incarnation_id, execution_epoch
            ))
        } else if active.session != final_delta.session
            || active.hold_token != final_delta.hold_token
        {
            Some("session_token_mismatch".to_string())
        } else if active.round == 0
            || active.total_chunks != final_delta.total_chunks
            || active.chunks.len() != final_delta.total_chunks
            || final_delta.chunk_size != CHUNK_SIZE
        {
            Some("chunk_geometry_mismatch".to_string())
        } else if active.regions != point_regions || final_regions != point_regions {
            Some("regions_mismatch".to_string())
        } else {
            None
        };
        if let Some(reason) = reject {
            eprintln!(
                "resourced statepoint precopy_skip migration={} reason={reason}",
                active.migration_id
            );
            return None;
        }
        Some(SourcePrecopyPlan {
            chunks: active.chunks,
            dirty_chunks: final_delta.dirty_chunks.iter().copied().collect(),
            session: final_delta.session,
            epoch: final_delta.epoch,
        })
    }
}

#[derive(Clone, Debug)]
struct VerifiedTargetChunk {
    compressed_bytes: u64,
    compressed_digest: String,
    stamp: DiskStamp,
}

#[derive(Default)]
struct TargetPrecopyInner {
    by_migration: BTreeMap<String, BTreeMap<String, VerifiedTargetChunk>>,
    ram: BTreeMap<String, IncomingRam>,
}

struct IncomingRam {
    file: File,
    hashes: Vec<Option<String>>,
    bytes: u64,
    sealed: bool,
    stamp: DiskStamp,
}

impl IncomingRam {
    fn chunk_len(&self, index: usize) -> Option<usize> {
        (index < self.hashes.len()).then(|| (self.bytes - index as u64 * CHUNK_SIZE as u64).min(CHUNK_SIZE as u64) as usize)
    }
}

/// Target-side migration-scoped store of verified precopy chunks.
#[derive(Clone)]
pub(crate) struct TargetPrecopyStore {
    root: PathBuf,
    inner: Arc<Mutex<TargetPrecopyInner>>,
}

impl TargetPrecopyStore {
    pub(crate) fn open(statepoints_dir: &Path) -> io::Result<Self> {
        let root = statepoints_dir.join(".precopy");
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        fs::create_dir_all(&root)?;
        Ok(Self {
            root,
            inner: Arc::new(Mutex::new(TargetPrecopyInner::default())),
        })
    }

    pub(crate) fn has_ram(&self, migration: &str) -> bool {
        self.inner.lock().unwrap().ram.contains_key(migration)
    }

    pub(crate) fn reserve_ram(&self, migration: &str, bytes: u64) -> Result<PathBuf> {
        let path = self.root.join(migration).join("memory.raw");
        let mut state = self.inner.lock().unwrap();
        if let Some(ram) = state.ram.get(migration) {
            return if ram.bytes == bytes { Ok(path) } else { Err(precopy_invalid("target RAM geometry changed")) };
        }
        fs::create_dir_all(path.parent().unwrap()).map_err(precopy_invalid)?;
        let file = OpenOptions::new().read(true).write(true).create_new(true)
            .mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&path).map_err(precopy_invalid)?;
        file.set_len(bytes).map_err(precopy_invalid)?;
        let stamp = statepoint_store::file_stamp(&file).map_err(precopy_invalid)?;
        state.ram.insert(migration.into(), IncomingRam {
            file, bytes, stamp, hashes: vec![None; bytes.div_ceil(CHUNK_SIZE as u64) as usize], sealed: false,
        });
        Ok(path)
    }

    pub(crate) fn finish_ram(
        &self, migration: &str, index: &checkpoint_store::ChunkedFile,
        cancel: &crate::bulk_work::Cancel,
    ) -> Result<File> {
        let mut state = self.inner.lock().unwrap();
        let ram = state.ram.get_mut(migration).ok_or_else(|| precopy_invalid("missing prepared target RAM"))?;
        if statepoint_store::file_stamp(&ram.file).map_err(precopy_invalid)? != ram.stamp ||
            ram.bytes != index.size() || ram.hashes.len() != index.chunks() {
            return Err(precopy_invalid("incoming RAM index differs from the target geometry"));
        }
        if ram.sealed && ram.hashes != index.hashes() {
            return Err(precopy_invalid("sealed target RAM differs from the final index"));
        }
        let bytes = index.hashes().iter().zip(&ram.hashes)
            .filter(|(wanted, have)| wanted.is_some() && wanted != have).count() as u64 * CHUNK_SIZE as u64;
        if bytes != 0 {
            crate::admission::require_storage_write(&ram.file, bytes)?;
        }
        index.apply_changes(&ram.hashes, || cancel.check(), |offset, length, data| {
            match data {
                Some(bytes) => ram.file.write_all_at(bytes, offset),
                None if unsafe { libc::fallocate(ram.file.as_raw_fd(), libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                    offset as i64, length as i64) } != 0 => Err(io::Error::last_os_error()),
                None => Ok(()),
            }
        }).map_err(precopy_invalid)?;
        ram.hashes.clone_from_slice(index.hashes());
        ram.file.sync_data().map_err(precopy_invalid)?;
        ram.stamp = statepoint_store::file_stamp(&ram.file).map_err(precopy_invalid)?;
        ram.sealed = true;
        File::open(format!("/proc/self/fd/{}", ram.file.as_raw_fd())).map_err(precopy_invalid)
    }

    pub(crate) fn remove(&self, migration_id: &str) {
        if !valid_id(migration_id) {
            return;
        }
        if let Ok(mut guard) = self.inner.lock() {
            guard.by_migration.remove(migration_id);
            guard.ram.remove(migration_id);
        }
        let dir = self.root.join(migration_id);
        if dir.exists() {
            let _ = fs::remove_dir_all(dir);
        }
    }

    pub(crate) fn store_verified(
        &self,
        migration_id: &str,
        hash: &str,
        compressed: &[u8],
        compressed_digest: &str,
        max_uncompressed: usize,
        indices: &[usize],
    ) -> Result<bool> {
        if !valid_id(migration_id) || !valid_chunk_hash(hash) || !valid_digest(compressed_digest) {
            return Err(precopy_invalid("invalid precopy chunk scope or digest"));
        }
        if sha256_prefixed(compressed) != compressed_digest {
            return Err(precopy_invalid(
                "precopy chunk compressed digest differs from stream header",
            ));
        }
        let raw = checkpoint_store::verify_compressed_chunk(hash, compressed, max_uncompressed)
            .map_err(precopy_invalid)?;

        let dir = self.root.join(migration_id);
        fs::create_dir_all(&dir).map_err(precopy_invalid)?;
        let dest = dir.join(hash);
        let verify_existing = || -> Result<DiskStamp> {
            let mut file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW)
                .open(&dest).map_err(precopy_invalid)?;
            let stamp = statepoint_store::file_stamp(&file).map_err(precopy_invalid)?;
            let mut digest = sha2::Sha256::new();
            if stamp.bytes != compressed.len() as u64
                || io::copy(&mut file, &mut digest).map_err(precopy_invalid)? != stamp.bytes
                || format!("sha256:{:x}", digest.finalize()) != compressed_digest
                || statepoint_store::file_stamp(&file).map_err(precopy_invalid)? != stamp
            {
                return Err(precopy_invalid("existing precopy chunk differs from the verified packet"));
            }
            Ok(stamp)
        };

        let stamp = if dest.exists() {
            verify_existing()?
        } else {
            let mut tmp = tempfile::Builder::new()
                .prefix(".chunk-")
                .tempfile_in(&dir)
                .map_err(precopy_invalid)?;
            crate::admission::require_storage_write(tmp.as_file(), compressed.len() as u64)?;
            tmp.write_all(compressed).map_err(precopy_invalid)?;
            let perms = std::os::unix::fs::PermissionsExt::from_mode(0o400);
            fs::set_permissions(tmp.path(), perms).map_err(precopy_invalid)?;
            match tmp.persist_noclobber(&dest) {
                Ok(file) => statepoint_store::file_stamp(&file).map_err(precopy_invalid)?,
                Err(err) if err.error.kind() == io::ErrorKind::AlreadyExists => verify_existing()?,
                Err(err) => return Err(precopy_invalid(err.error)),
            }
        };

        let mut guard = self.inner.lock().unwrap();
        if !indices.is_empty() {
            let ram = guard.ram.get_mut(migration_id).ok_or_else(|| precopy_invalid("missing prepared target RAM"))?;
            if ram.sealed || statepoint_store::file_stamp(&ram.file).map_err(precopy_invalid)? != ram.stamp ||
                indices.iter().any(|&slot| ram.chunk_len(slot) != Some(raw.len())) {
                return Err(precopy_invalid("ram chunk is outside the open target geometry"));
            }
            for &slot in indices {
                if ram.hashes[slot].as_deref() == Some(hash) {
                    continue;
                }
                crate::admission::require_storage_write(&ram.file, raw.len() as u64)?;
                ram.file.write_all_at(&raw, slot as u64 * CHUNK_SIZE as u64).map_err(precopy_invalid)?;
                ram.hashes[slot] = Some(hash.to_owned());
            }
            ram.stamp = statepoint_store::file_stamp(&ram.file).map_err(precopy_invalid)?;
        }
        let map = guard
            .by_migration
            .entry(migration_id.to_owned())
            .or_default();
        let inserted = map
            .insert(
                hash.to_owned(),
                VerifiedTargetChunk {
                    compressed_bytes: compressed.len() as u64,
                    compressed_digest: compressed_digest.to_owned(),
                    stamp,
                },
            )
            .is_none();
        Ok(inserted)
    }

    /// Return a bounded page of verified precopy chunks for `migration_id` whose
    /// backing file on disk still matches its verified `DiskStamp`, keeping
    /// each Worker seqpacket reply safely under `ipc::MAX_PACKET` (64 KiB).
    pub(crate) fn query_valid_page(
        &self,
        migration_id: &str,
        after: Option<&str>,
        limit: usize,
    ) -> (BTreeMap<String, String>, Option<String>) {
        let mut out = BTreeMap::new();
        if !valid_id(migration_id) {
            return (out, None);
        }
        let limit = limit.clamp(1, 256);
        let snapshot: Vec<(String, VerifiedTargetChunk)> = {
            let guard = self.inner.lock().unwrap();
            match guard.by_migration.get(migration_id) {
                Some(entries) => entries
                    .iter()
                    .filter(|(k, _)| after.is_none_or(|cursor| k.as_str() > cursor))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                None => return (out, None),
            }
        };
        let dir = self.root.join(migration_id);
        let mut last_key = None;
        for (hash, entry) in snapshot {
            let path = dir.join(&hash);
            let ok = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&path)
                .and_then(|f| statepoint_store::file_stamp(&f))
                .is_ok_and(|live| live == entry.stamp);
            if ok {
                if out.len() >= limit {
                    return (out, last_key);
                }
                last_key = Some(hash.clone());
                out.insert(hash, entry.compressed_digest);
            }
        }
        (out, None)
    }

    #[cfg(test)]
    pub(crate) fn query_valid(&self, migration_id: &str) -> BTreeMap<String, String> {
        self.query_valid_page(migration_id, None, 256).0
    }

    /// Verify and hard-link one precopied chunk into the target `receive` stage.
    /// Returns `E_MIGRATION_PRECOPY_UNAVAILABLE` if missing or modified so the
    /// Controller can transparently retry the full transfer.
    pub(crate) fn adopt_into_stage(
        &self,
        migration_id: &str,
        hash: &str,
        expected_bytes: u64,
        expected_digest: &str,
        target: &Path,
    ) -> Result<DiskStamp> {
        if !valid_id(migration_id) || !valid_chunk_hash(hash) || !valid_digest(expected_digest) {
            return Err(precopy_unavailable("invalid precopy chunk reference"));
        }
        let entry = {
            let guard = self.inner.lock().unwrap();
            guard
                .by_migration
                .get(migration_id)
                .and_then(|m| m.get(hash))
                .cloned()
        }
        .ok_or_else(|| precopy_unavailable("precopy chunk is not staged on target"))?;

        if entry.compressed_bytes != expected_bytes || entry.compressed_digest != expected_digest {
            return Err(precopy_unavailable(
                "precopy chunk metadata differs from final StatePoint member",
            ));
        }

        let source_path = self.root.join(migration_id).join(hash);
        let source_file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&source_path)
            .map_err(|_| precopy_unavailable("precopy chunk file disappeared on target"))?;
        let live_stamp = statepoint_store::file_stamp(&source_file)
            .map_err(|_| precopy_unavailable("precopy chunk stat failed on target"))?;
        if live_stamp != entry.stamp {
            return Err(precopy_unavailable("precopy chunk changed on target disk"));
        }

        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(precopy_invalid)?;
        }
        fs::hard_link(&source_path, target)
            .map_err(|_| precopy_unavailable("failed to link precopy chunk into stage"))?;
        // Hard-linking increments nlink and updates inode ctime; verify the
        // linked path still refers to the exact same immutable inode & size.
        use std::os::unix::fs::MetadataExt;
        let src_meta = source_file
            .metadata()
            .map_err(|_| precopy_unavailable("failed to stat precopy source"))?;
        let linked = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(target)
            .map_err(|_| precopy_unavailable("failed to verify linked precopy chunk"))?;
        let linked_meta = linked
            .metadata()
            .map_err(|_| precopy_unavailable("failed to stat linked precopy chunk"))?;
        if linked_meta.dev() != src_meta.dev()
            || linked_meta.ino() != src_meta.ino()
            || linked_meta.len() != expected_bytes
            || (linked_meta.mode() & 0o777) != 0o400
        {
            return Err(precopy_unavailable("linked precopy chunk inode mismatch"));
        }
        let linked_stamp = statepoint_store::file_stamp(&linked)
            .map_err(|_| precopy_unavailable("failed to stamp linked precopy chunk"))?;
        // Keep stored stamp synchronized with post-link ctime for any retry.
        if let Ok(mut guard) = self.inner.lock() {
            if let Some(item) = guard
                .by_migration
                .get_mut(migration_id)
                .and_then(|m| m.get_mut(hash))
            {
                item.stamp = linked_stamp.clone();
            }
        }
        Ok(linked_stamp)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SourceRoundInput {
    #[serde(flatten)]
    migration: Input,
    round: u32,
    #[serde(default)]
    max_bytes: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct QueryInput {
    migration_id: String,
    #[serde(default)]
    after: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PrecopyStreamChunk {
    pub hash: String,
    pub compressed_bytes: u64,
    pub compressed_digest: String,
    pub uncompressed_bytes: usize,
    pub indices: Vec<usize>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PrecopyStreamHeader {
    pub protocol: String,
    pub migration_id: String,
    pub ticket_digest: String,
    pub round: u32,
    pub session: u32,
    pub hold_token: String,
    pub manual_protect: bool,
    pub tainted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taint_reason: Option<String>,
    pub total_ram_bytes: u64,
    pub total_chunks: usize,
    pub kvm_dirty_pages: u64,
    pub userspace_dirty_pages: u64,
    pub combined_dirty_pages: u64,
    pub repeated_dirty_pages: u64,
    pub dirty_chunks_this_round: usize,
    pub remaining_pending_chunks: usize,
    pub zero_chunks_count: usize,
    pub harvest_us: u64,
    pub read_us: u64,
    #[serde(default)]
    pub arm_ioctl_us: u64,
    #[serde(default)]
    pub extent_scan_us: u64,
    #[serde(default)]
    pub ram_copy_us: u64,
    #[serde(default)]
    pub arming_slots: u64,
    pub compress_us: u64,
    pub chunks: Vec<PrecopyStreamChunk>,
}

fn unix_stream_from_fd(descriptor: OwnedFd) -> Result<UnixStream> {
    let socket = Socket::from(descriptor);
    if socket.domain().map_err(precopy_invalid)? != Domain::UNIX
        || socket.r#type().map_err(precopy_invalid)? != Type::STREAM
        || !socket.peer_addr().map_err(precopy_invalid)?.is_unix()
    {
        return Err(precopy_invalid("precopy requires a connected Unix stream"));
    }
    let stream = UnixStream::from(OwnedFd::from(socket));
    stream.set_nonblocking(false).map_err(precopy_invalid)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(precopy_invalid)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .map_err(precopy_invalid)?;
    Ok(stream)
}

fn random_hold_token() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| Fault::new("E_HOST_IO", "random precopy token"))?;
    if bytes.iter().all(|&b| b == 0) {
        bytes[0] = 1;
    }
    Ok(hex::encode(bytes))
}

fn convert_regions(raw: &[VmmPrecopyRegion]) -> Vec<Region> {
    raw.iter()
        .map(|r| Region {
            gpa: r.gpa,
            length: r.length,
        })
        .collect()
}

fn compress_round_chunks(
    cache_root: &Path,
    chunk_indices: &[usize],
    payload: &[u8],
    total_ram_bytes: u64,
) -> io::Result<Vec<(usize, Option<(String, Vec<u8>)>, usize)>> {
    let mut slices: Vec<(usize, &[u8], usize)> = Vec::with_capacity(chunk_indices.len());
    let mut cursor = 0usize;
    for &idx in chunk_indices {
        let flat = (idx as u64) * (CHUNK_SIZE as u64);
        let len = ((total_ram_bytes - flat) as usize).min(CHUNK_SIZE);
        let end = cursor + len;
        if end > payload.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated VMM precopy round payload",
            ));
        }
        slices.push((idx, &payload[cursor..end], len));
        cursor = end;
    }
    if cursor != payload.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing bytes in VMM precopy round payload",
        ));
    }

    let threads = thread::available_parallelism()
        .map(|n| n.get().clamp(1, 4))
        .unwrap_or(2)
        .min(slices.len().max(1));
    if threads <= 1 || slices.len() <= 2 {
        return slices
            .into_iter()
            .map(|(idx, data, len)| {
                let cached = checkpoint_store::cache_chunk_with_write_check(
                    cache_root, data, Some(statepoint_store::check_export_write),
                )?;
                Ok((idx, cached, len))
            })
            .collect();
    }

    let mut results: Vec<Option<io::Result<(usize, Option<(String, Vec<u8>)>, usize)>>> =
        (0..slices.len()).map(|_| None).collect();
    let results_ref = Mutex::new(&mut results);
    let next = std::sync::atomic::AtomicUsize::new(0);
    thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| loop {
                let pos = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if pos >= slices.len() {
                    break;
                }
                let (idx, data, len) = slices[pos];
                let res = checkpoint_store::cache_chunk_with_write_check(
                    cache_root, data, Some(statepoint_store::check_export_write),
                )
                    .map(|cached| (idx, cached, len));
                results_ref.lock().unwrap()[pos] = Some(res);
            });
        }
    });
    results
        .into_iter()
        .map(|slot| slot.expect("every chunk processed"))
        .collect()
}

fn spawn_stream_writer(
    mut stream: UnixStream,
    header: PrecopyStreamHeader,
    payloads: Vec<Vec<u8>>,
) -> Result<()> {
    let header_bytes = serde_json::to_vec(&header).map_err(precopy_invalid)?;
    let header_len = u32::try_from(header_bytes.len())
        .map_err(|_| precopy_invalid("precopy stream header exceeds u32"))?;
    thread::Builder::new()
        .name("precopy-send".into())
        .spawn(move || {
            let _ = (|| -> io::Result<()> {
                stream.write_all(&header_len.to_be_bytes())?;
                stream.write_all(&header_bytes)?;
                for buf in payloads {
                    stream.write_all(&buf)?;
                }
                stream.write_all(&[PRECOPY_END_MARKER])?;
                stream.flush()
            })();
        })
        .map_err(|e| Fault::new("E_HOST_IO", e.to_string()))?;
    Ok(())
}

/// Inspect whether the live Source VMM supports x86_64 KVM bitmap precopy.
pub(super) fn inspect_source_capability(
    inventory: &crate::native_control::Inventory,
) -> Option<Value> {
    if std::env::var_os("SMOLVM_DISABLE_MIGRATION_PRECOPY").is_some() {
        return None;
    }
    let cov = inventory.ram_precopy_dirty_epoch_v1.as_ref()?;
    if !cov.supported || !cov.manual_protect_available {
        return Some(json!({
            "supported": false,
            "blocker": cov.blocker,
        }));
    }
    Some(json!({
        "supported": true,
        "manual_protect": cov.manual_protect_available,
        "page_size": cov.page_size,
        "chunk_size": cov.chunk_size,
        "total_ram_bytes": cov.total_ram_bytes,
    }))
}

pub(super) fn target_preflight_supported() -> bool {
    std::env::var_os("SMOLVM_DISABLE_MIGRATION_PRECOPY").is_none()
}

impl crate::worker::Worker {
    /// Best-effort abort of any active Source precopy dirty-epoch session.
    pub(crate) fn abort_source_precopy_if_any(&mut self, migration_id: Option<&str>) {
        let cleared = match migration_id {
            Some(id) => self.statepoints.precopy.clear_for_migration(id),
            None => self.statepoints.precopy.clear(),
        };
        if let Some((incarnation_id, session, hold_token)) = cleared {
            if let Ok(endpoint) =
                NativeEndpoint::load(&self.catalog.db, &incarnation_id, &self.boot)
            {
                let _ = endpoint.precopy_abort(Some((session, &hold_token)));
            }
        }
    }

    pub(crate) fn migration_precopy_round(
        &mut self,
        request: &Request,
        descriptors: Vec<OwnedFd>,
    ) -> Result<Value> {
        let input: SourceRoundInput = request.payload()?;
        input.migration.validate(&self.catalog, request)?;
        let ticket = input.migration.ticket();
        if ticket.mode != "live"
            || input.migration.request.step != "inspect_source"
            || input.round == 0
            || descriptors.len() != 1
            || request.fd_table.len() != 1
            || request.fd_table[0].role != PRECOPY_STREAM_ROLE
            || request.fd_table[0].resource_id != ticket.id
        {
            return Err(Fault::invalid("invalid source precopy round scope or descriptor"));
        }
        if let Some((phase, _)) = state(&self.catalog, &input.migration)? {
            if !matches!(phase.as_str(), "new" | "reserved") {
                return Err(fenced("migration already advanced past live precopy"));
            }
        }
        let (execution, _) = source_plan(&self.catalog, &input.migration)?;
        self.verify_live_execution(&execution)?;
        let endpoint = NativeEndpoint::load(&self.catalog.db, &execution.incarnation_id, &self.boot)?;
        let stream = unix_stream_from_fd(descriptors.into_iter().next().unwrap())?;
        let max_bytes = input
            .max_bytes
            .unwrap_or(DEFAULT_ROUND_MAX_BYTES)
            .clamp(CHUNK_SIZE, MAX_ROUND_MAX_BYTES);

        if input.round == 1 {
            self.abort_source_precopy_if_any(None);
            let session_id = 1u32;
            let hold_token = random_hold_token()?;
            let started = endpoint.precopy_start(session_id, &hold_token)?;
            let regions = convert_regions(&started.regions);
            self.statepoints.precopy.active = Some(ActiveSourcePrecopy {
                migration_id: ticket.id.clone(),
                ticket_digest: input.migration.ticket_digest.clone(),
                incarnation_id: execution.incarnation_id.clone(),
                execution_epoch: execution.execution_epoch,
                session: session_id,
                hold_token,
                regions,
                total_ram_bytes: started.total_ram_bytes,
                total_chunks: started.total_chunks,
                round: 0,
                chunks: vec![None; started.total_chunks],
                tainted: false,
            });
        }

        let (session_id, hold_token, total_ram_bytes, total_chunks) = {
            let active = self
                .statepoints
                .precopy
                .active
                .as_ref()
                .ok_or_else(|| fenced("no active source precopy session"))?;
            if active.migration_id != ticket.id
                || active.ticket_digest != input.migration.ticket_digest
                || active.incarnation_id != execution.incarnation_id
                || active.execution_epoch != execution.execution_epoch
                || input.round != active.round + 1
            {
                return Err(fenced("source precopy round or execution epoch mismatch"));
            }
            (
                active.session,
                active.hold_token.clone(),
                active.total_ram_bytes,
                active.total_chunks,
            )
        };

        let (vmm_hdr, raw_payload) = match endpoint.precopy_read_round(
            session_id,
            &hold_token,
            input.round,
            max_bytes,
        ) {
            Ok(pair) => pair,
            Err(err) => {
                self.abort_source_precopy_if_any(Some(&ticket.id));
                return Err(err);
            }
        };

        if vmm_hdr.tainted {
            self.abort_source_precopy_if_any(Some(&ticket.id));
            let header = PrecopyStreamHeader {
                protocol: "MigrationPrecopyStream/1".into(),
                migration_id: ticket.id.clone(),
                ticket_digest: input.migration.ticket_digest.clone(),
                round: input.round,
                session: session_id,
                hold_token,
                manual_protect: vmm_hdr.manual_protect,
                tainted: true,
                taint_reason: vmm_hdr.taint_reason,
                total_ram_bytes,
                total_chunks,
                kvm_dirty_pages: vmm_hdr.kvm_dirty_pages,
                userspace_dirty_pages: vmm_hdr.userspace_dirty_pages,
                combined_dirty_pages: vmm_hdr.combined_dirty_pages,
                repeated_dirty_pages: vmm_hdr.repeated_dirty_pages,
                dirty_chunks_this_round: vmm_hdr.dirty_chunks_this_round,
                remaining_pending_chunks: vmm_hdr.remaining_pending_chunks,
                zero_chunks_count: vmm_hdr.zero_chunks.len(),
                harvest_us: vmm_hdr.harvest_us,
                read_us: vmm_hdr.read_us,
                arm_ioctl_us: vmm_hdr.arm_ioctl_us,
                extent_scan_us: vmm_hdr.extent_scan_us,
                ram_copy_us: vmm_hdr.ram_copy_us,
                arming_slots: vmm_hdr.arming_slots,
                compress_us: 0,
                chunks: Vec::new(),
            };
            spawn_stream_writer(stream, header, Vec::new())?;
            return Ok(json!({"streaming": true, "round": input.round, "tainted": true}));
        }

        let compress_start = Instant::now();
        let cache_root = self.statepoints.directory().join(".chunks");
        let compressed_items = compress_round_chunks(
            &cache_root,
            &vmm_hdr.data_chunks,
            &raw_payload,
            total_ram_bytes,
        )
        .map_err(|e| Fault::new("E_HOST_IO", e.to_string()))?;
        let compress_us = compress_start.elapsed().as_micros() as u64;

        let active = self.statepoints.precopy.active.as_mut().unwrap();
        for &zero_idx in &vmm_hdr.zero_chunks {
            if zero_idx < active.chunks.len() {
                active.chunks[zero_idx] = None;
            }
        }

        let mut wire_chunks: Vec<PrecopyStreamChunk> = Vec::new();
        let mut wire_payloads = Vec::new();
        let mut slots = BTreeMap::new();
        for (idx, cached, uncompressed_len) in compressed_items {
            active.chunks[idx] = cached.as_ref().map(|(hash, _)| hash.clone());
            if let Some((hash, compressed)) = cached {
                if let Some(&slot) = slots.get(&hash) {
                    let chunk: &mut PrecopyStreamChunk = &mut wire_chunks[slot];
                    chunk.indices.push(idx);
                    continue;
                }
                slots.insert(hash.clone(), wire_chunks.len());
                wire_chunks.push(PrecopyStreamChunk {
                    hash,
                    compressed_bytes: compressed.len() as u64,
                    compressed_digest: sha256_prefixed(&compressed),
                    uncompressed_bytes: uncompressed_len,
                    indices: vec![idx],
                });
                wire_payloads.push(compressed);
            }
        }
        active.round = input.round;

        eprintln!(
            "resourced precopy source migration={} round={} dirty_pages={} (kvm={} us={} repeat={}) data_chunks={} wire_chunks={} zero_chunks={} remaining={} harvest_us={} read_us={} compress_us={}",
            ticket.id,
            input.round,
            vmm_hdr.combined_dirty_pages,
            vmm_hdr.kvm_dirty_pages,
            vmm_hdr.userspace_dirty_pages,
            vmm_hdr.repeated_dirty_pages,
            vmm_hdr.data_chunks.len(),
            wire_chunks.len(),
            vmm_hdr.zero_chunks.len(),
            vmm_hdr.remaining_pending_chunks,
            vmm_hdr.harvest_us,
            vmm_hdr.read_us,
            compress_us,
        );

        let header = PrecopyStreamHeader {
            protocol: "MigrationPrecopyStream/1".into(),
            migration_id: ticket.id.clone(),
            ticket_digest: input.migration.ticket_digest.clone(),
            round: input.round,
            session: session_id,
            hold_token,
            manual_protect: vmm_hdr.manual_protect,
            tainted: false,
            taint_reason: None,
            total_ram_bytes,
            total_chunks,
            kvm_dirty_pages: vmm_hdr.kvm_dirty_pages,
            userspace_dirty_pages: vmm_hdr.userspace_dirty_pages,
            combined_dirty_pages: vmm_hdr.combined_dirty_pages,
            repeated_dirty_pages: vmm_hdr.repeated_dirty_pages,
            dirty_chunks_this_round: vmm_hdr.dirty_chunks_this_round,
            remaining_pending_chunks: vmm_hdr.remaining_pending_chunks,
            zero_chunks_count: vmm_hdr.zero_chunks.len(),
            harvest_us: vmm_hdr.harvest_us,
            read_us: vmm_hdr.read_us,
            arm_ioctl_us: vmm_hdr.arm_ioctl_us,
            extent_scan_us: vmm_hdr.extent_scan_us,
            ram_copy_us: vmm_hdr.ram_copy_us,
            arming_slots: vmm_hdr.arming_slots,
            compress_us,
            chunks: wire_chunks,
        };
        spawn_stream_writer(stream, header, wire_payloads)?;
        Ok(json!({"streaming": true, "round": input.round, "tainted": false}))
    }

    pub(crate) fn receive_migration_precopy(
        &mut self,
        request: &Request,
        descriptors: Vec<OwnedFd>,
    ) -> Result<Value> {
        let round: SourceRoundInput = request.payload()?;
        let input = round.migration;
        input.validate(&self.catalog, request)?;
        let ticket = input.ticket();
        if ticket.mode != "live"
            || input.request.step != "preflight_target"
            || round.round == 0
            || round.max_bytes.is_some()
            || descriptors.len() != 1
            || request.fd_table.len() != 1
            || request.fd_table[0].role != PRECOPY_STREAM_ROLE
            || request.fd_table[0].resource_id != ticket.id
        {
            return Err(Fault::invalid(
                "invalid target precopy receive scope or descriptor",
            ));
        }
        if !matches!(state(&self.catalog, &input)?, Some((phase, None)) if phase == "reserved")
            || !crate::migration_preparation::ready(&self.catalog, &ticket.id, &self.boot)? {
            return Err(fenced("target migration has no prepared KVM and open precopy reservation"));
        }
        let mut stream = unix_stream_from_fd(descriptors.into_iter().next().unwrap())?;
        let mut prefix = [0u8; 4];
        stream.read_exact(&mut prefix).map_err(precopy_invalid)?;
        let header_len = u32::from_be_bytes(prefix) as usize;
        if header_len == 0 || header_len > MAX_ROUND_HEADER_BYTES {
            return Err(precopy_invalid("invalid precopy stream header length"));
        }
        let mut header_raw = vec![0u8; header_len];
        stream.read_exact(&mut header_raw).map_err(precopy_invalid)?;
        let header: PrecopyStreamHeader =
            serde_json::from_slice(&header_raw).map_err(precopy_invalid)?;
        if header.protocol != "MigrationPrecopyStream/1"
            || header.migration_id != ticket.id
            || header.ticket_digest != input.ticket_digest
            || header.round != round.round
            || header.chunks.len() > MAX_ROUND_CHUNKS
        {
            return Err(precopy_invalid("precopy stream header scope differs from ticket"));
        }

        let verify_start = Instant::now();
        let mut wire_bytes = 0u64;
        let mut raw_chunks: Vec<(&PrecopyStreamChunk, Vec<u8>)> =
            Vec::with_capacity(header.chunks.len());
        let mut indices = BTreeSet::new();
        for chunk in &header.chunks {
            if chunk.indices.is_empty() || chunk.indices.iter().any(|&idx| idx >= header.total_chunks || !indices.insert(idx))
                || chunk.compressed_bytes == 0
                || chunk.compressed_bytes > (CHUNK_SIZE + 128 * 1024) as u64
                || chunk.uncompressed_bytes == 0
                || chunk.uncompressed_bytes > CHUNK_SIZE
            {
                return Err(precopy_invalid("precopy chunk size out of bounds"));
            }
            let mut buf = vec![0u8; chunk.compressed_bytes as usize];
            stream.read_exact(&mut buf).map_err(precopy_invalid)?;
            wire_bytes = wire_bytes.saturating_add(chunk.compressed_bytes);
            raw_chunks.push((chunk, buf));
        }
        let mut end = [0u8; 1];
        stream.read_exact(&mut end).map_err(precopy_invalid)?;
        if end[0] != PRECOPY_END_MARKER || stream.read(&mut end).map_err(precopy_invalid)? != 0 {
            return Err(precopy_invalid("precopy stream completion marker invalid"));
        }

        let mut chunks_stored = 0usize;
        let mut bytes_stored = 0u64;
        if !header.tainted && !raw_chunks.is_empty() {
            let threads = thread::available_parallelism()
                .map(|n| n.get().clamp(1, 4))
                .unwrap_or(2)
                .min(raw_chunks.len());
            let mut results: Vec<Option<Result<(bool, u64)>>> =
                (0..raw_chunks.len()).map(|_| None).collect();
            if threads <= 1 || raw_chunks.len() <= 2 {
                for (pos, (chunk, buf)) in raw_chunks.iter().enumerate() {
                    let res = self
                        .precopy_target
                        .store_verified(
                            &ticket.id,
                            &chunk.hash,
                            buf,
                            &chunk.compressed_digest,
                            chunk.uncompressed_bytes,
                            &chunk.indices,
                        )
                        .map(|ins| (ins, chunk.compressed_bytes));
                    results[pos] = Some(res);
                }
            } else {
                let results_ref = Mutex::new(&mut results);
                let next = std::sync::atomic::AtomicUsize::new(0);
                let store = &self.precopy_target;
                let mig_id = ticket.id.as_str();
                thread::scope(|scope| {
                    for _ in 0..threads {
                        scope.spawn(|| loop {
                            let pos = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if pos >= raw_chunks.len() {
                                break;
                            }
                            let (chunk, ref buf) = raw_chunks[pos];
                            let res = store
                                .store_verified(
                                    mig_id,
                                    &chunk.hash,
                                    buf,
                                    &chunk.compressed_digest,
                                    chunk.uncompressed_bytes,
                                    &chunk.indices,
                                )
                                .map(|ins| (ins, chunk.compressed_bytes));
                            results_ref.lock().unwrap()[pos] = Some(res);
                        });
                    }
                });
            }
            for item in results {
                let (inserted, bytes) = item.expect("every received chunk verified")?;
                if inserted {
                    chunks_stored += 1;
                    bytes_stored = bytes_stored.saturating_add(bytes);
                }
            }
        }
        let verify_us = verify_start.elapsed().as_micros() as u64;
        eprintln!(
            "resourced precopy target migration={} round={} tainted={} chunks={} stored={} wire_bytes={} verify_us={}",
            ticket.id,
            header.round,
            header.tainted,
            header.chunks.len(),
            chunks_stored,
            wire_bytes,
            verify_us,
        );
        Ok(json!({
            "round": header.round,
            "manual_protect": header.manual_protect,
            "tainted": header.tainted,
            "taint_reason": header.taint_reason,
            "total_ram_bytes": header.total_ram_bytes,
            "total_chunks": header.total_chunks,
            "kvm_dirty_pages": header.kvm_dirty_pages,
            "userspace_dirty_pages": header.userspace_dirty_pages,
            "combined_dirty_pages": header.combined_dirty_pages,
            "repeated_dirty_pages": header.repeated_dirty_pages,
            "dirty_chunks_this_round": header.dirty_chunks_this_round,
            "remaining_pending_chunks": header.remaining_pending_chunks,
            "zero_chunks_count": header.zero_chunks_count,
            "wire_chunks": header.chunks.len(),
            "wire_bytes": wire_bytes,
            "chunks_stored": chunks_stored,
            "bytes_stored": bytes_stored,
            "harvest_us": header.harvest_us,
            "read_us": header.read_us,
            "arm_ioctl_us": header.arm_ioctl_us,
            "extent_scan_us": header.extent_scan_us,
            "ram_copy_us": header.ram_copy_us,
            "arming_slots": header.arming_slots,
            "compress_us": header.compress_us,
            "verify_us": verify_us,
        }))
    }

    pub(crate) fn migration_precopy_abort(&mut self, request: &Request) -> Result<Value> {
        let input: Input = request.payload()?;
        input.validate(&self.catalog, request)?;
        if input.ticket().mode != "live" || input.request.step != "inspect_source" {
            return Err(Fault::invalid("invalid precopy source"));
        }
        let known = self.statepoints.precopy.active.is_some();
        self.abort_source_precopy_if_any(Some(&input.ticket().id));
        // A restarted Worker has no pre-copy state. Match the exact source
        // execution before clearing the VMM's abandoned dirty epoch.
        if !known {
            if let Ok((execution, _)) = source_plan(&self.catalog, &input) {
                if let Ok(endpoint) =
                    NativeEndpoint::load(&self.catalog.db, &execution.incarnation_id, &self.boot)
                {
                    let _ = endpoint.precopy_abort(None);
                }
            }
        }
        Ok(json!({"aborted": true}))
    }

    pub(crate) fn query_migration_precopy(&self, request: &Request) -> Result<Value> {
        let input: QueryInput = request.payload()?;
        if !valid_id(&input.migration_id)
            || input.after.as_deref().is_some_and(|h| !valid_chunk_hash(h))
        {
            return Err(Fault::invalid("invalid migration ID or cursor"));
        }
        let (chunks, next_after) = self.precopy_target.query_valid_page(
            &input.migration_id,
            input.after.as_deref(),
            input.limit.unwrap_or(256),
        );
        Ok(json!({
            "migration_id": input.migration_id,
            "chunks": chunks,
            "next_after": next_after,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;

    #[test]
    fn target_precopy_store_verifies_adopts_and_detects_tampering() {
        let root = tempfile::tempdir().unwrap();
        let store = TargetPrecopyStore::open(root.path()).unwrap();
        let cache = root.path().join(".chunks");
        let raw = vec![0x5Au8; CHUNK_SIZE];
        let (hash, compressed) = checkpoint_store::cache_chunk(&cache, &raw)
            .unwrap()
            .unwrap();
        let comp_digest = sha256_prefixed(&compressed);

        // Wrong compressed digest must be rejected.
        let bad_digest = sha256_prefixed(b"wrong");
        assert!(
            store
                .store_verified("mig-1", &hash, &compressed, &bad_digest, CHUNK_SIZE, &[])
                .is_err()
        );

        // Wrong uncompressed hash must be rejected.
        let wrong_hash = "0".repeat(64);
        assert!(
            store
                .store_verified("mig-1", &wrong_hash, &compressed, &comp_digest, CHUNK_SIZE, &[])
                .is_err()
        );

        // Valid chunk stores and queries cleanly.
        assert!(
            store
                .store_verified("mig-1", &hash, &compressed, &comp_digest, CHUNK_SIZE, &[])
                .unwrap()
        );
        let valid = store.query_valid("mig-1");
        assert_eq!(valid.get(&hash), Some(&comp_digest));

        // Adopt hard-links into stage with identical inode/stamp.
        let stage = root.path().join("stage/statepoints/rep/objects").join(&hash);
        let stamp = store
            .adopt_into_stage("mig-1", &hash, compressed.len() as u64, &comp_digest, &stage)
            .unwrap();
        assert_eq!(
            stamp,
            statepoint_store::file_stamp(&File::open(&stage).unwrap()).unwrap()
        );

        // After remove, adopt returns E_MIGRATION_PRECOPY_UNAVAILABLE for full fallback.
        store.remove("mig-1");
        let stage2 = root.path().join("stage2/objects").join(&hash);
        let err = store
            .adopt_into_stage("mig-1", &hash, compressed.len() as u64, &comp_digest, &stage2)
            .unwrap_err();
        assert_eq!(err.code, "E_MIGRATION_PRECOPY_UNAVAILABLE");
    }
}
