//! Bounded x86_64 KVM dirty-epoch RAM precopy for live cross-Worker migration.
//!
//! Online rounds install verified 1 MiB chunks in the fenced target mapping.
//! The independently acknowledged round and exact per-slot coverage authorize
//! the unchanged complement of a final 4 KiB cut.

use super::{Input, fenced, ram::{Cut, Round}, source_plan, state};
use crate::ipc::{Fault, Request, Result, sha256_digest, valid_digest, valid_id};
use crate::native_control::{Endpoint as NativeEndpoint, VmmPrecopyRegion};
use crate::statepoint_capture::PrecopyFinal;
use crate::statepoint_store::{self, DiskStamp, Point};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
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

fn precopy_unavailable(msg: impl ToString) -> Fault {
    Fault::new("E_MIGRATION_PRECOPY_UNAVAILABLE", msg.to_string())
}

fn precopy_invalid(msg: impl ToString) -> Fault {
    Fault::new("E_BACKUP_CLOSURE_INVALID", msg.to_string())
}

#[derive(Clone, Debug)]
struct ActiveSourcePrecopy {
    migration_id: String,
    ticket_digest: String,
    incarnation_id: String,
    execution_epoch: i64,
    session: u32,
    hold_token: String,
    regions: Vec<VmmPrecopyRegion>,
    total_ram_bytes: u64,
    total_chunks: usize,
    round: u32,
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

    pub(crate) fn take_verified_for_capture(
        &mut self,
        migration_id: &str,
        point: &Point,
        acknowledged: u32,
        final_delta: Option<&PrecopyFinal>,
    ) -> Option<Cut> {
        let active = self.active.take()?;
        let delta = final_delta?;
        if acknowledged == 0
            || active.round != acknowledged
            || delta.epoch != acknowledged.checked_add(1)?
            || !delta.coverage_verified
            || delta.taint_reason.is_some()
            || !delta.manual_protect
            || active.migration_id != migration_id
            || active.incarnation_id != point.incarnation_id
            || active.execution_epoch != point.execution_epoch
            || active.session != delta.session
            || active.hold_token != delta.hold_token
            || active.total_ram_bytes != delta.total_ram_bytes
            || active.regions != delta.regions
            || !delta.regions.iter().map(|region| (region.gpa, region.length))
                .eq(point.regions.iter().map(|region| (region.gpa, region.length)))
        {
            return None;
        }
        let cut = Cut {
            bytes: delta.total_ram_bytes,
            base: Some(Round { session: active.session, hold_token: active.hold_token, round: acknowledged }),
            ranges: delta.page_ranges.clone(),
        };
        cut.validate(point.memory_bytes().ok()?).ok()?;
        Some(cut)
    }
}

struct IncomingRam {
    file: File,
    covered: Vec<bool>,
    bytes: u64,
    stamp: DiskStamp,
    round: Option<Round>,
    completed: Option<String>,
}

impl IncomingRam {
    fn chunk_len(&self, index: usize) -> Option<usize> {
        (index < self.covered.len()).then(|| (self.bytes - index as u64 * CHUNK_SIZE as u64).min(CHUNK_SIZE as u64) as usize)
    }

    fn verify(&self) -> Result<()> {
        if statepoint_store::file_stamp(&self.file).map_err(precopy_invalid)? != self.stamp {
            return Err(precopy_invalid("the prepared RAM backing changed"));
        }
        Ok(())
    }

    fn verify_path(&self, path: &Path) -> Result<()> {
        let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path)
            .map_err(|error| if error.kind() == io::ErrorKind::NotFound {
                precopy_unavailable("the original prepared RAM path was lost")
            } else {
                precopy_invalid(error)
            })?;
        if statepoint_store::file_stamp(&file).map_err(precopy_invalid)? != self.stamp {
            return Err(precopy_invalid("the original prepared RAM path changed"));
        }
        Ok(())
    }

    fn write(&mut self, offset: u64, length: usize, data: Option<&[u8]>) -> Result<()> {
        self.verify()?;
        if offset.checked_add(length as u64).is_none_or(|end| end > self.bytes)
            || data.is_some_and(|bytes| bytes.len() != length) {
            return Err(precopy_invalid("RAM write exceeds the prepared geometry"));
        }
        if let Some(data) = data {
            crate::admission::require_storage_write(&self.file, length as u64)?;
            self.file.write_all_at(data, offset).map_err(precopy_invalid)?;
        } else if unsafe { libc::fallocate(self.file.as_raw_fd(), libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
            offset as i64, length as i64) } != 0 {
            return Err(precopy_invalid(io::Error::last_os_error()));
        }
        self.file.set_modified(std::time::UNIX_EPOCH).map_err(precopy_invalid)?;
        self.stamp = statepoint_store::file_stamp(&self.file).map_err(precopy_invalid)?;
        Ok(())
    }
}

/// Target-side migration-scoped store of verified precopy chunks.
#[derive(Clone)]
pub(crate) struct TargetPrecopyStore {
    root: PathBuf,
    inner: Arc<Mutex<BTreeMap<String, IncomingRam>>>,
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
            inner: Arc::new(Mutex::new(BTreeMap::new())),
        })
    }

    pub(crate) fn has_ram(&self, migration: &str) -> bool {
        self.inner.lock().unwrap().contains_key(migration)
    }

    pub(crate) fn reserve_ram(&self, migration: &str, bytes: u64) -> Result<PathBuf> {
        let path = self.root.join(migration).join("memory.raw");
        let mut state = self.inner.lock().unwrap();
        if let Some(ram) = state.get(migration) {
            return if ram.bytes == bytes { Ok(path) } else { Err(precopy_invalid("target RAM geometry changed")) };
        }
        fs::create_dir_all(path.parent().unwrap()).map_err(precopy_invalid)?;
        let file = OpenOptions::new().read(true).write(true).create_new(true)
            .mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&path).map_err(precopy_invalid)?;
        file.set_len(bytes).map_err(precopy_invalid)?;
        file.set_modified(std::time::UNIX_EPOCH).map_err(precopy_invalid)?;
        let stamp = statepoint_store::file_stamp(&file).map_err(precopy_invalid)?;
        state.insert(migration.into(), IncomingRam {
            file, bytes, stamp, covered: vec![false; bytes.div_ceil(CHUNK_SIZE as u64) as usize], round: None, completed: None,
        });
        Ok(path)
    }

    pub(crate) fn begin_final(&self, migration: &str, cut: &Cut, full: bool) -> Result<()> {
        self.with_ram(migration, |ram| {
            ram.verify_path(&self.root.join(migration).join("memory.raw"))?;
            cut.validate(ram.bytes).map_err(precopy_invalid)?;
            if full {
                ram.round = None;
            } else if cut.base.is_none() || cut.base != ram.round || ram.covered.iter().enumerate().any(|(slot, covered)| {
                let start = slot as u64 * CHUNK_SIZE as u64;
                !covered && !cut.covers(start, (start + CHUNK_SIZE as u64).min(ram.bytes))
            }) {
                return Err(precopy_unavailable("target acknowledged RAM is unavailable at its exact offsets"));
            }
            ram.completed = None;
            Ok(())
        })
    }

    pub(crate) fn write_final(&self, migration: &str, offset: u64, length: usize, data: Option<&[u8]>) -> Result<()> {
        self.with_ram(migration, |ram| ram.write(offset, length, data))
    }

    pub(crate) fn complete_final(&self, migration: &str, digest: &str) -> Result<()> {
        self.with_ram(migration, |ram| {
            ram.verify()?;
            ram.completed = Some(digest.to_owned());
            Ok(())
        })
    }

    pub(crate) fn finish_ram(
        &self, migration: &str, cut_digest: &str, bytes: u64, destination: &Path,
    ) -> Result<()> {
        let mut state = self.inner.lock().unwrap();
        let ram = state.get(migration).ok_or_else(|| precopy_unavailable("missing prepared target RAM"))?;
        let source = self.root.join(migration).join("memory.raw");
        ram.verify_path(&source)?;
        if ram.bytes != bytes || ram.completed.as_deref() != Some(cut_digest) {
            return Err(precopy_invalid("incoming RAM has no completed exact held cut"));
        }
        ram.file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o400)).map_err(precopy_invalid)?;
        ram.file.sync_all().map_err(precopy_invalid)?;
        fs::rename(&source, destination).map_err(precopy_invalid)?;
        state.remove(migration);
        Ok(())
    }

    fn with_ram<T>(&self, migration: &str, action: impl FnOnce(&mut IncomingRam) -> Result<T>) -> Result<T> {
        let mut guard = self.inner.lock().unwrap();
        action(guard.get_mut(migration).ok_or_else(|| precopy_unavailable("missing prepared RAM"))?)
    }

    pub(crate) fn start_round(&self, migration: &str, scope: &Round, bytes: u64) -> Result<()> {
        self.with_ram(migration, |ram| {
            ram.verify()?;
            if ram.bytes != bytes || scope.session == 0 || scope.round == 0
                || (scope.round != 1 && ram.round.take().is_none_or(|old|
                    old.session != scope.session || old.hold_token != scope.hold_token || old.round.checked_add(1) != Some(scope.round)))
            {
                return Err(precopy_invalid("precopy round is outside the target RAM baseline"));
            }
            if scope.round == 1 {
                ram.covered.fill(false);
                ram.round = None;
            }
            Ok(())
        })
    }

    pub(crate) fn end_round(&self, migration: &str, scope: Round) -> Result<()> {
        let file = self.with_ram(migration, |ram| {
            ram.verify()?;
            ram.file.try_clone().map_err(precopy_invalid)
        })?;
        // Flush online precopy pages to real disk while the source VM is still running
        // so finish_ram() inside the frozen cutover window only syncs the final dirty delta.
        file.sync_data().map_err(precopy_invalid)?;
        self.with_ram(migration, |ram| {
            ram.verify()?;
            ram.round = Some(scope);
            Ok(())
        })
    }

    pub(crate) fn remove(&self, migration_id: &str) {
        if !valid_id(migration_id) {
            return;
        }
        self.inner.lock().unwrap().remove(migration_id);
        let _ = fs::remove_dir_all(self.root.join(migration_id));
    }

    pub(crate) fn store_verified(
        &self,
        migration_id: &str,
        hash: &str,
        compressed: &[u8],
        compressed_digest: &str,
        max_uncompressed: usize,
        indices: &[usize],
    ) -> Result<()> {
        if !valid_id(migration_id) || !valid_chunk_hash(hash) || !valid_digest(compressed_digest) {
            return Err(precopy_invalid("invalid precopy chunk scope or digest"));
        }
        if sha256_digest(compressed) != compressed_digest {
            return Err(precopy_invalid(
                "precopy chunk compressed digest differs from stream header",
            ));
        }
        let raw = checkpoint_store::verify_compressed_chunk(hash, compressed, max_uncompressed)
            .map_err(precopy_invalid)?;

        self.store_online(migration_id, indices, Some(&raw))
    }

    fn store_online(&self, migration: &str, indices: &[usize], raw: Option<&[u8]>) -> Result<()> {
        self.with_ram(migration, |ram| {
            if indices.is_empty() || indices.iter().any(|&slot| ram.chunk_len(slot).is_none_or(|len|
                raw.is_some_and(|bytes| bytes.len() != len))) {
                return Err(precopy_invalid("RAM chunk is outside the open target geometry"));
            }
            for &slot in indices {
                ram.write(slot as u64 * CHUNK_SIZE as u64, ram.chunk_len(slot).unwrap(), raw)?;
                ram.covered[slot] = true;
            }
            Ok(())
        })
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
    pub zero_indices: Vec<usize>,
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

fn compress_round_chunks(
    chunk_indices: &[usize],
    payload: &[u8],
    total_ram_bytes: u64,
) -> io::Result<Vec<(usize, Option<(String, Vec<u8>)>, usize)>> {
    let mut slices: Vec<(usize, &[u8], usize)> = Vec::with_capacity(chunk_indices.len());
    let mut cursor = 0usize;
    for &idx in chunk_indices {
        let flat = idx as u64 * CHUNK_SIZE as u64;
        let len = total_ram_bytes.checked_sub(flat).filter(|&left| left != 0)
            .ok_or_else(|| io::Error::other("precopy offset exceeds the source RAM"))?.min(CHUNK_SIZE as u64) as usize;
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

    if slices.is_empty() {
        return Ok(Vec::new());
    }
    let workers = thread::available_parallelism().map_or(1, |n| n.get().min(4));
    thread::scope(|scope| {
        let jobs: Vec<_> = slices.chunks(slices.len().div_ceil(workers)).map(|part| {
            scope.spawn(move || part.iter().map(|&(idx, data, len)| {
                let chunk = checkpoint_store::encode_precopy_chunk(data)?;
                Ok((idx, chunk, len))
            }).collect::<io::Result<Vec<_>>>())
        }).collect();
        let mut result = Vec::with_capacity(slices.len());
        for job in jobs {
            result.extend(job.join().map_err(|_| io::Error::other("precopy compression worker panicked"))??);
        }
        Ok(result)
    })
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
            if !started.manual_protect || started.page_size as u64 != super::ram::PAGE_BYTES {
                let _ = endpoint.precopy_abort(Some((session_id, &hold_token)));
                return Err(precopy_unavailable("source did not arm 4 KiB manual dirty protection"));
            }
            self.statepoints.precopy.active = Some(ActiveSourcePrecopy {
                migration_id: ticket.id.clone(),
                ticket_digest: input.migration.ticket_digest.clone(),
                incarnation_id: execution.incarnation_id.clone(),
                execution_epoch: execution.execution_epoch,
                session: session_id,
                hold_token,
                regions: started.regions,
                total_ram_bytes: started.total_ram_bytes,
                total_chunks: started.total_chunks,
                round: 0,
            });
        }

        let active = self.statepoints.precopy.active.as_mut()
            .ok_or_else(|| fenced("no active source precopy session"))?;
        if active.migration_id != ticket.id
            || active.ticket_digest != input.migration.ticket_digest
            || active.incarnation_id != execution.incarnation_id
            || active.execution_epoch != execution.execution_epoch
            || active.round.checked_add(1) != Some(input.round)
        {
            return Err(fenced("source precopy round or execution epoch mismatch"));
        }

        let (vmm_hdr, raw_payload) = match endpoint.precopy_read_round(
            active.session,
            &active.hold_token,
            input.round,
            max_bytes,
        ) {
            Ok(pair) => pair,
            Err(err) => {
                self.abort_source_precopy_if_any(Some(&ticket.id));
                return Err(err);
            }
        };

        if !vmm_hdr.manual_protect
            || vmm_hdr.chunk_size != CHUNK_SIZE
            || vmm_hdr.total_ram_bytes != active.total_ram_bytes
            || vmm_hdr.total_chunks != active.total_chunks
            || vmm_hdr.regions != active.regions
            || !vmm_hdr.tainted && vmm_hdr.taint_reason.is_some()
        {
            self.abort_source_precopy_if_any(Some(&ticket.id));
            return Err(precopy_unavailable("source dirty protection or RAM geometry changed during precopy"));
        }

        let mut header = PrecopyStreamHeader {
            protocol: "MigrationPrecopyStream/1".into(),
            migration_id: ticket.id.clone(),
            ticket_digest: input.migration.ticket_digest.clone(),
            round: input.round,
            session: active.session,
            hold_token: active.hold_token.clone(),
            manual_protect: vmm_hdr.manual_protect,
            tainted: vmm_hdr.tainted,
            taint_reason: vmm_hdr.taint_reason,
            total_ram_bytes: active.total_ram_bytes,
            total_chunks: active.total_chunks,
            kvm_dirty_pages: vmm_hdr.kvm_dirty_pages,
            userspace_dirty_pages: vmm_hdr.userspace_dirty_pages,
            combined_dirty_pages: vmm_hdr.combined_dirty_pages,
            repeated_dirty_pages: vmm_hdr.repeated_dirty_pages,
            dirty_chunks_this_round: vmm_hdr.dirty_chunks_this_round,
            remaining_pending_chunks: vmm_hdr.remaining_pending_chunks,
            zero_chunks_count: vmm_hdr.zero_chunks.len(),
            zero_indices: Vec::new(),
            harvest_us: vmm_hdr.harvest_us,
            read_us: vmm_hdr.read_us,
            arm_ioctl_us: vmm_hdr.arm_ioctl_us,
            extent_scan_us: vmm_hdr.extent_scan_us,
            ram_copy_us: vmm_hdr.ram_copy_us,
            arming_slots: vmm_hdr.arming_slots,
            compress_us: 0,
            chunks: Vec::new(),
        };
        if vmm_hdr.tainted {
            self.abort_source_precopy_if_any(Some(&ticket.id));
            spawn_stream_writer(stream, header, Vec::new())?;
            return Ok(json!({"streaming": true, "round": input.round, "tainted": true}));
        }

        let compress_start = Instant::now();
        let compressed_items = compress_round_chunks(
            &vmm_hdr.data_chunks,
            &raw_payload,
            active.total_ram_bytes,
        )
        .map_err(|e| Fault::new("E_HOST_IO", e.to_string()))?;
        let compress_us = compress_start.elapsed().as_micros() as u64;

        header.zero_indices = vmm_hdr.zero_chunks.clone();
        let mut wire_chunks: Vec<PrecopyStreamChunk> = Vec::new();
        let mut wire_payloads = Vec::new();
        let mut slots = BTreeMap::new();
        for (idx, cached, uncompressed_len) in compressed_items {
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
                    compressed_digest: sha256_digest(&compressed),
                    uncompressed_bytes: uncompressed_len,
                    indices: vec![idx],
                });
                wire_payloads.push(compressed);
            } else {
                header.zero_indices.push(idx);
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

        header.compress_us = compress_us;
        header.zero_chunks_count = header.zero_indices.len();
        header.chunks = wire_chunks;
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
            || !crate::migration_preparation::ready(&self.catalog, &super::native_id(&ticket.id, "target"), &self.boot)? {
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

        let scope = Round { session: header.session, round: header.round, hold_token: header.hold_token.clone() };
        self.precopy_target.start_round(&ticket.id, &scope, header.total_ram_bytes)?;
        if header.total_chunks as u64 != header.total_ram_bytes.div_ceil(CHUNK_SIZE as u64)
            || header.zero_indices.len() > header.total_chunks
            || header.tainted && (!header.chunks.is_empty() || !header.zero_indices.is_empty())
        {
            return Err(precopy_invalid("invalid precopy coverage"));
        }
        let verify_start = Instant::now();
        let mut wire_bytes = 0;
        let mut indices = BTreeSet::new();
        for &slot in &header.zero_indices {
            if slot >= header.total_chunks || !indices.insert(slot) {
                return Err(precopy_invalid("invalid or repeated zero RAM slot"));
            }
        }
        let mut compressed = Vec::new();
        for chunk in &header.chunks {
            if chunk.indices.is_empty() || chunk.indices.iter().any(|&idx| idx >= header.total_chunks || !indices.insert(idx))
                || chunk.compressed_bytes == 0
                || chunk.compressed_bytes > (CHUNK_SIZE + 128 * 1024) as u64
                || chunk.uncompressed_bytes == 0
                || chunk.uncompressed_bytes > CHUNK_SIZE
            {
                return Err(precopy_invalid("precopy chunk size or offset out of bounds"));
            }
            compressed.resize(chunk.compressed_bytes as usize, 0);
            stream.read_exact(&mut compressed).map_err(precopy_invalid)?;
            wire_bytes += chunk.compressed_bytes;
            self.precopy_target.store_verified(&ticket.id, &chunk.hash, &compressed,
                &chunk.compressed_digest, chunk.uncompressed_bytes, &chunk.indices)?;
        }
        let mut end = [0u8; 1];
        stream.read_exact(&mut end).map_err(precopy_invalid)?;
        if end[0] != PRECOPY_END_MARKER || stream.read(&mut end).map_err(precopy_invalid)? != 0 {
            return Err(precopy_invalid("precopy stream completion marker invalid"));
        }

        if !header.tainted {
            if !header.zero_indices.is_empty() {
                self.precopy_target.store_online(&ticket.id, &header.zero_indices, None)?;
            }
            self.precopy_target.end_round(&ticket.id, scope)?;
        }
        let verify_us = verify_start.elapsed().as_micros() as u64;
        eprintln!(
            "resourced precopy target migration={} round={} tainted={} chunks={} wire_bytes={} verify_us={}",
            ticket.id,
            header.round,
            header.tainted,
            header.chunks.len(),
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
            "chunks_stored": header.chunks.len(),
            "bytes_stored": wire_bytes,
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


}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;

    #[test]
    fn kernel_cow_held_capture_requires_the_exact_acknowledged_epoch_and_layout() {
        use crate::catalog::Execution;
        use crate::statepoint_capture::{acquire_kernel, Export, Purpose};
        use std::io::{BufRead, BufReader};
        use std::os::unix::net::UnixListener;

        // KernelCowHeld/1 and PRECOPY_START use different region field names.
        // The dirty pages are in packed order across a hole in the GPA layout.
        let active = ActiveSourcePrecopy {
            migration_id: "migration".into(), ticket_digest: sha256_digest(b"ticket"),
            incarnation_id: "source".into(), execution_epoch: 5, session: 1,
            hold_token: "a".repeat(32), round: 2, total_ram_bytes: 16384, total_chunks: 1,
            regions: vec![
                VmmPrecopyRegion { gpa: 0, length: 8192 },
                VmmPrecopyRegion { gpa: 0x100000, length: 8192 },
            ],
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vmm.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let endpoint = NativeEndpoint::test_current_process(path);
        let export = Export {
            capture_id: "capture".into(), representation_id: "image".into(),
            purpose: Purpose::Hibernate, session: 7, hold_token: "b".repeat(32),
        };
        let gate = json!({"devices":[{"ParkedGuestGate":{
            "anchor":vec![1; 16], "helper":vec![2; 32], "writer_hold_token":export.hold_token,
        }}]}).to_string();
        let mut checkpoint = Vec::new();
        for n in [0u32, 1, 0, gate.len() as u32] {
            checkpoint.extend(n.to_le_bytes());
        }
        checkpoint.extend(gate.bytes());
        let header = json!({
            "protocol":"KernelCowHeld/1", "session":export.session, "hold_token":export.hold_token,
            "checkpoint_bytes":checkpoint.len(), "regions":[
                {"guest_start":0, "size":8192}, {"guest_start":1048576, "size":8192}
            ],
            "devices":[{"device_id":"net","virtio_type":1,"mmio_address":1,"irq":1,
                "offered_features":0,"negotiated_features":0}],
            "precopy_final":{
                "session":active.session, "hold_token":active.hold_token, "epoch":3,
                "coverage_verified":true, "manual_protect":true, "regions":active.regions,
                "total_ram_bytes":16384, "page_ranges":[[4096,4096],[12288,4096]],
                "kvm_dirty_pages":1, "userspace_dirty_pages":1, "combined_dirty_pages":2,
                "repeated_dirty_pages":0, "harvest_us":5
            },
        });
        let capture = thread::scope(|scope| {
            scope.spawn(|| {
                let (mut stream, _) = listener.accept().unwrap();
                let mut command = String::new();
                BufReader::new(&stream).read_line(&mut command).unwrap();
                assert_eq!(command, format!("CAPTURE_KERNEL_EXPORT 7 {}\n", export.hold_token));
                writeln!(stream, "OK {header}").unwrap();
                stream.write_all(&checkpoint).unwrap();
            });
            acquire_kernel(&endpoint, &export).unwrap()
        });
        let source = Execution {
            incarnation_id: "source".into(), execution_epoch: 5, route_id: "route".into(),
            instance_id: "instance".into(), bundle_digest: sha256_digest(b"bundle"),
            host_boot_id: "boot".into(), pid: 1, pid_start_time: 1, uid: 1,
            phase: "registered".into(), last_operation_id: "op".into(),
        };
        let point = Point::new_kernel(&source, &export, &capture, sha256_digest(b"layout"), vec![]);
        let delta = capture.precopy_final.unwrap();
        let verify = |ack, proof: Option<&PrecopyFinal>, point: &Point| {
            let mut state = SourcePrecopyState { active: Some(active.clone()) };
            let cut = state.take_verified_for_capture("migration", point, ack, proof);
            assert!(state.active.is_none());
            cut
        };
        let cut = verify(2, Some(&delta), &point).unwrap();
        assert_eq!(cut.base, Some(Round { session: 1, hold_token: active.hold_token.clone(), round: 2 }));
        assert_eq!(cut.ranges, [[4096, 4096], [12288, 4096]]);
        assert!(!cut.send_full(false));
        assert!(cut.send_full(true));
        assert!(verify(2, None, &point).is_none());
        assert!(verify(1, Some(&delta), &point).is_none());

        for change in [
            (|d: &mut PrecopyFinal| d.session += 1) as fn(&mut PrecopyFinal),
            |d| d.hold_token = "c".repeat(32), |d| d.epoch += 1,
            |d| d.manual_protect = false, |d| d.coverage_verified = false,
            |d| d.taint_reason = Some("untracked write".into()),
            |d| d.regions.swap(0, 1), |d| d.regions[1].length -= 4096,
            |d| d.total_ram_bytes += 4096, |d| d.page_ranges[0][0] = 3,
        ] {
            let mut bad = delta.clone();
            change(&mut bad);
            assert!(verify(2, Some(&bad), &point).is_none());
        }
        let mut other_point = point.clone();
        other_point.regions[1].gpa += 4096;
        assert!(verify(2, Some(&delta), &other_point).is_none());
    }

    #[test]
    fn target_precopy_installs_verified_bytes_and_rejects_backing_tampering() {
        let root = tempfile::tempdir().unwrap();
        let store = TargetPrecopyStore::open(root.path()).unwrap();
        let ram = store.reserve_ram("mig-1", (2 * CHUNK_SIZE) as u64).unwrap();
        let raw = vec![0x5Au8; CHUNK_SIZE];
        let (hash, compressed) = checkpoint_store::encode_precopy_chunk(&raw).unwrap().unwrap();
        let comp_digest = sha256_digest(&compressed);

        let wrong_digest = sha256_digest(b"wrong");
        assert!(store.store_verified("mig-1", &hash, &compressed, &wrong_digest, CHUNK_SIZE, &[1]).is_err());
        assert!(store.store_verified("mig-1", &"0".repeat(64), &compressed, &comp_digest, CHUNK_SIZE, &[1]).is_err());
        assert!(store.store_verified("mig-1", &hash, &compressed, &comp_digest, CHUNK_SIZE, &[2]).is_err());
        store.store_verified("mig-1", &hash, &compressed, &comp_digest, CHUNK_SIZE, &[1]).unwrap();
        let mut received = vec![0; CHUNK_SIZE];
        File::open(&ram).unwrap().read_exact_at(&mut received, CHUNK_SIZE as u64).unwrap();
        assert_eq!(received, raw);
        assert_eq!(fs::read_dir(ram.parent().unwrap()).unwrap().count(), 1);

        OpenOptions::new().write(true).open(&ram).unwrap().write_all_at(b"bad", CHUNK_SIZE as u64).unwrap();
        assert_eq!(store.begin_final("mig-1", &Cut::full((2 * CHUNK_SIZE) as u64), true).unwrap_err().code, "E_BACKUP_CLOSURE_INVALID");
        fs::remove_file(&ram).unwrap();
        assert_eq!(store.begin_final("mig-1", &Cut::full((2 * CHUNK_SIZE) as u64), true).unwrap_err().code, "E_MIGRATION_PRECOPY_UNAVAILABLE");
        store.remove("mig-1");
        assert!(!ram.exists());
        assert_eq!(store.begin_final("mig-1", &Cut::full((2 * CHUNK_SIZE) as u64), true).unwrap_err().code, "E_MIGRATION_PRECOPY_UNAVAILABLE");
    }
}
