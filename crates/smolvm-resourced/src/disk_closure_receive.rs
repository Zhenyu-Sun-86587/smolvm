//! Local transport from the Node to a Worker-owned migration staging directory.

use super::MigrationCapture;
use crate::backup_closure::{self, Manifest};
use crate::bulk_work::Cancel;
use crate::ipc::{Fault, Result, valid_digest};
use crate::machine_migration::precopy::TargetPrecopyStore;
use crate::statepoint_store::{self, DiskStamp};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use smolvm_checkpoint::store::{ChunkedFile, CHUNK_SIZE};
use socket2::{Domain, Socket, Type};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

const HEADER_LIMIT: usize = 32 << 20;
const MEMBER_LIMIT: u64 = 5 << 40;
const DISK_FRAME: usize = 64 << 10;
const PREFIX: &str = ".receive-";

fn invalid(error: impl ToString) -> Fault {
    Fault::new("E_BACKUP_CLOSURE_INVALID", error.to_string())
}

pub(super) fn clear_interrupted(root: &Path) -> io::Result<()> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() && entry.file_name().to_string_lossy().starts_with(PREFIX) {
            fs::remove_dir_all(entry.path())?;
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    name: String,
    bytes: u64,
    digest: String,
    #[serde(default)]
    precopy_hash: Option<String>,
}

impl Member {
    fn matches(&self, manifest: &Manifest) -> bool {
        self.name == "closure.json" || (manifest.members.get(&self.name) == Some(&self.bytes)
            && (manifest.member_digests.is_empty() || manifest.member_digests.get(&self.name) == Some(&self.digest)))
    }
}

pub(super) struct LiveScope {
    pub(super) capture: MigrationCapture,
    pub(super) bundle: String,
    pub(super) reader: String,
    pub(super) generations: Vec<String>,
    pub(super) ram: TargetPrecopyStore,
}

pub(super) type LiveImage = (statepoint_store::Manifest, ChunkedFile, ChunkedFile);

struct LiveRam {
    prefix: String,
    cpu_objects: BTreeSet<String>,
    slots: BTreeMap<String, (usize, Vec<usize>)>,
    image: LiveImage,
}

impl LiveRam {
    fn read(stage: &Path, live: &LiveScope, manifest: &Manifest) -> Result<Self> {
        let capture = &manifest.captures[0];
        let statepoints = stage.join("statepoints");
        let point = statepoint_store::read(&statepoints, &capture.point, &live.bundle, &capture.commit_id)
            .map_err(invalid)?;
        if point.is_local() || point.digest().map_err(invalid)? != live.capture.manifest_digest {
            return Err(invalid("incoming RAM index is outside the final source StatePoint"));
        }
        let (ram, cpu) = statepoint_store::migration_chunk_files(&statepoints, &point).map_err(invalid)?;
        let mut slots = BTreeMap::<String, (usize, Vec<usize>)>::new();
        for (slot, hash) in ram.hashes().iter().enumerate().filter_map(|(slot, hash)| Some((slot, hash.as_ref()?))) {
            let length = (ram.size() - slot as u64 * CHUNK_SIZE as u64).min(CHUNK_SIZE as u64) as usize;
            let (expected, indices) = slots.entry(hash.clone()).or_insert_with(|| (length, Vec::new()));
            if *expected != length {
                return Err(invalid("one incoming RAM object has conflicting lengths"));
            }
            indices.push(slot);
        }
        let cpu_objects = cpu.hashes().iter().flatten().cloned().collect();
        Ok(Self {
            prefix: format!("statepoints/{}/objects/", capture.point.representation_id),
            cpu_objects, slots, image: (point, ram, cpu),
        })
    }
}

type RamChunk<'a> = Box<dyn FnOnce() -> Result<()> + Send + 'a>;

fn apply_ram_chunks(chunks: &mut Vec<RamChunk<'_>>) -> Result<()> {
    thread::scope(|scope| {
        let workers = chunks.drain(..).map(|chunk| thread::Builder::new().spawn_scoped(scope, chunk))
            .collect::<io::Result<Vec<_>>>().map_err(invalid)?;
        for worker in workers {
            worker.join().map_err(|_| invalid("Live RAM checksum worker exited"))??;
        }
        Ok(())
    })
}

pub(super) struct Received {
    stage: tempfile::TempDir,
    members: BTreeMap<String, (Member, Option<DiskStamp>)>,
    pub(super) written: u64,
    pub(super) live_cut: Option<Manifest>,
    pub(super) live_image: Option<LiveImage>,
}

impl Received {
    pub(super) fn path(&self) -> &Path {
        self.stage.path()
    }

    pub(super) fn check_manifest(&self, manifest: &Manifest) -> Result<()> {
        for (member, _) in self.members.values() {
            if !member.matches(manifest) {
                return Err(invalid("stream member differs from the native closure"));
            }
        }
        Ok(())
    }

    pub(super) fn verified_stamp(&self, name: &str, bytes: u64, digest: &str) -> Option<&DiskStamp> {
        self.members
            .get(name)
            .filter(|(member, _)| member.bytes == bytes && member.digest == digest)
            .and_then(|(_, stamp)| stamp.as_ref())
    }
}

fn valid_name(name: &str) -> bool {
    let count = name.split('/').count();
    (1..=8).contains(&count)
        && name.split('/').all(|part| {
            (1..=255).contains(&part.len())
                && !matches!(part, "." | "..")
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        })
}

struct Stream<'a> {
    socket: UnixStream,
    cancel: &'a Cancel,
}

impl Read for Stream<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let until = Instant::now() + Duration::from_secs(45);
        loop {
            self.cancel.check()?;
            match self.socket.read(out) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) && Instant::now() < until => {}
                result => return result,
            }
        }
    }
}

pub(super) fn socket(descriptor: OwnedFd) -> Result<UnixStream> {
    let socket = Socket::from(descriptor);
    if socket.domain().map_err(invalid)? != Domain::UNIX
        || socket.r#type().map_err(invalid)? != Type::STREAM
        || !socket.peer_addr().map_err(invalid)?.is_unix()
    {
        return Err(invalid("migration input requires a connected Unix stream"));
    }
    let stream = UnixStream::from(OwnedFd::from(socket));
    stream.set_nonblocking(false).map_err(invalid)?;
    stream
        .set_read_timeout(Some(Duration::from_millis(500)))
        .map_err(invalid)?;
    Ok(stream)
}

pub(super) fn receive_with_precopy(
    root: &Path,
    socket: UnixStream,
    native_digest: &str,
    cancel: &Cancel,
    live: Option<&LiveScope>,
) -> Result<Received> {
    let started = crate::boot_environment::wall_ms();
    let mut stream = Stream { socket, cancel };
    let mut prefix = [0; 4];
    stream.read_exact(&mut prefix).map_err(invalid)?;
    let header_size = u32::from_be_bytes(prefix) as usize;
    if header_size == 0 || header_size > HEADER_LIMIT {
        return Err(invalid("invalid migration stream header length"));
    }
    let mut header = vec![0; header_size];
    stream.read_exact(&mut header).map_err(invalid)?;
    let members: Vec<Member> = serde_json::from_slice(&header).map_err(invalid)?;
    if !members.windows(2).all(|pair| pair[0].name < pair[1].name)
        || members
            .iter()
            .any(|m| !valid_name(&m.name) || m.bytes > MEMBER_LIMIT || !valid_digest(&m.digest))
        || !members
            .iter()
            .any(|m| m.name == "closure.json" && m.digest == native_digest && m.bytes <= 16 << 20 && m.precopy_hash.is_none())
    {
        return Err(invalid(
            "migration stream member scope differs from the request",
        ));
    }
    crate::admission::require_storage_write(&File::open(root).map_err(invalid)?, 16 * 1024)?;
    let stage = tempfile::Builder::new()
        .prefix(PREFIX)
        .tempdir_in(root)
        .map_err(invalid)?;
    let mut written = 0u64;
    let mut precopy_reused_chunks = 0usize;
    let mut precopy_reused_bytes = 0u64;
    let mut live_ram_objects = 0usize;
    let mut live_ram = None;
    let mut live_cut = None;
    let mut ram_chunks = Vec::new();
    let ram_threads = thread::available_parallelism().map_or(1, |n| n.get().min(4));
    let mut buffer = vec![0u8; 256 << 10];
    let zeros = vec![0u8; DISK_FRAME];
    let mut stamps = Vec::with_capacity(members.len());
    for member in &members {
        let target = stage.path().join(&member.name);
        // Metadata precedes objects in the ordered stream. The original
        // StatePoint digest authenticates the index before any page writes.
        if let Some(live) = live {
            if member.name == "closure.json" {
                let mut raw = vec![0; member.bytes as usize];
                stream.read_exact(&mut raw).map_err(invalid)?;
                if crate::ipc::sha256_digest(&raw) != live.capture.cut_digest {
                    return Err(invalid("Live cut digest differs from the held source"));
                }
                let cut = backup_closure::decode_live_cut(
                    &raw, &live.bundle, &live.reader, &live.capture.migration_id,
                ).map_err(invalid)?;
                super::migration_capture(&cut, &live.capture, &live.generations)?;
                if members.iter().any(|candidate| !candidate.matches(&cut)) {
                    return Err(invalid("stream member differs from the authenticated Live cut"));
                }
                live_cut = Some(cut);
                stamps.push(None);
                continue;
            }
            if member.name.starts_with("statepoints/") && member.name.contains("/objects/") {
                let layout = match &live_ram {
                    Some(layout) => layout,
                    None => &*live_ram.insert(LiveRam::read(
                        stage.path(), live, live_cut.as_ref().ok_or_else(|| invalid("Live cut must precede its objects"))?,
                    )?),
                };
                let hash = member.name.strip_prefix(&layout.prefix)
                    .ok_or_else(|| invalid("object is outside the incoming StatePoint"))?;
                let cpu = layout.cpu_objects.contains(hash);
                let slots = layout.slots.get(hash);
                if !cpu && slots.is_none() {
                    return Err(invalid("object is absent from the incoming StatePoint index"));
                }
                if let Some(omitted) = member.precopy_hash.as_deref() {
                    if cpu {
                        return Err(Fault::new("E_MIGRATION_PRECOPY_UNAVAILABLE", "checkpoint object must be sent"));
                    }
                    if omitted != hash {
                        return Err(invalid("precopy hash differs from the incoming RAM object"));
                    }
                    live.ram.prove(&live.capture.migration_id, hash, &member.digest)?;
                    precopy_reused_chunks += 1;
                    precopy_reused_bytes = precopy_reused_bytes.saturating_add(member.bytes);
                    stamps.push(None);
                    continue;
                }
                if let Some((length, slots)) = slots {
                    if member.bytes == 0 || member.bytes > (CHUNK_SIZE + 128 * 1024) as u64 {
                        return Err(invalid("incoming RAM object is oversized"));
                    }
                    let mut compressed = vec![0; member.bytes as usize];
                    stream.read_exact(&mut compressed).map_err(invalid)?;
                    if cpu {
                        let mut file = create_member(&target)?;
                        crate::admission::require_storage_write(&file, member.bytes)?;
                        file.write_all(&compressed).and_then(|()| file.sync_all()).map_err(invalid)?;
                        written = written.checked_add(member.bytes).ok_or_else(|| invalid("stream size overflow"))?;
                    }
                    let (hash, digest, length, slots) = (hash.to_owned(), member.digest.clone(), *length, slots.clone());
                    ram_chunks.push(Box::new(move || {
                        live.ram.store_verified(&live.capture.migration_id, &hash, &compressed, &digest, length, &slots)?;
                        Ok(())
                    }) as RamChunk<'_>);
                    if ram_chunks.len() == ram_threads {
                        apply_ram_chunks(&mut ram_chunks)?;
                    }
                    stamps.push(None); // Disk adoption is the only consumer of file stamps here.
                    live_ram_objects += 1;
                    continue;
                }
            }
        }
        if member.precopy_hash.is_some() {
            return Err(invalid("precopy_hash only applies to the held Live RAM index"));
        }
        let mut out = create_member(&target)?;
        let (mut remaining, mut digest) = (member.bytes, Sha256::new());
        let sparse = member.name.starts_with("blocks/");
        let max = if sparse { DISK_FRAME } else { buffer.len() };
        while remaining > 0 {
            let length = remaining.min(max as u64) as usize;
            let mut marker = [1];
            if sparse {
                stream.read_exact(&mut marker).map_err(invalid)?;
            }
            match marker[0] {
                0 => {
                    digest.update(&zeros[..length]);
                    out.seek(SeekFrom::Current(length as i64)).map_err(invalid)?;
                }
                1 => {
                    let chunk = &mut buffer[..length];
                    stream.read_exact(chunk).map_err(invalid)?;
                    digest.update(&*chunk);
                    crate::admission::require_storage_write(&out, length as u64)?;
                    out.write_all(chunk).map_err(invalid)?;
                    written = written.checked_add(length as u64).ok_or_else(|| invalid("stream size overflow"))?;
                }
                _ => return Err(invalid("invalid sparse disk frame")),
            }
            remaining -= length as u64;
        }
        if format!("sha256:{:x}", digest.finalize()) != member.digest {
            return Err(invalid("migration stream member digest differs"));
        }
        if sparse {
            out.set_len(member.bytes).map_err(invalid)?;
        }
        out.sync_all().map_err(invalid)?;
        stamps.push(Some(statepoint_store::file_stamp(&out).map_err(invalid)?));
    }
    apply_ram_chunks(&mut ram_chunks)?;
    let mut end = [0];
    stream.read_exact(&mut end).map_err(invalid)?;
    if end != [0xa5] || stream.read(&mut end).map_err(invalid)? != 0 {
        return Err(invalid("migration stream completion marker differs"));
    }
    let live_image = live.map(|scope| {
        let cut = live_cut.as_ref().ok_or_else(|| invalid("source Live cut is missing"))?;
        Ok::<_, Fault>(match live_ram {
            Some(layout) => layout,
            None => LiveRam::read(stage.path(), scope, cut)?,
        }.image)
    }).transpose()?;
    eprintln!(
        "resourced migration receive precopy_reused_chunks={precopy_reused_chunks} precopy_reused_bytes={precopy_reused_bytes} stream_written_bytes={written} live_ram_objects={live_ram_objects} started_unix_ms={started} unix_ms={}",
        crate::boot_environment::wall_ms(),
    );
    Ok(Received {
        stage,
        members: members
            .into_iter()
            .zip(stamps)
            .map(|(member, stamp)| (member.name.clone(), (member, stamp)))
            .collect(),
        written,
        live_cut,
        live_image,
    })
}

fn create_member(target: &Path) -> Result<File> {
    fs::create_dir_all(target.parent().ok_or_else(|| invalid("missing member parent"))?)
        .map_err(invalid)?;
    OpenOptions::new().write(true).create_new(true).mode(0o400).open(target).map_err(invalid)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::fs::File;
    use std::os::unix::fs::MetadataExt;

    pub(crate) fn check_live_ram_receive(
        source: &Path, manifest: &Manifest, closure: &[u8], expected: &[u8],
    ) {
        use crate::ipc::sha256_digest as digest;
        use std::os::unix::fs::MetadataExt;

        let dest = tempfile::tempdir().unwrap();
        let catalog = crate::catalog::Catalog::open(&dest.path().join("catalog.sqlite"), "boot", "serve").unwrap();
        let objects = File::open(source).unwrap();
        let store = TargetPrecopyStore::open(dest.path()).unwrap();
        let memory_path = store.reserve_ram(&manifest.backup_id, expected.len() as u64).unwrap();
        let original = fs::metadata(&memory_path).unwrap();
        let item = &manifest.captures[0];
        let decode = |raw: &[u8]| backup_closure::decode_live_cut(
            raw, &manifest.bundle_digest, &manifest.state_reader_id, &manifest.backup_id,
        ).unwrap();
        let send = |raw: &[u8]| {
            let mut source_stream = crate::machine_migration::stream::open(
                &catalog, &objects, source, decode(raw), raw.to_vec(), &digest(raw), &BTreeSet::new(),
            ).unwrap();
            let mut wire = Vec::new();
            source_stream.read_to_end(&mut wire).unwrap();
            wire
        };
        let receive = |raw: &[u8], wire: &[u8]| {
            let native_digest = digest(raw);
            let capture = MigrationCapture {
                migration_id: manifest.backup_id.clone(), points: dest.path().to_owned(),
                capture_id: item.point.capture_id.clone(), operation_id: item.commit_id.clone(),
                manifest_digest: item.manifest_digest.clone(), cut_digest: native_digest.clone(),
                source: crate::ipc::Expected { instance_id: "instance".into(),
                    incarnation_id: Some(item.point.incarnation_id.clone()), execution_epoch: item.point.execution_epoch },
            };
            let (mut out, reader) = UnixStream::pair().unwrap();
            out.write_all(wire).unwrap();
            drop(out);
            receive_with_precopy(dest.path(), reader, &native_digest, &Cancel::default(), Some(&LiveScope {
                capture, bundle: manifest.bundle_digest.clone(), reader: manifest.state_reader_id.clone(),
                generations: manifest.generations.clone(), ram: store.clone(),
            }))
        };
        let ram_path = |bytes: &[u8]| format!(
            "statepoints/{}/objects/{}", item.point.representation_id, &digest(bytes)[7..],
        );
        let first = ram_path(&expected[..CHUNK_SIZE]);
        let second = ram_path(&expected[CHUNK_SIZE..]);
        let header = |wire: &[u8]| {
            let start = 4 + u32::from_be_bytes(wire[..4].try_into().unwrap()) as usize;
            (serde_json::from_slice::<Vec<Member>>(&wire[4..start]).unwrap(), start)
        };
        let full = send(closure);
        let (members, start) = header(&full);
        let until_first: usize = members.iter().take_while(|member| member.name != first)
            .map(|member| member.bytes as usize).sum();
        let mut corrupt = full.clone();
        corrupt[start + until_first] ^= 1;
        assert_eq!(receive(closure, &corrupt).err().unwrap().code, "E_BACKUP_CLOSURE_INVALID");
        assert_eq!(&fs::read(&memory_path).unwrap()[..CHUNK_SIZE], vec![0; CHUNK_SIZE]);
        assert_eq!(receive(closure, &full[..full.len() - 1]).err().unwrap().code, "E_BACKUP_CLOSURE_INVALID");
        assert_eq!(fs::read(&memory_path).unwrap(), expected);

        let mut cut = decode(closure);
        cut.precopied = vec![digest(&expected[..CHUNK_SIZE])[7..].into()];
        let delta = serde_json::to_vec(&cut).unwrap();
        let reduced = send(&delta);
        let (members, mut cursor) = header(&reduced);
        for member in &members {
            if member.name == first {
                assert_eq!(member.precopy_hash.as_ref(), cut.precopied.first());
            } else {
                assert!(member.precopy_hash.is_none());
                if member.name == second {
                    let from_source = fs::read(source.join(second.strip_prefix("statepoints/").unwrap())).unwrap();
                    assert_eq!(&reduced[cursor..cursor + member.bytes as usize], from_source);
                }
                cursor += member.bytes as usize;
            }
        }
        assert_eq!(&reduced[cursor..], &[0xa5]);
        let received = receive(&delta, &reduced).unwrap();
        assert!(!received.path().join(&second).exists());
        let (_, index, _) = received.live_image.as_ref().unwrap();
        let final_ram = dest.path().join("final-ram");
        store.finish_ram(&manifest.backup_id, index, &Cancel::default(), &final_ram).unwrap();
        assert_eq!(fs::metadata(final_ram).unwrap().ino(), original.ino());
        fs::remove_file(source.join(second.strip_prefix("statepoints/").unwrap())).unwrap();
        let short = send(&delta);
        assert!(short.len() < cursor);
    }

    pub(super) fn receive(
        root: &Path,
        socket: UnixStream,
        native_digest: &str,
        cancel: &Cancel,
    ) -> Result<Received> {
        receive_with_precopy(root, socket, native_digest, cancel, None)
    }

    fn stage(root: &Path, disk: &[u8], end: &[u8]) -> Result<Received> {
        let (mut writer, reader) = UnixStream::pair().unwrap();
        let native = b"closure manifest";
        let native_digest = format!("sha256:{:x}", Sha256::digest(native));
        let header = serde_json::to_vec(&serde_json::json!([
            {"name":"blocks/root/data","bytes":512,"digest":format!("sha256:{:x}", Sha256::digest([0;512]))},
            {"name":"closure.json","bytes":native.len(),"digest":native_digest},
        ])).unwrap();
        writer
            .write_all(&(header.len() as u32).to_be_bytes())
            .unwrap();
        writer.write_all(&header).unwrap();
        if disk.iter().all(|byte| *byte == 0) {
            writer.write_all(&[0]).unwrap();
        } else {
            writer.write_all(&[1]).unwrap();
            writer.write_all(disk).unwrap();
        }
        writer.write_all(native).unwrap();
        writer.write_all(end).unwrap();
        drop(writer);
        receive(root, reader, &native_digest, &Cancel::default())
    }

    #[test]
    fn verified_sparse_block_moves_to_one_immutable_inode() {
        let root = tempfile::tempdir().unwrap();
        let received = stage(root.path(), &[0; 512], &[0xa5]).unwrap();
        assert_eq!(received.written, b"closure manifest".len() as u64);
        let objects = root.path().join("objects");
        fs::create_dir(&objects).unwrap();
        let objects = File::open(objects).unwrap();
        let source = received.path().join("blocks/root");
        let inode = fs::metadata(source.join("data")).unwrap().ino();
        let digest = format!("sha256:{:x}", Sha256::digest([0; 512]));
        let spec = crate::blocks::BlockSpec {
            resource_id: "root".into(),
            capacity_bytes: 512,
            volume_id: None,
            backing_id: None,
            content_sha256: Some(digest.clone()),
            sealed: false,
        };
        let stamp = received.verified_stamp("blocks/root/data", 512, &digest);
        assert!(stamp.is_some());
        let (object, adopted_stamp) = crate::blocks::adopt_received(
            &objects,
            "transfer",
            &spec,
            &File::open(&source).unwrap(),
            stamp,
        )
        .unwrap()
        .unwrap();
        let final_file = crate::blocks::open_object(&objects, &object, false).unwrap();
        assert_eq!(
            adopted_stamp,
            Some(statepoint_store::file_stamp(&final_file).unwrap())
        );
        let final_info = final_file.metadata().unwrap();
        assert_eq!(
            (final_info.ino(), final_info.nlink(), final_info.len()),
            (inode, 1, 512)
        );
        assert!(!source.join("data").exists());
    }

    #[test]
    fn incomplete_or_corrupt_stream_leaves_no_private_stage() {
        let root = tempfile::tempdir().unwrap();
        for (disk, end) in [
            ([0; 512], &[][..]),
            ([0; 512], &[0xa5, 0][..]),
            ([1; 512], &[0xa5][..]),
        ] {
            let fault = stage(root.path(), &disk, end).err().unwrap();
            assert_eq!(fault.code, "E_BACKUP_CLOSURE_INVALID");
            assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
        }
    }
}
