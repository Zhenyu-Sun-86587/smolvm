//! Local transport from the Node to a Worker-owned migration staging directory.

use super::MigrationCapture;
use crate::machine_migration::ram;
use crate::backup_closure::{self, Manifest};
use crate::bulk_work::Cancel;
use crate::ipc::{Fault, Result, valid_digest};
use crate::machine_migration::precopy::TargetPrecopyStore;
use crate::statepoint_store::{self, DiskStamp};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use socket2::{Domain, Socket, Type};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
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

pub(super) struct Received {
    stage: tempfile::TempDir,
    members: BTreeMap<String, (Member, Option<DiskStamp>)>,
    pub(super) written: u64,
    pub(super) live_cut: Option<Manifest>,
    pub(super) live_image: Option<statepoint_store::Manifest>,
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

pub(super) fn receive(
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
            .any(|m| m.name == "closure.json" && m.digest == native_digest && m.bytes <= 16 << 20)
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
    let mut live_cut = None;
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
    let live_image = live.map(|scope| {
        let cut = live_cut.as_ref().ok_or_else(|| invalid("source Live cut is missing"))?;
        let item = &cut.captures[0];
        let point = statepoint_store::read(&stage.path().join("statepoints"), &item.point, &scope.bundle, &item.commit_id)
            .map_err(invalid)?;
        if point.digest().map_err(invalid)? != scope.capture.manifest_digest {
            return Err(invalid("incoming StatePoint differs from source hold"));
        }
        let pages = cut.ram.as_ref().ok_or_else(|| invalid("missing final RAM coverage"))?;
        statepoint_store::verify_held_ram(&point, pages).map_err(invalid)?;
        let full = ram::read_mode(&mut stream).map_err(invalid)?;
        let id = &scope.capture.migration_id;
        scope.ram.begin_final(id, pages, full)?;
        ram::receive(&mut stream, pages, full, invalid, |offset, len, bytes| {
            scope.ram.write_final(id, offset, len, bytes)
        })?;
        Ok::<_, Fault>(point)
    }).transpose()?;
    let mut end = [0];
    stream.read_exact(&mut end).map_err(invalid)?;
    if end != [0xa5] || stream.read(&mut end).map_err(invalid)? != 0 {
        return Err(invalid("migration stream completion marker differs"));
    }
    if let Some(scope) = live {
        scope.ram.complete_final(&scope.capture.migration_id, native_digest)?;
    }
    eprintln!(
        "resourced migration receive stream_written_bytes={written} started_unix_ms={started} unix_ms={}",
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
    use std::thread;

    pub(crate) fn check_live_ram_receive(source: &Path, manifest: &Manifest, closure: &[u8], expected: &[u8]) {
        use crate::ipc::sha256_digest as digest;
        use smolvm_checkpoint::store::{encode_precopy_chunk, CHUNK_SIZE};

        let dest = tempfile::tempdir().unwrap();
        let catalog = crate::catalog::Catalog::open(&dest.path().join("catalog.sqlite"), "boot", "serve").unwrap();
        let objects = File::open(source).unwrap();
        let store = TargetPrecopyStore::open(dest.path()).unwrap();
        let id = &manifest.backup_id;
        let memory_path = store.reserve_ram(id, expected.len() as u64).unwrap();
        let item = &manifest.captures[0];
        let native_digest = digest(closure);
        let decode = || backup_closure::decode_live_cut(
            closure, &manifest.bundle_digest, &manifest.state_reader_id, id,
        ).unwrap();
        let send = |full| {
            let ram = expected.to_vec();
            let read: ram::ReadRam = Box::new(move |offset, output| {
                let start = offset as usize;
                output.copy_from_slice(&ram[start..start + output.len()]);
                Ok(())
            });
            let mut source_stream = crate::machine_migration::stream::open(
                &catalog, &objects, source, decode(), closure.to_vec(), &native_digest,
                &std::collections::BTreeSet::new(), Some(read), full,
            ).unwrap();
            let mut wire = Vec::new();
            source_stream.read_to_end(&mut wire).unwrap();
            wire
        };
        let receive_frame = |wire: &[u8]| {
            let capture = MigrationCapture {
                migration_id: id.clone(), points: dest.path().to_owned(),
                capture_id: item.point.capture_id.clone(), operation_id: item.commit_id.clone(),
                manifest_digest: item.manifest_digest.clone(), cut_digest: native_digest.clone(),
                source: crate::ipc::Expected { instance_id: "instance".into(),
                    incarnation_id: Some(item.point.incarnation_id.clone()), execution_epoch: item.point.execution_epoch },
            };
            let (mut out, reader) = UnixStream::pair().unwrap();
            thread::scope(|threads| {
                threads.spawn(move || { let _ = out.write_all(wire); });
                receive(dest.path(), reader, &native_digest, &Cancel::default(), Some(&LiveScope {
                    capture, bundle: manifest.bundle_digest.clone(), reader: manifest.state_reader_id.clone(),
                    generations: manifest.generations.clone(), ram: store.clone(),
                }))
            })
        };
        let delta = send(false);
        let full = send(true);
        assert_eq!(receive_frame(&delta).err().unwrap().code, "E_MIGRATION_PRECOPY_UNAVAILABLE");
        receive_frame(&full).unwrap();
        let full_image = dest.path().join("full.raw");
        store.finish_ram(id, &native_digest, expected.len() as u64, &full_image).unwrap();
        assert_eq!(fs::read(full_image).unwrap(), expected);

        store.reserve_ram(id, expected.len() as u64).unwrap();
        let inode = fs::metadata(&memory_path).unwrap().ino();
        let scope = manifest.ram.as_ref().unwrap().base.clone().unwrap();
        store.start_round(id, &scope, expected.len() as u64).unwrap();
        let previous_tail = vec![99; 8192];
        for (slot, old) in [&expected[..CHUNK_SIZE], previous_tail.as_slice()].into_iter().enumerate() {
            let (hash, compressed) = encode_precopy_chunk(old).unwrap().unwrap();
            store.store_verified(id, &hash, &compressed, &digest(&compressed), old.len(), &[slot]).unwrap();
        }
        store.end_round(id, scope).unwrap();
        // The delta moves one data page and one explicit zero page, with no cold prefix.
        let header_end = 4 + u32::from_be_bytes(delta[..4].try_into().unwrap()) as usize;
        let members: Vec<Member> = serde_json::from_slice(&delta[4..header_end]).unwrap();
        let ram_start = header_end + members.iter().map(|member| member.bytes as usize).sum::<usize>();
        assert_eq!(delta[ram_start], 0);
        assert_eq!(&delta[ram_start + 1..ram_start + 9], &(CHUNK_SIZE as u64).to_be_bytes());
        assert_eq!(delta.len() - ram_start, 1 + 2 * 45 + 4096 + 1);
        assert_eq!(delta.last(), Some(&0xa5));
        let mut altered = delta.clone();
        altered[ram_start + 1 + 45] ^= 1;
        assert_eq!(receive_frame(&altered).err().unwrap().code, "E_BACKUP_CLOSURE_INVALID");
        assert_eq!(receive_frame(&delta[..delta.len() - 1]).err().unwrap().code, "E_BACKUP_CLOSURE_INVALID");
        let unpublished = dest.path().join("unpublished.raw");
        assert!(store.finish_ram(id, &native_digest, expected.len() as u64, &unpublished).is_err());
        assert!(!unpublished.exists());

        let received = receive_frame(&delta).unwrap();
        let staging = received.path().join("statepoints");
        let original = received.live_image.unwrap();
        let image = statepoint_store::finish_migration_import(dest.path(), &staging, original.clone(), |bytes, to| {
            store.finish_ram(id, &native_digest, bytes, to)
        }).unwrap();
        let (_, ram) = statepoint_store::local_migration_assets(dest.path(), &image).unwrap();
        assert_eq!(ram.metadata().unwrap().ino(), inode);
        assert_eq!(fs::read(dest.path().join("image/memory.bin")).unwrap(), expected);
        let _ = TargetPrecopyStore::open(dest.path()).unwrap();
        assert_eq!(image, statepoint_store::finish_migration_import(dest.path(), &staging, original, |_, _| {
            panic!("a published exact inode survives a Worker restart");
        }).unwrap());
        fs::remove_file(source.join("image/checkpoint.bin")).unwrap();
        assert_eq!(receive_frame(&send(false)).err().unwrap().code, "E_BACKUP_CLOSURE_INVALID");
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
        receive(root, reader, &native_digest, &Cancel::default(), None)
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
