//! Local transport from the Node to a Worker-owned migration staging directory.

use super::MigrationCapture;
use crate::machine_migration::{ram, stream::DISK_FRAME, stream::members};
use crate::backup_closure::{self, Manifest};
use crate::bulk_work::Cancel;
use crate::ipc::{Fault, Result, sha256_digest};
use crate::machine_migration::precopy::TargetPrecopyStore;
use crate::statepoint_store::{self, DiskStamp};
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

pub(super) struct LiveScope {
    pub(super) capture: MigrationCapture,
    pub(super) generations: Vec<String>,
    pub(super) ram: TargetPrecopyStore,
}

pub(super) struct Received {
    stage: tempfile::TempDir,
    disks: BTreeMap<String, DiskStamp>,
    pub(super) written: u64,
    pub(super) manifest: Option<Manifest>,
    pub(super) live_image: Option<statepoint_store::Manifest>,
}

impl Received {
    pub(super) fn path(&self) -> &Path {
        self.stage.path()
    }

    pub(super) fn verified_stamp(&self, id: &str) -> Option<&DiskStamp> {
        self.disks.get(id)
    }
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
    bundle: &str,
    reader: &str,
    cancel: &Cancel,
    live: Option<&LiveScope>,
) -> Result<Received> {
    let started = crate::boot_environment::wall_ms();
    let mut stream = Stream { socket, cancel };
    let mut prefix = [0; 4];
    stream.read_exact(&mut prefix).map_err(invalid)?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length == 0 || length > backup_closure::MAX_MANIFEST {
        return Err(invalid("invalid migration stream manifest length"));
    }
    let mut raw = vec![0; length];
    stream.read_exact(&mut raw).map_err(invalid)?;
    if sha256_digest(&raw) != native_digest || live.is_some_and(|live| live.capture.cut_digest != native_digest) {
        return Err(invalid("migration manifest digest differs from the original transfer"));
    }
    let manifest = if let Some(live) = live {
        let cut = backup_closure::decode_live_cut(&raw, bundle, reader, &live.capture.migration_id).map_err(invalid)?;
        super::migration_capture(&cut, &live.capture, &live.generations)?;
        cut
    } else {
        let archive = backup_closure::decode_disk_transfer(&raw, bundle, reader).map_err(invalid)?;
        if !archive.captures.is_empty() {
            return Err(invalid("migration disk stream requires a disk-only closure"));
        }
        archive
    };
    let members = members(&manifest)?;
    crate::admission::require_storage_write(&File::open(root).map_err(invalid)?, 16 * 1024)?;
    let stage = tempfile::Builder::new()
        .prefix(PREFIX)
        .tempdir_in(root)
        .map_err(invalid)?;
    let mut written = 0u64;
    let mut buffer = vec![0u8; 256 << 10];
    let zeros = vec![0u8; DISK_FRAME];
    let mut disks = BTreeMap::new();
    for member in members {
        let sparse = member.block.is_some();
        if sparse {
            let mut present = [0];
            stream.read_exact(&mut present).map_err(invalid)?;
            match present {
                [0] if member.may_omit() => continue,
                [1] => (),
                _ => return Err(invalid("invalid migration disk presence marker")),
            }
        }
        let mut out = create_member(&stage.path().join(member.name))?;
        let (mut remaining, mut digest) = (member.bytes, Sha256::new());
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
        if let Some(spec) = member.block {
            out.sync_all().map_err(invalid)?;
            disks.insert(spec.resource_id.clone(), statepoint_store::file_stamp(&out).map_err(invalid)?);
        }
    }
    let live_image = live.map(|scope| {
        let item = &manifest.captures[0];
        let point = statepoint_store::read_verified(&stage.path().join("statepoints"), &item.point,
            bundle, &item.commit_id, &scope.capture.manifest_digest).map_err(invalid)?;
        let pages = manifest.ram.as_ref().ok_or_else(|| invalid("missing final RAM coverage"))?;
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
        stage, disks, written, manifest: Some(manifest), live_image,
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
        let send = |full| -> Result<Vec<u8>> {
            let ram = expected.to_vec();
            let read: ram::ReadRam = Box::new(move |offset, output| {
                let start = offset as usize;
                output.copy_from_slice(&ram[start..start + output.len()]);
                Ok(())
            });
            let mut source_stream = crate::machine_migration::stream::open(
                &catalog, &objects, source, decode(), closure.to_vec(),
                &std::collections::BTreeSet::new(), Some(read), full,
            )?;
            let mut wire = Vec::new();
            source_stream.read_to_end(&mut wire).unwrap();
            Ok(wire)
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
                receive(dest.path(), reader, &native_digest, &manifest.bundle_digest, &manifest.state_reader_id,
                    &Cancel::default(), Some(&LiveScope {
                    capture,
                    generations: manifest.generations.clone(), ram: store.clone(),
                }))
            })
        };
        let delta = send(false).unwrap();
        let full = send(true).unwrap();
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
        assert_eq!(&delta[4..header_end], closure);
        let ram_start = header_end + manifest.members.values().sum::<u64>() as usize;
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
        assert_eq!(send(false).err().unwrap().code, "E_HOST_IO");
    }

    fn root_spec() -> crate::blocks::BlockSpec {
        crate::blocks::BlockSpec {
            resource_id: "root".into(),
            capacity_bytes: 512,
            volume_id: None,
            backing_id: None,
            content_sha256: Some(sha256_digest(&[0; 512])),
            sealed: false,
        }
    }

    fn stage(root: &Path, disk: Option<&[u8]>, end: &[u8]) -> Result<Received> {
        let (mut writer, reader) = UnixStream::pair().unwrap();
        let bundle = sha256_digest(b"bundle");
        let manifest = Manifest::template("transfer".into(), bundle.clone(), "reader".into(), root_spec()).unwrap();
        let raw = serde_json::to_vec(&manifest).unwrap();
        writer.write_all(&(raw.len() as u32).to_be_bytes()).unwrap();
        writer.write_all(&raw).unwrap();
        writer.write_all(&[u8::from(disk.is_some())]).unwrap();
        if let Some(disk) = disk {
            let data = disk.iter().any(|&byte| byte != 0);
            writer.write_all(&[u8::from(data)]).unwrap();
            if data {
                writer.write_all(disk).unwrap();
            }
        }
        writer.write_all(end).unwrap();
        drop(writer);
        receive(root, reader, &sha256_digest(&raw), &bundle, "reader", &Cancel::default(), None)
    }

    #[test]
    fn verified_sparse_block_moves_to_one_immutable_inode() {
        let root = tempfile::tempdir().unwrap();
        let received = stage(root.path(), Some(&[0; 512]), &[0xa5]).unwrap();
        assert_eq!(received.written, 0);
        let objects = root.path().join("objects");
        fs::create_dir(&objects).unwrap();
        let objects = File::open(objects).unwrap();
        let source = received.path().join("blocks/root");
        let inode = fs::metadata(source.join("data")).unwrap().ino();
        let spec = root_spec();
        let stamp = received.verified_stamp("root");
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
        let omitted = stage(root.path(), None, &[0xa5]).unwrap();
        assert!(omitted.verified_stamp("root").is_none());
        assert!(!omitted.path().join("blocks/root/data").exists());
    }

    #[test]
    fn incomplete_or_corrupt_stream_leaves_no_private_stage() {
        let root = tempfile::tempdir().unwrap();
        for (disk, end) in [
            ([0; 512], &[][..]),
            ([0; 512], &[0xa5, 0][..]),
            ([1; 512], &[0xa5][..]),
        ] {
            let fault = stage(root.path(), Some(&disk), end).err().unwrap();
            assert_eq!(fault.code, "E_BACKUP_CLOSURE_INVALID");
            assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
        }
    }
}
