//! Local transport from the Node to a Worker-owned migration staging directory.

use crate::backup_closure::Manifest;
use crate::bulk_work::Cancel;
use crate::ipc::{Fault, Result, valid_digest};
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

pub(super) struct Received {
    stage: tempfile::TempDir,
    members: BTreeMap<String, (Member, DiskStamp)>,
    pub(super) written: u64,
}

impl Received {
    pub(super) fn path(&self) -> &Path {
        self.stage.path()
    }

    pub(super) fn check_manifest(&self, manifest: &Manifest) -> Result<()> {
        for (name, (member, _)) in &self.members {
            if name != "closure.json" && manifest.members.get(name) != Some(&member.bytes) {
                return Err(invalid("stream member differs from the native closure"));
            }
        }
        Ok(())
    }

    pub(super) fn verified_stamp(&self, name: &str, bytes: u64, digest: &str) -> Option<&DiskStamp> {
        self.members
            .get(name)
            .filter(|(member, _)| member.bytes == bytes && member.digest == digest)
            .map(|(_, stamp)| stamp)
    }

    pub(super) fn sync_adopted_chunks(
        &self,
        prefix: &str,
        point: &Path,
        cancel: &Cancel,
    ) -> Result<()> {
        for (name, (member, stamp)) in self.members.range(prefix.to_owned()..) {
            let Some(relative) = name.strip_prefix(prefix) else {
                break;
            };
            if member.precopy_hash.is_none() {
                continue;
            }
            cancel.check().map_err(invalid)?;
            let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW)
                .open(point.join(relative)).map_err(invalid)?;
            if &statepoint_store::file_stamp(&file).map_err(invalid)? != stamp {
                return Err(invalid("adopted precopy chunk changed before publication"));
            }
            file.sync_all().map_err(invalid)?;
        }
        Ok(())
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

#[cfg(test)]
pub(super) fn receive(
    root: &Path,
    socket: UnixStream,
    native_digest: &str,
    cancel: &Cancel,
) -> Result<Received> {
    receive_with_precopy(root, socket, native_digest, cancel, None)
}

pub(super) fn receive_with_precopy(
    root: &Path,
    socket: UnixStream,
    native_digest: &str,
    cancel: &Cancel,
    precopy: Option<(&str, &crate::machine_migration::precopy::TargetPrecopyStore)>,
) -> Result<Received> {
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
    let mut buffer = vec![0u8; 256 << 10];
    let mut stamps = Vec::with_capacity(members.len());
    for member in &members {
        let target = stage.path().join(&member.name);
        if let Some(precopy_hash) = member.precopy_hash.as_deref() {
            if !member.name.starts_with("statepoints/")
                || !member.name.ends_with(&format!("/objects/{precopy_hash}"))
            {
                return Err(invalid("precopy_hash only applies to StatePoint chunk objects"));
            }
            let (migration_id, store) = precopy.ok_or_else(|| {
                Fault::new(
                    "E_MIGRATION_PRECOPY_UNAVAILABLE",
                    "target Worker has no precopy store for omitted chunk",
                )
            })?;
            let stamp = store.adopt_into_stage(
                migration_id,
                precopy_hash,
                member.bytes,
                &member.digest,
                &target,
            )?;
            precopy_reused_chunks += 1;
            precopy_reused_bytes = precopy_reused_bytes.saturating_add(member.bytes);
            stamps.push(stamp);
            continue;
        }
        let parent = target
            .parent()
            .ok_or_else(|| invalid("missing member parent"))?;
        fs::create_dir_all(parent).map_err(invalid)?;
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .open(target)
            .map_err(invalid)?;
        let (mut remaining, mut digest) = (member.bytes, Sha256::new());
        let sparse = member.name.starts_with("blocks/");
        while remaining > 0 {
            let length = remaining.min(buffer.len() as u64) as usize;
            let chunk = &mut buffer[..length];
            stream.read_exact(chunk).map_err(invalid)?;
            digest.update(&*chunk);
            if sparse && chunk.iter().all(|byte| *byte == 0) {
                out.seek(SeekFrom::Current(length as i64))
                    .map_err(invalid)?;
            } else {
                crate::admission::require_storage_write(&out, length as u64)?;
                out.write_all(chunk).map_err(invalid)?;
                written = written
                    .checked_add(length as u64)
                    .ok_or_else(|| invalid("stream size overflow"))?;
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
        stamps.push(statepoint_store::file_stamp(&out).map_err(invalid)?);
    }
    let mut end = [0];
    stream.read_exact(&mut end).map_err(invalid)?;
    if end != [0xa5] || stream.read(&mut end).map_err(invalid)? != 0 {
        return Err(invalid("migration stream completion marker differs"));
    }
    if precopy_reused_chunks > 0 {
        eprintln!(
            "resourced migration receive precopy_reused_chunks={precopy_reused_chunks} precopy_reused_bytes={precopy_reused_bytes} stream_written_bytes={written}"
        );
    }
    Ok(Received {
        stage,
        members: members
            .into_iter()
            .zip(stamps)
            .map(|(member, stamp)| (member.name.clone(), (member, stamp)))
            .collect(),
        written,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::os::unix::fs::MetadataExt;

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
        writer.write_all(disk).unwrap();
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
