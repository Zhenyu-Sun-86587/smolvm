//! Source half of the migration stream. All file authority stays in the Worker.
use super::{backup_closure, fenced, ram};
use crate::blocks::BlockSpec;
use crate::catalog::Catalog;
use crate::ipc::{Fault, Result, valid_digest, valid_id};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

pub(crate) const DISK_FRAME: usize = 64 << 10;

pub(crate) struct Member<'a> {
    pub name: &'a str,
    pub bytes: u64,
    pub digest: &'a str,
    pub block: Option<&'a BlockSpec>,
}

impl Member<'_> {
    pub(crate) fn may_omit(&self) -> bool {
        self.block.is_some_and(|spec| spec.backing_id.is_none() && spec.volume_id.is_none()
            && !spec.mutable() && spec.content_sha256.as_deref() == Some(self.digest))
    }
}

pub(crate) fn members(manifest: &backup_closure::Manifest) -> Result<Vec<Member<'_>>> {
    let asset = |name: &str| {
        name.strip_prefix("statepoints/").and_then(|n| n.split_once('/'))
            .is_some_and(|(representation, asset)| {
                manifest.captures.iter().any(|capture| capture.point.representation_id == representation)
                    && crate::statepoint_store::is_transfer_asset(asset)
            })
    };
    if manifest.members.len() != manifest.blocks.len() + manifest.member_digests.len()
        || manifest.blocks.len() > backup_closure::MAX_CLOSURE
        || !manifest.member_digests.keys().all(|name| asset(name))
    {
        return Err(Fault::new("E_BACKUP_CLOSURE_INVALID", "migration member index does not cover the exact cut"));
    }
    manifest.members.iter().map(|(name, &bytes)| {
        let id = name.strip_prefix("blocks/").and_then(|n| n.strip_suffix("/data"));
        let (digest, block) = if let Some(id) = id.filter(|id| valid_id(id)) {
            let spec = manifest.blocks.get(id).filter(|spec| spec.resource_id == id);
            (spec.and_then(|_| manifest.block_digests.get(id)), spec)
        } else {
            (manifest.member_digests.get(name).filter(|_| asset(name)), None)
        };
        let digest = digest.filter(|digest| valid_digest(digest) && bytes <= 5 << 40)
            .ok_or_else(|| Fault::new("E_BACKUP_CLOSURE_INVALID", "invalid authenticated migration member"))?;
        Ok(Member { name, bytes, digest, block })
    }).collect()
}

fn sparse_disk(out: &mut impl Write, mut file: impl Read, mut length: u64) -> io::Result<()> {
    let mut frame = [0; 1 + DISK_FRAME];
    while length != 0 {
        let count = length.min((frame.len() - 1) as u64) as usize;
        file.read_exact(&mut frame[1..=count])?;
        frame[0] = u8::from(frame[1..=count].iter().any(|&byte| byte != 0));
        out.write_all(&frame[..1 + usize::from(frame[0]) * count])?;
        length -= count as u64;
    }
    Ok(())
}

pub(crate) fn open(
    catalog: &Catalog, objects: &File, points: &Path, cut: backup_closure::Manifest,
    raw: Vec<u8>, roots: &BTreeSet<String>, source_ram: Option<ram::ReadRam>, full_ram: bool,
) -> Result<UnixStream> {
    let io_fault = |e: io::Error| Fault::new("E_HOST_IO", e.to_string());
    let points = File::open(points).map_err(io_fault)?;
    let mut files = Vec::new();
    for member in members(&cut)? {
        let file = if let Some(spec) = member.block {
            let id = &spec.resource_id;
            if roots.contains(id) {
                if !member.may_omit() {
                    return Err(fenced("only a verified template root may be omitted"));
                }
                files.push((None, member.bytes, true));
                continue;
            }
            backup_closure::open_block_member(catalog, objects, id, Some(spec))?
        } else {
            let path = member.name.strip_prefix("statepoints/").expect("validated StatePoint path");
            backup_closure::open_member(&points, path).map_err(io_fault)?
        };
        if file.metadata().map_err(io_fault)?.len() != member.bytes {
            return Err(fenced("migration asset length changed since the source cut"));
        }
        files.push((Some(file), member.bytes, member.block.is_some()));
    }
    if raw.is_empty() || raw.len() > backup_closure::MAX_MANIFEST {
        return Err(Fault::invalid("migration manifest exceeds its transfer limit"));
    }
    if cut.ram.is_some() != source_ram.is_some() {
        return Err(fenced("Live cut lost its held RAM descriptors"));
    }
    let capture_id = cut.captures.first().map(|capture| capture.point.capture_id.clone());
    let final_ram = cut.ram.zip(source_ram);
    let (mut out, reader) = UnixStream::pair().map_err(io_fault)?;
    out.set_write_timeout(Some(std::time::Duration::from_secs(45))).map_err(io_fault)?;
    let send = move || -> io::Result<()> {
        out.write_all(&(raw.len() as u32).to_be_bytes())?;
        out.write_all(&raw)?;
        for (file, bytes, block) in files {
            if block {
                out.write_all(&[u8::from(file.is_some())])?;
            }
            if let Some(mut file) = file {
                if block {
                    sparse_disk(&mut out, file, bytes)?;
                } else if io::copy(&mut file, &mut out)? != bytes {
                    return Err(io::Error::other("StatePoint member length changed"));
                }
            }
        }
        if let Some((cut, readable)) = final_ram {
            let started = std::time::Instant::now();
            let full = full_ram || cut.base.is_none();
            let (covered, payload) = ram::send(&mut out, &cut, full, readable)?;
            eprintln!(
                "resourced statepoint precopy_export capture={} format=pages full={full} covered_bytes={covered} payload_bytes={payload} duration_us={} unix_ms={}",
                capture_id.as_deref().unwrap_or_default(), started.elapsed().as_micros(), crate::boot_environment::wall_ms(),
            );
        }
        out.write_all(&[0xa5])
    };
    std::thread::Builder::new().name("migration-send".into()).spawn(move || {
        if let Err(error) = send() { eprintln!("resourced migration source stream: {error}"); }
    }).map_err(io_fault)?;
    Ok(reader)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sparse_frames_preserve_zero_and_partial_tail() {
        let mut original = vec![0; 64 << 10];
        original.extend_from_slice(b"disk tail");
        let mut bytes = Vec::new();
        sparse_disk(&mut bytes, &original[..], original.len() as u64).unwrap();
        assert_eq!(bytes, b"\x00\x01disk tail");
        assert!(sparse_disk(&mut Vec::new(), &original[..], original.len() as u64 + 1).is_err());
    }
}
