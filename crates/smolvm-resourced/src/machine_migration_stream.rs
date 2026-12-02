//! Source half of the migration stream. All file authority stays in the Worker.
use super::{backup_closure, fenced, ram};
use crate::catalog::Catalog;
use crate::ipc::{Fault, Result};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

#[derive(Serialize)]
struct Member {
    name: String,
    bytes: u64,
    digest: String,
}

fn sparse_disk(out: &mut impl Write, mut file: impl Read, mut length: u64) -> io::Result<()> {
    let mut frame = [0; 1 + (64 << 10)];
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
    raw: Vec<u8>, hash: &str, roots: &BTreeSet<String>, source_ram: Option<ram::ReadRam>, full_ram: bool,
) -> Result<UnixStream> {
    let io_fault = |e: io::Error| Fault::new("E_HOST_IO", e.to_string());
    let mut blocks = BTreeMap::new();
    let mut members = vec![Member { name: "closure.json".into(), bytes: raw.len() as u64,
        digest: hash.into() }];
    for (name, bytes) in cut.members {
        let digest = if let Some(id) = name.strip_prefix("blocks/").and_then(|n| n.strip_suffix("/data")) {
            if roots.contains(id) { continue; }
            let file = backup_closure::open_block_member(catalog, objects, id, cut.blocks.get(id))?;
            if file.metadata().map_err(io_fault)?.len() != bytes {
                return Err(fenced("migration disk length changed since the source cut"));
            }
            blocks.insert(name.clone(), file);
            cut.block_digests.get(id)
        } else {
            let asset = name.strip_prefix("statepoints/").and_then(|n| n.split_once('/'));
            let Some(_) = asset.filter(|(rep, asset)| cut.captures.iter().any(|c| c.point.representation_id == *rep)
                && crate::statepoint_store::is_transfer_asset(asset)) else {
                return Err(fenced("file is outside this migration's StatePoint"));
            };
            cut.member_digests.get(&name)
        }.ok_or_else(|| fenced("migration member has no verified digest"))?;
        members.push(Member { name, bytes, digest: digest.clone() });
    }
    members.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    let header = serde_json::to_vec(&members).map_err(|e| Fault::invalid(e.to_string()))?;
    if header.len() > 32 << 20 { return Err(Fault::invalid("migration header exceeds transfer limit")); }
    if cut.ram.is_some() != source_ram.is_some() {
        return Err(fenced("Live cut lost its held RAM descriptors"));
    }
    let capture_id = cut.captures.first().map(|capture| capture.point.capture_id.clone());
    let final_ram = cut.ram.zip(source_ram);
    let points = File::open(points).map_err(io_fault)?;
    let (mut out, reader) = UnixStream::pair().map_err(io_fault)?;
    out.set_write_timeout(Some(std::time::Duration::from_secs(45))).map_err(io_fault)?;
    let send = move || -> io::Result<()> {
        out.write_all(&(header.len() as u32).to_be_bytes())?;
        out.write_all(&header)?;
        for member in members {
            if member.name == "closure.json" {
                out.write_all(&raw)?;
            } else if let Some(disk) = blocks.remove(&member.name) {
                sparse_disk(&mut out, disk, member.bytes)?;
            } else {
                let path = member.name.strip_prefix("statepoints/").expect("validated StatePoint path");
                let mut file = backup_closure::open_member(&points, path)?;
                if io::copy(&mut file, &mut out)? != member.bytes {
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
