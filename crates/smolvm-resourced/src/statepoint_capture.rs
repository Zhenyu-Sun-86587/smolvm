//! Receive an immutable point from the registered source's native VMM actor.

use crate::catalog::{Catalog, Execution, Operation};
use crate::escrow::{check_backing, Backing, Descriptor};
use crate::ipc::{self, valid_id, Fault, Result};
use crate::native_control::{Endpoint, VmmPrecopyRegion};
use crate::worker::pid_exited;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use smolvm_runtime_protocol::kernel_cow::{Region as KernelRegion, packed_size};
use socket2::Socket;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;

pub(crate) const MAX_CHECKPOINT_BYTES: usize = 64 * 1024 * 1024;
const MAX_RAM_BACKINGS: usize = 512;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Purpose {
    Checkpoint,
    #[serde(alias = "rollback_rescue")]
    Hibernate,
}

#[derive(Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Export {
    pub capture_id: String,
    pub representation_id: String,
    pub purpose: Purpose,
    pub session: u32,
    pub hold_token: String,
}

impl Export {
    pub fn validate(&self) -> Result<()> {
        if !valid_id(&self.capture_id)
            || !valid_id(&self.representation_id)
            || self.capture_id == self.representation_id
            || self.session == 0
            || self.hold_token.len() != 32
            || !u128::from_str_radix(&self.hold_token, 16).is_ok_and(|token| token != 0)
        {
            return Err(Fault::invalid(
                "invalid StatePoint identity or held source scope",
            ));
        }
        Ok(())
    }
}

#[allow(dead_code)]
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct PrecopyFinal {
    pub session: u32,
    pub hold_token: String,
    pub epoch: u32,
    pub manual_protect: bool,
    pub coverage_verified: bool,
    #[serde(default)]
    pub taint_reason: Option<String>,
    pub regions: Vec<VmmPrecopyRegion>,
    pub total_ram_bytes: u64,
    pub kvm_dirty_pages: u64,
    pub userspace_dirty_pages: u64,
    pub combined_dirty_pages: u64,
    pub repeated_dirty_pages: u64,
    pub page_ranges: Vec<[u64; 2]>,
    pub harvest_us: u64,
}

#[derive(Deserialize)]
struct Header {
    protocol: String,
    export: String,
    session: u32,
    hold_token: String,
    checkpoint_bytes: usize,
    descriptor_bytes: usize,
    fd_count: usize,
    devices: Vec<Device>,
    #[serde(default)]
    precopy_final: Option<PrecopyFinal>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub(crate) struct Device {
    device_id: String,
    virtio_type: u32,
    mmio_address: u64,
    irq: u32,
    offered_features: u64,
    negotiated_features: u64,
    block: Option<Block>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bootstrap_init_sha256: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
struct Block {
    capacity_bytes: u64,
    read_only: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    hotplug_slot: bool,
    managed_attachment: Option<Attachment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    managed_backing_identities: Option<Vec<(u64, u64)>>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub(crate) struct Attachment {
    pub(crate) attachment_id: String,
    pub(crate) device_id: String,
    pub(crate) role: String,
    pub(crate) volume_id: String,
    pub(crate) generation_id: String,
    pub(crate) writable_head_id: Option<String>,
    pub(crate) grant_id: Option<String>,
    execution_epoch: i64,
    pub(crate) capacity_bytes: u64,
    layers: Vec<String>,
}

impl Device {
    pub(crate) fn block(&self) -> Option<&Attachment> {
        self.block
            .as_ref()
            .and_then(|block| block.managed_attachment.as_ref())
    }
    pub(crate) fn is_network(&self) -> bool {
        self.virtio_type == 1
    }
    pub(crate) fn managed_source(&self) -> Option<(&str, (&str, &str))> {
        let a = self.block()?;
        Some((
            &a.device_id,
            (
                a.writable_head_id.as_deref().unwrap_or(&a.generation_id),
                &a.volume_id,
            ),
        ))
    }
}

pub(crate) fn empty_hotplug_slots(devices: &[Device]) -> Vec<crate::managed::HotplugSlot> {
    let mut slots = Vec::new();
    let mut block_index = 0usize;
    for device in devices {
        if device.virtio_type == 2 {
            if let Some(block) = &device.block {
                if block.hotplug_slot && block.managed_attachment.is_none() {
                    slots.push(crate::managed::HotplugSlot {
                        device_id: device.device_id.clone(),
                        read_only: block.read_only,
                        position: block_index,
                    });
                }
            }
            block_index += 1;
        }
    }
    slots
}
pub(crate) struct Capture {
    pub checkpoint: Vec<u8>,
    pub descriptor: Descriptor,
    pub descriptor_json: Value,
    pub backings: BTreeMap<String, Backing>,
    pub devices: Vec<Device>,
    pub anchor: String,
    pub helper_digest: String,
    pub precopy_final: Option<PrecopyFinal>,
}

pub(crate) struct KernelCapture {
    pub checkpoint: Vec<u8>,
    pub devices: Vec<Device>,
    pub regions: Vec<KernelRegion>,
    pub source_pidfd: OwnedFd,
    pub anchor: String,
    pub helper_digest: String,
    pub precopy_final: Option<PrecopyFinal>,
}

#[derive(Deserialize)]
struct KernelHeader {
    protocol: String,
    session: u32,
    hold_token: String,
    checkpoint_bytes: usize,
    regions: Vec<KernelRegion>,
    devices: Vec<Device>,
    #[serde(default)]
    precopy_final: Option<PrecopyFinal>,
}

#[derive(Deserialize)]
struct ParkedGate {
    anchor: [u8; 16],
    helper: [u8; 32],
    #[serde(default)]
    writer_hold_token: Option<String>,
}

fn parked_gate(mut checkpoint: &[u8]) -> Result<ParkedGate> {
    fn count(input: &mut &[u8]) -> Option<usize> {
        let (header, remaining) = input.split_at_checked(4)?;
        *input = remaining;
        Some(u32::from_le_bytes(header.try_into().unwrap()) as usize)
    }
    fn take<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
        let length = count(input)?;
        let (section, remaining) = input.split_at_checked(length)?;
        *input = remaining;
        Some(section)
    }
    let invalid = || Fault::invalid("native checkpoint lacks its parked Guest gate");
    // The Linux x86-64 reader places its measured pause duration before the
    // ordinary checkpoint sections when it exports an existing Standby hold.
    if let Some(held) = checkpoint.strip_prefix(b"SMVCSBY1") {
        checkpoint = held.get(8..).ok_or_else(invalid)?;
    }
    take(&mut checkpoint).ok_or_else(invalid)?;
    let cpus = count(&mut checkpoint)
        .filter(|count| (1..=256).contains(count))
        .ok_or_else(invalid)?;
    for _ in 0..cpus {
        take(&mut checkpoint).ok_or_else(invalid)?;
    }
    let devices: Value = serde_json::from_slice(take(&mut checkpoint).ok_or_else(invalid)?)
        .map_err(|_| invalid())?;
    let mut gates = devices["devices"]
        .as_array()
        .ok_or_else(invalid)?
        .iter()
        .filter_map(|device| device.get("ParkedGuestGate"));
    let gate = gates.next().ok_or_else(invalid)?;
    if gates.next().is_some() {
        return Err(invalid());
    }
    serde_json::from_value(gate.clone()).map_err(|_| invalid())
}

fn capture_gate(checkpoint: &[u8], export: &Export) -> Result<ParkedGate> {
    let gate = parked_gate(checkpoint)?;
    if gate.anchor == [0; 16]
        || gate.helper == [0; 32]
        || gate
            .writer_hold_token
            .as_deref()
            .is_some_and(|token| token != export.hold_token)
    {
        return Err(Fault::invalid(
            "native checkpoint has a different measured capture gate",
        ));
    }
    Ok(gate)
}

pub(crate) fn host_io(error: io::Error) -> Fault {
    Fault::new("E_HOST_IO", error.to_string())
}

pub(crate) fn control_reply(mut stream: &UnixStream, command: &str) -> Result<Value> {
    writeln!(stream, "{command}").map_err(host_io)?;
    let mut header = Vec::new();
    // Peek before consuming so recvmsg retains the first byte carrying SCM_RIGHTS.
    let mut buf = [0u8; 8192];
    while header.len() < ipc::MAX_PACKET {
        let limit = buf.len().min(ipc::MAX_PACKET - header.len());
        let n = unsafe { libc::recv(stream.as_raw_fd(), buf.as_mut_ptr().cast(), limit, libc::MSG_PEEK) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted { continue }
            return Err(host_io(err));
        }
        if n == 0 { return Err(Fault::invalid("incomplete native capture receipt")); }
        let line = buf[..n as usize].iter().position(|&byte| byte == b'\n');
        let n = line.map_or(n as usize, |end| end + 1);
        stream.read_exact(&mut buf[..n]).map_err(host_io)?;
        header.extend_from_slice(&buf[..line.unwrap_or(n)]);
        if line.is_some() {
            let value = header.strip_prefix(b"OK ").ok_or_else(||
                Fault::new("E_CAPTURE_NOT_HELD", String::from_utf8_lossy(&header)))?;
            return serde_json::from_slice(value).map_err(|_| Fault::invalid("malformed native capture receipt"));
        }
    }
    Err(Fault::invalid("oversized native capture receipt"))
}

pub(crate) fn acquire(endpoint: &Endpoint, export: &Export) -> Result<Capture> {
    let (socket, pidfd) = endpoint.connect()?;
    let mut stream = UnixStream::from(OwnedFd::from(socket));
    let command = format!("CAPTURE_EXPORT {} {}", export.session, export.hold_token);
    let response = control_reply(&stream, &command)?;
    let header: Header = serde_json::from_value(response)
        .map_err(|_| Fault::invalid("native capture metadata is incomplete"))?;
    if header.protocol != "CaptureControl/1"
        || header.export != "parked"
        || header.session != export.session
        || header.hold_token != export.hold_token
        || header.checkpoint_bytes == 0
        || header.checkpoint_bytes > MAX_CHECKPOINT_BYTES
        || header.descriptor_bytes == 0
        || header.descriptor_bytes > ipc::MAX_PACKET
        || header.fd_count == 0
        || header.fd_count > MAX_RAM_BACKINGS
        || header.devices.is_empty()
    {
        return Err(Fault::invalid(
            "native capture does not describe the requested parked point",
        ));
    }
    let mut checkpoint = vec![0; header.checkpoint_bytes];
    let mut mapping = vec![0; header.descriptor_bytes];
    stream.read_exact(&mut checkpoint).map_err(host_io)?;
    let gate = capture_gate(&checkpoint, export)?;
    stream.read_exact(&mut mapping).map_err(host_io)?;
    let descriptor_json: Value = serde_json::from_slice(&mapping)
        .map_err(|_| Fault::invalid("native RAM mapping is invalid"))?;
    let descriptor: Descriptor = serde_json::from_value(descriptor_json.clone())
        .map_err(|_| Fault::invalid("native RAM mapping is invalid"))?;
    descriptor.validate()?;
    if descriptor.regions.len() > 256 || descriptor.backing_sizes.len() != header.fd_count {
        return Err(Fault::invalid(
            "native RAM mapping exceeds its expected file layout",
        ));
    }
    let socket = Socket::from(OwnedFd::from(stream));
    let mut backings = BTreeMap::new();
    for (id, &length) in &descriptor.backing_sizes {
        let packet = ipc::receive_packet_with_limit(&socket, 1)?;
        if packet.body != b"F" || packet.descriptors.len() != 1 {
            return Err(Fault::invalid("native capture FD packet is invalid"));
        }
        let backing = check_backing(packet.descriptors.into_iter().next().unwrap(), length)?;
        let (device, inode, _) = backing.identity();
        if *id != format!("ram-{device:x}-{inode:x}") {
            return Err(Fault::invalid(
                "native capture FD does not match its layout identity",
            ));
        }
        backings.insert(id.clone(), backing);
    }
    if pid_exited(&pidfd).map_err(host_io)? {
        return Err(Fault::new(
            "E_STALE_EXECUTION",
            "registered VMM exited during capture export",
        ));
    }
    Ok(Capture {
        checkpoint,
        descriptor,
        descriptor_json,
        backings,
        devices: header.devices,
        anchor: hex::encode(gate.anchor),
        helper_digest: format!("sha256:{}", hex::encode(gate.helper)),
        precopy_final: header.precopy_final,
    })
}

pub(crate) fn acquire_kernel(endpoint: &Endpoint, export: &Export) -> Result<KernelCapture> {
    export.validate()?;
    let (socket, source_pidfd) = endpoint.connect()?;
    let mut stream = UnixStream::from(OwnedFd::from(socket));
    let command = format!("CAPTURE_KERNEL_EXPORT {} {}", export.session, export.hold_token);
    let header: KernelHeader = serde_json::from_value(control_reply(&stream, &command)?)
        .map_err(|_| Fault::invalid("kernel CoW capture metadata is incomplete"))?;
    if header.protocol != "KernelCowHeld/1"
        || header.session != export.session
        || header.hold_token != export.hold_token
        || header.checkpoint_bytes == 0
        || header.checkpoint_bytes > MAX_CHECKPOINT_BYTES
        || header.devices.is_empty()
    {
        return Err(Fault::invalid(
            "kernel CoW export does not describe the requested parked point",
        ));
    }
    packed_size(&header.regions).map_err(Fault::invalid)?;
    let mut checkpoint = vec![0; header.checkpoint_bytes];
    stream.read_exact(&mut checkpoint).map_err(host_io)?;
    let gate = capture_gate(&checkpoint, export)?;
    if pid_exited(&source_pidfd).map_err(host_io)? {
        return Err(Fault::new(
            "E_STALE_EXECUTION",
            "registered VMM exited during kernel CoW capture export",
        ));
    }
    Ok(KernelCapture {
        checkpoint,
        devices: header.devices,
        regions: header.regions,
        source_pidfd,
        anchor: hex::encode(gate.anchor),
        helper_digest: format!("sha256:{}", hex::encode(gate.helper)),
        precopy_final: header.precopy_final,
    })
}

pub(crate) fn disk_roots(
    catalog: &Catalog,
    objects: &File,
    operation: &Operation,
    source: &Execution,
    export: &Export,
    devices: &[Device],
) -> Result<Vec<String>> {
    Ok(disk_cut(catalog, objects, operation, source, export, devices, false)?.roots)
}

pub(crate) struct DiskCut {
    pub roots: Vec<String>,
    layers: Vec<(File, crate::statepoint_store::DiskStamp)>,
    writers: HashMap<String, (String, String)>,
}

impl DiskCut {
    pub(crate) fn verify(self, catalog: &Catalog, operation: &Operation, source: &Execution, export: &Export) -> Result<Vec<String>> {
        for (file, stamp) in &self.layers {
            if crate::statepoint_store::file_stamp(file).map_err(host_io)? != *stamp {
                return Err(crate::grants::fence_unproven("a held migration disk changed after capture"));
            }
        }
        verify_writers(catalog, operation, source, export, &self.writers)?;
        Ok(self.roots)
    }
}

fn verify_writers(catalog: &Catalog, operation: &Operation, source: &Execution, export: &Export,
    writers: &HashMap<String, (String, String)>) -> Result<()> {
    if !writers.is_empty() {
        crate::pivots::require_capture_pivot(catalog, &operation.operation_id, source, &export.hold_token, writers)?;
    }
    Ok(())
}

pub(crate) fn disk_cut(
    catalog: &Catalog,
    objects: &File,
    operation: &Operation,
    source: &Execution,
    export: &Export,
    devices: &[Device],
    retain: bool,
) -> Result<DiskCut> {
    let mut device_ids = HashSet::new();
    let mut writers = HashMap::new();
    let mut roots = BTreeMap::new();
    let mut layers = Vec::new();
    for device in devices {
        if !device_ids.insert(device.device_id.as_str())
            || device.virtio_type == 2 && device.block.is_none()
        {
            return Err(Fault::invalid(
                "captured block transport inventory is incomplete",
            ));
        }
        let Some(block) = &device.block else { continue };
        if block.hotplug_slot && block.managed_attachment.is_none() {
            continue;
        }
        let Some(attachment) = &block.managed_attachment else {
            return Err(Fault::new(
                "E_FENCE_UNPROVEN",
                "captured block lacks managed attachment",
            ));
        };
        let Some(backing_identities) = &block.managed_backing_identities else {
            return Err(Fault::new(
                "E_FENCE_UNPROVEN",
                "captured block lacks measured backing identities",
            ));
        };
        if attachment.device_id != device.device_id
            || attachment.capacity_bytes != block.capacity_bytes
            || attachment.execution_epoch != source.execution_epoch
        {
            return Err(Fault::new(
                "E_FENCE_UNPROVEN",
                "captured block attachment scope changed",
            ));
        }
        let root = match (
            &attachment.writable_head_id,
            &attachment.grant_id,
            block.read_only,
        ) {
            (None, None, true) => &attachment.generation_id,
            (Some(head), Some(grant), false) => {
                if writers
                    .insert(attachment.volume_id.clone(), (head.clone(), grant.clone()))
                    .is_some()
                {
                    return Err(Fault::invalid("capture repeats a writable volume"));
                }
                head
            }
            _ => {
                return Err(Fault::invalid(
                    "captured block has no consistent access mode",
                ))
            }
        };
        let closure = catalog.block_closure(root)?;
        if closure[0].spec.mutable()
            || closure[0].spec.capacity_bytes != block.capacity_bytes
            || !closure
                .iter()
                .map(|layer| &layer.spec.resource_id)
                .eq(&attachment.layers)
            || closure.len() != backing_identities.len()
        {
            return Err(Fault::new(
                "E_FENCE_UNPROVEN",
                "captured block graph differs from its sealed generation",
            ));
        }
        for (layer, &(dev, ino)) in closure.iter().zip(backing_identities) {
            let file = crate::blocks::open_object(objects, layer, false)?;
            crate::grants::require_live_identity(&file, dev, ino)?;
            if retain {
                let stamp = crate::statepoint_store::file_stamp(&file).map_err(host_io)?;
                layers.push((file, stamp));
            }
        }
        roots.insert(root.clone(), ());
    }
    verify_writers(catalog, operation, source, export, &writers)?;
    Ok(DiskCut { roots: roots.into_keys().collect(), layers, writers })
}

pub(crate) fn open_disks(
    catalog: &Catalog,
    objects: &File,
    roots: &[String],
) -> Result<BTreeMap<String, File>> {
    let mut available = BTreeMap::new();
    for root in roots {
        for layer in catalog.block_closure(root)? {
            let id = layer.spec.resource_id.clone();
            if let std::collections::btree_map::Entry::Vacant(entry) = available.entry(id) {
                entry.insert(crate::blocks::open_object(objects, &layer, false)?);
            }
        }
    }
    Ok(available)
}

pub(crate) fn open_disks_verified(
    catalog: &Catalog,
    objects: &File,
    roots: &[String],
    bundle_digest: &str,
) -> Result<(
    BTreeMap<String, File>,
    BTreeMap<String, crate::verified_digests::VerifiedDigest>,
)> {
    let mut available = BTreeMap::new();
    let mut verified = BTreeMap::new();
    for root in roots {
        for layer in catalog.block_closure(root)? {
            let id = layer.spec.resource_id.clone();
            if let std::collections::btree_map::Entry::Vacant(entry) = available.entry(id.clone()) {
                let file = crate::blocks::open_object(objects, &layer, false)?;
                if let Some(proof) =
                    crate::verified_digests::lookup(catalog, objects, &layer, &file, bundle_digest)?
                {
                    verified.insert(id, proof);
                }
                entry.insert(file);
            }
        }
    }
    Ok((available, verified))
}

pub(crate) fn open_restore_disks(
    catalog: &Catalog,
    objects: &File,
    roots: &[String],
    bundle_digest: &str,
) -> Result<(
    BTreeMap<String, File>,
    Vec<crate::blocks::VerifiedBacking>,
    BTreeMap<String, crate::verified_digests::VerifiedDigest>,
)> {
    let mut available = BTreeMap::new();
    let mut proofs = Vec::new();
    let mut verified = BTreeMap::new();
    for root in roots {
        for layer in catalog.block_closure(root)? {
            let id = layer.spec.resource_id.clone();
            if let std::collections::btree_map::Entry::Vacant(entry) = available.entry(id.clone()) {
                let (file, proof) = crate::blocks::open_for_statepoint_verification(objects, &layer)?;
                // Historical unverified legacy inode layers must always execute full SHA-256.
                if proof.is_none() {
                    if let Some(digest_proof) = crate::verified_digests::lookup(
                        catalog,
                        objects,
                        &layer,
                        &file,
                        bundle_digest,
                    )? {
                        verified.insert(id, digest_proof);
                    }
                }
                entry.insert(file);
                proofs.extend(proof);
            }
        }
    }
    Ok((available, proofs, verified))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parked_gate_accepts_the_standby_clock_envelope() {
        let anchor = [1; 16];
        let helper = [2; 32];
        let devices = serde_json::to_vec(&serde_json::json!({"devices": [
            {"ParkedGuestGate": {"anchor": anchor, "helper": helper}}
        ]}))
        .unwrap();
        let mut checkpoint = Vec::new();
        for field in [0_u32, 1, 0, devices.len() as u32] {
            checkpoint.extend_from_slice(&field.to_le_bytes());
        }
        checkpoint.extend(devices);
        assert_eq!(parked_gate(&checkpoint).unwrap().anchor, anchor);

        let mut held = b"SMVCSBY1".to_vec();
        assert!(parked_gate(&held).is_err());
        held.extend(24_000_000_000_u64.to_le_bytes());
        held.extend(checkpoint);
        assert_eq!(parked_gate(&held).unwrap().anchor, anchor);
        assert_eq!(parked_gate(&held).unwrap().helper, helper);
    }

    #[test]
    fn capture_export_requires_scoped_original_sealed_inodes() {
        use serde_json::json;
        use std::io::{BufRead, BufReader};
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::net::UnixListener;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("native.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let endpoint = Endpoint::test_current_process(path);
        let export = Export {
            capture_id: "capture".into(),
            representation_id: "representation".into(),
            purpose: Purpose::Checkpoint,
            session: 7,
            hold_token: "1".repeat(32),
        };
        let gate = json!({"devices": [{"ParkedGuestGate": {"anchor": vec![1; 16],
            "helper": vec![2; 32], "writer_hold_token": export.hold_token}}]}).to_string();
        let mut checkpoint = Vec::new();
        for field in [0_u32, 1, 0, gate.len() as u32] {
            checkpoint.extend_from_slice(&field.to_le_bytes());
        }
        checkpoint.extend(gate.bytes());
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
        let ram = |sealed: bool| {
            let fd = unsafe { libc::memfd_create(c"parked-ram".as_ptr(), libc::MFD_ALLOW_SEALING) };
            assert!(fd >= 0, "{}", io::Error::last_os_error());
            let file = unsafe { File::from_raw_fd(fd) };
            file.set_len(page).unwrap();
            if sealed {
                let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK;
                assert_eq!(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) }, 0);
            }
            file
        };
        let original = ram(true);
        let meta = original.metadata().unwrap();
        let id = format!("ram-{:x}-{:x}", meta.dev(), meta.ino());
        let mapping = json!({"backing_sizes": {(&id): page}, "regions": [{
            "gpa": 0, "length": page, "extents": [
                {"offset": 0, "length": page, "backing_id": id, "backing_offset": 0}
            ],
        }]}).to_string();
        for (session, file, expected) in [
            (export.session, &original, None),
            (export.session + 1, &original, Some("requested parked point")),
            (export.session, &ram(true), Some("layout identity")),
            (export.session, &ram(false), Some("sealed memfd")),
        ] {
            let reply = json!({"protocol": "CaptureControl/1", "export": "parked", "session": session,
                "hold_token": export.hold_token, "checkpoint_bytes": checkpoint.len(),
                "descriptor_bytes": mapping.len(), "fd_count": 1, "devices": [
                    {"device_id": "net", "virtio_type": 1, "mmio_address": 1, "irq": 1,
                        "offered_features": 0, "negotiated_features": 0, "block": null}
                ],
            });
            let got = std::thread::scope(|threads| {
                let listener = &listener;
                let checkpoint = &checkpoint;
                let mapping = &mapping;
                let command = format!("CAPTURE_EXPORT {} {}\n", export.session, export.hold_token);
                let matched_scope = session == export.session;
                threads.spawn(move || {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut line = String::new();
                    BufReader::new(&stream).read_line(&mut line).unwrap();
                    assert_eq!(line, command);
                    writeln!(stream, "OK {reply}").unwrap();
                    if matched_scope {
                        stream.write_all(checkpoint).unwrap();
                        stream.write_all(mapping.as_bytes()).unwrap();
                        let socket = Socket::from(OwnedFd::from(stream));
                        ipc::send_packet(&socket, b"F", &[file.try_clone().unwrap().into()])
                            .unwrap();
                    }
                });
                acquire(&endpoint, &export)
            });
            match (got, expected) {
                (Ok(capture), None) => {
                    let backing = &capture.backings[&id];
                    assert_eq!(backing.identity(), (meta.dev(), meta.ino(), page));
                    assert_eq!(unsafe { libc::fcntl(backing.file.as_raw_fd(), libc::F_GETFL) }
                        & libc::O_ACCMODE, libc::O_RDONLY);
                }
                (Err(fault), Some(detail)) => {
                    assert_eq!(fault.code, "E_INVALID_REQUEST", "{fault}");
                    assert!(fault.message.contains(detail), "{fault}");
                }
                _ => panic!("unexpected result for {expected:?}"),
            }
        }
    }
}
