use super::budget::{scratch_error, Control, Scratch};
use super::{host, topology, unavailable, Disk, Input, Operation, MAX_TRANSFER, STANDARD};
use crate::ipc::{Fault, Result};
use base64::Engine;
use imago::{file::File as ImageFile, qcow2::Qcow2, raw::Raw, DynStorage, FormatAccess, Mapping};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, VecDeque},
    ffi::{CString, OsStr, OsString},
    fs::{self, File, Metadata},
    io::{self, Read, Seek, SeekFrom, Write},
    ops::Range,
    os::{
        fd::AsRawFd,
        unix::{
            ffi::{OsStrExt, OsStringExt},
            fs::{FileExt, FileTypeExt, MetadataExt},
        },
    },
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

struct Namespace<'a> {
    work: tempfile::TempDir,
    scratch: Scratch,
    control: &'a Control,
    disks: BTreeMap<usize, Disk>,
    mounted: BTreeMap<usize, PathBuf>,
    mounts: BTreeMap<Vec<u8>, Mount>,
}
struct Mount {
    detail: topology::Mount,
    slot: Option<usize>,
    reason: Option<&'static str>,
}

fn filesystem_reason(mount: &topology::Mount) -> &'static str {
    match mount.filesystem.as_str() {
        "tmpfs" | "ramfs" => "memory_only",
        "proc" | "sysfs" | "devpts" | "devtmpfs" | "cgroup" | "cgroup2" => "kernel_filesystem",
        "nfs" | "nfs4" | "cifs" | "smb3" | "9p" | "virtiofs" => "external_filesystem",
        _ => "unsupported_filesystem_or_device",
    }
}
fn as_path(path: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(path))
}
fn wire_path(path: &[u8]) -> (String, String) {
    (
        String::from_utf8_lossy(path).into_owned(),
        STANDARD.encode(path),
    )
}
fn append(base: &[u8], name: &[u8]) -> Vec<u8> {
    if base == b"/" {
        [base, name].concat()
    } else {
        [base, b"/", name].concat()
    }
}
fn parent(path: &[u8]) -> &[u8] {
    path.iter()
        .rposition(|&byte| byte == b'/')
        .filter(|&i| i > 0)
        .map_or(b"/", |i| &path[..i])
}
fn not_found() -> Fault {
    Fault::new("E_FILE_NOT_FOUND", "path does not exist in this saved view")
}
fn path_error(error: io::Error) -> Fault {
    match error.kind() {
        io::ErrorKind::NotFound => not_found(),
        io::ErrorKind::NotADirectory => {
            Fault::new("E_FILE_TYPE", "saved path parent must be a directory")
        }
        _ => host(error),
    }
}

impl<'a> Namespace<'a> {
    fn new(mounts: Vec<topology::Mount>, disks: BTreeMap<usize, Disk>, scratch: Scratch, control: &'a Control) -> Result<Self> {
        let root = mounts
            .iter()
            .rev()
            .find(|mount| mount.target == b"/")
            .ok_or_else(|| unavailable("captured root mount is missing"))?;
        let root_major = root.device.0;
        let mounts = mounts
            .into_iter()
            .map(|detail| {
                let slot = topology::disk_slot(root_major, &detail)
                    .filter(|slot| disks.contains_key(slot));
                let reason = slot.is_none().then(|| filesystem_reason(&detail));
                (
                    detail.target.clone(),
                    Mount {
                        slot,
                        detail,
                        reason,
                    },
                )
            })
            .collect();
        Ok(Self {
            work: tempfile::Builder::new()
                .prefix("smolvm-saved-files-")
                .tempdir_in(&scratch.root)
                .map_err(scratch_error)?,
            scratch,
            control,
            mounts,
            disks,
            mounted: BTreeMap::new(),
        })
    }

    fn scope(&self) -> (Vec<String>, Vec<Value>) {
        let mut scope = Vec::new();
        let mut result = Vec::new();
        for (target, mount) in &self.mounts {
            let (path, path_bytes) = wire_path(target);
            let mut entry =
                json!({"path":path,"path_bytes":path_bytes,"filesystem":mount.detail.filesystem});
            if let Some(slot) = mount.slot {
                let disk = &self.disks[&slot];
                entry["volume_id"] = json!(disk.volume);
                entry["generation_id"] = json!(disk.generation);
                scope.push(path);
            }
            if let Some(reason) = mount.reason {
                entry["reason"] = json!(reason);
            }
            result.push(entry);
        }
        (scope, result)
    }

    fn owner(&self, path: &[u8]) -> Vec<u8> {
        let mut at = path;
        loop {
            if self.mounts.contains_key(at) {
                return at.to_vec();
            }
            at = parent(at);
        }
    }

    fn physical(&mut self, path: &[u8], owner: &[u8]) -> Result<PathBuf> {
        self.control.check()?;
        let mount = &self.mounts[owner];
        let slot = mount.slot.ok_or_else(|| {
            unavailable(format!(
                "{} is unavailable offline ({})",
                String::from_utf8_lossy(owner),
                mount.reason.unwrap_or("unsupported_filesystem_or_device")
            ))
        })?;
        if !self.mounted.contains_key(&slot) {
            let location = self.work.path().join(format!("mounted-{slot}"));
            let image = self.work.path().join(format!("image-{slot}"));
            let disk = &self.disks[&slot];
            mount_disk(disk, &image, &location, &self.scratch, self.control)?;
            self.mounted.insert(slot, location);
        }
        let mut disk_path = self.mounted[&slot].clone();
        // Mountinfo stores the root within a filesystem for bind mounts.
        // A guest-reported root may never resolve through a host symlink.
        for part in as_path(&mount.detail.root[1..]).components() {
            disk_path.push(part);
            if fs::symlink_metadata(&disk_path)
                .map_err(path_error)?
                .is_symlink()
            {
                return Err(unavailable("saved mount root is a symlink"));
            }
        }
        let remain = path.strip_prefix(owner).unwrap();
        if !remain.is_empty() {
            disk_path.push(as_path(remain.strip_prefix(b"/").unwrap_or(remain)));
        }
        Ok(disk_path)
    }

    fn resolve(&mut self, path: &[u8], follow: bool) -> Result<(Vec<u8>, PathBuf, Metadata)> {
        let mut todo: VecDeque<Vec<u8>> = path[1..]
            .split(|&b| b == b'/')
            .map(<[u8]>::to_vec)
            .collect();
        let mut current = b"/".to_vec();
        let mut links = 0;
        while let Some(component) = todo.pop_front() {
            match component.as_slice() {
                b"" | b"." => continue,
                b".." => {
                    current = parent(&current).to_vec();
                    continue;
                }
                _ => (),
            }
            let next = append(&current, &component);
            if next.len() > 4096 {
                return Err(Fault::invalid("resolved saved path is too long"));
            }
            let owner = self.owner(&next);
            // A captured persistent mount can sit below a RAM-only or external
            // filesystem. Its mount target was proven by the saved topology
            // even though the offline reader cannot walk that parent.
            if self.mounts[&owner].slot.is_none() {
                let remaining = todo
                    .iter()
                    .fold(next.clone(), |path, part| append(&path, part));
                let mounted = self.owner(&remaining);
                if topology::valid_path(&remaining)
                    && mounted != owner
                    && self.mounts[&mounted].slot.is_some()
                {
                    current = next;
                    continue;
                }
            }
            let location = self.physical(&next, &owner)?;
            let stat = fs::symlink_metadata(&location).map_err(path_error)?;
            if stat.is_symlink() && (follow || !todo.is_empty()) {
                links += 1;
                if links > 40 {
                    return Err(Fault::invalid("too many saved file symlinks"));
                }
                let target = fs::read_link(location)
                    .map_err(path_error)?
                    .into_os_string()
                    .into_vec();
                if target.starts_with(b"/") {
                    current = b"/".to_vec();
                }
                for part in target.split(|&b| b == b'/').rev() {
                    todo.push_front(part.to_vec());
                }
            } else {
                if !todo.is_empty() && !stat.is_dir() {
                    return Err(Fault::new(
                        "E_FILE_TYPE",
                        "saved path parent must be a directory",
                    ));
                }
                current = next;
            }
        }
        let location = self.physical(&current, &self.owner(&current))?;
        let stat = fs::symlink_metadata(&location).map_err(path_error)?;
        Ok((current, location, stat))
    }
}

impl Drop for Namespace<'_> {
    fn drop(&mut self) {
        for mount in self.mounted.values() {
            if let Ok(path) = CString::new(mount.as_os_str().as_bytes()) {
                unsafe { libc::umount2(path.as_ptr(), libc::MNT_DETACH) };
            }
        }
    }
}

fn namespace() -> Result<()> {
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0
        || unsafe {
            libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            )
        } != 0
    {
        return Err(unavailable(format!(
            "private mount namespace: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn command(program: &str, args: &[&OsStr]) -> io::Result<Output> {
    Command::new("/usr/bin/timeout")
        .arg("45")
        .arg(program)
        .args(args)
        .env_clear()
        .output()
}
fn mount_disk(disk: &Disk, image: &Path, target: &Path, scratch: &Scratch, control: &Control) -> Result<()> {
    control.check()?;
    let output = File::options()
        .write(true)
        .create_new(true)
        .open(image)
        .map_err(host)?;
    flatten(disk, &output, scratch, control)?;
    output.sync_all().map_err(scratch_error)?;
    drop(output);
    replay_journal(image, scratch, control)?;
    control.check()?;
    fs::create_dir(target).map_err(host)?;
    let result = command(
        "/usr/sbin/losetup",
        &[
            OsStr::new("--find"),
            OsStr::new("--show"),
            OsStr::new("--read-only"),
            image.as_os_str(),
        ],
    )
    .map_err(host)?;
    let name = result.stdout.strip_suffix(b"\n").unwrap_or(&result.stdout);
    if !result.status.success()
        || !name
            .strip_prefix(b"/dev/loop")
            .is_some_and(|suffix| !suffix.is_empty() && suffix.iter().all(u8::is_ascii_digit))
    {
        return Err(unavailable(
            "a read-only loop device could not be allocated",
        ));
    }
    let device = OsStr::from_bytes(name);
    let mounted = command(
        "/usr/bin/mount",
        &[
            OsStr::new("-n"),
            OsStr::new("-t"),
            OsStr::new("ext4"),
            OsStr::new("-o"),
            OsStr::new("ro,noload,nosuid,nodev,noexec"),
            device,
            target.as_os_str(),
        ],
    );
    let detached = command("/usr/sbin/losetup", &[OsStr::new("--detach"), device]);
    if !matches!(mounted, Ok(ref result) if result.status.success()) {
        return Err(unavailable(
            "captured ext4 filesystem could not be mounted read-only",
        ));
    }
    if !matches!(detached, Ok(ref result) if result.status.success()) {
        let target =
            CString::new(target.as_os_str().as_bytes()).map_err(|error| unavailable(error))?;
        unsafe { libc::umount2(target.as_ptr(), libc::MNT_DETACH) };
        return Err(unavailable(
            "saved reader could not mark the temporary loop for cleanup",
        ));
    }
    Ok(())
}

fn replay_journal(image: &Path, scratch: &Scratch, control: &Control) -> Result<()> {
    control.check()?;
    let Some(reserve) = journal_replay_budget(image)? else {
        return Ok(());
    };
    let before = fs::metadata(image).map_err(host)?.blocks();
    // The journal can populate holes in the flattened image. Hold its write
    // allowance during replay, then keep only the resulting allocation.
    let reservation = scratch.reserve(reserve).map_err(scratch_error)?;
    run_journal_replay(image, control)?;
    let file = File::open(image).map_err(host)?;
    file.sync_all().map_err(scratch_error)?;
    let growth = file.metadata().map_err(host)?.blocks()
        .saturating_sub(before).saturating_mul(512);
    if growth > reserve {
        return Err(Fault::new("E_RESOURCE_LIMIT", "saved ext4 journal replay exceeded its scratch allowance"));
    }
    reservation.commit(growth);
    Ok(())
}

fn journal_replay_budget(image: &Path) -> Result<Option<u64>> {
    let info = command("/usr/sbin/dumpe2fs", &[OsStr::new("-h"), image.as_os_str()]).map_err(host)?;
    if !info.status.success() {
        return Err(unavailable("captured ext4 journal size could not be read"));
    }
    parse_journal_replay_budget(&String::from_utf8_lossy(&info.stdout))
}

fn parse_journal_replay_budget(output: &str) -> Result<Option<u64>> {
    let mut block_size = None;
    let mut journal_blocks = None;
    let mut journal_start = None;
    let mut has_journal = false;
    let mut needs_recovery = false;
    let mut clean = false;
    for (key, value) in output.lines().filter_map(|line| line.split_once(':')) {
        match key {
            "Block size" => block_size = value.trim().parse::<u64>().ok(),
            "Total journal blocks" => journal_blocks = value.trim().parse::<u64>().ok(),
            "Journal start" => journal_start = value.trim().parse::<u64>().ok(),
            "Filesystem state" => clean = value.trim() == "clean",
            "Filesystem features" => {
                has_journal = value.split_whitespace().any(|feature| feature == "has_journal");
                needs_recovery = value.split_whitespace().any(|feature| feature == "needs_recovery");
            }
            _ => (),
        }
    }
    let block_size = block_size.filter(|size| size.is_power_of_two())
        .ok_or_else(|| unavailable("captured ext4 block size could not be read"))?;
    let pending = if has_journal && journal_start != Some(0) {
        journal_blocks.ok_or_else(|| unavailable("captured ext4 journal size could not be read"))?
    } else {
        0
    };
    if pending == 0 && clean && !needs_recovery {
        return Ok(None);
    }
    // Each replayed data block consumes one journal block. Replay may also
    // update the filesystem and journal superblocks.
    pending.checked_add(2).and_then(|blocks| blocks.checked_mul(block_size))
        .map(Some)
        .ok_or_else(|| unavailable("captured ext4 journal size is invalid"))
}

fn run_journal_replay(image: &Path, control: &Control) -> Result<()> {
    control.check()?;
    let mut child = Command::new("/usr/sbin/e2fsck")
        .args(["-p", "-E", "journal_only"])
        .arg(image)
        .env_clear()
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(host)?;
    let until = Instant::now() + Duration::from_secs(45);
    loop {
        let status = child.try_wait().map_err(host)?;
        match status {
            Some(status) if matches!(status.code(), Some(0 | 1)) => return Ok(()),
            Some(_) => return Err(unavailable("captured ext4 journal could not be replayed in its temporary disk")),
            None => {}
        }
        let result = control.check().and_then(|_| {
            if Instant::now() >= until {
                Err(unavailable("saved ext4 journal replay timed out"))
            } else {
                Ok(())
            }
        });
        if let Err(error) = result {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        thread::sleep(Duration::from_millis(25));
    }
}

fn flatten(disk: &Disk, output: &File, scratch: &Scratch, control: &Control) -> Result<()> {
    type Storage = Box<dyn DynStorage>;
    let mut prior: Option<(&str, &str, Arc<FormatAccess<Storage>>)> = None;
    let mut raw_base = None;
    for (layer, file) in disk.layers.iter().rev() {
        control.check()?;
        let storage: Storage =
            Box::new(ImageFile::try_from(file.try_clone().map_err(host)?).map_err(host)?);
        let format = layer.format.as_str();
        let read = match format {
            "raw" if prior.is_none() => {
                // Keep the identity of the boxed backing storage so we can ask
                // the original file for its physical extents.
                raw_base = Some((file, &*storage as *const dyn DynStorage));
                FormatAccess::new(Raw::open_image_sync(storage, false).map_err(host)?)
            }
            "qcow2" => {
                let mut image = Qcow2::open_image_sync(storage, false).map_err(host)?;
                let (id, format, backing) = prior
                    .take()
                    .ok_or_else(|| unavailable("captured qcow2 layer has no backing"))?;
                if image.requires_external_data_file()
                    || image.implicit_external_data_file().is_some()
                    || image.implicit_backing_file().map(String::as_str) != Some(id)
                    || image.implicit_backing_format().map(String::as_str) != Some(format)
                {
                    return Err(unavailable(
                        "captured qcow2 layer has an unverified backing",
                    ));
                }
                image.set_backing(Some(backing));
                FormatAccess::new(image)
            }
            _ => return Err(unavailable("captured disk format is unsupported")),
        };
        prior = Some((&layer.spec.resource_id, format, Arc::new(read)));
    }
    let (_, _, read) = prior.ok_or_else(|| unavailable("captured disk has no immutable layers"))?;
    if read.size() != disk.capacity {
        return Err(unavailable(
            "captured disk capacity differs from its backing",
        ));
    }
    output.set_len(disk.capacity).map_err(host)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .map_err(host)?;
    let mut buffer = vec![0; 1024 * 1024];
    let mut offset = 0;
    while offset < disk.capacity {
        control.check()?;
        let (mapping, length) = runtime
            .block_on(read.get_mapping(offset, disk.capacity - offset))
            .map_err(host)?;
        if length == 0 {
            return Err(unavailable("captured disk mapping ended before its capacity"));
        }
        let end = offset + length;
        let range = match mapping {
            Mapping::Zero { .. } => end..end,
            Mapping::Raw { storage, offset: physical, .. }
                if raw_base.is_some_and(|(_, base)| std::ptr::addr_eq(&**storage, base)) =>
            {
                let (base, _) = raw_base.unwrap();
                let data = raw_data_range(base, physical..physical + length).map_err(host)?;
                offset + (data.start - physical)..offset + (data.end - physical)
            }
            _ => offset..end,
        };
        if range.is_empty() {
            offset = end;
            continue;
        }
        offset = range.start;
        while offset < range.end {
            control.check()?;
            let size = (range.end - offset).min(buffer.len() as u64) as usize;
            let bytes = &mut buffer[..size];
            runtime
                .block_on(read.read(&mut *bytes, offset))
                .map_err(host)?;
            if bytes.iter().any(|&byte| byte != 0) {
                let reservation = scratch.reserve(bytes.len() as u64).map_err(scratch_error)?;
                output.write_all_at(bytes, offset).map_err(scratch_error)?;
                reservation.commit(bytes.len() as u64);
            }
            offset += size as u64;
        }
    }
    Ok(())
}

fn raw_data_range(file: &File, range: Range<u64>) -> io::Result<Range<u64>> {
    // The same extent walk used by disk compaction. A filesystem that
    // cannot report holes falls back to reading the mapped range.
    let data = unsafe { libc::lseek(file.as_raw_fd(), range.start as i64, libc::SEEK_DATA) };
    if data < 0 {
        let error = io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(libc::ENXIO) => Ok(range.end..range.end),
            Some(libc::EINVAL | libc::ENOTSUP) => Ok(range),
            _ => Err(error),
        };
    }
    let start = (data as u64).min(range.end);
    if start == range.end {
        return Ok(start..start);
    }
    let hole = unsafe { libc::lseek(file.as_raw_fd(), data, libc::SEEK_HOLE) };
    if hole < 0 {
        let error = io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(libc::EINVAL | libc::ENOTSUP) => Ok(start..range.end),
            _ => Err(error),
        };
    }
    if hole <= data {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid saved file extent"));
    }
    Ok(start..(hole as u64).min(range.end))
}

fn entry(path: &[u8], name: &[u8], stat: &Metadata) -> Value {
    let (path, path_bytes) = wire_path(path);
    let kind = stat.file_type();
    let kind = if kind.is_file() {
        "file"
    } else if kind.is_dir() {
        "directory"
    } else if kind.is_symlink() {
        "symlink"
    } else if kind.is_socket() {
        "socket"
    } else if kind.is_fifo() {
        "fifo"
    } else if kind.is_char_device() {
        "character_device"
    } else if kind.is_block_device() {
        "block_device"
    } else {
        "other"
    };
    json!({"path":path,"path_bytes":path_bytes,"type":kind,"name":String::from_utf8_lossy(name),
        "size":stat.len(),"mode":stat.mode() & 0o7777,"modified_unix":stat.mtime()})
}

fn names(directory: &Path) -> Result<Vec<OsString>> {
    let mut names = fs::read_dir(directory)
        .map_err(path_error)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<io::Result<Vec<_>>>()
        .map_err(path_error)?;
    names.sort_unstable();
    Ok(names)
}

fn list(
    namespace: &Namespace<'_>,
    requested: &[u8],
    resolved: &[u8],
    directory: &Path,
    cursor: &[u8],
    limit: usize,
    result: &mut Value,
) -> Result<()> {
    if !cursor.is_empty() && (cursor == requested || parent(cursor) != requested) {
        return Err(Fault::invalid(
            "saved file cursor belongs to another directory",
        ));
    }
    let mut next = std::collections::BTreeSet::new();
    for (index, item) in fs::read_dir(directory).map_err(path_error)?.enumerate() {
        namespace.control.check()?;
        if index == 262_144 {
            return Err(Fault::new(
                "E_FILE_TOO_LARGE",
                "saved directory exceeds its entry scan limit",
            ));
        }
        let name = item.map_err(path_error)?.file_name();
        if append(requested, name.as_bytes()).as_slice() > cursor {
            next.insert(name);
            if next.len() > limit + 1 {
                next.pop_last();
            }
        }
    }
    let more = next.len() > limit;
    if more {
        next.pop_last();
    }
    let mut items = Vec::with_capacity(next.len());
    let mut last = Vec::new();
    for name in next {
        let child = append(requested, name.as_bytes());
        if !topology::valid_path(&child) {
            return Err(Fault::new(
                "E_FILE_TOO_LARGE",
                "saved directory path exceeds its byte limit",
            ));
        }
        let logical = append(resolved, name.as_bytes());
        let stat = fs::symlink_metadata(directory.join(&name)).map_err(path_error)?;
        let mut item = entry(&child, name.as_bytes(), &stat);
        if namespace
            .mounts
            .get(&logical)
            .is_some_and(|mount| mount.reason.is_some())
        {
            item["type"] = json!("other");
            item["size"] = json!(0);
        }
        items.push(item);
        last = child;
    }
    if more {
        result["next_cursor"] = json!(STANDARD.encode(last));
    }
    result["items"] = json!(items);
    Ok(())
}

struct Limited<'a, W> {
    output: W,
    remaining: u64,
    scratch: &'a Scratch,
    control: &'a Control,
}
impl<W: Write> Write for Limited<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.control.check_io()?;
        if buf.len() as u64 > self.remaining {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "saved archive exceeds its byte limit",
            ));
        }
        let reservation = self.scratch.reserve(buf.len() as u64)?;
        let wrote = self.output.write(buf)?;
        reservation.commit(wrote as u64);
        self.remaining -= wrote as u64;
        Ok(wrote)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

fn archive_file(
    namespace: &Namespace<'_>,
    owner: &[u8],
    logical: &[u8],
    source: &Path,
    relative: &Path,
    tar: &mut tar::Builder<Limited<'_, &mut File>>,
    count: &mut usize,
) -> Result<()> {
    namespace.control.check()?;
    *count += 1;
    if *count > 100_000 || relative.components().count() > 256 {
        return Err(Fault::new(
            "E_FILE_TOO_LARGE",
            "saved archive exceeds its member limits",
        ));
    }
    let stat = fs::symlink_metadata(source).map_err(path_error)?;
    if !(stat.is_file() || stat.is_dir() || stat.is_symlink()) {
        return Err(Fault::new(
            "E_FILE_TYPE",
            "saved archive contains a special file",
        ));
    }
    tar.append_path_with_name(source, relative)
        .map_err(archive_error)?;
    if stat.is_dir() {
        for name in names(source)? {
            let child = append(logical, name.as_bytes());
            if namespace.owner(&child) == owner {
                archive_file(
                    namespace,
                    owner,
                    &child,
                    &source.join(&name),
                    &relative.join(&name),
                    tar,
                    count,
                )?;
            }
        }
    }
    Ok(())
}
fn archive_error(error: io::Error) -> Fault {
    if error.kind() == io::ErrorKind::FileTooLarge {
        Fault::new("E_FILE_TOO_LARGE", error.to_string())
    } else {
        scratch_error(error)
    }
}

struct ControlledReader<'a, R> {
    source: R,
    control: &'a Control,
}

impl<R: Read> Read for ControlledReader<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.control.check_io()?;
        self.source.read(buffer)
    }
}

pub(super) fn serve(
    input: Input,
    path: Vec<u8>,
    cursor: Vec<u8>,
    mounts: Vec<topology::Mount>,
    disks: BTreeMap<usize, Disk>,
    scratch: Scratch,
    control: &Control,
) -> Result<File> {
    control.check()?;
    let mut ns = Namespace::new(mounts, disks, scratch, control)?;
    let (scope, mounts) = ns.scope();
    let mut result = json!({"scope":scope,"mounts":mounts,"capture_id":input.capture_id,"bytes":0});
    let mut body = tempfile::tempfile_in(ns.work.path()).map_err(scratch_error)?;
    if input.operation != Operation::Scope {
        namespace()?;
        let follow = input.follow
            || matches!(
                input.operation,
                Operation::List | Operation::Realpath | Operation::Read
            );
        let (logical, location, stat) = ns.resolve(&path, follow)?;
        let name = as_path(&path)
            .file_name()
            .map(OsStr::as_bytes)
            .unwrap_or(b"/");
        let display_path = if input.operation == Operation::Realpath {
            &logical
        } else {
            &path
        };
        let (display, bytes) = wire_path(display_path);
        result["path"] = json!(display);
        result["path_bytes"] = json!(bytes);
        match input.operation {
            Operation::Scope | Operation::Realpath => (),
            Operation::Stat | Operation::Exists => result["entry"] = entry(&path, name, &stat),
            Operation::List => {
                if !stat.is_dir() {
                    return Err(Fault::new(
                        "E_FILE_TYPE",
                        "saved listing requires a directory",
                    ));
                }
                list(
                    &ns,
                    &path,
                    &logical,
                    &location,
                    &cursor,
                    input.limit,
                    &mut result,
                )?;
            }
            Operation::Read => {
                if !stat.is_file() {
                    return Err(Fault::new(
                        "E_FILE_TYPE",
                        "saved read requires a regular file",
                    ));
                }
                let count = stat
                    .len()
                    .checked_sub(input.offset)
                    .and_then(|rest| {
                        input
                            .length
                            .filter(|&len| len <= rest)
                            .or_else(|| input.length.is_none().then_some(rest))
                    })
                    .ok_or_else(|| {
                        Fault::new("E_FILE_RANGE", "saved range lies outside the file")
                    })?;
                if count > MAX_TRANSFER {
                    return Err(Fault::new(
                        "E_FILE_TOO_LARGE",
                        "saved read exceeds its byte limit",
                    ));
                }
                let mut file = File::open(location).map_err(path_error)?;
                file.seek(SeekFrom::Start(input.offset)).map_err(host)?;
                let mut output = Limited { output: &mut body, remaining: count, scratch: &ns.scratch, control };
                if io::copy(&mut file.take(count), &mut output).map_err(scratch_error)? != count {
                    return Err(unavailable("saved data ended before its range"));
                }
            }
            Operation::Archive => {
                if !stat.is_dir() || name == b"/" {
                    return Err(Fault::new(
                        "E_FILE_TYPE",
                        "saved archive requires a named directory",
                    ));
                }
                let mut builder = tar::Builder::new(Limited {
                    output: &mut body,
                    remaining: MAX_TRANSFER,
                    scratch: &ns.scratch,
                    control,
                });
                builder.follow_symlinks(false);
                archive_file(
                    &ns,
                    &ns.owner(&logical),
                    &logical,
                    &location,
                    as_path(name),
                    &mut builder,
                    &mut 0,
                )?;
                builder.finish().map_err(archive_error)?;
            }
        }
    }

    if matches!(input.operation, Operation::Read | Operation::Archive) {
        body.rewind().map_err(host)?;
        let mut hash = Sha256::new();
        let bytes = io::copy(&mut ControlledReader { source: &mut body, control }, &mut hash).map_err(host)?;
        result["bytes"] = json!(bytes);
        result["sha256"] = json!(format!("{:x}", hash.finalize()));
    }
    let data = serde_json::to_vec(&result).map_err(unavailable)?;
    if data.len() > 4 << 20 {
        return Err(Fault::new(
            "E_FILE_TOO_LARGE",
            "saved file metadata exceeds its limit",
        ));
    }
    let mut frame = tempfile::tempfile_in(ns.work.path()).map_err(scratch_error)?;
    let mut output = Limited {
        output: &mut frame, remaining: MAX_TRANSFER + (4 << 20) + 4, scratch: &ns.scratch, control,
    };
    output.write_all(&(data.len() as u32).to_be_bytes()).map_err(scratch_error)?;
    output.write_all(&data).map_err(scratch_error)?;
    body.rewind().map_err(host)?;
    io::copy(&mut body, &mut output).map_err(scratch_error)?;
    File::open(format!("/proc/self/fd/{}", frame.as_raw_fd())).map_err(host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocks::{BlockObject, BlockSpec};
    use imago::FormatCreateBuilder;

    #[test]
    fn saved_ext4_reserves_journal_writes_only_as_needed() {
        let budget = |features, start| {
            parse_journal_replay_budget(&format!(
                "Filesystem state: clean\nFilesystem features: {features}\nBlock size: 4096\nTotal journal blocks: 4096\nJournal start: {start}\n"
            )).unwrap()
        };
        assert_eq!(budget("has_journal extent", 0), None);
        assert_eq!(budget("has_journal needs_recovery", 0), Some(2 * 4096));
        assert_eq!(budget("has_journal needs_recovery", 12), Some((4096 + 2) * 4096));
    }

    #[test]
    fn saved_sparse_qcow_materializes_only_the_visible_data() {
        let _guard = super::super::budget::SCRATCH_TEST.lock().unwrap();
        let fixture = tempfile::tempdir().unwrap();
        let base = tempfile::tempfile_in(fixture.path()).unwrap();
        let overlay = tempfile::tempfile_in(fixture.path()).unwrap();
        let capacity = 50_u64 << 30;
        let cluster = 64_u64 << 10;
        base.set_len(capacity).unwrap();
        base.write_all_at(b"hidden by the overlay", 0).unwrap();
        base.write_all_at(b"inherited bytes", capacity - cluster).unwrap();

        type Storage = Box<dyn DynStorage>;
        let layer: Storage = Box::new(ImageFile::try_from(overlay.try_clone().unwrap()).unwrap());
        let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
        runtime.block_on(
            Qcow2::<Storage, Arc<FormatAccess<Storage>>>::create_builder(layer)
                .size(capacity)
                .backing("base".into(), "raw".into())
                .create(),
        ).unwrap();
        let base_storage: Storage = Box::new(ImageFile::try_from(base.try_clone().unwrap()).unwrap());
        let backing = Arc::new(FormatAccess::new(Raw::open_image_sync(base_storage, false).unwrap()));
        let layer: Storage = Box::new(ImageFile::try_from(overlay.try_clone().unwrap()).unwrap());
        let mut qcow = Qcow2::open_image_sync(layer, true).unwrap();
        qcow.set_backing(Some(backing));
        let qcow = FormatAccess::new(qcow);
        runtime.block_on(qcow.write_zeroes(0, cluster)).unwrap();
        runtime.block_on(qcow.write(b"overlay bytes".as_slice(), 16 * cluster)).unwrap();
        runtime.block_on(qcow.flush()).unwrap();
        drop(qcow);

        let layer = |id: &str, format: &str, backing_id, file| {
            (BlockObject {
                spec: BlockSpec {
                    resource_id: id.into(), capacity_bytes: capacity, backing_id,
                    volume_id: None, content_sha256: None, sealed: true,
                },
                format: format.into(), backing_identity: String::new(), verified_identity: None,
            }, file)
        };
        let disk = Disk {
            layers: vec![layer("overlay", "qcow2", Some("base".into()), overlay), layer("base", "raw", None, base)],
            volume: "root".into(), generation: "overlay".into(), capacity,
        };
        let control = Control::new();
        let scratch = Scratch::new(fixture.path().join("sparse-scratch")).unwrap().with_limit(2 << 20);
        let output = tempfile::tempfile_in(&scratch.root).unwrap();
        flatten(&disk, &output, &scratch, &control).unwrap();
        assert_eq!(output.metadata().unwrap().len(), capacity);
        assert!(output.metadata().unwrap().blocks() * 512 < 2 << 20);
        let mut first = [1; 21];
        output.read_exact_at(&mut first, 0).unwrap();
        assert_eq!(first, [0; 21]);
        let mut layer = [0; 13];
        output.read_exact_at(&mut layer, 16 * cluster).unwrap();
        assert_eq!(&layer, b"overlay bytes");
        let mut inherited = [0; 15];
        output.read_exact_at(&mut inherited, capacity - cluster).unwrap();
        assert_eq!(&inherited, b"inherited bytes");
        drop(scratch);

        let scratch = Scratch::new(fixture.path().join("limited-scratch")).unwrap().with_limit(1);
        let output = tempfile::tempfile_in(&scratch.root).unwrap();
        assert_eq!(flatten(&disk, &output, &scratch, &control).unwrap_err().code, "E_RESOURCE_LIMIT");
    }

    #[test]
    #[ignore = "requires root, mount namespace support, free loop devices and e2fsprogs"]
    fn saved_ext4_mounts_read_original_root_and_attached_data() {
        let _guard = super::super::budget::SCRATCH_TEST.lock().unwrap();
        let fixture = tempfile::tempdir().unwrap();
        let mut inputs = Vec::new();
        let capacity = 16 << 20;
        for (tag, filename, contents) in [
            ("root", "root.txt", "root payload"),
            ("data", "extra.txt", "attached payload"),
        ] {
            let source = fixture.path().join(format!("{tag}-tree"));
            let image = fixture.path().join(format!("{tag}.raw"));
            fs::create_dir(&source).unwrap();
            fs::create_dir(source.join("mnt")).unwrap();
            fs::write(source.join(filename), contents).unwrap();
            File::create(&image).unwrap().set_len(capacity).unwrap();
            assert!(command(
                "/usr/sbin/mkfs.ext4",
                &[
                    OsStr::new("-q"),
                    OsStr::new("-F"),
                    OsStr::new("-d"),
                    source.as_os_str(),
                    image.as_os_str()
                ],
            )
            .unwrap()
            .status
            .success());
            assert_eq!(journal_replay_budget(&image).unwrap(), None);
            let digest = Sha256::digest(fs::read(&image).unwrap());
            inputs.push((tag, image, digest));
        }
        let topology = b"1 0 252:0 / / rw - ext4 /dev/vda rw\n2 1 252:16 / /mnt rw - ext4 /dev/vdb rw\n3 1 0:4 / /proc rw - proc proc rw\n";
        for (path, expected) in [
            (b"/root.txt".as_slice(), b"root payload".as_slice()),
            (b"/mnt/extra.txt".as_slice(), b"attached payload".as_slice()),
        ] {
            let disks = inputs
                .iter()
                .enumerate()
                .map(|(slot, (id, path, _))| {
                    let object = BlockObject {
                        spec: BlockSpec {
                            resource_id: id.to_string(),
                            capacity_bytes: capacity,
                            volume_id: None,
                            backing_id: None,
                            content_sha256: None,
                            sealed: true,
                        },
                        format: "raw".into(),
                        backing_identity: String::new(),
                        verified_identity: None,
                    };
                    (
                        slot,
                        Disk {
                            layers: vec![(object, File::open(path).unwrap())],
                            volume: id.to_string(),
                            generation: id.to_string(),
                            capacity,
                        },
                    )
                })
                .collect();
            let input = Input {
                job_id: "job".into(),
                capture_id: "fixed".into(),
                manifest_digest: "digest".into(),
                source_operation_id: "operation".into(),
                instance_id: "instance".into(),
                operation: Operation::Read,
                path: String::new(),
                cursor: String::new(),
                limit: 0,
                offset: 0,
                length: None,
                follow: false,
            };
            let path = path.to_vec();
            let scratch = Scratch::new(fixture.path().join("scratch")).unwrap();
            let mut frame = std::thread::spawn(move || {
                serve(
                    input,
                    path,
                    Vec::new(),
                    topology::parse(topology).unwrap(),
                    disks,
                    scratch,
                    &Control::new(),
                )
            })
            .join()
            .unwrap()
            .unwrap();
            let mut header = [0; 4];
            frame.read_exact(&mut header).unwrap();
            let mut raw = vec![0; u32::from_be_bytes(header) as usize];
            frame.read_exact(&mut raw).unwrap();
            let metadata: Value = serde_json::from_slice(&raw).unwrap();
            assert_eq!(metadata["scope"], json!(["/", "/mnt"]));
            assert_eq!(metadata["capture_id"], "fixed");
            assert_eq!(metadata["bytes"], expected.len());
            let mut body = Vec::new();
            frame.read_to_end(&mut body).unwrap();
            assert_eq!(body, expected);
        }
        for (_, image, expected) in inputs {
            assert_eq!(Sha256::digest(fs::read(image).unwrap()), expected);
        }
    }
}
