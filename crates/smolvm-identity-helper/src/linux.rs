// SPDX-License-Identifier: Apache-2.0
//! The coordinator supplies one fixed-length identity request to its own helper.
//! The helper never accepts an identity, pathname or executable from argv or env.
use std::ffi::{CStr, CString};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::mem::{size_of, MaybeUninit};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use zeroize::{Zeroize, Zeroizing};

mod network;
const FRAME: usize = 192;
const ACK: usize = 80;
const HOSTNAME: u32 = 1;
const MACHINE_ID: u32 = 2;
const ENTROPY: u32 = 4;
const READY: u8 = 1;
const COMPLETE: u8 = 2;
const FAILED: u8 = 3;

fn errno(result: i32) -> io::Result<()> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
fn invalid() -> io::Error {
    io::Error::from_raw_os_error(libc::EINVAL)
}

struct Identity<'a> {
    hostname: &'a [u8],
    machine_id: [u8; 33],
    entropy: &'a [u8],
}

impl<'a> Identity<'a> {
    fn decode(frame: &'a [u8; FRAME]) -> io::Result<Self> {
        // Bytes 8..64 bind this operation to the host's nonce, epoch and digest
        // of the complete execution/attachment context. The kernel checks the
        // acknowledgement against its own active context.
        let epoch = u64::from_le_bytes(frame[24..32].try_into().unwrap());
        let name_len = frame[112] as usize;
        if !matches!(&frame[..8], b"SGI1\x01\0\0\0" | b"SGI2\x02\0\0\0")
            || epoch == 0
            || frame[8..24].iter().all(|&v| v == 0)
            || frame[32..64].iter().all(|&v| v == 0)
            || frame[64..96].iter().all(|&v| v == 0)
            || frame[96..112].iter().all(|&v| v == 0)
            || !(1..=63).contains(&name_len)
            || frame[113 + name_len..191].iter().any(|&v| v != 0)
            || frame[191] > 1
        {
            return Err(invalid());
        }
        let hostname = &frame[113..113 + name_len];
        if !hostname.split(|&c| c == b'.').all(|label| {
            !label.is_empty()
                && label[0].is_ascii_alphanumeric()
                && label[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || *c == b'-')
        }) {
            return Err(invalid());
        }
        let mut machine_id = [b'\n'; 33];
        let hex = b"0123456789abcdef";
        for (i, b) in frame[96..112].iter().enumerate() {
            machine_id[2 * i] = hex[(b >> 4) as usize];
            machine_id[2 * i + 1] = hex[(b & 15) as usize];
        }
        Ok(Self {
            hostname,
            machine_id,
            entropy: &frame[64..96],
        })
    }
}

fn open_at(dir: &File, name: &CStr, flags: i32) -> io::Result<File> {
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags | libc::O_CLOEXEC | libc::O_NOFOLLOW, 0o444 as libc::mode_t) };
    errno(fd)?;
    Ok(unsafe { File::from_raw_fd(fd) })
}

// Apply a complete, synced inode to the pinned Guest directory.
fn install_file(dir: &File, destination: &CStr, desired: &[u8], nonce: &[u8]) -> io::Result<()> {
    match open_at(dir, destination, libc::O_RDONLY | libc::O_NONBLOCK) {
        Ok(old) => {
            if !old.metadata()?.is_file() { return Err(invalid()); }
            let mut bytes = Vec::new();
            old.take(desired.len() as u64 + 1).read_to_end(&mut bytes)?;
            if bytes == desired { return Ok(()); }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let mut temp = open_at(dir, c".", libc::O_TMPFILE | libc::O_RDWR)?;
    temp.write_all(desired)?;
    temp.sync_all()?;
    let nonce = u128::from_be_bytes(nonce.try_into().map_err(|_| invalid())?);
    let name = CString::new(format!(".smolvm-identity-{nonce:032x}")).unwrap();
    let fd = dir.as_raw_fd();
    errno(unsafe { libc::linkat(temp.as_raw_fd(), c"".as_ptr(), fd, name.as_ptr(), libc::AT_EMPTY_PATH) })?;
    if let Err(e) = errno(unsafe { libc::renameat(fd, name.as_ptr(), fd, destination.as_ptr()) }) {
        unsafe { libc::unlinkat(fd, name.as_ptr(), 0) };
        return Err(e);
    }
    dir.sync_all()
}

const GOLDEN: &CStr = c".smolvm-warm-template";

pub fn prepare_warm() -> io::Result<()> {
    let dir = identity_directory()?;
    let marker = open_at(&dir, GOLDEN, libc::O_WRONLY | libc::O_CREAT | libc::O_NONBLOCK)?;
    if !marker.metadata()?.is_file() { return Err(invalid()); }
    dir.sync_all()?;
    io::copy(&mut open_at(&dir, c"machine-id", libc::O_RDONLY | libc::O_NONBLOCK)?.take(34), &mut io::stdout())?;
    Ok(())
}

fn persist_warm_hostname(dir: &File, hostname: &[u8], nonce: &[u8]) -> io::Result<()> {
    match open_at(dir, GOLDEN, libc::O_PATH) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Ok(marker) if marker.metadata()?.is_file() => (),
        Ok(_) => return Err(invalid()),
        Err(e) => return Err(e),
    }
    let mut text = hostname.to_vec();
    text.push(b'\n');
    install_file(dir, c"hostname", &text, nonce)?;
    errno(unsafe { libc::unlinkat(dir.as_raw_fd(), GOLDEN.as_ptr(), 0) })?;
    dir.sync_all()
}

fn apply(
    frame: &[u8; FRAME],
    extension: Option<&[u8; 64]>,
    dir: &File,
    rng: &mut File,
    completed: &mut u32,
) -> io::Result<()> {
    let identity = Identity::decode(frame)?;
    if frame[191] == 0 {
        install_file(dir, c"machine-id", &identity.machine_id, &frame[8..24])?;
        errno(unsafe { libc::sethostname(identity.hostname.as_ptr().cast(), identity.hostname.len()) })?;
        persist_warm_hostname(dir, identity.hostname, &frame[8..24])?;
    }
    *completed |= MACHINE_ID | HOSTNAME;
    rng.write_all(identity.entropy)?;
    // RNDRESEEDCRNG mixes the fresh host material before userspace is released.
    errno(unsafe { libc::ioctl(rng.as_raw_fd(), 0x5207) })?;
    *completed |= ENTROPY;
    if let Some(net) = extension {
        let dns = network::apply(net, completed)?;
        if frame[191] == 0 {
            install_file(dir, c"resolv.conf", format!("nameserver {dns}\n").as_bytes(), &frame[8..24])?;
        }
        *completed |= 32;
    }
    Ok(())
}

fn response(phase: u8, frame: &[u8; FRAME], completed: u32, error: i32) -> [u8; ACK] {
    let mut ack = [0; ACK];
    ack[..4].copy_from_slice(b"SGA1");
    ack[4] = phase;
    ack[8..64].copy_from_slice(&frame[8..64]);
    ack[64..68].copy_from_slice(&completed.to_le_bytes());
    ack[68..72].copy_from_slice(&error.to_le_bytes());
    ack
}

fn identity_directory() -> io::Result<File> {
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open("/etc")?;
    // Never enter a potentially frozen filesystem to apply a target identity.
    let mut stat = MaybeUninit::<libc::statfs>::uninit();
    errno(unsafe { libc::fstatfs(directory.as_raw_fd(), stat.as_mut_ptr()) })?;
    let fs = unsafe { stat.assume_init() }.f_type as u64;
    if fs != libc::EXT4_SUPER_MAGIC as u64 && fs != libc::TMPFS_MAGIC as u64 {
        return Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP));
    }
    Ok(directory)
}

pub fn run() -> io::Result<()> {
    let mut control = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open("/dev/smolvm-identity")?;
    if !control.metadata()?.file_type().is_char_device() {
        return Err(invalid());
    }
    // A same-execution standby never applies a target identity. Determine
    // availability before freeze and retain the exact result for a later offer.
    let directory = identity_directory();
    let mut rng = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open("/dev/urandom")?;
    let meta = rng.metadata()?;
    use std::os::unix::fs::MetadataExt;
    if !meta.file_type().is_char_device()
        || libc::major(meta.rdev()) != 1
        || libc::minor(meta.rdev()) != 9
    {
        return Err(invalid());
    }
    let mut frame = Zeroizing::new([0; FRAME]);
    errno(unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) })?;
    let mut stack = [0u8; 32 * 1024];
    for at in (0..size_of::<[u8; 32 * 1024]>()).step_by(4096) {
        unsafe {
            std::ptr::write_volatile(stack.as_mut_ptr().add(at), 1);
        }
    }
    control.write_all(&response(READY, &frame, 0, 0))?;
    control.read_exact(&mut *frame)?;
    let mut completed = 0;
    let mut net = [0; 64];
    let extension = if frame[..8] == *b"SGI2\x02\0\0\0" {
        control.read_exact(&mut net)?;
        Some(&net)
    } else {
        None
    };
    let result = directory.and_then(|dir| apply(&frame, extension, &dir, &mut rng, &mut completed));
    let ack = match &result {
        Ok(()) => response(COMPLETE, &frame, completed, 0),
        Err(error) => response(
            FAILED,
            &frame,
            completed,
            -error.raw_os_error().unwrap_or(libc::EIO),
        ),
    };
    frame.zeroize();
    control.write_all(&ack)?;
    result
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warm_marker_is_consumed_and_ordinary_fork_leaves_the_hostname_file_intact() {
        let path = std::env::temp_dir().join(format!("smolvm-warm-identity-{}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        let dir = File::open(&path).unwrap();
        std::fs::write(path.join("hostname"), b"prepared\n").unwrap();
        persist_warm_hostname(&dir, b"ordinary", &[0; 16]).unwrap();
        assert_eq!(std::fs::read(path.join("hostname")).unwrap(), b"prepared\n");
        std::fs::write(path.join(".smolvm-warm-template"), b"").unwrap();
        persist_warm_hostname(&dir, b"prepared", &[1; 16]).unwrap();
        assert!(!path.join(".smolvm-warm-template").exists());
        persist_warm_hostname(&dir, b"ordinary-child", &[2; 16]).unwrap();
        assert_eq!(std::fs::read(path.join("hostname")).unwrap(), b"prepared\n");
        std::fs::remove_dir_all(path).unwrap();
    }
}
