//! Linux KSM has one host-wide sharing pool. The privileged Worker operator
//! dedicates it to one Serve identity. The boot-scoped pin survives Worker
//! restarts as long as merged pages may still exist.
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::OnceLock;

const PIN: &str = "/proc/1/root/run/smolvm-ksm-trusted-serve";
const SETTING: &str = "SMOLVM_WORKER_KSM_TRUSTED_SERVE";

fn pin_file(path: &Path, id: &str, owner: u32) -> io::Result<()> {
    if id.len() != 32
        || !id
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return Err(io::Error::other(
            "KSM requires a lowercase 32-hex Serve identity",
        ));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let st = file.metadata()?;
    if !st.is_file() || st.uid() != owner || st.mode() & 0o077 != 0 || st.nlink() != 1 {
        return Err(io::Error::other("invalid KSM domain pin ownership or mode"));
    }
    // The directory belongs to host init. Never replace an existing binding.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut saved = String::new();
    (&file).take(34).read_to_string(&mut saved)?;
    if saved.is_empty() {
        file.write_all(id.as_bytes())?;
        file.sync_data()?;
    } else if saved != id {
        return Err(io::Error::other(
            "KSM already belongs to a different Serve on this boot",
        ));
    }
    Ok(())
}

// Root's user keyring is shared across mount and network namespaces and
// lives until boot ends. The initial PID namespace inode is shared across
// mounts and exists even when this kernel has no KSM sysfs interface.
fn bind_host(id: &str) -> io::Result<()> {
    if id.len() != 32
        || !id
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return Err(io::Error::other("invalid KSM Serve identity"));
    }
    if unsafe { libc::geteuid() } != 0
        || fs::read_link("/proc/self/ns/user")?.as_os_str() != "user:[4026531837]"
    {
        return Err(io::Error::other(
            "binding the KSM pool requires the host root user",
        ));
    }
    // Honor a pre-existing boot pin when upgrading a running Worker.
    match fs::symlink_metadata(PIN) {
        Ok(_) => pin_file(Path::new(PIN), id, 0)?,
        Err(err) if err.kind() == io::ErrorKind::NotFound => (),
        Err(err) => return Err(err),
    }
    let lock = fs::File::open("/proc/self/ns/pid")?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    const RING: libc::c_long = -4; // KEY_SPEC_USER_KEYRING
    let kind = c"user".as_ptr();
    let name = c"smolvm-ksm-trusted-serve-v1".as_ptr();
    // Link only the binding into this thread's private keyring. An independent
    // systemd session can search root's user ring without possessing its keys.
    let thread = unsafe { libc::syscall(libc::SYS_keyctl, 0, -1_i64, 1, 0, 0) };
    if thread < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOSYS) {
            return pin_file(Path::new(PIN), id, 0);
        }
        return Err(err);
    }
    let key = unsafe { libc::syscall(libc::SYS_keyctl, 10, RING, kind, name, thread) };
    if key == -1 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOSYS) {
            return pin_file(Path::new(PIN), id, 0);
        }
        if err.raw_os_error() != Some(libc::ENOKEY) {
            return Err(err);
        }
        let key =
            unsafe { libc::syscall(libc::SYS_add_key, kind, name, id.as_ptr(), id.len(), RING) };
        if key < 0 {
            return Err(io::Error::last_os_error());
        }
    } else {
        let mut saved = [0u8; 33];
        let n = unsafe {
            libc::syscall(
                libc::SYS_keyctl,
                11,
                key,
                saved.as_mut_ptr(),
                saved.len(),
                0,
            )
        }; // READ
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n != 32 || &saved[..32] != id.as_bytes() {
            return Err(io::Error::other(
                "KSM already belongs to another Serve on this boot",
            ));
        }
    }
    Ok(())
}

/// Select only the single local Serve, or the explicitly configured legacy domain.
pub(crate) fn domain(
    db: &rusqlite::Connection,
    candidate: Option<&str>,
) -> crate::ipc::Result<Option<&'static str>> {
    use crate::ipc::Fault;
    static DOMAIN: OnceLock<String> = OnceLock::new();
    if !crate::memory_options::Options::read(db)?.trusted_ksm {
        return Ok(None);
    }
    if let Some(bound) = DOMAIN.get() {
        return Ok(Some(bound));
    }
    let id = match std::env::var(SETTING) {
        Ok(id) => id,
        Err(std::env::VarError::NotPresent) => {
            let (first, last): (Option<String>, Option<String>) = db.query_row(
                "SELECT min(serve_instance),max(serve_instance) FROM managed_launches",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if first != last {
                return Ok(None);
            }
            let Some(id) = first.or_else(|| candidate.map(str::to_owned)) else {
                return Ok(None);
            };
            id
        }
        Err(_) => return Err(Fault::invalid("invalid KSM Serve identity")),
    };
    // Independent PID namespaces have independent init/run directories.
    // PROC_PID_INIT_INO identifies the host's init_pid_ns.
    if fs::read_link("/proc/self/ns/pid")
        .map_err(Fault::host_io)?
        .as_os_str()
        != "pid:[4026531836]"
    {
        return Err(Fault::invalid(
            "KSM domain binding requires the host PID namespace",
        ));
    }
    // A concurrent Worker may be pinning the same Serve. Fail closed for
    // this sample and allow the next sample to retry without delaying eviction.
    bind_host(&id).map_err(|e| Fault::invalid(format!("KSM domain binding: {e}")))?;
    Ok(Some(DOMAIN.get_or_init(|| id)))
}

pub(crate) fn authorize(
    db: &rusqlite::Connection,
    requested: bool,
    kernel_cow: bool,
    serve: &str,
) -> crate::ipc::Result<()> {
    if !requested {
        return Ok(());
    }
    if kernel_cow || !eligible(kernel_cow, serve, domain(db, Some(serve))?) {
        return Err(crate::ipc::Fault::invalid(
            "trusted memory merge requires Native RAM in the host's dedicated Serve",
        ));
    }
    Ok(())
}

fn eligible(kernel_cow: bool, serve: &str, trusted: Option<&str>) -> bool {
    !kernel_cow && trusted == Some(serve)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_and_donor_must_both_match_and_pin_survives_restart() {
        let a = "a".repeat(32);
        let b = "b".repeat(32);
        assert!(!eligible(false, &a, None));
        assert!(!eligible(false, &b, Some(&a)));
        assert!(!eligible(true, &a, Some(&a)));
        assert!(eligible(false, &a, Some(&a)));
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("domain");
        let owner = unsafe { libc::geteuid() };
        pin_file(&path, &a, owner).unwrap();
        pin_file(&path, &a, owner).unwrap();
        assert!(pin_file(&path, &b, owner).is_err());
        assert_eq!(fs::read_to_string(path).unwrap(), a);
    }
}
