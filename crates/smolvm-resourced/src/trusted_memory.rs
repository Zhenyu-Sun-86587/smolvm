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

fn pin(path: &Path, id: &str, owner: u32) -> io::Result<()> {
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

pub(crate) fn domain() -> Result<Option<&'static str>, String> {
    static DOMAIN: OnceLock<Option<String>> = OnceLock::new();
    if let Some(bound) = DOMAIN.get() {
        return Ok(bound.as_deref());
    }
    let Some(value) = std::env::var_os(SETTING) else {
        return Ok(DOMAIN.get_or_init(|| None).as_deref());
    };
    let id = value
        .into_string()
        .map_err(|_| "invalid KSM Serve identity".to_string())?;
    // Independent PID namespaces have independent init/run directories.
    // PROC_PID_INIT_INO identifies the host's init_pid_ns.
    if fs::read_link("/proc/self/ns/pid")
        .map_err(|e| e.to_string())?
        .as_os_str()
        != "pid:[4026531836]"
    {
        return Err("KSM domain binding requires the host PID namespace".into());
    }
    // A concurrent Worker may be pinning the same Serve. Fail closed for
    // this sample and allow the next sample to retry without delaying eviction.
    pin(Path::new(PIN), &id, 0).map_err(|e| format!("KSM domain binding: {e}"))?;
    Ok(DOMAIN.get_or_init(|| Some(id)).as_deref())
}

pub(crate) fn authorize(requested: bool, kernel_cow: bool, serve: &str) -> crate::ipc::Result<()> {
    if !requested {
        return Ok(());
    }
    let trusted = domain().map_err(crate::ipc::Fault::invalid)?;
    if !eligible(kernel_cow, serve, trusted) {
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
        pin(&path, &a, owner).unwrap();
        pin(&path, &a, owner).unwrap();
        assert!(pin(&path, &b, owner).is_err());
        assert_eq!(fs::read_to_string(path).unwrap(), a);
    }
}
