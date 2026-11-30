//! The verified systemd ancestor shared by the Worker and all of its VMMs.
use std::{io, path::PathBuf, sync::OnceLock};

/// The top-level slice used by existing deep Worker deployments.
pub const DEFAULT_SLICE: &str = "smolvmdeep.slice";
const SLICE_ENV: &str = "SMOLVM_WORKER_SLICE_NAME";

fn valid_slice(name: &str) -> bool {
    name.strip_suffix(".slice").is_some_and(|stem| {
        !stem.is_empty()
            && stem.len() <= 63
            && !matches!(stem, "system" | "user" | "machine" | "smolvm")
            && stem
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    })
}

/// Resolve one dedicated top-level slice for the process lifetime.
pub fn configured_slice() -> io::Result<&'static str> {
    static SLICE: OnceLock<Result<String, &'static str>> = OnceLock::new();
    SLICE
        .get_or_init(|| match std::env::var(SLICE_ENV) {
            Ok(name) if valid_slice(&name) => Ok(name),
            Err(std::env::VarError::NotPresent) => Ok(DEFAULT_SLICE.into()),
            _ => Err("SMOLVM_WORKER_SLICE_NAME must name a dedicated top-level systemd slice"),
        })
        .as_ref()
        .map(String::as_str)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, *error))
}

pub(crate) fn cgroup() -> io::Result<PathBuf> {
    Ok(PathBuf::from("/sys/fs/cgroup").join(configured_slice()?))
}

pub(crate) fn verify_pressure_scope() -> io::Result<()> {
    let group = cgroup()?;
    let read = |file: &str| std::fs::read_to_string(group.join(file));
    let high = read("memory.high")?;
    let cap = read("memory.max")?.trim().parse::<u64>().ok();
    let total = std::fs::read_to_string("/proc/meminfo")?
        .lines()
        .find_map(|line| {
            line.strip_prefix("MemTotal:")?
                .split_whitespace()
                .next()?
                .parse::<u64>()
                .ok()
        })
        .ok_or_else(|| io::Error::other("host MemTotal is unavailable"))?
        .saturating_mul(1024);
    let host_reserve = (256_u64 << 20).min(total / 4);
    if high.trim() != "max"
        || read("memory.oom.group")?.trim() != "0"
        || cap.is_none_or(|cap| cap == 0 || cap > total.saturating_sub(host_reserve))
    {
        return Err(io::Error::other("tiered pressure requires a capped VM slice with MemoryHigh=infinity, group OOM disabled and a host reserve"));
    }
    let own = std::fs::read_to_string("/proc/self/cgroup")?;
    let path = format!("/{}", configured_slice()?);
    if own
        .lines()
        .filter_map(|line| line.strip_prefix("0::"))
        .any(|line| {
            line == path
                || line
                    .strip_prefix(&path)
                    .is_some_and(|suffix| suffix.starts_with('/'))
        })
    {
        return Err(io::Error::other("the Worker must run outside its VM slice"));
    }
    Ok(())
}

fn in_scope(groups: &str, slice: &str, scope: &str) -> bool {
    let expected = format!("0::/{slice}/{scope}");
    groups.lines().any(|group| group == expected)
}

pub(crate) fn contains_process(pid: i32, serve: &str, machine: &str) -> io::Result<bool> {
    let scope = smolvm_runtime_protocol::managed_scope_name(serve, machine);
    let groups = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))?;
    Ok(in_scope(&groups, configured_slice()?, &scope))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sibling_in_the_same_worker_slice_does_not_own_the_execution() {
        let scope = smolvm_runtime_protocol::managed_scope_name("serve-a", "vm");
        let groups = format!("1:name=systemd:/a\n0::/smolvmproof42.slice/{scope}\n");
        assert!(in_scope(&groups, "smolvmproof42.slice", &scope));
        assert!(!in_scope(&groups, "smolvmdeep.slice", &scope));
        let sibling = smolvm_runtime_protocol::managed_scope_name("serve-b", "vm");
        assert!(!in_scope(&groups, "smolvmproof42.slice", &sibling));
        let other = smolvm_runtime_protocol::managed_scope_name("serve-a", "other");
        assert!(!in_scope(&groups, "smolvmproof42.slice", &other));
    }

    #[test]
    fn one_dedicated_top_level_slice_is_required() {
        assert!(valid_slice(DEFAULT_SLICE));
        assert!(valid_slice("smolvmproof42.slice"));
        for invalid in [
            "-.slice",
            "smolvm.slice",
            "system.slice",
            "smolvm-deep.slice",
            "a/escape.slice",
            "proof.scope",
        ] {
            assert!(!valid_slice(invalid), "{invalid}");
        }
    }
}
