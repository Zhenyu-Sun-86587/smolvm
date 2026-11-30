//! Place a VM process in its own **systemd transient scope** so it survives a
//! `serve` restart.
//!
//! Today a VM is a child process inside `smolvm-node.service`'s delegated cgroup.
//! On `systemctl restart`, a surviving VM left in that cgroup makes systemd fail
//! to recreate the unit (`status=219/CGROUP`) → serve crash-loops. Adopting the
//! VM into its own `smolvm-vm-<id>.scope` (a sibling unit owned by PID1) moves it
//! out of the service cgroup, so serve can restart and reconnect to the still-
//! running VM.
//!
//! Call systemd on its system bus and wait for the exact start job. The
//! caller forks the VM normally, retaining control of stdio and file
//! descriptors. systemd moves its PID before the caller releases the VM to boot.
//! Scopes auto-remove when their last process exits.
//
// Load the Linux backend only on hosts that can use it.
#[cfg(target_os = "linux")]
mod bus;

#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use zbus::zvariant::Value;

use crate::error::{Error, Result};

/// The slice every VM scope runs in, a top-level sibling of `system.slice`.
///
/// Without it each VM scope sat directly in `system.slice` beside
/// `smolvm-node.service`, every one at the default CPU weight, so a node with
/// 87 busy VMs gave its own API about 1/88 of the contended CPU and stopped
/// answering (the 2026-11-04 x86-xfs-worker-0 saturation). In a slice of their
/// own, all VMs together weigh the same as all host services together, so the
/// node keeps at least half the CPU however many VMs it runs. systemd creates
/// the slice on demand the first time a scope names it.
#[cfg(feature = "deep-runtime")]
pub const VM_SLICE: &str = smolvm_resourced::worker_scope::DEFAULT_SLICE;

/// The official runtime slice.
#[cfg(not(feature = "deep-runtime"))]
pub const VM_SLICE: &str = "smolvm.slice";

/// The systemd slice this runtime uses to admit its VM processes.
pub fn vm_slice() -> Result<&'static str> {
    #[cfg(feature = "deep-runtime")]
    return smolvm_resourced::worker_scope::configured_slice()
        .map_err(|error| Error::config("VM slice", error.to_string()));
    #[cfg(not(feature = "deep-runtime"))]
    Ok(VM_SLICE)
}

/// Share of the [`VM_SLICE`] memory limit that page cache is kept below by
/// proactive reclaim. Cache above this line counts as free headroom for
/// branch admission; cache below it does not, because the kernel enforces the
/// limit on all of `memory.current` and reaching it makes VM threads reclaim
/// synchronously while they hold filesystem locks.
pub const VM_SLICE_RECLAIM_TARGET_PERCENT: u64 = 85;

/// Online CPUs on hosts at least this large keep a few CPUs free of VMs by
/// default (see [`host_reserved_cpus`]). Smaller hosts (laptops, CI runners)
/// cannot spare a whole core.
const RESERVE_CPUS_MIN_HOST: usize = 32;

/// How many host CPUs to keep free of VMs, so the node's own services always
/// have a core no guest can run on. `SMOLVM_HOST_RESERVED_CPUS` wins when it is
/// a number (`0` turns the reservation off); otherwise hosts with at least
/// [`RESERVE_CPUS_MIN_HOST`] CPUs reserve one per 64, and smaller hosts none.
/// Always leaves VMs at least one CPU.
pub fn host_reserved_cpus(online: usize, configured: Option<&str>) -> usize {
    let wanted = match configured.and_then(|v| v.trim().parse::<usize>().ok()) {
        Some(n) => n,
        None if online >= RESERVE_CPUS_MIN_HOST => (online / 64).max(1),
        None => 0,
    };
    wanted.min(online.saturating_sub(1))
}

/// Parse a kernel CPU list such as `0-191` or `0-3,8,10-11` into CPU ids.
#[cfg(any(target_os = "linux", test))]
fn parse_cpu_list(list: &str) -> Option<Vec<usize>> {
    let mut cpus = Vec::new();
    for part in list.trim().split(',').filter(|p| !p.is_empty()) {
        match part.split_once('-') {
            Some((a, b)) => {
                let (a, b): (usize, usize) = (a.parse().ok()?, b.parse().ok()?);
                if a > b {
                    return None;
                }
                cpus.extend(a..=b);
            }
            None => cpus.push(part.parse().ok()?),
        }
    }
    Some(cpus)
}

/// The `AllowedCPUs` mask for [`VM_SLICE`]: every online CPU except the
/// `reserved` lowest-numbered ones (CPU 0 also takes most interrupts, so the
/// host is better off keeping it). Bit `i % 8` of byte `i / 8` is CPU `i`, as
/// systemd encodes a CPU set on the bus. Empty means no restriction.
#[cfg(any(target_os = "linux", test))]
fn vm_slice_cpu_mask(online: &[usize], reserved: usize) -> Vec<u8> {
    if reserved == 0 {
        return Vec::new();
    }
    let mut sorted = online.to_vec();
    sorted.sort_unstable();
    let mut mask = Vec::new();
    for &cpu in sorted.iter().skip(reserved) {
        if mask.len() <= cpu / 8 {
            mask.resize(cpu / 8 + 1, 0);
        }
        mask[cpu / 8] |= 1 << (cpu % 8);
    }
    mask
}

/// Keep [`host_reserved_cpus`] CPUs free of VMs by limiting [`VM_SLICE`] to the
/// rest. Called once by `serve` when it runs VMs in scopes; VMs already running
/// in the slice move off the reserved CPUs at once. Returns how many CPUs are
/// reserved.
pub fn configure_vm_slice() -> Result<usize> {
    if cfg!(feature = "deep-runtime") {
        return Err(Error::config(
            "VM slice",
            "only the deep Worker may configure the shared VM slice",
        ));
    }
    #[cfg(not(target_os = "linux"))]
    return Err(Error::agent(
        "VM slice",
        "systemd is unavailable on this host",
    ));
    #[cfg(target_os = "linux")]
    {
        let online = std::fs::read_to_string("/sys/devices/system/cpu/online")
            .ok()
            .and_then(|list| parse_cpu_list(&list))
            .ok_or_else(|| Error::agent("vm slice", "cannot read the online CPU list"))?;
        let configured = std::env::var("SMOLVM_HOST_RESERVED_CPUS").ok();
        let reserved = host_reserved_cpus(online.len(), configured.as_deref());
        let mask = vm_slice_cpu_mask(&online, reserved);
        bus::transact(bus::set_properties(
            VM_SLICE,
            &[("AllowedCPUs", Value::from(mask))],
        ))?;
        Ok(reserved)
    }
}

/// The least memory a host keeps out of reach of VMs by default (MiB): room for
/// the kernel, `smolvm-node serve`, the node agent, sshd and journald.
const HOST_RESERVED_MEMORY_FLOOR_MIB: u64 = 8 * 1024;

/// Share of host memory (percent) kept out of reach of VMs by default. A fixed
/// few GiB is noise on a 755–1511 GiB worker: on 2026-11-09 three of them ran
/// out of memory globally with branch children, the kernel wedged, and sshd and
/// the node agent stopped answering until the hosts were reset.
const HOST_RESERVED_MEMORY_PERCENT: u64 = 6;

/// VMs keep at least this much memory (MiB) whatever reserve is configured.
const VM_MEMORY_FLOOR_MIB: u64 = 1024;

/// How much host memory (MiB) to keep out of reach of VMs on a host with
/// `total_mib` of memory. `SMOLVM_HOST_RESERVED_MEMORY_MB` wins when it is a
/// number (`0` turns the reservation off); otherwise the larger of
/// [`HOST_RESERVED_MEMORY_FLOOR_MIB`] and [`HOST_RESERVED_MEMORY_PERCENT`] of
/// the host, but never more than a quarter of it so a small dev host still
/// runs VMs. Always leaves VMs at least [`VM_MEMORY_FLOOR_MIB`].
pub fn host_reserved_memory_mib(total_mib: u64, configured: Option<&str>) -> u64 {
    let wanted = match configured.and_then(|v| v.trim().parse::<u64>().ok()) {
        Some(n) => n,
        None => (total_mib.saturating_mul(HOST_RESERVED_MEMORY_PERCENT) / 100)
            .max(HOST_RESERVED_MEMORY_FLOOR_MIB)
            .min(total_mib / 4),
    };
    wanted.min(total_mib.saturating_sub(VM_MEMORY_FLOOR_MIB))
}

/// [`host_reserved_memory_mib`] with the operator's
/// `SMOLVM_HOST_RESERVED_MEMORY_MB`, if any.
pub fn configured_host_reserved_memory_mib(total_mib: u64) -> u64 {
    let configured = std::env::var("SMOLVM_HOST_RESERVED_MEMORY_MB").ok();
    host_reserved_memory_mib(total_mib, configured.as_deref())
}

/// systemd's encoding of "no limit" for a memory property.
const MEMORY_LIMIT_INFINITY: u64 = u64::MAX;

/// The memory limits applied to [`VM_SLICE`], in bytes
/// ([`MEMORY_LIMIT_INFINITY`] = no limit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmSliceMemoryLimits {
    /// `MemoryHigh`: always [`MEMORY_LIMIT_INFINITY`]. A finite one (v1.34.1)
    /// made the kernel throttle a VMM over it with sleeps inside the
    /// allocation, which on 2026-11-12 happened inside an XFS inode create
    /// holding the AGI buffer lock; every other VMM and serve itself then
    /// queued on that lock and the node stopped answering. The memory
    /// pressure guard reclaims the slice from its own thread instead.
    pub high_bytes: u64,
    /// `MemoryMax`: the hard cap. An OOM at it kills a VM inside the slice
    /// instead of starving the host's own services.
    pub max_bytes: u64,
    /// The slice already held more than the cap when it was applied, so the
    /// limits were raised to what it holds rather than OOM-killing VMs that
    /// are running now. The next serve start with the slice below the cap
    /// applies the real one.
    pub raised_to_current: bool,
}

/// The [`VM_SLICE`] memory limits for a host with `total_bytes` of memory that
/// keeps `reserved_bytes` for itself, given what the slice holds now
/// (`current_bytes`, when known). `MemoryHigh` is always infinity, set
/// explicitly so a finite one left by v1.34.1 is cleared on upgrade.
#[cfg(any(target_os = "linux", test))]
fn vm_slice_memory_limits(
    total_bytes: u64,
    reserved_bytes: u64,
    current_bytes: Option<u64>,
) -> VmSliceMemoryLimits {
    if reserved_bytes == 0 || reserved_bytes >= total_bytes {
        return VmSliceMemoryLimits {
            high_bytes: MEMORY_LIMIT_INFINITY,
            max_bytes: MEMORY_LIMIT_INFINITY,
            raised_to_current: false,
        };
    }
    let max_bytes = total_bytes - reserved_bytes;
    // Headroom kept above what the slice already holds when the cap would
    // otherwise land at or below it.
    let gap = (max_bytes / 50).min(8 * 1024 * 1024 * 1024);
    match current_bytes {
        // Lowering the cap to what the slice holds makes the kernel reclaim at
        // once, and guest RAM (shared memory, no swap) cannot be reclaimed: it
        // would OOM-kill running VMs the moment serve restarts.
        Some(current) if current.saturating_add(gap) > max_bytes => VmSliceMemoryLimits {
            high_bytes: MEMORY_LIMIT_INFINITY,
            max_bytes: current.saturating_add(gap),
            raised_to_current: true,
        },
        _ => VmSliceMemoryLimits {
            high_bytes: MEMORY_LIMIT_INFINITY,
            max_bytes,
            raised_to_current: false,
        },
    }
}

/// What [`configure_vm_slice_memory`] applied, for the serve log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmSliceMemoryCap {
    /// Host `MemTotal` (MiB).
    pub host_total_mib: u64,
    /// Memory kept out of reach of VMs (MiB); 0 = no cap.
    pub reserved_mib: u64,
    /// The limits applied to the slice.
    pub limits: VmSliceMemoryLimits,
}

/// Cap [`VM_SLICE`] at host memory minus [`configured_host_reserved_memory_mib`],
/// so the host's own services always keep memory: guest RAM is shared memory a
/// per-VM `memory.high` cannot reclaim, and thousands of branch children can
/// otherwise push the whole host into a global OOM that wedges the kernel.
/// Called once by `serve` when it runs VMs in scopes; idempotent (a reserve of
/// 0 clears an earlier cap).
pub fn configure_vm_slice_memory() -> Result<VmSliceMemoryCap> {
    if cfg!(feature = "deep-runtime") {
        return Err(Error::config(
            "VM slice",
            "only the deep Worker may configure the shared VM slice",
        ));
    }
    #[cfg(not(target_os = "linux"))]
    return Err(Error::agent(
        "VM slice",
        "systemd is unavailable on this host",
    ));
    #[cfg(target_os = "linux")]
    {
        const MIB: u64 = 1024 * 1024;
        let host_total_mib = std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|meminfo| parse_mem_total_bytes(&meminfo))
            .ok_or_else(|| Error::agent("vm slice", "cannot read MemTotal from /proc/meminfo"))?
            / MIB;
        let reserved_mib = configured_host_reserved_memory_mib(host_total_mib);
        let current_bytes = std::fs::read_to_string(
            Path::new("/sys/fs/cgroup")
                .join(VM_SLICE)
                .join("memory.current"),
        )
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok());
        let limits = vm_slice_memory_limits(
            host_total_mib.saturating_mul(MIB),
            reserved_mib.saturating_mul(MIB),
            current_bytes,
        );
        bus::transact(bus::set_properties(
            VM_SLICE,
            &[
                ("MemoryHigh", Value::from(limits.high_bytes)),
                ("MemoryMax", Value::from(limits.max_bytes)),
            ],
        ))?;
        Ok(VmSliceMemoryCap {
            host_total_mib,
            reserved_mib,
            limits,
        })
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_mem_total_bytes(meminfo: &str) -> Option<u64> {
    let rest = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))?;
    rest.split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()?
        .checked_mul(1024)
}

/// Resource caps applied to the VM's scope (as systemd unit properties).
///
/// Mirrors the per-VM cgroup limits set by [`crate::process::place_in_cgroup`]:
/// `MemoryMax` ↔ `memory.max`, `CPUQuotaPerSecUSec` ↔ `cpu.max`, `TasksMax` ↔
/// `pids.max`.
#[derive(Debug, Default, Clone)]
pub struct ScopeCaps {
    /// Hard memory ceiling in bytes (`MemoryMax`). `None` = uncapped.
    pub memory_max_bytes: Option<u64>,
    /// Reclaim threshold in bytes (`MemoryHigh`), set below `MemoryMax` so the
    /// kernel starts throttling and reclaim before the hard limit is reached.
    /// `None` disables this early threshold; `MemoryMax` still attempts reclaim.
    pub memory_high_bytes: Option<u64>,
    /// CPU quota in microseconds-of-CPU-time per real second
    /// (`CPUQuotaPerSecUSec`). For N vCPUs uncapped-overcommit, pass
    /// `N * 1_000_000`. `None` = uncapped.
    pub cpu_quota_usec_per_sec: Option<u64>,
    /// Max number of tasks/PIDs (`TasksMax`). `None` = systemd default.
    pub tasks_max: Option<u64>,
}

/// True iff we can actually create system-bus transient scopes here: a systemd
/// host (`/run/systemd/system`, à la `sd_booted()`) and we run
/// as root.
///
/// The root check matters: `StartTransientUnit` on the **system** bus needs root
/// (or polkit), and serve runs as root on the cloud worker. Without it, an
/// unprivileged local `serve` would pass the systemd check, enter scope-mode,
/// then have every adopt rejected — leaving VMs uncapped (scope-mode skips the
/// cgroup fallback). Returning false instead routes the caller to direct cgroup
/// placement, which keeps resource caps (it just isn't lossless — fine for dev).
///
/// Non-systemd hosts (macOS dev, OpenRC, bare containers) also return false.
/// Future: support the per-user systemd bus so an unprivileged
/// local serve can still get scopes.
pub fn is_available() -> bool {
    // systemd scopes are a Linux-only concept; never available elsewhere.
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: geteuid() is always-safe (no args, no global state mutation).
        let is_root = unsafe { libc::geteuid() } == 0;
        is_root
            && Path::new("/run/systemd/system").is_dir()
            && (std::env::var_os("DBUS_SYSTEM_BUS_ADDRESS").is_some()
                || Path::new("/run/dbus/system_bus_socket").exists())
    }
}

/// systemd unit names allow `[A-Za-z0-9:_.\-]`; sanitize the machine id and clamp
/// length so the scope name is always valid. Collisions are avoided by the caller
/// using unique machine ids; a dead scope self-removes when its VM exits.
pub fn scope_name(machine_id: &str) -> String {
    #[cfg(feature = "deep-runtime")]
    return deep_scope_name(
        &crate::deep_state::instance_id().unwrap_or_else(|| "unconfigured".to_owned()),
        machine_id,
    );
    #[cfg(not(feature = "deep-runtime"))]
    let safe: String = machine_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':') {
                c
            } else {
                '_'
            }
        })
        .take(200)
        .collect();
    #[cfg(not(feature = "deep-runtime"))]
    return format!("smolvm-vm-{safe}.scope");
}

#[cfg(feature = "deep-runtime")]
use smolvm_runtime_protocol::managed_scope_name as deep_scope_name;

#[cfg(feature = "deep-runtime")]
pub(crate) fn owns_cgroup(dir: &Path, machine: Option<&str>) -> bool {
    crate::deep_state::instance_id()
        .is_some_and(|instance| deep_scope_dir_owned(dir, &instance, machine))
}

#[cfg(feature = "deep-runtime")]
fn deep_scope_name_owned(name: &str, instance: &str) -> bool {
    name.strip_prefix(&format!("smolvmdeep-vm-{instance}-"))
        .and_then(|leaf| leaf.strip_suffix(".scope"))
        .is_some_and(|id| id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

#[cfg(feature = "deep-runtime")]
fn deep_scope_dir_owned(dir: &Path, instance: &str, machine: Option<&str>) -> bool {
    let Ok(name) = vm_slice() else {
        return false;
    };
    let slice = Path::new("/sys/fs/cgroup").join(name);
    dir.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|leaf| {
            dir.parent() == Some(slice.as_path())
                && match machine {
                    Some(name) => leaf == deep_scope_name(instance, name),
                    None => deep_scope_name_owned(leaf, instance),
                }
        })
}

#[cfg(target_os = "linux")]
fn verify_exact_scope(groups: &str, slice: &str, scope: &str) -> Result<()> {
    let wanted = format!("0::/{slice}/{scope}");
    if groups.lines().any(|line| line == wanted) {
        return Ok(());
    }
    Err(Error::agent(
        "VM scope",
        "the VM is outside its exact systemd scope",
    ))
}

#[cfg(feature = "deep-runtime")]
pub(crate) fn verify_boot_scope(scope: &str) -> Result<()> {
    let instance = crate::deep_state::require_instance()?;
    if !deep_scope_name_owned(scope, &instance) {
        return Err(Error::agent(
            "VM scope",
            "boot scope does not belong to this deep runtime",
        ));
    }
    // The parent gates the boot manifest on the completed scope job and
    // verifies membership before writing it. A discrepancy here is a fence.
    verify_exact_scope(
        &std::fs::read_to_string("/proc/self/cgroup")?,
        vm_slice()?,
        scope,
    )
}

/// Adopt an already-forked VM into its own transient scope and wait for
/// systemd's start job to finish. Local callers can fall back to direct
/// cgroup placement if scopes are unavailable.
pub fn adopt_into_scope(machine_id: &str, pid: i32, caps: &ScopeCaps) -> Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (machine_id, pid, caps);
        Err(Error::agent(
            "VM scope",
            "systemd is unavailable on this host",
        ))
    }
    #[cfg(target_os = "linux")]
    adopt_scope(machine_id, pid, caps, false)
}

#[cfg(feature = "deep-runtime")]
pub(crate) fn adopt_managed_scope(
    machine_id: &str,
    child: &mut std::process::Child,
    caps: &ScopeCaps,
) -> Result<()> {
    let pid = child.id() as i32;
    adopt_scope(machine_id, pid, caps, true)?;
    verify_managed_adoption(machine_id, child)
}

#[cfg(feature = "deep-runtime")]
pub(crate) fn verify_managed_adoption(
    machine_id: &str,
    child: &mut std::process::Child,
) -> Result<()> {
    // The unreaped Child prevents PID reuse. A parked boot cannot proceed
    // until the caller finishes preparing it and supplies its stdin manifest.
    if child.try_wait()?.is_some() {
        return Err(Error::agent(
            "VM scope",
            "managed process exited before scope adoption",
        ));
    }
    verify_exact_scope(
        &std::fs::read_to_string(format!("/proc/{}/cgroup", child.id()))?,
        vm_slice()?,
        &scope_name(machine_id),
    )
}

#[cfg(target_os = "linux")]
fn adopt_scope(machine_id: &str, pid: i32, caps: &ScopeCaps, managed: bool) -> Result<()> {
    #[cfg(feature = "deep-runtime")]
    crate::deep_state::require_instance()?;
    let pid = u32::try_from(pid)
        .ok()
        .filter(|pid| *pid != 0)
        .ok_or_else(|| Error::agent("VM scope", "invalid VM process ID"))?;
    let name = scope_name(machine_id);
    let slice = vm_slice()?;
    let properties = scope_start_properties(machine_id, pid, caps, slice);
    let aux: [(&str, &[bus::Property<'_>]); 0] = [];
    let started = std::time::Instant::now();
    bus::transact(async {
        let manager = bus::manager().await?;
        let start = (&name, "fail", &properties, &aux[..]);
        let mut result = bus::unit_job(&manager, "StartTransientUnit", &name, &start).await;
        if matches!(&result, Err(error) if bus::collided(error)) {
            // Failed and empty active units can outlast their original VM.
            #[cfg(feature = "deep-runtime")]
            let retry = if managed {
                empty_managed_scope(&manager, machine_id, &name, slice).await?
            } else {
                reset_failed_scope(&manager, &name).await;
                true
            };
            #[cfg(not(feature = "deep-runtime"))]
            let retry = {
                debug_assert!(!managed);
                reset_failed_scope(&manager, &name).await;
                true
            };
            if retry {
                result = bus::unit_job(&manager, "StartTransientUnit", &name, &start).await;
            }
        }
        result
            .map_err(|e| bus::failed("StartTransientUnit", e))?
            .map_err(|e| Error::agent("VM scope", e))
    })?;
    tracing::info!(scope = %name, pid, scope_ready_us = started.elapsed().as_micros() as u64,
        "adopted VM into systemd transient scope");
    Ok(())
}

#[cfg(target_os = "linux")]
async fn reset_failed_scope(manager: &zbus::Proxy<'_>, name: &str) {
    // The retried start reports a still-active scope or any other real failure.
    if let Err(error) = manager.call::<_, _, ()>("ResetFailedUnit", &(name,)).await {
        tracing::debug!(scope = %name, %error, "ResetFailedUnit declined");
    }
}

#[cfg(target_os = "linux")]
fn scope_start_properties<'a>(
    machine_id: &str,
    pid: u32,
    caps: &ScopeCaps,
    slice: &'a str,
) -> Vec<bus::Property<'a>> {
    let mut properties = vec![
        ("PIDs", Value::from(vec![pid])),
        (
            "Description",
            Value::from(format!("smolvm VM {machine_id}")),
        ),
        ("Slice", Value::from(slice)),
    ];
    for (property, value) in [
        ("MemoryHigh", caps.memory_high_bytes),
        ("MemoryMax", caps.memory_max_bytes),
        ("CPUQuotaPerSecUSec", caps.cpu_quota_usec_per_sec),
        ("TasksMax", caps.tasks_max),
    ] {
        if let Some(value) = value {
            properties.push((property, Value::from(value)));
        }
    }
    properties
}

/// Change the reclaim threshold and hard memory ceiling of an existing VM scope.
///
/// A live branch source retains immutable RAM generations in the same memory
/// cgroup that originally faulted those pages.  Linux does not migrate those
/// page charges when a raw-forked guardian moves between cgroups, so the scope
/// ceiling must grow with the number of retained generations and shrink again
/// when they are collected.
pub fn set_scope_memory_max(
    machine_id: &str,
    memory_max_bytes: u64,
    memory_high_bytes: u64,
) -> Result<()> {
    #[cfg(feature = "deep-runtime")]
    crate::deep_state::require_instance()?;
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (machine_id, memory_max_bytes, memory_high_bytes);
        Err(Error::agent(
            "VM scope",
            "systemd is unavailable on this host",
        ))
    }
    #[cfg(target_os = "linux")]
    {
        let name = scope_name(machine_id);
        bus::transact(bus::set_properties(
            &name,
            &[
                ("MemoryHigh", Value::from(memory_high_bytes)),
                ("MemoryMax", Value::from(memory_max_bytes)),
            ],
        ))?;
        tracing::debug!(scope = %name, memory_max_bytes, "updated VM scope memory ceiling");
        Ok(())
    }
}

/// Update the CPU quota of an existing transient VM scope without restarting it.
pub fn set_scope_cpu_count(machine_id: &str, cpus: u8) -> Result<()> {
    if cpus == 0 {
        return Err(Error::config("CPU resize", "CPU count must be nonzero"));
    }
    set_scope_cpu_quota(machine_id, u64::from(cpus) * 1_000_000)
}

/// Set an existing transient VM scope's CPU quota to `usec_per_sec` of CPU
/// time per wall-clock second across all its threads (1_000_000 = one CPU),
/// at runtime only, without restarting it.
pub fn set_scope_cpu_quota(machine_id: &str, usec_per_sec: u64) -> Result<()> {
    #[cfg(feature = "deep-runtime")]
    crate::deep_state::require_instance()?;
    if usec_per_sec == 0 {
        return Err(Error::config("CPU quota", "CPU quota must be nonzero"));
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = machine_id;
        Err(Error::agent(
            "VM scope",
            "systemd is unavailable on this host",
        ))
    }
    #[cfg(target_os = "linux")]
    bus::transact(bus::set_properties(
        &scope_name(machine_id),
        &[("CPUQuotaPerSecUSec", Value::from(usec_per_sec))],
    ))
}

/// Stop the scope a failed launch created once its VM process is gone.
///
/// A VM process that exits before systemd moves it into the new scope never
/// populates the scope's cgroup, so systemd never sees that cgroup become
/// empty and the scope stays active with no processes in it. Only the launch
/// that created the scope may call this, after confirming its process is dead.
/// A scope that is already gone counts as stopped.
pub fn stop_scope(machine_id: &str) -> Result<()> {
    #[cfg(feature = "deep-runtime")]
    crate::deep_state::require_instance()?;
    #[cfg(not(target_os = "linux"))]
    {
        let _ = machine_id;
        Err(Error::agent(
            "VM scope",
            "systemd is unavailable on this host",
        ))
    }
    #[cfg(target_os = "linux")]
    bus::transact(async {
        stop_named_scope(&bus::manager().await?, &scope_name(machine_id), "replace").await
    })
}

#[cfg(target_os = "linux")]
async fn stop_named_scope(manager: &zbus::Proxy<'_>, name: &str, mode: &str) -> Result<()> {
    match bus::unit_job(manager, "StopUnit", name, &(name, mode)).await {
        Ok(Ok(())) => Ok(()),
        Err(error) if bus::missing(&error) => Ok(()),
        Ok(Err(error)) => Err(Error::agent("VM scope", error)),
        Err(error) => Err(bus::failed("StopUnit", error)),
    }
}

#[cfg(feature = "deep-runtime")]
#[derive(Debug, PartialEq, Eq)]
struct ScopeState {
    id: String,
    load: String,
    active: String,
    transient: bool,
    description: String,
    job: u32,
    slice: String,
    group: String,
}

#[cfg(feature = "deep-runtime")]
impl ScopeState {
    fn matches(&self, machine: &str, name: &str, slice: &str) -> bool {
        self.id == name
            && self.load == "loaded"
            && self.transient
            && self.slice == slice
            && self.description == format!("smolvm VM {machine}")
            && matches!(self.active.as_str(), "active" | "inactive" | "failed")
            && self.job == 0
            && (self.group.is_empty() || self.group == format!("/{slice}/{name}"))
    }

    async fn read(manager: &zbus::Proxy<'_>, name: &str) -> zbus::Result<Self> {
        use zbus::zvariant::OwnedObjectPath;
        let unit = bus::unit_proxy(manager, name, "org.freedesktop.systemd1.Unit").await?;
        let scope = zbus::Proxy::new(
            unit.connection(),
            unit.destination().clone(),
            unit.path().clone(),
            "org.freedesktop.systemd1.Scope",
        )
        .await?;
        let (job, _): (u32, OwnedObjectPath) = unit.get_property("Job").await?;
        Ok(Self {
            id: unit.get_property("Id").await?,
            load: unit.get_property("LoadState").await?,
            active: unit.get_property("ActiveState").await?,
            transient: unit.get_property("Transient").await?,
            description: unit.get_property("Description").await?,
            job,
            slice: scope.get_property("Slice").await?,
            group: scope.get_property("ControlGroup").await?,
        })
    }
}

/// Repair an empty transient scope while the caller holds the launch lock.
#[cfg(feature = "deep-runtime")]
pub(crate) fn stop_empty_managed_scope(machine_id: &str) -> Result<bool> {
    crate::deep_state::require_instance()?;
    let slice = vm_slice()?;
    let name = scope_name(machine_id);
    bus::transact(async {
        empty_managed_scope(&bus::manager().await?, machine_id, &name, slice).await
    })
}

#[cfg(feature = "deep-runtime")]
async fn empty_managed_scope(
    manager: &zbus::Proxy<'_>,
    machine_id: &str,
    name: &str,
    slice: &str,
) -> Result<bool> {
    match ScopeState::read(manager, name).await {
        Ok(scope) if scope.matches(machine_id, name, slice) => (),
        Ok(_) => return Ok(false),
        Err(error) if bus::missing(&error) => return Ok(false),
        Err(error) => return Err(bus::failed("scope properties", error)),
    }
    let root = Path::new("/sys/fs/cgroup");
    if !root.join("cgroup.controllers").is_file() {
        return Ok(false);
    }
    let group = root.join(slice).join(name);
    let empty = match std::fs::read_to_string(group.join("cgroup.events")) {
        Ok(events) => events.lines().any(|line| line == "populated 0"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::symlink_metadata(&group)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        }
        Err(error) => return Err(error.into()),
    };
    if !empty {
        return Ok(false);
    }
    // A racing systemd job must leave the existing unit alone.
    stop_named_scope(manager, name, "fail").await?;
    Ok(true)
}

/// How many processes are still in a VM's transient scope, or `None` when the
/// scope is not loaded or this host has no systemd scopes.
pub fn scope_process_count(machine_id: &str) -> Option<usize> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = machine_id;
        None
    }
    #[cfg(target_os = "linux")]
    {
        #[cfg(feature = "deep-runtime")]
        crate::deep_state::instance_id()?;
        let cgroup: String = bus::transact(async {
            let manager = bus::manager().await?;
            let scope = bus::unit_proxy(
                &manager,
                &scope_name(machine_id),
                "org.freedesktop.systemd1.Scope",
            )
            .await
            .map_err(|e| bus::failed("GetUnit", e))?;
            scope
                .get_property("ControlGroup")
                .await
                .map_err(|e| bus::failed("ControlGroup", e))
        })
        .ok()?;
        if cgroup.is_empty() {
            return None;
        }
        let cgroup = PathBuf::from(format!("/sys/fs/cgroup{cgroup}"));
        #[cfg(feature = "deep-runtime")]
        if !owns_cgroup(&cgroup, Some(machine_id)) {
            return None;
        }
        let procs = std::fs::read_to_string(cgroup.join("cgroup.procs")).ok()?;
        // An exited process its parent has not reaped yet is still listed;
        // it holds nothing and needs no kill.
        let live = |pid: &str| {
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|stat| {
                    let state = stat
                        .rsplit_once(')')?
                        .1
                        .split_whitespace()
                        .next()?
                        .to_string();
                    Some(state != "Z" && state != "X")
                })
                .unwrap_or(false)
        };
        Some(
            procs
                .lines()
                .map(str::trim)
                .filter(|pid| !pid.is_empty() && live(pid))
                .count(),
        )
    }
}

/// Force-kill a VM's transient scope: SIGKILL every process in its cgroup.
///
/// This is the AUTHORITATIVE teardown when the pid-based delete can't confirm
/// death — no recorded pid, or a process that outlived SIGKILL-by-pid. The scope
/// owns every process the VM spawned regardless of the pid we happened to record,
/// so killing the cgroup is what stops a stuck/crash-looping VM that would
/// otherwise become an un-deletable orphan (control marks it deleted, the node
/// keeps running it). Returns `Ok(true)` on a successful kill OR a missing scope
/// (already gone == teardown done). Hosts without systemd return `Ok(false)`
/// — nothing scope-based to stop; the caller falls back to its pid path.
pub fn kill_scope(machine_id: &str) -> Result<bool> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = machine_id;
        Ok(false)
    }
    #[cfg(target_os = "linux")]
    {
        #[cfg(feature = "deep-runtime")]
        crate::deep_state::require_instance()?;
        if !is_available() {
            return Ok(false);
        }
        let name = scope_name(machine_id);
        bus::transact(async {
            let manager = bus::manager().await?;
            match manager
                .call::<_, _, ()>("KillUnit", &(&name, "all", libc::SIGKILL))
                .await
            {
                Ok(()) => {
                    tracing::info!(scope = %name, "SIGKILLed VM transient scope");
                    Ok(true)
                }
                Err(error) if bus::missing(&error) => Ok(true),
                Err(error) => Err(bus::failed("KillUnit", error)),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn scope_properties_encode_pid_slice_and_only_requested_caps() {
        let caps = ScopeCaps {
            memory_high_bytes: Some(100),
            tasks_max: Some(400),
            ..ScopeCaps::default()
        };
        let props = scope_start_properties("test", 123, &caps, VM_SLICE);
        assert_eq!(
            props,
            vec![
                ("PIDs", Value::from(vec![123u32])),
                ("Description", Value::from("smolvm VM test")),
                ("Slice", Value::from(VM_SLICE)),
                ("MemoryHigh", Value::from(100u64)),
                ("TasksMax", Value::from(400u64)),
            ]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_sibling_or_subgroup_does_not_satisfy_exact_boot_scope() {
        assert!(verify_exact_scope(
            "0::/vm.slice/child.scope
",
            "vm.slice",
            "child.scope"
        )
        .is_ok());
        for foreign in [
            "0::/vm.slice/sibling.scope
",
            "0::/vm.slice/child.scope/subgroup
",
        ] {
            assert!(verify_exact_scope(foreign, "vm.slice", "child.scope").is_err());
        }
    }

    #[test]
    fn big_hosts_reserve_cpus_and_small_ones_do_not() {
        assert_eq!(host_reserved_cpus(192, None), 3);
        assert_eq!(host_reserved_cpus(96, None), 1);
        assert_eq!(host_reserved_cpus(32, None), 1);
        assert_eq!(host_reserved_cpus(16, None), 0);
        assert_eq!(host_reserved_cpus(8, None), 0);
        // An explicit count wins, 0 turns it off, junk falls back to the default.
        assert_eq!(host_reserved_cpus(192, Some("8")), 8);
        assert_eq!(host_reserved_cpus(192, Some("0")), 0);
        assert_eq!(host_reserved_cpus(8, Some("2")), 2);
        assert_eq!(host_reserved_cpus(192, Some("lots")), 3);
        // VMs always keep at least one CPU.
        assert_eq!(host_reserved_cpus(4, Some("9")), 3);
        assert_eq!(host_reserved_cpus(1, Some("1")), 0);
    }

    #[test]
    fn cpu_lists_parse_like_the_kernel_prints_them() {
        assert_eq!(parse_cpu_list("0-3\n"), Some(vec![0, 1, 2, 3]));
        assert_eq!(parse_cpu_list("0,2,4-5"), Some(vec![0, 2, 4, 5]));
        assert_eq!(parse_cpu_list("7"), Some(vec![7]));
        assert_eq!(parse_cpu_list("3-1"), None);
        assert_eq!(parse_cpu_list("a-b"), None);
    }

    #[test]
    fn the_vm_slice_mask_leaves_out_the_lowest_cpus() {
        let online: Vec<usize> = (0..16).collect();
        // CPUs 0-2 reserved: byte 0 keeps bits 3-7, byte 1 all of 8-15.
        assert_eq!(vm_slice_cpu_mask(&online, 3), vec![0b1111_1000, 0xff]);
        assert!(vm_slice_cpu_mask(&online, 0).is_empty());
        // Gaps in the online list are honored: reserve the two lowest present.
        assert_eq!(vm_slice_cpu_mask(&[0, 2, 9, 10], 2), vec![0, 0b0000_0110]);
    }

    #[test]
    fn big_hosts_reserve_six_percent_and_small_ones_eight_gib_at_most_a_quarter() {
        // 755 GiB worker: 6% = 46387 MiB (~45 GiB).
        assert_eq!(host_reserved_memory_mib(755 * 1024, None), 46387);
        // 1511 GiB worker: ~90.7 GiB.
        assert_eq!(host_reserved_memory_mib(1511 * 1024, None), 92835);
        // Mid-size hosts get the 8 GiB floor.
        assert_eq!(host_reserved_memory_mib(64 * 1024, None), 8192);
        // Small hosts never give up more than a quarter.
        assert_eq!(host_reserved_memory_mib(16 * 1024, None), 4096);
        // An explicit size wins, 0 turns it off, junk falls back to the default.
        assert_eq!(host_reserved_memory_mib(755 * 1024, Some("65536")), 65536);
        assert_eq!(host_reserved_memory_mib(755 * 1024, Some("0")), 0);
        assert_eq!(host_reserved_memory_mib(64 * 1024, Some("lots")), 8192);
        // VMs always keep at least 1 GiB.
        assert_eq!(host_reserved_memory_mib(4096, Some("9999")), 3072);
        assert_eq!(host_reserved_memory_mib(512, Some("1")), 0);
    }

    #[test]
    fn the_vm_slice_memory_cap_is_host_minus_reserve_and_never_throttles() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let limits = vm_slice_memory_limits(755 * GIB, 45 * GIB, Some(100 * GIB));
        assert_eq!(limits.max_bytes, 710 * GIB);
        // MemoryHigh is infinity, always written, so v1.34.1's finite one
        // (702 GiB on a 755 GiB host) is cleared on upgrade.
        assert_eq!(limits.high_bytes, MEMORY_LIMIT_INFINITY);
        assert!(!limits.raised_to_current);
        let small = vm_slice_memory_limits(16 * GIB, 4 * GIB, None);
        assert_eq!(
            (small.high_bytes, small.max_bytes),
            (MEMORY_LIMIT_INFINITY, 12 * GIB)
        );
        // No reserve clears any earlier cap.
        let off = vm_slice_memory_limits(755 * GIB, 0, None);
        assert_eq!(
            (off.high_bytes, off.max_bytes),
            (MEMORY_LIMIT_INFINITY, MEMORY_LIMIT_INFINITY)
        );
    }

    #[test]
    fn a_slice_already_near_the_cap_is_not_squeezed_on_serve_restart() {
        const GIB: u64 = 1024 * 1024 * 1024;
        // 700 GiB + the 8 GiB gap still fits under 710: the real cap applies.
        let fits = vm_slice_memory_limits(755 * GIB, 45 * GIB, Some(700 * GIB));
        assert!(!fits.raised_to_current);
        assert_eq!(fits.max_bytes, 710 * GIB);
        let near = vm_slice_memory_limits(755 * GIB, 45 * GIB, Some(705 * GIB));
        assert!(near.raised_to_current);
        assert_eq!(near.max_bytes, 713 * GIB);
        assert_eq!(near.high_bytes, MEMORY_LIMIT_INFINITY);
        let over = vm_slice_memory_limits(755 * GIB, 45 * GIB, Some(740 * GIB));
        assert_eq!(over.max_bytes, 748 * GIB);
    }

    #[test]
    fn mem_total_parses_from_meminfo() {
        assert_eq!(
            parse_mem_total_bytes("MemTotal:       16384000 kB\nMemFree: 1 kB\n"),
            Some(16384000 * 1024)
        );
        assert_eq!(parse_mem_total_bytes("MemFree: 1 kB\n"), None);
    }

    #[cfg(feature = "deep-runtime")]
    #[test]
    fn managed_scope_repair_requires_exact_unit_and_no_pending_job() {
        let scope = "smolvmdeep-vm-test.scope";
        let slice = "smolvmdeep.slice";
        let mut state = ScopeState {
            id: scope.into(),
            load: "loaded".into(),
            active: "active".into(),
            transient: true,
            description: "smolvm VM child".into(),
            job: 0,
            slice: slice.into(),
            group: format!("/{slice}/{scope}"),
        };
        assert!(state.matches("child", scope, slice));
        assert!(!state.matches("sibling", scope, slice));
        assert!(!state.matches("child", scope, "foreign.slice"));
        state.job = 10;
        assert!(!state.matches("child", scope, slice));
        state.job = 0;
        state.active = "activating".into();
        assert!(!state.matches("child", scope, slice));
        state.active = "active".into();
        state.transient = false;
        assert!(!state.matches("child", scope, slice));
        state.transient = true;
        state.group.push_str("/foreign");
        assert!(!state.matches("child", scope, slice));
    }

    /// Exercise exact job completion on a real system bus.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root on a systemd host"]
    fn stops_the_exact_scope_through_the_system_bus() {
        use std::process::Command;

        let id = format!("smolvmbenchb10scope{}", std::process::id());
        let slice = format!("{id}.slice");
        let name = format!("{id}.scope");
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        let adopted = bus::transact(async {
            let manager = bus::manager().await?;
            let properties = scope_start_properties(&id, child.id(), &ScopeCaps::default(), &slice);
            let aux: [(&str, &[bus::Property<'_>]); 0] = [];
            bus::unit_job(
                &manager,
                "StartTransientUnit",
                &name,
                &(&name, "fail", &properties, &aux[..]),
            )
            .await
            .map_err(|error| bus::failed("StartTransientUnit", error))?
            .map_err(|error| Error::agent("VM scope", error))?;
            verify_exact_scope(
                &std::fs::read_to_string(format!("/proc/{}/cgroup", child.id()))?,
                &slice,
                &name,
            )?;
            if std::fs::read_to_string(format!("/sys/fs/cgroup/{slice}/memory.high"))?.trim()
                != "max"
            {
                return Err(Error::agent(
                    "VM scope",
                    "test VM slice has a finite memory.high",
                ));
            }
            stop_named_scope(&manager, &name, "fail").await
        });
        let _ = child.kill();
        let _ = child.wait();
        let stopped = bus::transact(async {
            let manager = bus::manager().await?;
            stop_named_scope(&manager, &name, "fail").await?;
            stop_named_scope(&manager, &slice, "fail").await
        });
        adopted.unwrap();
        stopped.unwrap();
    }

    #[cfg(not(feature = "deep-runtime"))]
    #[test]
    fn scope_name_sanitizes_and_suffixes() {
        assert_eq!(
            scope_name("machine-abc123"),
            "smolvm-vm-machine-abc123.scope"
        );
        // Illegal chars (slash, space) collapse to underscore.
        assert_eq!(scope_name("a/b c"), "smolvm-vm-a_b_c.scope");
        // Allowed punctuation is preserved.
        assert_eq!(scope_name("m_1.2:3"), "smolvm-vm-m_1.2:3.scope");
    }

    #[cfg(not(feature = "deep-runtime"))]
    #[test]
    fn scope_name_is_bounded() {
        let long = "x".repeat(500);
        let n = scope_name(&long);
        assert!(n.starts_with("smolvm-vm-"));
        assert!(n.ends_with(".scope"));
        // sanitized body clamped to 200 chars + fixed prefix/suffix.
        assert!(n.len() <= "smolvm-vm-".len() + 200 + ".scope".len());
    }

    #[cfg(feature = "deep-runtime")]
    #[test]
    fn scope_names_isolate_serve_instances_and_machine_names() {
        assert_eq!(VM_SLICE, "smolvmdeep.slice");
        let first = deep_scope_name("instance-a", "a/b c");
        let other_serve = deep_scope_name("instance-b", "a/b c");
        let other_machine = deep_scope_name("instance-a", "a_b_c");
        assert_ne!(first, other_serve);
        assert_ne!(first, other_machine);
        assert!(first.starts_with("smolvmdeep-vm-instance-a-"));
        assert!(first.ends_with(".scope"));
        assert!(deep_scope_name("instance-a", &"x".repeat(1000)).len() < 100);
        let deep = Path::new("/sys/fs/cgroup/smolvmdeep.slice").join(&first);
        let legacy = Path::new("/sys/fs/cgroup/smolvm.slice").join(&first);
        assert!(deep_scope_dir_owned(&deep, "instance-a", Some("a/b c")));
        assert!(deep_scope_dir_owned(&deep, "instance-a", None));
        assert!(!deep_scope_dir_owned(&deep, "instance-b", None));
        assert!(!deep_scope_dir_owned(&deep, "instance-a", Some("a_b_c")));
        assert!(!deep_scope_dir_owned(&legacy, "instance-a", Some("a/b c")));
    }
}
