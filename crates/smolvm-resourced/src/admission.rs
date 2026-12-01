//! One Worker-wide ledger for managed execution and whole-batch reservations.
use crate::ipc::{Fault, Result};
use rusqlite::{Connection, Transaction, params};
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

#[derive(Copy, Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Capacity {
    pub vcpus: u64,
    pub memory_mib: u64,
    pub storage_bytes: u64,
}

const MIB: u64 = 1 << 20;
const CAPTURE_OVERHEAD: u64 = crate::statepoint_capture::MAX_CHECKPOINT_BYTES as u64 + 4 * MIB;
const ANCHOR_OVERHEAD_MIB: u64 = 16;
const MIB_PER_LEAF_TABLE_MIB: u64 = 512;
const KERNEL_RAM_SCALE: u64 = 2;
const DEFAULT_STORAGE_MIN_FREE_PERCENT: u64 = 15;
const DEFAULT_STARTUP_RAM_PER_VM_MIB: u64 = 64;

#[derive(Clone, Copy)]
struct Ratios {
    vcpus: f64,
    memory: f64,
    storage: f64,
}

impl Ratios {
    fn load() -> Result<Self> {
        Ok(Self {
            vcpus: ratio("SMOLVM_WORKER_VCPU_OVERSUB_RATIO")?,
            memory: ratio("SMOLVM_WORKER_MEMORY_OVERSUB_RATIO")?,
            storage: ratio("SMOLVM_WORKER_STORAGE_OVERSUB_RATIO")?,
        })
    }
}

#[derive(Clone, Copy)]
pub(crate) struct StorageHeadroom {
    total_bytes: u64,
    fragment_bytes: u64,
    pub(crate) available_bytes: u64,
    pub(crate) min_free_bytes: u64,
}

impl StorageHeadroom {
    pub(crate) fn usable_bytes(self) -> u64 {
        self.available_bytes.saturating_sub(self.min_free_bytes)
    }

    fn require(self, write_bytes: u64) -> Result<()> {
        let allocation = write_bytes
            .div_ceil(self.fragment_bytes)
            .saturating_mul(self.fragment_bytes);
        if self.available_bytes < self.min_free_bytes || allocation > self.usable_bytes() {
            return Err(unavailable(format!(
                "Worker physical storage floor: {} bytes available, {} bytes reserved, {write_bytes} bytes needed",
                self.available_bytes, self.min_free_bytes
            )));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub struct StorageFloor {
    pub bytes: u64,
    pub percent: u64,
}

impl StorageFloor {
    fn load(storage_ratio: f64) -> Result<Self> {
        let bytes = setting("SMOLVM_WORKER_STORAGE_MIN_FREE_BYTES")?;
        let percent = setting("SMOLVM_WORKER_STORAGE_MIN_FREE_PERCENT")?;
        Self::configured(storage_ratio, bytes, percent)
    }

    fn configured(storage_ratio: f64, bytes: Option<u64>, percent: Option<u64>) -> Result<Self> {
        let percent = percent.unwrap_or(if bytes.is_none() && storage_ratio > 1.0 {
            DEFAULT_STORAGE_MIN_FREE_PERCENT
        } else {
            0
        });
        if percent > 100 {
            return Err(unavailable(
                "invalid Worker budget SMOLVM_WORKER_STORAGE_MIN_FREE_PERCENT",
            ));
        }
        let floor = Self {
            bytes: bytes.unwrap_or(0),
            percent,
        };
        if storage_ratio > 1.0 && !floor.active() {
            return Err(unavailable(
                "Worker storage oversubscription requires a nonzero physical storage floor",
            ));
        }
        Ok(floor)
    }

    fn active(self) -> bool {
        self.bytes != 0 || self.percent != 0
    }

    fn measure(self, stat: libc::statvfs) -> StorageHeadroom {
        let fragment_bytes = stat.f_frsize.max(1);
        let total_bytes = stat.f_blocks.saturating_mul(fragment_bytes);
        let available_bytes = stat.f_bavail.saturating_mul(fragment_bytes);
        let percentage_bytes =
            (u128::from(total_bytes) * u128::from(self.percent)).div_ceil(100) as u64;
        StorageHeadroom {
            total_bytes,
            fragment_bytes,
            available_bytes,
            min_free_bytes: self.bytes.max(percentage_bytes),
        }
    }
}

pub(crate) fn capture_storage(memory_mib: u64) -> u64 {
    memory_mib
        .saturating_mul(MIB)
        .saturating_add(CAPTURE_OVERHEAD)
}

// Below the MMIO gap the bundled kernel starts inside the configured memory
// budget, and libkrun adds its span and the leading low region to that budget.
// With no external firmware, their combined size cannot exceed configured RAM.
pub(crate) fn kernel_capture_ram_mib(memory_mib: u64) -> u64 {
    memory_mib.saturating_mul(KERNEL_RAM_SCALE)
}

fn unavailable(e: impl ToString) -> Fault {
    Fault::new("E_RESOURCE_LIMIT", e.to_string())
}
fn setting<T: std::str::FromStr>(name: &str) -> Result<Option<T>> {
    match std::env::var(name) {
        Ok(value) => value
            .parse()
            .map(Some)
            .map_err(|_| unavailable(format!("invalid Worker budget {name}"))),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(e) => Err(unavailable(e)),
    }
}

fn ratio(name: &str) -> Result<f64> {
    let value = setting(name)?.unwrap_or(1.0f64);
    if !value.is_finite() || value < 1.0 {
        return Err(unavailable(format!(
            "invalid Worker oversubscription ratio {name}"
        )));
    }
    Ok(value)
}

fn logical_limit(physical: u64, ratio: f64, configured: Option<u64>) -> u64 {
    let ceiling = if ratio == 1.0 {
        physical
    } else {
        (physical as f64 * ratio).floor() as u64
    };
    // Budget rows, totals and comparisons are represented as SQLite INTEGER.
    configured
        .unwrap_or(ceiling)
        .min(ceiling)
        .min(i64::MAX as u64)
}

fn logical_capacity(physical: Capacity, disk: StorageHeadroom, ratios: Ratios) -> Result<Capacity> {
    let storage_base = if ratios.storage == 1.0 {
        disk.available_bytes
    } else {
        disk.total_bytes
    };
    Ok(Capacity {
        vcpus: logical_limit(
            physical.vcpus,
            ratios.vcpus,
            setting("SMOLVM_WORKER_VCPU_BUDGET")?,
        ),
        memory_mib: logical_limit(
            physical.memory_mib,
            ratios.memory,
            setting("SMOLVM_WORKER_MEMORY_BUDGET_MIB")?,
        ),
        storage_bytes: logical_limit(
            storage_base,
            ratios.storage,
            setting("SMOLVM_WORKER_STORAGE_BUDGET_BYTES")?,
        ),
    })
}

fn physical_capacity(disk: StorageHeadroom) -> Result<Capacity> {
    let group = crate::worker_scope::cgroup().map_err(unavailable)?;
    let affinity = || {
        std::thread::available_parallelism()
            .map_err(unavailable)
            .map(|threads| threads.get() as u64)
    };
    let mut cpus = match fs::read_to_string(group.join("cpuset.cpus.effective"))
        .ok()
        .and_then(|list| cpuset_count(&list))
    {
        Some(cpus) => cpus,
        None => affinity()?,
    };
    if let Some(quota) = fs::read_to_string(group.join("cpu.max"))
        .ok()
        .and_then(|limit| quota_cpus(&limit))
    {
        cpus = cpus.min(quota);
    }
    let pages = unsafe { libc::sysconf(libc::_SC_PHYS_PAGES) };
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if pages <= 0 || page_size <= 0 {
        return Err(unavailable("cannot measure physical memory"));
    }
    let mut memory = (pages as u64)
        .checked_mul(page_size as u64)
        .ok_or_else(|| unavailable("physical memory overflow"))?;
    if group.is_dir() {
        if let Some(bytes) = fs::read_to_string(group.join("memory.max"))
            .ok()
            .and_then(|text| text.trim().parse::<u64>().ok())
        {
            memory = memory.min(bytes);
        }
    } else if let Ok(groups) = fs::read_to_string("/proc/self/cgroup") {
        if let Some(group) = groups.lines().find_map(|g| g.strip_prefix("0::/")) {
            let root = Path::new("/sys/fs/cgroup");
            let own = root.join(group);
            for parent in own.ancestors().take_while(|p| p.starts_with(root)) {
                if let Ok(text) = fs::read_to_string(parent.join("memory.max")) {
                    if let Ok(bytes) = text.trim().parse::<u64>() {
                        memory = memory.min(bytes)
                    }
                }
            }
        }
    }
    Ok(Capacity {
        vcpus: cpus,
        memory_mib: memory / MIB,
        storage_bytes: disk.total_bytes,
    })
}

fn cpuset_count(list: &str) -> Option<u64> {
    let count = list.trim().split(',').try_fold(0u64, |count, range| {
        let (first, last) = range.split_once('-').unwrap_or((range, range));
        let first: u64 = first.parse().ok()?;
        let last: u64 = last.parse().ok()?;
        count.checked_add(last.checked_sub(first)?.checked_add(1)?)
    })?;
    (count != 0).then_some(count)
}

fn quota_cpus(limit: &str) -> Option<u64> {
    let mut parts = limit.split_whitespace();
    let quota: u64 = parts.next()?.parse().ok()?;
    let period: u64 = parts.next()?.parse().ok()?;
    (quota != 0 && period != 0).then(|| quota.div_ceil(period))
}

fn storage_ratio() -> Result<f64> {
    ratio("SMOLVM_WORKER_STORAGE_OVERSUB_RATIO")
}

fn storage_headroom_with(
    db: &Connection,
    floor: StorageFloor,
    directory: &str,
) -> Result<StorageHeadroom> {
    let path = db
        .path()
        .and_then(|path| Path::new(path).parent())
        .ok_or_else(|| unavailable("missing catalog filesystem"))?;
    // Worker provision creates both locations before opening the catalog.
    // Standalone catalog tools and tests can have only the catalog directory.
    let data = path.join(directory);
    let path = if data.is_dir() { &data } else { path };
    let path = CString::new(path.as_os_str().as_bytes()).map_err(unavailable)?;
    let mut stat = std::mem::MaybeUninit::uninit();
    if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(unavailable(std::io::Error::last_os_error()));
    }
    Ok(floor.measure(unsafe { stat.assume_init() }))
}

pub(crate) fn storage_headroom(db: &Connection) -> Result<StorageHeadroom> {
    storage_headroom_with(db, StorageFloor::load(storage_ratio()?)?, "objects")
}

fn file_headroom(file: &fs::File, floor: StorageFloor) -> Result<StorageHeadroom> {
    let mut stat = std::mem::MaybeUninit::uninit();
    if unsafe { libc::fstatvfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(unavailable(std::io::Error::last_os_error()));
    }
    Ok(floor.measure(unsafe { stat.assume_init() }))
}

/// Check the actual destination filesystem before allocating backing bytes.
pub(crate) fn require_storage_write(file: &fs::File, bytes: u64) -> Result<()> {
    let floor = StorageFloor::load(storage_ratio()?)?;
    if floor.active() {
        file_headroom(file, floor)?.require(bytes)?;
    }
    Ok(())
}

pub(crate) fn storage_floor_policy() -> Result<Option<StorageFloor>> {
    let floor = StorageFloor::load(storage_ratio()?)?;
    Ok(floor.active().then_some(floor))
}
fn used(db: &Connection) -> Result<Capacity> {
    // The durable capture journal is itself its reservation. Publication or
    // abort ends the reservation as part of the operation's terminal commit.
    Ok(db.query_row(
        "WITH prewarm(cpu,ram,bytes) AS (
            SELECT COALESCE(SUM(vcpus),0),COALESCE(SUM(memory_mib),0),COALESCE(SUM(storage_bytes),0)
            FROM machine_migration_prewarms WHERE reserved_until>unixepoch()
        ) SELECT COALESCE(SUM(vcpus),0) + (SELECT cpu FROM prewarm),
                 COALESCE(SUM(memory_mib),0) + (SELECT ram FROM prewarm) + (
            SELECT COALESCE(SUM(ram + (ram + ?3 - 1) / ?3 + ?4),0) FROM (
              SELECT CAST(json_extract(b.template,'$.memory_mib') AS INTEGER) * ?5 AS ram
              FROM managed_fork_batches b JOIN operations o USING(operation_id)
              LEFT JOIN kernel_mm_anchors a USING(capture_id)
              LEFT JOIN resources r ON r.resource_id=a.resource_id
              WHERE b.selected_memory_fork_backend='kernel_cow'
               AND a.failure IS NULL AND (r.state IN ('available','deleting')
                 OR (o.phase='NEW' AND r.state IS NULL))
            )),
        COALESCE(SUM(storage_bytes),0) + (SELECT bytes FROM prewarm) + (SELECT COALESCE(SUM(
            CAST(json_extract(b.template,'$.memory_mib') AS INTEGER) * ?1 *
            CASE WHEN b.selected_memory_fork_backend='kernel_cow' THEN ?5 ELSE 1 END + ?2),0)
            FROM managed_fork_batches b JOIN operations o USING(operation_id)
            WHERE o.phase='NEW' AND o.kind IN ('vm_snapshot','hibernate','vm_rollback'))
        FROM managed_budget_holds WHERE state!='released'",
        params![
            MIB as i64,
            CAPTURE_OVERHEAD as i64,
            MIB_PER_LEAF_TABLE_MIB as i64,
            ANCHOR_OVERHEAD_MIB as i64,
            KERNEL_RAM_SCALE as i64
        ],
        |r| {
            Ok(Capacity {
                vcpus: r.get::<_, i64>(0)? as u64,
                memory_mib: r.get::<_, i64>(1)? as u64,
                storage_bytes: r.get::<_, i64>(2)? as u64,
            })
        },
    )?)
}
pub(crate) fn status(db: &Connection) -> Result<serde_json::Value> {
    let ratios = Ratios::load()?;
    let disk = storage_headroom(db)?;
    let physical = physical_capacity(disk)?;
    Ok(serde_json::json!({
        "physical": physical,
        "capacity": logical_capacity(physical, disk, ratios)?,
        "allocated": used(db)?,
        "memory_oversubscribed": ratios.memory > 1.0,
        "storage_available_bytes": disk.available_bytes,
        "storage_min_free_bytes": disk.min_free_bytes,
        "pressure": crate::lifecycle_controller::budget_pressure(db)?,
    }))
}

pub(crate) fn unreserved_storage(db: &Connection) -> Result<u64> {
    let ratio = storage_ratio()?;
    let floor = StorageFloor::load(ratio)?;
    let points = storage_headroom_with(db, floor, "statepoints")?;
    let physical = points.usable_bytes().saturating_sub(pending_captures(db)?);
    if ratio > 1.0 {
        return Ok(physical);
    }
    let disk = storage_headroom_with(db, floor, "objects")?;
    let logical = logical_limit(
        disk.available_bytes,
        ratio,
        setting("SMOLVM_WORKER_STORAGE_BUDGET_BYTES")?,
    )
    .saturating_sub(used(db)?.storage_bytes);
    Ok(logical.min(physical))
}

fn pending_captures(db: &Connection) -> Result<u64> {
    let pending: i64 = db.query_row(
        "SELECT COALESCE(SUM(CAST(json_extract(b.template,'$.memory_mib') AS INTEGER) * ?1 *
           CASE WHEN b.selected_memory_fork_backend='kernel_cow' THEN ?3 ELSE 1 END + ?2),0)
         FROM managed_fork_batches b JOIN operations o USING(operation_id)
         WHERE o.phase='NEW' AND o.kind IN ('vm_snapshot','hibernate','vm_rollback')",
        params![MIB as i64, CAPTURE_OVERHEAD as i64, KERNEL_RAM_SCALE as i64],
        |row| row.get(0),
    )?;
    u64::try_from(pending).map_err(unavailable)
}

pub(crate) fn require_capture_space(db: &Connection, memory_mib: u64) -> Result<()> {
    let bytes = capture_storage(memory_mib);
    let available = unreserved_storage(db)?;
    if bytes > available {
        return Err(unavailable(format!(
            "durable capture requires {bytes} storage bytes, {available} remain unreserved"
        )));
    }
    Ok(())
}

pub(crate) fn require_kernel_capture_space(db: &Connection, memory_mib: u64) -> Result<()> {
    require_capture_space(db, kernel_capture_ram_mib(memory_mib))
}

/// The source can dirty every shared page after it resumes. Budget the
/// retained pages and estimated 4 KiB leaf page tables until the anchor dies.
pub(crate) fn require_kernel_anchor_room(
    db: &rusqlite::Transaction<'_>,
    memory_mib: u64,
) -> Result<()> {
    let estimated = kernel_anchor_mib(memory_mib);
    check_room(
        db,
        Capacity {
            vcpus: 0,
            memory_mib: estimated,
            storage_bytes: 0,
        },
    )
}

fn kernel_anchor_mib(memory_mib: u64) -> u64 {
    let ram = kernel_capture_ram_mib(memory_mib);
    ram.saturating_add(ram.div_ceil(MIB_PER_LEAF_TABLE_MIB))
        .saturating_add(ANCHOR_OVERHEAD_MIB)
}

pub(crate) fn check_room(db: &Transaction<'_>, request: Capacity) -> Result<()> {
    let (_, refusal) = startup_slots(db, request, 1, false)?;
    refusal.map_or(Ok(()), Err)
}

fn startup_slots(db: &Transaction<'_>, request: Capacity, requested: u64, fork: bool) -> Result<(u64, Option<Fault>)> {
    let ratios = Ratios::load()?;
    let disk = storage_headroom_with(db, StorageFloor::load(ratios.storage)?, "objects")?;
    if request.storage_bytes != 0 {
        disk.require(1)?;
    }
    let limit = logical_capacity(physical_capacity(disk)?, disk, ratios)?;
    let allocated = used(db)?;
    let mut logical = requested;
    let mut refusal = None;
    for (dimension, cap, held, need) in [
        ("vcpus", limit.vcpus, allocated.vcpus, request.vcpus),
        ("memory_mib", limit.memory_mib, allocated.memory_mib, request.memory_mib),
        ("storage_bytes", limit.storage_bytes, allocated.storage_bytes, request.storage_bytes),
    ] {
        if let Some(slots) = cap.saturating_sub(held).checked_div(need).filter(|slots| *slots < logical) {
            logical = slots;
            refusal = Some(unavailable(format!("Worker logical {dimension} requires {}, allocated {held}, capacity {cap}", need.saturating_mul(requested))));
        }
    }
    if logical == 0 {
        return Ok((0, refusal));
    }
    let (pending, per_vm) = if ratios.memory > 1.0 {
        let fork_mib = setting("SMOLVM_WORKER_STARTUP_RAM_PER_VM_MIB")?.unwrap_or(DEFAULT_STARTUP_RAM_PER_VM_MIB);
        if fork_mib == 0 {
            return Err(unavailable("SMOLVM_WORKER_STARTUP_RAM_PER_VM_MIB must be positive"));
        }
        (pending_startup_ram(db, fork_mib)?, if fork { request.memory_mib.min(fork_mib) } else { request.memory_mib })
    } else {
        (0, request.memory_mib)
    };
    let (admitted, pressure) = crate::lifecycle_controller::admit_startups(db, pending, per_vm, logical)?;
    Ok((admitted, pressure.or(refusal)))
}

fn pending_startup_ram(db: &Connection, fork_mib: u64) -> Result<u64> {
    // A batch hold belongs to its parent until dispatch and to the child
    // afterwards. Both forms reserve startup RAM in the same transaction
    // that admits work, until publication turns that hold into a running one.
    let pending: i64 = db.query_row(
        "SELECT COALESCE(SUM(CASE
           WHEN EXISTS(SELECT 1 FROM managed_fork_children ch WHERE ch.operation_id=h.operation_id
                     OR (ch.batch_id=h.operation_id AND ch.instance_id=h.instance_id))
           THEN MIN(h.memory_mib,?1)
           ELSE h.memory_mib END),0)
         FROM managed_budget_holds h WHERE h.state='reserved'",
        [fork_mib.min(i64::MAX as u64) as i64],
        |row| row.get(0),
    )?;
    let anchors: i64 = db.query_row(
        "SELECT COALESCE(SUM(ram + (ram + ?1 - 1) / ?1 + ?2),0) FROM (
           SELECT CAST(json_extract(b.template,'$.memory_mib') AS INTEGER) * ?3 AS ram
           FROM managed_fork_batches b JOIN operations o USING(operation_id)
           LEFT JOIN kernel_mm_anchors a USING(capture_id)
           WHERE b.selected_memory_fork_backend='kernel_cow' AND o.phase='NEW' AND a.capture_id IS NULL)",
        params![MIB_PER_LEAF_TABLE_MIB as i64, ANCHOR_OVERHEAD_MIB as i64, KERNEL_RAM_SCALE as i64],
        |row| row.get(0),
    )?;
    let pending = u64::try_from(pending).map_err(unavailable)?;
    let anchors = u64::try_from(anchors).map_err(unavailable)?;
    Ok(pending.saturating_add(anchors))
}

pub(crate) fn reserve(db: &Transaction<'_>, operation: &str, instance: &str, request: Capacity) -> Result<()> {
    check_room(db, request)?;
    write_hold(db, operation, instance, request)
}

pub(crate) fn reserve_forks(
    db: &Transaction<'_>, operation: &str, instances: &[String], request: Capacity, best_effort: bool,
) -> Result<Option<(usize, &'static str)>> {
    let (admitted, refusal) = startup_slots(db, request, instances.len() as u64, true)?;
    let refusal = match refusal {
        Some(error) if !best_effort || admitted == 0 => return Err(error),
        Some(error) => Some((admitted as usize, error.code)),
        None => None,
    };
    for instance in &instances[..admitted as usize] {
        write_hold(db, operation, instance, request)?;
    }
    Ok(refusal)
}

fn write_hold(db: &Transaction<'_>, operation: &str, instance: &str, request: Capacity) -> Result<()> {
    db.execute("INSERT INTO managed_budget_holds(operation_id,instance_id,vcpus,memory_mib,storage_bytes,state)VALUES(?,?,?,?,?,'reserved')",
        params![operation,instance,i64::try_from(request.vcpus).map_err(unavailable)?,i64::try_from(request.memory_mib).map_err(unavailable)?,i64::try_from(request.storage_bytes).map_err(unavailable)?])?;
    Ok(())
}

pub(crate) fn reserve_fork(db: &Transaction<'_>, operation: &str, instance: &str, request: Capacity) -> Result<()> {
    let (_, refusal) = startup_slots(db, request, 1, true)?;
    if let Some(error) = refusal {
        return Err(error);
    }
    write_hold(db, operation, instance, request)
}

pub(crate) fn reserve_live_growth(
    tx: &rusqlite::Transaction<'_>,
    execution: &crate::catalog::Execution,
    target_cpus: u64,
    target_memory: u64,
) -> Result<()> {
    if target_cpus == 0 && target_memory == 0 {
        return Ok(());
    }
    let (held_cpus, held_memory): (u32, u32) = tx.query_row(
        "SELECT vcpus,memory_mib FROM managed_budget_holds
         WHERE incarnation_id=? AND instance_id=? AND state='running'",
        params![execution.incarnation_id, execution.instance_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let request = Capacity {
        vcpus: target_cpus.saturating_sub(u64::from(held_cpus)),
        memory_mib: target_memory.saturating_sub(u64::from(held_memory)),
        storage_bytes: 0,
    };
    if request.vcpus == 0 && request.memory_mib == 0 {
        return Ok(());
    }
    check_room(tx, request)?;
    tx.execute(
        "UPDATE managed_budget_holds SET vcpus=max(vcpus,?),memory_mib=max(memory_mib,?)
         WHERE incarnation_id=? AND instance_id=? AND state='running'",
        params![
            target_cpus as i64,
            target_memory as i64,
            execution.incarnation_id,
            execution.instance_id
        ],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::Catalog;

    #[test]
    fn ratio_one_keeps_physical_caps_and_opt_in_scales_each_dimension() {
        let gib = 1024 * MIB;
        assert_eq!(logical_limit(8, 1.0, Some(32)), 8);
        assert_eq!(logical_limit(8 * 1024, 1.0, Some(16 * 1024)), 8 * 1024);
        assert_eq!(logical_limit(20 * gib, 1.0, Some(80 * gib)), 20 * gib);

        assert_eq!(logical_limit(8, 4.0, None), 32);
        assert_eq!(logical_limit(8 * 1024, 2.5, None), 20 * 1024);
        assert_eq!(logical_limit(20 * gib, 8.0, None), 160 * gib);
        assert_eq!(logical_limit(8, 2.7, Some(18)), 18);
        assert_eq!(logical_limit(8, 2.7, Some(40)), 21);
        assert_eq!(logical_limit(u64::MAX, f64::MAX, None), i64::MAX as u64);
    }

    #[test]
    fn vm_slice_bounds_cpu_by_cpuset_and_hard_quota() {
        assert_eq!(cpuset_count("3-6,8-10,12\n"), Some(8));
        assert_eq!(cpuset_count(""), None);
        assert_eq!(cpuset_count("6-3"), None);
        assert_eq!(quota_cpus("800000 100000\n"), Some(8));
        assert_eq!(quota_cpus("50000 100000"), Some(1));
        assert_eq!(quota_cpus("max 100000"), None);
        assert_eq!(quota_cpus("1 0"), None);
    }

    #[test]
    fn real_filesystem_floor_rejects_writes_independently_of_logical_budget() {
        assert!(!StorageFloor::configured(1.0, None, None).unwrap().active());
        assert_eq!(
            StorageFloor::configured(8.0, None, None).unwrap().percent,
            15
        );
        assert!(StorageFloor::configured(8.0, Some(1), Some(0)).is_ok());
        assert!(StorageFloor::configured(8.0, Some(0), Some(0)).is_err());
        assert!(StorageFloor::configured(8.0, None, Some(101)).is_err());
        let file = tempfile::tempfile().unwrap();
        let disk = file_headroom(
            &file,
            StorageFloor {
                bytes: u64::MAX,
                percent: 15,
            },
        )
        .unwrap();
        assert!(disk.available_bytes <= disk.total_bytes);
        assert_eq!(disk.min_free_bytes, u64::MAX);
        assert_eq!(disk.usable_bytes(), 0);
        let error = disk.require(1).unwrap_err();
        assert_eq!(error.code, "E_RESOURCE_LIMIT");
        assert!(error.message.contains("physical storage floor"));
        assert!(logical_limit(disk.total_bytes, 8.0, None) > 0);

        let disk = StorageHeadroom {
            total_bytes: 100,
            fragment_bytes: 1,
            available_bytes: 40,
            min_free_bytes: 15,
        };
        assert!(disk.require(25).is_ok());
        assert!(disk.require(26).is_err());
    }

    #[test]
    fn pending_startup_ram_covers_batch_holds_and_dispatched_children_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut catalog =
            Catalog::open(&dir.path().join("catalog.sqlite"), "boot", "session").unwrap();
        let bundle = format!("sha256:{}", "3".repeat(64));
        let digest = format!("sha256:{}", "1".repeat(64));
        catalog.register_bundle(&bundle, &digest).unwrap();
        let tx = catalog.db.transaction().unwrap();
        tx.execute_batch(
            "INSERT INTO operations
               SELECT 'batch','fork_batch',executable_sha256,'deep','source-vm',bundle_digest,
                      1,'source-inc','NEW','NONE',1 FROM runtime_bundles;
             INSERT INTO operations
               SELECT 'dispatch','restore_target',executable_sha256,'deep','dispatched',bundle_digest,
                      0,NULL,'NEW','NONE',1 FROM runtime_bundles;
             INSERT INTO operations
               SELECT 'cold','launch',executable_sha256,'deep','cold-vm',bundle_digest,
                      0,NULL,'NEW','NONE',1 FROM runtime_bundles;
             INSERT INTO executions(incarnation_id,route_id,instance_id,execution_epoch,bundle_digest,host_boot_id,
                                    pid,pid_start_time,uid,phase,last_operation_id)
               SELECT 'source-inc','deep','source-vm',1,bundle_digest,'boot',123,1,1001,'registered','batch'
               FROM runtime_bundles;
             INSERT INTO managed_fork_batches(operation_id,source_incarnation,serve_instance,capture_id,template,children,
                session,token,anchor,network_gate,original,stage,source_released,memory_fork_backend,selected_memory_fork_backend)
               VALUES('batch','source-inc','serve','cut','{\x22memory_mib\x22:512}','[]',1,'hold','gate',0,'RUNNING','children',1,'native','native');
             INSERT INTO managed_fork_children(batch_id,ordinal,name,instance_id,operation_id,prior_epoch)
               VALUES('batch',0,'undispatched','undispatched','future',0),
                     ('batch',1,'dispatched','dispatched','dispatch',0);
             INSERT INTO managed_budget_holds(instance_id,operation_id,vcpus,memory_mib,storage_bytes,state)
               VALUES('undispatched','batch',1,512,1,'reserved'),
                     ('dispatched','dispatch',1,512,1,'reserved'),
                     ('cold-vm','cold',1,512,1,'reserved');",
        ).unwrap();
        assert_eq!(pending_startup_ram(&tx, 64).unwrap(), 512 + 2 * 64);
        tx.execute(
            "UPDATE managed_budget_holds SET state='running' WHERE operation_id='dispatch'",
            [],
        )
        .unwrap();
        assert_eq!(pending_startup_ram(&tx, 64).unwrap(), 512 + 64);
        tx.execute("UPDATE managed_fork_batches SET selected_memory_fork_backend='kernel_cow' WHERE operation_id='batch'", []).unwrap();
        assert_eq!(
            pending_startup_ram(&tx, 64).unwrap(),
            512 + 64 + kernel_anchor_mib(512)
        );
    }
}
