//! Worker-scoped pressure sampling, admission and bounded cache reclaim.
mod ksm;
pub(super) use ksm::Monitor as KsmMonitor;
use super::*;
use serde::Serialize;
use std::{fs, io, path::Path, thread};
const MIB: u64 = 1 << 20;

#[derive(Copy, Clone, Debug, Default, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Level {
    #[default]
    Normal,
    Soft,
    High,
    Critical,
}

#[derive(Serialize)]
pub(super) struct Sample {
    #[serde(flatten)]
    ksm: Option<ksm::Stats>,
    pub headroom_bytes: u64,
    slice_name: String,
    pub slice_current: Option<u64>,
    slice_max: Option<u64>,
    memory_psi: Option<f64>,
    memory_psi_full: Option<f64>,
    io_psi: Option<f64>,
    slice_memory_psi: Option<f64>,
    slice_memory_psi_full: Option<f64>,
    slice_io_psi: Option<f64>,
    cpu_psi: Option<f64>,
    memory_events: Option<String>,
    pub disk_available: u64,
    level: Level,
    since_headroom_bytes: u64,
}

fn configure(name: &str, default: u64) -> Result<u64> {
    match std::env::var(name) {
        Ok(value) => value
            .parse()
            .map_err(|_| invalid(format!("invalid deployment setting {name}"))),
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(e) => Err(invalid(e)),
    }
}

pub(crate) fn tiered() -> Result<bool> {
    match std::env::var("SMOLVM_WORKER_TIERED_PRESSURE") {
        Ok(value) if value == "1" => return Ok(true),
        Ok(value) if value == "0" => return Ok(false),
        Err(std::env::VarError::NotPresent) => (),
        _ => return Err(invalid("SMOLVM_WORKER_TIERED_PRESSURE must be 0 or 1")),
    }
    Ok([
        "SMOLVM_WORKER_VCPU_OVERSUB_RATIO",
        "SMOLVM_WORKER_MEMORY_OVERSUB_RATIO",
        "SMOLVM_WORKER_STORAGE_OVERSUB_RATIO",
    ]
    .iter()
    .filter_map(|name| std::env::var(name).ok())
    .any(|ratio| {
        ratio
            .parse::<f64>()
            .is_ok_and(|ratio| ratio.is_finite() && ratio > 1.0)
    }))
}

fn usage(path: &Path) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

#[derive(Default)]
struct Stall {
    some: Option<f64>,
    full: Option<f64>,
}

fn psi(path: &Path) -> Stall {
    let Ok(raw) = fs::read_to_string(path) else {
        return Stall::default();
    };
    let avg = |kind: &str| {
        raw.lines().find_map(|line| {
            let mut fields = line.split_whitespace();
            if fields.next()? != kind {
                return None;
            }
            fields
                .find_map(|v| v.strip_prefix("avg10="))?
                .parse::<f64>()
                .ok()
                .filter(|value| (0.0..=100.0).contains(value))
        })
    };
    Stall {
        some: avg("some"),
        full: avg("full"),
    }
}

fn meminfo(name: &str, raw: &str) -> Option<u64> {
    raw.lines()
        .find_map(|line| line.strip_prefix(name))?
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()
        .map(|kib| kib.saturating_mul(1024))
}

fn strongest(host: Option<f64>, slice: Option<f64>) -> Option<f64> {
    host.into_iter().chain(slice).reduce(f64::max)
}

fn measure() -> Result<(Sample, u64)> {
    let mem = fs::read_to_string("/proc/meminfo").map_err(invalid)?;
    let available = meminfo("MemAvailable:", &mem)
        .ok_or_else(|| invalid("Worker memory headroom is unavailable"))?;
    let total = meminfo("MemTotal:", &mem)
        .ok_or_else(|| invalid("Worker physical memory is unavailable"))?;
    let group = crate::worker_scope::cgroup().map_err(invalid)?;
    let current = usage(&group.join("memory.current"));
    let max = usage(&group.join("memory.max"));
    let host_memory = psi(Path::new("/proc/pressure/memory"));
    let scope_memory = psi(&group.join("memory.pressure"));
    let headroom = current.zip(max).map_or(available, |(used, limit)| {
        available.min(limit.saturating_sub(used))
    });
    Ok((
        Sample {
            ksm: None,
            headroom_bytes: headroom,
            slice_name: crate::worker_scope::configured_slice()
                .map_err(invalid)?
                .into(),
            slice_current: current,
            slice_max: max,
            memory_psi: host_memory.some,
            memory_psi_full: host_memory.full,
            io_psi: psi(Path::new("/proc/pressure/io")).some,
            slice_memory_psi: scope_memory.some,
            slice_memory_psi_full: scope_memory.full,
            slice_io_psi: psi(&group.join("io.pressure")).some,
            cpu_psi: strongest(
                psi(Path::new("/proc/pressure/cpu")).some,
                psi(&group.join("cpu.pressure")).some,
            ),
            memory_events: fs::read_to_string(group.join("memory.events")).ok(),
            disk_available: 0,
            level: Level::Normal,
            since_headroom_bytes: headroom,
        },
        max.map_or(total, |limit| limit.min(total)),
    ))
}

impl Sample {
    fn some(&self) -> f64 {
        strongest(self.memory_psi, self.slice_memory_psi).unwrap_or(0.0)
    }

    fn full(&self) -> f64 {
        strongest(self.memory_psi_full, self.slice_memory_psi_full).unwrap_or(0.0)
    }
}

struct Settings {
    tiered: bool,
    soft: u64,
    high: u64,
    critical: u64,
    recovery: u64,
    legacy_leave: u64,
    soft_psi: f64,
    high_psi: f64,
    full_psi: f64,
    cpu_psi: f64,
}

impl Settings {
    fn load(physical: u64) -> Result<Self> {
        let tiered = tiered()?;
        let mib = |name, default| configure(name, default).map(|v| v.saturating_mul(MIB));
        let physical_mib = physical / MIB;
        let out = Self {
            tiered,
            soft: mib(
                "SMOLVM_WORKER_PRESSURE_SOFT_HEADROOM_MIB",
                (physical_mib * 15 / 100).max(512),
            )?,
            high: mib(
                "SMOLVM_WORKER_PRESSURE_HIGH_HEADROOM_MIB",
                if tiered {
                    (physical_mib / 10).max(384)
                } else {
                    256
                },
            )?,
            critical: mib(
                "SMOLVM_WORKER_PRESSURE_CRITICAL_HEADROOM_MIB",
                (physical_mib / 20).max(192),
            )?,
            recovery: mib(
                "SMOLVM_WORKER_PRESSURE_RECOVERY_MARGIN_MIB",
                (physical_mib / 20).max(128),
            )?,
            legacy_leave: mib("SMOLVM_WORKER_PRESSURE_LOW_HEADROOM_MIB", 512)?,
            soft_psi: configure("SMOLVM_WORKER_PRESSURE_SOFT_PSI_PERCENT", 10)? as f64,
            high_psi: configure("SMOLVM_WORKER_MEMORY_PSI_PERCENT", 20)? as f64,
            full_psi: configure("SMOLVM_WORKER_PRESSURE_FULL_PSI_PERCENT", 20)? as f64,
            cpu_psi: configure("SMOLVM_WORKER_CPU_PSI_PERCENT", 75)? as f64,
        };
        let valid = |psi| (1.0..=100.0).contains(&psi);
        if !valid(out.high_psi)
            || (tiered
                && (out.critical == 0
                    || out.critical >= out.high
                    || out.high >= out.soft
                    || out.recovery == 0
                    || !valid(out.soft_psi)
                    || out.soft_psi >= out.high_psi
                    || !valid(out.full_psi)
                    || out.cpu_psi > 100.0))
            || (!tiered && out.high >= out.legacy_leave)
        {
            return Err(invalid("invalid Worker pressure watermarks"));
        }
        Ok(out)
    }

    fn level(&self, sample: &Sample, previous: Level) -> Level {
        let headroom = sample.headroom_bytes;
        let some = sample.some();
        let full = sample.full();
        if !self.tiered {
            return if headroom <= self.high
                || some >= self.high_psi
                || previous != Level::Normal
                    && (headroom < self.legacy_leave || some > self.high_psi / 2.0)
            {
                Level::High
            } else {
                Level::Normal
            };
        }
        let cpu = sample.cpu_psi.unwrap_or(0.0);
        let exceeded = |threshold: u64, level: Level| {
            headroom <= threshold
                || previous >= level && headroom < threshold.saturating_add(self.recovery)
        };
        let stalled = |observed: f64, threshold: f64, level: Level| {
            threshold > 0.0
                && (observed >= threshold || previous >= level && observed > threshold / 2.0)
        };
        if exceeded(self.critical, Level::Critical) || stalled(full, self.full_psi, Level::Critical)
        {
            Level::Critical
        } else if exceeded(self.high, Level::High) || stalled(some, self.high_psi, Level::High) {
            Level::High
        } else if exceeded(self.soft, Level::Soft)
            || stalled(some, self.soft_psi, Level::Soft)
            || stalled(cpu, self.cpu_psi, Level::Soft)
        {
            Level::Soft
        } else {
            Level::Normal
        }
    }
}

#[derive(Deserialize)]
struct Previous {
    level: Level,
    since_headroom_bytes: u64,
}

fn previous(db: &Connection, now: i64) -> Result<(Level, i64, Option<i64>, Option<u64>)> {
    let row: Option<(bool, String, i64, Option<i64>)> = db.query_row(
        "SELECT throttled,sample_json,changed_at,reclaimed_at FROM lifecycle_pressure WHERE singleton=1",
        [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    ).optional()?;
    let Some((throttled, raw, since, reclaimed)) = row.filter(|row| (1..=now).contains(&row.2))
    else {
        return Ok((Level::Normal, 0, None, None));
    };
    let sample = serde_json::from_str::<Previous>(&raw).ok();
    let level = sample.as_ref().map_or(
        if throttled {
            Level::High
        } else {
            Level::Normal
        },
        |sample| sample.level,
    );
    Ok((
        level,
        since,
        reclaimed,
        sample.map(|sample| sample.since_headroom_bytes),
    ))
}

pub(super) struct Pressure {
    pub sample: Sample,
    pub level: Level,
    pub tiered: bool,
    pub hibernate: bool,
    pub escalate: bool,
    pub worsening: bool,
    pub cooldown_ms: i64,
}

pub(super) type CacheReclaim = Option<thread::JoinHandle<io::Result<()>>>;

fn reap_cache_thread(cache: &mut CacheReclaim) {
    if cache.as_ref().is_some_and(|reclaim| reclaim.is_finished()) {
        match cache.take().expect("finished cache reclaim").join() {
            Ok(Ok(())) => (),
            Ok(Err(error)) => eprintln!("Worker bounded cache reclaim: {error}"),
            Err(_) => eprintln!("Worker bounded cache reclaim thread exited unexpectedly"),
        }
    }
}

pub(super) fn refresh(db: &Connection, cache: &mut CacheReclaim, ksm: &mut KsmMonitor) -> Result<Pressure> {
    reap_cache_thread(cache);
    let (mut sample, physical) = measure()?;
    sample.disk_available = crate::admission::unreserved_storage(db)?;
    let settings = Settings::load(physical)?;
    let now = monotonic()?;
    let (old, changed, mut reclaimed, old_headroom) = previous(db, now)?;
    let level = settings.level(&sample, old);
    let since = if old == level && changed > 0 {
        changed
    } else {
        now
    };
    if since == changed {
        sample.since_headroom_bytes = old_headroom.unwrap_or(sample.headroom_bytes);
    }
    sample.level = level;
    sample.ksm = Some(ksm.sample(db, now, sample.slice_current, physical, level));
    let throttled = level != Level::Normal;
    if level == Level::Normal || old == Level::Normal {
        reclaimed = None;
    }
    if throttled && cache.is_none() && reclaimed.is_none_or(|v| now.saturating_sub(v) > 60_000) {
        let bytes = configure("SMOLVM_WORKER_CACHE_RECLAIM_MIB", 32)?.min(128) * MIB;
        if bytes > 0 {
            let path = crate::worker_scope::cgroup()
                .map_err(invalid)?
                .join("memory.reclaim");
            *cache = Some(
                thread::Builder::new()
                    .name("worker-cache-reclaim".into())
                    .spawn(move || {
                        // Keep anonymous pages out of proactive reclaim on kernels that
                        // accept a swappiness argument. Old kernels retain their prior behavior.
                        let result = fs::write(&path, format!("{bytes} swappiness=0"));
                        if result
                            .as_ref()
                            .is_err_and(|err| err.raw_os_error() == Some(libc::EINVAL))
                        {
                            return fs::write(path, bytes.to_string());
                        }
                        result
                    })
                    .map_err(invalid)?,
            );
        }
        reclaimed = Some(now);
    }
    let dwell = |name, default| configure(name, default).map(|ms| ms.clamp(1, 60_000) as i64);
    let elapsed = now.saturating_sub(since);
    let io_psi = strongest(sample.io_psi, sample.slice_io_psi).unwrap_or(0.0);
    let hibernate = level == Level::High
        && elapsed >= dwell("SMOLVM_WORKER_PRESSURE_HIBERNATE_DWELL_MS", 5_000)?
        && (settings.tiered || cache.is_none())
        && io_psi < 70.0
        && reclaimed.is_some_and(|v| now.saturating_sub(v) >= 1_000);
    let escalate = settings.tiered
        && level == Level::High
        && elapsed >= dwell("SMOLVM_WORKER_PRESSURE_ESCALATE_MS", 8_000)?;
    let worsening = sample
        .since_headroom_bytes
        .saturating_sub(sample.headroom_bytes)
        >= 64 * MIB;
    if old != level {
        eprintln!("Worker pressure level={level:?} headroom_bytes={} memory_psi_some_avg10={:.2} memory_psi_full_avg10={:.2}",
            sample.headroom_bytes, sample.some(), sample.full());
    }
    db.execute("INSERT INTO lifecycle_pressure VALUES(1,?,?,?,?) ON CONFLICT(singleton) DO UPDATE SET throttled=excluded.throttled,
        sample_json=excluded.sample_json,changed_at=excluded.changed_at,reclaimed_at=excluded.reclaimed_at",
        params![throttled, serde_json::to_string(&sample).map_err(invalid)?, since, reclaimed])?;
    Ok(Pressure {
        sample,
        level,
        tiered: settings.tiered,
        hibernate,
        escalate,
        worsening,
        cooldown_ms: dwell("SMOLVM_WORKER_PRESSURE_COOLDOWN_MS", 1_500)?,
    })
}

pub(crate) fn ksm_health(db: &Connection) -> Result<Value> {
    let saved: Option<String> = db.query_row(
        "SELECT sample_json FROM lifecycle_pressure WHERE singleton=1", [], |r| r.get(0)).optional()?;
    let saved = saved.and_then(|s| serde_json::from_str::<Value>(&s).ok());
    let mut out = json!({});
    for key in [
        "ksm_active", "ksm_pages_to_scan", "ksm_sleep_millisecs", "pages_sharing",
        "pages_shared", "pages_unshared", "full_scans", "ksm_status",
    ] {
        out[key] = saved.as_ref().and_then(|s| s.get(key)).cloned().unwrap_or(Value::Null);
    }
    Ok(out)
}

pub(crate) fn budget_pressure(db: &Connection) -> Result<Value> {
    let (sample, physical) = measure()?;
    let (previous, _, _, _) = previous(db, monotonic()?)?;
    let level = Settings::load(physical)?.level(&sample, previous);
    Ok(json!({"level":level,"headroom_bytes":sample.headroom_bytes,
        "memory_psi_some_avg10":strongest(sample.memory_psi, sample.slice_memory_psi),
        "memory_psi_full_avg10":strongest(sample.memory_psi_full, sample.slice_memory_psi_full),
        "cpu_psi_some_avg10":sample.cpu_psi,"ksm":ksm_health(db)?}))
}

pub(crate) fn check_admission(tx: &Transaction<'_>, requested_mib: u64) -> Result<()> {
    let (_, refusal) = admit_startups(tx, 0, requested_mib, 1)?;
    refusal.map_or(Ok(()), Err)
}

pub(crate) fn admit_startups(tx: &Transaction<'_>, pending_mib: u64, per_vm_mib: u64, count: u64) -> Result<(u64, Option<Fault>)> {
    let (sample, physical) = measure()?;
    let (previous, _, _, _) = previous(tx, monotonic()?)?;
    let settings = Settings::load(physical)?;
    let level = if settings.tiered { settings.level(&sample, previous) } else { previous };
    let reserve = configure("SMOLVM_WORKER_CONTROL_RESERVE_MIB", if settings.tiered { 256 } else { 64 })?;
    let base = reserve.saturating_add(pending_mib).saturating_mul(MIB);
    let per_vm = per_vm_mib.saturating_mul(MIB);
    let allowed = if level == Level::Normal && sample.headroom_bytes >= base {
        (sample.headroom_bytes - base).checked_div(per_vm).map_or(count, |n| n.min(count))
    } else {
        0
    };
    let refusal = (allowed < count).then(|| if settings.tiered {
        let required = base.saturating_add(per_vm.saturating_mul(count));
        Fault::new("E_RESOURCE_PRESSURE", format!(
            "Worker resource pressure {level:?}: physical memory headroom {} bytes, startup and control reserve {required} bytes; retry after pressure recedes",
            sample.headroom_bytes
        ))
    } else {
        Fault::new("E_RESOURCE_LIMIT", "Worker memory admission is throttled")
    });
    Ok((allowed, refusal))
}

pub(super) fn wait_ms() -> Result<i64> {
    Ok(configure("SMOLVM_WORKER_PRESSURE_WAIT_MS", 1_500)?.min(15_000) as i64)
}

pub(crate) fn check_wake(tx: &Transaction<'_>) -> Result<()> {
    if tiered()? {
        check_admission(tx, 0)?;
    }
    Ok(())
}

pub(crate) fn stop_grace_ms() -> Result<i64> {
    Ok(configure("SMOLVM_WORKER_PRESSURE_STOP_GRACE_MS", 2_500)?.clamp(250, 5_000) as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> Settings {
        Settings {
            tiered: true,
            soft: 512 * MIB,
            high: 384 * MIB,
            critical: 192 * MIB,
            recovery: 128 * MIB,
            legacy_leave: 512 * MIB,
            soft_psi: 10.0,
            high_psi: 20.0,
            full_psi: 20.0,
            cpu_psi: 75.0,
        }
    }

    fn sample(mib: u64) -> Sample {
        Sample {
            ksm: None,
            headroom_bytes: mib * MIB,
            since_headroom_bytes: mib * MIB,
            slice_name: String::new(),
            slice_current: None,
            slice_max: None,
            memory_psi: None,
            memory_psi_full: None,
            io_psi: None,
            slice_memory_psi: None,
            slice_memory_psi_full: None,
            slice_io_psi: None,
            cpu_psi: None,
            memory_events: None,
            disk_available: 0,
            level: Level::Normal,
        }
    }

    #[test]
    fn enters_all_tiers_and_requires_separate_recovery_watermarks() {
        let s = settings();
        assert_eq!(s.level(&sample(513), Level::Normal), Level::Normal);
        assert_eq!(s.level(&sample(512), Level::Normal), Level::Soft);
        assert_eq!(s.level(&sample(384), Level::Soft), Level::High);
        assert_eq!(s.level(&sample(192), Level::High), Level::Critical);
        assert_eq!(s.level(&sample(319), Level::Critical), Level::Critical);
        assert_eq!(s.level(&sample(320), Level::Critical), Level::High);
        assert_eq!(s.level(&sample(512), Level::High), Level::Soft);
        assert_eq!(s.level(&sample(640), Level::Soft), Level::Normal);
    }

    #[test]
    fn cpu_stalls_apply_backpressure_without_memory_eviction() {
        let s = settings();
        let mut m = sample(1024);
        m.cpu_psi = Some(95.0);
        assert_eq!(s.level(&m, Level::Normal), Level::Soft);
        m.slice_memory_psi = Some(25.0);
        assert_eq!(s.level(&m, Level::Soft), Level::High);
        m.slice_memory_psi_full = Some(20.0);
        assert_eq!(s.level(&m, Level::High), Level::Critical);
        m.cpu_psi = None;
        m.slice_memory_psi = Some(8.0);
        m.slice_memory_psi_full = Some(9.0);
        assert_eq!(s.level(&m, Level::Critical), Level::Soft);
    }

    #[test]
    fn ksm_health_reports_pacing_and_reads_pre_pacing_samples() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE lifecycle_pressure(singleton INTEGER, sample_json TEXT)")
            .unwrap();
        db.execute(
            "INSERT INTO lifecycle_pressure VALUES(1, ?)",
            [r#"{"ksm_active":true,"ksm_pages_to_scan":64}"#],
        )
        .unwrap();
        let old = ksm_health(&db).unwrap();
        assert_eq!(old["ksm_active"], true);
        assert_eq!(old["ksm_pages_to_scan"], 64);
        assert!(old["ksm_sleep_millisecs"].is_null());
        db.execute(
            "UPDATE lifecycle_pressure SET sample_json=?",
            [r#"{"ksm_pages_to_scan":64,"ksm_sleep_millisecs":25}"#],
        )
        .unwrap();
        let current = ksm_health(&db).unwrap();
        assert_eq!(current["ksm_pages_to_scan"], 64);
        assert_eq!(current["ksm_sleep_millisecs"], 25);
    }
}
