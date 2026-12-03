//! One controller per host KSM pool. A flock on the sysfs directory prevents
//! competing Workers from reprogramming it. run=0 retains merged pages.
mod cpu;
use super::{usage, Level};
use rusqlite::Connection;
use serde::Serialize;
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

const INITIAL_PAGES: u64 = 512;
const MIN_PAGES: u64 = 64;
const MAX_PAGES: u64 = 1000;
const SCAN_SLEEP_MS: u64 = 100;
const MIN_SLEEP_MS: u64 = 25;
const RECOVERING_SLEEP_MS: u64 = 1000;
const SYS: &str = "/sys/kernel/mm/ksm";
const START_MS: i64 = 10_000;
const STOP_MS: i64 = 15_000;

#[derive(Clone, Default, Serialize)]
pub(crate) struct Stats {
    ksm_active: bool,
    ksm_pages_to_scan: Option<u64>,
    ksm_sleep_millisecs: Option<u64>,
    pages_sharing: Option<u64>,
    pages_shared: Option<u64>,
    pages_unshared: Option<u64>,
    full_scans: Option<u64>,
    ksm_status: String,
}

impl Stats {
    pub(crate) fn read(path: &Path, status: String) -> Self {
        Self {
            ksm_pages_to_scan: usage(&path.join("pages_to_scan")),
            ksm_sleep_millisecs: usage(&path.join("sleep_millisecs")),
            ksm_active: usage(&path.join("run")) == Some(1),
            pages_sharing: usage(&path.join("pages_sharing")),
            pages_shared: usage(&path.join("pages_shared")),
            pages_unshared: usage(&path.join("pages_unshared")),
            full_scans: usage(&path.join("full_scans")),
            ksm_status: status,
        }
    }
}

#[derive(Default)]
struct Dwell {
    since: Option<i64>,
    last: Option<i64>,
}

impl Dwell {
    fn desired(
        &mut self,
        now: i64,
        active: bool,
        used: Option<u64>,
        budget: u64,
        acute: bool,
    ) -> bool {
        // An interruption in sampling cannot count as sustained pressure.
        if self
            .last
            .is_some_and(|last| !(0..=3000).contains(&(now - last)))
        {
            self.since = None;
        }
        self.last = Some(now);
        let Some(used) = used.filter(|_| budget != 0 && !acute) else {
            self.since = None;
            return false;
        };
        let percent = u128::from(used) * 100;
        let transition = if active {
            percent < u128::from(budget) * 55
        } else {
            percent >= u128::from(budget) * 65
        };
        if !transition {
            self.since = None;
            return active;
        }
        let since = self.since.get_or_insert(now);
        if now - *since >= if active { STOP_MS } else { START_MS } {
            self.since = None;
            return !active;
        }
        active
    }
}

/// Only accept the kernel thread. A process can freely set its comm to ksmd.
fn find_ksmd() -> io::Result<PathBuf> {
    for entry in fs::read_dir("/proc")?.flatten() {
        if entry.file_name().to_string_lossy().parse::<u32>().is_err() {
            continue;
        }
        let stat = entry.path().join("stat");
        let Ok(text) = fs::read_to_string(&stat) else {
            continue;
        };
        if let Some((_, rest)) = text.split_once(" (ksmd) ") {
            let flags = rest
                .split_whitespace()
                .nth(6)
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            if flags & 0x0020_0000 != 0 {
                let schedstat = entry.path().join("schedstat");
                return Ok(if schedstat.is_file() { schedstat } else { stat });
            }
        }
    }
    Err(io::Error::other("ksmd kernel thread is unavailable"))
}

fn runtime_ns(path: &Path) -> io::Result<u64> {
    let text = fs::read_to_string(path)?;
    if path.file_name().is_some_and(|name| name == "stat") {
        let (_, fields) = text
            .split_once(" (ksmd) ")
            .ok_or_else(|| io::Error::other("ksmd identity changed"))?;
        let mut ticks = fields
            .split_whitespace()
            .skip(11)
            .take(2)
            .map(str::parse::<u64>);
        if let (Some(Ok(user)), Some(Ok(system))) = (ticks.next(), ticks.next()) {
            let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
            if hz > 0 {
                return Ok(
                    ((u128::from(user) + u128::from(system)) * 1_000_000_000 / hz as u128) as u64,
                );
            }
        }
        return Err(io::Error::other("invalid ksmd CPU accounting"));
    }
    text.split_whitespace()
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::other("missing ksmd runtime"))
}

#[derive(Default)]
pub(in crate::lifecycle_controller) struct Controller {
    dwell: Dwell,
    lease: Option<File>,
    cpu: Option<(cpu::Meter, i64, u64)>,
    run_path: Option<PathBuf>,
    pages: u64,
    sleep_ms: u64,
    low_cpu_samples: u8,
    previous_sharing: u64,
}

impl Controller {
    fn take_control(&mut self, path: &Path) -> io::Result<()> {
        if self.lease.is_none() {
            let file = File::open(path)?;
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                return Err(io::Error::last_os_error());
            }
            if path == Path::new(SYS) && usage(&path.join("run")) == Some(0) {
                cpu::release_stopped()?;
            }
            self.lease = Some(file);
            self.run_path = Some(path.join("run"));
        }
        Ok(())
    }

    fn stop(&mut self, path: &Path) -> io::Result<()> {
        // Clear tracking only after the kernel acknowledges our request.
        fs::write(path.join("run"), "0")?;
        self.cpu = None;
        self.dwell.since = None;
        Ok(())
    }

    fn update(
        &mut self,
        path: &Path,
        now: i64,
        used: Option<u64>,
        budget: u64,
        acute: bool,
        eligible: bool,
        cpu_path: impl FnOnce() -> io::Result<cpu::Meter>,
    ) -> io::Result<&'static str> {
        self.take_control(path)?;
        let run = fs::read_to_string(path.join("run"))?;
        let active = match run.trim() {
            "0" => false,
            "1" => true,
            _ => {
                return Err(io::Error::other(
                    "ksmd is unmerging or has an unknown run state",
                ))
            }
        };
        // A restarted controller reconciles a leftover scan before rearming.
        if active && self.cpu.is_none() {
            self.stop(path)?;
            if path == Path::new(SYS) {
                cpu::release_stopped()?;
            }
            return Ok("idle");
        }
        if !active {
            self.cpu = None;
        }
        if let Some((pid, start, before)) = &mut self.cpu {
            let Ok(current) = runtime_ns(&pid.path) else {
                self.stop(path)?;
                return Ok("cpu_guard");
            };
            let elapsed = now.saturating_sub(*start);
            if elapsed >= 1000 {
                let ns_per_ms = current.saturating_sub(*before) / elapsed as u64;
                *start = now;
                *before = current;
                let mut next = self.pages;
                // Accounted CPU can look cheap while CFS is throttling a merge
                // batch. Reduce work per wakeup before more KVM invalidations.
                let (Ok(throttles), Some(sharing)) =
                    (pid.new_throttles(), usage(&path.join("pages_sharing")))
                else {
                    self.stop(path)?;
                    return Ok("cpu_guard");
                };
                let busy_merge = sharing > self.previous_sharing
                    && u128::from(throttles) * 1000 >= 2 * elapsed as u128;
                self.previous_sharing = sharing;
                if ns_per_ms >= 20_000 || busy_merge {
                    self.low_cpu_samples = 0;
                    if self.pages == MIN_PAGES && ns_per_ms >= 40_000 {
                        self.stop(path)?;
                        return Ok("cpu_guard");
                    }
                    next = (self.pages / 2).max(MIN_PAGES);
                } else if ns_per_ms < 7_500 && throttles == 0 {
                    self.low_cpu_samples += 1;
                    if self.low_cpu_samples >= 5 {
                        self.low_cpu_samples = 0;
                        next = (self.pages * 2).min(MAX_PAGES);
                    }
                } else {
                    self.low_cpu_samples = 0;
                }
                let recovering = used.is_some_and(|used| {
                    budget > 0 && u128::from(used) * 100 < u128::from(budget) * 55
                });
                let sleep_ms = if recovering {
                    // Leave the kernel scan enabled through the recovery dwell.
                    // A rebounding budget can resume on the next observation.
                    self.low_cpu_samples = 0;
                    next = MIN_PAGES;
                    RECOVERING_SLEEP_MS
                } else if ns_per_ms >= 20_000 {
                    SCAN_SLEEP_MS
                } else {
                    // Small batches bound work per wakeup. Under low measured
                    // CPU avoid waiting a full 100 ms after just 64 page visits.
                    (next * SCAN_SLEEP_MS / INITIAL_PAGES).clamp(MIN_SLEEP_MS, SCAN_SLEEP_MS)
                };
                if let Err(err) = self.set_rate(path, next, sleep_ms) {
                    self.stop(path)?;
                    return Err(err);
                }
            }
        }
        let desired = self
            .dwell
            .desired(now, active, used, budget, acute || !eligible);
        if desired && !active {
            // Obtain accounting before starting. Never run an unmetered scan.
            let cpu = cpu_path()?;
            let baseline = runtime_ns(&cpu.path)?;
            if path.join("advisor_mode").exists() {
                let mode = fs::read_to_string(path.join("advisor_mode"))?;
                if mode.trim() != "none" && !mode.split_whitespace().any(|m| m == "[none]") {
                    return Err(io::Error::other("external KSM scan advisor is enabled"));
                }
            }
            fs::write(path.join("sleep_millisecs"), SCAN_SLEEP_MS.to_string())?;
            fs::write(path.join("pages_to_scan"), INITIAL_PAGES.to_string())?;
            self.pages = INITIAL_PAGES;
            self.sleep_ms = SCAN_SLEEP_MS;
            self.low_cpu_samples = 0;
            self.previous_sharing = usage(&path.join("pages_sharing"))
                .ok_or_else(|| io::Error::other("missing KSM sharing counter"))?;
            if path.join("smart_scan").exists() {
                fs::write(path.join("smart_scan"), "1")?;
            }
            fs::write(path.join("run"), "1")?;
            self.cpu = Some((cpu, now, baseline));
        } else if !desired && active {
            self.stop(path)?;
        }
        Ok(if desired {
            "scanning"
        } else if acute {
            "acute_pressure"
        } else if !eligible {
            "no_trusted_vms"
        } else {
            "idle"
        })
    }

    fn set_rate(&mut self, path: &Path, pages: u64, sleep_ms: u64) -> io::Result<()> {
        if pages != self.pages {
            fs::write(path.join("pages_to_scan"), pages.to_string())?;
            self.pages = pages;
        }
        if sleep_ms != self.sleep_ms {
            fs::write(path.join("sleep_millisecs"), sleep_ms.to_string())?;
            self.sleep_ms = sleep_ms;
        }
        Ok(())
    }
}

impl Drop for Controller {
    fn drop(&mut self) {
        if self.cpu.is_some() {
            if let Some(path) = &self.run_path {
                let _ = fs::write(path, "0");
            }
        }
    }
}

use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

#[derive(Clone, Copy)]
struct Input {
    now: i64,
    used: Option<u64>,
    budget: u64,
    acute: bool,
    eligible: bool,
}

#[derive(Default)]
pub(in crate::lifecycle_controller) struct Monitor {
    sender: Option<mpsc::Sender<Input>>,
    thread: Option<thread::JoinHandle<io::Result<()>>>,
    stats: Arc<Mutex<Stats>>,
    last: Option<(i64, bool)>,
}

impl Monitor {
    fn start(&mut self, path: &Path) -> io::Result<()> {
        let (tx, rx) = mpsc::channel::<Input>();
        let stats = self.stats.clone();
        let path = path.to_owned();
        let task = thread::Builder::new()
            .name("bounded-ksm".into())
            .spawn(move || {
                let mut controller = Controller::default();
                loop {
                    let input = match rx.recv_timeout(Duration::from_secs(3)) {
                        Ok(input) => input,
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            // Pressure telemetry stalled. Pause even if the Worker
                            // is busy with a long storage or lifecycle operation.
                            controller.dwell = Dwell::default();
                            if controller.cpu.is_some() {
                                let stopped = controller.stop(&path);
                                let status = stopped
                                    .map_or_else(|e| e.to_string(), |_| "stale_pressure".into());
                                *stats.lock().unwrap() = Stats::read(&path, status);
                            }
                            continue;
                        }
                    };
                    let mut latest = input;
                    // Prioritize any queued acute sample before a fresh dwell.
                    let mut acute = input.acute;
                    for next in rx.try_iter() {
                        acute |= next.acute;
                        latest = next;
                    }
                    let status = controller
                        .update(
                            &path,
                            latest.now,
                            latest.used,
                            latest.budget,
                            acute,
                            latest.eligible,
                            cpu::bounded,
                        )
                        .map_or_else(|e| e.to_string(), str::to_owned);
                    let next = Stats::read(&path, status);
                    let mut previous = stats.lock().unwrap();
                    if previous.ksm_status != next.ksm_status {
                        eprintln!("Worker KSM: {}", next.ksm_status);
                    }
                    *previous = next;
                }
                // The actor has disconnected the sender. No queued sample can re-arm scanning.
                if controller.lease.is_some() && usage(&path.join("run")) == Some(1) {
                    controller.stop(&path)?;
                }
                Ok(())
            })?;
        self.thread = Some(task);
        self.sender = Some(tx);
        Ok(())
    }

    fn shutdown(&mut self) -> io::Result<()> {
        self.sender.take();
        self.last = None;
        if let Some(thread) = self.thread.take() {
            thread.join().map_err(|_| io::Error::other("KSM controller exited"))??;
        }
        Ok(())
    }

    pub(in crate::lifecycle_controller) fn pause(&mut self, db: &Connection) -> crate::ipc::Result<()> {
        let path = Path::new(SYS);
        self.shutdown().map_err(crate::ipc::Fault::host_io)?;
        // Reconcile a previous Worker that exited during a scan. Respect another owner's lease.
        if usage(&path.join("run")) == Some(1) && crate::trusted_memory::domain(db, None)?.is_some() {
            let mut controller = Controller::default();
            controller.take_control(path).map_err(crate::ipc::Fault::host_io)?;
            controller.stop(path).map_err(crate::ipc::Fault::host_io)?;
            cpu::release_stopped().map_err(crate::ipc::Fault::host_io)?;
        }
        *self.stats.lock().unwrap() = Stats::read(path, "disabled".into());
        Ok(())
    }

    pub(in crate::lifecycle_controller) fn status(&self, enabled: bool) -> String {
        if !enabled { return "disabled".into(); }
        match self.stats.lock().unwrap().ksm_status.as_str() {
            "" | "disabled" => "idle".into(),
            status => status.to_owned(),
        }
    }

    pub(super) fn sample(
        &mut self,
        db: &Connection,
        now: i64,
        used: Option<u64>,
        budget: u64,
        level: Level,
    ) -> Stats {
        let acute = level >= Level::High;
        if self
            .last
            .is_some_and(|(t, old)| now - t < 1000 && acute == old)
        {
            return self.stats.lock().unwrap().clone();
        }
        self.last = Some((now, acute));
        let path = Path::new(SYS);
        let serve = match crate::trusted_memory::domain(db, None) {
            Ok(Some(id)) => id,
            other => {
                let status = other.err().map_or_else(|| "disabled".into(), |e| e.message);
                let mut stats = self.stats.lock().unwrap();
                *stats = Stats::read(path, status);
                return stats.clone();
            }
        };
        let eligible = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM executions e JOIN managed_launches m USING(incarnation_id)
             WHERE e.phase='registered' AND m.serve_instance=? AND json_extract(m.spec_json,'$.trusted_memory_merge')=1
             AND json_extract(m.spec_json,'$.memory_fork_profile') IS NULL)", [serve], |r| r.get(0));
        if self.sender.is_none() {
            if let Err(e) = self.start(path) {
                return Stats::read(path, e.to_string());
            }
        }
        if let Some(tx) = &self.sender {
            let input = Input {
                now,
                used,
                budget,
                acute,
                eligible: eligible.as_ref().copied().unwrap_or(false),
            };
            if tx.send(input).is_err() {
                self.sender = None;
            }
        }
        let mut stats = self.stats.lock().unwrap().clone();
        if let Err(e) = eligible {
            stats.ksm_status = format!("KSM enrollment query: {e}");
        }
        stats
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Functional gate for an isolated Linux boot. It exercises real KSM
    /// and never changes a development host's global KSM configuration.
    #[test]
    #[ignore = "requires a disposable boot with smolvm.test_ksm=1"]
    fn disposable_kernel_merges_and_stops_with_sharing_intact() {
        assert!(fs::read_to_string("/proc/cmdline")
            .unwrap()
            .split_whitespace()
            .any(|arg| arg == "smolvm.test_ksm=1"));
        let sys = Path::new(SYS);
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let len = page * 32;
        let memory = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(memory, libc::MAP_FAILED);
        // Nonzero private pages distinguish sharing from the global zero page.
        unsafe { memory.cast::<u8>().write_bytes(0x53, len) };
        assert_eq!(
            unsafe { libc::madvise(memory, len, libc::MADV_MERGEABLE) },
            0
        );
        let mut ctl = Controller::default();
        let start = std::time::Instant::now();
        let now = || start.elapsed().as_millis() as i64;
        let tick = Duration::from_millis(250);
        while usage(&sys.join("pages_sharing")).unwrap() == 0 {
            assert!(
                start.elapsed() < Duration::from_secs(60),
                "ksmd never shared an enrolled page"
            );
            ctl.update(sys, now(), Some(70), 100, false, true, cpu::bounded)
                .unwrap();
            thread::sleep(tick);
        }
        assert_eq!(usage(&sys.join("run")), Some(1));
        while usage(&sys.join("run")) == Some(1) {
            ctl.update(sys, now(), Some(40), 100, false, true, cpu::bounded)
                .unwrap();
            assert!(start.elapsed() < Duration::from_secs(85));
            thread::sleep(tick);
        }
        assert!(usage(&sys.join("pages_sharing")).unwrap() > 0);
        unsafe {
            memory.cast::<u8>().write_volatile(0x71);
            assert_eq!(memory.cast::<u8>().add(page).read_volatile(), 0x53);
            assert_eq!(libc::munmap(memory, len), 0);
        }
    }

    fn fixture() -> tempfile::TempDir {
        let tmp = tempfile::tempdir().unwrap();
        for (name, value) in [
            ("run", "0"),
            ("smart_scan", "0"),
            ("cpu", "0 0 0"),
            ("cpu.stat", "nr_throttled 0"),
            ("advisor_mode", "[none] scan-time"),
            ("pages_to_scan", "100"),
            ("sleep_millisecs", "20"),
            ("pages_sharing", "7"),
            ("pages_shared", "2"),
            ("pages_unshared", "3"),
            ("full_scans", "4"),
        ] {
            fs::write(tmp.path().join(name), value).unwrap();
        }
        tmp
    }

    #[test]
    fn shutting_down_the_monitor_waits_for_run_zero_and_releases_its_lease() {
        let tmp = fixture();
        let path = tmp.path();
        let mut monitor = Monitor::default();
        monitor.start(path).unwrap();
        monitor.sender.as_ref().unwrap().send(Input {
            now: 0, used: Some(0), budget: 100, acute: false, eligible: true,
        }).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while monitor.stats.lock().unwrap().ksm_status.is_empty() {
            assert!(std::time::Instant::now() < deadline);
            thread::yield_now();
        }
        fs::write(path.join("run"), "1").unwrap();
        monitor.shutdown().unwrap();
        assert_eq!(usage(&path.join("run")), Some(0));
        assert_eq!(usage(&path.join("pages_sharing")), Some(7));
        Controller::default().take_control(path).unwrap();
    }

    #[test]
    fn sustained_high_then_low_preserves_pages_and_uses_bounded_scan() {
        let tmp = fixture();
        let path = tmp.path();
        let mut ctrl = Controller::default();
        for sec in 0..10 {
            assert_eq!(
                ctrl.update(path, sec * 1000, Some(65), 100, false, true, || Ok(
                    cpu::Meter::simulated(path.join("cpu"))
                ))
                .unwrap(),
                "idle"
            );
        }
        assert_eq!(
            ctrl.update(path, 10_000, Some(65), 100, false, true, || Ok(
                cpu::Meter::simulated(path.join("cpu"))
            ))
            .unwrap(),
            "scanning"
        );
        assert_eq!(usage(&path.join("pages_to_scan")), Some(INITIAL_PAGES));
        assert_eq!(usage(&path.join("sleep_millisecs")), Some(SCAN_SLEEP_MS));
        assert_eq!(usage(&path.join("smart_scan")), Some(1));
        for sec in 11..=25 {
            ctrl.update(
                path,
                sec * 1000,
                Some(54),
                100,
                false,
                true,
                || unreachable!(),
            )
            .unwrap();
            assert_eq!(usage(&path.join("run")), Some(1));
        }
        ctrl.update(path, 26_000, Some(54), 100, false, true, || unreachable!())
            .unwrap();
        let stats = Stats::read(path, String::new());
        assert!(!stats.ksm_active);
        assert_eq!(stats.pages_sharing, Some(7));
        assert_eq!(stats.full_scans, Some(4));
    }

    #[test]
    fn gap_acute_or_loss_of_eligibility_resets_dwell_and_cpu_guard_trips() {
        let mut state = Dwell::default();
        assert!(!state.desired(0, false, Some(70), 100, false));
        assert!(!state.desired(11_000, false, Some(70), 100, false));
        let tmp = fixture();
        let path = tmp.path();
        fs::remove_file(path.join("smart_scan")).unwrap();
        for (acute, eligible, cpu, reason) in [
            (true, true, 0, "acute_pressure"),
            (false, false, 0, "no_trusted_vms"),
        ] {
            let mut ctrl = Controller::default();
            fs::write(path.join("cpu"), "0").unwrap();
            for sec in 0..=10 {
                ctrl.update(path, sec * 1000, Some(70), 100, false, true, || {
                    Ok(cpu::Meter::simulated(path.join("cpu")))
                })
                .unwrap();
            }
            assert_eq!(usage(&path.join("run")), Some(1));
            fs::write(path.join("cpu"), cpu.to_string()).unwrap();
            assert_eq!(
                ctrl.update(
                    path,
                    11_000,
                    Some(70),
                    100,
                    acute,
                    eligible,
                    || unreachable!()
                )
                .unwrap(),
                reason
            );
            assert_eq!(usage(&path.join("run")), Some(0));
        }
    }

    #[test]
    fn scan_rate_falls_before_stopping_and_recovers_under_cheap_scans() {
        let tmp = fixture();
        let p = tmp.path();
        let mut ctl = Controller::default();
        for sec in 0..=10 {
            ctl.update(p, sec * 1000, Some(70), 100, false, true, || {
                Ok(cpu::Meter::simulated(p.join("cpu")))
            })
            .unwrap();
        }
        let mut cpu = 0;
        for (idx, expected) in [256, 128, 64, 64].into_iter().enumerate() {
            cpu += 38_000_000_i64;
            fs::write(p.join("cpu"), cpu.to_string()).unwrap();
            ctl.update(
                p,
                11_000 + idx as i64 * 1000,
                Some(70),
                100,
                false,
                true,
                || unreachable!(),
            )
            .unwrap();
            assert_eq!(usage(&p.join("pages_to_scan")), Some(expected));
            assert_eq!(usage(&p.join("run")), Some(1));
        }
        for sec in 15..=19 {
            ctl.update(p, sec * 1000, Some(70), 100, false, true, || unreachable!())
                .unwrap();
        }
        assert_eq!(usage(&p.join("pages_to_scan")), Some(128));
        for sec in 20..=21 {
            cpu += 42_000_000;
            fs::write(p.join("cpu"), cpu.to_string()).unwrap();
            ctl.update(p, sec * 1000, Some(70), 100, false, true, || unreachable!())
                .unwrap();
        }
        assert_eq!(usage(&p.join("run")), Some(0));
    }

    #[test]
    fn throttled_merges_back_off_even_when_charged_cpu_is_low() {
        let tmp = fixture();
        let path = tmp.path();
        let mut ctl = Controller::default();
        for sec in 0..=10 {
            ctl.update(path, sec * 1000, Some(70), 100, false, true, || {
                Ok(cpu::Meter::simulated(path.join("cpu")))
            })
            .unwrap();
        }
        fs::write(path.join("cpu.stat"), "nr_throttled 3").unwrap();
        fs::write(path.join("pages_sharing"), "15").unwrap();
        ctl.update(path, 11_000, Some(70), 100, false, true, || unreachable!())
            .unwrap();
        assert_eq!(usage(&path.join("pages_to_scan")), Some(INITIAL_PAGES / 2));
        assert_eq!(usage(&path.join("run")), Some(1));
        fs::remove_file(path.join("cpu.stat")).unwrap();
        assert_eq!(
            ctl.update(path, 12_000, Some(70), 100, false, true, || unreachable!())
                .unwrap(),
            "cpu_guard"
        );
        assert_eq!(usage(&path.join("run")), Some(0));
    }

    #[test]
    fn cheap_small_batches_keep_scanning_and_recovery_rebounds_without_a_restart() {
        let tmp = fixture();
        let path = tmp.path();
        let mut ctrl = Controller::default();
        for sec in 0..=10 {
            ctrl.update(path, sec * 1000, Some(70), 100, false, true, || {
                Ok(cpu::Meter::simulated(path.join("cpu")))
            })
            .unwrap();
        }
        for sec in 11..=13 {
            fs::write(
                path.join("cpu.stat"),
                format!("nr_throttled {}", (sec - 10) * 3),
            )
            .unwrap();
            fs::write(path.join("pages_sharing"), sec.to_string()).unwrap();
            ctrl.update(
                path,
                sec * 1000,
                Some(70),
                100,
                false,
                true,
                || unreachable!(),
            )
            .unwrap();
        }
        assert_eq!(usage(&path.join("pages_to_scan")), Some(MIN_PAGES));
        assert_eq!(usage(&path.join("sleep_millisecs")), Some(MIN_SLEEP_MS));
        ctrl.update(path, 14_000, Some(54), 100, false, true, || unreachable!())
            .unwrap();
        assert_eq!(
            usage(&path.join("sleep_millisecs")),
            Some(RECOVERING_SLEEP_MS)
        );
        ctrl.update(path, 15_000, Some(70), 100, false, true, || unreachable!())
            .unwrap();
        assert_eq!(usage(&path.join("run")), Some(1));
        assert_eq!(usage(&path.join("sleep_millisecs")), Some(MIN_SLEEP_MS));
        fs::write(path.join("cpu"), "25000000").unwrap();
        ctrl.update(path, 16_000, Some(70), 100, false, true, || unreachable!())
            .unwrap();
        assert_eq!(usage(&path.join("sleep_millisecs")), Some(SCAN_SLEEP_MS));
    }

    #[test]
    fn missing_or_unwritable_controls_never_enable_scan() {
        let tmp = fixture();
        let p = tmp.path();
        let mut ctrl = Controller::default();
        assert!(ctrl
            .update(
                &p.join("absent"),
                0,
                Some(80),
                100,
                false,
                true,
                || unreachable!()
            )
            .is_err());
        fs::remove_file(p.join("pages_to_scan")).unwrap();
        fs::create_dir(p.join("pages_to_scan")).unwrap();
        for t in 0..10 {
            ctrl.update(p, t * 1000, Some(80), 100, false, true, || {
                Ok(cpu::Meter::simulated(p.join("cpu")))
            })
            .unwrap();
        }
        assert!(ctrl
            .update(p, 10_000, Some(80), 100, false, true, || Ok(
                cpu::Meter::simulated(p.join("cpu"))
            ))
            .is_err());
        assert_eq!(usage(&p.join("run")), Some(0));
        assert!(!Stats::read(&p.join("absent"), "unavailable".into()).ksm_active);
    }
}
