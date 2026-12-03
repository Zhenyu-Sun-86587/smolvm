//! Bound the scanner with ordinary CFS bandwidth even during an expensive
//! KVM unmap batch. The controller owns the KSM sysfs lock before entering.
use std::{
    fs, io,
    path::{Path, PathBuf},
};

const ROOT: &str = "/sys/fs/cgroup";
const GROUP: &str = "smolvm-ksmd";
// Voluntary-preemption hosts can charge an entire KVM MMU invalidation
// before CFS next throttles ksmd. Reserve headroom below the 5% window guard.
const LIMIT: &str = "1000 80000";

pub(super) struct Meter {
    pub path: PathBuf,
    pid: Option<String>,
    last_throttled: u64,
}

impl Meter {
    pub(super) fn attach(path: PathBuf) -> io::Result<Self> {
        let task = path
            .parent()
            .ok_or_else(|| io::Error::other("missing ksmd task directory"))?;
        let pid = task
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| io::Error::other("invalid ksmd PID"))?
            .to_owned();
        let tid = pid
            .parse::<libc::pid_t>()
            .map_err(|_| io::Error::other("invalid ksmd PID"))?;
        // Realtime and deadline threads are outside fair-class CPU bandwidth.
        // Preserve the host's scheduling policy and decline an unbounded scan.
        match unsafe { libc::sched_getscheduler(tid) } {
            libc::SCHED_OTHER | libc::SCHED_BATCH | libc::SCHED_IDLE => {}
            -1 => return Err(io::Error::last_os_error()),
            _ => return Err(io::Error::other("ksmd is outside the fair scheduler")),
        }
        let parent = fs::read_to_string(task.join("cgroup"))?;
        if parent.trim() != "0::/" && parent.trim() != format!("0::/{GROUP}") {
            return Err(io::Error::other("ksmd belongs to an external cgroup"));
        }
        let group = Path::new(ROOT).join(GROUP);
        let fresh = match fs::create_dir(&group) {
            Ok(()) => true,
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => false,
            Err(err) => return Err(err),
        };
        // Reuse only our exact quota after a Worker restart. Never overwrite
        // another operator's controls or migrate another task.
        if !fresh && fs::read_to_string(group.join("cpu.max"))?.trim() != LIMIT {
            return Err(io::Error::other("ksmd CPU cgroup is already owned"));
        }
        let attach = || -> io::Result<u64> {
            let members = fs::read_to_string(group.join("cgroup.procs"))?;
            if members.split_whitespace().any(|member| member != pid) {
                return Err(io::Error::other("ksmd CPU cgroup has foreign tasks"));
            }
            if fresh {
                fs::write(group.join("cpu.max"), LIMIT)?;
            }
            if fs::read_to_string(group.join("cpu.max"))?.trim() != LIMIT {
                return Err(io::Error::other("ksmd CPU limit was not installed"));
            }
            match fs::read_to_string(group.join("cpu.max.burst")) {
                Ok(value) if value.trim() != "0" => {
                    return Err(io::Error::other("ksmd CPU group allows burst credit"));
                }
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => {}
            }
            let throttled = throttled_periods(&group.join("cpu.stat"))?;
            fs::write(group.join("cgroup.procs"), &pid)?;
            Ok(throttled)
        };
        let last_throttled = attach().inspect_err(|_| {
            if fresh {
                let _ = fs::remove_dir(&group);
            }
        })?;
        Ok(Self {
            path,
            pid: Some(pid),
            last_throttled,
        })
    }

    pub(super) fn new_throttles(&mut self) -> io::Result<u64> {
        let stat = if self.pid.is_some() {
            Path::new(ROOT).join(GROUP).join("cpu.stat")
        } else {
            self.path.with_extension("stat")
        };
        let current = throttled_periods(&stat)?;
        let delta = current.saturating_sub(self.last_throttled);
        self.last_throttled = current;
        Ok(delta)
    }

    #[cfg(test)]
    pub(super) fn simulated(path: PathBuf) -> Self {
        Self {
            path,
            pid: None,
            last_throttled: 0,
        }
    }
}

fn throttled_periods(path: &Path) -> io::Result<u64> {
    fs::read_to_string(path)?
        .lines()
        .find_map(|line| line.strip_prefix("nr_throttled ")?.trim().parse().ok())
        .ok_or_else(|| io::Error::other("missing ksmd CFS throttle accounting"))
}

pub(super) fn release_stopped() -> io::Result<()> {
    let group = Path::new(ROOT).join(GROUP);
    if !group.try_exists()? {
        return Ok(());
    }
    if fs::read_to_string(group.join("cpu.max"))?.trim() != LIMIT {
        return Err(io::Error::other("unrecognized ksmd CPU limit"));
    }
    let members = fs::read_to_string(group.join("cgroup.procs"))?;
    if !members.trim().is_empty() {
        let meter = super::find_ksmd()?;
        if meter
            .parent()
            .and_then(Path::file_name)
            .and_then(|p| p.to_str())
            != Some(members.trim())
        {
            return Err(io::Error::other("ksmd CPU cgroup has foreign tasks"));
        }
        fs::write(Path::new(ROOT).join("cgroup.procs"), members.trim())?;
    }
    fs::remove_dir(group)
}

impl Drop for Meter {
    fn drop(&mut self) {
        // If stopping ksmd failed, leave the hard CPU limit installed.
        if self.pid.is_some() && super::usage(&Path::new(super::SYS).join("run")) == Some(0) {
            if let Err(err) = release_stopped() {
                eprintln!("Worker KSM CPU cgroup release: {err}");
            }
        }
    }
}

pub(super) fn bounded() -> io::Result<Meter> {
    Meter::attach(super::find_ksmd()?)
}
