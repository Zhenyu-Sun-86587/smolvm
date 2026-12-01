//! Coordinate a target boot process that has no launch permit or Guest FDs.

use crate::catalog::Catalog;
use crate::ipc::{valid_digest, valid_id, Fault, Result};
use crate::{managed, worker, worker_scope};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const ROOT: &str = "/run/smolvm-custom/migration-preparations";
const LIMIT: i64 = 8;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preparation {
    pub operation_id: String,
    pub request_digest: String,
    pub instance_id: String,
    pub incarnation_id: String,
    pub execution_epoch: i64,
    pub machine_name: String,
    pub cpus: u8,
    pub memory_mib: u32,
    pub ram_path: PathBuf,
    pub ram_regions: Vec<crate::native_control::VmmPrecopyRegion>,
}

#[derive(Serialize, Deserialize)]
struct Process {
    boot: String,
    pid: i32,
    start: i64,
}

/// Serialize creation and cancellation before a parked process has been
/// claimed by the ordinary Worker launch protocol. One lock per Serve namespace.
pub struct PreparationLock {
    _lock: File,
    marker: PathBuf,
}

impl Preparation {
    pub fn try_lock(&self) -> io::Result<Option<PreparationLock>> {
        if !valid_id(&self.operation_id) || !valid_digest(&self.request_digest) {
            return Err(io::Error::other("invalid migration preparation identity"));
        }
        let serve =
            managed::serve_id(&self.instance_id, &self.machine_name).map_err(io::Error::other)?;
        private_directory(Path::new(ROOT))?;
        let dir = Path::new(ROOT).join(serve);
        private_directory(&dir)?;
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dir.join("preparation.lock"))?;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let error = io::Error::last_os_error();
            return if error.kind() == io::ErrorKind::WouldBlock {
                Ok(None)
            } else {
                Err(error)
            };
        }
        Ok(Some(PreparationLock {
            _lock: lock,
            marker: dir.join(&self.operation_id),
        }))
    }
}

fn private_directory(path: &Path) -> io::Result<()> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error),
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o077 != 0 {
        return Err(io::Error::other(
            "migration preparation path is not private and root-owned",
        ));
    }
    Ok(())
}

pub(crate) fn confirm(catalog: &Catalog, request: &crate::ipc::Request, boot: &str) -> Result<serde_json::Value> {
    let (id, digest) = request.operation()?;
    let (_, bundle, expected) = request.scope()?;
    let plan = lookup(catalog, id)?.ok_or_else(|| Fault::invalid("no prepared migration target"))?;
    if plan.request_digest != digest || plan.instance_id != expected.instance_id ||
        Some(&plan.incarnation_id) != expected.incarnation_id.as_ref() || plan.execution_epoch != expected.execution_epoch {
        return Err(Fault::invalid("incoming KVM confirmation differs from the exact target"));
    }
    let serve = managed::serve_id(&plan.instance_id, &plan.machine_name)?;
    let marker = Path::new(ROOT).join(&serve).join(id);
    let process = read_process(&marker).map_err(Fault::host_io)?
        .ok_or_else(|| Fault::invalid("prepared KVM is missing"))?;
    let (start, pidfd) = worker::observe_pid(process.pid)?;
    if process.boot != boot || start != process.start ||
        !worker_scope::contains_process(process.pid, &serve, &plan.machine_name).map_err(Fault::host_io)? {
        return Err(Fault::invalid("prepared KVM has left its scope"));
    }
    worker::verify_executable(process.pid, start, &pidfd, &catalog.bundle(bundle)?)?;
    let record = serde_json::to_string(&process).map_err(|error| Fault::invalid(error.to_string()))?;
    if catalog.db.execute("INSERT OR REPLACE INTO machine_migration_receipts
        SELECT migration_id,'target_kvm',?1 FROM machine_migrations WHERE native_operation_id=?2
        AND side='target' AND state='reserved' AND decision_json IS NULL
        AND json_extract(ticket_json,'$.target.bundle_digest')=?3",
        params![record, id, bundle])? != 1 {
        return Err(Fault::invalid("target KVM reservation closed"));
    }
    Ok(serde_json::json!({}))
}

pub(crate) fn ready(catalog: &Catalog, migration: &str, boot: &str) -> Result<bool> {
    let record: Option<String> = catalog.db.query_row(
        "SELECT result FROM machine_migration_receipts WHERE migration_id=? AND step='target_kvm'", [migration], |r| r.get(0),
    ).optional()?;
    let Some(record) = record else { return Ok(false) };
    let process: Process = serde_json::from_str(&record).map_err(|error| Fault::invalid(error.to_string()))?;
    if process.boot != boot || worker::recorded_process_exited(process.pid, process.start).map_err(Fault::host_io)? {
        return Err(Fault::new("E_CAPTURE_LOST", "prepared migration KVM exited"));
    }
    Ok(true)
}

pub(crate) fn require_process(
    catalog: &Catalog, operation: &str, boot: &str, pid: i32, start: i64,
) -> Result<()> {
    let record: Option<Option<String>> = catalog.db.query_row(
        "SELECT r.result FROM machine_migrations m
         LEFT JOIN machine_migration_receipts r ON r.migration_id=m.migration_id AND r.step='target_kvm'
         WHERE m.side='target' AND m.native_operation_id=? AND json_extract(m.ticket_json,'$.mode')='live'",
        [operation], |row| row.get(0),
    ).optional()?;
    if let Some(record) = record {
        let exact = record.and_then(|raw| serde_json::from_str::<Process>(&raw).ok())
            .is_some_and(|process| process.boot == boot && process.pid == pid && process.start == start);
        if !exact {
            return Err(Fault::new("E_CAPTURE_LOST", "launch requires the exact prepared migration KVM"));
        }
    }
    Ok(())
}

impl PreparationLock {
    pub fn record(&self, pid: i32) -> io::Result<i64> {
        let process = Process {
            boot: fs::read_to_string("/proc/sys/kernel/random/boot_id")?
                .trim()
                .into(),
            pid,
            start: worker::pid_start(pid)?,
        };
        let mut temporary = tempfile::NamedTempFile::new_in(self.marker.parent().unwrap())?;
        serde_json::to_writer(&mut temporary, &process)?;
        temporary.persist(&self.marker)?;
        Ok(process.start)
    }

    pub fn clear(&self) -> io::Result<()> {
        match fs::remove_file(&self.marker) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }

    pub fn clear_process(&self, pid: i32, start: i64) -> io::Result<()> {
        if self
            .process()?
            .is_some_and(|process| process.pid == pid && process.start == start)
        {
            self.clear()?;
        }
        Ok(())
    }

    fn process(&self) -> io::Result<Option<Process>> {
        read_process(&self.marker)
    }
}

fn read_process(marker: &Path) -> io::Result<Option<Process>> {
    let file = match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(marker) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    Ok(Some(serde_json::from_reader(file.take(1024))?))
}

pub(crate) fn lookup(catalog: &Catalog, operation: &str) -> Result<Option<Preparation>> {
    let raw = catalog
        .db
        .query_row(
            "SELECT json_extract(r.result,'$.details.fenced_launch_preparation')
           FROM machine_migration_receipts r JOIN machine_migrations m USING(migration_id)
          WHERE m.side='target' AND m.native_operation_id=? AND r.step='preflight_target'",
            [operation],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten();
    raw.map(parse).transpose()
}

fn parse(raw: String) -> Result<Preparation> {
    serde_json::from_str(&raw).map_err(|error| Fault::new("E_CATALOG", error.to_string()))
}

pub(crate) fn pending(catalog: &Catalog, serve: &str, bundle: &str) -> Result<Vec<Preparation>> {
    if serve.len() != 32 || !serve.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Fault::invalid("invalid Serve identity"));
    }
    let mut q = catalog.db.prepare(
        "SELECT json_extract(r.result,'$.details.fenced_launch_preparation')
           FROM machine_migration_receipts r JOIN machine_migrations m USING(migration_id)
           JOIN machine_migration_prewarms w USING(migration_id)
          WHERE m.side='target' AND m.state IN ('reserved','importing','imported')
            AND json_extract(m.ticket_json,'$.target.bundle_digest')=?
            AND json_extract(m.ticket_json,'$.target.local_instance_id')=?
            AND r.step='preflight_target' AND w.reserved_until>unixepoch()
            AND json_type(r.result,'$.details.fenced_launch_preparation')='object'
            AND NOT EXISTS(SELECT 1 FROM operations o WHERE o.operation_id=m.native_operation_id)
            AND (SELECT NOT recovering FROM worker_state)
          ORDER BY m.rowid LIMIT ?",
    )?;
    let rows = q.query_map(params![bundle, serve, LIMIT], |row| row.get::<_, String>(0))?;
    rows.map(|row| parse(row?)).collect()
}

pub(crate) fn fence(
    catalog: &Catalog,
    boot: &str,
    bundle: &str,
    preparation: &Preparation,
) -> Result<()> {
    let host_io = |error: io::Error| Fault::new("E_HOST_IO", error.to_string());
    // A Serve that has never prepared a bootstrap may have no lock directory.
    // Any later preparer rechecks the now-aborting durable intent under its lock.
    if fs::symlink_metadata(ROOT).is_err_and(|error| error.kind() == io::ErrorKind::NotFound) {
        return Ok(());
    }
    let Some(lock) = preparation.try_lock().map_err(host_io)? else {
        return Err(crate::bulk_work::deferred());
    };
    if let Some(process) = lock.process().map_err(host_io)? {
        if process.boot == boot
            && !worker::recorded_process_exited(process.pid, process.start).map_err(host_io)?
        {
            let observed = (|| -> Result<_> {
                let (start, pidfd) = worker::observe_pid(process.pid)?;
                if start != process.start {
                    return Ok(None);
                }
                worker::verify_executable(process.pid, start, &pidfd, &catalog.bundle(bundle)?)?;
                let serve = managed::serve_id(&preparation.instance_id, &preparation.machine_name)?;
                if !worker_scope::contains_process(process.pid, &serve, &preparation.machine_name)
                    .map_err(host_io)?
                {
                    return Err(Fault::new(
                        "E_FENCE_UNPROVEN",
                        "prepared target process left its exact scope",
                    ));
                }
                Ok(Some(pidfd))
            })();
            let pidfd = match observed {
                Ok(Some(verified)) => verified,
                Ok(None) => {
                    lock.clear().map_err(host_io)?;
                    return Ok(());
                }
                // Serve may have closed its bootstrap after the first process
                // probe. Re-prove exit before classifying an identity error.
                Err(_)
                    if worker::recorded_process_exited(process.pid, process.start)
                        .map_err(host_io)? =>
                {
                    lock.clear().map_err(host_io)?;
                    return Ok(());
                }
                Err(error) => return Err(error),
            };
            let status = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    pidfd.as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0u32,
                )
            };
            if status < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH) {
                return Err(host_io(io::Error::last_os_error()));
            }
            if !worker::pid_exited(&pidfd).map_err(host_io)? {
                return Err(crate::bulk_work::wait_exit(pidfd));
            }
        }
        lock.clear().map_err(host_io)?;
    }
    Ok(())
}
