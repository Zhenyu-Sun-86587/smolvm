//! Coordinate a target boot process that has no launch permit or Guest FDs.

use crate::catalog::Catalog;
use crate::ipc::{Fault, Result};
use crate::{managed, worker, worker_scope};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::io;
use std::os::fd::AsRawFd;
use std::path::PathBuf;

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

#[derive(Deserialize, Serialize, PartialEq, Eq)]
struct Process {
    boot: String,
    pid: i32,
    start: i64,
    ready: bool,
}

fn recorded(catalog: &Catalog, operation: &str) -> Result<Option<Process>> {
    let raw: Option<String> = catalog.db.query_row(
        "SELECT r.result FROM machine_migration_receipts r JOIN machine_migrations m USING(migration_id)
         WHERE r.step='target_kvm' AND m.side='target' AND m.native_operation_id=?",
        [operation], |r| r.get(0),
    ).optional()?;
    raw.map(|raw| serde_json::from_str(&raw).map_err(|error| Fault::invalid(error.to_string()))).transpose()
}

pub(crate) fn confirm(catalog: &Catalog, request: &crate::ipc::Request, boot: &str) -> Result<serde_json::Value> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Acknowledgement { pid: i32, ready: bool }

    let (id, digest) = request.operation()?;
    let (_, bundle, expected) = request.scope()?;
    let plan = lookup(catalog, id)?.ok_or_else(|| Fault::invalid("no prepared migration target"))?;
    if plan.request_digest != digest || plan.instance_id != expected.instance_id ||
        Some(&plan.incarnation_id) != expected.incarnation_id.as_ref() || plan.execution_epoch != expected.execution_epoch {
        return Err(Fault::invalid("incoming KVM confirmation differs from the exact target"));
    }
    let Acknowledgement { pid, ready } = request.payload()?;
    let serve = managed::serve_id(&plan.instance_id, &plan.machine_name)?;
    let (start, pidfd) = worker::observe_pid(pid)?;
    worker::verify_executable(pid, start, &pidfd, &catalog.bundle(bundle)?)?;
    if !worker_scope::contains_process(pid, &serve, &plan.machine_name).map_err(Fault::host_io)? {
        return Err(Fault::invalid("prepared KVM has left its scope"));
    }
    let mut process = Process { boot: boot.into(), pid, start, ready: false };
    if let Some(mut prior) = recorded(catalog, id)? {
        process.ready = prior.ready || ready;
        prior.ready = process.ready;
        if prior != process {
            return Err(Fault::conflict("another process already owns this KVM preparation"));
        }
    } else if ready {
        return Err(Fault::invalid("incoming KVM was never claimed"));
    }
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

pub(crate) fn ready(catalog: &Catalog, operation: &str, boot: &str) -> Result<bool> {
    let Some(process) = recorded(catalog, operation)? else { return Ok(false) };
    if process.boot != boot || worker::recorded_process_exited(process.pid, process.start).map_err(Fault::host_io)? {
        return Err(Fault::new("E_CAPTURE_LOST", "prepared migration KVM exited"));
    }
    Ok(process.ready)
}

pub(crate) fn unpublished_executions(catalog: &Catalog) -> Result<Vec<String>> {
    catalog.query_vec(
        "SELECT e.incarnation_id FROM machine_migrations m
         JOIN operations o ON o.operation_id=m.native_operation_id AND o.request_digest=m.ticket_digest
         JOIN managed_launches l ON l.operation_id=o.operation_id
         JOIN executions e ON e.incarnation_id=l.incarnation_id AND e.last_operation_id=o.operation_id
         JOIN instance_bindings b ON b.route_id=e.route_id AND b.instance_id=e.instance_id
            AND b.execution_epoch=e.execution_epoch AND b.active_operation_id=o.operation_id
         JOIN machine_migration_receipts k ON k.migration_id=m.migration_id AND k.step='target_kvm'
         WHERE m.side='target' AND m.state='imported' AND m.decision_json IS NULL
            AND json_extract(m.ticket_json,'$.mode')='live'
            AND json_extract(m.ticket_json,'$.target.bundle_digest')=e.bundle_digest
            AND json_extract(m.ticket_json,'$.target.execution.instance_id')=e.instance_id
            AND json_extract(m.ticket_json,'$.target.execution.incarnation_id')=e.incarnation_id
            AND json_extract(m.ticket_json,'$.target.execution.execution_epoch')=e.execution_epoch
            AND NOT EXISTS (SELECT 1 FROM machine_migration_receipts r
                            WHERE r.migration_id=m.migration_id AND r.step='prepare_target')
            AND NOT EXISTS (SELECT 1 FROM target_activations a
                            WHERE a.operation_id=o.operation_id AND a.decision='commit')
            AND o.kind='restore_target' AND o.phase='NEW' AND o.expected_incarnation_id IS NULL
            AND o.instance_id=m.instance_id AND o.instance_id=e.instance_id
            AND o.route_id=e.route_id AND o.bundle_digest=e.bundle_digest
            AND o.expected_execution_epoch+1=e.execution_epoch
            AND (b.incarnation_id=e.incarnation_id OR (e.phase='exited' AND b.incarnation_id IS NULL))
            AND json_extract(k.result,'$.ready')=1 AND json_extract(k.result,'$.boot')=e.host_boot_id
            AND json_extract(k.result,'$.pid')=e.pid AND json_extract(k.result,'$.start')=e.pid_start_time",
        [],
        |row| row.get(0),
    )
}

pub(crate) fn require_process(
    catalog: &Catalog, operation: &str, boot: &str, pid: i32, start: i64,
) -> Result<()> {
    if catalog.exists(
        "SELECT EXISTS(SELECT 1 FROM machine_migrations WHERE side='target'
         AND native_operation_id=? AND json_extract(ticket_json,'$.mode')='live')",
        [operation],
    )? && recorded(catalog, operation)?.is_none_or(|p| !p.ready || p.boot != boot || p.pid != pid || p.start != start) {
        return Err(Fault::new("E_CAPTURE_LOST", "launch requires the exact prepared migration KVM"));
    }
    Ok(())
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
    catalog: &Catalog, boot: &str, bundle: &str, preparation: &Preparation,
) -> Result<()> {
    let Some(process) = recorded(catalog, &preparation.operation_id)? else { return Ok(()) };
    let exited = || worker::recorded_process_exited(process.pid, process.start).map_err(Fault::host_io);
    // Registered executions are fenced by the ordinary target abort, which
    // closes TAP, relay and writer authority before it retires the VMM.
    if process.boot != boot || exited()? || catalog.exists(
        "SELECT EXISTS(SELECT 1 FROM executions WHERE incarnation_id=? AND host_boot_id=?
             AND pid=? AND pid_start_time=? AND phase<>'exited')",
        params![preparation.incarnation_id, boot, process.pid, process.start],
    )? {
        return Ok(());
    }
    let pidfd = match worker::observe_pid(process.pid) {
        Ok((start, pidfd)) if start == process.start => pidfd,
        Ok(_) => return Ok(()),
        Err(_) if exited()? => return Ok(()),
        Err(error) => return Err(error),
    };
    let verify = || -> Result<()> {
        worker::verify_executable(process.pid, process.start, &pidfd, &catalog.bundle(bundle)?)?;
        let serve = managed::serve_id(&preparation.instance_id, &preparation.machine_name)?;
        if !worker_scope::contains_process(process.pid, &serve, &preparation.machine_name).map_err(Fault::host_io)? {
            return Err(Fault::new("E_FENCE_UNPROVEN", "prepared target process left its exact scope"));
        }
        Ok(())
    };
    if let Err(error) = verify() {
        return if exited()? { Ok(()) } else { Err(error) };
    }
    let status = unsafe {
        libc::syscall(libc::SYS_pidfd_send_signal, pidfd.as_raw_fd(), libc::SIGKILL,
                      std::ptr::null::<libc::siginfo_t>(), 0u32)
    };
    if status < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(Fault::host_io(error));
        }
    }
    if !worker::pid_exited(&pidfd).map_err(Fault::host_io)? {
        return Err(crate::bulk_work::wait_exit(pidfd));
    }
    Ok(())
}
