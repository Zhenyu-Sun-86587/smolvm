//! Bounded notifications about durable operation rows. The caller still has
//! to query and verify the corresponding receipt after a notification.

use crate::catalog::Catalog;
use crate::ipc::{self, Fault, Request, Result, PROTOCOL};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use socket2::Socket;
use std::collections::{HashMap, HashSet};
use std::io;
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub(crate) const METHOD: &str = "WaitOperationChange";
const MAX_WAITERS: usize = 32;
const WAIT_TIMEOUT: Duration = Duration::from_millis(500);

ipc::wire_payload! {
    struct Change {
        operation_id: String, instance_id: String, after_revision: i64,
        after_migration_cursor: Option<String>, after_fork: Option<ForkChange>, after_access: Option<AccessChange>,
    }
    struct ForkChange { source_released: bool, settled_children: i64 }
    struct AccessChange { principal: String, wake_stage: String }
}

fn absent() -> Fault {
    Fault::new("E_NOT_FOUND", "no operation in this Worker binding")
}

fn boundary_attempt(operation: &str) -> String {
    crate::managed::key(operation, "bucket-boundary", 0)
}

pub(crate) fn migration_cursor(catalog: &Catalog, bundle: &str, instance: &str, operation: &str) -> Result<String> {
    // A migration can have a reserved side before its native operation exists.
    let fields: String = catalog.db.query_row(
            "SELECT json_array(m.state, o.phase, o.revision, f.stage, p.revision, a.revision, b.phase,
                (SELECT result FROM machine_migration_receipts WHERE migration_id=m.migration_id AND step='target_kvm'))
             FROM machine_migrations m
             LEFT JOIN operations o ON o.operation_id=m.native_operation_id
                AND o.instance_id=m.instance_id AND o.route_id='deep' AND o.bundle_digest=?1
             LEFT JOIN managed_fork_batches f ON f.operation_id=o.operation_id
             LEFT JOIN statepoints p ON p.operation_id=o.operation_id
             LEFT JOIN target_activations a ON a.operation_id=o.operation_id
             LEFT JOIN bucket_storage_attempts b ON b.attempt_id=?4
                AND b.instance_id=m.instance_id AND b.bundle_digest=?1
             WHERE m.native_operation_id=?2 AND m.instance_id=?3
                AND json_extract(m.ticket_json,'$.'||m.side||'.bundle_digest')=?1",
            params![bundle, operation, instance, boundary_attempt(operation)], |r| r.get(0),
    ).optional()?.ok_or_else(absent)?;
    Ok(ipc::sha256_digest(fields.as_bytes()))
}

// Map the SQLite row touched by a writer to the public wait keys it affects.
const DEPENDENTS: &[(&str, &str)] = &[
    ("operations", "SELECT operation_id FROM operations WHERE rowid=?1 UNION ALL SELECT batch_id FROM managed_fork_children WHERE operation_id=(SELECT operation_id FROM operations WHERE rowid=?1)"),
    ("managed_fork_batches", "SELECT operation_id FROM managed_fork_batches WHERE rowid=?"),
    ("managed_fork_children", "SELECT batch_id FROM managed_fork_children WHERE rowid=?"),
    ("statepoints", "SELECT operation_id FROM statepoints WHERE rowid=?"),
    ("target_activations", "SELECT operation_id FROM target_activations WHERE rowid=?"),
    ("machine_migrations", "SELECT native_operation_id FROM machine_migrations WHERE rowid=?"),
    ("machine_migration_receipts", "SELECT m.native_operation_id FROM machine_migration_receipts r JOIN machine_migrations m USING(migration_id) WHERE r.rowid=?"),
    ("bucket_storage_attempts", "SELECT 'bucket/'||attempt_id FROM bucket_storage_attempts WHERE rowid=?"),
    ("lifecycle_protections", "SELECT 'access/'||?"),
    ("lifecycle_decisions", "SELECT 'access/'||p.rowid FROM lifecycle_decisions d JOIN lifecycle_protections p ON p.instance_id=d.instance_id AND p.wake_operation=d.id WHERE d.rowid=?"),
];

pub(crate) type Keys = HashSet<(Option<usize>, i64)>;
#[derive(Default, Clone)]
pub(crate) struct Changes(Arc<Mutex<Keys>>);

impl Changes {
    pub(crate) fn install(db: &mut Connection) -> rusqlite::Result<Self> {
        let changes = Self::default();
        let pending = changes.clone();
        db.update_hook(Some(move |_, _: &str, table: &str, row| {
            // Only the committed reader resolves the indexed row and its dependents.
            let index = DEPENDENTS.iter().position(|(name, _)| *name == table);
            pending.0.lock().unwrap().insert((index, if index.is_some() { row } else { 0 }));
        }))?;
        Ok(changes)
    }

    pub(crate) fn take(&self) -> Keys { std::mem::take(&mut *self.0.lock().unwrap()) }
}

/// Only committed request and terminal operation rows can unblock a waiting access.
pub(crate) fn waking_instances(catalog: &Catalog, keys: &Keys) -> Result<HashSet<String>> {
    let mut ids = HashSet::new();
    for &(index, row) in keys {
        let sql = match index.map(|i| DEPENDENTS[i].0) {
            Some("lifecycle_protections") => "SELECT instance_id FROM lifecycle_protections WHERE rowid=? AND kind='wake' AND state='pending'",
            Some("operations") => "SELECT o.instance_id FROM operations o WHERE o.rowid=? AND o.phase IN ('COMPLETED','ABORTED')
                AND EXISTS (SELECT 1 FROM lifecycle_protections p WHERE p.instance_id=o.instance_id AND p.kind='wake' AND p.state='pending')",
            _ => continue,
        };
        if let Some(id) = catalog.db.prepare_cached(sql)?.query_row([row], |r| r.get(0)).optional()? {
            ids.insert(id);
        }
    }
    Ok(ids)
}

struct Waiter {
    socket: Socket,
    request_id: String,
    bundle: String,
    change: Change,
    deadline: Instant,
}

impl Waiter {
    fn changed(&self, catalog: &Catalog) -> Result<(String, Option<Value>)> {
        let c = &self.change;
        let scope = params![c.operation_id, c.instance_id, self.bundle];
        if let Some(access) = &c.after_access {
            let (row, rev, stage): (i64, i64, String) = catalog.db.query_row(
                "SELECT p.rowid,p.revision,COALESCE(d.stage,'') FROM lifecycle_protections p
                 JOIN lifecycle_policies life ON life.instance_id=p.instance_id
                 LEFT JOIN lifecycle_decisions d ON d.id=p.wake_operation
                 WHERE p.id=? AND p.instance_id=? AND life.bundle_digest=? AND p.principal=?",
                params![c.operation_id,c.instance_id,self.bundle,access.principal], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)),
            ).optional()?.ok_or_else(absent)?;
            return Ok((format!("access/{row}"), (rev != c.after_revision || stage != access.wake_stage)
                .then(|| json!({"revision":rev,"wake_stage":stage}))));
        }
        if let Some(cursor) = &c.after_migration_cursor {
            let current = migration_cursor(catalog, &self.bundle, &c.instance_id, &c.operation_id)?;
            return Ok((format!("bucket/{}", boundary_attempt(&c.operation_id)), (current != *cursor).then(|| json!({"migration_cursor":current}))));
        }
        let revision: i64 = catalog.db.query_row(
            "SELECT revision FROM operations WHERE operation_id=? AND instance_id=? AND route_id='deep' AND bundle_digest=?",
            scope, |r| r.get(0),
        ).optional()?.ok_or_else(absent)?;
        let Some(fork) = c.after_fork.as_ref().filter(|_| revision <= c.after_revision) else {
            return Ok((c.operation_id.clone(), (revision > c.after_revision).then(|| json!({"revision":revision}))));
        };
        let (released, settled): (bool, i64) = catalog.db.query_row(
            "SELECT f.source_released, (SELECT count(*) FROM managed_fork_children c
                LEFT JOIN operations o ON o.operation_id=c.operation_id WHERE c.batch_id=f.operation_id
                AND (o.phase IN ('COMPLETED','ABORTED') OR o.operation_id IS NULL AND
                     (c.cancelled OR c.capture_lost OR c.admission_error IS NOT NULL)))
             FROM managed_fork_batches f WHERE f.operation_id=?", [&c.operation_id], |r| Ok((r.get(0)?,r.get(1)?)),
        ).optional()?.ok_or_else(absent)?;
        Ok((c.operation_id.clone(), (released != fork.source_released || settled != fork.settled_children)
            .then(|| json!({"revision":revision,"source_released":released,"settled_children":settled}))))
    }

    fn reply(&self, changed: Result<(String,Option<Value>)>) -> io::Result<()> {
        let response = match changed {
            Ok((_,observed)) => json!({"protocol": PROTOCOL, "request_id": self.request_id,
                                   "result": {"changed":observed.is_some(), "observed":observed}}),
            Err(fault) => fault.response(Some(&self.request_id)),
        };
        ipc::send(&self.socket, response.to_string().as_bytes())
    }
}

#[derive(Default)]
pub(crate) struct Waiters(HashMap<String, Vec<Waiter>>);

impl Waiters {
    pub(crate) fn add(&mut self, catalog: &Catalog, socket: Socket, request: Request, bundle: String) -> io::Result<()> {
        let validated = (|| -> Result<_> {
            let change: Change = request.payload()?;
            let valid_revision = match &change.after_migration_cursor {
                None => change.after_revision > 0,
                Some(cursor) => change.after_revision == 0 && change.after_fork.is_none() && ipc::valid_digest(cursor),
            };
            if !ipc::valid_id(&change.instance_id)
                || !ipc::valid_id(&change.operation_id)
                || !valid_revision
                || change.after_fork.as_ref().is_some_and(|f| !(0..=32).contains(&f.settled_children))
                || change.after_access.as_ref().is_some_and(|access| !ipc::valid_id(&access.principal)
                    || access.wake_stage.len() > 32 || change.after_fork.is_some()
                    || change.after_migration_cursor.is_some())
            {
                return Err(Fault::invalid("invalid operation wait scope"));
            }
            if self.0.values().map(Vec::len).sum::<usize>() >= MAX_WAITERS {
                return Err(Fault::new("E_OPERATION_WAIT_BUSY", "operation wait capacity exhausted"));
            }
            Ok(change)
        })();
        let change = match validated {
            Ok(value) => value,
            Err(fault) => return ipc::send(&socket, fault.response(Some(&request.request_id)).to_string().as_bytes()),
        };
        socket.set_nonblocking(true)?;
        let waiter = Waiter {
            socket,
            request_id: request.request_id,
            bundle,
            change,
            deadline: Instant::now() + WAIT_TIMEOUT,
        };
        match waiter.changed(catalog) {
            Ok((key,None)) => self.0.entry(key).or_default().push(waiter),
            result => waiter.reply(result)?,
        }
        Ok(())
    }

    pub(crate) fn poll(&self, pending: &mut Vec<libc::pollfd>) -> Option<Instant> {
        self.0.values().flatten().map(|w| {
            pending.push(libc::pollfd { fd: w.socket.as_raw_fd(), events: 0, revents: 0 });
            w.deadline
        }).min()
    }

    pub(crate) fn reap(&mut self, catalog: &Catalog, polled: &[libc::pollfd]) {
        let now = Instant::now();
        self.0.retain(|_, group| {
            group.retain(|w| {
                if polled.iter().any(|p| p.fd == w.socket.as_raw_fd() && p.revents != 0) { return false }
                if w.deadline > now { return true }
                let _ = w.reply(w.changed(catalog));
                false
            });
            !group.is_empty()
        });
    }

    pub(crate) fn progress(&mut self, catalog: &Catalog, keys: Keys) -> Result<()> {
        if self.0.is_empty() { return Ok(()) }
        let mut affected = HashSet::new();
        for (index, row) in keys {
            if let Some(index) = index {
                let mut stmt = catalog.db.prepare_cached(DEPENDENTS[index].1)?;
                for key in stmt.query_map([row], |r| r.get::<_, String>(0))? {
                    let key = key?;
                    // A native operation and its Bucket attempt feed the same migration cursor.
                    if !key.contains('/') { affected.insert(format!("bucket/{}", boundary_attempt(&key))); }
                    affected.insert(key);
                }
            }
        }
        for key in affected {
            if let Some(group) = self.0.get_mut(&key) {
                group.retain(|w| match w.changed(catalog) {
                    Ok((_,None)) => true,
                    result => { let _ = w.reply(result); false }
                });
                if group.is_empty() { self.0.remove(&key); }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
