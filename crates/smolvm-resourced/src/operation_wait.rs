//! Bounded notifications about durable operation rows. The caller still has
//! to query and verify the corresponding receipt after a notification.

use crate::catalog::Catalog;
use crate::ipc::{self, Fault, Request, Result, PROTOCOL};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use socket2::Socket;
use std::io;
use std::time::{Duration, Instant};

pub(crate) const METHOD: &str = "WaitOperationChange";
const MAX_WAITERS: usize = 32;
const WAIT_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    operation_id: String,
    instance_id: String,
    after_revision: i64,
    after_migration_cursor: Option<String>,
    after_fork: Option<ForkChange>,
    after_access: Option<AccessChange>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ForkChange {
    source_released: bool,
    settled_children: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccessChange {
    principal: String,
    wake_stage: String,
}

fn absent() -> Fault {
    Fault::new("E_NOT_FOUND", "no operation in this Worker binding")
}

pub(crate) fn migration_cursor(
    catalog: &Catalog,
    bundle: &str,
    instance: &str,
    operation: &str,
) -> Result<String> {
    // Migration prepare can be pending before its operation row exists. The
    // reserved migration row scopes the other linked stages to the same side.
    let fields = catalog
        .db
        .query_row(
            "SELECT m.state, o.phase, o.revision, f.stage, p.revision, a.revision, b.phase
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
            params![
                bundle,
                operation,
                instance,
                crate::managed::key(operation, "bucket-boundary", 0)
            ],
            |r| {
                Ok(json!([
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                ]))
            },
        )
        .optional()?
        .ok_or_else(absent)?;
    Ok(format!("sha256:{:x}", Sha256::digest(fields.to_string())))
}

struct Waiter {
    socket: Socket,
    request_id: String,
    bundle: String,
    change: Change,
    deadline: Instant,
}

impl Waiter {
    fn changed(&self, catalog: &Catalog) -> Result<bool> {
        let input = &self.change;
        if let Some(access) = &input.after_access {
            let (revision, stage): (i64, String) = catalog.db.query_row(
                "SELECT p.revision,COALESCE(d.stage,'') FROM lifecycle_protections p
                 JOIN lifecycle_policies life ON life.instance_id=p.instance_id
                 LEFT JOIN lifecycle_decisions d ON d.id=p.wake_operation
                 WHERE p.instance_id=? AND p.id=? AND p.principal=? AND life.bundle_digest=?",
                params![input.instance_id,input.operation_id,access.principal,self.bundle],
                |row| Ok((row.get(0)?, row.get(1)?)),
            ).optional()?.ok_or_else(absent)?;
            return Ok(revision != input.after_revision || stage != access.wake_stage);
        }
        if let Some(cursor) = &input.after_migration_cursor {
            return Ok(migration_cursor(
                catalog,
                &self.bundle,
                &input.instance_id,
                &input.operation_id,
            )? != *cursor);
        }
        let revision: i64 = catalog
            .db
            .query_row(
                "SELECT revision FROM operations WHERE operation_id=? AND instance_id=?
                 AND route_id='deep' AND bundle_digest=?",
                params![input.operation_id, input.instance_id, self.bundle],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(absent)?;
        if revision > input.after_revision {
            return Ok(true);
        }
        let Some(fork) = &input.after_fork else {
            return Ok(false);
        };
        let (released, settled): (bool, i64) = catalog.db.query_row(
            "SELECT f.source_released, (
                 SELECT count(*) FROM managed_fork_children AS c
                 LEFT JOIN operations AS o ON o.operation_id=c.operation_id
                 WHERE c.batch_id=f.operation_id AND (o.phase IN ('COMPLETED','ABORTED')
                      OR o.operation_id IS NULL AND (c.cancelled OR c.capture_lost OR c.admission_error IS NOT NULL))
             ) FROM managed_fork_batches AS f WHERE f.operation_id=?",
            [&input.operation_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).optional()?.ok_or_else(absent)?;
        Ok(released != fork.source_released || settled != fork.settled_children)
    }

    fn reply(&self, changed: Result<bool>) -> io::Result<()> {
        let response = match changed {
            Ok(changed) => json!({"protocol": PROTOCOL, "request_id": self.request_id,
                                  "result": {"changed": changed}}),
            Err(fault) => fault.response(Some(&self.request_id)),
        };
        ipc::send(&self.socket, response.to_string().as_bytes())
    }
}

#[derive(Default)]
pub(crate) struct Waiters(Vec<Waiter>);

impl Waiters {
    pub(crate) fn add(
        &mut self,
        catalog: &Catalog,
        socket: Socket,
        request: Request,
        no_descriptors: bool,
        admin: bool,
    ) -> io::Result<()> {
        let validated = (|| -> Result<_> {
            request.check()?;
            if !admin {
                return Err(Fault::new("E_PERMISSION_DENIED", "operation wait needs the Worker administrator"));
            }
            let change: Change = request.payload()?;
            let valid_revision = match &change.after_migration_cursor {
                None => change.after_revision > 0,
                Some(cursor) => change.after_revision == 0 && change.after_fork.is_none() && ipc::valid_digest(cursor),
            };
            if !no_descriptors
                || !request.fd_table.is_empty()
                || request.route_id.as_deref() != Some("deep")
                || !ipc::valid_id(&change.instance_id)
                || !ipc::valid_id(&change.operation_id)
                || !valid_revision
                || change.after_fork.as_ref().is_some_and(|f| !(0..=32).contains(&f.settled_children))
                || change.after_access.as_ref().is_some_and(|access| !ipc::valid_id(&access.principal)
                    || access.wake_stage.len() > 32 || change.after_fork.is_some()
                    || change.after_migration_cursor.is_some())
            {
                return Err(Fault::invalid("invalid operation wait scope"));
            }
            let bundle = request.bundle_digest.clone()
                .ok_or_else(|| Fault::invalid("operation wait requires a Bundle"))?;
            if self.0.len() >= MAX_WAITERS {
                return Err(Fault::new("E_OPERATION_WAIT_BUSY", "operation wait capacity exhausted"));
            }
            Ok((change, bundle))
        })();
        let (change, bundle) = match validated {
            Ok(value) => value,
            Err(fault) => {
                return ipc::send(&socket, fault.response(Some(&request.request_id)).to_string().as_bytes());
            }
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
            Ok(false) => self.0.push(waiter),
            result => waiter.reply(result)?,
        }
        Ok(())
    }

    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.0.iter().map(|waiter| waiter.deadline).min()
    }

    pub(crate) fn progress(&mut self, catalog: &Catalog, changed: bool) {
        let now = Instant::now();
        self.0.retain(|waiter| {
            if !changed && now < waiter.deadline {
                return true;
            }
            match waiter.changed(catalog) {
                Ok(false) if now < waiter.deadline => true,
                result => {
                    // Timeout and disconnected observers cannot block the Worker.
                    let _ = waiter.reply(result);
                    false
                }
            }
        });
    }
}
