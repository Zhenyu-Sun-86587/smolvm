//! A single Worker actor journals each transition before it submits native work.
use super::*;
use crate::catalog::Operation;
use crate::native_control::Endpoint;
use pressure::Level;
use std::cmp::Reverse;
use std::fs;

#[derive(Default)]
pub(crate) struct Controller {
    cache_reclaim: pressure::CacheReclaim,
    ksm: pressure::KsmMonitor,
    last_scan: i64,
    last_level: Level,
}
impl Controller {
    pub(crate) fn pause_ksm(&mut self, db: &Connection) -> Result<()> { self.ksm.pause(db) }
    pub(crate) fn ksm_status(&self, enabled: bool) -> String { self.ksm.status(enabled) }
}
struct Machine {
    expected: Expected,
    bundle: String,
    active: Option<String>,
    rev: i64,
    policy: Policy,
    seq: i64,
    idle: Option<i64>,
    grace: i64,
    freeze: Option<i64>,
    freeze_session: Option<u32>,
    next: i64,
}
impl Machine {
    fn load(c: &Catalog, id: &str) -> Result<Self> {
        let (rev, policy) = row_policy(&c.db, id)?;
        Ok(c.db.query_row("SELECT p.bundle_digest,b.incarnation_id,coalesce(b.execution_epoch,0),b.active_operation_id,
            p.activity_seq,p.idle_since,p.grace_until,p.freeze_seq,p.next_attempt,p.freeze_session FROM lifecycle_policies p LEFT JOIN instance_bindings b ON b.instance_id=p.instance_id AND b.route_id='deep'
            WHERE p.instance_id=?",[id],|r|Ok(Self{expected:Expected{instance_id:id.into(),incarnation_id:r.get(1)?,execution_epoch:r.get(2)?},
                bundle:r.get(0)?,active:r.get(3)?,rev,policy,seq:r.get(4)?,idle:r.get(5)?,grace:r.get(6)?,freeze:r.get(7)?,next:r.get(8)?,freeze_session:r.get(9)?}))?)
    }
    fn demand(&self, db: &Connection) -> Result<bool> {
        Ok(db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_protections WHERE instance_id=? AND (kind='wake' AND state='pending'
            OR incarnation_id=? AND kind='hold' AND state IN ('active','suspect')))",params![self.expected.instance_id,self.expected.incarnation_id],|r|r.get(0))?)
    }
    fn saved(&self, db: &Connection) -> Result<Option<String>> {
        crate::statepoint_catalog::retained_statepoint(
            db,
            "deep",
            &self.expected.instance_id,
            self.expected.execution_epoch,
        )
    }
    fn name(&self, db: &Connection) -> Result<String> {
        Ok(db.query_row("SELECT l.machine_name FROM managed_launches l JOIN operations o USING(operation_id) WHERE o.instance_id=? AND o.phase='COMPLETED'
            ORDER BY o.expected_execution_epoch DESC LIMIT 1",[&self.expected.instance_id],|r|r.get(0))?)
    }
}
struct Observation {
    power: String,
    gate: Option<u32>,
    blockers: Vec<String>,
}

pub(crate) fn is_pressure_stop(db: &Connection, operation: &str) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM lifecycle_decisions WHERE id=? AND kind='stop' AND origin='pressure')",
        [operation], |row| row.get(0),
    )?)
}

pub(crate) fn pressure_stop_reason(db: &Connection, expected: &Expected) -> Result<Option<&'static str>> {
    if expected.incarnation_id.is_some() {
        return Ok(None);
    }
    let evicted: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM lifecycle_decisions d JOIN operations o ON o.operation_id=d.id
         JOIN native_stop_commits s USING(operation_id) JOIN executions e ON e.incarnation_id=d.incarnation_id
         WHERE d.instance_id=?1 AND d.epoch=?2 AND d.kind='stop' AND d.origin='pressure'
           AND o.kind='stop' AND o.phase='COMPLETED' AND e.phase='exited')",
        params![expected.instance_id, expected.execution_epoch], |row| row.get(0),
    )?;
    Ok(evicted.then_some("oom_pressure_evicted"))
}

// Take this snapshot inside the stop's immediate transaction. The operation
// slot then excludes any new access or lease until the stop has reconciled.
pub(crate) fn verify_pressure_stop(tx: &Transaction<'_>, operation: &str) -> Result<()> {
    let allowed: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM lifecycle_decisions d JOIN lifecycle_policies p USING(instance_id)
          JOIN operations o ON o.operation_id=d.id AND o.kind='stop' AND o.phase='NEW'
          JOIN instance_bindings b ON b.route_id=o.route_id AND b.instance_id=d.instance_id
          WHERE d.id=?1 AND d.kind='stop' AND d.origin='pressure' AND d.stage='dispatching'
            AND b.active_operation_id=d.id AND b.execution_epoch=d.epoch AND b.incarnation_id=d.incarnation_id
            AND p.revision=d.policy_revision AND p.activity_seq=d.activity_seq
            AND json_extract(p.policy_json,'$.keep_running')=0
            AND json_extract(p.policy_json,'$.pressure_reclaim')='idle_only'
            AND EXISTS(SELECT 1 FROM managed_launches l WHERE l.incarnation_id=d.incarnation_id)
            AND NOT EXISTS(SELECT 1 FROM lifecycle_protections l WHERE l.instance_id=d.instance_id
              AND ((l.kind='wake' AND l.state='pending') OR (l.incarnation_id=d.incarnation_id
                AND l.kind IN ('hold','lease') AND l.state IN ('active','suspect'))))
            AND (SELECT count(*) FROM lifecycle_reports r WHERE r.instance_id=d.instance_id
              AND r.incarnation_id=d.incarnation_id AND r.busy_json='[]'
              AND (r.valid_until>=?2 OR (r.collector='guest' AND p.freeze_seq=p.activity_seq
                AND p.freeze_session IS NOT NULL AND d.disposition='STANDBY')))=3)",
        params![operation, monotonic()?], |row| row.get(0),
    )?;
    if !allowed {
        return Err(conflict("a protected or changed execution cannot be evicted"));
    }
    Ok(())
}

fn idle_deadlines(m: &Machine, observed: &Observation, since: i64) -> (Option<i64>, Option<i64>) {
    if !observed.blockers.is_empty() || !matches!(observed.power.as_str(), "RUNNING" | "STANDBY") {
        return (None, None);
    }
    let deadline = |seconds| (since + i64::from(seconds) * 1000).max(m.grace).max(m.next);
    let standby = (m.policy.auto_standby && observed.power == "RUNNING")
        .then(|| deadline(m.policy.standby_after_seconds));
    let hibernate = m
        .policy
        .auto_hibernate
        .then(|| deadline(m.policy.hibernate_after_seconds));
    (standby, hibernate)
}

fn can_save(db: &Connection, expected: &Expected, unreserved_bytes: u64) -> Result<bool> {
    let memory: Option<u32> = db
        .query_row(
            "SELECT memory_mib FROM managed_launches WHERE incarnation_id=?
             AND coalesce(json_extract(spec_json,'$.live_compute_growth'),0)=0",
            [&expected.incarnation_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(memory.is_some_and(|mib| unreserved_bytes >= crate::admission::capture_storage(mib.into())))
}

fn next_action(
    c: &Catalog,
    m: &Machine,
    observed: &Observation,
    now: i64,
) -> Result<Option<Value>> {
    if let Some(d) = pending(&c.db, &m.expected.instance_id)? {
        if d.stage == "queued"
            && (decision_changed(m, &d, observed)
                || d.origin == "wake" && !m.demand(&c.db)?
                || d.kind == "hibernate"
                    && !can_save(
                        &c.db,
                        &m.expected,
                        crate::admission::unreserved_storage(&c.db)?,
                    )?)
        {
            return Ok(None);
        }
        return Ok(Some(
            json!({"kind":d.kind,"origin":d.origin,"eligible_after_ms":0}),
        ));
    }
    let (standby, hibernate) = idle_deadlines(m, observed, m.idle.unwrap_or(now));
    let save_available = hibernate.is_some()
        && can_save(
            &c.db,
            &m.expected,
            crate::admission::unreserved_storage(&c.db)?,
        )?;
    let hibernate_due = hibernate.is_some_and(|deadline| deadline <= now);
    let next = if hibernate_due {
        hibernate
            .filter(|_| save_available)
            .map(|deadline| (deadline, "hibernate"))
    } else {
        [
            standby.map(|deadline| (deadline, "standby")),
            hibernate
                .filter(|_| save_available)
                .map(|deadline| (deadline, "hibernate")),
        ]
        .into_iter()
        .flatten()
        .min()
    };
    Ok(next.map(|(deadline,kind)| json!({"kind":kind,"origin":"idle","eligible_after_ms":deadline.saturating_sub(now).max(0)})))
}

fn observe(c: &Catalog, m: &Machine, boot: &str, now: i64) -> Result<Observation> {
    let mut blockers = Vec::new();
    let id = &m.expected.instance_id;
    let mut gate = None;
    let power = if let Some(inc) = m.expected.incarnation_id.as_deref() {
        if m.active.is_some() && crate::managed_fork::source_is_pivoting(&c.db, "deep", id, inc)? {
            "HELD".into()
        } else {
            let result = Endpoint::load(&c.db, inc, boot).and_then(|ep| ep.inventory());
            match result {
                Ok(inv) => {
                    if !inv.measured_helper || inv.standby_blocker.is_some() {
                        blockers.push(
                            inv.standby_blocker
                                .unwrap_or_else(|| "Guest helper unavailable".into()),
                        )
                    }
                    if inv.source_disposition == "STANDBY" && inv.guest_gate == "parked" {
                        let pinned:bool=c.db.query_row("SELECT EXISTS(SELECT 1 FROM native_standby s JOIN native_transitions n USING(operation_id)
                            WHERE s.incarnation_id=? AND n.mode='managed' AND n.session=? AND n.stage='complete')",params![inc,inv.last_session],|r|r.get(0))?;
                        if pinned {
                            gate = Some(inv.last_session)
                        }
                    }
                    inv.source_disposition
                }
                Err(_) => {
                    blockers.push("unknown:native_inventory".into());
                    "UNKNOWN".into()
                }
            }
        }
    } else if pressure_stop_reason(&c.db, &m.expected)?.is_some() {
        "STOPPED".into()
    } else if m.saved(&c.db)?.is_some() {
        "HIBERNATED".into()
    } else {
        "STOPPED".into()
    };
    if m.policy.keep_running {
        blockers.push("keep_running".into())
    }
    if m.active.is_some() {
        blockers.push("operation_in_progress".into())
    }
    blockers.extend(c.query_vec(
        "SELECT kind||':'||reason FROM lifecycle_protections WHERE instance_id=?
         AND ((kind='wake' AND state='pending') OR (incarnation_id=? AND state IN ('active','suspect') AND (kind='hold' OR kind='lease' AND ?))) ORDER BY id",
        params![id, m.expected.incarnation_id, m.policy.activity.protect_running_leases],
        |r| r.get::<_, String>(0),
    )?);
    for collector in COLLECTORS {
        let report:Option<(i64,String)>=c.db.query_row("SELECT valid_until,busy_json FROM lifecycle_reports WHERE instance_id=? AND collector=? AND incarnation_id=?",
            params![id,collector,m.expected.incarnation_id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        let controlled = collector == "guest"
            && gate.is_some()
            && gate == m.freeze_session
            && m.freeze == Some(m.seq);
        match report {
            Some((expires, reasons)) if expires >= now || controlled => {
                for reason in serde_json::from_str::<Vec<String>>(&reasons).map_err(invalid)? {
                    blockers.push(format!("{collector}:{reason}"))
                }
            }
            _ => blockers.push(format!("unknown:{collector}")),
        }
    }
    if power == "STANDBY" && gate.is_none() {
        blockers.push("unknown:standby_hold".into())
    }
    Ok(Observation {
        power,
        gate,
        blockers,
    })
}

pub(super) fn status(c: &Catalog, expected: &Expected) -> Result<Value> {
    let m = Machine::load(c, &expected.instance_id)?;
    let boot: String =
        c.db.query_row("SELECT host_boot_id FROM worker_state", [], |r| r.get(0))?;
    let now = monotonic()?;
    let o = observe(c, &m, &boot, now)?;
    let next = next_action(c, &m, &o, now)?;
    let generation = collector_generation(&c.db, expected.incarnation_id.as_deref())?;
    let decision:Option<Value>=c.db.query_row("SELECT id,kind,origin,stage,error,start_memory,end_memory,created_at,finished_at FROM lifecycle_decisions
        WHERE instance_id=? ORDER BY rowid DESC LIMIT 1",[&expected.instance_id],|r|{
            let (kind, origin, stage): (String, String, String) = (r.get(1)?, r.get(2)?, r.get(3)?);
            Ok(json!({"operation_id":r.get::<_,String>(0)?,"kind":kind,"origin":origin,"stage":stage,
                "reason":pressure_reason(&kind, &origin, &stage),"error":r.get::<_,Option<String>>(4)?,
                "start_worker_memory_bytes":r.get::<_,Option<i64>>(5)?,"end_worker_memory_bytes":r.get::<_,Option<i64>>(6)?,
                "created_at_ms":r.get::<_,i64>(7)?,"finished_at_ms":r.get::<_,Option<i64>>(8)?}))
        }).optional()?;
    let pressure: Option<(bool, String)> =
        c.db.query_row(
            "SELECT throttled,sample_json FROM lifecycle_pressure WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let balloon = crate::resource_resize::pressure_hint::latest(&c.db)?;
    let collectors = {
        let mut query=c.db.prepare("SELECT collector,session,seq,valid_until FROM lifecycle_reports WHERE instance_id=? AND incarnation_id=?")?;
        let rows=query.query_map(params![expected.instance_id,expected.incarnation_id],|r|Ok((r.get::<_,String>(0)?,json!({"session":r.get::<_,String>(1)?,"seq":r.get::<_,i64>(2)?,"fresh":r.get::<_,i64>(3)?>=now}))))?.collect::<rusqlite::Result<BTreeMap<_,_>>>()?;
        rows
    };
    let machine_dns_name = expected.incarnation_id.as_deref().map(|incarnation| {
        crate::network_dns::machine_name(&c.db, &expected.instance_id, incarnation)
    }).transpose()?.flatten();
    Ok(
        json!({"host_boot_id":boot,"collectors":collectors,"instance_id":expected.instance_id,"incarnation_id":expected.incarnation_id,"execution_epoch":expected.execution_epoch,
        "binding_revision":protections::revision(expected)?,"power":o.power,"statepoint":m.saved(&c.db)?,"applied_revision":m.rev,"effective_policy":m.policy,"activity_seq":m.seq,
        "first_launch_supported":true,"raw_standby_wake_supported":true,"private_machine_dns_supported":true,
        "machine_dns_name":machine_dns_name,"collector_generation":generation,
        "blockers":o.blockers,"controlled_suspended":o.gate.is_some() && o.gate==m.freeze_session && m.freeze==Some(m.seq),"idle_ms":m.idle.map(|v|now.saturating_sub(v)),
        "stop_reason":pressure_stop_reason(&c.db, &m.expected)?,
        "last_decision":decision,"next_action":next,"pressure":pressure.map(|(held,raw)|json!({"admission_throttled":held,"sample":serde_json::from_str::<Value>(&raw).ok(),"last_balloon":balloon}))}),
    )
}
struct Decision {
    id: String,
    kind: String,
    origin: String,
    stage: String,
    rev: i64,
    seq: i64,
    created_at: i64,
    expected: Expected,
}
fn pending(db: &Connection, id: &str) -> Result<Option<Decision>> {
    Ok(db.query_row("SELECT id,kind,origin,stage,policy_revision,activity_seq,incarnation_id,epoch,created_at FROM lifecycle_decisions
        WHERE instance_id=? AND stage IN ('queued','dispatching','running')",[id],|r|Ok(Decision{
            id:r.get(0)?,kind:r.get(1)?,origin:r.get(2)?,stage:r.get(3)?,rev:r.get(4)?,seq:r.get(5)?,created_at:r.get(8)?,
            expected:Expected{instance_id:id.to_owned(),incarnation_id:r.get(6)?,execution_epoch:r.get(7)?}})).optional()?)
}

pub(super) fn pressure_reason(kind: &str, origin: &str, stage: &str) -> Option<&'static str> {
    match (kind, origin, stage) {
        ("stop", "pressure", "completed") => Some("oom_pressure_evicted"),
        ("hibernate", "pressure", "completed") => Some("pressure_hibernate"),
        _ => None,
    }
}

fn decision_changed(m: &Machine, d: &Decision, o: &Observation) -> bool {
    m.expected != d.expected
        || m.active.is_some()
        || d.rev != m.rev
        || d.origin != "wake"
            && (m.seq != d.seq
                || !o.blockers.is_empty()
                || !matches!(o.power.as_str(), "RUNNING" | "STANDBY"))
}

fn record(
    c: &Catalog,
    m: &Machine,
    kind: &str,
    origin: &str,
    o: &Observation,
    start: Option<u64>,
) -> Result<()> {
    let tx = Transaction::new_unchecked(&c.db, TransactionBehavior::Immediate)?;
    let n: i64 = tx.query_row(
        "SELECT coalesce(max(rowid),0)+1 FROM lifecycle_decisions",
        [],
        |r| r.get(0),
    )?;
    let id = format!(
        "lifecycle-{}",
        &sha256_digest(
            format!("{}:{}:{}:{n}", m.bundle, m.expected.instance_id, m.expected.execution_epoch)
                .as_bytes()
        )[7..]
    );
    let ready = kind == "authorize_access";
    tx.execute("INSERT INTO lifecycle_decisions(id,instance_id,incarnation_id,epoch,policy_revision,activity_seq,kind,origin,stage,disposition,created_at,finished_at,start_memory)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",params![id,m.expected.instance_id,m.expected.incarnation_id,m.expected.execution_epoch,m.rev,m.seq,kind,origin,
        if ready{"completed"}else{"queued"},o.power,wall()?,if ready{Some(wall()?)}else{None},start.map(|v|v as i64)])?;
    if origin == "wake" {
        tx.execute("UPDATE lifecycle_protections SET wake_operation=?,revision=revision+1 WHERE instance_id=? AND kind='wake' AND state='pending'
            AND wake_operation IS NULL",params![id,m.expected.instance_id])?;
        if ready {
            share_ready_access(&tx, &m.expected.instance_id, &id)?;
        }
    }
    tx.commit()?;
    Ok(())
}
fn request(m: &Machine, d: &Decision) -> Request {
    Request::for_operation(
        "WorkerLifecycleDecision",
        Some(d.id.clone()),
        Some(sha256_digest(format!("{}:{}", d.id, d.kind).as_bytes())),
        "deep".into(),
        m.bundle.clone(),
        Some(d.expected.clone()),
        Value::Null,
    )
}
fn stop_candidate(c: &mut Catalog, m: &Machine, d: &Decision, op: &Operation) -> Result<()> {
    let mut r = request(m, d);
    r.payload = json!({"expected_revision":op.revision});
    let outcome = if d.kind == "standby" {
        crate::native_operations::cancel(c, &r, r.payload()?)
    } else {
        crate::managed_fork::cancel(c, &r, r.payload()?)
    };
    match outcome {
        Err(e)
            if matches!(
                e.code,
                "E_OPERATION_HAS_EFFECTS" | "E_ALREADY_COMMITTED" | "E_STALE_REVISION"
            ) =>
        {
            Ok(())
        }
        result => result.map(|_| ()),
    }
}
fn step(
    c: &mut Catalog,
    m: &Machine,
    d: &Decision,
    boot: &str,
    p: &pressure::Pressure,
) -> Result<()> {
    let id = &m.expected.instance_id;
    let op = match c.operation(&d.id) {
        Ok(op) => Some(op),
        Err(e) if e.code == "E_NOT_FOUND" => None,
        Err(e) => return Err(e),
    };
    if let Some(op) = op {
        if op.phase == "NEW" {
            if d.origin != "wake" && d.kind != "stop"
                && (d.rev != m.rev || m.demand(&c.db)? || m.policy.keep_running || m.seq != d.seq)
            {
                stop_candidate(c, m, d, &op)?;
            }
            c.db.execute(
                "UPDATE lifecycle_decisions SET stage='running' WHERE id=? AND stage!='running'",
                [&d.id],
            )?;
            if d.origin == "wake" {
                attach_more(&c.db, id, &d.id)?
            }
            return Ok(());
        }
        let ok = op.phase == "COMPLETED";
        let tx = c.db.transaction()?;
        tx.execute(
            "UPDATE lifecycle_decisions SET stage=?,finished_at=?,end_memory=?,error=? WHERE id=?",
            params![
                if ok { "completed" } else { "aborted" },
                wall()?,
                p.sample.slice_current.map(|v| v as i64),
                if ok {
                    None
                } else {
                    Some(op.statepoint.as_ref().and_then(|point| point["error"].as_str())
                        .unwrap_or("native transition aborted"))
                },
                d.id
            ],
        )?;
        if ok && d.origin == "wake" {
            tx.execute("UPDATE lifecycle_policies SET grace_until=?,idle_since=NULL,freeze_seq=NULL WHERE instance_id=?",
                params![monotonic()?+i64::from(m.policy.min_running_after_wake_seconds)*1000,id])?;
            tx.execute("UPDATE lifecycle_reports SET valid_until=0 WHERE instance_id=? AND collector='guest'",[id])?;
            share_ready_access(&tx, id, &d.id)?;
        } else if !ok {
            tx.execute(
                "UPDATE lifecycle_policies SET next_attempt=? WHERE instance_id=?",
                params![
                    monotonic()? + i64::from(m.policy.retry_backoff_seconds) * 1000,
                    id
                ],
            )?;
            finish_failed_demands(&tx, d, d.kind == "vm_restore")?;
        }
        tx.commit()?;
        return Ok(());
    }
    let must_wake = m.demand(&c.db)?;
    let obs = observe(c, m, boot, monotonic()?)?;
    let invalidated = decision_changed(m, d, &obs)
        || (d.origin == "wake" && !must_wake)
        || (d.origin != "wake"
            && (d.origin == "pressure" && match d.kind.as_str() {
                "hibernate" => !p.hibernate,
                "stop" => p.level != Level::Critical && !p.escalate,
                _ => true,
            }
                || d.kind == "hibernate"
                    && !can_save(
                        &c.db,
                        &m.expected,
                        crate::admission::unreserved_storage(&c.db)?,
                    )?));
    if invalidated {
        c.db.execute("UPDATE lifecycle_decisions SET stage='cancelled',finished_at=?,error='evidence changed before dispatch' WHERE id=?",params![wall()?,d.id])?;
        c.db.execute("UPDATE lifecycle_protections SET wake_operation=NULL,revision=revision+1 WHERE wake_operation=? AND kind='wake' AND state='pending'",[&d.id])?;
        return Ok(());
    }
    if d.origin == "pressure" && d.kind == "hibernate"
        && crate::resource_resize::pressure_hint::before_hibernate(c, boot, &d.expected, &d.id)?
    {
        return Ok(());
    }
    if d.stage == "queued" {
        c.db.execute(
            "UPDATE lifecycle_decisions SET stage='dispatching' WHERE id=?",
            [&d.id],
        )?;
    }
    let r = request(m, d);
    let outcome = match d.kind.as_str() {
        "standby" | "wake" | "stop" => crate::native_operations::submit(
            c,
            boot,
            &r,
            serde_json::from_value(json!({"kind":d.kind})).map_err(invalid)?,
        ),
        "hibernate" => crate::managed_fork::submit(
            c,
            boot,
            &r,
            "hibernate",
            serde_json::from_value(json!({})).map_err(invalid)?,
        ),
        "vm_restore" => (|| {
            let capture = m
                .saved(&c.db)?
                .ok_or_else(|| conflict("wake StatePoint is unavailable"))?;
            let name = m.name(&c.db)?;
            crate::managed_state_restore::submit(
                c,
                &r,
                serde_json::from_value(json!({"name":name,"capture_id":capture,"mode":"exact"}))
                    .map_err(invalid)?,
            )
        })(),
        "launch" => cold_launch(c, m, d, &r),
        _ => return Err(invalid("unexpected lifecycle decision")),
    };
    match outcome {
        Ok(_) => {
            c.db.execute(
                "UPDATE lifecycle_decisions SET stage='running' WHERE id=?",
                [&d.id],
            )?;
        }
        Err(e) => {
            let pressured_wake = d.origin == "wake" && e.code == "E_RESOURCE_PRESSURE";
            if pressured_wake && wall()?.saturating_sub(d.created_at) < pressure::wait_ms()? {
                attach_more(&c.db, id, &d.id)?;
                return Ok(());
            }
            let tx = c.db.transaction()?;
            tx.execute(
                "UPDATE lifecycle_decisions SET stage='aborted',finished_at=?,error=? WHERE id=?",
                params![wall()?, e.message, d.id],
            )?;
            tx.execute(
                "UPDATE lifecycle_policies SET last_error=?,next_attempt=? WHERE instance_id=?",
                params![
                    e.message,
                    monotonic()? + i64::from(m.policy.retry_backoff_seconds) * 1000,
                    id
                ],
            )?;
            let retryable = matches!(e.code,
                "E_RECOVERING" | "E_RESOURCE_LIMIT" | "E_OPERATION_IN_PROGRESS" | "E_BUSY" | "E_HOST_IO" | "E_CATALOG");
            if pressured_wake {
                attach_more(&tx, id, &d.id)?;
                tx.execute("UPDATE lifecycle_protections SET state='released',reason='resource_pressure',revision=revision+1
                    WHERE wake_operation=? AND kind='wake' AND state='pending'", [&d.id])?;
            } else {
                finish_failed_demands(&tx, d, d.kind == "vm_restore" && !retryable)?;
            }
            tx.commit()?;
        }
    }
    Ok(())
}

fn finish_failed_demands(db: &Connection, d: &Decision, restore_failed: bool) -> Result<()> {
    if restore_failed {
        db.execute("UPDATE lifecycle_protections SET state='released',reason='statepoint_restore_failed',revision=revision+1
            WHERE wake_operation=? AND kind='wake' AND state='pending'", [&d.id])?;
    } else {
        db.execute("UPDATE lifecycle_protections SET wake_operation=NULL,revision=revision+1
            WHERE wake_operation=? AND kind='wake' AND state='pending'", [&d.id])?;
    }
    Ok(())
}

fn share_ready_access(tx: &Transaction<'_>, instance: &str, wake: &str) -> Result<()> {
    // These pending records already carry entry authorization. Current
    // credential and endpoint authority are still checked before any stream.
    // Packet demands are promoted by the packet observer after rechecking
    // the current TAP leases and rule revision, then recording its receipt.
    tx.execute(
        "UPDATE lifecycle_protections AS p SET kind='hold',state='active',
             incarnation_id=b.incarnation_id,epoch=b.execution_epoch,revision=p.revision+1
         FROM instance_bindings b JOIN executions e ON e.incarnation_id=b.incarnation_id
         WHERE b.route_id='deep' AND b.instance_id=?1 AND e.phase='registered'
           AND e.execution_epoch=b.execution_epoch AND p.instance_id=b.instance_id
           AND p.wake_operation=?2 AND p.kind='wake' AND p.state='pending'
           AND p.authorization_revision>0 AND p.endpoint_revision>0
           AND NOT EXISTS (SELECT 1 FROM private_packet_wake_demands d
                           WHERE d.instance_id=p.instance_id AND d.protection_id=p.id)",
        params![instance,wake],
    )?;
    Ok(())
}

fn cold_launch(c: &mut Catalog, m: &Machine, d: &Decision, request: &Request) -> Result<Operation> {
    let id = &m.expected.instance_id;
    let raw: Option<String> = if d.expected.execution_epoch == 0 {
        c.db.query_row("SELECT first_launch_json FROM lifecycle_protections WHERE instance_id=? AND wake_operation=?
            AND kind='wake' AND state='pending' AND first_launch_json IS NOT NULL ORDER BY rowid DESC LIMIT 1",
            params![id,d.id],|row|row.get(0)).optional()?
    } else {
        {
            let latest: Option<(String, String)> = c.db.query_row("SELECT o.operation_id, spec_json FROM managed_launches m JOIN operations o USING(operation_id)
                WHERE o.instance_id=? AND o.phase='COMPLETED' ORDER BY o.expected_execution_epoch DESC LIMIT 1",
                [id], |row| Ok((row.get(0)?, row.get(1)?))).optional()?;
            match latest {
                Some((operation, spec)) if crate::boot_environment::attempt(&c.db, &operation)?.is_none() => Some(spec),
                Some(_) => return Err(conflict("the previous System boot used a one-time environment and requires an explicit start")),
                None => None,
            }
        }
    };
    let raw = raw.ok_or_else(|| conflict("the authorized cold wake has no launch plan"))?;
    crate::managed::submit(c, request, serde_json::from_str(&raw).map_err(invalid)?)
}

fn attach_more(db: &Connection, machine: &str, op: &str) -> Result<()> {
    db.execute("UPDATE lifecycle_protections SET wake_operation=?,revision=revision+1 WHERE instance_id=? AND kind='wake' AND state='pending'
                AND wake_operation IS NULL",params![op,machine])?;
    Ok(())
}

#[derive(Clone, Copy)]
struct ReclaimBid {
    since: i64,
    priority: u8,
    private_bytes: u64,
    wants_hibernate: bool,
    capture_fits: bool,
}

struct Victim {
    machine: Machine,
    observed: Observation,
    bid: ReclaimBid,
}

fn private_memory(c: &Catalog, expected: &Expected) -> Result<u64> {
    let Some(incarnation) = &expected.incarnation_id else { return Ok(0) };
    let execution = c.execution(incarnation)?;
    let proc = format!("/proc/{}", execution.pid);
    if crate::worker::pid_start(execution.pid).ok() != Some(execution.pid_start_time) {
        return Ok(0);
    }
    let metric = |file: &str, key: &str| {
        fs::read_to_string(format!("{proc}/{file}")).ok()?.lines()
            .find_map(|line| line.strip_prefix(key))?.split_whitespace().next()?.parse::<u64>().ok()
            .map(|kib| kib.saturating_mul(1024))
    };
    let bytes = metric("smaps_rollup", "Private_Dirty:").or_else(|| metric("status", "RssAnon:"));
    Ok(bytes.filter(|_| crate::worker::pid_start(execution.pid).ok() == Some(execution.pid_start_time)).unwrap_or(0))
}

fn is_reclaimable(machine: &Machine, observed: &Observation, now: i64) -> bool {
    !machine.policy.keep_running && machine.policy.pressure_reclaim == "idle_only"
        && observed.blockers.is_empty() && matches!(observed.power.as_str(), "RUNNING" | "STANDBY")
        && machine.active.is_none() && now >= machine.grace && now >= machine.next
}

fn choose_reclaim(
    bids: &[ReclaimBid],
    tiered: bool,
    hibernate: bool,
    critical: bool,
    escalate: bool,
    worsening: bool,
) -> Option<(usize, &'static str)> {
    if hibernate && !critical {
        let selected = bids.iter().enumerate().filter(|(_, bid)| bid.wants_hibernate && bid.capture_fits)
            .min_by_key(|(_, bid)| if tiered {
                (bid.since, i64::from(bid.priority), Reverse(bid.private_bytes))
            } else {
                (i64::from(bid.priority), bid.since, Reverse(0))
            });
        if let Some((index, _)) = selected {
            return Some((index, "hibernate"));
        }
    }
    let unavailable = bids.iter().any(|bid| bid.wants_hibernate && !bid.capture_fits);
    if tiered && (critical || escalate && (unavailable || worsening)) {
        return bids.iter().enumerate()
            .min_by_key(|(_, bid)| (Reverse(bid.private_bytes), bid.priority, bid.since))
            .map(|(index, _)| (index, "stop"));
    }
    None
}

impl Controller {
    pub(crate) fn wake(&mut self, c: &mut Catalog, boot: &str, instances: std::collections::HashSet<String>) -> Result<()> {
        if !instances.is_empty() {
            let pressure = pressure::refresh(&c.db, &mut self.cache_reclaim, &mut self.ksm)?;
            for id in instances {
                self.machine(c, &id, boot, &pressure, &mut Vec::new())?;
            }
        }
        Ok(())
    }
    pub(crate) fn tick(&mut self, c: &mut Catalog, boot: &str) -> Result<()> {
        protections::expire(&c.db)?;
        let p = pressure::refresh(&c.db, &mut self.cache_reclaim, &mut self.ksm)?;
        let now = monotonic()?;
        let interval = if p.tiered && p.level >= Level::High { 400 } else { 1000 };
        if now.saturating_sub(self.last_scan) < interval && p.level <= self.last_level {
            return Ok(());
        }
        self.last_scan = now;
        self.last_level = p.level;
        let ids = c.query_vec(
            "SELECT p.instance_id FROM lifecycle_policies p
             WHERE NOT EXISTS (SELECT 1 FROM operations o WHERE o.route_id='deep' AND o.instance_id=p.instance_id
                 AND o.kind='retire_instance' AND o.phase='COMPLETED')
             ORDER BY json_extract(policy_json,'$.reclaim_priority'),idle_since,p.instance_id",
            [],
            |r| r.get::<_, String>(0),
        )?;
        let mut candidates = Vec::new();
        for id in ids {
            match self.machine(c, &id, boot, &p, &mut candidates) {
                Ok(()) => (),
                Err(e) => {
                    c.db.execute("UPDATE lifecycle_policies SET last_error=? WHERE instance_id=? AND last_error IS NOT ?",params![e.message,id,e.message])?;
                }
            }
        }
        self.reclaim(c, boot, &p, candidates)?;
        Ok(())
    }

    fn reclaim(&self, c: &mut Catalog, boot: &str, p: &pressure::Pressure, candidates: Vec<Victim>) -> Result<()> {
        if candidates.is_empty() {
            return Ok(());
        }
        let (sleeping, stopping, finished): (bool, bool, i64) = c.db.query_row(
            "SELECT coalesce(max(kind='hibernate' AND stage IN ('queued','dispatching','running')),0),
                    coalesce(max(kind='stop' AND stage IN ('queued','dispatching','running')),0),
                    coalesce(max(finished_at),0) FROM lifecycle_decisions WHERE origin='pressure'", [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        let critical = p.level == Level::Critical;
        if stopping || (sleeping && !critical) || (p.tiered && wall()?.saturating_sub(finished) < p.cooldown_ms) {
            return Ok(());
        }
        let bids: Vec<_> = candidates.iter().map(|candidate| candidate.bid).collect();
        if let Some((index, kind)) = choose_reclaim(&bids, p.tiered, p.hibernate, critical, p.escalate, p.worsening) {
            let Victim { machine, observed, bid } = &candidates[index];
            record(c, machine, kind, "pressure", observed, p.sample.slice_current)?;
            if let Some(decision) = pending(&c.db, &machine.expected.instance_id)? {
                eprintln!("Worker pressure action={kind} operation={} instance={} private_bytes={}",
                    decision.id, machine.expected.instance_id, bid.private_bytes);
                step(c, machine, &decision, boot, p)?;
            }
        }
        Ok(())
    }
    fn machine(
        &self,
        c: &mut Catalog,
        id: &str,
        boot: &str,
        p: &pressure::Pressure,
        candidates: &mut Vec<Victim>,
    ) -> Result<()> {
        let mut m = Machine::load(c, id)?;
        if let Some(d) = pending(&c.db, id)? {
            return step(c, &m, &d, boot, p);
        }
        // A raw socket admitted for a parked execution cannot revive a saved or
        // replacement execution, even if its binding changed after admission.
        c.db.execute(
            "UPDATE lifecycle_protections SET state='released',reason='raw_ingress_execution_ended',revision=revision+1
             WHERE instance_id=?1 AND kind='wake' AND state='pending' AND reason='raw_ingress'
               AND (incarnation_id IS NOT ?2 OR epoch<>?3)",
            params![id, m.expected.incarnation_id, m.expected.execution_epoch],
        )?;
        let now = monotonic()?;
        let new_epoch=c.db.execute("UPDATE lifecycle_policies SET last_incarnation=?,grace_until=?,idle_since=NULL,freeze_seq=NULL,activity_seq=activity_seq+1
            WHERE instance_id=? AND last_incarnation IS NOT ?",params![m.expected.incarnation_id,now+i64::from(m.policy.min_running_after_wake_seconds)*1000,id,m.expected.incarnation_id])?;
        let demand = m.demand(&c.db)?;
        if new_epoch > 0 {
            if !demand { return Ok(()) }
            m = Machine::load(c, id)?;
        }
        if let Some(active) = &m.active {
            // A pending access may race an explicitly requested hibernate as well.
            if demand {
                let op = c.operation(active)?;
                if op.kind == "hibernate" && op.phase == "NEW" {
                    let mut req = crate::managed_statepoint::request(
                        &op,
                        json!({"expected_revision":op.revision}),
                    );
                    req.method = "CancelNativeOperation".into();
                    if let Err(e) = crate::managed_fork::cancel(c, &req, req.payload()?) {
                        if !matches!(e.code, "E_OPERATION_HAS_EFFECTS" | "E_ALREADY_COMMITTED") {
                            return Err(e);
                        }
                    }
                }
            }
            return Ok(());
        }
        let obs = observe(c, &m, boot, now)?;
        if demand && now >= m.next {
            let unbound = c.exists(
                "SELECT EXISTS(SELECT 1 FROM lifecycle_protections WHERE instance_id=? AND kind='wake' AND state='pending' AND wake_operation IS NULL)",
                [id],
            )?;
            let kind = match obs.power.as_str() {
                "RUNNING" if unbound => Some("authorize_access"),
                "STANDBY" => Some("wake"),
                "HIBERNATED" => Some("vm_restore"),
                "STOPPED" if m.policy.wake_conditions.allow_cold_start
                    && pressure_stop_reason(&c.db, &m.expected)?.is_none() => Some("launch"),
                _ => None,
            };
            if let Some(kind) = kind {
                record(c, &m, kind, "wake", &obs, p.sample.slice_current)?;
                if let Some(decision) = pending(&c.db, id)? {
                    step(c, &m, &decision, boot, p)?;
                }
                return Ok(());
            }
        }
        if !obs.blockers.is_empty() || !matches!(obs.power.as_str(), "RUNNING" | "STANDBY") {
            c.db.execute("UPDATE lifecycle_policies SET idle_since=NULL,freeze_seq=NULL WHERE instance_id=? AND (idle_since IS NOT NULL OR freeze_seq IS NOT NULL)",[id])?;
            return Ok(());
        }
        let since = m.idle.unwrap_or(now);
        if m.idle.is_none() {
            c.db.execute(
                "UPDATE lifecycle_policies SET idle_since=? WHERE instance_id=?",
                params![since, id],
            )?;
        }
        if now < m.grace || now < m.next {
            return Ok(());
        }
        let idle_ms = now.saturating_sub(since);
        let (standby, hibernate) = idle_deadlines(&m, &obs, since);
        if (p.hibernate || p.level == Level::Critical || p.escalate) && is_reclaimable(&m, &obs, now) {
            let wants_hibernate = m.policy.auto_hibernate && idle_ms >= 1_000;
            let bid = ReclaimBid {
                since,
                priority: m.policy.reclaim_priority,
                private_bytes: if p.tiered { private_memory(c, &m.expected)? } else { 0 },
                wants_hibernate,
                capture_fits: wants_hibernate && can_save(&c.db, &m.expected, p.sample.disk_available)?,
            };
            candidates.push(Victim { machine: m, observed: obs, bid });
            return Ok(());
        }
        if p.tiered && p.level >= Level::High {
            return Ok(());
        }
        if m.policy.auto_hibernate && hibernate.is_some_and(|deadline| deadline <= now) {
            if can_save(&c.db, &m.expected, p.sample.disk_available)? {
                record(
                    c,
                    &m,
                    "hibernate",
                    "idle",
                    &obs,
                    p.sample.slice_current,
                )?;
            }
        } else if standby.is_some_and(|deadline| deadline <= now) {
            record(c, &m, "standby", "idle", &obs, p.sample.slice_current)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bid(since: i64, priority: u8, private_bytes: u64) -> ReclaimBid {
        ReclaimBid { since, priority, private_bytes, wants_hibernate: true, capture_fits: true }
    }

    #[test]
    fn normal_reclaim_ranks_idle_age_priority_then_private_memory() {
        let bids = [bid(10, 20, 200), bid(4, 15, 90), bid(4, 10, 80), bid(4, 10, 95)];
        assert_eq!(choose_reclaim(&bids, true, true, false, true, false), Some((3, "hibernate")));
        assert_eq!(choose_reclaim(&bids, true, true, true, true, true), Some((0, "stop")));
    }

    #[test]
    fn a_blocked_capture_requires_sustained_or_critical_pressure_before_stop() {
        let bids = [ReclaimBid { capture_fits: false, ..bid(4, 10, 100) }];
        assert_eq!(choose_reclaim(&bids, true, true, false, false, false), None);
        assert_eq!(choose_reclaim(&bids, true, true, false, true, false), Some((0, "stop")));
        assert_eq!(choose_reclaim(&bids, false, true, false, true, true), None);
    }

    #[test]
    fn active_work_and_keep_running_are_never_reclaim_candidates() {
        let mut machine = Machine {
            expected: Expected { instance_id: "machine".into(), incarnation_id: Some("exec".into()), execution_epoch: 1 },
            bundle: String::new(), active: None, rev: 1, policy: Policy::default(), seq: 0,
            idle: Some(0), grace: 100, freeze: None, freeze_session: None, next: 0,
        };
        let mut observed = Observation { power: "RUNNING".into(), gate: None, blockers: Vec::new() };
        assert!(!is_reclaimable(&machine, &observed, 99));
        assert!(is_reclaimable(&machine, &observed, 100));
        for blocker in ["lease:live", "platform:task", "guest:exec", "unknown:guest"] {
            observed.blockers.push(blocker.into());
            assert!(!is_reclaimable(&machine, &observed, 100));
            observed.blockers.clear();
        }
        machine.active = Some("migration".into());
        assert!(!is_reclaimable(&machine, &observed, 100));
        machine.active = None;
        machine.policy.keep_running = true;
        assert!(!is_reclaimable(&machine, &observed, 100));
    }
}
