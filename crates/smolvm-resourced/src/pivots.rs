//! Recoverable handoff of complete writable block sets while an execution is held.

use crate::blocks::{self, BlockObject, BlockSpec};
use crate::catalog::{Catalog, Execution, VolumeHead};
use crate::grants::{fence_unproven, prove_live_ofd};
use crate::ipc::{sha256_digest, valid_id, wire_payload, Fault, FdEntry, Request, Result, MAX_FDS};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::os::fd::OwnedFd;
use std::time::Instant;

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
struct Heads {
    volume_id: String,
    head_resource_id: String,
    next_resource_id: String,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Plan {
    previous_grant_id: String,
    previous_grant_revision: i64,
    next_grant_id: String,
    hold_token: String,
    heads: Vec<Heads>,
}

wire_payload! {
    struct Update { expected_revision: i64, hold_token: String }
}

struct Pivot {
    operation_id: String,
    incarnation_id: String,
    epoch: i64,
    plan: Plan,
    state: String,
    revision: i64,
}

impl Pivot {
    fn receipt(&self) -> Value {
        json!({
            "operation_id":self.operation_id,"previous_grant_id":self.plan.previous_grant_id,
            "next_grant_id":self.plan.next_grant_id,"incarnation_id":self.incarnation_id,
            "execution_epoch":self.epoch,"state":self.state,"revision":self.revision,
            "heads":self.plan.heads,
        })
    }

    fn check_scope(&self, execution: &Execution) -> Result<()> {
        if execution.incarnation_id != self.incarnation_id
            || execution.execution_epoch != self.epoch
        {
            return Err(Fault::new(
                "E_PERMISSION_DENIED",
                "writer pivot belongs to another execution",
            ));
        }
        Ok(())
    }

    fn update(&self, input: &Update, state: &str) -> Result<()> {
        if self.plan.hold_token != input.hold_token
            || self.revision != input.expected_revision
            || self.state != state
        {
            return Err(Fault::new(
                "E_STALE_REVISION",
                "writer pivot hold, state or revision changed",
            ));
        }
        Ok(())
    }

    fn replay(&self, input: &Update, state: &str) -> bool {
        self.plan.hold_token == input.hold_token
            && self.state == state
            && input.expected_revision.checked_add(1) == Some(self.revision)
    }
}

pub struct PivotPacket {
    pub result: Value,
    pub table: Vec<FdEntry>,
    pub descriptors: Vec<OwnedFd>,
}

fn missing() -> Fault { Fault::new("E_NOT_FOUND", "held writer pivot is absent") }

fn verify_plan(plan: &mut Plan) -> Result<()> {
    if !valid_id(&plan.previous_grant_id)
        || !valid_id(&plan.next_grant_id)
        || plan.previous_grant_id == plan.next_grant_id
        || plan.hold_token.len() != 32
        || !plan.hold_token.bytes().all(|byte| byte.is_ascii_hexdigit())
        || !u128::from_str_radix(&plan.hold_token, 16).is_ok_and(|value| value != 0)
        || plan.heads.is_empty()
        || plan.heads.len() > MAX_FDS
    {
        return Err(Fault::invalid(
            "invalid writer pivot grant, hold token or head count",
        ));
    }
    plan.heads.sort_unstable();
    let mut identities = HashSet::new();
    let mut volumes = HashSet::new();
    for head in &plan.heads {
        if !valid_id(&head.volume_id)
            || !valid_id(&head.head_resource_id)
            || !valid_id(&head.next_resource_id)
            || !volumes.insert(&head.volume_id)
            || !identities.insert(&head.next_resource_id)
            || !identities.insert(&head.head_resource_id)
        {
            return Err(Fault::invalid("a writer pivot repeats a volume or head"));
        }
    }
    Ok(())
}

impl Plan {
    fn source_heads(&self) -> impl ExactSizeIterator<Item = (&str, &str)> {
        self.heads
            .iter()
            .map(|head| (head.volume_id.as_str(), head.head_resource_id.as_str()))
    }
}

fn old_closures<'a>(
    catalog: &Catalog,
    heads: impl ExactSizeIterator<Item = (&'a str, &'a str)>,
) -> Result<Vec<Vec<BlockObject>>> {
    let head_count = heads.len();
    let mut closures = Vec::new();
    for (volume_id, head_resource_id) in heads {
        let closure = catalog.block_closure(head_resource_id)?;
        let object = &closure[0];
        let registered = VolumeHead {
            volume_id: volume_id.into(),
            head_resource_id: head_resource_id.into(),
        };
        if !object.spec.mutable()
            || catalog.volume_identity(&registered)? != object.backing_identity
        {
            return Err(fence_unproven(
                "writer pivot source does not match the current managed head",
            ));
        }
        if closure.len() + 1 > MAX_FDS {
            return Err(Fault::new(
                "E_RESOURCE_LIMIT",
                "writer pivot exceeds the backing depth",
            ));
        }
        closures.push(closure);
    }
    let ancestor_count = closures
        .iter()
        .flatten()
        .map(|object| &object.spec.resource_id)
        .collect::<HashSet<_>>()
        .len();
    if ancestor_count + head_count > MAX_FDS {
        return Err(Fault::new(
            "E_RESOURCE_LIMIT",
            "writer pivot closure exceeds one descriptor packet",
        ));
    }
    Ok(closures)
}

pub(crate) fn check_capture_budget(catalog: &Catalog, heads: &[VolumeHead]) -> Result<()> {
    old_closures(
        catalog,
        heads.iter().map(|head| (head.volume_id.as_str(), head.head_resource_id.as_str())),
    )?;
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CapturePivotDecision {
    NoActivePivot,
    Unoffered,
    Offered,
    Committed,
}

pub(crate) fn capture_decision(catalog: &Catalog, operation: &str) -> Result<CapturePivotDecision> {
    let state: Option<String> = catalog
        .db
        .query_row(
            "SELECT state FROM writer_pivots WHERE operation_id=?",
            [operation],
            |row| row.get(0),
        )
        .optional()?;
    Ok(match state.as_deref() {
        None | Some("aborted") => CapturePivotDecision::NoActivePivot,
        Some("preparing") => CapturePivotDecision::Unoffered,
        Some("offered") => CapturePivotDecision::Offered,
        Some("commit" | "complete") => CapturePivotDecision::Committed,
        _ => return Err(Fault::new("E_CATALOG", "unrecognized writer pivot decision")),
    })
}

fn candidate(catalog: &Catalog, root: &File, op: &str, id: &str) -> Result<BlockObject> {
    let (owner, spec, identity) = catalog.block_intent(id)?.ok_or_else(missing)?;
    if owner != op {
        return Err(fence_unproven(
            "writer pivot candidate belongs to another operation",
        ));
    }
    let object = blocks::read_published(root, &spec)?.ok_or_else(missing)?;
    if identity.as_deref() != Some(&object.backing_identity) {
        return Err(fence_unproven("writer pivot candidate identity changed"));
    }
    Ok(object)
}

pub fn prepare(
    catalog: &mut Catalog,
    root: &File,
    parked: &mut HashMap<String, Vec<File>>,
    request: &Request,
    execution: &Execution,
) -> Result<PivotPacket> {
    let operation = catalog.active_operation(request)?;
    if !matches!(
        operation.kind.as_str(),
        "writer_pivot" | "independent_fork" | "fork_batch" | "vm_snapshot" | "hibernate" | "vm_rollback"
            | crate::disk_backup::LIVE_KIND
    ) {
        return Err(Fault::invalid(
            "held pivot requires a writer_pivot operation",
        ));
    }
    let id = &operation.operation_id;
    let mut plan: Plan = request.payload()?;
    verify_plan(&mut plan)?;
    if operation.kind != "writer_pivot"
        && !catalog.exists(
            "SELECT EXISTS(SELECT 1 FROM managed_fork_batches
                WHERE operation_id=? AND source_incarnation=? AND token=? AND stage='pivoting')",
            params![id, execution.incarnation_id, plan.hold_token],
        )?
    {
        return Err(fence_unproven("managed writer pivot is outside its held capture"));
    }
    let sources = old_closures(catalog, plan.source_heads())?;
    let started = Instant::now();
    let pivot = prepare_plan(catalog, root, id, execution, &plan, &sources)?;
    if pivot.state == "preparing" {
        catalog.verify_pivot_writer(id, execution, &plan)?;
        stage_candidates(catalog, root, parked, id, &plan, &sources)?;
    } else if pivot.state != "offered" {
        return Err(Fault::new(
            "E_STALE_REVISION",
            "writer pivot is no longer preparing or offered",
        ));
    }
    let capabilities = parked.get(id).ok_or_else(|| {
        fence_unproven(
            "writer pivot offer may survive in the VMM; reconcile or abort the same operation",
        )
    })?;
    if capabilities.len() != plan.heads.len() {
        return Err(fence_unproven(
            "broker holds an incomplete replacement writer set",
        ));
    }
    let mut descriptors = Vec::new();
    let mut table = Vec::new();
    let mut ids = HashSet::new();
    let mut layouts = Vec::new();
    for ((head, mut layers), fd) in plan.heads.iter().zip(sources).zip(capabilities) {
        let next = candidate(catalog, root, id, &head.next_resource_id)?;
        let expected = blocks::open_object(root, &next, true)?;
        prove_live_ofd(&expected, fd)?;
        layers.insert(0, next);
        for (index, object) in layers.iter().enumerate() {
            if !ids.insert(object.spec.resource_id.clone()) {
                continue;
            }
            if descriptors.len() == MAX_FDS {
                return Err(Fault::new(
                    "E_RESOURCE_LIMIT",
                    "writer pivot closure exceeds one descriptor packet",
                ));
            }
            let file = match index {
                0 => fd.try_clone().map_err(Fault::host_io)?,
                // Only the authenticated old writer receives this prepared
                // alias. It may install it only with the entire device set held.
                1 => blocks::open_final(root, object, false)?,
                _ => blocks::open_object(root, object, false)?,
            };
            table.push(FdEntry {
                index: descriptors.len(),
                resource_id: object.spec.resource_id.clone(),
                role: if index == 0 {
                    "block_writer"
                } else {
                    "block_ancestor"
                }
                .into(),
            });
            descriptors.push(OwnedFd::from(file));
        }
        let target = VolumeHead {
            volume_id: head.volume_id.clone(),
            head_resource_id: head.next_resource_id.clone(),
        };
        layouts.push(json!({"head":target,"layers":layers}));
    }
    if pivot.state == "preparing" {
        catalog.set_pivot_state(id, "offered")?;
    }
    pivot_timing(catalog, id, "pivot_prepare", started);
    let pivot = catalog.writer_pivot(id)?.ok_or_else(missing)?;
    Ok(PivotPacket {
        result: json!({"pivot":pivot.receipt(),"block_sets":layouts}),
        table,
        descriptors,
    })
}

fn prepare_plan(
    catalog: &mut Catalog, root: &File, id: &str, execution: &Execution,
    plan: &Plan, sources: &[Vec<BlockObject>],
) -> Result<Pivot> {
    if let Some(existing) = catalog.writer_pivot(id)? {
        existing.check_scope(execution)?;
        if existing.plan != *plan {
            return Err(Fault::new(
                "E_IDEMPOTENCY_CONFLICT",
                "writer pivot plan changed",
            ));
        }
        Ok(existing)
    } else {
        catalog.ready()?;
        for head in &plan.heads {
            match crate::worker::openat(
                root,
                &head.next_resource_id,
                libc::O_RDONLY | libc::O_DIRECTORY,
            ) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                _ => {
                    return Err(Fault::new(
                        "E_IDEMPOTENCY_CONFLICT",
                        "replacement block object path already exists",
                    ))
                }
            }
        }
        catalog.start_writer_pivot(id, execution, plan, sources)
    }
}

fn stage_candidates(
    catalog: &mut Catalog, root: &File, parked: &mut HashMap<String, Vec<File>>,
    id: &str, plan: &Plan, sources: &[Vec<BlockObject>],
) -> Result<()> {
    if parked.contains_key(id) {
        return Ok(());
    }
    let mut files = Vec::new();
    let mut objects = Vec::new();
    for (head, source) in plan.heads.iter().zip(sources) {
        let (_, spec, _) = catalog.block_intent(&head.next_resource_id)?.ok_or_else(missing)?;
        let object = blocks::materialize_pivot_candidate(root, id, spec, &source[0])?;
        let file = blocks::open_object(root, &object, true)?;
        crate::worker::ofd_lock(&file)?;
        objects.push(object);
        files.push(file);
    }
    root.sync_all().map_err(Fault::host_io)?;
    catalog.remember_pivot_candidates(id, &objects)?;
    parked.insert(id.to_owned(), files);
    Ok(())
}

pub(crate) fn prestage_capture(
    catalog: &mut Catalog, root: &File, parked: &mut HashMap<String, Vec<File>>,
    id: &str, execution: &Execution, hold_token: &str,
) -> Result<()> {
    if parked.contains_key(id) || catalog.writer_pivot(id)?.is_some() {
        return Ok(());
    }
    let started = Instant::now();
    let intent: Option<String> = catalog.db.query_row(
        "SELECT pivot_json FROM managed_fork_batches
         WHERE operation_id=? AND source_incarnation=? AND token=? AND stage IN ('arming','holding')",
        params![id,execution.incarnation_id,hold_token], |row| row.get(0),
    )?;
    let Some(intent) = intent else { return Ok(()) };
    let intent: Value = serde_json::from_str(&intent).map_err(|error| Fault::invalid(error.to_string()))?;
    let previous = intent["admitted_grant_id"].as_str().ok_or_else(missing)?;
    let grant = catalog.writer_grant(previous)?.ok_or_else(missing)?;
    let writers = catalog.writer_set(&grant.operation_id)?.ok_or_else(missing)?;
    let heads = writers.heads.into_iter().map(|head| {
        let next = intent["destinations"][&head.volume_id].as_str().ok_or_else(missing)?;
        Ok(Heads { volume_id: head.volume_id, head_resource_id: head.head_resource_id, next_resource_id: next.into() })
    }).collect::<Result<Vec<_>>>()?;
    let mut plan = Plan {
        previous_grant_id: previous.into(), heads, hold_token: hold_token.into(),
        previous_grant_revision: intent["previous_grant_revision"].as_i64().ok_or_else(missing)?,
        next_grant_id: intent["next_grant_id"].as_str().ok_or_else(missing)?.into(),
    };
    verify_plan(&mut plan)?;
    let sources = old_closures(catalog, plan.source_heads())?;
    prepare_plan(catalog, root, id, execution, &plan, &sources)?;
    stage_candidates(catalog, root, parked, id, &plan, &sources)?;
    pivot_timing(catalog, id, "pivot_prestage", started);
    Ok(())
}

pub(crate) fn discard_unoffered(
    catalog: &mut Catalog, root: &File, parked: &mut HashMap<String, Vec<File>>,
) -> Result<()> {
    let ids = catalog.query_vec(
        "SELECT p.operation_id FROM writer_pivots p JOIN operations o USING(operation_id)
         WHERE p.state='preparing' AND o.phase='ABORTED'",
        [],
        |row| row.get::<_, String>(0),
    )?;
    for id in ids {
        let pivot = catalog.writer_pivot(&id)?.ok_or_else(missing)?;
        abort(catalog, root, parked, &pivot)?;
    }
    Ok(())
}

pub(crate) fn pivot_timing(catalog: &Catalog, id: &str, phase: &str, started: Instant) {
    let capture = catalog.db.query_row(
        "SELECT capture_id FROM managed_fork_batches WHERE operation_id=?", [id],
        |row| row.get::<_, String>(0),
    );
    if let Ok(capture) = capture {
        crate::managed_fork::capture_span(id, &capture, phase, started);
    }
}

fn verify_candidate_descriptions(
    catalog: &Catalog,
    root: &File,
    pivot: &Pivot,
    table: &[FdEntry],
    descriptors: Vec<OwnedFd>,
) -> Result<Vec<BlockObject>> {
    if descriptors.len() != pivot.plan.heads.len() || descriptors.len() != table.len() {
        return Err(fence_unproven(
            "writer pivot proof requires every candidate head FD",
        ));
    }
    let mut objects = Vec::new();
    for ((head, entry), descriptor) in pivot.plan.heads.iter().zip(table).zip(descriptors) {
        if entry.role != "block_writer" || entry.resource_id != head.next_resource_id {
            return Err(fence_unproven("writer pivot candidate table changed"));
        }
        let object = candidate(catalog, root, &pivot.operation_id, &head.next_resource_id)?;
        let expected = blocks::open_object(root, &object, true)?;
        prove_live_ofd(&expected, &File::from(descriptor))?;
        objects.push(object);
    }
    Ok(objects)
}

pub fn update(
    catalog: &mut Catalog,
    root: &File,
    parked: &mut HashMap<String, Vec<File>>,
    request: &Request,
    execution: &Execution,
    descriptors: Vec<OwnedFd>,
) -> Result<Value> {
    let operation = catalog.matching_operation(request)?;
    let id = &operation.operation_id;
    let input: Update = request.payload()?;
    let pivot = catalog.writer_pivot(id)?.ok_or_else(missing)?;
    pivot.check_scope(execution)?;
    match request.method.as_str() {
        "CommitWriterPivot" => {
            if pivot.replay(&input, "commit") {
                return Ok(pivot.receipt());
            }
            pivot.update(&input, "offered")?;
            verify_candidate_descriptions(catalog, root, &pivot, &request.fd_table, descriptors)?;
            catalog.set_pivot_state(id, "commit")?;
            parked.remove(id);
        }
        "FinalizeWriterPivot" => {
            if pivot.replay(&input, "complete") {
                return Ok(pivot.receipt());
            }
            pivot.update(&input, "commit")?;
            let objects = verify_candidate_descriptions(
                catalog,
                root,
                &pivot,
                &request.fd_table,
                descriptors,
            )?;
            finish(catalog, root, &pivot, &objects, true)?;
        }
        "AbortWriterPivot" => {
            if pivot.replay(&input, "aborted") {
                return Ok(pivot.receipt());
            }
            if !matches!(pivot.state.as_str(), "preparing" | "offered") {
                return Err(fence_unproven(
                    "writer pivot has passed its durable commit decision",
                ));
            }
            pivot.update(&input, &pivot.state)?;
            abort(catalog, root, parked, &pivot)?;
        }
        _ => return Err(Fault::invalid("unknown writer pivot transition")),
    }
    Ok(catalog.writer_pivot(id)?.ok_or_else(missing)?.receipt())
}

fn abort(
    catalog: &mut Catalog,
    root: &File,
    parked: &mut HashMap<String, Vec<File>>,
    pivot: &Pivot,
) -> Result<()> {
    let id = &pivot.operation_id;
    parked.remove(id);
    let mut objects = Vec::new();
    let mut proof = Vec::new();
    for head in &pivot.plan.heads {
        let (_, spec, _) = catalog
            .block_intent(&head.next_resource_id)?
            .ok_or_else(missing)?;
        if let Some(object) = blocks::read_published(root, &spec)? {
            let file = blocks::open_object(root, &object, true)?;
            crate::worker::ofd_lock(&file)
                .map_err(|_| fence_unproven("a replacement writer FD is still open"))?;
            proof.push(file);
        }
        objects.push(spec);
    }
    for object in &objects {
        blocks::discard_staged(root, id, object)?;
    }
    catalog.abort_writer_pivot(pivot)
}

fn finish(
    catalog: &mut Catalog,
    root: &File,
    pivot: &Pivot,
    candidates: &[BlockObject],
    live: bool,
) -> Result<()> {
    let started = Instant::now();
    let mut old_heads = Vec::new();
    let mut fences = Vec::new();
    let mut closed_candidates = Vec::new();
    for (old, new) in old_closures(catalog, pivot.plan.source_heads())?
        .into_iter()
        .zip(candidates)
    {
        let old_head = old.into_iter().next().expect("checked block closure");
        fences.push(blocks::fence_head_for_seal(root, &old_head, true)?);
        old_heads.push(old_head);
        if !live {
            let file = blocks::open_object(root, new, true)?;
            crate::worker::ofd_lock(&file)
                .map_err(|_| fence_unproven("a replacement writer FD survives the execution"))?;
            file.sync_all().map_err(Fault::host_io)?;
            closed_candidates.push(file);
        }
    }
    for ((directory, file), object) in fences.iter().zip(&mut old_heads) {
        blocks::seal_fenced_head(directory, file, object)?;
    }
    catalog.publish_writer_pivot(pivot, &old_heads, candidates, live)?;
    pivot_timing(catalog, &pivot.operation_id, "pivot_finish", started);
    Ok(())
}

pub fn reconcile_dead(
    catalog: &mut Catalog,
    root: &File,
    parked: &mut HashMap<String, Vec<File>>,
    execution: &Execution,
) -> Result<()> {
    let ids = catalog.query_vec(
        "SELECT p.operation_id FROM writer_pivots p JOIN operations o USING(operation_id)
         WHERE p.incarnation_id=? AND o.phase='NEW' ORDER BY p.rowid",
        [&execution.incarnation_id],
        |row| row.get::<_, String>(0),
    )?;
    for id in ids {
        let pivot = catalog.writer_pivot(&id)?.ok_or_else(missing)?;
        pivot.check_scope(execution)?;
        match pivot.state.as_str() {
            "commit" => {
                let objects = pivot
                    .plan
                    .heads
                    .iter()
                    .map(|head| candidate(catalog, root, &id, &head.next_resource_id))
                    .collect::<Result<Vec<_>>>()?;
                finish(catalog, root, &pivot, &objects, false)?;
            }
            "complete" | "aborted" => {}
            _ => abort(catalog, root, parked, &pivot)?,
        }
        if !catalog.exists(
            "SELECT EXISTS(SELECT 1 FROM managed_fork_batches WHERE operation_id=?)",
            [&id],
        )? {
            catalog.finish_dead_pivot(&id, matches!(pivot.state.as_str(), "commit" | "complete"))?;
        }
    }
    Ok(())
}

fn query_pivot(catalog: &Catalog, request: &Request, execution: Option<&Execution>) -> Result<Value> {
    let operation = catalog.matching_operation(request)?;
    let pivot = catalog.writer_pivot(&operation.operation_id)?.ok_or_else(missing)?;
    if let Some(execution) = execution {
        pivot.check_scope(execution)?;
    }
    Ok(pivot.receipt())
}

pub fn query(catalog: &Catalog, request: &Request) -> Result<Value> {
    query_pivot(catalog, request, None)
}

pub fn query_execution(catalog: &Catalog, request: &Request, execution: &Execution) -> Result<Value> {
    query_pivot(catalog, request, Some(execution))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ForkOrigin {
    pub pivot_id: String,
    hold_token: String,
    grant_id: String,
    execution_epoch: i64,
}

pub(crate) fn validate_archived_origin(
    catalog: &Catalog,
    capture: &str,
    origin: &ForkOrigin,
    target: &Execution,
    source_heads: &HashMap<String, String>,
    target_volumes: &HashMap<String, String>,
) -> Result<()> {
    let record = catalog.require_statepoint(capture)?;
    let source = catalog.operation(&record.operation_id)?;
    let token: String = catalog.db.query_row(
        "SELECT hold_token_digest FROM native_backup_imports WHERE capture_id=?",
        [capture],
        |row| row.get(0),
    )?;
    if record.operation_id != origin.pivot_id
        || source.route_id != target.route_id
        || source.bundle_digest != target.bundle_digest
        || source.instance_id == target.instance_id
        || target.execution_epoch != 1
        || record.point.incarnation_id == target.incarnation_id
        || record.point.execution_epoch != origin.execution_epoch
        || token != sha256_digest(origin.hold_token.as_bytes())
    {
        return Err(fence_unproven("restore differs from its authorized archived source"));
    }
    // A migration imports the exact cut for this prepared target operation.
    // Its heads must be fresh local objects with the original logical IDs.
    // Other archive restores retain their independent-volume contract.
    let migrating = catalog.exists(
        "SELECT EXISTS(SELECT 1 FROM machine_migrations m
          JOIN managed_state_restores t ON t.operation_id=m.native_operation_id
          JOIN root_refs r ON r.owner_id=m.migration_id AND r.owner_kind=?11
          WHERE m.side='target' AND m.native_operation_id=?1 AND m.instance_id=?2
            AND m.state IN ('imported','prepared') AND m.decision_json IS NULL
            AND t.capture_id=?3 AND t.mode='clone_conflicts'
            AND r.resource_id=?4 AND r.state='active'
            AND json_extract(m.ticket_json,'$.mode')='live'
            AND json_extract(m.ticket_json,'$.target.bundle_digest')=?5
            AND json_extract(m.ticket_json,'$.target.execution.incarnation_id')=?6
            AND json_extract(m.ticket_json,'$.target.execution.execution_epoch')=?7
            AND json_extract(m.ticket_json,'$.source.execution.instance_id')=?8
            AND json_extract(m.ticket_json,'$.source.execution.incarnation_id')=?9
            AND json_extract(m.ticket_json,'$.source.execution.execution_epoch')=?10)",
        params![
            target.last_operation_id, target.instance_id, capture, record.point.representation_id,
            target.bundle_digest, target.incarnation_id, target.execution_epoch, source.instance_id,
            record.point.incarnation_id, record.point.execution_epoch, crate::disk_closure_import::KIND
        ],
    )?;
    let mut seen = HashSet::new();
    for disk in record
        .point
        .devices
        .iter()
        .filter_map(|device| device.block())
    {
        let Some(head) = &disk.writable_head_id else {
            continue;
        };
        let target_head = target_volumes.get(&disk.volume_id);
        let valid_target = if migrating {
            target_head.is_some_and(|target| target != head)
        } else {
            target_head.is_none()
        };
        if disk.grant_id.as_deref() != Some(origin.grant_id.as_str())
            || source_heads.get(&disk.volume_id) != Some(head)
            || !valid_target
            || !seen.insert(&disk.volume_id)
        {
            return Err(fence_unproven(
                "restore writers must match every sealed archived volume and its restore policy",
            ));
        }
    }
    if seen.len() != source_heads.len() || seen.len() != target_volumes.len() {
        return Err(fence_unproven(
            "restore contains writers outside the archived capture",
        ));
    }
    Ok(())
}

pub fn validate_fork_origin(
    catalog: &Catalog,
    origin: &ForkOrigin,
    target: &Execution,
    source_heads: &HashMap<String, String>,
    target_volumes: &HashMap<String, String>,
    exact_operation: Option<&str>,
) -> Result<()> {
    let point = catalog
        .writer_pivot(&origin.pivot_id)?
        .ok_or_else(missing)?;
    let source = catalog.operation(&origin.pivot_id)?;
    if point.state != "complete"
        || point.plan.hold_token != origin.hold_token
        || point.plan.previous_grant_id != origin.grant_id
        || point.epoch != origin.execution_epoch
        || source.bundle_digest != target.bundle_digest
        || source.route_id != target.route_id
        || point.incarnation_id == target.incarnation_id
        || point.plan.heads.len() != source_heads.len()
        || point
            .plan
            .heads
            .iter()
            .any(|head| source_heads.get(&head.volume_id) != Some(&head.head_resource_id))
    {
        return Err(fence_unproven(
            "restore does not name the complete sealed source pivot",
        ));
    }
    if let Some(operation) = exact_operation {
        let heads = exact_successors(catalog, &origin.pivot_id, Some(operation))?;
        if source.instance_id != target.instance_id
            || heads
                .iter()
                .any(|head| target_volumes.get(&head.volume_id) != Some(&head.head_resource_id))
        {
            return Err(generation_mismatch());
        }
    } else if point
        .plan
        .heads
        .iter()
        .any(|head| target_volumes.contains_key(&head.volume_id))
    {
        return Err(fence_unproven(
            "clone restore requires new writable volumes",
        ));
    }
    Ok(())
}

pub(crate) fn generation_mismatch() -> Fault {
    Fault::new(
        "E_VOLUME_GENERATION_MISMATCH",
        "captured volume cannot use the current writer generation",
    )
}

pub(crate) fn exact_successors(
    catalog: &Catalog,
    id: &str,
    new_operation: Option<&str>,
) -> Result<Vec<VolumeHead>> {
    let source = catalog.operation(id)?;
    if source.kind == "statepoint" {
        return Ok(Vec::new());
    }
    let pivot = catalog.writer_pivot(id)?.ok_or_else(missing)?;
    if pivot.state != "complete" || catalog.execution(&pivot.incarnation_id)?.phase != "exited" {
        return Err(generation_mismatch());
    }
    let mut heads = Vec::new();
    for captured in pivot.plan.heads {
        let next = VolumeHead {
            volume_id: captured.volume_id,
            head_resource_id: captured.next_resource_id,
        };
        catalog
            .volume_identity(&next)
            .map_err(|_| generation_mismatch())?;
        // A restore can obtain its writers before the target Guest runs. BEGIN is
        // recorded before the identity helper can write to the restored disk.
        // Ignore a previous grant only after fencing that exact pre-BEGIN attempt.
        if catalog.exists(
            "SELECT EXISTS(SELECT 1 FROM writer_sets s
            JOIN writer_grants g USING(operation_id) JOIN json_each(s.heads_json) h
            WHERE s.operation_id<>?1 AND (?2 IS NULL OR s.operation_id<>?2)
                AND json_extract(h.value, '$.head_resource_id')=?3
                AND NOT (
                    s.state='released' AND g.state='released' AND EXISTS(
                        SELECT 1 FROM managed_state_restores r
                        JOIN statepoints p USING(capture_id)
                        JOIN operations o ON o.operation_id=r.operation_id
                        JOIN executions e ON e.incarnation_id=g.incarnation_id
                            AND e.execution_epoch=g.execution_epoch AND e.last_operation_id=o.operation_id
                        LEFT JOIN target_activations a ON a.operation_id=o.operation_id
                        WHERE r.operation_id=s.operation_id AND p.operation_id=?1 AND r.mode='exact'
                            AND o.kind='restore_target' AND o.phase='ABORTED' AND o.decision='ABORT'
                            AND o.instance_id=?4 AND o.route_id=?5 AND o.bundle_digest=?6
                            AND e.phase='exited' AND e.instance_id=o.instance_id
                            AND e.route_id=o.route_id AND e.bundle_digest=o.bundle_digest
                            AND (a.operation_id IS NULL OR (
                                a.incarnation_id=e.incarnation_id AND a.execution_epoch=e.execution_epoch
                                AND a.phase IN ('authority_prepared','offered','failed_held')
                                AND a.decision='none' AND a.begin_revision IS NULL
                                AND a.wire_digest IS NULL AND a.commit_revision IS NULL
                            ))
                    )
                ))",
            params![id, new_operation, next.head_resource_id, source.instance_id, source.route_id, source.bundle_digest],
        )? {
            return Err(generation_mismatch());
        }
        heads.push(next);
    }
    Ok(heads)
}

#[cfg(test)]
#[test]
fn capture_budget_counts_the_shared_closure_and_new_heads_together() {
    use crate::blocks::BlockSpec;

    let temporary = tempfile::tempdir().unwrap();
    let catalog = Catalog::open(&temporary.path().join("catalog.sqlite"), "boot", "session").unwrap();
    catalog.db.execute_batch(
        "INSERT INTO runtime_bundles VALUES('bundle','reader',1);
         INSERT INTO operations VALUES
            ('launch','launch','digest','deep','machine','bundle',0,NULL,'COMPLETED','NONE',1);",
    ).unwrap();
    let insert_block = |spec: BlockSpec| {
        let identity = format!("identity-{}", spec.resource_id);
        catalog.db.execute(
            "INSERT INTO resources VALUES(?,'block_head','available','durable',?,'{}','digest','launch',1)",
            params![spec.resource_id, !spec.mutable()],
        ).unwrap();
        catalog.db.execute(
            "INSERT INTO managed_blocks VALUES(?,'launch',?,?)",
            params![spec.resource_id, serde_json::to_string(&spec).unwrap(), identity],
        ).unwrap();
        if spec.mutable() {
            catalog.db.execute(
                "INSERT INTO volume_heads VALUES(?,?,?)",
                params![spec.volume_id, spec.resource_id, identity],
            ).unwrap();
        }
    };
    insert_block(BlockSpec {
        resource_id: "shared".into(), capacity_bytes: 4096, volume_id: None, backing_id: None,
        content_sha256: None, sealed: true,
    });
    let mut heads = Vec::new();
    for volume in ["a", "b"] {
        let mut backing = String::from("shared");
        for depth in 1..=31 {
            let resource = format!("{volume}-{depth}");
            insert_block(BlockSpec {
                resource_id: resource.clone(), capacity_bytes: 4096, volume_id: Some(volume.into()),
                backing_id: Some(backing), content_sha256: None, sealed: depth < 31,
            });
            backing = resource;
        }
        heads.push(VolumeHead { volume_id: volume.into(), head_resource_id: backing });
    }
    check_capture_budget(&catalog, &heads[..1]).unwrap();
    let error = check_capture_budget(&catalog, &heads).unwrap_err();
    assert_eq!(error.code, "E_RESOURCE_LIMIT");
    assert_eq!(error.message, "writer pivot closure exceeds one descriptor packet");
}

#[cfg(test)]
#[test]
fn exact_restore_retries_only_a_fenced_writer_that_never_entered_identity() {
    let temporary = tempfile::tempdir().unwrap();
    let catalog = Catalog::open(&temporary.path().join("catalog.sqlite"), "boot", "session").unwrap();
    catalog.db.execute_batch(r#"
        INSERT INTO runtime_bundles VALUES('bundle','reader',1);
        INSERT INTO operations VALUES
            ('launch','launch','digest','deep','machine','bundle',0,NULL,'COMPLETED','NONE',1),
            ('hibernate','hibernate','digest','deep','machine','bundle',1,'source','COMPLETED','NONE',1),
            ('restore','restore_target','digest','deep','machine','bundle',1,NULL,'ABORTED','ABORT',1);
        INSERT INTO executions(incarnation_id,route_id,instance_id,execution_epoch,bundle_digest,host_boot_id,
            pid,pid_start_time,uid,phase,last_operation_id) VALUES
            ('source','deep','machine',1,'bundle','boot',10,10,1000,'exited','launch'),
            ('target','deep','machine',2,'bundle','boot',20,20,1000,'exited','restore');
        INSERT INTO resources VALUES
            ('volatile','descriptor','lost','volatile',1,'{}','digest','hibernate',1),
            ('head','block_head','available','durable',0,'{}','digest','hibernate',1);
        INSERT INTO volume_heads VALUES('volume','head','inode:1:1');
        INSERT INTO writer_sets VALUES
            ('launch','[]','released',1),
            ('restore','[{"volume_id":"volume","head_resource_id":"head"}]','released',1);
        INSERT INTO writer_grants VALUES
            ('old-grant','launch','source',1,'released',1),
            ('target-grant','restore','target',2,'released',1);
        INSERT INTO writer_pivots VALUES(
            'hibernate','source',1,'old-grant','next-grant','token',
            '{"previous_grant_id":"old-grant","previous_grant_revision":1,"next_grant_id":"next-grant",
              "hold_token":"token","heads":[{"volume_id":"volume","head_resource_id":"captured","next_resource_id":"head"}]}',
            'complete',1);
        INSERT INTO statepoints VALUES(
            'capture','representation','volatile','hibernate','source','{}','{}','hibernated','manifest',NULL,NULL,1);
        INSERT INTO managed_state_restores(operation_id,capture_id,mode,volume_map_json)
            VALUES('restore','capture','exact','{"volume":"volume"}');
    "#).unwrap();

    assert_eq!(exact_successors(&catalog, "hibernate", None).unwrap()[0].head_resource_id, "head");
    catalog.db.execute_batch(
        "INSERT INTO target_activations VALUES(
         'restore','bundle','machine','target',2,'session','boot',printf('%064d',1),printf('%032d',1),
         '{}',NULL,NULL,NULL,'failed_held','none',1,2)",
    ).unwrap();
    assert_eq!(exact_successors(&catalog, "hibernate", None).unwrap()[0].head_resource_id, "head");

    for transition in [
        "UPDATE executions SET phase='unknown' WHERE incarnation_id='target'",
        "UPDATE writer_grants SET state='unknown' WHERE grant_id='target-grant'",
        "UPDATE operations SET phase='COMPLETED',decision='NONE' WHERE operation_id='restore'",
        "UPDATE target_activations SET begin_revision=1,wire_digest='frame'",
        "UPDATE target_activations SET commit_revision=1,decision='commit'",
    ] {
        catalog.db.execute_batch("SAVEPOINT failure_case").unwrap();
        catalog.db.execute_batch(transition).unwrap();
        assert_eq!(
            exact_successors(&catalog, "hibernate", None).err().unwrap().code,
            "E_VOLUME_GENERATION_MISMATCH",
            "{transition}"
        );
        catalog.db.execute_batch("ROLLBACK TO failure_case; RELEASE failure_case").unwrap();
    }
}

pub(crate) fn require_capture_pivot(
    catalog: &Catalog,
    operation_id: &str,
    execution: &Execution,
    hold_token: &str,
    writers: &HashMap<String, (String, String)>,
) -> Result<()> {
    let pivot = catalog.writer_pivot(operation_id)?.ok_or_else(missing)?;
    pivot.check_scope(execution)?;
    if pivot.state != "complete"
        || pivot.plan.hold_token != hold_token
        || pivot.plan.heads.len() != writers.len()
        || pivot.plan.heads.iter().any(|head| {
            writers
                .get(&head.volume_id)
                .is_none_or(|(resource, grant)| {
                    *resource != head.head_resource_id || *grant != pivot.plan.previous_grant_id
                })
        })
    {
        return Err(fence_unproven(
            "capture lacks its complete sealed WriterPivot",
        ));
    }
    Ok(())
}

pub(crate) fn captured_heads(
    catalog: &Catalog, execution: &Execution, operation: &str, token: &str,
) -> Result<Vec<VolumeHead>> {
    let pivot = catalog.writer_pivot(operation)?.ok_or_else(missing)?;
    pivot.check_scope(execution)?;
    if pivot.state != "complete" || pivot.plan.hold_token != token {
        return Err(fence_unproven("the disk cut requires its exact completed writer pivot"));
    }
    Ok(pivot.plan.source_heads().map(|(volume, head)| VolumeHead {
        volume_id: volume.to_owned(), head_resource_id: head.to_owned(),
    }).collect())
}

impl Catalog {
    fn finish_dead_pivot(&mut self, id: &str, committed: bool) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if committed {
            tx.execute(
                "UPDATE root_refs SET owner_kind='pivot_recovery',revision=revision+1
                WHERE owner_kind='operation' AND owner_id=? AND state='active'",
                [id],
            )?;
        }
        tx.execute("UPDATE operations SET phase=?,decision=?,revision=revision+1 WHERE operation_id=? AND phase='NEW'",
            params![if committed {"COMPLETED"} else {"ABORTED"},if committed {"NONE"} else {"ABORT"},id])?;
        tx.execute(
            "UPDATE instance_bindings SET active_operation_id=NULL WHERE active_operation_id=?",
            [id],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn writer_pivot(&self, id: &str) -> Result<Option<Pivot>> {
        let row: Option<(String, i64, String, String, i64)> = self.db.query_row(
            "SELECT incarnation_id,execution_epoch,plan_json,state,revision FROM writer_pivots WHERE operation_id=?",
            [id], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)),
        ).optional()?;
        row.map(|(incarnation_id, epoch, plan, state, revision)| {
            Ok(Pivot {
                operation_id: id.into(),
                incarnation_id,
                epoch,
                plan: serde_json::from_str(&plan)
                    .map_err(|_| Fault::new("E_CATALOG", "invalid stored writer pivot plan"))?,
                state,
                revision,
            })
        })
        .transpose()
    }

    fn verify_pivot_writer(&self, id: &str, execution: &Execution, plan: &Plan) -> Result<()> {
        let grant = self
            .writer_grant(&plan.previous_grant_id)?
            .ok_or_else(missing)?;
        // A broker restart changes the grant revision even when the source
        // re-exports every original locked OFD. The native actor still holds the
        // admitted command and must replay it unchanged.
        let revision_matches = if grant.revision == plan.previous_grant_revision {
            true
        } else {
            let destinations: Option<String> = self.db.query_row(
                "SELECT json_extract(pivot_json,'$.destinations') FROM managed_fork_batches
                 WHERE operation_id=? AND source_incarnation=? AND token=? AND stage='pivoting'
                   AND source_released=0 AND json_extract(pivot_json,'$.next_grant_id')=?
                   AND json_extract(pivot_json,'$.previous_grant_revision')=?
                   AND json_extract(pivot_json,'$.reconciled_writer.id')=?
                   AND json_extract(pivot_json,'$.reconciled_writer.revision')=?",
                params![id, execution.incarnation_id, plan.hold_token, plan.next_grant_id,
                        plan.previous_grant_revision, grant.grant_id, grant.revision],
                |row| row.get(0),
            ).optional()?;
            destinations
                .as_deref()
                .and_then(|raw| serde_json::from_str::<HashMap<String, String>>(raw).ok())
                .is_some_and(|targets| {
                    targets.len() == plan.heads.len()
                        && plan.heads.iter().all(|head| {
                            targets.get(&head.volume_id) == Some(&head.next_resource_id)
                        })
                })
        };
        if !grant.belongs_to(&grant.operation_id, execution)
            || grant.state != "attached"
            || !revision_matches
        {
            return Err(fence_unproven(
                "writer pivot does not hold the exact current writer grant",
            ));
        }
        let held = self.writer_set(&grant.operation_id)?.ok_or_else(missing)?;
        if held.heads.len() != plan.heads.len()
            || held.heads.iter().zip(&plan.heads).any(|(old, selected)| {
                old.volume_id != selected.volume_id
                    || old.head_resource_id != selected.head_resource_id
            })
        {
            return Err(fence_unproven(
                "writer pivot must contain the complete current writer set",
            ));
        }
        Ok(())
    }

    fn start_writer_pivot(
        &mut self,
        id: &str,
        execution: &Execution,
        plan: &Plan,
        sources: &[Vec<BlockObject>],
    ) -> Result<Pivot> {
        self.verify_pivot_writer(id, execution, plan)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let created = tx.execute(
            "INSERT OR IGNORE INTO writer_pivots VALUES(?,?,?,?,?,?,?,'preparing',1)",
            params![
                id,
                execution.incarnation_id,
                execution.execution_epoch,
                plan.previous_grant_id,
                plan.next_grant_id,
                plan.hold_token,
                json!(plan).to_string()
            ],
        )?;
        if created != 1 {
            return Err(Fault::new(
                "E_IDEMPOTENCY_CONFLICT",
                "writer pivot operation or next grant ID already exists",
            ));
        }
        let grant_exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM writer_grants WHERE grant_id=?)",
            [&plan.next_grant_id],
            |row| row.get(0),
        )?;
        if grant_exists {
            return Err(Fault::new(
                "E_IDEMPOTENCY_CONFLICT",
                "replacement writer grant ID has been used",
            ));
        }
        for (head, source) in plan.heads.iter().zip(sources) {
            let spec = BlockSpec {
                resource_id: head.next_resource_id.clone(),
                capacity_bytes: source[0].spec.capacity_bytes,
                volume_id: Some(head.volume_id.clone()),
                backing_id: Some(head.head_resource_id.clone()),
                content_sha256: None,
                sealed: false,
            };
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO managed_blocks SELECT ?,?,?,NULL
                WHERE NOT EXISTS(SELECT 1 FROM resources WHERE resource_id=?)",
                params![
                    spec.resource_id,
                    id,
                    json!(spec).to_string(),
                    spec.resource_id
                ],
            )?;
            if inserted != 1 {
                return Err(Fault::new(
                    "E_IDEMPOTENCY_CONFLICT",
                    "writer pivot candidate resource ID already exists",
                ));
            }
        }
        tx.commit()?;
        self.writer_pivot(id)?.ok_or_else(missing)
    }

    fn remember_pivot_candidates(&mut self, id: &str, objects: &[BlockObject]) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for object in objects {
            if tx.execute("UPDATE managed_blocks SET backing_identity=?1 WHERE resource_id=?2 AND operation_id=?3
                AND (backing_identity IS NULL OR backing_identity=?1)",
                params![object.backing_identity,object.spec.resource_id,id])? != 1 {
                return Err(fence_unproven("preparing writer candidate identity changed"));
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn set_pivot_state(&self, id: &str, state: &str) -> Result<()> {
        self.db.execute(
            "UPDATE writer_pivots SET state=?,revision=revision+1 WHERE operation_id=?",
            [state, id],
        )?;
        Ok(())
    }

    fn abort_writer_pivot(&mut self, pivot: &Pivot) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for head in &pivot.plan.heads {
            tx.execute(
                "DELETE FROM managed_blocks WHERE resource_id=? AND operation_id=?",
                params![head.next_resource_id, pivot.operation_id],
            )?;
        }
        tx.execute(
            "UPDATE writer_pivots SET state='aborted',revision=revision+1 WHERE operation_id=?",
            [&pivot.operation_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn publish_writer_pivot(
        &mut self,
        pivot: &Pivot,
        old: &[BlockObject],
        new: &[BlockObject],
        live: bool,
    ) -> Result<()> {
        let previous = self
            .writer_grant(&pivot.plan.previous_grant_id)?
            .ok_or_else(missing)?;
        let id = &pivot.operation_id;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM writer_reservations WHERE operation_id=?",
            [&previous.operation_id],
        )?;
        tx.execute(
            "UPDATE writer_sets SET state='released',revision=revision+1 WHERE operation_id=?",
            [&previous.operation_id],
        )?;
        tx.execute(
            "UPDATE writer_grants SET state='released',revision=revision+1 WHERE grant_id=?",
            [&previous.grant_id],
        )?;
        let mut updated = Vec::new();
        for ((head, old), new) in pivot.plan.heads.iter().zip(old).zip(new) {
            blocks::publish_seal_record(&tx, id, old)?;
            blocks::publish_block_record(&tx, id, new)?;
            let changed = tx.execute(
                "UPDATE volume_heads SET head_resource_id=?,backing_identity=? WHERE volume_id=? AND head_resource_id=?",
                params![head.next_resource_id,new.backing_identity,head.volume_id,head.head_resource_id],
            )?;
            if changed != 1 {
                return Err(fence_unproven(
                    "old volume head changed during held pivot publication",
                ));
            }
            updated.push(VolumeHead {
                volume_id: head.volume_id.clone(),
                head_resource_id: head.next_resource_id.clone(),
            });
        }
        tx.execute(
            "INSERT INTO writer_sets VALUES(?,?,?,1)",
            params![
                id,
                json!(updated).to_string(),
                if live { "reserved" } else { "released" }
            ],
        )?;
        tx.execute(
            "INSERT INTO writer_grants VALUES(?,?,?,?,?,1)",
            params![
                pivot.plan.next_grant_id,
                id,
                pivot.incarnation_id,
                pivot.epoch,
                if live { "attached" } else { "released" }
            ],
        )?;
        if live {
            for (head, object) in updated.iter().zip(new) {
                tx.execute(
                    "INSERT INTO writer_reservations VALUES(?,?,?,?,?,?)",
                    params![
                        head.volume_id,
                        head.head_resource_id,
                        object.backing_identity,
                        id,
                        pivot.incarnation_id,
                        pivot.epoch
                    ],
                )?;
            }
        }
        tx.execute(
            "UPDATE writer_pivots SET state='complete',revision=revision+1 WHERE operation_id=?",
            [id],
        )?;
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn live_disk_backup_pivot_requires_its_exact_held_scope() {
    let directory = tempfile::tempdir().unwrap();
    let objects = File::open(directory.path()).unwrap();
    let mut catalog = Catalog::open(&directory.path().join("catalog.sqlite"), "boot", "session").unwrap();
    let token = "0123456789abcdef0123456789abcdef";
    catalog.db.execute_batch(
        "INSERT INTO runtime_bundles VALUES('bundle','reader',1);
         INSERT INTO operations VALUES
             ('launch','launch','digest','deep','machine','bundle',0,NULL,'COMPLETED','NONE',1),
             ('backup','disk_backup_live','digest','deep','machine','bundle',1,'source','NEW','NONE',1);
         INSERT INTO executions(incarnation_id,route_id,instance_id,execution_epoch,bundle_digest,host_boot_id,
             pid,pid_start_time,uid,phase,last_operation_id) VALUES
             ('source','deep','machine',1,'bundle','boot',10,10,1000,'registered','launch');
         INSERT INTO instance_bindings(route_id,instance_id,execution_epoch,incarnation_id,active_operation_id)
             VALUES('deep','machine',1,'source','backup');",
    ).unwrap();
    catalog.db.execute(
        "INSERT INTO managed_fork_batches(operation_id,source_incarnation,serve_instance,capture_id,template,children,
              session,token,anchor,network_gate,original,stage)
          VALUES('backup','source','serve','point','{}','[]',1,?,'anchor',0,'RUNNING','pivoting')",
        [token],
    ).unwrap();
    let mut request: Request = serde_json::from_value(json!({
        "protocol": "WorkerResource/1", "request_id": "prepare", "method": "PrepareWriterPivot",
        "route_id": "deep", "bundle_digest": "bundle", "operation_id": "backup", "request_digest": "digest",
        "expected": {"instance_id": "machine", "incarnation_id": "source", "execution_epoch": 1},
        "payload": {
            "previous_grant_id": "old-grant", "previous_grant_revision": 1,
            "next_grant_id": "new-grant", "hold_token": token,
            "heads": [{"volume_id": "volume", "head_resource_id": "original", "next_resource_id": "replacement"}]
        }
    })).unwrap();
    let execution = catalog.execution("source").unwrap();
    let mut parked = HashMap::new();
    let mut attempt = |catalog: &mut Catalog, request: &Request| {
        prepare(catalog, &objects, &mut parked, request, &execution).err().expect("the disk fixture has no registered block")
    };

    // Only the matching operation, source and hold may proceed to disk lookup.
    let selected = attempt(&mut catalog, &request);
    assert_eq!(selected.code, "E_NOT_FOUND", "{selected}");
    assert_eq!(selected.message, "managed block object is absent");
    request.payload["hold_token"] = json!("fedcba9876543210fedcba9876543210");
    let wrong_token = attempt(&mut catalog, &request);
    assert!(wrong_token.message.contains("outside its held capture"), "{wrong_token}");
    request.payload["hold_token"] = json!(token);
    catalog.db.execute("UPDATE managed_fork_batches SET stage='source_return'", []).unwrap();
    let released = attempt(&mut catalog, &request);
    assert!(released.message.contains("outside its held capture"), "{released}");
    request.expected.as_mut().unwrap().execution_epoch = 2;
    let stale = attempt(&mut catalog, &request);
    assert_eq!(stale.code, "E_STALE_EXECUTION", "{stale}");
}
