//! Target identity and activation are driven only over the measured VMM's private authority.

use crate::activation_authority::{IdentityPhase, TargetAuthority, FRAME_SIZE};
use crate::activation_catalog::{fixed_hex, ActivationReceipt};
use crate::catalog::{Catalog, Execution, Operation};
use crate::ipc::{Fault, Request, Result};
use crate::network_runtime::NetworkRuntime;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::cell::RefCell;
use std::os::fd::OwnedFd;
use std::rc::Rc;

#[derive(Default)]
pub(crate) struct ActivationRuntime {
    targets: HashMap<String, Target>,
}

struct Target {
    authority: TargetAuthority,
    progress: Rc<Request>,
    private: RefCell<Option<ActivationReceipt>>,
}

fn held() -> Fault {
    Fault::new(
        "E_FENCE_UNPROVEN",
        "target activation is held or its private authority is unavailable",
    )
}

pub(crate) fn receipt(
    catalog: &Catalog,
    execution: &Execution,
    request: &Request,
) -> Result<ActivationReceipt> {
    checked_target(&catalog.scoped_operation_head(request)?, execution)?;
    bound(catalog.activation(&execution.last_operation_id)?, execution)
}

fn checked_target(op: &Operation, execution: &Execution) -> Result<()> {
    if op.operation_id == execution.last_operation_id && op.kind == "restore_target" { return Ok(()); }
    Err(Fault::new("E_STALE_EXECUTION", "operation is outside this target activation"))
}

fn bound(record: ActivationReceipt, execution: &Execution) -> Result<ActivationReceipt> {
    if record.matches(execution) { return Ok(record); }
    Err(Fault::new("E_STALE_EXECUTION", "activation belongs to another execution"))
}

fn verify_binding(
    catalog: &Catalog,
    execution: &Execution,
    record: &ActivationReceipt,
) -> Result<()> {
    let current = catalog.activation_binding(record.binding.input.clone(), execution)?;
    if catalog.activation_digest(&current)? == record.context_digest {
        return Ok(());
    }
    Err(Fault::new(
        "E_STALE_REVISION",
        "capture, network or writer binding changed",
    ))
}

impl ActivationRuntime {
    pub(crate) fn acquire(
        &mut self, catalog: &Catalog, execution: &Execution, op: &Operation, request: &Request, input: serde_json::Value,
    ) -> Result<(ActivationReceipt, [OwnedFd; 2])> {
        catalog.ready()?;
        checked_target(op, execution)?;
        let input = serde_json::from_value(input).map_err(|e| Fault::invalid(e.to_string()))?;
        let binding = catalog.activation_binding(input, execution)?;
        let context = catalog.activation_digest(&binding)?;
        let id = &op.operation_id;
        let record = match catalog.activation(id) {
            Ok(record) if record.context_digest == context => bound(record, execution)?,
            Ok(_) => return Err(Fault::new("E_IDEMPOTENCY_CONFLICT", "activation binding changed")),
            Err(error) if error.code == "E_NOT_FOUND" => {
                let mut challenge = [0; 16];
                getrandom::fill(&mut challenge).map_err(|_| Fault::new("E_HOST_IO", "cannot generate activation challenge"))?;
                let authority = TargetAuthority::new(challenge, execution.execution_epoch as u64, fixed_hex(&context)?)?;
                let record = catalog.store_activation(&binding, challenge)?;
                self.targets.insert(id.clone(), Target {
                    authority, private: RefCell::default(), progress: Rc::new(request.derived("ProgressManagedForkTarget", serde_json::json!({}))),
                });
                record
            }
            Err(error) => return Err(error),
        };
        let target = self.targets.get_mut(id).ok_or_else(held)?;
        if record.phase != "authority_prepared" { return Err(held()); }
        let offer = target.private.get_mut().get_or_insert_with(|| {
            let mut offer = record;
            offer.phase = "offered".into();
            offer.prior_revision = offer.revision;
            offer.revision += 1;
            offer
        });
        if offer.phase != "offered" { return Err(held()); }
        Ok((offer.clone(), [target.authority.duplicate_for_vmm()?,
            target.authority.event.duplicate_fd().map_err(crate::statepoint_capture::host_io)?]))
    }

    pub(crate) fn events(&self) -> impl Iterator<Item = &crate::capture_wake::Wake> {
        self.targets.values().map(|target| &target.authority.event)
    }

    pub(crate) fn take_events(&self) -> std::io::Result<Vec<Rc<Request>>> {
        let mut ready = Vec::new();
        for target in self.targets.values() {
            if target.authority.event.take()? { ready.push(Rc::clone(&target.progress)); }
        }
        Ok(ready)
    }

    fn begin(
        &mut self,
        catalog: &Catalog,
        network: &NetworkRuntime,
        execution: &Execution,
        record: ActivationReceipt,
        frame_hex: &str,
        verify_process: impl Fn() -> Result<()>,
    ) -> Result<ActivationReceipt> {
        let frame = hex::decode(frame_hex).map_err(|_| Fault::invalid("invalid Guest identity frame"))?;
        let bound_network = match &record.binding.network {
            None => frame.len() == FRAME_SIZE,
            Some(network) => frame.get(FRAME_SIZE..) == Some(network.identity_bytes()?.as_slice()),
        };
        if !bound_network || frame.get(191).copied() != Some(u8::from(record.binding.input.preserve_identity)) {
            return Err(Fault::new("E_STALE_EXECUTION", "Guest identity frame differs from the bound activation"));
        }
        verify_binding(catalog, execution, &record)?;
        if record.binding.input.preserve_identity {
            crate::network_transfer::permit_activation(catalog, &execution.last_operation_id)?;
            verify_process()?;
        }
        let target = self.targets.get_mut(&execution.last_operation_id).ok_or_else(held)?;
        target.authority.check_frame(&frame)?;
        let current = target.private.get_mut().as_mut()
            .filter(|r| r.phase == "offered" && r.revision == record.revision).ok_or_else(held)?;
        current.phase = "applying".into();
        current.wire_digest = Some(hex::encode(Sha256::digest(&frame)));
        current.begin_revision = Some(current.revision);
        current.prior_revision = current.revision;
        current.revision += 1;
        let record = current.clone();
        if record.binding.input.preserve_identity {
            let record = catalog.publish_private_activation(&record, "committing")?;
            target.private.take();
            let record = Self::arm(catalog, network, record)?;
            target.authority.begin(&frame)?;
            return Ok(record);
        }
        let phase = target.authority.begin(&frame)?;
        self.observe_held(catalog, &record, phase)
    }

    pub(crate) fn advance(
        &mut self, catalog: &Catalog, network: &NetworkRuntime, execution: &Execution,
        op: &Operation, verify_process: impl Fn() -> Result<()>,
    ) -> Result<ActivationReceipt> {
        checked_target(op, execution)?;
        if crate::managed_fork::target_cancelled(catalog, &op.operation_id)? {
            return Err(Fault::new("E_CANCELLED","the batch cancelled this unpublished target"));
        }
        let private = self.targets.get(&op.operation_id).and_then(|target| target.private.borrow().clone());
        let mut record = bound(match private { Some(record) => record, None => catalog.activation(&op.operation_id)? }, execution)?;
        let observing_identity = record.phase == "applying";
        match record.phase.as_str() {
            "offered" => {
                let frame = crate::managed_fork::identity_frame(catalog, op, &record)?;
                return self.begin(catalog, network, execution, record, &frame, verify_process);
            }
            "applying" | "committing" | "policy_armed" => {
                verify_binding(catalog, execution, &record)?;
                let phase = self.authority(&record)?.status()?;
                record = self.observe_activation(catalog, network, &record, phase, &verify_process)?;
                if record.binding.input.preserve_identity || phase == IdentityPhase::Activating { return Ok(record); }
            }
            "released" => verify_process()?,
            "identity_ready" | "failed_held" => (),
            _ => return Err(held()),
        }
        if !matches!(record.phase.as_str(), "identity_ready" | "committing" | "policy_armed") { return Ok(record); }
        self.commit(catalog, network, execution, record, observing_identity, None, verify_process)
    }

    pub(crate) fn commit(
        &self,
        catalog: &Catalog,
        network: &NetworkRuntime,
        execution: &Execution,
        mut record: ActivationReceipt,
        identity_observed: bool,
        expected_revision: Option<i64>,
        verify_process: impl Fn() -> Result<()>,
    ) -> Result<ActivationReceipt> {
        let id = &execution.last_operation_id;
        let owner = crate::machine_migration::permit_target_activation(catalog, id)
            .and_then(|()| crate::network_transfer::permit_activation(catalog, id));
        if let Err(error) = owner {
            if expected_revision.is_none() && error.code == "E_FENCE_UNPROVEN" { return Ok(record); }
            return Err(error);
        }
        let revision = match record.phase.as_str() {
            "identity_ready" => record.revision,
            "committing" | "policy_armed" | "released" => record.commit_revision.ok_or_else(held)?,
            _ => return Err(held()),
        };
        if expected_revision.is_some_and(|expected| expected != revision) {
            return Err(Fault::new("E_STALE_REVISION", "target activation changed"));
        }
        if record.phase == "released" {
            return Ok(record);
        }
        verify_binding(catalog, execution, &record)?;
        let authority = self.authority(&record)?;
        if record.phase == "identity_ready" {
            if !identity_observed {
                let phase = authority.status()?;
                if phase != IdentityPhase::IdentityReady {
                    self.observe_held(catalog, &record, phase)?;
                    return Err(held());
                }
            }
            // The caller's decision is durable before policy installation or Guest release.
            record = catalog.transition_activation(&record, "committing", "commit")?;
        }
        if record.phase == "committing" && record.binding.network.is_some() {
            verify_process()?;
            record = Self::arm(catalog, network, record)?;
        }
        verify_process()?;
        let phase = authority.release()?;
        self.observe_activation(catalog, network, &record, phase, verify_process)
    }

    fn arm(catalog: &Catalog, network: &NetworkRuntime, record: ActivationReceipt) -> Result<ActivationReceipt> {
        let Some(binding) = &record.binding.network else { return Ok(record); };
        network.arm_target(binding)?;
        catalog.transition_activation(&record, "policy_armed", "commit")
    }

    fn observe_activation(
        &self,
        catalog: &Catalog,
        network: &NetworkRuntime,
        record: &ActivationReceipt,
        observed: IdentityPhase,
        verify_process: impl Fn() -> Result<()>,
    ) -> Result<ActivationReceipt> {
        if observed != IdentityPhase::Released {
            return self.observe_held(catalog, record, observed);
        }
        if record.decision != "commit" {
            return Err(held());
        }
        verify_process()?;
        eprintln!("resourced activation operation={} phase=guest_release unix_ms={}",
            record.binding.execution.operation_id, crate::boot_environment::wall_ms());
        match &record.binding.network {
            None if record.phase == "committing" => {
                catalog.transition_activation(record, "released", "commit")
            }
            Some(binding) if record.phase == "policy_armed" => {
                let published = network.publish_target(catalog, binding).and_then(|()| {
                    verify_process()?;
                    catalog.transition_activation(record, "released", "commit")
                });
                if published.is_err() && network.close_target(binding).is_err() {
                    catalog.transition_activation(record, "unknown", "commit")?;
                }
                published
            }
            _ => Err(held()),
        }
    }

    fn observe_held(
        &self,
        catalog: &Catalog,
        record: &ActivationReceipt,
        observed: IdentityPhase,
    ) -> Result<ActivationReceipt> {
        let phase = match (record.phase.as_str(), observed) {
            ("applying", IdentityPhase::IdentityReady) => "identity_ready",
            (_, IdentityPhase::FailedHeld) => "failed_held",
            (_, IdentityPhase::Applying) if record.binding.input.preserve_identity => return Ok(record.clone()),
            ("applying", IdentityPhase::Applying)
            | ("identity_ready", IdentityPhase::IdentityReady)
            | (
                "committing" | "policy_armed",
                IdentityPhase::Activating | IdentityPhase::IdentityReady,
            ) => return Ok(record.clone()),
            _ => return Err(held()),
        };
        let operation = &record.binding.execution.operation_id;
        let target = self.targets.get(operation).ok_or_else(held)?;
        if target.private.borrow().is_some() {
            let published = catalog.publish_private_activation(record, phase)?;
            eprintln!("resourced activation operation={operation} phase={phase} unix_ms={}", crate::boot_environment::wall_ms());
            target.private.take();
            return Ok(published);
        }
        catalog.transition_activation(record, phase, &record.decision)
    }

    fn authority(&self, record: &ActivationReceipt) -> Result<&TargetAuthority> {
        self.targets.get(&record.binding.execution.operation_id).map(|target| &target.authority).ok_or_else(held)
    }

    pub(crate) fn forget_operation(&mut self, operation: &str) {
        self.targets.remove(operation);
    }
}
