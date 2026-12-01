//! Target identity and activation are driven only over the measured VMM's private authority.

use crate::activation_authority::{IdentityPhase, TargetAuthority, FRAME_SIZE, NETWORK_FRAME_SIZE};
use crate::activation_catalog::{fixed_hex, ActivationInput, ActivationReceipt};
use crate::catalog::{Catalog, Execution};
use crate::ipc::{Fault, Request, Result};
use crate::network_runtime::NetworkRuntime;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::cell::RefCell;
use std::os::fd::OwnedFd;

#[derive(Default)]
pub(crate) struct ActivationRuntime {
    authorities: HashMap<String, TargetAuthority>,
    private_phases: RefCell<HashMap<String, ActivationReceipt>>,
}

fn check_revision(actual: i64, expected: i64) -> Result<()> {
    if expected == actual {
        return Ok(());
    }
    Err(Fault::new("E_STALE_REVISION", "target activation changed"))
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
    check_operation(catalog, execution, request)?;
    let receipt = catalog.activation(&execution.last_operation_id)?;
    if !receipt.matches(execution) {
        return Err(Fault::new(
            "E_STALE_EXECUTION",
            "activation belongs to another execution",
        ));
    }
    Ok(receipt)
}

fn check_operation(catalog: &Catalog, execution: &Execution, request: &Request) -> Result<()> {
    let operation = catalog.matching_operation(request)?;
    if operation.operation_id != execution.last_operation_id || operation.kind != "restore_target" {
        return Err(Fault::new(
            "E_STALE_EXECUTION",
            "operation is outside this target activation",
        ));
    }
    Ok(())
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
    pub(crate) fn current(&self, catalog: &Catalog, execution: &Execution, request: &Request) -> Result<ActivationReceipt> {
        if let Some(record) = self.private_phases.borrow().get(&execution.last_operation_id) {
            check_operation(catalog, execution, request)?;
            if record.matches(execution) {
                return Ok(record.clone());
            }
            return Err(held());
        }
        receipt(catalog, execution, request)
    }

    pub(crate) fn acquire(
        &mut self, catalog: &Catalog, execution: &Execution, request: &Request,
        input: serde_json::Value,
    ) -> Result<(ActivationReceipt, [OwnedFd; 2])> {
        let mut record = self.prepare(catalog, execution, request, serde_json::from_value(input)
            .map_err(|error| Fault::invalid(error.to_string()))?)?;
        let mut private = self.private_phases.borrow_mut();
        let id = execution.last_operation_id.clone();
        if let Some(prior) = private.get(&id) {
            record = prior.clone();
        } else if record.phase == "authority_prepared" {
            record.phase = "offered".into();
            record.prior_revision = record.revision;
            record.revision += 1;
        }
        if record.phase != "offered" {
            return Err(held());
        }
        let authority = self.authority(&record)?;
        let fds = [authority.duplicate_for_vmm()?, authority.event.duplicate_fd()
            .map_err(crate::statepoint_capture::host_io)?];
        private.insert(id, record.clone());
        Ok((record, fds))
    }

    pub(crate) fn events(&self) -> impl Iterator<Item = &crate::capture_wake::Wake> {
        self.authorities.values().map(|authority| &authority.event)
    }

    pub(crate) fn take_events(&self) -> std::io::Result<Vec<String>> {
        let mut ready = Vec::new();
        for (operation, authority) in &self.authorities {
            if authority.event.take()? {
                ready.push(operation.clone());
            }
        }
        Ok(ready)
    }

    fn prepare(
        &mut self,
        catalog: &Catalog,
        execution: &Execution,
        request: &Request,
        input: ActivationInput,
    ) -> Result<ActivationReceipt> {
        catalog.ready()?;
        let operation = catalog.active_operation(request)?;
        if operation.kind != "restore_target"
            || operation.operation_id != execution.last_operation_id
        {
            return Err(Fault::new(
                "E_STALE_EXECUTION",
                "operation is outside this target activation",
            ));
        }
        let binding = catalog.activation_binding(input, execution)?;
        let context = catalog.activation_digest(&binding)?;
        match receipt(catalog, execution, request) {
            Ok(record) if record.context_digest == context => return Ok(record),
            Ok(_) => {
                return Err(Fault::new(
                    "E_IDEMPOTENCY_CONFLICT",
                    "activation binding changed",
                ))
            }
            Err(error) if error.code == "E_NOT_FOUND" => {}
            Err(error) => return Err(error),
        }
        let mut challenge = [0; 16];
        getrandom::fill(&mut challenge)
            .map_err(|_| Fault::new("E_HOST_IO", "cannot generate activation challenge"))?;
        let authority = TargetAuthority::new(
            challenge,
            execution.execution_epoch as u64,
            fixed_hex(&context)?,
        )?;
        let record = catalog.store_activation(&binding, challenge)?;
        self.authorities
            .insert(execution.last_operation_id.clone(), authority);
        Ok(record)
    }

    pub(crate) fn begin(
        &mut self,
        catalog: &Catalog,
        execution: &Execution,
        record: ActivationReceipt,
        frame_hex: &str,
    ) -> Result<ActivationReceipt> {
        let frame = match &record.binding.network {
            None => fixed_hex::<FRAME_SIZE>(frame_hex)?.to_vec(),
            Some(network) => {
                let frame = fixed_hex::<NETWORK_FRAME_SIZE>(frame_hex)?;
                if frame[FRAME_SIZE..] != network.identity_bytes()? {
                    return Err(Fault::new(
                        "E_STALE_EXECUTION",
                        "Guest identity frame differs from the bound source or target network",
                    ));
                }
                frame.to_vec()
            }
        };
        verify_binding(catalog, execution, &record)?;
        let authority = self.authorities.get_mut(&execution.last_operation_id).ok_or_else(held)?;
        authority.check_frame(&frame)?;
        let record = {
            let mut private = self.private_phases.borrow_mut();
            let current = private.get_mut(&execution.last_operation_id)
                .filter(|current| current.phase == "offered" && current.revision == record.revision)
                .ok_or_else(held)?;
            current.phase = "applying".into();
            current.wire_digest = Some(hex::encode(Sha256::digest(&frame)));
            current.begin_revision = Some(current.revision);
            current.prior_revision = current.revision;
            current.revision += 1;
            current.clone()
        };
        let phase = authority.begin(&frame)?;
        self.observe_held(catalog, &record, phase)
    }

    pub(crate) fn poll(
        &self,
        catalog: &Catalog,
        network: &NetworkRuntime,
        execution: &Execution,
        request: &Request,
        verify_process: impl Fn() -> Result<()>,
    ) -> Result<ActivationReceipt> {
        let record = self.current(catalog, execution, request)?;
        if !matches!(
            record.phase.as_str(),
            "applying" | "identity_ready" | "committing" | "policy_armed"
        ) {
            return Ok(record);
        }
        verify_binding(catalog, execution, &record)?;
        let phase = self.authority(&record)?.status()?;
        self.observe_activation(catalog, network, &record, phase, verify_process)
    }

    pub(crate) fn commit(
        &self,
        catalog: &Catalog,
        network: &NetworkRuntime,
        execution: &Execution,
        request: &Request,
        expected_revision: i64,
        verify_process: impl Fn() -> Result<()>,
    ) -> Result<ActivationReceipt> {
        crate::machine_migration::permit_target_activation(catalog, &execution.last_operation_id)?;
        crate::network_transfer::permit_activation(catalog, &execution.last_operation_id)?;
        let mut record = receipt(catalog, execution, request)?;
        match record.phase.as_str() {
            "identity_ready" => check_revision(record.revision, expected_revision)?,
            "committing" | "policy_armed" | "released" => {
                check_revision(
                    record.commit_revision.ok_or_else(held)?,
                    expected_revision,
                )?;
            }
            _ => return Err(held()),
        }
        if record.phase == "released" {
            return Ok(record);
        }
        verify_binding(catalog, execution, &record)?;
        let authority = self.authority(&record)?;
        if record.phase == "identity_ready" {
            let phase = authority.status()?;
            if phase != IdentityPhase::IdentityReady {
                self.observe_held(catalog, &record, phase)?;
                return Err(held());
            }
            verify_process()?;
            // The caller's decision is durable before policy installation or Guest release.
            record = catalog.transition_activation(&record, "committing", "commit")?;
        }
        if let Some(binding) = &record.binding.network {
            if record.phase == "committing" {
                network.arm_target(binding)?;
                record = catalog.transition_activation(&record, "policy_armed", "commit")?;
            }
        }
        verify_process()?;
        let phase = authority.release()?;
        self.observe_activation(catalog, network, &record, phase, verify_process)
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
            ("applying", IdentityPhase::Applying)
            | ("identity_ready", IdentityPhase::IdentityReady)
            | (
                "committing" | "policy_armed",
                IdentityPhase::Activating | IdentityPhase::IdentityReady,
            ) => return Ok(record.clone()),
            _ => return Err(held()),
        };
        let operation = &record.binding.execution.operation_id;
        let mut private = self.private_phases.borrow_mut();
        if private.contains_key(operation) {
            let published = catalog.publish_private_activation(record, phase)?;
            eprintln!("resourced activation operation={operation} phase={phase} unix_ms={}",
                crate::boot_environment::wall_ms());
            private.remove(operation);
            return Ok(published);
        }
        catalog.transition_activation(record, phase, &record.decision)
    }

    fn authority(&self, record: &ActivationReceipt) -> Result<&TargetAuthority> {
        self.authorities
            .get(&record.binding.execution.operation_id)
            .ok_or_else(held)
    }

    pub(crate) fn forget(&mut self, execution: &Execution) {
        self.forget_operation(&execution.last_operation_id);
    }

    pub(crate) fn forget_operation(&mut self, operation: &str) {
        self.authorities.remove(operation);
        self.private_phases.get_mut().remove(operation);
    }
}
