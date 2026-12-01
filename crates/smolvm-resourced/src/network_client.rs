//! Scoped WorkerResource/1 TAP handoff to an authenticated VMM.

use crate::client::QueryError;
use crate::ipc::{self, FdEntry, Expected};
use crate::native_client::Client;
pub use crate::network_lease_catalog::{AttachmentDescriptor, TapLease};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::os::fd::OwnedFd;
use std::path::PathBuf;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerNetworkScope {
    pub socket: PathBuf,
    pub bundle_digest: String,
    pub operation_id: String,
    pub request_digest: String,
    pub instance_id: String,
    pub incarnation_id: String,
    pub execution_epoch: i64,
    pub attachment_id: String,
}

impl WorkerNetworkScope {
    pub fn acquire(&self) -> Result<(TapLease, OwnedFd), QueryError> {
        let (lease, table, mut fds) = self.call(
            "AcquireNetworkAttachment",
            json!({"attachment_id":self.attachment_id}),
        )?;
        if fds.len() != 1
            || table.len() != 1
            || table[0].index != 0
            || table[0].role != "network_tap"
            || table[0].resource_id != self.attachment_id
        {
            return Err(protocol("expected one matching TAP descriptor"));
        }
        if !matches!(lease.state.as_str(), "offered" | "attached") || lease.gate != "closed" {
            return Err(protocol(
                "Worker did not offer a quarantined network attachment",
            ));
        }
        Ok((lease, fds.pop().expect("one checked descriptor")))
    }

    pub fn acknowledge(&self, lease: &TapLease) -> Result<TapLease, QueryError> {
        let attached = self.transition("AckNetworkAttachment", lease,
            if lease.state == "attached" { lease.revision - 1 } else { lease.revision })?;
        if attached.state != "attached"
            || attached.gate != "closed"
        {
            return Err(protocol("network acknowledgement changed the lease"));
        }
        Ok(attached)
    }

    /// Publish the acknowledged lease of a cold execution. A restored target
    /// can open its port only through the private Guest activation authority.
    pub fn publish_initial(&self, lease: &TapLease) -> Result<TapLease, QueryError> {
        let published = self.transition("PublishInitialNetworkAttachment", lease, lease.revision)?;
        if published.state != "attached"
            || published.gate != "open"
            || published.revision != lease.revision
        {
            return Err(protocol("network publication changed the lease"));
        }
        Ok(published)
    }

    fn transition(&self, method: &str, lease: &TapLease, revision: i64) -> Result<TapLease, QueryError> {
        let (next, _, fds) = self.call(method, json!({
            "attachment_id":self.attachment_id, "lease_id":lease.lease_id, "expected_revision":revision,
        }))?;
        if !fds.is_empty() || next.lease_id != lease.lease_id || next.attachment != lease.attachment
            || next.broker_session_id != lease.broker_session_id {
            return Err(protocol("network transition changed the lease"));
        }
        Ok(next)
    }

    fn call(&self, method: &str, payload: Value) -> Result<(TapLease, Vec<FdEntry>, Vec<OwnedFd>), QueryError> {
        if self.execution_epoch <= 0 { return Err(protocol("network launch requires an active epoch")); }
        let client = Client { socket: &self.socket, bundle: &self.bundle_digest };
        let scope = Expected { instance_id: self.instance_id.clone(), incarnation_id: Some(self.incarnation_id.clone()), execution_epoch: self.execution_epoch };
        let (lease, table, fds): (TapLease, _, _) = client.exchange(method, Some(&scope),
            Some((&self.operation_id, &self.request_digest)), payload)?;
        if lease.route_id != "deep"
            || lease.bundle_digest != self.bundle_digest
            || lease.operation_id != self.operation_id
            || lease.instance_id != self.instance_id
            || lease.incarnation_id.as_deref() != Some(&self.incarnation_id)
            || lease.execution_epoch != Some(self.execution_epoch)
            || lease.attachment.attachment_id != self.attachment_id
            || lease.attachment.schema != "NetworkAttachment/1"
            || !ipc::valid_id(&lease.lease_id)
            || lease.revision < 1
        {
            return Err(protocol(
                "Worker replied with a different network execution or attachment",
            ));
        }
        Ok((lease, table, fds))
    }
}

fn protocol(message: &str) -> QueryError {
    QueryError {
        code: "E_PROTOCOL_UNSUPPORTED".to_owned(),
        message: message.to_owned(),
    }
}
