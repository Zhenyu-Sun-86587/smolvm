//! Synchronous one-shot WorkerResource/1 queries for local control processes.

pub use crate::catalog::Operation as OperationReceipt;
use crate::ipc::{self, PROTOCOL, valid_digest, valid_id};
use serde::{de::DeserializeOwned, Deserialize};
use std::os::fd::OwnedFd;
use socket2::Socket;
use serde_json::{Value, json};
use std::{fmt, path::Path, time::Duration};

const ROUTE: &str = "deep";

#[derive(Clone, Debug, Deserialize)]
pub struct QueryError {
    pub code: String,
    pub message: String,
}

/// Construct a scoped Worker protocol error for a local client or Serve.
pub fn fault(code: &str, message: impl ToString) -> QueryError {
    QueryError { code: code.into(), message: message.to_string() }
}

impl fmt::Display for QueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for QueryError {}

pub(crate) type WorkerReply<T> = (T, Vec<ipc::FdEntry>, Vec<OwnedFd>, Socket);

/// The caller selects the existing method deadline and whether the reply must come from the root Worker.
pub(crate) fn exchange<T: DeserializeOwned>(
    path: &Path, packet: Value, seconds: u64, privileged: bool,
) -> Result<WorkerReply<T>, QueryError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Reply<T> {
        protocol: String,
        request_id: Option<String>,
        result: Option<T>,
        error: Option<QueryError>,
        #[serde(default)]
        fd_table: Vec<ipc::FdEntry>,
    }
    let id = packet["request_id"].as_str();
    let transport = |e: std::io::Error| fault("E_RESOURCED_UNAVAILABLE", e);
    let socket = ipc::connect(path).map_err(transport)?;
    if privileged && ipc::peer(&socket).map_err(transport)?.uid != 0 {
        return Err(fault("E_PERMISSION_DENIED", "a privileged local Worker is required"));
    }
    socket.set_read_timeout(Some(Duration::from_secs(seconds))).map_err(transport)?;
    socket.set_write_timeout(Some(Duration::from_secs(seconds.min(5)))).map_err(transport)?;
    let bytes = packet.to_string();
    if bytes.len() > ipc::MAX_PACKET { return Err(fault("E_RESOURCE_LIMIT", "Worker request exceeds packet limit")); }
    ipc::send(&socket, bytes.as_bytes()).map_err(transport)?;
    let raw = ipc::receive_packet(&socket).map_err(|e| fault(e.code, e.message))?;
    let reply: Reply<T> = serde_json::from_slice(&raw.body)
        .map_err(|e| fault("E_PROTOCOL_UNSUPPORTED", e))?;
    if reply.protocol != PROTOCOL || reply.request_id.as_deref() != id
        || raw.descriptors.len() != reply.fd_table.len()
        || !reply.fd_table.iter().enumerate().all(|(i,e)| i == e.index && valid_id(&e.resource_id)) {
        return Err(fault("E_PROTOCOL_UNSUPPORTED", "invalid Worker response envelope"));
    }
    match (reply.result, reply.error) {
        (Some(result), None) => Ok((result, reply.fd_table, raw.descriptors, socket)),
        (None, Some(e)) if raw.descriptors.is_empty() => Err(e),
        _ => Err(fault("E_PROTOCOL_UNSUPPORTED", "invalid Worker result")),
    }
}

pub(crate) fn without_fds<T>((result, _, fds, _): WorkerReply<T>) -> Result<T, QueryError> {
    if !fds.is_empty() { return Err(fault("E_PROTOCOL_UNSUPPORTED", "unexpected Worker descriptors")); }
    Ok(result)
}

pub(crate) fn document<T: DeserializeOwned>(
    (result, table, files, _): WorkerReply<Value>, resource: &str,
) -> Result<T, QueryError> {
    let invalid = || fault("E_PROTOCOL_UNSUPPORTED", "invalid Worker document");
    if files.is_empty() {
        return serde_json::from_value(result).map_err(|e| fault("E_PROTOCOL_UNSUPPORTED", e));
    }
    let [file] = crate::native_client::expect_fds(&table, files, resource, ["document"], invalid)?;
    let bytes = crate::native_client::sealed_bytes(file, &result["bytes"], ipc::MAX_DOCUMENT)?;
    serde_json::from_slice(&bytes).map_err(|e| fault("E_PROTOCOL_UNSUPPORTED", e))
}

fn trusted_health(socket: &Path, timeout: Duration) -> Result<Value, QueryError> {
    let packet = json!({"protocol":PROTOCOL,"method":"Health","request_id":"worker-health"});
    let result: Value = exchange(socket, packet, timeout.as_secs(), true).and_then(without_fds)?;
    if !result.is_object() { return Err(fault("E_PROTOCOL_UNSUPPORTED", "invalid Worker Health")); }
    Ok(result)
}

fn require_worker_slice(health: &Value) -> Result<(), QueryError> {
    let configured = crate::worker_scope::configured_slice()
        .map_err(|error| fault("E_INVALID_REQUEST", error))?;
    // Earlier Workers used the fixed default slice and have no override.
    let observed = health
        .get("vm_slice")
        .map_or(Some(crate::worker_scope::DEFAULT_SLICE), Value::as_str);
    if observed != Some(configured) {
        return Err(fault(
            "E_STATE_CONFLICT",
            "Serve and Worker VM slice settings differ",
        ));
    }
    Ok(())
}

/// Confirm that the privileged Worker and its Serve place VMMs in the same ancestor.
pub fn verify_worker_slice(socket_path: &Path) -> Result<(), QueryError> {
    require_worker_slice(&trusted_health(socket_path, Duration::from_secs(20))?)
}

/// Read the executable measurement from the currently connected Worker.
pub fn worker_executable_release(socket_path: &Path) -> Result<Option<String>, QueryError> {
    let health = trusted_health(socket_path, Duration::from_secs(1))?;
    require_worker_slice(&health)?;
    if health["state"] != "ready" {
        return Err(fault(
            "E_RECOVERING",
            "Worker Health is not ready",
        ));
    }
    Ok(health["executable_sha256"]
        .as_str()
        .filter(|sha| valid_digest(sha))
        .map(str::to_owned))
}

/// Query one operation on the downstream Linux route using the caller's configured bundle digest.
pub fn query_operation(
    socket_path: &Path,
    bundle_digest: &str,
    operation_id: &str,
) -> Result<OperationReceipt, QueryError> {
    if !valid_id(operation_id) || !valid_digest(bundle_digest) {
        return Err(fault(
            "E_INVALID_REQUEST",
            "invalid operation ID or bundle digest",
        ));
    }
    let request_id = "query-operation";
    let request = json!({
        "protocol":PROTOCOL, "method":"QueryOperation", "request_id":request_id,
        "route_id":ROUTE, "bundle_digest":bundle_digest, "operation_id":operation_id,
    });
    let receipt: OperationReceipt = exchange(socket_path, request, 20, false).and_then(|reply| document(reply, operation_id)).map_err(|mut error| {
        if error.code == "E_TRANSPORT" { error.code = "E_RESOURCED_UNAVAILABLE".into(); }
        error
    })?;
    if receipt.route_id != ROUTE || receipt.bundle_digest != bundle_digest || receipt.operation_id != operation_id {
        return Err(fault("E_NOT_FOUND", "operation receipt is outside the requested scope"));
    }
    Ok(receipt)
}
