//! Private Guest management on the Worker-verified current VMM stream.
use axum::{
    Json, Router,
    extract::{Path, State},
    response::{IntoResponse, Response},
    routing::post,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use smolvm_resourced::{client::QueryError, native_client::ExecutionRef};
use std::{collections::BTreeMap, path::PathBuf, time::Duration};

use crate::{agent::AgentClient, platform::uds::UdsStream};

const MAX_PAYLOAD: usize = 512 * 1024;

pub(super) fn router() -> Router<PathBuf> {
    Router::new()
        .route(
            "/api/v1/runtime-ext/v1/instances/{id}/guest/ping",
            post(ping),
        )
        .route(
            "/api/v1/runtime-ext/v1/instances/{id}/guest/exec",
            post(exec),
        )
        .route(
            "/api/v1/runtime-ext/v1/instances/{id}/guest/upload",
            post(upload),
        )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scoped<T> {
    expected: ExecutionRef,
    request: T,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ping {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Exec {
    command: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    cwd: Option<String>,
    stdin: Option<String>,
    timeout_seconds: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Upload {
    path: String,
    data: String,
    mode: Option<u32>,
}

#[derive(Serialize)]
struct Reply {
    execution: ExecutionRef,
    result: Value,
}

fn invalid(message: &str) -> QueryError {
    QueryError {
        code: "E_INVALID_REQUEST".into(),
        message: message.into(),
    }
}

fn unavailable(_error: impl std::fmt::Display) -> QueryError {
    QueryError {
        code: "E_GUEST_MANAGEMENT_UNAVAILABLE".into(),
        message: "could not finish a Guest Agent request on this execution".into(),
    }
}

async fn run<T: Send + 'static>(
    socket: PathBuf,
    instance: String,
    input: Scoped<T>,
    action: impl FnOnce(&mut AgentClient, T) -> Result<Value, QueryError> + Send + 'static,
) -> Response {
    super::native(socket, move |worker| {
        check_scope(&instance, &input.expected)?;
        let fd = worker.open_guest_agent(&input.expected)?;
        let stream = UdsStream::from_socket(socket2::Socket::from(fd));
        let mut agent = AgentClient::over_connected(stream).map_err(unavailable)?;
        let result = action(&mut agent, input.request)?;
        Ok(Reply {
            execution: input.expected,
            result,
        })
    })
    .await
}

fn check_scope(instance: &str, expected: &ExecutionRef) -> Result<(), QueryError> {
    if instance != expected.instance_id {
        return Err(invalid("Guest Agent execution is outside the requested instance"));
    }
    super::launch::require_own(instance)
}

fn gate_error(e: impl std::fmt::Display) -> Response {
    super::native_error(unavailable(e))
}

struct PingStream(UdsStream);
impl Drop for PingStream {
    fn drop(&mut self) {
        // Disconnect or a late doorbell can cancel a speculative restored Ping.
        let _ = self.0.shutdown(std::net::Shutdown::Both);
    }
}

async fn guest_pong(socket: &std::path::Path, expected: &ExecutionRef) -> Result<Option<Reply>, Response> {
    let scope = expected.clone();
    let fd = super::native_call(socket.into(), move |worker| worker.open_guest_agent(&scope)).await?;
    let Some((protocol, capabilities)) = read_pong(UdsStream::from_socket(socket2::Socket::from(fd))).await? else {
        return Ok(None);
    };
    Ok(Some(Reply { execution: expected.clone(), result: json!({"protocol": protocol, "capabilities": capabilities}) }))
}

async fn read_pong(stream: UdsStream) -> Result<Option<(u32, Vec<String>)>, Response> {
    let _shutdown = PingStream(stream.try_clone().map_err(gate_error)?);
    let result = tokio::task::spawn_blocking(move || AgentClient::over_connected(stream)?.ping_info())
        .await.map_err(|e| crate::api::error::ApiError::internal(e).into_response())?;
    match result {
        Ok(pong) => Ok(Some(pong)),
        // The verified vsock proxy can reset/close an early target connection
        // before its inherited System service listens. Other errors retain their response.
        Err(e) if matches!(e.source_io_error_kind(), Some(std::io::ErrorKind::UnexpectedEof |
            std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::NotConnected))
            || matches!(&e, crate::Error::Agent { operation, .. } if operation == "send message") => Ok(None),
        Err(e) => Err(gate_error(e)),
    }
}

async fn scoped_pong<T, F: std::future::Future<Output = Result<Option<T>, Response>>>(
    pending: Option<&std::path::Path>,
    probe: impl Fn() -> F,
) -> Result<T, Response> {
    use super::managed::{WarmBell, wait_pending};
    if let Some(pending) = pending {
        if let Some(bell) = WarmBell::open(pending).map_err(gate_error)? {
            let restored = pending.with_extension("warm");
            let wait = wait_pending(&restored);
            tokio::pin!(wait);
            // Listen before probing. An actual Guest signal also interrupts an
            // outstanding early Ping if the Guest driver has not reset it yet.
            tokio::select! {
                biased;
                ready = &mut wait => ready.map_err(gate_error)?,
                result = probe() => match result? {
                    Some(reply) => { bell.confirm().await.map_err(gate_error)?; return Ok(reply) }
                    None => wait.await.map_err(gate_error)?,
                },
            }
        } else {
            wait_pending(pending).await.map_err(gate_error)?;
        }
    }
    probe().await?.ok_or_else(|| gate_error("Guest stream unavailable"))
}

async fn ping(
    State(socket): State<PathBuf>,
    Path(id): Path<String>,
    Json(input): Json<Scoped<Ping>>,
) -> Result<Json<Reply>, Response> {
    check_scope(&id, &input.expected).map_err(super::native_error)?;
    let pending = super::managed::guest_pending(&input.expected).map_err(gate_error)?;
    scoped_pong(pending.as_deref(), || guest_pong(&socket, &input.expected)).await.map(Json)
}

async fn exec(
    State(socket): State<PathBuf>,
    Path(id): Path<String>,
    Json(input): Json<Scoped<Exec>>,
) -> Response {
    run(socket, id, input, |agent, input| {
        if input.command.first().is_none_or(|first| first.is_empty()) || !(1..=120).contains(&input.timeout_seconds) ||
            input.stdin.as_ref().is_some_and(|stdin| stdin.len() > MAX_PAYLOAD) {
            return Err(invalid("invalid Guest command, input or timeout"));
        }
        let (code, stdout, stderr) = agent.vm_exec(
            input.command, input.env.into_iter().collect(), input.cwd,
            Some(Duration::from_secs(input.timeout_seconds)), input.stdin,
        ).map_err(unavailable)?;
        if stdout.len().saturating_add(stderr.len()) > MAX_PAYLOAD {
            return Err(QueryError { code: "E_RESOURCE_LIMIT".into(), message: "Guest command output exceeds the private API response limit".into() });
        }
        Ok(json!({"exit_code": code, "stdout": STANDARD.encode(stdout), "stderr": STANDARD.encode(stderr)}))
    }).await
}

async fn upload(
    State(socket): State<PathBuf>,
    Path(id): Path<String>,
    Json(input): Json<Scoped<Upload>>,
) -> Response {
    run(socket, id, input, |agent, input| {
        if !input.path.starts_with('/')
            || input.path.contains('\0')
            || input.mode.is_some_and(|mode| mode > 0o777)
            || input.data.len() > MAX_PAYLOAD.div_ceil(3) * 4
        {
            return Err(invalid("invalid Guest file path, mode or data length"));
        }
        let data = STANDARD
            .decode(input.data)
            .map_err(|_| invalid("Guest file data must be base64"))?;
        if data.len() > MAX_PAYLOAD {
            return Err(invalid("Guest file exceeds the private API payload limit"));
        }
        if !agent.supports_capability(smolvm_protocol::SYSTEM_FILE_WRITE_CAPABILITY).map_err(unavailable)? {
            return Err(QueryError {
                code: "E_CAPABILITY_UNSUPPORTED".into(),
                message: "the guest does not advertise System file writes".into(),
            });
        }
        agent.write_system_file(&input.path, &data, input.mode).map_err(unavailable)?;
        Ok(json!({"bytes_written": data.len()}))
    })
    .await
}


#[cfg(test)]
mod tests {
    use super::*;
    use super::super::managed::{pending_path, start_guest_ready, wait_pending, READY_BELL};
    use smolvm_protocol::{AgentRequest, AgentResponse, Envelope, SYSTEM_EXEC_STREAM_CAPABILITY};
    use std::{cell::Cell, io::{Read, Write}, os::unix::net::UnixStream, path::Path as FsPath};

    fn restored(work: &FsPath, epoch: i64) -> PathBuf {
        let execution = ExecutionRef { instance_id: "machine".into(), incarnation_id: Some("target".into()), execution_epoch: epoch };
        start_guest_ready(work, &execution, true).unwrap();
        pending_path(work, &execution)
    }

    fn request(peer: &mut UdsStream) {
        let mut header = [0; 4];
        peer.read_exact(&mut header).unwrap();
        let mut body = vec![0; u32::from_be_bytes(header) as usize];
        peer.read_exact(&mut body).unwrap();
        let value: Envelope<AgentRequest> = serde_json::from_slice(&body).unwrap();
        assert!(matches!(value.body, AgentRequest::Ping));
    }

    async fn real_pong() -> Result<Option<(u32, Vec<String>)>, Response> {
        let (client, mut peer) = UdsStream::pair().unwrap();
        let answer = tokio::task::spawn_blocking(move || {
            request(&mut peer);
            peer.write_all(&smolvm_protocol::encode_message(&AgentResponse::Pong {
                version: 1, capabilities: vec![SYSTEM_EXEC_STREAM_CAPABILITY.into()],
            }).unwrap()).unwrap();
        });
        let pong = read_pong(client).await;
        answer.await.unwrap();
        pong
    }

    #[tokio::test]
    async fn initialized_restore_confirms_with_one_pong_and_releases_late_readers() {
        let work = tempfile::tempdir().unwrap();
        let pending = restored(work.path(), 2);
        let calls = Cell::new(0);
        let (version, capabilities) = scoped_pong(Some(&pending), || async {
            calls.set(calls.get() + 1);
            real_pong().await
        }).await.unwrap();
        wait_pending(&pending.with_extension("warm")).await.unwrap();
        assert_eq!(calls.get(), 1);
        assert_eq!((version, capabilities), (1, vec![SYSTEM_EXEC_STREAM_CAPABILITY.into()]));
    }

    #[tokio::test]
    async fn preinit_restore_rechecks_the_agent_on_the_real_doorbell() {
        let work = tempfile::tempdir().unwrap();
        let pending = restored(work.path(), 1);
        let forbidden = scoped_pong::<(), _>(Some(&pending), || async {
            Err(super::super::native_error(QueryError {
                code: "E_PERMISSION_DENIED".into(), message: "denied".into(),
            }))
        }).await.unwrap_err();
        assert_eq!(forbidden.status(), axum::http::StatusCode::FORBIDDEN);
        let calls = Cell::new(0);
        let (started, proceed) = tokio::sync::oneshot::channel();
        let started = std::cell::RefCell::new(Some(started));
        let probe = scoped_pong(Some(&pending), || async {
            calls.set(calls.get() + 1);
            if let Some(started) = started.borrow_mut().take() {
                let (client, peer) = UdsStream::pair().unwrap();
                drop(peer);
                let miss = read_pong(client).await.unwrap();
                assert!(miss.is_none());
                started.send(()).unwrap();
                return Ok(None);
            }
            real_pong().await
        });
        let (reply, ()) = tokio::join!(probe, async {
            proceed.await.unwrap();
            UnixStream::connect(work.path().join(READY_BELL)).unwrap();
        });
        assert_eq!(reply.unwrap().0, 1);
        assert_eq!(calls.get(), 2);
    }

    #[tokio::test]
    async fn doorbell_cancels_a_blocked_probe_and_respects_new_binding_errors() {
        let work = tempfile::tempdir().unwrap();
        let pending = restored(work.path(), 3);
        let (started, proceed) = tokio::sync::oneshot::channel();
        let (closed, eof) = tokio::sync::oneshot::channel();
        let signals = std::cell::RefCell::new(Some((started, closed)));
        let probe = scoped_pong(Some(&pending), || async {
            if let Some((started, closed)) = signals.borrow_mut().take() {
                let (client, mut peer) = UdsStream::pair().unwrap();
                tokio::task::spawn_blocking(move || {
                    request(&mut peer);
                    started.send(()).unwrap();
                    assert_eq!(peer.read(&mut [0u8]).unwrap(), 0);
                    closed.send(()).unwrap();
                });
                return read_pong(client).await;
            }
            Err(super::super::native_error(QueryError {
                code: "E_STALE_EXECUTION".into(), message: "rebound".into(),
            }))
        });
        let (reply, ()) = tokio::join!(probe, async {
            proceed.await.unwrap();
            UnixStream::connect(work.path().join(READY_BELL)).unwrap();
            eof.await.unwrap();
        });
        assert_eq!(reply.unwrap_err().status(), axum::http::StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn early_restored_doorbell_is_latched_without_subscribers() {
        let work = tempfile::tempdir().unwrap();
        let pending = restored(work.path(), 3);
        UnixStream::connect(work.path().join(READY_BELL)).unwrap();
        wait_pending(&pending.with_extension("warm")).await.unwrap();
        let calls = Cell::new(0);
        scoped_pong(Some(&pending), || async {
            calls.set(calls.get() + 1);
            real_pong().await
        }).await.unwrap();
        assert_eq!(calls.get(), 1);
    }
}
