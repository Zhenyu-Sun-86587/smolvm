//! Deep Runtime Bundle negotiation over the existing full Serve listener.
use crate::api::error::ApiError;
use axum::Json;
use sha2::{Digest, Sha256};
#[cfg(feature = "deep-runtime")]
use smolvm_resourced::client::fault;
use smolvm_runtime_protocol::Handshake;
use std::{
    fs::File,
    io::{BufReader, Read},
    sync::OnceLock,
};

struct InstalledProfile {
    handshake: Handshake,
    #[cfg(feature = "deep-runtime")]
    manifest: serde_json::Value,
    #[cfg(feature = "deep-runtime")]
    executable: String,
    #[cfg(feature = "deep-runtime")]
    helper: Result<Option<[u8; 32]>, String>,
    #[cfg(feature = "deep-runtime")]
    measured: OnceLock<Option<smolvm_runtime_protocol::MeasuredRelease>>,
}

static PROFILE: OnceLock<InstalledProfile> = OnceLock::new();
static PROFILE_INIT: parking_lot::Mutex<()> = parking_lot::const_mutex(());
#[cfg(feature = "deep-runtime")]
mod guest_agent;
#[cfg(feature = "deep-runtime")]
pub(crate) mod launch;
#[cfg(all(target_os = "linux", feature = "deep-runtime"))]
pub(crate) mod managed;
#[cfg(all(target_os = "linux", feature = "deep-runtime"))]
pub(crate) mod boot_environment;

fn installed_profile() -> Result<&'static InstalledProfile, String> {
    if let Some(profile) = PROFILE.get() {
        return Ok(profile);
    }
    // Serialize the expensive read across async negotiation and synchronous
    // launch. An invalid or missing installation can be retried.
    let _init = PROFILE_INIT.lock();
    if let Some(profile) = PROFILE.get() {
        return Ok(profile);
    }
    let profile = read_installed_profile()?;
    Ok(PROFILE.get_or_init(|| profile))
}

fn read_installed_profile() -> Result<InstalledProfile, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let root = exe.parent().ok_or("missing bundle directory")?;
    let file = File::open(root.join("runtime-bundle.json"))
        .map_err(|_| "no installed RuntimeBundle/1 manifest")?;
    const LIMIT: u64 = 16 << 20;
    let mut bytes = Vec::new();
    file.take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > LIMIT {
        return Err("bundle manifest exceeds size limit".into());
    }
    let manifest: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    let mut hash = Sha256::new();
    let mut running = BufReader::new(File::open("/proc/self/exe").map_err(|e| e.to_string())?);
    std::io::copy(&mut running, &mut hash).map_err(|e| e.to_string())?;
    let binary_hash = format!("{:x}", hash.finalize());
    let handshake = smolvm_runtime_protocol::handshake(manifest.clone(), &binary_hash)
        .map_err(str::to_owned)?;
    #[cfg(feature = "deep-runtime")]
    let worker_configured = launch::worker_socket().is_some();
    #[cfg(feature = "deep-runtime")]
    let handshake = Handshake {
        capabilities: handshake
            .capabilities
            .into_iter()
            .map(|(name, mut value)| {
                if matches!(name.as_str(), "boot.system" | "state.independent_fork" | "state.fork_batch" | "state.checkpoint" | "state.hibernate" |
                    "state.restore" | "state.rollback") && value.supported && !worker_configured {
                    value.supported = false;
                    value.status = "unavailable".into();
                    value.reason_code = "WORKER_NOT_CONFIGURED".into();
                    value.contract_version = None;
                    value.verified_profile = None;
                }
                (name, value)
            })
            .collect(),
        runtime_instance_id: Some(
            crate::deep_state::instance_id().ok_or("missing deep Serve state identity")?,
        ),
        ..handshake
    };
    Ok(InstalledProfile {
        handshake,
        #[cfg(feature = "deep-runtime")]
        executable: format!("sha256:{binary_hash}"),
        #[cfg(feature = "deep-runtime")]
        helper: launch::helper_digest(&manifest),
        #[cfg(feature = "deep-runtime")]
        manifest,
        #[cfg(feature = "deep-runtime")]
        measured: OnceLock::new(),
    })
}
#[cfg(feature = "deep-runtime")]
fn measured_profile(manifest: &serde_json::Value) -> Option<smolvm_runtime_protocol::MeasuredRelease> {
    let exe = std::env::current_exe().ok()?;
    let root = exe.parent()?;
    let file = File::open(root.join(smolvm_runtime_protocol::MANAGED_ACCEPTANCE_PATH)).ok()?;
    const LIMIT: u64 = 64 * 1024;
    let mut evidence = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut evidence).ok()?;
    if evidence.len() as u64 > LIMIT {
        return None;
    }
    let release = smolvm_runtime_protocol::measured_release(manifest, &evidence)?;
    // The installer verified the System archive. Check the small installed
    // identity and profile inputs again before interpreting that evidence.
    let artifacts = manifest["artifacts"].as_array()?;
    for path in ["profiles/verification.json", "guest/identity-helper", "guest/agent"] {
        let expected = artifacts.iter().find(|entry| entry["path"] == path)?;
        let mut input = File::open(root.join(path)).ok()?;
        let limit = expected["size"].as_u64()?;
        if input.metadata().ok()?.len() != limit {
            return None;
        }
        let mut checksum = Sha256::new();
        if std::io::copy(&mut input, &mut checksum).ok()? != limit
            || expected["sha256"] != format!("{:x}", checksum.finalize())
        {
            return None;
        }
    }
    let system_path = "guest/system-debian.tar.gz";
    let expected = artifacts.iter().find(|entry| entry["path"] == system_path)?;
    let archive = std::fs::metadata(root.join(system_path)).ok()?;
    (archive.is_file() && Some(archive.len()) == expected["size"].as_u64()).then_some(release)
}

async fn installed(measure: bool) -> Result<&'static InstalledProfile, ApiError> {
    #[cfg(not(feature = "deep-runtime"))]
    let _ = measure;
    if let Some(profile) = PROFILE.get() {
        #[cfg(feature = "deep-runtime")]
        if !measure || profile.measured.get().is_some() {
            return Ok(profile);
        }
        #[cfg(not(feature = "deep-runtime"))]
        return Ok(profile);
    }
    tokio::task::spawn_blocking(move || {
        let profile = installed_profile()?;
        #[cfg(feature = "deep-runtime")]
        if measure {
            profile.measured.get_or_init(|| measured_profile(&profile.manifest));
        }
        Ok(profile)
    })
    .await
    .map_err(ApiError::internal)?
    .map_err(ApiError::Unavailable)
}

pub(crate) async fn capabilities() -> Result<Json<Handshake>, ApiError> {
    let installed = installed(true).await?;
    let handshake = installed.handshake.clone();
    #[cfg(feature = "deep-runtime")]
    let handshake = if let Some(release) = installed.measured.get().and_then(Option::as_ref) {
        let unavailable = if let Some(socket) = launch::worker_socket() {
            use smolvm_resourced::client::worker_executable_release;
            match tokio::task::spawn_blocking(move || worker_executable_release(socket)).await {
                Ok(Ok(Some(digest))) if digest == release.worker_sha256() => None,
                Ok(Ok(_)) => Some("WORKER_RELEASE_MISMATCH"),
                _ => Some("WORKER_RELEASE_UNAVAILABLE"),
            }
        } else {
            Some("WORKER_NOT_CONFIGURED")
        };
        let mut handshake = handshake;
        release.advertise(&mut handshake, unavailable);
        handshake
    } else {
        handshake
    };
    #[cfg(all(target_os = "linux", feature = "deep-runtime"))]
    let handshake = {
        use smolvm_runtime_protocol::kernel_cow::{boot_capability, PROFILE};
        let mut handshake = handshake;
        let observed = if let Some(socket) = launch::worker_socket() {
            let bundle = handshake.bundle_digest.clone();
            tokio::task::spawn_blocking(move || {
                smolvm_resourced::native_client::Client { socket, bundle: &bundle }.kernel_cow_boot()
            }).await.ok().and_then(Result::ok)
        } else {
            None
        };
        let capability = observed
            .filter(|value| match value.status.as_str() {
                "supported" => value.supported && value.contract_version == Some(1)
                    && value.verified_profile.as_deref() == Some(PROFILE),
                "unsupported" | "unknown" => !value.supported,
                _ => false,
            })
            .unwrap_or_else(|| boot_capability(None));
        handshake.capabilities.insert("boot.kernel_cow_ram".into(), capability);
        handshake
    };
    Ok(Json(handshake))
}

/// Read durable receipts from the operator-selected Worker on the private Serve socket.
pub fn worker_operations_router(socket: std::path::PathBuf) -> axum::Router {
    let router = axum::Router::new().route(
        "/api/v1/runtime-ext/v1/operations/{id}",
        axum::routing::get(operation),
    );
    #[cfg(feature = "deep-runtime")]
    let router = router
        .route(
            "/api/v1/runtime-ext/v1/operations",
            axum::routing::post(submit),
        )
        .route("/api/v1/runtime-ext/v1/operations/{id}/retry", axum::routing::post(retry_fork))
        .route(
            "/api/v1/runtime-ext/v1/operations/{id}/cancel",
            axum::routing::post(cancel),
        )
        .route(
            "/api/v1/runtime-ext/v1/instances/{id}/inventory",
            axum::routing::get(inventory),
        )
        .route(
            "/api/v1/runtime-ext/v1/instances/{id}/resources",
            axum::routing::post(native_resources),
        )
        .route(
            "/api/v1/runtime-ext/v1/machines/{name}/execution",
            axum::routing::get(machine_execution),
        )
        .route(
            "/api/v1/runtime-ext/v1/volumes",
            axum::routing::post(apply_volume),
        )
        .route(
            "/api/v1/runtime-ext/v1/volumes/{id}",
            axum::routing::get(volume),
        )
        .merge(guest_agent::router());
    #[cfg(all(target_os = "linux", feature = "deep-runtime"))]
    let router = {
        managed::dispatch(socket.clone());
        router.route(
            "/api/v1/runtime-ext/v1/machines/{name}/binding",
            axum::routing::get(machine_binding),
        ).route(
            "/api/v1/runtime-ext/v1/boot-environment",
            axum::routing::get(boot_environment::probe).post(boot_environment::submit),
        )
    };
    router.with_state(socket)
}

#[cfg(feature = "deep-runtime")]
async fn apply_volume(
    axum::extract::State(socket): axum::extract::State<std::path::PathBuf>,
    Json(input): Json<smolvm_resourced::native_client::ProductVolumeMutation>,
) -> axum::response::Response {
    native(socket, move |client| {
        if let Some(instance) = input
            .command
            .get("instance_id")
            .and_then(serde_json::Value::as_str)
        {
            launch::require_own(instance)?;
        }
        client.apply_product_volume(&input)
    })
    .await
}

#[cfg(feature = "deep-runtime")]
async fn volume(
    axum::extract::State(socket): axum::extract::State<std::path::PathBuf>,
    axum::extract::Path(id): axum::extract::Path<String>,
    axum::extract::Query(owner): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> axum::response::Response {
    native(socket, move |client| {
        client.product_volume(&id, owner.get("owner_id").map(String::as_str).unwrap_or(""))
    })
    .await
}
#[cfg(feature = "deep-runtime")]
async fn machine_execution(
    axum::extract::State(socket): axum::extract::State<std::path::PathBuf>,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> axum::response::Response {
    native(socket, move |client| {
        let instance = launch::instance_id(&name)?;
        let binding = client.binding(&instance)?;
        if binding.incarnation_id.is_none() {
            return Err(fault("E_NOT_FOUND", "machine has no registered execution"));
        }
        let expected = binding.expected();
        if let Err(observation) = client.inventory(&expected) {
            if client.fence_exit(&expected).is_err() {
                return Err(observation);
            }
            return Err(fault("E_NOT_FOUND", "machine execution has exited"));
        }
        Ok(expected)
    })
    .await
}

async fn operation(
    axum::extract::State(socket): axum::extract::State<std::path::PathBuf>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> axum::response::Response {
    use axum::{http::StatusCode, response::IntoResponse};
    let handshake = match installed(false).await {
        Ok(installed) => &installed.handshake,
        Err(err) => return err.into_response(),
    };
    let response = tokio::task::spawn_blocking(move || {
        smolvm_resourced::client::query_operation(&socket, &handshake.bundle_digest, &id)
    })
    .await;
    match response {
        Ok(Ok(receipt)) => {
            #[cfg(feature = "deep-runtime")]
            if (receipt.native.is_some() || receipt.instance_id.starts_with("i-"))
                && launch::require_own(&receipt.instance_id).is_err()
            {
                return (StatusCode::NOT_FOUND, Json(serde_json::json!({"code":"E_NOT_FOUND","error":"unknown operation in this Serve"}))).into_response();
            }
            Json(receipt).into_response()
        }
        Ok(Err(err)) => {
            let status = match err.code.as_str() {
                "E_NOT_FOUND" => StatusCode::NOT_FOUND,
                "E_INVALID_REQUEST" => StatusCode::BAD_REQUEST,
                "E_PERMISSION_DENIED" => StatusCode::FORBIDDEN,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            };
            (
                status,
                Json(serde_json::json!({"code": err.code, "error": err.message})),
            )
                .into_response()
        }
        Err(err) => ApiError::internal(err).into_response(),
    }
}

#[cfg(feature = "deep-runtime")]
async fn native<T: serde::Serialize + Send + 'static>(
    socket: std::path::PathBuf,
    action: impl FnOnce(
            &smolvm_resourced::native_client::Client,
        ) -> Result<T, smolvm_resourced::client::QueryError>
        + Send
        + 'static,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    native_call(socket, action).await.map(Json).into_response()
}

#[cfg(feature = "deep-runtime")]
async fn native_call<T: Send + 'static>(
    socket: std::path::PathBuf,
    action: impl FnOnce(&smolvm_resourced::native_client::Client) -> Result<T, smolvm_resourced::client::QueryError> + Send + 'static,
) -> Result<T, axum::response::Response> {
    use axum::response::IntoResponse;
    tokio::task::spawn_blocking(move || {
        let profile = installed_profile().map_err(|err| ApiError::Unavailable(err).into_response())?;
        action(&smolvm_resourced::native_client::Client { socket: &socket, bundle: &profile.handshake.bundle_digest })
            .map_err(native_error)
    }).await.map_err(|e| ApiError::internal(e).into_response())?
}

#[cfg(feature = "deep-runtime")]
fn native_error(err: smolvm_resourced::client::QueryError) -> axum::response::Response {
    use axum::{http::StatusCode, response::IntoResponse};
    let status = match err.code.as_str() {
        "E_INVALID_REQUEST" => StatusCode::BAD_REQUEST,
        "E_NOT_FOUND" => StatusCode::NOT_FOUND,
        "E_PERMISSION_DENIED" => StatusCode::FORBIDDEN,
        "E_CAPABILITY_UNSUPPORTED" | "E_NATIVE_UNBOUND" => StatusCode::UNPROCESSABLE_ENTITY,
        "E_IDEMPOTENCY_CONFLICT"
        | "E_STALE_EXECUTION"
        | "E_OPERATION_IN_PROGRESS"
        | "E_STATE_CONFLICT"
        | "E_CAPTURE_LOST"
        | "E_VOLUME_BUSY"
        | "E_VOLUME_CONFLICT"
        | "E_VOLUME_REQUIRES_STOPPED"
        | "E_VOLUME_GENERATION_MISMATCH"
        | "E_ALREADY_COMMITTED"
        | "E_STALE_REVISION" => StatusCode::CONFLICT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    };
    (
        status,
        Json(serde_json::json!({"code":err.code,"error":err.message})),
    )
        .into_response()
}

#[cfg(feature = "deep-runtime")]
async fn submit(
    axum::extract::State(socket): axum::extract::State<std::path::PathBuf>,
    Json(input): Json<smolvm_resourced::native_client::Submission>,
) -> axum::response::Response {
    native(socket, move |client| {
        launch::require_own(&input.expected.instance_id)?;
        if matches!(input.kind.as_str(), "independent_fork" | "fork_batch" | "hibernate" | "vm_snapshot" | "vm_rollback") {
            return client.submit_fork(&input);
        }
        if input.kind == "launch" {
            launch::ensure_binding(client, &input.expected.instance_id)?;
            return client.managed_submit(&input);
        }
        if input.kind == "vm_restore" {
            launch::ensure_binding(client, &input.expected.instance_id)?;
            return client.submit_state_restore(&input);
        }
        if input.kind == "resize_resources" {
            return client.submit_resize(&input);
        }
        client.submit(&input)
    })
    .await
}
#[cfg(feature = "deep-runtime")]
async fn retry_fork(
    axum::extract::State(socket): axum::extract::State<std::path::PathBuf>,
    axum::extract::Path(id): axum::extract::Path<String>,
    Json(input): Json<smolvm_resourced::native_client::Cancellation>,
) -> axum::response::Response {
    native(socket, move |client| {
        launch::require_own(&input.expected.instance_id)?;
        client.retry_fork(&id, &input)
    }).await
}
#[cfg(feature = "deep-runtime")]
async fn cancel(
    axum::extract::State(socket): axum::extract::State<std::path::PathBuf>,
    axum::extract::Path(id): axum::extract::Path<String>,
    Json(input): Json<smolvm_resourced::native_client::Cancellation>,
) -> axum::response::Response {
    native(socket, move |client| {
        launch::require_own(&input.expected.instance_id)?;
        client.cancel(&id, &input)
    })
    .await
}
#[cfg(feature = "deep-runtime")]
async fn inventory(
    axum::extract::State(socket): axum::extract::State<std::path::PathBuf>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> axum::response::Response {
    native(socket, move |client| {
        launch::require_own(&id)?;
        client.inventory(&client.binding(&id)?.expected())
    })
    .await
}

#[cfg(feature = "deep-runtime")]
async fn native_resources(
    axum::extract::State(socket): axum::extract::State<std::path::PathBuf>,
    axum::extract::Path(id): axum::extract::Path<String>,
    Json(input): Json<NativeResources>,
) -> axum::response::Response {
    native(socket, move |client| {
        if input.expected.instance_id != id {
            return Err(fault("E_INVALID_REQUEST", "resource query refers to another instance"));
        }
        launch::require_own(&id)?;
        client.native_resources(&input.expected)
    }).await
}

#[cfg(feature = "deep-runtime")]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeResources {
    expected: smolvm_resourced::native_client::ExecutionRef,
}

#[cfg(all(target_os = "linux", feature = "deep-runtime"))]
async fn machine_binding(
    axum::extract::State(socket): axum::extract::State<std::path::PathBuf>,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> axum::response::Response {
    native(socket, move |client| {
        let id = launch::instance_id(&name)?;
        let current = launch::ensure_binding(client, &id)?;
        if current.incarnation_id.is_some() && client.fence_exit(&current.expected()).is_ok() {
            return client.binding(&id);
        }
        Ok(current)
    })
    .await
}

#[cfg(all(test, feature = "deep-runtime"))]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{fs, process::Command};

    #[tokio::test]
    async fn launch_and_capabilities_share_the_verified_installation() {
        const CHILD: &str = "SMOLVM_TEST_INSTALLED_PROFILE";
        let exe = std::env::current_exe().unwrap();
        if std::env::var_os(CHILD).is_none() {
            // Keep the test's installed manifest and deep state out of the
            // test runner and other tests in this process.
            let installation = tempfile::tempdir().unwrap();
            let child = installation.path().join("smolvm-test");
            if fs::hard_link(&exe, &child).is_err() {
                fs::copy(&exe, &child).unwrap();
            }
            let output = Command::new(child)
                .env(CHILD, "1")
                .env_remove("SMOLVM_CONFIG")
                .env_remove("SMOLVM_PACK_STAGING")
                .env_remove("SMOLVM_USAGE_DIR")
                .args(["--exact", "runtime_ext::tests::launch_and_capabilities_share_the_verified_installation"])
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success() && stdout.contains("1 passed"), "{stdout}");
            return;
        }

        let root = exe.parent().unwrap();
        let manifest_path = root.join("runtime-bundle.json");
        crate::deep_state::initialize(Some(&root.join("state"))).unwrap();
        assert_eq!(installed_profile().err().as_deref(), Some("no installed RuntimeBundle/1 manifest"));

        let mut hash = Sha256::new();
        std::io::copy(&mut File::open("/proc/self/exe").unwrap(), &mut hash).unwrap();
        let binary_hash = format!("{:x}", hash.finalize());
        let mut manifest = json!({
            "schema": "RuntimeBundle/1", "platform": "linux-x86_64",
            "artifacts": [
                {"path": "smolvm-bin", "sha256": binary_hash},
                {"path": "guest/identity-helper", "sha256": hex::encode([42u8; 32])}
            ],
            "contracts": {"state_reader_id": "fixture-reader", "worker_resource": 1, "statepoint": 1,
                "block_attachment": 1, "guest_identity": 1, "network_attachment": 1, "capture_control": 1}
        });
        manifest.sort_all_objects();
        manifest["bundle_digest"] = json!(format!(
            "sha256:{:x}", Sha256::digest(serde_json::to_vec(&manifest).unwrap())
        ));
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();

        let installed = installed(false).await.unwrap();
        assert_eq!(installed.handshake.state_reader_id, "fixture-reader");
        assert_eq!(installed.executable, format!("sha256:{binary_hash}"));
        assert!(installed.measured.get().is_none());
        fs::remove_file(&manifest_path).unwrap();
        let socket = root.join("worker.sock");
        let client = launch::verified_client(&socket).unwrap();
        assert_eq!(client.bundle, installed.handshake.bundle_digest);
        assert_eq!(launch::measured_helper().unwrap(), [42; 32]);
        let native_bundle = native_call(socket, |client| Ok(client.bundle.to_owned())).await.unwrap();
        assert_eq!(native_bundle, installed.handshake.bundle_digest);
        assert!(installed.measured.get().is_none());
        let Json(handshake) = capabilities().await.unwrap();
        assert_eq!(handshake.bundle_digest, installed.handshake.bundle_digest);
        assert!(matches!(installed.measured.get(), Some(None)));
    }
}
