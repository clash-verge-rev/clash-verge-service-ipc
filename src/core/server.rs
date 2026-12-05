use crate::core::auth::{
    AuthenticatedOwner, ServiceError, authenticate_owner, hash_session_token, ipc_request_context_to_auth_context,
};
use crate::core::desired::{
    ActiveOwnerState, clear_active_owner, commit_active_owner_start, ensure_owner_read_fence, load_active_owner,
    persist_owner_core_started, persist_owner_core_stopped, persist_owner_core_stopped_by_key,
    persist_owner_writer_config, persist_start_result,
};
use crate::core::helper::{HELPER_MANAGER, helper_logs, stop_helper_if_running};
use crate::core::logger::{LOG_RING, flush_writer, set_or_update_writer};
use crate::core::manager::{CORE_IPC_READY_TIMEOUT, CORE_MANAGER, CORE_OUTPUT_DRAIN_TIMEOUT};
use crate::core::paths::service_paths;
use crate::core::runtime_generation::{PreparedRuntime, prepare_runtime, read_runtime_file, stage_runtime};
use crate::core::state::{set_core_lifecycle_state, set_service_lifecycle_state};
use crate::core::status::service_status_snapshot;
use crate::core::structure::{OwnerSessionProof, Response, ServiceLifecycleState};
use crate::core::validate_proxy_config;
use crate::{
    AuthenticatedRequest, AuthenticatedSessionRequest, HelperStartRequest, IpcCommand, MIN_SUPPORTED_CLIENT_REVISION,
    MacosProxyConfig, OwnerSessionHandle, ProtocolInfo, ProtocolVersion, ProxyApplyOutcome, RuntimeBundle,
    RuntimeFileRequest, SERVICE_PROTOCOL_HEADER, StartClashRequest, StartClashResult, WriterConfig,
};
use anyhow::{Context as _, Result as AnyResult, anyhow};
use http::StatusCode;
use kode_bridge::{HttpServerShutdown, IpcHttpServer, Result, Router, ServerConfig, ipc_http_server::HttpResponse};
use once_cell::sync::Lazy;
use serde::{Serialize, de::DeserializeOwned};
use std::{
    future::Future,
    ops::ControlFlow,
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{info, trace, warn};

const IPC_MAX_RESTARTS: u32 = 10;
const IPC_RESTART_WINDOW: Duration = Duration::from_secs(10);
const IPC_MAX_BACKOFF: Duration = Duration::from_millis(500);
const IPC_HANDLER_TIMEOUT: Duration = Duration::from_secs(25);
/// Handler time a takeover needs after stopping the previous core.
const TAKEOVER_RESERVE: Duration = CORE_IPC_READY_TIMEOUT.saturating_add(Duration::from_secs(4));
/// Handler time a stop needs after the core has exited.
const STOP_RESERVE: Duration = CORE_OUTPUT_DRAIN_TIMEOUT.saturating_add(Duration::from_secs(1));
#[cfg(any(test, all(windows, not(feature = "test"))))]
const WINDOWS_CONTROL_PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019b;;;AU)";
#[cfg(all(windows, feature = "test"))]
const WINDOWS_TEST_CONTROL_PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;AU)";

trait OwnerProxyTransition {
    async fn clear_previous_proxy(&mut self) -> AnyResult<()>;
    async fn compensate_direct(&mut self) -> AnyResult<()>;
    async fn stop_previous_core(&mut self) -> AnyResult<()>;
    async fn start_new_core(&mut self) -> AnyResult<()>;
    async fn commit_new_owner(&mut self) -> AnyResult<ActiveOwnerState>;
    async fn apply_new_proxy(&mut self) -> AnyResult<crate::ProxyApplyOutcome>;
}

async fn owner_proxy_transition(
    transition: &mut impl OwnerProxyTransition,
) -> std::result::Result<(ActiveOwnerState, crate::ProxyApplyOutcome), ServiceError> {
    if let Err(clear_error) = transition.clear_previous_proxy().await {
        let compensation = transition.compensate_direct().await;
        let message = match compensation {
            Ok(()) => format!("Failed to clear the previous owner's proxy: {clear_error:#}"),
            Err(compensation_error) => format!(
                "Failed to clear the previous owner's proxy: {clear_error:#}; direct compensation failed: {compensation_error:#}"
            ),
        };
        return Err(ServiceError::proxy_clear_failed(message));
    }

    if let Err(stop_error) = transition.stop_previous_core().await {
        return Err(ServiceError::owner_switch_failed(format!(
            "Failed to stop the previous owner core: {stop_error:#}"
        )));
    }
    transition
        .start_new_core()
        .await
        .map_err(|error| ServiceError::owner_switch_failed(format!("Failed to start owner core: {error:#}")))?;
    let active = transition
        .commit_new_owner()
        .await
        .map_err(|error| ServiceError::owner_switch_failed(format!("Failed to commit owner state: {error:#}")))?;
    let proxy_outcome = transition
        .apply_new_proxy()
        .await
        .map_err(|error| ServiceError::proxy_apply_failed(format!("Failed to apply owner proxy: {error:#}")))?;
    Ok((active, proxy_outcome))
}

/// When a handler's stop must reach SIGKILL so `reserve` still fits before the handler timeout.
fn sigkill_deadline(handler_deadline: Instant, reserve: Duration) -> Option<Instant> {
    Some(handler_deadline.checked_sub(reserve).unwrap_or_else(Instant::now))
}

struct StartOwnerTransition<'a> {
    handler_deadline: Instant,
    previous_owner: Option<ActiveOwnerState>,
    owner: &'a AuthenticatedOwner,
    prepared_runtime: Option<PreparedRuntime>,
    proposed_session_token: &'a str,
    request_hash: String,
    macos_proxy: Option<&'a MacosProxyConfig>,
}

impl OwnerProxyTransition for StartOwnerTransition<'_> {
    async fn clear_previous_proxy(&mut self) -> AnyResult<()> {
        clear_service_proxy().await
    }

    async fn compensate_direct(&mut self) -> AnyResult<()> {
        clear_service_proxy().await
    }

    async fn stop_previous_core(&mut self) -> AnyResult<()> {
        let kill_by = sigkill_deadline(self.handler_deadline, TAKEOVER_RESERVE);
        CORE_MANAGER.lock().await.stop_core_by(kill_by).await?;
        if let Some(previous_owner) = self.previous_owner.as_ref() {
            persist_owner_core_stopped_by_key(&previous_owner.owner_key)
                .await
                .context("failed to persist the previous owner stopped state")?;
        }
        clear_active_owner()
            .await
            .context("failed to clear the previous active owner")?;
        Ok(())
    }

    async fn start_new_core(&mut self) -> AnyResult<()> {
        let prepared = self
            .prepared_runtime
            .as_ref()
            .context("prepared runtime is unavailable")?;
        let clash_config = prepared.clash_config().clone();
        // Planning is read-only; materialize only after the previous core has stopped.
        prepared
            .materialize(self.owner)
            .await
            .context("failed to materialize the runtime generation")?;
        let mut core_manager = CORE_MANAGER.lock().await;
        let start_result = core_manager.start_core(clash_config, self.owner.identity.clone()).await;
        drop(core_manager);
        if let Err(error) = start_result {
            let kill_by = sigkill_deadline(self.handler_deadline, STOP_RESERVE);
            if let Err(stop_error) = CORE_MANAGER.lock().await.stop_core_by(kill_by).await {
                return Err(anyhow!(
                    "{error:#}; failed to confirm termination of the rejected core: {stop_error:#}"
                ));
            }
            let _ = persist_owner_core_stopped(self.owner).await;
            // Keep the owner's durable generation and core-managed state for a retry.
            return Err(error);
        }
        Ok(())
    }

    async fn commit_new_owner(&mut self) -> AnyResult<ActiveOwnerState> {
        let clash_config = self
            .prepared_runtime
            .as_ref()
            .context("prepared runtime is unavailable during owner commit")?
            .clash_config();
        if let Err(error) = persist_owner_core_started(self.owner, clash_config).await {
            return self.rollback_commit_failure(error).await;
        }
        match commit_active_owner_start(self.owner, self.proposed_session_token, Some(self.request_hash.clone())).await
        {
            Ok(active) => {
                self.prepared_runtime
                    .take()
                    .context("prepared runtime disappeared during owner commit")?
                    .commit();
                Ok(active)
            }
            Err(error) => self.rollback_commit_failure(error).await,
        }
    }

    async fn apply_new_proxy(&mut self) -> AnyResult<ProxyApplyOutcome> {
        apply_service_proxy_or_direct(self.macos_proxy).await
    }
}

impl StartOwnerTransition<'_> {
    async fn rollback_commit_failure<T>(&mut self, error: anyhow::Error) -> AnyResult<T> {
        if let Err(rollback_error) = rollback_started_owner(self.owner, self.handler_deadline).await {
            return Err(anyhow!(
                "{error:#}; failed to roll back uncommitted owner core: {rollback_error:#}"
            ));
        }
        // The generation is durable, so rolling back ownership has no disk changes to undo.
        self.prepared_runtime.take();
        Err(error)
    }
}

async fn clear_service_proxy() -> AnyResult<()> {
    let proxy = CORE_MANAGER.lock().await.proxy_scope();
    proxy.clear().await
}

async fn apply_service_proxy_or_direct(config: Option<&MacosProxyConfig>) -> AnyResult<ProxyApplyOutcome> {
    let proxy = CORE_MANAGER.lock().await.proxy_scope();
    proxy.apply(config).await
}

async fn clear_proxy_with_direct_compensation() -> std::result::Result<(), ServiceError> {
    let Err(clear_error) = clear_service_proxy().await else {
        return Ok(());
    };
    let compensation = clear_service_proxy().await;
    let message = match compensation {
        Ok(()) => format!("Failed to clear the active owner's proxy: {clear_error:#}"),
        Err(compensation_error) => format!(
            "Failed to clear the active owner's proxy: {clear_error:#}; direct compensation failed: {compensation_error:#}"
        ),
    };
    Err(ServiceError::proxy_clear_failed(message))
}

async fn rollback_started_owner(owner: &AuthenticatedOwner, handler_deadline: Instant) -> AnyResult<()> {
    let kill_by = sigkill_deadline(handler_deadline, STOP_RESERVE);
    if let Err(stop_error) = CORE_MANAGER.lock().await.stop_core_by(kill_by).await {
        set_core_lifecycle_state(ServiceLifecycleState::Fatal);
        return Err(anyhow!(
            "failed to terminate owner core during rollback: {stop_error:#}"
        ));
    }

    let desired_result = persist_owner_core_stopped(owner).await;
    let active_result = clear_active_owner().await;
    match (desired_result, active_result) {
        (Ok(_), Ok(())) => Ok(()),
        (Err(desired_error), Ok(())) => Err(desired_error),
        (Ok(_), Err(active_error)) => Err(active_error),
        (Err(desired_error), Err(active_error)) => {
            set_core_lifecycle_state(ServiceLifecycleState::Fatal);
            Err(anyhow!(
                "failed to persist stopped owner state: {desired_error:#}; failed to clear active owner: {active_error:#}"
            ))
        }
    }
}

// Serializes listener replacement so old cleanup cannot remove the new socket.
static IPC_LIFECYCLE_LOCK: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

static IPC_SHUTDOWN_SENDER: Lazy<Mutex<Option<HttpServerShutdown>>> = Lazy::new(|| Mutex::new(None));
static IPC_SHUTDOWN_DONE: Lazy<Mutex<Option<oneshot::Receiver<()>>>> = Lazy::new(|| Mutex::new(None));

struct OwnerOperations {
    epoch: u64,
    accepting: bool,
    tasks: JoinSet<()>,
}

static OWNER_OPERATIONS: Lazy<parking_lot::Mutex<OwnerOperations>> = Lazy::new(|| {
    parking_lot::Mutex::new(OwnerOperations {
        epoch: 0,
        accepting: false,
        tasks: JoinSet::new(),
    })
});

async fn run_owner_mutation(
    operation: impl Future<Output = Result<HttpResponse>> + Send + 'static,
) -> Result<HttpResponse> {
    let epoch = {
        let operations = OWNER_OPERATIONS.lock();
        if !operations.accepting {
            return service_unavailable("Service is shutting down");
        }
        operations.epoch
    };
    // Waiting requests remain cancellable. Admitted mutations belong to the Service until drained.
    let lifecycle_guard = OWNER_LIFECYCLE_LOCK.lock().await;
    let (sender, receiver) = oneshot::channel();
    {
        let mut operations = OWNER_OPERATIONS.lock();
        if !operations.accepting || operations.epoch != epoch {
            return service_unavailable("Service listener changed while waiting for the lifecycle");
        }
        while let Some(result) = operations.tasks.try_join_next() {
            if let Err(error) = result {
                warn!("Owner operation failed: {error}");
            }
        }
        operations.tasks.spawn(async move {
            let _guard = lifecycle_guard;
            let result = operation.await;
            let _ = sender.send(result);
        });
    }
    receiver
        .await
        .map_err(|error| kode_bridge::KodeBridgeError::custom(error.to_string()))?
}

async fn drain_owner_operations() {
    OWNER_OPERATIONS.lock().accepting = false;
    while let Some(result) = std::future::poll_fn(|cx| OWNER_OPERATIONS.lock().tasks.poll_join_next(cx)).await {
        if let Err(error) = result {
            warn!("Owner operation failed during shutdown: {error}");
        }
    }
}

pub async fn run_ipc_server() -> Result<JoinHandle<Result<()>>> {
    let _lifecycle_guard = IPC_LIFECYCLE_LOCK.lock().await;

    {
        let mut done = IPC_SHUTDOWN_DONE.lock().await;
        if let Some(receiver) = done.as_mut() {
            match receiver.try_recv() {
                Err(oneshot::error::TryRecvError::Empty) => {
                    return Err(kode_bridge::KodeBridgeError::configuration(
                        "IPC listener is still running",
                    ));
                }
                _ => {
                    done.take();
                }
            }
        }
    }
    make_ipc_dir().await?;
    cleanup_stale_ipc_socket().await?;
    let mut server = create_ipc_server()?.router(create_ipc_router()?);
    {
        let mut operations = OWNER_OPERATIONS.lock();
        operations.epoch = operations.epoch.wrapping_add(1);
        operations.accepting = true;
    }

    let shutdown = server.shutdown_handle();
    let (done_tx, done_rx) = oneshot::channel::<()>();

    *IPC_SHUTDOWN_SENDER.lock().await = Some(shutdown);
    *IPC_SHUTDOWN_DONE.lock().await = Some(done_rx);

    Ok(tokio::spawn(async move {
        let res = server.serve().await;
        let _ = done_tx.send(());
        res
    }))
}

pub async fn stop_ipc_server() -> Result<()> {
    let _lifecycle_guard = IPC_LIFECYCLE_LOCK.lock().await;

    OWNER_OPERATIONS.lock().accepting = false;

    if let Some(sender) = IPC_SHUTDOWN_SENDER.lock().await.take() {
        sender.shutdown();
    }

    {
        let mut done = IPC_SHUTDOWN_DONE.lock().await;
        if let Some(receiver) = done.as_mut() {
            let _ = receiver.await;
            done.take();
        }
    }

    drain_owner_operations().await;
    let core_result = CORE_MANAGER
        .lock()
        .await
        .stop_core()
        .await
        .map_err(|error| kode_bridge::KodeBridgeError::custom(error.to_string()));
    complete_ipc_cleanup(core_result).await
}

async fn complete_ipc_cleanup(core_result: Result<()>) -> Result<()> {
    // A helper must not outlive the service that supervises it.
    stop_helper_if_running().await;
    let socket_result = cleanup_ipc_path().await;
    #[cfg(windows)]
    tokio::time::sleep(std::time::Duration::from_millis(70)).await;

    match (core_result, socket_result) {
        (Err(core), Err(socket)) => Err(kode_bridge::KodeBridgeError::custom(format!(
            "{core}; socket cleanup also failed: {socket}"
        ))),
        (Err(error), _) | (_, Err(error)) => Err(error),
        _ => Ok(()),
    }
}

pub async fn run_ipc_supervisor_until_shutdown(shutdown: impl Future<Output = ()>) -> AnyResult<()> {
    let result = run_supervisor(shutdown).await;
    let cleanup = stop_ipc_server().await;
    // Do not rely on the periodic flusher at process exit.
    flush_writer();
    match result {
        Ok(handle) => {
            cleanup?;
            handle.await.context("IPC listener task failed to join")??;
            Ok(())
        }
        Err(error) => {
            cleanup.context("failed to clean up after IPC supervisor failure")?;
            Err(error)
        }
    }
}

async fn run_supervisor(shutdown: impl Future<Output = ()>) -> AnyResult<JoinHandle<Result<()>>> {
    set_service_lifecycle_state(ServiceLifecycleState::Starting);
    info!("Starting IPC server...");

    let mut server_handle = match run_ipc_server().await {
        Ok(handle) => handle,
        Err(error) => {
            set_service_lifecycle_state(ServiceLifecycleState::Fatal);
            return Err(anyhow!("failed to start IPC server: {}", error));
        }
    };
    set_service_lifecycle_state(ServiceLifecycleState::Running);
    info!("IPC server started successfully. Waiting for shutdown signal...");

    let mut restart_timestamps: Vec<Instant> = Vec::new();
    let mut consecutive_attempt = 0u32;
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                info!("Shutdown signal received. Stopping IPC server...");
                break;
            }
            join_result = &mut server_handle => {
                let reason = match join_result {
                    Ok(Ok(())) => "IPC server exited cleanly".to_string(),
                    Ok(Err(error)) => format!("IPC server returned error: {error}"),
                    Err(error) => format!("IPC server task failed: {error}"),
                };
                warn!("{reason}; rebuilding IPC listener in-process");
                set_service_lifecycle_state(ServiceLifecycleState::RecoveringIpc);

                let now = Instant::now();
                restart_timestamps.retain(|t| now.duration_since(*t) < IPC_RESTART_WINDOW);
                if restart_timestamps.is_empty() {
                    consecutive_attempt = 0;
                }
                restart_timestamps.push(now);

                if restart_timestamps.len() as u32 > IPC_MAX_RESTARTS {
                    set_service_lifecycle_state(ServiceLifecycleState::Fatal);
                    return Err(anyhow!(
                        "IPC server restarted {} times in {}s",
                        restart_timestamps.len(),
                        IPC_RESTART_WINDOW.as_secs()
                    ));
                }

                let delay = ipc_backoff_delay(consecutive_attempt);
                consecutive_attempt += 1;
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }

                server_handle = match run_ipc_server().await {
                    Ok(handle) => handle,
                    Err(error) => {
                        set_service_lifecycle_state(ServiceLifecycleState::Fatal);
                        return Err(anyhow!("failed to rebuild IPC server: {}", error));
                    }
                };
                set_service_lifecycle_state(ServiceLifecycleState::Running);
                info!("IPC listener rebuilt successfully");
            }
        }
    }

    Ok(server_handle)
}

fn ipc_backoff_delay(attempt: u32) -> Duration {
    if attempt == 0 {
        return Duration::ZERO;
    }

    Duration::from_millis(100u64 << (attempt - 1).min(3)).min(IPC_MAX_BACKOFF)
}

async fn make_ipc_dir() -> Result<()> {
    #[cfg(unix)]
    {
        let paths = service_paths()?;
        let Some(dir_path) = paths.ipc_path().parent() else {
            return Ok(());
        };

        ensure_control_runtime_dir(dir_path)?;
    }
    Ok(())
}

#[cfg(unix)]
fn ensure_control_runtime_dir(dir: &std::path::Path) -> std::io::Result<()> {
    crate::core::unix_security::ensure_service_directory(dir, 0o755)
        .map_err(|error| std::io::Error::other(error.to_string()))
}

async fn cleanup_ipc_path() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::fs;

        let paths = service_paths()?;
        if paths.ipc_path().exists() {
            fs::remove_file(paths.ipc_path()).await?;
        }
    }
    Ok(())
}

async fn cleanup_stale_ipc_socket() -> Result<()> {
    #[cfg(unix)]
    {
        let paths = service_paths()?;
        let socket_path = paths.ipc_path();
        if !socket_path.exists() {
            return Ok(());
        }

        match tokio::time::timeout(
            std::time::Duration::from_millis(500),
            tokio::net::UnixStream::connect(socket_path),
        )
        .await
        {
            Ok(Ok(_stream)) => {
                warn!("IPC socket {:?} is reachable; leaving it in place", socket_path);
            }
            _ => {
                info!("Cleaning up stale IPC socket: {:?}", socket_path);
                tokio::fs::remove_file(socket_path).await?;
            }
        }
    }
    #[cfg(windows)]
    {}
    Ok(())
}

fn create_ipc_server() -> Result<IpcHttpServer> {
    let paths = service_paths()?;

    let server = IpcHttpServer::with_config(
        paths.ipc_path(),
        ServerConfig {
            // Owner operations have their own completion registry; idle HTTP tasks can close now.
            shutdown_timeout: Duration::ZERO,
            write_timeout: IPC_HANDLER_TIMEOUT,
            ..ServerConfig::default()
        },
    )?;

    #[cfg(unix)]
    {
        use platform_lib::{S_IRGRP, S_IROTH, S_IRUSR, S_IWGRP, S_IWOTH, S_IWUSR, mode_t};

        let mode: mode_t = platform_lib::mode_t::from(S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP | S_IROTH | S_IWOTH);
        let server = server.with_listener_mode(mode);
        Ok(server)
    }

    #[cfg(windows)]
    {
        // Tests need create-instance access normally held by the production SYSTEM account.
        #[cfg(feature = "test")]
        let descriptor = WINDOWS_TEST_CONTROL_PIPE_SDDL;
        #[cfg(not(feature = "test"))]
        let descriptor = WINDOWS_CONTROL_PIPE_SDDL;
        let server = server.with_listener_security_descriptor(descriptor);
        Ok(server)
    }
}

fn require_protocol_version(ctx: &kode_bridge::RequestContext) -> std::result::Result<(), ServiceError> {
    let supplied = ctx
        .headers
        .get(SERVICE_PROTOCOL_HEADER)
        .and_then(|value| value.to_str().ok());
    let Some(supplied) = supplied.and_then(ProtocolVersion::parse_header) else {
        return Err(ServiceError::protocol_mismatch());
    };
    let current = ProtocolVersion::current();
    (supplied.epoch == current.epoch && supplied.revision >= MIN_SUPPORTED_CLIENT_REVISION)
        .then_some(())
        .ok_or_else(ServiceError::protocol_mismatch)
}

/// Common credential access for owner-only and session-authenticated envelopes.
trait OwnerRequestEnvelope {
    fn credentials(&self) -> &crate::OwnerCredentials;
}

impl<T> OwnerRequestEnvelope for AuthenticatedRequest<T> {
    fn credentials(&self) -> &crate::OwnerCredentials {
        &self.credentials
    }
}

impl<T> OwnerRequestEnvelope for AuthenticatedSessionRequest<T> {
    fn credentials(&self) -> &crate::OwnerCredentials {
        &self.credentials
    }
}

/// Validates protocol, parses the envelope, then authenticates its owner.
/// Lifecycle locking remains separate so `StartClash` can validate before waiting on the lock.
fn authenticate_request<E>(
    ctx: &kode_bridge::RequestContext,
) -> ControlFlow<Result<HttpResponse>, (E, AuthenticatedOwner)>
where
    E: DeserializeOwned + OwnerRequestEnvelope,
{
    if let Err(error) = require_protocol_version(ctx) {
        return ControlFlow::Break(service_error(error));
    }
    let request = match ctx.json::<E>() {
        Ok(request) => request,
        Err(error) => return ControlFlow::Break(bad_request(format!("Invalid JSON: {error}"))),
    };
    let owner = match authenticate_owner(ctx, request.credentials()) {
        Ok(owner) => owner,
        Err(error) => return ControlFlow::Break(service_error(error)),
    };
    ControlFlow::Continue((request, owner))
}

/// The service digest is explicit opt-in: hashing the service binary is elevated
/// installer work, never something an unauthenticated bootstrap caller triggers
/// by merely omitting the header.
fn service_digest_opt_in(header: Option<&str>) -> bool {
    header == Some("true")
}

fn create_ipc_router() -> Result<Router> {
    let router = Router::new()
        .get(IpcCommand::Magic.as_ref(), |ctx| async move {
            trace!("Received Magic command");
            ipc_request_context_to_auth_context(&ctx)?;
            Ok(HttpResponse::builder().text("Tunglies!").build())
        })
        .get(IpcCommand::GetVersion.as_ref(), |ctx| async move {
            ipc_request_context_to_auth_context(&ctx)?;
            ok_json(ProtocolInfo::current())
        })
        .post(IpcCommand::InspectInstallation.as_ref(), |ctx| async move {
            ipc_request_context_to_auth_context(&ctx)?;
            if let Err(error) = require_protocol_version(&ctx) {
                return service_error(error);
            }
            let requirements = match ctx.json::<Vec<crate::CoreRequirement>>() {
                Ok(requirements) => requirements,
                Err(error) => return bad_request(format!("Invalid core requirements: {error}")),
            };
            let include_service_digest = service_digest_opt_in(
                ctx.headers
                    .get("X-Service-Digest")
                    .and_then(|value| value.to_str().ok()),
            );
            match crate::core::installation::inspect(&requirements, include_service_digest).await {
                Ok(status) => ok_json(status),
                Err(error) => service_unavailable(format!("Failed to inspect installation: {error:#}")),
            }
        })
        .get(IpcCommand::Status.as_ref(), |ctx| async move {
            trace!("Received Status command");
            let (_request, owner) = match authenticate_request::<AuthenticatedRequest<()>>(&ctx) {
                ControlFlow::Continue(authenticated) => authenticated,
                ControlFlow::Break(response) => return response,
            };
            match service_status_snapshot(&owner).await {
                Ok(status) => ok_json(status),
                Err(error) => service_unavailable(format!("Failed to collect service status: {error:#}")),
            }
        })
        .post(IpcCommand::StartClash.as_ref(), |ctx| async move {
            trace!("Received StartClash command");
            let (request, owner) = match authenticate_request::<AuthenticatedRequest<StartClashRequest>>(&ctx) {
                ControlFlow::Continue(authenticated) => authenticated,
                ControlFlow::Break(response) => return response,
            };
            let start_request = request.payload;
            let proposed_session_hash = match hash_session_token(&start_request.proposed_session_token) {
                Ok(hash) => hash,
                Err(_) => return bad_request("Invalid proposed owner session token"),
            };
            if let Some(proxy) = start_request.macos_proxy.as_ref()
                && let Err(error) = validate_proxy_config(proxy)
            {
                return service_error(ServiceError::invalid_proxy_config(error.to_string()));
            }
            run_owner_mutation(async move {
                let handler_deadline = Instant::now() + IPC_HANDLER_TIMEOUT;
                let previous_owner = match load_active_owner().await {
                    Ok(owner) => owner,
                    Err(error) => {
                        return service_unavailable(format!("Failed to load active owner: {error:#}"));
                    }
                };
                use sha2::{Digest as _, Sha256};
                let request_hash: String = Sha256::digest(
                    serde_json::to_vec(&start_request)
                        .map_err(|error| kode_bridge::KodeBridgeError::custom(error.to_string()))?,
                )
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
                if let Some(active) = previous_owner.as_ref()
                    && active.owner_key == owner.key
                    && constant_time_eq(active.session_token_hash.as_bytes(), proposed_session_hash.as_bytes())
                {
                    if active.start_request_hash.as_ref() != Some(&request_hash) {
                        return bad_request(
                            "Owner session token was already used for a different or unrecorded Start request",
                        );
                    }
                    return match &active.start_proxy_outcome {
                        Some(outcome) => ok_json(StartClashResult {
                            session: OwnerSessionHandle {
                                generation: active.generation,
                            },
                            proxy_outcome: outcome.clone(),
                        }),
                        None => {
                            service_unavailable("The previous Start committed ownership but did not record its result")
                        }
                    };
                }
                // Ownership is moving to this request, so the previous owner's helper must go
                // before its core is replaced.
                stop_helper_if_running().await;
                let prepared_runtime = match prepare_runtime(&owner, &start_request.runtime).await {
                    Ok(prepared) => prepared,
                    Err(error) => return service_error(error),
                };
                let mut transition = StartOwnerTransition {
                    handler_deadline,
                    previous_owner,
                    owner: &owner,
                    prepared_runtime: Some(prepared_runtime),
                    proposed_session_token: &start_request.proposed_session_token,
                    request_hash,
                    macos_proxy: start_request.macos_proxy.as_ref(),
                };
                let (mut active, proxy_outcome) = match owner_proxy_transition(&mut transition).await {
                    Ok(result) => result,
                    Err(error) => return service_error(error),
                };
                info!("Core started successfully");
                let result = StartClashResult {
                    session: OwnerSessionHandle {
                        generation: active.generation,
                    },
                    proxy_outcome,
                };
                if let Err(error) = persist_start_result(&mut active, result.proxy_outcome.clone()).await {
                    return service_unavailable(format!("Failed to record Start result: {error:#}"));
                }
                ok_json(result)
            })
            .await
        })
        .get(IpcCommand::GetClashLogs.as_ref(), |ctx| async move {
            trace!("Received GetClashLogs command");
            let (_request, owner) = match authenticate_request::<AuthenticatedRequest<()>>(&ctx) {
                ControlFlow::Continue(authenticated) => authenticated,
                ControlFlow::Break(response) => return response,
            };
            let active = match require_active_owner(&owner).await {
                Ok(active) => active,
                Err(error) => return service_error(error),
            };
            let logs = LOG_RING.get_logs();
            if let Err(error) = ensure_owner_read_fence(Some(&active)).await {
                return service_unavailable(error.to_string());
            }
            ok_json(logs)
        })
        .get(IpcCommand::GetClashLogSnapshot.as_ref(), |ctx| async move {
            trace!("Received GetClashLogSnapshot command");
            let (_request, owner) = match authenticate_request::<AuthenticatedRequest<()>>(&ctx) {
                ControlFlow::Continue(authenticated) => authenticated,
                ControlFlow::Break(response) => return response,
            };
            let active = match require_active_owner(&owner).await {
                Ok(active) => active,
                Err(error) => return service_error(error),
            };
            let paths = match service_paths() {
                Ok(paths) => paths,
                Err(error) => return service_unavailable(format!("Failed to locate service data: {error}")),
            };
            let path = paths.for_owner(&owner.identity).logs_dir().join("service_latest.log");
            match read_log_snapshot(&path).await {
                Ok(snapshot) => {
                    if let Err(error) = ensure_owner_read_fence(Some(&active)).await {
                        return service_unavailable(error.to_string());
                    }
                    ok_json(snapshot)
                }
                Err(error) => service_unavailable(format!("Failed to read core log snapshot: {error}")),
            }
        })
        .delete(IpcCommand::StopClash.as_ref(), |ctx| async move {
            trace!("Received StopClash command");
            let (request, owner) = match authenticate_request::<AuthenticatedSessionRequest<()>>(&ctx) {
                ControlFlow::Continue(authenticated) => authenticated,
                ControlFlow::Break(response) => return response,
            };
            run_owner_mutation(async move {
                let handler_deadline = Instant::now() + IPC_HANDLER_TIMEOUT;
                if let Err(error) = require_active_session(&owner, &request.session).await {
                    return service_error(error);
                }
                // The helper redirects into the core that is about to stop; leaving it running
                // would keep flows pointed at a closed port.
                stop_helper_if_running().await;
                if let Err(error) = clear_proxy_with_direct_compensation().await {
                    return service_error(error);
                }
                let kill_by = sigkill_deadline(handler_deadline, STOP_RESERVE);
                match CORE_MANAGER.lock().await.stop_core_by(kill_by).await {
                    Ok(_) => info!("Core stopped successfully"),
                    Err(e) => {
                        return service_unavailable(format!("Failed to stop core: {}", e));
                    }
                }
                if let Err(e) = persist_owner_core_stopped(&owner).await {
                    set_core_lifecycle_state(ServiceLifecycleState::Fatal);
                    return service_unavailable(format!("Failed to persist desired state: {}", e));
                }
                if let Err(e) = clear_active_owner().await {
                    set_core_lifecycle_state(ServiceLifecycleState::Fatal);
                    return service_unavailable(format!("Failed to clear active owner: {}", e));
                }
                ok_empty("Core stopped successfully")
            })
            .await
        })
        .put(IpcCommand::StageRuntime.as_ref(), |ctx| async move {
            trace!("Received StageRuntime command");
            let (request, owner) = match authenticate_request::<AuthenticatedSessionRequest<RuntimeBundle>>(&ctx) {
                ControlFlow::Continue(authenticated) => authenticated,
                ControlFlow::Break(response) => return response,
            };
            // Staging rewrites the live generation, so hold the lifecycle lock and require its
            // current session for the whole operation.
            run_owner_mutation(async move {
                if let Err(error) = require_active_session(&owner, &request.session).await {
                    return service_error(error);
                }
                match stage_runtime(&owner, &request.payload).await {
                    Ok(outcome) => ok_json(outcome),
                    Err(error) => service_error(error),
                }
            })
            .await
        })
        .get(IpcCommand::ReadRuntimeFile.as_ref(), |ctx| async move {
            trace!("Received ReadRuntimeFile command");
            let (request, owner) = match authenticate_request::<AuthenticatedSessionRequest<RuntimeFileRequest>>(&ctx) {
                ControlFlow::Continue(authenticated) => authenticated,
                ControlFlow::Break(response) => return response,
            };
            // Reads require the session that owns the running core.
            let _lifecycle_guard = OWNER_LIFECYCLE_LOCK.lock().await;
            if let Err(error) = require_active_session(&owner, &request.session).await {
                return service_error(error);
            }
            match read_runtime_file(&owner, &request.payload.destination, request.payload.offset).await {
                Ok(outcome) => ok_json(outcome),
                Err(error) => service_error(error),
            }
        })
        .put(IpcCommand::UpdateWriter.as_ref(), |ctx| async move {
            trace!("Received UpdateWriter command");
            let (request, owner) = match authenticate_request::<AuthenticatedSessionRequest<WriterConfig>>(&ctx) {
                ControlFlow::Continue(authenticated) => authenticated,
                ControlFlow::Break(response) => return response,
            };
            let mut writer_config = request.payload;
            run_owner_mutation(async move {
                if let Err(error) = require_active_session(&owner, &request.session).await {
                    return service_error(error);
                }
                // Never let the client choose a service-owned log destination.
                let paths = match service_paths() {
                    Ok(paths) => paths,
                    Err(error) => return service_unavailable(format!("Failed to locate service data: {error}")),
                };
                writer_config.directory = paths
                    .for_owner(&owner.identity)
                    .logs_dir()
                    .to_string_lossy()
                    .into_owned();
                match set_or_update_writer(&writer_config).await {
                    Ok(_) => info!("Update writer successfully"),
                    Err(e) => {
                        return service_unavailable(format!("Failed to update writer: {}", e));
                    }
                };
                if let Err(e) = persist_owner_writer_config(&owner, &writer_config).await {
                    return service_unavailable(format!("Failed to persist writer config: {}", e));
                }
                ok_empty("Update Writer successfully")
            })
            .await
        })
        .put(IpcCommand::SetSystemProxy.as_ref(), |ctx| async move {
            trace!("Received SetSystemProxy command");
            let (request, owner) = match authenticate_request::<AuthenticatedSessionRequest<MacosProxyConfig>>(&ctx) {
                ControlFlow::Continue(authenticated) => authenticated,
                ControlFlow::Break(response) => return response,
            };
            // Reject a stale session before reporting payload validation errors.
            run_owner_mutation(async move {
                if let Err(error) = require_active_session(&owner, &request.session).await {
                    return service_error(error);
                }
                if let Err(error) = validate_proxy_config(&request.payload) {
                    return service_error(ServiceError::invalid_proxy_config(error.to_string()));
                }
                match apply_service_proxy_or_direct(Some(&request.payload)).await {
                    Ok(outcome) => ok_json(outcome),
                    Err(error) => service_error(ServiceError::proxy_apply_failed(error.to_string())),
                }
            })
            .await
        })
        .post(IpcCommand::StartHelper.as_ref(), |ctx| async move {
            trace!("Received StartHelper command");
            let (request, owner) = match authenticate_request::<AuthenticatedSessionRequest<HelperStartRequest>>(&ctx) {
                ControlFlow::Continue(authenticated) => authenticated,
                ControlFlow::Break(response) => return response,
            };
            // A helper owns privileged process state, so it is created under the lifecycle lock
            // and only for the session that currently owns the running core.
            run_owner_mutation(async move {
                if let Err(error) = require_active_session(&owner, &request.session).await {
                    return service_error(error);
                }
                let mut manager = HELPER_MANAGER.lock().await;
                match manager.start(&owner.identity, &request.payload).await {
                    Ok(status) => ok_json(status),
                    Err(error) => service_error(error),
                }
            })
            .await
        })
        .get(IpcCommand::HelperStatus.as_ref(), |ctx| async move {
            trace!("Received HelperStatus command");
            let (request, owner) = match authenticate_request::<AuthenticatedSessionRequest<()>>(&ctx) {
                ControlFlow::Continue(authenticated) => authenticated,
                ControlFlow::Break(response) => return response,
            };
            let _lifecycle_guard = OWNER_LIFECYCLE_LOCK.lock().await;
            if let Err(error) = require_active_session(&owner, &request.session).await {
                return service_error(error);
            }
            let mut manager = HELPER_MANAGER.lock().await;
            ok_json(manager.status())
        })
        .delete(IpcCommand::StopHelper.as_ref(), |ctx| async move {
            trace!("Received StopHelper command");
            let (request, owner) = match authenticate_request::<AuthenticatedSessionRequest<()>>(&ctx) {
                ControlFlow::Continue(authenticated) => authenticated,
                ControlFlow::Break(response) => return response,
            };
            run_owner_mutation(async move {
                if let Err(error) = require_active_session(&owner, &request.session).await {
                    return service_error(error);
                }
                let mut manager = HELPER_MANAGER.lock().await;
                match manager.stop().await {
                    Ok(()) => ok_empty("Helper stopped successfully"),
                    Err(error) => service_error(error),
                }
            })
            .await
        })
        .get(IpcCommand::HelperLogs.as_ref(), |ctx| async move {
            trace!("Received HelperLogs command");
            let (request, owner) = match authenticate_request::<AuthenticatedSessionRequest<()>>(&ctx) {
                ControlFlow::Continue(authenticated) => authenticated,
                ControlFlow::Break(response) => return response,
            };
            let _lifecycle_guard = OWNER_LIFECYCLE_LOCK.lock().await;
            if let Err(error) = require_active_session(&owner, &request.session).await {
                return service_error(error);
            }
            ok_json(helper_logs())
        });
    Ok(router)
}

async fn read_log_snapshot(path: &std::path::Path) -> std::io::Result<String> {
    use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};

    // Stay below kode-bridge's 10 MiB in-memory response limit after hex encoding.
    const MAX_SNAPSHOT_BYTES: u64 = 4 * 1024 * 1024;
    let mut file = tokio::fs::File::open(path).await?;
    let length = file.metadata().await?.len();
    if length > MAX_SNAPSHOT_BYTES {
        file.seek(std::io::SeekFrom::Start(length - MAX_SNAPSHOT_BYTES)).await?;
    }
    let mut content = Vec::with_capacity(length.min(MAX_SNAPSHOT_BYTES) as usize);
    file.take(MAX_SNAPSHOT_BYTES).read_to_end(&mut content).await?;
    if length > MAX_SNAPSHOT_BYTES
        && let Some(first_newline) = content.iter().position(|byte| *byte == b'\n')
    {
        content.drain(..=first_newline);
    }
    let mut encoded = String::with_capacity(content.len() * 2);
    for byte in content {
        use std::fmt::Write as _;
        let _ = write!(encoded, "{byte:02x}");
    }
    Ok(encoded)
}

fn ok_json<T: Serialize>(data: T) -> Result<HttpResponse> {
    json_response(StatusCode::OK, 0, "Success", Some(data))
}

fn ok_empty(message: impl Into<String>) -> Result<HttpResponse> {
    json_response::<()>(StatusCode::OK, 0, message, None)
}

fn service_unavailable(message: impl Into<String>) -> Result<HttpResponse> {
    json_response::<()>(StatusCode::SERVICE_UNAVAILABLE, 1, message, None)
}

fn bad_request(message: impl Into<String>) -> Result<HttpResponse> {
    json_response::<()>(StatusCode::BAD_REQUEST, StatusCode::BAD_REQUEST.as_u16(), message, None)
}

fn service_error(error: ServiceError) -> Result<HttpResponse> {
    let status = match error.code {
        crate::ServiceErrorCode::UnauthorizedOwner | crate::ServiceErrorCode::AppDataRootNotOwned => {
            StatusCode::UNAUTHORIZED
        }
        crate::ServiceErrorCode::NotActive => StatusCode::CONFLICT,
        _ => StatusCode::UNPROCESSABLE_ENTITY,
    };
    json_response::<()>(status, error.code as u16, error.message, None)
}

async fn require_active_owner(owner: &AuthenticatedOwner) -> std::result::Result<ActiveOwnerState, ServiceError> {
    load_active_owner()
        .await
        .map_err(|_| ServiceError::not_active())?
        .filter(|active| active.owner_key == owner.key)
        .ok_or_else(ServiceError::not_active)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

pub async fn require_active_session(
    owner: &AuthenticatedOwner,
    proof: &OwnerSessionProof,
) -> std::result::Result<ActiveOwnerState, ServiceError> {
    let active = load_active_owner()
        .await
        .map_err(|_| ServiceError::stale_owner_session())?
        .ok_or_else(ServiceError::stale_owner_session)?;
    let supplied_hash = hash_session_token(&proof.token).map_err(|_| ServiceError::stale_owner_session())?;
    if active.owner_key != owner.key
        || active.generation != proof.generation
        || !constant_time_eq(active.session_token_hash.as_bytes(), supplied_hash.as_bytes())
    {
        return Err(ServiceError::stale_owner_session());
    }
    Ok(active)
}

fn json_response<T: Serialize>(
    status: StatusCode,
    code: u16,
    message: impl Into<String>,
    data: Option<T>,
) -> Result<HttpResponse> {
    let json_value = Response {
        code,
        message: message.into(),
        data,
    };
    Ok(HttpResponse::builder().status(status).json(&json_value)?.build())
}

static OWNER_LIFECYCLE_LOCK: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

#[cfg(test)]
mod owner_lifecycle_tests {

    #[test]
    fn service_digest_is_explicit_opt_in() {
        let parse = super::service_digest_opt_in;
        assert!(!parse(None), "omitting the header must not hash the service binary");
        assert!(!parse(Some("false")));
        assert!(!parse(Some("TRUE")));
        assert!(!parse(Some("1")));
        assert!(parse(Some("true")));
    }

    #[cfg(all(unix, feature = "test"))]
    #[tokio::test]
    #[serial_test::serial]
    async fn shutdown_error_still_removes_the_owned_socket() -> anyhow::Result<()> {
        super::make_ipc_dir().await?;
        super::cleanup_stale_ipc_socket().await?;
        let listener = tokio::net::UnixListener::bind(crate::IPC_PATH)?;
        let error = super::complete_ipc_cleanup(Err(kode_bridge::KodeBridgeError::custom(
            "fixture proxy cleanup failure",
        )))
        .await
        .unwrap_err();
        assert!(error.to_string().contains("fixture proxy cleanup failure"));
        assert!(!std::path::Path::new(crate::IPC_PATH).exists());
        drop(listener);
        Ok(())
    }
    use super::{
        OwnerProxyTransition, WINDOWS_CONTROL_PIPE_SDDL, owner_proxy_transition, require_active_owner,
        require_active_session,
    };
    use crate::ServiceErrorCode;
    use crate::core::auth::AuthenticatedOwner;
    use crate::core::desired::{
        ActiveOwnerState, clear_active_owner, commit_active_owner_session, persist_active_owner,
    };
    use crate::{OwnerIdentity, OwnerSessionProof, ProxyApplyOutcome};
    use serial_test::serial;

    #[tokio::test]
    #[serial]
    async fn invalid_protocol_is_rejected_before_waiting_for_mutation_admission() -> anyhow::Result<()> {
        let _guard = super::OWNER_LIFECYCLE_LOCK.lock().await;
        let router = super::create_ipc_router()?;
        let (handler, _) = router
            .find_handler_and_params(&http::Method::POST, "/clash/start")
            .unwrap();
        let context = kode_bridge::RequestContext {
            method: http::Method::POST,
            uri: "/clash/start".parse()?,
            path_params: Default::default(),
            headers: Default::default(),
            body: Default::default(),
            client_info: kode_bridge::ClientInfo {
                connection_id: 1,
                connected_at: std::time::Instant::now(),
                peer_credentials: Default::default(),
            },
            timestamp: std::time::Instant::now(),
        };
        let response = tokio::time::timeout(std::time::Duration::from_millis(100), handler(context)).await??;
        let response: super::Response<()> = serde_json::from_slice(&response.body)?;
        assert_eq!(response.code, ServiceErrorCode::ProtocolMismatch as u16);
        Ok(())
    }

    #[tokio::test]
    #[serial]
    async fn helper_routes_are_registered_and_gated_by_the_protocol() -> anyhow::Result<()> {
        let _guard = super::OWNER_LIFECYCLE_LOCK.lock().await;
        let router = super::create_ipc_router()?;
        for (method, path) in [
            (http::Method::POST, "/helper/start"),
            (http::Method::GET, "/helper/status"),
            (http::Method::DELETE, "/helper/stop"),
            (http::Method::GET, "/helper/logs"),
        ] {
            assert!(
                router.find_handler_and_params(&method, path).is_some(),
                "{method} {path} must be routed"
            );
        }

        let (handler, _) = router
            .find_handler_and_params(&http::Method::POST, "/helper/start")
            .unwrap();
        let context = kode_bridge::RequestContext {
            method: http::Method::POST,
            uri: "/helper/start".parse()?,
            path_params: Default::default(),
            headers: Default::default(),
            body: Default::default(),
            client_info: kode_bridge::ClientInfo {
                connection_id: 1,
                connected_at: std::time::Instant::now(),
                peer_credentials: Default::default(),
            },
            timestamp: std::time::Instant::now(),
        };
        let response = tokio::time::timeout(std::time::Duration::from_millis(100), handler(context)).await??;
        let response: super::Response<()> = serde_json::from_slice(&response.body)?;
        assert_eq!(
            response.code,
            ServiceErrorCode::ProtocolMismatch as u16,
            "a caller without the protocol header must not reach helper execution"
        );
        Ok(())
    }

    #[tokio::test]
    #[serial]
    async fn admitted_mutation_survives_caller_cancellation_and_is_drained_on_shutdown() -> anyhow::Result<()> {
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let completed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        {
            let mut operations = super::OWNER_OPERATIONS.lock();
            operations.epoch += 1;
            operations.accepting = true;
        }
        let observed = completed.clone();
        let caller = tokio::spawn(async move {
            super::run_owner_mutation(async move {
                let _ = entered_tx.send(());
                let _ = release_rx.await;
                observed.store(true, std::sync::atomic::Ordering::Release);
                super::ok_empty("committed")
            })
            .await
        });
        entered_rx.await?;
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        let shutdown = tokio::spawn(super::drain_owner_operations());
        tokio::task::yield_now().await;
        assert!(!shutdown.is_finished());
        let _ = release_tx.send(());
        shutdown.await?;
        assert!(completed.load(std::sync::atomic::Ordering::Acquire));
        let rejected = super::run_owner_mutation(async { panic!("shutdown admitted a mutation") }).await?;
        assert_eq!(rejected.status, http::StatusCode::SERVICE_UNAVAILABLE);
        Ok(())
    }

    #[tokio::test]
    #[serial]
    async fn handler_deadline_does_not_cancel_an_admitted_operation() -> anyhow::Result<()> {
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let committed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        super::OWNER_OPERATIONS.lock().accepting = true;
        let observed = committed.clone();
        let handler = tokio::spawn(async move {
            tokio::time::timeout(
                std::time::Duration::from_millis(10),
                super::run_owner_mutation(async move {
                    let _ = entered_tx.send(());
                    let _ = release_rx.await;
                    observed.store(true, std::sync::atomic::Ordering::Release);
                    super::ok_empty("committed")
                }),
            )
            .await
        });
        entered_rx.await?;
        assert!(handler.await?.is_err());
        let _ = release_tx.send(());
        super::drain_owner_operations().await;
        assert!(committed.load(std::sync::atomic::Ordering::Acquire));
        Ok(())
    }

    #[tokio::test]
    #[serial]
    async fn a_cancelled_lock_waiter_never_becomes_a_mutation() -> anyhow::Result<()> {
        super::OWNER_OPERATIONS.lock().accepting = true;
        let guard = super::OWNER_LIFECYCLE_LOCK.lock().await;
        let caller = tokio::spawn(super::run_owner_mutation(async { panic!("cancelled waiter ran") }));
        tokio::task::yield_now().await;
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        drop(guard);
        super::drain_owner_operations().await;
        Ok(())
    }

    fn owner(uid: u32) -> AuthenticatedOwner {
        AuthenticatedOwner {
            key: uid.to_string(),
            identity: OwnerIdentity::Unix { uid, gid: 20 },
            app_data_root: std::env::temp_dir(),
        }
    }

    struct RecordingTransition {
        events: Vec<&'static str>,
        active_owner: ActiveOwnerState,
        running_pid: u32,
        next_owner: ActiveOwnerState,
        clear_fails: bool,
        stop_fails: bool,
        apply_falls_back: bool,
    }

    impl OwnerProxyTransition for RecordingTransition {
        async fn clear_previous_proxy(&mut self) -> anyhow::Result<()> {
            self.events.push("clear_proxy");
            if self.clear_fails {
                anyhow::bail!("clear failed");
            }
            Ok(())
        }

        async fn compensate_direct(&mut self) -> anyhow::Result<()> {
            self.events.push("compensate_direct");
            Ok(())
        }

        async fn stop_previous_core(&mut self) -> anyhow::Result<()> {
            self.events.push("stop_a");
            if self.stop_fails {
                anyhow::bail!("stop failed");
            }
            self.running_pid = 0;
            Ok(())
        }

        async fn start_new_core(&mut self) -> anyhow::Result<()> {
            self.events.push("start_b");
            self.running_pid = 202;
            Ok(())
        }

        async fn commit_new_owner(&mut self) -> anyhow::Result<ActiveOwnerState> {
            self.events.push("commit_b");
            self.active_owner = self.next_owner.clone();
            Ok(self.active_owner.clone())
        }

        async fn apply_new_proxy(&mut self) -> anyhow::Result<ProxyApplyOutcome> {
            self.events.push("apply_b");
            if self.apply_falls_back {
                self.events.push("compensate_direct");
                return Ok(ProxyApplyOutcome::DirectFallback {
                    message: "apply failed".to_owned(),
                });
            }
            Ok(ProxyApplyOutcome::Applied)
        }
    }

    fn recording_transition() -> RecordingTransition {
        RecordingTransition {
            events: Vec::new(),
            active_owner: ActiveOwnerState::from(&owner(96_001)),
            running_pid: 101,
            next_owner: ActiveOwnerState::from(&owner(96_002)),
            clear_fails: false,
            stop_fails: false,
            apply_falls_back: false,
        }
    }

    #[tokio::test]
    async fn owner_proxy_transition_successful_takeover_has_exact_order() -> anyhow::Result<()> {
        let mut transition = recording_transition();

        let (_, outcome) = owner_proxy_transition(&mut transition).await?;

        assert_eq!(
            transition.events,
            ["clear_proxy", "stop_a", "start_b", "commit_b", "apply_b"]
        );
        assert_eq!(transition.active_owner.owner_key, "96002");
        assert_eq!(transition.running_pid, 202);
        assert_eq!(outcome, ProxyApplyOutcome::Applied);
        Ok(())
    }

    #[tokio::test]
    async fn owner_proxy_transition_clear_failure_preserves_old_owner_and_core() {
        let mut transition = recording_transition();
        transition.clear_fails = true;

        let error = owner_proxy_transition(&mut transition)
            .await
            .expect_err("proxy clear failure must abort takeover");

        assert_eq!(error.code, ServiceErrorCode::ProxyClearFailed);
        assert_eq!(transition.events, ["clear_proxy", "compensate_direct"]);
        assert_eq!(transition.active_owner.owner_key, "96001");
        assert_eq!(transition.running_pid, 101);
    }

    #[tokio::test]
    async fn owner_proxy_transition_stop_failure_preserves_old_owner() {
        let mut transition = recording_transition();
        transition.stop_fails = true;

        let error = owner_proxy_transition(&mut transition)
            .await
            .expect_err("core stop failure must abort takeover");

        assert_eq!(error.code, ServiceErrorCode::OwnerSwitchFailed);
        assert_eq!(transition.events, ["clear_proxy", "stop_a"]);
        assert_eq!(transition.active_owner.owner_key, "96001");
        assert_eq!(transition.running_pid, 101);
    }

    #[tokio::test]
    async fn owner_proxy_transition_apply_failure_keeps_new_owner_and_core() -> anyhow::Result<()> {
        let mut transition = recording_transition();
        transition.apply_falls_back = true;

        let (active, outcome) = owner_proxy_transition(&mut transition).await?;

        assert_eq!(active.owner_key, "96002");
        assert_eq!(transition.active_owner.owner_key, "96002");
        assert_eq!(transition.running_pid, 202);
        assert_eq!(
            outcome,
            ProxyApplyOutcome::DirectFallback {
                message: "apply failed".to_owned(),
            }
        );
        Ok(())
    }

    #[test]
    fn windows_control_pipe_allows_authenticated_users_not_everyone() {
        assert!(WINDOWS_CONTROL_PIPE_SDDL.contains(";;;AU)"));
        assert!(!WINDOWS_CONTROL_PIPE_SDDL.contains(";;;WD)"));
        assert!(!WINDOWS_CONTROL_PIPE_SDDL.contains("GRGW;;;AU"));
        assert!(WINDOWS_CONTROL_PIPE_SDDL.contains("0x0012019b;;;AU"));
        assert!(!WINDOWS_CONTROL_PIPE_SDDL.contains("0x0012019f;;;AU"));
    }

    #[tokio::test]
    #[serial]
    async fn non_active_owner_receives_stable_error() -> anyhow::Result<()> {
        let active = owner(92_001);
        let inactive = owner(92_002);
        commit_active_owner_session(&active, &"10".repeat(32)).await?;

        let error = require_active_owner(&inactive)
            .await
            .expect_err("non-active owner must be rejected");

        assert_eq!(error.code, ServiceErrorCode::NotActive);
        clear_active_owner().await?;
        Ok(())
    }

    #[tokio::test]
    #[serial]
    async fn same_owner_new_session_invalidates_old_proof() -> anyhow::Result<()> {
        clear_active_owner().await?;
        let owner = owner(95_001);
        let first = commit_active_owner_session(&owner, &"11".repeat(32)).await?;
        let first_proof = OwnerSessionProof {
            generation: first.generation,
            token: "11".repeat(32),
        };
        require_active_session(&owner, &first_proof).await?;
        let second = commit_active_owner_session(&owner, &"22".repeat(32)).await?;
        assert!(second.generation > first.generation);
        assert_eq!(
            require_active_session(&owner, &first_proof)
                .await
                .expect_err("old proof must be stale")
                .code,
            ServiceErrorCode::StaleOwnerSession,
        );
        clear_active_owner().await?;
        Ok(())
    }

    #[tokio::test]
    #[serial]
    async fn legacy_active_owner_session_fails_closed() -> anyhow::Result<()> {
        clear_active_owner().await?;
        let owner = owner(95_002);
        persist_active_owner(&owner).await?;
        let proof = OwnerSessionProof {
            generation: 0,
            token: "55".repeat(32),
        };

        assert_eq!(
            require_active_session(&owner, &proof)
                .await
                .expect_err("legacy owner must not authenticate a session")
                .code,
            ServiceErrorCode::StaleOwnerSession,
        );
        clear_active_owner().await?;
        Ok(())
    }
}
