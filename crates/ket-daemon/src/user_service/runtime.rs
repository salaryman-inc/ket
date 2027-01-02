//! Per-user persistent service runtime.
//!
//! Coordinates `#407` [`LocalWorkspaceHost`], `#410` [`ServiceIpcServer`] (with built-in bounded
//! drain gate), `#412` aggregate memory budgets and fair scheduling, authenticated loopback
//! control endpoints, intentional stop, disable handoff, and zero-polling event-driven idle
//! lifecycle waits.

use super::background_sync::{BackgroundSyncAuthProvider, BackgroundSyncManager};
use super::handler::{PreMutationHook, UserServiceHandler, DEFAULT_SERVICE_EVENT_REPLAY_CAPACITY};
use super::operations::{
    BackgroundSyncOfflineControlRequest, BackgroundSyncStatusResponse, DrainControlRequest,
    DrainControlResponse, RegisterStoreRequest, RegisterStoreResponse, ServiceStatusReport,
    WarmupControlPolicyRequest, WarmupStatusResponse,
};
use super::speculative_warmup::{SpeculativeWarmupLimits, SpeculativeWarmupManager};
use super::paths::{
    current_process_rss_bytes, ensure_private_state_dir, refuse_symlink, verify_private_file,
    SERVICE_CONTROL_FILE, SERVICE_REGISTRY_FILE, SERVICE_VERIFICATION_LEASES_FILE,
    WORKSPACE_STORAGE_SCHEMA_VERSION,
};
use crate::server::{LifecycleClock, SystemClock};
use crate::service_ipc::{
    is_allowed_loopback_host, is_allowed_loopback_origin, random_hex, validate_hex_token,
    BoundedWaitPolicy, DrainOutcome, DrainReason, NegotiationOffer, OwnershipFenceRecord,
    ServiceEndpointDescriptor, ServiceIpcServer,
};
use crate::{
    WorkspaceError, WorkspaceErrorCode, WorkspaceResult, IPC_ERROR_CATEGORY_HEADER,
    IPC_ERROR_CODE_HEADER, IPC_ERROR_PAYLOAD_HEADER,
};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use ket_crypto::persistence::write_private;
use ket_lang::{
    next_idle_worker_deadline, register_worker_lifecycle_notifier, set_worker_pool_policy,
    worker_pool_telemetry, WorkerPoolPolicy,
};
use ket_workspace_host::{
    AggregateBudgetConfig, DiscoveryResolution, DiscoveryTrigger, DisposableRegistry,
    HostEvictionPolicy, LocalOpenOptions, LocalWorkspaceHost, SweepReport,
};
use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock, Weak};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tokio::sync::oneshot;

const CONTROL_SCHEMA_VERSION: u32 = 1;
const CONTROL_MAC_DOMAIN: &[u8] = b"ket-service-control-v1:";
const HEADER_CONTROL_MAC: &str = "x-ket-control-mac";
const HEADER_CONTROL_NONCE: &str = "x-ket-control-nonce";
const MAX_CONTROL_BODY_BYTES: usize = 1024 * 1024;

/// Persisted `0600` descriptor for the per-user service's authenticated control endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceControlDescriptor {
    /// Wire schema version (`1`).
    pub schema_version: u32,
    /// Bound service instance ID (must match `service.json`).
    pub service_id: String,
    /// Bound service fencing epoch (must match `service.json`).
    pub service_epoch: u64,
    /// OS PID of the service process.
    pub pid: u32,
    /// Numeric loopback HTTP origin (`http://127.0.0.1:<port>`).
    pub addr: String,
    /// 32-byte hex HMAC-SHA256 secret (user-private `0600`).
    pub control_secret_hex: String,
}

impl ServiceControlDescriptor {
    /// Load and validate `control.json` from `state_dir`.
    pub fn load(state_dir: &Path) -> WorkspaceResult<Self> {
        let path = state_dir.join(SERVICE_CONTROL_FILE);
        verify_private_file(&path)?;
        let bytes = fs::read(&path)
            .map_err(|e| WorkspaceError::from_io_error("Read service control.json", &e))?;
        let desc: Self = serde_json::from_slice(&bytes).map_err(|e| {
            WorkspaceError::integrity_error(format!("Malformed service control.json: {e}"))
        })?;
        if desc.schema_version != CONTROL_SCHEMA_VERSION {
            return Err(WorkspaceError::integrity_error(format!(
                "Unsupported control.json schemaVersion {}",
                desc.schema_version
            )));
        }
        let _ = validate_hex_token("controlSecretHex", &desc.control_secret_hex, 32)?;
        if desc
            .addr
            .strip_prefix("http://127.0.0.1:")
            .and_then(|p| p.parse::<u16>().ok())
            .is_none_or(|port| port == 0)
        {
            return Err(WorkspaceError::integrity_error(
                "Invalid loopback address in service control.json",
            ));
        }
        Ok(desc)
    }

    pub(crate) fn secret_bytes(&self) -> WorkspaceResult<[u8; 32]> {
        let raw = validate_hex_token("controlSecretHex", &self.control_secret_hex, 32)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(&raw);
        Ok(out)
    }
}

pub(crate) fn compute_control_mac(
    secret: &[u8; 32],
    service_id: &str,
    service_epoch: u64,
    method: &str,
    path: &str,
    nonce: &str,
    body: &[u8],
) -> String {
    let mut input = Vec::with_capacity(128 + body.len());
    input.extend_from_slice(CONTROL_MAC_DOMAIN);
    input.extend_from_slice(service_id.as_bytes());
    input.push(0);
    input.extend_from_slice(&service_epoch.to_be_bytes());
    input.push(0);
    input.extend_from_slice(method.as_bytes());
    input.push(0);
    input.extend_from_slice(path.as_bytes());
    input.push(0);
    input.extend_from_slice(nonce.as_bytes());
    input.push(0);
    input.extend_from_slice(body);
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    hex::encode(hmac::sign(&key, &input).as_ref())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_control_mac(
    secret: &[u8; 32],
    service_id: &str,
    service_epoch: u64,
    method: &str,
    path: &str,
    nonce: &str,
    body: &[u8],
    mac_hex: &str,
) -> WorkspaceResult<()> {
    let tag = validate_hex_token("controlMac", mac_hex, 32)?;
    let mut input = Vec::with_capacity(128 + body.len());
    input.extend_from_slice(CONTROL_MAC_DOMAIN);
    input.extend_from_slice(service_id.as_bytes());
    input.push(0);
    input.extend_from_slice(&service_epoch.to_be_bytes());
    input.push(0);
    input.extend_from_slice(method.as_bytes());
    input.push(0);
    input.extend_from_slice(path.as_bytes());
    input.push(0);
    input.extend_from_slice(nonce.as_bytes());
    input.push(0);
    input.extend_from_slice(body);
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    hmac::verify(&key, &input, &tag)
        .map_err(|_| WorkspaceError::permission_denied("Invalid service control HMAC signature"))
}

/// Reason a running [`UserServiceServer`] exited its service loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceShutdownReason {
    /// Received `POST /control/stop` (`ket service stop`).
    IntentionalStop,
    /// Received `POST /control/disable` (`ket service disable`).
    DisableRelease,
    /// Received external cancellation signal.
    Cancelled,
}

#[derive(Debug, Default)]
struct WakeState {
    shutdown_reason: Option<ServiceShutdownReason>,
    wake_generation: u64,
    idle_sweep_wakeups_total: u64,
}

/// Cloneable event-driven wakeup and shutdown handle for a running [`UserServiceServer`].
#[derive(Clone)]
pub struct ServiceShutdownHandle {
    signal: Arc<(Mutex<WakeState>, Condvar)>,
}

impl std::fmt::Debug for ServiceShutdownHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceShutdownHandle")
            .finish_non_exhaustive()
    }
}

impl ServiceShutdownHandle {
    /// Wake the service event loop immediately so it recomputes its next idle deadline.
    pub fn notify_lifecycle_event(&self) {
        let (lock, cv) = &*self.signal;
        let mut guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.wake_generation = guard.wake_generation.saturating_add(1);
        cv.notify_all();
    }

    /// Request a clean shutdown with `reason`, waking the event loop immediately.
    pub fn request_shutdown(&self, reason: ServiceShutdownReason) {
        let (lock, cv) = &*self.signal;
        let mut guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.shutdown_reason = Some(reason);
        guard.wake_generation = guard.wake_generation.saturating_add(1);
        cv.notify_all();
    }

    /// Signal external cancellation (`SIGINT`/`SIGTERM`), waking the event loop immediately.
    pub fn cancel(&self) {
        self.request_shutdown(ServiceShutdownReason::Cancelled);
    }

    fn wakeups_total(&self) -> u64 {
        let (lock, _) = &*self.signal;
        lock.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .idle_sweep_wakeups_total
    }
}

type WakeSignalArc = Arc<(Mutex<WakeState>, Condvar)>;
type WakeSignalWeak = Weak<(Mutex<WakeState>, Condvar)>;

static ACTIVE_SERVICE_HANDLES: OnceLock<Mutex<Vec<WakeSignalWeak>>> = OnceLock::new();

fn register_global_service_signal(signal: &WakeSignalArc) {
    let list = ACTIVE_SERVICE_HANDLES.get_or_init(|| Mutex::new(Vec::new()));
    let mut guard = list
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.retain(|w| w.strong_count() > 0);
    guard.push(Arc::downgrade(signal));
}

/// Immediately wake every running [`UserServiceServer::serve_until_shutdown`] event loop
/// in this process when an OS cancellation signal (`SIGINT` / `SIGTERM`) arrives.
pub fn notify_all_services_cancelled() {
    let Some(list) = ACTIVE_SERVICE_HANDLES.get() else {
        return;
    };
    let live: Vec<WakeSignalArc> = {
        let mut guard = list
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out = Vec::new();
        guard.retain(|w| {
            if let Some(s) = w.upgrade() {
                out.push(s);
                true
            } else {
                false
            }
        });
        out
    };
    for signal in live {
        let (lock, cv) = &*signal;
        let mut guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.shutdown_reason.is_none() {
            guard.shutdown_reason = Some(ServiceShutdownReason::Cancelled);
        }
        guard.wake_generation = guard.wake_generation.saturating_add(1);
        cv.notify_all();
    }
}

/// Configuration for starting a per-user [`UserServiceServer`].
#[derive(Clone)]
pub struct UserServiceConfig {
    /// User-private state directory holding `ownership.json`, `service.json`, `registry.json`, etc.
    pub state_dir: PathBuf,
    /// Loopback port for the authenticated `#410` IPC server (`0` selects an ephemeral port).
    pub port: u16,
    /// Multi-repository eviction and residency policy for `#407` [`LocalWorkspaceHost`].
    pub host_policy: HostEvictionPolicy,
    /// Aggregate `#412`/`#423` proposed memory budget and fair bounded queueing configuration.
    pub aggregate_budget: AggregateBudgetConfig,
    /// Shared verification job coordination caps, fairness, and lease tracking (`#413`).
    pub verification_config: Option<crate::workspace::SharedVerificationConfig>,
    /// Optional worker pool policy override for external language/evidence workers.
    pub worker_pool_policy: Option<WorkerPoolPolicy>,
    /// Open options applied whenever a cold local repository activates.
    pub open_options: LocalOpenOptions,
    /// Protocol version range and capability offer advertised during `#410` handshakes.
    pub service_offer: NegotiationOffer,
    /// Clock used for fencing timestamps, expiry checks, replay windows, and idle sweeps.
    pub clock: Arc<dyn LifecycleClock>,
    /// Per-store event replay capacity for bound subscription resumption.
    pub event_replay_capacity: usize,
    /// Whether to gracefully stop a live legacy per-repository daemon before first access.
    pub auto_stop_legacy_daemons: bool,
    /// Bounded wait policy for drain and readiness handoffs.
    pub wait_policy: BoundedWaitPolicy,
    /// Optional explicit initial offline mode override for opt-in background `KetKeep` sync.
    pub offline: Option<bool>,
    /// Whether background sync should also honor `plugins.offline` / `KET_OFFLINE` from environment.
    pub respect_env_offline: bool,
    /// Optional injectable credential resolver for background `KetKeep` sync tests and integrations.
    pub background_sync_auth_provider: Option<BackgroundSyncAuthProvider>,
    /// Optional resource limits override for opt-in speculative verification and cache warming (`#414`).
    pub speculative_warmup_limits: Option<SpeculativeWarmupLimits>,
}

impl std::fmt::Debug for UserServiceConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserServiceConfig")
            .field("state_dir", &self.state_dir)
            .field("port", &self.port)
            .field("aggregate_budget", &self.aggregate_budget)
            .field("event_replay_capacity", &self.event_replay_capacity)
            .field("auto_stop_legacy_daemons", &self.auto_stop_legacy_daemons)
            .finish_non_exhaustive()
    }
}

impl UserServiceConfig {
    /// Create a default configuration rooted at `state_dir`.
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
            port: 0,
            host_policy: HostEvictionPolicy::default(),
            aggregate_budget: AggregateBudgetConfig::default(),
            verification_config: None,
            worker_pool_policy: None,
            open_options: LocalOpenOptions::default().with_profile(crate::McpProfile::Full),
            service_offer: NegotiationOffer::default_v1(),
            clock: Arc::new(SystemClock::new()),
            event_replay_capacity: DEFAULT_SERVICE_EVENT_REPLAY_CAPACITY,
            auto_stop_legacy_daemons: true,
            wait_policy: BoundedWaitPolicy::default(),
            offline: None,
            respect_env_offline: true,
            background_sync_auth_provider: None,
            speculative_warmup_limits: None,
        }
    }
}

struct ControlState {
    bound_addr: SocketAddr,
    descriptor: ServiceControlDescriptor,
    secret: [u8; 32],
    ipc_descriptor: ServiceEndpointDescriptor,
    handler: Arc<UserServiceHandler>,
    background_sync: Arc<BackgroundSyncManager>,
    speculative_warmup: Arc<SpeculativeWarmupManager>,
    ipc_server: Arc<RwLock<Option<ServiceIpcServer>>>,
    shutdown_handle: ServiceShutdownHandle,
}

/// Persistent per-user Ket service owning all accessible local repositories lazily on demand.
pub struct UserServiceServer {
    state_dir: PathBuf,
    descriptor: ServiceEndpointDescriptor,
    control_descriptor: ServiceControlDescriptor,
    handler: Arc<UserServiceHandler>,
    background_sync: Arc<BackgroundSyncManager>,
    speculative_warmup: Arc<SpeculativeWarmupManager>,
    ipc_server: Arc<RwLock<Option<ServiceIpcServer>>>,
    shutdown_handle: ServiceShutdownHandle,
    wait_policy: BoundedWaitPolicy,
    control_path: PathBuf,
    control_stop: Option<oneshot::Sender<()>>,
    control_handle: Option<JoinHandle<()>>,
    crashed: bool,
}

impl std::fmt::Debug for UserServiceServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserServiceServer")
            .field("state_dir", &self.state_dir)
            .field("service_id", &self.descriptor.service_id)
            .field("service_epoch", &self.descriptor.service_epoch)
            .field("addr", &self.descriptor.addr)
            .finish_non_exhaustive()
    }
}

impl UserServiceServer {
    /// Start an isolated per-user service bound to `config.state_dir`.
    ///
    /// Starts with zero open repositories (lazy discovery only). Fails closed with `E_CONFLICT`
    /// if a competing service owner already holds `owner.lock`.
    pub fn start(config: UserServiceConfig) -> WorkspaceResult<Self> {
        ensure_private_state_dir(&config.state_dir)?;
        let registry_path = config.state_dir.join(SERVICE_REGISTRY_FILE);
        refuse_symlink(&registry_path)?;

        if let Some(worker_policy) = config.worker_pool_policy.clone() {
            set_worker_pool_policy(worker_policy);
        }

        let mut aggregate_budget = config.aggregate_budget.clone();
        if let Some(max_bytes) = config.host_policy.max_total_attributed_bytes {
            if max_bytes > 0 && max_bytes < aggregate_budget.aggregate_cache_bytes {
                aggregate_budget.aggregate_cache_bytes = max_bytes;
            }
        }
        let mut verification_config = config.verification_config.clone().unwrap_or_else(|| {
            crate::workspace::SharedVerificationConfig::default().with_worker_caps(
                aggregate_budget.max_concurrent_expensive_ops,
                aggregate_budget.max_per_workspace_in_flight_ops,
            )
        });
        let lease_path = config.state_dir.join(SERVICE_VERIFICATION_LEASES_FILE);
        refuse_symlink(&lease_path)?;
        if verification_config.lease_store_path.is_none() {
            verification_config.lease_store_path = Some(lease_path);
        }

        let registry = DisposableRegistry::load_or_empty(registry_path);
        let host = Arc::new(LocalWorkspaceHost::with_clock_and_budget(
            config.host_policy,
            Arc::clone(&config.clock),
            registry,
            aggregate_budget,
        ));
        let background_sync = BackgroundSyncManager::open(
            config.state_dir.clone(),
            Arc::clone(&host),
            config.open_options.clone(),
            Arc::clone(&config.clock),
            config.offline,
            config.background_sync_auth_provider,
            config.respect_env_offline,
        )?;
        let speculative_warmup = SpeculativeWarmupManager::open(
            config.state_dir.clone(),
            Arc::clone(&host),
            config.open_options.clone(),
            Arc::clone(&config.clock),
            config.speculative_warmup_limits,
        )?;
        let handler = Arc::new(UserServiceHandler::new(
            Arc::clone(&host),
            config.open_options,
            Arc::clone(&config.clock),
            config.event_replay_capacity,
            config.auto_stop_legacy_daemons,
        ));
        handler.set_background_sync(Arc::clone(&background_sync));
        handler.set_speculative_warmup(Arc::clone(&speculative_warmup));
        let event_handler_weak = Arc::downgrade(&handler);
        let ws_handler_weak = Arc::downgrade(&handler);
        background_sync.set_hooks(
            Arc::new(move |notification| {
                if let Some(h) = event_handler_weak.upgrade() {
                    h.publish_background_sync_event(notification);
                }
            }),
            Arc::new(move |store, ws| {
                if let Some(h) = ws_handler_weak.upgrade() {
                    h.sync_store_events_from_background_pull(store, ws);
                }
            }),
        );

        let ipc_server = ServiceIpcServer::start(
            &config.state_dir,
            config.port,
            config.service_offer,
            Arc::clone(&config.clock),
            Arc::clone(&handler) as Arc<dyn crate::service_ipc::ServiceIpcHandler>,
        )?;
        handler.set_cursor_mac_key(*ipc_server.cursor_mac_key());
        let descriptor = ipc_server.descriptor().clone();
        let verification_coordinator = crate::workspace::SharedVerificationCoordinator::start(
            verification_config,
            descriptor.service_id.clone(),
            descriptor.service_epoch,
        );
        speculative_warmup.set_verification_coordinator(Arc::clone(&verification_coordinator));
        handler.set_verification_coordinator(verification_coordinator);

        let std_listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| {
            WorkspaceError::from_io_error("Bind per-user service control listener", &e)
        })?;
        std_listener
            .set_nonblocking(true)
            .map_err(|e| WorkspaceError::from_io_error("Configure control listener", &e))?;
        let bound_addr = std_listener
            .local_addr()
            .map_err(|e| WorkspaceError::from_io_error("Inspect control listener addr", &e))?;

        let control_secret_hex = random_hex(32)?;
        let control_descriptor = ServiceControlDescriptor {
            schema_version: CONTROL_SCHEMA_VERSION,
            service_id: descriptor.service_id.clone(),
            service_epoch: descriptor.service_epoch,
            pid: std::process::id(),
            addr: format!("http://{bound_addr}"),
            control_secret_hex,
        };
        let secret = control_descriptor.secret_bytes()?;
        let control_path = config.state_dir.join(SERVICE_CONTROL_FILE);
        refuse_symlink(&control_path)?;
        let encoded_control = serde_json::to_vec_pretty(&control_descriptor)
            .map_err(|e| WorkspaceError::general(format!("Encode control.json: {e}")))?;
        write_private(&control_path, &encoded_control, true)
            .map_err(WorkspaceError::from_legacy_message)?;

        let ipc_server_cell = Arc::new(RwLock::new(Some(ipc_server)));
        let wake_signal = Arc::new((Mutex::new(WakeState::default()), Condvar::new()));
        register_global_service_signal(&wake_signal);
        let shutdown_handle = ServiceShutdownHandle {
            signal: Arc::clone(&wake_signal),
        };
        {
            let h_host = shutdown_handle.clone();
            host.register_wake_notifier(Arc::new(move || {
                h_host.notify_lifecycle_event();
            }));
            let h_worker = shutdown_handle.clone();
            register_worker_lifecycle_notifier(Arc::new(move || {
                h_worker.notify_lifecycle_event();
            }));
        }

        let control_state = Arc::new(ControlState {
            bound_addr,
            descriptor: control_descriptor.clone(),
            secret,
            ipc_descriptor: descriptor.clone(),
            handler: Arc::clone(&handler),
            background_sync: Arc::clone(&background_sync),
            speculative_warmup: Arc::clone(&speculative_warmup),
            ipc_server: Arc::clone(&ipc_server_cell),
            shutdown_handle: shutdown_handle.clone(),
        });

        let app = build_control_router(control_state);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .on_thread_start(|| {
                ket_lang::mark_service_worker_thread();
            })
            .enable_all()
            .build()
            .map_err(|e| WorkspaceError::general(format!("Build service control runtime: {e}")))?;
        let listener = {
            let _guard = runtime.enter();
            tokio::net::TcpListener::from_std(std_listener)
                .map_err(|e| WorkspaceError::from_io_error("Adopt control listener", &e))?
        };
        let (control_stop, stopped) = oneshot::channel();
        let control_handle = thread::Builder::new()
            .name("ket-service-ctl".into())
            .spawn(move || {
                runtime.block_on(async move {
                    tokio::select! {
                        _ = stopped => {}
                        result = axum::serve(listener, app) => {
                            let _ = result;
                        }
                    }
                });
                drop(runtime);
            })
            .map_err(|e| WorkspaceError::general(format!("Spawn service control thread: {e}")))?;

        background_sync.start_enrolled_workers();

        Ok(Self {
            state_dir: config.state_dir,
            descriptor,
            control_descriptor,
            handler,
            background_sync,
            speculative_warmup,
            ipc_server: ipc_server_cell,
            shutdown_handle,
            wait_policy: config.wait_policy,
            control_path,
            control_stop: Some(control_stop),
            control_handle: Some(control_handle),
            crashed: false,
        })
    }

    /// Borrow the published `#410` [`ServiceEndpointDescriptor`].
    pub const fn descriptor(&self) -> &ServiceEndpointDescriptor {
        &self.descriptor
    }

    /// Borrow the authenticated [`ServiceControlDescriptor`].
    pub const fn control_descriptor(&self) -> &ServiceControlDescriptor {
        &self.control_descriptor
    }

    /// Return the per-user state directory backing this service.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Borrow the underlying `#407` [`LocalWorkspaceHost`].
    pub fn host(&self) -> &Arc<LocalWorkspaceHost> {
        self.handler.host()
    }

    /// Borrow the [`UserServiceHandler`].
    pub const fn handler(&self) -> &Arc<UserServiceHandler> {
        &self.handler
    }

    /// Borrow the opt-in [`BackgroundSyncManager`].
    pub const fn background_sync(&self) -> &Arc<BackgroundSyncManager> {
        &self.background_sync
    }

    /// Borrow the opt-in [`SpeculativeWarmupManager`] (`#414`).
    pub const fn speculative_warmup(&self) -> &Arc<SpeculativeWarmupManager> {
        &self.speculative_warmup
    }

    /// Borrow the shared verification job coordinator (`#413`).
    pub fn verification_coordinator(
        &self,
    ) -> Arc<crate::workspace::SharedVerificationCoordinator> {
        self.handler.verification_coordinator()
    }

    /// Return a cloneable event-driven wakeup and shutdown handle for this service instance.
    pub fn shutdown_handle(&self) -> ServiceShutdownHandle {
        self.shutdown_handle.clone()
    }

    /// Return the earliest scheduled idle unload or worker retirement deadline, or `None`
    /// when the service is in quiet idle with zero timers armed.
    pub fn next_idle_deadline(&self) -> Option<Duration> {
        let host_deadline = self.handler.host().next_idle_deadline();
        let worker_deadline = next_idle_worker_deadline();
        match (host_deadline, worker_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// Install an optional pre-mutation hook for deterministic fault-injection tests.
    pub fn set_pre_mutation_hook(&self, hook: Option<PreMutationHook>) {
        self.handler.set_pre_mutation_hook(hook);
    }

    /// Register a local repository in Cold state without opening or warming it.
    pub fn register_local_store(
        &self,
        path: &Path,
        trigger: DiscoveryTrigger,
    ) -> WorkspaceResult<(DiscoveryResolution, RegisterStoreResponse)> {
        self.handler.register_local_path(path, trigger)
    }

    /// Run an idle/pressure sweep unloading inactive repositories while keeping the service alive.
    pub fn sweep_idle(&self) -> SweepReport {
        self.handler.sweep_idle()
    }

    /// Produce a structural status report without waking any cold repository.
    pub fn status_report(&self) -> ServiceStatusReport {
        let (draining, in_flight, active_sessions, connected_agents) = self
            .ipc_server
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map_or((true, 0, 0, 0), |s| {
                let (sessions, agents) = s.active_session_stats();
                (s.is_draining(), s.in_flight_mutations(), sessions, agents)
            });
        let next_deadline_ms = self.next_idle_deadline().map(|d| d.as_millis() as u64);
        ServiceStatusReport {
            service_id: self.descriptor.service_id.clone(),
            service_epoch: self.descriptor.service_epoch,
            pid: std::process::id(),
            addr: self.descriptor.addr.clone(),
            software_version: self.descriptor.software_version.clone(),
            storage_schema_version: WORKSPACE_STORAGE_SCHEMA_VERSION,
            draining,
            in_flight_mutations: in_flight,
            active_sessions,
            connected_agents,
            process_rss_bytes: current_process_rss_bytes(),
            host: self.handler.host().telemetry_report(),
            background_sync: self.background_sync.summary(),
            speculative_warmup: self.speculative_warmup.summary(),
            worker_pool: worker_pool_telemetry(),
            verification_jobs: self.handler.verification_coordinator().telemetry_report(),
            event_driven_wait_mode: true,
            idle_sweep_wakeups_total: self.shutdown_handle.wakeups_total(),
            next_idle_deadline_ms: next_deadline_ms,
        }
    }

    /// Enter bounded drain fencing and wait for all active in-flight mutations to finish via
    /// `#410` [`ServiceIpcServer::begin_drain`].
    pub fn begin_drain_and_wait(
        &self,
        reason: DrainReason,
        policy: BoundedWaitPolicy,
    ) -> WorkspaceResult<DrainOutcome> {
        let guard = self
            .ipc_server
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let server = guard.as_ref().ok_or_else(|| {
            WorkspaceError::stale_state("Per-user service IPC server already shut down")
        })?;
        server.begin_drain(reason, policy)
    }

    /// Drain in-flight mutations within `policy`, record an intentional stop
    /// (`OwnershipPhase::IntentionallyStopped`), unload resident workspaces without waking cold
    /// stores, and shut down listeners.
    pub fn stop_intentionally(
        mut self,
        policy: BoundedWaitPolicy,
    ) -> WorkspaceResult<OwnershipFenceRecord> {
        self.speculative_warmup.shutdown();
        self.background_sync.shutdown();
        self.shutdown_control();
        let server = self
            .ipc_server
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .ok_or_else(|| {
                WorkspaceError::stale_state("Per-user service IPC server already shut down")
            })?;
        let fence = server.stop_intentionally(policy)?;
        self.handler.verification_coordinator().shutdown();
        let _ = self.handler.host().shutdown();
        self.handler.clear_streams();
        Ok(fence)
    }

    /// Drain in-flight mutations within `policy`, unload resident workspaces, and release
    /// ownership back to `OwnershipPhase::Standalone` (`ket service disable`).
    pub fn disable_and_release(
        mut self,
        policy: BoundedWaitPolicy,
    ) -> WorkspaceResult<OwnershipFenceRecord> {
        self.speculative_warmup.shutdown();
        self.background_sync.shutdown();
        self.shutdown_control();
        let server = self
            .ipc_server
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .ok_or_else(|| {
                WorkspaceError::stale_state("Per-user service IPC server already shut down")
            })?;
        let fence = server.disable_and_release(policy)?;
        self.handler.verification_coordinator().shutdown();
        let _ = self.handler.host().shutdown();
        self.handler.clear_streams();
        Ok(fence)
    }

    /// Simulate an abrupt crash (dropping locks without updating `ownership.json`) for recovery tests.
    pub fn simulate_crash(mut self) {
        self.speculative_warmup.shutdown();
        self.background_sync.shutdown();
        self.crashed = true;
        self.shutdown_control_leaving_stale();
        self.handler
            .verification_coordinator()
            .simulate_crash_leaving_stale_leases();
        let _ = self.handler.host().shutdown();
        self.handler.clear_streams();
        let server = self
            .ipc_server
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(server) = server {
            server.simulate_crash();
        }
    }

    /// Run the persistent service event loop using blocking event-driven waits until a
    /// control stop/disable request or external cancellation arrives, then finalize ownership.
    ///
    /// During quiet idle (zero resident workspaces and zero live idle workers), blocks
    /// indefinitely on the lifecycle condition variable with zero periodic polling wakeups.
    /// Whenever workspaces or idle workers have an upcoming retirement deadline, waits
    /// strictly until the exact next deadline or an incoming lifecycle/shutdown event.
    pub fn serve_until_shutdown(
        self,
        is_cancelled: impl Fn() -> bool,
    ) -> WorkspaceResult<ServiceShutdownReason> {
        let reason = loop {
            if is_cancelled() {
                break ServiceShutdownReason::Cancelled;
            }
            let observed_gen = {
                let (lock, _) = &*self.shutdown_handle.signal;
                let guard = lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(sig) = guard.shutdown_reason.clone() {
                    break sig;
                }
                guard.wake_generation
            };

            let _ = self.sweep_idle();
            let next_deadline = self.next_idle_deadline();

            let (lock, cv) = &*self.shutdown_handle.signal;
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(sig) = guard.shutdown_reason.clone() {
                break sig;
            }
            if is_cancelled() {
                break ServiceShutdownReason::Cancelled;
            }
            if guard.wake_generation != observed_gen {
                continue;
            }

            match next_deadline {
                None => {
                    while guard.shutdown_reason.is_none()
                        && guard.wake_generation == observed_gen
                        && !is_cancelled()
                    {
                        guard = cv
                            .wait(guard)
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                    }
                    guard.idle_sweep_wakeups_total =
                        guard.idle_sweep_wakeups_total.saturating_add(1);
                }
                Some(wait_dur) if wait_dur.is_zero() => {
                    guard.idle_sweep_wakeups_total =
                        guard.idle_sweep_wakeups_total.saturating_add(1);
                }
                Some(wait_dur) => {
                    let (next_guard, _) = cv
                        .wait_timeout(guard, wait_dur)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard = next_guard;
                    guard.idle_sweep_wakeups_total =
                        guard.idle_sweep_wakeups_total.saturating_add(1);
                }
            }
            if let Some(sig) = guard.shutdown_reason.clone() {
                break sig;
            }
        };
        let policy = self.wait_policy;
        match reason {
            ServiceShutdownReason::IntentionalStop | ServiceShutdownReason::Cancelled => {
                let _ = self.stop_intentionally(policy);
            }
            ServiceShutdownReason::DisableRelease => {
                let _ = self.disable_and_release(policy);
            }
        }
        Ok(reason)
    }

    fn shutdown_control(&mut self) {
        if let Some(stop) = self.control_stop.take() {
            let _ = stop.send(());
        }
        if let Some(handle) = self.control_handle.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.control_path);
    }

    fn shutdown_control_leaving_stale(&mut self) {
        if let Some(stop) = self.control_stop.take() {
            let _ = stop.send(());
        }
        if let Some(handle) = self.control_handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for UserServiceServer {
    fn drop(&mut self) {
        self.speculative_warmup.shutdown();
        self.background_sync.shutdown();
        if self.crashed {
            return;
        }
        self.shutdown_control();
        let _ = self
            .ipc_server
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        self.handler.verification_coordinator().shutdown();
        let _ = self.handler.host().shutdown();
        self.handler.clear_streams();
    }
}

fn build_control_router(state: Arc<ControlState>) -> Router {
    Router::new()
        .route("/control/status", get(handle_control_status))
        .route("/control/register", post(handle_control_register))
        .route("/control/sweep", post(handle_control_sweep))
        .route("/control/drain", post(handle_control_drain))
        .route("/control/stop", post(handle_control_stop))
        .route("/control/disable", post(handle_control_disable))
        .route("/control/sync/status", get(handle_control_sync_status))
        .route("/control/sync/offline", post(handle_control_sync_offline))
        .route("/control/warmup/status", get(handle_control_warmup_status))
        .route("/control/warmup/policy", post(handle_control_warmup_policy))
        .layer(DefaultBodyLimit::max(MAX_CONTROL_BODY_BYTES))
        .with_state(state)
}

fn check_control_auth(
    state: &ControlState,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body: &[u8],
) -> WorkspaceResult<String> {
    let mut hosts = headers.get_all(header::HOST).iter();
    let Some(host_val) = hosts.next().and_then(|v| v.to_str().ok()) else {
        return Err(WorkspaceError::permission_denied(
            "Missing Host header on per-user service control request",
        ));
    };
    if hosts.next().is_some() || !is_allowed_loopback_host(host_val, state.bound_addr) {
        return Err(WorkspaceError::permission_denied(
            "Forbidden Host header on per-user service control request",
        ));
    }
    if headers.get_all(header::ORIGIN).iter().any(|v| {
        v.to_str().is_err_and(|_| true)
            || v.to_str()
                .is_ok_and(|o| !is_allowed_loopback_origin(o, host_val, state.bound_addr))
    }) {
        return Err(WorkspaceError::permission_denied(
            "Forbidden Origin header on per-user service control request",
        ));
    }
    let nonce = headers
        .get(HEADER_CONTROL_NONCE)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| WorkspaceError::permission_denied("Missing X-Ket-Control-Nonce header"))?;
    let mac = headers
        .get(HEADER_CONTROL_MAC)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| WorkspaceError::permission_denied("Missing X-Ket-Control-Mac header"))?;
    verify_control_mac(
        &state.secret,
        &state.descriptor.service_id,
        state.descriptor.service_epoch,
        method,
        path,
        nonce,
        body,
        mac,
    )?;
    Ok(nonce.to_owned())
}

fn control_signed_response(
    state: &ControlState,
    status: StatusCode,
    path: &str,
    nonce: &str,
    body: Vec<u8>,
    err: Option<&WorkspaceError>,
) -> Response {
    let mac = compute_control_mac(
        &state.secret,
        &state.descriptor.service_id,
        state.descriptor.service_epoch,
        "RESP",
        path,
        nonce,
        &body,
    );
    let mut resp = (status, [(header::CONTENT_TYPE, "application/json")], body).into_response();
    if let Ok(val) = HeaderValue::from_str(&mac) {
        resp.headers_mut()
            .insert(HeaderName::from_static(HEADER_CONTROL_MAC), val);
    }
    if let Some(err) = err {
        let headers = resp.headers_mut();
        headers.insert(
            HeaderName::from_static(IPC_ERROR_CODE_HEADER),
            HeaderValue::from_static(err.code.as_str()),
        );
        headers.insert(
            HeaderName::from_static(IPC_ERROR_CATEGORY_HEADER),
            HeaderValue::from_static(err.category().as_str()),
        );
        if let Some(encoded) = err.encode_header_payload() {
            if let Ok(val) = HeaderValue::from_str(&encoded) {
                headers.insert(HeaderName::from_static(IPC_ERROR_PAYLOAD_HEADER), val);
            }
        }
    }
    resp
}

fn control_error_response(
    state: &ControlState,
    path: &str,
    nonce: Option<&str>,
    err: &WorkspaceError,
) -> Response {
    let status = match err.code {
        WorkspaceErrorCode::PermissionDenied => StatusCode::FORBIDDEN,
        WorkspaceErrorCode::InvalidInvocation => StatusCode::BAD_REQUEST,
        WorkspaceErrorCode::Conflict => StatusCode::CONFLICT,
        WorkspaceErrorCode::StaleState => StatusCode::PRECONDITION_FAILED,
        WorkspaceErrorCode::MissingDependency => StatusCode::NOT_FOUND,
        WorkspaceErrorCode::ServiceUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::UNPROCESSABLE_ENTITY,
    };
    let body = serde_json::to_vec(&json!({
        "ok": false,
        "error": err.message(),
        "errorCode": err.code,
        "ketError": err,
    }))
    .unwrap_or_else(|_| b"{}".to_vec());
    if let Some(nonce) = nonce {
        control_signed_response(state, status, path, nonce, body, Some(err))
    } else {
        let mut resp = (status, [(header::CONTENT_TYPE, "application/json")], body).into_response();
        resp.headers_mut().insert(
            HeaderName::from_static(IPC_ERROR_CODE_HEADER),
            HeaderValue::from_static(err.code.as_str()),
        );
        resp
    }
}

async fn handle_control_status(
    State(state): State<Arc<ControlState>>,
    headers: HeaderMap,
) -> Response {
    let nonce = match check_control_auth(&state, &headers, "GET", "/control/status", &[]) {
        Ok(n) => n,
        Err(err) => return control_error_response(&state, "/control/status", None, &err),
    };
    let (draining, in_flight, active_sessions, connected_agents) = state
        .ipc_server
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .map_or((true, 0, 0, 0), |s| {
            let (sessions, agents) = s.active_session_stats();
            (s.is_draining(), s.in_flight_mutations(), sessions, agents)
        });
    let next_deadline_ms = {
        let host_d = state.handler.host().next_idle_deadline();
        let worker_d = next_idle_worker_deadline();
        match (host_d, worker_d) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
        .map(|d| d.as_millis() as u64)
    };
    let report = ServiceStatusReport {
        service_id: state.ipc_descriptor.service_id.clone(),
        service_epoch: state.ipc_descriptor.service_epoch,
        pid: state.descriptor.pid,
        addr: state.ipc_descriptor.addr.clone(),
        software_version: state.ipc_descriptor.software_version.clone(),
        storage_schema_version: WORKSPACE_STORAGE_SCHEMA_VERSION,
        draining,
        in_flight_mutations: in_flight,
        active_sessions,
        connected_agents,
        process_rss_bytes: current_process_rss_bytes(),
        host: state.handler.host().telemetry_report(),
        background_sync: state.background_sync.summary(),
        speculative_warmup: state.speculative_warmup.summary(),
        worker_pool: worker_pool_telemetry(),
        verification_jobs: state.handler.verification_coordinator().telemetry_report(),
        event_driven_wait_mode: true,
        idle_sweep_wakeups_total: state.shutdown_handle.wakeups_total(),
        next_idle_deadline_ms: next_deadline_ms,
    };
    let body = serde_json::to_vec(&report).unwrap_or_else(|_| b"{}".to_vec());
    control_signed_response(&state, StatusCode::OK, "/control/status", &nonce, body, None)
}

async fn handle_control_sync_status(
    State(state): State<Arc<ControlState>>,
    headers: HeaderMap,
) -> Response {
    let nonce = match check_control_auth(&state, &headers, "GET", "/control/sync/status", &[]) {
        Ok(n) => n,
        Err(err) => return control_error_response(&state, "/control/sync/status", None, &err),
    };
    let report = BackgroundSyncStatusResponse {
        offline: state.background_sync.is_offline(),
        enrollments: state.background_sync.list_all(),
    };
    let body = serde_json::to_vec(&report).unwrap_or_else(|_| b"{}".to_vec());
    control_signed_response(
        &state,
        StatusCode::OK,
        "/control/sync/status",
        &nonce,
        body,
        None,
    )
}

async fn handle_control_sync_offline(
    State(state): State<Arc<ControlState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let nonce = match check_control_auth(&state, &headers, "POST", "/control/sync/offline", &body) {
        Ok(n) => n,
        Err(err) => return control_error_response(&state, "/control/sync/offline", None, &err),
    };
    let req: BackgroundSyncOfflineControlRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return control_error_response(
                &state,
                "/control/sync/offline",
                Some(&nonce),
                &WorkspaceError::invalid_invocation(format!("Invalid sync offline JSON: {e}")),
            );
        }
    };
    match state.background_sync.set_offline(req.offline) {
        Ok(summary) => {
            let bytes = serde_json::to_vec(&summary).unwrap_or_else(|_| b"{}".to_vec());
            control_signed_response(
                &state,
                StatusCode::OK,
                "/control/sync/offline",
                &nonce,
                bytes,
                None,
            )
        }
        Err(err) => control_error_response(&state, "/control/sync/offline", Some(&nonce), &err),
    }
}

async fn handle_control_warmup_status(
    State(state): State<Arc<ControlState>>,
    headers: HeaderMap,
) -> Response {
    let nonce = match check_control_auth(&state, &headers, "GET", "/control/warmup/status", &[]) {
        Ok(n) => n,
        Err(err) => return control_error_response(&state, "/control/warmup/status", None, &err),
    };
    let report = WarmupStatusResponse {
        summary: state.speculative_warmup.summary(),
        workspaces: state.speculative_warmup.list_all(),
    };
    let body = serde_json::to_vec(&report).unwrap_or_else(|_| b"{}".to_vec());
    control_signed_response(
        &state,
        StatusCode::OK,
        "/control/warmup/status",
        &nonce,
        body,
        None,
    )
}

async fn handle_control_warmup_policy(
    State(state): State<Arc<ControlState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let nonce = match check_control_auth(&state, &headers, "POST", "/control/warmup/policy", &body)
    {
        Ok(n) => n,
        Err(err) => return control_error_response(&state, "/control/warmup/policy", None, &err),
    };
    let req: WarmupControlPolicyRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return control_error_response(
                &state,
                "/control/warmup/policy",
                Some(&nonce),
                &WorkspaceError::invalid_invocation(format!("Invalid warmup policy JSON: {e}")),
            );
        }
    };
    match state.speculative_warmup.update_limits(req.limits) {
        Ok(summary) => {
            let bytes = serde_json::to_vec(&summary).unwrap_or_else(|_| b"{}".to_vec());
            control_signed_response(
                &state,
                StatusCode::OK,
                "/control/warmup/policy",
                &nonce,
                bytes,
                None,
            )
        }
        Err(err) => control_error_response(&state, "/control/warmup/policy", Some(&nonce), &err),
    }
}

async fn handle_control_register(
    State(state): State<Arc<ControlState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let nonce = match check_control_auth(&state, &headers, "POST", "/control/register", &body) {
        Ok(n) => n,
        Err(err) => return control_error_response(&state, "/control/register", None, &err),
    };
    let req: RegisterStoreRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return control_error_response(
                &state,
                "/control/register",
                Some(&nonce),
                &WorkspaceError::invalid_invocation(format!("Invalid register JSON: {e}")),
            );
        }
    };
    match state.handler.register_local_path(&req.path, req.trigger) {
        Ok((_, resp)) => {
            let bytes = serde_json::to_vec(&resp).unwrap_or_else(|_| b"{}".to_vec());
            control_signed_response(
                &state,
                StatusCode::OK,
                "/control/register",
                &nonce,
                bytes,
                None,
            )
        }
        Err(err) => control_error_response(&state, "/control/register", Some(&nonce), &err),
    }
}

async fn handle_control_sweep(
    State(state): State<Arc<ControlState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let nonce = match check_control_auth(&state, &headers, "POST", "/control/sweep", &body) {
        Ok(n) => n,
        Err(err) => return control_error_response(&state, "/control/sweep", None, &err),
    };
    let report = state.handler.sweep_idle();
    let bytes = serde_json::to_vec(&report).unwrap_or_else(|_| b"{}".to_vec());
    control_signed_response(&state, StatusCode::OK, "/control/sweep", &nonce, bytes, None)
}

async fn handle_control_drain(
    State(state): State<Arc<ControlState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let nonce = match check_control_auth(&state, &headers, "POST", "/control/drain", &body) {
        Ok(n) => n,
        Err(err) => return control_error_response(&state, "/control/drain", None, &err),
    };
    let req: DrainControlRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return control_error_response(
                &state,
                "/control/drain",
                Some(&nonce),
                &WorkspaceError::invalid_invocation(format!("Invalid drain JSON: {e}")),
            );
        }
    };
    let policy = BoundedWaitPolicy {
        handoff_drain_timeout_ms: req.timeout_ms.max(1),
        ..BoundedWaitPolicy::default()
    };
    let ipc_server = Arc::clone(&state.ipc_server);
    let reason = req.reason;
    let drain_res = tokio::task::spawn_blocking(move || {
        let guard = ipc_server
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.as_ref() {
            Some(server) => server.begin_drain(reason, policy),
            None => Err(WorkspaceError::stale_state(
                "Service IPC server already shut down",
            )),
        }
    })
    .await
    .map_err(|e| WorkspaceError::general(format!("Drain task failed: {e}")))
    .and_then(|inner| inner);

    match drain_res {
        Ok(drain) => {
            let resp = DrainControlResponse { drain };
            let bytes = serde_json::to_vec(&resp).unwrap_or_else(|_| b"{}".to_vec());
            control_signed_response(&state, StatusCode::OK, "/control/drain", &nonce, bytes, None)
        }
        Err(err) => control_error_response(&state, "/control/drain", Some(&nonce), &err),
    }
}

async fn handle_control_stop(
    State(state): State<Arc<ControlState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let nonce = match check_control_auth(&state, &headers, "POST", "/control/stop", &body) {
        Ok(n) => n,
        Err(err) => return control_error_response(&state, "/control/stop", None, &err),
    };
    state
        .shutdown_handle
        .request_shutdown(ServiceShutdownReason::IntentionalStop);
    let bytes = serde_json::to_vec(&json!({ "ok": true, "stopping": true }))
        .unwrap_or_else(|_| b"{}".to_vec());
    control_signed_response(&state, StatusCode::OK, "/control/stop", &nonce, bytes, None)
}

async fn handle_control_disable(
    State(state): State<Arc<ControlState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let nonce = match check_control_auth(&state, &headers, "POST", "/control/disable", &body) {
        Ok(n) => n,
        Err(err) => return control_error_response(&state, "/control/disable", None, &err),
    };
    state
        .shutdown_handle
        .request_shutdown(ServiceShutdownReason::DisableRelease);
    let bytes = serde_json::to_vec(&json!({ "ok": true, "disabling": true }))
        .unwrap_or_else(|_| b"{}".to_vec());
    control_signed_response(
        &state,
        StatusCode::OK,
        "/control/disable",
        &nonce,
        bytes,
        None,
    )
}
