//! Reusable loopback HTTP transport primitives for `#408` service integration.
//!
//! Wires mutual authentication, version/capability negotiation, canonical store routing,
//! server-side operation policy enforcement, independent human/agent authorization,
//! durable receipts, cursor binding, and bounded drain/handoff fencing.

use super::agent_auth::{
    canonical_reconcile_proof_body, canonical_resume_proof_body_with_wait, AgentAccessRequest,
    AgentOperation, CallerCredential, CallerProofRoute, ServerOperationPolicy,
    VerifiedCallerAuthority,
};
use super::auth::{
    accept_handshake, build_handshake_request, is_allowed_loopback_host,
    is_allowed_loopback_origin, random_hex, validate_loopback_origin, verify_handshake_response,
    AuthenticatedSession, HandshakeRequest, HandshakeResponse, NonceReplayWindow,
    RequestMacInput, ResponseMacInput, ServiceDescriptorRegistration, ServiceEndpointDescriptor,
    ServiceIdentity, HEADER_IPC_CALLER_ID, HEADER_IPC_CLIENT_MAC, HEADER_IPC_NONCE,
    HEADER_IPC_PROTOCOL, HEADER_IPC_SERVER_MAC, HEADER_IPC_SERVICE_EPOCH, HEADER_IPC_SESSION,
    HEADER_IPC_TIMESTAMP, HEADER_IPC_WORKSPACE_ID,
};
use super::cursor::{BoundSubscriptionCursor, CursorResetReason, SubscriptionFilter};
use super::fencing::{
    wait_until_ready, BackendSelection, BoundedWaitPolicy, DrainReason, OwnershipCoordinator,
    OwnershipFenceRecord, ProbeOutcome, ServiceModePolicy, ServiceOwnerLease,
};
use super::protocol::{
    NegotiatedContract, NegotiationOffer, ProtocolVersionRange, ServiceCapability,
};
use super::receipts::ReconciliationOutcome;
use super::routing::{
    reject_private_key_material, validate_bound_request, BoundServiceRequest,
    CanonicalStoreIdentity, StoreRequestBinding,
};
use crate::server::LifecycleClock;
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
use ket_core::FrontierId;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tokio::sync::{oneshot, watch};

const MAX_ACTIVE_SESSIONS: usize = 512;
const MAX_IPC_BODY_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_CLIENT_HTTP_TIMEOUT_SECS: u64 = 10;

/// Default bounded blocking wait duration (in milliseconds) for `POST /v1/subscriptions/resume`
/// when a subscriber requests authenticated blocking delivery (`#521`).
pub const DEFAULT_RESUME_WAIT_TIMEOUT_MS: u64 = 25_000;

/// Hard upper bound (in milliseconds) on `waitTimeoutMs` accepted by
/// `POST /v1/subscriptions/resume` so every wait remains strictly bounded and re-checks
/// caller credentials periodically.
pub const MAX_RESUME_WAIT_TIMEOUT_MS: u64 = 60_000;

/// Health and readiness payload returned by `GET /v1/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceHealthResponse {
    /// Active service instance ID.
    pub service_id: String,
    /// Active monotonic fencing epoch.
    pub service_epoch: u64,
    /// Service distribution version string.
    pub software_version: String,
    /// Whether the service is currently draining mutations for restart, upgrade, or disable.
    pub draining: bool,
    /// Number of active in-flight mutations currently executing on this service instance.
    pub in_flight_mutations: usize,
    /// Supported protocol version range.
    pub protocol_range: ProtocolVersionRange,
    /// Advertised service capabilities.
    pub capabilities: BTreeSet<ServiceCapability>,
}

/// Summary returned after entering drain mode and waiting for in-flight mutations to finish.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DrainOutcome {
    /// Persisted ownership fence record after entering drain.
    pub fence: OwnershipFenceRecord,
    /// Remaining in-flight mutations when drain completed (`0` on success).
    pub remaining_in_flight: usize,
    /// Elapsed wall-clock milliseconds spent draining.
    pub elapsed_ms: u64,
}

/// Wire envelope accepted by `POST /v1/request`.
///
/// Carries only the canonical bound request and cryptographic [`CallerCredential`]. Operation
/// classification, mutation fencing, and required capabilities are derived strictly server-side.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticatedDispatchEnvelope {
    /// Caller-bound and canonical store-bound request payload.
    pub request: BoundServiceRequest<Value>,
    /// Mandatory cryptographic credential proving caller authority (`Human` or `Agent`).
    pub credential: CallerCredential,
}

/// Wire request accepted by `POST /v1/receipts/reconcile`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReconcileReceiptRequest {
    /// Bound request envelope identifying canonical store, caller, and durable `request_id`.
    pub request: BoundServiceRequest<Value>,
    /// Semantic payload SHA-512 digest of the uncertain mutation being reconciled.
    pub payload_digest_sha512: String,
    /// Optional exact patch digest SHA-512 for commit-journal conflict checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_patch_digest_sha512: Option<String>,
    /// Mandatory cryptographic credential proving caller authority (`Human` or `Agent`).
    pub credential: CallerCredential,
}

/// Wire request accepted by `POST /v1/subscriptions/resume`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumeSubscriptionRequest {
    /// Bound request envelope identifying canonical store, caller, and durable `request_id`.
    pub request: BoundServiceRequest<Value>,
    /// Encoded `ket-cur-v1.<base64url>` cursor token to validate and resume.
    pub cursor_token: String,
    /// Optional legacy module filter enforced against live read authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_filter: Option<String>,
    /// Optional structured scoped filter for symbols, dependencies, verification, proposals, and lens drift.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<SubscriptionFilter>,
    /// Optional bounded maximum number of events delivered in this replay batch (backpressure).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_events: Option<usize>,
    /// Optional bounded maximum serialized byte budget for this replay batch (backpressure).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
    /// Optional bounded maximum blocking wait duration in milliseconds when no matching
    /// events are immediately available (`None` or `Some(0)` returns immediately).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_timeout_ms: Option<u64>,
    /// Mandatory cryptographic credential proving caller authority (`Human` or `Agent`).
    pub credential: CallerCredential,
}

/// Wire response returned by `POST /v1/subscriptions/resume`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ResumeSubscriptionResponse {
    /// Incremental replay succeeded cleanly.
    Replay {
        /// Replayed events strictly after the requested cursor.
        events: Vec<Value>,
        /// Next encoded `ket-cur-v1.<base64url>` cursor token.
        #[serde(rename = "nextCursorToken")]
        next_cursor_token: String,
        /// Decoded cursor metadata for inspection.
        #[serde(rename = "nextCursor")]
        next_cursor: BoundSubscriptionCursor,
        /// `true` when additional retained events follow `nextCursor` (slow-consumer backpressure).
        #[serde(default, rename = "hasMore")]
        has_more: bool,
        /// `true` when this batch was capped by `maxEvents` or `maxBytes`.
        #[serde(default)]
        truncated: bool,
        /// Earliest sequence currently retained in the store's bounded replay window.
        #[serde(default, rename = "earliestAvailableSeq")]
        earliest_available_seq: u64,
        /// Latest sequence currently committed in the store's event stream.
        #[serde(default, rename = "latestSeq")]
        latest_seq: u64,
    },
    /// Clean re-snapshot required due to epoch rollover (`#409` upgrade), eviction, or scope change.
    ResetRequired {
        /// Structured reason explaining why reset is required.
        reason: CursorResetReason,
        /// Authoritative current workspace frontier.
        #[serde(rename = "currentFrontier")]
        current_frontier: FrontierId,
        /// Earliest sequence retained in the replay buffer.
        #[serde(rename = "earliestAvailableSeq")]
        earliest_available_seq: u64,
        /// Latest sequence published in the replay buffer.
        #[serde(rename = "latestSeq")]
        latest_seq: u64,
        /// Fresh encoded cursor bound to the active epoch and scope.
        #[serde(rename = "freshCursorToken")]
        fresh_cursor_token: String,
        /// Decoded fresh cursor metadata.
        #[serde(rename = "freshCursor")]
        fresh_cursor: BoundSubscriptionCursor,
    },
}

/// Verified context supplied to [`ServiceIpcHandler`] after all transport, mutual auth,
/// canonical store, server-side operation policy, fencing, and caller authority checks succeed.
#[derive(Debug, Clone)]
pub struct AuthenticatedRequestContext {
    /// Authenticated session ID.
    pub session_id: String,
    /// Authenticated client ID.
    pub client_id: String,
    /// Pinned caller / actor ID verified against both session and cryptographic credential.
    pub caller_id: String,
    /// Active service instance ID.
    pub service_id: String,
    /// Active service fencing epoch.
    pub service_epoch: u64,
    /// Negotiated protocol contract.
    pub contract: NegotiatedContract,
    /// Canonical store identity resolved from the full authenticated [`StoreRequestBinding`].
    pub store: CanonicalStoreIdentity,
    /// Live-verified caller authority (`Human` or `Agent`).
    pub verified_caller: VerifiedCallerAuthority,
    /// Server-derived operation policy enforced for this request.
    pub operation_policy: ServerOperationPolicy,
    /// Per-request event-driven cancellation signal tripped automatically on HTTP disconnect.
    pub cancel: crate::workspace::SubscriberCancelSignal,
}

struct DisconnectCancelGuard {
    cancel: crate::workspace::SubscriberCancelSignal,
    completed: bool,
}

impl Drop for DisconnectCancelGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.cancel.cancel();
        }
    }
}

/// Integration trait implemented by `#408`'s multi-store per-user service to plug into
/// [`ServiceIpcServer`].
pub trait ServiceIpcHandler: Send + Sync + 'static {
    /// Resolve or lazily register the canonical store from the full authenticated
    /// [`StoreRequestBinding`] (`workspace_id`, `store_root`, `store_fingerprint`) without
    /// scanning the machine, distinguishing separate clones that share a genesis `workspace_id`.
    fn resolve_store(
        &self,
        binding: &StoreRequestBinding,
    ) -> WorkspaceResult<CanonicalStoreIdentity>;

    /// Derive the authoritative [`ServerOperationPolicy`] solely from the resolved store,
    /// `request.operation`, and `request.payload`.
    ///
    /// Unknown or unsupported operations MUST fail closed (the default rejects every operation).
    fn classify_operation(
        &self,
        _store: &CanonicalStoreIdentity,
        request: &BoundServiceRequest<Value>,
    ) -> WorkspaceResult<ServerOperationPolicy> {
        Err(WorkspaceError::invalid_invocation(format!(
            "Unknown or unsupported service IPC operation '{}'",
            request.operation
        ))
        .with_details(json!({
            "kind": "unknown_operation",
            "operation": request.operation,
        })))
    }

    /// Verify a mandatory human or independent agent [`CallerCredential`] live against `store`'s
    /// workspace authority using the server-derived [`AgentAccessRequest`].
    #[allow(clippy::too_many_arguments)]
    fn verify_caller(
        &self,
        _store: &CanonicalStoreIdentity,
        _credential: &CallerCredential,
        _access: &AgentAccessRequest,
        _method: &str,
        _body: &[u8],
        _clock: &dyn LifecycleClock,
        _replay_window: &NonceReplayWindow,
    ) -> WorkspaceResult<VerifiedCallerAuthority> {
        Err(WorkspaceError::permission_denied(
            "Caller credential verification is not configured for this service handler",
        ))
    }

    /// Execute an authenticated, policy-checked, multiplexed store operation.
    fn handle_request(
        &self,
        ctx: &AuthenticatedRequestContext,
        request: &BoundServiceRequest<Value>,
    ) -> WorkspaceResult<Value>;

    /// Reconcile an uncertain mutation using durable receipts and `#405`'s commit journal.
    fn reconcile_receipt(
        &self,
        _ctx: &AuthenticatedRequestContext,
        _request: &ReconcileReceiptRequest,
    ) -> WorkspaceResult<ReconciliationOutcome> {
        Err(WorkspaceError::service_unavailable(
            "Receipt reconciliation handler is not configured",
        ))
    }

    /// Validate and plan resumption of a bound subscription cursor.
    fn resume_subscription(
        &self,
        _ctx: &AuthenticatedRequestContext,
        _request: &ResumeSubscriptionRequest,
        _cursor_mac_key: &[u8; 32],
    ) -> WorkspaceResult<ResumeSubscriptionResponse> {
        Err(WorkspaceError::service_unavailable(
            "Subscription resume handler is not configured",
        ))
    }
}

#[derive(Default)]
struct SessionTable {
    sessions: HashMap<String, AuthenticatedSession>,
    order: VecDeque<String>,
}

impl SessionTable {
    fn insert(&mut self, session: AuthenticatedSession) {
        if !self.sessions.contains_key(&session.session_id)
            && self.sessions.len() >= MAX_ACTIVE_SESSIONS
        {
            if let Some(evicted) = self.order.pop_front() {
                self.sessions.remove(&evicted);
            }
        }
        let id = session.session_id.clone();
        self.sessions.insert(id.clone(), session);
        self.order.push_back(id);
    }

    fn get(&self, session_id: &str) -> Option<AuthenticatedSession> {
        self.sessions.get(session_id).cloned()
    }

    fn stats(&self) -> (usize, usize) {
        let total = self.sessions.len();
        let mut non_control_callers = std::collections::BTreeSet::new();
        for session in self.sessions.values() {
            if session.caller_id != "ket-service-ctl" {
                non_control_callers.insert(session.caller_id.as_str());
            }
        }
        (total, non_control_callers.len())
    }
}

#[derive(Debug, Default)]
struct DrainGateState {
    draining: bool,
    in_flight_mutations: usize,
}

#[derive(Debug, Default)]
struct DrainGate {
    state: Mutex<DrainGateState>,
    drained_cv: Condvar,
}

impl DrainGate {
    fn try_admit_mutation(self: &Arc<Self>) -> WorkspaceResult<InFlightMutationGuard> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.draining {
            return Err(WorkspaceError::service_unavailable(
                "Per-user service is draining for restart, upgrade, or disable; new mutations are fenced",
            )
            .with_next_step("Wait for drain/restart completion, reconnect, and reconcile via requestId.")
            .with_details(json!({ "kind": "service_draining" })));
        }
        guard.in_flight_mutations = guard.in_flight_mutations.saturating_add(1);
        drop(guard);
        Ok(InFlightMutationGuard {
            gate: Arc::clone(self),
        })
    }

    fn is_draining(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .draining
    }

    fn in_flight_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .in_flight_mutations
    }

    fn set_draining(&self) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .draining = true;
    }

    fn mark_draining_and_wait(&self, timeout: Duration) -> WorkspaceResult<u64> {
        let start = Instant::now();
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.draining = true;
        while guard.in_flight_mutations > 0 {
            let elapsed = start.elapsed();
            if elapsed >= timeout {
                let remaining = guard.in_flight_mutations;
                return Err(WorkspaceError::service_unavailable(format!(
                    "Timed out draining {remaining} in-flight mutation(s) after {} ms",
                    elapsed.as_millis()
                ))
                .with_next_step(
                    "Wait for active mutations to finish, inspect `ket service status`, or reconcile via durable requestId.",
                )
                .with_details(json!({
                    "kind": "drain_timeout",
                    "remainingInFlight": remaining,
                    "timeoutMs": timeout.as_millis(),
                })));
            }
            let remaining_wait = timeout.saturating_sub(elapsed);
            let (next_guard, _) = self
                .drained_cv
                .wait_timeout(guard, remaining_wait)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard = next_guard;
        }
        Ok(start.elapsed().as_millis() as u64)
    }
}

struct InFlightMutationGuard {
    gate: Arc<DrainGate>,
}

impl Drop for InFlightMutationGuard {
    fn drop(&mut self) {
        let mut guard = self
            .gate
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.in_flight_mutations = guard.in_flight_mutations.saturating_sub(1);
        if guard.in_flight_mutations == 0 {
            self.gate.drained_cv.notify_all();
        }
    }
}

struct ServerShared {
    bound_addr: SocketAddr,
    identity: ServiceIdentity,
    service_offer: NegotiationOffer,
    clock: Arc<dyn LifecycleClock>,
    replay_window: NonceReplayWindow,
    sessions: Mutex<SessionTable>,
    drain_gate: Arc<DrainGate>,
    shutdown_tx: watch::Sender<bool>,
    handler: Arc<dyn ServiceIpcHandler>,
}

/// Reusable loopback HTTP server enforcing `#410` mutual auth, negotiation, store binding,
/// server-side operation policy, caller authorization, bounded drain fencing, and response MACs.
pub struct ServiceIpcServer {
    descriptor: ServiceEndpointDescriptor,
    coordinator: OwnershipCoordinator,
    shared: Arc<ServerShared>,
    lease: Option<ServiceOwnerLease>,
    registration: Option<ServiceDescriptorRegistration>,
    stop: Option<oneshot::Sender<()>>,
    handle: Option<JoinHandle<()>>,
}

impl fmt::Debug for ServiceIpcServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceIpcServer")
            .field("descriptor", &self.descriptor)
            .field("draining", &self.is_draining())
            .field("in_flight_mutations", &self.in_flight_mutations())
            .finish_non_exhaustive()
    }
}

impl ServiceIpcServer {
    /// Start an authenticated per-user loopback IPC server bound to `127.0.0.1:<port>`.
    ///
    /// Acquires the exclusive `owner.lock` lease, publishes `service.json` under `service.lock`,
    /// and serves `/v1/handshake`, `/v1/health`, `/v1/request`, `/v1/receipts/reconcile`, and
    /// `/v1/subscriptions/resume`.
    pub fn start(
        state_dir: impl Into<std::path::PathBuf>,
        port: u16,
        service_offer: NegotiationOffer,
        clock: Arc<dyn LifecycleClock>,
        handler: Arc<dyn ServiceIpcHandler>,
    ) -> WorkspaceResult<Self> {
        service_offer.validate()?;
        let state_dir = state_dir.into();
        let coordinator = OwnershipCoordinator::new(&state_dir);

        let std_listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| {
            WorkspaceError::from_io_error("Bind per-user service IPC loopback listener", &e)
        })?;
        std_listener
            .set_nonblocking(true)
            .map_err(|e| WorkspaceError::from_io_error("Configure loopback listener", &e))?;
        let bound_addr = std_listener
            .local_addr()
            .map_err(|e| WorkspaceError::from_io_error("Inspect loopback addr", &e))?;
        let addr = format!("http://{bound_addr}");

        let service_id = format!("svc_{}", random_hex(16)?);
        let (lease, fence) = coordinator.acquire_service_owner_lease(
            service_id.clone(),
            std::process::id(),
            clock.as_ref(),
        )?;
        let identity = ServiceIdentity::generate_with_id(
            service_id,
            addr,
            fence.epoch,
            &service_offer,
            clock.now_unix_secs(),
        )?;
        let descriptor = identity.descriptor().clone();
        let registration = ServiceDescriptorRegistration::publish(&state_dir, &descriptor)?;

        let (shutdown_tx, _) = watch::channel(false);
        let shared = Arc::new(ServerShared {
            bound_addr,
            identity,
            service_offer,
            clock,
            replay_window: NonceReplayWindow::default_window(),
            sessions: Mutex::new(SessionTable::default()),
            drain_gate: Arc::new(DrainGate::default()),
            shutdown_tx,
            handler,
        });

        let app = build_router(Arc::clone(&shared));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .on_thread_start(|| {
                ket_lang::mark_service_worker_thread();
            })
            .enable_all()
            .build()
            .map_err(|e| WorkspaceError::general(format!("Build service IPC runtime: {e}")))?;
        let listener = {
            let _guard = runtime.enter();
            tokio::net::TcpListener::from_std(std_listener)
                .map_err(|e| WorkspaceError::from_io_error("Adopt loopback listener", &e))?
        };
        let (stop, stopped) = oneshot::channel();
        let handle = thread::Builder::new()
            .name("ket-service-ipc".into())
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
            .map_err(|e| WorkspaceError::general(format!("Spawn service IPC thread: {e}")))?;

        Ok(Self {
            descriptor,
            coordinator,
            shared,
            lease: Some(lease),
            registration: Some(registration),
            stop: Some(stop),
            handle: Some(handle),
        })
    }

    /// Borrow the published [`ServiceEndpointDescriptor`].
    pub const fn descriptor(&self) -> &ServiceEndpointDescriptor {
        &self.descriptor
    }

    /// Return the cursor HMAC key bound to this service instance.
    pub fn cursor_mac_key(&self) -> &[u8; 32] {
        self.shared.identity.shared_secret_bytes()
    }

    /// Return `true` when this server has entered drain mode and is rejecting new mutations.
    pub fn is_draining(&self) -> bool {
        self.shared.drain_gate.is_draining()
    }

    /// Return the current count of executing in-flight mutations.
    pub fn in_flight_mutations(&self) -> usize {
        self.shared.drain_gate.in_flight_count()
    }

    /// Return `(active_sessions, connected_agents)` currently authenticated to this service.
    pub fn active_session_stats(&self) -> (usize, usize) {
        self.shared
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .stats()
    }

    /// Stop admitting new mutations, persist drain fencing in `ownership.json`, and wait
    /// up to `policy.handoff_drain_timeout()` for all in-flight mutations to finish.
    pub fn begin_drain(
        &self,
        reason: DrainReason,
        policy: BoundedWaitPolicy,
    ) -> WorkspaceResult<DrainOutcome> {
        let lease = self.lease.as_ref().ok_or_else(|| {
            WorkspaceError::stale_state("Service owner lease has already been released")
        })?;
        self.shared.drain_gate.set_draining();
        let _ = self.shared.shutdown_tx.send(true);
        let fence =
            self.coordinator
                .begin_drain(lease, reason, policy, self.shared.clock.as_ref())?;
        let elapsed_ms = self
            .shared
            .drain_gate
            .mark_draining_and_wait(policy.handoff_drain_timeout())?;
        Ok(DrainOutcome {
            fence,
            remaining_in_flight: 0,
            elapsed_ms,
        })
    }

    /// Drain in-flight mutations within `policy`, record an intentional stop (`ket service stop`),
    /// and shut down the listener cleanly.
    pub fn stop_intentionally(
        mut self,
        policy: BoundedWaitPolicy,
    ) -> WorkspaceResult<OwnershipFenceRecord> {
        let _ = self.shared.shutdown_tx.send(true);
        let _ = self
            .shared
            .drain_gate
            .mark_draining_and_wait(policy.handoff_drain_timeout())?;
        self.shutdown_listener();
        self.registration.take();
        let lease = self.lease.take().ok_or_else(|| {
            WorkspaceError::stale_state("Service owner lease has already been released")
        })?;
        self.coordinator
            .record_intentional_stop(lease, self.shared.clock.as_ref())
    }

    /// Drain in-flight mutations within `policy`, complete a fenced `disable` handoff back to
    /// standalone execution, and shut down cleanly.
    pub fn disable_and_release(
        mut self,
        policy: BoundedWaitPolicy,
    ) -> WorkspaceResult<OwnershipFenceRecord> {
        let _ = self.begin_drain(DrainReason::Disable, policy)?;
        self.shutdown_listener();
        self.registration.take();
        let lease = self.lease.take().ok_or_else(|| {
            WorkspaceError::stale_state("Service owner lease has already been released")
        })?;
        self.coordinator
            .complete_disable_handoff(lease, self.shared.clock.as_ref())
    }

    /// Shut down the listener and drop locks WITHOUT transitioning `ownership.json` (simulating a crash).
    pub fn simulate_crash(mut self) {
        self.shutdown_listener();
        if let Some(reg) = self.registration.take() {
            let desc_path = reg.descriptor_path().to_path_buf();
            let raw = std::fs::read(&desc_path).ok();
            drop(reg);
            if let Some(bytes) = raw {
                let _ = ket_crypto::persistence::write_private(&desc_path, &bytes, true);
            }
        }
        self.lease.take();
    }

    fn shutdown_listener(&mut self) {
        let _ = self.shared.shutdown_tx.send(true);
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ServiceIpcServer {
    fn drop(&mut self) {
        self.shutdown_listener();
        self.registration.take();
        self.lease.take();
    }
}

fn build_router(shared: Arc<ServerShared>) -> Router {
    Router::new()
        .route("/v1/handshake", post(handle_handshake))
        .route("/v1/health", get(handle_health))
        .route("/v1/request", post(handle_dispatch))
        .route("/v1/receipts/reconcile", post(handle_reconcile))
        .route("/v1/subscriptions/resume", post(handle_resume))
        .layer(DefaultBodyLimit::max(MAX_IPC_BODY_BYTES))
        .with_state(shared)
}

fn check_loopback_headers(headers: &HeaderMap, bound_addr: SocketAddr) -> WorkspaceResult<()> {
    let mut hosts = headers.get_all(header::HOST).iter();
    let Some(host_val) = hosts.next().and_then(|v| v.to_str().ok()) else {
        return Err(WorkspaceError::permission_denied(
            "Missing Host header for per-user service IPC request",
        ));
    };
    if hosts.next().is_some() || !is_allowed_loopback_host(host_val, bound_addr) {
        return Err(WorkspaceError::permission_denied(
            "Forbidden Host header for per-user service IPC request",
        ));
    }
    if headers.get_all(header::ORIGIN).iter().any(|v| {
        v.to_str().is_err_and(|_| true)
            || v.to_str()
                .is_ok_and(|o| !is_allowed_loopback_origin(o, host_val, bound_addr))
    }) {
        return Err(WorkspaceError::permission_denied(
            "Forbidden Origin header for per-user service IPC request",
        ));
    }
    Ok(())
}

fn attach_error_headers(resp: &mut Response, err: &WorkspaceError) {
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

const fn status_for_workspace_error(err: &WorkspaceError) -> StatusCode {
    match err.code {
        WorkspaceErrorCode::PermissionDenied => StatusCode::FORBIDDEN,
        WorkspaceErrorCode::InvalidInvocation
        | WorkspaceErrorCode::InteractiveRequired
        | WorkspaceErrorCode::ConfirmationRequired => StatusCode::BAD_REQUEST,
        WorkspaceErrorCode::Conflict => StatusCode::CONFLICT,
        WorkspaceErrorCode::StaleState | WorkspaceErrorCode::StalePlan => {
            StatusCode::PRECONDITION_FAILED
        }
        WorkspaceErrorCode::ServiceUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        WorkspaceErrorCode::MissingDependency => StatusCode::NOT_FOUND,
        WorkspaceErrorCode::ResourceLimit => StatusCode::TOO_MANY_REQUESTS,
        WorkspaceErrorCode::IntegrityError
        | WorkspaceErrorCode::VerificationFailed
        | WorkspaceErrorCode::General => StatusCode::UNPROCESSABLE_ENTITY,
    }
}

fn error_response_unsigned(err: &WorkspaceError) -> Response {
    let status = status_for_workspace_error(err);
    let body = serde_json::to_vec(&json!({
        "ok": false,
        "error": err.message(),
        "errorCode": err.code,
        "ketError": err,
    }))
    .unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        body,
    )
        .into_response();
    attach_error_headers(&mut resp, err);
    resp
}

fn signed_json_response(
    status: StatusCode,
    body_bytes: Vec<u8>,
    session: &AuthenticatedSession,
    request_nonce: &str,
    err_opt: Option<&WorkspaceError>,
) -> Response {
    let mac = session
        .key
        .sign_response(&ResponseMacInput {
            status: status.as_u16(),
            body: &body_bytes,
            session_id: &session.session_id,
            service_id: &session.service_id,
            service_epoch: session.service_epoch,
            request_nonce,
        })
        .ok();
    let mut resp = (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        body_bytes,
    )
        .into_response();
    if let Some(mac) = mac {
        if let Ok(val) = HeaderValue::from_str(&mac) {
            resp.headers_mut()
                .insert(HeaderName::from_static(HEADER_IPC_SERVER_MAC), val);
        }
    }
    if let Some(err) = err_opt {
        attach_error_headers(&mut resp, err);
    }
    resp
}

fn signed_error_response(
    err: &WorkspaceError,
    session: &AuthenticatedSession,
    request_nonce: &str,
) -> Response {
    let status = status_for_workspace_error(err);
    let body = serde_json::to_vec(&json!({
        "ok": false,
        "error": err.message(),
        "errorCode": err.code,
        "ketError": err,
    }))
    .unwrap_or_else(|_| b"{}".to_vec());
    signed_json_response(status, body, session, request_nonce, Some(err))
}

fn required_header<'a>(headers: &'a HeaderMap, name: &'static str) -> WorkspaceResult<&'a str> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next().and_then(|v| v.to_str().ok()) else {
        return Err(WorkspaceError::permission_denied(format!(
            "Missing required IPC header '{name}'"
        )));
    };
    if values.next().is_some() {
        return Err(WorkspaceError::permission_denied(format!(
            "Duplicate IPC header '{name}'"
        )));
    }
    Ok(first)
}

struct VerifiedSessionHeader {
    session: AuthenticatedSession,
    workspace_id: String,
    caller_id: String,
    nonce: String,
}

fn verify_session_headers(
    shared: &ServerShared,
    headers: &HeaderMap,
    method: &str,
    path_and_query: &str,
    body: &[u8],
) -> WorkspaceResult<VerifiedSessionHeader> {
    check_loopback_headers(headers, shared.bound_addr)?;
    let session_id = required_header(headers, HEADER_IPC_SESSION)?;
    let protocol_raw = required_header(headers, HEADER_IPC_PROTOCOL)?;
    let epoch_raw = required_header(headers, HEADER_IPC_SERVICE_EPOCH)?;
    let workspace_id = headers
        .get(HEADER_IPC_WORKSPACE_ID)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let caller_id = required_header(headers, HEADER_IPC_CALLER_ID)?;
    let ts_raw = required_header(headers, HEADER_IPC_TIMESTAMP)?;
    let nonce = required_header(headers, HEADER_IPC_NONCE)?;
    let client_mac = required_header(headers, HEADER_IPC_CLIENT_MAC)?;

    let protocol_version: u32 = protocol_raw.parse().map_err(|_| {
        WorkspaceError::invalid_invocation("Invalid X-Ket-Ipc-Protocol integer header")
    })?;
    let service_epoch: u64 = epoch_raw.parse().map_err(|_| {
        WorkspaceError::invalid_invocation("Invalid X-Ket-Ipc-Service-Epoch integer header")
    })?;
    let timestamp_unix: u64 = ts_raw.parse().map_err(|_| {
        WorkspaceError::permission_denied("Invalid X-Ket-Ipc-Timestamp integer header")
    })?;

    let session = shared
        .sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(session_id)
        .ok_or_else(|| {
            WorkspaceError::permission_denied("Unknown or expired per-user IPC session")
                .with_next_step("Re-run mutual handshake against the active service endpoint.")
        })?;

    if protocol_version != session.contract.protocol_version {
        return Err(WorkspaceError::invalid_invocation(format!(
            "Header protocol v{protocol_version} does not match negotiated v{}",
            session.contract.protocol_version
        )));
    }
    if service_epoch != shared.identity.service_epoch() || service_epoch != session.service_epoch {
        return Err(WorkspaceError::stale_state(format!(
            "Header serviceEpoch {service_epoch} does not match active epoch {}",
            shared.identity.service_epoch()
        )));
    }
    if caller_id != session.caller_id {
        return Err(WorkspaceError::permission_denied(format!(
            "Caller relabeling blocked: header callerId '{caller_id}' does not match session-pinned callerId '{}'",
            session.caller_id
        ))
        .with_details(json!({
            "kind": "caller_relabeling_blocked",
            "headerCallerId": caller_id,
            "sessionCallerId": session.caller_id,
        })));
    }

    let mac_input = RequestMacInput {
        method,
        path_and_query,
        body,
        session_id,
        service_id: shared.identity.service_id(),
        service_epoch,
        protocol_version,
        workspace_id,
        caller_id,
        timestamp_unix,
        nonce,
    };
    session.key.verify_request(&mac_input, client_mac)?;

    let replay_scope = format!("session:{session_id}");
    shared
        .replay_window
        .check_and_record(&replay_scope, nonce, timestamp_unix, shared.clock.as_ref())?;

    Ok(VerifiedSessionHeader {
        session,
        workspace_id: workspace_id.to_owned(),
        caller_id: caller_id.to_owned(),
        nonce: nonce.to_owned(),
    })
}

async fn handle_handshake(
    State(shared): State<Arc<ServerShared>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = check_loopback_headers(&headers, shared.bound_addr) {
        return error_response_unsigned(&err);
    }
    let request: HandshakeRequest = match serde_json::from_slice(&body) {
        Ok(req) => req,
        Err(e) => {
            return error_response_unsigned(&WorkspaceError::invalid_invocation(format!(
                "Invalid handshake JSON: {e}"
            )));
        }
    };
    match accept_handshake(
        &shared.identity,
        &shared.service_offer,
        &request,
        shared.clock.as_ref(),
        &shared.replay_window,
    ) {
        Ok((resp, session)) => {
            shared
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(session);
            let encoded = serde_json::to_vec(&resp).unwrap_or_else(|_| b"{}".to_vec());
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                encoded,
            )
                .into_response()
        }
        Err(err) => error_response_unsigned(&err),
    }
}

async fn handle_health(State(shared): State<Arc<ServerShared>>, headers: HeaderMap) -> Response {
    let verified = match verify_session_headers(&shared, &headers, "GET", "/v1/health", &[]) {
        Ok(v) => v,
        Err(err) => return error_response_unsigned(&err),
    };
    let desc = shared.identity.descriptor();
    let payload = ServiceHealthResponse {
        service_id: desc.service_id.clone(),
        service_epoch: desc.service_epoch,
        software_version: desc.software_version.clone(),
        draining: shared.drain_gate.is_draining(),
        in_flight_mutations: shared.drain_gate.in_flight_count(),
        protocol_range: desc.protocol_range,
        capabilities: desc.capabilities.clone(),
    };
    let bytes = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
    signed_json_response(
        StatusCode::OK,
        bytes,
        &verified.session,
        &verified.nonce,
        None,
    )
}

async fn handle_dispatch(
    State(shared): State<Arc<ServerShared>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let verified = match verify_session_headers(&shared, &headers, "POST", "/v1/request", &body) {
        Ok(v) => v,
        Err(err) => return error_response_unsigned(&err),
    };
    let envelope: AuthenticatedDispatchEnvelope = match serde_json::from_slice(&body) {
        Ok(env) => env,
        Err(e) => {
            return signed_error_response(
                &WorkspaceError::invalid_invocation(format!("Invalid dispatch JSON: {e}")),
                &verified.session,
                &verified.nonce,
            );
        }
    };
    if envelope.request.store.workspace_id != verified.workspace_id
        || envelope.request.caller.caller_id != verified.caller_id
    {
        return signed_error_response(
            &WorkspaceError::permission_denied(
                "IPC header workspaceId/callerId does not match request envelope binding",
            ),
            &verified.session,
            &verified.nonce,
        );
    }
    let store = match shared.handler.resolve_store(&envelope.request.store) {
        Ok(store) => store,
        Err(err) => return signed_error_response(&err, &verified.session, &verified.nonce),
    };
    if let Err(err) = validate_bound_request(
        &envelope.request,
        &verified.session,
        shared.identity.service_epoch(),
        &store,
    ) {
        return signed_error_response(&err, &verified.session, &verified.nonce);
    }

    let operation_policy = match shared.handler.classify_operation(&store, &envelope.request) {
        Ok(policy) => policy,
        Err(err) => return signed_error_response(&err, &verified.session, &verified.nonce),
    };

    let payload_bytes = serde_json::to_vec(&envelope.request.payload).unwrap_or_default();
    let access = AgentAccessRequest {
        claimed_actor_id: envelope.request.caller.caller_id.clone(),
        workspace_id: store.workspace_id.clone(),
        repo_name: operation_policy.canonical_repo_name.clone(),
        route: CallerProofRoute::Dispatch {
            operation: envelope.request.operation.clone(),
            expected_frontier: envelope.request.expected_frontier.clone(),
        },
        request_id: envelope.request.request_id.clone(),
        operation: operation_policy.required_operation.clone(),
    };
    let verified_caller = match shared.handler.verify_caller(
        &store,
        &envelope.credential,
        &access,
        "POST",
        &payload_bytes,
        shared.clock.as_ref(),
        &shared.replay_window,
    ) {
        Ok(auth) => auth,
        Err(err) => return signed_error_response(&err, &verified.session, &verified.nonce),
    };

    if verified_caller.actor_id() != verified.caller_id {
        return signed_error_response(
            &WorkspaceError::permission_denied(
                "Verified credential actor does not match session-pinned callerId",
            ),
            &verified.session,
            &verified.nonce,
        );
    }

    let mutation_guard = if operation_policy.mutates_state {
        match shared.drain_gate.try_admit_mutation() {
            Ok(guard) => Some(guard),
            Err(err) => return signed_error_response(&err, &verified.session, &verified.nonce),
        }
    } else {
        None
    };

    let cancel = crate::workspace::SubscriberCancelSignal::new();
    let mut disconnect_guard = DisconnectCancelGuard {
        cancel: cancel.clone(),
        completed: false,
    };

    let ctx = AuthenticatedRequestContext {
        session_id: verified.session.session_id.clone(),
        client_id: verified.session.client_id.clone(),
        caller_id: verified.caller_id.clone(),
        service_id: shared.identity.service_id().to_owned(),
        service_epoch: shared.identity.service_epoch(),
        contract: verified.session.contract.clone(),
        store,
        verified_caller,
        operation_policy,
        cancel,
    };

    let handler = Arc::clone(&shared.handler);
    let request = envelope.request;
    let exec_result = tokio::task::spawn_blocking(move || {
        let _guard = mutation_guard;
        handler.handle_request(&ctx, &request)
    })
    .await;
    disconnect_guard.completed = true;

    let result = match exec_result {
        Ok(inner) => inner,
        Err(e) => Err(WorkspaceError::general(format!(
            "Service IPC request task failed: {e}"
        ))),
    };

    match result {
        Ok(value) => {
            if let Err(err) = reject_private_key_material(&value) {
                return signed_error_response(&err, &verified.session, &verified.nonce);
            }
            let bytes = serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec());
            signed_json_response(
                StatusCode::OK,
                bytes,
                &verified.session,
                &verified.nonce,
                None,
            )
        }
        Err(err) => signed_error_response(&err, &verified.session, &verified.nonce),
    }
}

async fn handle_reconcile(
    State(shared): State<Arc<ServerShared>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let verified = match verify_session_headers(
        &shared,
        &headers,
        "POST",
        "/v1/receipts/reconcile",
        &body,
    ) {
        Ok(v) => v,
        Err(err) => return error_response_unsigned(&err),
    };
    let req: ReconcileReceiptRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return signed_error_response(
                &WorkspaceError::invalid_invocation(format!("Invalid reconcile JSON: {e}")),
                &verified.session,
                &verified.nonce,
            );
        }
    };
    if req.request.store.workspace_id != verified.workspace_id
        || req.request.caller.caller_id != verified.caller_id
    {
        return signed_error_response(
            &WorkspaceError::permission_denied(
                "IPC header workspaceId/callerId does not match reconcile request binding",
            ),
            &verified.session,
            &verified.nonce,
        );
    }
    let store = match shared.handler.resolve_store(&req.request.store) {
        Ok(store) => store,
        Err(err) => return signed_error_response(&err, &verified.session, &verified.nonce),
    };
    if let Err(err) = validate_bound_request(
        &req.request,
        &verified.session,
        shared.identity.service_epoch(),
        &store,
    ) {
        return signed_error_response(&err, &verified.session, &verified.nonce);
    }

    let operation_policy = ServerOperationPolicy {
        mutates_state: false,
        required_operation: AgentOperation::ReconcileReceipt {
            receipt_actor_id: req.request.caller.caller_id.clone(),
        },
        canonical_repo_name: None,
    };
    let proof_body = match canonical_reconcile_proof_body(
        &store,
        &req.request,
        &req.payload_digest_sha512,
        req.expected_patch_digest_sha512.as_deref(),
    ) {
        Ok(bytes) => bytes,
        Err(err) => return signed_error_response(&err, &verified.session, &verified.nonce),
    };
    let access = AgentAccessRequest {
        claimed_actor_id: req.request.caller.caller_id.clone(),
        workspace_id: store.workspace_id.clone(),
        repo_name: None,
        route: CallerProofRoute::ReconcileReceipt,
        request_id: req.request.request_id.clone(),
        operation: operation_policy.required_operation.clone(),
    };
    let verified_caller = match shared.handler.verify_caller(
        &store,
        &req.credential,
        &access,
        "POST",
        &proof_body,
        shared.clock.as_ref(),
        &shared.replay_window,
    ) {
        Ok(auth) => auth,
        Err(err) => return signed_error_response(&err, &verified.session, &verified.nonce),
    };
    if verified_caller.actor_id() != verified.caller_id {
        return signed_error_response(
            &WorkspaceError::permission_denied(
                "Verified credential actor does not match session-pinned callerId",
            ),
            &verified.session,
            &verified.nonce,
        );
    }

    let ctx = AuthenticatedRequestContext {
        session_id: verified.session.session_id.clone(),
        client_id: verified.session.client_id.clone(),
        caller_id: verified.caller_id.clone(),
        service_id: shared.identity.service_id().to_owned(),
        service_epoch: shared.identity.service_epoch(),
        contract: verified.session.contract.clone(),
        store,
        verified_caller,
        operation_policy,
        cancel: crate::workspace::SubscriberCancelSignal::new(),
    };
    match shared.handler.reconcile_receipt(&ctx, &req) {
        Ok(outcome) => {
            let bytes = serde_json::to_vec(&outcome).unwrap_or_else(|_| b"{}".to_vec());
            signed_json_response(
                StatusCode::OK,
                bytes,
                &verified.session,
                &verified.nonce,
                None,
            )
        }
        Err(err) => signed_error_response(&err, &verified.session, &verified.nonce),
    }
}

async fn handle_resume(
    State(shared): State<Arc<ServerShared>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let verified = match verify_session_headers(
        &shared,
        &headers,
        "POST",
        "/v1/subscriptions/resume",
        &body,
    ) {
        Ok(v) => v,
        Err(err) => return error_response_unsigned(&err),
    };
    let req: ResumeSubscriptionRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return signed_error_response(
                &WorkspaceError::invalid_invocation(format!(
                    "Invalid subscription resume JSON: {e}"
                )),
                &verified.session,
                &verified.nonce,
            );
        }
    };
    if req.request.store.workspace_id != verified.workspace_id
        || req.request.caller.caller_id != verified.caller_id
    {
        return signed_error_response(
            &WorkspaceError::permission_denied(
                "IPC header workspaceId/callerId does not match subscription resume binding",
            ),
            &verified.session,
            &verified.nonce,
        );
    }
    let store = match shared.handler.resolve_store(&req.request.store) {
        Ok(store) => store,
        Err(err) => return signed_error_response(&err, &verified.session, &verified.nonce),
    };
    if let Err(err) = validate_bound_request(
        &req.request,
        &verified.session,
        shared.identity.service_epoch(),
        &store,
    ) {
        return signed_error_response(&err, &verified.session, &verified.nonce);
    }

    if let Some(ref filter) = req.filter {
        if let Err(err) = filter.validate() {
            return signed_error_response(&err, &verified.session, &verified.nonce);
        }
    }
    if let Some(wait_ms) = req.wait_timeout_ms {
        if wait_ms > MAX_RESUME_WAIT_TIMEOUT_MS {
            let err = WorkspaceError::invalid_invocation(format!(
                "Subscription waitTimeoutMs ({wait_ms}) exceeds hard maximum {MAX_RESUME_WAIT_TIMEOUT_MS}"
            ))
            .with_details(json!({
                "kind": "invalid_wait_timeout",
                "waitTimeoutMs": wait_ms,
                "maxWaitTimeoutMs": MAX_RESUME_WAIT_TIMEOUT_MS,
            }));
            return signed_error_response(&err, &verified.session, &verified.nonce);
        }
    }
    let effective_module_hint = req.module_filter.clone().or_else(|| {
        req.filter
            .as_ref()
            .and_then(|f| f.module.clone().or_else(|| f.modules.iter().next().cloned()))
    });
    let operation_policy = ServerOperationPolicy {
        mutates_state: false,
        required_operation: AgentOperation::SubscribeEvents {
            module: effective_module_hint,
        },
        canonical_repo_name: None,
    };
    let proof_body = match canonical_resume_proof_body_with_wait(
        &store,
        &req.request,
        &req.cursor_token,
        req.module_filter.as_deref(),
        req.filter.as_ref(),
        req.max_events,
        req.max_bytes,
        req.wait_timeout_ms,
    ) {
        Ok(bytes) => bytes,
        Err(err) => return signed_error_response(&err, &verified.session, &verified.nonce),
    };
    let access = AgentAccessRequest {
        claimed_actor_id: req.request.caller.caller_id.clone(),
        workspace_id: store.workspace_id.clone(),
        repo_name: None,
        route: CallerProofRoute::ResumeSubscription,
        request_id: req.request.request_id.clone(),
        operation: operation_policy.required_operation.clone(),
    };
    let verified_caller = match shared.handler.verify_caller(
        &store,
        &req.credential,
        &access,
        "POST",
        &proof_body,
        shared.clock.as_ref(),
        &shared.replay_window,
    ) {
        Ok(auth) => auth,
        Err(err) => return signed_error_response(&err, &verified.session, &verified.nonce),
    };
    if verified_caller.actor_id() != verified.caller_id {
        return signed_error_response(
            &WorkspaceError::permission_denied(
                "Verified credential actor does not match session-pinned callerId",
            ),
            &verified.session,
            &verified.nonce,
        );
    }

    let is_blocking_wait = req.wait_timeout_ms.unwrap_or(0) > 0;
    let mut shutdown_rx = shared.shutdown_tx.subscribe();
    if is_blocking_wait && *shutdown_rx.borrow() {
        let err = WorkspaceError::service_unavailable(
            "Per-user service is draining or shutting down; reconnect to resume subscription",
        )
        .with_details(json!({ "kind": "service_draining" }));
        return signed_error_response(&err, &verified.session, &verified.nonce);
    }

    let cancel = crate::workspace::SubscriberCancelSignal::new();
    let mut disconnect_guard = DisconnectCancelGuard {
        cancel: cancel.clone(),
        completed: false,
    };

    let ctx = AuthenticatedRequestContext {
        session_id: verified.session.session_id.clone(),
        client_id: verified.session.client_id.clone(),
        caller_id: verified.caller_id.clone(),
        service_id: shared.identity.service_id().to_owned(),
        service_epoch: shared.identity.service_epoch(),
        contract: verified.session.contract.clone(),
        store,
        verified_caller,
        operation_policy,
        cancel: cancel.clone(),
    };

    let handler = Arc::clone(&shared.handler);
    let cursor_mac_key = *shared.identity.shared_secret_bytes();
    let blocking_task = tokio::task::spawn_blocking(move || {
        handler.resume_subscription(&ctx, &req, &cursor_mac_key)
    });
    let exec_result = if is_blocking_wait {
        let cancel_on_shutdown = cancel;
        tokio::pin!(blocking_task);
        tokio::select! {
            res = &mut blocking_task => res,
            () = async move {
                let _ = shutdown_rx.wait_for(|v| *v).await;
                cancel_on_shutdown.cancel();
            } => {
                blocking_task.await
            }
        }
    } else {
        blocking_task.await
    };
    disconnect_guard.completed = true;

    let result = match exec_result {
        Ok(inner) => inner,
        Err(e) => Err(WorkspaceError::general(format!(
            "Service IPC subscription resume task failed: {e}"
        ))),
    };

    match result {
        Ok(resp) => {
            let bytes = serde_json::to_vec(&resp).unwrap_or_else(|_| b"{}".to_vec());
            signed_json_response(
                StatusCode::OK,
                bytes,
                &verified.session,
                &verified.nonce,
                None,
            )
        }
        Err(err) => signed_error_response(&err, &verified.session, &verified.nonce),
    }
}

/// Reusable loopback HTTP client enforcing mutual authentication on handshake and every response.
pub struct ServiceIpcClient {
    addr: String,
    session: AuthenticatedSession,
    timeout: Duration,
}

impl fmt::Debug for ServiceIpcClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceIpcClient")
            .field("addr", &self.addr)
            .field("session", &self.session)
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// High-level backend client selected by [`connect_or_select_backend`].
#[derive(Debug)]
pub enum SelectedBackendClient {
    /// Standalone embedded mode (never produced when `ServiceModePolicy::Enabled`).
    Embedded,
    /// Authenticated per-user service client.
    Service(Box<ServiceIpcClient>),
}

impl ServiceIpcClient {
    /// Perform the mutual challenge-response handshake pinned to `(client_id, caller_id)` and
    /// verify the service's HMAC-SHA256 + ML-DSA-87 proof and negotiated contract.
    pub fn connect(
        descriptor: &ServiceEndpointDescriptor,
        client_id: impl Into<String>,
        caller_id: impl Into<String>,
        offer: NegotiationOffer,
        clock: &dyn LifecycleClock,
        timeout: Option<Duration>,
    ) -> WorkspaceResult<Self> {
        let _ = validate_loopback_origin(&descriptor.addr)?;
        let timeout =
            timeout.unwrap_or_else(|| Duration::from_secs(DEFAULT_CLIENT_HTTP_TIMEOUT_SECS));
        let request = build_handshake_request(descriptor, client_id, caller_id, offer, clock)?;
        let body = serde_json::to_vec(&request)
            .map_err(|e| WorkspaceError::general(format!("Encode handshake request: {e}")))?;
        let agent = Self::build_agent(timeout);
        let mut resp = agent
            .post(format!("{}/v1/handshake", descriptor.addr))
            .header("Content-Type", "application/json")
            .send(body)
            .map_err(|e| {
                WorkspaceError::service_unavailable(format!(
                    "Service IPC handshake transport failure: {e}"
                ))
            })?;

        let status = resp.status().as_u16();
        let resp_bytes = resp.body_mut().read_to_vec().map_err(|e| {
            WorkspaceError::service_unavailable(format!("Read handshake response: {e}"))
        })?;
        if !(200..300).contains(&status) {
            return Err(decode_http_error(resp.headers(), status, &resp_bytes));
        }

        let handshake_resp: HandshakeResponse =
            serde_json::from_slice(&resp_bytes).map_err(|e| {
                WorkspaceError::permission_denied(format!(
                    "Invalid handshake response from endpoint (possible spoofed listener): {e}"
                ))
            })?;
        let session = verify_handshake_response(descriptor, &request, &handshake_resp, clock)?;
        Ok(Self {
            addr: descriptor.addr.clone(),
            session,
            timeout,
        })
    }

    /// Borrow the established [`AuthenticatedSession`].
    pub const fn session(&self) -> &AuthenticatedSession {
        &self.session
    }

    /// Query authenticated service health and drain state (`GET /v1/health`).
    pub fn health(&self, clock: &dyn LifecycleClock) -> WorkspaceResult<ServiceHealthResponse> {
        self.call_signed_json(
            "GET",
            "/v1/health",
            "",
            &self.session.caller_id,
            &[],
            clock,
        )
    }

    /// Dispatch a mutually authenticated, caller-bound, store-bound request (`POST /v1/request`).
    pub fn dispatch(
        &self,
        envelope: &AuthenticatedDispatchEnvelope,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Value> {
        self.dispatch_with_timeout(envelope, clock, None)
    }

    /// Dispatch a mutually authenticated request with an optional per-request timeout override.
    pub fn dispatch_with_timeout(
        &self,
        envelope: &AuthenticatedDispatchEnvelope,
        clock: &dyn LifecycleClock,
        timeout: Option<Duration>,
    ) -> WorkspaceResult<Value> {
        let raw = serde_json::to_value(&envelope.request.payload)
            .map_err(|e| WorkspaceError::invalid_invocation(format!("Inspect payload: {e}")))?;
        reject_private_key_material(&raw)?;
        let body = serde_json::to_vec(envelope)
            .map_err(|e| WorkspaceError::general(format!("Encode dispatch envelope: {e}")))?;
        self.call_signed_json_with_timeout(
            "POST",
            "/v1/request",
            &envelope.request.store.workspace_id,
            &envelope.request.caller.caller_id,
            &body,
            clock,
            timeout,
        )
    }

    /// Reconcile an uncertain mutation receipt (`POST /v1/receipts/reconcile`).
    pub fn reconcile_receipt(
        &self,
        req: &ReconcileReceiptRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<ReconciliationOutcome> {
        let body = serde_json::to_vec(req)
            .map_err(|e| WorkspaceError::general(format!("Encode reconcile request: {e}")))?;
        self.call_signed_json(
            "POST",
            "/v1/receipts/reconcile",
            &req.request.store.workspace_id,
            &req.request.caller.caller_id,
            &body,
            clock,
        )
    }

    /// Resume a bound subscription cursor (`POST /v1/subscriptions/resume`).
    pub fn resume_subscription(
        &self,
        req: &ResumeSubscriptionRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<ResumeSubscriptionResponse> {
        self.resume_subscription_cancellable(req, clock, None)
    }

    /// Resume a bound subscription cursor (`POST /v1/subscriptions/resume`) with optional
    /// bounded blocking wait and event-driven client cancellation.
    ///
    /// When `req.wait_timeout_ms` is positive or `cancel` is supplied, uses a direct loopback
    /// TCP connection whose socket is shut down immediately upon `cancel.cancel()`, aborting
    /// any in-flight blocking wait cleanly without waiting for the socket timeout.
    pub fn resume_subscription_cancellable(
        &self,
        req: &ResumeSubscriptionRequest,
        clock: &dyn LifecycleClock,
        cancel: Option<&crate::workspace::SubscriberCancelSignal>,
    ) -> WorkspaceResult<ResumeSubscriptionResponse> {
        let body = serde_json::to_vec(req)
            .map_err(|e| WorkspaceError::general(format!("Encode resume request: {e}")))?;
        let wait_ms = req.wait_timeout_ms.unwrap_or(0);
        if wait_ms == 0 && cancel.is_none() {
            return self.call_signed_json(
                "POST",
                "/v1/subscriptions/resume",
                &req.request.store.workspace_id,
                &req.request.caller.caller_id,
                &body,
                clock,
            );
        }
        let read_timeout = self
            .timeout
            .max(Duration::from_millis(wait_ms).saturating_add(Duration::from_secs(10)));
        self.call_signed_post_cancellable(
            "/v1/subscriptions/resume",
            &req.request.store.workspace_id,
            &req.request.caller.caller_id,
            &body,
            clock,
            read_timeout,
            cancel,
        )
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn call_signed_post_cancellable<T: DeserializeOwned>(
        &self,
        path_and_query: &str,
        workspace_id: &str,
        caller_id: &str,
        body: &[u8],
        clock: &dyn LifecycleClock,
        read_timeout: Duration,
        cancel: Option<&crate::workspace::SubscriberCancelSignal>,
    ) -> WorkspaceResult<T> {
        struct CancelSocketGuard(Arc<Mutex<Option<TcpStream>>>);
        impl Drop for CancelSocketGuard {
            fn drop(&mut self) {
                *self
                    .0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
            }
        }

        if cancel.is_some_and(crate::workspace::SubscriberCancelSignal::is_cancelled) {
            return Err(
                WorkspaceError::service_unavailable("Service IPC subscription wait cancelled")
                    .with_details(json!({ "kind": "subscription_cancelled" })),
            );
        }

        let host_port = self.addr.strip_prefix("http://").ok_or_else(|| {
            WorkspaceError::service_unavailable(format!(
                "Invalid loopback service IPC address '{}'",
                self.addr
            ))
        })?;
        let sock_addr: SocketAddr = host_port.parse().map_err(|e| {
            WorkspaceError::service_unavailable(format!(
                "Invalid loopback service IPC socket address '{host_port}': {e}"
            ))
        })?;

        let timestamp_unix = clock.now_unix_secs();
        let nonce = random_hex(16)?;
        let mac_input = RequestMacInput {
            method: "POST",
            path_and_query,
            body,
            session_id: &self.session.session_id,
            service_id: &self.session.service_id,
            service_epoch: self.session.service_epoch,
            protocol_version: self.session.contract.protocol_version,
            workspace_id,
            caller_id,
            timestamp_unix,
            nonce: &nonce,
        };
        let client_mac = self.session.key.sign_request(&mac_input)?;

        let mut stream =
            TcpStream::connect_timeout(&sock_addr, Duration::from_secs(5)).map_err(|e| {
                if cancel.is_some_and(crate::workspace::SubscriberCancelSignal::is_cancelled) {
                    WorkspaceError::service_unavailable("Service IPC subscription wait cancelled")
                        .with_details(json!({ "kind": "subscription_cancelled" }))
                } else {
                    WorkspaceError::service_unavailable(format!(
                        "Service IPC {path_and_query}: {e}"
                    ))
                }
            })?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_read_timeout(Some(read_timeout));

        let _cancel_guard = if let Some(sig) = cancel {
            let cloned = stream.try_clone().map_err(|e| {
                WorkspaceError::service_unavailable(format!(
                    "Clone loopback socket for cancellation ({path_and_query}): {e}"
                ))
            })?;
            let slot = Arc::new(Mutex::new(Some(cloned)));
            let slot_cb = Arc::clone(&slot);
            sig.register_listener(Arc::new(move || {
                let sock = slot_cb
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                if let Some(s) = sock {
                    let _ = s.shutdown(Shutdown::Both);
                }
            }));
            if sig.is_cancelled() {
                let _ = stream.shutdown(Shutdown::Both);
                return Err(
                    WorkspaceError::service_unavailable("Service IPC subscription wait cancelled")
                        .with_details(json!({ "kind": "subscription_cancelled" })),
                );
            }
            Some(CancelSocketGuard(slot))
        } else {
            None
        };

        let header_block = format!(
            "POST {path_and_query} HTTP/1.1\r\n\
             Host: {host_port}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\
             {HEADER_IPC_SESSION}: {}\r\n\
             {HEADER_IPC_PROTOCOL}: {}\r\n\
             {HEADER_IPC_SERVICE_EPOCH}: {}\r\n\
             {HEADER_IPC_WORKSPACE_ID}: {workspace_id}\r\n\
             {HEADER_IPC_CALLER_ID}: {caller_id}\r\n\
             {HEADER_IPC_TIMESTAMP}: {timestamp_unix}\r\n\
             {HEADER_IPC_NONCE}: {nonce}\r\n\
             {HEADER_IPC_CLIENT_MAC}: {client_mac}\r\n\
             \r\n",
            body.len(),
            self.session.session_id,
            self.session.contract.protocol_version,
            self.session.service_epoch,
        );
        let map_io = |e: std::io::Error| {
            if cancel.is_some_and(crate::workspace::SubscriberCancelSignal::is_cancelled) {
                WorkspaceError::service_unavailable("Service IPC subscription wait cancelled")
                    .with_details(json!({ "kind": "subscription_cancelled" }))
            } else {
                WorkspaceError::service_unavailable(format!("Service IPC {path_and_query}: {e}"))
            }
        };
        stream.write_all(header_block.as_bytes()).map_err(map_io)?;
        stream.write_all(body).map_err(map_io)?;
        stream.flush().map_err(map_io)?;

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        let n = reader.read_line(&mut status_line).map_err(map_io)?;
        if n == 0 {
            if cancel.is_some_and(crate::workspace::SubscriberCancelSignal::is_cancelled) {
                return Err(
                    WorkspaceError::service_unavailable("Service IPC subscription wait cancelled")
                        .with_details(json!({ "kind": "subscription_cancelled" })),
                );
            }
            return Err(WorkspaceError::service_unavailable(format!(
                "Service IPC {path_and_query}: connection closed before response status"
            )));
        }
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| {
                WorkspaceError::service_unavailable(format!(
                    "Malformed HTTP status line from service IPC ({path_and_query})"
                ))
            })?;

        let mut headers = ureq::http::HeaderMap::new();
        let mut content_length: Option<usize> = None;
        let mut chunked = false;
        let mut header_count = 0usize;
        loop {
            let mut line = String::new();
            let read = reader.read_line(&mut line).map_err(map_io)?;
            if read == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            header_count += 1;
            if header_count > 128 {
                return Err(WorkspaceError::service_unavailable(
                    "Excessive HTTP response headers from service IPC",
                ));
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if let Some((name, val)) = trimmed.split_once(':') {
                let name_trim = name.trim();
                let val_trim = val.trim();
                if name_trim.eq_ignore_ascii_case("content-length") {
                    content_length = val_trim.parse::<usize>().ok();
                } else if name_trim.eq_ignore_ascii_case("transfer-encoding")
                    && val_trim.to_ascii_lowercase().contains("chunked")
                {
                    chunked = true;
                }
                if let (Ok(hn), Ok(hv)) = (
                    ureq::http::header::HeaderName::from_bytes(name_trim.as_bytes()),
                    ureq::http::header::HeaderValue::from_str(val_trim),
                ) {
                    headers.append(hn, hv);
                }
            }
        }

        let resp_bytes = if chunked {
            read_chunked_http_body(&mut reader, MAX_IPC_BODY_BYTES).map_err(map_io)?
        } else if let Some(len) = content_length {
            if len > MAX_IPC_BODY_BYTES {
                return Err(WorkspaceError::service_unavailable(format!(
                    "Service IPC response body ({len} bytes) exceeds maximum {MAX_IPC_BODY_BYTES}"
                )));
            }
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf).map_err(map_io)?;
            buf
        } else {
            let mut buf = Vec::new();
            reader
                .take((MAX_IPC_BODY_BYTES + 1) as u64)
                .read_to_end(&mut buf)
                .map_err(map_io)?;
            if buf.len() > MAX_IPC_BODY_BYTES {
                return Err(WorkspaceError::service_unavailable(format!(
                    "Service IPC response body exceeds maximum {MAX_IPC_BODY_BYTES} bytes"
                )));
            }
            buf
        };

        let server_mac = headers
            .get(HEADER_IPC_SERVER_MAC)
            .and_then(|v| v.to_str().ok());
        if let Some(mac_hex) = server_mac {
            let verify_input = ResponseMacInput {
                status,
                body: &resp_bytes,
                session_id: &self.session.session_id,
                service_id: &self.session.service_id,
                service_epoch: self.session.service_epoch,
                request_nonce: &nonce,
            };
            self.session.key.verify_response(&verify_input, mac_hex)?;
        } else if (200..300).contains(&status) {
            return Err(WorkspaceError::permission_denied(
                "Missing X-Ket-Ipc-Server-Mac on service response; possible spoofed endpoint",
            )
            .with_details(json!({ "kind": "missing_server_mac" })));
        }

        if !(200..300).contains(&status) {
            return Err(decode_http_error(&headers, status, &resp_bytes));
        }
        serde_json::from_slice(&resp_bytes).map_err(|e| {
            WorkspaceError::service_unavailable(format!(
                "Decode service IPC response ({path_and_query}): {e}"
            ))
        })
    }

    fn build_agent(timeout: Duration) -> ureq::Agent {
        ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(timeout))
            .build()
            .into()
    }

    fn call_signed_json<T: DeserializeOwned>(
        &self,
        method: &str,
        path_and_query: &str,
        workspace_id: &str,
        caller_id: &str,
        body: &[u8],
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<T> {
        self.call_signed_json_with_timeout(
            method,
            path_and_query,
            workspace_id,
            caller_id,
            body,
            clock,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn call_signed_json_with_timeout<T: DeserializeOwned>(
        &self,
        method: &str,
        path_and_query: &str,
        workspace_id: &str,
        caller_id: &str,
        body: &[u8],
        clock: &dyn LifecycleClock,
        timeout_override: Option<Duration>,
    ) -> WorkspaceResult<T> {
        let timestamp_unix = clock.now_unix_secs();
        let nonce = random_hex(16)?;
        let mac_input = RequestMacInput {
            method,
            path_and_query,
            body,
            session_id: &self.session.session_id,
            service_id: &self.session.service_id,
            service_epoch: self.session.service_epoch,
            protocol_version: self.session.contract.protocol_version,
            workspace_id,
            caller_id,
            timestamp_unix,
            nonce: &nonce,
        };
        let client_mac = self.session.key.sign_request(&mac_input)?;

        let agent = Self::build_agent(timeout_override.unwrap_or(self.timeout));
        let url = format!("{}{path_and_query}", self.addr);
        let mut resp = if method == "GET" {
            agent
                .get(&url)
                .header(HEADER_IPC_SESSION, &self.session.session_id)
                .header(
                    HEADER_IPC_PROTOCOL,
                    self.session.contract.protocol_version.to_string(),
                )
                .header(
                    HEADER_IPC_SERVICE_EPOCH,
                    self.session.service_epoch.to_string(),
                )
                .header(HEADER_IPC_WORKSPACE_ID, workspace_id)
                .header(HEADER_IPC_CALLER_ID, caller_id)
                .header(HEADER_IPC_TIMESTAMP, timestamp_unix.to_string())
                .header(HEADER_IPC_NONCE, &nonce)
                .header(HEADER_IPC_CLIENT_MAC, &client_mac)
                .call()
                .map_err(|e| {
                    WorkspaceError::service_unavailable(format!("Service IPC {path_and_query}: {e}"))
                })?
        } else {
            agent
                .post(&url)
                .header("Content-Type", "application/json")
                .header(HEADER_IPC_SESSION, &self.session.session_id)
                .header(
                    HEADER_IPC_PROTOCOL,
                    self.session.contract.protocol_version.to_string(),
                )
                .header(
                    HEADER_IPC_SERVICE_EPOCH,
                    self.session.service_epoch.to_string(),
                )
                .header(HEADER_IPC_WORKSPACE_ID, workspace_id)
                .header(HEADER_IPC_CALLER_ID, caller_id)
                .header(HEADER_IPC_TIMESTAMP, timestamp_unix.to_string())
                .header(HEADER_IPC_NONCE, &nonce)
                .header(HEADER_IPC_CLIENT_MAC, &client_mac)
                .send(body)
                .map_err(|e| {
                    WorkspaceError::service_unavailable(format!("Service IPC {path_and_query}: {e}"))
                })?
        };

        let status = resp.status().as_u16();
        let resp_bytes = resp.body_mut().read_to_vec().map_err(|e| {
            WorkspaceError::service_unavailable(format!(
                "Read service IPC response ({path_and_query}): {e}"
            ))
        })?;

        let server_mac = resp
            .headers()
            .get(HEADER_IPC_SERVER_MAC)
            .and_then(|v| v.to_str().ok());
        if let Some(mac_hex) = server_mac {
            let verify_input = ResponseMacInput {
                status,
                body: &resp_bytes,
                session_id: &self.session.session_id,
                service_id: &self.session.service_id,
                service_epoch: self.session.service_epoch,
                request_nonce: &nonce,
            };
            self.session.key.verify_response(&verify_input, mac_hex)?;
        } else if (200..300).contains(&status) {
            return Err(WorkspaceError::permission_denied(
                "Missing X-Ket-Ipc-Server-Mac on service response; possible spoofed endpoint",
            )
            .with_details(json!({ "kind": "missing_server_mac" })));
        }

        if !(200..300).contains(&status) {
            return Err(decode_http_error(resp.headers(), status, &resp_bytes));
        }
        serde_json::from_slice(&resp_bytes).map_err(|e| {
            WorkspaceError::service_unavailable(format!(
                "Decode service IPC response ({path_and_query}): {e}"
            ))
        })
    }
}

fn read_chunked_http_body<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = reader.read_line(&mut size_line)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "Unexpected EOF reading HTTP chunk size",
            ));
        }
        let size_hex = size_line
            .trim()
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Invalid HTTP chunk size '{size_hex}'"),
            )
        })?;
        if chunk_len == 0 {
            // Drain trailing headers/CRLF until empty line.
            loop {
                let mut trailer = String::new();
                let tn = reader.read_line(&mut trailer)?;
                if tn == 0 || trailer == "\r\n" || trailer == "\n" {
                    break;
                }
            }
            return Ok(out);
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Chunked HTTP response exceeds maximum {max_bytes} bytes"),
            ));
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        reader.read_exact(&mut out[start..])?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf)?;
    }
}

fn decode_http_error(
    headers: &ureq::http::HeaderMap,
    status: u16,
    body_bytes: &[u8],
) -> WorkspaceError {
    if let Some(encoded) = headers
        .get(IPC_ERROR_PAYLOAD_HEADER)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(err) = WorkspaceError::decode_header_payload(encoded) {
            return err;
        }
    }
    if let Ok(val) = serde_json::from_slice::<Value>(body_bytes) {
        if let Some(ket_err) = val.get("ketError") {
            if let Ok(parsed) = serde_json::from_value::<WorkspaceError>(ket_err.clone()) {
                return parsed;
            }
        }
        if let Some(msg) = val.get("error").and_then(Value::as_str) {
            return WorkspaceError::from_http_status(status, msg);
        }
    }
    WorkspaceError::from_http_status(
        status,
        format!("Service IPC request failed with HTTP status {status}"),
    )
}

/// Select the sole execution backend for `mode` with zero silent fallback.
///
/// When enabled, performs a bounded readiness wait, mutual handshake pinned to
/// `(client_id, caller_id)`, and authenticated health verification.
#[allow(clippy::too_many_arguments)]
pub fn connect_or_select_backend(
    coordinator: &OwnershipCoordinator,
    mode: ServiceModePolicy,
    client_id: &str,
    caller_id: &str,
    offer: &NegotiationOffer,
    clock: &dyn LifecycleClock,
    wait_policy: BoundedWaitPolicy,
    sleep_between_probes: bool,
) -> WorkspaceResult<SelectedBackendClient> {
    if mode == ServiceModePolicy::Disabled {
        let _ = coordinator.select_backend(ServiceModePolicy::Disabled, clock)?;
        return Ok(SelectedBackendClient::Embedded);
    }

    let timeout = wait_policy.readiness_timeout();
    let client = wait_until_ready(
        clock,
        timeout,
        wait_policy,
        sleep_between_probes,
        |_attempt| match coordinator.select_backend(ServiceModePolicy::Enabled, clock) {
            Ok(BackendSelection::Service { descriptor, .. }) => {
                match ServiceIpcClient::connect(
                    &descriptor,
                    client_id,
                    caller_id,
                    offer.clone(),
                    clock,
                    Some(timeout),
                ) {
                    Ok(client) => match client.health(clock) {
                        Ok(health) if !health.draining => ProbeOutcome::Ready(client),
                        Ok(_) => ProbeOutcome::NotReady(
                            "service is draining for restart/upgrade".to_owned(),
                        ),
                        Err(err) => classify_connect_error(err),
                    },
                    Err(err) => classify_connect_error(err),
                }
            }
            Ok(BackendSelection::Embedded) => ProbeOutcome::Fatal(WorkspaceError::service_unavailable(
                "Invariant violation: embedded backend selected while ServiceModePolicy::Enabled",
            )),
            Err(err) => classify_selection_error(err),
        },
    )?;

    Ok(SelectedBackendClient::Service(Box::new(client)))
}

fn is_transient_kind(kind: Option<&str>) -> bool {
    matches!(
        kind,
        Some(
            "handoff_to_service_in_progress"
                | "service_draining"
                | "descriptor_not_ready"
                | "descriptor_owner_mismatch"
        )
    )
}

fn classify_selection_error(err: WorkspaceError) -> ProbeOutcome<ServiceIpcClient> {
    let kind = err
        .details
        .as_ref()
        .and_then(|d| d.get("kind"))
        .and_then(Value::as_str);
    if is_transient_kind(kind) {
        ProbeOutcome::NotReady(err.into_message())
    } else {
        ProbeOutcome::Fatal(err)
    }
}

fn classify_connect_error(err: WorkspaceError) -> ProbeOutcome<ServiceIpcClient> {
    let kind = err
        .details
        .as_ref()
        .and_then(|d| d.get("kind"))
        .and_then(Value::as_str);
    if matches!(
        kind,
        Some(
            "incompatible_version_range"
                | "missing_required_capabilities"
                | "protocol_version_mismatch"
                | "capability_mismatch"
                | "spoofed_service_identity"
                | "spoofed_service_hmac"
                | "spoofed_service_signature"
                | "client_auth_denied"
                | "spoofed_or_tampered_response"
        )
    ) || err.code == WorkspaceErrorCode::PermissionDenied
    {
        return ProbeOutcome::Fatal(err);
    }
    if err.code == WorkspaceErrorCode::ServiceUnavailable
        || err.code == WorkspaceErrorCode::StaleState
    {
        ProbeOutcome::NotReady(err.into_message())
    } else {
        ProbeOutcome::Fatal(err)
    }
}
