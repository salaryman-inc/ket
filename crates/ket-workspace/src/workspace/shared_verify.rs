//! Shared verification job coordination across concurrent local service clients (`#413`).
//!
//! Consolidates equivalent verification work strictly when exact `#402` evidence inputs and
//! caller trust scopes match identically, while enforcing:
//! - strict identity, credential, and capability policy separation,
//! - live per-consumer authorization on admission, cache hits, and before delivery,
//! - independent subscriber tracking and cancellation (one cancellation never invalidates
//!   other subscribers; cancelling all subscribers cancels the underlying worker),
//! - bounded verification worker caps, interactive priority with anti-starvation aging, and
//!   per-workspace/per-actor fairness,
//! - durable structural lease tracking with restart recovery and safe interrupted-job handling,
//! - strictly caller-scoped diagnostics preventing restricted-result inference.

use ket_core::{
    CausalPatch, EvidenceDecision, EvidenceOutcome, EvidenceReason, CheckDeterminismClass,
    SemanticGraph, VerificationResult, Witness,
};
use ket_crypto::persistence::write_private;
use ket_lang::{
    enter_service_worker_thread, enter_worker_scope, CancelFlag, WorkerIsolationScope,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::any::Any;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const VERIFICATION_LEASES_SCHEMA_VERSION: u32 = 1;
const SHARED_VERIFY_KEY_DOMAIN: &[u8] = b"ket-shared-verify-key-v1:";

/// Scheduling priority for a shared verification subscriber.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationPriority {
    /// Interactive client request (`ket check`, `ket land`, MCP `ket_check`/`ket_land`).
    #[default]
    Interactive,
    /// Lower-priority background or batch verification request.
    Background,
}

impl VerificationPriority {
    const fn rank(self) -> u8 {
        match self {
            Self::Interactive => 0,
            Self::Background => 1,
        }
    }
}

/// Configuration for [`SharedVerificationCoordinator`] worker caps, fairness, and lease tracking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SharedVerificationConfig {
    /// Hard cap on simultaneous verification worker threads across all repositories.
    pub max_workers: usize,
    /// Maximum simultaneous verification workers per repository while other repositories wait.
    pub max_per_workspace_workers: usize,
    /// Hard cap on total queued verification jobs waiting for a worker slot.
    pub max_queued_jobs: usize,
    /// Hard cap on queued verification jobs per repository.
    pub max_per_workspace_queued: usize,
    /// Hard cap on queued verification jobs per `(store, actor)`.
    pub max_per_actor_queued: usize,
    /// Maximum concurrent subscribers attached to a single shared verification job.
    pub max_subscribers_per_job: usize,
    /// Number of scheduling skips before a queued background job ages to interactive rank.
    pub starvation_aging_rounds: u32,
    /// Maximum milliseconds a subscriber waits in the queue before failing with backpressure.
    pub queue_wait_timeout_ms: u64,
    /// Optional user-private path persisting structural verification job leases across restarts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_store_path: Option<PathBuf>,
}

impl Default for SharedVerificationConfig {
    fn default() -> Self {
        Self {
            max_workers: 4,
            max_per_workspace_workers: 2,
            max_queued_jobs: 64,
            max_per_workspace_queued: 16,
            max_per_actor_queued: 16,
            max_subscribers_per_job: 32,
            starvation_aging_rounds: 3,
            queue_wait_timeout_ms: 30_000,
            lease_store_path: None,
        }
    }
}

impl SharedVerificationConfig {
    /// Override global and per-workspace verification worker caps.
    pub const fn with_worker_caps(
        mut self,
        max_workers: usize,
        max_per_workspace_workers: usize,
    ) -> Self {
        self.max_workers = max_workers;
        self.max_per_workspace_workers = max_per_workspace_workers;
        self
    }

    /// Override bounded queue limits and wait timeout.
    pub const fn with_queue_bounds(
        mut self,
        max_queued_jobs: usize,
        max_per_workspace_queued: usize,
        max_per_actor_queued: usize,
        queue_wait_timeout_ms: u64,
    ) -> Self {
        self.max_queued_jobs = max_queued_jobs;
        self.max_per_workspace_queued = max_per_workspace_queued;
        self.max_per_actor_queued = max_per_actor_queued;
        self.queue_wait_timeout_ms = queue_wait_timeout_ms;
        self
    }

    /// Bind a user-private lease persistence file for crash/restart lease recovery.
    pub fn with_lease_store_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.lease_store_path = Some(path.into());
        self
    }
}

/// Structured failure surfaced by [`SharedVerificationCoordinator`] when a subscriber cannot
/// receive a valid verification result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SharedVerificationError {
    /// Caller was revoked, credential changed/expired, or policy narrowed before delivery.
    PermissionDenied(String),
    /// This subscriber cancelled or disconnected independently.
    Cancelled(String),
    /// Service shutdown or restart interrupted the active or queued job.
    Interrupted(String),
    /// Workspace frontier, policy, or evidence inputs changed during execution.
    Invalidated(String),
    /// Bounded verification queue or subscriber limit was reached.
    ResourceLimit(String),
    /// The verification worker panicked or failed unexpectedly.
    WorkerFailed(String),
}

impl fmt::Display for SharedVerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PermissionDenied(m)
            | Self::Cancelled(m)
            | Self::Interrupted(m)
            | Self::Invalidated(m)
            | Self::ResourceLimit(m)
            | Self::WorkerFailed(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for SharedVerificationError {}

type CancelListener = Arc<dyn Fn() + Send + Sync>;
type CancelListenerList = Arc<Mutex<Vec<CancelListener>>>;
type FairQueueScore = (u8, usize, u32, usize, usize);

/// Event-driven cancellation signal shared between a service subscriber and its transport.
///
/// Cancelling immediately trips the underlying [`CancelFlag`] and invokes every registered
/// wake callback without periodic polling.
#[derive(Clone)]
pub struct SubscriberCancelSignal {
    flag: CancelFlag,
    listeners: CancelListenerList,
}

impl fmt::Debug for SubscriberCancelSignal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubscriberCancelSignal")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

impl Default for SubscriberCancelSignal {
    fn default() -> Self {
        Self::new()
    }
}

impl SubscriberCancelSignal {
    /// Create a fresh uncancelled signal.
    pub fn new() -> Self {
        Self {
            flag: CancelFlag::new(),
            listeners: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Wrap an existing cooperative [`CancelFlag`].
    pub fn from_flag(flag: CancelFlag) -> Self {
        Self {
            flag,
            listeners: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Borrow the underlying cooperative [`CancelFlag`].
    pub fn flag(&self) -> CancelFlag {
        self.flag.clone()
    }

    /// Return `true` when cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.flag.is_cancelled()
    }

    /// Register a callback invoked immediately if already cancelled or upon cancellation.
    pub fn register_listener(&self, listener: Arc<dyn Fn() + Send + Sync>) {
        if self.is_cancelled() {
            listener();
            return;
        }
        let mut guard = self
            .listeners
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.is_cancelled() {
            drop(guard);
            listener();
            return;
        }
        guard.push(listener);
    }

    /// Trigger cancellation and wake all registered listeners immediately.
    pub fn cancel(&self) {
        self.flag.cancel();
        let callbacks = {
            let mut guard = self
                .listeners
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *guard)
        };
        for cb in callbacks {
            cb();
        }
    }
}

/// Exact content-addressed coalescing key binding trust scope and every `#402` evidence input.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SharedVerificationKey {
    /// Canonical SHA-256 hex digest over all trust-scope and evidence inputs.
    pub digest_hex: String,
    /// Canonical store key targeted by this job.
    pub store_key: String,
    /// Genesis workspace identifier.
    pub workspace_id: String,
    /// Caller trust-scope digest separating identities, credentials, and capability policies.
    pub trust_scope_digest: String,
    /// Base graph Merkle root at preparation.
    pub base_merkle_root: String,
    /// Exact candidate graph Merkle root being verified.
    pub candidate_merkle_root: String,
    /// Fingerprint of active test, witness, and probe policies.
    pub tests_policy_fingerprint: String,
    /// Fingerprint of active sandbox caps and scrubbed non-secret environment.
    pub sandbox_policy_fingerprint: String,
}

/// Structured inputs hashed into [`SharedVerificationKey`].
#[derive(Debug)]
pub struct SharedVerificationKeyInput<'a> {
    pub store_key: &'a str,
    pub workspace_id: &'a str,
    pub trust_scope_digest: &'a str,
    pub mode_tag: &'a str,
    pub scope: &'a str,
    pub base_merkle_root: &'a str,
    pub candidate_merkle_root: &'a str,
    pub red_base_merkle_roots: &'a [String],
    pub patches: &'a [CausalPatch],
    pub witnesses: &'a [Witness],
    pub target_track: Option<&'a str>,
    pub selected_suite_ids: Option<&'a BTreeSet<String>>,
    pub run_suites: bool,
    pub run_static_witnesses: bool,
    pub tests_only: bool,
    pub custom_verifier_fp: Option<&'a str>,
    pub tests_policy_fingerprint: &'a str,
    pub deps_policy_fingerprint: &'a str,
    pub sandbox_policy_fingerprint: &'a str,
    pub config_and_asset_digest: &'a str,
    pub environment_fingerprint: &'a str,
    pub adapter_fingerprints: &'a BTreeMap<String, String>,
}

fn feed_len_str(h: &mut Sha256, s: &str) {
    h.update((s.len() as u64).to_be_bytes());
    h.update(s.as_bytes());
}

fn feed_optional_str(h: &mut Sha256, opt: Option<&str>) {
    match opt {
        Some(s) => {
            h.update([1u8]);
            feed_len_str(h, s);
        }
        None => {
            h.update([0u8]);
        }
    }
}

fn hash_semantic_patch_inputs(h: &mut Sha256, patches: &[CausalPatch]) {
    h.update((patches.len() as u64).to_be_bytes());
    for patch in patches {
        feed_len_str(h, &patch.base_frontier);
        let mutates_bytes = serde_json::to_vec(&patch.mutates).unwrap_or_default();
        h.update((mutates_bytes.len() as u64).to_be_bytes());
        h.update(&mutates_bytes);
        let assumes_bytes = serde_json::to_vec(&patch.assumes).unwrap_or_default();
        h.update((assumes_bytes.len() as u64).to_be_bytes());
        h.update(&assumes_bytes);
        let witnesses_bytes = serde_json::to_vec(&patch.witnesses).unwrap_or_default();
        h.update((witnesses_bytes.len() as u64).to_be_bytes());
        h.update(&witnesses_bytes);
        h.update((patch.removed_witnesses.len() as u64).to_be_bytes());
        for rw in &patch.removed_witnesses {
            feed_len_str(h, rw);
        }
    }
}

impl SharedVerificationKey {
    /// Compute an exact, domain-separated coalescing key covering trust scope and all `#402`
    /// verification evidence inputs.
    pub fn compute(input: &SharedVerificationKeyInput<'_>) -> Self {
        let mut h = Sha256::new();
        h.update(SHARED_VERIFY_KEY_DOMAIN);
        feed_len_str(&mut h, input.store_key);
        feed_len_str(&mut h, input.workspace_id);
        feed_len_str(&mut h, input.trust_scope_digest);
        feed_len_str(&mut h, input.mode_tag);
        feed_len_str(&mut h, input.scope);
        feed_len_str(&mut h, input.base_merkle_root);
        feed_len_str(&mut h, input.candidate_merkle_root);
        h.update((input.red_base_merkle_roots.len() as u64).to_be_bytes());
        for root in input.red_base_merkle_roots {
            feed_len_str(&mut h, root);
        }
        hash_semantic_patch_inputs(&mut h, input.patches);
        let witnesses_bytes = serde_json::to_vec(input.witnesses).unwrap_or_default();
        h.update((witnesses_bytes.len() as u64).to_be_bytes());
        h.update(&witnesses_bytes);
        feed_optional_str(&mut h, input.target_track);
        match input.selected_suite_ids {
            Some(ids) => {
                h.update([1u8]);
                h.update((ids.len() as u64).to_be_bytes());
                for id in ids {
                    feed_len_str(&mut h, id);
                }
            }
            None => h.update([0u8]),
        }
        h.update([
            u8::from(input.run_suites),
            u8::from(input.run_static_witnesses),
            u8::from(input.tests_only),
        ]);
        feed_optional_str(&mut h, input.custom_verifier_fp);
        feed_len_str(&mut h, input.tests_policy_fingerprint);
        feed_len_str(&mut h, input.deps_policy_fingerprint);
        feed_len_str(&mut h, input.sandbox_policy_fingerprint);
        feed_len_str(&mut h, input.config_and_asset_digest);
        feed_len_str(&mut h, input.environment_fingerprint);
        h.update((input.adapter_fingerprints.len() as u64).to_be_bytes());
        for (k, v) in input.adapter_fingerprints {
            feed_len_str(&mut h, k);
            feed_len_str(&mut h, v);
        }
        let digest_hex = hex::encode(h.finalize());
        Self {
            digest_hex,
            store_key: input.store_key.to_owned(),
            workspace_id: input.workspace_id.to_owned(),
            trust_scope_digest: input.trust_scope_digest.to_owned(),
            base_merkle_root: input.base_merkle_root.to_owned(),
            candidate_merkle_root: input.candidate_merkle_root.to_owned(),
            tests_policy_fingerprint: input.tests_policy_fingerprint.to_owned(),
            sandbox_policy_fingerprint: input.sandbox_policy_fingerprint.to_owned(),
        }
    }
}

/// Returns `true` when `graph` contains any confidential, opaque, or secret node whose
/// verification diagnostics must remain strictly isolated and never coalesced.
pub fn graph_has_sensitive_nodes(graph: &SemanticGraph) -> bool {
    graph.nodes.values().any(|node| {
        node.is_confidential()
            || node.is_opaque_scope()
            || node.kind.is_secret()
            || node.secret_metadata.is_some()
    })
}

/// Structural lease record persisted in `verification-leases.json` (zero source code or secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationLeaseRecord {
    pub job_id: u64,
    pub service_id: String,
    pub service_epoch: u64,
    pub pid: u32,
    pub store_key: String,
    pub workspace_id: String,
    pub started_at_unix: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerificationLeaseFile {
    schema_version: u32,
    leases: Vec<VerificationLeaseRecord>,
}

/// Process-wide structural telemetry for operator control status (`GET /control/status`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SharedVerificationTelemetry {
    pub active_jobs: usize,
    pub active_workers: usize,
    pub queued_jobs: usize,
    pub active_subscribers: usize,
    pub max_workers: usize,
    pub max_queued_jobs: usize,
    pub coalesced_hits_total: u64,
    pub executed_jobs_total: u64,
    pub uncoalesceable_jobs_total: u64,
    pub cancelled_subscribers_total: u64,
    pub cancelled_jobs_total: u64,
    pub interrupted_jobs_total: u64,
    pub invalidated_jobs_total: u64,
    pub worker_failures_total: u64,
    pub revoked_deliveries_total: u64,
    pub rejected_queue_full_total: u64,
    pub interactive_prioritized_total: u64,
    pub recovered_interrupted_leases_total: u64,
    pub active_durable_leases: usize,
}

/// Strictly caller-scoped verification diagnostics returned by `OP_WORKSPACE_DIAGNOSTICS`.
///
/// Scoped exclusively to `(store_key, trust_scope_digest)` so a caller or denied client can
/// never infer the existence, status, or outcome of another actor's verification jobs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopedVerificationDiagnostics {
    pub caller_active_jobs: usize,
    pub caller_queued_jobs: usize,
    pub caller_active_subscribers: usize,
    pub caller_coalesced_hits_total: u64,
    pub caller_executed_jobs_total: u64,
    pub caller_cancelled_subscribers_total: u64,
    pub caller_worker_failures_total: u64,
}

#[derive(Debug, Default)]
struct ScopeCounters {
    coalesced_hits: u64,
    executed_jobs: u64,
    cancelled_subscribers: u64,
    worker_failures: u64,
}

/// Live authorization callback run on admission and before delivering any verification result.
pub type DeliveryAuthorizerFn =
    Arc<dyn Fn() -> Result<(), SharedVerificationError> + Send + Sync>;

/// Optional resource acquisition callback executed only when a new verification job starts
/// (not when a follower subscriber coalesces onto an already-running job).
pub type JobResourceAcquirerFn = Arc<
    dyn Fn(&SubscriberCancelSignal) -> Result<Box<dyn Any + Send + Sync>, SharedVerificationError>
        + Send
        + Sync,
>;

/// Request context for one subscriber entering [`SharedVerificationCoordinator`].
#[derive(Clone)]
pub struct VerificationSubscriberContext {
    pub coordinator: Arc<SharedVerificationCoordinator>,
    pub store_key: String,
    pub workspace_id: String,
    pub actor_id: String,
    pub worker_scope: WorkerIsolationScope,
    pub priority: VerificationPriority,
    pub cancel: SubscriberCancelSignal,
    pub delivery_authorizer: DeliveryAuthorizerFn,
    pub resource_acquirer: Option<JobResourceAcquirerFn>,
    pub terminal_error: Arc<Mutex<Option<SharedVerificationError>>>,
}

impl fmt::Debug for VerificationSubscriberContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerificationSubscriberContext")
            .field("store_key", &self.store_key)
            .field("workspace_id", &self.workspace_id)
            .field("actor_id", &self.actor_id)
            .field("priority", &self.priority)
            .field("cancelled", &self.cancel.is_cancelled())
            .finish_non_exhaustive()
    }
}

impl VerificationSubscriberContext {
    /// Record the first structured coordinator error observed during this subscriber's execution.
    pub fn record_error(&self, err: SharedVerificationError) {
        let mut slot = self
            .terminal_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.is_none() {
            *slot = Some(err);
        }
    }

    /// Take any structured coordinator error recorded during this subscriber's execution.
    pub fn take_error(&self) -> Option<SharedVerificationError> {
        self.terminal_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}

thread_local! {
    static ACTIVE_VERIFICATION_SUBSCRIBERS: RefCell<Vec<VerificationSubscriberContext>> =
        const { RefCell::new(Vec::new()) };
}

/// RAII guard binding the current thread's verification checks to a [`VerificationSubscriberContext`].
#[derive(Debug)]
pub struct VerificationSubscriberGuard {
    depth: usize,
    _not_send: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl Drop for VerificationSubscriberGuard {
    fn drop(&mut self) {
        ACTIVE_VERIFICATION_SUBSCRIBERS.with_borrow_mut(|stack| {
            stack.truncate(self.depth);
        });
    }
}

/// Enter `ctx` for the duration of the returned [`VerificationSubscriberGuard`].
pub fn enter_verification_subscriber_context(
    ctx: VerificationSubscriberContext,
) -> VerificationSubscriberGuard {
    let depth = ACTIVE_VERIFICATION_SUBSCRIBERS.with_borrow_mut(|stack| {
        let prev = stack.len();
        stack.push(ctx);
        prev
    });
    VerificationSubscriberGuard {
        depth,
        _not_send: std::marker::PhantomData,
    }
}

/// Return a clone of the active thread-local [`VerificationSubscriberContext`], if running
/// inside the per-user service.
pub fn current_verification_subscriber_context() -> Option<VerificationSubscriberContext> {
    ACTIVE_VERIFICATION_SUBSCRIBERS.with_borrow(|stack| stack.last().cloned())
}

type VerificationWorkFn = Box<dyn FnOnce(CancelFlag) -> VerificationResult + Send>;

#[derive(Debug, Clone)]
enum JobPhase {
    Queued,
    Running,
    Completed(Box<Result<VerificationResult, SharedVerificationError>>),
}

struct SharedJobState {
    phase: JobPhase,
    active_subscribers: usize,
    invalidated_reason: Option<String>,
    priority: VerificationPriority,
}

struct SharedJob {
    id: u64,
    coalesce_key: Option<SharedVerificationKey>,
    store_key: String,
    workspace_id: String,
    actor_id: String,
    trust_scope_digest: String,
    worker_scope: WorkerIsolationScope,
    service_epoch: u64,
    cancel: SubscriberCancelSignal,
    state: Mutex<SharedJobState>,
    cv: Condvar,
    work: Mutex<Option<VerificationWorkFn>>,
    resource_acquirer: Option<JobResourceAcquirerFn>,
}

impl SharedJob {
    fn is_live(&self) -> bool {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        matches!(guard.phase, JobPhase::Queued | JobPhase::Running)
            && guard.invalidated_reason.is_none()
            && !self.cancel.is_cancelled()
    }
}

struct QueuedJobEntry {
    job: Arc<SharedJob>,
    skipped_rounds: u32,
}

struct CoordinatorState {
    config: SharedVerificationConfig,
    service_id: String,
    service_epoch: u64,
    shutting_down: bool,
    next_job_id: u64,
    active_by_key: HashMap<SharedVerificationKey, Arc<SharedJob>>,
    live_jobs: BTreeMap<u64, Arc<SharedJob>>,
    queue: VecDeque<QueuedJobEntry>,
    active_workers: usize,
    active_workers_per_store: BTreeMap<String, usize>,
    queued_per_store: BTreeMap<String, usize>,
    queued_per_actor: BTreeMap<(String, String), usize>,
    fair_cursor_stores: VecDeque<String>,
    fair_cursor_actors: VecDeque<(String, String)>,
    durable_leases: BTreeMap<u64, VerificationLeaseRecord>,
    scope_counters: BTreeMap<(String, String), ScopeCounters>,
    coalesced_hits_total: u64,
    executed_jobs_total: u64,
    uncoalesceable_jobs_total: u64,
    cancelled_subscribers_total: u64,
    cancelled_jobs_total: u64,
    interrupted_jobs_total: u64,
    invalidated_jobs_total: u64,
    worker_failures_total: u64,
    revoked_deliveries_total: u64,
    rejected_queue_full_total: u64,
    interactive_prioritized_total: u64,
    recovered_interrupted_leases_total: u64,
}

impl CoordinatorState {
    fn new(config: SharedVerificationConfig, service_id: String, service_epoch: u64) -> Self {
        Self {
            config,
            service_id,
            service_epoch,
            shutting_down: false,
            next_job_id: 1,
            active_by_key: HashMap::new(),
            live_jobs: BTreeMap::new(),
            queue: VecDeque::new(),
            active_workers: 0,
            active_workers_per_store: BTreeMap::new(),
            queued_per_store: BTreeMap::new(),
            queued_per_actor: BTreeMap::new(),
            fair_cursor_stores: VecDeque::new(),
            fair_cursor_actors: VecDeque::new(),
            durable_leases: BTreeMap::new(),
            scope_counters: BTreeMap::new(),
            coalesced_hits_total: 0,
            executed_jobs_total: 0,
            uncoalesceable_jobs_total: 0,
            cancelled_subscribers_total: 0,
            cancelled_jobs_total: 0,
            interrupted_jobs_total: 0,
            invalidated_jobs_total: 0,
            worker_failures_total: 0,
            revoked_deliveries_total: 0,
            rejected_queue_full_total: 0,
            interactive_prioritized_total: 0,
            recovered_interrupted_leases_total: 0,
        }
    }

    fn persist_leases(&self) {
        let Some(ref path) = self.config.lease_store_path else {
            return;
        };
        let file = VerificationLeaseFile {
            schema_version: VERIFICATION_LEASES_SCHEMA_VERSION,
            leases: self.durable_leases.values().cloned().collect(),
        };
        if let Ok(bytes) = serde_json::to_vec_pretty(&file) {
            let _ = write_private(path, &bytes, true);
        }
    }

    fn rotate_cursors(&mut self, store_key: &str, actor_id: &str) {
        self.fair_cursor_stores.retain(|s| s != store_key);
        self.fair_cursor_stores.push_back(store_key.to_owned());
        if self.fair_cursor_stores.len() > 256 {
            self.fair_cursor_stores.pop_front();
        }
        let actor_pair = (store_key.to_owned(), actor_id.to_owned());
        self.fair_cursor_actors.retain(|p| p != &actor_pair);
        self.fair_cursor_actors.push_back(actor_pair);
        if self.fair_cursor_actors.len() > 256 {
            self.fair_cursor_actors.pop_front();
        }
    }

    fn decrement_queued_counts(&mut self, store_key: &str, actor_id: &str) {
        if let Some(c) = self.queued_per_store.get_mut(store_key) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                self.queued_per_store.remove(store_key);
            }
        }
        let actor_key = (store_key.to_owned(), actor_id.to_owned());
        if let Some(c) = self.queued_per_actor.get_mut(&actor_key) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                self.queued_per_actor.remove(&actor_key);
            }
        }
    }

    fn select_next_queued_job(&mut self) -> Option<Arc<SharedJob>> {
        if self.shutting_down {
            return None;
        }
        let max_workers = self.config.max_workers.max(1);
        if self.active_workers >= max_workers || self.queue.is_empty() {
            return None;
        }
        let distinct_stores: BTreeSet<&str> = self
            .queue
            .iter()
            .map(|e| e.job.store_key.as_str())
            .collect();
        let other_stores_waiting = distinct_stores.len() > 1;
        let per_ws_cap = self.config.max_per_workspace_workers.max(1);
        let aging_rounds = self.config.starvation_aging_rounds.max(1);

        let mut best: Option<(usize, FairQueueScore)> = None;
        for (idx, entry) in self.queue.iter().enumerate() {
            let store_active = self
                .active_workers_per_store
                .get(&entry.job.store_key)
                .copied()
                .unwrap_or(0);
            if other_stores_waiting && store_active >= per_ws_cap {
                continue;
            }
            let job_priority = entry
                .job
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .priority;
            let effective_rank = if entry.skipped_rounds >= aging_rounds {
                0
            } else {
                job_priority.rank()
            };
            let store_pos = self
                .fair_cursor_stores
                .iter()
                .position(|s| s == &entry.job.store_key)
                .map_or(0, |p| p.saturating_add(1));
            let actor_pos = self
                .fair_cursor_actors
                .iter()
                .position(|(s, a)| s == &entry.job.store_key && a == &entry.job.actor_id)
                .map_or(0, |p| p.saturating_add(1));
            let score = (
                effective_rank,
                store_active,
                u32::MAX - entry.skipped_rounds,
                store_pos,
                actor_pos,
            );
            if best.as_ref().is_none_or(|(_, b)| score < *b) {
                best = Some((idx, score));
            }
        }

        let (selected_idx, _) = best?;
        let selected_priority = self.queue[selected_idx]
            .job
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .priority;
        if selected_priority == VerificationPriority::Interactive
            && self.queue.iter().enumerate().any(|(i, e)| {
                i != selected_idx
                    && e.job
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .priority
                        == VerificationPriority::Background
            })
        {
            self.interactive_prioritized_total =
                self.interactive_prioritized_total.saturating_add(1);
        }

        for (i, entry) in self.queue.iter_mut().enumerate() {
            if i != selected_idx {
                entry.skipped_rounds = entry.skipped_rounds.saturating_add(1);
            }
        }
        let chosen = self.queue.remove(selected_idx)?;
        self.decrement_queued_counts(&chosen.job.store_key, &chosen.job.actor_id);
        self.active_workers = self.active_workers.saturating_add(1);
        *self
            .active_workers_per_store
            .entry(chosen.job.store_key.clone())
            .or_insert(0) += 1;
        self.rotate_cursors(&chosen.job.store_key, &chosen.job.actor_id);
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.durable_leases.insert(
            chosen.job.id,
            VerificationLeaseRecord {
                job_id: chosen.job.id,
                service_id: self.service_id.clone(),
                service_epoch: self.service_epoch,
                pid: std::process::id(),
                store_key: chosen.job.store_key.clone(),
                workspace_id: chosen.job.workspace_id.clone(),
                started_at_unix: now_unix,
            },
        );
        self.persist_leases();
        Some(chosen.job)
    }
}

/// Multi-client coordinator deduplicating compatible in-flight verification jobs.
///
/// Enforces exact `#402` evidence rules, strict trust-scope isolation, worker caps, fairness,
/// independent subscriber cancellation, delivery-time authorization, and restart lease recovery.
pub struct SharedVerificationCoordinator {
    inner: Arc<Mutex<CoordinatorState>>,
    workers: Mutex<Vec<thread::JoinHandle<()>>>,
}

impl fmt::Debug for SharedVerificationCoordinator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let t = self.telemetry_report();
        f.debug_struct("SharedVerificationCoordinator")
            .field("active_jobs", &t.active_jobs)
            .field("active_workers", &t.active_workers)
            .field("queued_jobs", &t.queued_jobs)
            .field("active_subscribers", &t.active_subscribers)
            .finish()
    }
}

impl SharedVerificationCoordinator {
    /// Start a new coordinator bound to `(service_id, service_epoch)`, immediately recovering
    /// and releasing any stale leases persisted by an interrupted prior service epoch.
    pub fn start(
        config: SharedVerificationConfig,
        service_id: impl Into<String>,
        service_epoch: u64,
    ) -> Arc<Self> {
        let service_id = service_id.into();
        let recovered = config
            .lease_store_path
            .as_deref()
            .map_or(0, |path| recover_stale_leases(path, &service_id, service_epoch));
        let mut state = CoordinatorState::new(config, service_id, service_epoch);
        state.recovered_interrupted_leases_total = recovered;
        state.persist_leases();
        Arc::new(Self {
            inner: Arc::new(Mutex::new(state)),
            workers: Mutex::new(Vec::new()),
        })
    }

    /// Return `true` when at least one live coalesceable job exists for `(store_key, trust_scope)`.
    pub fn has_active_job_for_scope(&self, store_key: &str, trust_scope_digest: &str) -> bool {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.active_by_key.values().any(|job| {
            job.store_key == store_key
                && job.trust_scope_digest == trust_scope_digest
                && job.is_live()
        })
    }

    /// Return structural aggregate telemetry for operator control status.
    pub fn telemetry_report(&self) -> SharedVerificationTelemetry {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active_subscribers: usize = guard
            .live_jobs
            .values()
            .map(|j| {
                j.state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .active_subscribers
            })
            .sum();
        SharedVerificationTelemetry {
            active_jobs: guard.live_jobs.len(),
            active_workers: guard.active_workers,
            queued_jobs: guard.queue.len(),
            active_subscribers,
            max_workers: guard.config.max_workers.max(1),
            max_queued_jobs: guard.config.max_queued_jobs,
            coalesced_hits_total: guard.coalesced_hits_total,
            executed_jobs_total: guard.executed_jobs_total,
            uncoalesceable_jobs_total: guard.uncoalesceable_jobs_total,
            cancelled_subscribers_total: guard.cancelled_subscribers_total,
            cancelled_jobs_total: guard.cancelled_jobs_total,
            interrupted_jobs_total: guard.interrupted_jobs_total,
            invalidated_jobs_total: guard.invalidated_jobs_total,
            worker_failures_total: guard.worker_failures_total,
            revoked_deliveries_total: guard.revoked_deliveries_total,
            rejected_queue_full_total: guard.rejected_queue_full_total,
            interactive_prioritized_total: guard.interactive_prioritized_total,
            recovered_interrupted_leases_total: guard.recovered_interrupted_leases_total,
            active_durable_leases: guard.durable_leases.len(),
        }
    }

    /// Return strictly caller-scoped diagnostics bound to `(store_key, trust_scope_digest)`.
    pub fn scoped_diagnostics(
        &self,
        store_key: &str,
        trust_scope_digest: &str,
    ) -> ScopedVerificationDiagnostics {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut caller_active_jobs = 0usize;
        let mut caller_queued_jobs = 0usize;
        let mut caller_active_subscribers = 0usize;
        for job in guard.live_jobs.values() {
            if job.store_key != store_key || job.trust_scope_digest != trust_scope_digest {
                continue;
            }
            let st = job
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match st.phase {
                JobPhase::Queued => caller_queued_jobs += 1,
                JobPhase::Running => caller_active_jobs += 1,
                JobPhase::Completed(_) => {}
            }
            caller_active_subscribers =
                caller_active_subscribers.saturating_add(st.active_subscribers);
        }
        let counters = guard
            .scope_counters
            .get(&(store_key.to_owned(), trust_scope_digest.to_owned()));
        ScopedVerificationDiagnostics {
            caller_active_jobs,
            caller_queued_jobs,
            caller_active_subscribers,
            caller_coalesced_hits_total: counters.map_or(0, |c| c.coalesced_hits),
            caller_executed_jobs_total: counters.map_or(0, |c| c.executed_jobs),
            caller_cancelled_subscribers_total: counters.map_or(0, |c| c.cancelled_subscribers),
            caller_worker_failures_total: counters.map_or(0, |c| c.worker_failures),
        }
    }

    /// Invalidate all live verification jobs for `store_key` (for example after a frontier
    /// advance or verification policy change). Prevents new callers from coalescing onto stale
    /// pre-change jobs, wakes waiting subscribers immediately with [`SharedVerificationError::Invalidated`],
    /// and signals cancellation to stale workers.
    pub fn invalidate_store(self: &Arc<Self>, store_key: &str, reason: &str) -> usize {
        let mut to_cancel = Vec::new();
        {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.active_by_key.retain(|k, _| k.store_key != store_key);
            let mut removed_queued = Vec::new();
            let mut kept_queue = VecDeque::with_capacity(guard.queue.len());
            while let Some(entry) = guard.queue.pop_front() {
                if entry.job.store_key == store_key {
                    removed_queued.push(entry.job);
                } else {
                    kept_queue.push_back(entry);
                }
            }
            guard.queue = kept_queue;
            for job in removed_queued {
                guard.decrement_queued_counts(&job.store_key, &job.actor_id);
                guard.live_jobs.remove(&job.id);
                guard.invalidated_jobs_total = guard.invalidated_jobs_total.saturating_add(1);
                to_cancel.push(job);
            }
            let running_ids: Vec<u64> = guard
                .live_jobs
                .iter()
                .filter_map(|(id, job)| (job.store_key == store_key).then_some(*id))
                .collect();
            for id in running_ids {
                if let Some(job) = guard.live_jobs.get(&id).cloned() {
                    guard.invalidated_jobs_total = guard.invalidated_jobs_total.saturating_add(1);
                    to_cancel.push(job);
                }
            }
        }
        let count = to_cancel.len();
        for job in to_cancel {
            job.cancel.cancel();
            let mut st = job
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.invalidated_reason = Some(reason.to_owned());
            if !matches!(st.phase, JobPhase::Completed(_)) {
                st.phase = JobPhase::Completed(Box::new(Err(
                    SharedVerificationError::Invalidated(reason.to_owned()),
                )));
            }
            job.cv.notify_all();
        }
        self.pump_queue();
        count
    }

    /// Immediately revoke all queued or running verification jobs belonging to `(store_key, actor_id)`
    /// (optionally narrowed to `trust_scope_digest`), preventing result delivery and reclaiming slots.
    pub fn revoke_actor(
        self: &Arc<Self>,
        store_key: &str,
        actor_id: &str,
        trust_scope_digest: Option<&str>,
    ) -> usize {
        let matches = |job: &SharedJob| {
            job.store_key == store_key
                && job.actor_id == actor_id
                && trust_scope_digest.is_none_or(|tb| job.trust_scope_digest == tb)
        };
        let mut to_revoke = Vec::new();
        {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.active_by_key.retain(|_, job| !matches(job));
            let mut kept_queue = VecDeque::with_capacity(guard.queue.len());
            while let Some(entry) = guard.queue.pop_front() {
                if matches(&entry.job) {
                    guard.decrement_queued_counts(&entry.job.store_key, &entry.job.actor_id);
                    guard.live_jobs.remove(&entry.job.id);
                    to_revoke.push(entry.job);
                } else {
                    kept_queue.push_back(entry);
                }
            }
            guard.queue = kept_queue;
            for job in guard.live_jobs.values() {
                if matches(job) {
                    to_revoke.push(Arc::clone(job));
                }
            }
        }
        let count = to_revoke.len();
        for job in to_revoke {
            job.cancel.cancel();
            let mut st = job
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.phase = JobPhase::Completed(Box::new(Err(
                SharedVerificationError::PermissionDenied(format!(
                    "Actor '{actor_id}' authority was revoked during verification"
                )),
            )));
            job.cv.notify_all();
        }
        self.pump_queue();
        count
    }

    /// Gracefully shut down the coordinator: cancel all queued and running verification jobs,
    /// interrupt waiting subscribers cleanly, wait for active worker threads to finish, and
    /// release all durable verification leases.
    pub fn shutdown(&self) {
        let mut to_interrupt = Vec::new();
        {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.shutting_down = true;
            guard.active_by_key.clear();
            while let Some(entry) = guard.queue.pop_front() {
                guard.decrement_queued_counts(&entry.job.store_key, &entry.job.actor_id);
                guard.live_jobs.remove(&entry.job.id);
                guard.interrupted_jobs_total = guard.interrupted_jobs_total.saturating_add(1);
                to_interrupt.push(entry.job);
            }
            let running: Vec<Arc<SharedJob>> = guard.live_jobs.values().cloned().collect();
            for job in running {
                guard.interrupted_jobs_total = guard.interrupted_jobs_total.saturating_add(1);
                to_interrupt.push(job);
            }
        }
        for job in to_interrupt {
            job.cancel.cancel();
            let mut st = job
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !matches!(st.phase, JobPhase::Completed(_)) {
                st.phase = JobPhase::Completed(Box::new(Err(
                    SharedVerificationError::Interrupted(
                        "Verification job interrupted by service shutdown or restart".to_owned(),
                    ),
                )));
            }
            job.cv.notify_all();
        }
        let handles = {
            let mut workers = self
                .workers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *workers)
        };
        for handle in handles {
            let _ = handle.join();
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.durable_leases.clear();
        guard.live_jobs.clear();
        guard.persist_leases();
    }

    /// Simulate an abrupt crash for restart-recovery tests: interrupt waiting subscribers and
    /// cancel in-process workers while leaving the persisted durable leases file intact on disk
    /// so the next service epoch exercises stale-lease recovery.
    pub fn simulate_crash_leaving_stale_leases(&self) {
        let (lease_path, snapshot_leases, to_interrupt) = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.shutting_down = true;
            guard.active_by_key.clear();
            let mut to_interrupt = Vec::new();
            while let Some(entry) = guard.queue.pop_front() {
                guard.decrement_queued_counts(&entry.job.store_key, &entry.job.actor_id);
                guard.live_jobs.remove(&entry.job.id);
                to_interrupt.push(entry.job);
            }
            for job in guard.live_jobs.values() {
                to_interrupt.push(Arc::clone(job));
            }
            let leases: Vec<VerificationLeaseRecord> =
                guard.durable_leases.values().cloned().collect();
            (guard.config.lease_store_path.clone(), leases, to_interrupt)
        };
        for job in to_interrupt {
            job.cancel.cancel();
            let mut st = job
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !matches!(st.phase, JobPhase::Completed(_)) {
                st.phase = JobPhase::Completed(Box::new(Err(
                    SharedVerificationError::Interrupted(
                        "Verification job interrupted by simulated service crash".to_owned(),
                    ),
                )));
            }
            job.cv.notify_all();
        }
        let handles = {
            let mut workers = self
                .workers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *workers)
        };
        for handle in handles {
            let _ = handle.join();
        }
        if let Some(path) = lease_path {
            let file = VerificationLeaseFile {
                schema_version: VERIFICATION_LEASES_SCHEMA_VERSION,
                leases: snapshot_leases,
            };
            if let Ok(bytes) = serde_json::to_vec_pretty(&file) {
                let _ = write_private(&path, &bytes, true);
            }
        }
    }

    /// Execute or join a verification job under `sub_ctx`.
    ///
    /// - Always authorizes the caller before admission AND again before delivering any result.
    /// - Coalesces onto an existing compatible in-flight job when `coalesce_key` is `Some`
    ///   and an identical live job exists in the same trust scope.
    /// - Tracks this subscriber independently so cancelling `sub_ctx.cancel` wakes only this
    ///   subscriber unless it was the final active subscriber.
    pub fn execute_or_join<F>(
        self: &Arc<Self>,
        sub_ctx: &VerificationSubscriberContext,
        coalesce_key: Option<SharedVerificationKey>,
        work: F,
    ) -> Result<VerificationResult, SharedVerificationError>
    where
        F: FnOnce(CancelFlag) -> VerificationResult + Send + 'static,
    {
        (sub_ctx.delivery_authorizer)()?;
        if sub_ctx.cancel.is_cancelled() {
            return Err(SharedVerificationError::Cancelled(
                "Verification subscriber cancelled before admission".to_owned(),
            ));
        }

        let (job, coalesced) = self.admit_or_coalesce(sub_ctx, coalesce_key, Box::new(work))?;

        let weak_job: Weak<SharedJob> = Arc::downgrade(&job);
        sub_ctx.cancel.register_listener(Arc::new(move || {
            if let Some(j) = weak_job.upgrade() {
                let _g = j
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                j.cv.notify_all();
            }
        }));

        let wait_timeout = {
            let guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Duration::from_millis(guard.config.queue_wait_timeout_ms.max(100))
        };
        let deadline = Instant::now() + wait_timeout;
        let poll_slice = Duration::from_millis(25);

        let raw_outcome = {
            let mut st = job
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            loop {
                if sub_ctx.cancel.is_cancelled() {
                    st.active_subscribers = st.active_subscribers.saturating_sub(1);
                    let last_sub = st.active_subscribers == 0;
                    drop(st);
                    self.record_subscriber_cancellation(&job, last_sub);
                    return Err(SharedVerificationError::Cancelled(
                        "Verification subscriber cancelled".to_owned(),
                    ));
                }
                if let JobPhase::Completed(ref outcome) = st.phase {
                    let cloned = (**outcome).clone();
                    st.active_subscribers = st.active_subscribers.saturating_sub(1);
                    break cloned;
                }
                if matches!(st.phase, JobPhase::Queued) && Instant::now() >= deadline {
                    st.active_subscribers = st.active_subscribers.saturating_sub(1);
                    let last_sub = st.active_subscribers == 0;
                    drop(st);
                    self.record_subscriber_cancellation(&job, last_sub);
                    return Err(SharedVerificationError::ResourceLimit(
                        "Verification job timed out waiting for a worker slot".to_owned(),
                    ));
                }
                let (next_st, _) = job
                    .cv
                    .wait_timeout(st, poll_slice)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                st = next_st;
            }
        };

        if sub_ctx.cancel.is_cancelled() {
            return Err(SharedVerificationError::Cancelled(
                "Verification subscriber cancelled before delivery".to_owned(),
            ));
        }

        if let Err(err) = (sub_ctx.delivery_authorizer)() {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.revoked_deliveries_total = guard.revoked_deliveries_total.saturating_add(1);
            return Err(err);
        }

        let mut result = raw_outcome?;

        let invalidated_reason = job
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .invalidated_reason
            .clone();
        if let Some(reason) = invalidated_reason {
            return Err(SharedVerificationError::Invalidated(reason));
        }

        let expected_epoch = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .service_epoch;
        if job.service_epoch != expected_epoch {
            return Err(SharedVerificationError::Interrupted(
                "Verification job belonged to a superseded service epoch".to_owned(),
            ));
        }

        result.ok =
            result.ok && result.type_errors.is_empty() && result.witness_results.iter().all(|w| w.passed);

        if coalesced {
            result.timings.evidence.record(EvidenceDecision {
                check_id: "shared_verification_job".to_owned(),
                class: CheckDeterminismClass::Deterministic,
                outcome: EvidenceOutcome::Reused,
                reason: if result.ok {
                    EvidenceReason::CacheHitFull
                } else {
                    EvidenceReason::CacheHitNegative
                },
                actual_executed: false,
                detail: Some(format!("coalesced_job_id={}", job.id)),
            });
        }

        Ok(result)
    }

    fn admit_or_coalesce(
        self: &Arc<Self>,
        sub_ctx: &VerificationSubscriberContext,
        coalesce_key: Option<SharedVerificationKey>,
        work: VerificationWorkFn,
    ) -> Result<(Arc<SharedJob>, bool), SharedVerificationError> {
        let mut spawn_ready: Vec<Arc<SharedJob>> = Vec::new();
        let result = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.shutting_down {
                return Err(SharedVerificationError::Interrupted(
                    "Per-user service verification coordinator is shutting down".to_owned(),
                ));
            }

            if let Some(ref key) = coalesce_key {
                if let Some(existing) = guard.active_by_key.get(key).cloned() {
                    let mut st = existing
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if matches!(st.phase, JobPhase::Queued | JobPhase::Running)
                        && st.invalidated_reason.is_none()
                        && !existing.cancel.is_cancelled()
                    {
                        if st.active_subscribers >= guard.config.max_subscribers_per_job.max(1) {
                            guard.rejected_queue_full_total =
                                guard.rejected_queue_full_total.saturating_add(1);
                            return Err(SharedVerificationError::ResourceLimit(format!(
                                "Shared verification job reached subscriber cap ({})",
                                guard.config.max_subscribers_per_job.max(1)
                            )));
                        }
                        st.active_subscribers = st.active_subscribers.saturating_add(1);
                        if sub_ctx.priority.rank() < st.priority.rank() {
                            st.priority = sub_ctx.priority;
                        }
                        drop(st);
                        guard.coalesced_hits_total = guard.coalesced_hits_total.saturating_add(1);
                        let sc = guard
                            .scope_counters
                            .entry((
                                sub_ctx.store_key.clone(),
                                sub_ctx.worker_scope.trust_boundary_digest.clone(),
                            ))
                            .or_default();
                        sc.coalesced_hits = sc.coalesced_hits.saturating_add(1);
                        return Ok((existing, true));
                    }
                }
            }

            let store_queued = guard
                .queued_per_store
                .get(&sub_ctx.store_key)
                .copied()
                .unwrap_or(0);
            let actor_key = (sub_ctx.store_key.clone(), sub_ctx.actor_id.clone());
            let actor_queued = guard.queued_per_actor.get(&actor_key).copied().unwrap_or(0);
            if guard.active_workers >= guard.config.max_workers.max(1) {
                if guard.queue.len() >= guard.config.max_queued_jobs {
                    guard.rejected_queue_full_total =
                        guard.rejected_queue_full_total.saturating_add(1);
                    return Err(SharedVerificationError::ResourceLimit(format!(
                        "Verification job queue is full (maxQueuedJobs={})",
                        guard.config.max_queued_jobs
                    )));
                }
                if store_queued >= guard.config.max_per_workspace_queued.max(1) {
                    guard.rejected_queue_full_total =
                        guard.rejected_queue_full_total.saturating_add(1);
                    return Err(SharedVerificationError::ResourceLimit(format!(
                        "Per-workspace verification queue is full (maxPerWorkspaceQueued={})",
                        guard.config.max_per_workspace_queued.max(1)
                    )));
                }
                if actor_queued >= guard.config.max_per_actor_queued.max(1) {
                    guard.rejected_queue_full_total =
                        guard.rejected_queue_full_total.saturating_add(1);
                    return Err(SharedVerificationError::ResourceLimit(format!(
                        "Per-actor verification queue is full (maxPerActorQueued={})",
                        guard.config.max_per_actor_queued.max(1)
                    )));
                }
            }

            let job_id = guard.next_job_id;
            guard.next_job_id = guard.next_job_id.saturating_add(1);
            let job = Arc::new(SharedJob {
                id: job_id,
                coalesce_key: coalesce_key.clone(),
                store_key: sub_ctx.store_key.clone(),
                workspace_id: sub_ctx.workspace_id.clone(),
                actor_id: sub_ctx.actor_id.clone(),
                trust_scope_digest: sub_ctx.worker_scope.trust_boundary_digest.clone(),
                worker_scope: sub_ctx.worker_scope.clone(),
                service_epoch: guard.service_epoch,
                cancel: SubscriberCancelSignal::new(),
                state: Mutex::new(SharedJobState {
                    phase: JobPhase::Queued,
                    active_subscribers: 1,
                    invalidated_reason: None,
                    priority: sub_ctx.priority,
                }),
                cv: Condvar::new(),
                work: Mutex::new(Some(work)),
                resource_acquirer: sub_ctx.resource_acquirer.clone(),
            });

            if let Some(key) = coalesce_key {
                guard.active_by_key.insert(key, Arc::clone(&job));
            } else {
                guard.uncoalesceable_jobs_total =
                    guard.uncoalesceable_jobs_total.saturating_add(1);
            }
            guard.live_jobs.insert(job_id, Arc::clone(&job));
            guard.queue.push_back(QueuedJobEntry {
                job: Arc::clone(&job),
                skipped_rounds: 0,
            });
            *guard
                .queued_per_store
                .entry(sub_ctx.store_key.clone())
                .or_insert(0) += 1;
            *guard.queued_per_actor.entry(actor_key).or_insert(0) += 1;

            while let Some(next_job) = guard.select_next_queued_job() {
                spawn_ready.push(next_job);
            }
            Ok((job, false))
        };

        for ready in spawn_ready {
            self.spawn_worker(&ready);
        }
        result
    }

    fn record_subscriber_cancellation(self: &Arc<Self>, job: &Arc<SharedJob>, last_subscriber: bool) {
        let mut removed_from_queue = false;
        {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.cancelled_subscribers_total =
                guard.cancelled_subscribers_total.saturating_add(1);
            let sc = guard
                .scope_counters
                .entry((job.store_key.clone(), job.trust_scope_digest.clone()))
                .or_default();
            sc.cancelled_subscribers = sc.cancelled_subscribers.saturating_add(1);
            if last_subscriber {
                guard.cancelled_jobs_total = guard.cancelled_jobs_total.saturating_add(1);
                if let Some(ref key) = job.coalesce_key {
                    if guard
                        .active_by_key
                        .get(key)
                        .is_some_and(|existing| existing.id == job.id)
                    {
                        guard.active_by_key.remove(key);
                    }
                }
                if let Some(pos) = guard.queue.iter().position(|e| e.job.id == job.id) {
                    guard.queue.remove(pos);
                    guard.decrement_queued_counts(&job.store_key, &job.actor_id);
                    guard.live_jobs.remove(&job.id);
                    removed_from_queue = true;
                }
            }
        }
        if last_subscriber {
            job.cancel.cancel();
            if removed_from_queue {
                let mut st = job
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                st.phase = JobPhase::Completed(Box::new(Err(
                    SharedVerificationError::Cancelled(
                        "All verification subscribers cancelled".to_owned(),
                    ),
                )));
                job.cv.notify_all();
            }
            self.pump_queue();
        }
    }

    fn pump_queue(self: &Arc<Self>) {
        let mut spawn_ready = Vec::new();
        {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while let Some(next_job) = guard.select_next_queued_job() {
                spawn_ready.push(next_job);
            }
        }
        for ready in spawn_ready {
            self.spawn_worker(&ready);
        }
    }

    fn spawn_worker(self: &Arc<Self>, job: &Arc<SharedJob>) {
        {
            let mut st = job
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if matches!(st.phase, JobPhase::Queued) {
                st.phase = JobPhase::Running;
            }
        }
        let coordinator = Arc::clone(self);
        let job_for_thread = Arc::clone(job);
        let thread_name = format!("ket-verify-{}", job.id);
        let spawned = thread::Builder::new().name(thread_name).spawn(move || {
            coordinator.run_worker_job(&job_for_thread);
        });
        match spawned {
            Ok(handle) => {
                let mut workers = self
                    .workers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                workers.retain(|h| !h.is_finished());
                workers.push(handle);
            }
            Err(err) => {
                self.finish_worker_job(
                    job,
                    Err(SharedVerificationError::WorkerFailed(format!(
                        "Failed to spawn verification worker thread: {err}"
                    ))),
                );
            }
        }
    }

    fn run_worker_job(self: &Arc<Self>, job: &Arc<SharedJob>) {
        let _service_guard = enter_service_worker_thread();
        let _scope_guard = enter_worker_scope(job.worker_scope.clone());

        let acquired_resources = match job.resource_acquirer.as_ref() {
            Some(acquirer) => match acquirer(&job.cancel) {
                Ok(res) => Some(res),
                Err(err) => {
                    self.finish_worker_job(job, Err(err));
                    return;
                }
            },
            None => None,
        };

        if job.cancel.is_cancelled() {
            drop(acquired_resources);
            self.finish_worker_job(
                job,
                Err(SharedVerificationError::Cancelled(
                    "Verification job cancelled before execution".to_owned(),
                )),
            );
            return;
        }

        let work = job
            .work
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let outcome = match work {
            Some(work_fn) => match catch_unwind(AssertUnwindSafe(|| work_fn(job.cancel.flag()))) {
                Ok(res) => {
                    if job.cancel.is_cancelled() {
                        Err(SharedVerificationError::Cancelled(
                            "Verification job cancelled during execution".to_owned(),
                        ))
                    } else {
                        Ok(res)
                    }
                }
                Err(panic_payload) => {
                    let msg = panic_payload
                        .downcast_ref::<&str>()
                        .map(|s| (*s).to_owned())
                        .or_else(|| panic_payload.downcast_ref::<String>().cloned())
                        .unwrap_or_else(|| "unknown panic".to_owned());
                    Err(SharedVerificationError::WorkerFailed(format!(
                        "Verification worker failed unexpectedly: {msg}"
                    )))
                }
            },
            None => Err(SharedVerificationError::WorkerFailed(
                "Verification job closure was missing".to_owned(),
            )),
        };

        drop(acquired_resources);
        self.finish_worker_job(job, outcome);
    }

    fn finish_worker_job(
        self: &Arc<Self>,
        job: &Arc<SharedJob>,
        outcome: Result<VerificationResult, SharedVerificationError>,
    ) {
        let is_worker_failure = matches!(outcome, Err(SharedVerificationError::WorkerFailed(_)));
        {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(ref key) = job.coalesce_key {
                if guard
                    .active_by_key
                    .get(key)
                    .is_some_and(|existing| existing.id == job.id)
                {
                    guard.active_by_key.remove(key);
                }
            }
            guard.live_jobs.remove(&job.id);
            guard.durable_leases.remove(&job.id);
            guard.active_workers = guard.active_workers.saturating_sub(1);
            if let Some(c) = guard.active_workers_per_store.get_mut(&job.store_key) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    guard.active_workers_per_store.remove(&job.store_key);
                }
            }
            guard.executed_jobs_total = guard.executed_jobs_total.saturating_add(1);
            if is_worker_failure {
                guard.worker_failures_total = guard.worker_failures_total.saturating_add(1);
            }
            let sc = guard
                .scope_counters
                .entry((job.store_key.clone(), job.trust_scope_digest.clone()))
                .or_default();
            sc.executed_jobs = sc.executed_jobs.saturating_add(1);
            if is_worker_failure {
                sc.worker_failures = sc.worker_failures.saturating_add(1);
            }
            guard.persist_leases();
        }
        {
            let mut st = job
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !matches!(st.phase, JobPhase::Completed(_)) {
                st.phase = if let Some(ref reason) = st.invalidated_reason {
                    JobPhase::Completed(Box::new(Err(SharedVerificationError::Invalidated(
                        reason.clone(),
                    ))))
                } else {
                    JobPhase::Completed(Box::new(outcome))
                };
            }
            job.cv.notify_all();
        }
        self.pump_queue();
    }
}

fn recover_stale_leases(path: &Path, current_service_id: &str, current_epoch: u64) -> u64 {
    let Ok(bytes) = fs::read(path) else {
        return 0;
    };
    let Ok(parsed) = serde_json::from_slice::<VerificationLeaseFile>(&bytes) else {
        let _ = fs::remove_file(path);
        return 0;
    };
    let stale = parsed
        .leases
        .iter()
        .filter(|lease| {
            lease.service_id != current_service_id || lease.service_epoch < current_epoch
        })
        .count() as u64;
    stale
}
