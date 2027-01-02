//! Isolation-scoped worker pooling, event-driven idle retirement, revocation purging,
//! and structural diagnostics for language and evidence worker processes (`#412`).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::fmt;
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

/// Default idle retirement timeout for external language workers (seconds).
pub const DEFAULT_WORKER_IDLE_SECS: u64 = 10;
/// Default maximum total live workers across all isolation scopes in one service process.
pub const DEFAULT_MAX_LIVE_WORKERS: usize = 8;
/// Default maximum idle parked workers retained across all isolation scopes.
pub const DEFAULT_MAX_IDLE_WORKERS: usize = 4;
/// Default maximum simultaneous workers per `(plugin, isolation scope)`.
pub const DEFAULT_MAX_WORKERS_PER_SCOPE: usize = 2;
/// Default bounded wait when all live worker slots are busy before failing with backpressure.
pub const DEFAULT_WORKER_ACQUIRE_TIMEOUT_SECS: u64 = 30;
/// Fallback per-worker memory attribution (24 MiB) when OS process RSS/PSS is unavailable.
pub const DEFAULT_ESTIMATED_BYTES_PER_WORKER: u64 = 24 * 1024 * 1024;

/// Isolation boundary governing whether a warm worker process may be reused.
///
/// Workers are reused ONLY when `(plugin_id, sandbox_policy, WorkerIsolationScope)` match
/// identically. Different repositories, different actors, or changed/revoked capability
/// policies produce distinct scopes and never share worker processes or cached bind graphs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkerIsolationScope {
    /// Canonical store key (or `"standalone"` when running outside a multi-repo host).
    pub store_key: String,
    /// Stable genesis workspace identifier (`ket-ws-v1:...` or `"standalone"`).
    pub workspace_id: String,
    /// Authenticated caller actor identifier (`"standalone"` in single-user CLI mode).
    pub actor_id: String,
    /// Credential binding digest (agent certificate SHA-256 or human public-key SHA-256).
    pub credential_digest: String,
    /// Domain-separated SHA-256 digest binding store, workspace, actor, authority kind,
    /// credential identity/scope, and effective capability policy fingerprint.
    pub trust_boundary_digest: String,
}

impl WorkerIsolationScope {
    /// Default scope for standalone CLI or single-repository execution.
    pub fn standalone() -> Self {
        Self {
            store_key: "standalone".to_owned(),
            workspace_id: "standalone".to_owned(),
            actor_id: "standalone".to_owned(),
            credential_digest: "standalone".to_owned(),
            trust_boundary_digest: "standalone".to_owned(),
        }
    }

    /// Construct a strict multi-repository, authorization-scoped worker isolation boundary
    /// covering credential identity/narrowing/rotation and effective capability policy.
    pub fn new(
        store_key: impl Into<String>,
        workspace_id: impl Into<String>,
        actor_id: impl Into<String>,
        authority_kind: &str,
        policy_fingerprint: &str,
        credential_digest: impl Into<String>,
    ) -> Self {
        let store_key = store_key.into();
        let workspace_id = workspace_id.into();
        let actor_id = actor_id.into();
        let credential_digest = credential_digest.into();
        let trust_boundary_digest = compute_trust_boundary_digest(
            &store_key,
            &workspace_id,
            &actor_id,
            authority_kind,
            policy_fingerprint,
            &credential_digest,
        );
        Self {
            store_key,
            workspace_id,
            actor_id,
            credential_digest,
            trust_boundary_digest,
        }
    }

    /// Return `true` when this is the default standalone scope.
    pub fn is_standalone(&self) -> bool {
        self.trust_boundary_digest == "standalone"
    }

    /// Return `true` if this scope belongs to `store_key`.
    pub fn matches_store(&self, store_key: &str) -> bool {
        self.store_key == store_key
    }

    /// Return `true` if this scope belongs to `(store_key, actor_id)`.
    pub fn matches_actor(&self, store_key: &str, actor_id: &str) -> bool {
        self.store_key == store_key && self.actor_id == actor_id
    }
}

/// Compute a deterministic SHA-256 trust-boundary digest binding store, workspace, actor,
/// authority kind, credential digest (cert or public key), and effective policy fingerprint.
pub fn compute_trust_boundary_digest(
    store_key: &str,
    workspace_id: &str,
    actor_id: &str,
    authority_kind: &str,
    policy_fingerprint: &str,
    credential_digest: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"ket-worker-trust-boundary-v2:");
    hasher.update(store_key.as_bytes());
    hasher.update([0]);
    hasher.update(workspace_id.as_bytes());
    hasher.update([0]);
    hasher.update(actor_id.as_bytes());
    hasher.update([0]);
    hasher.update(authority_kind.as_bytes());
    hasher.update([0]);
    hasher.update(policy_fingerprint.as_bytes());
    hasher.update([0]);
    hasher.update(credential_digest.as_bytes());
    hex::encode(hasher.finalize())
}

thread_local! {
    static ACTIVE_WORKER_SCOPES: RefCell<Vec<WorkerIsolationScope>> = const { RefCell::new(Vec::new()) };
    static SERVICE_WORKER_THREAD: Cell<bool> = const { Cell::new(false) };
}

/// Permanently mark the current OS thread as a multi-repository service worker thread.
///
/// Threads marked with this flag MUST enter a non-standalone [`WorkerIsolationScope`] before
/// spawning or reusing any language worker; falling back to the shared standalone scope fails
/// closed.
pub fn mark_service_worker_thread() {
    SERVICE_WORKER_THREAD.set(true);
}

/// Return `true` when the current thread is marked as a multi-repository service worker thread.
pub fn is_service_worker_thread() -> bool {
    SERVICE_WORKER_THREAD.get()
}

/// RAII guard marking the current thread as a service worker thread and restoring the previous
/// setting on drop.
#[derive(Debug)]
pub struct ServiceWorkerThreadGuard {
    prev: bool,
    _not_send: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl Drop for ServiceWorkerThreadGuard {
    fn drop(&mut self) {
        SERVICE_WORKER_THREAD.set(self.prev);
    }
}

/// Mark the current thread as requiring an explicit non-standalone [`WorkerIsolationScope`]
/// for the lifetime of the returned guard.
pub fn enter_service_worker_thread() -> ServiceWorkerThreadGuard {
    let prev = SERVICE_WORKER_THREAD.replace(true);
    ServiceWorkerThreadGuard {
        prev,
        _not_send: std::marker::PhantomData,
    }
}

/// RAII guard binding the current thread's language and verification worker calls to a
/// specific [`WorkerIsolationScope`].
#[derive(Debug)]
pub struct WorkerScopeGuard {
    depth: usize,
    _not_send: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl Drop for WorkerScopeGuard {
    fn drop(&mut self) {
        ACTIVE_WORKER_SCOPES.with_borrow_mut(|stack| {
            stack.truncate(self.depth);
        });
    }
}

/// Enter `scope` for the duration of the returned [`WorkerScopeGuard`].
pub fn enter_worker_scope(scope: WorkerIsolationScope) -> WorkerScopeGuard {
    let depth = ACTIVE_WORKER_SCOPES.with_borrow_mut(|stack| {
        let prev = stack.len();
        stack.push(scope);
        prev
    });
    WorkerScopeGuard {
        depth,
        _not_send: std::marker::PhantomData,
    }
}

/// Return the currently active thread-local [`WorkerIsolationScope`], defaulting to
/// [`WorkerIsolationScope::standalone`] when outside a service worker thread.
pub fn current_worker_scope() -> WorkerIsolationScope {
    ACTIVE_WORKER_SCOPES.with_borrow(|stack| {
        stack
            .last()
            .cloned()
            .unwrap_or_else(WorkerIsolationScope::standalone)
    })
}

/// Return the active thread-local [`WorkerIsolationScope`], failing closed if a multi-repository
/// service worker thread attempts to fall back to the shared standalone scope.
pub fn current_worker_scope_checked() -> Result<WorkerIsolationScope, String> {
    let explicit = ACTIVE_WORKER_SCOPES.with_borrow(|stack| stack.last().cloned());
    match explicit {
        Some(scope) if !scope.is_standalone() => Ok(scope),
        Some(_) if is_service_worker_thread() => Err(
            "Refusing to use shared standalone worker scope inside a multi-repository service worker thread"
                .to_owned(),
        ),
        Some(scope) => Ok(scope),
        None if is_service_worker_thread() => Err(
            "Refusing fallback to shared standalone worker scope inside a multi-repository service worker thread"
                .to_owned(),
        ),
        None => Ok(WorkerIsolationScope::standalone()),
    }
}

/// Global policy bounding live/idle external workers across all isolation scopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkerPoolPolicy {
    /// Hard cap on total live workers (active + idle) across the service process.
    pub max_live_workers: usize,
    /// Cap on parked idle workers retained warm across all scopes.
    pub max_idle_workers: usize,
    /// Maximum simultaneous workers permitted for a single `(plugin, isolation scope)`.
    pub max_workers_per_scope: usize,
    /// Optional explicit idle timeout override (falls back to `KET_WORKER_IDLE_TIMEOUT_SECS` or 10s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout_ms: Option<u64>,
    /// Maximum wait when all live worker slots are actively busy before failing closed.
    pub acquire_wait_timeout_ms: u64,
    /// Fallback per-worker memory attribution when OS RSS/PSS is unavailable.
    pub estimated_bytes_per_worker: u64,
}

impl Default for WorkerPoolPolicy {
    fn default() -> Self {
        Self {
            max_live_workers: DEFAULT_MAX_LIVE_WORKERS,
            max_idle_workers: DEFAULT_MAX_IDLE_WORKERS,
            max_workers_per_scope: DEFAULT_MAX_WORKERS_PER_SCOPE,
            idle_timeout_ms: None,
            acquire_wait_timeout_ms: DEFAULT_WORKER_ACQUIRE_TIMEOUT_SECS * 1000,
            estimated_bytes_per_worker: DEFAULT_ESTIMATED_BYTES_PER_WORKER,
        }
    }
}

impl WorkerPoolPolicy {
    /// Effective idle worker retirement timeout honoring explicit policy override or
    /// `KET_WORKER_IDLE_TIMEOUT_SECS`.
    pub fn effective_idle_timeout(&self) -> Duration {
        if let Some(ms) = self.idle_timeout_ms {
            return Duration::from_millis(ms);
        }
        std::env::var("KET_WORKER_IDLE_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map_or_else(
                || Duration::from_secs(DEFAULT_WORKER_IDLE_SECS),
                Duration::from_secs,
            )
    }

    /// Effective bounded wait duration when all worker slots are actively busy.
    pub const fn acquire_wait_timeout(&self) -> Duration {
        Duration::from_millis(self.acquire_wait_timeout_ms)
    }
}

/// Structural reason a pooled worker was retired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerRetireReason {
    IdleTimeout,
    Pressure,
    CapacityEviction,
    StoreUnload,
    Revocation,
    Crash,
    Explicit,
}

/// Structural, source-free snapshot of a single live worker tracked by a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveWorkerSnapshot {
    pub plugin_id: String,
    pub store_key: String,
    pub trust_boundary_digest: String,
    pub pid: Option<u32>,
    pub active: bool,
    pub reuse_count: u64,
    pub last_used: Instant,
    pub measured_bytes: Option<u64>,
}

/// Structural, source-free process-wide worker pool telemetry for service diagnostics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkerPoolTelemetry {
    pub live_workers: usize,
    pub active_workers: usize,
    pub idle_workers: usize,
    #[serde(default)]
    pub in_flight_spawns: usize,
    #[serde(default)]
    pub reserved_live_workers: usize,
    #[serde(default)]
    pub peak_reserved_live_workers: usize,
    pub max_live_workers: usize,
    pub max_idle_workers: usize,
    pub active_scopes: usize,
    pub estimated_worker_bytes: u64,
    pub spawned_total: u64,
    #[serde(default)]
    pub failed_spawns_total: u64,
    pub reused_total: u64,
    pub retired_idle_total: u64,
    pub retired_pressure_total: u64,
    pub retired_eviction_total: u64,
    pub retired_revocation_total: u64,
    pub retired_store_unload_total: u64,
    pub crashed_total: u64,
    pub scope_misses_total: u64,
    pub wait_timeouts_total: u64,
    pub reaper_wakeups_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_idle_retire_ms: Option<u64>,
}

/// Strictly caller-scoped structural worker diagnostics for one authorized repository and
/// trust boundary (never discloses sibling stores or other actors).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopedWorkerDiagnostics {
    pub store_live_workers: usize,
    pub store_active_workers: usize,
    pub store_idle_workers: usize,
    pub caller_scope_live_workers: usize,
    pub caller_scope_active_workers: usize,
    pub caller_scope_idle_workers: usize,
    pub caller_scope_reuse_count: u64,
    pub caller_scope_estimated_bytes: u64,
}

pub(crate) trait ManagedWorkerSession: Send + Sync + fmt::Debug {
    fn retire_all_idle(&self) -> usize;
    fn retire_store(&self, store_key: &str) -> usize;
    fn retire_actor(&self, store_key: &str, actor_id: &str) -> usize;
    fn retire_trust_boundary(&self, trust_boundary_digest: &str) -> usize;
    fn retire_expired_idle(&self, now: Instant, idle_timeout: Duration) -> usize;
    fn oldest_idle_instant(&self) -> Option<Instant>;
    fn retire_oldest_idle_one(&self) -> bool;
    fn next_idle_deadline(&self, now: Instant, idle_timeout: Duration) -> Option<Duration>;
    fn snapshot_live_workers(&self) -> Vec<LiveWorkerSnapshot>;
}

/// Callback invoked whenever worker pool idle deadlines change (for event-driven service waits).
pub type WorkerLifecycleNotifier = Arc<dyn Fn() + Send + Sync>;

#[derive(Default)]
struct PoolStats {
    policy: WorkerPoolPolicy,
    reserved_live_workers: usize,
    in_flight_spawns: usize,
    peak_reserved_live_workers: usize,
    spawned_total: u64,
    failed_spawns_total: u64,
    reused_total: u64,
    retired_idle_total: u64,
    retired_pressure_total: u64,
    retired_eviction_total: u64,
    retired_revocation_total: u64,
    retired_store_unload_total: u64,
    crashed_total: u64,
    scope_misses_total: u64,
    wait_timeouts_total: u64,
    reaper_wakeups_total: u64,
    wake_generation: u64,
    reaper_started: bool,
    notifiers: Vec<WorkerLifecycleNotifier>,
}

/// RAII reservation held while a new worker process is staging, spawning, and registering.
///
/// If dropped without calling [`Self::commit`] (due to spawn failure, cancellation, or panic),
/// atomically releases the reserved live-worker slot and wakes waiting callers.
pub(crate) struct SpawnSlotGuard {
    pool: Arc<WorkerPoolCoordinator>,
    committed: bool,
}

impl fmt::Debug for SpawnSlotGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpawnSlotGuard")
            .field("committed", &self.committed)
            .finish_non_exhaustive()
    }
}

impl SpawnSlotGuard {
    /// Convert this in-flight spawn reservation into a [`LiveWorkerSlotGuard`] owned by the
    /// live worker process for its entire lifetime.
    pub(crate) fn commit(mut self) -> LiveWorkerSlotGuard {
        self.committed = true;
        let mut guard = self
            .pool
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.in_flight_spawns = guard.in_flight_spawns.saturating_sub(1);
        guard.wake_generation = guard.wake_generation.saturating_add(1);
        self.pool.cv.notify_all();
        drop(guard);
        LiveWorkerSlotGuard {
            pool: Arc::clone(&self.pool),
        }
    }
}

impl Drop for SpawnSlotGuard {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let mut guard = self
            .pool
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.in_flight_spawns = guard.in_flight_spawns.saturating_sub(1);
        guard.reserved_live_workers = guard.reserved_live_workers.saturating_sub(1);
        guard.failed_spawns_total = guard.failed_spawns_total.saturating_add(1);
        guard.wake_generation = guard.wake_generation.saturating_add(1);
        self.pool.cv.notify_all();
    }
}

/// RAII live-worker slot guard owned by each running worker process.
///
/// Must be declared after the child process handle in `Worker` so the child process exits
/// before the slot is released back to the global pool.
pub(crate) struct LiveWorkerSlotGuard {
    pool: Arc<WorkerPoolCoordinator>,
}

impl fmt::Debug for LiveWorkerSlotGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveWorkerSlotGuard")
            .finish_non_exhaustive()
    }
}

impl Drop for LiveWorkerSlotGuard {
    fn drop(&mut self) {
        let mut guard = self
            .pool
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.reserved_live_workers = guard.reserved_live_workers.saturating_sub(1);
        guard.wake_generation = guard.wake_generation.saturating_add(1);
        self.pool.cv.notify_all();
    }
}

/// Process-wide coordinator enforcing global worker bounds, LRU cross-scope eviction,
/// revocation purging, and zero-polling event-driven idle retirement.
pub(crate) struct WorkerPoolCoordinator {
    sessions: Mutex<Vec<Weak<dyn ManagedWorkerSession>>>,
    state: Mutex<PoolStats>,
    cv: Condvar,
}

impl fmt::Debug for WorkerPoolCoordinator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkerPoolCoordinator")
            .finish_non_exhaustive()
    }
}

static GLOBAL_POOL: OnceLock<Arc<WorkerPoolCoordinator>> = OnceLock::new();

pub(crate) fn global_pool() -> &'static Arc<WorkerPoolCoordinator> {
    GLOBAL_POOL.get_or_init(|| {
        Arc::new(WorkerPoolCoordinator {
            sessions: Mutex::new(Vec::new()),
            state: Mutex::new(PoolStats::default()),
            cv: Condvar::new(),
        })
    })
}

impl WorkerPoolCoordinator {
    pub(crate) fn register_session(&self, session: &Arc<dyn ManagedWorkerSession>) {
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.retain(|w| w.strong_count() > 0);
        if !guard
            .iter()
            .any(|w| w.upgrade().is_some_and(|s| Arc::ptr_eq(&s, session)))
        {
            guard.push(Arc::downgrade(session));
        }
    }

    fn live_sessions(&self) -> Vec<Arc<dyn ManagedWorkerSession>> {
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out = Vec::with_capacity(guard.len());
        guard.retain(|w| {
            if let Some(s) = w.upgrade() {
                out.push(s);
                true
            } else {
                false
            }
        });
        out
    }

    pub(crate) fn policy(&self) -> WorkerPoolPolicy {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .policy
            .clone()
    }

    pub(crate) fn set_policy(&self, policy: WorkerPoolPolicy) {
        let notifiers = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.policy = policy;
            guard.wake_generation = guard.wake_generation.saturating_add(1);
            self.cv.notify_all();
            guard.notifiers.clone()
        };
        for cb in notifiers {
            cb();
        }
    }

    pub(crate) fn register_notifier(&self, notifier: WorkerLifecycleNotifier) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .notifiers
            .push(notifier);
    }

    pub(crate) fn notify_change(&self) {
        let notifiers = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.wake_generation = guard.wake_generation.saturating_add(1);
            self.cv.notify_all();
            guard.notifiers.clone()
        };
        for cb in notifiers {
            cb();
        }
    }

    pub(crate) fn ensure_reaper_started(self: &Arc<Self>) {
        let should_spawn = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.reaper_started {
                false
            } else {
                guard.reaper_started = true;
                true
            }
        };
        if !should_spawn {
            return;
        }
        let pool = Arc::clone(self);
        let _ = std::thread::Builder::new()
            .name("ket-worker-reaper".into())
            .spawn(move || {
                pool.reaper_loop();
            });
    }

    fn reaper_loop(&self) {
        loop {
            let idle_timeout = self.policy().effective_idle_timeout();
            let now = Instant::now();
            let retired = self.retire_expired_idle(now, idle_timeout);
            if retired > 0 {
                self.notify_change();
            }
            let next_deadline = self.next_idle_deadline(Instant::now());
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let observed_gen = guard.wake_generation;
            match next_deadline {
                None => {
                    while guard.wake_generation == observed_gen {
                        guard = self
                            .cv
                            .wait(guard)
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                    }
                    guard.reaper_wakeups_total = guard.reaper_wakeups_total.saturating_add(1);
                }
                Some(wait_dur) => {
                    if !wait_dur.is_zero() {
                        let (next_guard, _) = self
                            .cv
                            .wait_timeout(guard, wait_dur)
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        guard = next_guard;
                        guard.reaper_wakeups_total = guard.reaper_wakeups_total.saturating_add(1);
                    }
                }
            }
        }
    }

    pub(crate) fn record_spawn(&self, scope_miss: bool) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.spawned_total = guard.spawned_total.saturating_add(1);
        if scope_miss {
            guard.scope_misses_total = guard.scope_misses_total.saturating_add(1);
        }
        guard.wake_generation = guard.wake_generation.saturating_add(1);
        self.cv.notify_all();
    }

    pub(crate) fn record_reuse(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.reused_total = guard.reused_total.saturating_add(1);
    }

    pub(crate) fn record_crash(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.crashed_total = guard.crashed_total.saturating_add(1);
        guard.wake_generation = guard.wake_generation.saturating_add(1);
        self.cv.notify_all();
    }

    pub(crate) fn record_retire(&self, count: usize, reason: WorkerRetireReason) {
        if count == 0 {
            return;
        }
        let n = count as u64;
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match reason {
            WorkerRetireReason::IdleTimeout | WorkerRetireReason::Explicit => {
                guard.retired_idle_total = guard.retired_idle_total.saturating_add(n);
            }
            WorkerRetireReason::Pressure => {
                guard.retired_pressure_total = guard.retired_pressure_total.saturating_add(n);
            }
            WorkerRetireReason::CapacityEviction => {
                guard.retired_eviction_total = guard.retired_eviction_total.saturating_add(n);
            }
            WorkerRetireReason::StoreUnload => {
                guard.retired_store_unload_total =
                    guard.retired_store_unload_total.saturating_add(n);
            }
            WorkerRetireReason::Revocation => {
                guard.retired_revocation_total = guard.retired_revocation_total.saturating_add(n);
            }
            WorkerRetireReason::Crash => {
                guard.crashed_total = guard.crashed_total.saturating_add(n);
            }
        }
        guard.wake_generation = guard.wake_generation.saturating_add(1);
        self.cv.notify_all();
    }

    pub(crate) fn count_live_and_idle(&self) -> (usize, usize) {
        let mut live = 0usize;
        let mut idle = 0usize;
        for session in self.live_sessions() {
            for snap in session.snapshot_live_workers() {
                live += 1;
                if !snap.active {
                    idle += 1;
                }
            }
        }
        (live, idle)
    }

    /// Atomically reserve a live-worker slot before staging or spawning a new worker process.
    ///
    /// Enforces `max_live_workers` under `self.state` so concurrent checkouts cannot
    /// oversubscribe the cap, retires LRU idle workers when capacity is occupied by idle
    /// processes, and uses generation-checked `Condvar` waits so wakeups are never missed.
    pub(crate) fn acquire_spawn_slot(self: &Arc<Self>) -> Result<SpawnSlotGuard, String> {
        let initial_policy = self.policy();
        let deadline = Instant::now() + initial_policy.acquire_wait_timeout();
        loop {
            let observed_gen = {
                let mut guard = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let max_live = guard.policy.max_live_workers.max(1);
                if guard.reserved_live_workers < max_live {
                    guard.reserved_live_workers = guard.reserved_live_workers.saturating_add(1);
                    guard.in_flight_spawns = guard.in_flight_spawns.saturating_add(1);
                    if guard.reserved_live_workers > guard.peak_reserved_live_workers {
                        guard.peak_reserved_live_workers = guard.reserved_live_workers;
                    }
                    guard.wake_generation = guard.wake_generation.saturating_add(1);
                    return Ok(SpawnSlotGuard {
                        pool: Arc::clone(self),
                        committed: false,
                    });
                }
                guard.wake_generation
            };

            let evicted = self.retire_lru_idle(1, WorkerRetireReason::CapacityEviction);
            if evicted > 0 {
                continue;
            }

            if crate::is_cancelled() {
                return Err("Worker acquisition cancelled".to_owned());
            }

            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let max_live = guard.policy.max_live_workers.max(1);
            if guard.reserved_live_workers < max_live || guard.wake_generation != observed_gen {
                continue;
            }
            let now = Instant::now();
            if now >= deadline {
                guard.wait_timeouts_total = guard.wait_timeouts_total.saturating_add(1);
                return Err(format!(
                    "Timed out waiting for a language worker slot (max_live_workers={max_live})"
                ));
            }
            let remaining = deadline.saturating_duration_since(now);
            let _ = self
                .cv
                .wait_timeout(guard, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    /// Enforce `policy.max_idle_workers` by retiring globally oldest idle workers across sessions.
    pub(crate) fn enforce_idle_cap(&self) -> usize {
        let max_idle = self.policy().max_idle_workers;
        let (_, idle) = self.count_live_and_idle();
        if idle <= max_idle {
            return 0;
        }
        self.retire_lru_idle(idle - max_idle, WorkerRetireReason::CapacityEviction)
    }

    pub(crate) fn retire_lru_idle(&self, target: usize, reason: WorkerRetireReason) -> usize {
        let mut retired = 0usize;
        while retired < target {
            let sessions = self.live_sessions();
            let mut oldest: Option<(Instant, Arc<dyn ManagedWorkerSession>)> = None;
            for session in sessions {
                if let Some(ts) = session.oldest_idle_instant() {
                    if oldest.as_ref().is_none_or(|(best, _)| ts < *best) {
                        oldest = Some((ts, session));
                    }
                }
            }
            let Some((_, session)) = oldest else {
                break;
            };
            if session.retire_oldest_idle_one() {
                retired += 1;
            } else {
                break;
            }
        }
        self.record_retire(retired, reason);
        retired
    }

    pub(crate) fn retire_all_idle(&self, reason: WorkerRetireReason) -> usize {
        let mut retired = 0usize;
        for session in self.live_sessions() {
            retired = retired.saturating_add(session.retire_all_idle());
        }
        self.record_retire(retired, reason);
        if retired > 0 {
            self.notify_change();
        }
        retired
    }

    pub(crate) fn retire_store(&self, store_key: &str) -> usize {
        let mut retired = 0usize;
        for session in self.live_sessions() {
            retired = retired.saturating_add(session.retire_store(store_key));
        }
        self.record_retire(retired, WorkerRetireReason::StoreUnload);
        if retired > 0 {
            self.notify_change();
        }
        retired
    }

    pub(crate) fn retire_actor(&self, store_key: &str, actor_id: &str) -> usize {
        let mut retired = 0usize;
        for session in self.live_sessions() {
            retired = retired.saturating_add(session.retire_actor(store_key, actor_id));
        }
        self.record_retire(retired, WorkerRetireReason::Revocation);
        if retired > 0 {
            self.notify_change();
        }
        retired
    }

    pub(crate) fn retire_trust_boundary(&self, trust_boundary_digest: &str) -> usize {
        let mut retired = 0usize;
        for session in self.live_sessions() {
            retired = retired.saturating_add(session.retire_trust_boundary(trust_boundary_digest));
        }
        self.record_retire(retired, WorkerRetireReason::Revocation);
        if retired > 0 {
            self.notify_change();
        }
        retired
    }

    pub(crate) fn retire_expired_idle(&self, now: Instant, idle_timeout: Duration) -> usize {
        let mut retired = 0usize;
        for session in self.live_sessions() {
            retired = retired.saturating_add(session.retire_expired_idle(now, idle_timeout));
        }
        self.record_retire(retired, WorkerRetireReason::IdleTimeout);
        retired
    }

    pub(crate) fn next_idle_deadline(&self, now: Instant) -> Option<Duration> {
        let idle_timeout = self.policy().effective_idle_timeout();
        let mut earliest: Option<Duration> = None;
        for session in self.live_sessions() {
            if let Some(d) = session.next_idle_deadline(now, idle_timeout) {
                earliest = Some(earliest.map_or(d, |cur| cur.min(d)));
            }
        }
        earliest
    }

    pub(crate) fn all_snapshots(&self) -> Vec<LiveWorkerSnapshot> {
        let mut out = Vec::new();
        for session in self.live_sessions() {
            out.extend(session.snapshot_live_workers());
        }
        out
    }

    pub(crate) fn telemetry(&self) -> WorkerPoolTelemetry {
        let snapshots = self.all_snapshots();
        let now = Instant::now();
        let next_idle = self.next_idle_deadline(now);
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut active = 0usize;
        let mut idle = 0usize;
        let mut bytes = 0u64;
        let mut scopes = BTreeSet::new();
        for snap in &snapshots {
            if snap.active {
                active += 1;
            } else {
                idle += 1;
            }
            bytes = bytes.saturating_add(
                snap.measured_bytes
                    .unwrap_or(guard.policy.estimated_bytes_per_worker),
            );
            scopes.insert((snap.store_key.as_str(), snap.trust_boundary_digest.as_str()));
        }
        WorkerPoolTelemetry {
            live_workers: snapshots.len(),
            active_workers: active,
            idle_workers: idle,
            in_flight_spawns: guard.in_flight_spawns,
            reserved_live_workers: guard.reserved_live_workers,
            peak_reserved_live_workers: guard.peak_reserved_live_workers,
            max_live_workers: guard.policy.max_live_workers,
            max_idle_workers: guard.policy.max_idle_workers,
            active_scopes: scopes.len(),
            estimated_worker_bytes: bytes,
            spawned_total: guard.spawned_total,
            failed_spawns_total: guard.failed_spawns_total,
            reused_total: guard.reused_total,
            retired_idle_total: guard.retired_idle_total,
            retired_pressure_total: guard.retired_pressure_total,
            retired_eviction_total: guard.retired_eviction_total,
            retired_revocation_total: guard.retired_revocation_total,
            retired_store_unload_total: guard.retired_store_unload_total,
            crashed_total: guard.crashed_total,
            scope_misses_total: guard.scope_misses_total,
            wait_timeouts_total: guard.wait_timeouts_total,
            reaper_wakeups_total: guard.reaper_wakeups_total,
            next_idle_retire_ms: next_idle.map(|d| d.as_millis() as u64),
        }
    }

    pub(crate) fn scoped_diagnostics(
        &self,
        store_key: &str,
        trust_boundary_digest: &str,
    ) -> ScopedWorkerDiagnostics {
        let snapshots = self.all_snapshots();
        let fallback_bytes = self.policy().estimated_bytes_per_worker;
        let mut diag = ScopedWorkerDiagnostics::default();
        for snap in snapshots {
            if snap.store_key != store_key {
                continue;
            }
            diag.store_live_workers += 1;
            if snap.active {
                diag.store_active_workers += 1;
            } else {
                diag.store_idle_workers += 1;
            }
            if snap.trust_boundary_digest == trust_boundary_digest {
                diag.caller_scope_live_workers += 1;
                if snap.active {
                    diag.caller_scope_active_workers += 1;
                } else {
                    diag.caller_scope_idle_workers += 1;
                }
                diag.caller_scope_reuse_count = diag
                    .caller_scope_reuse_count
                    .saturating_add(snap.reuse_count);
                diag.caller_scope_estimated_bytes = diag
                    .caller_scope_estimated_bytes
                    .saturating_add(snap.measured_bytes.unwrap_or(fallback_bytes));
            }
        }
        diag
    }
}

/// Measure deduplicated memory (PSS when available on Linux, otherwise RSS) of a worker child PID.
#[cfg(target_os = "linux")]
pub(crate) fn measure_pid_memory_bytes(pid: u32) -> Option<u64> {
    if let Ok(rollup) = std::fs::read_to_string(format!("/proc/{pid}/smaps_rollup")) {
        let mut rss_kib = None;
        for line in rollup.lines() {
            if let Some(rest) = line.strip_prefix("Pss:") {
                if let Some(kib) = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                {
                    return Some(kib.saturating_mul(1024));
                }
            } else if let Some(rest) = line.strip_prefix("Rss:") {
                rss_kib = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok());
            }
        }
        if let Some(kib) = rss_kib {
            return Some(kib.saturating_mul(1024));
        }
    }
    let statm = std::fs::read_to_string(format!("/proc/{pid}/statm")).ok()?;
    let resident_pages = statm.split_whitespace().nth(1)?.parse::<u64>().ok()?;
    Some(resident_pages.saturating_mul(4096))
}

/// Fallback when OS child RSS measurement is not supported without unsafe FFI.
#[cfg(not(target_os = "linux"))]
pub(crate) const fn measure_pid_memory_bytes(_pid: u32) -> Option<u64> {
    None
}

/// Snapshot the current global worker pool policy.
pub fn worker_pool_policy() -> WorkerPoolPolicy {
    global_pool().policy()
}

/// Update the global worker pool policy at runtime.
pub fn set_worker_pool_policy(policy: WorkerPoolPolicy) {
    global_pool().set_policy(policy);
}

/// Register an event-driven lifecycle wake callback notified when worker idle deadlines change.
pub fn register_worker_lifecycle_notifier(notifier: WorkerLifecycleNotifier) {
    global_pool().register_notifier(notifier);
}

/// Return the earliest duration until any idle worker expires, or `None` when zero idle workers exist.
pub fn next_idle_worker_deadline() -> Option<Duration> {
    global_pool().next_idle_deadline(Instant::now())
}

/// Retire all expired idle workers across every language session immediately.
pub fn retire_expired_idle_workers() -> usize {
    let idle_timeout = global_pool().policy().effective_idle_timeout();
    global_pool().retire_expired_idle(Instant::now(), idle_timeout)
}

/// Retire all currently idle workers across every language session without disturbing busy work.
pub fn retire_all_idle_workers() -> usize {
    global_pool().retire_all_idle(WorkerRetireReason::Explicit)
        + crate::test_runner::retire_all_warm_test_workers()
}

/// Retire up to `count` least-recently-used idle workers under aggregate memory pressure.
pub fn retire_pressure_idle_workers(count: usize) -> usize {
    global_pool().retire_lru_idle(count, WorkerRetireReason::Pressure)
}

/// Retire all idle workers belonging to `store_key` and mark any active workers for that store
/// to terminate immediately upon completion rather than returning to the pool.
pub fn retire_store_workers(store_key: &str) -> usize {
    global_pool().retire_store(store_key)
        + crate::test_runner::retire_warm_test_workers_for_store(store_key)
}

/// Immediately retire all idle workers for `(store_key, actor_id)` and mark any active workers
/// for that actor to terminate on completion (used on revocation or policy downgrade).
pub fn retire_actor_workers(store_key: &str, actor_id: &str) -> usize {
    global_pool().retire_actor(store_key, actor_id)
        + crate::test_runner::retire_warm_test_workers_for_actor(store_key, actor_id)
}

/// Immediately retire all idle workers bound to `trust_boundary_digest` and mark active ones
/// retire-on-return.
pub fn retire_trust_boundary_workers(trust_boundary_digest: &str) -> usize {
    global_pool().retire_trust_boundary(trust_boundary_digest)
}

/// Return process-wide structural worker pool telemetry.
pub fn worker_pool_telemetry() -> WorkerPoolTelemetry {
    global_pool().telemetry()
}

/// Return strictly scoped worker diagnostics for `(store_key, trust_boundary_digest)`.
pub fn scoped_worker_diagnostics(
    store_key: &str,
    trust_boundary_digest: &str,
) -> ScopedWorkerDiagnostics {
    global_pool().scoped_diagnostics(store_key, trust_boundary_digest)
}

/// Return live worker snapshots for deterministic inspection and testing.
pub fn live_worker_snapshots() -> Vec<LiveWorkerSnapshot> {
    global_pool().all_snapshots()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Barrier;
    use std::thread;

    fn test_coordinator(policy: WorkerPoolPolicy) -> Arc<WorkerPoolCoordinator> {
        Arc::new(WorkerPoolCoordinator {
            sessions: Mutex::new(Vec::new()),
            state: Mutex::new(PoolStats {
                policy,
                ..PoolStats::default()
            }),
            cv: Condvar::new(),
        })
    }

    #[test]
    fn parallel_spawn_reservations_never_oversubscribe_cap_one() {
        let pool = test_coordinator(WorkerPoolPolicy {
            max_live_workers: 1,
            max_idle_workers: 1,
            acquire_wait_timeout_ms: 5_000,
            ..WorkerPoolPolicy::default()
        });
        let barrier = Arc::new(Barrier::new(4));
        let active_now = Arc::new(AtomicUsize::new(0));
        let peak_active = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for _ in 0..4 {
            let pool = Arc::clone(&pool);
            let barrier = Arc::clone(&barrier);
            let active_now = Arc::clone(&active_now);
            let peak_active = Arc::clone(&peak_active);
            handles.push(thread::spawn(move || {
                barrier.wait();
                let spawn_guard = pool.acquire_spawn_slot().expect("acquire slot under cap=1");
                let cur = active_now.fetch_add(1, Ordering::SeqCst) + 1;
                peak_active.fetch_max(cur, Ordering::SeqCst);
                assert_eq!(cur, 1, "concurrent spawn reservations oversubscribed cap=1");
                let live_guard = spawn_guard.commit();
                thread::sleep(Duration::from_millis(20));
                active_now.fetch_sub(1, Ordering::SeqCst);
                drop(live_guard);
            }));
        }

        for h in handles {
            h.join().unwrap();
        }
        let tel = pool.telemetry();
        assert_eq!(peak_active.load(Ordering::SeqCst), 1);
        assert_eq!(tel.peak_reserved_live_workers, 1);
        assert_eq!(tel.reserved_live_workers, 0);
        assert_eq!(tel.in_flight_spawns, 0);
    }

    #[test]
    fn failed_spawn_releases_slot_and_wakes_waiter_without_lost_wakeup() {
        let pool = test_coordinator(WorkerPoolPolicy {
            max_live_workers: 1,
            max_idle_workers: 1,
            acquire_wait_timeout_ms: 5_000,
            ..WorkerPoolPolicy::default()
        });

        let failing_slot = pool.acquire_spawn_slot().unwrap();
        assert_eq!(pool.telemetry().in_flight_spawns, 1);
        assert_eq!(pool.telemetry().reserved_live_workers, 1);

        let waiter_pool = Arc::clone(&pool);
        let waiter = thread::spawn(move || {
            let slot = waiter_pool
                .acquire_spawn_slot()
                .expect("waiter must wake after failed spawn");
            let live = slot.commit();
            drop(live);
        });

        thread::sleep(Duration::from_millis(40));
        let t_drop = Instant::now();
        drop(failing_slot);
        waiter.join().unwrap();
        assert!(
            t_drop.elapsed() < Duration::from_secs(2),
            "failed spawn drop must wake waiting checkout immediately"
        );

        let tel = pool.telemetry();
        assert_eq!(tel.failed_spawns_total, 1);
        assert_eq!(tel.reserved_live_workers, 0);
        assert_eq!(tel.in_flight_spawns, 0);
    }

    #[test]
    fn service_worker_thread_forbids_standalone_fallback_and_binds_credential_rotation() {
        let _svc_guard = enter_service_worker_thread();
        assert!(is_service_worker_thread());
        assert!(
            current_worker_scope_checked().is_err(),
            "service worker thread without explicit scope must fail closed"
        );

        let standalone_guard = enter_worker_scope(WorkerIsolationScope::standalone());
        assert!(
            current_worker_scope_checked().is_err(),
            "service worker thread with standalone scope must fail closed"
        );
        drop(standalone_guard);

        let scope_v1 = WorkerIsolationScope::new(
            "local:/repo",
            "ket-ws-v1:abc",
            "agent-1",
            "agent",
            "policy-fp-1",
            "cert-digest-v1",
        );
        let scope_rotated_cert = WorkerIsolationScope::new(
            "local:/repo",
            "ket-ws-v1:abc",
            "agent-1",
            "agent",
            "policy-fp-1",
            "cert-digest-v2",
        );
        let scope_narrowed_policy = WorkerIsolationScope::new(
            "local:/repo",
            "ket-ws-v1:abc",
            "agent-1",
            "agent",
            "policy-fp-2",
            "cert-digest-v1",
        );
        assert_ne!(
            scope_v1.trust_boundary_digest,
            scope_rotated_cert.trust_boundary_digest
        );
        assert_ne!(
            scope_v1.trust_boundary_digest,
            scope_narrowed_policy.trust_boundary_digest
        );

        let _explicit = enter_worker_scope(scope_v1.clone());
        assert_eq!(current_worker_scope_checked().unwrap(), scope_v1);
    }
}
