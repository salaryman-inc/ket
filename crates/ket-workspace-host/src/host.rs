//! Multi-repository workspace host and lifecycle coordinator.
//!
//! Provides canonical store routing, single-flight activation, RAII lease-protected
//! residency, teardown-race safety, `#349` pressure & LRU eviction, and disposable
//! registry management.

use crate::error::HostError;
use crate::identity::{
    discover_local_store, probe_local_store_fingerprint, CanonicalStoreId, DiscoveryResolution,
    DiscoveryTrigger,
};
use crate::lease::{LeaseGuard, LeaseKind, LeaseSummary, LeaseTracker};
use crate::lifecycle::{
    HostEvictionPolicy, LifecycleClock, MemoryPressureSignal, SystemClock, WorkspaceResidencyState,
};
use crate::registry::{DisposableRegistry, RegistryEntry, RegistryLoadStatus, RegistrySnapshot};
use crate::scope::{
    ScopedStoreState, DEFAULT_SCOPED_CACHE_BUDGET_BYTES, DEFAULT_SCOPED_EVENT_BUFFER_CAPACITY,
};
use ket_core::WorkspaceMemoryReport;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Transport-independent runtime contract hosted inside [`WorkspaceHost`].
///
/// Implemented for local `.ket/` repositories ([`crate::LocalWorkspaceRuntime`]) and
/// hosted multi-tenant repositories (`ket-server`) without coupling their deployments
/// or trust models.
pub trait HostedRuntime: Send + Sync + fmt::Debug + 'static {
    /// Configuration passed when activating a cold or dormant store.
    type OpenContext: Clone + Send + Sync + fmt::Debug + 'static;

    /// Open and recover the repository for `store_id`. Called single-flight per store.
    fn open(store_id: &CanonicalStoreId, ctx: &Self::OpenContext) -> Result<Self, HostError>
    where
        Self: Sized;

    /// Populate per-repository scoped keys and policies immediately after activation.
    fn populate_scope(&self, _scope: &ScopedStoreState) {}

    /// Return the stable genesis workspace identifier (`ket-ws-v1:...` or
    /// `ket-tenant-v1:...`) confirmed by this runtime, if known.
    fn workspace_id(&self) -> Option<String> {
        None
    }

    /// Return structural reasons why this runtime has internal ongoing work or pending
    /// persistence that forbids safe unload.
    fn protection_reasons(&self, _now_monotonic: Duration, _now_unix: u64) -> Vec<String> {
        Vec::new()
    }

    /// Return an optional `#349` memory report for pressure evaluation and accounting.
    fn memory_report(&self) -> Option<WorkspaceMemoryReport> {
        None
    }

    /// Return attributed live memory bytes for multi-repository accounting.
    fn attributed_live_bytes(&self) -> u64 {
        self.memory_report()
            .map_or(0, |report| report.total_attributed_live_bytes)
    }

    /// Return scoped cache budget in bytes for [`ScopedStoreState`].
    fn scoped_cache_budget_bytes(_ctx: &Self::OpenContext) -> usize {
        DEFAULT_SCOPED_CACHE_BUDGET_BYTES
    }

    /// Return scoped event ring capacity for [`ScopedStoreState`].
    fn scoped_event_capacity(_ctx: &Self::OpenContext) -> usize {
        DEFAULT_SCOPED_EVENT_BUFFER_CAPACITY
    }

    /// Release idle language workers, pools, or caches before dropping on unload.
    /// Returns the number of retired workers.
    fn prepare_unload(&self) -> usize {
        0
    }

    /// Verify that the backing store is still accessible and has not been replaced on disk.
    fn validate_store_available(&self, _store_id: &CanonicalStoreId) -> Result<(), HostError> {
        Ok(())
    }
}

/// Resident repository bundle dropped as one atomic unit when unloaded.
pub(crate) struct ResidentEntry<R: HostedRuntime> {
    pub(crate) runtime: R,
    pub(crate) scope: ScopedStoreState,
    pub(crate) leases: Arc<LeaseTracker>,
}

impl<R: HostedRuntime> fmt::Debug for ResidentEntry<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResidentEntry")
            .field("store_id", self.scope.store_id())
            .field("active_leases", &self.leases.active_count())
            .finish_non_exhaustive()
    }
}

/// Active lease handle returned by [`WorkspaceHost`] granting safe access to a resident
/// repository while blocking eviction until dropped.
pub struct LeasedStore<R: HostedRuntime> {
    store_id: CanonicalStoreId,
    entry: Arc<ResidentEntry<R>>,
    lease: LeaseGuard,
}

impl<R: HostedRuntime> fmt::Debug for LeasedStore<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeasedStore")
            .field("store_id", &self.store_id)
            .field("lease_id", &self.lease.lease_id())
            .field("lease_kind", self.lease.kind())
            .finish_non_exhaustive()
    }
}

impl<R: HostedRuntime> LeasedStore<R> {
    /// Canonical store identifier for this leased repository.
    pub const fn store_id(&self) -> &CanonicalStoreId {
        &self.store_id
    }

    /// Borrow the underlying hosted runtime.
    pub fn runtime(&self) -> &R {
        &self.entry.runtime
    }

    /// Borrow this repository's isolated keys, policies, subscriptions, and caches.
    pub fn scope(&self) -> &ScopedStoreState {
        &self.entry.scope
    }

    /// Borrow the underlying RAII [`LeaseGuard`].
    pub const fn lease(&self) -> &LeaseGuard {
        &self.lease
    }

    /// Acquire an additional concurrent lease on this same already-resident repository
    /// (for example upgrading a read session to hold a verification job or write lease).
    pub fn acquire_additional_lease(
        &self,
        kind: LeaseKind,
        owner_tag: impl Into<String>,
    ) -> LeaseGuard {
        self.entry
            .leases
            .acquire(self.store_id.clone(), kind, owner_tag)
    }

    /// Explicitly release this lease and drop the resident handle.
    pub fn release(self) {
        self.lease.release();
    }
}

struct OpeningSignal<R: HostedRuntime> {
    outcome: Mutex<Option<Result<Arc<ResidentEntry<R>>, HostError>>>,
    cv: Condvar,
}

impl<R: HostedRuntime> OpeningSignal<R> {
    const fn new() -> Self {
        Self {
            outcome: Mutex::new(None),
            cv: Condvar::new(),
        }
    }

    fn complete(&self, result: Result<Arc<ResidentEntry<R>>, HostError>) {
        let mut guard = self
            .outcome
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.is_none() {
            *guard = Some(result);
            self.cv.notify_all();
        }
    }

    fn wait(&self) -> Result<Arc<ResidentEntry<R>>, HostError> {
        let mut guard = self
            .outcome
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while guard.is_none() {
            guard = self
                .cv
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        guard
            .as_ref()
            .cloned()
            .unwrap_or_else(|| Err(HostError::Internal("opening signal empty".to_owned())))
    }
}

#[derive(Clone)]
struct DormantRecord {
    unloaded_at: Duration,
}

enum SlotResidency<R: HostedRuntime> {
    Cold,
    Dormant(DormantRecord),
    Opening {
        signal: Arc<OpeningSignal<R>>,
        previous: Option<DormantRecord>,
    },
    Resident(Arc<ResidentEntry<R>>),
    ShuttingDown,
}

impl<R: HostedRuntime> SlotResidency<R> {
    const fn state(&self) -> WorkspaceResidencyState {
        match self {
            Self::Cold | Self::Dormant(_) => WorkspaceResidencyState::Dormant,
            Self::Opening { .. } => WorkspaceResidencyState::Waking,
            Self::Resident(_) => WorkspaceResidencyState::Active,
            Self::ShuttingDown => WorkspaceResidencyState::ShuttingDown,
        }
    }
}

#[derive(Debug, Default, Clone)]
struct SlotLifecycleMeta {
    last_wake: Option<Duration>,
    last_unload: Option<Duration>,
    last_activity: Duration,
    evictions_at_last_wake: u64,
    open_count: u64,
    unload_count: u64,
    failed_open_count: u64,
    retired_workers_total: u64,
    backoff_level: u32,
    last_open_duration_us: Option<u64>,
    last_unload_duration_us: Option<u64>,
    last_unload_reason: Option<String>,
    last_open_error: Option<String>,
    last_pressure: MemoryPressureSignal,
    last_blocked_reasons: Vec<String>,
}

struct SlotState<R: HostedRuntime> {
    residency: SlotResidency<R>,
    pending_acquires: usize,
    meta: SlotLifecycleMeta,
}

struct StoreSlot<R: HostedRuntime> {
    store_id: CanonicalStoreId,
    state: Mutex<SlotState<R>>,
}

impl<R: HostedRuntime> StoreSlot<R> {
    fn new(store_id: CanonicalStoreId, now: Duration) -> Self {
        Self {
            store_id,
            state: Mutex::new(SlotState {
                residency: SlotResidency::Cold,
                pending_acquires: 0,
                meta: SlotLifecycleMeta {
                    last_activity: now,
                    ..SlotLifecycleMeta::default()
                },
            }),
        }
    }
}

struct AcquireIntentGuard<R: HostedRuntime> {
    slot: Arc<StoreSlot<R>>,
}

impl<R: HostedRuntime> AcquireIntentGuard<R> {
    fn enter(slot: &Arc<StoreSlot<R>>) -> Self {
        {
            let mut guard = slot
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.pending_acquires = guard.pending_acquires.saturating_add(1);
        }
        Self {
            slot: Arc::clone(slot),
        }
    }
}

impl<R: HostedRuntime> Drop for AcquireIntentGuard<R> {
    fn drop(&mut self) {
        let mut guard = self
            .slot
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.pending_acquires = guard.pending_acquires.saturating_sub(1);
    }
}

struct OpeningPanicGuard<R: HostedRuntime> {
    slot: Arc<StoreSlot<R>>,
    signal: Arc<OpeningSignal<R>>,
    armed: bool,
}

impl<R: HostedRuntime> OpeningPanicGuard<R> {
    fn new(slot: &Arc<StoreSlot<R>>, signal: &Arc<OpeningSignal<R>>) -> Self {
        Self {
            slot: Arc::clone(slot),
            signal: Arc::clone(signal),
            armed: true,
        }
    }

    const fn disarm(&mut self) {
        self.armed = false;
    }
}

impl<R: HostedRuntime> Drop for OpeningPanicGuard<R> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let err = HostError::ActivationFailed {
            store_key: self.slot.store_id.as_key(),
            message: "workspace activation panicked".to_owned(),
        };
        {
            let mut guard = self
                .slot
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let next = match &guard.residency {
                SlotResidency::Opening { previous, .. } => previous
                    .clone()
                    .map_or(SlotResidency::Cold, SlotResidency::Dormant),
                SlotResidency::ShuttingDown => SlotResidency::ShuttingDown,
                SlotResidency::Cold | SlotResidency::Dormant(_) | SlotResidency::Resident(_) => {
                    return;
                }
            };
            guard.residency = next;
            guard.meta.failed_open_count = guard.meta.failed_open_count.saturating_add(1);
            guard.meta.last_open_error = Some(err.to_string());
        }
        self.signal.complete(Err(err));
    }
}

/// Structural, source-free telemetry snapshot for one registered repository slot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoreSlotReport {
    pub store_key: String,
    pub store_id: CanonicalStoreId,
    pub workspace_id: Option<String>,
    pub state: WorkspaceResidencyState,
    pub leases: LeaseSummary,
    pub scoped_subscriptions: usize,
    pub attributed_live_bytes: u64,
    pub scoped_cache_bytes: u64,
    pub open_count: u64,
    pub unload_count: u64,
    pub failed_open_count: u64,
    pub retired_workers_total: u64,
    pub backoff_level: u32,
    pub last_open_duration_us: Option<u64>,
    pub last_unload_duration_us: Option<u64>,
    pub last_unload_reason: Option<String>,
    pub last_open_error: Option<String>,
    pub blocked_reasons: Vec<String>,
    pub pressure: MemoryPressureSignal,
}

/// Aggregate structural telemetry snapshot for the entire [`WorkspaceHost`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostTelemetryReport {
    pub registered_count: usize,
    pub resident_count: usize,
    pub cold_count: usize,
    pub total_attributed_live_bytes: u64,
    pub total_scoped_cache_bytes: u64,
    pub total_active_leases: usize,
    pub total_retired_workers: u64,
    pub registry_load_status: RegistryLoadStatus,
    pub slots: Vec<StoreSlotReport>,
}

/// Result of a single host-wide idle or capacity sweep pass.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SweepReport {
    pub unloaded_stores: Vec<String>,
    pub retired_workers: usize,
    pub blocked_stores: BTreeMap<String, Vec<String>>,
}

/// Outcome of probing a registered local store for moves, deletion, or disconnection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum StoreHealthStatus {
    /// Store is accessible on disk and matches its registered identity.
    Healthy,
    /// Store directory or `.ket/` disappeared (moved, deleted, or disconnected volume).
    Unavailable { pruned: bool },
    /// Directory at the canonical path was replaced with a different repository.
    Replaced {
        old_workspace_id: Option<String>,
        new_workspace_id: Option<String>,
        reloaded: bool,
    },
    /// Hosted store (validated against remote metadata store rather than local filesystem).
    Hosted,
}

struct HostTable<R: HostedRuntime> {
    registry: DisposableRegistry,
    slots: BTreeMap<String, Arc<StoreSlot<R>>>,
    shutting_down: bool,
}

/// Multi-repository workspace host shared by local services (`#408`) and hosted
/// control-plane adapters (`ket-server`).
pub struct WorkspaceHost<R: HostedRuntime> {
    table: Mutex<HostTable<R>>,
    policy: Mutex<HostEvictionPolicy>,
    clock: Arc<dyn LifecycleClock>,
}

impl<R: HostedRuntime> fmt::Debug for WorkspaceHost<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (registered, shutting_down) = {
            let guard = self
                .table
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (guard.registry.len(), guard.shutting_down)
        };
        f.debug_struct("WorkspaceHost")
            .field("registered_stores", &registered)
            .field("shutting_down", &shutting_down)
            .finish_non_exhaustive()
    }
}

impl<R: HostedRuntime> WorkspaceHost<R> {
    /// Construct an in-memory multi-repository host with default eviction policy and system clock.
    pub fn new(policy: HostEvictionPolicy) -> Self {
        Self::with_clock(policy, Arc::new(SystemClock::new()), DisposableRegistry::in_memory())
    }

    /// Construct a host backed by a disposable registry JSON file on disk.
    ///
    /// Missing or corrupt registry files never fail startup; the host starts empty and
    /// lazily rediscovers repositories on demand.
    pub fn with_registry_path(
        policy: HostEvictionPolicy,
        clock: Arc<dyn LifecycleClock>,
        registry_path: impl Into<PathBuf>,
    ) -> Self {
        let registry = DisposableRegistry::load_or_empty(registry_path);
        Self::with_clock(policy, clock, registry)
    }

    /// Construct a host with an explicit [`LifecycleClock`] and [`DisposableRegistry`].
    pub fn with_clock(
        policy: HostEvictionPolicy,
        clock: Arc<dyn LifecycleClock>,
        registry: DisposableRegistry,
    ) -> Self {
        let now = clock.now_monotonic();
        let mut slots = BTreeMap::new();
        for entry in registry.list() {
            let key = entry.store_id.as_key();
            slots.insert(key, Arc::new(StoreSlot::new(entry.store_id, now)));
        }
        Self {
            table: Mutex::new(HostTable {
                registry,
                slots,
                shutting_down: false,
            }),
            policy: Mutex::new(policy),
            clock,
        }
    }

    /// Return how the disposable registry was initialized (loaded, missing, corrupt, in-memory).
    pub fn registry_load_status(&self) -> RegistryLoadStatus {
        self.table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .registry
            .load_status()
    }

    /// Snapshot the current eviction policy.
    pub fn policy(&self) -> HostEvictionPolicy {
        self.policy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Replace the host eviction policy at runtime.
    pub fn set_policy(&self, policy: HostEvictionPolicy) {
        *self
            .policy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = policy;
    }

    /// Return a serializable snapshot of the disposable registry.
    pub fn registry_snapshot(&self) -> RegistrySnapshot {
        self.table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .registry
            .snapshot()
    }

    /// Look up one registered store entry by canonical identifier.
    pub fn registry_entry(&self, store_id: &CanonicalStoreId) -> Option<RegistryEntry> {
        self.table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .registry
            .get(store_id)
            .cloned()
    }

    /// List all registered stores in deterministic canonical key order.
    pub fn list_registered(&self) -> Vec<RegistryEntry> {
        self.table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .registry
            .list()
    }

    /// Resolve a stable genesis `workspace_id` (`ket-ws-v1:...`) to its canonical store ID.
    pub fn resolve_workspace_id(
        &self,
        workspace_id: &str,
    ) -> Result<Option<CanonicalStoreId>, HostError> {
        self.table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .registry
            .resolve_by_workspace_id(workspace_id)
    }

    /// Return the number of currently registered stores (both cold and resident).
    pub fn registered_count(&self) -> usize {
        self.table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .registry
            .len()
    }

    /// Return the number of currently resident (active) stores holding loaded state.
    pub fn resident_count(&self) -> usize {
        let slots = self.collect_slots();
        slots
            .iter()
            .filter(|slot| {
                matches!(
                    slot.state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .residency,
                    SlotResidency::Resident(_)
                )
            })
            .count()
    }

    /// Return the residency state for `store_id` without waking or loading it.
    pub fn residency_state(&self, store_id: &CanonicalStoreId) -> Option<WorkspaceResidencyState> {
        let slot = self.lookup_slot(store_id)?;
        let state = slot
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .residency
            .state();
        Some(state)
    }

    /// Return `true` when `store_id` currently holds a resident loaded runtime in memory.
    pub fn is_resident(&self, store_id: &CanonicalStoreId) -> bool {
        self.residency_state(store_id) == Some(WorkspaceResidencyState::Active)
    }

    /// Register a canonical store (local or hosted) in Cold state without opening graphs,
    /// spawning workers, or warming caches.
    pub fn register_store(
        &self,
        store_id: CanonicalStoreId,
        workspace_id: Option<String>,
        trigger: DiscoveryTrigger,
    ) -> Result<RegistryEntry, HostError> {
        let now_mono = self.clock.now_monotonic();
        let now_unix = self.clock.now_unix_secs();
        let (entry, persist_res) = {
            let mut table = self
                .table
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if table.shutting_down {
                return Err(HostError::ShuttingDown);
            }
            let key = store_id.as_key();
            table
                .slots
                .entry(key)
                .or_insert_with(|| Arc::new(StoreSlot::new(store_id.clone(), now_mono)));
            let entry = table
                .registry
                .upsert_store(store_id, workspace_id, trigger, now_unix);
            let persist_res = table.registry.persist();
            (entry, persist_res)
        };
        persist_res?;
        Ok(entry)
    }

    /// Lazily discover a local repository from any path, symlink, nested file/directory,
    /// or detached lens directory and register it in Cold state without opening it or
    /// scanning sibling/child directories, drives, or mounts.
    pub fn discover_and_register_local(
        &self,
        path: &Path,
        trigger: DiscoveryTrigger,
    ) -> Result<DiscoveryResolution, HostError> {
        let resolution = discover_local_store(path)?;
        self.record_local_discovery(&resolution, trigger)?;
        Ok(resolution)
    }

    /// Convenience helper for clone workflows: verify and register a newly cloned local
    /// repository in Cold state with [`DiscoveryTrigger::Clone`].
    pub fn register_cloned_local(&self, dest_path: &Path) -> Result<DiscoveryResolution, HostError> {
        self.discover_and_register_local(dest_path, DiscoveryTrigger::Clone)
    }

    /// Lazily discover `path`, register its canonical identity, perform single-flight
    /// activation if cold, and return a lease-protected handle.
    pub fn open_local_with_lease(
        &self,
        path: &Path,
        trigger: DiscoveryTrigger,
        open_ctx: &R::OpenContext,
        lease_kind: LeaseKind,
        owner_tag: impl Into<String>,
    ) -> Result<(DiscoveryResolution, LeasedStore<R>), HostError> {
        let resolution = match discover_local_store(path) {
            Ok(res) => res,
            Err(err) => {
                self.prune_if_previously_registered_unavailable(path);
                return Err(err);
            }
        };
        self.handle_possible_local_replacement(&resolution)?;
        self.record_local_discovery(&resolution, trigger)?;
        let leased =
            self.acquire_lease(&resolution.store_id, open_ctx, lease_kind, owner_tag)?;
        Ok((resolution, leased))
    }

    /// Single-flight open (if cold) and acquire a lease protecting `store_id` from eviction.
    ///
    /// Concurrent callers targeting the same cold `store_id` share one single activation
    /// while callers targeting distinct stores activate in parallel without blocking one
    /// another. Activation failures or panics leave the slot cleanly cold for retry.
    pub fn acquire_lease(
        &self,
        store_id: &CanonicalStoreId,
        open_ctx: &R::OpenContext,
        lease_kind: LeaseKind,
        owner_tag: impl Into<String>,
    ) -> Result<LeasedStore<R>, HostError> {
        let owner_tag = owner_tag.into();
        let slot = self.ensure_slot_registered(store_id)?;
        let _intent = AcquireIntentGuard::enter(&slot);

        loop {
            enum Action<R: HostedRuntime> {
                Reuse(Arc<ResidentEntry<R>>, LeaseGuard),
                Wait(Arc<OpeningSignal<R>>),
                Open(Arc<OpeningSignal<R>>, Option<DormantRecord>),
            }

            let action = {
                let mut state = slot
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match &state.residency {
                    SlotResidency::ShuttingDown => return Err(HostError::ShuttingDown),
                    SlotResidency::Resident(entry) => {
                        let entry = Arc::clone(entry);
                        let lease = entry.leases.acquire(
                            store_id.clone(),
                            lease_kind.clone(),
                            owner_tag.clone(),
                        );
                        state.meta.last_activity = self.clock.now_monotonic();
                        Action::Reuse(entry, lease)
                    }
                    SlotResidency::Opening { signal, .. } => Action::Wait(Arc::clone(signal)),
                    SlotResidency::Cold => {
                        let signal = Arc::new(OpeningSignal::new());
                        state.residency = SlotResidency::Opening {
                            signal: Arc::clone(&signal),
                            previous: None,
                        };
                        Action::Open(signal, None)
                    }
                    SlotResidency::Dormant(dormant) => {
                        let previous = dormant.clone();
                        let signal = Arc::new(OpeningSignal::new());
                        state.residency = SlotResidency::Opening {
                            signal: Arc::clone(&signal),
                            previous: Some(previous.clone()),
                        };
                        Action::Open(signal, Some(previous))
                    }
                }
            };

            match action {
                Action::Reuse(entry, lease) => {
                    match entry.runtime.validate_store_available(store_id) {
                        Ok(()) => {
                            self.touch_registry_access(store_id);
                            return Ok(LeasedStore {
                                store_id: store_id.clone(),
                                entry,
                                lease,
                            });
                        }
                        Err(err @ HostError::StoreUnavailable { .. }) => {
                            lease.release();
                            let unloaded = self
                                .try_unload_slot(&slot, "store_unavailable", true)
                                .is_ok();
                            if unloaded {
                                self.remove_from_registry(store_id);
                            }
                            return Err(err);
                        }
                        Err(err @ HostError::IdentityReplaced { .. }) => {
                            lease.release();
                            if self
                                .try_unload_slot(&slot, "identity_replaced", true)
                                .is_ok()
                            {
                                continue;
                            }
                            return Err(err);
                        }
                        Err(err) => {
                            lease.release();
                            return Err(err);
                        }
                    }
                }
                Action::Wait(signal) => {
                    let awaited = signal.wait()?;
                    let mut state = slot
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    match &state.residency {
                        SlotResidency::ShuttingDown => return Err(HostError::ShuttingDown),
                        SlotResidency::Resident(current) if Arc::ptr_eq(current, &awaited) => {
                            let lease = current.leases.acquire(
                                store_id.clone(),
                                lease_kind,
                                owner_tag,
                            );
                            state.meta.last_activity = self.clock.now_monotonic();
                            drop(state);
                            self.touch_registry_access(store_id);
                            return Ok(LeasedStore {
                                store_id: store_id.clone(),
                                entry: awaited,
                                lease,
                            });
                        }
                        _ => {}
                    }
                }
                Action::Open(signal, previous) => {
                    if let Err(cap_err) = self.enforce_resident_cap_before_open(store_id) {
                        {
                            let mut state = slot
                                .state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if !matches!(state.residency, SlotResidency::ShuttingDown) {
                                state.residency = previous.map_or(
                                    SlotResidency::Cold,
                                    SlotResidency::Dormant,
                                );
                            }
                        }
                        signal.complete(Err(cap_err.clone()));
                        return Err(cap_err);
                    }

                    let mut panic_guard = OpeningPanicGuard::new(&slot, &signal);
                    let open_start = Instant::now();
                    let opened = R::open(store_id, open_ctx);
                    let open_us = open_start.elapsed().as_micros() as u64;
                    let now = self.clock.now_monotonic();

                    match opened {
                        Ok(runtime) => {
                            let scope = ScopedStoreState::new(
                                store_id.clone(),
                                R::scoped_cache_budget_bytes(open_ctx),
                                R::scoped_event_capacity(open_ctx),
                            );
                            runtime.populate_scope(&scope);
                            let confirmed_ws_id = runtime.workspace_id();
                            let initial_evictions = runtime
                                .memory_report()
                                .map_or(0, |report| report.total_evictions);
                            let leases = Arc::new(LeaseTracker::new(Arc::clone(&self.clock)));
                            let entry = Arc::new(ResidentEntry {
                                runtime,
                                scope,
                                leases,
                            });

                            let policy = self.policy();
                            let (lease_opt, shutting_down) = {
                                let mut state = slot
                                    .state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                if matches!(state.residency, SlotResidency::ShuttingDown) {
                                    (None, true)
                                } else {
                                    state.residency = SlotResidency::Resident(Arc::clone(&entry));
                                    let lease = entry.leases.acquire(
                                        store_id.clone(),
                                        lease_kind,
                                        owner_tag,
                                    );
                                    state.meta.open_count =
                                        state.meta.open_count.saturating_add(1);
                                    state.meta.last_wake = Some(now);
                                    state.meta.last_activity = now;
                                    state.meta.evictions_at_last_wake = initial_evictions;
                                    state.meta.last_open_duration_us = Some(open_us);
                                    state.meta.last_open_error = None;
                                    state.meta.last_pressure = MemoryPressureSignal::default();
                                    if let Some(prev) = previous {
                                        if !policy.workspace.thrash_window.is_zero() {
                                            let dormant_for =
                                                now.saturating_sub(prev.unloaded_at);
                                            if dormant_for < policy.workspace.thrash_window {
                                                state.meta.backoff_level = state
                                                    .meta
                                                    .backoff_level
                                                    .saturating_add(1)
                                                    .min(8);
                                            } else {
                                                state.meta.backoff_level = 0;
                                            }
                                        }
                                    }
                                    (Some(lease), false)
                                }
                            };
                            panic_guard.disarm();

                            if shutting_down {
                                let _ = entry.runtime.prepare_unload();
                                drop(entry);
                                signal.complete(Err(HostError::ShuttingDown));
                                return Err(HostError::ShuttingDown);
                            }

                            if let Some(ws_id) = confirmed_ws_id {
                                self.update_registry_workspace_id(store_id, ws_id);
                            }
                            self.touch_registry_access(store_id);
                            signal.complete(Ok(Arc::clone(&entry)));
                            self.evict_excess_memory_if_needed(Some(store_id));
                            let lease = lease_opt.expect("lease acquired when not shutting down");
                            return Ok(LeasedStore {
                                store_id: store_id.clone(),
                                entry,
                                lease,
                            });
                        }
                        Err(err) => {
                            {
                                let mut state = slot
                                    .state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                if !matches!(state.residency, SlotResidency::ShuttingDown) {
                                    state.residency = previous.map_or(
                                        SlotResidency::Cold,
                                        SlotResidency::Dormant,
                                    );
                                }
                                state.meta.failed_open_count =
                                    state.meta.failed_open_count.saturating_add(1);
                                state.meta.last_open_duration_us = Some(open_us);
                                state.meta.last_open_error = Some(err.to_string());
                            }
                            panic_guard.disarm();
                            signal.complete(Err(err.clone()));
                            return Err(err);
                        }
                    }
                }
            }
        }
    }

    /// Safely attempt to unload `store_id` immediately.
    ///
    /// Succeeds (returning retired worker count) only when zero active leases, zero
    /// pending acquires, zero scoped subscriptions, and zero runtime persistence guards
    /// protect the store. Returns [`HostError::EvictionBlocked`] if protected.
    pub fn try_unload(&self, store_id: &CanonicalStoreId) -> Result<usize, HostError> {
        let Some(slot) = self.lookup_slot(store_id) else {
            return Ok(0);
        };
        self.try_unload_slot(&slot, "explicit_unload", true)
    }

    /// Unregister a store after safely unloading it (if resident).
    ///
    /// Fails closed with [`HostError::EvictionBlocked`] if active leases still protect it.
    pub fn unregister(&self, store_id: &CanonicalStoreId) -> Result<bool, HostError> {
        if let Some(slot) = self.lookup_slot(store_id) {
            self.try_unload_slot(&slot, "unregister", true)?;
        }
        let (removed, persist_res) = {
            let mut table = self
                .table
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let key = store_id.as_key();
            if let Some(slot) = table.slots.get(&key) {
                let state = slot
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if matches!(state.residency, SlotResidency::Resident(_) | SlotResidency::Opening { .. })
                    || state.pending_acquires > 0
                {
                    return Err(HostError::EvictionBlocked {
                        store_key: key,
                        reasons: vec!["concurrent_activation".to_owned()],
                    });
                }
            }
            table.slots.remove(&key);
            let removed = table.registry.remove(store_id).is_some();
            let persist_res = table.registry.persist();
            (removed, persist_res)
        };
        persist_res?;
        Ok(removed)
    }

    /// Evaluate idle timeouts, `#349` memory pressure, anti-thrashing backoff, and
    /// aggregate memory/residency caps across every registered store.
    pub fn sweep_idle(&self) -> SweepReport {
        let policy = self.policy();
        let now = self.clock.now_monotonic();
        let now_unix = self.clock.now_unix_secs();
        let mut report = SweepReport::default();

        for slot in self.collect_slots() {
            let key = slot.store_id.as_key();
            let decision = Self::evaluate_slot_for_idle_unload(&slot, &policy, now, now_unix);
            match decision {
                IdleUnloadDecision::Unload(reason) => {
                    match self.try_unload_slot(&slot, reason, false) {
                        Ok(retired) => {
                            report.unloaded_stores.push(key);
                            report.retired_workers =
                                report.retired_workers.saturating_add(retired);
                        }
                        Err(HostError::EvictionBlocked { reasons, .. }) => {
                            report.blocked_stores.insert(key, reasons);
                        }
                        Err(_) => {}
                    }
                }
                IdleUnloadDecision::Blocked(reasons) => {
                    if !reasons.is_empty() {
                        report.blocked_stores.insert(key, reasons);
                    }
                }
                IdleUnloadDecision::NotDue => {}
            }
        }

        let extra = self.evict_excess_memory_if_needed(None);
        for store_key in extra.unloaded_stores {
            if !report.unloaded_stores.contains(&store_key) {
                report.unloaded_stores.push(store_key);
            }
        }
        report.retired_workers = report.retired_workers.saturating_add(extra.retired_workers);
        for (k, v) in extra.blocked_stores {
            report.blocked_stores.entry(k).or_insert(v);
        }
        report
    }

    /// Probe a registered local store on demand to detect deletion, moves, disconnected
    /// volumes, or directory replacement, pruning stale cold entries cleanly.
    pub fn reconcile_store_health(
        &self,
        store_id: &CanonicalStoreId,
    ) -> Result<StoreHealthStatus, HostError> {
        let Some(root) = store_id.local_root() else {
            return Ok(StoreHealthStatus::Hosted);
        };
        let fp = probe_local_store_fingerprint(root);
        let registered = self.registry_entry(store_id);
        if !fp.is_available() {
            let pruned = match self.unregister(store_id) {
                Ok(removed) => removed,
                Err(HostError::EvictionBlocked { .. }) => false,
                Err(err) => return Err(err),
            };
            return Ok(StoreHealthStatus::Unavailable { pruned });
        }
        if let Some(entry) = registered {
            if let Some(ref prev_fp) = entry.last_fingerprint {
                if prev_fp.indicates_replacement(&fp) {
                    let old_ws = prev_fp.workspace_id.clone();
                    let new_ws = fp.workspace_id.clone();
                    let unloaded = self
                        .lookup_slot(store_id)
                        .is_none_or(|slot| {
                            self.try_unload_slot(&slot, "identity_replaced", true).is_ok()
                        });
                    if unloaded {
                        let now_unix = self.clock.now_unix_secs();
                        let persist_res = {
                            let mut table = self
                                .table
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if let Some(existing) = table.registry.remove(store_id) {
                                let _ = existing;
                            }
                            let resolution = DiscoveryResolution {
                                store_id: store_id.clone(),
                                store_root: root.to_path_buf(),
                                source_dir: root.to_path_buf(),
                                lens_root: None,
                                workspace_id: new_ws.clone(),
                                fingerprint: fp,
                                requested_path: root.to_path_buf(),
                                resolved_from_alias: false,
                            };
                            table.registry.upsert_local_discovery(
                                &resolution,
                                DiscoveryTrigger::FirstAccess,
                                now_unix,
                            );
                            table.registry.persist()
                        };
                        persist_res?;
                    }
                    return Ok(StoreHealthStatus::Replaced {
                        old_workspace_id: old_ws,
                        new_workspace_id: new_ws,
                        reloaded: unloaded,
                    });
                }
            }
        }
        Ok(StoreHealthStatus::Healthy)
    }

    /// Transition the entire host into `ShuttingDown`, unloading every resident store
    /// without waking cold stores and retiring all idle workers.
    pub fn shutdown(&self) -> usize {
        let slots = {
            let mut table = self
                .table
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            table.shutting_down = true;
            table.slots.values().cloned().collect::<Vec<_>>()
        };

        let mut retired_total = 0usize;
        for slot in slots {
            let old = {
                let mut state = slot
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                std::mem::replace(&mut state.residency, SlotResidency::ShuttingDown)
            };
            if let SlotResidency::Resident(entry) = old {
                entry.scope.clear_caches();
                let retired = entry.runtime.prepare_unload();
                retired_total = retired_total.saturating_add(retired);
                slot.state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .meta
                    .retired_workers_total += retired as u64;
                drop(entry);
            }
        }
        retired_total
    }

    /// Produce a structural, source-free telemetry snapshot across all registered stores
    /// without waking any cold repository.
    pub fn telemetry_report(&self) -> HostTelemetryReport {
        let (registry_entries, load_status, slots) = {
            let table = self
                .table
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let entries: BTreeMap<String, RegistryEntry> = table
                .registry
                .list()
                .into_iter()
                .map(|entry| (entry.store_id.as_key(), entry))
                .collect();
            let slots = table.slots.values().cloned().collect::<Vec<_>>();
            (entries, table.registry.load_status(), slots)
        };

        let mut slot_reports = Vec::with_capacity(slots.len());
        let mut resident_count = 0usize;
        let mut cold_count = 0usize;
        let mut total_attributed_live_bytes = 0u64;
        let mut total_scoped_cache_bytes = 0u64;
        let mut total_active_leases = 0usize;
        let mut total_retired_workers = 0u64;

        for slot in slots {
            let key = slot.store_id.as_key();
            let ws_id = registry_entries
                .get(&key)
                .and_then(|entry| entry.workspace_id.clone());

            let (state_kind, entry_opt, meta) = {
                let state = slot
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let entry_opt = match &state.residency {
                    SlotResidency::Resident(entry) => Some(Arc::clone(entry)),
                    _ => None,
                };
                (state.residency.state(), entry_opt, state.meta.clone())
            };

            let (leases, scoped_subscriptions, attributed_live_bytes, scoped_cache_bytes) =
                if let Some(entry) = entry_opt {
                    resident_count += 1;
                    let leases = entry.leases.summary();
                    let subs = entry.scope.subscriptions().active_count();
                    let runtime_bytes = entry.runtime.attributed_live_bytes();
                    let cache_bytes = entry.scope.cache().resident_bytes();
                    (leases, subs, runtime_bytes, cache_bytes)
                } else {
                    cold_count += 1;
                    (LeaseSummary::default(), 0, 0, 0)
                };

            total_attributed_live_bytes =
                total_attributed_live_bytes.saturating_add(attributed_live_bytes);
            total_scoped_cache_bytes = total_scoped_cache_bytes.saturating_add(scoped_cache_bytes);
            total_active_leases = total_active_leases.saturating_add(leases.total);
            total_retired_workers =
                total_retired_workers.saturating_add(meta.retired_workers_total);

            slot_reports.push(StoreSlotReport {
                store_key: key,
                store_id: slot.store_id.clone(),
                workspace_id: ws_id,
                state: state_kind,
                leases,
                scoped_subscriptions,
                attributed_live_bytes,
                scoped_cache_bytes,
                open_count: meta.open_count,
                unload_count: meta.unload_count,
                failed_open_count: meta.failed_open_count,
                retired_workers_total: meta.retired_workers_total,
                backoff_level: meta.backoff_level,
                last_open_duration_us: meta.last_open_duration_us,
                last_unload_duration_us: meta.last_unload_duration_us,
                last_unload_reason: meta.last_unload_reason,
                last_open_error: meta.last_open_error,
                blocked_reasons: meta.last_blocked_reasons,
                pressure: meta.last_pressure,
            });
        }

        HostTelemetryReport {
            registered_count: registry_entries.len(),
            resident_count,
            cold_count,
            total_attributed_live_bytes,
            total_scoped_cache_bytes,
            total_active_leases,
            total_retired_workers,
            registry_load_status: load_status,
            slots: slot_reports,
        }
    }

    fn collect_slots(&self) -> Vec<Arc<StoreSlot<R>>> {
        self.table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .slots
            .values()
            .cloned()
            .collect()
    }

    fn lookup_slot(&self, store_id: &CanonicalStoreId) -> Option<Arc<StoreSlot<R>>> {
        self.table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .slots
            .get(&store_id.as_key())
            .cloned()
    }

    fn ensure_slot_registered(
        &self,
        store_id: &CanonicalStoreId,
    ) -> Result<Arc<StoreSlot<R>>, HostError> {
        let now_mono = self.clock.now_monotonic();
        let now_unix = self.clock.now_unix_secs();
        let (slot, persist_res) = {
            let mut table = self
                .table
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if table.shutting_down {
                return Err(HostError::ShuttingDown);
            }
            let key = store_id.as_key();
            let slot = table
                .slots
                .entry(key.clone())
                .or_insert_with(|| Arc::new(StoreSlot::new(store_id.clone(), now_mono)))
                .clone();
            let persist_res = if table.registry.get_by_key(&key).is_none() {
                let trigger = if store_id.is_hosted() {
                    DiscoveryTrigger::HostedRequest
                } else {
                    DiscoveryTrigger::FirstAccess
                };
                table
                    .registry
                    .upsert_store(store_id.clone(), None, trigger, now_unix);
                table.registry.persist()
            } else {
                Ok(())
            };
            (slot, persist_res)
        };
        persist_res?;
        Ok(slot)
    }

    fn record_local_discovery(
        &self,
        resolution: &DiscoveryResolution,
        trigger: DiscoveryTrigger,
    ) -> Result<(), HostError> {
        let now_mono = self.clock.now_monotonic();
        let now_unix = self.clock.now_unix_secs();
        let persist_res = {
            let mut table = self
                .table
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if table.shutting_down {
                return Err(HostError::ShuttingDown);
            }
            let key = resolution.store_id.as_key();
            table
                .slots
                .entry(key)
                .or_insert_with(|| Arc::new(StoreSlot::new(resolution.store_id.clone(), now_mono)));
            table
                .registry
                .upsert_local_discovery(resolution, trigger, now_unix);
            table.registry.persist()
        };
        persist_res
    }

    fn handle_possible_local_replacement(
        &self,
        resolution: &DiscoveryResolution,
    ) -> Result<(), HostError> {
        let existing = self.registry_entry(&resolution.store_id);
        let Some(prev) = existing.and_then(|entry| entry.last_fingerprint) else {
            return Ok(());
        };
        if !prev.indicates_replacement(&resolution.fingerprint) {
            return Ok(());
        }
        if let Some(slot) = self.lookup_slot(&resolution.store_id) {
            match self.try_unload_slot(&slot, "identity_replaced", true) {
                Ok(_) => Ok(()),
                Err(HostError::EvictionBlocked { .. }) => Err(HostError::IdentityReplaced {
                    store_key: resolution.store_id.as_key(),
                    expected_workspace_id: prev.workspace_id,
                    observed_workspace_id: resolution.workspace_id.clone(),
                }),
                Err(err) => Err(err),
            }
        } else {
            Ok(())
        }
    }

    fn prune_if_previously_registered_unavailable(&self, path: &Path) {
        let candidates: Vec<CanonicalStoreId> = self
            .list_registered()
            .into_iter()
            .filter_map(|entry| {
                let root = entry.store_id.local_root()?;
                if path == root || path.starts_with(root) || entry.aliases.contains(path) {
                    Some(entry.store_id)
                } else {
                    None
                }
            })
            .collect();
        for store_id in candidates {
            if let Some(root) = store_id.local_root() {
                if !probe_local_store_fingerprint(root).is_available() {
                    let _ = self.unregister(&store_id);
                }
            }
        }
    }

    fn update_registry_workspace_id(&self, store_id: &CanonicalStoreId, workspace_id: String) {
        let mut table = self
            .table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        table.registry.update_workspace_id(store_id, workspace_id);
        let _ = table.registry.persist();
    }

    fn touch_registry_access(&self, store_id: &CanonicalStoreId) {
        let now_unix = self.clock.now_unix_secs();
        let mut table = self
            .table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = table.registry.get(store_id).cloned() {
            table.registry.upsert_store(
                entry.store_id,
                entry.workspace_id,
                entry.trigger,
                now_unix,
            );
        }
    }

    fn remove_from_registry(&self, store_id: &CanonicalStoreId) {
        let mut table = self
            .table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = store_id.as_key();
        table.slots.remove(&key);
        table.registry.remove(store_id);
        let _ = table.registry.persist();
    }

    fn evaluate_slot_for_idle_unload(
        slot: &Arc<StoreSlot<R>>,
        policy: &HostEvictionPolicy,
        now: Duration,
        now_unix: u64,
    ) -> IdleUnloadDecision {
        let (entry_opt, pending_acquires, meta_snapshot) = {
            let mut state = slot
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry_opt = match &state.residency {
                SlotResidency::Resident(entry) => Some(Arc::clone(entry)),
                _ => return IdleUnloadDecision::NotDue,
            };
            if state.meta.backoff_level > 0
                && !policy.workspace.max_unload_backoff.is_zero()
                && state.meta.last_wake.is_some_and(|w| {
                    now.saturating_sub(w) >= policy.workspace.max_unload_backoff.saturating_mul(2)
                })
            {
                state.meta.backoff_level = 0;
            }
            (entry_opt, state.pending_acquires, state.meta.clone())
        };
        let Some(entry) = entry_opt else {
            return IdleUnloadDecision::NotDue;
        };

        let mut blocked = entry.leases.blocked_reasons();
        if pending_acquires > 0 {
            blocked.push("pending_acquire".to_owned());
        }
        if entry.scope.subscriptions().active_count() > 0 {
            blocked.push("scoped_subscriptions".to_owned());
        }
        for reason in entry.runtime.protection_reasons(now, now_unix) {
            if !blocked.contains(&reason) {
                blocked.push(reason);
            }
        }

        let pressure = entry.runtime.memory_report().map_or_else(
            MemoryPressureSignal::default,
            |report| {
                let evictions_since_wake = report
                    .total_evictions
                    .saturating_sub(meta_snapshot.evictions_at_last_wake);
                policy
                    .workspace
                    .evaluate_pressure(&report, evictions_since_wake)
            },
        );

        if policy.workspace.foreground {
            let mut state = slot
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.meta.last_pressure = pressure;
            state.meta.last_blocked_reasons.clone_from(&blocked);
            return IdleUnloadDecision::Blocked(blocked);
        }

        if meta_snapshot.open_count > 1
            && !policy.workspace.min_residency_after_wake.is_zero()
            && meta_snapshot
                .last_wake
                .is_some_and(|w| now.saturating_sub(w) < policy.workspace.min_residency_after_wake)
        {
            blocked.push("min_residency".to_owned());
        }

        let last_activity = entry.leases.last_activity().max(meta_snapshot.last_activity);
        let idle_elapsed = now.saturating_sub(last_activity);
        let threshold = policy
            .workspace
            .effective_unload_threshold(pressure.under_pressure, meta_snapshot.backoff_level);

        {
            let mut state = slot
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.meta.last_pressure = pressure.clone();
            state.meta.last_blocked_reasons.clone_from(&blocked);
        }

        if !blocked.is_empty() {
            return IdleUnloadDecision::Blocked(blocked);
        }
        if threshold.is_some_and(|t| idle_elapsed >= t) {
            let reason = if pressure.under_pressure {
                "memory_pressure"
            } else {
                "idle"
            };
            IdleUnloadDecision::Unload(reason)
        } else {
            IdleUnloadDecision::NotDue
        }
    }

    fn try_unload_slot(
        &self,
        slot: &Arc<StoreSlot<R>>,
        reason: &'static str,
        ignore_foreground: bool,
    ) -> Result<usize, HostError> {
        let policy = self.policy();
        if policy.workspace.foreground && !ignore_foreground {
            return Err(HostError::EvictionBlocked {
                store_key: slot.store_id.as_key(),
                reasons: vec!["foreground_policy".to_owned()],
            });
        }
        let now = self.clock.now_monotonic();
        let now_unix = self.clock.now_unix_secs();

        let resident_opt = {
            let state = slot
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match &state.residency {
                SlotResidency::Resident(entry) => Some(Arc::clone(entry)),
                SlotResidency::Cold | SlotResidency::Dormant(_) | SlotResidency::ShuttingDown => {
                    return Ok(0);
                }
                SlotResidency::Opening { .. } => {
                    return Err(HostError::EvictionBlocked {
                        store_key: slot.store_id.as_key(),
                        reasons: vec!["opening".to_owned()],
                    });
                }
            }
        };
        let Some(candidate) = resident_opt else {
            return Ok(0);
        };

        let runtime_reasons = candidate.runtime.protection_reasons(now, now_unix);
        if !runtime_reasons.is_empty() {
            slot.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .meta
                .last_blocked_reasons
                .clone_from(&runtime_reasons);
            return Err(HostError::EvictionBlocked {
                store_key: slot.store_id.as_key(),
                reasons: runtime_reasons,
            });
        }

        let unload_start = Instant::now();
        let unloaded_entry = {
            let mut state = slot
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut blocked = Vec::new();
            if state.pending_acquires > 0 {
                blocked.push("pending_acquire".to_owned());
            }
            match &state.residency {
                SlotResidency::Resident(current) => {
                    for r in current.leases.blocked_reasons() {
                        if !blocked.contains(&r) {
                            blocked.push(r);
                        }
                    }
                    if current.scope.subscriptions().active_count() > 0 {
                        blocked.push("scoped_subscriptions".to_owned());
                    }
                    if !blocked.is_empty() {
                        state.meta.last_blocked_reasons.clone_from(&blocked);
                        return Err(HostError::EvictionBlocked {
                            store_key: slot.store_id.as_key(),
                            reasons: blocked,
                        });
                    }
                    let recheck_now = self.clock.now_monotonic();
                    let old = std::mem::replace(
                        &mut state.residency,
                        SlotResidency::Dormant(DormantRecord {
                            unloaded_at: recheck_now,
                        }),
                    );
                    match old {
                        SlotResidency::Resident(entry) => entry,
                        _ => unreachable!(),
                    }
                }
                SlotResidency::Cold | SlotResidency::Dormant(_) | SlotResidency::ShuttingDown => {
                    return Ok(0);
                }
                SlotResidency::Opening { .. } => {
                    return Err(HostError::EvictionBlocked {
                        store_key: slot.store_id.as_key(),
                        reasons: vec!["opening".to_owned()],
                    });
                }
            }
        };

        unloaded_entry.scope.clear_caches();
        let retired = unloaded_entry.runtime.prepare_unload();
        drop(unloaded_entry);
        let unload_us = unload_start.elapsed().as_micros() as u64;

        {
            let mut state = slot
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.meta.unload_count = state.meta.unload_count.saturating_add(1);
            state.meta.retired_workers_total = state
                .meta
                .retired_workers_total
                .saturating_add(retired as u64);
            state.meta.last_unload = Some(now);
            state.meta.last_unload_duration_us = Some(unload_us);
            state.meta.last_unload_reason = Some(reason.to_owned());
            state.meta.last_blocked_reasons.clear();
        }
        Ok(retired)
    }

    fn enforce_resident_cap_before_open(
        &self,
        incoming: &CanonicalStoreId,
    ) -> Result<(), HostError> {
        let policy = self.policy();
        let Some(max_resident) = policy.max_resident_workspaces else {
            return Ok(());
        };
        if max_resident == 0 {
            return Err(HostError::EvictionBlocked {
                store_key: incoming.as_key(),
                reasons: vec!["max_resident_workspaces_zero".to_owned()],
            });
        }

        let candidates = self.collect_lru_resident_candidates(Some(incoming));
        let mut current_resident = candidates.len();
        for (slot, _) in candidates {
            if current_resident < max_resident {
                break;
            }
            if self
                .try_unload_slot(&slot, "lru_capacity_eviction", true)
                .is_ok()
            {
                current_resident = current_resident.saturating_sub(1);
            }
        }

        if policy.strict_resident_cap && current_resident >= max_resident {
            return Err(HostError::EvictionBlocked {
                store_key: incoming.as_key(),
                reasons: vec!["resident_capacity_all_protected".to_owned()],
            });
        }
        Ok(())
    }

    fn evict_excess_memory_if_needed(
        &self,
        exempt: Option<&CanonicalStoreId>,
    ) -> SweepReport {
        let policy = self.policy();
        let mut report = SweepReport::default();
        let max_bytes = policy.max_total_attributed_bytes;
        let max_resident = policy.max_resident_workspaces;
        if max_bytes.is_none() && max_resident.is_none() {
            return report;
        }

        let candidates = self.collect_lru_resident_candidates(exempt);
        let mut total_bytes: u64 = self
            .collect_slots()
            .into_iter()
            .filter_map(|slot| {
                let state = slot
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match &state.residency {
                    SlotResidency::Resident(entry) => Some(
                        entry
                            .runtime
                            .attributed_live_bytes()
                            .saturating_add(entry.scope.cache().resident_bytes()),
                    ),
                    _ => None,
                }
            })
            .fold(0u64, u64::saturating_add);
        let mut resident_total = self.resident_count();

        for (slot, slot_bytes) in candidates {
            let over_count = max_resident.is_some_and(|cap| resident_total > cap);
            let over_bytes = max_bytes.is_some_and(|cap| total_bytes > cap);
            if !over_count && !over_bytes {
                break;
            }
            let key = slot.store_id.as_key();
            match self.try_unload_slot(&slot, "memory_budget_eviction", true) {
                Ok(retired) => {
                    resident_total = resident_total.saturating_sub(1);
                    total_bytes = total_bytes.saturating_sub(slot_bytes);
                    report.unloaded_stores.push(key);
                    report.retired_workers = report.retired_workers.saturating_add(retired);
                }
                Err(HostError::EvictionBlocked { reasons, .. }) => {
                    report.blocked_stores.insert(key, reasons);
                }
                Err(_) => {}
            }
        }
        report
    }

    fn collect_lru_resident_candidates(
        &self,
        exempt: Option<&CanonicalStoreId>,
    ) -> Vec<(Arc<StoreSlot<R>>, u64)> {
        let mut rows: Vec<(Duration, Arc<StoreSlot<R>>, u64)> = Vec::new();
        for slot in self.collect_slots() {
            if exempt.is_some_and(|id| id == &slot.store_id) {
                continue;
            }
            let state = slot
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let SlotResidency::Resident(entry) = &state.residency {
                let last = entry.leases.last_activity().max(state.meta.last_activity);
                let bytes = entry
                    .runtime
                    .attributed_live_bytes()
                    .saturating_add(entry.scope.cache().resident_bytes());
                rows.push((last, Arc::clone(&slot), bytes));
            }
        }
        rows.sort_by_key(|(last, _, _)| *last);
        rows.into_iter().map(|(_, slot, bytes)| (slot, bytes)).collect()
    }
}

enum IdleUnloadDecision {
    Unload(&'static str),
    Blocked(Vec<String>),
    NotDue,
}
