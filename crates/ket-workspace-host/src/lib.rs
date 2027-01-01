//! Multi-repository workspace hosting primitives shared between the optional per-user
//! local service (`#408`) and hosted multi-tenant `ket-server` without coupling their
//! deployments or trust models.
//!
//! Core guarantees:
//! - **Canonical store identity:** local aliases (symlinks, relative paths, nested
//!   subdirectories, `.ket/` paths, detached `.ket-lens/` lenses) resolve to one
//!   [`CanonicalStoreId::Local`]; hosted tenants resolve to [`CanonicalStoreId::Hosted`]
//!   (`ket-tenant-v1:<org>/<repo>`).
//! - **Lazy non-scanning discovery:** repositories register automatically on first access
//!   or clone strictly by walking upward from the requested path — never scanning drives,
//!   directories, or mounts.
//! - **Single-flight open & failure recovery:** concurrent callers targeting the same
//!   cold store share one activation while distinct repositories activate in parallel;
//!   activation failures and panics cleanly leave the slot cold for retry.
//! - **Lease-protected residency & zero cold resources:** active sessions, writes,
//!   verification jobs, subscriptions, and pending persistence block eviction; cold
//!   repositories retain zero loaded graphs, threads, or processes.
//! - **Scoped isolation:** keys (zero caller private signing keys), policies,
//!   subscriptions, and caches remain isolated per repository.
//! - **Disposable registry:** stores only non-authoritative routing hints and recovers
//!   transparently from deletion, corruption, moves, disconnected volumes, and `#425`
//!   backup/restore workflows.

pub mod error;
pub mod host;
pub mod identity;
pub mod lease;
pub mod lifecycle;
pub mod local;
pub mod registry;
pub mod scheduler;
pub mod scope;

pub use error::HostError;
pub use host::{
    HostTelemetryReport, HostedRuntime, LeasedStore, LifecycleWakeNotifier,
    RevocationCleanupReport, ScopedWorkspaceDiagnostics, StoreHealthStatus, StoreSlotReport,
    SweepReport, WorkspaceHost,
};
pub use identity::{
    discover_local_store, hosted_store_id_string, is_ket_store_dir, probe_local_store_fingerprint,
    CanonicalStoreId, DiscoveryResolution, DiscoveryTrigger, StoreFingerprint, StoreKind,
};
pub use lease::{LeaseGuard, LeaseKind, LeaseSummary};
pub use lifecycle::{
    HostEvictionPolicy, LifecycleClock, LifecycleEvaluation, ManualClock, MemoryPressureSignal,
    SystemClock, WorkspaceLifecyclePolicy, WorkspaceLifecycleReport, WorkspaceResidencyState,
    DEFAULT_MANAGED_IDLE_EXIT_SECS, DEFAULT_MANAGED_PRESSURE_IDLE_SECS,
    DEFAULT_MANAGED_WORKSPACE_UNLOAD_SECS, DEFAULT_MAX_UNLOAD_BACKOFF_SECS,
    DEFAULT_MCP_SESSION_GRACE_SECS, DEFAULT_MIN_RESIDENCY_SECS,
    DEFAULT_PRESSURE_UTILIZATION_THRESHOLD, DEFAULT_THRASH_WINDOW_SECS,
};
pub use local::{
    access_local_workspace, LocalOpenHook, LocalOpenOptions, LocalWorkspaceHost,
    LocalWorkspaceRuntime,
};
pub use registry::{
    DisposableRegistry, RegistryEntry, RegistryLoadStatus, RegistrySnapshot,
    REGISTRY_SCHEMA_VERSION,
};
pub use scheduler::{
    AggregateBudgetConfig, AggregateMemoryReport, AggregatePressureLevel, AggregateWorkScheduler,
    CancellationToken, HostMemorySnapshot, PressureReclaimReport, SchedulerTelemetryReport,
    ScopedQueueDiagnostics, ServiceBudgetTier, WorkClass, WorkPermit, WorkRequest,
    WorkspaceQueueReport, PROPOSED_QUIET_IDLE_CEILING_BYTES, PROPOSED_QUIET_IDLE_TARGET_BYTES,
    SERVICE_BUDGET_CONTRACT_ID, SERVICE_BUDGET_CONTRACT_STATUS, SERVICE_BUDGET_CONTRACT_VERSION,
};
pub use scope::{
    ScopedCacheStore, ScopedEvent, ScopedKeySet, ScopedPolicySet, ScopedStoreState,
    ScopedSubscription, ScopedSubscriptionHub, DEFAULT_SCOPED_CACHE_BUDGET_BYTES,
    DEFAULT_SCOPED_EVENT_BUFFER_CAPACITY,
};
