//! Aggregate memory budgets (`#423` proposed tiers), leased vs. evictable vs. in-flight
//! accounting, fair bounded operation scheduling, cancellation, revocation, and scoped
//! queueing diagnostics (`#412`).

use crate::error::HostError;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

/// `#423` proposed service budget contract identifier (kept unfrozen until review).
pub const SERVICE_BUDGET_CONTRACT_ID: &str = "ket-service-budgets";
/// `#423` proposed service budget contract version.
pub const SERVICE_BUDGET_CONTRACT_VERSION: u32 = 1;
/// `#423` contract lifecycle status (strictly `proposed`, never frozen by `#412`).
pub const SERVICE_BUDGET_CONTRACT_STATUS: &str = "proposed";

/// Quiet idle resident target from `#423` proposed contract (32 MiB).
pub const PROPOSED_QUIET_IDLE_TARGET_BYTES: u64 = 32 * MIB;
/// Quiet idle resident ceiling from `#423` proposed contract (64 MiB).
pub const PROPOSED_QUIET_IDLE_CEILING_BYTES: u64 = 64 * MIB;

/// Host memory tier matching `#423` `benchmarks/service-budgets/service-v1.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceBudgetTier {
    /// 8 to <16 GiB host tier: 128 MiB cache, 512 MiB resident target, 1.5 GiB ingestion ceiling.
    Budget8Gib,
    /// 16 to <32 GiB host tier: 512 MiB cache, 1024 MiB resident target, 3 GiB ingestion ceiling.
    Standard16Gib,
    /// 32+ GiB host tier: 1024 MiB cache, 2048 MiB resident target, 6 GiB ingestion ceiling.
    Workstation32PlusGib,
    /// Explicitly overridden custom budget configuration (e.g. tight low-memory churn limits).
    Custom,
}

impl ServiceBudgetTier {
    /// Canonical tier name matching `benchmarks/service-budgets/service-v1.json`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Budget8Gib => "budget_8gib",
            Self::Standard16Gib => "standard_16gib",
            Self::Workstation32PlusGib => "workstation_32plus_gib",
            Self::Custom => "custom",
        }
    }

    /// Map total physical host RAM in bytes to the corresponding `#423` proposed tier.
    pub const fn from_host_ram_bytes(ram_bytes: u64) -> Self {
        if ram_bytes < 16 * GIB {
            Self::Budget8Gib
        } else if ram_bytes < 32 * GIB {
            Self::Standard16Gib
        } else {
            Self::Workstation32PlusGib
        }
    }

    /// Detect the current host's proposed `#423` tier from available OS memory metadata.
    pub fn detect_host_tier() -> Self {
        detect_host_ram_bytes().map_or(Self::Standard16Gib, Self::from_host_ram_bytes)
    }

    /// Proposed aggregate evictable cache ceiling in bytes (128 / 512 / 1024 MiB).
    pub const fn proposed_aggregate_cache_bytes(self) -> u64 {
        match self {
            Self::Budget8Gib => 128 * MIB,
            Self::Standard16Gib | Self::Custom => 512 * MIB,
            Self::Workstation32PlusGib => 1024 * MIB,
        }
    }

    /// Proposed normal steady-state resident target in bytes (512 / 1024 / 2048 MiB).
    pub const fn proposed_normal_resident_target_bytes(self) -> u64 {
        match self {
            Self::Budget8Gib => 512 * MIB,
            Self::Standard16Gib | Self::Custom => 1024 * MIB,
            Self::Workstation32PlusGib => 2048 * MIB,
        }
    }

    /// Proposed aggregate ingestion ceiling in bytes (1.5 / 3 / 6 GiB).
    pub const fn proposed_aggregate_ingestion_ceiling_bytes(self) -> u64 {
        match self {
            Self::Budget8Gib => 1536 * MIB,
            Self::Standard16Gib | Self::Custom => 3072 * MIB,
            Self::Workstation32PlusGib => 6144 * MIB,
        }
    }

    /// Maximum concurrent fresh imports/expensive imports coordinated across stores (`#382`/`#412`):
    /// `1` on 8/16 GiB hosts, `2` on 32+ GiB workstations.
    pub const fn proposed_max_concurrent_imports(self) -> usize {
        match self {
            Self::Budget8Gib | Self::Standard16Gib => 1,
            Self::Workstation32PlusGib => 2,
            Self::Custom => 4,
        }
    }
}

const fn default_max_concurrent_imports() -> usize {
    1
}

#[cfg(target_os = "linux")]
fn detect_host_ram_bytes() -> Option<u64> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            if let Some(kib) = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
            {
                return Some(kib.saturating_mul(1024));
            }
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
const fn detect_host_ram_bytes() -> Option<u64> {
    None
}

/// Aggregate memory budget and fair scheduling configuration derived from `#423` proposed
/// host tiers without freezing limits.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AggregateBudgetConfig {
    /// Selected `#423` proposed tier (`budget_8gib`, `standard_16gib`, `workstation_32plus_gib`, or `custom`).
    pub tier: ServiceBudgetTier,
    /// Aggregate evictable cache budget across all resident repositories.
    pub aggregate_cache_bytes: u64,
    /// Normal steady-state resident memory target across the service process tree.
    pub normal_resident_target_bytes: u64,
    /// Aggregate ingestion peak ceiling across the service process tree.
    pub aggregate_ingestion_ceiling_bytes: u64,
    /// Maximum number of expensive operations executing simultaneously across all repositories.
    pub max_concurrent_expensive_ops: usize,
    /// Maximum number of concurrent fresh/expensive import operations across all repositories (`#382`).
    #[serde(default = "default_max_concurrent_imports")]
    pub max_concurrent_imports: usize,
    /// Maximum simultaneous expensive operations per repository while other repositories wait.
    pub max_per_workspace_in_flight_ops: usize,
    /// Hard upper bound on total queued operations waiting for admission.
    pub max_queue_depth: usize,
    /// Hard upper bound on queued operations per repository (prevents queue monopolization).
    pub max_per_workspace_queued: usize,
    /// Hard upper bound on queued operations per actor/trust boundary (prevents actor starvation).
    pub max_per_actor_queued: usize,
    /// Maximum time a queued operation waits before failing closed with backpressure.
    pub max_queue_wait_ms: u64,
    /// Utilization ratio triggering elevated pressure (proactive worker retirement).
    pub elevated_pressure_ratio: f64,
    /// Utilization ratio triggering high pressure (LRU eviction of cold/unprotected workspaces).
    pub high_pressure_ratio: f64,
}

impl Default for AggregateBudgetConfig {
    fn default() -> Self {
        Self::for_tier(ServiceBudgetTier::detect_host_tier())
    }
}

impl AggregateBudgetConfig {
    /// Build proposed `#423` budget configuration for `tier` without freezing limits.
    pub const fn for_tier(tier: ServiceBudgetTier) -> Self {
        Self {
            tier,
            aggregate_cache_bytes: tier.proposed_aggregate_cache_bytes(),
            normal_resident_target_bytes: tier.proposed_normal_resident_target_bytes(),
            aggregate_ingestion_ceiling_bytes: tier.proposed_aggregate_ingestion_ceiling_bytes(),
            max_concurrent_expensive_ops: 4,
            max_concurrent_imports: tier.proposed_max_concurrent_imports(),
            max_per_workspace_in_flight_ops: 2,
            max_queue_depth: 64,
            max_per_workspace_queued: 16,
            max_per_actor_queued: 16,
            max_queue_wait_ms: 30_000,
            elevated_pressure_ratio: 0.75,
            high_pressure_ratio: 0.90,
        }
    }

    /// Build a custom tight memory configuration (for explicit operator caps or churn testing).
    pub const fn custom(
        aggregate_cache_bytes: u64,
        normal_resident_target_bytes: u64,
        aggregate_ingestion_ceiling_bytes: u64,
    ) -> Self {
        Self {
            tier: ServiceBudgetTier::Custom,
            aggregate_cache_bytes,
            normal_resident_target_bytes,
            aggregate_ingestion_ceiling_bytes,
            max_concurrent_expensive_ops: 4,
            max_concurrent_imports: 4,
            max_per_workspace_in_flight_ops: 2,
            max_queue_depth: 64,
            max_per_workspace_queued: 16,
            max_per_actor_queued: 16,
            max_queue_wait_ms: 30_000,
            elevated_pressure_ratio: 0.75,
            high_pressure_ratio: 0.90,
        }
    }

    /// Override the aggregate cache ceiling while marking explicit overrides cleanly.
    pub const fn with_aggregate_cache_bytes(mut self, bytes: u64) -> Self {
        self.aggregate_cache_bytes = bytes;
        self
    }

    /// Override the normal resident target in bytes.
    pub const fn with_normal_resident_target_bytes(mut self, bytes: u64) -> Self {
        self.normal_resident_target_bytes = bytes;
        self
    }

    /// Override the aggregate ingestion ceiling in bytes.
    pub const fn with_aggregate_ingestion_ceiling_bytes(mut self, bytes: u64) -> Self {
        self.aggregate_ingestion_ceiling_bytes = bytes;
        self
    }

    /// Override concurrency limits for expensive operations.
    pub const fn with_concurrency(
        mut self,
        max_concurrent_expensive_ops: usize,
        max_per_workspace_in_flight_ops: usize,
    ) -> Self {
        self.max_concurrent_expensive_ops = max_concurrent_expensive_ops;
        self.max_per_workspace_in_flight_ops = max_per_workspace_in_flight_ops;
        if matches!(self.tier, ServiceBudgetTier::Custom) {
            self.max_concurrent_imports = max_concurrent_expensive_ops;
        }
        self
    }

    /// Override maximum concurrent fresh/expensive import operations across stores (`#382`).
    pub const fn with_max_concurrent_imports(mut self, max_concurrent_imports: usize) -> Self {
        self.max_concurrent_imports = max_concurrent_imports;
        self
    }

    /// Override bounded queue depth and wait limits.
    pub const fn with_queue_bounds(
        mut self,
        max_queue_depth: usize,
        max_per_workspace_queued: usize,
        max_per_actor_queued: usize,
        max_queue_wait: Duration,
    ) -> Self {
        self.max_queue_depth = max_queue_depth;
        self.max_per_workspace_queued = max_per_workspace_queued;
        self.max_per_actor_queued = max_per_actor_queued;
        self.max_queue_wait_ms = max_queue_wait.as_millis() as u64;
        self
    }

    /// Maximum time a queued operation may wait before timing out.
    pub const fn max_queue_wait(&self) -> Duration {
        Duration::from_millis(self.max_queue_wait_ms)
    }
}

/// Coarse aggregate memory pressure classification reported across control and scoped diagnostics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AggregatePressureLevel {
    #[default]
    Normal,
    Elevated,
    High,
    Critical,
}

impl AggregatePressureLevel {
    /// Canonical lowercase representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Elevated => "elevated",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// Classification of service operations for scheduling priority and concurrency gating.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkClass {
    /// Fast interactive reads (`status`, `context`, `search`, `read`, `diagnostics`).
    InteractiveRead,
    /// Lightweight interactive mutations (`edit`, `land` submit, `lens` metadata updates).
    InteractiveWrite,
    /// Expensive verification or dry-check jobs spawning compilers or witnesses.
    ExpensiveVerify,
    /// Expensive multi-file imports, checkouts, remote syncs, inventory scans, or range diffs.
    ExpensiveImport,
}

impl WorkClass {
    /// Return `true` when this class consumes an expensive-operation concurrency slot and
    /// participates in bounded backpressure queueing.
    pub const fn is_expensive(self) -> bool {
        matches!(self, Self::ExpensiveVerify | Self::ExpensiveImport)
    }

    /// Priority rank (lower is higher priority).
    const fn priority_rank(self) -> u8 {
        match self {
            Self::InteractiveRead => 0,
            Self::InteractiveWrite => 1,
            Self::ExpensiveVerify => 2,
            Self::ExpensiveImport => 3,
        }
    }
}

/// Descriptor of an incoming operation requesting aggregate memory and concurrency admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkRequest {
    /// Canonical store key targeted by this operation.
    pub store_key: String,
    /// Authenticated caller actor identifier.
    pub actor_id: String,
    /// Opaque trust-boundary digest scoping reservations and diagnostics.
    pub trust_boundary_id: String,
    /// Operation scheduling class.
    pub work_class: WorkClass,
    /// Estimated peak in-flight memory reservation in bytes.
    pub estimated_bytes: u64,
    /// Structural operation label (never contains source code or secrets).
    pub operation_label: String,
}

/// Snapshot of current host memory usage supplied to the scheduler for admission decisions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostMemorySnapshot {
    /// Resident attributed + scoped cache bytes on currently leased/protected repositories.
    pub leased_resident_bytes: u64,
    /// Resident attributed + scoped cache bytes on currently unprotected (evictable) repositories.
    pub evictable_resident_bytes: u64,
    /// Total attributed memory of live language/evidence worker processes.
    pub worker_pool_bytes: u64,
    /// Number of active leases across all repositories.
    pub active_leases: usize,
}

impl HostMemorySnapshot {
    /// Sum of leased, evictable, and live worker memory bytes.
    pub const fn total_resident_and_worker_bytes(self) -> u64 {
        self.leased_resident_bytes
            .saturating_add(self.evictable_resident_bytes)
            .saturating_add(self.worker_pool_bytes)
    }
}

/// Event-driven cancellation token that wakes any queued operation immediately on cancel.
#[derive(Clone, Default)]
pub struct CancellationToken {
    inner: Arc<CancellationInner>,
}

#[derive(Default)]
struct CancellationInner {
    cancelled: AtomicBool,
    waiters: Mutex<Vec<Weak<SchedulerCore>>>,
}

impl fmt::Debug for CancellationToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancellationToken")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

impl CancellationToken {
    /// Create a fresh uncancelled token.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return `true` if cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::SeqCst)
    }

    /// Cancel this token and immediately wake every attached scheduler waiter.
    pub fn cancel(&self) {
        self.inner.cancelled.store(true, Ordering::SeqCst);
        let cores: Vec<Arc<SchedulerCore>> = {
            let mut waiters = self
                .inner
                .waiters
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut live = Vec::new();
            waiters.retain(|w| {
                if let Some(c) = w.upgrade() {
                    live.push(c);
                    true
                } else {
                    false
                }
            });
            live
        };
        for core in cores {
            let _guard = core
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            core.cv.notify_all();
        }
    }

    fn attach(&self, core: &Arc<SchedulerCore>) {
        let mut waiters = self
            .inner
            .waiters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        waiters.retain(|w| w.strong_count() > 0);
        waiters.push(Arc::downgrade(core));
    }
}

/// Summary of an aggregate pressure reclamation pass invoked before admission or eviction.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PressureReclaimReport {
    pub evicted_stores: Vec<String>,
    pub retired_workers: usize,
    pub reclaimed_bytes_estimate: u64,
}

/// Aggregate memory accounting summary combining leased, evictable, worker, and in-flight bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AggregateMemoryReport {
    pub contract_id: String,
    pub contract_version: u32,
    pub contract_status: String,
    pub limits_frozen: bool,
    pub host_tier: String,
    pub aggregate_cache_budget_bytes: u64,
    pub normal_resident_target_bytes: u64,
    pub aggregate_ingestion_ceiling_bytes: u64,
    pub quiet_idle_target_bytes: u64,
    pub quiet_idle_ceiling_bytes: u64,
    pub leased_resident_bytes: u64,
    pub evictable_resident_bytes: u64,
    pub in_flight_reserved_bytes: u64,
    pub queued_requested_bytes: u64,
    pub worker_pool_bytes: u64,
    pub total_committed_bytes: u64,
    pub pressure_level: AggregatePressureLevel,
    pub pressure_reasons: Vec<String>,
}

/// Per-workspace structural queueing and in-flight reservation summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceQueueReport {
    pub active_ops: usize,
    pub active_expensive_ops: usize,
    pub queued_ops: usize,
    pub in_flight_reserved_bytes: u64,
    pub queued_requested_bytes: u64,
    pub admitted_total: u64,
    pub queue_rejections_total: u64,
}

/// Process-wide structural scheduler and queueing telemetry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SchedulerTelemetryReport {
    pub active_ops: usize,
    pub active_expensive_ops: usize,
    pub active_interactive_ops: usize,
    pub queued_ops: usize,
    pub queued_expensive_ops: usize,
    pub queued_interactive_ops: usize,
    pub max_concurrent_expensive_ops: usize,
    pub max_per_workspace_in_flight_ops: usize,
    pub max_queue_depth: usize,
    pub max_per_workspace_queued: usize,
    pub max_per_actor_queued: usize,
    pub in_flight_reserved_bytes: u64,
    pub queued_requested_bytes: u64,
    pub peak_queue_depth: usize,
    pub peak_in_flight_bytes: u64,
    pub admitted_total: u64,
    pub queued_total: u64,
    pub rejected_queue_full_total: u64,
    pub rejected_memory_limit_total: u64,
    pub cancelled_queued_total: u64,
    pub timed_out_queued_total: u64,
    pub revoked_queued_total: u64,
    pub evictions_for_admission_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_queue_wait_us: Option<u64>,
    pub max_queue_wait_us: u64,
}

/// Strictly caller-scoped queueing diagnostics for one authorized repository and trust boundary.
///
/// Never reveals other repositories, other actors, or cross-tenant queue contents.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopedQueueDiagnostics {
    pub store_active_ops: usize,
    pub store_active_expensive_ops: usize,
    pub store_queued_ops: usize,
    pub store_in_flight_reserved_bytes: u64,
    pub caller_active_ops: usize,
    pub caller_queued_ops: usize,
    pub caller_in_flight_reserved_bytes: u64,
    pub aggregate_pressure_level: AggregatePressureLevel,
}

#[derive(Debug)]
struct ActiveReservation {
    store_key: String,
    trust_boundary_id: String,
    work_class: WorkClass,
    reserved_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaiterOutcome {
    Pending,
    Revoked,
}

#[derive(Debug)]
struct QueuedWaiter {
    id: u64,
    store_key: String,
    actor_id: String,
    trust_boundary_id: String,
    work_class: WorkClass,
    estimated_bytes: u64,
    enqueued_at: Instant,
    skipped_rounds: u32,
    outcome: WaiterOutcome,
}

#[derive(Debug, Default)]
struct PerStoreStats {
    active_ops: usize,
    active_expensive_ops: usize,
    queued_ops: usize,
    in_flight_reserved_bytes: u64,
    queued_requested_bytes: u64,
    admitted_total: u64,
    queue_rejections_total: u64,
}

struct SchedulerState {
    config: AggregateBudgetConfig,
    shutting_down: bool,
    next_id: u64,
    active: BTreeMap<u64, ActiveReservation>,
    queue: VecDeque<QueuedWaiter>,
    store_stats: BTreeMap<String, PerStoreStats>,
    actor_queued: BTreeMap<(String, String), usize>,
    fair_cursor_stores: VecDeque<String>,
    in_flight_reserved_bytes: u64,
    queued_requested_bytes: u64,
    active_expensive_ops: usize,
    active_import_ops: usize,
    active_interactive_ops: usize,
    peak_queue_depth: usize,
    peak_in_flight_bytes: u64,
    admitted_total: u64,
    queued_total: u64,
    rejected_queue_full_total: u64,
    rejected_memory_limit_total: u64,
    cancelled_queued_total: u64,
    timed_out_queued_total: u64,
    revoked_queued_total: u64,
    evictions_for_admission_total: u64,
    last_queue_wait_us: Option<u64>,
    max_queue_wait_us: u64,
}

impl SchedulerState {
    const fn new(config: AggregateBudgetConfig) -> Self {
        Self {
            config,
            shutting_down: false,
            next_id: 1,
            active: BTreeMap::new(),
            queue: VecDeque::new(),
            store_stats: BTreeMap::new(),
            actor_queued: BTreeMap::new(),
            fair_cursor_stores: VecDeque::new(),
            in_flight_reserved_bytes: 0,
            queued_requested_bytes: 0,
            active_expensive_ops: 0,
            active_import_ops: 0,
            active_interactive_ops: 0,
            peak_queue_depth: 0,
            peak_in_flight_bytes: 0,
            admitted_total: 0,
            queued_total: 0,
            rejected_queue_full_total: 0,
            rejected_memory_limit_total: 0,
            cancelled_queued_total: 0,
            timed_out_queued_total: 0,
            revoked_queued_total: 0,
            evictions_for_admission_total: 0,
            last_queue_wait_us: None,
            max_queue_wait_us: 0,
        }
    }

    const fn effective_memory_ceiling(&self, _class: WorkClass) -> u64 {
        let ceiling = self.config.aggregate_ingestion_ceiling_bytes;
        if ceiling == 0 {
            u64::MAX
        } else {
            ceiling
        }
    }

    fn can_admit_now(
        &self,
        store_key: &str,
        class: WorkClass,
        estimated_bytes: u64,
        mem: HostMemorySnapshot,
        other_stores_waiting: bool,
    ) -> bool {
        let ceiling = self.effective_memory_ceiling(class);
        let projected = mem
            .total_resident_and_worker_bytes()
            .saturating_add(self.in_flight_reserved_bytes)
            .saturating_add(estimated_bytes);
        if projected > ceiling {
            return false;
        }
        if !class.is_expensive() {
            return true;
        }
        let max_conc = self.config.max_concurrent_expensive_ops.max(1);
        if self.active_expensive_ops >= max_conc {
            return false;
        }
        if class == WorkClass::ExpensiveImport {
            let max_imports = self.config.max_concurrent_imports.max(1).min(max_conc);
            if self.active_import_ops >= max_imports {
                return false;
            }
        }
        if other_stores_waiting {
            let store_active_exp = self
                .store_stats
                .get(store_key)
                .map_or(0, |s| s.active_expensive_ops);
            let per_ws_cap = self.config.max_per_workspace_in_flight_ops.max(1);
            if store_active_exp >= per_ws_cap {
                return false;
            }
        }
        true
    }

    fn select_next_fair_waiter_idx(&self, mem: HostMemorySnapshot) -> Option<usize> {
        if self.queue.is_empty() {
            return None;
        }
        let distinct_waiting_stores = {
            let mut stores = std::collections::BTreeSet::new();
            for w in &self.queue {
                if w.outcome == WaiterOutcome::Pending {
                    stores.insert(w.store_key.as_str());
                }
            }
            stores.len()
        };

        let mut best: Option<(usize, (u8, usize, u32, usize))> = None;
        for (idx, w) in self.queue.iter().enumerate() {
            if w.outcome != WaiterOutcome::Pending {
                continue;
            }
            let other_stores_waiting = distinct_waiting_stores > 1;
            if !self.can_admit_now(
                &w.store_key,
                w.work_class,
                w.estimated_bytes,
                mem,
                other_stores_waiting,
            ) {
                continue;
            }
            let aged_rank = if w.skipped_rounds >= 3 {
                0
            } else {
                w.work_class.priority_rank()
            };
            let cursor_pos = self
                .fair_cursor_stores
                .iter()
                .position(|s| s == &w.store_key)
                .map_or(0, |pos| pos.saturating_add(1));
            let store_active = self
                .store_stats
                .get(&w.store_key)
                .map_or(0, |s| s.active_expensive_ops);
            let score = (aged_rank, store_active, u32::MAX - w.skipped_rounds, cursor_pos);
            if best.as_ref().is_none_or(|(_, best_score)| score < *best_score) {
                best = Some((idx, score));
            }
        }
        best.map(|(idx, _)| idx)
    }

    fn rotate_fair_cursor(&mut self, store_key: &str) {
        self.fair_cursor_stores.retain(|s| s != store_key);
        self.fair_cursor_stores.push_back(store_key.to_owned());
        if self.fair_cursor_stores.len() > 256 {
            self.fair_cursor_stores.pop_front();
        }
    }

    fn register_active(
        &mut self,
        id: u64,
        store_key: String,
        trust_boundary_id: String,
        work_class: WorkClass,
        reserved_bytes: u64,
    ) {
        self.in_flight_reserved_bytes = self
            .in_flight_reserved_bytes
            .saturating_add(reserved_bytes);
        if self.in_flight_reserved_bytes > self.peak_in_flight_bytes {
            self.peak_in_flight_bytes = self.in_flight_reserved_bytes;
        }
        if work_class.is_expensive() {
            self.active_expensive_ops += 1;
            if work_class == WorkClass::ExpensiveImport {
                self.active_import_ops += 1;
            }
        } else {
            self.active_interactive_ops += 1;
        }
        self.admitted_total = self.admitted_total.saturating_add(1);
        let entry = self.store_stats.entry(store_key.clone()).or_default();
        entry.active_ops += 1;
        if work_class.is_expensive() {
            entry.active_expensive_ops += 1;
        }
        entry.in_flight_reserved_bytes = entry
            .in_flight_reserved_bytes
            .saturating_add(reserved_bytes);
        entry.admitted_total = entry.admitted_total.saturating_add(1);
        if work_class.is_expensive() {
            self.rotate_fair_cursor(&store_key);
        }
        self.active.insert(
            id,
            ActiveReservation {
                store_key,
                trust_boundary_id,
                work_class,
                reserved_bytes,
            },
        );
    }

    fn remove_waiter_by_id(&mut self, waiter_id: u64) -> Option<QueuedWaiter> {
        let pos = self.queue.iter().position(|w| w.id == waiter_id)?;
        let waiter = self.queue.remove(pos)?;
        self.decrement_queued_accounting(&waiter);
        Some(waiter)
    }

    fn decrement_queued_accounting(&mut self, waiter: &QueuedWaiter) {
        self.queued_requested_bytes = self
            .queued_requested_bytes
            .saturating_sub(waiter.estimated_bytes);
        if let Some(st) = self.store_stats.get_mut(&waiter.store_key) {
            st.queued_ops = st.queued_ops.saturating_sub(1);
            st.queued_requested_bytes = st
                .queued_requested_bytes
                .saturating_sub(waiter.estimated_bytes);
        }
        let actor_key = (waiter.store_key.clone(), waiter.actor_id.clone());
        if let Some(count) = self.actor_queued.get_mut(&actor_key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.actor_queued.remove(&actor_key);
            }
        }
    }
}

struct SchedulerCore {
    state: Mutex<SchedulerState>,
    cv: Condvar,
}

/// RAII permit representing an admitted in-flight service operation and its reserved memory.
///
/// Automatically releases its concurrency slot and memory reservation on drop (including
/// unwind/panic) and wakes the next fair waiter on the scheduler condition variable.
pub struct WorkPermit {
    reservation_id: u64,
    store_key: String,
    actor_id: String,
    trust_boundary_id: String,
    work_class: WorkClass,
    reserved_bytes: u64,
    waited_us: u64,
    waited_in_queue: bool,
    core: Arc<SchedulerCore>,
}

impl fmt::Debug for WorkPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkPermit")
            .field("reservation_id", &self.reservation_id)
            .field("store_key", &self.store_key)
            .field("work_class", &self.work_class)
            .field("reserved_bytes", &self.reserved_bytes)
            .field("waited_in_queue", &self.waited_in_queue)
            .field("waited_us", &self.waited_us)
            .finish_non_exhaustive()
    }
}

impl WorkPermit {
    /// Unique reservation identifier.
    pub const fn reservation_id(&self) -> u64 {
        self.reservation_id
    }

    /// Store key bound to this permit.
    pub fn store_key(&self) -> &str {
        &self.store_key
    }

    /// Actor bound to this permit.
    pub fn actor_id(&self) -> &str {
        &self.actor_id
    }

    /// Trust boundary bound to this permit.
    pub fn trust_boundary_id(&self) -> &str {
        &self.trust_boundary_id
    }

    /// Scheduling class of this operation.
    pub const fn work_class(&self) -> WorkClass {
        self.work_class
    }

    /// Reserved in-flight memory in bytes.
    pub const fn reserved_bytes(&self) -> u64 {
        self.reserved_bytes
    }

    /// Whether this operation had to wait in the bounded queue before admission.
    pub const fn waited_in_queue(&self) -> bool {
        self.waited_in_queue
    }

    /// Microseconds spent waiting in the bounded queue (`0` when admitted immediately).
    pub const fn waited_us(&self) -> u64 {
        self.waited_us
    }
}

impl Drop for WorkPermit {
    fn drop(&mut self) {
        let mut guard = self
            .core
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(res) = guard.active.remove(&self.reservation_id) {
            guard.in_flight_reserved_bytes = guard
                .in_flight_reserved_bytes
                .saturating_sub(res.reserved_bytes);
            if res.work_class.is_expensive() {
                guard.active_expensive_ops = guard.active_expensive_ops.saturating_sub(1);
                if res.work_class == WorkClass::ExpensiveImport {
                    guard.active_import_ops = guard.active_import_ops.saturating_sub(1);
                }
            } else {
                guard.active_interactive_ops = guard.active_interactive_ops.saturating_sub(1);
            }
            if let Some(st) = guard.store_stats.get_mut(&res.store_key) {
                st.active_ops = st.active_ops.saturating_sub(1);
                if res.work_class.is_expensive() {
                    st.active_expensive_ops = st.active_expensive_ops.saturating_sub(1);
                }
                st.in_flight_reserved_bytes = st
                    .in_flight_reserved_bytes
                    .saturating_sub(res.reserved_bytes);
            }
        }
        self.core.cv.notify_all();
    }
}

/// Fair, bounded, event-driven aggregate work scheduler enforcing service memory ceilings,
/// concurrency limits, per-workspace and per-actor fairness, cancellation, and revocation.
pub struct AggregateWorkScheduler {
    core: Arc<SchedulerCore>,
}

impl fmt::Debug for AggregateWorkScheduler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let report = self.telemetry_report();
        f.debug_struct("AggregateWorkScheduler")
            .field("active_ops", &report.active_ops)
            .field("queued_ops", &report.queued_ops)
            .field("in_flight_reserved_bytes", &report.in_flight_reserved_bytes)
            .finish()
    }
}

impl AggregateWorkScheduler {
    /// Construct a new aggregate work scheduler with `config`.
    pub fn new(config: AggregateBudgetConfig) -> Self {
        Self {
            core: Arc::new(SchedulerCore {
                state: Mutex::new(SchedulerState::new(config)),
                cv: Condvar::new(),
            }),
        }
    }

    /// Snapshot the current [`AggregateBudgetConfig`].
    pub fn config(&self) -> AggregateBudgetConfig {
        self.core
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .config
            .clone()
    }

    /// Replace the aggregate budget configuration at runtime and notify any waiting work.
    pub fn set_config(&self, config: AggregateBudgetConfig) {
        let mut guard = self
            .core
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.config = config;
        self.core.cv.notify_all();
    }

    /// Notify queued waiters that resident or leased memory was released (e.g. lease drop or unload).
    pub fn notify_memory_released(&self) {
        let _guard = self
            .core
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.core.cv.notify_all();
    }

    /// Enter shutdown, immediately waking and failing all queued operations with
    /// [`HostError::ShuttingDown`].
    pub fn shutdown(&self) {
        let mut guard = self
            .core
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.shutting_down = true;
        self.core.cv.notify_all();
    }

    /// Immediately cancel and wake any queued operations belonging to `(store_key, actor_id)`.
    /// Returns the number of queued operations revoked.
    pub fn revoke_actor(&self, store_key: &str, actor_id: &str) -> usize {
        let mut guard = self
            .core
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut revoked = 0usize;
        for waiter in &mut guard.queue {
            if waiter.outcome == WaiterOutcome::Pending
                && waiter.store_key == store_key
                && waiter.actor_id == actor_id
            {
                waiter.outcome = WaiterOutcome::Revoked;
                revoked += 1;
            }
        }
        if revoked > 0 {
            guard.revoked_queued_total = guard.revoked_queued_total.saturating_add(revoked as u64);
            self.core.cv.notify_all();
        }
        revoked
    }

    /// Immediately cancel and wake any queued operations bound to `trust_boundary_id`.
    pub fn revoke_trust_boundary(&self, trust_boundary_id: &str) -> usize {
        let mut guard = self
            .core
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut revoked = 0usize;
        for waiter in &mut guard.queue {
            if waiter.outcome == WaiterOutcome::Pending
                && waiter.trust_boundary_id == trust_boundary_id
            {
                waiter.outcome = WaiterOutcome::Revoked;
                revoked += 1;
            }
        }
        if revoked > 0 {
            guard.revoked_queued_total = guard.revoked_queued_total.saturating_add(revoked as u64);
            self.core.cv.notify_all();
        }
        revoked
    }

    /// Acquire a [`WorkPermit`] for `request`, performing synchronous pressure reclamation
    /// (`reclaim_fn`) when memory headroom is tight and fairly queueing via `Condvar` when
    /// concurrency or memory capacity is currently occupied.
    pub fn acquire<FMem, FReclaim>(
        &self,
        request: WorkRequest,
        cancel: Option<&CancellationToken>,
        measure_memory: FMem,
        reclaim_pressure: FReclaim,
    ) -> Result<WorkPermit, HostError>
    where
        FMem: Fn() -> HostMemorySnapshot,
        FReclaim: Fn(u64) -> PressureReclaimReport,
    {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(HostError::Cancelled {
                operation: request.operation_label,
            });
        }
        if let Some(tok) = cancel {
            tok.attach(&self.core);
        }

        let initial_config = self.config();
        let ceiling = initial_config.aggregate_ingestion_ceiling_bytes;
        if ceiling > 0 && request.estimated_bytes > ceiling {
            let mut guard = self
                .core
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.rejected_memory_limit_total =
                guard.rejected_memory_limit_total.saturating_add(1);
            return Err(HostError::MemoryLimitExceeded {
                requested_bytes: request.estimated_bytes,
                committed_bytes: guard.in_flight_reserved_bytes,
                ceiling_bytes: ceiling,
            });
        }

        let mut mem = measure_memory();
        let needed_reclaim = {
            let guard = self
                .core
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let eff_ceiling = guard.effective_memory_ceiling(request.work_class);
            let projected = mem
                .total_resident_and_worker_bytes()
                .saturating_add(guard.in_flight_reserved_bytes)
                .saturating_add(request.estimated_bytes);
            if projected > eff_ceiling && (mem.evictable_resident_bytes > 0 || mem.worker_pool_bytes > 0) {
                projected.saturating_sub(eff_ceiling)
            } else {
                0
            }
        };
        if needed_reclaim > 0 {
            let reclaimed = reclaim_pressure(needed_reclaim);
            if !reclaimed.evicted_stores.is_empty() || reclaimed.retired_workers > 0 {
                let mut guard = self
                    .core
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.evictions_for_admission_total = guard
                    .evictions_for_admission_total
                    .saturating_add(reclaimed.evicted_stores.len() as u64);
            }
            mem = measure_memory();
        }

        let enqueue_start = Instant::now();
        let waiter_id: u64 = {
            let mut guard = self
                .core
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.shutting_down {
                return Err(HostError::ShuttingDown);
            }
            if cancel.is_some_and(CancellationToken::is_cancelled) {
                return Err(HostError::Cancelled {
                    operation: request.operation_label,
                });
            }

            let queue_empty_for_class = if request.work_class.is_expensive() {
                guard
                    .queue
                    .iter()
                    .all(|w| w.outcome != WaiterOutcome::Pending)
            } else {
                true
            };
            if queue_empty_for_class
                && guard.can_admit_now(
                    &request.store_key,
                    request.work_class,
                    request.estimated_bytes,
                    mem,
                    false,
                )
            {
                let id = guard.next_id;
                guard.next_id = guard.next_id.saturating_add(1);
                guard.register_active(
                    id,
                    request.store_key.clone(),
                    request.trust_boundary_id.clone(),
                    request.work_class,
                    request.estimated_bytes,
                );
                return Ok(WorkPermit {
                    reservation_id: id,
                    store_key: request.store_key,
                    actor_id: request.actor_id,
                    trust_boundary_id: request.trust_boundary_id,
                    work_class: request.work_class,
                    reserved_bytes: request.estimated_bytes,
                    waited_us: 0,
                    waited_in_queue: false,
                    core: Arc::clone(&self.core),
                });
            }

            let eff_ceiling = guard.effective_memory_ceiling(request.work_class);
            let projected = mem
                .total_resident_and_worker_bytes()
                .saturating_add(guard.in_flight_reserved_bytes)
                .saturating_add(request.estimated_bytes);
            if projected > eff_ceiling
                && guard.in_flight_reserved_bytes == 0
                && mem.active_leases == 0
                && mem.evictable_resident_bytes == 0
                && mem.worker_pool_bytes == 0
            {
                guard.rejected_memory_limit_total =
                    guard.rejected_memory_limit_total.saturating_add(1);
                return Err(HostError::MemoryLimitExceeded {
                    requested_bytes: request.estimated_bytes,
                    committed_bytes: mem
                        .total_resident_and_worker_bytes()
                        .saturating_add(guard.in_flight_reserved_bytes),
                    ceiling_bytes: eff_ceiling,
                });
            }

            if guard.queue.len() >= guard.config.max_queue_depth {
                guard.rejected_queue_full_total =
                    guard.rejected_queue_full_total.saturating_add(1);
                guard
                    .store_stats
                    .entry(request.store_key)
                    .or_default()
                    .queue_rejections_total += 1;
                return Err(HostError::QueueFull {
                    scope: "service".to_owned(),
                    depth: guard.queue.len(),
                    limit: guard.config.max_queue_depth,
                });
            }
            let ws_queued = guard
                .store_stats
                .get(&request.store_key)
                .map_or(0, |s| s.queued_ops);
            if ws_queued >= guard.config.max_per_workspace_queued {
                guard.rejected_queue_full_total =
                    guard.rejected_queue_full_total.saturating_add(1);
                guard
                    .store_stats
                    .entry(request.store_key)
                    .or_default()
                    .queue_rejections_total += 1;
                return Err(HostError::QueueFull {
                    scope: "workspace".to_owned(),
                    depth: ws_queued,
                    limit: guard.config.max_per_workspace_queued,
                });
            }
            let actor_key = (request.store_key.clone(), request.actor_id.clone());
            let actor_q = guard.actor_queued.get(&actor_key).copied().unwrap_or(0);
            if actor_q >= guard.config.max_per_actor_queued {
                guard.rejected_queue_full_total =
                    guard.rejected_queue_full_total.saturating_add(1);
                guard
                    .store_stats
                    .entry(request.store_key)
                    .or_default()
                    .queue_rejections_total += 1;
                return Err(HostError::QueueFull {
                    scope: "actor".to_owned(),
                    depth: actor_q,
                    limit: guard.config.max_per_actor_queued,
                });
            }

            let id = guard.next_id;
            guard.next_id = guard.next_id.saturating_add(1);
            guard.queued_total = guard.queued_total.saturating_add(1);
            guard.queued_requested_bytes = guard
                .queued_requested_bytes
                .saturating_add(request.estimated_bytes);
            {
                let st = guard
                    .store_stats
                    .entry(request.store_key.clone())
                    .or_default();
                st.queued_ops += 1;
                st.queued_requested_bytes = st
                    .queued_requested_bytes
                    .saturating_add(request.estimated_bytes);
            }
            *guard.actor_queued.entry(actor_key).or_insert(0) += 1;
            guard.queue.push_back(QueuedWaiter {
                id,
                store_key: request.store_key.clone(),
                actor_id: request.actor_id.clone(),
                trust_boundary_id: request.trust_boundary_id.clone(),
                work_class: request.work_class,
                estimated_bytes: request.estimated_bytes,
                enqueued_at: enqueue_start,
                skipped_rounds: 0,
                outcome: WaiterOutcome::Pending,
            });
            if guard.queue.len() > guard.peak_queue_depth {
                guard.peak_queue_depth = guard.queue.len();
            }
            id
        };

        let deadline = enqueue_start + initial_config.max_queue_wait();
        loop {
            let mem_now = measure_memory();
            let mut needs_reclaim = 0u64;
            {
                let mut guard = self
                    .core
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);

                let status = guard
                    .queue
                    .iter()
                    .find(|w| w.id == waiter_id)
                    .map(|w| w.outcome);
                if status == Some(WaiterOutcome::Revoked) {
                    let _ = guard.remove_waiter_by_id(waiter_id);
                    self.core.cv.notify_all();
                    return Err(HostError::Revoked {
                        store_key: request.store_key,
                        actor_id: request.actor_id,
                    });
                }
                if guard.shutting_down {
                    let _ = guard.remove_waiter_by_id(waiter_id);
                    self.core.cv.notify_all();
                    return Err(HostError::ShuttingDown);
                }
                if cancel.is_some_and(CancellationToken::is_cancelled) {
                    let _ = guard.remove_waiter_by_id(waiter_id);
                    guard.cancelled_queued_total = guard.cancelled_queued_total.saturating_add(1);
                    self.core.cv.notify_all();
                    return Err(HostError::Cancelled {
                        operation: request.operation_label,
                    });
                }

                if let Some(selected_idx) = guard.select_next_fair_waiter_idx(mem_now) {
                    if guard.queue[selected_idx].id == waiter_id {
                        let waiter = guard
                            .remove_waiter_by_id(waiter_id)
                            .expect("selected waiter present");
                        for other in &mut guard.queue {
                            if other.outcome == WaiterOutcome::Pending
                                && other.enqueued_at < waiter.enqueued_at
                            {
                                other.skipped_rounds = other.skipped_rounds.saturating_add(1);
                            }
                        }
                        let waited_us = enqueue_start.elapsed().as_micros() as u64;
                        guard.last_queue_wait_us = Some(waited_us);
                        if waited_us > guard.max_queue_wait_us {
                            guard.max_queue_wait_us = waited_us;
                        }
                        guard.register_active(
                            waiter_id,
                            waiter.store_key,
                            waiter.trust_boundary_id,
                            waiter.work_class,
                            waiter.estimated_bytes,
                        );
                        self.core.cv.notify_all();
                        return Ok(WorkPermit {
                            reservation_id: waiter_id,
                            store_key: request.store_key,
                            actor_id: request.actor_id,
                            trust_boundary_id: request.trust_boundary_id,
                            work_class: request.work_class,
                            reserved_bytes: request.estimated_bytes,
                            waited_us,
                            waited_in_queue: true,
                            core: Arc::clone(&self.core),
                        });
                    }
                    self.core.cv.notify_all();
                } else {
                    let eff_ceiling = guard.effective_memory_ceiling(request.work_class);
                    let projected = mem_now
                        .total_resident_and_worker_bytes()
                        .saturating_add(guard.in_flight_reserved_bytes)
                        .saturating_add(request.estimated_bytes);
                    if projected > eff_ceiling
                        && (mem_now.evictable_resident_bytes > 0 || mem_now.worker_pool_bytes > 0)
                    {
                        needs_reclaim = projected.saturating_sub(eff_ceiling);
                    }
                }

                if needs_reclaim == 0 {
                    let now = Instant::now();
                    if now >= deadline {
                        let _ = guard.remove_waiter_by_id(waiter_id);
                        guard.timed_out_queued_total =
                            guard.timed_out_queued_total.saturating_add(1);
                        self.core.cv.notify_all();
                        return Err(HostError::QueueTimeout {
                            operation: request.operation_label,
                            waited_ms: enqueue_start.elapsed().as_millis() as u64,
                        });
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    let _ = self
                        .core
                        .cv
                        .wait_timeout(guard, remaining)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
            }
            if needs_reclaim > 0 {
                let reclaimed = reclaim_pressure(needs_reclaim);
                if !reclaimed.evicted_stores.is_empty() || reclaimed.retired_workers > 0 {
                    let mut guard = self
                        .core
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.evictions_for_admission_total = guard
                        .evictions_for_admission_total
                        .saturating_add(reclaimed.evicted_stores.len() as u64);
                    self.core.cv.notify_all();
                } else {
                    let guard = self
                        .core
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let now = Instant::now();
                    if now < deadline {
                        let remaining = deadline.saturating_duration_since(now);
                        let _ = self
                            .core
                            .cv
                            .wait_timeout(guard, remaining)
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                    }
                }
            }
        }
    }

    /// Evaluate aggregate memory pressure from `mem` combined with active in-flight reservations.
    pub fn evaluate_aggregate_memory(&self, mem: HostMemorySnapshot) -> AggregateMemoryReport {
        let guard = self
            .core
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cfg = &guard.config;
        let in_flight = guard.in_flight_reserved_bytes;
        let queued = guard.queued_requested_bytes;
        let total_committed = mem
            .total_resident_and_worker_bytes()
            .saturating_add(in_flight);

        let mut reasons = Vec::new();
        let mut level = AggregatePressureLevel::Normal;

        if cfg.aggregate_ingestion_ceiling_bytes > 0
            && total_committed >= cfg.aggregate_ingestion_ceiling_bytes
        {
            level = AggregatePressureLevel::Critical;
            reasons.push("aggregate_ingestion_ceiling".to_owned());
        } else if cfg.normal_resident_target_bytes > 0 {
            let ratio = total_committed as f64 / cfg.normal_resident_target_bytes as f64;
            if ratio >= 1.0 {
                level = level.max(AggregatePressureLevel::High);
                reasons.push("normal_resident_target_exceeded".to_owned());
            } else if ratio >= cfg.high_pressure_ratio {
                level = level.max(AggregatePressureLevel::High);
                reasons.push("normal_resident_high_utilization".to_owned());
            } else if ratio >= cfg.elevated_pressure_ratio {
                level = level.max(AggregatePressureLevel::Elevated);
                reasons.push("normal_resident_elevated_utilization".to_owned());
            }
        }

        let resident_total = mem
            .leased_resident_bytes
            .saturating_add(mem.evictable_resident_bytes);
        if cfg.aggregate_cache_bytes > 0 {
            let cache_ratio = resident_total as f64 / cfg.aggregate_cache_bytes as f64;
            if cache_ratio >= 1.0 {
                level = level.max(AggregatePressureLevel::High);
                reasons.push("aggregate_cache_budget_exceeded".to_owned());
            } else if cache_ratio >= cfg.high_pressure_ratio {
                level = level.max(AggregatePressureLevel::High);
                reasons.push("aggregate_cache_high_utilization".to_owned());
            } else if cache_ratio >= cfg.elevated_pressure_ratio {
                level = level.max(AggregatePressureLevel::Elevated);
                reasons.push("aggregate_cache_elevated_utilization".to_owned());
            }
        }

        if !guard.queue.is_empty() {
            level = level.max(AggregatePressureLevel::Elevated);
            reasons.push("expensive_work_queued".to_owned());
        }

        AggregateMemoryReport {
            contract_id: SERVICE_BUDGET_CONTRACT_ID.to_owned(),
            contract_version: SERVICE_BUDGET_CONTRACT_VERSION,
            contract_status: SERVICE_BUDGET_CONTRACT_STATUS.to_owned(),
            limits_frozen: false,
            host_tier: cfg.tier.as_str().to_owned(),
            aggregate_cache_budget_bytes: cfg.aggregate_cache_bytes,
            normal_resident_target_bytes: cfg.normal_resident_target_bytes,
            aggregate_ingestion_ceiling_bytes: cfg.aggregate_ingestion_ceiling_bytes,
            quiet_idle_target_bytes: PROPOSED_QUIET_IDLE_TARGET_BYTES,
            quiet_idle_ceiling_bytes: PROPOSED_QUIET_IDLE_CEILING_BYTES,
            leased_resident_bytes: mem.leased_resident_bytes,
            evictable_resident_bytes: mem.evictable_resident_bytes,
            in_flight_reserved_bytes: in_flight,
            queued_requested_bytes: queued,
            worker_pool_bytes: mem.worker_pool_bytes,
            total_committed_bytes: total_committed,
            pressure_level: level,
            pressure_reasons: reasons,
        }
    }

    /// Return structural process-wide queueing and reservation telemetry.
    pub fn telemetry_report(&self) -> SchedulerTelemetryReport {
        let guard = self
            .core
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut queued_exp = 0usize;
        let mut queued_int = 0usize;
        for w in &guard.queue {
            if w.outcome == WaiterOutcome::Pending {
                if w.work_class.is_expensive() {
                    queued_exp += 1;
                } else {
                    queued_int += 1;
                }
            }
        }
        SchedulerTelemetryReport {
            active_ops: guard.active.len(),
            active_expensive_ops: guard.active_expensive_ops,
            active_interactive_ops: guard.active_interactive_ops,
            queued_ops: queued_exp + queued_int,
            queued_expensive_ops: queued_exp,
            queued_interactive_ops: queued_int,
            max_concurrent_expensive_ops: guard.config.max_concurrent_expensive_ops,
            max_per_workspace_in_flight_ops: guard.config.max_per_workspace_in_flight_ops,
            max_queue_depth: guard.config.max_queue_depth,
            max_per_workspace_queued: guard.config.max_per_workspace_queued,
            max_per_actor_queued: guard.config.max_per_actor_queued,
            in_flight_reserved_bytes: guard.in_flight_reserved_bytes,
            queued_requested_bytes: guard.queued_requested_bytes,
            peak_queue_depth: guard.peak_queue_depth,
            peak_in_flight_bytes: guard.peak_in_flight_bytes,
            admitted_total: guard.admitted_total,
            queued_total: guard.queued_total,
            rejected_queue_full_total: guard.rejected_queue_full_total,
            rejected_memory_limit_total: guard.rejected_memory_limit_total,
            cancelled_queued_total: guard.cancelled_queued_total,
            timed_out_queued_total: guard.timed_out_queued_total,
            revoked_queued_total: guard.revoked_queued_total,
            evictions_for_admission_total: guard.evictions_for_admission_total,
            last_queue_wait_us: guard.last_queue_wait_us,
            max_queue_wait_us: guard.max_queue_wait_us,
        }
    }

    /// Return per-workspace structural queueing and in-flight reservation summary.
    pub fn workspace_report(&self, store_key: &str) -> WorkspaceQueueReport {
        let guard = self
            .core
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.store_stats.get(store_key).map_or_else(
            WorkspaceQueueReport::default,
            |st| WorkspaceQueueReport {
                active_ops: st.active_ops,
                active_expensive_ops: st.active_expensive_ops,
                queued_ops: st.queued_ops,
                in_flight_reserved_bytes: st.in_flight_reserved_bytes,
                queued_requested_bytes: st.queued_requested_bytes,
                admitted_total: st.admitted_total,
                queue_rejections_total: st.queue_rejections_total,
            },
        )
    }

    /// Return strictly caller-scoped queueing diagnostics for `(store_key, trust_boundary_id)`
    /// without exposing sibling repositories or other actors.
    pub fn scoped_diagnostics(
        &self,
        store_key: &str,
        trust_boundary_id: &str,
        mem: HostMemorySnapshot,
    ) -> ScopedQueueDiagnostics {
        let agg = self.evaluate_aggregate_memory(mem);
        let guard = self
            .core
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let st = guard.store_stats.get(store_key);
        let mut caller_active = 0usize;
        let mut caller_bytes = 0u64;
        for res in guard.active.values() {
            if res.store_key == store_key && res.trust_boundary_id == trust_boundary_id {
                caller_active += 1;
                caller_bytes = caller_bytes.saturating_add(res.reserved_bytes);
            }
        }
        let caller_queued = guard
            .queue
            .iter()
            .filter(|w| {
                w.outcome == WaiterOutcome::Pending
                    && w.store_key == store_key
                    && w.trust_boundary_id == trust_boundary_id
            })
            .count();
        ScopedQueueDiagnostics {
            store_active_ops: st.map_or(0, |s| s.active_ops),
            store_active_expensive_ops: st.map_or(0, |s| s.active_expensive_ops),
            store_queued_ops: st.map_or(0, |s| s.queued_ops),
            store_in_flight_reserved_bytes: st.map_or(0, |s| s.in_flight_reserved_bytes),
            caller_active_ops: caller_active,
            caller_queued_ops: caller_queued,
            caller_in_flight_reserved_bytes: caller_bytes,
            aggregate_pressure_level: agg.pressure_level,
        }
    }
}
