//! Shared workspace cache pool (`#381`) for adaptive per-workspace capacity borrowing.
//!
//! Coordinates reuse-, reload-cost-, and pressure-aware capacity sharing, explicit hard limits,
//! zero-cache mode, pinned-reader accounting, and RAII in-flight reservations with bounded
//! backpressure or admission bypass.
//!
//! # Lock Ordering
//!
//! Every cache operation across Ket follows a strict acyclic lock hierarchy:
//!
//! ```text
//! L_host_slots -> L_workspace -> L_cache(single instance) -> L_pool
//! ```
//!
//! Additional invariants:
//! - [`SharedBoundedCache::pool`] is a leaf lock acquired solely to clone the
//!   `Option<Arc<WorkspaceCachePool>>` handle and dropped before acquiring any other lock.
//! - `L_pool` is **never** held while invoking donor cache eviction callbacks (`evict_for_pool`).
//!   Donor shrink plans are computed under `L_pool`, the lock is dropped, and each donor
//!   acquires only its own `L_cache(donor)` (followed by `L_pool` to report updated usage).
//! - No thread ever holds two `L_cache(*)` locks simultaneously.
//! - Disk I/O, decompression, decoding, and bounded backpressure `Condvar` waits never hold
//!   any `L_cache(*)` lock.
//!
//! Because every edge in the lock graph moves strictly downward in this partial order,
//! cross-cache borrowing and concurrent aggregate pressure reclamation are deadlock-free.

use crate::cache::{
    BoundedArcLru, CacheHardLimits, CacheMetricsSnapshot, CachePressureLevel, CacheSlotId,
    HostMemoryTier, ResolvedWorkspaceCacheConfig, WorkspaceCacheBudgets, WorkspaceCacheMode,
    WorkspaceCachePoolSummary,
};
use std::collections::BTreeMap;
use std::fmt;
use std::hash::Hash;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

const DECAY_WINDOW_OPS: u64 = 64;
const DECAY_FACTOR: f64 = 0.75;
const COLD_PHASE_TICKS: u64 = 32;
const BORROW_UTILITY_HYSTERESIS: f64 = 1.25;
const DEFAULT_BACKPRESSURE_WAIT_MS: u64 = 2;
const RSS_FEEDBACK_MIN_BUDGET_BYTES: usize = 16 * 1024 * 1024;

#[cfg(target_os = "linux")]
fn read_process_rss_bytes() -> Option<usize> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: usize = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb.saturating_mul(1024));
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
const fn read_process_rss_bytes() -> Option<usize> {
    None
}

static NEXT_CACHE_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);

fn next_instance_id() -> u64 {
    NEXT_CACHE_INSTANCE_ID.fetch_add(1, Ordering::Relaxed)
}

#[derive(Debug, Clone, Copy, Default)]
#[allow(clippy::struct_field_names)]
struct InstanceUsage {
    resident_bytes: usize,
    pinned_resident_bytes: usize,
    pinned_evicted_bytes: usize,
}

trait PoolEvictor: Send + Sync + fmt::Debug {
    fn evict_unpinned_for_pool(&self, target_bytes: usize) -> (usize, InstanceUsage);
    fn enforce_hard_cap_for_pool(&self, new_max_bytes: usize) -> (usize, InstanceUsage);
    fn current_usage(&self) -> InstanceUsage;
}

impl<K, T> PoolEvictor for Mutex<BoundedArcLru<K, T>>
where
    K: Eq + Hash + Ord + Clone + Send + fmt::Debug + 'static,
    T: Send + Sync + fmt::Debug + 'static,
{
    fn evict_unpinned_for_pool(&self, target_bytes: usize) -> (usize, InstanceUsage) {
        let mut cache = self
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let freed = cache.evict_unpinned_to_bytes(target_bytes);
        let (resident_bytes, pinned_resident_bytes, pinned_evicted_bytes, _, _) =
            cache.live_accounting();
        cache.set_max_bytes_limit_only(resident_bytes.max(target_bytes));
        (
            freed,
            InstanceUsage {
                resident_bytes,
                pinned_resident_bytes,
                pinned_evicted_bytes,
            },
        )
    }

    fn enforce_hard_cap_for_pool(&self, new_max_bytes: usize) -> (usize, InstanceUsage) {
        let mut cache = self
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = cache.resident_bytes();
        cache.set_max_bytes(new_max_bytes);
        let (resident_bytes, pinned_resident_bytes, pinned_evicted_bytes, _, _) =
            cache.live_accounting();
        (
            before.saturating_sub(resident_bytes),
            InstanceUsage {
                resident_bytes,
                pinned_resident_bytes,
                pinned_evicted_bytes,
            },
        )
    }

    fn current_usage(&self) -> InstanceUsage {
        let mut cache = self
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (resident_bytes, pinned_resident_bytes, pinned_evicted_bytes, _, _) =
            cache.live_accounting();
        InstanceUsage {
            resident_bytes,
            pinned_resident_bytes,
            pinned_evicted_bytes,
        }
    }
}

#[derive(Debug)]
struct RegisteredInstance {
    evictor: Weak<dyn PoolEvictor>,
    usage: InstanceUsage,
}

#[derive(Debug, Default)]
struct SlotPoolState {
    baseline_budget: usize,
    effective_limit: usize,
    hard_limit: Option<usize>,
    external_usage: InstanceUsage,
    instances: BTreeMap<u64, RegisteredInstance>,
    in_flight_reserved_bytes: usize,
    in_flight_reservations: usize,
    recent_hits: f64,
    recent_misses: f64,
    recent_reloads: f64,
    recent_reload_bytes: f64,
    recent_reload_us: f64,
    last_reloads_seen: u64,
    last_reload_us_seen: u64,
    borrow_grants: u64,
    reclaim_evictions: u64,
    pressure_bypasses: u64,
    backpressure_events: u64,
}

impl SlotPoolState {
    fn prune_dead_instances(&mut self) {
        self.instances.retain(|_, inst| inst.evictor.strong_count() > 0);
    }

    fn total_resident_bytes(&self) -> usize {
        self.instances
            .values()
            .map(|i| i.usage.resident_bytes)
            .fold(self.external_usage.resident_bytes, usize::saturating_add)
    }

    fn total_pinned_resident_bytes(&self) -> usize {
        self.instances
            .values()
            .map(|i| i.usage.pinned_resident_bytes)
            .fold(
                self.external_usage.pinned_resident_bytes,
                usize::saturating_add,
            )
    }

    fn total_pinned_evicted_bytes(&self) -> usize {
        self.instances
            .values()
            .map(|i| i.usage.pinned_evicted_bytes)
            .fold(
                self.external_usage.pinned_evicted_bytes,
                usize::saturating_add,
            )
    }

    fn other_instances_resident_bytes(&self, exclude_id: u64) -> usize {
        self.instances
            .iter()
            .filter(|(id, _)| **id != exclude_id)
            .map(|(_, i)| i.usage.resident_bytes)
            .fold(self.external_usage.resident_bytes, usize::saturating_add)
    }

    fn total_pinned_bytes(&self) -> usize {
        self.total_pinned_resident_bytes()
            .saturating_add(self.total_pinned_evicted_bytes())
    }

    fn committed_bytes(&self) -> usize {
        self.total_resident_bytes()
            .saturating_add(self.total_pinned_evicted_bytes())
            .saturating_add(self.in_flight_reserved_bytes)
    }

    fn unused_slack_bytes(&self) -> usize {
        self.effective_limit.saturating_sub(self.committed_bytes())
    }

    fn evictable_unpinned_bytes(&self) -> usize {
        self.total_resident_bytes()
            .saturating_sub(self.total_pinned_resident_bytes())
    }

    fn utility_score_for_footprint(&self, min_footprint_bytes: usize) -> f64 {
        let resident_mib = (self
            .total_resident_bytes()
            .max(min_footprint_bytes)
            .max(256 * 1024) as f64)
            / (1024.0 * 1024.0);
        let reuse_density = self.recent_hits / resident_mib;
        let reload_mib = self.recent_reload_bytes / (1024.0 * 1024.0);
        let avg_reload_us_per_mib = if reload_mib > 0.0001 {
            (self.recent_reload_us / reload_mib).clamp(10.0, 500_000.0)
        } else {
            100.0
        };
        let cost_factor = 1.0 + (1.0 + avg_reload_us_per_mib / 100.0).log2();
        let hit_rate = self.recent_hits / (self.recent_hits + self.recent_misses).max(1.0);
        let thrash_boost = if self.recent_reloads > 0.0 && hit_rate >= 0.10 {
            1.0 + (self.recent_reloads / self.recent_misses.max(1.0)).min(1.0)
        } else {
            1.0
        };
        (1.0 + reuse_density) * cost_factor * thrash_boost
    }

    fn utility_score(&self) -> f64 {
        self.utility_score_for_footprint(0)
    }

    fn decay(&mut self) {
        self.recent_hits *= DECAY_FACTOR;
        self.recent_misses *= DECAY_FACTOR;
        self.recent_reloads *= DECAY_FACTOR;
        self.recent_reload_bytes *= DECAY_FACTOR;
        self.recent_reload_us *= DECAY_FACTOR;
        if self.recent_hits < 0.01 {
            self.recent_hits = 0.0;
        }
        if self.recent_misses < 0.01 {
            self.recent_misses = 0.0;
        }
        if self.recent_reloads < 0.01 {
            self.recent_reloads = 0.0;
        }
        if self.recent_reload_bytes < 1.0 {
            self.recent_reload_bytes = 0.0;
        }
        if self.recent_reload_us < 0.01 {
            self.recent_reload_us = 0.0;
        }
    }

    fn max_allowed_limit(&self, pool_budget: usize, mode: WorkspaceCacheMode) -> usize {
        if pool_budget == 0 {
            return 0;
        }
        let hard = self.hard_limit.unwrap_or(pool_budget).min(pool_budget);
        match mode {
            WorkspaceCacheMode::Static => self.baseline_budget.min(hard),
            WorkspaceCacheMode::Adaptive => hard,
        }
    }
}

#[derive(Debug)]
struct PoolState {
    host_tier: HostMemoryTier,
    mode: WorkspaceCacheMode,
    budgets: WorkspaceCacheBudgets,
    hard_limits: CacheHardLimits,
    configured_total_bytes: usize,
    external_cap_bytes: Option<usize>,
    effective_total_bytes: usize,
    free_pool_bytes: usize,
    baseline_rss_bytes: Option<usize>,
    retained_overhead_bytes: usize,
    backpressure_wait: Duration,
    last_decay_tick: u64,
    slots: [SlotPoolState; CacheSlotId::COUNT],
}

impl PoolState {
    fn new(config: &ResolvedWorkspaceCacheConfig) -> Self {
        let mut state = Self {
            host_tier: HostMemoryTier::detect(),
            mode: config.mode,
            budgets: config.budgets,
            hard_limits: config.hard_limits,
            configured_total_bytes: config.budgets.total_memory_budget_bytes(),
            external_cap_bytes: None,
            effective_total_bytes: config.budgets.total_memory_budget_bytes(),
            free_pool_bytes: 0,
            baseline_rss_bytes: read_process_rss_bytes(),
            retained_overhead_bytes: 0,
            backpressure_wait: Duration::from_millis(DEFAULT_BACKPRESSURE_WAIT_MS),
            last_decay_tick: 0,
            slots: std::array::from_fn(|_| SlotPoolState::default()),
        };
        state.recompute_baselines_and_reset_limits();
        state
    }

    fn recompute_baselines_and_reset_limits(&mut self) {
        self.retained_overhead_bytes = 0;
        self.configured_total_bytes = self.budgets.total_memory_budget_bytes();
        self.effective_total_bytes = self
            .configured_total_bytes
            .min(self.external_cap_bytes.unwrap_or(usize::MAX));

        if self.effective_total_bytes == 0 {
            for slot in CacheSlotId::ALL {
                let s = &mut self.slots[slot.index()];
                s.baseline_budget = 0;
                s.effective_limit = 0;
                s.hard_limit = self.hard_limits.get(slot);
            }
            self.free_pool_bytes = 0;
            return;
        }

        let scale_num = self.effective_total_bytes as u128;
        let scale_den = self.configured_total_bytes.max(1) as u128;
        let mut assigned = 0usize;
        for slot in CacheSlotId::ALL {
            let raw = self.budgets.slot_budget(slot);
            let hard = self.hard_limits.get(slot).map(|h| h.min(self.effective_total_bytes));
            let scaled = if self.effective_total_bytes == self.configured_total_bytes {
                raw
            } else {
                ((raw as u128).saturating_mul(scale_num) / scale_den) as usize
            };
            let capped = hard.map_or(scaled, |h| scaled.min(h));
            let s = &mut self.slots[slot.index()];
            s.hard_limit = hard;
            s.baseline_budget = capped;
            s.effective_limit = capped;
            assigned = assigned.saturating_add(capped);
        }

        if self.effective_total_bytes > assigned {
            let mut rem = self.effective_total_bytes - assigned;
            if self.mode == WorkspaceCacheMode::Adaptive {
                let mut uncapped: Vec<CacheSlotId> = CacheSlotId::ALL
                    .into_iter()
                    .filter(|&slot| {
                        let s = &self.slots[slot.index()];
                        s.hard_limit.is_none_or(|h| h > s.effective_limit)
                    })
                    .collect();
                if !uncapped.is_empty() {
                    while rem > 0 && !uncapped.is_empty() {
                        let share = (rem / uncapped.len()).max(1);
                        let mut next_uncapped = Vec::new();
                        let mut progressed = false;
                        for slot in uncapped {
                            if rem == 0 {
                                break;
                            }
                            let s = &mut self.slots[slot.index()];
                            let headroom = s
                                .hard_limit
                                .unwrap_or(self.effective_total_bytes)
                                .saturating_sub(s.effective_limit);
                            let add = headroom.min(share).min(rem);
                            if add > 0 {
                                s.effective_limit = s.effective_limit.saturating_add(add);
                                rem = rem.saturating_sub(add);
                                progressed = true;
                            }
                            if s.hard_limit
                                .unwrap_or(self.effective_total_bytes)
                                > s.effective_limit
                            {
                                next_uncapped.push(slot);
                            }
                        }
                        if !progressed {
                            break;
                        }
                        uncapped = next_uncapped;
                    }
                }
            }
            self.free_pool_bytes = rem;
        } else {
            self.free_pool_bytes = 0;
        }
    }

    fn prune_all_dead(&mut self) {
        for s in &mut self.slots {
            s.prune_dead_instances();
        }
    }

    fn total_resident_bytes(&self) -> usize {
        self.slots
            .iter()
            .map(SlotPoolState::total_resident_bytes)
            .fold(0usize, usize::saturating_add)
    }

    fn total_pinned_bytes(&self) -> usize {
        self.slots
            .iter()
            .map(SlotPoolState::total_pinned_bytes)
            .fold(0usize, usize::saturating_add)
    }

    fn total_in_flight_reserved_bytes(&self) -> usize {
        self.slots
            .iter()
            .map(|s| s.in_flight_reserved_bytes)
            .fold(0usize, usize::saturating_add)
    }

    fn total_pinned_evicted_bytes(&self) -> usize {
        self.slots
            .iter()
            .map(SlotPoolState::total_pinned_evicted_bytes)
            .fold(0usize, usize::saturating_add)
    }

    fn total_borrowed_bytes(&self) -> usize {
        self.slots
            .iter()
            .map(|s| s.effective_limit.saturating_sub(s.baseline_budget))
            .fold(0usize, usize::saturating_add)
    }

    fn borrow_quantum(&self) -> usize {
        (self.effective_total_bytes / 64).clamp(4 * 1024, 256 * 1024)
    }

    fn absorb_free_and_idle_slack(
        &mut self,
        borrower: CacheSlotId,
        target_growth: usize,
        last_access_ticks: &[u64; CacheSlotId::COUNT],
    ) -> usize {
        if target_growth == 0 {
            return 0;
        }
        let max_limit = self.slots[borrower.index()]
            .max_allowed_limit(
                self.effective_total_bytes
                    .saturating_sub(self.retained_overhead_bytes),
                self.mode,
            );
        let cur_limit = self.slots[borrower.index()].effective_limit;
        let max_gain = max_limit.saturating_sub(cur_limit).min(target_growth);
        if max_gain == 0 {
            return 0;
        }

        let mut gained = 0usize;
        let usable_free = self
            .free_pool_bytes
            .saturating_sub(self.retained_overhead_bytes);
        if usable_free > 0 {
            let take = usable_free.min(max_gain);
            self.free_pool_bytes = self.free_pool_bytes.saturating_sub(take);
            self.slots[borrower.index()].effective_limit =
                self.slots[borrower.index()].effective_limit.saturating_add(take);
            gained = gained.saturating_add(take);
        }

        if gained < max_gain {
            let mut donors: Vec<(bool, u64, usize, CacheSlotId)> = CacheSlotId::ALL
                .into_iter()
                .filter(|&s| s != borrower)
                .filter_map(|s| {
                    let st = &self.slots[s.index()];
                    let slack = st.unused_slack_bytes();
                    if slack == 0 {
                        return None;
                    }
                    let is_completely_idle =
                        st.total_resident_bytes() == 0 && st.in_flight_reserved_bytes == 0;
                    Some((!is_completely_idle, last_access_ticks[s.index()], slack, s))
                })
                .collect();
            donors.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)).then_with(|| b.2.cmp(&a.2)));

            for (_, _, _, donor) in donors {
                let remaining = max_gain.saturating_sub(gained);
                if remaining == 0 {
                    break;
                }
                let slack = self.slots[donor.index()].unused_slack_bytes();
                let take = slack.min(remaining);
                if take > 0 {
                    self.slots[donor.index()].effective_limit =
                        self.slots[donor.index()].effective_limit.saturating_sub(take);
                    self.slots[borrower.index()].effective_limit =
                        self.slots[borrower.index()].effective_limit.saturating_add(take);
                    gained = gained.saturating_add(take);
                }
            }
        }
        if gained > 0 {
            self.slots[borrower.index()].borrow_grants =
                self.slots[borrower.index()].borrow_grants.saturating_add(1);
        }
        gained
    }
}

/// Admission decision returned by [`WorkspaceCachePool::prepare_slot_budget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionDecision {
    /// Admit entry into resident cache using `effective_limit` for this instance.
    Admit { effective_limit: usize },
    /// Entry exceeds pool or explicit hard cap, or cache is in zero-cache mode.
    OversizedBypass,
    /// Pool is saturated by pinned readers and/or in-flight reservations; bypass residency.
    PressureBypass,
}

/// RAII reservation tracking in-flight bytes being loaded or decompressed before cache insertion.
///
/// Dropping a reservation without consuming it (e.g., on I/O error or panic) automatically
/// releases the reserved bytes and wakes any backpressured waiters.
pub struct CacheReservation {
    pool: Arc<WorkspaceCachePool>,
    slot: CacheSlotId,
    reserved_bytes: usize,
    bypass_admission: bool,
    waited_backpressure: bool,
    consumed: bool,
}

impl fmt::Debug for CacheReservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CacheReservation")
            .field("slot", &self.slot)
            .field("reserved_bytes", &self.reserved_bytes)
            .field("bypass_admission", &self.bypass_admission)
            .field("waited_backpressure", &self.waited_backpressure)
            .field("consumed", &self.consumed)
            .finish_non_exhaustive()
    }
}

impl CacheReservation {
    /// Bytes currently reserved by this in-flight operation.
    pub const fn reserved_bytes(&self) -> usize {
        if self.consumed {
            0
        } else {
            self.reserved_bytes
        }
    }

    /// Returns `true` when backpressure or budget bounds require bypassing cache residency.
    pub const fn should_bypass_admission(&self) -> bool {
        self.bypass_admission
    }

    /// Returns `true` if acquiring this reservation experienced pool backpressure.
    pub const fn experienced_backpressure(&self) -> bool {
        self.waited_backpressure
    }
}

impl Drop for CacheReservation {
    fn drop(&mut self) {
        if !self.consumed && self.reserved_bytes > 0 {
            self.pool.release_reservation(self.slot, self.reserved_bytes);
            self.consumed = true;
            self.reserved_bytes = 0;
        }
    }
}

/// Per-workspace shared cache pool coordinating capacity borrowing, explicit hard limits,
/// zero-cache mode, pinned-reader accounting, in-flight reservations, and `#412` aggregate caps.
///
/// Each workspace owns its own isolated `Arc<WorkspaceCachePool>`; pools are never shared
/// across workspaces or hosted tenants.
pub struct WorkspaceCachePool {
    state: Mutex<PoolState>,
    cv: Condvar,
    global_access_tick: AtomicU64,
    rss_sample_ops: AtomicU64,
    slot_hits: [AtomicU64; CacheSlotId::COUNT],
    slot_last_access_tick: [AtomicU64; CacheSlotId::COUNT],
}

impl fmt::Debug for WorkspaceCachePool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.summary();
        f.debug_struct("WorkspaceCachePool")
            .field("mode", &s.mode)
            .field("configured_budget_bytes", &s.configured_budget_bytes)
            .field("effective_budget_bytes", &s.effective_budget_bytes)
            .field("total_resident_bytes", &s.total_resident_bytes)
            .field("total_in_flight_reserved_bytes", &s.total_in_flight_reserved_bytes)
            .finish()
    }
}

impl WorkspaceCachePool {
    /// Construct a new workspace cache pool from an explicit [`ResolvedWorkspaceCacheConfig`].
    pub fn new(config: ResolvedWorkspaceCacheConfig) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(PoolState::new(&config)),
            cv: Condvar::new(),
            global_access_tick: AtomicU64::new(1),
            rss_sample_ops: AtomicU64::new(0),
            slot_hits: std::array::from_fn(|_| AtomicU64::new(0)),
            slot_last_access_tick: std::array::from_fn(|_| AtomicU64::new(0)),
        })
    }

    /// Construct a pool from [`WorkspaceCacheBudgets`], inferring explicit hard limits for
    /// hand-tuned per-cache slices and reading `KET_WORKSPACE_CACHE_MODE`.
    pub fn from_budgets(budgets: WorkspaceCacheBudgets) -> Arc<Self> {
        Self::from_budgets_with_mode(budgets, WorkspaceCacheMode::from_env())
    }

    /// Construct a pool from [`WorkspaceCacheBudgets`] and an explicit [`WorkspaceCacheMode`].
    pub fn from_budgets_with_mode(
        budgets: WorkspaceCacheBudgets,
        mode: WorkspaceCacheMode,
    ) -> Arc<Self> {
        let hard_limits = CacheHardLimits::inferred_from_budgets(&budgets);
        Self::new(ResolvedWorkspaceCacheConfig {
            budgets,
            hard_limits,
            mode,
        })
    }

    /// Construct a pool using current environment configuration.
    pub fn from_env() -> Arc<Self> {
        Self::new(WorkspaceCacheBudgets::from_env_resolved())
    }

    /// Return the active cache sharing mode (`adaptive` vs `static`).
    pub fn mode(&self) -> WorkspaceCacheMode {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .mode
    }

    /// Return the configured per-workspace total cache budget in bytes.
    pub fn configured_budget_bytes(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .configured_total_bytes
    }

    /// Return the effective active total cache budget in bytes (clamped by any `#412` aggregate cap).
    pub fn effective_budget_bytes(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .effective_total_bytes
    }

    /// Return the current effective byte limit assigned to `slot`.
    pub fn slot_effective_limit(&self, slot: CacheSlotId) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .slots[slot.index()]
            .effective_limit
    }

    /// Return the explicit hard limit configured for `slot`, if any.
    pub fn slot_hard_limit(&self, slot: CacheSlotId) -> Option<usize> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .slots[slot.index()]
            .hard_limit
    }

    /// Configure the bounded wait duration applied before backpressured reservations fall back
    /// to admission bypass.
    pub fn set_backpressure_wait(&self, wait: Duration) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .backpressure_wait = wait;
    }

    /// Calibrate the process RSS baseline after initial workspace open completes.
    ///
    /// Subtracts already-resident cache bytes from current process RSS so subsequent
    /// fragmentation checks only measure incremental retained memory beyond the workspace baseline.
    pub fn calibrate_baseline_rss(&self) {
        if let Some(rss) = read_process_rss_bytes() {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let live = state
                .total_resident_bytes()
                .saturating_add(state.total_pinned_evicted_bytes());
            state.baseline_rss_bytes = Some(rss.saturating_sub(live));
            state.retained_overhead_bytes = 0;
        }
    }

    /// Record a cache hit using lock-free atomics without acquiring `L_pool`.
    pub fn record_hit_fast(&self, slot: CacheSlotId) {
        self.record_hits_batch(slot, 1);
    }

    /// Record a batch of `count` cache hits using lock-free atomics without acquiring `L_pool`.
    pub fn record_hits_batch(&self, slot: CacheSlotId, count: u64) {
        if count == 0 {
            return;
        }
        let tick = self.global_access_tick.fetch_add(count, Ordering::Relaxed);
        self.slot_hits[slot.index()].fetch_add(count, Ordering::Relaxed);
        self.slot_last_access_tick[slot.index()].store(tick, Ordering::Relaxed);
    }

    fn enforce_retained_overhead_if_needed(&self, sampled_rss: usize) {
        let shrink_plan: Vec<(CacheSlotId, u64, Weak<dyn PoolEvictor>, usize)> = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.mode != WorkspaceCacheMode::Adaptive
                || state.external_cap_bytes.is_some()
                || state.effective_total_bytes < RSS_FEEDBACK_MIN_BUDGET_BYTES
            {
                state.retained_overhead_bytes = 0;
                return;
            }
            let live = state
                .total_resident_bytes()
                .saturating_add(state.total_pinned_evicted_bytes());
            if live == 0 {
                state.baseline_rss_bytes = Some(sampled_rss);
                state.retained_overhead_bytes = 0;
                return;
            }
            let baseline = *state.baseline_rss_bytes.get_or_insert(sampled_rss);
            let rss_growth = sampled_rss.saturating_sub(baseline);
            if rss_growth > state.effective_total_bytes && rss_growth > live {
                let unattributed = rss_growth.saturating_sub(live);
                let target_reserve = unattributed.min(state.effective_total_bytes / 2);
                state.retained_overhead_bytes = target_reserve;
            } else if rss_growth <= state.effective_total_bytes {
                state.retained_overhead_bytes /= 2;
            }

            if state.free_pool_bytes >= state.retained_overhead_bytes {
                return;
            }

            let mut need = state
                .retained_overhead_bytes
                .saturating_sub(state.free_pool_bytes);
            let mut absorbed_slack = 0usize;
            for s in &mut state.slots {
                if need == 0 {
                    break;
                }
                let slack = s.unused_slack_bytes();
                let take = slack.min(need);
                if take > 0 {
                    s.effective_limit = s.effective_limit.saturating_sub(take);
                    absorbed_slack = absorbed_slack.saturating_add(take);
                    need = need.saturating_sub(take);
                }
            }
            state.free_pool_bytes = state.free_pool_bytes.saturating_add(absorbed_slack);
            if need == 0 {
                return;
            }

            let mut ranked: Vec<(bool, usize, CacheSlotId)> = CacheSlotId::ALL
                .into_iter()
                .filter(|&slot| state.slots[slot.index()].evictable_unpinned_bytes() > 0)
                .map(|slot| {
                    let s = &state.slots[slot.index()];
                    (
                        s.effective_limit > s.baseline_budget,
                        s.total_resident_bytes(),
                        slot,
                    )
                })
                .collect();
            ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

            let mut plan = Vec::new();
            for (_, _, slot) in ranked {
                if need == 0 {
                    break;
                }
                let s = &state.slots[slot.index()];
                for (&inst_id, inst) in &s.instances {
                    if need == 0 {
                        break;
                    }
                    let evictable = inst
                        .usage
                        .resident_bytes
                        .saturating_sub(inst.usage.pinned_resident_bytes);
                    if evictable == 0 {
                        continue;
                    }
                    let take = evictable.min(need);
                    let target = inst.usage.resident_bytes.saturating_sub(take);
                    plan.push((slot, inst_id, Weak::clone(&inst.evictor), target));
                    need = need.saturating_sub(take);
                }
            }
            plan
        };

        if shrink_plan.is_empty() {
            return;
        }
        let mut updates = Vec::with_capacity(shrink_plan.len());
        for (slot, inst_id, weak, target) in shrink_plan {
            if let Some(evictor) = weak.upgrade() {
                let (freed, usage) = evictor.evict_unpinned_for_pool(target);
                updates.push((slot, inst_id, freed, usage));
            }
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (slot, inst_id, freed, usage) in updates {
            let s = &mut state.slots[slot.index()];
            if let Some(inst) = s.instances.get_mut(&inst_id) {
                inst.usage = usage;
            }
            if freed > 0 {
                s.reclaim_evictions = s.reclaim_evictions.saturating_add(1);
                let shrink_limit = freed.min(s.unused_slack_bytes());
                if shrink_limit > 0 {
                    s.effective_limit = s.effective_limit.saturating_sub(shrink_limit);
                    state.free_pool_bytes = state.free_pool_bytes.saturating_add(shrink_limit);
                }
            }
        }
        self.cv.notify_all();
    }

    fn sync_atomic_activity(&self, state: &mut PoolState) -> [u64; CacheSlotId::COUNT] {
        let tick = self.global_access_tick.load(Ordering::Relaxed);
        let mut last_ticks = [0u64; CacheSlotId::COUNT];
        for slot in CacheSlotId::ALL {
            let idx = slot.index();
            let delta_hits = self.slot_hits[idx].swap(0, Ordering::Relaxed);
            if delta_hits > 0 {
                state.slots[idx].recent_hits += delta_hits as f64;
            }
            last_ticks[idx] = self.slot_last_access_tick[idx].load(Ordering::Relaxed);
        }
        while tick.saturating_sub(state.last_decay_tick) >= DECAY_WINDOW_OPS {
            state.last_decay_tick = state.last_decay_tick.saturating_add(DECAY_WINDOW_OPS);
            for s in &mut state.slots {
                s.decay();
            }
        }
        last_ticks
    }

    fn register_instance(
        &self,
        slot: CacheSlotId,
        instance_id: u64,
        evictor: Weak<dyn PoolEvictor>,
        usage: InstanceUsage,
    ) -> usize {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let slot_state = &mut state.slots[slot.index()];
        slot_state.prune_dead_instances();
        slot_state
            .instances
            .insert(instance_id, RegisteredInstance { evictor, usage });
        let other = slot_state.other_instances_resident_bytes(instance_id);
        slot_state.effective_limit.saturating_sub(other)
    }

    /// Reconfigure pool budgets, hard limits, and sharing mode, immediately enforcing new caps
    /// across all registered caches without violating lock ordering.
    pub fn reconfigure(
        &self,
        budgets: WorkspaceCacheBudgets,
        hard_limits: CacheHardLimits,
        mode: WorkspaceCacheMode,
    ) {
        let enforce_plan: Vec<(CacheSlotId, u64, Weak<dyn PoolEvictor>, usize)> = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.prune_all_dead();
            state.budgets = budgets;
            state.hard_limits = hard_limits;
            state.mode = mode;
            state.recompute_baselines_and_reset_limits();
            let mut plan = Vec::new();
            for slot in CacheSlotId::ALL {
                let s = &state.slots[slot.index()];
                let count = s.instances.len().max(1);
                let per_inst = s.effective_limit / count;
                for (&inst_id, inst) in &s.instances {
                    plan.push((slot, inst_id, Weak::clone(&inst.evictor), per_inst));
                }
            }
            plan
        };

        let mut updates = Vec::with_capacity(enforce_plan.len());
        for (slot, inst_id, weak, cap) in enforce_plan {
            if let Some(evictor) = weak.upgrade() {
                let (freed, usage) = evictor.enforce_hard_cap_for_pool(cap);
                updates.push((slot, inst_id, freed, usage));
            }
        }

        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (slot, inst_id, _, usage) in updates {
            if let Some(inst) = state.slots[slot.index()].instances.get_mut(&inst_id) {
                inst.usage = usage;
            }
        }
        self.cv.notify_all();
    }

    /// Apply or clear an external aggregate cap (from `#412` [`ket_workspace_host::WorkspaceHost`])
    /// clamped to this workspace's `#377` configured budget, evicting lowest-utility unpinned
    /// cache entries first when shrinking. Returns estimated bytes reclaimed.
    pub fn set_external_cap_bytes(&self, cap: Option<usize>) -> u64 {
        let shrink_plan: Vec<(CacheSlotId, u64, Weak<dyn PoolEvictor>, usize)> = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.prune_all_dead();
            let _ = self.sync_atomic_activity(&mut state);
            state.external_cap_bytes = cap;
            let new_effective = state
                .configured_total_bytes
                .min(state.external_cap_bytes.unwrap_or(usize::MAX));
            if new_effective == state.effective_total_bytes {
                return 0;
            }
            state.recompute_baselines_and_reset_limits();

            let mut plan = Vec::new();
            for slot in CacheSlotId::ALL {
                let s = &state.slots[slot.index()];
                let resident = s.total_resident_bytes();
                if resident > s.effective_limit || new_effective == 0 {
                    let count = s.instances.len().max(1);
                    let per_inst = s.effective_limit / count;
                    for (&inst_id, inst) in &s.instances {
                        plan.push((slot, inst_id, Weak::clone(&inst.evictor), per_inst));
                    }
                }
            }
            plan
        };

        let mut reclaimed = 0u64;
        let mut updates = Vec::with_capacity(shrink_plan.len());
        for (slot, inst_id, weak, target) in shrink_plan {
            if let Some(evictor) = weak.upgrade() {
                let (freed, usage) = if target == 0 {
                    evictor.enforce_hard_cap_for_pool(0)
                } else {
                    evictor.evict_unpinned_for_pool(target)
                };
                reclaimed = reclaimed.saturating_add(freed as u64);
                updates.push((slot, inst_id, freed, usage));
            }
        }

        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (slot, inst_id, freed, usage) in updates {
            let s = &mut state.slots[slot.index()];
            if freed > 0 {
                s.reclaim_evictions = s.reclaim_evictions.saturating_add(1);
            }
            if let Some(inst) = s.instances.get_mut(&inst_id) {
                inst.usage = usage;
            }
        }
        self.cv.notify_all();
        reclaimed
    }

    /// Reclaim up to `target_bytes` of unpinned evictable cache entries starting from the lowest
    /// reuse/reload-cost utility caches, without mutating configured `#377` defaults or disturbing
    /// pinned readers or dirty authoritative state.
    pub fn reclaim_bytes(&self, target_bytes: usize) -> u64 {
        if target_bytes == 0 {
            return 0;
        }
        let plan: Vec<(CacheSlotId, u64, Weak<dyn PoolEvictor>, usize)> = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.prune_all_dead();
            let last_ticks = self.sync_atomic_activity(&mut state);
            let mut ranked: Vec<(f64, u64, CacheSlotId)> = CacheSlotId::ALL
                .into_iter()
                .filter(|&slot| state.slots[slot.index()].evictable_unpinned_bytes() > 0)
                .map(|slot| {
                    (
                        state.slots[slot.index()].utility_score(),
                        last_ticks[slot.index()],
                        slot,
                    )
                })
                .collect();
            ranked.sort_by(|a, b| {
                a.0.total_cmp(&b.0)
                    .then_with(|| a.1.cmp(&b.1))
                    .then_with(|| a.2.cmp(&b.2))
            });

            let mut remaining = target_bytes;
            let mut out = Vec::new();
            for (_, _, slot) in ranked {
                if remaining == 0 {
                    break;
                }
                let s = &state.slots[slot.index()];
                for (&inst_id, inst) in &s.instances {
                    if remaining == 0 {
                        break;
                    }
                    let evictable = inst
                        .usage
                        .resident_bytes
                        .saturating_sub(inst.usage.pinned_resident_bytes);
                    if evictable == 0 {
                        continue;
                    }
                    let drop_bytes = evictable.min(remaining);
                    let target = inst.usage.resident_bytes.saturating_sub(drop_bytes);
                    out.push((slot, inst_id, Weak::clone(&inst.evictor), target));
                    remaining = remaining.saturating_sub(drop_bytes);
                }
            }
            out
        };

        let mut reclaimed = 0u64;
        let mut updates = Vec::with_capacity(plan.len());
        for (slot, inst_id, weak, target) in plan {
            if let Some(evictor) = weak.upgrade() {
                let (freed, usage) = evictor.evict_unpinned_for_pool(target);
                reclaimed = reclaimed.saturating_add(freed as u64);
                updates.push((slot, inst_id, freed, usage));
            }
        }

        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (slot, inst_id, freed, usage) in updates {
            let s = &mut state.slots[slot.index()];
            if freed > 0 {
                s.reclaim_evictions = s.reclaim_evictions.saturating_add(1);
            }
            if let Some(inst) = s.instances.get_mut(&inst_id) {
                inst.usage = usage;
            }
        }
        self.cv.notify_all();
        reclaimed
    }

    /// Reserve `estimated_bytes` for an in-flight disk load or decompression before acquiring
    /// any cache lock.
    ///
    /// If the pool is saturated by pinned readers and concurrent in-flight reservations, this
    /// applies bounded backpressure and then falls back to `bypass_admission = true` so the
    /// caller's read completes without starvation or violating memory limits.
    pub fn reserve_in_flight(
        self: &Arc<Self>,
        slot: CacheSlotId,
        estimated_bytes: usize,
    ) -> CacheReservation {
        let reserve_bytes = estimated_bytes.max(64);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.prune_all_dead();
        let pool_budget = state.effective_total_bytes;
        let slot_max = state.slots[slot.index()].max_allowed_limit(pool_budget, state.mode);
        if pool_budget == 0 || slot_max == 0 || reserve_bytes > slot_max {
            return CacheReservation {
                pool: Arc::clone(self),
                slot,
                reserved_bytes: 0,
                bypass_admission: true,
                waited_backpressure: false,
                consumed: true,
            };
        }

        let wait_limit = state.backpressure_wait;
        let mut deadline: Option<Instant> = None;
        let mut waited_backpressure = false;

        let mut pinned_refreshed = false;

        loop {
            let pinned_all = state.total_pinned_bytes();
            let in_flight_all = state.total_in_flight_reserved_bytes();
            let slot_in_flight = state.slots[slot.index()].in_flight_reserved_bytes;
            let fits_pool = pinned_all
                .saturating_add(in_flight_all)
                .saturating_add(reserve_bytes)
                <= pool_budget;
            let fits_slot = slot_in_flight.saturating_add(reserve_bytes) <= slot_max;

            if !fits_pool && pinned_all > 0 && !pinned_refreshed {
                pinned_refreshed = true;
                let refresh_targets = Self::collect_pinned_refresh_targets(&state);
                drop(state);
                self.execute_usage_refresh(refresh_targets);
                state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                state.prune_all_dead();
                continue;
            }

            if fits_pool && fits_slot {
                let s = &mut state.slots[slot.index()];
                s.in_flight_reserved_bytes = s
                    .in_flight_reserved_bytes
                    .saturating_add(reserve_bytes);
                s.in_flight_reservations = s.in_flight_reservations.saturating_add(1);
                return CacheReservation {
                    pool: Arc::clone(self),
                    slot,
                    reserved_bytes: reserve_bytes,
                    bypass_admission: false,
                    waited_backpressure,
                    consumed: false,
                };
            }

            if !waited_backpressure {
                state.slots[slot.index()].backpressure_events = state.slots[slot.index()]
                    .backpressure_events
                    .saturating_add(1);
                waited_backpressure = true;
            }

            let can_wait = in_flight_all > 0 && !wait_limit.is_zero();
            if !can_wait {
                return CacheReservation {
                    pool: Arc::clone(self),
                    slot,
                    reserved_bytes: 0,
                    bypass_admission: true,
                    waited_backpressure: true,
                    consumed: true,
                };
            }

            let dl = *deadline.get_or_insert_with(|| Instant::now() + wait_limit);
            let now = Instant::now();
            if now >= dl {
                return CacheReservation {
                    pool: Arc::clone(self),
                    slot,
                    reserved_bytes: 0,
                    bypass_admission: true,
                    waited_backpressure: true,
                    consumed: true,
                };
            }
            let (guard, timeout_res) = self
                .cv
                .wait_timeout(state, dl.saturating_duration_since(now))
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state = guard;
            if timeout_res.timed_out() {
                let pinned_after = state.total_pinned_bytes();
                let in_flight_after = state.total_in_flight_reserved_bytes();
                let slot_in_flight_after = state.slots[slot.index()].in_flight_reserved_bytes;
                let pool_budget_after = state.effective_total_bytes;
                let slot_max_after =
                    state.slots[slot.index()].max_allowed_limit(pool_budget_after, state.mode);
                if pinned_after
                    .saturating_add(in_flight_after)
                    .saturating_add(reserve_bytes)
                    <= pool_budget_after
                    && slot_in_flight_after.saturating_add(reserve_bytes) <= slot_max_after
                {
                    let s = &mut state.slots[slot.index()];
                    s.in_flight_reserved_bytes = s
                        .in_flight_reserved_bytes
                        .saturating_add(reserve_bytes);
                    s.in_flight_reservations = s.in_flight_reservations.saturating_add(1);
                    return CacheReservation {
                        pool: Arc::clone(self),
                        slot,
                        reserved_bytes: reserve_bytes,
                        bypass_admission: false,
                        waited_backpressure: true,
                        consumed: false,
                    };
                }
                return CacheReservation {
                    pool: Arc::clone(self),
                    slot,
                    reserved_bytes: 0,
                    bypass_admission: true,
                    waited_backpressure: true,
                    consumed: true,
                };
            }
        }
    }

    fn collect_pinned_refresh_targets(
        state: &PoolState,
    ) -> Vec<(CacheSlotId, u64, Weak<dyn PoolEvictor>)> {
        let mut out = Vec::new();
        for slot in CacheSlotId::ALL {
            let s = &state.slots[slot.index()];
            for (&inst_id, inst) in &s.instances {
                if inst.usage.pinned_resident_bytes > 0 || inst.usage.pinned_evicted_bytes > 0 {
                    out.push((slot, inst_id, Weak::clone(&inst.evictor)));
                }
            }
        }
        out
    }

    fn execute_usage_refresh(&self, targets: Vec<(CacheSlotId, u64, Weak<dyn PoolEvictor>)>) {
        if targets.is_empty() {
            return;
        }
        let mut updates = Vec::with_capacity(targets.len());
        for (slot, inst_id, weak) in targets {
            if let Some(evictor) = weak.upgrade() {
                let usage = evictor.current_usage();
                updates.push((slot, inst_id, usage));
            }
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (slot, inst_id, usage) in updates {
            if let Some(inst) = state.slots[slot.index()].instances.get_mut(&inst_id) {
                inst.usage = usage;
            }
        }
    }

    fn release_reservation(&self, slot: CacheSlotId, reserved_bytes: usize) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let s = &mut state.slots[slot.index()];
        s.in_flight_reserved_bytes = s.in_flight_reserved_bytes.saturating_sub(reserved_bytes);
        s.in_flight_reservations = s.in_flight_reservations.saturating_sub(1);
        self.cv.notify_all();
    }

    /// Coordinate admission and optional cross-cache borrowing for `slot` **before** acquiring
    /// `L_cache(slot)`.
    ///
    /// Any donor evictions are executed without holding `L_pool` or `L_cache(slot)` to maintain
    /// strict acyclic lock ordering.
    pub fn prepare_slot_budget(
        &self,
        slot: CacheSlotId,
        instance_id: u64,
        incoming_cost: usize,
        loaded_bytes: u64,
        elapsed_us: u64,
        self_reserved_bytes: usize,
    ) -> AdmissionDecision {
        let cost = incoming_cost.max(64);
        let tick = self.global_access_tick.fetch_add(1, Ordering::Relaxed);
        self.slot_last_access_tick[slot.index()].store(tick, Ordering::Relaxed);

        let sample_op = self.rss_sample_ops.fetch_add(1, Ordering::Relaxed);
        if sample_op.trailing_zeros() >= 6 {
            if let Some(rss) = read_process_rss_bytes() {
                self.enforce_retained_overhead_if_needed(rss);
            }
        }

        let reclaim_plan: Vec<(CacheSlotId, u64, Weak<dyn PoolEvictor>, usize)> = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.prune_all_dead();
            let last_ticks = self.sync_atomic_activity(&mut state);

            let pool_budget = state.effective_total_bytes;
            let usable_pool_budget = pool_budget.saturating_sub(state.retained_overhead_bytes);
            {
                let s = &mut state.slots[slot.index()];
                s.recent_misses += 1.0;
                s.recent_reload_bytes += loaded_bytes as f64;
                s.recent_reload_us += elapsed_us as f64;
            }

            let slot_max = state.slots[slot.index()].max_allowed_limit(usable_pool_budget, state.mode);
            let single_entry_dominance = state.mode == WorkspaceCacheMode::Adaptive
                && state.slots[slot.index()].hard_limit.is_none()
                && cost > state.slots[slot.index()].baseline_budget
                && cost > usable_pool_budget / 2;
            if pool_budget == 0 || slot_max == 0 || cost > slot_max || single_entry_dominance {
                return AdmissionDecision::OversizedBypass;
            }

            let other_in_flight = state
                .total_in_flight_reserved_bytes()
                .saturating_sub(self_reserved_bytes);
            let mut pinned_all = state.total_pinned_bytes();
            if pinned_all
                .saturating_add(other_in_flight)
                .saturating_add(cost)
                > pool_budget
                && pinned_all > 0
            {
                let refresh_targets = Self::collect_pinned_refresh_targets(&state);
                drop(state);
                self.execute_usage_refresh(refresh_targets);
                state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                state.prune_all_dead();
                pinned_all = state.total_pinned_bytes();
            }
            if pinned_all
                .saturating_add(other_in_flight)
                .saturating_add(cost)
                > pool_budget
            {
                state.slots[slot.index()].pressure_bypasses = state.slots[slot.index()]
                    .pressure_bypasses
                    .saturating_add(1);
                return AdmissionDecision::PressureBypass;
            }

            let cur_resident = state.slots[slot.index()].total_resident_bytes();
            let cur_limit = state.slots[slot.index()].effective_limit;
            let other_inst = state.slots[slot.index()].other_instances_resident_bytes(instance_id);
            if cur_resident.saturating_add(cost) <= cur_limit {
                return AdmissionDecision::Admit {
                    effective_limit: cur_limit.saturating_sub(other_inst),
                };
            }

            if state.mode == WorkspaceCacheMode::Static {
                return AdmissionDecision::Admit {
                    effective_limit: cur_limit.saturating_sub(other_inst),
                };
            }

            let exact_needed = cur_resident
                .saturating_add(cost)
                .saturating_sub(cur_limit);
            let slack_want = exact_needed.max(state.borrow_quantum());
            let _ = state.absorb_free_and_idle_slack(slot, slack_want, &last_ticks);

            let cur_limit_after_slack = state.slots[slot.index()].effective_limit;
            if cur_resident.saturating_add(cost) <= cur_limit_after_slack {
                return AdmissionDecision::Admit {
                    effective_limit: cur_limit_after_slack.saturating_sub(other_inst),
                };
            }

            let still_needed = cur_resident
                .saturating_add(cost)
                .saturating_sub(cur_limit_after_slack)
                .min(slot_max.saturating_sub(cur_limit_after_slack));
            if still_needed == 0 {
                return AdmissionDecision::Admit {
                    effective_limit: cur_limit_after_slack.saturating_sub(other_inst),
                };
            }

            let borrower_below_baseline =
                cur_limit_after_slack < state.slots[slot.index()].baseline_budget;
            let borrower_utility = state.slots[slot.index()].utility_score_for_footprint(cost);

            let mut candidates: Vec<(u8, f64, u64, CacheSlotId, usize)> = Vec::new();
            for donor in CacheSlotId::ALL {
                if donor == slot {
                    continue;
                }
                let ds = &state.slots[donor.index()];
                let evictable = ds.evictable_unpinned_bytes();
                if evictable == 0 {
                    continue;
                }
                let donor_utility = ds.utility_score();
                let donor_cold = ds.recent_hits < 0.5
                    && tick.saturating_sub(last_ticks[donor.index()]) >= COLD_PHASE_TICKS;
                let donor_over_baseline = ds.effective_limit > ds.baseline_budget;

                let (priority, max_reclaim_from_donor) =
                    if borrower_below_baseline && donor_over_baseline {
                        let excess = ds
                            .total_resident_bytes()
                            .saturating_sub(ds.baseline_budget.max(ds.total_pinned_resident_bytes()))
                            .min(evictable);
                        let cap = if excess > 0 {
                            excess
                        } else {
                            ds.effective_limit
                                .saturating_sub(ds.baseline_budget)
                                .min(evictable)
                        };
                        (0u8, cap)
                    } else if donor_cold {
                        (1u8, evictable)
                    } else if borrower_utility > donor_utility * BORROW_UTILITY_HYSTERESIS {
                        let active_floor = (ds.baseline_budget / 4)
                            .max(ds.total_pinned_resident_bytes());
                        let cap = ds
                            .total_resident_bytes()
                            .saturating_sub(active_floor)
                            .min(evictable);
                        (2u8, cap)
                    } else {
                        continue;
                    };

                if max_reclaim_from_donor > 0 {
                    candidates.push((
                        priority,
                        donor_utility,
                        last_ticks[donor.index()],
                        donor,
                        max_reclaim_from_donor,
                    ));
                }
            }

            candidates.sort_by(|a, b| {
                a.0.cmp(&b.0)
                    .then_with(|| a.1.total_cmp(&b.1))
                    .then_with(|| a.2.cmp(&b.2))
                    .then_with(|| a.3.cmp(&b.3))
            });

            let mut remaining = still_needed;
            let mut planned_reclaim = 0usize;
            let mut plan = Vec::new();
            for (_, _, _, donor, donor_cap) in candidates {
                if remaining == 0 {
                    break;
                }
                let mut donor_rem = donor_cap.min(remaining);
                let ds = &state.slots[donor.index()];
                for (&inst_id, inst) in &ds.instances {
                    if donor_rem == 0 {
                        break;
                    }
                    let inst_evictable = inst
                        .usage
                        .resident_bytes
                        .saturating_sub(inst.usage.pinned_resident_bytes);
                    if inst_evictable == 0 {
                        continue;
                    }
                    let take = inst_evictable.min(donor_rem);
                    let target = inst.usage.resident_bytes.saturating_sub(take);
                    plan.push((donor, inst_id, Weak::clone(&inst.evictor), target));
                    donor_rem = donor_rem.saturating_sub(take);
                    remaining = remaining.saturating_sub(take);
                    planned_reclaim = planned_reclaim.saturating_add(take);
                }
            }
            if cur_limit_after_slack
                .saturating_sub(other_inst)
                .saturating_add(planned_reclaim)
                < cost
            {
                state.slots[slot.index()].pressure_bypasses = state.slots[slot.index()]
                    .pressure_bypasses
                    .saturating_add(1);
                return AdmissionDecision::PressureBypass;
            }
            plan
        };

        if !reclaim_plan.is_empty() {
            let mut updates = Vec::with_capacity(reclaim_plan.len());
            for (donor, inst_id, weak, target) in reclaim_plan {
                if let Some(evictor) = weak.upgrade() {
                    let (freed, usage) = evictor.evict_unpinned_for_pool(target);
                    updates.push((donor, inst_id, freed, usage));
                }
            }

            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (donor, inst_id, freed, usage) in updates {
                let ds = &mut state.slots[donor.index()];
                if freed > 0 {
                    ds.reclaim_evictions = ds.reclaim_evictions.saturating_add(1);
                }
                if let Some(inst) = ds.instances.get_mut(&inst_id) {
                    inst.usage = usage;
                }
            }
            let last_ticks = self.sync_atomic_activity(&mut state);
            let cur_resident = state.slots[slot.index()].total_resident_bytes();
            let cur_limit = state.slots[slot.index()].effective_limit;
            let exact_needed = cur_resident
                .saturating_add(cost)
                .saturating_sub(cur_limit);
            let _ = state.absorb_free_and_idle_slack(slot, exact_needed, &last_ticks);
        }

        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pool_budget = state.effective_total_bytes;
        let slot_max = state.slots[slot.index()].max_allowed_limit(pool_budget, state.mode);
        if pool_budget == 0 || slot_max == 0 || cost > slot_max {
            return AdmissionDecision::OversizedBypass;
        }
        let other_in_flight = state
            .total_in_flight_reserved_bytes()
            .saturating_sub(self_reserved_bytes);
        let pinned_all = state.total_pinned_bytes();
        if pinned_all
            .saturating_add(other_in_flight)
            .saturating_add(cost)
            > pool_budget
        {
            state.slots[slot.index()].pressure_bypasses = state.slots[slot.index()]
                .pressure_bypasses
                .saturating_add(1);
            return AdmissionDecision::PressureBypass;
        }
        let other_inst = state.slots[slot.index()].other_instances_resident_bytes(instance_id);
        let final_limit = state.slots[slot.index()]
            .effective_limit
            .saturating_sub(other_inst);
        if cost > final_limit
            && state.total_resident_bytes().saturating_add(cost) > pool_budget
            && state.slots[slot.index()].evictable_unpinned_bytes() < cost
        {
            state.slots[slot.index()].pressure_bypasses = state.slots[slot.index()]
                .pressure_bypasses
                .saturating_add(1);
            return AdmissionDecision::PressureBypass;
        }
        AdmissionDecision::Admit {
            effective_limit: final_limit,
        }
    }

    fn commit_instance_usage(
        &self,
        slot: CacheSlotId,
        instance_id: u64,
        usage: InstanceUsage,
        reloads: u64,
        reload_us: u64,
        reservation: Option<CacheReservation>,
    ) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let s = &mut state.slots[slot.index()];
        if let Some(inst) = s.instances.get_mut(&instance_id) {
            inst.usage = usage;
        }
        if reloads > s.last_reloads_seen {
            s.recent_reloads += (reloads - s.last_reloads_seen) as f64;
            s.last_reloads_seen = reloads;
        }
        if reload_us > s.last_reload_us_seen {
            s.recent_reload_us += (reload_us - s.last_reload_us_seen) as f64;
            s.last_reload_us_seen = reload_us;
        }
        if let Some(mut res) = reservation {
            if !res.consumed && res.reserved_bytes > 0 {
                s.in_flight_reserved_bytes = s
                    .in_flight_reserved_bytes
                    .saturating_sub(res.reserved_bytes);
                s.in_flight_reservations = s.in_flight_reservations.saturating_sub(1);
                res.consumed = true;
                res.reserved_bytes = 0;
                self.cv.notify_all();
            }
        }
    }

    /// Report resident and pinned usage for a workspace-owned non-`SharedBoundedCache` slot
    /// (such as `frontier_snapshots`), keeping pool accounting conserved.
    pub fn report_external_slot_usage(
        &self,
        slot: CacheSlotId,
        resident_bytes: usize,
        pinned_resident_bytes: usize,
        pinned_evicted_bytes: usize,
        reloads: u64,
        reload_us: u64,
    ) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let s = &mut state.slots[slot.index()];
        s.external_usage = InstanceUsage {
            resident_bytes,
            pinned_resident_bytes,
            pinned_evicted_bytes,
        };
        if reloads > s.last_reloads_seen {
            s.recent_reloads += (reloads - s.last_reloads_seen) as f64;
            s.last_reloads_seen = reloads;
        }
        if reload_us > s.last_reload_us_seen {
            s.recent_reload_us += (reload_us - s.last_reload_us_seen) as f64;
            s.last_reload_us_seen = reload_us;
        }
    }

    /// Record an explicit pressure bypass counter on `slot` (used when a reservation bypassed).
    fn record_slot_pressure_bypass(&self, slot: CacheSlotId) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.slots[slot.index()].pressure_bypasses = state.slots[slot.index()]
            .pressure_bypasses
            .saturating_add(1);
    }

    /// Build a pool-wide telemetry summary snapshot.
    pub fn summary(&self) -> WorkspaceCachePoolSummary {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.prune_all_dead();
        let total_resident_bytes = state.total_resident_bytes() as u64;
        let total_pinned_bytes = state.total_pinned_bytes() as u64;
        let total_in_flight_reserved_bytes = state.total_in_flight_reserved_bytes() as u64;
        let total_borrowed_bytes = state.total_borrowed_bytes() as u64;
        let mut total_borrow_grants = 0u64;
        let mut total_reclaim_evictions = 0u64;
        let mut total_pressure_bypasses = 0u64;
        let mut total_backpressure_events = 0u64;
        for s in &state.slots {
            total_borrow_grants = total_borrow_grants.saturating_add(s.borrow_grants);
            total_reclaim_evictions = total_reclaim_evictions.saturating_add(s.reclaim_evictions);
            total_pressure_bypasses = total_pressure_bypasses.saturating_add(s.pressure_bypasses);
            total_backpressure_events =
                total_backpressure_events.saturating_add(s.backpressure_events);
        }
        let eff = state.effective_total_bytes as u64;
        let live_and_reserved = total_resident_bytes.saturating_add(total_in_flight_reserved_bytes);
        let ratio = if eff > 0 {
            live_and_reserved as f64 / eff as f64
        } else if live_and_reserved > 0 {
            1.0
        } else {
            0.0
        };
        let pin_ratio = if eff > 0 {
            total_pinned_bytes.saturating_add(total_in_flight_reserved_bytes) as f64 / eff as f64
        } else {
            0.0
        };
        let pressure_score = ratio.max(pin_ratio).clamp(0.0, 2.0);
        let pressure_level =
            CachePressureLevel::from_score(pressure_score, eff > 0 && live_and_reserved > eff);
        WorkspaceCachePoolSummary {
            mode: state.mode,
            host_tier: state.host_tier,
            configured_budget_bytes: state.configured_total_bytes as u64,
            effective_budget_bytes: eff,
            total_resident_bytes,
            total_pinned_bytes,
            total_in_flight_reserved_bytes,
            total_borrowed_bytes,
            total_borrow_grants,
            total_reclaim_evictions,
            total_pressure_bypasses,
            total_backpressure_events,
            retained_overhead_bytes: state.retained_overhead_bytes as u64,
            pressure_score,
            pressure_level,
        }
    }

    /// Overlay pool-conserved limits, borrowed/lent bytes, in-flight reservations, and
    /// pressure fields onto per-cache snapshots.
    pub fn enrich_snapshots(&self, snapshots: &mut [CacheMetricsSnapshot]) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.prune_all_dead();
        for snap in snapshots {
            let Some(slot) = CacheSlotId::from_name(&snap.name) else {
                snap.recompute_pressure();
                continue;
            };
            let s = &state.slots[slot.index()];
            snap.budget_bytes = s.effective_limit as u64;
            snap.baseline_budget_bytes = s.baseline_budget as u64;
            snap.hard_limit_bytes = s.hard_limit.map(|v| v as u64);
            snap.borrowed_bytes = s.effective_limit.saturating_sub(s.baseline_budget) as u64;
            snap.lent_bytes = s.baseline_budget.saturating_sub(s.effective_limit) as u64;
            snap.in_flight_reserved_bytes = s.in_flight_reserved_bytes as u64;
            snap.in_flight_reservations = s.in_flight_reservations;
            snap.borrow_grants = s.borrow_grants;
            snap.reclaim_evictions = snap.reclaim_evictions.max(s.reclaim_evictions);
            snap.pressure_bypasses = snap.pressure_bypasses.max(s.pressure_bypasses);
            snap.backpressure_events = s.backpressure_events;
            snap.is_over_budget = snap
                .effective_live_bytes
                .saturating_add(snap.in_flight_reserved_bytes)
                > snap.budget_bytes;
            snap.recompute_pressure();
        }
    }

    /// Construct an empty placeholder snapshot for an uninitialized cache slot with exact
    /// pool-conserved `budget_bytes`, `baseline_budget_bytes`, and `lent_bytes`.
    pub fn placeholder_snapshot(
        &self,
        slot: CacheSlotId,
        shared_holders: usize,
    ) -> CacheMetricsSnapshot {
        let mut snap = CacheMetricsSnapshot {
            name: slot.as_str().to_owned(),
            shared_holders: shared_holders.max(1),
            ..CacheMetricsSnapshot::default()
        };
        let mut slice = [snap];
        self.enrich_snapshots(&mut slice);
        snap = slice.into_iter().next().unwrap_or_default();
        snap
    }
}

/// Thread-safe bounded `Arc<T>` LRU cache participating in a per-workspace [`WorkspaceCachePool`].
///
/// Enforces the strict lock ordering documented at the module level:
/// `SharedBoundedCache::pool` (leaf) -> released before `inner` (`L_cache`) -> `L_pool`.
#[derive(Debug)]
pub struct SharedBoundedCache<K, T> {
    slot: CacheSlotId,
    instance_id: u64,
    inner: Arc<Mutex<BoundedArcLru<K, T>>>,
    fast_pool: OnceLock<Arc<WorkspaceCachePool>>,
    pool_rebound: AtomicBool,
    pool: Mutex<Option<Arc<WorkspaceCachePool>>>,
}

impl<K, T> SharedBoundedCache<K, T>
where
    K: Eq + Hash + Ord + Clone + Send + fmt::Debug + 'static,
    T: Send + Sync + fmt::Debug + 'static,
{
    /// Create a new unattached bounded cache for `slot` with initial capacity `initial_max_bytes`.
    pub fn new(slot: CacheSlotId, initial_max_bytes: usize) -> Self {
        Self {
            slot,
            instance_id: next_instance_id(),
            inner: Arc::new(Mutex::new(BoundedArcLru::new(initial_max_bytes))),
            fast_pool: OnceLock::new(),
            pool_rebound: AtomicBool::new(false),
            pool: Mutex::new(None),
        }
    }

    /// Return the slot identity of this cache.
    pub const fn slot(&self) -> CacheSlotId {
        self.slot
    }

    fn pool_clone(&self) -> Option<Arc<WorkspaceCachePool>> {
        if !self.pool_rebound.load(Ordering::Acquire) {
            return self.fast_pool.get().cloned();
        }
        self.pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    #[inline]
    fn record_pool_hits_batch(&self, count: u64) {
        if !self.pool_rebound.load(Ordering::Acquire) {
            if let Some(pool) = self.fast_pool.get() {
                pool.record_hits_batch(self.slot, count);
            }
            return;
        }
        if let Some(pool) = self.pool_clone() {
            pool.record_hits_batch(self.slot, count);
        }
    }

    /// Attach or rebind this cache to a workspace's [`WorkspaceCachePool`].
    ///
    /// Idempotent when called repeatedly with the same pool (for example, across shared
    /// `Arc<FileBackedGraphStore>` handles belonging to the same workspace).
    pub fn attach_pool(&self, pool: &Arc<WorkspaceCachePool>) {
        let already_same = {
            let mut guard = self
                .pool
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let same = guard.as_ref().is_some_and(|p| Arc::ptr_eq(p, pool));
            if !same {
                if self.fast_pool.set(Arc::clone(pool)).is_err() {
                    self.pool_rebound.store(true, Ordering::Release);
                }
                *guard = Some(Arc::clone(pool));
            }
            same
        };

        let usage = self.inner.current_usage();
        let weak: Weak<dyn PoolEvictor> = Arc::downgrade(&self.inner) as Weak<dyn PoolEvictor>;
        let assigned_limit = pool.register_instance(self.slot, self.instance_id, weak, usage);
        if !already_same || usage.resident_bytes > assigned_limit {
            let mut cache = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cache.set_max_bytes(assigned_limit);
            let (resident_bytes, pinned_resident_bytes, pinned_evicted_bytes, reloads, reload_us) =
                cache.live_accounting();
            pool.commit_instance_usage(
                self.slot,
                self.instance_id,
                InstanceUsage {
                    resident_bytes,
                    pinned_resident_bytes,
                    pinned_evicted_bytes,
                },
                reloads,
                reload_us,
                None,
            );
        }
    }

    /// Update the local byte limit (used when unattached or explicitly overridden).
    pub fn set_max_bytes(&self, new_max_bytes: usize) {
        let pool = self.pool_clone();
        let mut cache = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let limit = pool.as_ref().map_or(new_max_bytes, |p| {
            p.slot_effective_limit(self.slot)
        });
        cache.set_max_bytes(limit);
        if let Some(p) = pool {
            let (resident_bytes, pinned_resident_bytes, pinned_evicted_bytes, reloads, reload_us) =
                cache.live_accounting();
            p.commit_instance_usage(
                self.slot,
                self.instance_id,
                InstanceUsage {
                    resident_bytes,
                    pinned_resident_bytes,
                    pinned_evicted_bytes,
                },
                reloads,
                reload_us,
                None,
            );
        }
    }

    /// Lookup `key`, updating LRU recency with zero pool coordination on warm hit fast paths.
    pub fn get(&self, key: &K) -> Option<Arc<T>> {
        let (hit, flush_delta) = {
            let mut cache = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let hit = cache.get(key);
            let delta = if hit.is_some() {
                let total = cache.hits_count();
                if total <= 8 {
                    1
                } else if total.trailing_zeros() >= 5 {
                    32
                } else {
                    0
                }
            } else {
                0
            };
            (hit, delta)
        };
        if flush_delta > 0 {
            self.record_pool_hits_batch(flush_delta);
        }
        hit
    }

    /// Return whether `key` is currently resident without mutating recency or counters.
    pub fn contains_key(&self, key: &K) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(key)
    }

    /// Reserve `estimated_bytes` for an in-flight load when attached to a pool.
    ///
    /// Must be called without holding any cache lock.
    pub fn reserve_in_flight(&self, estimated_bytes: usize) -> Option<CacheReservation> {
        let pool = self.pool_clone()?;
        Some(pool.reserve_in_flight(self.slot, estimated_bytes))
    }

    /// Record a cache miss and admit `value` with pool-coordinated borrowing, hard-limit
    /// enforcement, pin/reservation accounting, and atomic reservation handoff.
    ///
    /// Must be called without holding any cache lock.
    pub fn record_miss_and_insert(
        &self,
        key: K,
        value: Arc<T>,
        byte_cost: usize,
        loaded_bytes: u64,
        elapsed_us: u64,
        reservation: Option<CacheReservation>,
    ) {
        let pool = self.pool_clone();
        let Some(pool) = pool else {
            let mut cache = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cache.record_miss(&key, loaded_bytes, elapsed_us);
            cache.insert(key, value, byte_cost);
            return;
        };

        let cost = byte_cost.max(64);
        let res_bypass = reservation
            .as_ref()
            .is_some_and(CacheReservation::should_bypass_admission);
        let res_waited = reservation
            .as_ref()
            .is_some_and(CacheReservation::experienced_backpressure);
        let res_bytes = reservation
            .as_ref()
            .map_or(0, CacheReservation::reserved_bytes);

        let decision = if res_bypass {
            if res_waited {
                pool.record_slot_pressure_bypass(self.slot);
                AdmissionDecision::PressureBypass
            } else {
                AdmissionDecision::OversizedBypass
            }
        } else {
            pool.prepare_slot_budget(
                self.slot,
                self.instance_id,
                cost,
                loaded_bytes,
                elapsed_us,
                res_bytes,
            )
        };

        let mut cache = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.record_miss(&key, loaded_bytes, elapsed_us);
        match decision {
            AdmissionDecision::OversizedBypass => {
                cache.record_oversized_bypass(&value, cost);
            }
            AdmissionDecision::PressureBypass => {
                cache.record_pressure_bypass(&value, cost);
            }
            AdmissionDecision::Admit { effective_limit } => {
                cache.set_max_bytes_limit_only(effective_limit);
                cache.insert(key, value, cost);
            }
        }
        let (resident_bytes, pinned_resident_bytes, pinned_evicted_bytes, reloads, reload_us) =
            cache.live_accounting();
        pool.commit_instance_usage(
            self.slot,
            self.instance_id,
            InstanceUsage {
                resident_bytes,
                pinned_resident_bytes,
                pinned_evicted_bytes,
            },
            reloads,
            reload_us,
            reservation,
        );
    }

    /// Insert `value` without recording a miss (used for derived views and snapshots).
    pub fn insert(&self, key: K, value: Arc<T>, byte_cost: usize) {
        let pool = self.pool_clone();
        let Some(pool) = pool else {
            let mut cache = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cache.insert(key, value, byte_cost);
            return;
        };

        let cost = byte_cost.max(64);
        let decision = pool.prepare_slot_budget(self.slot, self.instance_id, cost, cost as u64, 0, 0);
        let mut cache = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match decision {
            AdmissionDecision::OversizedBypass => {
                cache.record_oversized_bypass(&value, cost);
            }
            AdmissionDecision::PressureBypass => {
                cache.record_pressure_bypass(&value, cost);
            }
            AdmissionDecision::Admit { effective_limit } => {
                cache.set_max_bytes_limit_only(effective_limit);
                cache.insert(key, value, cost);
            }
        }
        let (resident_bytes, pinned_resident_bytes, pinned_evicted_bytes, reloads, reload_us) =
            cache.live_accounting();
        pool.commit_instance_usage(
            self.slot,
            self.instance_id,
            InstanceUsage {
                resident_bytes,
                pinned_resident_bytes,
                pinned_evicted_bytes,
            },
            reloads,
            reload_us,
            None,
        );
    }

    /// Remove `key` if present and synchronize pool accounting.
    pub fn remove(&self, key: &K) -> bool {
        let pool = self.pool_clone();
        let mut cache = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let removed = cache.remove(key);
        if removed {
            if let Some(p) = pool {
                let (
                    resident_bytes,
                    pinned_resident_bytes,
                    pinned_evicted_bytes,
                    reloads,
                    reload_us,
                ) = cache.live_accounting();
                p.commit_instance_usage(
                    self.slot,
                    self.instance_id,
                    InstanceUsage {
                        resident_bytes,
                        pinned_resident_bytes,
                        pinned_evicted_bytes,
                    },
                    reloads,
                    reload_us,
                    None,
                );
            }
        }
        removed
    }

    /// Invalidate all resident entries and synchronize pool accounting.
    pub fn invalidate_all(&self) {
        let pool = self.pool_clone();
        let mut cache = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.invalidate_all();
        if let Some(p) = pool {
            let (resident_bytes, pinned_resident_bytes, pinned_evicted_bytes, reloads, reload_us) =
                cache.live_accounting();
            p.commit_instance_usage(
                self.slot,
                self.instance_id,
                InstanceUsage {
                    resident_bytes,
                    pinned_resident_bytes,
                    pinned_evicted_bytes,
                },
                reloads,
                reload_us,
                None,
            );
        }
    }

    /// Capture a [`CacheMetricsSnapshot`] enriched with pool borrowing and pressure telemetry.
    pub fn snapshot(&self, name: impl Into<String>, shared_holders: usize) -> CacheMetricsSnapshot {
        let pool = self.pool_clone();
        let snap = {
            let mut cache = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cache.snapshot(name, shared_holders)
        };
        if let Some(p) = pool {
            let mut arr = [snap];
            p.enrich_snapshots(&mut arr);
            arr.into_iter().next().unwrap_or_default()
        } else {
            snap
        }
    }

    /// Current resident indexed bytes.
    pub fn resident_bytes(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .resident_bytes()
    }

    /// Cumulative reloads of previously evicted entries.
    pub fn reloads(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .reloads()
    }

    /// Cumulative oversized admission bypasses.
    pub fn oversized_bypasses(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .oversized_bypasses()
    }

    /// Current local byte cap.
    pub fn max_bytes(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .max_bytes()
    }

    /// Current resident entry count.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Returns `true` when no entries are resident.
    pub fn is_empty(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::{
        LOCKED_WORKSPACE_CACHE_BUDGET_16GIB_BYTES, LOCKED_WORKSPACE_CACHE_BUDGET_32PLUS_GIB_BYTES,
        LOCKED_WORKSPACE_CACHE_BUDGET_8GIB_BYTES,
    };
    use std::sync::Barrier;
    use std::thread;

    #[test]
    fn locked_host_tier_defaults_match_377_contract() {
        let gib = 1024_u64 * 1024 * 1024;
        assert_eq!(
            WorkspaceCacheBudgets::for_host_ram_bytes(8 * gib).total_memory_budget_bytes(),
            LOCKED_WORKSPACE_CACHE_BUDGET_8GIB_BYTES
        );
        assert_eq!(
            WorkspaceCacheBudgets::for_host_ram_bytes(16 * gib).total_memory_budget_bytes(),
            LOCKED_WORKSPACE_CACHE_BUDGET_16GIB_BYTES
        );
        assert_eq!(
            WorkspaceCacheBudgets::for_host_ram_bytes(32 * gib).total_memory_budget_bytes(),
            LOCKED_WORKSPACE_CACHE_BUDGET_32PLUS_GIB_BYTES
        );
        assert_eq!(
            WorkspaceCacheBudgets::for_host_ram_bytes(64 * gib).total_memory_budget_bytes(),
            LOCKED_WORKSPACE_CACHE_BUDGET_32PLUS_GIB_BYTES
        );
    }

    #[test]
    fn adaptive_pool_borrows_unused_capacity_while_static_evicts() {
        let total = 4 * 1024 * 1024;
        let budgets = WorkspaceCacheBudgets::from_total_memory_bytes(total);

        let adaptive_pool =
            WorkspaceCachePool::from_budgets_with_mode(budgets, WorkspaceCacheMode::Adaptive);
        let static_pool =
            WorkspaceCachePool::from_budgets_with_mode(budgets, WorkspaceCacheMode::Static);

        let adaptive_docs: SharedBoundedCache<usize, Vec<u8>> =
            SharedBoundedCache::new(CacheSlotId::SearchDocBlocks, budgets.search_doc_block_bytes);
        adaptive_docs.attach_pool(&adaptive_pool);

        let static_docs: SharedBoundedCache<usize, Vec<u8>> =
            SharedBoundedCache::new(CacheSlotId::SearchDocBlocks, budgets.search_doc_block_bytes);
        static_docs.attach_pool(&static_pool);

        for _round in 0..3 {
            for k in 0..24 {
                if adaptive_docs.get(&k).is_none() {
                    let res = adaptive_docs.reserve_in_flight(64 * 1024);
                    adaptive_docs.record_miss_and_insert(
                        k,
                        Arc::new(vec![1u8; 64 * 1024]),
                        64 * 1024,
                        64 * 1024,
                        800,
                        res,
                    );
                }
                if static_docs.get(&k).is_none() {
                    let res = static_docs.reserve_in_flight(64 * 1024);
                    static_docs.record_miss_and_insert(
                        k,
                        Arc::new(vec![1u8; 64 * 1024]),
                        64 * 1024,
                        64 * 1024,
                        800,
                        res,
                    );
                }
            }
        }

        let a_snap = adaptive_docs.snapshot("search_doc_blocks", 1);
        let s_snap = static_docs.snapshot("search_doc_blocks", 1);
        assert_eq!(a_snap.evictions, 0, "adaptive should borrow idle capacity: {a_snap:?}");
        assert_eq!(a_snap.reloads, 0, "adaptive should eliminate reloads: {a_snap:?}");
        assert!(a_snap.borrowed_bytes > 0, "adaptive should report borrowed bytes: {a_snap:?}");
        assert!(a_snap.resident_bytes <= total as u64);
        assert!(s_snap.evictions > 0, "static must evict past fixed slice: {s_snap:?}");
        assert!(s_snap.reloads > 0, "static must reload evicted entries: {s_snap:?}");

        let conserved: usize = CacheSlotId::ALL
            .into_iter()
            .map(|slot| adaptive_pool.slot_effective_limit(slot))
            .sum();
        assert_eq!(conserved, total, "effective limits must conserve exact pool budget");
    }

    #[test]
    fn explicit_hard_limits_and_zero_cache_mode_are_strictly_respected() {
        let total = 4 * 1024 * 1024;
        let budgets = WorkspaceCacheBudgets::from_total_memory_bytes(total);
        let hard_limits = CacheHardLimits::none()
            .with_limit(CacheSlotId::SearchBuckets, 128 * 1024)
            .with_limit(CacheSlotId::GraphNodes, 0);
        let pool = WorkspaceCachePool::new(ResolvedWorkspaceCacheConfig {
            budgets,
            hard_limits,
            mode: WorkspaceCacheMode::Adaptive,
        });

        let buckets: SharedBoundedCache<usize, Vec<u8>> =
            SharedBoundedCache::new(CacheSlotId::SearchBuckets, budgets.search_bucket_bytes);
        buckets.attach_pool(&pool);
        let nodes: SharedBoundedCache<usize, Vec<u8>> =
            SharedBoundedCache::new(CacheSlotId::GraphNodes, budgets.graph_node_bytes);
        nodes.attach_pool(&pool);

        for k in 0..8 {
            let res = buckets.reserve_in_flight(64 * 1024);
            buckets.record_miss_and_insert(
                k,
                Arc::new(vec![2u8; 64 * 1024]),
                64 * 1024,
                64 * 1024,
                500,
                res,
            );
        }
        let b_snap = buckets.snapshot("search_buckets", 1);
        assert_eq!(b_snap.hard_limit_bytes, Some(128 * 1024));
        assert!(b_snap.budget_bytes <= 128 * 1024);
        assert!(b_snap.resident_bytes <= 128 * 1024);
        assert!(b_snap.evictions > 0);

        let res = nodes.reserve_in_flight(4096);
        assert!(res.as_ref().is_some_and(CacheReservation::should_bypass_admission));
        nodes.record_miss_and_insert(1, Arc::new(vec![3u8; 4096]), 4096, 4096, 100, res);
        let n_snap = nodes.snapshot("graph_nodes", 1);
        assert_eq!(n_snap.resident_bytes, 0);
        assert_eq!(n_snap.budget_bytes, 0);
        assert!(n_snap.oversized_bypasses >= 1);
    }

    #[test]
    fn phase_change_and_reload_cost_reclaim_borrowed_capacity_without_starvation() {
        let total = 512 * 1024;
        let budgets = WorkspaceCacheBudgets::from_total_memory_bytes(total);
        let pool = WorkspaceCachePool::from_budgets_with_mode(budgets, WorkspaceCacheMode::Adaptive);

        let docs: SharedBoundedCache<usize, Vec<u8>> =
            SharedBoundedCache::new(CacheSlotId::SearchDocBlocks, budgets.search_doc_block_bytes);
        docs.attach_pool(&pool);
        let meta: SharedBoundedCache<usize, Vec<u8>> =
            SharedBoundedCache::new(CacheSlotId::GraphMetaBlocks, budgets.graph_meta_block_bytes);
        meta.attach_pool(&pool);

        for k in 0..14 {
            let res = docs.reserve_in_flight(32 * 1024);
            docs.record_miss_and_insert(
                k,
                Arc::new(vec![1u8; 32 * 1024]),
                32 * 1024,
                32 * 1024,
                50,
                res,
            );
        }
        assert!(docs.resident_bytes() >= 384 * 1024);

        for _round in 0..4 {
            for k in 0..12 {
                if meta.get(&k).is_none() {
                    let res = meta.reserve_in_flight(32 * 1024);
                    meta.record_miss_and_insert(
                        k,
                        Arc::new(vec![2u8; 32 * 1024]),
                        32 * 1024,
                        32 * 1024,
                        4000,
                        res,
                    );
                }
            }
        }

        let m_snap = meta.snapshot("graph_meta_blocks", 1);
        let d_snap = docs.snapshot("search_doc_blocks", 1);
        assert!(
            m_snap.resident_bytes >= 256 * 1024,
            "hot expensive phase-2 cache must reclaim from cold phase-1 cache: meta={m_snap:?} docs={d_snap:?}"
        );
        assert!(d_snap.reclaim_evictions > 0, "phase-1 donor should record reclaim evictions");
        assert!(
            d_snap.resident_bytes + m_snap.resident_bytes <= total as u64,
            "combined resident bytes must remain within shared pool budget"
        );
    }

    #[test]
    fn pinned_readers_and_in_flight_reservations_trigger_backpressure_and_bypass() {
        let total = 128 * 1024;
        let budgets = WorkspaceCacheBudgets::from_total_memory_bytes(total);
        let pool = WorkspaceCachePool::from_budgets_with_mode(budgets, WorkspaceCacheMode::Adaptive);
        pool.set_backpressure_wait(Duration::from_millis(2));

        let cache: SharedBoundedCache<usize, Vec<u8>> =
            SharedBoundedCache::new(CacheSlotId::GraphNodes, budgets.graph_node_bytes);
        cache.attach_pool(&pool);

        let r1 = cache.reserve_in_flight(96 * 1024).unwrap();
        assert!(!r1.should_bypass_admission());
        assert_eq!(pool.summary().total_in_flight_reserved_bytes, 96 * 1024);

        let r2 = cache.reserve_in_flight(64 * 1024).unwrap();
        assert!(
            r2.should_bypass_admission() && r2.experienced_backpressure(),
            "concurrent reservation exceeding pool must backpressure and bypass: {r2:?}"
        );

        let pinned_val = Arc::new(vec![7u8; 64 * 1024]);
        cache.record_miss_and_insert(
            2,
            Arc::clone(&pinned_val),
            64 * 1024,
            64 * 1024,
            200,
            Some(r2),
        );
        let snap_bypass = cache.snapshot("graph_nodes", 1);
        assert_eq!(snap_bypass.resident_bytes, 0);
        assert!(snap_bypass.pressure_bypasses >= 1);
        assert!(snap_bypass.backpressure_events >= 1);
        assert_eq!(snap_bypass.pinned_evicted_bytes, 64 * 1024);

        drop(r1);
        drop(pinned_val);
        let snap_clean = cache.snapshot("graph_nodes", 1);
        assert_eq!(snap_clean.in_flight_reserved_bytes, 0);
        assert_eq!(snap_clean.pinned_evicted_bytes, 0);
    }

    #[test]
    fn concurrent_cross_cache_borrowing_and_reclaim_is_deadlock_free_and_bounded() {
        let total = 256 * 1024;
        let budgets = WorkspaceCacheBudgets::from_total_memory_bytes(total);
        let pool = WorkspaceCachePool::from_budgets_with_mode(budgets, WorkspaceCacheMode::Adaptive);

        let c_docs = Arc::new(SharedBoundedCache::<usize, Vec<u8>>::new(
            CacheSlotId::SearchDocBlocks,
            budgets.search_doc_block_bytes,
        ));
        let c_meta = Arc::new(SharedBoundedCache::<usize, Vec<u8>>::new(
            CacheSlotId::GraphMetaBlocks,
            budgets.graph_meta_block_bytes,
        ));
        let c_nodes = Arc::new(SharedBoundedCache::<usize, Vec<u8>>::new(
            CacheSlotId::GraphNodes,
            budgets.graph_node_bytes,
        ));
        c_docs.attach_pool(&pool);
        c_meta.attach_pool(&pool);
        c_nodes.attach_pool(&pool);

        let barrier = Arc::new(Barrier::new(6));
        let mut handles = Vec::new();
        for tid in 0..6usize {
            let start_barrier = Arc::clone(&barrier);
            let shared_pool = Arc::clone(&pool);
            let docs_cache = Arc::clone(&c_docs);
            let meta_cache = Arc::clone(&c_meta);
            let nodes_cache = Arc::clone(&c_nodes);
            handles.push(thread::spawn(move || {
                start_barrier.wait();
                for step in 0..80usize {
                    let key = (tid * 31 + step) % 24;
                    let target = match (tid + step) % 3 {
                        0 => &docs_cache,
                        1 => &meta_cache,
                        _ => &nodes_cache,
                    };
                    if target.get(&key).is_none() {
                        let res = target.reserve_in_flight(16 * 1024);
                        target.record_miss_and_insert(
                            key,
                            Arc::new(vec![(key & 0xff) as u8; 16 * 1024]),
                            16 * 1024,
                            16 * 1024,
                            300,
                            res,
                        );
                    }
                    if step % 20 == 0 && tid == 0 {
                        let _ = shared_pool.reclaim_bytes(32 * 1024);
                    }
                }
            }));
        }

        for h in handles {
            h.join().expect("worker thread must not panic or deadlock");
        }

        let summary = pool.summary();
        assert_eq!(summary.total_in_flight_reserved_bytes, 0);
        assert!(
            summary.total_resident_bytes <= total as u64,
            "aggregate resident bytes must never exceed shared pool budget: {summary:?}"
        );
    }

    #[test]
    fn warm_hit_fast_path_batches_hits_and_retained_overhead_bounds_residency() {
        let total = 32 * 1024 * 1024;
        let pool = WorkspaceCachePool::from_budgets_with_mode(
            WorkspaceCacheBudgets::from_total_memory_bytes(total),
            WorkspaceCacheMode::Adaptive,
        );
        let docs: SharedBoundedCache<usize, Vec<u8>> =
            SharedBoundedCache::new(CacheSlotId::SearchDocBlocks, 64 * 1024);
        docs.attach_pool(&pool);

        for key in 0..6usize {
            let res = docs.reserve_in_flight(4 * 1024 * 1024);
            let entry = Arc::new(vec![(key & 0xff) as u8; 4 * 1024 * 1024]);
            docs.record_miss_and_insert(key, entry, 4 * 1024 * 1024, 4 * 1024 * 1024, 500, res);
        }
        for _ in 0..64 {
            assert!(docs.get(&0).is_some());
        }
        let snap = docs.snapshot("search_doc_blocks", 1);
        assert_eq!(snap.hits, 64);

        {
            let mut st = pool.state.lock().unwrap();
            st.baseline_rss_bytes = Some(100 * 1024 * 1024);
        }
        pool.enforce_retained_overhead_if_needed(144 * 1024 * 1024);
        let summary = pool.summary();
        assert!(
            summary.retained_overhead_bytes > 0,
            "excess RSS above live bytes must record retained overhead: {summary:?}"
        );
        assert!(
            summary.total_resident_bytes.saturating_add(summary.retained_overhead_bytes)
                <= summary.effective_budget_bytes,
            "resident + retained overhead must stay within effective pool budget: {summary:?}"
        );
    }
}
