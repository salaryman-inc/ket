//! Shared workspace residency lifecycle primitives, controllable clock abstraction,
//! `#349` memory-pressure evaluation, anti-thrashing policy, and multi-repository
//! host eviction bounds.

use ket_core::{parse_byte_size_str, WorkspaceMemoryReport};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Default managed daemon workspace unload timeout (seconds).
pub const DEFAULT_MANAGED_WORKSPACE_UNLOAD_SECS: u64 = 60;
/// Default managed daemon process exit timeout (seconds).
pub const DEFAULT_MANAGED_IDLE_EXIT_SECS: u64 = 1200;
/// Default idle grace before unloading a workspace under `#349` memory pressure (seconds).
pub const DEFAULT_MANAGED_PRESSURE_IDLE_SECS: u64 = 10;
/// Default cache utilization ratio triggering `#349` memory-pressure acceleration.
pub const DEFAULT_PRESSURE_UTILIZATION_THRESHOLD: f64 = 0.85;
/// Default minimum residency after waking a workspace before it may unload again (seconds).
pub const DEFAULT_MIN_RESIDENCY_SECS: u64 = 10;
/// Default window during which rapid wake-after-unload escalates anti-thrash backoff (seconds).
pub const DEFAULT_THRASH_WINDOW_SECS: u64 = 120;
/// Default ceiling for exponential anti-thrashing unload backoff (seconds).
pub const DEFAULT_MAX_UNLOAD_BACKOFF_SECS: u64 = 300;
/// Default grace window protecting an MCP session with subscriptions across SSE reconnects (seconds).
pub const DEFAULT_MCP_SESSION_GRACE_SECS: u64 = 15;

/// Deterministic monotonic + wall-clock source for lifecycle evaluation and tests.
pub trait LifecycleClock: Send + Sync + std::fmt::Debug {
    /// Elapsed monotonic duration since an arbitrary epoch.
    fn now_monotonic(&self) -> Duration;

    /// Current Unix timestamp in seconds for lease expiration checks.
    fn now_unix_secs(&self) -> u64;
}

/// Production clock backed by `std::time::Instant` and `std::time::SystemTime`.
#[derive(Debug)]
pub struct SystemClock {
    origin: Instant,
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemClock {
    /// Construct a production system clock anchored at creation time.
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl LifecycleClock for SystemClock {
    fn now_monotonic(&self) -> Duration {
        self.origin.elapsed()
    }

    fn now_unix_secs(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }
}

#[derive(Debug)]
struct ManualClockState {
    monotonic: Duration,
    unix_secs: u64,
    subsec_nanos: u32,
}

/// Controllable deterministic clock for PR CI tests without wall-clock sleeps.
#[derive(Debug)]
pub struct ManualClock {
    inner: Mutex<ManualClockState>,
}

impl ManualClock {
    /// Create a controllable clock starting at monotonic zero and `initial_unix_secs`.
    pub const fn new(initial_unix_secs: u64) -> Self {
        Self {
            inner: Mutex::new(ManualClockState {
                monotonic: Duration::ZERO,
                unix_secs: initial_unix_secs,
                subsec_nanos: 0,
            }),
        }
    }

    /// Advance both monotonic time and Unix wall time by `delta`.
    pub fn advance(&self, delta: Duration) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.monotonic = guard.monotonic.saturating_add(delta);
        let total_nanos = u64::from(guard.subsec_nanos) + u64::from(delta.subsec_nanos());
        let extra_secs = total_nanos / 1_000_000_000;
        guard.subsec_nanos = (total_nanos % 1_000_000_000) as u32;
        guard.unix_secs = guard
            .unix_secs
            .saturating_add(delta.as_secs())
            .saturating_add(extra_secs);
    }

    /// Set the Unix wall-clock seconds directly without changing monotonic elapsed time.
    pub fn set_unix_secs(&self, unix_secs: u64) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.unix_secs = unix_secs;
        guard.subsec_nanos = 0;
    }
}

impl LifecycleClock for ManualClock {
    fn now_monotonic(&self) -> Duration {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .monotonic
    }

    fn now_unix_secs(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .unix_secs
    }
}

/// Residency state of a hosted workspace slot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceResidencyState {
    #[default]
    Active,
    Dormant,
    Waking,
    ShuttingDown,
}

impl WorkspaceResidencyState {
    /// Canonical lowercase name for metrics and logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Dormant => "dormant",
            Self::Waking => "waking",
            Self::ShuttingDown => "shutting_down",
        }
    }
}

/// Configurable idle, `#349` memory-pressure, and anti-thrashing policy for a hosted workspace.
#[derive(Debug, Clone, PartialEq)]
pub struct WorkspaceLifecyclePolicy {
    pub foreground: bool,
    pub idle_unload_after: Duration,
    pub idle_exit_after: Duration,
    pub pressure_unload_after: Duration,
    pub pressure_utilization_threshold: f64,
    pub pressure_live_bytes_threshold: Option<u64>,
    pub min_residency_after_wake: Duration,
    pub thrash_window: Duration,
    pub max_unload_backoff: Duration,
    pub mcp_session_grace: Duration,
}

impl WorkspaceLifecyclePolicy {
    /// Safe default policy for background managed daemons and multi-repository hosts.
    pub const fn managed_default() -> Self {
        Self {
            foreground: false,
            idle_unload_after: Duration::from_secs(DEFAULT_MANAGED_WORKSPACE_UNLOAD_SECS),
            idle_exit_after: Duration::from_secs(DEFAULT_MANAGED_IDLE_EXIT_SECS),
            pressure_unload_after: Duration::from_secs(DEFAULT_MANAGED_PRESSURE_IDLE_SECS),
            pressure_utilization_threshold: DEFAULT_PRESSURE_UTILIZATION_THRESHOLD,
            pressure_live_bytes_threshold: None,
            min_residency_after_wake: Duration::from_secs(DEFAULT_MIN_RESIDENCY_SECS),
            thrash_window: Duration::from_secs(DEFAULT_THRASH_WINDOW_SECS),
            max_unload_backoff: Duration::from_secs(DEFAULT_MAX_UNLOAD_BACKOFF_SECS),
            mcp_session_grace: Duration::from_secs(DEFAULT_MCP_SESSION_GRACE_SECS),
        }
    }

    /// Explicit foreground policy: disables automatic idle unload and automatic idle exit.
    pub const fn foreground_default() -> Self {
        Self {
            foreground: true,
            idle_unload_after: Duration::ZERO,
            idle_exit_after: Duration::ZERO,
            pressure_unload_after: Duration::ZERO,
            pressure_utilization_threshold: DEFAULT_PRESSURE_UTILIZATION_THRESHOLD,
            pressure_live_bytes_threshold: None,
            min_residency_after_wake: Duration::ZERO,
            thrash_window: Duration::ZERO,
            max_unload_backoff: Duration::ZERO,
            mcp_session_grace: Duration::from_secs(DEFAULT_MCP_SESSION_GRACE_SECS),
        }
    }

    /// Resolve managed policy from `KET_DAEMON_*` environment variables.
    pub fn from_env_managed() -> Result<Self, String> {
        Self::from_env_with(|key| std::env::var(key).ok())
    }

    /// Resolve managed policy from an injected environment lookup closure.
    pub fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let mut policy = Self::managed_default();
        if let Some(raw) = get("KET_DAEMON_WORKSPACE_UNLOAD_SECS") {
            let secs = raw
                .trim()
                .parse::<u64>()
                .map_err(|_| "Invalid KET_DAEMON_WORKSPACE_UNLOAD_SECS")?;
            policy.idle_unload_after = Duration::from_secs(secs);
        }
        if let Some(raw) = get("KET_DAEMON_IDLE_TIMEOUT_SECS") {
            let secs = raw
                .trim()
                .parse::<u64>()
                .map_err(|_| "Invalid daemon idle timeout")?;
            policy.idle_exit_after = Duration::from_secs(secs);
        }
        if let Some(raw) = get("KET_DAEMON_PRESSURE_IDLE_SECS") {
            let secs = raw
                .trim()
                .parse::<u64>()
                .map_err(|_| "Invalid KET_DAEMON_PRESSURE_IDLE_SECS")?;
            policy.pressure_unload_after = Duration::from_secs(secs);
        }
        if let Some(raw) = get("KET_DAEMON_PRESSURE_UTILIZATION") {
            let val = raw
                .trim()
                .parse::<f64>()
                .map_err(|_| "Invalid KET_DAEMON_PRESSURE_UTILIZATION")?;
            if !val.is_finite() || !(0.0..=1.0).contains(&val) {
                return Err("KET_DAEMON_PRESSURE_UTILIZATION must be in [0.0, 1.0]".into());
            }
            policy.pressure_utilization_threshold = val;
        }
        if let Some(raw) = get("KET_DAEMON_PRESSURE_LIVE_BYTES") {
            let trimmed = raw.trim();
            if trimmed == "0" || trimmed.is_empty() {
                policy.pressure_live_bytes_threshold = None;
            } else {
                let bytes = parse_byte_size_str(trimmed)
                    .ok_or_else(|| format!("Invalid KET_DAEMON_PRESSURE_LIVE_BYTES '{trimmed}'"))?;
                policy.pressure_live_bytes_threshold = Some(bytes);
            }
        }
        if let Some(raw) = get("KET_DAEMON_MIN_RESIDENCY_SECS") {
            let secs = raw
                .trim()
                .parse::<u64>()
                .map_err(|_| "Invalid KET_DAEMON_MIN_RESIDENCY_SECS")?;
            policy.min_residency_after_wake = Duration::from_secs(secs);
        }
        if let Some(raw) = get("KET_DAEMON_THRASH_WINDOW_SECS") {
            let secs = raw
                .trim()
                .parse::<u64>()
                .map_err(|_| "Invalid KET_DAEMON_THRASH_WINDOW_SECS")?;
            policy.thrash_window = Duration::from_secs(secs);
        }
        if let Some(raw) = get("KET_DAEMON_MAX_UNLOAD_BACKOFF_SECS") {
            let secs = raw
                .trim()
                .parse::<u64>()
                .map_err(|_| "Invalid KET_DAEMON_MAX_UNLOAD_BACKOFF_SECS")?;
            policy.max_unload_backoff = Duration::from_secs(secs);
        }
        if let Some(raw) = get("KET_DAEMON_MCP_SESSION_GRACE_SECS") {
            let secs = raw
                .trim()
                .parse::<u64>()
                .map_err(|_| "Invalid KET_DAEMON_MCP_SESSION_GRACE_SECS")?;
            policy.mcp_session_grace = Duration::from_secs(secs);
        }
        Ok(policy)
    }

    /// Return whether automatic Stage 1 workspace unload is enabled.
    pub const fn unload_enabled(&self) -> bool {
        !self.foreground
            && (!self.idle_unload_after.is_zero() || !self.pressure_unload_after.is_zero())
    }

    /// Return whether automatic Stage 2 managed process exit is enabled.
    pub const fn exit_enabled(&self) -> bool {
        !self.foreground && !self.idle_exit_after.is_zero()
    }

    /// Derive a `#349` memory-pressure signal from a [`WorkspaceMemoryReport`].
    pub fn evaluate_pressure(
        &self,
        report: &WorkspaceMemoryReport,
        evictions_since_wake: u64,
    ) -> MemoryPressureSignal {
        let mut reasons = Vec::new();
        let mut in_memory_budget = 0u64;
        let mut in_memory_live = 0u64;
        let mut max_cache_utilization = 0.0f64;

        for cache in &report.caches {
            if matches!(cache.name.as_str(), "verification_cache" | "verified_certs") {
                continue;
            }
            in_memory_budget = in_memory_budget.saturating_add(cache.budget_bytes);
            in_memory_live = in_memory_live.saturating_add(cache.effective_live_bytes);
            if cache.budget_bytes > 0 {
                let ratio = cache.effective_live_bytes as f64 / cache.budget_bytes as f64;
                if ratio > max_cache_utilization {
                    max_cache_utilization = ratio;
                }
            }
        }

        let aggregate_utilization = if in_memory_budget > 0 {
            in_memory_live as f64 / in_memory_budget as f64
        } else {
            0.0
        };

        if report.any_over_budget {
            reasons.push("cache_over_budget".to_owned());
        }
        if self.pressure_utilization_threshold > 0.0 {
            if aggregate_utilization >= self.pressure_utilization_threshold {
                reasons.push("aggregate_cache_utilization".to_owned());
            } else if evictions_since_wake > 0
                && max_cache_utilization >= self.pressure_utilization_threshold
            {
                reasons.push("active_cache_eviction_pressure".to_owned());
            }
        }
        if let Some(limit) = self.pressure_live_bytes_threshold {
            if report.total_attributed_live_bytes >= limit {
                reasons.push("attributed_live_bytes_threshold".to_owned());
            }
        }

        MemoryPressureSignal {
            under_pressure: !reasons.is_empty(),
            any_over_budget: report.any_over_budget,
            aggregate_utilization,
            max_cache_utilization,
            total_cache_budget_bytes: in_memory_budget,
            total_cache_effective_live_bytes: in_memory_live,
            total_attributed_live_bytes: report.total_attributed_live_bytes,
            evictions_since_wake,
            total_over_budget_events: report.total_over_budget_events,
            reasons,
        }
    }

    /// Compute the effective Stage 1 unload delay factoring in `#349` pressure and anti-thrash backoff.
    pub fn effective_unload_threshold(
        &self,
        under_pressure: bool,
        backoff_level: u32,
    ) -> Option<Duration> {
        if self.foreground {
            return None;
        }
        let base = if under_pressure && !self.pressure_unload_after.is_zero() {
            if self.idle_unload_after.is_zero() {
                self.pressure_unload_after
            } else {
                self.pressure_unload_after.min(self.idle_unload_after)
            }
        } else if !self.idle_unload_after.is_zero() {
            self.idle_unload_after
        } else {
            return None;
        };
        let multiplier = 1u32.checked_shl(backoff_level.min(8)).unwrap_or(256);
        let scaled = base.saturating_mul(multiplier);
        let cap = self.max_unload_backoff.max(base);
        Some(scaled.min(cap))
    }
}

/// Multi-repository host eviction policy layering aggregate residency bounds onto
/// [`WorkspaceLifecyclePolicy`].
#[derive(Debug, Clone, PartialEq)]
pub struct HostEvictionPolicy {
    /// Per-workspace idle, pressure, and anti-thrashing lifecycle policy.
    pub workspace: WorkspaceLifecyclePolicy,
    /// Optional cap on simultaneously resident repositories across this host.
    pub max_resident_workspaces: Option<usize>,
    /// Optional cap on total attributed live bytes across all resident repositories.
    pub max_total_attributed_bytes: Option<u64>,
    /// When `true`, opening a new repository when `max_resident_workspaces` is full
    /// fails with [`crate::HostError::EvictionBlocked`] if all resident repositories are
    /// protected by active leases; when `false`, protected work is never interrupted and
    /// residency temporarily exceeds the soft cap until leases release.
    pub strict_resident_cap: bool,
}

impl Default for HostEvictionPolicy {
    fn default() -> Self {
        Self::managed_default()
    }
}

impl HostEvictionPolicy {
    /// Default multi-repository host eviction policy with managed idle release.
    pub const fn managed_default() -> Self {
        Self {
            workspace: WorkspaceLifecyclePolicy::managed_default(),
            max_resident_workspaces: None,
            max_total_attributed_bytes: None,
            strict_resident_cap: false,
        }
    }

    /// Set the maximum number of simultaneously resident workspaces.
    pub const fn with_max_resident_workspaces(mut self, max: Option<usize>) -> Self {
        self.max_resident_workspaces = max;
        self
    }

    /// Set the aggregate live attributed byte budget across resident workspaces.
    pub const fn with_max_total_attributed_bytes(mut self, max_bytes: Option<u64>) -> Self {
        self.max_total_attributed_bytes = max_bytes;
        self
    }

    /// Configure whether capacity exhaustion fails closed when all resident repos are leased.
    pub const fn with_strict_resident_cap(mut self, strict: bool) -> Self {
        self.strict_resident_cap = strict;
        self
    }
}

/// Structured `#349` cache pressure snapshot evaluated by the lifecycle controller.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryPressureSignal {
    pub under_pressure: bool,
    pub any_over_budget: bool,
    pub aggregate_utilization: f64,
    pub max_cache_utilization: f64,
    pub total_cache_budget_bytes: u64,
    pub total_cache_effective_live_bytes: u64,
    pub total_attributed_live_bytes: u64,
    pub evictions_since_wake: u64,
    pub total_over_budget_events: u64,
    pub reasons: Vec<String>,
}

/// Outcome of a single deterministic lifecycle evaluation pass.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LifecycleEvaluation {
    pub state: WorkspaceResidencyState,
    pub unloaded: bool,
    pub should_exit: bool,
    pub blocked_reasons: Vec<String>,
}

/// Structural, source-free telemetry snapshot for workspace residency and lifecycle state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceLifecycleReport {
    pub state: WorkspaceResidencyState,
    pub foreground: bool,
    pub idle_elapsed_ms: u64,
    pub effective_unload_after_ms: Option<u64>,
    pub idle_exit_after_ms: Option<u64>,
    pub active_requests: usize,
    pub active_writes: usize,
    pub active_event_subscribers: usize,
    pub protected_mcp_sessions: usize,
    pub active_advisory_leases: usize,
    pub active_upload_leases: usize,
    pub blocked_reasons: Vec<String>,
    pub pressure: MemoryPressureSignal,
    pub unload_count: u64,
    pub wake_count: u64,
    pub failed_wake_count: u64,
    pub retired_workers_total: u64,
    pub backoff_level: u32,
    pub backoff_multiplier: u32,
    pub last_unload_duration_us: Option<u64>,
    pub last_wake_duration_us: Option<u64>,
    pub last_unload_reason: Option<String>,
    pub last_wake_error: Option<String>,
}

impl WorkspaceLifecycleReport {
    /// Render structural lifecycle telemetry in Prometheus text exposition format.
    pub fn render_prometheus(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "# HELP ket_workspace_resident Whether the workspace is loaded in memory (1 = active, 0 = dormant/waking/shutting_down)."
        );
        let _ = writeln!(out, "# TYPE ket_workspace_resident gauge");
        let _ = writeln!(
            out,
            "ket_workspace_resident {}",
            u8::from(self.state == WorkspaceResidencyState::Active)
        );
        let _ = writeln!(
            out,
            "# HELP ket_workspace_unloads_total Total inactive or memory-pressure workspace unloads."
        );
        let _ = writeln!(out, "# TYPE ket_workspace_unloads_total counter");
        let _ = writeln!(out, "ket_workspace_unloads_total {}", self.unload_count);
        let _ = writeln!(
            out,
            "# HELP ket_workspace_wakes_total Total successful on-demand workspace wakes."
        );
        let _ = writeln!(out, "# TYPE ket_workspace_wakes_total counter");
        let _ = writeln!(out, "ket_workspace_wakes_total {}", self.wake_count);
        let _ = writeln!(
            out,
            "# HELP ket_workspace_wake_failures_total Total failed workspace wake attempts."
        );
        let _ = writeln!(out, "# TYPE ket_workspace_wake_failures_total counter");
        let _ = writeln!(
            out,
            "ket_workspace_wake_failures_total {}",
            self.failed_wake_count
        );
        let _ = writeln!(
            out,
            "# HELP ket_workspace_retired_workers_total Total idle language worker processes retired during unload."
        );
        let _ = writeln!(out, "# TYPE ket_workspace_retired_workers_total counter");
        let _ = writeln!(
            out,
            "ket_workspace_retired_workers_total {}",
            self.retired_workers_total
        );
        let _ = writeln!(
            out,
            "# HELP ket_workspace_pressure_active Whether #349 cache pressure is active (1 = pressure, 0 = normal)."
        );
        let _ = writeln!(out, "# TYPE ket_workspace_pressure_active gauge");
        let _ = writeln!(
            out,
            "ket_workspace_pressure_active {}",
            u8::from(self.pressure.under_pressure)
        );
        let _ = writeln!(
            out,
            "# HELP ket_workspace_unload_backoff_multiplier Current anti-thrashing unload backoff multiplier."
        );
        let _ = writeln!(
            out,
            "# TYPE ket_workspace_unload_backoff_multiplier gauge"
        );
        let _ = writeln!(
            out,
            "ket_workspace_unload_backoff_multiplier {}",
            self.backoff_multiplier
        );
        out
    }
}
