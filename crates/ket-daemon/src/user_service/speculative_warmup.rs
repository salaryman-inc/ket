//! Opt-in speculative verification and workspace cache warming for the per-user service (`#414`).
//!
//! Invariants:
//! - Explicit opt-in only: installing, starting, or lazily discovering workspaces never starts
//!   speculative warmup or spawns warmup threads.
//! - Trusted runners only: workspaces with configured project runners or probes require BOTH
//!   explicit enrollment opt-in (`allow_project_runners = true`), live `KET_TRUST_PROJECT_RUNNERS=1`
//!   trust, and allowlist membership when `trusted_runners` is specified.
//! - Zero unrequested network activity: speculative runs forbid network effects, enforce full OS
//!   sandbox isolation (`unsafe_unsandboxed = false`, `allow_network = false`), and never contact
//!   remotes or install plugins.
//! - Draft privacy & non-publication: speculative warmup never mutates `.ket/state.json`,
//!   `.ket/log.jsonl`, refs, approvals, or working files; never publishes or grants hosted
//!   approval; and scopes diagnostics strictly to `(store_key, trust_scope_digest)`.
//! - Exact reuse only: interactive checks/lands reuse speculative `.ket/cache/` and warm compiler
//!   entries only when every `#402` evidence input, frontier, policy/sandbox fingerprint, lens
//!   content digest, and trust scope match identically.
//! - Event-driven idle quiescence: coordinates with `#412`, `#413`, and `#521` via blocking
//!   `Condvar` waits with zero periodic polling when idle or disabled, immediate foreground
//!   yielding, debouncing/burst coalescing, mid-run cancellation, and resource pressure shutdown.

use super::paths::{
    current_process_rss_bytes, refuse_symlink, verify_private_file, SERVICE_SPECULATIVE_WARMUP_FILE,
};
use crate::server::LifecycleClock;
use crate::service_ipc::CanonicalStoreIdentity;
use crate::workspace::{
    enter_verification_subscriber_context, prepare_dry_check_human_lens, CandidateScopeMode,
    DeliveryAuthorizerFn, KetWorkspaceServer, LensCheckOptions, PreparedCheck,
    PreparedLensDryCheck, SharedVerificationCoordinator, SharedVerificationError,
    SubscriberCancelSignal, VerificationPriority, VerificationSubscriberContext,
};
use crate::{WorkspaceError, WorkspaceResult};
use ket_crypto::persistence::write_private;
use ket_lang::{enter_service_worker_thread, enter_worker_scope, WorkerIsolationScope};
use ket_workspace_host::{
    AggregatePressureLevel, CanonicalStoreId, LeaseKind, LocalOpenOptions, LocalWorkspaceHost,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Current on-disk schema version for `<state_dir>/speculative-warmup.json`.
pub const SPECULATIVE_WARMUP_SCHEMA_VERSION: u32 = 1;

/// Default edit debounce window in milliseconds before running speculative warmup.
pub const DEFAULT_WARMUP_DEBOUNCE_MS: u64 = 250;
/// Default quiet window in milliseconds after foreground activity before resuming warmup.
pub const DEFAULT_WARMUP_FOREGROUND_COOLDOWN_MS: u64 = 150;
/// Default maximum wall-clock duration per speculative warmup job in milliseconds.
pub const DEFAULT_WARMUP_MAX_WALL_MS_PER_JOB: u64 = 10_000;
/// Default maximum concurrent speculative warmup jobs across all opted-in workspaces.
pub const DEFAULT_WARMUP_MAX_CONCURRENT_JOBS: usize = 1;
/// Default maximum pending debounced/queued speculative warmup targets across the service.
pub const DEFAULT_WARMUP_MAX_QUEUED_JOBS: usize = 16;
/// Default rolling 60-second CPU/compute budget in milliseconds across all speculative jobs.
pub const DEFAULT_WARMUP_MAX_CPU_MS_PER_MINUTE: u64 = 20_000;
/// Default maximum retained non-secret completed warmup metadata entries for reuse tracking.
pub const DEFAULT_WARMUP_MAX_COMPLETED_ENTRIES: usize = 64;

const MIN_DEBOUNCE_MS: u64 = 10;
const MAX_DEBOUNCE_MS: u64 = 30_000;
const MAX_FOREGROUND_COOLDOWN_MS: u64 = 10_000;
const MIN_WALL_MS_PER_JOB: u64 = 100;
const MAX_WALL_MS_PER_JOB: u64 = 120_000;
const MAX_CONCURRENT_CAP: usize = 4;
const MAX_QUEUED_CAP: usize = 128;
const MIN_CPU_BUDGET_MS: u64 = 100;
const MAX_CPU_BUDGET_MS: u64 = 600_000;
const MAX_COMPLETED_ENTRIES_CAP: usize = 512;
const MAX_LENS_DIGEST_FILES: usize = 2_048;
const MAX_LENS_DIGEST_BYTES: u64 = 32 * 1024 * 1024;
const RUNNING_WATCHDOG_SLICE_MS: u64 = 25;
const CPU_BUDGET_WINDOW: Duration = Duration::from_secs(60);

const fn default_true() -> bool {
    true
}

const fn default_debounce_ms() -> u64 {
    DEFAULT_WARMUP_DEBOUNCE_MS
}

const fn default_foreground_cooldown_ms() -> u64 {
    DEFAULT_WARMUP_FOREGROUND_COOLDOWN_MS
}

const fn default_max_wall_ms_per_job() -> u64 {
    DEFAULT_WARMUP_MAX_WALL_MS_PER_JOB
}

const fn default_max_concurrent_jobs() -> usize {
    DEFAULT_WARMUP_MAX_CONCURRENT_JOBS
}

const fn default_max_queued_jobs() -> usize {
    DEFAULT_WARMUP_MAX_QUEUED_JOBS
}

const fn default_max_cpu_ms_per_minute() -> u64 {
    DEFAULT_WARMUP_MAX_CPU_MS_PER_MINUTE
}

const fn default_max_completed_entries() -> usize {
    DEFAULT_WARMUP_MAX_COMPLETED_ENTRIES
}

/// Per-workspace explicit opt-in policy governing speculative verification and cache warming.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeculativeWarmupPolicy {
    /// Warm non-authoritative workspace search and metadata caches on trigger.
    #[serde(default = "default_true")]
    pub warm_caches: bool,
    /// Execute detached non-mutating speculative verification to populate `.ket/cache/` and warm workers.
    #[serde(default = "default_true")]
    pub speculative_verify: bool,
    /// Explicitly permit executing configured project test runners/probes when `KET_TRUST_PROJECT_RUNNERS=1`.
    /// Defaults to `false` (fail-closed for untrusted project runners).
    #[serde(default)]
    pub allow_project_runners: bool,
    /// Optional explicit allowlist of configured runner names (`vitest`, `jest`, `pytest`, `cargo`, probe IDs).
    /// When non-empty, any configured runner outside this set blocks speculative verification fail-closed.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub trusted_runners: BTreeSet<String>,
    /// Explicitly opted-in local lens working directories eligible for speculative dry-check warmup.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub watched_lens_dirs: BTreeSet<PathBuf>,
    /// Reconcile speculative lens checks against the live Frontier (`true`) or local working files only (`false`).
    #[serde(default = "default_true")]
    pub against_frontier: bool,
    /// Edit burst debounce interval in milliseconds before running speculative warmup.
    #[serde(default = "default_debounce_ms")]
    pub debounce_ms: u64,
    /// Quiet window in milliseconds after foreground activity finishes before resuming warmup.
    #[serde(default = "default_foreground_cooldown_ms")]
    pub foreground_cooldown_ms: u64,
    /// Maximum wall-clock milliseconds allowed for a single speculative warmup job.
    #[serde(default = "default_max_wall_ms_per_job")]
    pub max_wall_ms_per_job: u64,
}

impl Default for SpeculativeWarmupPolicy {
    fn default() -> Self {
        Self {
            warm_caches: true,
            speculative_verify: true,
            allow_project_runners: false,
            trusted_runners: BTreeSet::new(),
            watched_lens_dirs: BTreeSet::new(),
            against_frontier: true,
            debounce_ms: DEFAULT_WARMUP_DEBOUNCE_MS,
            foreground_cooldown_ms: DEFAULT_WARMUP_FOREGROUND_COOLDOWN_MS,
            max_wall_ms_per_job: DEFAULT_WARMUP_MAX_WALL_MS_PER_JOB,
        }
    }
}

impl SpeculativeWarmupPolicy {
    /// Validate paths, runner names, and bounded timing settings fail-closed.
    pub fn validated(mut self) -> WorkspaceResult<Self> {
        if !self.warm_caches && !self.speculative_verify {
            return Err(WorkspaceError::invalid_invocation(
                "At least one of `warmCaches` or `speculativeVerify` must be enabled",
            ));
        }
        let mut normalized_runners = BTreeSet::new();
        for runner in self.trusted_runners {
            let trimmed = runner.trim().to_ascii_lowercase();
            if trimmed.is_empty()
                || trimmed.len() > 64
                || !trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                return Err(WorkspaceError::invalid_invocation(format!(
                    "Invalid trusted runner name '{runner}'"
                )));
            }
            normalized_runners.insert(trimmed);
        }
        self.trusted_runners = normalized_runners;

        let mut normalized_lenses = BTreeSet::new();
        for dir in self.watched_lens_dirs {
            if !dir.is_absolute() {
                return Err(WorkspaceError::invalid_invocation(format!(
                    "Watched lens path '{}' must be an absolute path",
                    dir.display()
                )));
            }
            refuse_symlink(&dir)?;
            let canonical = fs::canonicalize(&dir).unwrap_or(dir);
            normalized_lenses.insert(canonical);
        }
        self.watched_lens_dirs = normalized_lenses;

        self.debounce_ms = self.debounce_ms.clamp(MIN_DEBOUNCE_MS, MAX_DEBOUNCE_MS);
        self.foreground_cooldown_ms = self
            .foreground_cooldown_ms
            .min(MAX_FOREGROUND_COOLDOWN_MS);
        self.max_wall_ms_per_job = self
            .max_wall_ms_per_job
            .clamp(MIN_WALL_MS_PER_JOB, MAX_WALL_MS_PER_JOB);
        Ok(self)
    }
}

/// Process-wide resource controls governing all opted-in speculative warmup work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeculativeWarmupLimits {
    /// Global operator pause toggle halting all speculative warmup immediately.
    #[serde(default)]
    pub paused: bool,
    /// Hard cap on simultaneous speculative warmup jobs across all opted-in repositories.
    #[serde(default = "default_max_concurrent_jobs")]
    pub max_concurrent_jobs: usize,
    /// Hard cap on total queued/debounced speculative warmup targets.
    #[serde(default = "default_max_queued_jobs")]
    pub max_queued_jobs: usize,
    /// Rolling 60-second compute budget in milliseconds across all speculative jobs.
    #[serde(default = "default_max_cpu_ms_per_minute")]
    pub max_total_cpu_ms_per_minute: u64,
    /// Maximum `#412` aggregate host pressure level permitted for speculative warmup.
    /// Any pressure above this level triggers immediate pressure shutdown and cancellation.
    #[serde(default)]
    pub max_pressure_level: AggregatePressureLevel,
    /// Optional explicit service RSS ceiling in bytes above which pressure shutdown fires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_service_rss_bytes: Option<u64>,
    /// Maximum retained non-secret completed warmup metadata entries for exact reuse tracking.
    #[serde(default = "default_max_completed_entries")]
    pub max_completed_entries: usize,
}

impl Default for SpeculativeWarmupLimits {
    fn default() -> Self {
        Self {
            paused: false,
            max_concurrent_jobs: DEFAULT_WARMUP_MAX_CONCURRENT_JOBS,
            max_queued_jobs: DEFAULT_WARMUP_MAX_QUEUED_JOBS,
            max_total_cpu_ms_per_minute: DEFAULT_WARMUP_MAX_CPU_MS_PER_MINUTE,
            max_pressure_level: AggregatePressureLevel::Normal,
            max_service_rss_bytes: None,
            max_completed_entries: DEFAULT_WARMUP_MAX_COMPLETED_ENTRIES,
        }
    }
}

impl SpeculativeWarmupLimits {
    /// Clamp resource limits into safe bounded ranges.
    pub fn validated(mut self) -> Self {
        self.max_concurrent_jobs = self.max_concurrent_jobs.clamp(1, MAX_CONCURRENT_CAP);
        self.max_queued_jobs = self.max_queued_jobs.clamp(1, MAX_QUEUED_CAP);
        self.max_total_cpu_ms_per_minute = self
            .max_total_cpu_ms_per_minute
            .clamp(MIN_CPU_BUDGET_MS, MAX_CPU_BUDGET_MS);
        self.max_completed_entries = self
            .max_completed_entries
            .clamp(1, MAX_COMPLETED_ENTRIES_CAP);
        self
    }
}

/// Lifecycle state of speculative warmup for one workspace.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WarmupState {
    #[default]
    Disabled,
    Idle,
    Debouncing,
    Running,
    Paused,
    PressureShutdown,
}

/// Explicit reason speculative warmup paused, skipped, or shut down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WarmupPauseReason {
    GlobalPaused,
    ResourcePressure,
    CpuBudgetExhausted,
    ForegroundBusy,
    UntrustedRunners,
    NetworkDenied,
    SensitiveGraph,
    ActorRevoked,
    ShuttingDown,
}

/// Target warmed for an opted-in workspace.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WarmupTargetKind {
    Frontier,
    Lens {
        #[serde(rename = "lensDir")]
        lens_dir: PathBuf,
    },
}

impl WarmupTargetKind {
    fn key_label(&self) -> String {
        match self {
            Self::Frontier => "frontier".to_owned(),
            Self::Lens { lens_dir } => format!("lens:{}", lens_dir.display()),
        }
    }
}

/// Source event that triggered a speculative warmup schedule request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WarmupTriggerSource {
    ExplicitTrigger,
    SemanticChange,
    FilesystemChange,
}

/// Structured hit, waste, and cost telemetry counters for speculative warmup.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WarmupTelemetryCounters {
    pub speculative_reuse_hits_total: u64,
    pub exact_input_mismatches_total: u64,
    pub cache_warmups_completed_total: u64,
    pub speculative_verifications_completed_total: u64,
    pub wasted_jobs_total: u64,
    pub wasted_duration_ms_total: u64,
    pub wasted_cpu_ms_total: u64,
    pub cancelled_obsolete_total: u64,
    pub yielded_to_foreground_total: u64,
    pub pressure_shutdowns_total: u64,
    pub unreused_superseded_total: u64,
    pub timed_out_jobs_total: u64,
    pub runs_started_total: u64,
    pub runs_completed_total: u64,
    pub total_duration_ms: u64,
    pub total_cpu_ms: u64,
    pub peak_memory_bytes: u64,
    pub last_memory_bytes: u64,
    pub triggers_received_total: u64,
    pub triggers_coalesced_total: u64,
    pub ignored_irrelevant_changes_total: u64,
    pub dropped_queue_full_total: u64,
    pub skipped_disabled_total: u64,
    pub skipped_untrusted_total: u64,
    pub skipped_network_denied_total: u64,
    pub skipped_sensitive_total: u64,
    pub skipped_already_warm_total: u64,
    pub paused_cpu_budget_total: u64,
}

/// Durable opt-in enrollment record persisted in `<state_dir>/speculative-warmup.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WarmupEnrollmentRecord {
    pub store_key: String,
    pub store_root: PathBuf,
    pub workspace_id: String,
    pub store_fingerprint: String,
    pub enabled: bool,
    pub enrolled_by_actor: String,
    pub enrolled_trust_scope_digest: String,
    pub enrolled_at_unix: u64,
    pub policy: SpeculativeWarmupPolicy,
    #[serde(default)]
    pub state: WarmupState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_reason: Option<WarmupPauseReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_warmed_frontier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_warmed_at_unix: Option<u64>,
}

/// Persisted user-private `<state_dir>/speculative-warmup.json` document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedSpeculativeWarmupState {
    pub schema_version: u32,
    #[serde(default)]
    pub limits: SpeculativeWarmupLimits,
    #[serde(default)]
    pub enrollments: BTreeMap<String, WarmupEnrollmentRecord>,
}

impl Default for PersistedSpeculativeWarmupState {
    fn default() -> Self {
        Self {
            schema_version: SPECULATIVE_WARMUP_SCHEMA_VERSION,
            limits: SpeculativeWarmupLimits::default(),
            enrollments: BTreeMap::new(),
        }
    }
}

/// Load persisted `<state_dir>/speculative-warmup.json` without waking any cold repository.
pub fn load_speculative_warmup_state(
    state_dir: &Path,
) -> WorkspaceResult<PersistedSpeculativeWarmupState> {
    let path = state_dir.join(SERVICE_SPECULATIVE_WARMUP_FILE);
    refuse_symlink(&path)?;
    if !path.exists() {
        return Ok(PersistedSpeculativeWarmupState::default());
    }
    verify_private_file(&path)?;
    let bytes = fs::read(&path)
        .map_err(|e| WorkspaceError::from_io_error("Read speculative-warmup.json", &e))?;
    let mut parsed: PersistedSpeculativeWarmupState =
        serde_json::from_slice(&bytes).map_err(|e| {
            WorkspaceError::integrity_error(format!("Malformed speculative-warmup.json: {e}"))
        })?;
    if parsed.schema_version != SPECULATIVE_WARMUP_SCHEMA_VERSION {
        return Err(WorkspaceError::integrity_error(format!(
            "Unsupported speculative-warmup.json schemaVersion {}",
            parsed.schema_version
        )));
    }
    parsed.limits = parsed.limits.validated();
    for rec in parsed.enrollments.values_mut() {
        if let Ok(validated) = rec.policy.clone().validated() {
            rec.policy = validated;
        }
    }
    Ok(parsed)
}

/// Sanitized per-workspace speculative warmup status entry (zero source code or secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WarmupWorkspaceStatusEntry {
    pub store_key: String,
    pub store_root: PathBuf,
    pub workspace_id: String,
    pub enabled: bool,
    pub enrolled_by_actor: String,
    pub state: WarmupState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_reason: Option<WarmupPauseReason>,
    pub policy: SpeculativeWarmupPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_warmed_frontier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_warmed_at_unix: Option<u64>,
    pub pending_targets: usize,
    pub running_targets: usize,
    pub telemetry: WarmupTelemetryCounters,
}

impl WarmupWorkspaceStatusEntry {
    /// Construct an offline status view from a persisted [`WarmupEnrollmentRecord`].
    pub fn from_record(rec: &WarmupEnrollmentRecord) -> Self {
        Self {
            store_key: rec.store_key.clone(),
            store_root: rec.store_root.clone(),
            workspace_id: rec.workspace_id.clone(),
            enabled: rec.enabled,
            enrolled_by_actor: rec.enrolled_by_actor.clone(),
            state: if rec.enabled {
                rec.state
            } else {
                WarmupState::Disabled
            },
            pause_reason: rec.pause_reason,
            policy: rec.policy.clone(),
            last_warmed_frontier: rec.last_warmed_frontier.clone(),
            last_warmed_at_unix: rec.last_warmed_at_unix,
            pending_targets: 0,
            running_targets: 0,
            telemetry: WarmupTelemetryCounters::default(),
        }
    }
}

/// Process-wide structural summary embedded in `ServiceStatusReport` (`GET /control/status`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeculativeWarmupSummary {
    pub paused: bool,
    pub pressure_shutdown_active: bool,
    pub scheduler_thread_running: bool,
    pub enrolled_workspaces: usize,
    pub active_jobs: usize,
    pub pending_jobs: usize,
    pub foreground_active_ops: usize,
    pub limits: SpeculativeWarmupLimits,
    pub telemetry: WarmupTelemetryCounters,
}

/// Strictly caller-scoped warmup diagnostics returned inside `OP_WORKSPACE_DIAGNOSTICS`.
///
/// Scoped exclusively to `(store_key, trust_scope_digest)` so callers cannot infer sibling
/// repositories or another actor's speculative activity.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopedWarmupDiagnostics {
    pub enrolled_for_caller_scope: bool,
    pub state: WarmupState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_reason: Option<WarmupPauseReason>,
    pub caller_active_jobs: usize,
    pub caller_pending_jobs: usize,
    pub caller_reuse_hits_total: u64,
    pub caller_exact_mismatches_total: u64,
    pub caller_wasted_jobs_total: u64,
    pub caller_runs_completed_total: u64,
    pub caller_skipped_untrusted_total: u64,
}

/// Returns `true` when `path` represents a relevant source, witness, or configuration file
/// whose modification should trigger debounced speculative warmup.
///
/// Filters out `.ket/`, `.ket-lens/`, `.git/`, build artifacts, dependency caches, and editor
/// temporary/swap files so irrelevant filesystem churn never wakes warmup.
pub fn is_relevant_warmup_path(path: &Path) -> bool {
    for component in path.components() {
        if let Component::Normal(os) = component {
            let Some(name) = os.to_str() else {
                return false;
            };
            if matches!(
                name,
                ".ket"
                    | ".ket-lens"
                    | ".git"
                    | "node_modules"
                    | "target"
                    | "__pycache__"
                    | ".pytest_cache"
                    | ".mypy_cache"
                    | ".venv"
                    | "venv"
                    | "dist"
                    | "build"
                    | ".next"
                    | ".svelte-kit"
                    | ".cache"
            ) {
                return false;
            }
        }
    }
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if file_name.is_empty()
        || file_name == ".DS_Store"
        || file_name.starts_with(".#")
        || (file_name.starts_with('#') && file_name.ends_with('#'))
        || file_name.ends_with('~')
        || path.extension().and_then(|e| e.to_str()).is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "swp" | "swo" | "tmp" | "bak" | "log" | "orig"
            )
        })
    {
        return false;
    }
    if matches!(
        file_name,
        "Dockerfile"
            | "Containerfile"
            | "Makefile"
            | "Cargo.toml"
            | "Cargo.lock"
            | "package.json"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "pyproject.toml"
            | "tsconfig.json"
    ) {
        return true;
    }
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "rs" | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "py"
            | "svelte"
            | "blood"
            | "hcl"
            | "tf"
            | "tfvars"
            | "yaml"
            | "yml"
            | "json"
            | "toml"
    )
}

/// Compute a deterministic SHA-256 content digest over all relevant source and config files
/// inside `lens_dir`, bounded by file count and total bytes and refusing symlink escapes.
pub fn compute_lens_files_digest(lens_dir: &Path) -> Option<String> {
    let root = fs::canonicalize(lens_dir).ok()?;
    if !root.is_dir() {
        return None;
    }
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    let mut stack = vec![root.clone()];
    let mut total_bytes: u64 = 0;

    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            return None;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_symlink() {
                continue;
            }
            let Ok(rel) = path.strip_prefix(&root) else {
                continue;
            };
            if meta.is_dir() {
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if matches!(
                    name,
                    ".ket"
                        | ".ket-lens"
                        | ".git"
                        | "node_modules"
                        | "target"
                        | "__pycache__"
                        | ".pytest_cache"
                        | ".mypy_cache"
                        | ".venv"
                        | "venv"
                        | "dist"
                        | "build"
                        | ".next"
                        | ".svelte-kit"
                        | ".cache"
                ) {
                    continue;
                }
                stack.push(path);
            } else if meta.is_file() && is_relevant_warmup_path(rel) {
                if files.len() >= MAX_LENS_DIGEST_FILES {
                    return None;
                }
                total_bytes = total_bytes.saturating_add(meta.len());
                if total_bytes > MAX_LENS_DIGEST_BYTES {
                    return None;
                }
                files.push((rel.to_string_lossy().replace('\\', "/"), path));
            }
        }
    }

    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut h = Sha256::new();
    h.update(b"ket-warmup-lens-files-v1:");
    for (rel, full) in files {
        let bytes = fs::read(&full).ok()?;
        h.update((rel.len() as u64).to_be_bytes());
        h.update(rel.as_bytes());
        h.update((bytes.len() as u64).to_be_bytes());
        h.update(&bytes);
    }
    Some(hex::encode(h.finalize()))
}

/// Compute an exact domain-separated SHA-256 fingerprint binding every valid verification input
/// required before attributing or reusing a speculative warmup result.
#[allow(clippy::too_many_arguments)]
pub fn compute_exact_warmup_input_digest(
    store_key: &str,
    target_label: &str,
    trust_scope_digest: &str,
    frontier: &str,
    policy_state_fingerprint: &str,
    lens_files_digest: Option<&str>,
    candidate_merkle_root: Option<&str>,
    against_frontier: bool,
) -> String {
    let mut h = Sha256::new();
    h.update(b"ket-warmup-exact-input-v1:");
    for field in [
        store_key,
        target_label,
        trust_scope_digest,
        frontier,
        policy_state_fingerprint,
    ] {
        h.update((field.len() as u64).to_be_bytes());
        h.update(field.as_bytes());
    }
    for opt in [lens_files_digest, candidate_merkle_root] {
        match opt {
            Some(v) => {
                h.update([1u8]);
                h.update((v.len() as u64).to_be_bytes());
                h.update(v.as_bytes());
            }
            None => h.update([0u8]),
        }
    }
    h.update([u8::from(against_frontier)]);
    hex::encode(h.finalize())
}

fn current_thread_cpu_ns() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let content = fs::read_to_string("/proc/thread-self/schedstat").ok()?;
        let exec_ns = content.split_whitespace().next()?.parse::<u64>().ok()?;
        Some(exec_ns)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct TargetKey {
    store_key: String,
    target: WarmupTargetKind,
}

#[derive(Debug, Clone)]
struct PendingWarmupItem {
    store: CanonicalStoreIdentity,
    target: WarmupTargetKind,
    source: WarmupTriggerSource,
    ready_at: Instant,
    force: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveCancelReason {
    Obsolete,
    ForegroundYield,
    PressureShutdown,
    Timeout,
    Shutdown,
    Disabled,
}

struct ActiveWarmupJob {
    store_key: String,
    trust_scope_digest: String,
    started_at: Instant,
    max_wall: Duration,
    cancel: SubscriberCancelSignal,
    cancel_reason: Mutex<Option<ActiveCancelReason>>,
}

impl ActiveWarmupJob {
    fn trigger_cancel(&self, reason: ActiveCancelReason) {
        let mut slot = self
            .cancel_reason
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.is_none() {
            *slot = Some(reason);
        }
        drop(slot);
        self.cancel.cancel();
    }

    fn reason(&self) -> Option<ActiveCancelReason> {
        *self
            .cancel_reason
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[derive(Debug, Clone)]
struct CompletedWarmEntry {
    store_key: String,
    trust_scope_digest: String,
    exact_input_digest: String,
    duration_ms: u64,
    cpu_ms: u64,
    reused: bool,
}

#[derive(Debug, Default, Clone)]
struct ScopeWarmupCounters {
    reuse_hits: u64,
    exact_mismatches: u64,
    wasted_jobs: u64,
    runs_completed: u64,
    skipped_untrusted: u64,
}

struct ManagerState {
    persisted: PersistedSpeculativeWarmupState,
    shutting_down: bool,
    scheduler_started: bool,
    pressure_shutdown_active: bool,
    last_foreground_finished_at: Option<Instant>,
    pending: BTreeMap<TargetKey, PendingWarmupItem>,
    active_jobs: BTreeMap<TargetKey, Arc<ActiveWarmupJob>>,
    completed_entries: BTreeMap<TargetKey, CompletedWarmEntry>,
    completed_order: VecDeque<TargetKey>,
    last_warmed_digest: BTreeMap<TargetKey, String>,
    cpu_window_samples: VecDeque<(Instant, u64)>,
    global_telemetry: WarmupTelemetryCounters,
    per_store_telemetry: BTreeMap<String, WarmupTelemetryCounters>,
    per_scope_counters: BTreeMap<(String, String), ScopeWarmupCounters>,
}

impl ManagerState {
    fn new(persisted: PersistedSpeculativeWarmupState) -> Self {
        Self {
            persisted,
            shutting_down: false,
            scheduler_started: false,
            pressure_shutdown_active: false,
            last_foreground_finished_at: None,
            pending: BTreeMap::new(),
            active_jobs: BTreeMap::new(),
            completed_entries: BTreeMap::new(),
            completed_order: VecDeque::new(),
            last_warmed_digest: BTreeMap::new(),
            cpu_window_samples: VecDeque::new(),
            global_telemetry: WarmupTelemetryCounters::default(),
            per_store_telemetry: BTreeMap::new(),
            per_scope_counters: BTreeMap::new(),
        }
    }

    fn prune_cpu_window(&mut self, now: Instant) -> u64 {
        while let Some((ts, _)) = self.cpu_window_samples.front() {
            if now.saturating_duration_since(*ts) >= CPU_BUDGET_WINDOW {
                self.cpu_window_samples.pop_front();
            } else {
                break;
            }
        }
        self.cpu_window_samples
            .iter()
            .map(|(_, ms)| *ms)
            .fold(0u64, u64::saturating_add)
    }

    fn next_cpu_budget_release(&self, now: Instant) -> Option<Duration> {
        self.cpu_window_samples.front().map(|(ts, _)| {
            CPU_BUDGET_WINDOW.saturating_sub(now.saturating_duration_since(*ts))
        })
    }

    fn record_unreused_entry(&mut self, entry: &CompletedWarmEntry) {
        if entry.reused {
            return;
        }
        self.global_telemetry.unreused_superseded_total = self
            .global_telemetry
            .unreused_superseded_total
            .saturating_add(1);
        self.global_telemetry.wasted_jobs_total =
            self.global_telemetry.wasted_jobs_total.saturating_add(1);
        self.global_telemetry.wasted_duration_ms_total = self
            .global_telemetry
            .wasted_duration_ms_total
            .saturating_add(entry.duration_ms);
        self.global_telemetry.wasted_cpu_ms_total = self
            .global_telemetry
            .wasted_cpu_ms_total
            .saturating_add(entry.cpu_ms);

        let store_t = self
            .per_store_telemetry
            .entry(entry.store_key.clone())
            .or_default();
        store_t.unreused_superseded_total = store_t.unreused_superseded_total.saturating_add(1);
        store_t.wasted_jobs_total = store_t.wasted_jobs_total.saturating_add(1);
        store_t.wasted_duration_ms_total = store_t
            .wasted_duration_ms_total
            .saturating_add(entry.duration_ms);
        store_t.wasted_cpu_ms_total = store_t.wasted_cpu_ms_total.saturating_add(entry.cpu_ms);

        let sc = self
            .per_scope_counters
            .entry((entry.store_key.clone(), entry.trust_scope_digest.clone()))
            .or_default();
        sc.wasted_jobs = sc.wasted_jobs.saturating_add(1);
    }

    fn insert_completed_entry(&mut self, key: TargetKey, entry: CompletedWarmEntry) {
        if let Some(old) = self.completed_entries.remove(&key) {
            self.record_unreused_entry(&old);
        }
        self.completed_order.retain(|k| k != &key);
        self.completed_entries.insert(key.clone(), entry);
        self.completed_order.push_back(key);
        let cap = self.persisted.limits.max_completed_entries.max(1);
        while self.completed_order.len() > cap {
            if let Some(evicted_key) = self.completed_order.pop_front() {
                if let Some(old) = self.completed_entries.remove(&evicted_key) {
                    self.record_unreused_entry(&old);
                }
            }
        }
    }

    fn invalidate_store_completed(&mut self, store_key: &str) {
        let keys: Vec<TargetKey> = self
            .completed_entries
            .keys()
            .filter(|k| k.store_key == store_key)
            .cloned()
            .collect();
        for k in keys {
            if let Some(old) = self.completed_entries.remove(&k) {
                self.record_unreused_entry(&old);
            }
            self.completed_order.retain(|existing| existing != &k);
            self.last_warmed_digest.remove(&k);
        }
    }

    fn refresh_store_state(&mut self, store_key: &str) {
        let has_running = self.active_jobs.keys().any(|k| k.store_key == store_key);
        let has_pending = self.pending.keys().any(|k| k.store_key == store_key);
        let global_paused = self.persisted.limits.paused;
        let pressure_shutdown = self.pressure_shutdown_active;
        if let Some(rec) = self.persisted.enrollments.get_mut(store_key) {
            if !rec.enabled {
                rec.state = WarmupState::Disabled;
            } else if pressure_shutdown {
                rec.state = WarmupState::PressureShutdown;
                rec.pause_reason = Some(WarmupPauseReason::ResourcePressure);
            } else if global_paused {
                rec.state = WarmupState::Paused;
                rec.pause_reason = Some(WarmupPauseReason::GlobalPaused);
            } else if has_running {
                rec.state = WarmupState::Running;
            } else if has_pending {
                rec.state = WarmupState::Debouncing;
            } else if !matches!(
                rec.pause_reason,
                Some(
                    WarmupPauseReason::UntrustedRunners
                        | WarmupPauseReason::ActorRevoked
                        | WarmupPauseReason::NetworkDenied
                        | WarmupPauseReason::SensitiveGraph
                )
            ) {
                rec.state = WarmupState::Idle;
                rec.pause_reason = None;
            }
        }
    }
}

/// RAII guard marking an interactive foreground service operation as active.
///
/// While at least one guard is live, speculative warmup admits zero new jobs and yields/cancels
/// any in-flight speculative work immediately.
pub struct ForegroundActivityGuard {
    manager: Arc<SpeculativeWarmupManager>,
}

impl fmt::Debug for ForegroundActivityGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ForegroundActivityGuard")
            .field(
                "foreground_active",
                &self.manager.foreground_active.load(Ordering::Acquire),
            )
            .finish()
    }
}

impl Drop for ForegroundActivityGuard {
    fn drop(&mut self) {
        self.manager.on_foreground_activity_end();
    }
}

/// Event-driven coordinator for opt-in speculative verification and workspace cache warming (`#414`).
pub struct SpeculativeWarmupManager {
    state_dir: PathBuf,
    host: Arc<LocalWorkspaceHost>,
    open_options: LocalOpenOptions,
    clock: Arc<dyn LifecycleClock>,
    verification_coordinator: Mutex<Option<Arc<SharedVerificationCoordinator>>>,
    foreground_active: AtomicUsize,
    inner: Arc<(Mutex<ManagerState>, Condvar)>,
    scheduler_handle: Mutex<Option<JoinHandle<()>>>,
    worker_handles: Mutex<Vec<JoinHandle<()>>>,
}

impl fmt::Debug for SpeculativeWarmupManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let summary = self.summary();
        f.debug_struct("SpeculativeWarmupManager")
            .field("enrolled_workspaces", &summary.enrolled_workspaces)
            .field("active_jobs", &summary.active_jobs)
            .field("pending_jobs", &summary.pending_jobs)
            .field("paused", &summary.paused)
            .finish()
    }
}

impl SpeculativeWarmupManager {
    /// Open or initialize the per-user speculative warmup manager.
    ///
    /// Does NOT spawn any background threads until at least one workspace is explicitly opted in,
    /// preserving zero idle overhead when warmup is unused.
    pub fn open(
        state_dir: PathBuf,
        host: Arc<LocalWorkspaceHost>,
        open_options: LocalOpenOptions,
        clock: Arc<dyn LifecycleClock>,
        limits_override: Option<SpeculativeWarmupLimits>,
    ) -> WorkspaceResult<Arc<Self>> {
        let mut persisted = load_speculative_warmup_state(&state_dir)?;
        if let Some(ov) = limits_override {
            persisted.limits = ov.validated();
        }
        let has_enrolled = persisted.enrollments.values().any(|r| r.enabled);
        let mgr = Arc::new(Self {
            state_dir,
            host,
            open_options,
            clock,
            verification_coordinator: Mutex::new(None),
            foreground_active: AtomicUsize::new(0),
            inner: Arc::new((Mutex::new(ManagerState::new(persisted)), Condvar::new())),
            scheduler_handle: Mutex::new(None),
            worker_handles: Mutex::new(Vec::new()),
        });
        if has_enrolled {
            mgr.ensure_scheduler_started();
        }
        Ok(mgr)
    }

    /// Bind the service's `#413` [`SharedVerificationCoordinator`] once initialized.
    pub fn set_verification_coordinator(&self, coordinator: Arc<SharedVerificationCoordinator>) {
        *self
            .verification_coordinator
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(coordinator);
    }

    fn persist_locked(&self, state: &ManagerState) -> WorkspaceResult<()> {
        let path = self.state_dir.join(SERVICE_SPECULATIVE_WARMUP_FILE);
        refuse_symlink(&path)?;
        let encoded = serde_json::to_vec_pretty(&state.persisted).map_err(|e| {
            WorkspaceError::general(format!("Encode speculative-warmup.json: {e}"))
        })?;
        write_private(&path, &encoded, true).map_err(WorkspaceError::from_legacy_message)
    }

    fn ensure_scheduler_started(self: &Arc<Self>) {
        let (lock, _) = &*self.inner;
        let mut guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.scheduler_started || guard.shutting_down {
            return;
        }
        guard.scheduler_started = true;
        drop(guard);

        let weak_self = Arc::downgrade(self);
        if let Ok(handle) = thread::Builder::new()
            .name("ket-spec-warmup".into())
            .spawn(move || {
                let _service_guard = enter_service_worker_thread();
                if let Some(mgr) = weak_self.upgrade() {
                    mgr.run_scheduler_loop();
                }
            })
        {
            *self
                .scheduler_handle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(handle);
        }
    }

    /// Mark an interactive foreground request as active, immediately yielding any in-flight
    /// speculative warmup work so foreground operations never contend with background warmup.
    pub fn enter_foreground_activity(self: &Arc<Self>) -> ForegroundActivityGuard {
        let prev = self.foreground_active.fetch_add(1, Ordering::AcqRel);
        if prev == 0 {
            let (lock, _) = &*self.inner;
            let guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let running: Vec<Arc<ActiveWarmupJob>> = guard.active_jobs.values().cloned().collect();
            drop(guard);
            for job in running {
                job.trigger_cancel(ActiveCancelReason::ForegroundYield);
            }
        }
        ForegroundActivityGuard {
            manager: Arc::clone(self),
        }
    }

    fn on_foreground_activity_end(&self) {
        let prev = self.foreground_active.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            let (lock, cv) = &*self.inner;
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.last_foreground_finished_at = Some(Instant::now());
            if !guard.pending.is_empty() && guard.scheduler_started {
                cv.notify_all();
            }
        }
    }

    /// Explicitly opt a workspace into speculative verification and/or workspace cache warming.
    pub fn enable(
        self: &Arc<Self>,
        store: &CanonicalStoreIdentity,
        actor_id: &str,
        trust_scope_digest: &str,
        policy: SpeculativeWarmupPolicy,
    ) -> WorkspaceResult<WarmupWorkspaceStatusEntry> {
        let validated = policy.validated()?;
        let store_key = CanonicalStoreId::local(store.canonical_store_root.clone()).as_key();
        let now_unix = self.clock.now_unix_secs();

        let (lock, cv) = &*self.inner;
        let entry = {
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let rec = WarmupEnrollmentRecord {
                store_key: store_key.clone(),
                store_root: store.canonical_store_root.clone(),
                workspace_id: store.workspace_id.clone(),
                store_fingerprint: store.store_fingerprint.clone(),
                enabled: true,
                enrolled_by_actor: actor_id.to_owned(),
                enrolled_trust_scope_digest: trust_scope_digest.to_owned(),
                enrolled_at_unix: now_unix,
                policy: validated,
                state: if guard.persisted.limits.paused {
                    WarmupState::Paused
                } else if guard.pressure_shutdown_active {
                    WarmupState::PressureShutdown
                } else {
                    WarmupState::Idle
                },
                pause_reason: if guard.persisted.limits.paused {
                    Some(WarmupPauseReason::GlobalPaused)
                } else if guard.pressure_shutdown_active {
                    Some(WarmupPauseReason::ResourcePressure)
                } else {
                    None
                },
                last_warmed_frontier: guard
                    .persisted
                    .enrollments
                    .get(&store_key)
                    .and_then(|existing| existing.last_warmed_frontier.clone()),
                last_warmed_at_unix: guard
                    .persisted
                    .enrollments
                    .get(&store_key)
                    .and_then(|existing| existing.last_warmed_at_unix),
            };
            guard.persisted.enrollments.insert(store_key.clone(), rec);
            guard.last_warmed_digest.retain(|k, _| k.store_key != store_key);
            self.persist_locked(&guard)?;
            let view = Self::build_workspace_status_locked(&guard, &store_key);
            cv.notify_all();
            view
        };

        self.ensure_scheduler_started();
        entry.ok_or_else(|| WorkspaceError::general("Warmup enrollment missing after insert"))
    }

    /// Disable speculative warmup for `store`, cancelling any in-flight or queued work immediately.
    pub fn disable(
        &self,
        store: &CanonicalStoreIdentity,
        clear_telemetry: bool,
    ) -> WorkspaceResult<WarmupWorkspaceStatusEntry> {
        let store_key = CanonicalStoreId::local(store.canonical_store_root.clone()).as_key();
        let (lock, cv) = &*self.inner;
        let (jobs_to_cancel, entry) = {
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let jobs_to_cancel: Vec<Arc<ActiveWarmupJob>> = guard
                .active_jobs
                .iter()
                .filter(|(k, _)| k.store_key == store_key)
                .map(|(_, j)| Arc::clone(j))
                .collect();
            guard.pending.retain(|k, _| k.store_key != store_key);
            guard.invalidate_store_completed(&store_key);
            if clear_telemetry {
                guard.per_store_telemetry.remove(&store_key);
            }
            if let Some(rec) = guard.persisted.enrollments.get_mut(&store_key) {
                rec.enabled = false;
                rec.state = WarmupState::Disabled;
                rec.pause_reason = None;
            } else {
                let rec = WarmupEnrollmentRecord {
                    store_key: store_key.clone(),
                    store_root: store.canonical_store_root.clone(),
                    workspace_id: store.workspace_id.clone(),
                    store_fingerprint: store.store_fingerprint.clone(),
                    enabled: false,
                    enrolled_by_actor: String::new(),
                    enrolled_trust_scope_digest: String::new(),
                    enrolled_at_unix: self.clock.now_unix_secs(),
                    policy: SpeculativeWarmupPolicy::default(),
                    state: WarmupState::Disabled,
                    pause_reason: None,
                    last_warmed_frontier: None,
                    last_warmed_at_unix: None,
                };
                guard.persisted.enrollments.insert(store_key.clone(), rec);
            }
            self.persist_locked(&guard)?;
            let view = Self::build_workspace_status_locked(&guard, &store_key);
            cv.notify_all();
            (jobs_to_cancel, view)
        };
        for job in jobs_to_cancel {
            job.trigger_cancel(ActiveCancelReason::Disabled);
        }
        entry.ok_or_else(|| WorkspaceError::general("Warmup status missing after disable"))
    }

    /// Update global resource controls or pause/resume speculative warmup live.
    pub fn update_limits(
        &self,
        limits: SpeculativeWarmupLimits,
    ) -> WorkspaceResult<SpeculativeWarmupSummary> {
        let validated = limits.validated();
        let (lock, cv) = &*self.inner;
        let jobs_to_cancel = {
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let now_paused = validated.paused;
            let resuming = !now_paused && (guard.persisted.limits.paused || guard.pressure_shutdown_active);
            guard.persisted.limits = validated;
            let mut cancel = Vec::new();
            if now_paused {
                cancel.extend(guard.active_jobs.values().cloned());
                guard.pending.clear();
            } else if resuming {
                guard.pressure_shutdown_active = false;
            }
            let keys: Vec<String> = guard.persisted.enrollments.keys().cloned().collect();
            for k in keys {
                guard.refresh_store_state(&k);
            }
            self.persist_locked(&guard)?;
            cv.notify_all();
            cancel
        };
        for job in jobs_to_cancel {
            job.trigger_cancel(ActiveCancelReason::Disabled);
        }
        Ok(self.summary())
    }

    /// Schedule a debounced speculative warmup after a relevant committed semantic change.
    ///
    /// Strictly no-op (zero wakeups, zero work) when `store` is not explicitly opted in.
    pub fn notify_semantic_change(
        self: &Arc<Self>,
        store: &CanonicalStoreIdentity,
        lens_dirs: &[PathBuf],
    ) {
        let store_key = CanonicalStoreId::local(store.canonical_store_root.clone()).as_key();
        let (lock, cv) = &*self.inner;
        let jobs_to_cancel = {
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.invalidate_store_completed(&store_key);
            let Some(rec) = guard.persisted.enrollments.get(&store_key).cloned() else {
                guard.global_telemetry.skipped_disabled_total = guard
                    .global_telemetry
                    .skipped_disabled_total
                    .saturating_add(1);
                return;
            };
            if !rec.enabled || guard.shutting_down {
                guard.global_telemetry.skipped_disabled_total = guard
                    .global_telemetry
                    .skipped_disabled_total
                    .saturating_add(1);
                return;
            }
            let mut targets = vec![WarmupTargetKind::Frontier];
            let mut seen_lenses = BTreeSet::new();
            for dir in rec.policy.watched_lens_dirs.iter().chain(lens_dirs.iter()) {
                if rec.policy.watched_lens_dirs.contains(dir) && seen_lenses.insert(dir.clone()) {
                    targets.push(WarmupTargetKind::Lens {
                        lens_dir: dir.clone(),
                    });
                }
            }
            let cancel = Self::enqueue_targets_locked(
                &mut guard,
                store,
                &rec.policy,
                &targets,
                WarmupTriggerSource::SemanticChange,
                false,
            );
            cv.notify_all();
            cancel
        };
        for job in jobs_to_cancel {
            job.trigger_cancel(ActiveCancelReason::Obsolete);
        }
        self.ensure_scheduler_started();
    }

    /// Notify speculative warmup of relevant local filesystem edits in `lens_dir`.
    ///
    /// Filters out irrelevant paths (`.ket/`, `.git/`, swap/temp files, build outputs), ignores
    /// un-opted-in workspaces, debounces edit bursts, and immediately cancels any obsolete
    /// in-flight speculative job for the edited target.
    pub fn notify_filesystem_change(
        self: &Arc<Self>,
        store: &CanonicalStoreIdentity,
        lens_dir: &Path,
        changed_paths: &[PathBuf],
    ) -> WorkspaceResult<bool> {
        if !lens_dir.is_absolute() {
            return Err(WorkspaceError::invalid_invocation(
                "lensDir must be an absolute path",
            ));
        }
        refuse_symlink(lens_dir)?;
        let canonical_lens = fs::canonicalize(lens_dir).unwrap_or_else(|_| lens_dir.to_path_buf());
        let store_key = CanonicalStoreId::local(store.canonical_store_root.clone()).as_key();

        let (lock, cv) = &*self.inner;
        let (scheduled, jobs_to_cancel) = {
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(rec) = guard.persisted.enrollments.get(&store_key).cloned() else {
                guard.global_telemetry.skipped_disabled_total = guard
                    .global_telemetry
                    .skipped_disabled_total
                    .saturating_add(1);
                return Ok(false);
            };
            if !rec.enabled || guard.shutting_down {
                guard.global_telemetry.skipped_disabled_total = guard
                    .global_telemetry
                    .skipped_disabled_total
                    .saturating_add(1);
                return Ok(false);
            }
            if !changed_paths.is_empty()
                && !changed_paths.iter().any(|p| is_relevant_warmup_path(p))
            {
                guard.global_telemetry.ignored_irrelevant_changes_total = guard
                    .global_telemetry
                    .ignored_irrelevant_changes_total
                    .saturating_add(1);
                let store_t = guard
                    .per_store_telemetry
                    .entry(store_key)
                    .or_default();
                store_t.ignored_irrelevant_changes_total =
                    store_t.ignored_irrelevant_changes_total.saturating_add(1);
                return Ok(false);
            }
            if !rec.policy.watched_lens_dirs.is_empty()
                && !rec.policy.watched_lens_dirs.contains(&canonical_lens)
            {
                return Ok(false);
            }
            let target = WarmupTargetKind::Lens {
                lens_dir: canonical_lens,
            };
            let tkey = TargetKey {
                store_key,
                target: target.clone(),
            };
            if let Some(old) = guard.completed_entries.remove(&tkey) {
                guard.record_unreused_entry(&old);
            }
            guard.completed_order.retain(|k| k != &tkey);
            guard.last_warmed_digest.remove(&tkey);

            let cancel = Self::enqueue_targets_locked(
                &mut guard,
                store,
                &rec.policy,
                &[target],
                WarmupTriggerSource::FilesystemChange,
                false,
            );
            cv.notify_all();
            (true, cancel)
        };
        for job in jobs_to_cancel {
            job.trigger_cancel(ActiveCancelReason::Obsolete);
        }
        if scheduled {
            self.ensure_scheduler_started();
        }
        Ok(scheduled)
    }

    /// Explicitly trigger speculative warmup for an already opted-in workspace (optionally for
    /// a specific lens directory). Fails closed if the workspace is not opted in.
    pub fn trigger(
        self: &Arc<Self>,
        store: &CanonicalStoreIdentity,
        lens_dir: Option<&Path>,
        immediate: bool,
    ) -> WorkspaceResult<WarmupWorkspaceStatusEntry> {
        let store_key = CanonicalStoreId::local(store.canonical_store_root.clone()).as_key();
        let target_lens = match lens_dir {
            Some(dir) => {
                if !dir.is_absolute() {
                    return Err(WorkspaceError::invalid_invocation(
                        "lensDir must be an absolute path",
                    ));
                }
                refuse_symlink(dir)?;
                Some(fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf()))
            }
            None => None,
        };
        let (lock, cv) = &*self.inner;
        let (jobs_to_cancel, entry) = {
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(rec) = guard.persisted.enrollments.get(&store_key).cloned() else {
                guard.global_telemetry.skipped_disabled_total = guard
                    .global_telemetry
                    .skipped_disabled_total
                    .saturating_add(1);
                return Err(WorkspaceError::invalid_invocation(
                    "Workspace is not opted in to speculative warmup; run `ket service warmup enable` first",
                ));
            };
            if !rec.enabled {
                guard.global_telemetry.skipped_disabled_total = guard
                    .global_telemetry
                    .skipped_disabled_total
                    .saturating_add(1);
                return Err(WorkspaceError::invalid_invocation(
                    "Speculative warmup is disabled for this workspace; run `ket service warmup enable` first",
                ));
            }
            let targets = if let Some(dir) = target_lens {
                vec![WarmupTargetKind::Lens { lens_dir: dir }]
            } else {
                let mut list = vec![WarmupTargetKind::Frontier];
                for dir in &rec.policy.watched_lens_dirs {
                    list.push(WarmupTargetKind::Lens {
                        lens_dir: dir.clone(),
                    });
                }
                list
            };
            let mut policy = rec.policy;
            if immediate {
                policy.debounce_ms = 0;
            }
            let cancel = Self::enqueue_targets_locked(
                &mut guard,
                store,
                &policy,
                &targets,
                WarmupTriggerSource::ExplicitTrigger,
                true,
            );
            let view = Self::build_workspace_status_locked(&guard, &store_key);
            cv.notify_all();
            (cancel, view)
        };
        for job in jobs_to_cancel {
            job.trigger_cancel(ActiveCancelReason::Obsolete);
        }
        self.ensure_scheduler_started();
        entry.ok_or_else(|| WorkspaceError::general("Warmup status missing after trigger"))
    }

    fn enqueue_targets_locked(
        guard: &mut ManagerState,
        store: &CanonicalStoreIdentity,
        policy: &SpeculativeWarmupPolicy,
        targets: &[WarmupTargetKind],
        source: WarmupTriggerSource,
        force: bool,
    ) -> Vec<Arc<ActiveWarmupJob>> {
        let store_key = CanonicalStoreId::local(store.canonical_store_root.clone()).as_key();
        let now = Instant::now();
        let ready_at = now + Duration::from_millis(policy.debounce_ms);
        let max_queued = guard.persisted.limits.max_queued_jobs.max(1);
        let mut to_cancel = Vec::new();

        for target in targets {
            let tkey = TargetKey {
                store_key: store_key.clone(),
                target: target.clone(),
            };
            guard.global_telemetry.triggers_received_total = guard
                .global_telemetry
                .triggers_received_total
                .saturating_add(1);
            let store_t = guard
                .per_store_telemetry
                .entry(store_key.clone())
                .or_default();
            store_t.triggers_received_total = store_t.triggers_received_total.saturating_add(1);

            if let Some(active) = guard.active_jobs.get(&tkey).cloned() {
                to_cancel.push(active);
            }

            if let Some(existing) = guard.pending.get_mut(&tkey) {
                existing.ready_at = ready_at;
                existing.source = source;
                existing.force |= force;
                guard.global_telemetry.triggers_coalesced_total = guard
                    .global_telemetry
                    .triggers_coalesced_total
                    .saturating_add(1);
                let store_t = guard
                    .per_store_telemetry
                    .entry(store_key.clone())
                    .or_default();
                store_t.triggers_coalesced_total =
                    store_t.triggers_coalesced_total.saturating_add(1);
                continue;
            }

            if guard.pending.len() >= max_queued {
                if let Some(oldest_key) = guard
                    .pending
                    .iter()
                    .min_by_key(|(_, item)| item.ready_at)
                    .map(|(k, _)| k.clone())
                {
                    guard.pending.remove(&oldest_key);
                    guard.global_telemetry.dropped_queue_full_total = guard
                        .global_telemetry
                        .dropped_queue_full_total
                        .saturating_add(1);
                    let store_t = guard
                        .per_store_telemetry
                        .entry(oldest_key.store_key)
                        .or_default();
                    store_t.dropped_queue_full_total =
                        store_t.dropped_queue_full_total.saturating_add(1);
                }
            }

            guard.pending.insert(
                tkey,
                PendingWarmupItem {
                    store: store.clone(),
                    target: target.clone(),
                    source,
                    ready_at,
                    force,
                },
            );
        }
        guard.refresh_store_state(&store_key);
        to_cancel
    }

    /// Record whether an interactive verification reused a completed speculative warmup entry
    /// with identical valid inputs, or mismatched due to changed inputs / `--fresh` / trust scope.
    #[allow(clippy::too_many_arguments)]
    pub fn record_interactive_check(
        &self,
        store: &CanonicalStoreIdentity,
        target: &WarmupTargetKind,
        trust_scope_digest: &str,
        frontier: &str,
        policy_state_fingerprint: &str,
        lens_files_digest: Option<&str>,
        candidate_merkle_root: Option<&str>,
        against_frontier: bool,
        fresh: bool,
        reused_evidence: bool,
    ) -> bool {
        let store_key = CanonicalStoreId::local(store.canonical_store_root.clone()).as_key();
        let tkey = TargetKey {
            store_key: store_key.clone(),
            target: target.clone(),
        };
        let expected_digest = compute_exact_warmup_input_digest(
            &store_key,
            &target.key_label(),
            trust_scope_digest,
            frontier,
            policy_state_fingerprint,
            lens_files_digest,
            candidate_merkle_root,
            against_frontier,
        );

        let (lock, _) = &*self.inner;
        let mut guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(entry) = guard.completed_entries.get_mut(&tkey) else {
            return false;
        };

        let exact_match = !fresh
            && reused_evidence
            && entry.trust_scope_digest == trust_scope_digest
            && entry.exact_input_digest == expected_digest;

        if exact_match {
            entry.reused = true;
            guard.global_telemetry.speculative_reuse_hits_total = guard
                .global_telemetry
                .speculative_reuse_hits_total
                .saturating_add(1);
            let store_t = guard
                .per_store_telemetry
                .entry(store_key.clone())
                .or_default();
            store_t.speculative_reuse_hits_total =
                store_t.speculative_reuse_hits_total.saturating_add(1);
            let sc = guard
                .per_scope_counters
                .entry((store_key, trust_scope_digest.to_owned()))
                .or_default();
            sc.reuse_hits = sc.reuse_hits.saturating_add(1);
            true
        } else {
            guard.global_telemetry.exact_input_mismatches_total = guard
                .global_telemetry
                .exact_input_mismatches_total
                .saturating_add(1);
            let store_t = guard
                .per_store_telemetry
                .entry(store_key.clone())
                .or_default();
            store_t.exact_input_mismatches_total =
                store_t.exact_input_mismatches_total.saturating_add(1);
            let sc = guard
                .per_scope_counters
                .entry((store_key, trust_scope_digest.to_owned()))
                .or_default();
            sc.exact_mismatches = sc.exact_mismatches.saturating_add(1);
            false
        }
    }

    /// Pause and cancel any speculative warmup enrolled by a revoked actor.
    pub fn revoke_actor(&self, store: &CanonicalStoreIdentity, actor_id: &str) {
        let store_key = CanonicalStoreId::local(store.canonical_store_root.clone()).as_key();
        let (lock, cv) = &*self.inner;
        let jobs_to_cancel = {
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let affected = guard
                .persisted
                .enrollments
                .get(&store_key)
                .is_some_and(|r| r.enrolled_by_actor == actor_id);
            if !affected {
                return;
            }
            let cancel: Vec<Arc<ActiveWarmupJob>> = guard
                .active_jobs
                .iter()
                .filter(|(k, _)| k.store_key == store_key)
                .map(|(_, j)| Arc::clone(j))
                .collect();
            guard.pending.retain(|k, _| k.store_key != store_key);
            guard.invalidate_store_completed(&store_key);
            if let Some(rec) = guard.persisted.enrollments.get_mut(&store_key) {
                rec.state = WarmupState::Paused;
                rec.pause_reason = Some(WarmupPauseReason::ActorRevoked);
            }
            let _ = self.persist_locked(&guard);
            cv.notify_all();
            cancel
        };
        for job in jobs_to_cancel {
            job.trigger_cancel(ActiveCancelReason::Disabled);
        }
    }

    /// Evaluate live aggregate memory pressure and RSS ceilings, triggering immediate pressure
    /// shutdown and cancellation of all speculative work if thresholds are exceeded.
    pub fn check_pressure(&self) -> bool {
        let (lock, cv) = &*self.inner;
        let (tripped, jobs_to_cancel) = {
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let over = self.is_under_resource_pressure(&guard.persisted.limits);
            if over {
                let first_trip = !guard.pressure_shutdown_active
                    || !guard.active_jobs.is_empty()
                    || !guard.pending.is_empty();
                guard.pressure_shutdown_active = true;
                let cancel: Vec<Arc<ActiveWarmupJob>> =
                    guard.active_jobs.values().cloned().collect();
                let dropped_pending = guard.pending.len() as u64;
                guard.pending.clear();
                if first_trip {
                    guard.global_telemetry.pressure_shutdowns_total = guard
                        .global_telemetry
                        .pressure_shutdowns_total
                        .saturating_add(1);
                    if dropped_pending > 0 {
                        guard.global_telemetry.wasted_jobs_total = guard
                            .global_telemetry
                            .wasted_jobs_total
                            .saturating_add(dropped_pending);
                    }
                }
                let keys: Vec<String> = guard.persisted.enrollments.keys().cloned().collect();
                for k in keys {
                    guard.refresh_store_state(&k);
                }
                cv.notify_all();
                (true, cancel)
            } else {
                (false, Vec::new())
            }
        };
        for job in jobs_to_cancel {
            job.trigger_cancel(ActiveCancelReason::PressureShutdown);
        }
        if tripped {
            let _ = ket_lang::retire_expired_idle_workers();
        }
        tripped
    }

    fn is_under_resource_pressure(&self, limits: &SpeculativeWarmupLimits) -> bool {
        let mem_report = self.host.telemetry_report().aggregate_memory;
        if mem_report.pressure_level > limits.max_pressure_level {
            return true;
        }
        let rss_ceiling = limits.max_service_rss_bytes.unwrap_or_else(|| {
            mem_report
                .normal_resident_target_bytes
                .saturating_mul(3)
                / 4
        });
        if rss_ceiling > 0 {
            if let Some(rss) = current_process_rss_bytes() {
                if rss >= rss_ceiling {
                    return true;
                }
            }
        }
        false
    }

    /// Return a sanitized process-wide summary for `GET /control/status` without waking cold stores.
    pub fn summary(&self) -> SpeculativeWarmupSummary {
        let (lock, _) = &*self.inner;
        let guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        SpeculativeWarmupSummary {
            paused: guard.persisted.limits.paused,
            pressure_shutdown_active: guard.pressure_shutdown_active,
            scheduler_thread_running: guard.scheduler_started && !guard.shutting_down,
            enrolled_workspaces: guard
                .persisted
                .enrollments
                .values()
                .filter(|r| r.enabled)
                .count(),
            active_jobs: guard.active_jobs.len(),
            pending_jobs: guard.pending.len(),
            foreground_active_ops: self.foreground_active.load(Ordering::Acquire),
            limits: guard.persisted.limits.clone(),
            telemetry: guard.global_telemetry.clone(),
        }
    }

    /// List status entries for all workspaces registered in warmup preferences without waking cold stores.
    pub fn list_all(&self) -> Vec<WarmupWorkspaceStatusEntry> {
        let (lock, _) = &*self.inner;
        let guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .persisted
            .enrollments
            .keys()
            .filter_map(|k| Self::build_workspace_status_locked(&guard, k))
            .collect()
    }

    /// Return warmup status for a single repository (never leaks sibling repositories).
    pub fn status_for_store(&self, store: &CanonicalStoreIdentity) -> WarmupWorkspaceStatusEntry {
        let store_key = CanonicalStoreId::local(store.canonical_store_root.clone()).as_key();
        let (lock, _) = &*self.inner;
        let guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::build_workspace_status_locked(&guard, &store_key)
            .unwrap_or_else(|| WarmupWorkspaceStatusEntry {
                store_key,
                store_root: store.canonical_store_root.clone(),
                workspace_id: store.workspace_id.clone(),
                enabled: false,
                enrolled_by_actor: String::new(),
                state: WarmupState::Disabled,
                pause_reason: None,
                policy: SpeculativeWarmupPolicy::default(),
                last_warmed_frontier: None,
                last_warmed_at_unix: None,
                pending_targets: 0,
                running_targets: 0,
                telemetry: WarmupTelemetryCounters::default(),
            })
    }

    /// Return strictly caller-scoped warmup diagnostics for `OP_WORKSPACE_DIAGNOSTICS`.
    pub fn scoped_diagnostics(
        &self,
        store_key: &str,
        trust_scope_digest: &str,
    ) -> ScopedWarmupDiagnostics {
        let (lock, _) = &*self.inner;
        let guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let matching_enrollment = guard.persisted.enrollments.get(store_key).filter(|r| {
            r.enabled && r.enrolled_trust_scope_digest == trust_scope_digest
        });
        let counters = guard
            .per_scope_counters
            .get(&(store_key.to_owned(), trust_scope_digest.to_owned()))
            .cloned()
            .unwrap_or_default();
        let caller_active_jobs = guard
            .active_jobs
            .values()
            .filter(|j| j.store_key == store_key && j.trust_scope_digest == trust_scope_digest)
            .count();
        let caller_pending_jobs = if matching_enrollment.is_some() {
            guard
                .pending
                .keys()
                .filter(|k| k.store_key == store_key)
                .count()
        } else {
            0
        };
        match matching_enrollment {
            Some(rec) => ScopedWarmupDiagnostics {
                enrolled_for_caller_scope: true,
                state: rec.state,
                pause_reason: rec.pause_reason,
                caller_active_jobs,
                caller_pending_jobs,
                caller_reuse_hits_total: counters.reuse_hits,
                caller_exact_mismatches_total: counters.exact_mismatches,
                caller_wasted_jobs_total: counters.wasted_jobs,
                caller_runs_completed_total: counters.runs_completed,
                caller_skipped_untrusted_total: counters.skipped_untrusted,
            },
            None => ScopedWarmupDiagnostics::default(),
        }
    }

    fn build_workspace_status_locked(
        guard: &ManagerState,
        store_key: &str,
    ) -> Option<WarmupWorkspaceStatusEntry> {
        let rec = guard.persisted.enrollments.get(store_key)?;
        let pending_targets = guard
            .pending
            .keys()
            .filter(|k| k.store_key == store_key)
            .count();
        let running_targets = guard
            .active_jobs
            .keys()
            .filter(|k| k.store_key == store_key)
            .count();
        let telemetry = guard
            .per_store_telemetry
            .get(store_key)
            .cloned()
            .unwrap_or_default();
        Some(WarmupWorkspaceStatusEntry {
            store_key: rec.store_key.clone(),
            store_root: rec.store_root.clone(),
            workspace_id: rec.workspace_id.clone(),
            enabled: rec.enabled,
            enrolled_by_actor: rec.enrolled_by_actor.clone(),
            state: if rec.enabled {
                rec.state
            } else {
                WarmupState::Disabled
            },
            pause_reason: rec.pause_reason,
            policy: rec.policy.clone(),
            last_warmed_frontier: rec.last_warmed_frontier.clone(),
            last_warmed_at_unix: rec.last_warmed_at_unix,
            pending_targets,
            running_targets,
            telemetry,
        })
    }

    /// Gracefully cancel all speculative warmup jobs and join scheduler/worker threads.
    pub fn shutdown(&self) {
        let (lock, cv) = &*self.inner;
        let jobs_to_cancel = {
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.shutting_down = true;
            guard.pending.clear();
            let cancel: Vec<Arc<ActiveWarmupJob>> =
                guard.active_jobs.values().cloned().collect();
            cv.notify_all();
            cancel
        };
        for job in jobs_to_cancel {
            job.trigger_cancel(ActiveCancelReason::Shutdown);
        }
        let scheduler = self
            .scheduler_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(handle) = scheduler {
            let _ = handle.join();
        }
        let workers = {
            let mut guard = self
                .worker_handles
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *guard)
        };
        for h in workers {
            let _ = h.join();
        }
    }

    fn run_scheduler_loop(self: Arc<Self>) {
        loop {
            let mut to_spawn: Vec<(TargetKey, PendingWarmupItem, WarmupEnrollmentRecord, Arc<ActiveWarmupJob>)> =
                Vec::new();
            let mut to_cancel_now: Vec<(Arc<ActiveWarmupJob>, ActiveCancelReason)> = Vec::new();

            let (lock, cv) = &*self.inner;
            {
                let mut guard = lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if guard.shutting_down {
                    break;
                }

                let now = Instant::now();
                if !guard.active_jobs.is_empty() {
                    if self.is_under_resource_pressure(&guard.persisted.limits) {
                        if !guard.pressure_shutdown_active {
                            guard.global_telemetry.pressure_shutdowns_total = guard
                                .global_telemetry
                                .pressure_shutdowns_total
                                .saturating_add(1);
                        }
                        guard.pressure_shutdown_active = true;
                        let dropped = guard.pending.len() as u64;
                        guard.pending.clear();
                        if dropped > 0 {
                            guard.global_telemetry.wasted_jobs_total = guard
                                .global_telemetry
                                .wasted_jobs_total
                                .saturating_add(dropped);
                        }
                        for job in guard.active_jobs.values() {
                            to_cancel_now
                                .push((Arc::clone(job), ActiveCancelReason::PressureShutdown));
                        }
                        let keys: Vec<String> =
                            guard.persisted.enrollments.keys().cloned().collect();
                        for k in keys {
                            guard.refresh_store_state(&k);
                        }
                    } else {
                        for job in guard.active_jobs.values() {
                            if now.saturating_duration_since(job.started_at) >= job.max_wall {
                                to_cancel_now.push((Arc::clone(job), ActiveCancelReason::Timeout));
                            }
                        }
                    }
                }

                let mut wait_duration: Option<Duration> = None;
                let foreground_busy = self.foreground_active.load(Ordering::Acquire) > 0;
                let limits = guard.persisted.limits.clone();

                if !limits.paused && !guard.pressure_shutdown_active && !foreground_busy {
                    let host_sched = self.host.telemetry_report().scheduler;
                    let spare_expensive = host_sched
                        .max_concurrent_expensive_ops
                        .saturating_sub(host_sched.active_expensive_ops)
                        .max(usize::from(host_sched.active_expensive_ops == 0));
                    let max_conc = limits.max_concurrent_jobs.min(spare_expensive);
                    let used_cpu_ms = guard.prune_cpu_window(now);
                    let cpu_budget_exhausted = used_cpu_ms >= limits.max_total_cpu_ms_per_minute;

                    if cpu_budget_exhausted && !guard.pending.is_empty() {
                        guard.global_telemetry.paused_cpu_budget_total = guard
                            .global_telemetry
                            .paused_cpu_budget_total
                            .saturating_add(1);
                        if let Some(rel) = guard.next_cpu_budget_release(now) {
                            wait_duration = Some(
                                wait_duration.map_or(rel, |cur| cur.min(rel)),
                            );
                        }
                    } else if !guard.pending.is_empty() && guard.active_jobs.len() < max_conc {
                        if self.is_under_resource_pressure(&limits) {
                            if !guard.pressure_shutdown_active {
                                guard.global_telemetry.pressure_shutdowns_total = guard
                                    .global_telemetry
                                    .pressure_shutdowns_total
                                    .saturating_add(1);
                            }
                            guard.pressure_shutdown_active = true;
                            let dropped = guard.pending.len() as u64;
                            guard.pending.clear();
                            if dropped > 0 {
                                guard.global_telemetry.wasted_jobs_total = guard
                                    .global_telemetry
                                    .wasted_jobs_total
                                    .saturating_add(dropped);
                            }
                            let keys: Vec<String> =
                                guard.persisted.enrollments.keys().cloned().collect();
                            for k in keys {
                                guard.refresh_store_state(&k);
                            }
                        } else {
                            let ready_keys: Vec<TargetKey> = guard
                                .pending
                                .iter()
                                .filter_map(|(k, item)| {
                                    if guard.active_jobs.contains_key(k) {
                                        return None;
                                    }
                                    let rec = guard.persisted.enrollments.get(&k.store_key)?;
                                    if !rec.enabled {
                                        return None;
                                    }
                                    let fg_ready = guard
                                        .last_foreground_finished_at
                                        .map_or(now, |t| {
                                            t + Duration::from_millis(
                                                rec.policy.foreground_cooldown_ms,
                                            )
                                        });
                                    let effective_ready = item.ready_at.max(fg_ready);
                                    if effective_ready <= now {
                                        Some(k.clone())
                                    } else {
                                        let rem = effective_ready.saturating_duration_since(now);
                                        wait_duration = Some(
                                            wait_duration.map_or(rem, |cur| cur.min(rem)),
                                        );
                                        None
                                    }
                                })
                                .collect();

                            for tkey in ready_keys {
                                if guard.active_jobs.len() >= max_conc {
                                    break;
                                }
                                let Some(item) = guard.pending.remove(&tkey) else {
                                    continue;
                                };
                                let Some(rec) =
                                    guard.persisted.enrollments.get(&tkey.store_key).cloned()
                                else {
                                    continue;
                                };
                                if !rec.enabled {
                                    continue;
                                }
                                let job = Arc::new(ActiveWarmupJob {
                                    store_key: tkey.store_key.clone(),
                                    trust_scope_digest: rec.enrolled_trust_scope_digest.clone(),
                                    started_at: now,
                                    max_wall: Duration::from_millis(rec.policy.max_wall_ms_per_job),
                                    cancel: SubscriberCancelSignal::new(),
                                    cancel_reason: Mutex::new(None),
                                });
                                guard.active_jobs.insert(tkey.clone(), Arc::clone(&job));
                                guard.global_telemetry.runs_started_total = guard
                                    .global_telemetry
                                    .runs_started_total
                                    .saturating_add(1);
                                let store_t = guard
                                    .per_store_telemetry
                                    .entry(tkey.store_key.clone())
                                    .or_default();
                                store_t.runs_started_total =
                                    store_t.runs_started_total.saturating_add(1);
                                guard.refresh_store_state(&tkey.store_key);
                                to_spawn.push((tkey, item, rec, job));
                            }
                        }
                    }
                }

                if to_spawn.is_empty() && to_cancel_now.is_empty() {
                    if !guard.active_jobs.is_empty() {
                        let slice = Duration::from_millis(RUNNING_WATCHDOG_SLICE_MS);
                        let dur = wait_duration.map_or(slice, |w| w.min(slice));
                        drop(
                            cv.wait_timeout(guard, dur)
                                .unwrap_or_else(std::sync::PoisonError::into_inner),
                        );
                    } else if let Some(dur) = wait_duration {
                        drop(
                            cv.wait_timeout(guard, dur)
                                .unwrap_or_else(std::sync::PoisonError::into_inner),
                        );
                    } else {
                        drop(
                            cv.wait(guard)
                                .unwrap_or_else(std::sync::PoisonError::into_inner),
                        );
                    }
                    continue;
                }
            }

            for (job, reason) in to_cancel_now {
                job.trigger_cancel(reason);
                if reason == ActiveCancelReason::PressureShutdown {
                    let _ = ket_lang::retire_expired_idle_workers();
                }
            }

            for (tkey, item, rec, job) in to_spawn {
                self.spawn_warmup_worker(&tkey, item, rec, job);
            }
        }
    }

    fn spawn_warmup_worker(
        self: &Arc<Self>,
        tkey: &TargetKey,
        item: PendingWarmupItem,
        rec: WarmupEnrollmentRecord,
        job: Arc<ActiveWarmupJob>,
    ) {
        let mgr = Arc::clone(self);
        let worker_tkey = tkey.clone();
        let spawn_res = thread::Builder::new()
            .name("ket-spec-worker".into())
            .spawn(move || {
                let _service_guard = enter_service_worker_thread();
                mgr.execute_warmup_job(worker_tkey, &item, rec, &job);
            });
        if let Ok(handle) = spawn_res {
            let mut guard = self
                .worker_handles
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.retain(|h| !h.is_finished());
            guard.push(handle);
        } else {
            let (lock, cv) = &*self.inner;
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.active_jobs.remove(tkey);
            guard.refresh_store_state(&tkey.store_key);
            cv.notify_all();
        }
    }

    fn execute_warmup_job(
        self: &Arc<Self>,
        tkey: TargetKey,
        item: &PendingWarmupItem,
        rec: WarmupEnrollmentRecord,
        job: &Arc<ActiveWarmupJob>,
    ) {
        let started_wall = Instant::now();
        let cpu_start_ns = current_thread_cpu_ns();
        let store_key = tkey.store_key.clone();
        let store_id = CanonicalStoreId::local(item.store.canonical_store_root.clone());

        let outcome = self.run_warmup_job_inner(&tkey, item, &rec, job, &store_id);

        let wall_ms = started_wall.elapsed().as_millis() as u64;
        let cpu_ms = match (cpu_start_ns, current_thread_cpu_ns()) {
            (Some(s), Some(e)) => e.saturating_sub(s) / 1_000_000,
            _ => wall_ms,
        };
        let rss_now = current_process_rss_bytes().unwrap_or(0);

        let (lock, cv) = &*self.inner;
        let mut guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.active_jobs.remove(&tkey);
        guard.global_telemetry.total_duration_ms = guard
            .global_telemetry
            .total_duration_ms
            .saturating_add(wall_ms);
        guard.global_telemetry.total_cpu_ms =
            guard.global_telemetry.total_cpu_ms.saturating_add(cpu_ms);
        guard.global_telemetry.last_memory_bytes = rss_now;
        guard.global_telemetry.peak_memory_bytes =
            guard.global_telemetry.peak_memory_bytes.max(rss_now);
        if cpu_ms > 0 || wall_ms > 0 {
            guard
                .cpu_window_samples
                .push_back((Instant::now(), cpu_ms.max(wall_ms.min(10))));
        }

        {
            let store_t = guard
                .per_store_telemetry
                .entry(store_key.clone())
                .or_default();
            store_t.total_duration_ms = store_t.total_duration_ms.saturating_add(wall_ms);
            store_t.total_cpu_ms = store_t.total_cpu_ms.saturating_add(cpu_ms);
            store_t.last_memory_bytes = rss_now;
            store_t.peak_memory_bytes = store_t.peak_memory_bytes.max(rss_now);
        }

        match outcome {
            WarmupJobOutcome::Completed {
                exact_input_digest,
                frontier,
                cache_warmed,
                verified,
            } => {
                guard.global_telemetry.runs_completed_total = guard
                    .global_telemetry
                    .runs_completed_total
                    .saturating_add(1);
                if cache_warmed {
                    guard.global_telemetry.cache_warmups_completed_total = guard
                        .global_telemetry
                        .cache_warmups_completed_total
                        .saturating_add(1);
                }
                if verified {
                    guard.global_telemetry.speculative_verifications_completed_total = guard
                        .global_telemetry
                        .speculative_verifications_completed_total
                        .saturating_add(1);
                }
                {
                    let store_t = guard
                        .per_store_telemetry
                        .entry(store_key.clone())
                        .or_default();
                    store_t.runs_completed_total = store_t.runs_completed_total.saturating_add(1);
                    if cache_warmed {
                        store_t.cache_warmups_completed_total =
                            store_t.cache_warmups_completed_total.saturating_add(1);
                    }
                    if verified {
                        store_t.speculative_verifications_completed_total = store_t
                            .speculative_verifications_completed_total
                            .saturating_add(1);
                    }
                }
                let sc = guard
                    .per_scope_counters
                    .entry((store_key.clone(), rec.enrolled_trust_scope_digest.clone()))
                    .or_default();
                sc.runs_completed = sc.runs_completed.saturating_add(1);

                guard
                    .last_warmed_digest
                    .insert(tkey.clone(), exact_input_digest.clone());
                if verified {
                    guard.insert_completed_entry(
                        tkey,
                        CompletedWarmEntry {
                            store_key: store_key.clone(),
                            trust_scope_digest: rec.enrolled_trust_scope_digest,
                            exact_input_digest,
                            duration_ms: wall_ms,
                            cpu_ms,
                            reused: false,
                        },
                    );
                }
                if let Some(enroll) = guard.persisted.enrollments.get_mut(&store_key) {
                    enroll.last_warmed_frontier = Some(frontier);
                    enroll.last_warmed_at_unix = Some(self.clock.now_unix_secs());
                    enroll.pause_reason = None;
                }
            }
            WarmupJobOutcome::SkippedAlreadyWarm => {
                guard.global_telemetry.skipped_already_warm_total = guard
                    .global_telemetry
                    .skipped_already_warm_total
                    .saturating_add(1);
                let store_t = guard
                    .per_store_telemetry
                    .entry(store_key.clone())
                    .or_default();
                store_t.skipped_already_warm_total =
                    store_t.skipped_already_warm_total.saturating_add(1);
            }
            WarmupJobOutcome::SkippedUntrusted => {
                guard.global_telemetry.skipped_untrusted_total = guard
                    .global_telemetry
                    .skipped_untrusted_total
                    .saturating_add(1);
                let store_t = guard
                    .per_store_telemetry
                    .entry(store_key.clone())
                    .or_default();
                store_t.skipped_untrusted_total = store_t.skipped_untrusted_total.saturating_add(1);
                let sc = guard
                    .per_scope_counters
                    .entry((store_key.clone(), rec.enrolled_trust_scope_digest))
                    .or_default();
                sc.skipped_untrusted = sc.skipped_untrusted.saturating_add(1);
                if let Some(enroll) = guard.persisted.enrollments.get_mut(&store_key) {
                    enroll.state = WarmupState::Paused;
                    enroll.pause_reason = Some(WarmupPauseReason::UntrustedRunners);
                }
            }
            WarmupJobOutcome::SkippedNetworkDenied => {
                guard.global_telemetry.skipped_network_denied_total = guard
                    .global_telemetry
                    .skipped_network_denied_total
                    .saturating_add(1);
                let store_t = guard
                    .per_store_telemetry
                    .entry(store_key.clone())
                    .or_default();
                store_t.skipped_network_denied_total =
                    store_t.skipped_network_denied_total.saturating_add(1);
                if let Some(enroll) = guard.persisted.enrollments.get_mut(&store_key) {
                    enroll.state = WarmupState::Paused;
                    enroll.pause_reason = Some(WarmupPauseReason::NetworkDenied);
                }
            }
            WarmupJobOutcome::SkippedSensitive => {
                guard.global_telemetry.skipped_sensitive_total = guard
                    .global_telemetry
                    .skipped_sensitive_total
                    .saturating_add(1);
                let store_t = guard
                    .per_store_telemetry
                    .entry(store_key.clone())
                    .or_default();
                store_t.skipped_sensitive_total = store_t.skipped_sensitive_total.saturating_add(1);
                if let Some(enroll) = guard.persisted.enrollments.get_mut(&store_key) {
                    enroll.state = WarmupState::Paused;
                    enroll.pause_reason = Some(WarmupPauseReason::SensitiveGraph);
                }
            }
            WarmupJobOutcome::ActorRevoked => {
                if let Some(enroll) = guard.persisted.enrollments.get_mut(&store_key) {
                    enroll.state = WarmupState::Paused;
                    enroll.pause_reason = Some(WarmupPauseReason::ActorRevoked);
                }
            }
            WarmupJobOutcome::Cancelled(reason) => {
                guard.global_telemetry.wasted_jobs_total =
                    guard.global_telemetry.wasted_jobs_total.saturating_add(1);
                guard.global_telemetry.wasted_duration_ms_total = guard
                    .global_telemetry
                    .wasted_duration_ms_total
                    .saturating_add(wall_ms);
                guard.global_telemetry.wasted_cpu_ms_total = guard
                    .global_telemetry
                    .wasted_cpu_ms_total
                    .saturating_add(cpu_ms);
                {
                    let store_t = guard
                        .per_store_telemetry
                        .entry(store_key.clone())
                        .or_default();
                    store_t.wasted_jobs_total = store_t.wasted_jobs_total.saturating_add(1);
                    store_t.wasted_duration_ms_total =
                        store_t.wasted_duration_ms_total.saturating_add(wall_ms);
                    store_t.wasted_cpu_ms_total =
                        store_t.wasted_cpu_ms_total.saturating_add(cpu_ms);
                }
                let sc = guard
                    .per_scope_counters
                    .entry((store_key.clone(), rec.enrolled_trust_scope_digest))
                    .or_default();
                sc.wasted_jobs = sc.wasted_jobs.saturating_add(1);

                match reason {
                    ActiveCancelReason::Obsolete => {
                        guard.global_telemetry.cancelled_obsolete_total = guard
                            .global_telemetry
                            .cancelled_obsolete_total
                            .saturating_add(1);
                        let store_t = guard
                            .per_store_telemetry
                            .entry(store_key.clone())
                            .or_default();
                        store_t.cancelled_obsolete_total =
                            store_t.cancelled_obsolete_total.saturating_add(1);
                    }
                    ActiveCancelReason::ForegroundYield => {
                        guard.global_telemetry.yielded_to_foreground_total = guard
                            .global_telemetry
                            .yielded_to_foreground_total
                            .saturating_add(1);
                        let store_t = guard
                            .per_store_telemetry
                            .entry(store_key.clone())
                            .or_default();
                        store_t.yielded_to_foreground_total =
                            store_t.yielded_to_foreground_total.saturating_add(1);
                    }
                    ActiveCancelReason::Timeout => {
                        guard.global_telemetry.timed_out_jobs_total = guard
                            .global_telemetry
                            .timed_out_jobs_total
                            .saturating_add(1);
                        let store_t = guard
                            .per_store_telemetry
                            .entry(store_key.clone())
                            .or_default();
                        store_t.timed_out_jobs_total =
                            store_t.timed_out_jobs_total.saturating_add(1);
                    }
                    ActiveCancelReason::PressureShutdown
                    | ActiveCancelReason::Shutdown
                    | ActiveCancelReason::Disabled => {}
                }
            }
            WarmupJobOutcome::Failed => {
                guard.global_telemetry.wasted_jobs_total =
                    guard.global_telemetry.wasted_jobs_total.saturating_add(1);
                guard.global_telemetry.wasted_duration_ms_total = guard
                    .global_telemetry
                    .wasted_duration_ms_total
                    .saturating_add(wall_ms);
                guard.global_telemetry.wasted_cpu_ms_total = guard
                    .global_telemetry
                    .wasted_cpu_ms_total
                    .saturating_add(cpu_ms);
            }
        }

        guard.refresh_store_state(&store_key);
        cv.notify_all();
    }

    fn run_warmup_job_inner(
        &self,
        tkey: &TargetKey,
        item: &PendingWarmupItem,
        rec: &WarmupEnrollmentRecord,
        job: &Arc<ActiveWarmupJob>,
        store_id: &CanonicalStoreId,
    ) -> WarmupJobOutcome {
        if job.cancel.is_cancelled() {
            return WarmupJobOutcome::Cancelled(
                job.reason().unwrap_or(ActiveCancelReason::Obsolete),
            );
        }
        if self.foreground_active.load(Ordering::Acquire) > 0 {
            job.trigger_cancel(ActiveCancelReason::ForegroundYield);
            return WarmupJobOutcome::Cancelled(ActiveCancelReason::ForegroundYield);
        }

        let worker_scope = WorkerIsolationScope {
            store_key: tkey.store_key.clone(),
            workspace_id: item.store.workspace_id.clone(),
            actor_id: rec.enrolled_by_actor.clone(),
            credential_digest: rec.enrolled_trust_scope_digest.clone(),
            trust_boundary_digest: rec.enrolled_trust_scope_digest.clone(),
        };
        let _worker_scope_guard = enter_worker_scope(worker_scope.clone());

        let Ok(leased) = self.host.acquire_lease(
            store_id,
            &self.open_options,
            LeaseKind::ReadSession,
            "speculative-warmup",
        ) else {
            return WarmupJobOutcome::Failed;
        };

        let prep = leased.runtime().with_workspace(|ws| {
            Ok(prepare_speculative_step(ws, item, rec))
        });

        let Ok(step) = prep else {
            return WarmupJobOutcome::Failed;
        };

        match step {
            PreparedSpeculativeStep::Skip(outcome) => outcome,
            PreparedSpeculativeStep::Ready {
                exact_input_digest,
                frontier,
                policy_state_before,
                lens_files_before,
                cache_warmed,
                work,
            } => {
                if !item.force {
                    let (lock, _) = &*self.inner;
                    let guard = lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if guard.last_warmed_digest.get(tkey) == Some(&exact_input_digest) {
                        return WarmupJobOutcome::SkippedAlreadyWarm;
                    }
                }

                let Some(work_item) = work else {
                    return WarmupJobOutcome::Completed {
                        exact_input_digest,
                        frontier,
                        cache_warmed,
                        verified: false,
                    };
                };

                drop(leased);

                if job.cancel.is_cancelled() {
                    return WarmupJobOutcome::Cancelled(
                        job.reason().unwrap_or(ActiveCancelReason::Obsolete),
                    );
                }

                let coord_opt = self
                    .verification_coordinator
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();

                let sub_ctx = coord_opt.map(|coordinator| {
                    let cancel_for_auth = job.cancel.clone();
                    let delivery_authorizer: DeliveryAuthorizerFn = Arc::new(move || {
                        if cancel_for_auth.is_cancelled() {
                            return Err(SharedVerificationError::Cancelled(
                                "Speculative warmup cancelled".to_owned(),
                            ));
                        }
                        Ok(())
                    });
                    VerificationSubscriberContext {
                        coordinator,
                        store_key: tkey.store_key.clone(),
                        workspace_id: item.store.workspace_id.clone(),
                        actor_id: rec.enrolled_by_actor.clone(),
                        worker_scope: worker_scope.clone(),
                        priority: VerificationPriority::Background,
                        cancel: job.cancel.clone(),
                        delivery_authorizer,
                        resource_acquirer: None,
                        terminal_error: Arc::new(Mutex::new(None)),
                    }
                });

                let sub_guard = sub_ctx.as_ref().map(|c| {
                    enter_verification_subscriber_context(c.clone())
                });

                let exec_ok = match work_item {
                    SpeculativeWork::LensDryCheck(dry_job) => {
                        dry_job.with_cancel(job.cancel.flag()).execute().is_ok()
                    }
                    SpeculativeWork::OnDemandFrontier(check_job) => {
                        let out = check_job.with_cancel(job.cancel.flag()).execute();
                        out.get("error").is_none()
                    }
                };
                drop(sub_guard);

                if job.cancel.is_cancelled() {
                    return WarmupJobOutcome::Cancelled(
                        job.reason().unwrap_or(ActiveCancelReason::Obsolete),
                    );
                }
                if let Some(err) = sub_ctx.as_ref().and_then(VerificationSubscriberContext::take_error) {
                    return match err {
                        SharedVerificationError::Cancelled(_)
                        | SharedVerificationError::Invalidated(_) => WarmupJobOutcome::Cancelled(
                            job.reason().unwrap_or(ActiveCancelReason::Obsolete),
                        ),
                        SharedVerificationError::Interrupted(_) => {
                            WarmupJobOutcome::Cancelled(ActiveCancelReason::Shutdown)
                        }
                        _ => WarmupJobOutcome::Failed,
                    };
                }
                if !exec_ok {
                    return WarmupJobOutcome::Failed;
                }

                if let (WarmupTargetKind::Lens { lens_dir }, Some(before_files)) =
                    (&item.target, &lens_files_before)
                {
                    let after_files = compute_lens_files_digest(lens_dir);
                    if after_files.as_deref() != Some(before_files.as_str()) {
                        return WarmupJobOutcome::Cancelled(ActiveCancelReason::Obsolete);
                    }
                }

                let Ok(recheck_lease) = self.host.acquire_lease(
                    store_id,
                    &self.open_options,
                    LeaseKind::ReadSession,
                    "speculative-warmup-recheck",
                ) else {
                    return WarmupJobOutcome::Cancelled(ActiveCancelReason::Obsolete);
                };
                let policy_after = recheck_lease.runtime().with_workspace(|ws| {
                    let _lock = ws.lock_current()?;
                    Ok(if rec.policy.against_frontier
                        || matches!(item.target, WarmupTargetKind::Frontier)
                    {
                        ws.verification_policy_state_fingerprint()
                    } else {
                        ws.verification_policy_only_fingerprint()
                    })
                });
                if policy_after.ok().as_deref() != Some(policy_state_before.as_str()) {
                    return WarmupJobOutcome::Cancelled(ActiveCancelReason::Obsolete);
                }

                WarmupJobOutcome::Completed {
                    exact_input_digest,
                    frontier,
                    cache_warmed,
                    verified: true,
                }
            }
        }
    }
}

enum WarmupJobOutcome {
    Completed {
        exact_input_digest: String,
        frontier: String,
        cache_warmed: bool,
        verified: bool,
    },
    SkippedAlreadyWarm,
    SkippedUntrusted,
    SkippedNetworkDenied,
    SkippedSensitive,
    ActorRevoked,
    Cancelled(ActiveCancelReason),
    Failed,
}

enum SpeculativeWork {
    LensDryCheck(Box<crate::workspace::DetachedLensDryCheckJob>),
    OnDemandFrontier(Box<crate::workspace::DetachedCheckJob>),
}

enum PreparedSpeculativeStep {
    Skip(WarmupJobOutcome),
    Ready {
        exact_input_digest: String,
        frontier: String,
        policy_state_before: String,
        lens_files_before: Option<String>,
        cache_warmed: bool,
        work: Option<SpeculativeWork>,
    },
}

fn verify_enrolled_actor_still_authorized(ws: &KetWorkspaceServer, actor_id: &str) -> bool {
    if actor_id.is_empty() {
        return false;
    }
    if ws.access.revoked_actors.contains_key(actor_id) {
        return false;
    }
    if ws.human_actors.contains(actor_id) {
        return ws.keys.keys.contains_key(actor_id);
    }
    ws.access.active_certs.contains_key(actor_id)
}

fn check_trusted_runners_for_warmup(
    ws: &KetWorkspaceServer,
    policy: &SpeculativeWarmupPolicy,
) -> bool {
    if !ws.has_configured_project_runners_or_probes() {
        return true;
    }
    if !policy.allow_project_runners {
        return false;
    }
    if ws.tests.require_trust().is_err() {
        return false;
    }
    if !policy.trusted_runners.is_empty() {
        let configured = ws.configured_project_runner_names();
        if configured.iter().any(|name| !policy.trusted_runners.contains(name)) {
            return false;
        }
    }
    true
}

fn prepare_speculative_step(
    ws: &mut KetWorkspaceServer,
    item: &PendingWarmupItem,
    rec: &WarmupEnrollmentRecord,
) -> PreparedSpeculativeStep {
    let Ok(lock) = ws.lock_current() else {
        return PreparedSpeculativeStep::Skip(WarmupJobOutcome::Failed);
    };
    if !verify_enrolled_actor_still_authorized(ws, &rec.enrolled_by_actor) {
        return PreparedSpeculativeStep::Skip(WarmupJobOutcome::ActorRevoked);
    }
    if ws.unsafe_unsandboxed_witnesses || !ws.sandbox_caps().require_isolation {
        return PreparedSpeculativeStep::Skip(WarmupJobOutcome::SkippedNetworkDenied);
    }
    if ws.has_network_or_nondeterministic_graph() {
        return PreparedSpeculativeStep::Skip(WarmupJobOutcome::SkippedNetworkDenied);
    }
    if ws.has_sensitive_graph_nodes() {
        return PreparedSpeculativeStep::Skip(WarmupJobOutcome::SkippedSensitive);
    }

    let cache_warmed = if rec.policy.warm_caches {
        ws.prewarm_search_index();
        true
    } else {
        false
    };

    let frontier = ws.repo.frontier_id();
    let store_key = CanonicalStoreId::local(item.store.canonical_store_root.clone()).as_key();

    if !rec.policy.speculative_verify {
        let policy_fp = ws.verification_policy_state_fingerprint();
        let merkle = ws.repo.graph.merkle_root_hex();
        let exact_input_digest = compute_exact_warmup_input_digest(
            &store_key,
            &item.target.key_label(),
            &rec.enrolled_trust_scope_digest,
            &frontier,
            &policy_fp,
            None,
            Some(&merkle),
            rec.policy.against_frontier,
        );
        return PreparedSpeculativeStep::Ready {
            exact_input_digest,
            frontier,
            policy_state_before: policy_fp,
            lens_files_before: None,
            cache_warmed,
            work: None,
        };
    }

    if !check_trusted_runners_for_warmup(ws, &rec.policy) {
        return PreparedSpeculativeStep::Skip(WarmupJobOutcome::SkippedUntrusted);
    }

    match &item.target {
        WarmupTargetKind::Frontier => {
            let policy_fp = ws.verification_policy_state_fingerprint();
            let merkle = ws.repo.graph.merkle_root_hex();
            let exact_input_digest = compute_exact_warmup_input_digest(
                &store_key,
                &item.target.key_label(),
                &rec.enrolled_trust_scope_digest,
                &frontier,
                &policy_fp,
                None,
                Some(&merkle),
                true,
            );
            let args = json!({
                "actorId": rec.enrolled_by_actor,
                "fresh": false,
            });
            match ws.prepare_check_locked(&args) {
                Ok(PreparedCheck::NeedsVerification(job)) => PreparedSpeculativeStep::Ready {
                    exact_input_digest,
                    frontier,
                    policy_state_before: policy_fp,
                    lens_files_before: None,
                    cache_warmed,
                    work: Some(SpeculativeWork::OnDemandFrontier(job)),
                },
                Ok(PreparedCheck::Immediate(_)) => PreparedSpeculativeStep::Ready {
                    exact_input_digest,
                    frontier,
                    policy_state_before: policy_fp,
                    lens_files_before: None,
                    cache_warmed,
                    work: None,
                },
                Err(_) => PreparedSpeculativeStep::Skip(WarmupJobOutcome::Failed),
            }
        }
        WarmupTargetKind::Lens { lens_dir } => {
            let Some(lens_files_digest) = compute_lens_files_digest(lens_dir) else {
                return PreparedSpeculativeStep::Skip(WarmupJobOutcome::Failed);
            };
            let policy_fp = if rec.policy.against_frontier {
                ws.verification_policy_state_fingerprint()
            } else {
                ws.verification_policy_only_fingerprint()
            };
            drop(lock);
            let exact_input_digest = compute_exact_warmup_input_digest(
                &store_key,
                &item.target.key_label(),
                &rec.enrolled_trust_scope_digest,
                &frontier,
                &policy_fp,
                Some(&lens_files_digest),
                None,
                rec.policy.against_frontier,
            );
            let opts = LensCheckOptions {
                scope: if rec.policy.against_frontier {
                    CandidateScopeMode::Frontier
                } else {
                    CandidateScopeMode::LocalOnly
                },
                fresh: false,
                actor_id: Some(rec.enrolled_by_actor.clone()),
                ..LensCheckOptions::default()
            };
            match prepare_dry_check_human_lens(lens_dir, ws, &opts) {
                Ok(PreparedLensDryCheck::NeedsVerification(job)) => {
                    PreparedSpeculativeStep::Ready {
                        exact_input_digest,
                        frontier,
                        policy_state_before: policy_fp,
                        lens_files_before: Some(lens_files_digest),
                        cache_warmed,
                        work: Some(SpeculativeWork::LensDryCheck(job)),
                    }
                }
                Ok(PreparedLensDryCheck::Immediate(_)) => PreparedSpeculativeStep::Ready {
                    exact_input_digest,
                    frontier,
                    policy_state_before: policy_fp,
                    lens_files_before: Some(lens_files_digest),
                    cache_warmed,
                    work: None,
                },
                Err(_) => PreparedSpeculativeStep::Skip(WarmupJobOutcome::Failed),
            }
        }
    }
}
