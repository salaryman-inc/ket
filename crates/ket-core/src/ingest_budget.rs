//! Host-profiled fresh ingestion memory budgets and byte-bounded backpressure gates (`#382`).
//!
//! Aligns fresh ingestion limits with the locked `#377` host RAM ceilings
//! (`1.5 / 3 / 6 GiB` for `8 / 16 / 32+ GiB` hosts) and provides a deadlock-free,
//! cancellation-aware [`ByteBudgetGate`] to bound queued and in-flight bytes across
//! file reads, worker IPC, cross-file resolution, and persistence.

use crate::cache::parse_byte_size_str;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;
const MIB_U64: u64 = 1024 * 1024;
const GIB_U64: u64 = 1024 * MIB_U64;

/// Default hard parse ceiling for an individual source file (`32 MiB`).
///
/// Individual source files exceeding this ceiling bypass AST worker parsing during
/// polyglot ingestion and stream directly into `ChunkStore` as pointer-only `BlobRef`
/// assets, preserving exact round-trip source fidelity without exhausting parser memory.
pub const DEFAULT_MAX_PARSE_FILE_BYTES: u64 = 32 * MIB_U64;

/// Default node threshold above which fresh genesis switches to the private staged-body spool.
pub const DEFAULT_INGEST_SPOOL_THRESHOLD: usize = 2048;

/// Non-secret ingestion budget environment variables safe to forward to isolated genesis workers.
pub const INGEST_BUDGET_ENV_KEYS: &[&str] = &[
    "KET_INGEST_BUDGET_PROFILE",
    "KET_INGEST_MAX_INFLIGHT_BYTES",
    "KET_INGEST_MAX_CHUNK_BYTES",
    "KET_INGEST_MAX_CHUNK_FILES",
    "KET_INGEST_WORKER_CACHE_BYTES",
    "KET_INGEST_OVERSIZED_FILE_BYTES",
    "KET_INGEST_MAX_PARSE_FILE_BYTES",
    "KET_INGEST_MAX_WORKERS",
    "KET_INGEST_MAX_CONCURRENT_LANGUAGES",
    "KET_INGEST_CHUNK_BATCH_BYTES",
    "KET_INGEST_SEARCH_BUFFER_BYTES",
    "KET_INGEST_SPOOL_THRESHOLD",
];

/// Locked `#377` host RAM profile governing fresh ingestion peak memory and concurrency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IngestHostProfile {
    /// 8 to <16 GiB host: 1.5 GiB fresh peak ceiling, 1 concurrent large import.
    Budget8Gib,
    /// 16 to <32 GiB host: 3 GiB fresh peak ceiling, 1 concurrent large import.
    Standard16Gib,
    /// 32+ GiB host: 6 GiB fresh peak ceiling, 2+ concurrent large imports when capacity allows.
    Workstation32PlusGib,
}

impl IngestHostProfile {
    /// Canonical lowercase identifier for telemetry and environment overrides.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Budget8Gib => "8gib",
            Self::Standard16Gib => "16gib",
            Self::Workstation32PlusGib => "32gib",
        }
    }

    /// Parse a profile name from configuration or environment variables.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "8" | "8g" | "8gb" | "8gib" | "budget" | "budget_8gib" => Some(Self::Budget8Gib),
            "16" | "16g" | "16gb" | "16gib" | "standard" | "standard_16gib" => {
                Some(Self::Standard16Gib)
            }
            "32" | "32g" | "32gb" | "32gib" | "32plus" | "workstation" | "workstation_32plus_gib"
            | "agent" => Some(Self::Workstation32PlusGib),
            _ => None,
        }
    }

    /// Map physical host RAM in bytes to the corresponding locked `#377` profile.
    pub const fn from_host_ram_bytes(ram_bytes: u64) -> Self {
        if ram_bytes < 16 * GIB_U64 {
            Self::Budget8Gib
        } else if ram_bytes < 32 * GIB_U64 {
            Self::Standard16Gib
        } else {
            Self::Workstation32PlusGib
        }
    }

    /// Detect the current host's `#377` profile from OS memory metadata, defaulting to 16 GiB.
    pub fn detect_host() -> Self {
        detect_host_ram_bytes().map_or(Self::Standard16Gib, Self::from_host_ram_bytes)
    }

    /// Locked `#377` fresh ingestion peak memory ceiling in bytes (`1.5 / 3 / 6 GiB`).
    pub const fn peak_ceiling_bytes(self) -> u64 {
        match self {
            Self::Budget8Gib => 1536 * MIB_U64,
            Self::Standard16Gib => 3072 * MIB_U64,
            Self::Workstation32PlusGib => 6144 * MIB_U64,
        }
    }

    /// Locked `#377` concurrent large fresh import limit (`1 / 1 / 2`).
    pub const fn max_concurrent_large_imports(self) -> usize {
        match self {
            Self::Budget8Gib | Self::Standard16Gib => 1,
            Self::Workstation32PlusGib => 2,
        }
    }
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

/// Bounded streaming ingestion configuration derived from [`IngestHostProfile`] and env overrides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IngestBudgetConfig {
    /// Active locked `#377` host profile.
    pub profile: IngestHostProfile,
    /// Target simultaneous process-tree peak memory ceiling in bytes (`1.5 / 3 / 6 GiB`).
    pub peak_ceiling_bytes: u64,
    /// Hard byte ceiling for queued and in-flight source/parse/staging payloads.
    pub max_inflight_bytes: usize,
    /// Maximum source bytes grouped into one staged worker chunk.
    pub max_chunk_source_bytes: usize,
    /// Maximum files grouped into one staged worker chunk.
    pub max_chunk_files: usize,
    /// Maximum raw source bytes cached inside a language worker between Pass 1 and Pass 2.
    pub worker_source_cache_bytes: usize,
    /// Individual file size threshold isolated into a dedicated single-file lane.
    pub oversized_source_file_bytes: usize,
    /// Individual source file byte ceiling above which AST parsing falls back to streaming `BlobRef`.
    pub max_parse_file_bytes: u64,
    /// Maximum worker threads used during parsing, asset scanning, and index building.
    pub max_workers: usize,
    /// Maximum language adapters executing concurrently during polyglot ingestion.
    pub max_concurrent_languages: usize,
    /// Maximum buffered bytes inside `ChunkStore` write batches before flushing to disk.
    pub chunk_batch_max_bytes: usize,
    /// Maximum in-memory trigram posting buffer bytes before spilling range partitions to disk.
    pub search_spill_buffer_bytes: usize,
    /// Node count threshold for enabling disk-backed staged body spooling during fresh genesis.
    pub spool_node_threshold: usize,
    /// Maximum concurrent fresh imports admitted across stores (`#412` coordination).
    pub max_concurrent_fresh_imports: usize,
}

impl Default for IngestBudgetConfig {
    fn default() -> Self {
        Self::for_profile(IngestHostProfile::detect_host())
    }
}

impl IngestBudgetConfig {
    /// Construct deterministic bounded defaults for `profile`.
    pub const fn for_profile(profile: IngestHostProfile) -> Self {
        match profile {
            IngestHostProfile::Budget8Gib => Self {
                profile,
                peak_ceiling_bytes: profile.peak_ceiling_bytes(),
                max_inflight_bytes: 24 * MIB,
                max_chunk_source_bytes: 2 * MIB,
                max_chunk_files: 256,
                worker_source_cache_bytes: 8 * MIB,
                oversized_source_file_bytes: 2 * MIB,
                max_parse_file_bytes: DEFAULT_MAX_PARSE_FILE_BYTES,
                max_workers: 4,
                max_concurrent_languages: 1,
                chunk_batch_max_bytes: 16 * MIB,
                search_spill_buffer_bytes: 32 * MIB,
                spool_node_threshold: DEFAULT_INGEST_SPOOL_THRESHOLD,
                max_concurrent_fresh_imports: 1,
            },
            IngestHostProfile::Standard16Gib => Self {
                profile,
                peak_ceiling_bytes: profile.peak_ceiling_bytes(),
                max_inflight_bytes: 48 * MIB,
                max_chunk_source_bytes: 4 * MIB,
                max_chunk_files: 384,
                worker_source_cache_bytes: 24 * MIB,
                oversized_source_file_bytes: 4 * MIB,
                max_parse_file_bytes: DEFAULT_MAX_PARSE_FILE_BYTES,
                max_workers: 6,
                max_concurrent_languages: 2,
                chunk_batch_max_bytes: 32 * MIB,
                search_spill_buffer_bytes: 64 * MIB,
                spool_node_threshold: DEFAULT_INGEST_SPOOL_THRESHOLD,
                max_concurrent_fresh_imports: 1,
            },
            IngestHostProfile::Workstation32PlusGib => Self {
                profile,
                peak_ceiling_bytes: profile.peak_ceiling_bytes(),
                max_inflight_bytes: 96 * MIB,
                max_chunk_source_bytes: 4 * MIB,
                max_chunk_files: 512,
                worker_source_cache_bytes: 48 * MIB,
                oversized_source_file_bytes: 4 * MIB,
                max_parse_file_bytes: DEFAULT_MAX_PARSE_FILE_BYTES,
                max_workers: 8,
                max_concurrent_languages: 2,
                chunk_batch_max_bytes: 64 * MIB,
                search_spill_buffer_bytes: 128 * MIB,
                spool_node_threshold: DEFAULT_INGEST_SPOOL_THRESHOLD,
                max_concurrent_fresh_imports: 2,
            },
        }
    }

    /// Resolve effective ingestion budgets from process environment variables.
    pub fn from_env() -> Self {
        Self::from_env_with(|k| std::env::var(k).ok())
    }

    /// Resolve effective ingestion budgets from an injected lookup function.
    pub fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Self {
        let profile = get("KET_INGEST_BUDGET_PROFILE")
            .and_then(|raw| IngestHostProfile::parse(&raw))
            .unwrap_or_else(IngestHostProfile::detect_host);
        let mut cfg = Self::for_profile(profile);
        if let Some(v) = parse_env_usize(&get, "KET_INGEST_MAX_INFLIGHT_BYTES") {
            cfg.max_inflight_bytes = v.max(64 * KIB);
        }
        if let Some(v) = parse_env_usize(&get, "KET_INGEST_MAX_CHUNK_BYTES") {
            cfg.max_chunk_source_bytes = v.max(16 * KIB);
        }
        if let Some(v) = parse_env_usize(&get, "KET_INGEST_MAX_CHUNK_FILES") {
            cfg.max_chunk_files = v.max(1);
        }
        if let Some(v) = parse_env_usize(&get, "KET_INGEST_WORKER_CACHE_BYTES") {
            cfg.worker_source_cache_bytes = v;
        }
        if let Some(v) = parse_env_usize(&get, "KET_INGEST_OVERSIZED_FILE_BYTES") {
            cfg.oversized_source_file_bytes = v.max(16 * KIB);
        }
        if let Some(v) = parse_env_u64(&get, "KET_INGEST_MAX_PARSE_FILE_BYTES") {
            cfg.max_parse_file_bytes = v.max(1024);
        }
        if let Some(v) = parse_env_usize(&get, "KET_INGEST_MAX_WORKERS") {
            cfg.max_workers = v.clamp(1, 32);
        }
        if let Some(v) = parse_env_usize(&get, "KET_INGEST_MAX_CONCURRENT_LANGUAGES") {
            cfg.max_concurrent_languages = v.clamp(1, 8);
        }
        if let Some(v) = parse_env_usize(&get, "KET_INGEST_CHUNK_BATCH_BYTES") {
            cfg.chunk_batch_max_bytes = v.max(64 * KIB);
        }
        if let Some(v) = parse_env_usize(&get, "KET_INGEST_SEARCH_BUFFER_BYTES") {
            cfg.search_spill_buffer_bytes = v.max(256 * KIB);
        }
        if let Some(v) = parse_env_usize(&get, "KET_INGEST_SPOOL_THRESHOLD") {
            cfg.spool_node_threshold = v;
        }
        cfg
    }

    /// Cap a desired worker count against both host parallelism and this budget's `max_workers`.
    pub fn effective_workers(&self, work_items: usize) -> usize {
        if work_items <= 1 {
            return 1;
        }
        let host = std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get);
        host.min(self.max_workers.max(1)).min(work_items).max(1)
    }
}

fn parse_env_usize(get: &impl Fn(&str) -> Option<String>, name: &str) -> Option<usize> {
    let raw = get(name)?;
    parse_byte_size_str(&raw).and_then(|v| usize::try_from(v).ok())
}

fn parse_env_u64(get: &impl Fn(&str) -> Option<String>, name: &str) -> Option<u64> {
    let raw = get(name)?;
    parse_byte_size_str(&raw)
}

/// Structural backpressure telemetry snapshot from a [`ByteBudgetGate`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ByteBudgetMetrics {
    pub max_bytes: usize,
    pub current_in_flight_bytes: usize,
    pub peak_in_flight_bytes: usize,
    pub total_acquisitions: u64,
    pub backpressure_waits: u64,
    pub oversized_exclusive_acquisitions: u64,
}

#[derive(Debug)]
struct GateState {
    in_flight_bytes: usize,
    exclusive_active: bool,
    peak_in_flight_bytes: usize,
    total_acquisitions: u64,
    backpressure_waits: u64,
    oversized_exclusive_acquisitions: u64,
}

#[derive(Debug)]
struct GateLane {
    max_bytes: usize,
    state: Mutex<GateState>,
    cv: Condvar,
}

/// Thread-safe byte-bounded backpressure gate with deadlock-free split input/output lanes,
/// exclusive admission for single oversized items, and immediate wakeup on cancellation or abort.
#[derive(Debug, Clone)]
pub struct ByteBudgetGate {
    input: Arc<GateLane>,
    output: Arc<GateLane>,
    total_max_bytes: usize,
}

/// RAII byte reservation returned by [`ByteBudgetGate::acquire`].
#[derive(Debug)]
pub struct ByteBudgetPermit {
    lane: Arc<GateLane>,
    reserved_bytes: usize,
    exclusive: bool,
}

impl ByteBudgetPermit {
    /// Byte reservation currently held by this permit.
    pub const fn reserved_bytes(&self) -> usize {
        self.reserved_bytes
    }

    /// Return `true` when this permit was admitted through the exclusive oversized lane.
    pub const fn is_exclusive(&self) -> bool {
        self.exclusive
    }
}

impl Drop for ByteBudgetPermit {
    fn drop(&mut self) {
        let mut guard = self
            .lane
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.in_flight_bytes = guard.in_flight_bytes.saturating_sub(self.reserved_bytes);
        if self.exclusive {
            guard.exclusive_active = false;
        }
        self.lane.cv.notify_all();
    }
}

impl GateLane {
    fn new(max_bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            max_bytes: max_bytes.max(1),
            state: Mutex::new(GateState {
                in_flight_bytes: 0,
                exclusive_active: false,
                peak_in_flight_bytes: 0,
                total_acquisitions: 0,
                backpressure_waits: 0,
                oversized_exclusive_acquisitions: 0,
            }),
            cv: Condvar::new(),
        })
    }

    fn notify_all(&self) {
        let _guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.cv.notify_all();
    }

    fn acquire(
        lane: &Arc<Self>,
        bytes: usize,
        cancel: Option<&AtomicBool>,
        abort: Option<&AtomicBool>,
    ) -> Result<ByteBudgetPermit, String> {
        let reserve = bytes.max(1);
        let oversized = reserve > lane.max_bytes;
        let mut guard = lane
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut counted_wait = false;

        loop {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err("Ingestion cancelled while waiting for byte budget".into());
            }
            if abort.is_some_and(|a| a.load(Ordering::Relaxed)) {
                return Err("Ingestion aborted while waiting for byte budget".into());
            }
            let can_proceed = if oversized {
                !guard.exclusive_active && guard.in_flight_bytes == 0
            } else {
                !guard.exclusive_active
                    && guard.in_flight_bytes.saturating_add(reserve) <= lane.max_bytes
            };
            if can_proceed {
                guard.in_flight_bytes = guard.in_flight_bytes.saturating_add(reserve);
                if oversized {
                    guard.exclusive_active = true;
                    guard.oversized_exclusive_acquisitions =
                        guard.oversized_exclusive_acquisitions.saturating_add(1);
                }
                if guard.in_flight_bytes > guard.peak_in_flight_bytes {
                    guard.peak_in_flight_bytes = guard.in_flight_bytes;
                }
                guard.total_acquisitions = guard.total_acquisitions.saturating_add(1);
                return Ok(ByteBudgetPermit {
                    lane: Arc::clone(lane),
                    reserved_bytes: reserve,
                    exclusive: oversized,
                });
            }
            if !counted_wait {
                guard.backpressure_waits = guard.backpressure_waits.saturating_add(1);
                counted_wait = true;
            }
            if cancel.is_some() || abort.is_some() {
                let (next_guard, _) = lane
                    .cv
                    .wait_timeout(guard, Duration::from_millis(20))
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard = next_guard;
            } else {
                guard = lane
                    .cv
                    .wait(guard)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
        }
    }
}

impl ByteBudgetGate {
    /// Create a new byte gate enforcing `max_bytes` of concurrent in-flight reservations.
    pub fn new(max_bytes: usize) -> Self {
        let cap = max_bytes.max(1);
        Self {
            input: GateLane::new(cap),
            output: GateLane::new(cap),
            total_max_bytes: cap,
        }
    }

    /// Create a two-lane byte gate whose input and output ceilings sum to total bounded budget,
    /// guaranteeing acyclic deadlock-free backpressure between upstream loaders and downstream
    /// output stages.
    pub fn with_lane_budgets(input_max_bytes: usize, output_max_bytes: usize) -> Self {
        let in_cap = input_max_bytes.max(1);
        let out_cap = output_max_bytes.max(1);
        Self {
            input: GateLane::new(in_cap),
            output: GateLane::new(out_cap),
            total_max_bytes: in_cap.saturating_add(out_cap),
        }
    }

    /// Configured concurrency byte ceiling across input and output lanes.
    pub const fn max_bytes(&self) -> usize {
        self.total_max_bytes
    }

    /// Configured input lane byte ceiling.
    pub fn input_max_bytes(&self) -> usize {
        self.input.max_bytes
    }

    /// Configured output lane byte ceiling.
    pub fn output_max_bytes(&self) -> usize {
        self.output.max_bytes
    }

    /// Wake all blocked waiters across both input and output lanes.
    pub fn notify_all(&self) {
        self.input.notify_all();
        self.output.notify_all();
    }

    /// Capture a structural metrics snapshot of current and peak in-flight usage across lanes.
    pub fn metrics(&self) -> ByteBudgetMetrics {
        let ig = self
            .input
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let og = self
            .output
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ByteBudgetMetrics {
            max_bytes: self.total_max_bytes,
            current_in_flight_bytes: ig.in_flight_bytes.saturating_add(og.in_flight_bytes),
            peak_in_flight_bytes: ig
                .peak_in_flight_bytes
                .saturating_add(og.peak_in_flight_bytes),
            total_acquisitions: ig.total_acquisitions.saturating_add(og.total_acquisitions),
            backpressure_waits: ig.backpressure_waits.saturating_add(og.backpressure_waits),
            oversized_exclusive_acquisitions: ig
                .oversized_exclusive_acquisitions
                .saturating_add(og.oversized_exclusive_acquisitions),
        }
    }

    /// Acquire a byte permit from the input lane, applying backpressure until capacity is ready.
    pub fn acquire(
        &self,
        bytes: usize,
        cancel: Option<&AtomicBool>,
    ) -> Result<ByteBudgetPermit, String> {
        GateLane::acquire(&self.input, bytes, cancel, None)
    }

    /// Acquire a byte permit from the input lane with both external cancellation and local
    /// pipeline abort wakeup.
    pub fn acquire_with_abort(
        &self,
        bytes: usize,
        cancel: Option<&AtomicBool>,
        abort: Option<&AtomicBool>,
    ) -> Result<ByteBudgetPermit, String> {
        GateLane::acquire(&self.input, bytes, cancel, abort)
    }

    /// Acquire a byte permit from the output lane with both external cancellation and local
    /// pipeline abort wakeup.
    pub fn acquire_output_with_abort(
        &self,
        bytes: usize,
        cancel: Option<&AtomicBool>,
        abort: Option<&AtomicBool>,
    ) -> Result<ByteBudgetPermit, String> {
        GateLane::acquire(&self.output, bytes, cancel, abort)
    }

    /// Attempt to acquire a non-oversized byte permit from the output lane without blocking.
    pub fn try_acquire_output(&self, bytes: usize) -> Option<ByteBudgetPermit> {
        let reserve = bytes.max(1);
        if reserve > self.output.max_bytes {
            return None;
        }
        let mut guard = self
            .output
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.exclusive_active
            && guard.in_flight_bytes.saturating_add(reserve) <= self.output.max_bytes
        {
            guard.in_flight_bytes = guard.in_flight_bytes.saturating_add(reserve);
            if guard.in_flight_bytes > guard.peak_in_flight_bytes {
                guard.peak_in_flight_bytes = guard.in_flight_bytes;
            }
            guard.total_acquisitions = guard.total_acquisitions.saturating_add(1);
            return Some(ByteBudgetPermit {
                lane: Arc::clone(&self.output),
                reserved_bytes: reserve,
                exclusive: false,
            });
        }
        None
    }

    /// Acquire a non-blocking output accounting permit strictly for a head-of-line item that is
    /// being delivered immediately to unblock ordered draining without head-of-line deadlock.
    pub fn acquire_output_head_of_line(&self, bytes: usize) -> ByteBudgetPermit {
        let reserve = bytes.max(1);
        let mut guard = self
            .output
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.in_flight_bytes = guard.in_flight_bytes.saturating_add(reserve);
        if reserve > self.output.max_bytes {
            guard.oversized_exclusive_acquisitions =
                guard.oversized_exclusive_acquisitions.saturating_add(1);
        }
        if guard.in_flight_bytes > guard.peak_in_flight_bytes {
            guard.peak_in_flight_bytes = guard.in_flight_bytes;
        }
        guard.total_acquisitions = guard.total_acquisitions.saturating_add(1);
        ByteBudgetPermit {
            lane: Arc::clone(&self.output),
            reserved_bytes: reserve,
            exclusive: false,
        }
    }

    /// Record a backpressure wait observed on the output lane by a bounded ordered consumer queue.
    pub fn record_output_backpressure_wait(&self) {
        let mut guard = self
            .output
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.backpressure_waits = guard.backpressure_waits.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn host_profiles_match_locked_v1_ceilings() {
        let p8 = IngestBudgetConfig::for_profile(IngestHostProfile::Budget8Gib);
        let p16 = IngestBudgetConfig::for_profile(IngestHostProfile::Standard16Gib);
        let p32 = IngestBudgetConfig::for_profile(IngestHostProfile::Workstation32PlusGib);
        assert_eq!(p8.peak_ceiling_bytes, 1536 * MIB_U64);
        assert_eq!(p16.peak_ceiling_bytes, 3072 * MIB_U64);
        assert_eq!(p32.peak_ceiling_bytes, 6144 * MIB_U64);
        assert_eq!(p8.max_concurrent_fresh_imports, 1);
        assert_eq!(p16.max_concurrent_fresh_imports, 1);
        assert_eq!(p32.max_concurrent_fresh_imports, 2);
        assert!(p8.max_inflight_bytes < p16.max_inflight_bytes);
        assert!(p16.max_inflight_bytes < p32.max_inflight_bytes);
    }

    #[test]
    fn byte_budget_gate_enforces_backpressure_and_exclusive_oversized_admission() {
        let gate = ByteBudgetGate::new(1024);
        let p1 = gate.acquire(700, None).unwrap();
        let gate2 = gate.clone();
        let handle = thread::spawn(move || {
            let p2 = gate2.acquire(700, None).unwrap();
            assert!(!p2.is_exclusive());
            drop(p2);
        });
        thread::sleep(Duration::from_millis(30));
        assert!(gate.metrics().backpressure_waits >= 1);
        assert_eq!(gate.metrics().current_in_flight_bytes, 700);
        drop(p1);
        handle.join().unwrap();
        assert_eq!(gate.metrics().current_in_flight_bytes, 0);
        assert!(gate.metrics().peak_in_flight_bytes <= 1024);

        let oversized = gate.acquire(4096, None).unwrap();
        assert!(oversized.is_exclusive());
        assert_eq!(gate.metrics().oversized_exclusive_acquisitions, 1);
        drop(oversized);
        assert_eq!(gate.metrics().current_in_flight_bytes, 0);
    }

    #[test]
    fn byte_budget_gate_wakes_on_cancellation() {
        let gate = ByteBudgetGate::new(1024);
        let _held = gate.acquire(1024, None).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = Arc::clone(&cancel);
        let gate_bg = gate.clone();
        let handle = thread::spawn(move || gate_bg.acquire(512, Some(&cancel_bg)));
        thread::sleep(Duration::from_millis(25));
        cancel.store(true, Ordering::Relaxed);
        gate.notify_all();
        let err = handle.join().unwrap().unwrap_err();
        assert!(err.contains("cancelled"));
    }

    #[test]
    fn split_input_output_lanes_prevent_pipeline_deadlock_and_wake_on_abort() {
        let gate = ByteBudgetGate::with_lane_budgets(512, 1024);
        let held_input = gate.acquire_with_abort(512, None, None).unwrap();
        let oversized_output = gate
            .acquire_output_with_abort(4096, None, None)
            .expect("oversized output lane must not deadlock while input lane is full");
        assert!(oversized_output.is_exclusive());
        assert_eq!(gate.metrics().max_bytes, 1536);
        assert_eq!(gate.metrics().current_in_flight_bytes, 512 + 4096);

        let abort = Arc::new(AtomicBool::new(false));
        let abort_bg = Arc::clone(&abort);
        let gate_bg = gate.clone();
        let waiter = thread::spawn(move || gate_bg.acquire_with_abort(256, None, Some(&abort_bg)));
        thread::sleep(Duration::from_millis(25));
        abort.store(true, Ordering::Relaxed);
        gate.notify_all();
        let err = waiter.join().unwrap().unwrap_err();
        assert!(err.contains("aborted"));

        drop(oversized_output);
        drop(held_input);
        assert_eq!(gate.metrics().current_in_flight_bytes, 0);
    }

    #[test]
    fn output_lane_try_acquire_and_head_of_line_account_and_release_cleanly() {
        let gate = ByteBudgetGate::with_lane_budgets(512, 1024);
        assert_eq!(gate.input_max_bytes(), 512);
        assert_eq!(gate.output_max_bytes(), 1024);

        let p1 = gate.try_acquire_output(600).expect("600 fits in 1024");
        assert!(gate.try_acquire_output(600).is_none());
        gate.record_output_backpressure_wait();
        assert_eq!(gate.metrics().backpressure_waits, 1);

        let hol = gate.acquire_output_head_of_line(2048);
        assert_eq!(gate.metrics().oversized_exclusive_acquisitions, 1);
        assert_eq!(gate.metrics().current_in_flight_bytes, 600 + 2048);
        drop(hol);
        drop(p1);
        assert_eq!(gate.metrics().current_in_flight_bytes, 0);
    }
}
