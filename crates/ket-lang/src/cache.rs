//! Content-addressed verification cache keyed by verifier fingerprint, witness/suite hash,
//! transitive dependency subgraph Merkle digest, and config/asset digest.
//!
//! Stores both positive verdicts and negative diagnostics in a non-authoritative, bounded
//! LRU local store under `.ket/cache/` (or in-memory for standalone benchmarks/tests).
//! Strictly excludes non-deterministic tiers, external-network effects (`EffectNet`),
//! transient infrastructure errors/timeouts, and Loop-2 probes.

use crate::python::python_interpreter_in;
use crate::registry::LanguageAdapter;
use crate::sandbox::SandboxPolicy;
use crate::suites::{standalone_test, CaseOutcome, Runner, SuiteReport, SuiteReportError};
use crate::verification::resolve_project_dir;
use crate::warm::resolve_typescript_module_for_graph;
use hmac::{Hmac, Mac};
use ket_core::{
    extract_template_refs, CheckDeterminismClass, EdgeKind, EvidenceReason, MerkleValue, NodeId,
    NodeKind, SemanticGraph, SemanticNode, Witness, WitnessResult,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const CACHE_SCHEMA_VERSION: u32 = 2;
const MAC_KEY_FILE: &str = ".mac.key";
const SANDBOX_TIER_TAG: &str = "ket-sandbox-scrubbed-v1";
const SMALL_FILE_HASH_THRESHOLD: u64 = 2 * 1024 * 1024;
const SMALL_CONFIG_DIRECT_READ_THRESHOLD: u64 = 64 * 1024;
const MAX_EXTRA_READ_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_EXTRA_READ_DIR_FILES: usize = 1_024;
const MAX_EXTRA_READ_DIR_BYTES: u64 = 32 * 1024 * 1024;
const MAX_PROJECT_SCAN_FILES: usize = 2_048;
const MAX_PROJECT_SCAN_BYTES: u64 = 32 * 1024 * 1024;

/// Explicit policy controlling whether bounded seeded non-deterministic checks may reuse evidence.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NonDeterminismPolicy {
    /// Allow reuse only for explicitly seeded bounded checks opted in via `allowCache: true`
    /// within their bounded TTL; strictly forbid unseeded, `EffectNet`, and Loop-2 reuse.
    #[default]
    AllowSeededBounded,
    /// Strictly forbid reusing any non-deterministic or seeded check even when `allowCache` is set.
    DisallowAll,
}

impl NonDeterminismPolicy {
    /// Returns `true` when this value equals the default policy.
    pub const fn is_default(&self) -> bool {
        matches!(self, Self::AllowSeededBounded)
    }

    /// Stable canonical tag mixed into verification fingerprints.
    pub const fn tag(self) -> &'static str {
        match self {
            Self::AllowSeededBounded => "allow_seeded_bounded",
            Self::DisallowAll => "disallow_all",
        }
    }
}

/// Default maximum disk/memory cache budget (64 MiB).
pub const DEFAULT_CACHE_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// Default maximum number of cached entries before LRU eviction.
pub const DEFAULT_CACHE_MAX_ENTRIES: usize = 4_096;
/// Default bounded TTL (seconds) for seed-keyed verification entries.
pub const DEFAULT_SEEDED_TTL_SECS: u64 = 3_600;

/// Determinism and sandbox tier governing whether and how a verification entry may be cached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "tier", rename_all = "snake_case")]
pub enum DeterminismTier {
    /// Deterministic static typecheck or syntax check (cached by default).
    DeterministicTypecheck,
    /// Sandboxed local unit witness or selected test suite without network effects (cached by default).
    DeterministicUnit,
    /// Seed-keyed verification with bounded TTL.
    SeededBounded { seed: u64 },
    /// Non-deterministic, unsandboxed, or external-network verification (never cached).
    NonDeterministic,
}

impl DeterminismTier {
    /// Returns `true` when this tier is permitted to read from and write to the verification cache.
    pub const fn is_cacheable(self) -> bool {
        !matches!(self, Self::NonDeterministic)
    }

    /// Stable canonical tag included in `verifier_fingerprint`.
    pub fn tag(self) -> String {
        match self {
            Self::DeterministicTypecheck => "deterministic_typecheck".to_owned(),
            Self::DeterministicUnit => "deterministic_unit".to_owned(),
            Self::SeededBounded { seed } => format!("seeded_bounded:{seed}"),
            Self::NonDeterministic => "non_deterministic".to_owned(),
        }
    }
}

/// Configuration for the bounded local verification cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationCacheConfig {
    pub max_bytes: u64,
    pub max_entries: usize,
    pub default_ttl_secs: Option<u64>,
    pub seeded_ttl_secs: u64,
    pub enabled: bool,
    #[serde(default)]
    pub non_determinism_policy: NonDeterminismPolicy,
}

impl Default for VerificationCacheConfig {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_CACHE_MAX_BYTES,
            max_entries: DEFAULT_CACHE_MAX_ENTRIES,
            default_ttl_secs: None,
            seeded_ttl_secs: DEFAULT_SEEDED_TTL_SECS,
            enabled: true,
            non_determinism_policy: NonDeterminismPolicy::default(),
        }
    }
}

/// Deterministic four-part content-addressed key for verification cache entries.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationCacheKey {
    pub verifier_fingerprint: String,
    pub witness_or_suite_hash: String,
    pub transitive_subgraph_digest: String,
    pub config_and_asset_digest: String,
}

impl VerificationCacheKey {
    /// Compute the canonical SHA-256 hex address of this four-part key.
    pub fn digest_hex(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"ket-vcache-key-v1:");
        feed_str(&mut h, &self.verifier_fingerprint);
        feed_str(&mut h, &self.witness_or_suite_hash);
        feed_str(&mut h, &self.transitive_subgraph_digest);
        feed_str(&mut h, &self.config_and_asset_digest);
        hex::encode(h.finalize())
    }
}

/// Cached positive or negative verification payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CachedVerificationPayload {
    Typecheck {
        type_errors: Vec<String>,
    },
    InlineWitness {
        result: WitnessResult,
    },
    SuiteWitness {
        result: WitnessResult,
    },
    SuitePerCaseReport {
        report: Result<SuiteReport, SuiteReportError>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        telemetry: Option<ket_core::SandboxTelemetry>,
    },
    FullVerification {
        ok: bool,
        type_errors: Vec<String>,
        witness_results: Vec<WitnessResult>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sandbox: Option<ket_core::SandboxTelemetry>,
    },
}

impl CachedVerificationPayload {
    /// Returns `true` if this payload represents a passing verdict.
    pub fn is_positive(&self) -> bool {
        match self {
            Self::Typecheck { type_errors } => type_errors.is_empty(),
            Self::InlineWitness { result } | Self::SuiteWitness { result } => result.passed,
            Self::SuitePerCaseReport { report, .. } => report.as_ref().is_ok_and(|rep| {
                rep.suite_errors.is_empty()
                    && rep
                        .cases
                        .iter()
                        .all(|c| matches!(c.outcome, CaseOutcome::Passed | CaseOutcome::Skipped))
            }),
            Self::FullVerification {
                ok,
                type_errors,
                witness_results,
                ..
            } => *ok && type_errors.is_empty() && witness_results.iter().all(|w| w.passed),
        }
    }

    /// Returns `false` for transient infrastructure failures (timeouts, missing executables,
    /// spawn errors) or unsandboxed/network-enabled executions so they are never persisted
    /// into the cache.
    pub fn is_cacheable_outcome(&self) -> bool {
        match self {
            Self::Typecheck { type_errors } => {
                !type_errors.iter().any(|e| is_transient_error(e))
            }
            Self::InlineWitness { result } | Self::SuiteWitness { result } => {
                result.sandbox.as_ref().is_none_or(is_cacheable_telemetry)
                    && (result.passed
                        || !result
                            .error
                            .as_deref()
                            .is_some_and(is_transient_error))
            }
            Self::SuitePerCaseReport { report, telemetry } => {
                if !telemetry.as_ref().is_none_or(is_cacheable_telemetry) {
                    return false;
                }
                match report {
                    Ok(rep) => !rep
                        .cases
                        .iter()
                        .any(|c| c.outcome == CaseOutcome::TimedOut),
                    Err(SuiteReportError::CollectionFailure(_)) => true,
                    Err(_) => false,
                }
            }
            Self::FullVerification {
                type_errors,
                witness_results,
                sandbox,
                ..
            } => {
                sandbox.as_ref().is_none_or(is_cacheable_telemetry)
                    && !type_errors.iter().any(|e| is_transient_error(e))
                    && !witness_results.iter().any(|w| {
                        !w.sandbox.as_ref().is_none_or(is_cacheable_telemetry)
                            || (!w.passed && w.error.as_deref().is_some_and(is_transient_error))
                    })
            }
        }
    }
}

/// Returns `true` when `policy` is safe for verification cache reads and writes.
///
/// Requires deterministic full OS sandboxing (network, filesystem, and resource isolation)
/// and no decrypted secrets or confidential modules that mandate cache bypass.
pub const fn sandbox_policy_is_cacheable(policy: &SandboxPolicy) -> bool {
    !policy.unsafe_allow_unsandboxed
        && !policy.allow_network
        && policy.require_network_isolation
        && policy.require_filesystem_isolation
        && policy.require_resource_limits
        && !policy.force_unavailable_for_test
        && !policy.bypass_verification_cache
        && policy.secret_redaction_values.is_empty()
        && policy.opaque_redaction_identifiers.is_empty()
}

/// Explain why `policy` forbids reading or writing shared verification cache entries, or return
/// `None` when the policy is cacheable.
pub const fn sandbox_policy_bypass_reason(
    policy: &SandboxPolicy,
) -> Option<(CheckDeterminismClass, EvidenceReason)> {
    if !policy.secret_redaction_values.is_empty() || !policy.opaque_redaction_identifiers.is_empty()
    {
        return Some((
            CheckDeterminismClass::EnvironmentDependent,
            EvidenceReason::ConfidentialOrSecretBypass,
        ));
    }
    if policy.bypass_verification_cache {
        return Some((
            CheckDeterminismClass::EnvironmentDependent,
            EvidenceReason::FreshBypass,
        ));
    }
    if policy.allow_network {
        return Some((
            CheckDeterminismClass::NonDeterministic,
            EvidenceReason::MutableExternalInput,
        ));
    }
    if policy.unsafe_allow_unsandboxed
        || !policy.require_network_isolation
        || !policy.require_filesystem_isolation
        || !policy.require_resource_limits
        || policy.force_unavailable_for_test
    {
        return Some((
            CheckDeterminismClass::NonDeterministic,
            EvidenceReason::PolicyChanged,
        ));
    }
    None
}

/// Deterministic canonical fingerprint of a [`SandboxPolicy`]'s numeric ceilings, isolation flags,
/// and scrubbed non-secret extra environment bindings.
///
/// Mixed into [`VerificationCacheKey::verifier_fingerprint`] so tightening machine or workspace
/// sandbox caps (memory, processes, CPU, output, timeout, isolation) automatically invalidates
/// prior cached verdicts.
pub fn sandbox_policy_fingerprint(policy: &SandboxPolicy) -> String {
    let base = format!(
        "sandbox:mem={}:proc={}:cpu={}:out={}:timeout_ms={}:iso={}{}{}",
        policy.max_memory_bytes,
        policy.max_processes,
        policy.max_cpu_secs,
        policy.max_output_bytes,
        policy.timeout.as_millis(),
        u8::from(policy.require_network_isolation),
        u8::from(policy.require_filesystem_isolation),
        u8::from(policy.require_resource_limits),
    );
    if policy.extra_env.is_empty() || policy.has_redactions() {
        return base;
    }
    let mut env_pairs: Vec<(&str, &str)> = policy
        .extra_env
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    env_pairs.sort_unstable();
    let mut h = Sha256::new();
    h.update(b"ket-sandbox-extra-env-v1:");
    for (k, v) in env_pairs {
        feed_str(&mut h, k);
        feed_str(&mut h, v);
    }
    format!("{base}:env={}", hex::encode(h.finalize()))
}

/// Detailed result of a [`VerificationCache::get_detailed`] lookup distinguishing misses,
/// expired TTLs, tampered/corrupt entries, and policy bypasses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheLookupResult {
    Hit(Box<CachedVerificationPayload>),
    Miss,
    Expired,
    Corrupt,
    Bypassed(EvidenceReason),
}

/// Inspect a subgraph for non-deterministic or mutable external effects/tags that forbid reuse.
pub fn subgraph_nondeterminism_reason(
    graph: &SemanticGraph,
    node_ids: &BTreeSet<NodeId>,
) -> Option<(CheckDeterminismClass, EvidenceReason)> {
    for id in node_ids {
        let Some(node) = graph.get_node(id) else {
            continue;
        };
        if let Some(reason) = node_nondeterminism_reason(node) {
            return Some(reason);
        }
    }
    None
}

/// Inspect an entire [`SemanticGraph`] for non-deterministic or mutable external effects/tags.
pub fn graph_nondeterminism_reason(
    graph: &SemanticGraph,
) -> Option<(CheckDeterminismClass, EvidenceReason)> {
    for node in graph.nodes.values() {
        if let Some(reason) = node_nondeterminism_reason(node) {
            return Some(reason);
        }
    }
    None
}

fn node_nondeterminism_reason(
    node: &SemanticNode,
) -> Option<(CheckDeterminismClass, EvidenceReason)> {
    for edge in &node.edges {
        match edge.kind {
            EdgeKind::EffectNet => {
                return Some((
                    CheckDeterminismClass::NonDeterministic,
                    EvidenceReason::NonDeterministicCheck,
                ));
            }
            EdgeKind::EffectDb | EdgeKind::EffectFs | EdgeKind::EffectEnv => {
                return Some((
                    CheckDeterminismClass::NonDeterministic,
                    EvidenceReason::MutableExternalInput,
                ));
            }
            _ => {}
        }
    }
    for tag in &node.contract.behavior_tags {
        let lower = tag.trim().to_ascii_lowercase();
        match lower.as_str() {
            "non_deterministic" | "nondeterministic" | "flaky" | "time_dependent" => {
                return Some((
                    CheckDeterminismClass::NonDeterministic,
                    EvidenceReason::NonDeterministicCheck,
                ));
            }
            "mutable_external_input" | "external_state" => {
                return Some((
                    CheckDeterminismClass::NonDeterministic,
                    EvidenceReason::MutableExternalInput,
                ));
            }
            "unknown_input" | "uncertain_input" => {
                return Some((
                    CheckDeterminismClass::EnvironmentDependent,
                    EvidenceReason::UnknownInput,
                ));
            }
            _ => {}
        }
    }
    None
}

fn is_cacheable_telemetry(telemetry: &ket_core::SandboxTelemetry) -> bool {
    telemetry.enforced
        && telemetry.network_isolated
        && !telemetry.unsafe_unsandboxed
        && !telemetry.allow_network
        && !telemetry.violations.iter().any(|v| {
            matches!(
                v,
                ket_core::SandboxViolationKind::SandboxUnavailable
                    | ket_core::SandboxViolationKind::TimeoutExceeded
            )
        })
}

fn is_transient_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("timed out")
        || lower.contains("unavailable (fail-closed)")
        || lower.contains("incomplete verification (fail-closed)")
        || lower.contains("failed to invoke")
        || lower.contains("cannot run ")
        || lower.contains("interpreter unavailable")
        || lower.contains("compiler unavailable")
}

/// Runtime observability metrics for [`VerificationCache`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationCacheStats {
    pub hits: u64,
    pub positive_hits: u64,
    pub negative_hits: u64,
    pub misses: u64,
    pub bypassed_non_deterministic: u64,
    pub evictions: u64,
    pub corrupt_entries_ignored: u64,
    pub stored_entries: usize,
    pub stored_bytes: u64,
}

/// Non-fatal health report returned by [`inspect_cache_dir`] for `ket fsck`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CacheInspection {
    pub present: bool,
    pub valid_entries: usize,
    pub corrupt_entries: usize,
    pub pruned_entries: usize,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CacheDiskEntry {
    schema_version: u32,
    key_digest: String,
    key: VerificationCacheKey,
    tier: DeterminismTier,
    created_at_unix: u64,
    last_accessed_unix: u64,
    access_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at_unix: Option<u64>,
    payload: CachedVerificationPayload,
    entry_mac: String,
}

#[derive(Debug, Clone)]
struct IndexMeta {
    size_bytes: u64,
    last_accessed_unix: u64,
    access_seq: u64,
    expires_at_unix: Option<u64>,
    path: Option<PathBuf>,
    in_memory: Option<CacheDiskEntry>,
}

#[derive(Debug)]
struct CacheInner {
    dir: Option<PathBuf>,
    mac_key: Option<[u8; 32]>,
    config: VerificationCacheConfig,
    fingerprint_salt: Option<String>,
    policy_salt: Option<String>,
    workspace_policy_salt: Option<String>,
    clock_override: Option<u64>,
    seq: u64,
    total_bytes: u64,
    entries: BTreeMap<String, IndexMeta>,
    stats: VerificationCacheStats,
}

/// Thread-safe, cloneable handle to a bounded local verification cache.
#[derive(Debug, Clone)]
pub struct VerificationCache {
    inner: Arc<Mutex<CacheInner>>,
}

impl Default for VerificationCache {
    fn default() -> Self {
        Self::in_memory(VerificationCacheConfig::default())
    }
}

impl VerificationCache {
    /// Open a disk-backed verification cache rooted at `dir` (typically `.ket/cache`).
    ///
    /// Lazily creates `dir` on first write and gracefully ignores missing or corrupt files.
    pub fn open(dir: impl AsRef<Path>, config: VerificationCacheConfig) -> Self {
        let dir = dir.as_ref().to_path_buf();
        let mac_key = match load_mac_key(&dir) {
            MacKeyLoad::Valid(k) => Some(k),
            MacKeyLoad::Missing | MacKeyLoad::Invalid => None,
        };
        let mut inner = CacheInner {
            dir: Some(dir.clone()),
            mac_key,
            config,
            fingerprint_salt: None,
            policy_salt: None,
            workspace_policy_salt: None,
            clock_override: None,
            seq: 0,
            total_bytes: 0,
            entries: BTreeMap::new(),
            stats: VerificationCacheStats::default(),
        };
        inner.load_index_from_disk(&dir);
        Self {
            inner: Arc::new(Mutex::new(inner)),
        }
    }

    /// Create an in-memory bounded verification cache (used for tests and benchmarks).
    pub fn in_memory(config: VerificationCacheConfig) -> Self {
        Self {
            inner: Arc::new(Mutex::new(CacheInner {
                dir: None,
                mac_key: generate_random_mac_key().ok(),
                config,
                fingerprint_salt: None,
                policy_salt: None,
                workspace_policy_salt: None,
                clock_override: None,
                seq: 0,
                total_bytes: 0,
                entries: BTreeMap::new(),
                stats: VerificationCacheStats::default(),
            })),
        }
    }

    /// Optional on-disk root directory of this cache.
    pub fn dir(&self) -> Option<PathBuf> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.dir.clone()
    }

    /// Return the active cache configuration.
    pub fn config(&self) -> VerificationCacheConfig {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.config.clone()
    }

    /// Update the cache configuration and enforce bounds immediately.
    pub fn set_config(&self, config: VerificationCacheConfig) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.config = config;
        guard.evict_if_needed();
    }

    /// Set an optional verifier fingerprint salt (e.g. for policy rotation or tests).
    pub fn set_fingerprint_salt(&self, salt: Option<String>) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.fingerprint_salt = salt;
    }

    /// Read the active verifier fingerprint salt, if any.
    pub fn fingerprint_salt(&self) -> Option<String> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.fingerprint_salt.clone()
    }

    /// Set the workspace sandbox policy fingerprint salt used by policy-less cache probes.
    pub fn set_policy_salt(&self, salt: Option<String>) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.policy_salt = salt;
    }

    /// Set an additional workspace verification policy salt (test policy, dependency config,
    /// plugin pins, non-determinism policy) bound into every cache key.
    pub fn set_workspace_policy_salt(&self, salt: Option<String>) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.workspace_policy_salt = salt;
    }

    /// Return the active non-determinism reuse policy.
    pub fn non_determinism_policy(&self) -> NonDeterminismPolicy {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.config.non_determinism_policy
    }

    /// Update the non-determinism reuse policy.
    pub fn set_non_determinism_policy(&self, policy: NonDeterminismPolicy) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.config.non_determinism_policy = policy;
    }

    /// Return the combined verifier salt for `policy`, binding cache keys to sandbox ceilings,
    /// workspace verification policy, and non-determinism policy.
    pub fn effective_salt_for_policy(&self, policy: &SandboxPolicy) -> String {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let policy_fp = sandbox_policy_fingerprint(policy);
        compose_effective_salt(
            guard.fingerprint_salt.as_deref(),
            &policy_fp,
            guard.workspace_policy_salt.as_deref(),
            guard.config.non_determinism_policy,
        )
    }

    /// Return the combined verifier salt for policy-less cache clean probes, honoring
    /// [`Self::set_policy_salt`] and [`Self::set_workspace_policy_salt`].
    pub fn effective_salt_for_default_policy(&self) -> String {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let policy_fp = guard
            .policy_salt
            .clone()
            .unwrap_or_else(|| sandbox_policy_fingerprint(&SandboxPolicy::default()));
        compose_effective_salt(
            guard.fingerprint_salt.as_deref(),
            &policy_fp,
            guard.workspace_policy_salt.as_deref(),
            guard.config.non_determinism_policy,
        )
    }

    /// Override the wall-clock Unix timestamp (seconds) used for TTL checks (for deterministic tests).
    pub fn set_clock_override(&self, now_unix: Option<u64>) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clock_override = now_unix;
    }

    /// Snapshot current cache hit/miss/eviction/size statistics.
    pub fn stats(&self) -> VerificationCacheStats {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut s = guard.stats.clone();
        s.stored_entries = guard.entries.len();
        s.stored_bytes = guard.total_bytes;
        s
    }

    /// Record a cache bypass caused by a non-deterministic tier or external-network effect.
    pub fn record_bypass(&self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.stats.bypassed_non_deterministic += 1;
    }

    /// Remove all entries from memory and from the backing `.ket/cache/v1` directory.
    pub fn clear(&self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.entries.clear();
        guard.total_bytes = 0;
        if let Some(dir) = &guard.dir {
            let _ = fs::remove_dir_all(dir.join("v1"));
            let _ = fs::remove_file(dir.join(MAC_KEY_FILE));
            guard.mac_key = None;
        }
    }

    /// Look up a cached verification payload for `(key, tier)`.
    ///
    /// Corrupt, mismatched, expired, unauthenticated, or deleted disk entries are treated
    /// cleanly as cache misses (fail-closed).
    pub fn get(
        &self,
        key: &VerificationCacheKey,
        tier: DeterminismTier,
    ) -> Option<CachedVerificationPayload> {
        match self.get_detailed(key, tier) {
            CacheLookupResult::Hit(payload) => Some(*payload),
            CacheLookupResult::Miss
            | CacheLookupResult::Expired
            | CacheLookupResult::Corrupt
            | CacheLookupResult::Bypassed(_) => None,
        }
    }

    /// Look up a cached verification payload for `(key, tier)` and return the exact lookup
    /// disposition (`Hit`, `Miss`, `Expired`, `Corrupt`, or `Bypassed`).
    pub fn get_detailed(
        &self,
        key: &VerificationCacheKey,
        tier: DeterminismTier,
    ) -> CacheLookupResult {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.config.enabled || guard.config.max_bytes == 0 || guard.config.max_entries == 0 {
            return CacheLookupResult::Bypassed(EvidenceReason::CacheDisabled);
        }
        if !tier.is_cacheable() {
            guard.stats.bypassed_non_deterministic += 1;
            return CacheLookupResult::Bypassed(EvidenceReason::NonDeterministicCheck);
        }
        if matches!(tier, DeterminismTier::SeededBounded { .. })
            && guard.config.non_determinism_policy == NonDeterminismPolicy::DisallowAll
        {
            guard.stats.bypassed_non_deterministic += 1;
            return CacheLookupResult::Bypassed(
                EvidenceReason::PolicyDisallowsNonDeterministicReuse,
            );
        }
        let digest = key.digest_hex();
        let now = guard.now_unix();

        let disk_root = guard.dir.clone();
        let entry = if let Some(ref root) = disk_root {
            let path = entry_path(root, &digest);
            let active_key = match load_mac_key(root) {
                MacKeyLoad::Valid(k) => {
                    guard.mac_key = Some(k);
                    Some(k)
                }
                MacKeyLoad::Missing | MacKeyLoad::Invalid => {
                    guard.mac_key = None;
                    None
                }
            };
            let outcome = if let Some(ref mac_key) = active_key {
                read_and_validate_disk_entry(&path, &digest, key, tier, mac_key)
            } else if path.exists() || is_symlink_path(&path) {
                DiskReadOutcome::Corrupt
            } else {
                DiskReadOutcome::Missing
            };
            match outcome {
                DiskReadOutcome::Valid(entry, size_bytes) => {
                    if entry.expires_at_unix.is_some_and(|exp| now >= exp) {
                        let _ = fs::remove_file(&path);
                        guard.remove_index_entry(&digest);
                        guard.stats.misses += 1;
                        return CacheLookupResult::Expired;
                    }
                    guard.seq += 1;
                    let seq = guard.seq;
                    guard.upsert_index_meta(
                        digest,
                        IndexMeta {
                            size_bytes,
                            last_accessed_unix: now,
                            access_seq: seq,
                            expires_at_unix: entry.expires_at_unix,
                            path: Some(path.clone()),
                            in_memory: None,
                        },
                    );
                    touch_mtime(&path);
                    *entry
                }
                DiskReadOutcome::Missing => {
                    guard.remove_index_entry(&digest);
                    guard.stats.misses += 1;
                    return CacheLookupResult::Miss;
                }
                DiskReadOutcome::Corrupt => {
                    let _ = fs::remove_file(&path);
                    guard.remove_index_entry(&digest);
                    guard.stats.corrupt_entries_ignored += 1;
                    guard.stats.misses += 1;
                    return CacheLookupResult::Corrupt;
                }
            }
        } else {
            let Some(mac_key) = guard.mac_key else {
                guard.stats.misses += 1;
                return CacheLookupResult::Miss;
            };
            let Some(meta) = guard.entries.get(&digest).cloned() else {
                guard.stats.misses += 1;
                return CacheLookupResult::Miss;
            };
            if meta.expires_at_unix.is_some_and(|exp| now >= exp) {
                guard.remove_index_entry(&digest);
                guard.stats.misses += 1;
                return CacheLookupResult::Expired;
            }
            let Some(entry) = meta.in_memory else {
                guard.remove_index_entry(&digest);
                guard.stats.misses += 1;
                return CacheLookupResult::Miss;
            };
            if entry.schema_version != CACHE_SCHEMA_VERSION
                || entry.key != *key
                || entry.tier != tier
                || !verify_entry_mac(&mac_key, &entry)
            {
                guard.remove_index_entry(&digest);
                guard.stats.corrupt_entries_ignored += 1;
                guard.stats.misses += 1;
                return CacheLookupResult::Corrupt;
            }
            guard.seq += 1;
            let seq = guard.seq;
            if let Some(m) = guard.entries.get_mut(&digest) {
                m.last_accessed_unix = now;
                m.access_seq = seq;
            }
            entry
        };

        guard.stats.hits += 1;
        if entry.payload.is_positive() {
            guard.stats.positive_hits += 1;
        } else {
            guard.stats.negative_hits += 1;
        }
        CacheLookupResult::Hit(Box::new(entry.payload))
    }

    /// Store a deterministic verification payload under `(key, tier)` and enforce LRU bounds.
    pub fn put(
        &self,
        key: &VerificationCacheKey,
        tier: DeterminismTier,
        payload: CachedVerificationPayload,
    ) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.config.enabled || !tier.is_cacheable() || !payload.is_cacheable_outcome() {
            return;
        }
        if matches!(tier, DeterminismTier::SeededBounded { .. })
            && guard.config.non_determinism_policy == NonDeterminismPolicy::DisallowAll
        {
            return;
        }
        let mac_key = if let Some(root) = guard.dir.clone() {
            if is_symlink_path(&root) {
                return;
            }
            let Ok(k) = ensure_mac_key(&root) else {
                return;
            };
            guard.mac_key = Some(k);
            k
        } else if let Some(k) = guard.mac_key {
            k
        } else {
            let Ok(k) = generate_random_mac_key() else {
                return;
            };
            guard.mac_key = Some(k);
            k
        };
        let digest = key.digest_hex();
        let now = guard.now_unix();
        guard.seq += 1;
        let seq = guard.seq;
        let expires_at_unix = match tier {
            DeterminismTier::SeededBounded { .. } => {
                Some(now.saturating_add(guard.config.seeded_ttl_secs))
            }
            DeterminismTier::DeterministicTypecheck | DeterminismTier::DeterministicUnit => guard
                .config
                .default_ttl_secs
                .map(|ttl| now.saturating_add(ttl)),
            DeterminismTier::NonDeterministic => return,
        };
        let mut entry = CacheDiskEntry {
            schema_version: CACHE_SCHEMA_VERSION,
            key_digest: digest.clone(),
            key: key.clone(),
            tier,
            created_at_unix: now,
            last_accessed_unix: now,
            access_seq: seq,
            expires_at_unix,
            payload,
            entry_mac: String::new(),
        };
        let Ok(entry_mac) = compute_entry_mac(&mac_key, &entry) else {
            return;
        };
        entry.entry_mac = entry_mac;
        let Ok(bytes) = serde_json::to_vec(&entry) else {
            return;
        };
        let size_bytes = bytes.len() as u64;
        if guard.config.max_entries == 0 || size_bytes > guard.config.max_bytes {
            return;
        }

        if let Some(root) = guard.dir.clone() {
            if is_symlink_path(&root) {
                return;
            }
            let path = entry_path(&root, &digest);
            if write_cache_file_atomic(&path, &bytes).is_err() {
                return;
            }
            guard.upsert_index_meta(
                digest,
                IndexMeta {
                    size_bytes,
                    last_accessed_unix: now,
                    access_seq: seq,
                    expires_at_unix,
                    path: Some(path),
                    in_memory: None,
                },
            );
        } else {
            guard.upsert_index_meta(
                digest,
                IndexMeta {
                    size_bytes,
                    last_accessed_unix: now,
                    access_seq: seq,
                    expires_at_unix,
                    path: None,
                    in_memory: Some(entry),
                },
            );
        }

        guard.evict_if_needed();
    }

    /// Return `true` when `key` currently has a valid positive entry in the cache without
    /// modifying hit/miss counters.
    pub fn has_positive_entry(
        &self,
        key: &VerificationCacheKey,
        tier: DeterminismTier,
    ) -> bool {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.config.enabled || !tier.is_cacheable() {
            return false;
        }
        let digest = key.digest_hex();
        let now = guard.now_unix();
        if let Some(root) = &guard.dir {
            let MacKeyLoad::Valid(mac_key) = load_mac_key(root) else {
                return false;
            };
            let path = entry_path(root, &digest);
            match read_and_validate_disk_entry(&path, &digest, key, tier, &mac_key) {
                DiskReadOutcome::Valid(entry, _) => {
                    entry.expires_at_unix.is_none_or(|exp| now < exp)
                        && entry.payload.is_positive()
                }
                _ => false,
            }
        } else {
            let Some(mac_key) = guard.mac_key else {
                return false;
            };
            guard.entries.get(&digest).is_some_and(|meta| {
                meta.expires_at_unix.is_none_or(|exp| now < exp)
                    && meta.in_memory.as_ref().is_some_and(|entry| {
                        entry.schema_version == CACHE_SCHEMA_VERSION
                            && entry.key == *key
                            && entry.tier == tier
                            && verify_entry_mac(&mac_key, entry)
                            && entry.payload.is_positive()
                    })
            })
        }
    }
}

impl CacheInner {
    fn now_unix(&self) -> u64 {
        self.clock_override.unwrap_or_else(current_unix_secs)
    }

    fn load_index_from_disk(&mut self, root: &Path) {
        if is_symlink_path(root) {
            return;
        }
        let v1 = root.join("v1");
        if is_symlink_path(&v1) || !v1.is_dir() {
            return;
        }
        let Ok(shards) = fs::read_dir(&v1) else {
            return;
        };
        let now = self.now_unix();
        for shard_entry in shards.flatten() {
            let shard = shard_entry.path();
            if is_symlink_path(&shard) || !shard.is_dir() {
                continue;
            }
            let Ok(files) = fs::read_dir(&shard) else {
                continue;
            };
            for file_entry in files.flatten() {
                let path = file_entry.path();
                if is_symlink_path(&path)
                    || path.extension().and_then(|e| e.to_str()) != Some("json")
                {
                    continue;
                }
                let Ok(meta) = fs::metadata(&path) else {
                    continue;
                };
                if !meta.is_file() {
                    continue;
                }
                let Ok(raw) = fs::read(&path) else {
                    self.stats.corrupt_entries_ignored += 1;
                    continue;
                };
                let Ok(entry) = serde_json::from_slice::<CacheDiskEntry>(&raw) else {
                    self.stats.corrupt_entries_ignored += 1;
                    continue;
                };
                let Some(ref mac_key) = self.mac_key else {
                    self.stats.corrupt_entries_ignored += 1;
                    continue;
                };
                if !validate_entry_internal(&entry, &path, mac_key) {
                    self.stats.corrupt_entries_ignored += 1;
                    continue;
                }
                if entry.expires_at_unix.is_some_and(|exp| now >= exp) {
                    let _ = fs::remove_file(&path);
                    continue;
                }
                let file_mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_secs());
                let last_accessed = entry.last_accessed_unix.max(file_mtime);
                self.seq = self.seq.max(entry.access_seq);
                let size_bytes = raw.len() as u64;
                self.upsert_index_meta(
                    entry.key_digest,
                    IndexMeta {
                        size_bytes,
                        last_accessed_unix: last_accessed,
                        access_seq: entry.access_seq,
                        expires_at_unix: entry.expires_at_unix,
                        path: Some(path),
                        in_memory: None,
                    },
                );
            }
        }
        self.evict_if_needed();
    }

    fn upsert_index_meta(&mut self, digest: String, meta: IndexMeta) {
        let size_bytes = meta.size_bytes;
        if let Some(old) = self.entries.insert(digest, meta) {
            self.total_bytes = self.total_bytes.saturating_sub(old.size_bytes);
        }
        self.total_bytes = self.total_bytes.saturating_add(size_bytes);
    }

    fn remove_index_entry(&mut self, digest: &str) {
        if let Some(old) = self.entries.remove(digest) {
            self.total_bytes = self.total_bytes.saturating_sub(old.size_bytes);
        }
    }

    fn evict_if_needed(&mut self) {
        while (self.total_bytes > self.config.max_bytes
            || self.entries.len() > self.config.max_entries)
            && !self.entries.is_empty()
        {
            let Some(victim_key) = self
                .entries
                .iter()
                .min_by_key(|(k, m)| (m.last_accessed_unix, m.access_seq, (*k).as_str()))
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some(victim) = self.entries.remove(&victim_key) {
                self.total_bytes = self.total_bytes.saturating_sub(victim.size_bytes);
                if let Some(path) = victim.path {
                    let _ = fs::remove_file(path);
                }
                self.stats.evictions += 1;
            }
        }
    }
}

enum DiskReadOutcome {
    Valid(Box<CacheDiskEntry>, u64),
    Missing,
    Corrupt,
}

fn read_and_validate_disk_entry(
    path: &Path,
    expected_digest: &str,
    expected_key: &VerificationCacheKey,
    expected_tier: DeterminismTier,
    mac_key: &[u8; 32],
) -> DiskReadOutcome {
    if is_symlink_path(path) {
        return DiskReadOutcome::Corrupt;
    }
    let raw = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return DiskReadOutcome::Missing,
        Err(_) => return DiskReadOutcome::Corrupt,
    };
    let Ok(entry) = serde_json::from_slice::<CacheDiskEntry>(&raw) else {
        return DiskReadOutcome::Corrupt;
    };
    if entry.schema_version != CACHE_SCHEMA_VERSION
        || entry.key_digest != expected_digest
        || entry.key != *expected_key
        || entry.tier != expected_tier
        || entry.key.digest_hex() != expected_digest
        || !verify_entry_mac(mac_key, &entry)
    {
        return DiskReadOutcome::Corrupt;
    }
    DiskReadOutcome::Valid(Box::new(entry), raw.len() as u64)
}

fn validate_entry_internal(entry: &CacheDiskEntry, path: &Path, mac_key: &[u8; 32]) -> bool {
    let expected_stem = path.file_stem().and_then(|s| s.to_str());
    entry.schema_version == CACHE_SCHEMA_VERSION
        && expected_stem == Some(entry.key_digest.as_str())
        && entry.key.digest_hex() == entry.key_digest
        && verify_entry_mac(mac_key, entry)
}

/// Non-fatally inspect a `.ket/cache` directory for `ket fsck`.
///
/// Never fails repository integrity even if `.ket/cache` is deleted, replaced, or contains
/// corrupted/unauthenticated entries. When `prune_corrupt` is `true`, corrupt files are deleted
/// best-effort.
pub fn inspect_cache_dir(dir: &Path, prune_corrupt: bool) -> CacheInspection {
    let mut report = CacheInspection::default();
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return report;
    };
    if meta.is_symlink() || !meta.is_dir() {
        report.present = true;
        report.corrupt_entries = 1;
        return report;
    }
    report.present = true;
    let mac_key = match load_mac_key(dir) {
        MacKeyLoad::Valid(k) => Some(k),
        MacKeyLoad::Missing => None,
        MacKeyLoad::Invalid => {
            report.corrupt_entries += 1;
            None
        }
    };
    let v1 = dir.join("v1");
    let Ok(v1_meta) = fs::symlink_metadata(&v1) else {
        return report;
    };
    if v1_meta.is_symlink() || !v1_meta.is_dir() {
        report.corrupt_entries += 1;
        return report;
    }
    let Ok(shards) = fs::read_dir(&v1) else {
        return report;
    };
    for shard_entry in shards.flatten() {
        let shard = shard_entry.path();
        if is_symlink_path(&shard) || !shard.is_dir() {
            report.corrupt_entries += 1;
            continue;
        }
        let Ok(files) = fs::read_dir(&shard) else {
            continue;
        };
        for file_entry in files.flatten() {
            let path = file_entry.path();
            if is_symlink_path(&path) {
                report.corrupt_entries += 1;
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(raw) = fs::read(&path) else {
                report.corrupt_entries += 1;
                continue;
            };
            let valid = mac_key.as_ref().is_some_and(|key| {
                serde_json::from_slice::<CacheDiskEntry>(&raw)
                    .is_ok_and(|entry| validate_entry_internal(&entry, &path, key))
            });
            if valid {
                report.valid_entries += 1;
                report.total_bytes = report.total_bytes.saturating_add(raw.len() as u64);
            } else {
                report.corrupt_entries += 1;
                if prune_corrupt && fs::remove_file(&path).is_ok() {
                    report.pruned_entries += 1;
                }
            }
        }
    }
    report
}

/// Best-effort prune of non-authoritative `.ket/cache/v1/` entries down to at most `max_keep`
/// most recently modified files, returning `(pruned_entries, pruned_bytes)`.
pub fn prune_cache_dir_to_recent(dir: &Path, max_keep: usize) -> (usize, u64) {
    let v1 = dir.join("v1");
    let Ok(v1_meta) = fs::symlink_metadata(&v1) else {
        return (0, 0);
    };
    if v1_meta.is_symlink() || !v1_meta.is_dir() {
        return (0, 0);
    }
    let mut entries: Vec<(std::time::SystemTime, u64, PathBuf)> = Vec::new();
    let Ok(shards) = fs::read_dir(&v1) else {
        return (0, 0);
    };
    for shard_entry in shards.flatten() {
        let shard = shard_entry.path();
        if is_symlink_path(&shard) || !shard.is_dir() {
            continue;
        }
        let Ok(files) = fs::read_dir(&shard) else {
            continue;
        };
        for file_entry in files.flatten() {
            let path = file_entry.path();
            if is_symlink_path(&path) {
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(meta) = file_entry.metadata() else {
                continue;
            };
            let modified = meta.modified().unwrap_or(UNIX_EPOCH);
            entries.push((modified, meta.len(), path));
        }
    }
    if entries.len() <= max_keep {
        return (0, 0);
    }
    entries.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.2.cmp(&b.2)));
    let mut pruned_entries = 0usize;
    let mut pruned_bytes = 0u64;
    for (_, len, path) in entries.into_iter().skip(max_keep) {
        if fs::remove_file(&path).is_ok() {
            pruned_entries += 1;
            pruned_bytes = pruned_bytes.saturating_add(len);
        }
    }
    (pruned_entries, pruned_bytes)
}

fn entry_path(root: &Path, digest: &str) -> PathBuf {
    let shard = digest.get(..2).unwrap_or("00");
    root.join("v1").join(shard).join(format!("{digest}.json"))
}

fn is_symlink_path(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_symlink())
}

fn write_cache_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path.parent().ok_or("Missing cache entry parent directory")?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".tmp-vcache-")
        .tempfile_in(parent)
        .map_err(|e| e.to_string())?;
    std::io::Write::write_all(&mut tmp, bytes).map_err(|e| e.to_string())?;
    tmp.persist(path).map_err(|e| e.to_string())?;
    Ok(())
}

fn touch_mtime(path: &Path) {
    if let Ok(file) = fs::OpenOptions::new().write(true).open(path) {
        let _ = file.set_modified(SystemTime::now());
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

enum MacKeyLoad {
    Valid([u8; 32]),
    Missing,
    Invalid,
}

fn generate_random_mac_key() -> Result<[u8; 32], String> {
    let mut key = [0u8; 32];
    OsRng
        .try_fill_bytes(&mut key)
        .map_err(|e| format!("Failed to generate verification cache MAC key: {e}"))?;
    Ok(key)
}

fn load_mac_key(root: &Path) -> MacKeyLoad {
    if is_symlink_path(root) {
        return MacKeyLoad::Invalid;
    }
    let key_path = root.join(MAC_KEY_FILE);
    let meta = match fs::symlink_metadata(&key_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return MacKeyLoad::Missing,
        Err(_) => return MacKeyLoad::Invalid,
    };
    if meta.is_symlink() || !meta.is_file() {
        return MacKeyLoad::Invalid;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return MacKeyLoad::Invalid;
        }
    }
    let Ok(raw) = fs::read_to_string(&key_path) else {
        return MacKeyLoad::Invalid;
    };
    let Ok(bytes) = hex::decode(raw.trim()) else {
        return MacKeyLoad::Invalid;
    };
    let Ok(key): Result<[u8; 32], _> = bytes.try_into() else {
        return MacKeyLoad::Invalid;
    };
    MacKeyLoad::Valid(key)
}

fn ensure_mac_key(root: &Path) -> Result<[u8; 32], String> {
    match load_mac_key(root) {
        MacKeyLoad::Valid(k) => return Ok(k),
        MacKeyLoad::Invalid => {
            return Err(format!(
                "Verification cache MAC key at {} is invalid or has unsafe permissions",
                root.join(MAC_KEY_FILE).display()
            ));
        }
        MacKeyLoad::Missing => {}
    }
    fs::create_dir_all(root).map_err(|e| e.to_string())?;
    let key = generate_random_mac_key()?;
    let key_hex = hex::encode(key);
    let key_path = root.join(MAC_KEY_FILE);
    let mut tmp = tempfile::Builder::new()
        .prefix(".tmp-vcache-key-")
        .tempfile_in(root)
        .map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
    }
    std::io::Write::write_all(&mut tmp, key_hex.as_bytes()).map_err(|e| e.to_string())?;
    match tmp.persist_noclobber(&key_path) {
        Ok(_) => Ok(key),
        Err(err) if err.error.kind() == std::io::ErrorKind::AlreadyExists => {
            match load_mac_key(root) {
                MacKeyLoad::Valid(existing) => Ok(existing),
                _ => Err("Concurrent cache MAC key creation yielded invalid key".to_owned()),
            }
        }
        Err(err) => Err(err.error.to_string()),
    }
}

fn feed_entry_to_mac(mac: &mut Hmac<Sha256>, entry: &CacheDiskEntry) -> Result<(), String> {
    let payload_bytes = serde_json::to_vec(&entry.payload).map_err(|e| e.to_string())?;
    let feed = |m: &mut Hmac<Sha256>, s: &str| {
        m.update(&(s.len() as u64).to_be_bytes());
        m.update(s.as_bytes());
    };
    mac.update(b"ket-vcache-mac-v2:");
    mac.update(&entry.schema_version.to_be_bytes());
    feed(mac, &entry.key_digest);
    feed(mac, &entry.key.verifier_fingerprint);
    feed(mac, &entry.key.witness_or_suite_hash);
    feed(mac, &entry.key.transitive_subgraph_digest);
    feed(mac, &entry.key.config_and_asset_digest);
    feed(mac, &entry.tier.tag());
    mac.update(&entry.created_at_unix.to_be_bytes());
    mac.update(&entry.last_accessed_unix.to_be_bytes());
    mac.update(&entry.access_seq.to_be_bytes());
    if let Some(exp) = entry.expires_at_unix {
        mac.update(&[1u8]);
        mac.update(&exp.to_be_bytes());
    } else {
        mac.update(&[0u8]);
    }
    mac.update(&(payload_bytes.len() as u64).to_be_bytes());
    mac.update(&payload_bytes);
    Ok(())
}

fn compute_entry_mac(mac_key: &[u8; 32], entry: &CacheDiskEntry) -> Result<String, String> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(mac_key).map_err(|e| format!("HMAC init failed: {e}"))?;
    feed_entry_to_mac(&mut mac, entry)?;
    Ok(hex::encode(mac.finalize().into_bytes()))
}

fn verify_entry_mac(mac_key: &[u8; 32], entry: &CacheDiskEntry) -> bool {
    let Ok(provided) = hex::decode(entry.entry_mac.trim()) else {
        return false;
    };
    if provided.len() != 32 {
        return false;
    }
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(mac_key) else {
        return false;
    };
    if feed_entry_to_mac(&mut mac, entry).is_err() {
        return false;
    }
    mac.verify_slice(&provided).is_ok()
}

fn compose_effective_salt(
    fingerprint_salt: Option<&str>,
    policy_fp: &str,
    workspace_policy_salt: Option<&str>,
    non_determinism_policy: NonDeterminismPolicy,
) -> String {
    let mut parts: Vec<&str> = Vec::with_capacity(4);
    if let Some(s) = fingerprint_salt.filter(|s| !s.is_empty()) {
        parts.push(s);
    }
    parts.push(policy_fp);
    if let Some(ws) = workspace_policy_salt.filter(|s| !s.is_empty()) {
        parts.push(ws);
    }
    if non_determinism_policy != NonDeterminismPolicy::default() {
        parts.push(non_determinism_policy.tag());
    }
    parts.join("|")
}

fn feed_str(h: &mut Sha256, s: &str) {
    h.update((s.len() as u64).to_be_bytes());
    h.update(s.as_bytes());
}

type ToolProbeKey = (String, u64, Option<(u64, u32)>, Option<String>, Vec<String>);

fn tool_probe_cache() -> &'static Mutex<BTreeMap<ToolProbeKey, String>> {
    static CACHE: OnceLock<Mutex<BTreeMap<ToolProbeKey, String>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

type FileHashCacheKey = (PathBuf, u64, Option<(u64, u32)>);

fn file_hash_cache() -> &'static Mutex<BTreeMap<FileHashCacheKey, String>> {
    static CACHE: OnceLock<Mutex<BTreeMap<FileHashCacheKey, String>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

type FullLangCacheKey = (String, String);

fn full_lang_digest_cache() -> &'static Mutex<BTreeMap<FullLangCacheKey, (String, bool)>> {
    static CACHE: OnceLock<Mutex<BTreeMap<FullLangCacheKey, (String, bool)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn mtime_tuple(meta: &fs::Metadata) -> Option<(u64, u32)> {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| (d.as_secs(), d.subsec_nanos()))
}

fn file_content_sha256(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let len = meta.len();
    if len <= SMALL_CONFIG_DIRECT_READ_THRESHOLD {
        let bytes = fs::read(path).ok()?;
        return Some(hex::encode(Sha256::digest(&bytes)));
    }
    let key = (path.to_path_buf(), len, mtime_tuple(&meta));
    {
        let cache = file_hash_cache()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(hit) = cache.get(&key) {
            return Some(hit.clone());
        }
    }
    let bytes = fs::read(path).ok()?;
    let digest = hex::encode(Sha256::digest(&bytes));
    let mut cache = file_hash_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if cache.len() > 2_048 {
        cache.clear();
    }
    cache.insert(key, digest.clone());
    Some(digest)
}

/// Fingerprint a plugin compiler without executing any plugin-selected program on the host.
pub(crate) fn compiler_digest(name: &str) -> Option<String> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return None;
    }
    file_content_sha256(&resolve_executable(name, None)?)
}

fn resolve_executable(program: &str, cwd: Option<&Path>) -> Option<PathBuf> {
    let candidate = Path::new(program);
    if candidate.components().count() > 1 {
        if candidate.is_file() {
            return Some(candidate.to_path_buf());
        }
        if let Some(base) = cwd {
            let joined = base.join(candidate);
            if joined.is_file() {
                return Some(joined);
            }
        }
        return None;
    }
    let extensions: &[&str] = if cfg!(windows) {
        if candidate.extension().is_some() {
            &[""]
        } else {
            &[".exe", ".cmd", ".bat", ""]
        }
    } else {
        &[""]
    };
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        for ext in extensions {
            let full = dir.join(format!("{program}{ext}"));
            if let Ok(meta) = fs::metadata(&full) {
                #[cfg(windows)]
                if meta.len() == 0 && dir.ends_with("Microsoft/WindowsApps") {
                    continue;
                }
                if meta.is_file() {
                    return Some(full);
                }
            }
        }
    }
    None
}

fn probe_metadata_identity(meta: &fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.ino()
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .wrapping_add(meta.dev())
            .wrapping_add(meta.ctime() as u64)
            .wrapping_add(meta.ctime_nsec() as u64)
    }
    #[cfg(not(unix))]
    {
        meta.len()
    }
}

/// Probe a tool binary and return its content/version fingerprint, failing closed with
/// [`EvidenceReason::UnknownInput`] if the executable cannot be resolved or inspected.
pub(crate) fn probe_tool_fingerprint_checked(
    program: &str,
    version_args: &[&str],
    cwd: Option<&Path>,
) -> Result<String, EvidenceReason> {
    let Some(resolved) = resolve_executable(program, cwd) else {
        return Err(EvidenceReason::UnknownInput);
    };
    let canonical = fs::canonicalize(&resolved).map_err(|_| EvidenceReason::UnknownInput)?;
    let meta = fs::metadata(&canonical).map_err(|_| EvidenceReason::UnknownInput)?;
    if !meta.is_file() {
        return Err(EvidenceReason::UnknownInput);
    }
    let len = meta.len();
    let mtime = mtime_tuple(&meta);
    let meta_id = probe_metadata_identity(&meta);
    let small_digest = if len <= SMALL_FILE_HASH_THRESHOLD {
        let bytes = fs::read(&canonical).map_err(|_| EvidenceReason::UnknownInput)?;
        Some(hex::encode(Sha256::digest(&bytes)))
    } else {
        None
    };
    let id_str = format!("{}#id={meta_id}", canonical.to_string_lossy());
    let args_vec: Vec<String> = version_args.iter().map(|s| (*s).to_owned()).collect();
    let probe_key = (
        id_str.clone(),
        len,
        mtime,
        small_digest.clone(),
        args_vec,
    );

    let cached_fp = tool_probe_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&probe_key)
        .cloned();
    if let Some(cached) = cached_fp {
        return Ok(cached);
    }

    let version_text = if version_args.is_empty() {
        String::new()
    } else {
        let mut cmd = Command::new(&canonical);
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        match crate::sandbox::output_guarded_command(cmd.args(version_args)) {
            Ok(out) => {
                let combined = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out.stdout).trim(),
                    String::from_utf8_lossy(&out.stderr).trim()
                );
                let first_lines: String = combined
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .take(4)
                    .collect::<Vec<_>>()
                    .join(" | ");
                format!("exit={:?}:{first_lines}", out.status.code())
            }
            Err(_) => return Err(EvidenceReason::UnknownInput),
        }
    };

    let mut h = Sha256::new();
    h.update(b"ket-tool-fp-v2:");
    feed_str(&mut h, program);
    feed_str(&mut h, &id_str);
    h.update(len.to_be_bytes());
    if let Some((secs, nanos)) = mtime {
        h.update([1u8]);
        h.update(secs.to_be_bytes());
        h.update(nanos.to_be_bytes());
    } else {
        h.update([0u8]);
    }
    if let Some(ref d) = small_digest {
        h.update([1u8]);
        feed_str(&mut h, d);
    } else {
        h.update([0u8]);
    }
    feed_str(&mut h, &version_text);
    let fp = hex::encode(h.finalize());

    let mut cache = tool_probe_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if cache.len() > 256 {
        cache.clear();
    }
    cache.insert(probe_key, fp.clone());
    Ok(fp)
}

fn relevant_env_keys_for_lang(lang: &str) -> &'static [&'static str] {
    match lang {
        "ts" | "svelte" | "ts+svelte" => &[
            "KET_TSC_CMD",
            "NODE_OPTIONS",
            "NODE_PATH",
            "CC",
            "CXX",
            "CFLAGS",
            "CXXFLAGS",
            "LDFLAGS",
            "PKG_CONFIG_PATH",
            "LD_LIBRARY_PATH",
            "DYLD_LIBRARY_PATH",
            "SDKROOT",
        ],
        "rs" => &[
            "RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
            "RUSTUP_TOOLCHAIN",
            "CARGO_TARGET_DIR",
            "CARGO_HOME",
            "CC",
            "CXX",
            "CFLAGS",
            "CXXFLAGS",
            "LDFLAGS",
            "PKG_CONFIG_PATH",
            "LD_LIBRARY_PATH",
            "DYLD_LIBRARY_PATH",
            "SDKROOT",
        ],
        "py" => &[
            "PYTHONPATH",
            "PYTHONHASHSEED",
            "VIRTUAL_ENV",
            "PYTHONDONTWRITEBYTECODE",
            "CC",
            "CXX",
            "CFLAGS",
            "CXXFLAGS",
            "LDFLAGS",
            "PKG_CONFIG_PATH",
            "LD_LIBRARY_PATH",
            "DYLD_LIBRARY_PATH",
            "SDKROOT",
        ],
        _ => &[
            "CC",
            "CXX",
            "CFLAGS",
            "CXXFLAGS",
            "LDFLAGS",
            "PKG_CONFIG_PATH",
            "LD_LIBRARY_PATH",
            "DYLD_LIBRARY_PATH",
            "SDKROOT",
        ],
    }
}

fn is_native_binary_path(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    if name.to_ascii_lowercase().contains(".so.") {
        return true;
    }
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("so")
                || ext.eq_ignore_ascii_case("dylib")
                || ext.eq_ignore_ascii_case("dll")
                || ext.eq_ignore_ascii_case("node")
                || ext.eq_ignore_ascii_case("pyd")
                || ext.eq_ignore_ascii_case("a")
                || ext.eq_ignore_ascii_case("lib")
        })
}

fn is_generated_artifact_rel(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    lower.ends_with(".ket-derived")
        || lower.starts_with("generated/")
        || lower.contains("/generated/")
        || lower.starts_with("gen/")
        || lower.contains("/gen/")
        || name.contains(".gen.")
        || name.contains(".generated.")
        || name.contains(".pb.")
        || name == "build.rs"
}

fn feed_bounded_dir_digest(
    h: &mut Sha256,
    dir: &Path,
    max_files: usize,
    max_bytes: u64,
) -> Result<(), EvidenceReason> {
    let mut stack = vec![dir.to_path_buf()];
    let mut files_seen = 0usize;
    let mut bytes_seen = 0u64;
    let mut collected: Vec<(String, PathBuf)> = Vec::new();
    while let Some(cur) = stack.pop() {
        let rd = fs::read_dir(&cur).map_err(|_| EvidenceReason::UnknownInput)?;
        let mut entries: Vec<PathBuf> = Vec::new();
        for entry in rd {
            let entry = entry.map_err(|_| EvidenceReason::UnknownInput)?;
            entries.push(entry.path());
        }
        entries.sort();
        for path in entries {
            let meta = fs::symlink_metadata(&path).map_err(|_| EvidenceReason::UnknownInput)?;
            if meta.file_type().is_symlink() {
                return Err(EvidenceReason::UnknownInput);
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                files_seen = files_seen.saturating_add(1);
                bytes_seen = bytes_seen.saturating_add(meta.len());
                if files_seen > max_files || bytes_seen > max_bytes {
                    return Err(EvidenceReason::UnknownInput);
                }
                let rel = path
                    .strip_prefix(dir)
                    .map_err(|_| EvidenceReason::UnknownInput)?
                    .to_string_lossy()
                    .replace('\\', "/");
                collected.push((rel, path));
            } else {
                return Err(EvidenceReason::UnknownInput);
            }
        }
    }
    collected.sort_by(|a, b| a.0.cmp(&b.0));
    h.update((collected.len() as u64).to_be_bytes());
    for (rel, path) in collected {
        let digest = file_content_sha256(&path).ok_or(EvidenceReason::UnknownInput)?;
        feed_str(h, &rel);
        feed_str(h, &digest);
    }
    Ok(())
}

fn feed_cargo_home_metadata_digest(
    h: &mut Sha256,
    cargo_home: &Path,
) -> Result<(), EvidenceReason> {
    h.update(b"ket-cargo-home-meta-v1:");
    for cfg in ["config.toml", "config"] {
        let p = cargo_home.join(cfg);
        if p.exists() {
            let d = file_content_sha256(&p).ok_or(EvidenceReason::UnknownInput)?;
            h.update([1u8]);
            feed_str(h, cfg);
            feed_str(h, &d);
        }
    }
    let cache_dir = cargo_home.join("registry").join("cache");
    if cache_dir.is_dir() {
        let mut crate_entries: Vec<(String, u64)> = Vec::new();
        let mut stack = vec![cache_dir.clone()];
        while let Some(cur) = stack.pop() {
            let rd = fs::read_dir(&cur).map_err(|_| EvidenceReason::UnknownInput)?;
            for entry in rd {
                let entry = entry.map_err(|_| EvidenceReason::UnknownInput)?;
                let p = entry.path();
                let meta = fs::symlink_metadata(&p).map_err(|_| EvidenceReason::UnknownInput)?;
                if meta.file_type().is_symlink() {
                    return Err(EvidenceReason::UnknownInput);
                }
                if meta.is_dir() {
                    stack.push(p);
                } else if meta.is_file() {
                    let rel = p
                        .strip_prefix(&cache_dir)
                        .map_err(|_| EvidenceReason::UnknownInput)?
                        .to_string_lossy()
                        .replace('\\', "/");
                    crate_entries.push((rel, meta.len()));
                }
            }
        }
        crate_entries.sort();
        h.update((crate_entries.len() as u64).to_be_bytes());
        for (rel, len) in crate_entries {
            feed_str(h, &rel);
            h.update(len.to_be_bytes());
        }
    }
    Ok(())
}

/// Fingerprint all explicit [`SandboxPolicy::extra_read_paths`].
///
/// Fails closed with [`EvidenceReason::UnknownInput`] if any external path is missing, unreadable,
/// a special file, a broken symlink, or exceeds bounded inspection limits.
pub fn fingerprint_extra_read_paths(paths: &[PathBuf]) -> Result<String, EvidenceReason> {
    if paths.is_empty() {
        return Ok(String::new());
    }
    let mut sorted = paths.to_vec();
    sorted.sort();
    sorted.dedup();
    let mut h = Sha256::new();
    h.update(b"ket-extra-ro-v1:");
    for path in sorted {
        let sym_meta = fs::symlink_metadata(&path).map_err(|_| EvidenceReason::UnknownInput)?;
        let target = if sym_meta.file_type().is_symlink() {
            fs::canonicalize(&path).map_err(|_| EvidenceReason::UnknownInput)?
        } else {
            path
        };
        let meta = fs::metadata(&target).map_err(|_| EvidenceReason::UnknownInput)?;
        feed_str(&mut h, &target.to_string_lossy());
        if meta.is_file() {
            if meta.len() > MAX_EXTRA_READ_FILE_BYTES {
                return Err(EvidenceReason::UnknownInput);
            }
            let digest = file_content_sha256(&target).ok_or(EvidenceReason::UnknownInput)?;
            h.update([1u8]);
            feed_str(&mut h, &digest);
        } else if meta.is_dir() {
            h.update([2u8]);
            let name = target.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name == "node_modules" {
                feed_node_modules_metadata_digest(&mut h, &target);
            } else if name == ".venv" || name == "venv" || target.join("pyvenv.cfg").is_file() {
                feed_venv_metadata_digest(&mut h, &target);
            } else if name == ".cargo-home" {
                feed_cargo_home_metadata_digest(&mut h, &target)?;
            } else {
                feed_bounded_dir_digest(
                    &mut h,
                    &target,
                    MAX_EXTRA_READ_DIR_FILES,
                    MAX_EXTRA_READ_DIR_BYTES,
                )?;
            }
        } else {
            return Err(EvidenceReason::UnknownInput);
        }
    }
    Ok(hex::encode(h.finalize()))
}

/// Compute a canonical environment fingerprint for `lang` and `policy` covering OS/arch,
/// relevant compiler/runtime/native environment variables, and explicit extra read paths.
pub fn environment_fingerprint_for_lang(
    lang: &str,
    policy: &SandboxPolicy,
) -> Result<String, EvidenceReason> {
    let mut h = Sha256::new();
    h.update(b"ket-env-fp-v1:");
    feed_str(&mut h, std::env::consts::OS);
    feed_str(&mut h, std::env::consts::ARCH);
    feed_str(&mut h, std::env::consts::FAMILY);
    for key in relevant_env_keys_for_lang(lang) {
        feed_str(&mut h, key);
        if let Ok(val) = std::env::var(key) {
            h.update([1u8]);
            feed_str(&mut h, &val);
        } else {
            h.update([0u8]);
        }
    }
    let extra_ro = fingerprint_extra_read_paths(&policy.extra_read_paths)?;
    feed_str(&mut h, &extra_ro);
    Ok(hex::encode(h.finalize()))
}

/// Compute a deterministic verifier fingerprint for a language typecheck or inline witness runner.
///
/// Returns [`EvidenceReason::UnknownInput`] when required tools or external read inputs cannot be
/// fingerprinted with certainty.
pub fn verifier_fingerprint_for_lang_checked(
    kind: &str,
    lang: &str,
    graph: &SemanticGraph,
    tier: DeterminismTier,
    salt: Option<&str>,
    policy: &SandboxPolicy,
) -> Result<String, EvidenceReason> {
    let env_fp = environment_fingerprint_for_lang(lang, policy)?;
    let mut h = Sha256::new();
    h.update(b"ket-verifier-fp-v3:");
    for id in lang.split('+') {
        if let Some(adapter) = crate::official::host(id) {
            feed_str(&mut h, &official_host_identity_checked(adapter)?);
        }
    }
    feed_str(&mut h, kind);
    feed_str(&mut h, lang);
    feed_str(&mut h, &tier.tag());
    feed_str(&mut h, SANDBOX_TIER_TAG);
    feed_str(&mut h, &env_fp);
    if kind != "typecheck" {
        feed_str(
            &mut h,
            crate::sandbox::probe_sandbox_capabilities()
                .backend
                .as_str(),
        );
    }
    if let Some(s) = salt {
        h.update([1u8]);
        feed_str(&mut h, s);
    } else {
        h.update([0u8]);
    }

    let cwd = graph.project_root();
    match lang {
        "ts" | "svelte" | "ts+svelte" => {
            feed_str(
                &mut h,
                &probe_tool_fingerprint_checked("node", &["--version"], cwd)?,
            );
            if let Ok(custom) = std::env::var("KET_TSC_CMD") {
                let trimmed = custom.trim();
                if trimmed.is_empty() {
                    feed_default_ts_fingerprint_checked(&mut h, graph, cwd)?;
                } else {
                    feed_str(&mut h, "ket_tsc_cmd");
                    feed_str(
                        &mut h,
                        &probe_tool_fingerprint_checked(trimmed, &["--version"], cwd)?,
                    );
                }
            } else {
                feed_default_ts_fingerprint_checked(&mut h, graph, cwd)?;
            }
        }
        "rs" => {
            feed_str(
                &mut h,
                &probe_tool_fingerprint_checked("rustc", &["--version", "--verbose"], cwd)?,
            );
            let has_cargo_manifest = graph
                .get_nodes_by_module("__assets__")
                .iter()
                .any(|n| {
                    n.file_path
                        .as_deref()
                        .unwrap_or(&n.name)
                        .ends_with("Cargo.toml")
                })
                || cwd.is_some_and(|root| {
                    resolve_project_dir(root, &["Cargo.toml", "Cargo.lock"])
                        .join("Cargo.toml")
                        .is_file()
                });
            if has_cargo_manifest {
                feed_str(
                    &mut h,
                    &probe_tool_fingerprint_checked("cargo", &["--version"], cwd)?,
                );
            }
        }
        "py" => {
            let interpreter = resolve_python_for_graph(graph);
            feed_str(
                &mut h,
                &probe_tool_fingerprint_checked(&interpreter, &["--version"], cwd)?,
            );
        }
        other => {
            feed_str(&mut h, "adapter");
            feed_str(&mut h, other);
        }
    }

    Ok(hex::encode(h.finalize()))
}

fn official_host_identity_checked(adapter: &dyn LanguageAdapter) -> Result<String, EvidenceReason> {
    adapter
        .verifier_fingerprint_identity_checked()?
        .ok_or(EvidenceReason::UnknownInput)
}

/// Compute a checked verifier fingerprint for a [`LanguageAdapter`].
pub fn verifier_fingerprint_for_adapter_checked(
    kind: &str,
    adapter: &dyn LanguageAdapter,
    graph: &SemanticGraph,
    tier: DeterminismTier,
    salt: Option<&str>,
    policy: &SandboxPolicy,
) -> Result<String, EvidenceReason> {
    let base_fp =
        verifier_fingerprint_for_lang_checked(kind, adapter.id(), graph, tier, salt, policy)?;
    let mut h = Sha256::new();
    h.update(b"ket-adapter-verifier-fp-v1:");
    feed_str(&mut h, &base_fp);
    feed_str(&mut h, adapter.id());
    if let Some(identity) = adapter.verifier_fingerprint_identity_checked()? {
        h.update([1u8]);
        feed_str(&mut h, &identity);
    } else {
        h.update([0u8]);
        let mut exts: Vec<String> = adapter
            .extensions()
            .into_iter()
            .map(str::to_ascii_lowercase)
            .collect();
        exts.sort();
        h.update((exts.len() as u64).to_be_bytes());
        for ext in &exts {
            feed_str(&mut h, ext);
        }
    }
    Ok(hex::encode(h.finalize()))
}

fn feed_default_ts_fingerprint_checked(
    h: &mut Sha256,
    graph: &SemanticGraph,
    cwd: Option<&Path>,
) -> Result<(), EvidenceReason> {
    if let Some(ts_mod) = resolve_typescript_module_for_graph(graph) {
        let canon = fs::canonicalize(&ts_mod).map_err(|_| EvidenceReason::UnknownInput)?;
        let meta = fs::metadata(&canon).map_err(|_| EvidenceReason::UnknownInput)?;
        feed_str(h, "ts_module");
        feed_str(h, &canon.to_string_lossy());
        h.update(meta.len().to_be_bytes());
        if let Some((secs, nanos)) = mtime_tuple(&meta) {
            h.update(secs.to_be_bytes());
            h.update(nanos.to_be_bytes());
        }
        if let Some(pkg_json) = canon
            .parent()
            .and_then(Path::parent)
            .map(|p| p.join("package.json"))
        {
            if let Some(d) = file_content_sha256(&pkg_json) {
                feed_str(h, &d);
            }
        }
        if meta.len() <= SMALL_FILE_HASH_THRESHOLD {
            if let Some(d) = file_content_sha256(&canon) {
                feed_str(h, &d);
            }
        }
    } else {
        let tsc = if cfg!(windows) { "tsc.cmd" } else { "tsc" };
        feed_str(h, &probe_tool_fingerprint_checked(tsc, &["--version"], cwd)?);
    }
    Ok(())
}

fn resolve_python_for_graph(graph: &SemanticGraph) -> String {
    if let Some(root) = graph
        .dependency_root("python")
        .or_else(|| graph.project_root())
    {
        let project = resolve_project_dir(root, &["pyproject.toml", ".venv"]);
        let sample = root.join("__probe__.py");
        python_interpreter_in(&project, Some(&project), &sample)
    } else {
        let empty = Path::new(".");
        python_interpreter_in(empty, None, empty)
    }
}

/// Compute a checked verifier fingerprint for a test runner plugin.
///
/// Binds plugin identity, version, contract, artifact SHA-512, effective runner config and
/// options, resolved executable/toolchain, host environment, and sandbox policy.
#[allow(clippy::too_many_arguments)]
pub fn verifier_fingerprint_for_runner_plugin_checked(
    identity: &crate::test_runner::RunnerPluginIdentity,
    runner_key: &str,
    cmd: &[String],
    options: &BTreeMap<String, String>,
    language: &str,
    graph: &SemanticGraph,
    tier: DeterminismTier,
    salt: Option<&str>,
    policy: &SandboxPolicy,
) -> Result<String, EvidenceReason> {
    let env_lang = match language {
        "py" | "ts" | "rs" | "blood" => language,
        _ => "*",
    };
    let env_fp = environment_fingerprint_for_lang(env_lang, policy)?;
    let mut h = Sha256::new();
    h.update(b"ket-runner-plugin-verifier-fp-v1:");
    feed_str(&mut h, &identity.plugin_id);
    feed_str(&mut h, &identity.plugin_version);
    feed_str(&mut h, &identity.contract_version);
    feed_str(&mut h, &identity.framework);
    h.update([u8::from(identity.first_party)]);
    if let Some(ref sha) = identity.artifact_sha512 {
        h.update([1u8]);
        feed_str(&mut h, sha);
    } else {
        h.update([0u8]);
    }
    feed_str(&mut h, runner_key);
    if let Some(adapter) = crate::official::host(env_lang) {
        feed_str(&mut h, &official_host_identity_checked(adapter)?);
    }
    feed_str(&mut h, &tier.tag());
    feed_str(&mut h, SANDBOX_TIER_TAG);
    feed_str(&mut h, &env_fp);
    feed_str(
        &mut h,
        crate::sandbox::probe_sandbox_capabilities()
            .backend
            .as_str(),
    );
    if let Some(s) = salt {
        h.update([1u8]);
        feed_str(&mut h, s);
    } else {
        h.update([0u8]);
    }
    h.update((options.len() as u64).to_be_bytes());
    for (k, v) in options {
        feed_str(&mut h, k);
        feed_str(&mut h, v);
    }
    let cwd = graph.project_root();
    let Some((program, args)) = cmd.split_first() else {
        return Err(EvidenceReason::UnknownInput);
    };
    feed_str(
        &mut h,
        &probe_tool_fingerprint_checked(program, &["--version"], cwd)?,
    );
    for arg in args {
        feed_str(&mut h, arg);
        let direct = Path::new(arg);
        let resolved = if direct.is_file() {
            Some(direct.to_path_buf())
        } else {
            cwd.map(|r| r.join(arg)).filter(|p| p.is_file())
        };
        if let Some(file) = resolved {
            let digest = file_content_sha256(&file).ok_or(EvidenceReason::UnknownInput)?;
            h.update([1u8]);
            feed_str(&mut h, &digest);
        }
    }
    if identity.plugin_id == "cargo" || identity.framework == "cargo" {
        feed_str(
            &mut h,
            &probe_tool_fingerprint_checked("rustc", &["--version", "--verbose"], cwd)?,
        );
    }
    Ok(hex::encode(h.finalize()))
}

/// Canonical hash of a selected test suite/case under a specific test runner plugin and command.
#[allow(clippy::too_many_arguments)]
pub fn hash_plugin_suite_spec(
    identity: &crate::test_runner::RunnerPluginIdentity,
    runner_key: &str,
    cmd: &[String],
    mode: &str,
    suite_id: &str,
    suite_path: &str,
    selector: &str,
    code: &str,
) -> String {
    let mut h = Sha256::new();
    h.update(b"ket-plugin-suite-spec-v1:");
    feed_str(&mut h, &identity.plugin_id);
    feed_str(&mut h, &identity.plugin_version);
    feed_str(&mut h, &identity.contract_version);
    if let Some(ref sha) = identity.artifact_sha512 {
        feed_str(&mut h, sha);
    }
    feed_str(&mut h, runner_key);
    feed_str(&mut h, mode);
    feed_str(&mut h, suite_id);
    feed_str(&mut h, suite_path);
    feed_str(&mut h, selector);
    feed_str(&mut h, code);
    h.update((cmd.len() as u64).to_be_bytes());
    for arg in cmd {
        feed_str(&mut h, arg);
    }
    hex::encode(h.finalize())
}

/// Compute a checked verifier fingerprint for a configured project test suite runner,
/// returning [`EvidenceReason::UnknownInput`] if the runner binary or environment cannot be
/// resolved deterministically.
pub fn verifier_fingerprint_for_suite_checked(
    runner: Runner,
    cmd: &[String],
    graph: &SemanticGraph,
    tier: DeterminismTier,
    salt: Option<&str>,
    policy: &SandboxPolicy,
) -> Result<String, EvidenceReason> {
    let env_fp = environment_fingerprint_for_lang(runner.language(), policy)?;
    let mut h = Sha256::new();
    h.update(b"ket-suite-verifier-fp-v3:");
    if let Some(adapter) = crate::official::host(runner.language()) {
        feed_str(&mut h, &official_host_identity_checked(adapter)?);
    }
    feed_str(&mut h, &format!("{runner:?}"));
    feed_str(&mut h, &tier.tag());
    feed_str(&mut h, SANDBOX_TIER_TAG);
    feed_str(&mut h, &env_fp);
    feed_str(
        &mut h,
        crate::sandbox::probe_sandbox_capabilities()
            .backend
            .as_str(),
    );
    if let Some(s) = salt {
        h.update([1u8]);
        feed_str(&mut h, s);
    } else {
        h.update([0u8]);
    }
    let cwd = graph.project_root();
    let Some((program, args)) = cmd.split_first() else {
        return Err(EvidenceReason::UnknownInput);
    };
    feed_str(
        &mut h,
        &probe_tool_fingerprint_checked(program, &["--version"], cwd)?,
    );
    for arg in args {
        feed_str(&mut h, arg);
        let direct = Path::new(arg);
        let resolved = if direct.is_file() {
            Some(direct.to_path_buf())
        } else {
            cwd.map(|r| r.join(arg)).filter(|p| p.is_file())
        };
        if let Some(file) = resolved {
            let digest = file_content_sha256(&file).ok_or(EvidenceReason::UnknownInput)?;
            h.update([1u8]);
            feed_str(&mut h, &digest);
        }
    }
    if runner == Runner::Cargo {
        feed_str(
            &mut h,
            &probe_tool_fingerprint_checked("rustc", &["--version", "--verbose"], cwd)?,
        );
    }
    Ok(hex::encode(h.finalize()))
}

/// Compute a checked verifier fingerprint for a behavioral probe command, binding the resolved
/// probe executable, script/spec arguments, host environment, and sandbox policy.
pub fn verifier_fingerprint_for_probe_checked(
    probe_kind: &str,
    argv: &[String],
    graph: &SemanticGraph,
    tier: DeterminismTier,
    salt: Option<&str>,
    policy: &SandboxPolicy,
) -> Result<String, EvidenceReason> {
    let env_fp = environment_fingerprint_for_lang("*", policy)?;
    let cwd = graph.project_root();
    let Some((program, rest_args)) = argv.split_first() else {
        return Err(EvidenceReason::UnknownInput);
    };
    let tool_fp = probe_tool_fingerprint_checked(program, &["--version"], cwd)?;
    let mut h = Sha256::new();
    h.update(b"ket-probe-verifier-fp-v1:");
    feed_str(&mut h, probe_kind);
    feed_str(&mut h, &tier.tag());
    feed_str(&mut h, SANDBOX_TIER_TAG);
    feed_str(&mut h, &env_fp);
    feed_str(
        &mut h,
        crate::sandbox::probe_sandbox_capabilities()
            .backend
            .as_str(),
    );
    if let Some(s) = salt {
        h.update([1u8]);
        feed_str(&mut h, s);
    } else {
        h.update([0u8]);
    }
    feed_str(&mut h, &tool_fp);
    for arg in rest_args {
        feed_str(&mut h, arg);
        let direct = Path::new(arg);
        let resolved = if direct.is_file() {
            Some(direct.to_path_buf())
        } else {
            cwd.map(|r| r.join(arg)).filter(|p| p.is_file())
        };
        if let Some(file) = resolved {
            let digest = file_content_sha256(&file).ok_or(EvidenceReason::UnknownInput)?;
            h.update([1u8]);
            feed_str(&mut h, &digest);
        }
    }
    Ok(hex::encode(h.finalize()))
}

/// Compute a deterministic verifier fingerprint for a custom verifier callback.
pub fn verifier_fingerprint_for_custom(
    custom_fp: &str,
    tier: DeterminismTier,
    salt: Option<&str>,
) -> String {
    let mut h = Sha256::new();
    h.update(b"ket-custom-verifier-fp-v1:");
    feed_str(&mut h, custom_fp);
    feed_str(&mut h, &tier.tag());
    feed_str(&mut h, SANDBOX_TIER_TAG);
    if let Some(s) = salt {
        h.update([1u8]);
        feed_str(&mut h, s);
    } else {
        h.update([0u8]);
    }
    hex::encode(h.finalize())
}

/// Canonical hash of a typecheck target scope (`"full"` vs `"dirty_cone"`).
pub fn hash_typecheck_spec(lang_group: &str, scope_kind: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"ket-typecheck-spec-v1:");
    feed_str(&mut h, lang_group);
    feed_str(&mut h, scope_kind);
    hex::encode(h.finalize())
}

/// Canonical hash of an inline witness definition.
pub fn hash_inline_witness(lang: &str, witness: &Witness) -> String {
    let mut h = Sha256::new();
    h.update(b"ket-inline-witness-v1:");
    feed_str(&mut h, lang);
    feed_str(&mut h, &witness.id);
    feed_str(&mut h, &witness.description);
    feed_str(&mut h, &witness.code);
    let mut targets = witness.target_nodes.clone();
    targets.sort();
    h.update((targets.len() as u64).to_be_bytes());
    for t in &targets {
        feed_str(&mut h, t);
    }
    hex::encode(h.finalize())
}

/// Canonical hash of a witness batch (used for custom verifiers and Tier-2 adapters).
pub fn hash_witness_batch(scope_kind: &str, witnesses: &[Witness]) -> String {
    let mut h = Sha256::new();
    h.update(b"ket-witness-batch-v1:");
    feed_str(&mut h, scope_kind);
    h.update((witnesses.len() as u64).to_be_bytes());
    for w in witnesses {
        feed_str(&mut h, &hash_inline_witness("*", w));
    }
    hex::encode(h.finalize())
}

/// Canonical hash of a selected project test suite and its runner command configuration.
pub fn hash_suite_spec(
    runner: Runner,
    cmd: &[String],
    mode: &str,
    suite_id: &str,
    suite_path: &str,
    selector: &str,
    code: &str,
) -> String {
    let mut h = Sha256::new();
    h.update(b"ket-suite-spec-v1:");
    feed_str(&mut h, &format!("{runner:?}"));
    feed_str(&mut h, mode);
    feed_str(&mut h, suite_id);
    feed_str(&mut h, suite_path);
    feed_str(&mut h, selector);
    feed_str(&mut h, code);
    h.update((cmd.len() as u64).to_be_bytes());
    for arg in cmd {
        feed_str(&mut h, arg);
    }
    hex::encode(h.finalize())
}

fn feed_project_generated_and_native_digest(
    h: &mut Sha256,
    base_dir: &Path,
) -> Result<(), EvidenceReason> {
    let mut stack = vec![base_dir.to_path_buf()];
    let mut files_seen = 0usize;
    let mut bytes_seen = 0u64;
    let mut matched: Vec<(String, PathBuf)> = Vec::new();
    while let Some(cur) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else {
            return Err(EvidenceReason::UnknownInput);
        };
        let mut entries: Vec<PathBuf> = Vec::new();
        for entry in rd {
            let entry = entry.map_err(|_| EvidenceReason::UnknownInput)?;
            entries.push(entry.path());
        }
        entries.sort();
        for path in entries {
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if matches!(
                name,
                ".git" | ".ket" | ".ket-lens" | "target" | "node_modules" | ".venv" | "venv" | "__pycache__"
            ) {
                continue;
            }
            let meta = fs::symlink_metadata(&path).map_err(|_| EvidenceReason::UnknownInput)?;
            if meta.file_type().is_symlink() {
                let rel = path
                    .strip_prefix(base_dir)
                    .map_err(|_| EvidenceReason::UnknownInput)?
                    .to_string_lossy()
                    .replace('\\', "/");
                if is_native_binary_path(&path) || is_generated_artifact_rel(&rel) {
                    return Err(EvidenceReason::UnknownInput);
                }
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                let rel = path
                    .strip_prefix(base_dir)
                    .map_err(|_| EvidenceReason::UnknownInput)?
                    .to_string_lossy()
                    .replace('\\', "/");
                if is_native_binary_path(&path) || is_generated_artifact_rel(&rel) {
                    files_seen = files_seen.saturating_add(1);
                    bytes_seen = bytes_seen.saturating_add(meta.len());
                    if files_seen > MAX_PROJECT_SCAN_FILES || bytes_seen > MAX_PROJECT_SCAN_BYTES {
                        return Err(EvidenceReason::UnknownInput);
                    }
                    matched.push((rel, path));
                }
            }
        }
    }
    if matched.is_empty() {
        return Ok(());
    }
    matched.sort_by(|a, b| a.0.cmp(&b.0));
    h.update(b"ket-proj-gen-native-v1:");
    h.update((matched.len() as u64).to_be_bytes());
    for (rel, path) in matched {
        let digest = file_content_sha256(&path).ok_or(EvidenceReason::UnknownInput)?;
        feed_str(h, &rel);
        feed_str(h, &digest);
    }
    Ok(())
}

fn feed_package_native_binaries(h: &mut Sha256, pkg_dir: &Path) {
    let mut stack = vec![pkg_dir.to_path_buf()];
    let mut found: Vec<(String, PathBuf)> = Vec::new();
    let mut scanned = 0usize;
    while let Some(cur) = stack.pop() {
        if scanned > 256 {
            break;
        }
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            scanned += 1;
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if name != "node_modules" && name != ".git" {
                    stack.push(p);
                }
            } else if meta.is_file() && is_native_binary_path(&p) {
                if let Ok(rel) = p.strip_prefix(pkg_dir) {
                    found.push((rel.to_string_lossy().replace('\\', "/"), p));
                }
            }
        }
    }
    if found.is_empty() {
        return;
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    h.update(b"nat:");
    for (rel, path) in found {
        feed_str(h, &rel);
        if let Some(d) = file_content_sha256(&path) {
            feed_str(h, &d);
        }
    }
}

/// Compute the canonical SHA-256 digest of relevant config, lockfile, generated-file, native
/// dependency, and asset inputs in `graph` and its external `project_root` / dependency roots.
///
/// Fails closed with [`EvidenceReason::UnknownInput`] when an external dependency root or
/// generated/native input cannot be fingerprinted cleanly.
pub fn config_and_asset_digest_checked(
    graph: &SemanticGraph,
    markers: &[&str],
    active_suite_node: Option<&str>,
) -> Result<String, EvidenceReason> {
    config_and_asset_digest_for_suite_checked(
        graph,
        markers,
        active_suite_node,
        &BTreeSet::new(),
    )
}

/// Checked variant of [`config_and_asset_digest_checked`] excluding sibling plugin test suites.
///
/// Excludes sibling test files discovered by independent test runner plugins
/// (`discovered_suite_nodes`) from invalidating unrelated suites' cache entries.
pub fn config_and_asset_digest_for_suite_checked(
    graph: &SemanticGraph,
    markers: &[&str],
    active_suite_node: Option<&str>,
    discovered_suite_nodes: &BTreeSet<NodeId>,
) -> Result<String, EvidenceReason> {
    let mut h = Sha256::new();
    h.update(b"ket-config-assets-v2:");

    let assets = graph.get_nodes_by_module("__assets__");
    for node in assets {
        if node.kind != NodeKind::Asset {
            continue;
        }
        let rel = node.file_path.as_deref().unwrap_or(&node.name);
        if let Some(active_id) = active_suite_node {
            if node.id != active_id
                && (standalone_test(rel) || discovered_suite_nodes.contains(&node.id))
            {
                continue;
            }
        }
        h.update([1u8]);
        feed_str(&mut h, &node.id);
        feed_str(&mut h, rel);
        h.update(node.merkle_digest());
    }

    for node in graph.nodes.values() {
        if node.edges.iter().any(|e| e.kind == EdgeKind::DerivedFrom) {
            h.update([5u8]);
            feed_str(&mut h, &node.id);
            h.update(node.merkle_digest());
        }
    }

    for ecosystem in ["npm", "python", "cargo"] {
        if let Some(root) = graph.dependency_root(ecosystem) {
            if is_symlink_path(root) || !root.is_dir() {
                return Err(EvidenceReason::UnknownInput);
            }
            feed_str(&mut h, ecosystem);
            feed_str(&mut h, &root.to_string_lossy());
            match ecosystem {
                "npm" => {
                    let nm = root.join("node_modules");
                    if nm.is_dir() {
                        feed_node_modules_metadata_digest(&mut h, &nm);
                    }
                }
                "python" => {
                    for sub in [".venv", "venv"] {
                        let vd = root.join(sub);
                        if vd.is_dir() {
                            feed_venv_metadata_digest(&mut h, &vd);
                        }
                    }
                }
                "cargo" => {
                    let ch = root.join(".cargo-home");
                    if ch.is_dir() {
                        feed_cargo_home_metadata_digest(&mut h, &ch)?;
                    }
                }
                _ => {}
            }
            feed_project_generated_and_native_digest(&mut h, root)?;
        }
    }
    if let Some(source) = graph.project_root() {
        if let Ok(abs_source) = std::path::absolute(source) {
            let project = resolve_project_dir(&abs_source, markers);
            if project != abs_source {
                if let Ok(files) = crate::project_files(&project) {
                    for file in files {
                        if file.starts_with(&abs_source) {
                            continue;
                        }
                        if let Ok(rel) = file.strip_prefix(&project) {
                            let rel_str = rel.to_string_lossy().replace('\\', "/");
                            if active_suite_node.is_some() && standalone_test(&rel_str) {
                                continue;
                            }
                            if let Some(digest) = file_content_sha256(&file) {
                                h.update([2u8]);
                                feed_str(&mut h, &rel_str);
                                feed_str(&mut h, &digest);
                            }
                        }
                    }
                }
            }
            let mut base_dirs: Vec<PathBuf> = vec![project.clone()];
            if abs_source != project {
                base_dirs.push(abs_source);
            }
            for lock_or_cfg in [
                "package-lock.json",
                "npm-shrinkwrap.json",
                "pnpm-lock.yaml",
                "yarn.lock",
                "bun.lock",
                "bun.lockb",
                "Cargo.lock",
                "rust-toolchain.toml",
                "rust-toolchain",
                ".cargo/config.toml",
                ".cargo/config",
                "poetry.lock",
                "uv.lock",
                "Pipfile.lock",
                "requirements.txt",
            ] {
                for base_dir in &base_dirs {
                    let candidate = base_dir.join(lock_or_cfg);
                    if let Some(digest) = file_content_sha256(&candidate) {
                        h.update([3u8]);
                        feed_str(&mut h, lock_or_cfg);
                        feed_str(&mut h, &digest);
                    }
                }
            }

            let mut hashed_nm_dirs: BTreeSet<PathBuf> = BTreeSet::new();
            for base_dir in &base_dirs {
                let nm = base_dir.join("node_modules");
                if nm.is_dir() {
                    let canon = fs::canonicalize(&nm).unwrap_or_else(|_| nm.clone());
                    if hashed_nm_dirs.insert(canon) {
                        feed_node_modules_metadata_digest(&mut h, &nm);
                    }
                }
            }

            let mut hashed_venv_dirs: BTreeSet<PathBuf> = BTreeSet::new();
            let mut venv_candidates: Vec<PathBuf> = Vec::new();
            for base_dir in &base_dirs {
                venv_candidates.push(base_dir.join(".venv"));
                venv_candidates.push(base_dir.join("venv"));
            }
            let py_cmd = resolve_python_for_graph(graph);
            if let Some(py_venv) = venv_root_from_interpreter(&py_cmd) {
                venv_candidates.push(py_venv);
            }
            for venv_dir in venv_candidates {
                if venv_dir.is_dir() {
                    let canon = fs::canonicalize(&venv_dir).unwrap_or_else(|_| venv_dir.clone());
                    if hashed_venv_dirs.insert(canon) {
                        feed_venv_metadata_digest(&mut h, &venv_dir);
                    }
                }
            }

            for base_dir in &base_dirs {
                if base_dir.is_dir() {
                    feed_project_generated_and_native_digest(&mut h, base_dir)?;
                }
            }
        }
    }

    Ok(hex::encode(h.finalize()))
}

fn venv_root_from_interpreter(interpreter: &str) -> Option<PathBuf> {
    let p = Path::new(interpreter);
    let parent = p.parent()?;
    let parent_name = parent.file_name()?.to_str()?;
    if parent_name.eq_ignore_ascii_case("bin") || parent_name.eq_ignore_ascii_case("scripts") {
        let root = parent.parent()?;
        if root.join("pyvenv.cfg").is_file() {
            return Some(root.to_path_buf());
        }
    }
    None
}

fn feed_node_modules_metadata_digest(h: &mut Sha256, nm_dir: &Path) {
    h.update(b"ket-nm-meta-v1:");
    for state_file in [
        ".package-lock.json",
        ".modules.yaml",
        ".yarn-integrity",
        ".yarn-state.yml",
    ] {
        let candidate = nm_dir.join(state_file);
        if let Some(digest) = file_content_sha256(&candidate) {
            h.update([1u8]);
            feed_str(h, state_file);
            feed_str(h, &digest);
        }
    }
    let Ok(rd) = fs::read_dir(nm_dir) else {
        return;
    };
    let mut entries: Vec<(String, PathBuf)> = rd
        .flatten()
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, path) in entries {
        if name.starts_with('.') {
            continue;
        }
        if name.starts_with('@') {
            if let Ok(scope_rd) = fs::read_dir(&path) {
                let mut scoped: Vec<(String, PathBuf)> = scope_rd
                    .flatten()
                    .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
                    .collect();
                scoped.sort_by(|a, b| a.0.cmp(&b.0));
                for (pkg_name, pkg_path) in scoped {
                    let full_name = format!("{name}/{pkg_name}");
                    h.update([2u8]);
                    feed_str(h, &full_name);
                    if let Some(digest) = file_content_sha256(&pkg_path.join("package.json")) {
                        h.update([1u8]);
                        feed_str(h, &digest);
                    } else {
                        h.update([0u8]);
                    }
                    feed_package_native_binaries(h, &pkg_path);
                }
            }
        } else if path.is_dir() {
            h.update([2u8]);
            feed_str(h, &name);
            if let Some(digest) = file_content_sha256(&path.join("package.json")) {
                h.update([1u8]);
                feed_str(h, &digest);
            } else {
                h.update([0u8]);
            }
            feed_package_native_binaries(h, &path);
        }
    }
}

fn feed_venv_metadata_digest(h: &mut Sha256, venv_dir: &Path) {
    h.update(b"ket-venv-meta-v1:");
    if let Some(digest) = file_content_sha256(&venv_dir.join("pyvenv.cfg")) {
        h.update([1u8]);
        feed_str(h, "pyvenv.cfg");
        feed_str(h, &digest);
    }

    let mut site_dirs: Vec<(String, PathBuf)> = Vec::new();
    let mut seen_canon: BTreeSet<PathBuf> = BTreeSet::new();
    let mut push_site_dir = |label: String, dir: PathBuf| {
        if dir.is_dir() {
            let canon = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
            if seen_canon.insert(canon) {
                site_dirs.push((label, dir));
            }
        }
    };

    push_site_dir(
        "Lib/site-packages".to_owned(),
        venv_dir.join("Lib").join("site-packages"),
    );
    for lib_name in ["lib", "lib64"] {
        let lib_dir = venv_dir.join(lib_name);
        if let Ok(rd) = fs::read_dir(&lib_dir) {
            let mut subdirs: Vec<(String, PathBuf)> = rd
                .flatten()
                .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
                .collect();
            subdirs.sort_by(|a, b| a.0.cmp(&b.0));
            for (sub, sub_path) in subdirs {
                if sub.starts_with("python") && sub_path.is_dir() {
                    push_site_dir(
                        format!("{lib_name}/{sub}/site-packages"),
                        sub_path.join("site-packages"),
                    );
                }
            }
        }
    }
    site_dirs.sort_by(|a, b| a.0.cmp(&b.0));

    for (label, site_dir) in site_dirs {
        h.update([4u8]);
        feed_str(h, &label);
        let Ok(rd) = fs::read_dir(&site_dir) else {
            continue;
        };
        let mut entries: Vec<(String, PathBuf)> = rd
            .flatten()
            .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        h.update((entries.len() as u64).to_be_bytes());
        for (name, path) in entries {
            if name == "__pycache__" {
                continue;
            }
            feed_str(h, &name);
            let Ok(meta) = fs::metadata(&path) else {
                h.update([0u8]);
                continue;
            };
            if meta.is_dir() && (name.ends_with(".dist-info") || name.ends_with(".egg-info")) {
                h.update([1u8]);
                for meta_file in [
                    "METADATA",
                    "RECORD",
                    "WHEEL",
                    "INSTALLER",
                    "direct_url.json",
                    "PKG-INFO",
                    "SOURCES.txt",
                    "top_level.txt",
                    "entry_points.txt",
                ] {
                    if let Some(digest) = file_content_sha256(&path.join(meta_file)) {
                        h.update([1u8]);
                        feed_str(h, meta_file);
                        feed_str(h, &digest);
                    }
                }
            } else if meta.is_file()
                && (Path::new(&name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("pth"))
                    || name.ends_with(".egg-link")
                    || name.ends_with(".egg-info"))
            {
                h.update([2u8]);
                if let Some(digest) = file_content_sha256(&path) {
                    feed_str(h, &digest);
                }
            } else if meta.is_file() {
                h.update([3u8]);
                if let Some(digest) = file_content_sha256(&path) {
                    feed_str(h, &digest);
                } else {
                    h.update(meta.len().to_be_bytes());
                }
            } else if meta.is_dir() {
                h.update([4u8]);
                if let Some(digest) = file_content_sha256(&path.join("__init__.py")) {
                    h.update([1u8]);
                    feed_str(h, &digest);
                } else {
                    h.update([0u8]);
                }
                feed_package_native_binaries(h, &path);
            } else {
                h.update([0u8]);
            }
        }
    }
}

/// Returns `true` when `node` is a compiler config, manifest, lockfile, or declaration asset
/// whose modification can invalidate unchanged source files across the entire language graph.
pub fn is_config_manifest_or_decl_asset(node: &SemanticNode) -> bool {
    if node.kind != NodeKind::Asset {
        return false;
    }
    let rel = node
        .file_path
        .as_deref()
        .unwrap_or(&node.name)
        .replace('\\', "/");
    let lower = rel.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    if file_name.ends_with(".d.ts")
        || file_name.ends_with(".d.mts")
        || file_name.ends_with(".d.cts")
        || file_name.ends_with(".d.tsx")
        || Path::new(file_name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("pyi") || ext.eq_ignore_ascii_case("pth"))
    {
        return true;
    }
    matches!(
        file_name,
        "package.json"
            | "package-lock.json"
            | "npm-shrinkwrap.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "bun.lock"
            | "bun.lockb"
            | "cargo.toml"
            | "cargo.lock"
            | "rust-toolchain"
            | "rust-toolchain.toml"
            | "build.rs"
            | "pyproject.toml"
            | "setup.py"
            | "setup.cfg"
            | "poetry.lock"
            | "uv.lock"
            | "pipfile"
            | "pipfile.lock"
            | "mypy.ini"
            | ".mypy.ini"
            | "pyrightconfig.json"
            | "ruff.toml"
            | ".ruff.toml"
            | "pytest.ini"
            | "tox.ini"
            | "conftest.py"
            | "tsconfig.json"
            | "jsconfig.json"
            | "svelte.config.js"
            | "svelte.config.mjs"
            | "svelte.config.cjs"
            | "svelte.config.ts"
            | "vite.config.js"
            | "vite.config.mjs"
            | "vite.config.cjs"
            | "vite.config.ts"
            | "vitest.config.js"
            | "vitest.config.mjs"
            | "vitest.config.cjs"
            | "vitest.config.ts"
            | "jest.config.js"
            | "jest.config.mjs"
            | "jest.config.cjs"
            | "jest.config.ts"
            | "jest.config.json"
            | "babel.config.js"
            | "babel.config.cjs"
            | "babel.config.mjs"
            | "babel.config.json"
    ) || (file_name.starts_with("tsconfig.")
        && Path::new(file_name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json")))
        || (file_name.starts_with("jsconfig.")
            && Path::new(file_name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json")))
        || (file_name.starts_with("requirements")
            && Path::new(file_name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("txt")))
        || lower.ends_with("/.cargo/config")
        || lower.ends_with("/.cargo/config.toml")
        || lower == ".cargo/config"
        || lower == ".cargo/config.toml"
}

/// Returns `true` if any changed node in `changed_ids` (in `base` or `candidate`) is a compiler
/// config, manifest, lockfile, or declaration asset.
pub fn changed_touches_config_or_decl_asset(
    base: &SemanticGraph,
    candidate: &SemanticGraph,
    changed_ids: &BTreeSet<NodeId>,
) -> bool {
    changed_ids.iter().any(|id| {
        base.get_node(id)
            .into_iter()
            .chain(candidate.get_node(id))
            .any(is_config_manifest_or_decl_asset)
    })
}

const fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn contains_call_token(code: &str, ident: &str) -> bool {
    let bytes = code.as_bytes();
    let ident_len = ident.len();
    let mut start = 0;
    while let Some(rel) = code[start..].find(ident) {
        let idx = start + rel;
        let before_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
        let after_idx = idx + ident_len;
        if before_ok && code[after_idx..].trim_start().starts_with('(') {
            return true;
        }
        start = after_idx;
    }
    false
}

/// Returns `true` if `code` uses a dynamic import / runtime include construct whose targets
/// cannot be bounded statically from explicit graph edges.
pub fn code_has_dynamic_import(language: &str, code: &str) -> bool {
    match language {
        "ts" | "js" | "tsx" | "jsx" | "svelte" => {
            contains_call_token(code, "import")
                || contains_call_token(code, "require")
                || code.contains("require.resolve(")
        }
        "py" => {
            code.contains("importlib.import_module")
                || code.contains("importlib.util.spec_from_file_location")
                || contains_call_token(code, "__import__")
        }
        "rs" => {
            code.contains("include!(")
                || code.contains("include_str!(")
                || code.contains("include_bytes!(")
                || code.contains("#[path")
        }
        _ => false,
    }
}

fn collect_all_nodes_for_language_group(
    graph: &SemanticGraph,
    language: &str,
    out: &mut BTreeSet<NodeId>,
) {
    let langs: &[&str] = match language {
        "ts" | "svelte" => &["ts", "svelte"],
        "rs" => &["rs"],
        "py" => &["py"],
        other => &[other],
    };
    let include_tauri = langs.contains(&"rs") || langs.contains(&"svelte");
    for node in graph.nodes.values() {
        let matched = if node.kind.is_polyglot_resource() {
            include_tauri
        } else {
            node.kind != NodeKind::Asset && langs.contains(&node.language.as_str())
        };
        if matched {
            out.insert(node.id.clone());
        }
    }
}

fn all_nodes_for_langs(graph: &SemanticGraph, langs: &[&str]) -> BTreeSet<NodeId> {
    let include_tauri = langs.contains(&"rs") || langs.contains(&"svelte");
    graph
        .nodes
        .values()
        .filter(|node| {
            if node.kind.is_polyglot_resource() {
                include_tauri
            } else {
                node.kind != NodeKind::Asset && langs.contains(&node.language.as_str())
            }
        })
        .map(|node| node.id.clone())
        .collect()
}

/// Expand `seeds` to the full local transitive dependency closure.
///
/// Returns `(closure, widened)` where `widened` is `true` when unresolved relative imports,
/// non-relative/path-alias imports, or dynamic imports forced conservative expansion to the
/// full language graph.
pub fn expand_local_closure_with_completeness(
    graph: &SemanticGraph,
    seeds: &BTreeSet<NodeId>,
) -> (BTreeSet<NodeId>, bool) {
    let mut closure = graph.forward_closure(seeds);
    let mut visited_specs = BTreeSet::new();
    let mut expanded_full_langs: BTreeSet<String> = BTreeSet::new();
    let mut extra_seeds = BTreeSet::new();

    loop {
        extra_seeds.clear();
        for id in &closure {
            let Some(node) = graph.get_node(id) else {
                continue;
            };
            if node.kind == NodeKind::Asset {
                continue;
            }
            let base_path = node.file_path.as_deref().unwrap_or(&node.module);
            let mut needs_full_lang = code_has_dynamic_import(&node.language, &node.body);

            for imp in &node.external_imports {
                if !imp.specifier.starts_with('.') {
                    needs_full_lang = true;
                    continue;
                }
                let key = (
                    node.language.clone(),
                    base_path.to_owned(),
                    imp.specifier.clone(),
                );
                if !visited_specs.insert(key) {
                    continue;
                }
                let mut resolved_any = false;
                if node.language == "py" {
                    let py_mod = crate::python::resolve_py_import_module(base_path, &imp.specifier);
                    for cand_mod in [py_mod.clone(), format!("{py_mod}____init__")] {
                        for target in graph.get_nodes_by_module(&cand_mod) {
                            resolved_any = true;
                            if !closure.contains(&target.id) {
                                extra_seeds.insert(target.id.clone());
                            }
                        }
                    }
                } else if let Some(rel) = resolve_relative_specifier(base_path, &imp.specifier) {
                    let stem = strip_known_ext(&rel);
                    let mod_name = crate::ts::file_to_ts_module(Path::new(""), Path::new(stem));
                    for candidate_mod in [mod_name.clone(), format!("{mod_name}__index")] {
                        for target in graph.get_nodes_by_module(&candidate_mod) {
                            resolved_any = true;
                            if !closure.contains(&target.id) {
                                extra_seeds.insert(target.id.clone());
                            }
                        }
                    }
                    for asset_rel in [
                        rel.clone(),
                        format!("{rel}.ts"),
                        format!("{rel}.tsx"),
                        format!("{rel}.d.ts"),
                        format!("{rel}.js"),
                        format!("{rel}.mjs"),
                        format!("{rel}.cjs"),
                        format!("{rel}.svelte"),
                        format!("{rel}.json"),
                    ] {
                        if let Some(asset) = graph.find_by_module_and_name("__assets__", &asset_rel)
                        {
                            resolved_any = true;
                            if !closure.contains(&asset.id) {
                                extra_seeds.insert(asset.id.clone());
                            }
                        }
                    }
                }
                if !resolved_any {
                    needs_full_lang = true;
                }
            }

            if needs_full_lang && expanded_full_langs.insert(node.language.as_str().to_owned()) {
                let mut full_nodes = BTreeSet::new();
                collect_all_nodes_for_language_group(graph, &node.language, &mut full_nodes);
                for fid in full_nodes {
                    if !closure.contains(&fid) {
                        extra_seeds.insert(fid);
                    }
                }
            }
        }
        if extra_seeds.is_empty() {
            break;
        }
        closure.extend(graph.forward_closure(&extra_seeds));
    }
    (closure, !expanded_full_langs.is_empty())
}

/// Expand `seeds` to the full local transitive dependency closure.
///
/// Includes same-module siblings, outgoing edges, span-indexed refs, legacy `@{nodeId}` refs,
/// and relative `external_imports`. Unresolved, non-relative/path-alias, or dynamic imports
/// conservatively widen to the full language graph.
pub fn expand_local_closure(graph: &SemanticGraph, seeds: &BTreeSet<NodeId>) -> BTreeSet<NodeId> {
    expand_local_closure_with_completeness(graph, seeds).0
}

fn resolve_relative_specifier(base_path: &str, specifier: &str) -> Option<String> {
    let mut parts: Vec<&str> = base_path.split('/').collect();
    if parts.len() > 1 {
        parts.pop();
    } else {
        parts.clear();
    }
    for part in specifier.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            _ => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

fn strip_known_ext(path: &str) -> &str {
    for ext in [".tsx", ".ts", ".jsx", ".js", ".mjs", ".cjs", ".py", ".rs"] {
        if let Some(stem) = path.strip_suffix(ext) {
            return stem;
        }
    }
    path
}

/// Compute the transitive subgraph node set relevant to an inline `witness`.
pub fn witness_subgraph_nodes(
    graph: &SemanticGraph,
    witness: &Witness,
    langs: Option<&[&str]>,
) -> BTreeSet<NodeId> {
    let full_for_langs = || -> BTreeSet<NodeId> {
        graph
            .nodes
            .values()
            .filter(|n| {
                !matches!(n.kind, NodeKind::Asset)
                    && langs.is_none_or(|ls| {
                        ls.contains(&n.language.as_str()) || n.kind.is_polyglot_resource()
                    })
            })
            .map(|n| n.id.clone())
            .collect()
    };
    if witness.target_nodes.is_empty() {
        return full_for_langs();
    }
    let witness_has_dyn = langs.map_or_else(
        || {
            witness.target_nodes.iter().any(|id| {
                graph
                    .get_node(id)
                    .is_some_and(|n| code_has_dynamic_import(&n.language, &witness.code))
            })
        },
        |ls| ls.iter().any(|l| code_has_dynamic_import(l, &witness.code)),
    );
    if witness_has_dyn {
        return full_for_langs();
    }
    let mut seeds: BTreeSet<NodeId> = witness.target_nodes.iter().cloned().collect();
    seeds.extend(extract_template_refs(&witness.code));
    expand_local_closure(graph, &seeds)
}

/// Compute the transitive subgraph node set relevant to a project test `suite`.
pub fn suite_subgraph_nodes(
    graph: &SemanticGraph,
    suite_node_id: &str,
    suite_path: &str,
    suite_lang: &str,
    source_code: &str,
    target_nodes: &[NodeId],
) -> BTreeSet<NodeId> {
    let mut seeds: BTreeSet<NodeId> = target_nodes.iter().cloned().collect();
    seeds.insert(suite_node_id.to_owned());
    let mut needs_full_lang = code_has_dynamic_import(suite_lang, source_code);
    if suite_lang == "ts" || suite_lang == "svelte" {
        for imp in crate::ts::imports(suite_path, source_code).unwrap_or_else(|_| {
            needs_full_lang = true;
            vec![]
        }) {
            if !imp.specifier.starts_with('.') {
                needs_full_lang = true;
                continue;
            }
            let mut resolved_any = false;
            if let Some(rel) = resolve_relative_specifier(suite_path, &imp.specifier) {
                let stem = strip_known_ext(&rel);
                let module = crate::ts::file_to_ts_module(Path::new(""), Path::new(stem));
                for cand in [module.clone(), format!("{module}__index")] {
                    for node in graph.get_nodes_by_module(&cand) {
                        resolved_any = true;
                        seeds.insert(node.id.clone());
                    }
                }
            }
            if !resolved_any {
                needs_full_lang = true;
            }
        }
    } else if suite_lang == "py" {
        let imports = crate::python::imports(source_code).unwrap_or_else(|_| {
            needs_full_lang = true;
            BTreeMap::new()
        });
        for (_, (module, _)) in imports {
            let mod_key = crate::python::resolve_py_import_module(suite_path, &module);
            let mut resolved_any = false;
            for cand in [mod_key.clone(), format!("{mod_key}____init__")] {
                for node in graph.get_nodes_by_module(&cand) {
                    resolved_any = true;
                    seeds.insert(node.id.clone());
                }
            }
            if !resolved_any {
                needs_full_lang = true;
            }
        }
    }
    if needs_full_lang {
        collect_all_nodes_for_language_group(graph, suite_lang, &mut seeds);
    }
    expand_local_closure(graph, &seeds)
}

/// Compute the full-language subgraph digest and whether any node in it carries `EdgeKind::EffectNet`.
///
/// Memoized by `(graph.merkle_root_hex(), lang_group)` so repeated lookups on large graphs are `O(1)`.
pub fn full_language_subgraph_digest(
    graph: &SemanticGraph,
    lang_group: &str,
    langs: &[&str],
) -> (String, bool) {
    let key = (graph.merkle_root_hex(), lang_group.to_owned());
    let cached = full_lang_digest_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&key)
        .cloned();
    if let Some(hit) = cached {
        return hit;
    }

    let include_tauri = langs.contains(&"rs") || langs.contains(&"svelte");
    let mut ids = BTreeSet::new();
    let mut has_net = false;
    for node in graph.nodes.values() {
        let matched = if node.kind.is_polyglot_resource() {
            include_tauri
        } else {
            node.kind != NodeKind::Asset && langs.contains(&node.language.as_str())
        };
        if matched {
            if !has_net && node.edges.iter().any(|e| e.kind == EdgeKind::EffectNet) {
                has_net = true;
            }
            ids.insert(node.id.clone());
        }
    }
    let digest = graph.subgraph_digest(&ids);
    let result = (digest, has_net);
    let mut cache = full_lang_digest_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if cache.len() > 1_024 {
        cache.clear();
    }
    cache.insert(key, result.clone());
    result
}

/// Compute the dirty-cone subgraph node set restricted to `langs` for an incremental transition
/// from `base` to `candidate`.
///
/// Falls back to the full language node set whenever compiler config / manifest / declaration
/// assets change, unresolved / non-relative / dynamic imports are encountered, or an asset
/// change would otherwise yield an empty language cone.
pub fn dirty_cone_for_langs(
    base: &SemanticGraph,
    candidate: &SemanticGraph,
    changed_ids: &BTreeSet<NodeId>,
    langs: &[&str],
) -> BTreeSet<NodeId> {
    if changed_touches_config_or_decl_asset(base, candidate, changed_ids) {
        return all_nodes_for_langs(candidate, langs);
    }
    let include_tauri = langs.contains(&"rs") || langs.contains(&"svelte");
    let cone = candidate.verification_cone(Some(base), changed_ids);
    let (expanded, widened) = expand_local_closure_with_completeness(candidate, &cone);
    if widened {
        return all_nodes_for_langs(candidate, langs);
    }
    let filtered: BTreeSet<NodeId> = expanded
        .into_iter()
        .filter(|id| {
            let node_opt = candidate.get_node(id).or_else(|| base.get_node(id));
            let Some(node) = node_opt else {
                return true;
            };
            if node.kind.is_polyglot_resource() {
                include_tauri
            } else {
                node.kind != NodeKind::Asset && langs.contains(&node.language.as_str())
            }
        })
        .collect();
    if filtered.is_empty() && changed_touches_langs_or_assets(base, candidate, changed_ids, langs) {
        return all_nodes_for_langs(candidate, langs);
    }
    filtered
}

/// Returns `true` when incremental verification of `langs` across `base -> candidate` MUST use
/// the full-language graph digest rather than a narrow dirty-cone cache key.
pub fn dirty_cone_requires_full_graph(
    base: &SemanticGraph,
    candidate: &SemanticGraph,
    changed_ids: &BTreeSet<NodeId>,
    langs: &[&str],
) -> bool {
    if changed_touches_config_or_decl_asset(base, candidate, changed_ids) {
        return true;
    }
    let touches_any_asset = changed_ids.iter().any(|id| {
        base.get_node(id)
            .into_iter()
            .chain(candidate.get_node(id))
            .any(|node| node.kind == NodeKind::Asset)
    });
    if touches_any_asset {
        return true;
    }
    let cone = candidate.verification_cone(Some(base), changed_ids);
    let (expanded, widened) = expand_local_closure_with_completeness(candidate, &cone);
    if widened {
        return true;
    }
    let include_tauri = langs.contains(&"rs") || langs.contains(&"svelte");
    let has_lang_node = expanded.iter().any(|id| {
        candidate
            .get_node(id)
            .or_else(|| base.get_node(id))
            .is_some_and(|node| {
                if node.kind.is_polyglot_resource() {
                    include_tauri
                } else {
                    node.kind != NodeKind::Asset && langs.contains(&node.language.as_str())
                }
            })
    });
    !has_lang_node && !all_nodes_for_langs(candidate, langs).is_empty()
}

/// Returns `true` if any node in `changed_ids` belongs to `langs` or is a `NodeKind::Asset`.
pub fn changed_touches_langs_or_assets(
    base: &SemanticGraph,
    candidate: &SemanticGraph,
    changed_ids: &BTreeSet<NodeId>,
    langs: &[&str],
) -> bool {
    let include_tauri = langs.contains(&"rs") || langs.contains(&"svelte");
    changed_ids.iter().any(|id| {
        base.get_node(id)
            .into_iter()
            .chain(candidate.get_node(id))
            .any(|node| match node.kind {
                NodeKind::Asset => true,
                ref k if k.is_polyglot_resource() => include_tauri,
                _ => langs.contains(&node.language.as_str()),
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ket_core::{Contract, Edge, SemanticNode};

    fn dummy_key(tag: &str) -> VerificationCacheKey {
        VerificationCacheKey {
            verifier_fingerprint: format!("fp-{tag}"),
            witness_or_suite_hash: format!("wit-{tag}"),
            transitive_subgraph_digest: format!("sub-{tag}"),
            config_and_asset_digest: format!("cfg-{tag}"),
        }
    }

    #[test]
    fn disk_cache_enforces_lru_bounds_ttl_and_recovers_from_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let cache = VerificationCache::open(
            dir.path(),
            VerificationCacheConfig {
                max_bytes: 1024 * 1024,
                max_entries: 2,
                default_ttl_secs: None,
                seeded_ttl_secs: 60,
                enabled: true,
                ..VerificationCacheConfig::default()
            },
        );
        cache.set_clock_override(Some(1_000));

        let k1 = dummy_key("1");
        let k2 = dummy_key("2");
        let k3 = dummy_key("3");

        cache.put(
            &k1,
            DeterminismTier::DeterministicTypecheck,
            CachedVerificationPayload::Typecheck {
                type_errors: vec![],
            },
        );
        cache.put(
            &k2,
            DeterminismTier::DeterministicTypecheck,
            CachedVerificationPayload::Typecheck {
                type_errors: vec!["err-2".into()],
            },
        );
        assert!(cache
            .get(&k1, DeterminismTier::DeterministicTypecheck)
            .is_some());

        cache.put(
            &k3,
            DeterminismTier::DeterministicTypecheck,
            CachedVerificationPayload::Typecheck {
                type_errors: vec![],
            },
        );
        assert!(cache
            .get(&k1, DeterminismTier::DeterministicTypecheck)
            .is_some());
        assert!(cache
            .get(&k2, DeterminismTier::DeterministicTypecheck)
            .is_none());
        assert!(cache
            .get(&k3, DeterminismTier::DeterministicTypecheck)
            .is_some());
        assert_eq!(cache.stats().evictions, 1);

        let k_seeded = dummy_key("seeded");
        let seeded_tier = DeterminismTier::SeededBounded { seed: 42 };
        cache.put(
            &k_seeded,
            seeded_tier,
            CachedVerificationPayload::Typecheck {
                type_errors: vec![],
            },
        );
        assert!(cache.get(&k_seeded, seeded_tier).is_some());
        cache.set_clock_override(Some(1_061));
        assert!(cache.get(&k_seeded, seeded_tier).is_none());

        let k3_path = entry_path(dir.path(), &k3.digest_hex());
        fs::write(&k3_path, b"{corrupt json").unwrap();
        let insp = inspect_cache_dir(dir.path(), false);
        assert!(insp.present);
        assert_eq!(insp.corrupt_entries, 1);
        assert!(cache
            .get(&k3, DeterminismTier::DeterministicTypecheck)
            .is_none());
        assert!(cache.stats().corrupt_entries_ignored >= 1);

        cache.put(
            &dummy_key("net"),
            DeterminismTier::NonDeterministic,
            CachedVerificationPayload::Typecheck {
                type_errors: vec![],
            },
        );
        assert!(cache
            .get(&dummy_key("net"), DeterminismTier::NonDeterministic)
            .is_none());
        assert!(cache.stats().bypassed_non_deterministic >= 1);
    }

    #[test]
    fn transient_errors_are_never_cached_while_deterministic_failures_are() {
        let cache = VerificationCache::in_memory(VerificationCacheConfig::default());
        let k_timeout = dummy_key("timeout");
        cache.put(
            &k_timeout,
            DeterminismTier::DeterministicUnit,
            CachedVerificationPayload::InlineWitness {
                result: WitnessResult {
                    witness_id: "w1".into(),
                    description: "t".into(),
                    passed: false,
                    error: Some("Witness timed out after 10000ms".into()),
                    sandbox: None,
                    counterexample: None,
                },
            },
        );
        assert!(cache
            .get(&k_timeout, DeterminismTier::DeterministicUnit)
            .is_none());

        let k_unsandboxed = dummy_key("unsandboxed");
        cache.put(
            &k_unsandboxed,
            DeterminismTier::DeterministicUnit,
            CachedVerificationPayload::InlineWitness {
                result: WitnessResult {
                    witness_id: "w_unsafe".into(),
                    description: "t".into(),
                    passed: true,
                    error: None,
                    sandbox: Some(ket_core::SandboxTelemetry {
                        backend: "unsandboxed-fallback".into(),
                        enforced: false,
                        network_isolated: false,
                        filesystem_isolated: false,
                        resource_limited: true,
                        allow_network: false,
                        unsafe_unsandboxed: true,
                        violations: vec![],
                        detail: None,
                    }),
                    counterexample: None,
                },
            },
        );
        assert!(cache
            .get(&k_unsandboxed, DeterminismTier::DeterministicUnit)
            .is_none());

        let k_fail = dummy_key("fail");
        cache.put(
            &k_fail,
            DeterminismTier::DeterministicUnit,
            CachedVerificationPayload::InlineWitness {
                result: WitnessResult {
                    witness_id: "w2".into(),
                    description: "t".into(),
                    passed: false,
                    error: Some("AssertionError: expected 42".into()),
                    sandbox: None,
                    counterexample: None,
                },
            },
        );
        let hit = cache
            .get(&k_fail, DeterminismTier::DeterministicUnit)
            .expect("deterministic failure must hit negative cache");
        assert!(!hit.is_positive());
        assert_eq!(cache.stats().negative_hits, 1);
    }

    #[test]
    fn subgraph_digest_detects_effect_net_and_transitive_dependency_changes() {
        use ket_core::{SpanBindingMode, SymbolRefTarget, SymbolSpanKind, SymbolSpanRef};

        let leaf = SemanticNode {
            id: "leaf".into(),
            module: "m_leaf".into(),
            kind: NodeKind::Function,
            name: "leaf".into(),
            language: "py".into(),
            file_path: Some("m_leaf.py".into()),
            directive: None,
            order_rank: None,
            leading_trivia: None,
            previous_names: vec![],
            exported: true,
            is_default_export: false,
            contract: Contract {
                signature: "def leaf() -> int:".into(),
                behavior_tags: vec![],
                signature_spans: vec![],
            },
            body: "def leaf() -> int:\n    return 1".into(),
            edges: vec![],
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: vec![SymbolSpanRef {
                start: 4,
                end: 8,
                target: SymbolRefTarget::SelfDecl,
                kind: SymbolSpanKind::Declaration,
                binding_mode: SpanBindingMode::Direct,
            }],
            span_indexed: true,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        };
        let caller = SemanticNode {
            id: "caller".into(),
            module: "m_caller".into(),
            kind: NodeKind::Function,
            name: "caller".into(),
            language: "py".into(),
            file_path: Some("m_caller.py".into()),
            directive: None,
            order_rank: None,
            leading_trivia: None,
            previous_names: vec![],
            exported: true,
            is_default_export: false,
            contract: Contract {
                signature: "def caller() -> int:".into(),
                behavior_tags: vec![],
                signature_spans: vec![],
            },
            body: "def caller() -> int:\n    return leaf() + 1".into(),
            edges: vec![Edge {
                to: "leaf".into(),
                kind: EdgeKind::Calls,
            }],
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: vec![
                SymbolSpanRef {
                    start: 4,
                    end: 10,
                    target: SymbolRefTarget::SelfDecl,
                    kind: SymbolSpanKind::Declaration,
                    binding_mode: SpanBindingMode::Direct,
                },
                SymbolSpanRef {
                    start: 32,
                    end: 36,
                    target: SymbolRefTarget::Node {
                        node_id: "leaf".into(),
                    },
                    kind: SymbolSpanKind::Reference,
                    binding_mode: SpanBindingMode::Direct,
                },
            ],
            span_indexed: true,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        };
        let g1 = SemanticGraph::new([leaf.clone(), caller.clone()]);
        let w = Witness {
            id: "w1".into(),
            description: "caller".into(),
            code: "assert caller() == 2".into(),
            target_nodes: vec!["caller".into()],
        };
        let cone1 = witness_subgraph_nodes(&g1, &w, Some(&["py"]));
        assert!(cone1.contains("caller") && cone1.contains("leaf"));
        let d1 = g1.subgraph_digest(&cone1);
        assert!(!g1.has_effect_in_subgraph(&cone1, &EdgeKind::EffectNet));

        let mut caller_span_edited = caller.clone();
        caller_span_edited.symbol_spans.pop();
        let g_span = SemanticGraph::new([leaf.clone(), caller_span_edited]);
        let d_span = g_span.subgraph_digest(&cone1);
        assert_ne!(
            d1, d_span,
            "modifying symbol_spans alone must change subgraph_digest and bust the cache"
        );

        let mut leaf2 = leaf;
        leaf2.body = "def leaf() -> int:\n    return 2".into();
        leaf2.edges.push(Edge {
            to: "effect:net:requests.get".into(),
            kind: EdgeKind::EffectNet,
        });
        let g2 = SemanticGraph::new([leaf2, caller]);
        let cone2 = witness_subgraph_nodes(&g2, &w, Some(&["py"]));
        let d2 = g2.subgraph_digest(&cone2);
        assert_ne!(d1, d2);
        assert!(g2.has_effect_in_subgraph(&cone2, &EdgeKind::EffectNet));
    }

    #[test]
    fn disk_cache_authenticates_entries_with_keyed_mac_and_rejects_tampering_and_unverified_files() {
        let dir = tempfile::tempdir().unwrap();
        let cache = VerificationCache::open(dir.path(), VerificationCacheConfig::default());
        let key = dummy_key("mac");
        let tier = DeterminismTier::DeterministicUnit;
        let payload = CachedVerificationPayload::InlineWitness {
            result: WitnessResult {
                witness_id: "w_mac".into(),
                description: "fail".into(),
                passed: false,
                error: Some("assertion failed".into()),
                sandbox: None,
                counterexample: None,
            },
        };
        cache.put(&key, tier, payload.clone());

        let key_file = dir.path().join(MAC_KEY_FILE);
        assert!(key_file.is_file(), "MAC key file must be created on disk");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "MAC key must have 0600 permissions");
        }

        let reopened = VerificationCache::open(dir.path(), VerificationCacheConfig::default());
        assert_eq!(reopened.get(&key, tier), Some(payload.clone()));

        let entry_file = entry_path(dir.path(), &key.digest_hex());
        let orig_json = fs::read_to_string(&entry_file).unwrap();
        let tampered_json = orig_json.replace("\"passed\":false", "\"passed\":true");
        assert_ne!(orig_json, tampered_json);
        fs::write(&entry_file, &tampered_json).unwrap();
        let insp_tampered = inspect_cache_dir(dir.path(), false);
        assert_eq!(insp_tampered.valid_entries, 0);
        assert_eq!(insp_tampered.corrupt_entries, 1);
        assert!(
            reopened.get(&key, tier).is_none(),
            "tampered disk cache entry must fail MAC check"
        );
        assert!(
            !entry_file.exists(),
            "tampered disk cache entry must be purged on failed read"
        );

        let legacy_payload_json = serde_json::to_vec(&payload).unwrap();
        let unkeyed_sha = hex::encode(Sha256::digest(&legacy_payload_json));
        let legacy_entry = serde_json::json!({
            "schemaVersion": 1,
            "keyDigest": key.digest_hex(),
            "key": key,
            "tier": tier,
            "createdAtUnix": 100,
            "lastAccessedUnix": 100,
            "accessSeq": 1,
            "payload": payload,
            "payloadSha256": unkeyed_sha,
        });
        fs::create_dir_all(entry_file.parent().unwrap()).unwrap();
        fs::write(&entry_file, serde_json::to_vec(&legacy_entry).unwrap()).unwrap();
        assert!(
            reopened.get(&key, tier).is_none(),
            "legacy unkeyed-SHA256 entry must fail closed"
        );

        let dir_b = tempfile::tempdir().unwrap();
        let cache_b = VerificationCache::open(dir_b.path(), VerificationCacheConfig::default());
        cache_b.put(&dummy_key("seed_b"), tier, payload.clone());
        cache.put(&key, tier, payload);
        let entry_a = fs::read(entry_path(dir.path(), &key.digest_hex())).unwrap();
        let entry_b_path = entry_path(dir_b.path(), &key.digest_hex());
        fs::create_dir_all(entry_b_path.parent().unwrap()).unwrap();
        fs::write(&entry_b_path, &entry_a).unwrap();
        assert!(
            cache_b.get(&key, tier).is_none(),
            "entry MAC'd with another cache's key must be rejected fail-closed"
        );

        fs::remove_file(&key_file).unwrap();
        let insp_no_key = inspect_cache_dir(dir.path(), false);
        assert_eq!(insp_no_key.valid_entries, 0);
        assert_eq!(insp_no_key.corrupt_entries, 1);
        assert!(
            reopened.get(&key, tier).is_none(),
            "entries without a valid .mac.key must fail closed"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_c = tempfile::tempdir().unwrap();
            let cache_c = VerificationCache::open(dir_c.path(), VerificationCacheConfig::default());
            cache_c.put(
                &key,
                DeterminismTier::DeterministicTypecheck,
                CachedVerificationPayload::Typecheck {
                    type_errors: vec![],
                },
            );
            let key_c = dir_c.path().join(MAC_KEY_FILE);
            fs::set_permissions(&key_c, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(
                !cache_c.has_positive_entry(&key, DeterminismTier::DeterministicTypecheck),
                "overly permissive .mac.key must fail closed on has_positive_entry"
            );
            assert!(
                cache_c
                    .get(&key, DeterminismTier::DeterministicTypecheck)
                    .is_none(),
                "overly permissive .mac.key must fail closed on get"
            );
        }
    }

    #[test]
    fn dirty_cone_and_closure_widen_on_config_assets_path_aliases_and_dynamic_imports() {
        use ket_core::ExternalImport;

        let make_ts = |id: &str, module: &str, name: &str, body: &str, imports: Vec<ExternalImport>| {
            SemanticNode {
                id: id.into(),
                module: module.into(),
                kind: NodeKind::Function,
                name: name.into(),
                language: "ts".into(),
                file_path: Some(format!("src/{module}.ts").into()),
                directive: None,
                order_rank: None,
                leading_trivia: None,
                previous_names: vec![],
                exported: true,
                is_default_export: false,
                contract: Contract {
                    signature: format!("export function {name}()"),
                    behavior_tags: vec![],
                    signature_spans: vec![],
                },
                body: body.into(),
                edges: vec![],
                external_imports: imports.into(),
                symbol_spans: vec![],
                span_indexed: true,
                assumptions: vec![],
                blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
            }
        };

        let a = make_ts("fn_a", "a", "a", "export function a() { return 1; }", vec![]);
        let b = make_ts("fn_b", "b", "b", "export function b() { return 2; }", vec![]);
        let tsconfig1 = crate::asset_node("tsconfig.json", br#"{"compilerOptions":{}}"#);
        let tsconfig2 = crate::asset_node(
            "tsconfig.json",
            br#"{"compilerOptions":{"strict":true}}"#,
        );

        let g1 = SemanticGraph::new([a.clone(), b.clone(), tsconfig1]);
        let g2 = SemanticGraph::new([a, b.clone(), tsconfig2]);
        let changed = g1.diff_node_ids(&g2);
        assert!(dirty_cone_requires_full_graph(&g1, &g2, &changed, &["ts"]));
        let cone = dirty_cone_for_langs(&g1, &g2, &changed, &["ts"]);
        assert!(
            cone.contains("fn_a") && cone.contains("fn_b"),
            "config-only change must NOT yield empty dirty_cone_for_langs: {cone:?}"
        );

        let alias_a = make_ts(
            "fn_a",
            "a",
            "a",
            "export function a() { return b(); }",
            vec![ExternalImport {
                specifier: "@/b".into(),
                clause: "import { b } from '@/b';".into(),
                is_type_only: false,
            }],
        );
        let g_alias = SemanticGraph::new([alias_a, b.clone()]);
        let seeds: BTreeSet<NodeId> = std::iter::once("fn_a".to_string()).collect();
        let (alias_closure, widened) = expand_local_closure_with_completeness(&g_alias, &seeds);
        assert!(widened, "non-relative path alias must widen closure");
        assert!(alias_closure.contains("fn_b"));

        let dyn_a = make_ts(
            "fn_a",
            "a",
            "a",
            "export async function a(m: string) { return await import(m); }",
            vec![],
        );
        let g_dyn = SemanticGraph::new([dyn_a, b.clone()]);
        let (dyn_closure, dyn_widened) = expand_local_closure_with_completeness(&g_dyn, &seeds);
        assert!(dyn_widened, "dynamic import() must widen closure");
        assert!(dyn_closure.contains("fn_b"));

        let unres_a = make_ts(
            "fn_a",
            "a",
            "a",
            "export function a() { return 1; }",
            vec![ExternalImport {
                specifier: "./missing".into(),
                clause: "import { x } from './missing';".into(),
                is_type_only: false,
            }],
        );
        let g_unres = SemanticGraph::new([unres_a, b]);
        let (unres_closure, unres_widened) =
            expand_local_closure_with_completeness(&g_unres, &seeds);
        assert!(unres_widened, "unresolved relative import must widen closure");
        assert!(unres_closure.contains("fn_b"));
    }

    #[test]
    fn config_and_asset_digest_tracks_venv_pip_installs_and_node_modules_changes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("app.py"), "def f():\n    return 1\n").unwrap();
        fs::create_dir_all(root.join(".venv/lib/python3.12/site-packages")).unwrap();
        fs::write(root.join(".venv/pyvenv.cfg"), "home = /usr/bin\n").unwrap();
        fs::create_dir_all(root.join("node_modules/alpha")).unwrap();
        fs::write(
            root.join("node_modules/alpha/package.json"),
            r#"{"name":"alpha","version":"1.0.0"}"#,
        )
        .unwrap();

        let graph = SemanticGraph::new(vec![]).with_project_root(root);
        let d_initial = config_and_asset_digest_checked(&graph, &["pyproject.toml", ".venv"], None).unwrap();

        let dist_info = root.join(".venv/lib/python3.12/site-packages/demo-1.0.0.dist-info");
        fs::create_dir_all(&dist_info).unwrap();
        fs::write(dist_info.join("METADATA"), "Name: demo\nVersion: 1.0.0\n").unwrap();
        let d_after_pip = config_and_asset_digest_checked(&graph, &["pyproject.toml", ".venv"], None).unwrap();
        assert_ne!(
            d_initial, d_after_pip,
            "pip install inside .venv must invalidate config_and_asset_digest"
        );

        fs::write(dist_info.join("METADATA"), "Name: demo\nVersion: 2.0.0\n").unwrap();
        let d_after_upgrade = config_and_asset_digest_checked(&graph, &["pyproject.toml", ".venv"], None).unwrap();
        assert_ne!(
            d_after_pip, d_after_upgrade,
            "upgrading dist-info metadata must invalidate config_and_asset_digest"
        );

        let win_site = root.join(".venv/Lib/site-packages");
        fs::create_dir_all(&win_site).unwrap();
        fs::write(win_site.join("editable.pth"), "/workspace/src\n").unwrap();
        let d_after_pth = config_and_asset_digest_checked(&graph, &["pyproject.toml", ".venv"], None).unwrap();
        assert_ne!(
            d_after_upgrade, d_after_pth,
            "Windows site-packages .pth install must invalidate config_and_asset_digest"
        );

        fs::create_dir_all(root.join("node_modules/@types/node")).unwrap();
        fs::write(
            root.join("node_modules/@types/node/package.json"),
            r#"{"name":"@types/node","version":"22.0.0"}"#,
        )
        .unwrap();
        let d_after_nm = config_and_asset_digest_checked(&graph, &["package.json"], None).unwrap();
        fs::write(
            root.join("node_modules/@types/node/package.json"),
            r#"{"name":"@types/node","version":"22.1.0"}"#,
        )
        .unwrap();
        let d_after_nm_bump = config_and_asset_digest_checked(&graph, &["package.json"], None).unwrap();
        assert_ne!(
            d_after_nm, d_after_nm_bump,
            "updating scoped node_modules package must invalidate config_and_asset_digest"
        );
    }

    #[test]
    fn sandbox_telemetry_and_policy_control_network_cache_exclusion_and_full_verification_ok() {
        assert!(sandbox_policy_is_cacheable(&SandboxPolicy::default()));
        assert!(!sandbox_policy_is_cacheable(
            &SandboxPolicy::default().with_allow_network(true)
        ));
        let no_net_iso = SandboxPolicy {
            require_network_isolation: false,
            ..SandboxPolicy::default()
        };
        assert!(!sandbox_policy_is_cacheable(&no_net_iso));

        let cache = VerificationCache::in_memory(VerificationCacheConfig::default());
        let k_not_net_iso = dummy_key("not_net_iso");
        cache.put(
            &k_not_net_iso,
            DeterminismTier::DeterministicUnit,
            CachedVerificationPayload::InlineWitness {
                result: WitnessResult {
                    witness_id: "w1".into(),
                    description: "t".into(),
                    passed: true,
                    error: None,
                    sandbox: Some(ket_core::SandboxTelemetry {
                        backend: "linux-prlimit-only".into(),
                        enforced: true,
                        network_isolated: false,
                        filesystem_isolated: false,
                        resource_limited: true,
                        allow_network: false,
                        unsafe_unsandboxed: false,
                        violations: vec![],
                        detail: None,
                    }),
                    counterexample: None,
                },
            },
        );
        assert!(
            cache
                .get(&k_not_net_iso, DeterminismTier::DeterministicUnit)
                .is_none(),
            "telemetry with network_isolated=false must never be cached"
        );

        let neg_full = CachedVerificationPayload::FullVerification {
            ok: false,
            type_errors: vec![],
            witness_results: vec![],
            sandbox: None,
        };
        assert!(!neg_full.is_positive());
    }

    #[test]
    fn checked_fingerprints_detect_tool_generated_native_env_and_unknown_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("generated")).unwrap();
        fs::write(root.join("generated/schema.gen.py"), "SCHEMA_V = 1\n").unwrap();
        fs::create_dir_all(root.join("node_modules/native_addon/build")).unwrap();
        fs::write(
            root.join("node_modules/native_addon/package.json"),
            r#"{"name":"native_addon","version":"1.0.0"}"#,
        )
        .unwrap();
        fs::write(
            root.join("node_modules/native_addon/build/binding.node"),
            b"ELF-v1-native",
        )
        .unwrap();
        fs::write(root.join("libhelper.so"), b"SO-v1").unwrap();

        let graph = SemanticGraph::new(vec![]).with_project_root(root);
        let d0 = config_and_asset_digest_checked(&graph, &["package.json"], None).unwrap();

        fs::write(root.join("generated/schema.gen.py"), "SCHEMA_V = 2\n").unwrap();
        let d_gen = config_and_asset_digest_checked(&graph, &["package.json"], None).unwrap();
        assert_ne!(d0, d_gen, "generated file edit must invalidate digest");

        fs::write(
            root.join("node_modules/native_addon/build/binding.node"),
            b"ELF-v2-native",
        )
        .unwrap();
        let d_addon = config_and_asset_digest_checked(&graph, &["package.json"], None).unwrap();
        assert_ne!(d_gen, d_addon, "native .node addon edit must invalidate digest");

        fs::write(root.join("libhelper.so"), b"SO-v2").unwrap();
        let d_so = config_and_asset_digest_checked(&graph, &["package.json"], None).unwrap();
        assert_ne!(d_addon, d_so, "native .so edit must invalidate digest");

        let tool_path = root.join("custom-tool.sh");
        fs::write(&tool_path, "#!/bin/sh\necho tool-v1\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tool_path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let fp1 = probe_tool_fingerprint_checked(
            &tool_path.to_string_lossy(),
            &["--version"],
            Some(root),
        )
        .unwrap();
        fs::write(&tool_path, "#!/bin/sh\necho tool-v2\n").unwrap();
        let fp2 = probe_tool_fingerprint_checked(
            &tool_path.to_string_lossy(),
            &["--version"],
            Some(root),
        )
        .unwrap();
        assert_ne!(fp1, fp2, "in-place tool binary/script edit must invalidate fingerprint");

        assert_eq!(
            probe_tool_fingerprint_checked("/nonexistent/ket-missing-tool-bin", &["--version"], None),
            Err(EvidenceReason::UnknownInput),
            "unresolvable tool binary must conservatively fail with UnknownInput"
        );

        let extra_file = root.join("ext_input.txt");
        fs::write(&extra_file, "v1").unwrap();
        let pol1 = SandboxPolicy::default().with_extra_read_path(&extra_file);
        let env1 = environment_fingerprint_for_lang("py", &pol1).unwrap();
        fs::write(&extra_file, "v2").unwrap();
        let env2 = environment_fingerprint_for_lang("py", &pol1).unwrap();
        assert_ne!(env1, env2, "mutable extra_read_path edit must change env fingerprint");

        let pol_missing =
            SandboxPolicy::default().with_extra_read_path(root.join("does_not_exist.dat"));
        assert_eq!(
            environment_fingerprint_for_lang("py", &pol_missing),
            Err(EvidenceReason::UnknownInput),
            "missing extra_read_path must fail closed with UnknownInput"
        );

        let pol_env_a = SandboxPolicy::default().with_extra_env("MODE", "strict");
        let pol_env_b = SandboxPolicy::default().with_extra_env("MODE", "relaxed");
        assert_ne!(
            sandbox_policy_fingerprint(&pol_env_a),
            sandbox_policy_fingerprint(&pol_env_b),
            "sandbox extra_env changes must alter policy fingerprint"
        );

        let pol_tight = SandboxPolicy::default().with_max_memory_bytes(256 * 1024 * 1024);
        assert_ne!(
            sandbox_policy_fingerprint(&SandboxPolicy::default()),
            sandbox_policy_fingerprint(&pol_tight),
            "sandbox memory ceiling changes must alter policy fingerprint"
        );

        let no_fs_iso = SandboxPolicy {
            require_filesystem_isolation: false,
            ..SandboxPolicy::default()
        };
        assert!(!sandbox_policy_is_cacheable(&no_fs_iso));
        assert_eq!(
            sandbox_policy_bypass_reason(&no_fs_iso),
            Some((
                CheckDeterminismClass::NonDeterministic,
                EvidenceReason::PolicyChanged
            ))
        );
    }

    #[test]
    fn get_detailed_reports_corrupt_expired_and_non_determinism_policy_bypasses() {
        let dir = tempfile::tempdir().unwrap();
        let cache = VerificationCache::open(
            dir.path(),
            VerificationCacheConfig {
                max_bytes: 1024 * 1024,
                max_entries: 16,
                default_ttl_secs: None,
                seeded_ttl_secs: 30,
                enabled: true,
                non_determinism_policy: NonDeterminismPolicy::AllowSeededBounded,
            },
        );
        cache.set_clock_override(Some(5_000));
        let k = dummy_key("seeded_det");
        let tier = DeterminismTier::SeededBounded { seed: 7 };
        assert_eq!(cache.get_detailed(&k, tier), CacheLookupResult::Miss);

        cache.put(
            &k,
            tier,
            CachedVerificationPayload::Typecheck {
                type_errors: vec![],
            },
        );
        assert!(matches!(
            cache.get_detailed(&k, tier),
            CacheLookupResult::Hit(_)
        ));

        cache.set_non_determinism_policy(NonDeterminismPolicy::DisallowAll);
        assert_eq!(
            cache.get_detailed(&k, tier),
            CacheLookupResult::Bypassed(EvidenceReason::PolicyDisallowsNonDeterministicReuse)
        );

        cache.set_non_determinism_policy(NonDeterminismPolicy::AllowSeededBounded);
        cache.set_clock_override(Some(5_031));
        assert_eq!(cache.get_detailed(&k, tier), CacheLookupResult::Expired);

        let k_tamper = dummy_key("tamper_det");
        cache.put(
            &k_tamper,
            DeterminismTier::DeterministicUnit,
            CachedVerificationPayload::Typecheck {
                type_errors: vec![],
            },
        );
        let p = entry_path(dir.path(), &k_tamper.digest_hex());
        fs::write(&p, b"not-json").unwrap();
        assert_eq!(
            cache.get_detailed(&k_tamper, DeterminismTier::DeterministicUnit),
            CacheLookupResult::Corrupt
        );
    }
}
