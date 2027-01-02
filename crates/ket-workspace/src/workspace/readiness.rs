//! Bounded, non-mutating workspace readiness and environment preflight APIs (`#417`).
//!
//! Lets external harnesses, CLI operators, and MCP clients query whether a workspace is ready
//! before allocating an agent across both standalone embedded execution (`#399`) and the
//! optional per-user service (`#411`).
//!
//! Design invariants:
//! - Strictly non-mutating by default: never creates locks, checkpoints, recovery files, or
//!   disposable filesystem probe artifacts unless explicitly requested.
//! - Zero unsolicited network I/O or downloads.
//! - Zero execution of project code, compilers, test runners, build scripts, or plugins.
//! - Explicit distinction between `unknown`, `missing`, `denied`, `unsupported`, `stale`,
//!   `degraded`, and `ready` prerequisites.
//! - Reusable `#354` filesystem capability hook backed by `#353` (`FilesystemReadinessProvider`)
//!   and `#359` dependency provisioning readiness metadata without implementing separate issues.
//! - Full secret and absolute host-path redaction across every output field.

use super::config_inspect::{cache_config_from_report, resolve_workspace_config, EffectiveSandboxCaps};
use super::deps::{self, is_dep_hash_installed, read_deps_state_readonly, DependencyConfig, DepsPersistedSnapshot};
use super::filesystem::{probe_workspace_filesystem_paths_with_backend, WorkspaceFilesystemProbeRequest};
use super::lens::{
    compute_lens_drift, LensDriftReport, LensDriftState, LocalLensManifest,
    ObservedUpstreamFrontier, RemoteFreshnessReport, RemoteFreshnessState,
};
use super::{KetWorkspaceServer, PersistedKetConfig, RemoteConfig, RemoteSyncAnchor, WorkspaceState};
use ket_core::{
    redact_diagnostic_string, ConfigValue, EffectiveConfigReport, RedactionRegistry, SemanticGraph,
    REDACTED_SECRET_MARKER,
};
use ket_crypto::{
    schema, verify_signed_cert_with_crl, ActorKeyPair, CapabilityPolicy, CertDecision, CertScope,
    ShortLivedCert,
};
use ket_lang::filesystem::{
    is_meta_link_or_reparse, open_regular_file_nonblocking_nofollow,
    open_regular_file_rw_nonblocking_nofollow,
};
use ket_lang::suites::TestPolicy;
use ket_lang::{
    default_clone_backend, force_copy_env_enabled, probe_filesystem_capabilities_with,
    probe_filesystem_space, probe_sandbox_capabilities_uncached, CapabilityStatus, CloneBackend,
    FallbackReason, FilesystemCapabilityReport, FilesystemSpaceInfo, MaterializationErrorKind,
    MaterializerPolicy, PathAccessStatus, ProbeOptions, SandboxCapabilities, VolumeRelationship,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, Metadata, TryLockError};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Stable schema version for [`WorkspaceReadinessReport`] JSON/JSONL output.
pub const READINESS_REPORT_SCHEMA_VERSION: u32 = 1;

const MAX_READINESS_TOOLCHAINS: usize = 64;
const MAX_READINESS_ECOSYSTEMS: usize = 32;
const MAX_READINESS_RUNNERS: usize = 32;
const MAX_READINESS_SCOPES: usize = 64;
const MAX_READINESS_REMOTES: usize = 32;
const MAX_READINESS_PLUGINS: usize = 32;
const MAX_READINESS_DIAGNOSTICS: usize = 32;
const MAX_CONFIG_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_STATE_FILE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_PLUGINS_LOCK_BYTES: u64 = 2 * 1024 * 1024;
const MAX_LENS_MANIFEST_BYTES: u64 = 8 * 1024 * 1024;
const MAX_KEY_OR_CERT_BYTES: u64 = 256 * 1024;
const MAX_MANIFEST_FILE_BYTES: u64 = 1024 * 1024;
const MAX_CUMULATIVE_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_MANIFEST_FILES: usize = 64;
const MAX_PLUGIN_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CUMULATIVE_PLUGIN_BYTES: u64 = 32 * 1024 * 1024;
#[cfg(target_os = "linux")]
const MAX_PROC_FILE_BYTES: u64 = 256 * 1024;
const MAX_GRAPH_SCAN_NODES: usize = 1024;
const MAX_ASSET_SCAN_NODES: usize = 512;
const MAX_FINALITY_SCAN: usize = 4096;
const MAX_TOP_LEVEL_ENTRIES: usize = 256;

const DEFAULT_MIN_AVAILABLE_DISK_BYTES: u64 = 128 * 1024 * 1024;
const DEFAULT_WARN_AVAILABLE_DISK_BYTES: u64 = 512 * 1024 * 1024;
const DEFAULT_MIN_AVAILABLE_MEMORY_BYTES: u64 = 128 * 1024 * 1024;
const DEFAULT_WARN_AVAILABLE_MEMORY_BYTES: u64 = 512 * 1024 * 1024;

const SENSITIVE_ENV_VARS: [&str; 5] = [
    "KET_SERVER_ADMIN_TOKEN",
    "KET_REMOTE_TOKEN",
    "KET_OIDC_TOKEN",
    "KET_DAEMON_TOKEN",
    "KET_WEBHOOK_SECRET",
];

/// Status of an evaluated workspace prerequisite.
///
/// Explicitly distinguishes `unknown`, `missing`, and `denied` prerequisites alongside
/// `unsupported`, `stale`, `degraded`, and `ready`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrerequisiteStatus {
    /// Prerequisite is verified and ready for agent allocation.
    Ready,
    /// Prerequisite is usable with warnings or reduced capability.
    Degraded,
    /// Prerequisite is present but drifted or out of date.
    Stale,
    /// Prerequisite is absent or not yet provisioned.
    Missing,
    /// Prerequisite is blocked by policy, trust boundary, credentials, revocation, or permissions.
    Denied,
    /// Prerequisite is unsupported on this OS, platform, filesystem, or workspace schema.
    Unsupported,
    /// Prerequisite could not be verified without mutating state, network I/O, or unavailable telemetry.
    Unknown,
}

impl PrerequisiteStatus {
    /// Canonical lowercase `snake_case` string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Degraded => "degraded",
            Self::Stale => "stale",
            Self::Missing => "missing",
            Self::Denied => "denied",
            Self::Unsupported => "unsupported",
            Self::Unknown => "unknown",
        }
    }

    /// Severity rank used when aggregating multiple prerequisite statuses into a section verdict.
    pub const fn severity(self) -> u8 {
        match self {
            Self::Ready => 0,
            Self::Degraded => 1,
            Self::Unknown => 2,
            Self::Stale => 3,
            Self::Missing => 4,
            Self::Unsupported => 5,
            Self::Denied => 6,
        }
    }

    /// Returns `true` when this status blocks agent readiness for required prerequisites.
    pub const fn is_blocking(self) -> bool {
        matches!(
            self,
            Self::Stale | Self::Missing | Self::Denied | Self::Unsupported
        )
    }

    /// Combine two statuses by returning the higher-severity status.
    pub const fn combine(self, other: Self) -> Self {
        if other.severity() > self.severity() {
            other
        } else {
            self
        }
    }
}

impl fmt::Display for PrerequisiteStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Resource capacity thresholds used to classify host disk and memory readiness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceThresholds {
    pub min_available_disk_bytes: u64,
    pub warn_available_disk_bytes: u64,
    pub min_available_memory_bytes: u64,
    pub warn_available_memory_bytes: u64,
}

impl Default for ResourceThresholds {
    fn default() -> Self {
        Self {
            min_available_disk_bytes: DEFAULT_MIN_AVAILABLE_DISK_BYTES,
            warn_available_disk_bytes: DEFAULT_WARN_AVAILABLE_DISK_BYTES,
            min_available_memory_bytes: DEFAULT_MIN_AVAILABLE_MEMORY_BYTES,
            warn_available_memory_bytes: DEFAULT_WARN_AVAILABLE_MEMORY_BYTES,
        }
    }
}

/// Reusable `#354` filesystem readiness input bridging `#417` readiness with `#353` native probes.
///
/// Defaults to `probe_explicitly: false` so ordinary readiness queries are strictly non-mutating.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FilesystemReadinessInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projection_dir: Option<PathBuf>,
    #[serde(default)]
    pub probe_explicitly: bool,
    #[serde(default)]
    pub policy: MaterializerPolicy,
    #[serde(default)]
    pub probe_symlinks: bool,
}

/// Input options for evaluating workspace readiness.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceReadinessRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<ShortLivedCert>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lens_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_track: Option<String>,
    #[serde(default)]
    pub offline: bool,
    #[serde(default)]
    pub require_fresh_remote: bool,
    #[serde(default)]
    pub filesystem: FilesystemReadinessInput,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_thresholds: Option<ResourceThresholds>,
}

/// Actionable diagnostic emitted for a blocking prerequisite or warning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadinessDiagnostic {
    pub category: String,
    pub code: String,
    pub status: PrerequisiteStatus,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Workspace store provisioning, schema, lock, and configuration policy readiness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceProvisioningSection {
    pub status: PrerequisiteStatus,
    pub initialized: bool,
    pub provisioning_state: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_components: Vec<String>,
    pub lock_status: String,
    pub config_policy_violations: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Trust-anchor, project runner trust, and external plugin pin readiness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustReadinessSection {
    pub status: PrerequisiteStatus,
    pub trust_anchor_status: String,
    pub requires_reapproval: bool,
    pub project_runners_trusted: bool,
    pub external_plugin_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_plugins: Vec<ExternalPluginReadiness>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub untrusted_triggers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Read-only readiness state of one pinned Tier-2 external language plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalPluginReadiness {
    pub id: String,
    pub status: PrerequisiteStatus,
    pub entry_exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_matches: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Availability of one language or infrastructure toolchain inspected without executing it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolchainEntry {
    pub name: String,
    pub required: bool,
    pub status: PrerequisiteStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Aggregate toolchain availability section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolchainsReadinessSection {
    pub status: PrerequisiteStatus,
    pub detected_languages: Vec<String>,
    pub tools: Vec<ToolchainEntry>,
    pub truncated: usize,
}

/// Per-ecosystem dependency readiness entry designed to coordinate cleanly with `#359`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DependencyEcosystemReadiness {
    pub ecosystem: String,
    pub status: PrerequisiteStatus,
    pub manifest_drifted: bool,
    pub cached_provisioned: bool,
    #[serde(default)]
    pub certified: bool,
    #[serde(default)]
    pub host_unverified: bool,
    pub installer_configured: bool,
    pub auto_update_on_check: bool,
    pub source_only_supported: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frontier_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desired_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Aggregate dependency provisioning state section (`#359`-coordinated, strictly non-mutating).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DependenciesReadinessSection {
    pub status: PrerequisiteStatus,
    pub provisioning_state: String,
    pub source_only_available: bool,
    pub offline: bool,
    pub trust_required: bool,
    pub network_required: bool,
    pub ecosystems: Vec<DependencyEcosystemReadiness>,
    pub truncated: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Readiness of one configured project test runner or behavioral probe (checked without execution).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunnerCommandReadiness {
    pub name: String,
    pub kind: String,
    pub status: PrerequisiteStatus,
    pub program: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Sandbox isolation and configured runner/probe readiness section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunnersReadinessSection {
    pub status: PrerequisiteStatus,
    pub sandbox_status: PrerequisiteStatus,
    pub sandbox_backend: String,
    pub sandbox_os: String,
    pub sandbox_full_isolation: bool,
    pub sandbox_require_isolation: bool,
    pub sandbox_allow_unsandboxed: bool,
    pub network_isolation: bool,
    pub filesystem_isolation: bool,
    pub resource_limits: bool,
    pub kill_on_close: bool,
    pub project_runners_configured: bool,
    pub project_runners_trusted: bool,
    pub unresolved_legacy_tentative_count: usize,
    pub runners: Vec<RunnerCommandReadiness>,
    pub truncated: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Certificate metadata reported in scoped rights without exposing private material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateReadinessSummary {
    pub cert_id: String,
    pub expires_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_seconds: Option<u64>,
    pub expired: bool,
    pub revoked: bool,
    pub attested: bool,
}

/// Scoped actor rights, certificate validity, and local signing key hygiene section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopedRightsReadinessSection {
    pub status: PrerequisiteStatus,
    pub identity_state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
    pub principal_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denial_reason: Option<String>,
    pub can_read: bool,
    pub can_write: bool,
    pub can_propose: bool,
    pub can_approve: bool,
    pub can_manage_policy: bool,
    pub allow_new_network_effect: bool,
    pub signing_key_status: PrerequisiteStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_key_permissions_safe: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_modules: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub write_scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_repos: Vec<String>,
    pub scopes_truncated: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<CertificateReadinessSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Synchronization freshness, lens drift, and remote tracking readiness (zero network I/O).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SynchronizationReadinessSection {
    pub status: PrerequisiteStatus,
    pub offline: bool,
    pub fetched: bool,
    pub up_to_date_confirmed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_frontier: Option<String>,
    pub audit_entry_count: usize,
    pub active_superpositions: usize,
    pub active_causal_conflicts: usize,
    pub pending_patches: usize,
    pub quarantined_patches: usize,
    pub lens_status: PrerequisiteStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lens_drift: Option<LensDriftReport>,
    pub remote_status: PrerequisiteStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_freshness: Option<RemoteFreshnessReport>,
    pub remotes_truncated: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Disk capacity readiness summary for the workspace volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskReadinessSummary {
    pub status: PrerequisiteStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub free_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_only_mount: Option<bool>,
    pub min_required_bytes: u64,
    pub warn_below_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Host memory readiness summary including optional cgroup ceilings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryReadinessSummary {
    pub status: PrerequisiteStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_limit_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_current_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_rss_bytes: Option<u64>,
    pub min_required_bytes: u64,
    pub warn_below_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Aggregate host disk, memory, and configured workspace budget section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourcesReadinessSection {
    pub status: PrerequisiteStatus,
    pub disk: DiskReadinessSummary,
    pub memory: MemoryReadinessSummary,
    pub sandbox_max_memory_bytes: u64,
    pub workspace_cache_budget_bytes: usize,
}

/// Reusable `#354` filesystem capability readiness section backed by `#353`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FilesystemReadinessSection {
    pub status: PrerequisiteStatus,
    pub probed: bool,
    pub capability_status: CapabilityStatus,
    pub volume_relationship: VolumeRelationship,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<FilesystemCapabilityReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Complete bounded, machine-readable workspace readiness report (`#417`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceReadinessReport {
    pub schema_version: u32,
    pub ready: bool,
    pub status: PrerequisiteStatus,
    pub execution_mode: String,
    pub non_mutating: bool,
    pub workspace: WorkspaceProvisioningSection,
    pub trust: TrustReadinessSection,
    pub toolchains: ToolchainsReadinessSection,
    pub dependencies: DependenciesReadinessSection,
    pub runners: RunnersReadinessSection,
    pub scoped_rights: ScopedRightsReadinessSection,
    pub synchronization: SynchronizationReadinessSection,
    pub resources: ResourcesReadinessSection,
    pub filesystem: FilesystemReadinessSection,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocking_reasons: Vec<ReadinessDiagnostic>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<ReadinessDiagnostic>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uncertainties: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub next_steps: Vec<String>,
    pub elapsed_ms: f64,
}

/// Host memory telemetry returned by [`HostResourceProbe`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemoryTelemetry {
    pub total_bytes: Option<u64>,
    pub available_bytes: Option<u64>,
    pub cgroup_limit_bytes: Option<u64>,
    pub cgroup_current_bytes: Option<u64>,
    pub process_rss_bytes: Option<u64>,
}

/// Typed outcome for host disk or memory telemetry queries preserving `unknown` vs `missing` vs `denied`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceProbeOutcome<T> {
    Available(T),
    Missing(String),
    Denied(String),
    Unsupported(String),
    Unknown(String),
}

/// Injectable non-mutating probe for host disk and memory telemetry.
pub trait HostResourceProbe: Send + Sync {
    /// Inspect disk capacity on the volume containing `path` without creating files.
    fn probe_disk(&self, path: &Path) -> ResourceProbeOutcome<FilesystemSpaceInfo>;
    /// Inspect host (and cgroup) memory capacity without executing external commands.
    fn probe_memory(&self) -> ResourceProbeOutcome<MemoryTelemetry>;
}

/// Default OS implementation of [`HostResourceProbe`] using safe zero-`unsafe` primitives.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsHostResourceProbe;

impl HostResourceProbe for OsHostResourceProbe {
    fn probe_disk(&self, path: &Path) -> ResourceProbeOutcome<FilesystemSpaceInfo> {
        let probe_path = existing_ancestor_for_stat(path);
        match probe_filesystem_space(&probe_path) {
            Ok(Some(info)) => ResourceProbeOutcome::Available(info),
            Ok(None) => ResourceProbeOutcome::Unknown(
                "Disk capacity telemetry is unavailable on this platform".to_owned(),
            ),
            Err(err) => match err.kind() {
                ErrorKind::NotFound => ResourceProbeOutcome::Missing(format!(
                    "Workspace path could not be located for disk check: {err}"
                )),
                ErrorKind::PermissionDenied => ResourceProbeOutcome::Denied(format!(
                    "Permission denied while inspecting disk capacity: {err}"
                )),
                ErrorKind::Unsupported => ResourceProbeOutcome::Unsupported(format!(
                    "Filesystem does not support capacity queries: {err}"
                )),
                _ => ResourceProbeOutcome::Unknown(format!(
                    "Unable to determine disk capacity: {err}"
                )),
            },
        }
    }

    fn probe_memory(&self) -> ResourceProbeOutcome<MemoryTelemetry> {
        probe_os_memory_telemetry()
    }
}

/// Reusable `#354` filesystem readiness provider interface bridging `#417` with `#353`.
///
/// Implementations MUST remain strictly non-mutating when `input.probe_explicitly` is `false`.
pub trait FilesystemReadinessProvider: Send + Sync {
    /// Assess filesystem readiness for `(source_dir, store_root)` under `input`.
    fn assess(
        &self,
        source_dir: &Path,
        store_root: &Path,
        input: &FilesystemReadinessInput,
        redaction: &RedactionRegistry,
    ) -> FilesystemReadinessSection;
}

/// Default `#354`-compatible provider delegating explicit probes to `#353` clone backends.
#[derive(Default)]
pub struct DefaultFilesystemReadinessProvider {
    backend: Option<Arc<dyn CloneBackend>>,
}

impl fmt::Debug for DefaultFilesystemReadinessProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DefaultFilesystemReadinessProvider")
            .field("custom_backend", &self.backend.is_some())
            .finish()
    }
}

impl DefaultFilesystemReadinessProvider {
    /// Construct a provider using an explicit `#353` [`CloneBackend`] for explicit probes.
    pub fn with_backend(backend: Arc<dyn CloneBackend>) -> Self {
        Self {
            backend: Some(backend),
        }
    }
}

impl FilesystemReadinessProvider for DefaultFilesystemReadinessProvider {
    fn assess(
        &self,
        source_dir: &Path,
        store_root: &Path,
        input: &FilesystemReadinessInput,
        redaction: &RedactionRegistry,
    ) -> FilesystemReadinessSection {
        if !input.probe_explicitly {
            if let Some(ref cache_dir) = input.cache_dir {
                if let Some((status, detail)) = inspect_path_readonly_only(cache_dir, "cacheDir") {
                    return FilesystemReadinessSection {
                        status,
                        probed: false,
                        capability_status: CapabilityStatus::Untested,
                        volume_relationship: VolumeRelationship::Indeterminate,
                        report: None,
                        detail: Some(redact_diagnostic_string(redaction, &detail)),
                        remediation: Some(
                            "Ensure cache directory exists, is not a symlink, and is accessible."
                                .to_owned(),
                        ),
                    };
                }
            }
            if let Some(ref projection_dir) = input.projection_dir {
                if let Some((status, detail)) =
                    inspect_path_readonly_only(projection_dir, "projectionDir")
                {
                    return FilesystemReadinessSection {
                        status,
                        probed: false,
                        capability_status: CapabilityStatus::Untested,
                        volume_relationship: VolumeRelationship::Indeterminate,
                        report: None,
                        detail: Some(redact_diagnostic_string(redaction, &detail)),
                        remediation: Some(
                            "Ensure projection directory exists, is not a symlink, and is accessible."
                                .to_owned(),
                        ),
                    };
                }
            }
            return FilesystemReadinessSection {
                status: PrerequisiteStatus::Unknown,
                probed: false,
                capability_status: CapabilityStatus::Untested,
                volume_relationship: VolumeRelationship::Indeterminate,
                report: None,
                detail: Some(
                    "Explicit copy-on-write filesystem probe not requested; default readiness check is strictly non-mutating."
                        .to_owned(),
                ),
                remediation: None,
            };
        }

        let Some(ref projection_dir) = input.projection_dir else {
            return FilesystemReadinessSection {
                status: PrerequisiteStatus::Missing,
                probed: false,
                capability_status: CapabilityStatus::Untested,
                volume_relationship: VolumeRelationship::Indeterminate,
                report: None,
                detail: Some(
                    "Explicit filesystem probe requires a projectionDir destination.".to_owned(),
                ),
                remediation: Some(
                    "Supply a projection destination directory to run an explicit #353 filesystem probe."
                        .to_owned(),
                ),
            };
        };

        let backend = self
            .backend
            .clone()
            .unwrap_or_else(default_clone_backend);
        let effective_policy = if input.policy == MaterializerPolicy::ForceCopy
            || force_copy_env_enabled()
        {
            MaterializerPolicy::ForceCopy
        } else {
            MaterializerPolicy::PreferCopyOnWrite
        };

        let report = if let Some(ref cache_dir) = input.cache_dir {
            let options = ProbeOptions {
                policy: effective_policy,
                probe_symlinks: input.probe_symlinks,
                ..ProbeOptions::default()
            };
            probe_filesystem_capabilities_with(
                cache_dir,
                projection_dir,
                &options,
                backend.as_ref(),
                &ket_lang::OsVolumeDetector,
            )
        } else {
            let probe_req = WorkspaceFilesystemProbeRequest {
                destination_dir: projection_dir.clone(),
                policy: effective_policy,
                probe_symlinks: input.probe_symlinks,
            };
            match probe_workspace_filesystem_paths_with_backend(
                source_dir,
                store_root,
                &probe_req,
                backend,
            ) {
                Ok(report) => report,
                Err(err) => {
                    let status = match err.kind {
                        ket_lang::MaterializationErrorKind::PermissionDenied
                        | ket_lang::MaterializationErrorKind::ContainmentViolation => {
                            PrerequisiteStatus::Denied
                        }
                        ket_lang::MaterializationErrorKind::NotFound => PrerequisiteStatus::Missing,
                        ket_lang::MaterializationErrorKind::Unsupported => {
                            PrerequisiteStatus::Unsupported
                        }
                        _ => PrerequisiteStatus::Unknown,
                    };
                    return FilesystemReadinessSection {
                        status,
                        probed: false,
                        capability_status: if status == PrerequisiteStatus::Denied {
                            CapabilityStatus::Restricted
                        } else if status == PrerequisiteStatus::Unsupported {
                            CapabilityStatus::Unsupported
                        } else {
                            CapabilityStatus::Untested
                        },
                        volume_relationship: VolumeRelationship::Indeterminate,
                        report: None,
                        detail: Some(redact_diagnostic_string(redaction, &err.to_string())),
                        remediation: Some(
                            "Verify destination directory ownership, containment, and permissions before probing."
                                .to_owned(),
                        ),
                    };
                }
            }
        };

        let redacted_report = report.redacted(redaction);
        let (status, cap_status, remediation) =
            classify_probed_filesystem_report(&redacted_report);
        FilesystemReadinessSection {
            status,
            probed: true,
            capability_status: cap_status,
            volume_relationship: redacted_report.volume_relationship,
            detail: redacted_report
                .clone_capability
                .detail
                .as_deref()
                .map(|d| redact_diagnostic_string(redaction, d)),
            remediation,
            report: Some(redacted_report),
        }
    }
}

fn classify_probed_filesystem_report(
    report: &FilesystemCapabilityReport,
) -> (PrerequisiteStatus, CapabilityStatus, Option<String>) {
    if report.cache_access == PathAccessStatus::Missing
        || report.destination_access == PathAccessStatus::Missing
    {
        return (
            PrerequisiteStatus::Missing,
            CapabilityStatus::Untested,
            Some(
                "Create the target cache and projection directories before running explicit filesystem diagnostics."
                    .to_owned(),
            ),
        );
    }
    if report.destination_access == PathAccessStatus::UnsafeLink
        || (report.cache_access == PathAccessStatus::UnsafeLink
            && report.clone_capability.status != CapabilityStatus::Verified)
    {
        return (
            PrerequisiteStatus::Denied,
            CapabilityStatus::Restricted,
            Some(
                "Replace symlink or reparse-point cache/projection paths with real directories before probing or projecting lenses."
                    .to_owned(),
            ),
        );
    }
    if report.destination_access == PathAccessStatus::NotADirectory
        || (report.cache_access == PathAccessStatus::NotADirectory
            && report.clone_capability.status != CapabilityStatus::Verified)
    {
        return (
            PrerequisiteStatus::Denied,
            CapabilityStatus::Restricted,
            Some(
                "Supply directory paths (not regular files) for cache and projection destinations."
                    .to_owned(),
            ),
        );
    }
    if report.destination_access == PathAccessStatus::PermissionDenied
        || (report.cache_access == PathAccessStatus::PermissionDenied
            && report.clone_capability.status != CapabilityStatus::Verified)
    {
        return (
            PrerequisiteStatus::Denied,
            CapabilityStatus::Restricted,
            Some(
                "Grant the current unprivileged user read/write directory permissions on the cache and projection paths and retry without elevated privileges."
                    .to_owned(),
            ),
        );
    }
    if report.destination_access == PathAccessStatus::ReadOnly {
        return (
            PrerequisiteStatus::Denied,
            CapabilityStatus::Restricted,
            Some(
                "Projection directory is read-only; choose a writable destination volume for lens projection."
                    .to_owned(),
            ),
        );
    }
    if report.cache_access == PathAccessStatus::ReadOnly
        && report.clone_capability.status != CapabilityStatus::Verified
    {
        return (
            PrerequisiteStatus::Unknown,
            CapabilityStatus::Untested,
            Some(
                "Cache directory is read-only and has no disposable probe file; probe against a writable cache directory or accept private-copy fallback."
                    .to_owned(),
            ),
        );
    }

    match report.clone_capability.status {
        CapabilityStatus::Verified => (PrerequisiteStatus::Ready, CapabilityStatus::Verified, None),
        CapabilityStatus::Unsupported => {
            let remediation = if report.volume_relationship == VolumeRelationship::CrossVolume
                || report.clone_capability.reason == Some(FallbackReason::CrossVolumeBoundary)
            {
                "Cache and projection directories are on different volumes; place both on the same CoW-capable volume (APFS on macOS, Btrfs or reflink-enabled XFS on Linux, ReFS/Dev Drive on Windows) for native cloning, or accept private-copy fallback."
            } else if report.clone_capability.reason == Some(FallbackReason::NoNativeCloneBackend) {
                "No native copy-on-write clone backend is available on this platform; private-copy fallback applies."
            } else {
                "Underlying filesystem does not support native copy-on-write cloning on these paths; move both cache and projection directories onto a CoW-capable volume (APFS, Btrfs, reflink-enabled XFS, or ReFS/Dev Drive) for native cloning, or accept private-copy fallback."
            };
            (
                PrerequisiteStatus::Unsupported,
                CapabilityStatus::Unsupported,
                Some(remediation.to_owned()),
            )
        }
        CapabilityStatus::Restricted => {
            if report.clone_capability.reason == Some(FallbackReason::ForcedCopyPolicy) {
                (
                    PrerequisiteStatus::Degraded,
                    CapabilityStatus::Restricted,
                    Some(
                        "Native copy-on-write cloning is disabled by forced-copy policy (--force-copy or KET_LENS_FS_FORCE_COPY=1); unset KET_LENS_FS_FORCE_COPY and omit --force-copy to allow native cloning."
                            .to_owned(),
                    ),
                )
            } else if report.clone_capability.reason == Some(FallbackReason::ClonePermissionDenied)
            {
                (
                    PrerequisiteStatus::Denied,
                    CapabilityStatus::Restricted,
                    Some(
                        "Native copy-on-write cloning was denied by OS permissions or container policy; adjust directory permissions/policy or accept private-copy fallback."
                            .to_owned(),
                    ),
                )
            } else {
                (
                    PrerequisiteStatus::Denied,
                    CapabilityStatus::Restricted,
                    Some(
                        "Native copy-on-write clone probe failed safety or isolation verification; private-copy fallback applies."
                            .to_owned(),
                    ),
                )
            }
        }
        CapabilityStatus::Untested => (
            PrerequisiteStatus::Unknown,
            CapabilityStatus::Untested,
            Some(
                "Filesystem clone capability could not be probed on the target paths; verify directory access and retry."
                    .to_owned(),
            ),
        ),
    }
}

/// Inspect lens filesystem capabilities directly through a [`FilesystemReadinessProvider`]
/// with automatic secret and host-path redaction (`#354`, `#417`).
pub fn inspect_filesystem_diagnostics_with_provider(
    source_dir: &Path,
    store_root: &Path,
    input: &FilesystemReadinessInput,
    provider: &dyn FilesystemReadinessProvider,
) -> FilesystemReadinessSection {
    let redaction = build_redaction_registry(None);
    let mut section = provider.assess(source_dir, store_root, input, &redaction);
    redact_filesystem_section(&mut section, &redaction);
    section
}

/// Inspect lens filesystem capabilities directly through [`DefaultFilesystemReadinessProvider`]
/// with automatic secret and host-path redaction (`#354`, `#417`).
pub fn inspect_filesystem_diagnostics(
    source_dir: &Path,
    store_root: &Path,
    input: &FilesystemReadinessInput,
) -> FilesystemReadinessSection {
    let provider = DefaultFilesystemReadinessProvider::default();
    inspect_filesystem_diagnostics_with_provider(source_dir, store_root, input, &provider)
}

/// Injectable environment overrides for deterministic readiness evaluation and testing.
pub struct ReadinessEnvironment {
    pub sandbox_override: Option<SandboxCapabilities>,
    pub path_env_override: Option<OsString>,
    pub trust_project_runners_override: Option<bool>,
    pub offline_override: Option<bool>,
    pub tool_env_overrides: BTreeMap<String, String>,
    pub local_key_path_override: Option<PathBuf>,
    pub resource_probe: Arc<dyn HostResourceProbe>,
    pub filesystem_provider: Arc<dyn FilesystemReadinessProvider>,
    pub now_unix_override: Option<u64>,
}

impl fmt::Debug for ReadinessEnvironment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadinessEnvironment")
            .field("sandbox_override", &self.sandbox_override.is_some())
            .field("path_env_override", &self.path_env_override.is_some())
            .field(
                "trust_project_runners_override",
                &self.trust_project_runners_override,
            )
            .field("offline_override", &self.offline_override)
            .field("tool_env_overrides_len", &self.tool_env_overrides.len())
            .field(
                "local_key_path_override",
                &self.local_key_path_override.is_some(),
            )
            .field("now_unix_override", &self.now_unix_override)
            .finish_non_exhaustive()
    }
}

impl Default for ReadinessEnvironment {
    fn default() -> Self {
        Self {
            sandbox_override: None,
            path_env_override: None,
            trust_project_runners_override: None,
            offline_override: None,
            tool_env_overrides: BTreeMap::new(),
            local_key_path_override: None,
            resource_probe: Arc::new(OsHostResourceProbe),
            filesystem_provider: Arc::new(DefaultFilesystemReadinessProvider::default()),
            now_unix_override: None,
        }
    }
}

impl ReadinessEnvironment {
    fn project_runners_trusted(&self) -> bool {
        self.trust_project_runners_override.unwrap_or_else(|| {
            std::env::var_os("KET_TRUST_PROJECT_RUNNERS").as_deref() == Some("1".as_ref())
        })
    }

    fn offline_flag(&self, req_offline: bool, service_offline: Option<bool>) -> bool {
        if req_offline {
            return true;
        }
        if let Some(ov) = self.offline_override {
            return ov;
        }
        if service_offline == Some(true) {
            return true;
        }
        std::env::var_os("KET_OFFLINE")
            .is_some_and(|v| matches!(v.to_string_lossy().as_ref(), "1" | "true" | "yes"))
    }

    fn sandbox_capabilities(&self) -> SandboxCapabilities {
        self.sandbox_override
            .clone()
            .unwrap_or_else(probe_sandbox_capabilities_uncached)
    }

    fn path_env(&self) -> Option<OsString> {
        self.path_env_override
            .clone()
            .or_else(|| std::env::var_os("PATH"))
    }

    fn tool_env(&self, key: &str) -> Option<String> {
        self.tool_env_overrides
            .get(key)
            .cloned()
            .or_else(|| std::env::var_os(key).and_then(|v| v.into_string().ok()))
    }

    fn now_unix(&self) -> u64 {
        self.now_unix_override.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        })
    }
}

/// Authoritative caller identity supplied by an authenticated per-user service session.
#[derive(Debug, Clone)]
pub struct CallerReadinessContext<'a> {
    pub actor_id: &'a str,
    pub policy: &'a CapabilityPolicy,
    pub cert: Option<&'a ShortLivedCert>,
    pub principal_kind: &'a str,
}

fn inspect_path_readonly_only(path: &Path, label: &str) -> Option<(PrerequisiteStatus, String)> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_meta_link_or_reparse(&meta) {
                return Some((
                    PrerequisiteStatus::Denied,
                    format!("{label} is a symlink or reparse point and is refused."),
                ));
            }
            if !meta.is_dir() {
                return Some((
                    PrerequisiteStatus::Denied,
                    format!("{label} exists but is not a directory."),
                ));
            }
            if let Err(err) = fs::read_dir(path) {
                let status = if err.kind() == ErrorKind::PermissionDenied {
                    PrerequisiteStatus::Denied
                } else {
                    PrerequisiteStatus::Unknown
                };
                return Some((status, format!("Cannot inspect {label}: {err}")));
            }
            None
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Some((
            PrerequisiteStatus::Missing,
            format!("{label} does not exist."),
        )),
        Err(err) if err.kind() == ErrorKind::PermissionDenied => Some((
            PrerequisiteStatus::Denied,
            format!("Permission denied while inspecting {label}."),
        )),
        Err(err) => Some((
            PrerequisiteStatus::Unknown,
            format!("Unable to inspect {label}: {err}"),
        )),
    }
}

fn existing_ancestor_for_stat(path: &Path) -> PathBuf {
    for anc in path.ancestors() {
        if anc.as_os_str().is_empty() {
            break;
        }
        if anc.exists() {
            return anc.to_path_buf();
        }
    }
    path.to_path_buf()
}

#[derive(Debug, Clone)]
enum BoundedReadError {
    NotFound,
    UnsafeFile(String),
    PermissionDenied(String),
    SizeLimitExceeded { max_bytes: u64, detail: String },
    BudgetExceeded { max_bytes: u64, detail: String },
    Io(String),
}

impl BoundedReadError {
    fn to_status_and_message(&self, label: &str) -> (PrerequisiteStatus, String) {
        match self {
            Self::NotFound => (PrerequisiteStatus::Missing, format!("{label} not found")),
            Self::UnsafeFile(msg) => (
                PrerequisiteStatus::Denied,
                format!("Unsafe symlink, reparse point, or non-regular file at {label}: {msg}"),
            ),
            Self::PermissionDenied(msg) => (
                PrerequisiteStatus::Denied,
                format!("Permission denied reading {label}: {msg}"),
            ),
            Self::SizeLimitExceeded { max_bytes, detail } => (
                PrerequisiteStatus::Unknown,
                format!("{label} exceeds bounded inspection limit ({max_bytes} B): {detail}"),
            ),
            Self::BudgetExceeded { max_bytes, detail } => (
                PrerequisiteStatus::Unknown,
                format!(
                    "Cumulative bounded inspection budget ({max_bytes} B) exceeded at {label}: {detail}"
                ),
            ),
            Self::Io(msg) => (
                PrerequisiteStatus::Unknown,
                format!("Unable to read {label}: {msg}"),
            ),
        }
    }
}

fn read_bounded_regular_file(
    path: &Path,
    max_bytes: u64,
    remaining_budget: Option<&mut u64>,
) -> Result<(Vec<u8>, Metadata), BoundedReadError> {
    let (file, meta) = open_regular_file_nonblocking_nofollow(path).map_err(|err| match err.kind {
        MaterializationErrorKind::NotFound => BoundedReadError::NotFound,
        MaterializationErrorKind::ContainmentViolation => {
            BoundedReadError::UnsafeFile(err.message)
        }
        MaterializationErrorKind::PermissionDenied => {
            BoundedReadError::PermissionDenied(err.message)
        }
        _ => BoundedReadError::Io(err.to_string()),
    })?;
    if meta.len() > max_bytes {
        return Err(BoundedReadError::SizeLimitExceeded {
            max_bytes,
            detail: format!("reported file size {} B exceeds limit", meta.len()),
        });
    }
    if let Some(rem) = remaining_budget.as_deref() {
        if meta.len() > *rem {
            return Err(BoundedReadError::BudgetExceeded {
                max_bytes: *rem,
                detail: format!("reported file size {} B exceeds remaining budget", meta.len()),
            });
        }
    }
    let effective_cap = remaining_budget
        .as_deref()
        .copied()
        .map_or(max_bytes, |rem| max_bytes.min(rem));
    let mut bytes = Vec::with_capacity((meta.len().min(effective_cap) as usize).min(64 * 1024));
    file.take(effective_cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| match e.kind() {
            ErrorKind::PermissionDenied => BoundedReadError::PermissionDenied(e.to_string()),
            ErrorKind::WouldBlock => {
                BoundedReadError::UnsafeFile("non-blocking read would block".to_owned())
            }
            _ => BoundedReadError::Io(e.to_string()),
        })?;
    let actual_len = bytes.len() as u64;
    if actual_len > max_bytes {
        return Err(BoundedReadError::SizeLimitExceeded {
            max_bytes,
            detail: format!("actual bytes read exceeded {max_bytes} B"),
        });
    }
    if let Some(rem) = remaining_budget {
        if actual_len > *rem {
            return Err(BoundedReadError::BudgetExceeded {
                max_bytes: *rem,
                detail: format!("actual bytes read exceeded remaining budget ({} B)", *rem),
            });
        }
        *rem = rem.saturating_sub(actual_len);
    }
    Ok((bytes, meta))
}

fn hash_bounded_regular_file_sha512(
    path: &Path,
    max_bytes: u64,
    remaining_budget: &mut u64,
) -> Result<String, BoundedReadError> {
    let (mut file, meta) =
        open_regular_file_nonblocking_nofollow(path).map_err(|err| match err.kind {
            MaterializationErrorKind::NotFound => BoundedReadError::NotFound,
            MaterializationErrorKind::ContainmentViolation => {
                BoundedReadError::UnsafeFile(err.message)
            }
            MaterializationErrorKind::PermissionDenied => {
                BoundedReadError::PermissionDenied(err.message)
            }
            _ => BoundedReadError::Io(err.to_string()),
        })?;
    if meta.len() > max_bytes {
        return Err(BoundedReadError::SizeLimitExceeded {
            max_bytes,
            detail: format!("reported file size {} B exceeds plugin hash limit", meta.len()),
        });
    }
    if meta.len() > *remaining_budget {
        return Err(BoundedReadError::BudgetExceeded {
            max_bytes: *remaining_budget,
            detail: format!(
                "reported file size {} B exceeds remaining plugin hash budget",
                meta.len()
            ),
        });
    }
    let mut hasher = Sha512::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total_read = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|e| match e.kind() {
            ErrorKind::PermissionDenied => BoundedReadError::PermissionDenied(e.to_string()),
            ErrorKind::WouldBlock => {
                BoundedReadError::UnsafeFile("non-blocking read would block".to_owned())
            }
            _ => BoundedReadError::Io(e.to_string()),
        })?;
        if n == 0 {
            break;
        }
        let chunk_len = n as u64;
        total_read = total_read.saturating_add(chunk_len);
        if total_read > max_bytes {
            return Err(BoundedReadError::SizeLimitExceeded {
                max_bytes,
                detail: format!("actual plugin bytes exceeded {max_bytes} B"),
            });
        }
        if chunk_len > *remaining_budget {
            return Err(BoundedReadError::BudgetExceeded {
                max_bytes: *remaining_budget,
                detail: "cumulative plugin hash budget exhausted".to_owned(),
            });
        }
        *remaining_budget = remaining_budget.saturating_sub(chunk_len);
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn check_regular_file_exists_nofollow(path: &Path) -> Result<bool, BoundedReadError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_meta_link_or_reparse(&meta) || !meta.is_file() {
                Err(BoundedReadError::UnsafeFile(
                    "symlink, reparse point, or non-regular file".to_owned(),
                ))
            } else {
                Ok(true)
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            Err(BoundedReadError::PermissionDenied(err.to_string()))
        }
        Err(err) => Err(BoundedReadError::Io(err.to_string())),
    }
}

#[cfg(target_os = "linux")]
fn read_bounded_proc_file(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    let file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            format!("proc/sys file exceeded bounded limit ({max_bytes} B)"),
        ));
    }
    String::from_utf8(bytes).map_err(|e| std::io::Error::new(ErrorKind::InvalidData, e))
}

fn probe_os_memory_telemetry() -> ResourceProbeOutcome<MemoryTelemetry> {
    #[cfg(target_os = "linux")]
    {
        let raw = match read_bounded_proc_file(Path::new("/proc/meminfo"), MAX_PROC_FILE_BYTES) {
            Ok(raw) => raw,
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                return ResourceProbeOutcome::Denied(format!(
                    "Permission denied reading /proc/meminfo: {err}"
                ));
            }
            Err(err) => {
                return ResourceProbeOutcome::Unknown(format!(
                    "Unable to read /proc/meminfo: {err}"
                ));
            }
        };
        let mut total_kib = None;
        let mut available_kib = None;
        let mut free_kib = None;
        let mut buffers_kib = None;
        let mut cached_kib = None;
        for line in raw.lines() {
            let parse_kib = |rest: &str| {
                rest.split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
            };
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                total_kib = parse_kib(rest);
            } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                available_kib = parse_kib(rest);
            } else if let Some(rest) = line.strip_prefix("MemFree:") {
                free_kib = parse_kib(rest);
            } else if let Some(rest) = line.strip_prefix("Buffers:") {
                buffers_kib = parse_kib(rest);
            } else if let Some(rest) = line.strip_prefix("Cached:") {
                cached_kib = parse_kib(rest);
            }
        }
        let host_total = total_kib.map(|k| k.saturating_mul(1024));
        let host_available = available_kib
            .or_else(|| {
                free_kib.map(|f| {
                    f.saturating_add(buffers_kib.unwrap_or(0))
                        .saturating_add(cached_kib.unwrap_or(0))
                })
            })
            .map(|k| k.saturating_mul(1024));

        let (cgroup_limit, cgroup_current) = read_linux_cgroup_memory();
        let effective_available = match (host_available, cgroup_limit, cgroup_current) {
            (Some(avail), Some(limit), Some(curr)) => Some(avail.min(limit.saturating_sub(curr))),
            (Some(avail), Some(limit), None) => Some(avail.min(limit)),
            (None, Some(limit), Some(curr)) => Some(limit.saturating_sub(curr)),
            (avail, _, _) => avail,
        };
        let process_rss = read_linux_self_rss_bytes();
        if host_total.is_none() && effective_available.is_none() {
            return ResourceProbeOutcome::Unknown(
                "Could not parse MemTotal or MemAvailable from /proc/meminfo".to_owned(),
            );
        }
        ResourceProbeOutcome::Available(MemoryTelemetry {
            total_bytes: host_total,
            available_bytes: effective_available,
            cgroup_limit_bytes: cgroup_limit,
            cgroup_current_bytes: cgroup_current,
            process_rss_bytes: process_rss,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        ResourceProbeOutcome::Unknown(
            "Host available memory telemetry is unavailable without privileged APIs on this OS"
                .to_owned(),
        )
    }
}

#[cfg(target_os = "linux")]
fn read_linux_cgroup_memory() -> (Option<u64>, Option<u64>) {
    let limit = read_bounded_proc_file(Path::new("/sys/fs/cgroup/memory.max"), 4096)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    let current = read_bounded_proc_file(Path::new("/sys/fs/cgroup/memory.current"), 4096)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    (limit, current)
}

#[cfg(target_os = "linux")]
fn read_linux_self_rss_bytes() -> Option<u64> {
    let raw = read_bounded_proc_file(Path::new("/proc/self/status"), MAX_PROC_FILE_BYTES).ok()?;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kib = rest.split_whitespace().next()?.parse::<u64>().ok()?;
            return Some(kib.saturating_mul(1024));
        }
    }
    None
}

fn build_redaction_registry(extra: Option<&RedactionRegistry>) -> RedactionRegistry {
    let mut reg = extra.cloned().unwrap_or_default();
    for key in SENSITIVE_ENV_VARS {
        if let Some(val) = std::env::var_os(key) {
            let text = val.to_string_lossy();
            if !text.trim().is_empty() {
                reg.register_secret_str(&text);
            }
        }
    }
    for (key, val) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("KET_PLUGIN_TOKEN_") {
            let text = val.to_string_lossy();
            if !text.trim().is_empty() {
                reg.register_secret_str(&text);
            }
        }
    }
    reg
}

fn scrub_url_userinfo(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return url.to_owned();
    };
    let rest = &url[scheme_end + 3..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let Some(at_pos) = authority.rfind('@') else {
        return url.to_owned();
    };
    format!(
        "{}://{REDACTED_SECRET_MARKER}@{}",
        &url[..scheme_end],
        &rest[at_pos + 1..]
    )
}

fn redact_text(reg: &RedactionRegistry, text: &str) -> String {
    let scrubbed_urls = if text.contains("://") && text.contains('@') {
        text.split_whitespace()
            .map(scrub_url_userinfo)
            .collect::<Vec<_>>()
            .join(" ")
    } else {
        text.to_owned()
    };
    redact_diagnostic_string(reg, &scrubbed_urls)
}

fn redact_opt(reg: &RedactionRegistry, value: &mut Option<String>) {
    if let Some(ref mut s) = value {
        *s = redact_text(reg, s);
    }
}

fn redact_vec(reg: &RedactionRegistry, values: &mut [String]) {
    for item in values {
        *item = redact_text(reg, item);
    }
}

fn redact_filesystem_section(
    section: &mut FilesystemReadinessSection,
    reg: &RedactionRegistry,
) {
    redact_opt(reg, &mut section.detail);
    redact_opt(reg, &mut section.remediation);
    if let Some(ref mut fs_rep) = section.report {
        fs_rep.cache_dir = redact_text(reg, &fs_rep.cache_dir);
        fs_rep.destination_dir = redact_text(reg, &fs_rep.destination_dir);
        redact_opt(reg, &mut fs_rep.clone_capability.detail);
        redact_opt(reg, &mut fs_rep.hardlink_capability.detail);
        redact_opt(reg, &mut fs_rep.symlink_capability.detail);
    }
}

fn redact_report(report: &mut WorkspaceReadinessReport, reg: &RedactionRegistry) {
    report.workspace.lock_status = redact_text(reg, &report.workspace.lock_status);
    redact_opt(reg, &mut report.workspace.detail);
    redact_vec(reg, &mut report.workspace.config_policy_violations);
    redact_opt(reg, &mut report.trust.detail);
    redact_vec(reg, &mut report.trust.untrusted_triggers);
    for plugin in &mut report.trust.external_plugins {
        redact_opt(reg, &mut plugin.detail);
    }
    for tool in &mut report.toolchains.tools {
        redact_opt(reg, &mut tool.source);
        redact_opt(reg, &mut tool.detail);
        redact_opt(reg, &mut tool.remediation);
    }
    redact_opt(reg, &mut report.dependencies.detail);
    for eco in &mut report.dependencies.ecosystems {
        redact_opt(reg, &mut eco.detail);
        redact_opt(reg, &mut eco.remediation);
    }
    redact_opt(reg, &mut report.runners.detail);
    for runner in &mut report.runners.runners {
        runner.program = redact_text(reg, &runner.program);
        redact_opt(reg, &mut runner.detail);
        redact_opt(reg, &mut runner.remediation);
    }
    redact_opt(reg, &mut report.scoped_rights.detail);
    redact_opt(reg, &mut report.scoped_rights.denial_reason);
    redact_opt(reg, &mut report.synchronization.detail);
    if let Some(ref mut rf) = report.synchronization.remote_freshness {
        for remote in &mut rf.remotes {
            remote.url = redact_text(reg, &scrub_url_userinfo(&remote.url));
        }
    }
    redact_opt(reg, &mut report.resources.disk.detail);
    redact_opt(reg, &mut report.resources.memory.detail);
    redact_filesystem_section(&mut report.filesystem, reg);
    for diag in &mut report.blocking_reasons {
        diag.message = redact_text(reg, &diag.message);
        redact_opt(reg, &mut diag.remediation);
    }
    for diag in &mut report.warnings {
        diag.message = redact_text(reg, &diag.message);
        redact_opt(reg, &mut diag.remediation);
    }
    redact_vec(reg, &mut report.uncertainties);
    redact_vec(reg, &mut report.next_steps);
}

#[derive(Debug)]
struct ExecutableCheck {
    status: PrerequisiteStatus,
    source: Option<String>,
    detail: String,
}

fn check_executable_file(path: &Path, source_label: &str) -> ExecutableCheck {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_meta_link_or_reparse(&meta) {
                if let Ok(target_meta) = fs::metadata(path) {
                    if !target_meta.is_file() {
                        return ExecutableCheck {
                            status: PrerequisiteStatus::Denied,
                            source: Some(source_label.to_owned()),
                            detail: "Target path is not a regular executable file".to_owned(),
                        };
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        if target_meta.permissions().mode() & 0o111 == 0 {
                            return ExecutableCheck {
                                status: PrerequisiteStatus::Denied,
                                source: Some(source_label.to_owned()),
                                detail: "Binary exists but is not executable".to_owned(),
                            };
                        }
                    }
                    return ExecutableCheck {
                        status: PrerequisiteStatus::Ready,
                        source: Some(source_label.to_owned()),
                        detail: format!("available via {source_label}"),
                    };
                }
                return ExecutableCheck {
                    status: PrerequisiteStatus::Missing,
                    source: Some(source_label.to_owned()),
                    detail: "Broken symlink at configured tool path".to_owned(),
                };
            }
            if !meta.is_file() {
                return ExecutableCheck {
                    status: PrerequisiteStatus::Denied,
                    source: Some(source_label.to_owned()),
                    detail: "Path exists but is not a regular file".to_owned(),
                };
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if meta.permissions().mode() & 0o111 == 0 {
                    return ExecutableCheck {
                        status: PrerequisiteStatus::Denied,
                        source: Some(source_label.to_owned()),
                        detail: "File exists but lacks execute permission".to_owned(),
                    };
                }
            }
            ExecutableCheck {
                status: PrerequisiteStatus::Ready,
                source: Some(source_label.to_owned()),
                detail: format!("available via {source_label}"),
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => ExecutableCheck {
            status: PrerequisiteStatus::Missing,
            source: None,
            detail: "Not found".to_owned(),
        },
        Err(err) if err.kind() == ErrorKind::PermissionDenied => ExecutableCheck {
            status: PrerequisiteStatus::Denied,
            source: Some(source_label.to_owned()),
            detail: "Permission denied inspecting executable".to_owned(),
        },
        Err(err) => ExecutableCheck {
            status: PrerequisiteStatus::Unknown,
            source: None,
            detail: format!("Unable to inspect executable: {err}"),
        },
    }
}

fn find_executable_in_path(name: &str, path_env: Option<&OsString>) -> ExecutableCheck {
    let Some(raw_path) = path_env else {
        return ExecutableCheck {
            status: PrerequisiteStatus::Unknown,
            source: None,
            detail: "PATH environment variable is unset; cannot verify binary availability"
                .to_owned(),
        };
    };
    let extensions: &[&str] = if cfg!(windows) {
        &[".exe", ".cmd", ".bat"]
    } else {
        &[""]
    };
    let mut saw_denied = false;
    for dir in std::env::split_paths(raw_path) {
        for ext in extensions {
            let candidate = dir.join(format!("{name}{ext}"));
            match fs::metadata(&candidate) {
                Ok(meta) => {
                    #[cfg(windows)]
                    if meta.len() == 0 && dir.ends_with("Microsoft/WindowsApps") {
                        continue;
                    }
                    if !meta.is_file() {
                        continue;
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        if meta.permissions().mode() & 0o111 == 0 {
                            saw_denied = true;
                            continue;
                        }
                    }
                    return ExecutableCheck {
                        status: PrerequisiteStatus::Ready,
                        source: Some("path".to_owned()),
                        detail: "available on PATH".to_owned(),
                    };
                }
                Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                    saw_denied = true;
                }
                Err(_) => {}
            }
        }
    }
    if saw_denied {
        ExecutableCheck {
            status: PrerequisiteStatus::Denied,
            source: None,
            detail: format!("'{name}' found or directory inaccessible due to permissions"),
        }
    } else {
        ExecutableCheck {
            status: PrerequisiteStatus::Missing,
            source: None,
            detail: format!("'{name}' not found on PATH"),
        }
    }
}

fn check_tool_availability(root: &Path, name: &str, env: &ReadinessEnvironment) -> ExecutableCheck {
    let env_key = match name {
        "tsc" => Some("KET_TSC_CMD"),
        "python3" => Some("KET_PYTHON_CMD"),
        _ => None,
    };
    if let Some(setting) = env_key {
        if let Some(command) = env.tool_env(setting) {
            let trimmed = command.trim();
            if !trimmed.is_empty() {
                let path = Path::new(trimmed);
                if path.components().count() > 1 {
                    return check_executable_file(path, &format!("env:{setting}"));
                }
                let mut res = find_executable_in_path(trimmed, env.path_env().as_ref());
                if res.status == PrerequisiteStatus::Ready {
                    res.source = Some(format!("env:{setting}"));
                }
                return res;
            }
        }
    }
    if name == "tsc" {
        let local_tsc = root.join("node_modules/typescript/bin/tsc");
        if local_tsc.is_file() {
            let node_res = find_executable_in_path("node", env.path_env().as_ref());
            if node_res.status == PrerequisiteStatus::Ready {
                return ExecutableCheck {
                    status: PrerequisiteStatus::Ready,
                    source: Some("workspace:node_modules".to_owned()),
                    detail: "available via workspace node_modules/typescript/bin/tsc".to_owned(),
                };
            }
        }
    } else if name == "python3" {
        for rel in [
            ".venv/Scripts/python.exe",
            ".venv/bin/python",
            ".venv/bin/python3",
        ] {
            let candidate = root.join(rel);
            if candidate.is_file() {
                let check = check_executable_file(&candidate, "workspace:.venv");
                if check.status == PrerequisiteStatus::Ready {
                    return check;
                }
            }
        }
    }
    #[cfg(windows)]
    if name == "python3" {
        let py3 = find_executable_in_path("python3", env.path_env().as_ref());
        if py3.status == PrerequisiteStatus::Ready {
            return py3;
        }
        return find_executable_in_path("python", env.path_env().as_ref());
    }
    find_executable_in_path(name, env.path_env().as_ref())
}

fn check_command_program(root: &Path, program: &str, env: &ReadinessEnvironment) -> ExecutableCheck {
    let trimmed = program.trim();
    if trimmed.is_empty() {
        return ExecutableCheck {
            status: PrerequisiteStatus::Missing,
            source: None,
            detail: "Configured command program is empty".to_owned(),
        };
    }
    let path = Path::new(trimmed);
    if path.components().count() > 1 {
        let resolved = if path.is_absolute() {
            path.to_path_buf()
        } else {
            root.join(path)
        };
        let label = if path.is_absolute() {
            "configured:absolute"
        } else {
            "workspace:relative"
        };
        return check_executable_file(&resolved, label);
    }
    let local_bin = root.join("node_modules/.bin").join(trimmed);
    if local_bin.is_file() {
        let res = check_executable_file(&local_bin, "workspace:node_modules/.bin");
        if res.status == PrerequisiteStatus::Ready {
            return res;
        }
    }
    find_executable_in_path(trimmed, env.path_env().as_ref())
}

fn detect_workspace_languages_from_graph(graph: &SemanticGraph) -> BTreeSet<String> {
    let mut langs = BTreeSet::new();
    for node in graph.nodes.values().take(MAX_GRAPH_SCAN_NODES) {
        if node.kind == ket_core::NodeKind::Asset {
            let path = node.file_path.as_deref().unwrap_or(&node.name);
            if path.ends_with("Cargo.toml") {
                langs.insert("rs".to_owned());
            } else if path.ends_with("package.json") || path.ends_with("tsconfig.json") {
                langs.insert("ts".to_owned());
            } else if path.ends_with("pyproject.toml") || path.ends_with("requirements.txt") {
                langs.insert("py".to_owned());
            }
            continue;
        }
        if !node.language.trim().is_empty() && !node.language.starts_with("resource:") {
            langs.insert(node.language.to_string());
        }
    }
    langs
}

fn detect_workspace_languages_bounded_fs(root: &Path) -> BTreeSet<String> {
    let mut langs = BTreeSet::new();
    let check_dir = |dir: &Path, langs: &mut BTreeSet<String>| {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for entry in rd.take(MAX_TOP_LEVEL_ENTRIES).flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let ext_is = |expected: &str| {
                Path::new(name)
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case(expected))
            };
            if matches!(name, "Cargo.toml" | "Cargo.lock") || ext_is("rs") {
                langs.insert("rs".to_owned());
            } else if matches!(name, "package.json" | "tsconfig.json")
                || ext_is("ts")
                || ext_is("tsx")
            {
                langs.insert("ts".to_owned());
            } else if ext_is("svelte") {
                langs.insert("svelte".to_owned());
                langs.insert("ts".to_owned());
            } else if matches!(name, "pyproject.toml" | "requirements.txt" | "uv.lock")
                || ext_is("py")
            {
                langs.insert("py".to_owned());
            }
        }
    };
    check_dir(root, &mut langs);
    let src_dir = root.join("src");
    if src_dir.is_dir() && !src_dir.is_symlink() {
        check_dir(&src_dir, &mut langs);
    }
    langs
}

fn scan_untrusted_rust_triggers_from_graph(
    graph: &SemanticGraph,
) -> (Vec<String>, Option<(PrerequisiteStatus, String)>) {
    let mut triggers = Vec::new();
    let mut safety_issue: Option<(PrerequisiteStatus, String)> = None;
    let mut asset_count = 0usize;
    for node in graph.get_nodes_by_module("__assets__") {
        asset_count += 1;
        if asset_count > MAX_ASSET_SCAN_NODES {
            safety_issue = Some((
                PrerequisiteStatus::Unknown,
                format!(
                    "Workspace asset count exceeded bounded trigger inspection cap ({MAX_ASSET_SCAN_NODES}); cannot confirm absence of untrusted build triggers"
                ),
            ));
            break;
        }
        let path = node.file_path.as_deref().unwrap_or(&node.name);
        if path == "build.rs" || path.ends_with("/build.rs") {
            triggers.push(format!(
                "Rust build script '{path}' requires KET_TRUST_PROJECT_RUNNERS=1"
            ));
        } else if path == ".cargo/config.toml"
            || path == ".cargo/config"
            || path.starts_with(".cargo/")
        {
            triggers.push(format!(
                "Cargo configuration '{path}' requires KET_TRUST_PROJECT_RUNNERS=1"
            ));
        } else if path == "rust-toolchain" || path == "rust-toolchain.toml" {
            triggers.push(format!(
                "Rust toolchain override '{path}' requires KET_TRUST_PROJECT_RUNNERS=1"
            ));
        } else if path.ends_with("Cargo.toml") {
            if node.body.len() as u64 > MAX_MANIFEST_FILE_BYTES {
                safety_issue.get_or_insert_with(|| {
                    (
                        PrerequisiteStatus::Unknown,
                        format!(
                            "Graph asset '{path}' exceeds bounded inspection limit ({MAX_MANIFEST_FILE_BYTES} B)"
                        ),
                    )
                });
            } else if let Ok(parsed) = node.body.parse::<toml::Value>() {
                if parsed
                    .get("lib")
                    .and_then(|l| l.get("proc-macro").or_else(|| l.get("proc_macro")))
                    .and_then(toml::Value::as_bool)
                    == Some(true)
                {
                    triggers.push(format!(
                        "Proc-macro crate in '{path}' requires KET_TRUST_PROJECT_RUNNERS=1"
                    ));
                }
                if parsed
                    .get("package")
                    .and_then(|p| p.get("build"))
                    .and_then(toml::Value::as_str)
                    .is_some()
                {
                    triggers.push(format!(
                        "Custom Cargo build script in '{path}' requires KET_TRUST_PROJECT_RUNNERS=1"
                    ));
                }
            }
        }
        if triggers.len() >= MAX_READINESS_DIAGNOSTICS {
            break;
        }
    }
    let mut node_count = 0usize;
    for node in graph.nodes.values() {
        node_count += 1;
        if node_count > MAX_GRAPH_SCAN_NODES {
            safety_issue.get_or_insert_with(|| {
                (
                    PrerequisiteStatus::Unknown,
                    format!(
                        "Workspace graph size exceeded bounded trigger inspection cap ({MAX_GRAPH_SCAN_NODES} nodes); cannot confirm absence of untrusted build scripts"
                    ),
                )
            });
            break;
        }
        if node.kind == ket_core::NodeKind::Asset {
            continue;
        }
        let path = node.file_path.as_deref().unwrap_or(&node.name);
        if path == "build.rs" || path.ends_with("/build.rs") {
            let msg = format!("Rust build script '{path}' requires KET_TRUST_PROJECT_RUNNERS=1");
            if !triggers.contains(&msg) && triggers.len() < MAX_READINESS_DIAGNOSTICS {
                triggers.push(msg);
            }
        }
    }
    (triggers, safety_issue)
}

fn scan_untrusted_rust_triggers_bounded_fs(
    root: &Path,
) -> (Vec<String>, Option<(PrerequisiteStatus, String)>) {
    let mut triggers = Vec::new();
    let mut safety_issue: Option<(PrerequisiteStatus, String)> = None;
    let cargo_dir = root.join(".cargo");
    if let Ok(meta) = fs::symlink_metadata(&cargo_dir) {
        if is_meta_link_or_reparse(&meta) {
            safety_issue = Some((
                PrerequisiteStatus::Denied,
                "Unsafe symlink or reparse point at '.cargo'".to_owned(),
            ));
        }
    }
    for rel in [
        "build.rs",
        ".cargo/config.toml",
        ".cargo/config",
        "rust-toolchain",
        "rust-toolchain.toml",
    ] {
        let p = root.join(rel);
        match fs::symlink_metadata(&p) {
            Ok(meta) => {
                if is_meta_link_or_reparse(&meta) {
                    safety_issue.get_or_insert_with(|| {
                        (
                            PrerequisiteStatus::Denied,
                            format!("Unsafe symlink or reparse point at '{rel}'"),
                        )
                    });
                }
                triggers.push(format!(
                    "Project file '{rel}' requires KET_TRUST_PROJECT_RUNNERS=1"
                ));
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                safety_issue.get_or_insert_with(|| {
                    (
                        PrerequisiteStatus::Denied,
                        format!("Permission denied inspecting '{rel}': {err}"),
                    )
                });
            }
            Err(err) => {
                safety_issue.get_or_insert_with(|| {
                    (
                        PrerequisiteStatus::Unknown,
                        format!("Unable to inspect '{rel}': {err}"),
                    )
                });
            }
        }
    }
    let cargo_toml = root.join("Cargo.toml");
    match read_bounded_regular_file(&cargo_toml, MAX_MANIFEST_FILE_BYTES, None) {
        Ok((bytes, _)) => {
            if let Ok(text) = std::str::from_utf8(&bytes) {
                if let Ok(parsed) = text.parse::<toml::Value>() {
                    if parsed
                        .get("lib")
                        .and_then(|l| l.get("proc-macro").or_else(|| l.get("proc_macro")))
                        .and_then(toml::Value::as_bool)
                        == Some(true)
                    {
                        triggers.push(
                            "Proc-macro crate in 'Cargo.toml' requires KET_TRUST_PROJECT_RUNNERS=1"
                                .to_owned(),
                        );
                    }
                    if parsed
                        .get("package")
                        .and_then(|p| p.get("build"))
                        .and_then(toml::Value::as_str)
                        .is_some()
                    {
                        triggers.push(
                            "Custom Cargo build script in 'Cargo.toml' requires KET_TRUST_PROJECT_RUNNERS=1"
                                .to_owned(),
                        );
                    }
                }
            }
        }
        Err(BoundedReadError::NotFound) => {}
        Err(err) => {
            let (st, msg) = err.to_status_and_message("Cargo.toml");
            match safety_issue {
                Some((existing, _)) if existing.severity() >= st.severity() => {}
                _ => safety_issue = Some((st, msg)),
            }
        }
    }
    (triggers, safety_issue)
}

#[derive(Debug, Default)]
struct ManifestScanResult {
    fingerprints: BTreeMap<String, String>,
    safety_issue: Option<(PrerequisiteStatus, String, String)>,
}

impl ManifestScanResult {
    fn record_issue(&mut self, status: PrerequisiteStatus, state_label: &str, message: String) {
        match &self.safety_issue {
            Some((existing, _, _)) if existing.severity() >= status.severity() => {}
            _ => {
                self.safety_issue = Some((status, state_label.to_owned(), message));
            }
        }
    }
}

fn bounded_fs_manifest_fingerprints(
    root: &Path,
    deps_cfg: Option<&DependencyConfig>,
    offline: bool,
) -> ManifestScanResult {
    const MANIFEST_FILES: [&str; 12] = [
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "bun.lock",
        "yarn.lock",
        "bun.lockb",
        "npm-shrinkwrap.json",
        "Cargo.toml",
        "Cargo.lock",
        "pyproject.toml",
        "uv.lock",
        "poetry.lock",
    ];
    let mut result = ManifestScanResult::default();
    let mut candidates: BTreeSet<String> = MANIFEST_FILES.iter().map(|s| (*s).to_owned()).collect();

    if let Ok(rd) = fs::read_dir(root) {
        for entry in rd.take(MAX_TOP_LEVEL_ENTRIES).flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if name.starts_with("requirements")
                && Path::new(name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("txt"))
            {
                candidates.insert(name.to_owned());
            }
        }
    }

    let mut grouped: BTreeMap<String, Vec<(String, Vec<u8>)>> = BTreeMap::new();
    let mut remaining_budget = MAX_CUMULATIVE_MANIFEST_BYTES;
    let mut files_read = 0usize;

    for rel in candidates {
        let Some(eco) = deps::ecosystem(&rel) else {
            continue;
        };
        let path = root.join(&rel);
        match read_bounded_regular_file(&path, MAX_MANIFEST_FILE_BYTES, Some(&mut remaining_budget))
        {
            Ok((bytes, _)) => {
                files_read += 1;
                if files_read > MAX_MANIFEST_FILES {
                    result.record_issue(
                        PrerequisiteStatus::Unknown,
                        "budget_exceeded",
                        format!(
                            "Manifest inspection exceeded maximum file count cap ({MAX_MANIFEST_FILES} files)"
                        ),
                    );
                    break;
                }
                grouped.entry(eco.to_owned()).or_default().push((rel, bytes));
            }
            Err(BoundedReadError::NotFound) => {}
            Err(BoundedReadError::UnsafeFile(msg)) => {
                result.record_issue(
                    PrerequisiteStatus::Denied,
                    "unsafe_manifest",
                    format!(
                        "Unsafe symlink, reparse point, or non-regular file at manifest '{rel}': {msg}"
                    ),
                );
            }
            Err(BoundedReadError::PermissionDenied(msg)) => {
                result.record_issue(
                    PrerequisiteStatus::Denied,
                    "permission_denied",
                    format!("Permission denied reading manifest '{rel}': {msg}"),
                );
            }
            Err(BoundedReadError::SizeLimitExceeded { max_bytes, detail }) => {
                result.record_issue(
                    PrerequisiteStatus::Unknown,
                    "budget_exceeded",
                    format!(
                        "Manifest '{rel}' exceeds bounded per-file inspection limit ({max_bytes} B): {detail}"
                    ),
                );
            }
            Err(BoundedReadError::BudgetExceeded { detail, .. }) => {
                result.record_issue(
                    PrerequisiteStatus::Unknown,
                    "budget_exceeded",
                    format!(
                        "Cumulative manifest inspection budget ({MAX_CUMULATIVE_MANIFEST_BYTES} B) exceeded at '{rel}': {detail}"
                    ),
                );
                break;
            }
            Err(BoundedReadError::Io(msg)) => {
                result.record_issue(
                    PrerequisiteStatus::Unknown,
                    "unreadable",
                    format!("Unable to read manifest '{rel}': {msg}"),
                );
            }
        }
    }

    let empty_layout = BTreeMap::new();
    result.fingerprints = deps::compute_environment_fingerprints_from_files(
        &grouped,
        &empty_layout,
        deps_cfg,
        offline,
    );
    result
}

fn bounded_graph_manifest_fingerprints(
    graph: &SemanticGraph,
    deps_cfg: Option<&DependencyConfig>,
    offline: bool,
) -> ManifestScanResult {
    let mut result = ManifestScanResult::default();
    let mut files = BTreeMap::new();
    let mut scanned = 0usize;
    let mut remaining_budget = MAX_CUMULATIVE_MANIFEST_BYTES;
    for node in graph.get_nodes_by_module("__assets__") {
        scanned += 1;
        if scanned > MAX_ASSET_SCAN_NODES {
            result.record_issue(
                PrerequisiteStatus::Unknown,
                "budget_exceeded",
                format!(
                    "Workspace asset count exceeded bounded manifest inspection cap ({MAX_ASSET_SCAN_NODES})"
                ),
            );
            break;
        }
        let path = node.file_path.as_deref().unwrap_or(&node.name);
        if node.kind == ket_core::NodeKind::Asset {
            if let Some(key) = deps::ecosystem(path) {
                if node.blob_ref.is_none() {
                    let body_len = node.body.len() as u64;
                    if body_len > MAX_MANIFEST_FILE_BYTES {
                        result.record_issue(
                            PrerequisiteStatus::Unknown,
                            "budget_exceeded",
                            format!(
                                "Graph manifest '{path}' exceeds per-file inspection cap ({MAX_MANIFEST_FILE_BYTES} B)"
                            ),
                        );
                        continue;
                    }
                    if body_len > remaining_budget {
                        result.record_issue(
                            PrerequisiteStatus::Unknown,
                            "budget_exceeded",
                            format!(
                                "Cumulative graph manifest inspection budget ({MAX_CUMULATIVE_MANIFEST_BYTES} B) exceeded at '{path}'"
                            ),
                        );
                        break;
                    }
                    remaining_budget = remaining_budget.saturating_sub(body_len);
                }
                files.insert((key, path), node);
                if files.len() > MAX_MANIFEST_FILES {
                    result.record_issue(
                        PrerequisiteStatus::Unknown,
                        "budget_exceeded",
                        format!(
                            "Graph manifest file count exceeded bounded cap ({MAX_MANIFEST_FILES})"
                        ),
                    );
                    break;
                }
            }
        }
    }
    if result.safety_issue.is_none() && !files.is_empty() {
        result.fingerprints =
            deps::readiness_graph_environment_fingerprints(graph, deps_cfg, offline);
    }
    result
}

fn current_platform_triple() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

fn check_lockfile_platform_bounded(
    ket_dir: &Path,
) -> (
    Vec<ExternalPluginReadiness>,
    Option<(PrerequisiteStatus, String)>,
) {
    let lock_path = ket_dir.join("plugins.lock.json");
    let (bytes, _) = match read_bounded_regular_file(&lock_path, MAX_PLUGINS_LOCK_BYTES, None) {
        Ok(pair) => pair,
        Err(BoundedReadError::NotFound) => return (Vec::new(), None),
        Err(err) => {
            return (Vec::new(), Some(err.to_status_and_message(".ket/plugins.lock.json")));
        }
    };
    let lock = match serde_json::from_slice::<crate::plugins::Lock>(&bytes) {
        Ok(lock) => lock,
        Err(err) => {
            return (
                Vec::new(),
                Some((
                    PrerequisiteStatus::Unknown,
                    format!("Malformed .ket/plugins.lock.json: {err}"),
                )),
            );
        }
    };
    let platform = current_platform_triple();
    let mut out = Vec::new();
    let issue = (lock.packages.len() > MAX_READINESS_PLUGINS).then(|| {
        (
            PrerequisiteStatus::Unknown,
            format!(
                ".ket/plugins.lock.json declares {} packages, exceeding bounded inspection cap ({MAX_READINESS_PLUGINS})",
                lock.packages.len()
            ),
        )
    });
    for (id, req) in lock.packages.into_iter().take(MAX_READINESS_PLUGINS) {
        if !req.release.package.platforms.contains_key(&platform) {
            out.push(ExternalPluginReadiness {
                id,
                status: PrerequisiteStatus::Unsupported,
                entry_exists: false,
                digest_matches: None,
                detail: Some(format!(
                    "Locked plugin package has no artifact for current platform '{platform}'"
                )),
            });
        }
    }
    (out, issue)
}

fn inspect_lock_file_readonly(lock_path: &Path) -> (PrerequisiteStatus, String) {
    match open_regular_file_rw_nonblocking_nofollow(lock_path) {
        Ok((file, _)) => match file.try_lock() {
            Ok(()) => (PrerequisiteStatus::Ready, "available".to_owned()),
            Err(TryLockError::WouldBlock) => (
                PrerequisiteStatus::Degraded,
                "busy (active writer holding .ket/lock)".to_owned(),
            ),
            Err(TryLockError::Error(err)) => (
                PrerequisiteStatus::Unknown,
                format!("lock probe error: {err}"),
            ),
        },
        Err(err) if err.kind == MaterializationErrorKind::NotFound => (
            PrerequisiteStatus::Ready,
            "not created yet (non-mutating inspection)".to_owned(),
        ),
        Err(err) if err.kind == MaterializationErrorKind::ContainmentViolation => (
            PrerequisiteStatus::Denied,
            format!("unsafe symlink or non-regular file at .ket/lock: {}", err.message),
        ),
        Err(err)
            if matches!(
                err.kind,
                MaterializationErrorKind::PermissionDenied | MaterializationErrorKind::StorageFailure
            ) =>
        {
            if open_regular_file_nonblocking_nofollow(lock_path).is_ok() {
                (
                    PrerequisiteStatus::Degraded,
                    "read-only (inspection mode)".to_owned(),
                )
            } else if err.kind == MaterializationErrorKind::PermissionDenied {
                (
                    PrerequisiteStatus::Denied,
                    "permission denied opening .ket/lock".to_owned(),
                )
            } else {
                (
                    PrerequisiteStatus::Unknown,
                    format!("unable to open .ket/lock: {err}"),
                )
            }
        }
        Err(err) => (
            PrerequisiteStatus::Unknown,
            format!("unable to open .ket/lock: {err}"),
        ),
    }
}

fn find_local_key_readonly(
    root: &Path,
    key_id: Option<&str>,
    key_home: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("KET_SIGNING_KEY") {
        let p = PathBuf::from(path);
        if fs::symlink_metadata(&p).is_ok() {
            return Some(p);
        }
    }
    let home = key_home
        .map(Path::to_path_buf)
        .or_else(|| std::env::var_os("KET_HOME").map(PathBuf::from))
        .or_else(|| std::env::home_dir().map(|p| p.join(".ket")));
    if let (Some(home), Ok(canon_root)) = (home, root.canonicalize()) {
        let bucket = key_id.map_or_else(
            || {
                hex::encode(Sha256::digest(
                    canon_root.as_os_str().as_encoded_bytes(),
                ))
            },
            str::to_owned,
        );
        for name in ["signer-key.json", "human-key.json"] {
            let cand = home.join("keys").join(&bucket).join(name);
            if fs::symlink_metadata(&cand).is_ok() {
                return Some(cand);
            }
        }
    }
    for name in ["signer-key.json", "human-key.json"] {
        let cand = root.join(".ket").join(name);
        if fs::symlink_metadata(&cand).is_ok() {
            return Some(cand);
        }
    }
    None
}

fn inspect_key_file_hygiene(
    path: &Path,
) -> (
    PrerequisiteStatus,
    Option<bool>,
    Option<String>,
    Option<String>,
) {
    let (bytes, fd_meta) = match read_bounded_regular_file(path, MAX_KEY_OR_CERT_BYTES, None) {
        Ok(pair) => pair,
        Err(BoundedReadError::NotFound) => {
            return (
                PrerequisiteStatus::Missing,
                None,
                None,
                Some("Local signing key file not found".to_owned()),
            );
        }
        Err(BoundedReadError::UnsafeFile(msg)) => {
            return (
                PrerequisiteStatus::Denied,
                Some(false),
                None,
                Some(format!(
                    "Local signing key path must be a regular file, not a symlink or FIFO: {msg}"
                )),
            );
        }
        Err(BoundedReadError::PermissionDenied(msg)) => {
            return (
                PrerequisiteStatus::Denied,
                Some(false),
                None,
                Some(format!("Permission denied reading local signing key: {msg}")),
            );
        }
        Err(err) => {
            let (st, msg) = err.to_status_and_message("local signing key");
            return (st, None, None, Some(msg));
        }
    };
    #[cfg(unix)]
    let perms_safe = {
        use std::os::unix::fs::PermissionsExt;
        fd_meta.permissions().mode().trailing_zeros() >= 6
    };
    #[cfg(not(unix))]
    let perms_safe = {
        let _ = fd_meta;
        true
    };

    let actor_id = serde_json::from_slice::<Value>(&bytes)
        .ok()
        .and_then(|v| v.get("actorId").and_then(Value::as_str).map(str::to_owned));

    if !perms_safe {
        return (
            PrerequisiteStatus::Denied,
            Some(false),
            actor_id,
            Some("Local signing key permissions allow group/other access; run chmod 600".to_owned()),
        );
    }
    (PrerequisiteStatus::Ready, Some(true), actor_id, None)
}

fn evaluate_sandbox_section(
    caps: &SandboxCapabilities,
    require_isolation: bool,
    allow_unsandboxed: bool,
) -> (PrerequisiteStatus, Option<String>) {
    if caps.full_isolation() {
        return (
            PrerequisiteStatus::Ready,
            Some(format!(
                "backend={} os={} full_isolation=true",
                caps.backend, caps.os
            )),
        );
    }
    if allow_unsandboxed && !require_isolation {
        return (
            PrerequisiteStatus::Degraded,
            Some(format!(
                "backend={} os={} full_isolation=false (explicitly allowing unsandboxed execution)",
                caps.backend, caps.os
            )),
        );
    }
    let lowered_details = caps
        .details
        .iter()
        .map(|d| d.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join("; ");
    let looks_denied = lowered_details.contains("permission denied")
        || lowered_details.contains("eperm")
        || lowered_details.contains("eacces")
        || lowered_details.contains("unprivileged_userns_clone")
        || lowered_details.contains("restricted")
        || lowered_details.contains("denied");
    if looks_denied {
        (
            PrerequisiteStatus::Denied,
            Some(format!(
                "OS sandbox isolation is blocked by host permissions/policy (backend={}, os={})",
                caps.backend, caps.os
            )),
        )
    } else {
        (
            PrerequisiteStatus::Unsupported,
            Some(format!(
                "OS sandbox isolation primitives are unsupported or unavailable (backend={}, os={}, network={}, fs={}, limits={}, kill_on_close={})",
                caps.backend,
                caps.os,
                caps.network_isolation,
                caps.filesystem_isolation,
                caps.resource_limits,
                caps.kill_on_close
            )),
        )
    }
}

fn evaluate_resources_section(
    store_root: &Path,
    thresholds: ResourceThresholds,
    effective_cfg: Option<&EffectiveConfigReport>,
    env: &ReadinessEnvironment,
) -> ResourcesReadinessSection {
    let sandbox_caps = effective_cfg.map_or_default(EffectiveSandboxCaps::from_report);
    let cache_budget = effective_cfg
        .map_or_else(
            ket_core::WorkspaceCacheBudgets::from_env_resolved,
            cache_config_from_report,
        )
        .budgets
        .total_memory_budget_bytes();

    let disk = match env.resource_probe.probe_disk(store_root) {
        ResourceProbeOutcome::Available(info) => {
            let (status, detail) = if info.read_only_mount {
                (
                    PrerequisiteStatus::Denied,
                    Some("Workspace volume is mounted read-only".to_owned()),
                )
            } else if info.available_bytes < thresholds.min_available_disk_bytes {
                (
                    PrerequisiteStatus::Missing,
                    Some(format!(
                        "Available disk space ({} B) is below minimum required threshold ({} B)",
                        info.available_bytes, thresholds.min_available_disk_bytes
                    )),
                )
            } else if info.available_bytes < thresholds.warn_available_disk_bytes {
                (
                    PrerequisiteStatus::Degraded,
                    Some(format!(
                        "Available disk space ({} B) is below recommended threshold ({} B)",
                        info.available_bytes, thresholds.warn_available_disk_bytes
                    )),
                )
            } else {
                (
                    PrerequisiteStatus::Ready,
                    Some(format!("{} B available", info.available_bytes)),
                )
            };
            DiskReadinessSummary {
                status,
                total_bytes: Some(info.total_bytes),
                available_bytes: Some(info.available_bytes),
                free_bytes: Some(info.free_bytes),
                read_only_mount: Some(info.read_only_mount),
                min_required_bytes: thresholds.min_available_disk_bytes,
                warn_below_bytes: thresholds.warn_available_disk_bytes,
                detail,
            }
        }
        ResourceProbeOutcome::Missing(msg) => DiskReadinessSummary {
            status: PrerequisiteStatus::Missing,
            total_bytes: None,
            available_bytes: None,
            free_bytes: None,
            read_only_mount: None,
            min_required_bytes: thresholds.min_available_disk_bytes,
            warn_below_bytes: thresholds.warn_available_disk_bytes,
            detail: Some(msg),
        },
        ResourceProbeOutcome::Denied(msg) => DiskReadinessSummary {
            status: PrerequisiteStatus::Denied,
            total_bytes: None,
            available_bytes: None,
            free_bytes: None,
            read_only_mount: None,
            min_required_bytes: thresholds.min_available_disk_bytes,
            warn_below_bytes: thresholds.warn_available_disk_bytes,
            detail: Some(msg),
        },
        ResourceProbeOutcome::Unsupported(msg) => DiskReadinessSummary {
            status: PrerequisiteStatus::Unsupported,
            total_bytes: None,
            available_bytes: None,
            free_bytes: None,
            read_only_mount: None,
            min_required_bytes: thresholds.min_available_disk_bytes,
            warn_below_bytes: thresholds.warn_available_disk_bytes,
            detail: Some(msg),
        },
        ResourceProbeOutcome::Unknown(msg) => DiskReadinessSummary {
            status: PrerequisiteStatus::Unknown,
            total_bytes: None,
            available_bytes: None,
            free_bytes: None,
            read_only_mount: None,
            min_required_bytes: thresholds.min_available_disk_bytes,
            warn_below_bytes: thresholds.warn_available_disk_bytes,
            detail: Some(msg),
        },
    };

    let memory = match env.resource_probe.probe_memory() {
        ResourceProbeOutcome::Available(mem) => {
            let (status, detail) = match mem.available_bytes {
                Some(avail) if avail < thresholds.min_available_memory_bytes => (
                    PrerequisiteStatus::Missing,
                    Some(format!(
                        "Available memory ({avail} B) is below minimum required threshold ({} B)",
                        thresholds.min_available_memory_bytes
                    )),
                ),
                Some(avail) if avail < thresholds.warn_available_memory_bytes => (
                    PrerequisiteStatus::Degraded,
                    Some(format!(
                        "Available memory ({avail} B) is below recommended threshold ({} B)",
                        thresholds.warn_available_memory_bytes
                    )),
                ),
                Some(avail) => (
                    PrerequisiteStatus::Ready,
                    Some(format!("{avail} B available")),
                ),
                None => (
                    PrerequisiteStatus::Unknown,
                    Some("Total memory detected but available memory could not be determined".to_owned()),
                ),
            };
            MemoryReadinessSummary {
                status,
                total_bytes: mem.total_bytes,
                available_bytes: mem.available_bytes,
                cgroup_limit_bytes: mem.cgroup_limit_bytes,
                cgroup_current_bytes: mem.cgroup_current_bytes,
                process_rss_bytes: mem.process_rss_bytes,
                min_required_bytes: thresholds.min_available_memory_bytes,
                warn_below_bytes: thresholds.warn_available_memory_bytes,
                detail,
            }
        }
        ResourceProbeOutcome::Missing(msg) => MemoryReadinessSummary {
            status: PrerequisiteStatus::Missing,
            total_bytes: None,
            available_bytes: None,
            cgroup_limit_bytes: None,
            cgroup_current_bytes: None,
            process_rss_bytes: None,
            min_required_bytes: thresholds.min_available_memory_bytes,
            warn_below_bytes: thresholds.warn_available_memory_bytes,
            detail: Some(msg),
        },
        ResourceProbeOutcome::Denied(msg) => MemoryReadinessSummary {
            status: PrerequisiteStatus::Denied,
            total_bytes: None,
            available_bytes: None,
            cgroup_limit_bytes: None,
            cgroup_current_bytes: None,
            process_rss_bytes: None,
            min_required_bytes: thresholds.min_available_memory_bytes,
            warn_below_bytes: thresholds.warn_available_memory_bytes,
            detail: Some(msg),
        },
        ResourceProbeOutcome::Unsupported(msg) => MemoryReadinessSummary {
            status: PrerequisiteStatus::Unsupported,
            total_bytes: None,
            available_bytes: None,
            cgroup_limit_bytes: None,
            cgroup_current_bytes: None,
            process_rss_bytes: None,
            min_required_bytes: thresholds.min_available_memory_bytes,
            warn_below_bytes: thresholds.warn_available_memory_bytes,
            detail: Some(msg),
        },
        ResourceProbeOutcome::Unknown(msg) => MemoryReadinessSummary {
            status: PrerequisiteStatus::Unknown,
            total_bytes: None,
            available_bytes: None,
            cgroup_limit_bytes: None,
            cgroup_current_bytes: None,
            process_rss_bytes: None,
            min_required_bytes: thresholds.min_available_memory_bytes,
            warn_below_bytes: thresholds.warn_available_memory_bytes,
            detail: Some(msg),
        },
    };

    let status = disk.status.combine(memory.status);
    ResourcesReadinessSection {
        status,
        disk,
        memory,
        sandbox_max_memory_bytes: sandbox_caps.max_memory_bytes,
        workspace_cache_budget_bytes: cache_budget,
    }
}

fn evaluate_toolchains_section(
    root: &Path,
    detected_languages: &BTreeSet<String>,
    env: &ReadinessEnvironment,
) -> ToolchainsReadinessSection {
    let required_tools: BTreeSet<&str> = detected_languages
        .iter()
        .flat_map(|lang| match lang.as_str() {
            "ts" | "tsx" | "js" | "svelte" => vec!["tsc", "node"],
            "rs" | "rust" => vec!["cargo", "rustc"],
            "py" | "python" => vec!["python3"],
            _ => Vec::new(),
        })
        .collect();

    let catalog = [
        ("tsc", "TypeScript"),
        ("node", "Node.js"),
        ("cargo", "Rust via rustup"),
        ("rustc", "Rust compiler via rustup"),
        ("python3", "Python 3"),
        ("git", "Git"),
    ];

    let mut tools = Vec::new();
    let mut section_status = PrerequisiteStatus::Ready;
    for (name, pkg) in catalog {
        let required = required_tools.contains(name);
        let check = check_tool_availability(root, name, env);
        let remediation = match check.status {
            PrerequisiteStatus::Missing => Some(format!("Install {pkg} and add '{name}' to PATH.")),
            PrerequisiteStatus::Denied => Some(format!(
                "Check filesystem execute permissions for '{name}'."
            )),
            PrerequisiteStatus::Unknown => Some(format!(
                "Ensure PATH is set so '{name}' availability can be verified."
            )),
            _ => None,
        };
        if required {
            section_status = section_status.combine(check.status);
        }
        tools.push(ToolchainEntry {
            name: name.to_owned(),
            required,
            status: check.status,
            source: check.source,
            detail: Some(check.detail),
            remediation,
        });
    }

    let truncated = tools.len().saturating_sub(MAX_READINESS_TOOLCHAINS);
    tools.truncate(MAX_READINESS_TOOLCHAINS);
    ToolchainsReadinessSection {
        status: section_status,
        detected_languages: detected_languages.iter().cloned().collect(),
        tools,
        truncated,
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_dependencies_section(
    source_root: &Path,
    lens_dir: Option<&Path>,
    ket_dir: &Path,
    wanted_frontier: &BTreeMap<String, String>,
    host_fingerprints: &BTreeMap<String, String>,
    working_fingerprints: Option<&BTreeMap<String, String>>,
    manifest_safety_issue: Option<&(PrerequisiteStatus, String, String)>,
    deps_cfg: Option<&DependencyConfig>,
    project_runners_trusted: bool,
    caller_allows_network: Option<bool>,
    offline: bool,
    store_initialized: bool,
) -> DependenciesReadinessSection {
    if let Some((issue_status, issue_state, issue_msg)) = manifest_safety_issue {
        return DependenciesReadinessSection {
            status: *issue_status,
            provisioning_state: issue_state.clone(),
            source_only_available: true,
            offline,
            trust_required: false,
            network_required: false,
            ecosystems: Vec::new(),
            truncated: 0,
            detail: Some(issue_msg.clone()),
        };
    }

    if !store_initialized
        && wanted_frontier.is_empty()
        && working_fingerprints.is_none_or(BTreeMap::is_empty)
    {
        return DependenciesReadinessSection {
            status: PrerequisiteStatus::Unknown,
            provisioning_state: "unknown".to_owned(),
            source_only_available: true,
            offline,
            trust_required: false,
            network_required: false,
            ecosystems: Vec::new(),
            truncated: 0,
            detail: Some("Workspace store is not initialized; dependency state is unknown.".to_owned()),
        };
    }

    let persisted = match read_deps_state_readonly(ket_dir) {
        Ok(state) => state,
        Err(err) => {
            let (status, state_label) = if err.contains("symlink")
                || err.contains("non-regular")
                || err.contains("non-directory")
                || err.contains("Permission denied")
            {
                (PrerequisiteStatus::Denied, "denied")
            } else if err.contains("Size limit exceeded") {
                (PrerequisiteStatus::Unknown, "size_limit_exceeded")
            } else {
                (PrerequisiteStatus::Unknown, "unreadable")
            };
            return DependenciesReadinessSection {
                status,
                provisioning_state: state_label.to_owned(),
                source_only_available: true,
                offline,
                trust_required: false,
                network_required: false,
                ecosystems: Vec::new(),
                truncated: 0,
                detail: Some(err),
            };
        }
    };

    let all_ecos: BTreeSet<String> = wanted_frontier
        .keys()
        .chain(working_fingerprints.into_iter().flat_map(BTreeMap::keys))
        .cloned()
        .collect();

    if all_ecos.is_empty() {
        return DependenciesReadinessSection {
            status: PrerequisiteStatus::Ready,
            provisioning_state: "none_required".to_owned(),
            source_only_available: true,
            offline,
            trust_required: false,
            network_required: false,
            ecosystems: Vec::new(),
            truncated: 0,
            detail: Some("No external dependency manifests declared.".to_owned()),
        };
    }

    evaluate_dependencies_ecosystems(
        source_root,
        lens_dir,
        ket_dir,
        &all_ecos,
        wanted_frontier,
        host_fingerprints,
        working_fingerprints,
        &persisted,
        deps_cfg,
        project_runners_trusted,
        caller_allows_network,
        offline,
    )
}

#[allow(clippy::too_many_arguments)]
fn evaluate_dependencies_ecosystems(
    source_root: &Path,
    lens_dir: Option<&Path>,
    ket_dir: &Path,
    all_ecos: &BTreeSet<String>,
    wanted_frontier: &BTreeMap<String, String>,
    host_fingerprints: &BTreeMap<String, String>,
    working_fingerprints: Option<&BTreeMap<String, String>>,
    persisted: &DepsPersistedSnapshot,
    deps_cfg: Option<&DependencyConfig>,
    project_runners_trusted: bool,
    caller_allows_network: Option<bool>,
    offline: bool,
) -> DependenciesReadinessSection {
    let auto_update = deps_cfg.is_some_and(DependencyConfig::auto_update_on_check);
    let (lens_id, _) = deps::canonical_lens_identity(source_root, lens_dir);
    let lens_state = persisted.lenses.get(&lens_id);
    let lens_failures = persisted.failures.get(&lens_id);
    let mut entries = Vec::new();
    let mut provisioned_count = 0usize;
    let mut missing_or_stale_count = 0usize;
    let mut denied_count = 0usize;
    let mut section_status = PrerequisiteStatus::Ready;
    let mut trust_required = false;
    let mut network_required = false;

    for eco in all_ecos {
        let frontier_fp = wanted_frontier.get(eco).cloned();
        let working_fp = working_fingerprints.and_then(|m| m.get(eco).cloned());
        let effective_fp = working_fp.as_ref().or(frontier_fp.as_ref());
        let host_matches = effective_fp.is_some_and(|fp| host_fingerprints.get(eco) == Some(fp));
        let cached = effective_fp
            .is_some_and(|fp| is_dep_hash_installed(ket_dir, persisted, fp));
        let lens_binding = lens_state.and_then(|l| l.ecosystems.get(eco));
        let last_error = lens_failures
            .and_then(|m| m.get(eco))
            .map(|f| f.message.clone());
        let active_fingerprint = if cached {
            effective_fp.cloned()
        } else {
            lens_binding
                .and_then(|b| b.active_fingerprint.clone())
                .or_else(|| host_matches.then(|| effective_fp.cloned()).flatten())
        };
        let certified = cached;
        let host_unverified = host_matches && !cached;
        let previously_synced = persisted.last_synced.get(eco);
        let manifest_drifted = match (frontier_fp.as_ref(), working_fp.as_ref()) {
            (Some(f), Some(w)) if f != w => true,
            _ => effective_fp.is_some_and(|fp| {
                (previously_synced.is_some_and(|prev| prev != fp)
                    || lens_binding
                        .and_then(|b| b.active_fingerprint.as_ref())
                        .is_some_and(|act| act != fp))
                    && !cached
                    && !host_matches
            }),
        };
        let installer_configured = deps_cfg
            .and_then(|c| c.commands().get(eco))
            .is_some_and(|cmd| cmd.first().is_some_and(|p| !p.trim().is_empty()));

        let (eco_status, detail, remediation) = if host_matches || cached {
            provisioned_count += 1;
            let note = if cached {
                "Verified immutable dependency environment matches manifest fingerprint."
            } else {
                "Unverified host workspace compatibility baseline matches genesis manifest fingerprint (not certified)."
            };
            (PrerequisiteStatus::Ready, note.to_owned(), None)
        } else {
            network_required = true;
            if installer_configured && !project_runners_trusted {
                trust_required = true;
                denied_count += 1;
                (
                    PrerequisiteStatus::Denied,
                    format!(
                        "Dependency environment for '{eco}' requires sync, but project runners are untrusted."
                    ),
                    Some(
                        "Review .ket/config.json, set KET_TRUST_PROJECT_RUNNERS=1, and run `ket deps sync`."
                            .to_owned(),
                    ),
                )
            } else if caller_allows_network == Some(false) {
                denied_count += 1;
                (
                    PrerequisiteStatus::Denied,
                    format!(
                        "Dependency environment for '{eco}' requires sync, but caller lacks allowNewNetworkEffect."
                    ),
                    Some(
                        "Have an authorized operator run `ket deps sync` or grant allowNewNetworkEffect."
                            .to_owned(),
                    ),
                )
            } else if manifest_drifted {
                missing_or_stale_count += 1;
                let msg = if let Some(ref err) = last_error {
                    format!("Manifest for '{eco}' drifted and last provisioning failed: {err}")
                } else if offline {
                    format!(
                        "Manifest for '{eco}' drifted from last synced environment and cannot download while offline."
                    )
                } else {
                    format!(
                        "Manifest for '{eco}' drifted from last synced dependency environment."
                    )
                };
                (
                    PrerequisiteStatus::Stale,
                    msg,
                    Some("Run `ket deps sync` (online) or use source-only mode.".to_owned()),
                )
            } else {
                missing_or_stale_count += 1;
                let msg = if let Some(ref err) = last_error {
                    format!("Dependency environment for '{eco}' provisioning failed: {err}")
                } else if offline {
                    format!(
                        "Cached dependency environment for '{eco}' is missing and offline mode prevents downloads."
                    )
                } else if !installer_configured {
                    format!(
                        "Cached dependency environment for '{eco}' is missing and deps.commands.{eco} is not configured."
                    )
                } else {
                    format!("Cached dependency environment for '{eco}' is not yet provisioned.")
                };
                (
                    PrerequisiteStatus::Missing,
                    msg,
                    Some("Run `ket deps sync` or configure deps.commands in .ket/config.json.".to_owned()),
                )
            }
        };

        let desired_fingerprint = effective_fp.cloned();
        section_status = section_status.combine(eco_status);
        entries.push(DependencyEcosystemReadiness {
            ecosystem: eco.clone(),
            status: eco_status,
            manifest_drifted,
            cached_provisioned: cached || host_matches,
            certified,
            host_unverified,
            installer_configured,
            auto_update_on_check: auto_update,
            source_only_supported: true,
            frontier_fingerprint: frontier_fp,
            working_fingerprint: working_fp,
            active_fingerprint,
            desired_fingerprint,
            last_error,
            detail: Some(detail),
            remediation,
        });
    }

    let provisioning_state = if denied_count > 0 {
        "denied"
    } else if missing_or_stale_count == 0 {
        "provisioned"
    } else if provisioned_count > 0 {
        "partially_provisioned"
    } else if section_status == PrerequisiteStatus::Stale {
        "stale"
    } else {
        "missing"
    };

    let truncated = entries.len().saturating_sub(MAX_READINESS_ECOSYSTEMS);
    entries.truncate(MAX_READINESS_ECOSYSTEMS);

    DependenciesReadinessSection {
        status: section_status,
        provisioning_state: provisioning_state.to_owned(),
        source_only_available: true,
        offline,
        trust_required,
        network_required,
        ecosystems: entries,
        truncated,
        detail: Some(format!(
            "{provisioned_count}/{} dependency ecosystems provisioned (state={provisioning_state})",
            all_ecos.len()
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_runners_section(
    root: &Path,
    tests: &TestPolicy,
    effective_cfg: Option<&EffectiveConfigReport>,
    untrusted_triggers: &[String],
    trigger_safety_issue: Option<&(PrerequisiteStatus, String)>,
    unresolved_legacy_tentative_count: usize,
    target_track: Option<&str>,
    env: &ReadinessEnvironment,
) -> RunnersReadinessSection {
    let caps = env.sandbox_capabilities();
    let sandbox_caps = effective_cfg.map_or_default(EffectiveSandboxCaps::from_report);
    let allow_unsandboxed = effective_cfg
        .and_then(|r| r.value("sandbox.allowUnsandboxed"))
        .and_then(ConfigValue::as_bool)
        .unwrap_or_else(ket_lang::unsafe_unsandboxed_env_enabled);
    let (sandbox_status, sandbox_detail) =
        evaluate_sandbox_section(&caps, sandbox_caps.require_isolation, allow_unsandboxed);

    let project_runners_configured = tests.has_configured_runners()
        || !tests.probes.is_empty()
        || !tests.behavioral_probes.is_empty()
        || !untrusted_triggers.is_empty();
    let project_runners_trusted = env.project_runners_trusted();

    let mut runner_entries = Vec::new();
    let mut section_status = sandbox_status;

    if project_runners_configured && !project_runners_trusted {
        section_status = section_status.combine(PrerequisiteStatus::Denied);
    }
    if let Some((issue_status, _)) = trigger_safety_issue {
        if *issue_status == PrerequisiteStatus::Denied || !project_runners_trusted {
            section_status = section_status.combine(*issue_status);
        }
    }

    for (runner, argv) in &tests.runners {
        let name = format!("{runner:?}").to_ascii_lowercase();
        let program = argv.first().cloned().unwrap_or_default();
        let check = check_command_program(root, &program, env);
        let entry_status = if project_runners_trusted {
            check.status
        } else {
            check.status.combine(PrerequisiteStatus::Denied)
        };
        section_status = section_status.combine(entry_status);
        let remediation = if !project_runners_trusted {
            Some("Review .ket/config.json and set KET_TRUST_PROJECT_RUNNERS=1.".to_owned())
        } else if check.status == PrerequisiteStatus::Missing {
            Some(format!(
                "Install runner binary '{program}' or update tests.runners.{name} in .ket/config.json."
            ))
        } else if check.status == PrerequisiteStatus::Denied {
            Some(format!("Check execute permissions for runner '{program}'."))
        } else {
            None
        };
        runner_entries.push(RunnerCommandReadiness {
            name,
            kind: "suite_runner".to_owned(),
            status: entry_status,
            program,
            detail: Some(if project_runners_trusted {
                check.detail
            } else {
                format!("{}; blocked until KET_TRUST_PROJECT_RUNNERS=1", check.detail)
            }),
            remediation,
        });
    }

    for (key, cfg) in &tests.runner_plugins {
        let program = cfg.command.first().cloned().unwrap_or_default();
        let check = check_command_program(root, &program, env);
        let entry_status = if project_runners_trusted {
            check.status
        } else {
            check.status.combine(PrerequisiteStatus::Denied)
        };
        section_status = section_status.combine(entry_status);
        let remediation = if !project_runners_trusted {
            Some("Review .ket/config.json and set KET_TRUST_PROJECT_RUNNERS=1.".to_owned())
        } else if check.status == PrerequisiteStatus::Missing {
            Some(format!(
                "Install runner binary '{program}' or update tests.runnerPlugins.{key}.command in .ket/config.json."
            ))
        } else if check.status == PrerequisiteStatus::Denied {
            Some(format!("Check execute permissions for runner '{program}'."))
        } else {
            None
        };
        runner_entries.push(RunnerCommandReadiness {
            name: key.clone(),
            kind: "test_runner_plugin".to_owned(),
            status: entry_status,
            program,
            detail: Some(if project_runners_trusted {
                check.detail
            } else {
                format!("{}; blocked until KET_TRUST_PROJECT_RUNNERS=1", check.detail)
            }),
            remediation,
        });
    }

    for (idx, argv) in tests.probes.iter().enumerate() {
        let program = argv.first().cloned().unwrap_or_default();
        let check = check_command_program(root, &program, env);
        let entry_status = if project_runners_trusted {
            check.status
        } else {
            check.status.combine(PrerequisiteStatus::Denied)
        };
        section_status = section_status.combine(entry_status);
        runner_entries.push(RunnerCommandReadiness {
            name: format!("probe_{idx}"),
            kind: "raw_probe".to_owned(),
            status: entry_status,
            program,
            detail: Some(if project_runners_trusted {
                check.detail
            } else {
                format!("{}; blocked until KET_TRUST_PROJECT_RUNNERS=1", check.detail)
            }),
            remediation: (!project_runners_trusted)
                .then(|| "Review .ket/config.json and set KET_TRUST_PROJECT_RUNNERS=1.".to_owned()),
        });
    }

    for probe in &tests.behavioral_probes {
        let applies = probe.run_as_background_probe
            || target_track.is_some_and(|t| probe.requires_on_integrate(t));
        let (program, check) = match probe.resolved_command() {
            Ok(argv) => {
                let prog = argv.first().cloned().unwrap_or_default();
                let res = check_command_program(root, &prog, env);
                (prog, res)
            }
            Err(err) => (
                String::new(),
                ExecutableCheck {
                    status: PrerequisiteStatus::Missing,
                    source: None,
                    detail: err,
                },
            ),
        };
        let entry_status = if project_runners_trusted {
            check.status
        } else {
            check.status.combine(PrerequisiteStatus::Denied)
        };
        if applies || !project_runners_trusted {
            section_status = section_status.combine(entry_status);
        }
        runner_entries.push(RunnerCommandReadiness {
            name: probe.id.clone(),
            kind: "behavioral_probe".to_owned(),
            status: entry_status,
            program,
            detail: Some(if project_runners_trusted {
                check.detail
            } else {
                format!("{}; blocked until KET_TRUST_PROJECT_RUNNERS=1", check.detail)
            }),
            remediation: (!project_runners_trusted)
                .then(|| "Review .ket/config.json and set KET_TRUST_PROJECT_RUNNERS=1.".to_owned()),
        });
    }

    if unresolved_legacy_tentative_count > 0 {
        section_status = section_status.combine(PrerequisiteStatus::Stale);
    }

    let truncated = runner_entries.len().saturating_sub(MAX_READINESS_RUNNERS);
    runner_entries.truncate(MAX_READINESS_RUNNERS);

    let detail = if let Some((issue_status, issue_msg)) = trigger_safety_issue {
        if *issue_status == PrerequisiteStatus::Denied || !project_runners_trusted {
            Some(issue_msg.clone())
        } else if project_runners_configured && !project_runners_trusted {
            Some(
                "Configured project runners, probes, or Cargo build scripts are blocked until KET_TRUST_PROJECT_RUNNERS=1."
                    .to_owned(),
            )
        } else {
            sandbox_detail
        }
    } else if project_runners_configured && !project_runners_trusted {
        Some(
            "Configured project runners, probes, or Cargo build scripts are blocked until KET_TRUST_PROJECT_RUNNERS=1."
                .to_owned(),
        )
    } else {
        sandbox_detail
    };

    let sandbox_full_isolation = caps.full_isolation();
    RunnersReadinessSection {
        status: section_status,
        sandbox_status,
        sandbox_backend: caps.backend.to_string(),
        sandbox_os: caps.os,
        sandbox_full_isolation,
        sandbox_require_isolation: sandbox_caps.require_isolation,
        sandbox_allow_unsandboxed: allow_unsandboxed,
        network_isolation: caps.network_isolation,
        filesystem_isolation: caps.filesystem_isolation,
        resource_limits: caps.resource_limits,
        kill_on_close: caps.kill_on_close,
        project_runners_configured,
        project_runners_trusted,
        unresolved_legacy_tentative_count,
        runners: runner_entries,
        truncated,
        detail,
    }
}

fn cap_scope_list(items: &[String]) -> (Vec<String>, usize) {
    let truncated = items.len().saturating_sub(MAX_READINESS_SCOPES);
    (items.iter().take(MAX_READINESS_SCOPES).cloned().collect(), truncated)
}

#[allow(clippy::too_many_arguments)]
fn build_scoped_rights_from_policy(
    actor_id: &str,
    principal_kind: &str,
    policy: &CapabilityPolicy,
    cert: Option<&ShortLivedCert>,
    signing_key_status: PrerequisiteStatus,
    signing_key_permissions_safe: Option<bool>,
    key_detail: Option<String>,
    now_unix: u64,
    repo_name: Option<&str>,
) -> ScopedRightsReadinessSection {
    let cert_scope: Option<&CertScope> = cert.and_then(|c| c.scope.as_ref());
    let repo_allowed = match (repo_name, cert_scope) {
        (Some(repo), Some(scope)) if !scope.allowed_repos.is_empty() => scope
            .allowed_repos
            .iter()
            .any(|p| ket_crypto::allows_pattern(std::slice::from_ref(p), repo)),
        _ => true,
    };
    let can_read = !policy.allowed_read_modules.is_empty()
        && cert_scope.is_none_or(|s| !s.allowed_read_modules.is_empty());
    let can_write = !policy.allowed_nodes.is_empty()
        && cert_scope.is_none_or(|s| !s.allowed_modules.is_empty());
    let can_propose = can_write || policy.can_land_lens;
    let can_approve = policy.can_approve_proposals;
    let can_manage_policy = policy.can_manage_policy;
    let allow_new_network_effect = policy.allow_new_network_effect;

    let (read_modules, r_trunc) = cap_scope_list(&policy.allowed_read_modules);
    let (write_scopes, w_trunc) = cap_scope_list(&policy.allowed_nodes);
    let (allowed_repos, repo_trunc) =
        cert_scope.map_or_default(|s| cap_scope_list(&s.allowed_repos));

    let cert_summary = cert.map(|c| {
        let expired = now_unix >= c.not_after;
        let remaining = c.not_after.checked_sub(now_unix);
        CertificateReadinessSummary {
            cert_id: c.cert_id.clone(),
            expires_at_unix: c.not_after,
            remaining_seconds: remaining,
            expired,
            revoked: false,
            attested: c.issuer_signature.is_some(),
        }
    });

    let mut status = PrerequisiteStatus::Ready;
    let mut denial_reason = None;
    let mut detail = key_detail;

    if let Some(ref c) = cert_summary {
        if c.expired {
            status = PrerequisiteStatus::Denied;
            denial_reason = Some("certificate_expired".to_owned());
            detail = Some(format!(
                "Agent certificate '{}' has expired; renew or issue a fresh scoped certificate.",
                c.cert_id
            ));
        }
    }
    if !repo_allowed {
        status = PrerequisiteStatus::Denied;
        denial_reason = Some("repo_not_allowed".to_owned());
        detail = Some("Certificate allowedRepos scope excludes this repository.".to_owned());
    } else if !can_read {
        status = PrerequisiteStatus::Denied;
        denial_reason = Some("no_read_scope".to_owned());
        detail = Some(format!("Actor '{actor_id}' has no permitted read modules."));
    } else if signing_key_status == PrerequisiteStatus::Denied {
        status = PrerequisiteStatus::Denied;
        denial_reason = Some("unsafe_signing_key_permissions".to_owned());
    } else if signing_key_status == PrerequisiteStatus::Unknown {
        status = status.combine(PrerequisiteStatus::Unknown);
        denial_reason = Some("signing_key_unreadable".to_owned());
    } else if signing_key_status == PrerequisiteStatus::Missing && principal_kind == "human" {
        status = status.combine(PrerequisiteStatus::Degraded);
        if detail.is_none() {
            detail = Some("Actor policy is valid, but no local signing key was found for write operations.".to_owned());
        }
    }

    let identity_state = if status == PrerequisiteStatus::Denied {
        "denied"
    } else if signing_key_status == PrerequisiteStatus::Unknown {
        "key_unreadable"
    } else {
        "authenticated"
    };

    ScopedRightsReadinessSection {
        status,
        identity_state: identity_state.to_owned(),
        actor_id: Some(actor_id.to_owned()),
        principal_kind: principal_kind.to_owned(),
        denial_reason,
        can_read,
        can_write,
        can_propose,
        can_approve,
        can_manage_policy,
        allow_new_network_effect,
        signing_key_status,
        signing_key_permissions_safe,
        read_modules,
        write_scopes,
        allowed_repos,
        scopes_truncated: r_trunc + w_trunc + repo_trunc,
        certificate: cert_summary,
        detail,
    }
}

#[allow(clippy::too_many_arguments)]
fn empty_scoped_rights(
    status: PrerequisiteStatus,
    identity_state: &str,
    actor_id: Option<String>,
    principal_kind: &str,
    denial_reason: Option<String>,
    signing_key_status: PrerequisiteStatus,
    signing_key_permissions_safe: Option<bool>,
    detail: String,
) -> ScopedRightsReadinessSection {
    ScopedRightsReadinessSection {
        status,
        identity_state: identity_state.to_owned(),
        actor_id,
        principal_kind: principal_kind.to_owned(),
        denial_reason,
        can_read: false,
        can_write: false,
        can_propose: false,
        can_approve: false,
        can_manage_policy: false,
        allow_new_network_effect: false,
        signing_key_status,
        signing_key_permissions_safe,
        read_modules: Vec::new(),
        write_scopes: Vec::new(),
        allowed_repos: Vec::new(),
        scopes_truncated: 0,
        certificate: None,
        detail: Some(detail),
    }
}

fn evaluate_scoped_rights_from_config(
    root: &Path,
    cfg: Option<&PersistedKetConfig>,
    key_home: Option<&Path>,
    req: &WorkspaceReadinessRequest,
    lens_manifest: Option<&LocalLensManifest>,
    local_key_override: Option<&Path>,
    now_unix: u64,
) -> ScopedRightsReadinessSection {
    let Some(cfg) = cfg else {
        return empty_scoped_rights(
            PrerequisiteStatus::Unknown,
            "workspace_uninitialized",
            req.actor_id.clone(),
            "unknown",
            None,
            PrerequisiteStatus::Unknown,
            None,
            "Workspace .ket/config.json is unavailable; scoped rights cannot be determined."
                .to_owned(),
        );
    };

    let local_key_path = local_key_override
        .map(Path::to_path_buf)
        .or_else(|| lens_manifest.and_then(|m| m.key_file.clone()))
        .or_else(|| find_local_key_readonly(root, cfg.key_id.as_deref(), key_home));
    let (key_status, key_safe, key_actor, key_detail) = match local_key_path.as_deref() {
        Some(path) => inspect_key_file_hygiene(path),
        None => (
            PrerequisiteStatus::Missing,
            None,
            None,
            Some("No local signing key configured for this workspace.".to_owned()),
        ),
    };

    let lens_cert: Option<ShortLivedCert> = if req.cert.is_none() {
        if let Some(cert_path) = lens_manifest.and_then(|m| m.cert_file.as_deref()) {
            match read_bounded_regular_file(cert_path, MAX_KEY_OR_CERT_BYTES, None) {
                Ok((bytes, _)) => match serde_json::from_slice::<ShortLivedCert>(&bytes) {
                    Ok(parsed) => Some(parsed),
                    Err(err) => {
                        return empty_scoped_rights(
                            PrerequisiteStatus::Denied,
                            "cert_unreadable",
                            req.actor_id
                                .clone()
                                .or_else(|| lens_manifest.and_then(|m| m.actor_id.clone())),
                            "agent",
                            Some("invalid_certificate".to_owned()),
                            key_status,
                            key_safe,
                            format!("Invalid lens certificate JSON: {err}"),
                        );
                    }
                },
                Err(err) => {
                    let (st, msg) = err.to_status_and_message("lens certificate file");
                    return empty_scoped_rights(
                        st,
                        "cert_unreadable",
                        req.actor_id
                            .clone()
                            .or_else(|| lens_manifest.and_then(|m| m.actor_id.clone())),
                        "agent",
                        Some("cert_unreadable".to_owned()),
                        key_status,
                        key_safe,
                        msg,
                    );
                }
            }
        } else {
            None
        }
    } else {
        None
    };
    let supplied_cert = req.cert.as_ref().or(lens_cert.as_ref());

    let resolved_actor = req
        .actor_id
        .clone()
        .or_else(|| supplied_cert.map(|c| c.actor_id.clone()))
        .or_else(|| lens_manifest.and_then(|m| m.actor_id.clone()))
        .or(key_actor);

    let Some(actor_id) = resolved_actor else {
        if matches!(
            key_status,
            PrerequisiteStatus::Denied | PrerequisiteStatus::Unknown
        ) {
            return empty_scoped_rights(
                key_status,
                "key_unreadable",
                None,
                "unknown",
                Some(if key_status == PrerequisiteStatus::Denied {
                    "unsafe_signing_key".to_owned()
                } else {
                    "signing_key_unreadable".to_owned()
                }),
                key_status,
                key_safe,
                key_detail.unwrap_or_else(|| {
                    "Local signing key could not be safely inspected.".to_owned()
                }),
            );
        }
        return empty_scoped_rights(
            PrerequisiteStatus::Unknown,
            "unspecified",
            None,
            "unknown",
            None,
            key_status,
            key_safe,
            "No actor identity or local signing key was supplied; pass --actor or --cert-file to verify scoped rights."
                .to_owned(),
        );
    };

    let repo_name = root
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.trim().is_empty());

    let revoked_by_crl = cfg.signed_crls.iter().any(|crl| {
        crl.entries.iter().any(|e| {
            e.actor_id.as_deref() == Some(actor_id.as_str())
                && e.expires_at.is_none_or(|exp| now_unix <= exp)
        })
    });
    if cfg.access.revoked_actors.contains_key(&actor_id) || revoked_by_crl {
        return empty_scoped_rights(
            PrerequisiteStatus::Denied,
            "revoked",
            Some(actor_id.clone()),
            if supplied_cert.is_some() { "agent" } else { "human" },
            Some("actor_revoked".to_owned()),
            key_status,
            key_safe,
            format!("Actor '{actor_id}' is revoked in workspace access policy."),
        );
    }

    if let Some(cert) = supplied_cert {
        if cert.actor_id != actor_id {
            return empty_scoped_rights(
                PrerequisiteStatus::Denied,
                "denied",
                Some(actor_id),
                "agent",
                Some("cert_actor_mismatch".to_owned()),
                key_status,
                key_safe,
                "Certificate actorId does not match requested actorId.".to_owned(),
            );
        }
        let trusted_cas: BTreeMap<String, ActorKeyPair> = cfg
            .trusted_ca_keys
            .iter()
            .map(|(id, pk)| {
                (
                    id.clone(),
                    ActorKeyPair {
                        actor_id: id.clone(),
                        algorithm: "ML-DSA-87".to_owned(),
                        public_key_b64: pk.clone(),
                        private_key_b64: None,
                    },
                )
            })
            .collect();
        let active_pin = cfg.access.active_certs.get(&actor_id);
        let decision = verify_signed_cert_with_crl(
            &trusted_cas,
            &cfg.revoked_cert_ids,
            &cfg.signed_crls,
            now_unix,
            cert,
        );
        match decision {
            CertDecision::Valid => {
                if let Some(pinned) = active_pin {
                    if pinned != &cert.cert_id {
                        return empty_scoped_rights(
                            PrerequisiteStatus::Denied,
                            "denied",
                            Some(actor_id),
                            "agent",
                            Some("cert_not_active_pin".to_owned()),
                            key_status,
                            key_safe,
                            "Certificate does not match active pinned certificate for actor."
                                .to_owned(),
                        );
                    }
                }
                let mut cert_policy = CapabilityPolicy {
                    allowed_nodes: cert.allowed_nodes.clone(),
                    ..CapabilityPolicy::default()
                };
                if let Some(ref scope) = cert.scope {
                    cert_policy
                        .allowed_read_modules
                        .clone_from(&scope.allowed_read_modules);
                    cert_policy
                        .allowed_secret_scopes
                        .clone_from(&scope.allowed_secret_scopes);
                    cert_policy.allow_new_network_effect = scope.allow_network_effects;
                    cert_policy.allow_new_db_effect = scope.allow_db_effects;
                    cert_policy.can_land_lens = scope.can_land_lens;
                    cert_policy.can_sync_remote = scope.can_sync_remote;
                    cert_policy.can_approve_proposals = scope.can_approve_proposals;
                }
                let effective_policy = cfg
                    .policies
                    .get(&actor_id)
                    .map_or_else(|| cert_policy.clone(), |base| {
                        ket_crypto::intersect_capability_policies(base, &cert_policy)
                    });
                return build_scoped_rights_from_policy(
                    &actor_id,
                    "agent",
                    &effective_policy,
                    Some(cert),
                    key_status,
                    key_safe,
                    key_detail,
                    now_unix,
                    repo_name,
                );
            }
            CertDecision::DeniedExpired { .. } => {
                let mut section = empty_scoped_rights(
                    PrerequisiteStatus::Denied,
                    "expired",
                    Some(actor_id),
                    "agent",
                    Some("certificate_expired".to_owned()),
                    key_status,
                    key_safe,
                    format!("Certificate '{}' is expired.", cert.cert_id),
                );
                section.certificate = Some(CertificateReadinessSummary {
                    cert_id: cert.cert_id.clone(),
                    expires_at_unix: cert.not_after,
                    remaining_seconds: None,
                    expired: true,
                    revoked: false,
                    attested: cert.issuer_signature.is_some(),
                });
                return section;
            }
            CertDecision::DeniedRevoked { .. } => {
                let mut section = empty_scoped_rights(
                    PrerequisiteStatus::Denied,
                    "revoked",
                    Some(actor_id),
                    "agent",
                    Some("certificate_revoked".to_owned()),
                    key_status,
                    key_safe,
                    format!("Certificate '{}' has been revoked.", cert.cert_id),
                );
                section.certificate = Some(CertificateReadinessSummary {
                    cert_id: cert.cert_id.clone(),
                    expires_at_unix: cert.not_after,
                    remaining_seconds: cert.not_after.checked_sub(now_unix),
                    expired: now_unix >= cert.not_after,
                    revoked: true,
                    attested: cert.issuer_signature.is_some(),
                });
                return section;
            }
            other => {
                return empty_scoped_rights(
                    PrerequisiteStatus::Denied,
                    "denied",
                    Some(actor_id),
                    "agent",
                    Some("invalid_certificate".to_owned()),
                    key_status,
                    key_safe,
                    format!("Certificate verification failed: {other:?}"),
                );
            }
        }
    }

    if cfg.access.active_certs.contains_key(&actor_id) {
        return empty_scoped_rights(
            PrerequisiteStatus::Denied,
            "certificate_required",
            Some(actor_id.clone()),
            "agent",
            Some("certificate_required".to_owned()),
            key_status,
            key_safe,
            format!(
                "Actor '{actor_id}' requires an active short-lived certificate (--cert-file)."
            ),
        );
    }

    if let Some(policy) = cfg.policies.get(&actor_id) {
        let principal_kind = if cfg.human_actors.contains(&actor_id) {
            "human"
        } else {
            "registered_actor"
        };
        return build_scoped_rights_from_policy(
            &actor_id,
            principal_kind,
            policy,
            None,
            key_status,
            key_safe,
            key_detail,
            now_unix,
            repo_name,
        );
    }

    empty_scoped_rights(
        PrerequisiteStatus::Missing,
        "unregistered",
        Some(actor_id.clone()),
        "unknown",
        Some("actor_not_registered".to_owned()),
        key_status,
        key_safe,
        format!("Actor '{actor_id}' is not registered in .ket/config.json."),
    )
}

#[allow(clippy::too_many_arguments)]
fn evaluate_synchronization_section(
    local_frontier: Option<String>,
    audit_entry_count: usize,
    active_superpositions: usize,
    active_causal_conflicts: usize,
    pending_patches: usize,
    quarantined_patches: usize,
    lens_drift: Option<LensDriftReport>,
    lens_load_error: Option<&(PrerequisiteStatus, String)>,
    mut remote_freshness: Option<RemoteFreshnessReport>,
    offline: bool,
    require_fresh_remote: bool,
) -> SynchronizationReadinessSection {
    let lens_status = if let Some((st, _)) = lens_load_error {
        *st
    } else if let Some(ref drift) = lens_drift {
        match drift.state {
            LensDriftState::UpToDate => PrerequisiteStatus::Ready,
            LensDriftState::Behind | LensDriftState::PreservedBehind | LensDriftState::Diverged => {
                PrerequisiteStatus::Stale
            }
        }
    } else {
        PrerequisiteStatus::Ready
    };

    let mut remotes_truncated = 0usize;
    if let Some(ref mut rf) = remote_freshness {
        if rf.remotes.len() > MAX_READINESS_REMOTES {
            remotes_truncated = rf.remotes.len() - MAX_READINESS_REMOTES;
            rf.remotes.truncate(MAX_READINESS_REMOTES);
        }
    }

    let remote_status = match remote_freshness.as_ref().map(|r| r.state) {
        None => PrerequisiteStatus::Unknown,
        Some(RemoteFreshnessState::Unconfigured) => PrerequisiteStatus::Ready,
        Some(RemoteFreshnessState::Behind | RemoteFreshnessState::Diverged) => {
            PrerequisiteStatus::Stale
        }
        Some(RemoteFreshnessState::Ahead) => PrerequisiteStatus::Degraded,
        Some(RemoteFreshnessState::Unknown | RemoteFreshnessState::Unverified) => {
            PrerequisiteStatus::Unknown
        }
    };

    let mut status = lens_status;
    if remote_status == PrerequisiteStatus::Stale
        || (require_fresh_remote && remote_status == PrerequisiteStatus::Unknown)
    {
        status = status.combine(remote_status);
    } else if remote_status == PrerequisiteStatus::Unknown && status == PrerequisiteStatus::Ready {
        status = PrerequisiteStatus::Unknown;
    } else if remote_status == PrerequisiteStatus::Degraded {
        status = status.combine(PrerequisiteStatus::Degraded);
    }

    if active_superpositions > 0 || active_causal_conflicts > 0 {
        status = status.combine(PrerequisiteStatus::Degraded);
    }

    let fetched = remote_freshness.as_ref().is_some_and(|r| r.fetched);
    let up_to_date_confirmed = remote_freshness
        .as_ref()
        .is_some_and(|r| r.up_to_date_confirmed);

    let detail = if let Some((_, ref msg)) = lens_load_error {
        Some(msg.clone())
    } else if lens_status == PrerequisiteStatus::Stale {
        Some("Local lens baseline is behind or diverged from the workspace frontier; run `ket sync`.".to_owned())
    } else if remote_status == PrerequisiteStatus::Stale {
        Some("Remote tracking state is behind or diverged; run `ket sync`.".to_owned())
    } else if remote_status == PrerequisiteStatus::Unknown {
        if offline {
            Some("Offline mode active; configured remote freshness cannot be verified without network I/O.".to_owned())
        } else {
            Some("Remote freshness inspected from local metadata only (no network fetch); run `ket sync` to confirm.".to_owned())
        }
    } else if remote_freshness
        .as_ref()
        .is_some_and(|r| r.state == RemoteFreshnessState::Unconfigured)
    {
        Some("Local-only workspace (no remotes configured).".to_owned())
    } else {
        None
    };

    SynchronizationReadinessSection {
        status,
        offline,
        fetched,
        up_to_date_confirmed,
        local_frontier,
        audit_entry_count,
        active_superpositions,
        active_causal_conflicts,
        pending_patches,
        quarantined_patches,
        lens_status,
        lens_drift,
        remote_status,
        remote_freshness,
        remotes_truncated,
        detail,
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_report(
    started: Instant,
    execution_mode: &str,
    non_mutating: bool,
    require_fresh_remote: bool,
    workspace: WorkspaceProvisioningSection,
    trust: TrustReadinessSection,
    toolchains: ToolchainsReadinessSection,
    dependencies: DependenciesReadinessSection,
    runners: RunnersReadinessSection,
    scoped_rights: ScopedRightsReadinessSection,
    synchronization: SynchronizationReadinessSection,
    resources: ResourcesReadinessSection,
    filesystem: FilesystemReadinessSection,
    redaction: &RedactionRegistry,
) -> WorkspaceReadinessReport {
    let mut blocking_reasons = Vec::new();
    let mut warnings = Vec::new();
    let mut uncertainties = Vec::new();
    let mut next_steps = Vec::new();

    let mut add_step = |step: &str| {
        let trimmed = step.trim();
        if !trimmed.is_empty()
            && !next_steps.iter().any(|s| s == trimmed)
            && next_steps.len() < MAX_READINESS_DIAGNOSTICS
        {
            next_steps.push(trimmed.to_owned());
        }
    };

    let mut record = |category: &str,
                      code: &str,
                      st: PrerequisiteStatus,
                      message: String,
                      remediation: Option<String>,
                      blocking: bool| {
        if let Some(ref rem) = remediation {
            add_step(rem);
        }
        let diag = ReadinessDiagnostic {
            category: category.to_owned(),
            code: code.to_owned(),
            status: st,
            message,
            remediation,
        };
        if blocking {
            if blocking_reasons.len() < MAX_READINESS_DIAGNOSTICS {
                blocking_reasons.push(diag);
            }
        } else if warnings.len() < MAX_READINESS_DIAGNOSTICS {
            warnings.push(diag);
        }
    };

    if workspace.status.is_blocking() || workspace.status == PrerequisiteStatus::Unknown {
        let rem = if !workspace.initialized && workspace.status == PrerequisiteStatus::Missing {
            Some("Run `ket init` (or `ket clone`) to initialize the workspace.".to_owned())
        } else if workspace.provisioning_state == "recovery_pending" {
            Some("Run `ket fsck` to inspect or recover the pending transaction.".to_owned())
        } else if !workspace.config_policy_violations.is_empty() {
            Some("Run `ket config explain` to inspect and resolve policy violations.".to_owned())
        } else {
            Some("Inspect `.ket/` workspace provisioning and run `ket doctor`.".to_owned())
        };
        record(
            "workspace",
            &format!("workspace_{}", workspace.provisioning_state),
            workspace.status,
            workspace
                .detail
                .clone()
                .unwrap_or_else(|| format!("Workspace provisioning status is {}", workspace.status)),
            rem,
            true,
        );
    } else if workspace.status == PrerequisiteStatus::Degraded {
        record(
            "workspace",
            "workspace_degraded",
            workspace.status,
            workspace
                .detail
                .clone()
                .unwrap_or_else(|| format!("Workspace lock state: {}", workspace.lock_status)),
            None,
            false,
        );
    }

    if trust.status.is_blocking() || (workspace.initialized && trust.status == PrerequisiteStatus::Unknown) {
        let rem = if trust.requires_reapproval {
            Some("Run `ket trust inspect` and then `ket trust reanchor` to re-approve workspace trust anchors.".to_owned())
        } else if !trust.untrusted_triggers.is_empty() && !trust.project_runners_trusted {
            Some("Review project files and `.ket/config.json`, then set KET_TRUST_PROJECT_RUNNERS=1.".to_owned())
        } else {
            Some("Inspect external plugin pins, `.ket/plugins.lock.json`, and trust anchors with `ket trust inspect`.".to_owned())
        };
        record(
            "trust",
            &format!("trust_{}", trust.trust_anchor_status),
            trust.status,
            trust
                .detail
                .clone()
                .unwrap_or_else(|| format!("Trust status is {}", trust.status)),
            rem,
            true,
        );
    }

    for tool in &toolchains.tools {
        if tool.required && tool.status.is_blocking() {
            record(
                "toolchains",
                &format!("toolchain_{}_{}", tool.name, tool.status.as_str()),
                tool.status,
                format!(
                    "Required toolchain '{}' is {}: {}",
                    tool.name,
                    tool.status,
                    tool.detail.as_deref().unwrap_or("unavailable")
                ),
                tool.remediation.clone(),
                true,
            );
        } else if !tool.required && tool.status != PrerequisiteStatus::Ready {
            record(
                "toolchains",
                &format!("optional_toolchain_{}_{}", tool.name, tool.status.as_str()),
                tool.status,
                format!(
                    "Optional toolchain '{}' is {}: {}",
                    tool.name,
                    tool.status,
                    tool.detail.as_deref().unwrap_or("unavailable")
                ),
                None,
                false,
            );
        } else if tool.required && tool.status == PrerequisiteStatus::Unknown {
            uncertainties.push(format!(
                "Required toolchain '{}' availability is unknown: {}",
                tool.name,
                tool.detail.as_deref().unwrap_or("PATH unavailable")
            ));
        }
    }

    if dependencies.status.is_blocking()
        || (workspace.initialized && dependencies.status == PrerequisiteStatus::Unknown)
    {
        let first_rem = dependencies
            .ecosystems
            .iter()
            .find_map(|e| e.remediation.clone())
            .or_else(|| {
                Some(
                    if dependencies.provisioning_state == "budget_exceeded"
                        || dependencies.provisioning_state == "size_limit_exceeded"
                    {
                        "Reduce manifest or `.ket/deps-state.json` size or inspect manually before agent allocation."
                            .to_owned()
                    } else {
                        "Run `ket deps sync` or use source-only mode.".to_owned()
                    },
                )
            });
        record(
            "dependencies",
            &format!("dependencies_{}", dependencies.provisioning_state),
            dependencies.status,
            dependencies
                .detail
                .clone()
                .unwrap_or_else(|| format!("Dependency status is {}", dependencies.status)),
            first_rem,
            true,
        );
    } else if dependencies.status == PrerequisiteStatus::Unknown {
        uncertainties.push(
            dependencies
                .detail
                .clone()
                .unwrap_or_else(|| "Dependency state could not be determined.".to_owned()),
        );
    }

    if runners.status.is_blocking() || runners.status == PrerequisiteStatus::Unknown {
        let rem = if runners.project_runners_configured && !runners.project_runners_trusted {
            Some("Review `.ket/config.json` and set KET_TRUST_PROJECT_RUNNERS=1.".to_owned())
        } else if runners.sandbox_status.is_blocking() {
            Some(
                "Enable OS sandbox isolation primitives or configure sandbox.allowUnsandboxed where explicitly approved."
                    .to_owned(),
            )
        } else {
            runners
                .runners
                .iter()
                .find_map(|r| r.remediation.clone())
                .or_else(|| {
                    (runners.status == PrerequisiteStatus::Unknown).then(|| {
                        "Inspect workspace build manifests or set KET_TRUST_PROJECT_RUNNERS=1 after manual review."
                            .to_owned()
                    })
                })
        };
        record(
            "runners",
            &format!("runners_{}", runners.status.as_str()),
            runners.status,
            runners
                .detail
                .clone()
                .unwrap_or_else(|| format!("Runner readiness status is {}", runners.status)),
            rem,
            true,
        );
    } else if runners.status == PrerequisiteStatus::Degraded {
        record(
            "runners",
            "runners_degraded",
            runners.status,
            runners
                .detail
                .clone()
                .unwrap_or_else(|| "Sandbox isolation is degraded.".to_owned()),
            None,
            false,
        );
    }

    let scoped_rights_safety_unknown = scoped_rights.status == PrerequisiteStatus::Unknown
        && !matches!(
            scoped_rights.identity_state.as_str(),
            "unspecified" | "workspace_uninitialized"
        );
    if scoped_rights.status.is_blocking() || scoped_rights_safety_unknown {
        let rem = match scoped_rights.denial_reason.as_deref() {
            Some("certificate_expired" | "certificate_revoked" | "certificate_required") => {
                Some("Issue or renew a valid short-lived certificate and pass `--cert-file`.".to_owned())
            }
            Some("unsafe_signing_key_permissions" | "unsafe_signing_key") => {
                Some("Use a private regular signing key file with `chmod 600`.".to_owned())
            }
            Some("signing_key_unreadable" | "cert_unreadable") => {
                Some("Ensure the signing key and certificate files are regular files within size limits.".to_owned())
            }
            Some("actor_not_registered") => {
                Some("Enroll the actor in workspace policy or select a registered `--actor`.".to_owned())
            }
            _ => Some("Inspect workspace access policy with `ket access` or `ket whoami`.".to_owned()),
        };
        record(
            "scoped_rights",
            scoped_rights
                .denial_reason
                .as_deref()
                .unwrap_or(scoped_rights.identity_state.as_str()),
            scoped_rights.status,
            scoped_rights
                .detail
                .clone()
                .unwrap_or_else(|| format!("Scoped rights status is {}", scoped_rights.status)),
            rem,
            true,
        );
    } else if scoped_rights.status == PrerequisiteStatus::Unknown {
        uncertainties.push(
            scoped_rights
                .detail
                .clone()
                .unwrap_or_else(|| "Actor identity was not supplied; scoped rights are unknown.".to_owned()),
        );
    } else if scoped_rights.status == PrerequisiteStatus::Degraded {
        record(
            "scoped_rights",
            "signing_key_missing",
            scoped_rights.status,
            scoped_rights
                .detail
                .clone()
                .unwrap_or_else(|| "Local signing key is absent.".to_owned()),
            Some("Configure a local signing key before signing mutations.".to_owned()),
            false,
        );
    }

    if synchronization.lens_status.is_blocking()
        || synchronization.lens_status == PrerequisiteStatus::Unknown
    {
        let code = if synchronization.lens_status == PrerequisiteStatus::Stale {
            "lens_drifted"
        } else {
            "lens_unreadable"
        };
        let rem = if synchronization.lens_status == PrerequisiteStatus::Stale {
            Some("Run `ket sync` to update the local lens to the latest frontier.".to_owned())
        } else {
            Some("Inspect `.ket-lens/manifest.json` for symlink, permission, schema, or size limit issues.".to_owned())
        };
        record(
            "synchronization",
            code,
            synchronization.lens_status,
            synchronization
                .detail
                .clone()
                .unwrap_or_else(|| "Local lens is drifted or could not be safely inspected.".to_owned()),
            rem,
            true,
        );
    }
    if synchronization.remote_status == PrerequisiteStatus::Stale {
        record(
            "synchronization",
            "remote_stale",
            PrerequisiteStatus::Stale,
            "Configured remote is behind or diverged relative to local workspace.".to_owned(),
            Some("Run `ket sync` to reconcile with the configured remote.".to_owned()),
            true,
        );
    } else if synchronization.remote_status == PrerequisiteStatus::Unknown {
        let msg = if synchronization.offline {
            "Offline mode active; remote upstream freshness cannot be confirmed without network I/O."
                .to_owned()
        } else {
            "Remote freshness was evaluated from local metadata without fetching; run `ket sync` to confirm upstream state."
                .to_owned()
        };
        if require_fresh_remote {
            record(
                "synchronization",
                "remote_freshness_unconfirmed",
                PrerequisiteStatus::Unknown,
                msg,
                Some("Run `ket sync` online to confirm remote freshness.".to_owned()),
                true,
            );
        } else {
            uncertainties.push(msg);
        }
    }
    if synchronization.active_superpositions > 0 || synchronization.active_causal_conflicts > 0 {
        record(
            "synchronization",
            "active_conflicts",
            PrerequisiteStatus::Degraded,
            format!(
                "Workspace has {} active superposition(s) and {} causal conflict(s).",
                synchronization.active_superpositions, synchronization.active_causal_conflicts
            ),
            Some("Inspect and resolve conflicts with `ket status` and `ket resolve`.".to_owned()),
            false,
        );
    }

    if resources.disk.status.is_blocking() {
        record(
            "resources",
            &format!("disk_{}", resources.disk.status.as_str()),
            resources.disk.status,
            resources
                .disk
                .detail
                .clone()
                .unwrap_or_else(|| format!("Disk readiness is {}", resources.disk.status)),
            Some("Free disk space on the workspace volume or check mount permissions.".to_owned()),
            true,
        );
    } else if resources.disk.status == PrerequisiteStatus::Unknown {
        uncertainties.push(
            resources
                .disk
                .detail
                .clone()
                .unwrap_or_else(|| "Available disk capacity could not be determined.".to_owned()),
        );
    } else if resources.disk.status == PrerequisiteStatus::Degraded {
        record(
            "resources",
            "disk_low",
            PrerequisiteStatus::Degraded,
            resources
                .disk
                .detail
                .clone()
                .unwrap_or_else(|| "Available disk space is low.".to_owned()),
            None,
            false,
        );
    }

    if resources.memory.status.is_blocking() {
        record(
            "resources",
            &format!("memory_{}", resources.memory.status.as_str()),
            resources.memory.status,
            resources
                .memory
                .detail
                .clone()
                .unwrap_or_else(|| format!("Memory readiness is {}", resources.memory.status)),
            Some("Free host memory or adjust container/sandbox memory limits.".to_owned()),
            true,
        );
    } else if resources.memory.status == PrerequisiteStatus::Unknown {
        uncertainties.push(
            resources
                .memory
                .detail
                .clone()
                .unwrap_or_else(|| "Available host memory could not be determined.".to_owned()),
        );
    } else if resources.memory.status == PrerequisiteStatus::Degraded {
        record(
            "resources",
            "memory_low",
            PrerequisiteStatus::Degraded,
            resources
                .memory
                .detail
                .clone()
                .unwrap_or_else(|| "Available host memory is low.".to_owned()),
            None,
            false,
        );
    }

    if filesystem.probed {
        if filesystem.status == PrerequisiteStatus::Denied {
            record(
                "filesystem",
                "filesystem_probe_denied",
                PrerequisiteStatus::Denied,
                filesystem
                    .detail
                    .clone()
                    .unwrap_or_else(|| "Explicit filesystem probe was denied.".to_owned()),
                filesystem.remediation.clone(),
                true,
            );
        } else if filesystem.status == PrerequisiteStatus::Missing {
            record(
                "filesystem",
                "filesystem_path_missing",
                PrerequisiteStatus::Missing,
                filesystem
                    .detail
                    .clone()
                    .unwrap_or_else(|| "Target cache or projection path is missing.".to_owned()),
                filesystem.remediation.clone(),
                true,
            );
        } else if filesystem.status == PrerequisiteStatus::Unsupported {
            record(
                "filesystem",
                "filesystem_cow_unsupported",
                PrerequisiteStatus::Unsupported,
                filesystem
                    .detail
                    .clone()
                    .unwrap_or_else(|| "Native copy-on-write cloning is unsupported on this volume pair; private-copy fallback applies.".to_owned()),
                filesystem.remediation.clone(),
                false,
            );
        } else if filesystem.status == PrerequisiteStatus::Degraded {
            record(
                "filesystem",
                "filesystem_cow_restricted",
                PrerequisiteStatus::Degraded,
                filesystem
                    .detail
                    .clone()
                    .unwrap_or_else(|| "Native copy-on-write cloning is restricted by policy; private-copy fallback applies.".to_owned()),
                filesystem.remediation.clone(),
                false,
            );
        }
    } else if filesystem.status.is_blocking() {
        record(
            "filesystem",
            &format!("filesystem_path_{}", filesystem.status.as_str()),
            filesystem.status,
            filesystem
                .detail
                .clone()
                .unwrap_or_else(|| format!("Filesystem path check is {}", filesystem.status)),
            filesystem.remediation.clone(),
            true,
        );
    } else if filesystem.status == PrerequisiteStatus::Unknown {
        uncertainties.push(
            filesystem
                .detail
                .clone()
                .unwrap_or_else(|| "Filesystem copy-on-write capabilities were not probed.".to_owned()),
        );
    }

    uncertainties.truncate(MAX_READINESS_DIAGNOSTICS);

    let ready = blocking_reasons.is_empty();
    let overall_status = if let Some(max_block) = blocking_reasons
        .iter()
        .map(|d| d.status)
        .max_by_key(|s| s.severity())
    {
        max_block
    } else if !warnings.is_empty() {
        PrerequisiteStatus::Degraded
    } else {
        PrerequisiteStatus::Ready
    };

    let mut report = WorkspaceReadinessReport {
        schema_version: READINESS_REPORT_SCHEMA_VERSION,
        ready,
        status: overall_status,
        execution_mode: execution_mode.to_owned(),
        non_mutating,
        workspace,
        trust,
        toolchains,
        dependencies,
        runners,
        scoped_rights,
        synchronization,
        resources,
        filesystem,
        blocking_reasons,
        warnings,
        uncertainties,
        next_steps,
        elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
    };
    redact_report(&mut report, redaction);
    report
}

#[allow(clippy::too_many_arguments)]
fn evaluate_trust_bounded(
    root: &Path,
    ket_dir: &Path,
    key_home: Option<&Path>,
    cfg: Option<&PersistedKetConfig>,
    state: Option<&WorkspaceState>,
    project_runners_trusted: bool,
    untrusted_triggers: &[String],
    trigger_safety_issue: Option<&(PrerequisiteStatus, String)>,
    store_initialized: bool,
) -> TrustReadinessSection {
    let mut plugins = Vec::new();
    let mut section_status = PrerequisiteStatus::Ready;
    let mut trust_anchor_status = "unknown".to_owned();
    let mut requires_reapproval = false;
    let mut detail: Option<String> = None;

    if let Some(cfg) = cfg {
        match super::identity::verify_trust_anchors(root, key_home, cfg, state) {
            Ok(true) => {
                "verified".clone_into(&mut trust_anchor_status);
            }
            Ok(false) => {
                "missing_local_trust_anchor".clone_into(&mut trust_anchor_status);
                requires_reapproval = !cfg.remotes.is_empty() || !cfg.external_plugins.is_empty();
                if requires_reapproval {
                    section_status = section_status.combine(PrerequisiteStatus::Denied);
                    detail = Some(
                        "Workspace trust anchor is missing_local_trust_anchor and requires explicit re-approval."
                            .to_owned(),
                    );
                }
            }
            Err(err) => {
                let lowered = err.to_ascii_lowercase();
                if lowered.contains("exceeds maximum") {
                    "trust_anchor_unreadable".clone_into(&mut trust_anchor_status);
                    section_status = section_status.combine(PrerequisiteStatus::Unknown);
                } else {
                    "invalid_trust_anchor".clone_into(&mut trust_anchor_status);
                    requires_reapproval = true;
                    section_status = section_status.combine(PrerequisiteStatus::Denied);
                }
                detail = Some(err);
            }
        }

        let mut remaining_plugin_budget = MAX_CUMULATIVE_PLUGIN_BYTES;
        if cfg.external_plugins.len() > MAX_READINESS_PLUGINS {
            section_status = section_status.combine(PrerequisiteStatus::Unknown);
            detail.get_or_insert_with(|| {
                format!(
                    "Workspace declares {} external plugins, exceeding bounded inspection cap ({MAX_READINESS_PLUGINS})",
                    cfg.external_plugins.len()
                )
            });
        }
        for pin in cfg.external_plugins.iter().take(MAX_READINESS_PLUGINS) {
            let expected_valid = pin.expected_sha512.len() == 128
                && pin.expected_sha512.bytes().all(|b| b.is_ascii_hexdigit());
            let entry_path = Path::new(&pin.entry_path);
            let entry = match hash_bounded_regular_file_sha512(
                entry_path,
                MAX_PLUGIN_FILE_BYTES,
                &mut remaining_plugin_budget,
            ) {
                Ok(actual) => {
                    if !expected_valid {
                        ExternalPluginReadiness {
                            id: pin.id.clone(),
                            status: PrerequisiteStatus::Denied,
                            entry_exists: true,
                            digest_matches: Some(false),
                            detail: Some(format!(
                                "Plugin '{}' has missing or malformed SHA-512 pin (expected 128 hex chars)",
                                pin.id
                            )),
                        }
                    } else if !actual.eq_ignore_ascii_case(&pin.expected_sha512) {
                        ExternalPluginReadiness {
                            id: pin.id.clone(),
                            status: PrerequisiteStatus::Denied,
                            entry_exists: true,
                            digest_matches: Some(false),
                            detail: Some(format!(
                                "Plugin '{}' SHA-512 mismatch (possible tampering)",
                                pin.id
                            )),
                        }
                    } else if requires_reapproval {
                        ExternalPluginReadiness {
                            id: pin.id.clone(),
                            status: PrerequisiteStatus::Denied,
                            entry_exists: true,
                            digest_matches: Some(true),
                            detail: Some(format!(
                                "Plugin '{}' requires trust re-approval before execution",
                                pin.id
                            )),
                        }
                    } else {
                        ExternalPluginReadiness {
                            id: pin.id.clone(),
                            status: PrerequisiteStatus::Ready,
                            entry_exists: true,
                            digest_matches: Some(true),
                            detail: None,
                        }
                    }
                }
                Err(BoundedReadError::NotFound) => ExternalPluginReadiness {
                    id: pin.id.clone(),
                    status: PrerequisiteStatus::Missing,
                    entry_exists: false,
                    digest_matches: None,
                    detail: Some(format!("Plugin '{}' entry file not found", pin.id)),
                },
                Err(err) => {
                    let (st, msg) = err.to_status_and_message(&format!("plugin '{}'", pin.id));
                    let exists = matches!(
                        err,
                        BoundedReadError::SizeLimitExceeded { .. }
                            | BoundedReadError::BudgetExceeded { .. }
                    );
                    ExternalPluginReadiness {
                        id: pin.id.clone(),
                        status: st,
                        entry_exists: exists,
                        digest_matches: None,
                        detail: Some(msg),
                    }
                }
            };
            section_status = section_status.combine(entry.status);
            if entry.status != PrerequisiteStatus::Ready {
                if let Some(ref d) = entry.detail {
                    detail.get_or_insert_with(|| d.clone());
                }
            }
            plugins.push(entry);
        }
    } else if !store_initialized {
        "uninitialized".clone_into(&mut trust_anchor_status);
        section_status = PrerequisiteStatus::Unknown;
    }

    let (lockfile_plugins, lockfile_issue) = check_lockfile_platform_bounded(ket_dir);
    if let Some((issue_status, issue_msg)) = lockfile_issue {
        section_status = section_status.combine(issue_status);
        detail.get_or_insert(issue_msg);
    }
    for unsupported_plugin in lockfile_plugins {
        section_status = section_status.combine(unsupported_plugin.status);
        if !plugins.iter().any(|p| p.id == unsupported_plugin.id) {
            plugins.push(unsupported_plugin);
        }
    }

    if let Some((issue_status, issue_msg)) = trigger_safety_issue {
        if *issue_status == PrerequisiteStatus::Denied || !project_runners_trusted {
            section_status = section_status.combine(*issue_status);
            detail.get_or_insert_with(|| issue_msg.clone());
        }
    }

    if !untrusted_triggers.is_empty() && !project_runners_trusted {
        section_status = section_status.combine(PrerequisiteStatus::Denied);
        if detail.is_none() {
            detail = Some(
                "Project contains build scripts, proc-macros, or toolchain overrides requiring KET_TRUST_PROJECT_RUNNERS=1."
                    .to_owned(),
            );
        }
    }

    let external_plugin_count = plugins.len();
    plugins.truncate(MAX_READINESS_PLUGINS);
    let mut triggers = untrusted_triggers.to_vec();
    triggers.truncate(MAX_READINESS_DIAGNOSTICS);

    TrustReadinessSection {
        status: section_status,
        trust_anchor_status,
        requires_reapproval,
        project_runners_trusted,
        external_plugin_count,
        external_plugins: plugins,
        untrusted_triggers: triggers,
        detail,
    }
}

fn load_lens_manifest_readonly(
    lens_dir: Option<&Path>,
) -> (Option<LocalLensManifest>, Option<(PrerequisiteStatus, String)>) {
    let Some(dir) = lens_dir else {
        return (None, None);
    };
    let ket_lens_dir = dir.join(".ket-lens");
    match fs::symlink_metadata(&ket_lens_dir) {
        Ok(meta) => {
            if is_meta_link_or_reparse(&meta) || !meta.is_dir() {
                return (
                    None,
                    Some((
                        PrerequisiteStatus::Denied,
                        "Unsafe symlink or non-directory at .ket-lens.".to_owned(),
                    )),
                );
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return (
                None,
                Some((
                    PrerequisiteStatus::Missing,
                    "Lens manifest (.ket-lens/manifest.json) not found.".to_owned(),
                )),
            );
        }
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            return (
                None,
                Some((
                    PrerequisiteStatus::Denied,
                    "Permission denied inspecting .ket-lens directory.".to_owned(),
                )),
            );
        }
        Err(err) => {
            return (
                None,
                Some((
                    PrerequisiteStatus::Unknown,
                    format!("Unable to inspect .ket-lens directory: {err}"),
                )),
            );
        }
    }

    let manifest_path = ket_lens_dir.join("manifest.json");
    let (bytes, _) = match read_bounded_regular_file(&manifest_path, MAX_LENS_MANIFEST_BYTES, None)
    {
        Ok(pair) => pair,
        Err(err) => {
            return (None, Some(err.to_status_and_message(".ket-lens/manifest.json")));
        }
    };
    let manifest: LocalLensManifest = match schema::decode(&bytes) {
        Ok(m) => m,
        Err(err) => {
            let lowered = err.to_ascii_lowercase();
            let st = if lowered.contains("unsupported") || lowered.contains("schemaversion") {
                PrerequisiteStatus::Unsupported
            } else {
                PrerequisiteStatus::Unknown
            };
            return (None, Some((st, err)));
        }
    };
    if let Err(err) = manifest.validate_bindings(dir, &[]) {
        let lowered = err.to_ascii_lowercase();
        let st = if lowered.contains("symlink")
            || lowered.contains("refusing")
            || lowered.contains("escape")
            || lowered.contains("outside")
            || lowered.contains("permission")
        {
            PrerequisiteStatus::Denied
        } else {
            PrerequisiteStatus::Unknown
        };
        return (None, Some((st, err)));
    }
    (Some(manifest), None)
}

fn compute_bounded_remote_freshness(
    remotes_cfg: &BTreeMap<String, RemoteConfig>,
    anchors: Option<&BTreeMap<String, RemoteSyncAnchor>>,
    local_frontier: Option<&str>,
    local_audit_count: usize,
    local_excision_epoch: u64,
    observed_upstreams: &[ObservedUpstreamFrontier],
) -> RemoteFreshnessReport {
    if remotes_cfg.is_empty() {
        return RemoteFreshnessReport {
            state: RemoteFreshnessState::Unconfigured,
            fetched: false,
            up_to_date_confirmed: false,
            remotes: Vec::new(),
        };
    }
    let mut remotes = Vec::with_capacity(remotes_cfg.len().min(MAX_READINESS_REMOTES + 1));
    for (name, rcfg) in remotes_cfg.iter().take(MAX_READINESS_REMOTES + 1) {
        let anchor_key = crate::remote::remote_anchor_key(&rcfg.url);
        let anchor = anchors.and_then(|a| a.get(&anchor_key));
        let observed = observed_upstreams.iter().find(|u| u.remote == *name);
        let observed_frontier = observed.map(|u| u.frontier.clone());

        let (state_kind, last_frontier, last_at, known_remote_frontier, local_ahead, local_diverged) =
            match anchor {
                None => {
                    let (st, known) = match observed {
                        Some(obs) => {
                            let st = if obs.diverged {
                                RemoteFreshnessState::Diverged
                            } else if local_frontier == Some(obs.frontier.as_str()) {
                                RemoteFreshnessState::Unverified
                            } else if local_audit_count == 0 {
                                RemoteFreshnessState::Behind
                            } else {
                                RemoteFreshnessState::Diverged
                            };
                            (st, Some(obs.frontier.clone()))
                        }
                        None => (RemoteFreshnessState::Unknown, None),
                    };
                    (st, None, None, known, local_audit_count, false)
                }
                Some(a) => {
                    let diverged = local_audit_count < a.audit.len()
                        || local_excision_epoch < a.excision_epoch;
                    let ahead = if diverged {
                        local_audit_count
                    } else {
                        local_audit_count.saturating_sub(a.audit.len())
                    };
                    let excision_ahead = !diverged && local_excision_epoch > a.excision_epoch;
                    let has_local_unpushed = ahead > 0 || excision_ahead;
                    let remote_moved = observed.is_some_and(|obs| {
                        a.frontier.as_deref().map_or_else(
                            || local_frontier != Some(obs.frontier.as_str()),
                            |sf| obs.frontier != sf,
                        ) && local_frontier != Some(obs.frontier.as_str())
                    });
                    let observed_diverged = observed.is_some_and(|obs| obs.diverged);
                    let st = if diverged || observed_diverged || (has_local_unpushed && remote_moved)
                    {
                        RemoteFreshnessState::Diverged
                    } else if remote_moved {
                        RemoteFreshnessState::Behind
                    } else if has_local_unpushed {
                        RemoteFreshnessState::Ahead
                    } else {
                        RemoteFreshnessState::Unverified
                    };
                    let known = observed_frontier.clone().or_else(|| a.frontier.clone());
                    (st, a.frontier.clone(), a.synced_at_unix, known, ahead, diverged)
                }
            };
        remotes.push(super::lens::RemoteEndpointFreshness {
            name: name.clone(),
            url: scrub_url_userinfo(&rcfg.url),
            state: state_kind,
            fetched: false,
            up_to_date_confirmed: false,
            last_synced_frontier: last_frontier,
            last_synced_at_unix: last_at,
            known_remote_frontier,
            observed_upstream_frontier: observed_frontier,
            local_ahead_entries: local_ahead,
            local_diverged_from_last_sync: local_diverged,
        });
    }
    let severity = |s: RemoteFreshnessState| match s {
        RemoteFreshnessState::Unconfigured => 0u8,
        RemoteFreshnessState::Unverified => 1,
        RemoteFreshnessState::Unknown => 2,
        RemoteFreshnessState::Ahead => 3,
        RemoteFreshnessState::Behind => 4,
        RemoteFreshnessState::Diverged => 5,
    };
    let summary = remotes
        .iter()
        .map(|r| r.state)
        .max_by_key(|s| severity(*s))
        .unwrap_or(RemoteFreshnessState::Unconfigured);
    RemoteFreshnessReport {
        state: summary,
        fetched: false,
        up_to_date_confirmed: false,
        remotes,
    }
}

fn classify_config_resolve_error(err: &str) -> (PrerequisiteStatus, &'static str, String) {
    let lowered = err.to_ascii_lowercase();
    if lowered.contains("symlink")
        || lowered.contains("reparse")
        || lowered.contains("permission")
        || lowered.contains("not a regular file")
        || lowered.contains("refusing")
    {
        (
            PrerequisiteStatus::Denied,
            "unsafe_config",
            format!("Effective configuration blocked by safety check: {err}"),
        )
    } else if lowered.contains("unsupported") || lowered.contains("schemaversion") {
        (
            PrerequisiteStatus::Unsupported,
            "unsupported_schema",
            format!("Unsupported configuration schema: {err}"),
        )
    } else {
        (
            PrerequisiteStatus::Unknown,
            "config_unreadable",
            format!("Effective configuration could not be safely inspected: {err}"),
        )
    }
}

fn merge_safety_issue(
    a: Option<(PrerequisiteStatus, String)>,
    b: Option<(PrerequisiteStatus, String)>,
) -> Option<(PrerequisiteStatus, String)> {
    match (a, b) {
        (Some((sa, ma)), Some((sb, mb))) => {
            if sb.severity() > sa.severity() {
                Some((sb, mb))
            } else {
                Some((sa, ma))
            }
        }
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

fn merge_manifest_issue(
    a: Option<(PrerequisiteStatus, String, String)>,
    b: Option<(PrerequisiteStatus, String, String)>,
) -> Option<(PrerequisiteStatus, String, String)> {
    match (a, b) {
        (Some((sa, la, ma)), Some((sb, lb, mb))) => {
            if sb.severity() > sa.severity() {
                Some((sb, lb, mb))
            } else {
                Some((sa, la, ma))
            }
        }
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

/// Inspect workspace readiness strictly read-only from disk using bounded metadata only.
///
/// Never opens a mutable [`KetWorkspaceServer`], loads audit history, replays the graph,
/// creates `.ket/lock`, executes project code, or starts a service. Works cleanly even on
/// uninitialized, untrusted, unsupported, or partially provisioned paths.
pub fn inspect_workspace_readiness_readonly(
    root: &Path,
    key_home: Option<&Path>,
    req: &WorkspaceReadinessRequest,
) -> WorkspaceReadinessReport {
    inspect_workspace_readiness_with_env(
        root,
        key_home,
        req,
        &ReadinessEnvironment::default(),
        "standalone",
    )
}

/// Inspect workspace readiness strictly read-only using bounded metadata only and an explicit
/// [`ReadinessEnvironment`].
pub fn inspect_workspace_readiness_with_env(
    root: &Path,
    key_home: Option<&Path>,
    req: &WorkspaceReadinessRequest,
    env: &ReadinessEnvironment,
    execution_mode: &str,
) -> WorkspaceReadinessReport {
    let started = Instant::now();
    let redaction = build_redaction_registry(None);
    let ket_dir = root.join(".ket");
    let offline = env.offline_flag(req.offline, None);
    let thresholds = req.resource_thresholds.unwrap_or_default();
    let (lens_manifest, lens_load_err) = load_lens_manifest_readonly(req.lens_dir.as_deref());
    let cfg_lens_dir = lens_manifest.as_ref().and(req.lens_dir.as_deref());

    let (effective_cfg, effective_cfg_err) =
        match resolve_workspace_config(root, cfg_lens_dir, &[]) {
            Ok(cfg) => (Some(cfg), None),
            Err(err) => (None, Some(classify_config_resolve_error(&err))),
        };
    let config_violations: Vec<String> = effective_cfg.as_ref().map_or_default(|r| {
        r.violations
            .iter()
            .take(MAX_READINESS_DIAGNOSTICS)
            .map(|v| format!("[{}] {}: {}", v.code, v.key, v.message))
            .collect()
    });

    let (ket_status, ket_state_label, ket_detail) = match fs::symlink_metadata(&ket_dir) {
        Ok(meta) => {
            if is_meta_link_or_reparse(&meta) {
                (
                    PrerequisiteStatus::Denied,
                    "unsafe_symlink",
                    Some(".ket store directory is an unsafe symlink.".to_owned()),
                )
            } else if !meta.is_dir() {
                (
                    PrerequisiteStatus::Denied,
                    "not_a_directory",
                    Some(".ket exists but is not a directory.".to_owned()),
                )
            } else if let Err(err) = fs::read_dir(&ket_dir) {
                let st = if err.kind() == ErrorKind::PermissionDenied {
                    PrerequisiteStatus::Denied
                } else {
                    PrerequisiteStatus::Unknown
                };
                (st, "unreadable", Some(format!("Cannot read .ket directory: {err}")))
            } else {
                (PrerequisiteStatus::Ready, "present", None)
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => (
            PrerequisiteStatus::Missing,
            "uninitialized",
            Some("No .ket store found. Run `ket init` or `ket clone` at the workspace root.".to_owned()),
        ),
        Err(err) if err.kind() == ErrorKind::PermissionDenied => (
            PrerequisiteStatus::Denied,
            "permission_denied",
            Some("Permission denied accessing .ket store directory.".to_owned()),
        ),
        Err(err) => (
            PrerequisiteStatus::Unknown,
            "error",
            Some(format!("Unable to inspect .ket store directory: {err}")),
        ),
    };

    let mut missing_components = Vec::new();
    let mut parsed_cfg: Option<PersistedKetConfig> = None;
    let mut parsed_state: Option<WorkspaceState> = None;
    let mut workspace_status = ket_status;
    let mut provisioning_state = ket_state_label.to_owned();
    let mut workspace_detail = ket_detail;
    let mut lock_label = "not_applicable".to_owned();

    if ket_status == PrerequisiteStatus::Ready {
        let (lock_st, lock_msg) = inspect_lock_file_readonly(&ket_dir.join("lock"));
        lock_label = lock_msg;
        workspace_status = workspace_status.combine(lock_st);

        let config_path = ket_dir.join("config.json");
        match read_bounded_regular_file(&config_path, MAX_CONFIG_FILE_BYTES, None) {
            Ok((bytes, _)) => match schema::decode::<PersistedKetConfig>(&bytes)
                .and_then(|c| c.validate_version().map(|()| c))
            {
                Ok(cfg) => parsed_cfg = Some(cfg),
                Err(err) => {
                    if err.to_ascii_lowercase().contains("unsupported")
                        || err.to_ascii_lowercase().contains("schemaversion")
                    {
                        workspace_status = workspace_status.combine(PrerequisiteStatus::Unsupported);
                        "unsupported_schema".clone_into(&mut provisioning_state);
                    } else if err.to_ascii_lowercase().contains("permission") {
                        workspace_status = workspace_status.combine(PrerequisiteStatus::Denied);
                        "permission_denied".clone_into(&mut provisioning_state);
                    } else {
                        workspace_status = workspace_status.combine(PrerequisiteStatus::Unknown);
                        "corrupt_config".clone_into(&mut provisioning_state);
                    }
                    workspace_detail = Some(err);
                }
            },
            Err(BoundedReadError::NotFound) => {
                missing_components.push(".ket/config.json".to_owned());
            }
            Err(err) => {
                let (st, msg) = err.to_status_and_message(".ket/config.json");
                workspace_status = workspace_status.combine(st);
                let label = match err {
                    BoundedReadError::UnsafeFile(_) => "unsafe_config",
                    BoundedReadError::PermissionDenied(_) => "permission_denied",
                    BoundedReadError::SizeLimitExceeded { .. }
                    | BoundedReadError::BudgetExceeded { .. } => "size_limit_exceeded",
                    _ => "config_unreadable",
                };
                label.clone_into(&mut provisioning_state);
                workspace_detail = Some(msg);
            }
        }

        let has_log = check_regular_file_exists_nofollow(&ket_dir.join("log.jsonl"))
            .unwrap_or(false)
            || check_regular_file_exists_nofollow(&crate::log_pack::log_pack_path(&ket_dir))
                .unwrap_or(false);
        let cp_dir = ket_dir.join("checkpoints");
        let has_checkpoint = check_regular_file_exists_nofollow(&cp_dir.join("genesis.json"))
            .unwrap_or(false)
            || check_regular_file_exists_nofollow(&cp_dir.join("latest.json")).unwrap_or(false)
            || check_regular_file_exists_nofollow(&cp_dir.join("latest.pack")).unwrap_or(false);

        let state_path = ket_dir.join("state.json");
        match read_bounded_regular_file(&state_path, MAX_STATE_FILE_BYTES, None) {
            Ok((bytes, _)) => match schema::decode::<WorkspaceState>(&bytes) {
                Ok(st) => parsed_state = Some(st),
                Err(err) => {
                    if err.to_ascii_lowercase().contains("unsupported")
                        || err.to_ascii_lowercase().contains("schemaversion")
                    {
                        workspace_status = workspace_status.combine(PrerequisiteStatus::Unsupported);
                        "unsupported_schema".clone_into(&mut provisioning_state);
                    } else {
                        workspace_status = workspace_status.combine(PrerequisiteStatus::Unknown);
                        "corrupt_state".clone_into(&mut provisioning_state);
                    }
                    workspace_detail.get_or_insert(err);
                }
            },
            Err(BoundedReadError::NotFound) => {
                if !has_log && !has_checkpoint {
                    missing_components.push(".ket/state.json".to_owned());
                }
            }
            Err(err) => {
                let (st, msg) = err.to_status_and_message(".ket/state.json");
                workspace_status = workspace_status.combine(st);
                let label = match err {
                    BoundedReadError::UnsafeFile(_) => "unsafe_state",
                    BoundedReadError::PermissionDenied(_) => "permission_denied",
                    BoundedReadError::SizeLimitExceeded { .. }
                    | BoundedReadError::BudgetExceeded { .. } => "size_limit_exceeded",
                    _ => "state_unreadable",
                };
                if provisioning_state == "present" {
                    label.clone_into(&mut provisioning_state);
                }
                workspace_detail.get_or_insert(msg);
            }
        }

        if !has_checkpoint && !has_log {
            missing_components.push(".ket/checkpoints/genesis.json".to_owned());
        }
        match check_regular_file_exists_nofollow(&ket_dir.join("transaction.json")) {
            Ok(true) => {
                workspace_status = workspace_status.combine(PrerequisiteStatus::Stale);
                "recovery_pending".clone_into(&mut provisioning_state);
                workspace_detail = Some(
                    "Pending transaction journal (.ket/transaction.json) requires recovery (`ket fsck`)."
                        .to_owned(),
                );
            }
            Ok(false) => {}
            Err(err) => {
                let (st, msg) = err.to_status_and_message(".ket/transaction.json");
                workspace_status = workspace_status.combine(st);
                if provisioning_state == "present" {
                    "unsafe_transaction_journal".clone_into(&mut provisioning_state);
                }
                workspace_detail.get_or_insert(msg);
            }
        }
        if !missing_components.is_empty() {
            workspace_status = workspace_status.combine(PrerequisiteStatus::Missing);
            "partially_provisioned".clone_into(&mut provisioning_state);
            workspace_detail = Some(format!(
                "Workspace .ket store is partially provisioned; missing: {}",
                missing_components.join(", ")
            ));
        } else if provisioning_state == "present" {
            "provisioned".clone_into(&mut provisioning_state);
        }
    }

    if let Some((err_st, err_state, err_msg)) = effective_cfg_err {
        workspace_status = workspace_status.combine(err_st);
        if provisioning_state == "provisioned" || provisioning_state == "present" {
            err_state.clone_into(&mut provisioning_state);
        }
        workspace_detail.get_or_insert(err_msg);
    }

    if !config_violations.is_empty() {
        workspace_status = workspace_status.combine(PrerequisiteStatus::Denied);
        workspace_detail = Some(format!(
            "Effective configuration has {} policy violation(s).",
            config_violations.len()
        ));
    }

    let initialized = ket_status == PrerequisiteStatus::Ready && parsed_cfg.is_some();

    let (untrusted_triggers, trigger_safety_issue) = scan_untrusted_rust_triggers_bounded_fs(root);
    let trust = evaluate_trust_bounded(
        root,
        &ket_dir,
        key_home,
        parsed_cfg.as_ref(),
        parsed_state.as_ref(),
        env.project_runners_trusted(),
        &untrusted_triggers,
        trigger_safety_issue.as_ref(),
        initialized,
    );

    let detected_languages = detect_workspace_languages_bounded_fs(root);
    let toolchains = evaluate_toolchains_section(root, &detected_languages, env);

    let deps_cfg = parsed_cfg.as_ref().and_then(|c| c.deps.as_ref());
    let working_scan = req.lens_dir.as_deref().map_or_else(
        || bounded_fs_manifest_fingerprints(root, deps_cfg, offline),
        |dir| bounded_fs_manifest_fingerprints(dir, deps_cfg, offline),
    );
    let scoped_rights = evaluate_scoped_rights_from_config(
        root,
        parsed_cfg.as_ref(),
        key_home,
        req,
        lens_manifest.as_ref(),
        env.local_key_path_override.as_deref(),
        env.now_unix(),
    );

    let caller_allows_network = if scoped_rights.identity_state == "authenticated" {
        Some(scoped_rights.allow_new_network_effect)
    } else {
        None
    };
    let empty_host_fps = BTreeMap::new();
    let dependencies = evaluate_dependencies_section(
        root,
        req.lens_dir.as_deref(),
        &ket_dir,
        &working_scan.fingerprints,
        &empty_host_fps,
        Some(&working_scan.fingerprints),
        working_scan.safety_issue.as_ref(),
        deps_cfg,
        env.project_runners_trusted(),
        caller_allows_network,
        offline,
        initialized,
    );

    let default_tests = TestPolicy::default();
    let tests_ref = parsed_cfg.as_ref().map_or(&default_tests, |c| &c.tests);
    let unresolved_tentative = parsed_state.as_ref().map_or(0, |st| {
        st.finality
            .records
            .values()
            .take(MAX_FINALITY_SCAN)
            .filter(|r| r.state == ket_core::FinalityState::Tentative)
            .count()
    });
    let runners = evaluate_runners_section(
        root,
        tests_ref,
        effective_cfg.as_ref(),
        &untrusted_triggers,
        trigger_safety_issue.as_ref(),
        unresolved_tentative,
        req.target_track.as_deref(),
        env,
    );

    let local_frontier = parsed_state.as_ref().map(|st| {
        let max_idx = st
            .frontier_tips
            .keys()
            .filter_map(|k| k.strip_prefix('F')?.parse::<usize>().ok())
            .max()
            .unwrap_or(st.log_entry_count);
        format!("F{max_idx}")
    });

    let lens_drift = match (lens_manifest.as_ref(), local_frontier.as_deref()) {
        (Some(manifest), Some(lf)) => {
            let excision_predates = parsed_state.as_ref().is_some_and(|st| {
                st.excision_records
                    .iter()
                    .any(|rec| rec.pre_excision_frontier == manifest.base_frontier)
            });
            Some(compute_lens_drift(manifest, lf, excision_predates))
        }
        _ => None,
    };

    let audit_count = parsed_state.as_ref().map_or(0, |s| s.log_entry_count);
    let local_excision_epoch = parsed_state
        .as_ref()
        .and_then(|s| s.excision_records.last())
        .map_or(0, |r| r.epoch);
    let remote_freshness = parsed_cfg.as_ref().map(|cfg| {
        compute_bounded_remote_freshness(
            &cfg.remotes,
            parsed_state.as_ref().map(|s| &s.remote_sync_anchors),
            local_frontier.as_deref(),
            audit_count,
            local_excision_epoch,
            &[],
        )
    });

    let active_superpositions = parsed_state.as_ref().map_or(0, |s| s.superpositions.len());
    let active_causal_conflicts = parsed_state.as_ref().map_or(0, |s| s.conflicts.len());

    let synchronization = evaluate_synchronization_section(
        local_frontier,
        audit_count,
        active_superpositions,
        active_causal_conflicts,
        parsed_state.as_ref().map_or(0, |s| s.pending.len()),
        parsed_state
            .as_ref()
            .map_or(0, |s| s.quarantined_patches.len()),
        lens_drift,
        lens_load_err.as_ref(),
        remote_freshness,
        offline,
        req.require_fresh_remote,
    );

    let resources = evaluate_resources_section(root, thresholds, effective_cfg.as_ref(), env);
    let filesystem = env
        .filesystem_provider
        .assess(root, root, &req.filesystem, &redaction);

    let workspace = WorkspaceProvisioningSection {
        status: workspace_status,
        initialized,
        provisioning_state,
        missing_components,
        lock_status: lock_label,
        config_policy_violations: config_violations,
        detail: workspace_detail,
    };

    finalize_report(
        started,
        execution_mode,
        !req.filesystem.probe_explicitly,
        req.require_fresh_remote,
        workspace,
        trust,
        toolchains,
        dependencies,
        runners,
        scoped_rights,
        synchronization,
        resources,
        filesystem,
        &redaction,
    )
}

impl KetWorkspaceServer {
    /// Evaluate bounded, non-mutating workspace readiness for this live workspace in standalone
    /// embedded mode (starting zero background services).
    pub fn workspace_readiness(
        &self,
        req: &WorkspaceReadinessRequest,
    ) -> WorkspaceReadinessReport {
        self.workspace_readiness_with_context(
            req,
            &ReadinessEnvironment::default(),
            None,
            &[],
            None,
            "standalone",
        )
    }

    /// Evaluate bounded, non-mutating workspace readiness with explicit caller authority,
    /// already-observed upstream frontiers, optional service offline status, and injectable probes.
    pub fn workspace_readiness_with_context(
        &self,
        req: &WorkspaceReadinessRequest,
        env: &ReadinessEnvironment,
        caller: Option<CallerReadinessContext<'_>>,
        observed_upstreams: &[ObservedUpstreamFrontier],
        service_offline: Option<bool>,
        execution_mode: &str,
    ) -> WorkspaceReadinessReport {
        let started = Instant::now();
        let ws_redaction = self.redaction.lock().ok().map(|r| r.clone());
        let redaction = build_redaction_registry(ws_redaction.as_ref());
        let ket_dir = self.store_root.join(".ket");
        let offline = env.offline_flag(req.offline, service_offline);
        let thresholds = req.resource_thresholds.unwrap_or_default();
        let (lens_manifest, lens_load_err) = load_lens_manifest_readonly(req.lens_dir.as_deref());
        let cfg_lens_dir = lens_manifest.as_ref().and(req.lens_dir.as_deref());

        let (effective_cfg, effective_cfg_err) =
            match resolve_workspace_config(&self.store_root, cfg_lens_dir, &[]) {
                Ok(cfg) => (Some(cfg), None),
                Err(err) => (None, Some(classify_config_resolve_error(&err))),
            };
        let config_violations: Vec<String> = effective_cfg.as_ref().map_or_default(|r| {
            r.violations
                .iter()
                .take(MAX_READINESS_DIAGNOSTICS)
                .map(|v| format!("[{}] {}: {}", v.code, v.key, v.message))
                .collect()
        });

        let (lock_st, lock_msg) = inspect_lock_file_readonly(&ket_dir.join("lock"));
        let mut ws_status = lock_st;
        let mut missing_components = Vec::new();
        let mut provisioning_state = "provisioned".to_owned();
        let mut ws_detail = None;

        let mut parsed_cfg: Option<PersistedKetConfig> = None;
        match read_bounded_regular_file(&ket_dir.join("config.json"), MAX_CONFIG_FILE_BYTES, None) {
            Ok((bytes, _)) => match schema::decode::<PersistedKetConfig>(&bytes)
                .and_then(|c| c.validate_version().map(|()| c))
            {
                Ok(cfg) => parsed_cfg = Some(cfg),
                Err(err) => {
                    if err.to_ascii_lowercase().contains("unsupported")
                        || err.to_ascii_lowercase().contains("schemaversion")
                    {
                        ws_status = ws_status.combine(PrerequisiteStatus::Unsupported);
                        "unsupported_schema".clone_into(&mut provisioning_state);
                    } else {
                        ws_status = ws_status.combine(PrerequisiteStatus::Unknown);
                        "corrupt_config".clone_into(&mut provisioning_state);
                    }
                    ws_detail = Some(err);
                }
            },
            Err(BoundedReadError::NotFound) => {
                missing_components.push(".ket/config.json".to_owned());
            }
            Err(err) => {
                let (st, msg) = err.to_status_and_message(".ket/config.json");
                ws_status = ws_status.combine(st);
                let label = match err {
                    BoundedReadError::UnsafeFile(_) => "unsafe_config",
                    BoundedReadError::PermissionDenied(_) => "permission_denied",
                    BoundedReadError::SizeLimitExceeded { .. }
                    | BoundedReadError::BudgetExceeded { .. } => "size_limit_exceeded",
                    _ => "config_unreadable",
                };
                label.clone_into(&mut provisioning_state);
                ws_detail = Some(msg);
            }
        }

        let mut parsed_state: Option<WorkspaceState> = None;
        match read_bounded_regular_file(&ket_dir.join("state.json"), MAX_STATE_FILE_BYTES, None) {
            Ok((bytes, _)) => match schema::decode::<WorkspaceState>(&bytes) {
                Ok(st) => parsed_state = Some(st),
                Err(err) => {
                    ws_status = ws_status.combine(PrerequisiteStatus::Unknown);
                    if provisioning_state == "provisioned" {
                        "corrupt_state".clone_into(&mut provisioning_state);
                    }
                    ws_detail.get_or_insert(err);
                }
            },
            Err(BoundedReadError::NotFound) => {}
            Err(err) => {
                let (st, msg) = err.to_status_and_message(".ket/state.json");
                ws_status = ws_status.combine(st);
                let label = match err {
                    BoundedReadError::UnsafeFile(_) => "unsafe_state",
                    BoundedReadError::PermissionDenied(_) => "permission_denied",
                    BoundedReadError::SizeLimitExceeded { .. }
                    | BoundedReadError::BudgetExceeded { .. } => "size_limit_exceeded",
                    _ => "state_unreadable",
                };
                if provisioning_state == "provisioned" {
                    label.clone_into(&mut provisioning_state);
                }
                ws_detail.get_or_insert(msg);
            }
        }

        if !missing_components.is_empty() {
            ws_status = ws_status.combine(PrerequisiteStatus::Missing);
            "partially_provisioned".clone_into(&mut provisioning_state);
            ws_detail = Some(format!(
                "Workspace .ket store is missing: {}",
                missing_components.join(", ")
            ));
        }
        match check_regular_file_exists_nofollow(&ket_dir.join("transaction.json")) {
            Ok(true) => {
                ws_status = ws_status.combine(PrerequisiteStatus::Stale);
                "recovery_pending".clone_into(&mut provisioning_state);
                ws_detail = Some("Pending transaction journal (.ket/transaction.json) detected.".to_owned());
            }
            Ok(false) => {}
            Err(err) => {
                let (st, msg) = err.to_status_and_message(".ket/transaction.json");
                ws_status = ws_status.combine(st);
                if provisioning_state == "provisioned" {
                    "unsafe_transaction_journal".clone_into(&mut provisioning_state);
                }
                ws_detail.get_or_insert(msg);
            }
        }
        if let Some((err_st, err_state, err_msg)) = effective_cfg_err {
            ws_status = ws_status.combine(err_st);
            if provisioning_state == "provisioned" {
                err_state.clone_into(&mut provisioning_state);
            }
            ws_detail.get_or_insert(err_msg);
        }
        if !config_violations.is_empty() {
            ws_status = ws_status.combine(PrerequisiteStatus::Denied);
            ws_detail = Some(format!(
                "Effective configuration has {} policy violation(s).",
                config_violations.len()
            ));
        }

        let (mut untrusted_triggers, graph_trigger_issue) =
            scan_untrusted_rust_triggers_from_graph(&self.repo.graph);
        let (fs_triggers, fs_trigger_issue) =
            scan_untrusted_rust_triggers_bounded_fs(&self.source_dir);
        for t in fs_triggers {
            if !untrusted_triggers.contains(&t) && untrusted_triggers.len() < MAX_READINESS_DIAGNOSTICS {
                untrusted_triggers.push(t);
            }
        }
        let trigger_safety_issue = merge_safety_issue(graph_trigger_issue, fs_trigger_issue);

        let trust = evaluate_trust_bounded(
            &self.store_root,
            &ket_dir,
            self.key_home_override.as_deref(),
            parsed_cfg.as_ref(),
            parsed_state.as_ref(),
            env.project_runners_trusted(),
            &untrusted_triggers,
            trigger_safety_issue.as_ref(),
            true,
        );

        let mut detected_languages = detect_workspace_languages_from_graph(&self.repo.graph);
        if detected_languages.is_empty() {
            detected_languages = detect_workspace_languages_bounded_fs(&self.source_dir);
        }
        let toolchains = evaluate_toolchains_section(&self.source_dir, &detected_languages, env);

        let repo_name = self
            .store_root
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.trim().is_empty());

        let scoped_rights = if let Some(c) = caller {
            let local_key_path = env
                .local_key_path_override
                .clone()
                .or_else(|| lens_manifest.as_ref().and_then(|m| m.key_file.clone()))
                .or_else(|| {
                    find_local_key_readonly(
                        &self.store_root,
                        self.key_id.as_deref(),
                        self.key_home_override.as_deref(),
                    )
                });
            let (key_st, key_safe, key_detail) = if c.principal_kind == "agent" {
                (PrerequisiteStatus::Ready, Some(true), None)
            } else if let Some(path) = local_key_path.as_deref() {
                let (st, safe, _, det) = inspect_key_file_hygiene(path);
                (st, safe, det)
            } else if execution_mode == "per_user_service" {
                (
                    PrerequisiteStatus::Ready,
                    Some(true),
                    Some("Authenticated via client-side ML-DSA-87 proof of possession.".to_owned()),
                )
            } else {
                (
                    PrerequisiteStatus::Missing,
                    None,
                    Some("No local signing key file found in key home.".to_owned()),
                )
            };
            build_scoped_rights_from_policy(
                c.actor_id,
                c.principal_kind,
                c.policy,
                c.cert,
                key_st,
                key_safe,
                key_detail,
                env.now_unix(),
                repo_name,
            )
        } else {
            evaluate_scoped_rights_from_config(
                &self.store_root,
                parsed_cfg.as_ref(),
                self.key_home_override.as_deref(),
                req,
                lens_manifest.as_ref(),
                env.local_key_path_override.as_deref(),
                env.now_unix(),
            )
        };

        let caller_allows_network = if scoped_rights.identity_state == "authenticated" {
            Some(scoped_rights.allow_new_network_effect)
        } else {
            None
        };

        let graph_scan = bounded_graph_manifest_fingerprints(
            &self.repo.graph,
            self.deps.config.as_ref(),
            offline,
        );
        let working_scan = req.lens_dir.as_deref().map_or_else(
            || {
                bounded_fs_manifest_fingerprints(
                    &self.source_dir,
                    self.deps.config.as_ref(),
                    offline,
                )
            },
            |dir| bounded_fs_manifest_fingerprints(dir, self.deps.config.as_ref(), offline),
        );
        let manifest_safety_issue =
            merge_manifest_issue(graph_scan.safety_issue, working_scan.safety_issue);
        let empty_host_fps = BTreeMap::new();
        let dependencies = evaluate_dependencies_section(
            &self.source_dir,
            req.lens_dir.as_deref(),
            &ket_dir,
            &graph_scan.fingerprints,
            &empty_host_fps,
            Some(&working_scan.fingerprints),
            manifest_safety_issue.as_ref(),
            self.deps.config.as_ref(),
            env.project_runners_trusted(),
            caller_allows_network,
            offline,
            true,
        );

        let unresolved_tentative = self
            .finality
            .records
            .values()
            .take(MAX_FINALITY_SCAN)
            .filter(|r| r.state == ket_core::FinalityState::Tentative)
            .count();
        let runners = evaluate_runners_section(
            &self.source_dir,
            &self.tests,
            effective_cfg.as_ref(),
            &untrusted_triggers,
            trigger_safety_issue.as_ref(),
            unresolved_tentative,
            req.target_track.as_deref(),
            env,
        );

        let local_frontier = self.repo.frontier_id();
        let lens_drift = lens_manifest.as_ref().map(|manifest| {
            let excision_predates = self
                .excision_records
                .iter()
                .any(|rec| rec.pre_excision_frontier == manifest.base_frontier);
            compute_lens_drift(manifest, &local_frontier, excision_predates)
        });
        let audit_count = if self.has_v2_audit_entries() {
            self.mixed_audit_entries.len()
        } else {
            self.log.entries.len()
        };
        let local_excision_epoch = self.excision_records.last().map_or(0, |r| r.epoch);
        let remote_freshness = Some(compute_bounded_remote_freshness(
            &self.remotes,
            Some(&self.remote_sync_anchors),
            Some(&local_frontier),
            audit_count,
            local_excision_epoch,
            observed_upstreams,
        ));
        let synchronization = evaluate_synchronization_section(
            Some(local_frontier),
            audit_count,
            self.repo.active_superpositions.len(),
            self.repo.active_causal_conflicts.len(),
            self.repo.pending_patches.len(),
            self.quarantined_patches.len(),
            lens_drift,
            lens_load_err.as_ref(),
            remote_freshness,
            offline,
            req.require_fresh_remote,
        );

        let resources =
            evaluate_resources_section(&self.store_root, thresholds, effective_cfg.as_ref(), env);
        let filesystem = env.filesystem_provider.assess(
            &self.source_dir,
            &self.store_root,
            &req.filesystem,
            &redaction,
        );

        let workspace = WorkspaceProvisioningSection {
            status: ws_status,
            initialized: true,
            provisioning_state,
            missing_components,
            lock_status: lock_msg,
            config_policy_violations: config_violations,
            detail: ws_detail,
        };

        finalize_report(
            started,
            execution_mode,
            !req.filesystem.probe_explicitly,
            req.require_fresh_remote,
            workspace,
            trust,
            toolchains,
            dependencies,
            runners,
            scoped_rights,
            synchronization,
            resources,
            filesystem,
            &redaction,
        )
    }
}

/// Parse a [`WorkspaceReadinessRequest`] from MCP `ket_readiness` JSON arguments.
pub fn readiness_request_from_mcp_args(args: &Value) -> Result<WorkspaceReadinessRequest, String> {
    let actor_id = args
        .get("actorId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let cert: Option<ShortLivedCert> = if let Some(cert_val) = args.get("cert") {
        if cert_val.is_null() {
            None
        } else {
            Some(
                serde_json::from_value(cert_val.clone())
                    .map_err(|e| format!("Invalid cert in ket_readiness: {e}"))?,
            )
        }
    } else {
        None
    };
    let lens_dir = args
        .get("lensDir")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let target_track = args
        .get("targetTrack")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned);
    let offline = args
        .get("offline")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let require_fresh_remote = args
        .get("requireFreshRemote")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let probe_explicitly = args
        .get("includeFilesystemProbe")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let cache_dir = args
        .get("cacheDir")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let projection_dir = args
        .get("projectionDir")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);

    Ok(WorkspaceReadinessRequest {
        actor_id,
        cert,
        lens_dir,
        target_track,
        offline,
        require_fresh_remote,
        filesystem: FilesystemReadinessInput {
            cache_dir,
            projection_dir,
            probe_explicitly,
            policy: MaterializerPolicy::PreferCopyOnWrite,
            probe_symlinks: false,
        },
        resource_thresholds: None,
    })
}

impl KetWorkspaceServer {
    /// Execute the `ket_readiness` MCP tool strictly non-mutating by default.
    pub(super) fn tool_readiness(&self, args: &Value) -> Result<Value, String> {
        let req = readiness_request_from_mcp_args(args)?;
        let actor_id = req.actor_id.clone();

        let resolved_caller = if let Some(ref actor) = actor_id {
            self.resolve_actor_authority_from_args(actor, args)
                .ok()
                .map(|(_, eff, _)| eff)
        } else {
            None
        };

        let caller_ctx = match (&actor_id, &resolved_caller) {
            (Some(actor), Some(eff)) => Some(CallerReadinessContext {
                actor_id: actor.as_str(),
                policy: &eff.policy,
                cert: eff.cert.as_ref(),
                principal_kind: if eff.cert.is_some() { "agent" } else { "human" },
            }),
            _ => None,
        };

        let report = self.workspace_readiness_with_context(
            &req,
            &ReadinessEnvironment::default(),
            caller_ctx,
            &[],
            None,
            "standalone",
        );
        let mut val = serde_json::to_value(&report).map_err(|e| e.to_string())?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert("ok".to_owned(), json!(true));
        }
        Ok(val)
    }
}
