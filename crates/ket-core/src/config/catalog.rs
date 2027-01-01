//! Canonical setting descriptors, value types, authority classes, and strict parsers.

use crate::cache::{
    parse_byte_size_str, WorkspaceCacheBudgets, DEFAULT_VERIFICATION_CACHE_BYTES,
};
use crate::events::DEFAULT_EVENT_REPLAY_CAPACITY;
use crate::info_flow::DEFAULT_GIT_EXPORT_MAX_BLOB_BYTES;
use crate::redaction::{redact_secret_patterns, REDACTED_SECRET_MARKER};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Marker inserted when a restricted filesystem path is redacted from config outputs.
pub const REDACTED_RESTRICTED_PATH_MARKER: &str = "<REDACTED:restricted_path>";

/// Default witness sandbox memory cap (1 GiB, matching `ket-lang::sandbox`).
pub const DEFAULT_SANDBOX_MAX_MEMORY_BYTES: u64 = 1024 * 1024 * 1024;
/// Default witness sandbox output cap per stream (2 MiB, matching `ket-lang::sandbox`).
pub const DEFAULT_SANDBOX_MAX_OUTPUT_BYTES: u64 = 2 * 1024 * 1024;
/// Default witness sandbox wall-clock timeout in seconds (10 s, matching `ket-lang::sandbox`).
pub const DEFAULT_SANDBOX_TIMEOUT_SECS: u64 = 10;
/// Default witness sandbox CPU cap in seconds (`max(timeout * 2, 10)`).
pub const DEFAULT_SANDBOX_MAX_CPU_SECS: u64 = 20;
/// Default witness sandbox active process limit (512 on Unix, 128 on Windows).
#[cfg(windows)]
pub const DEFAULT_SANDBOX_MAX_PROCESSES: u64 = 128;
/// Default witness sandbox active process limit (512 on Unix, 128 on Windows).
#[cfg(not(windows))]
pub const DEFAULT_SANDBOX_MAX_PROCESSES: u64 = 512;

/// Default managed daemon idle exit timeout in seconds (matching `ket-daemon`).
pub const DEFAULT_DAEMON_IDLE_TIMEOUT_SECS: u64 = 1200;
/// Default managed daemon workspace unload timeout in seconds (matching `ket-daemon`).
pub const DEFAULT_DAEMON_WORKSPACE_UNLOAD_SECS: u64 = 60;
/// Default managed daemon pressure idle timeout in seconds (matching `ket-daemon`).
pub const DEFAULT_DAEMON_PRESSURE_IDLE_SECS: u64 = 10;
/// Default managed daemon cache utilization threshold triggering memory pressure.
pub const DEFAULT_DAEMON_PRESSURE_UTILIZATION: f64 = 0.85;
/// Default maximum concurrent MCP requests per session.
pub const DEFAULT_MCP_MAX_CONCURRENT_PER_SESSION: u64 = 16;
/// Default superposition escalation timeout in seconds.
pub const DEFAULT_SUPERPOSITION_ESCALATION_TIMEOUT_SECS: u64 = 3600;
/// Default superposition failed attempt cap before escalation.
pub const DEFAULT_SUPERPOSITION_MAX_FAILED_ATTEMPTS: u64 = 3;

/// Configuration scope in the layered precedence model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigScope {
    Default,
    Machine,
    User,
    Repository,
    Lens,
    Env,
    Flag,
}

impl ConfigScope {
    /// Canonical lowercase scope identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Machine => "machine",
            Self::User => "user",
            Self::Repository => "repository",
            Self::Lens => "lens",
            Self::Env => "env",
            Self::Flag => "flag",
        }
    }

    /// Parse a scope name (case-insensitive, supports `repo` alias for `repository`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "default" => Ok(Self::Default),
            "machine" | "system" => Ok(Self::Machine),
            "user" => Ok(Self::User),
            "repository" | "repo" => Ok(Self::Repository),
            "lens" => Ok(Self::Lens),
            "env" | "environment" => Ok(Self::Env),
            "flag" | "cli" => Ok(Self::Flag),
            other => Err(format!(
                "Unknown configuration scope '{other}'. Expected one of: default, machine, user, repository, lens, env, flag."
            )),
        }
    }

    /// Return `true` if this scope is writable via `ket config set` / `unset`.
    pub const fn is_writable(self) -> bool {
        matches!(
            self,
            Self::Machine | Self::User | Self::Repository | Self::Lens
        )
    }

    /// All scopes in increasing specificity order.
    pub const ALL: [Self; 7] = [
        Self::Default,
        Self::Machine,
        Self::User,
        Self::Repository,
        Self::Lens,
        Self::Env,
        Self::Flag,
    ];
}

impl std::fmt::Display for ConfigScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Authority class governing which scopes may set a key and what invariants cannot be weakened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAuthority {
    /// Developer-controlled preferences; repositories cannot override personal ergonomics.
    PersonalPreference,
    /// Resource or concurrency ceiling bounded by machine scope; lower scopes may tighten only.
    MachineCapped,
    /// Security and sandbox isolation guardrails; repositories/lenses cannot loosen and machine locks cannot be bypassed.
    SandboxRestricted,
    /// Repository-governed verification and export requirements; lower scopes cannot weaken repo checks.
    RepositoryRequired,
    /// Governing approval, signing, and conflict escalation policies; cannot be weakened below machine or repository floors.
    ApprovalGoverned,
}

impl PolicyAuthority {
    /// Canonical `snake_case` identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PersonalPreference => "personal_preference",
            Self::MachineCapped => "machine_capped",
            Self::SandboxRestricted => "sandbox_restricted",
            Self::RepositoryRequired => "repository_required",
            Self::ApprovalGoverned => "approval_governed",
        }
    }

    /// Human-readable precedence description for this authority class.
    pub const fn precedence_summary(self) -> &'static str {
        match self {
            Self::PersonalPreference => "flag > env > lens > user > machine > default (repository disallowed)",
            Self::MachineCapped => "flag > env > lens > repository (trusted) > user > machine > default, capped by machine",
            Self::SandboxRestricted => "monotonic fail-closed: machine locks/caps enforced; repository and lens cannot loosen",
            Self::RepositoryRequired => "monotonic: repository and machine requirements enforced; user, lens, env, and flag cannot weaken",
            Self::ApprovalGoverned => "monotonic: governing machine and repository approval policies enforced; lower scopes cannot weaken",
        }
    }
}

/// Constraint rule enforced across scopes for a specific setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConstraintRule {
    /// Free override within allowed scopes (no monotonic cap).
    Free,
    /// Upper-bounded by `machine` (and `default` when `cap_at_default` is true); lower values are stricter.
    UpperBounded {
        zero_means_unlimited: bool,
        cap_at_default: bool,
    },
    /// Upper-bounded by both `machine` and `repository`; lower values are stricter.
    RepoAndMachineUpperBounded,
    /// Monotonic boolean where `true` is stricter than `false` (cannot relax `true -> false`).
    MonotonicBoolTrueStricter {
        immutable_floor_true: bool,
        forbid_repo_loosen: bool,
    },
    /// Monotonic boolean where `false` is stricter than `true` (cannot relax `false -> true` past machine lock or from repo/lens).
    MonotonicBoolFalseStricter {
        forbid_repo_and_lens_true: bool,
        require_machine_unlock_if_locked: bool,
    },
    /// Ordered enum where higher index in `allowed_values` is stricter and cannot be weakened.
    MonotonicEnumRank,
    /// Machine-locked when set at machine scope; lower scopes cannot change it.
    MachineLockedWhenSet,
    /// Repository-authoritative string setting (when set by repository, lower scopes cannot override).
    RepositoryAuthoritative,
}

/// Value type metadata for validation and formatting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueKind {
    Bool,
    U64 { min: u64, max: u64 },
    ByteSize { min: u64, max: u64 },
    OptionalByteSize { min: u64, max: u64 },
    F64 { min_millis: u64, max_millis: u64 },
    Enum(&'static [&'static str]),
    OptionalString,
}

impl ValueKind {
    /// Canonical type label for CLI and JSON inspection.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Bool => "bool",
            Self::U64 { .. } => "u64",
            Self::ByteSize { .. } => "byte_size",
            Self::OptionalByteSize { .. } => "optional_byte_size",
            Self::F64 { .. } => "f64",
            Self::Enum(_) => "enum",
            Self::OptionalString => "optional_string",
        }
    }
}

/// Typed configuration value stored in layers and resolved outputs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ConfigValue {
    Null,
    Bool(bool),
    U64(u64),
    F64(f64),
    String(String),
}

impl ConfigValue {
    /// Format a concise human-readable representation.
    pub fn format_human(&self, kind: ValueKind) -> String {
        match (self, kind) {
            (Self::Null, _) => "unset".to_string(),
            (Self::Bool(b), _) => b.to_string(),
            (Self::U64(bytes), ValueKind::ByteSize { .. } | ValueKind::OptionalByteSize { .. }) => {
                format_byte_size(*bytes)
            }
            (Self::U64(n), _) => n.to_string(),
            (Self::F64(v), _) => format!("{v:.2}"),
            (Self::String(s), _) => s.clone(),
        }
    }

    /// Convert to a `serde_json::Value`.
    pub fn to_json_value(&self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Bool(b) => Value::Bool(*b),
            Self::U64(n) => Value::from(*n),
            Self::F64(v) => serde_json::Number::from_f64(*v)
                .map_or(Value::Null, Value::Number),
            Self::String(s) => Value::String(s.clone()),
        }
    }

    /// Extract as `bool` if boolean.
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Extract as `u64` if integer.
    pub const fn as_u64(&self) -> Option<u64> {
        match self {
            Self::U64(n) => Some(*n),
            _ => None,
        }
    }

    /// Extract as `f64` if floating-point or integer.
    pub const fn as_f64(&self) -> Option<f64> {
        match self {
            Self::F64(v) => Some(*v),
            Self::U64(n) => Some(*n as f64),
            _ => None,
        }
    }

    /// Extract as `&str` if string.
    pub const fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

/// Format a byte count into a concise human string (`80 MiB (83886080 B)` or `0 B`).
pub fn format_byte_size(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;
    if bytes == 0 {
        return "0 B".to_string();
    }
    if bytes.is_multiple_of(GIB) {
        return format!("{} GiB ({bytes} B)", bytes / GIB);
    }
    if bytes.is_multiple_of(MIB) {
        return format!("{} MiB ({bytes} B)", bytes / MIB);
    }
    if bytes.is_multiple_of(KIB) {
        return format!("{} KiB ({bytes} B)", bytes / KIB);
    }
    format!("{bytes} B")
}

/// Descriptor for a single canonical configuration setting.
#[derive(Debug, Clone, Copy)]
pub struct SettingDescriptor {
    pub key: &'static str,
    pub description: &'static str,
    pub kind: ValueKind,
    pub authority: PolicyAuthority,
    pub rule: ConstraintRule,
    pub allowed_scopes: &'static [ConfigScope],
    pub env_var: Option<&'static str>,
    pub cli_flag: Option<&'static str>,
    pub trust_anchor_managed: Option<&'static str>,
}

const SCOPES_PERSONAL: &[ConfigScope] = &[
    ConfigScope::Machine,
    ConfigScope::User,
    ConfigScope::Lens,
    ConfigScope::Env,
    ConfigScope::Flag,
];

const SCOPES_LENS_IDENTITY: &[ConfigScope] = &[
    ConfigScope::User,
    ConfigScope::Lens,
    ConfigScope::Env,
    ConfigScope::Flag,
];

const SCOPES_MACHINE_CAPPED: &[ConfigScope] = &[
    ConfigScope::Machine,
    ConfigScope::User,
    ConfigScope::Repository,
    ConfigScope::Lens,
    ConfigScope::Env,
    ConfigScope::Flag,
];

const SCOPES_MACHINE_USER_ENV_FLAG: &[ConfigScope] = &[
    ConfigScope::Machine,
    ConfigScope::User,
    ConfigScope::Env,
    ConfigScope::Flag,
];

const SCOPES_SANDBOX_CAPS: &[ConfigScope] = &[
    ConfigScope::Machine,
    ConfigScope::User,
    ConfigScope::Repository,
    ConfigScope::Lens,
    ConfigScope::Env,
    ConfigScope::Flag,
];

const SCOPES_SANDBOX_OPT_IN: &[ConfigScope] = &[
    ConfigScope::Machine,
    ConfigScope::Env,
    ConfigScope::Flag,
];

const SCOPES_ALL_CONFIG: &[ConfigScope] = &[
    ConfigScope::Machine,
    ConfigScope::User,
    ConfigScope::Repository,
    ConfigScope::Lens,
    ConfigScope::Env,
    ConfigScope::Flag,
];

const OUTPUT_FORMATS: &[&str] = &["human", "json", "jsonl"];
const OUTPUT_COLORS: &[&str] = &["auto", "always", "never"];
const OUTPUT_VERBOSITIES: &[&str] = &["compact", "normal", "verbose"];
const MCP_PROFILES: &[&str] = &["full", "agent"];
const SERVICE_MODES: &[&str] = &["embedded", "auto", "service"];
const BODY_ONLY_POLICIES: &[&str] = &["contract-stubs", "omit"];
const OVERSIZED_BLOB_MODES: &[&str] = &["skip-with-manifest", "git-lfs-pointer", "fail-closed"];
const VERIFICATION_TIERS: &[&str] = &["none", "self_attested", "runner_attested"];

/// Complete canonical catalog of Ket configuration settings.
pub const CATALOG: &[SettingDescriptor] = &[
    SettingDescriptor {
        key: "output.format",
        description: "Default command output format (human, json, or jsonl)",
        kind: ValueKind::Enum(OUTPUT_FORMATS),
        authority: PolicyAuthority::PersonalPreference,
        rule: ConstraintRule::Free,
        allowed_scopes: SCOPES_PERSONAL,
        env_var: Some("KET_OUTPUT_FORMAT"),
        cli_flag: Some("--json / --jsonl"),
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "output.color",
        description: "Terminal color mode (auto, always, or never; NO_COLOR forces never)",
        kind: ValueKind::Enum(OUTPUT_COLORS),
        authority: PolicyAuthority::PersonalPreference,
        rule: ConstraintRule::Free,
        allowed_scopes: SCOPES_PERSONAL,
        env_var: Some("KET_COLOR"),
        cli_flag: None,
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "output.quiet",
        description: "Suppress non-essential human progress messages",
        kind: ValueKind::Bool,
        authority: PolicyAuthority::PersonalPreference,
        rule: ConstraintRule::Free,
        allowed_scopes: SCOPES_PERSONAL,
        env_var: Some("KET_QUIET"),
        cli_flag: Some("--quiet"),
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "output.verbosity",
        description: "Human output verbosity level (compact, normal, or verbose)",
        kind: ValueKind::Enum(OUTPUT_VERBOSITIES),
        authority: PolicyAuthority::PersonalPreference,
        rule: ConstraintRule::Free,
        allowed_scopes: SCOPES_PERSONAL,
        env_var: Some("KET_VERBOSITY"),
        cli_flag: None,
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "mcp.profile",
        description: "MCP tool surface profile (full or agent)",
        kind: ValueKind::Enum(MCP_PROFILES),
        authority: PolicyAuthority::PersonalPreference,
        rule: ConstraintRule::Free,
        allowed_scopes: SCOPES_PERSONAL,
        env_var: Some("KET_MCP_PROFILE"),
        cli_flag: Some("--profile"),
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "lens.actorId",
        description: "Default principal actor identifier for lens operations",
        kind: ValueKind::OptionalString,
        authority: PolicyAuthority::PersonalPreference,
        rule: ConstraintRule::Free,
        allowed_scopes: SCOPES_LENS_IDENTITY,
        env_var: Some("KET_ACTOR"),
        cli_flag: Some("--actor"),
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "lens.goalId",
        description: "Default Goal identifier attached to patches landed from a lens",
        kind: ValueKind::OptionalString,
        authority: PolicyAuthority::PersonalPreference,
        rule: ConstraintRule::Free,
        allowed_scopes: SCOPES_LENS_IDENTITY,
        env_var: Some("KET_GOAL"),
        cli_flag: Some("--goal"),
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "lens.sessionId",
        description: "Default principal session identifier attached to lens landings",
        kind: ValueKind::OptionalString,
        authority: PolicyAuthority::PersonalPreference,
        rule: ConstraintRule::Free,
        allowed_scopes: SCOPES_LENS_IDENTITY,
        env_var: Some("KET_SESSION"),
        cli_flag: Some("--session"),
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "cache.totalBudgetBytes",
        description: "Total in-memory evictable workspace cache byte budget",
        kind: ValueKind::ByteSize {
            min: 0,
            max: 64 * 1024 * 1024 * 1024,
        },
        authority: PolicyAuthority::MachineCapped,
        rule: ConstraintRule::UpperBounded {
            zero_means_unlimited: false,
            cap_at_default: false,
        },
        allowed_scopes: SCOPES_MACHINE_CAPPED,
        env_var: Some("KET_WORKSPACE_CACHE_BUDGET_BYTES"),
        cli_flag: Some("--cache-budget-bytes"),
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "cache.verificationBytes",
        description: "Byte budget for the local verification result cache",
        kind: ValueKind::ByteSize {
            min: 0,
            max: 64 * 1024 * 1024 * 1024,
        },
        authority: PolicyAuthority::MachineCapped,
        rule: ConstraintRule::UpperBounded {
            zero_means_unlimited: false,
            cap_at_default: false,
        },
        allowed_scopes: SCOPES_MACHINE_CAPPED,
        env_var: Some("KET_CACHE_VERIFICATION_BYTES"),
        cli_flag: None,
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "daemon.idleTimeoutSecs",
        description: "Idle seconds before a managed daemon exits (0 disables auto-exit unless machine-capped)",
        kind: ValueKind::U64 {
            min: 0,
            max: 86_400 * 30,
        },
        authority: PolicyAuthority::MachineCapped,
        rule: ConstraintRule::UpperBounded {
            zero_means_unlimited: true,
            cap_at_default: false,
        },
        allowed_scopes: SCOPES_MACHINE_USER_ENV_FLAG,
        env_var: Some("KET_DAEMON_IDLE_TIMEOUT_SECS"),
        cli_flag: Some("--idle-timeout-secs"),
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "daemon.workspaceUnloadSecs",
        description: "Idle seconds before unloading an inactive managed workspace (0 disables unless machine-capped)",
        kind: ValueKind::U64 {
            min: 0,
            max: 86_400 * 7,
        },
        authority: PolicyAuthority::MachineCapped,
        rule: ConstraintRule::UpperBounded {
            zero_means_unlimited: true,
            cap_at_default: false,
        },
        allowed_scopes: SCOPES_MACHINE_USER_ENV_FLAG,
        env_var: Some("KET_DAEMON_WORKSPACE_UNLOAD_SECS"),
        cli_flag: Some("--workspace-unload-secs"),
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "daemon.pressureIdleSecs",
        description: "Idle grace seconds before unloading a workspace under memory pressure",
        kind: ValueKind::U64 {
            min: 0,
            max: 86_400,
        },
        authority: PolicyAuthority::MachineCapped,
        rule: ConstraintRule::UpperBounded {
            zero_means_unlimited: true,
            cap_at_default: false,
        },
        allowed_scopes: SCOPES_MACHINE_USER_ENV_FLAG,
        env_var: Some("KET_DAEMON_PRESSURE_IDLE_SECS"),
        cli_flag: Some("--pressure-idle-secs"),
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "daemon.pressureUtilization",
        description: "Cache utilization ratio in [0.0, 1.0] triggering memory-pressure unloading",
        kind: ValueKind::F64 {
            min_millis: 0,
            max_millis: 1000,
        },
        authority: PolicyAuthority::MachineCapped,
        rule: ConstraintRule::UpperBounded {
            zero_means_unlimited: false,
            cap_at_default: false,
        },
        allowed_scopes: SCOPES_MACHINE_USER_ENV_FLAG,
        env_var: Some("KET_DAEMON_PRESSURE_UTILIZATION"),
        cli_flag: None,
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "daemon.pressureLiveBytes",
        description: "Optional attributed live-byte ceiling that marks a workspace under memory pressure",
        kind: ValueKind::OptionalByteSize {
            min: 1024 * 1024,
            max: 256 * 1024 * 1024 * 1024,
        },
        authority: PolicyAuthority::MachineCapped,
        rule: ConstraintRule::UpperBounded {
            zero_means_unlimited: true,
            cap_at_default: false,
        },
        allowed_scopes: SCOPES_MACHINE_USER_ENV_FLAG,
        env_var: Some("KET_DAEMON_PRESSURE_LIVE_BYTES"),
        cli_flag: Some("--pressure-live-bytes"),
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "daemon.eventReplayCapacity",
        description: "Maximum buffered live events retained for resumable SSE/MCP replay",
        kind: ValueKind::U64 {
            min: 1,
            max: 1_000_000,
        },
        authority: PolicyAuthority::MachineCapped,
        rule: ConstraintRule::UpperBounded {
            zero_means_unlimited: false,
            cap_at_default: false,
        },
        allowed_scopes: SCOPES_MACHINE_USER_ENV_FLAG,
        env_var: Some("KET_EVENT_REPLAY_CAPACITY"),
        cli_flag: None,
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "mcp.maxConcurrentPerSession",
        description: "Maximum concurrent in-flight MCP requests permitted per session (1..=128)",
        kind: ValueKind::U64 { min: 1, max: 128 },
        authority: PolicyAuthority::MachineCapped,
        rule: ConstraintRule::UpperBounded {
            zero_means_unlimited: false,
            cap_at_default: false,
        },
        allowed_scopes: SCOPES_MACHINE_USER_ENV_FLAG,
        env_var: Some("KET_MCP_MAX_CONCURRENT_PER_SESSION"),
        cli_flag: None,
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "service.mode",
        description: "Workspace execution backend preference (embedded, auto, or service; coordinates with #410)",
        kind: ValueKind::Enum(SERVICE_MODES),
        authority: PolicyAuthority::MachineCapped,
        rule: ConstraintRule::MachineLockedWhenSet,
        allowed_scopes: SCOPES_MACHINE_USER_ENV_FLAG,
        env_var: Some("KET_SERVICE_MODE"),
        cli_flag: None,
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "service.aggregateCacheBytes",
        description: "Optional aggregate host service cache budget ceiling (coordinates with #423)",
        kind: ValueKind::OptionalByteSize {
            min: 16 * 1024 * 1024,
            max: 256 * 1024 * 1024 * 1024,
        },
        authority: PolicyAuthority::MachineCapped,
        rule: ConstraintRule::UpperBounded {
            zero_means_unlimited: true,
            cap_at_default: false,
        },
        allowed_scopes: SCOPES_MACHINE_USER_ENV_FLAG,
        env_var: Some("KET_SERVICE_AGGREGATE_CACHE_BYTES"),
        cli_flag: None,
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "sandbox.requireIsolation",
        description: "Require OS-level sandbox isolation for witnesses and project runners",
        kind: ValueKind::Bool,
        authority: PolicyAuthority::SandboxRestricted,
        rule: ConstraintRule::MonotonicBoolTrueStricter {
            immutable_floor_true: false,
            forbid_repo_loosen: true,
        },
        allowed_scopes: SCOPES_MACHINE_USER_ENV_FLAG,
        env_var: None,
        cli_flag: None,
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "sandbox.allowUnsandboxed",
        description: "Explicitly permit unsandboxed witness fallback when OS primitives are unavailable",
        kind: ValueKind::Bool,
        authority: PolicyAuthority::SandboxRestricted,
        rule: ConstraintRule::MonotonicBoolFalseStricter {
            forbid_repo_and_lens_true: true,
            require_machine_unlock_if_locked: true,
        },
        allowed_scopes: SCOPES_SANDBOX_OPT_IN,
        env_var: Some("KET_UNSAFE_UNSANDBOXED_WITNESSES"),
        cli_flag: Some("--unsafe-unsandboxed-witnesses"),
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "sandbox.allowNetwork",
        description: "Allow outbound network access in verification sandboxes by default",
        kind: ValueKind::Bool,
        authority: PolicyAuthority::SandboxRestricted,
        rule: ConstraintRule::MonotonicBoolFalseStricter {
            forbid_repo_and_lens_true: true,
            require_machine_unlock_if_locked: true,
        },
        allowed_scopes: SCOPES_MACHINE_USER_ENV_FLAG,
        env_var: None,
        cli_flag: None,
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "sandbox.maxMemoryBytes",
        description: "Maximum committed memory per sandboxed witness process or job",
        kind: ValueKind::ByteSize {
            min: 16 * 1024 * 1024,
            max: 64 * 1024 * 1024 * 1024,
        },
        authority: PolicyAuthority::SandboxRestricted,
        rule: ConstraintRule::UpperBounded {
            zero_means_unlimited: false,
            cap_at_default: true,
        },
        allowed_scopes: SCOPES_SANDBOX_CAPS,
        env_var: Some("KET_SANDBOX_MAX_MEMORY_BYTES"),
        cli_flag: None,
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "sandbox.maxProcesses",
        description: "Maximum active processes allowed inside a witness sandbox",
        kind: ValueKind::U64 { min: 1, max: 4096 },
        authority: PolicyAuthority::SandboxRestricted,
        rule: ConstraintRule::UpperBounded {
            zero_means_unlimited: false,
            cap_at_default: true,
        },
        allowed_scopes: SCOPES_SANDBOX_CAPS,
        env_var: Some("KET_SANDBOX_MAX_PROCESSES"),
        cli_flag: None,
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "sandbox.maxCpuSecs",
        description: "Maximum CPU seconds permitted per sandboxed witness execution",
        kind: ValueKind::U64 { min: 1, max: 3600 },
        authority: PolicyAuthority::SandboxRestricted,
        rule: ConstraintRule::UpperBounded {
            zero_means_unlimited: false,
            cap_at_default: true,
        },
        allowed_scopes: SCOPES_SANDBOX_CAPS,
        env_var: Some("KET_SANDBOX_MAX_CPU_SECS"),
        cli_flag: None,
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "sandbox.maxOutputBytes",
        description: "Maximum captured stdout/stderr bytes per sandboxed witness invocation",
        kind: ValueKind::ByteSize {
            min: 4096,
            max: 64 * 1024 * 1024,
        },
        authority: PolicyAuthority::SandboxRestricted,
        rule: ConstraintRule::UpperBounded {
            zero_means_unlimited: false,
            cap_at_default: true,
        },
        allowed_scopes: SCOPES_SANDBOX_CAPS,
        env_var: Some("KET_SANDBOX_MAX_OUTPUT_BYTES"),
        cli_flag: None,
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "sandbox.timeoutSecs",
        description: "Wall-clock timeout in seconds for sandboxed witness execution",
        kind: ValueKind::U64 { min: 1, max: 3600 },
        authority: PolicyAuthority::SandboxRestricted,
        rule: ConstraintRule::UpperBounded {
            zero_means_unlimited: false,
            cap_at_default: true,
        },
        allowed_scopes: SCOPES_SANDBOX_CAPS,
        env_var: Some("KET_SANDBOX_TIMEOUT_SECS"),
        cli_flag: None,
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "trust.projectRunners",
        description: "Explicitly trust repository-defined test runners, formatters, and build scripts",
        kind: ValueKind::Bool,
        authority: PolicyAuthority::SandboxRestricted,
        rule: ConstraintRule::MonotonicBoolFalseStricter {
            forbid_repo_and_lens_true: true,
            require_machine_unlock_if_locked: true,
        },
        allowed_scopes: SCOPES_MACHINE_USER_ENV_FLAG,
        env_var: Some("KET_TRUST_PROJECT_RUNNERS"),
        cli_flag: None,
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "plugins.autoInstall",
        description: "Automatically download and verify signed language/resource plugins",
        kind: ValueKind::Bool,
        authority: PolicyAuthority::SandboxRestricted,
        rule: ConstraintRule::MonotonicBoolFalseStricter {
            forbid_repo_and_lens_true: true,
            require_machine_unlock_if_locked: true,
        },
        allowed_scopes: SCOPES_MACHINE_USER_ENV_FLAG,
        env_var: Some("KET_AUTO_INSTALL_PLUGINS"),
        cli_flag: Some("--auto-install-plugins"),
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "plugins.offline",
        description: "Disable network fetches when resolving language and resource plugins",
        kind: ValueKind::Bool,
        authority: PolicyAuthority::SandboxRestricted,
        rule: ConstraintRule::MonotonicBoolTrueStricter {
            immutable_floor_true: false,
            forbid_repo_loosen: false,
        },
        allowed_scopes: SCOPES_ALL_CONFIG,
        env_var: Some("KET_OFFLINE"),
        cli_flag: Some("--offline"),
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "check.againstFrontier",
        description: "Dry-solve local lens edits against the live Frontier during ket check",
        kind: ValueKind::Bool,
        authority: PolicyAuthority::RepositoryRequired,
        rule: ConstraintRule::MonotonicBoolTrueStricter {
            immutable_floor_true: false,
            forbid_repo_loosen: true,
        },
        allowed_scopes: SCOPES_ALL_CONFIG,
        env_var: Some("KET_CHECK_AGAINST_FRONTIER"),
        cli_flag: Some("--against-frontier / --no-against-frontier"),
        trust_anchor_managed: None,
    },
    SettingDescriptor {
        key: "repo.requireExplicitGoals",
        description: "Require patches to bind to an active Goal before landing",
        kind: ValueKind::Bool,
        authority: PolicyAuthority::RepositoryRequired,
        rule: ConstraintRule::MonotonicBoolTrueStricter {
            immutable_floor_true: false,
            forbid_repo_loosen: true,
        },
        allowed_scopes: SCOPES_ALL_CONFIG,
        env_var: None,
        cli_flag: None,
        trust_anchor_managed: Some(".ket/config.json (requireExplicitGoals)"),
    },
    SettingDescriptor {
        key: "repo.requireTests",
        description: "Require configured repository test runners and probes during verification",
        kind: ValueKind::Bool,
        authority: PolicyAuthority::RepositoryRequired,
        rule: ConstraintRule::MonotonicBoolTrueStricter {
            immutable_floor_true: false,
            forbid_repo_loosen: true,
        },
        allowed_scopes: SCOPES_ALL_CONFIG,
        env_var: None,
        cli_flag: None,
        trust_anchor_managed: Some(".ket/config.json (tests)"),
    },
    SettingDescriptor {
        key: "repo.requireFormatters",
        description: "Require configured repository projection formatters during checks",
        kind: ValueKind::Bool,
        authority: PolicyAuthority::RepositoryRequired,
        rule: ConstraintRule::MonotonicBoolTrueStricter {
            immutable_floor_true: false,
            forbid_repo_loosen: true,
        },
        allowed_scopes: SCOPES_ALL_CONFIG,
        env_var: None,
        cli_flag: None,
        trust_anchor_managed: Some(".ket/config.json (formatters)"),
    },
    SettingDescriptor {
        key: "tracks.defaultLanding",
        description: "Default landing track configured for the repository",
        kind: ValueKind::OptionalString,
        authority: PolicyAuthority::RepositoryRequired,
        rule: ConstraintRule::RepositoryAuthoritative,
        allowed_scopes: SCOPES_ALL_CONFIG,
        env_var: None,
        cli_flag: None,
        trust_anchor_managed: Some("ket track / .ket/config.json (tracks.defaultLanding)"),
    },
    SettingDescriptor {
        key: "tracks.defaultProposalBase",
        description: "Default proposal base track configured for the repository",
        kind: ValueKind::OptionalString,
        authority: PolicyAuthority::RepositoryRequired,
        rule: ConstraintRule::RepositoryAuthoritative,
        allowed_scopes: SCOPES_ALL_CONFIG,
        env_var: None,
        cli_flag: None,
        trust_anchor_managed: Some("ket track / .ket/config.json (tracks.defaultProposalBase)"),
    },
    SettingDescriptor {
        key: "gitExport.bodyOnlyPolicy",
        description: "Git-export handling for BodyOnly confidential symbols (contract-stubs or omit)",
        kind: ValueKind::Enum(BODY_ONLY_POLICIES),
        authority: PolicyAuthority::RepositoryRequired,
        rule: ConstraintRule::MonotonicEnumRank,
        allowed_scopes: SCOPES_ALL_CONFIG,
        env_var: None,
        cli_flag: Some("--body-only-policy"),
        trust_anchor_managed: Some("ket git-export / .ket/config.json (gitExport.bodyOnlyPolicy)"),
    },
    SettingDescriptor {
        key: "gitExport.maxBlobBytes",
        description: "Maximum BlobRef size in bytes exported inline to Git",
        kind: ValueKind::ByteSize {
            min: 0,
            max: 16 * 1024 * 1024 * 1024,
        },
        authority: PolicyAuthority::RepositoryRequired,
        rule: ConstraintRule::RepoAndMachineUpperBounded,
        allowed_scopes: SCOPES_ALL_CONFIG,
        env_var: None,
        cli_flag: Some("--max-blob-bytes"),
        trust_anchor_managed: Some("ket git-export / .ket/config.json (gitExport.blobPolicy.maxBlobBytes)"),
    },
    SettingDescriptor {
        key: "gitExport.oversizedBlobMode",
        description: "Git-export behavior for BlobRefs exceeding maxBlobBytes (fail-closed, git-lfs-pointer, or skip-with-manifest)",
        kind: ValueKind::Enum(OVERSIZED_BLOB_MODES),
        authority: PolicyAuthority::RepositoryRequired,
        rule: ConstraintRule::MonotonicEnumRank,
        allowed_scopes: SCOPES_ALL_CONFIG,
        env_var: None,
        cli_flag: Some("--oversized-blob-mode"),
        trust_anchor_managed: Some("ket git-export / .ket/config.json (gitExport.blobPolicy.oversizedMode)"),
    },
    SettingDescriptor {
        key: "policy.requireSignedPatches",
        description: "Require ML-DSA-87 cryptographic signatures on all patches (immutable security floor)",
        kind: ValueKind::Bool,
        authority: PolicyAuthority::ApprovalGoverned,
        rule: ConstraintRule::MonotonicBoolTrueStricter {
            immutable_floor_true: true,
            forbid_repo_loosen: true,
        },
        allowed_scopes: SCOPES_ALL_CONFIG,
        env_var: None,
        cli_flag: None,
        trust_anchor_managed: Some("immutable cryptographic signing policy"),
    },
    SettingDescriptor {
        key: "policy.requireIndependentApproval",
        description: "Require independent reviewer approval (approver != author) on protected tracks",
        kind: ValueKind::Bool,
        authority: PolicyAuthority::ApprovalGoverned,
        rule: ConstraintRule::MonotonicBoolTrueStricter {
            immutable_floor_true: false,
            forbid_repo_loosen: true,
        },
        allowed_scopes: SCOPES_ALL_CONFIG,
        env_var: None,
        cli_flag: None,
        trust_anchor_managed: Some("ket track / ket access / .ket/config.json"),
    },
    SettingDescriptor {
        key: "policy.minVerificationTier",
        description: "Minimum verification attestation tier floor (none, self_attested, or runner_attested)",
        kind: ValueKind::Enum(VERIFICATION_TIERS),
        authority: PolicyAuthority::ApprovalGoverned,
        rule: ConstraintRule::MonotonicEnumRank,
        allowed_scopes: SCOPES_ALL_CONFIG,
        env_var: None,
        cli_flag: None,
        trust_anchor_managed: Some("ket track / .ket/config.json (tracks.definitions.*.minVerificationTier)"),
    },
    SettingDescriptor {
        key: "policy.superpositionEscalationTimeoutSecs",
        description: "Maximum seconds before an unresolved superposition escalates to an independent resolver",
        kind: ValueKind::U64 {
            min: 1,
            max: 86_400 * 30,
        },
        authority: PolicyAuthority::ApprovalGoverned,
        rule: ConstraintRule::RepoAndMachineUpperBounded,
        allowed_scopes: SCOPES_ALL_CONFIG,
        env_var: None,
        cli_flag: None,
        trust_anchor_managed: Some("ket superposition-policy / .ket/config.json"),
    },
    SettingDescriptor {
        key: "policy.superpositionMaxFailedAttempts",
        description: "Maximum failed resolution attempts before a superposition escalates",
        kind: ValueKind::U64 { min: 1, max: 100 },
        authority: PolicyAuthority::ApprovalGoverned,
        rule: ConstraintRule::RepoAndMachineUpperBounded,
        allowed_scopes: SCOPES_ALL_CONFIG,
        env_var: None,
        cli_flag: None,
        trust_anchor_managed: Some("ket superposition-policy / .ket/config.json"),
    },
];

/// Look up a setting descriptor by its canonical dot-separated key.
pub fn find_descriptor(key: &str) -> Option<&'static SettingDescriptor> {
    CATALOG.iter().find(|d| d.key == key)
}

/// Return the compiled built-in default value for a setting key.
pub fn default_value(key: &str) -> ConfigValue {
    match key {
        "output.format" => ConfigValue::String("human".to_string()),
        "output.color" => ConfigValue::String("auto".to_string()),
        "output.quiet"
        | "sandbox.allowUnsandboxed"
        | "sandbox.allowNetwork"
        | "trust.projectRunners"
        | "plugins.autoInstall"
        | "plugins.offline"
        | "repo.requireExplicitGoals"
        | "repo.requireTests"
        | "repo.requireFormatters"
        | "policy.requireIndependentApproval" => ConfigValue::Bool(false),
        "output.verbosity" => ConfigValue::String("normal".to_string()),
        "mcp.profile" => ConfigValue::String("full".to_string()),
        "cache.totalBudgetBytes" => {
            ConfigValue::U64(WorkspaceCacheBudgets::default().total_memory_budget_bytes() as u64)
        }
        "cache.verificationBytes" => ConfigValue::U64(DEFAULT_VERIFICATION_CACHE_BYTES),
        "daemon.idleTimeoutSecs" => ConfigValue::U64(DEFAULT_DAEMON_IDLE_TIMEOUT_SECS),
        "daemon.workspaceUnloadSecs" => ConfigValue::U64(DEFAULT_DAEMON_WORKSPACE_UNLOAD_SECS),
        "daemon.pressureIdleSecs" => ConfigValue::U64(DEFAULT_DAEMON_PRESSURE_IDLE_SECS),
        "daemon.pressureUtilization" => ConfigValue::F64(DEFAULT_DAEMON_PRESSURE_UTILIZATION),
        "daemon.eventReplayCapacity" => ConfigValue::U64(DEFAULT_EVENT_REPLAY_CAPACITY as u64),
        "mcp.maxConcurrentPerSession" => ConfigValue::U64(DEFAULT_MCP_MAX_CONCURRENT_PER_SESSION),
        "service.mode" => ConfigValue::String("embedded".to_string()),
        "sandbox.requireIsolation"
        | "check.againstFrontier"
        | "policy.requireSignedPatches" => ConfigValue::Bool(true),
        "sandbox.maxMemoryBytes" => ConfigValue::U64(DEFAULT_SANDBOX_MAX_MEMORY_BYTES),
        "sandbox.maxProcesses" => ConfigValue::U64(DEFAULT_SANDBOX_MAX_PROCESSES),
        "sandbox.maxCpuSecs" => ConfigValue::U64(DEFAULT_SANDBOX_MAX_CPU_SECS),
        "sandbox.maxOutputBytes" => ConfigValue::U64(DEFAULT_SANDBOX_MAX_OUTPUT_BYTES),
        "sandbox.timeoutSecs" => ConfigValue::U64(DEFAULT_SANDBOX_TIMEOUT_SECS),
        "gitExport.bodyOnlyPolicy" => ConfigValue::String("contract-stubs".to_string()),
        "gitExport.maxBlobBytes" => ConfigValue::U64(DEFAULT_GIT_EXPORT_MAX_BLOB_BYTES),
        "gitExport.oversizedBlobMode" => ConfigValue::String("fail-closed".to_string()),
        "policy.minVerificationTier" => ConfigValue::String("none".to_string()),
        "policy.superpositionEscalationTimeoutSecs" => {
            ConfigValue::U64(DEFAULT_SUPERPOSITION_ESCALATION_TIMEOUT_SECS)
        }
        "policy.superpositionMaxFailedAttempts" => {
            ConfigValue::U64(DEFAULT_SUPERPOSITION_MAX_FAILED_ATTEMPTS)
        }
        _ => ConfigValue::Null,
    }
}

/// Return `true` when `key` looks like a secret, credential, or private-key path that must never be stored in plaintext config.
pub fn is_forbidden_secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("secret")
        || lower.contains("token")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("privatekey")
        || lower.contains("private_key")
        || lower.contains("signingkey")
        || lower.contains("signing_key")
        || lower.contains("keyfile")
        || lower.contains("key_file")
        || lower.contains("certfile")
        || lower.contains("cert_file")
        || lower.contains("apikey")
        || lower.contains("api_key")
        || lower.contains("credential")
}

/// Parse a CLI or environment string into a validated [`ConfigValue`] for `desc`.
pub fn parse_str_value(desc: &SettingDescriptor, raw: &str) -> Result<ConfigValue, String> {
    let trimmed = raw.trim();
    match desc.kind {
        ValueKind::Bool => parse_strict_bool(trimmed)
            .map(ConfigValue::Bool)
            .ok_or_else(|| {
                format!(
                    "Invalid boolean value '{trimmed}' for '{}'. Expected true/false or 1/0.",
                    desc.key
                )
            }),
        ValueKind::U64 { min, max } => {
            let parsed = trimmed.parse::<u64>().map_err(|_| {
                format!(
                    "Invalid integer value '{trimmed}' for '{}'. Expected an unsigned integer in [{min}, {max}].",
                    desc.key
                )
            })?;
            validate_u64_bounds(desc.key, parsed, min, max)?;
            Ok(ConfigValue::U64(parsed))
        }
        ValueKind::ByteSize { min, max } => {
            let parsed = parse_byte_size_str(trimmed).ok_or_else(|| {
                format!(
                    "Invalid byte size '{trimmed}' for '{}'. Expected bytes or suffix like 64MiB, 1GiB, or 512KiB.",
                    desc.key
                )
            })?;
            validate_u64_bounds(desc.key, parsed, min, max)?;
            Ok(ConfigValue::U64(parsed))
        }
        ValueKind::OptionalByteSize { min, max } => {
            if trimmed.is_empty()
                || trimmed.eq_ignore_ascii_case("none")
                || trimmed.eq_ignore_ascii_case("null")
                || trimmed.eq_ignore_ascii_case("unset")
                || trimmed == "0"
            {
                return Ok(ConfigValue::Null);
            }
            let parsed = parse_byte_size_str(trimmed).ok_or_else(|| {
                format!(
                    "Invalid byte size '{trimmed}' for '{}'. Expected a byte size (e.g. 64MiB) or 'null'.",
                    desc.key
                )
            })?;
            validate_u64_bounds(desc.key, parsed, min, max)?;
            Ok(ConfigValue::U64(parsed))
        }
        ValueKind::F64 {
            min_millis,
            max_millis,
        } => {
            let parsed = trimmed.parse::<f64>().map_err(|_| {
                format!(
                    "Invalid number '{trimmed}' for '{}'. Expected a finite number in [{:.2}, {:.2}].",
                    desc.key,
                    min_millis as f64 / 1000.0,
                    max_millis as f64 / 1000.0
                )
            })?;
            validate_f64_bounds(desc.key, parsed, min_millis, max_millis)?;
            Ok(ConfigValue::F64(parsed))
        }
        ValueKind::Enum(allowed) => {
            let lower = trimmed.to_ascii_lowercase();
            if let Some(&canonical) = allowed.iter().find(|&&v| v == lower) {
                Ok(ConfigValue::String(canonical.to_string()))
            } else {
                Err(format!(
                    "Invalid value '{trimmed}' for '{}'. Expected one of: {}.",
                    desc.key,
                    allowed.join(", ")
                ))
            }
        }
        ValueKind::OptionalString => {
            if trimmed.is_empty()
                || trimmed.eq_ignore_ascii_case("null")
                || trimmed.eq_ignore_ascii_case("none")
            {
                return Ok(ConfigValue::Null);
            }
            validate_safe_string_value(desc.key, trimmed)?;
            Ok(ConfigValue::String(trimmed.to_string()))
        }
    }
}

/// Parse a JSON value into a validated [`ConfigValue`] for `desc`.
pub fn parse_json_value(desc: &SettingDescriptor, value: &Value) -> Result<ConfigValue, String> {
    match (desc.kind, value) {
        (ValueKind::Bool, Value::Bool(b)) => Ok(ConfigValue::Bool(*b)),
        (
            ValueKind::Bool
            | ValueKind::U64 { .. }
            | ValueKind::ByteSize { .. }
            | ValueKind::OptionalByteSize { .. }
            | ValueKind::F64 { .. }
            | ValueKind::Enum(_),
            Value::String(s),
        ) => parse_str_value(desc, s),
        (ValueKind::U64 { min, max }, Value::Number(n)) => {
            let parsed = n.as_u64().ok_or_else(|| {
                format!(
                    "Invalid integer value '{n}' for '{}'. Expected an unsigned integer in [{min}, {max}].",
                    desc.key
                )
            })?;
            validate_u64_bounds(desc.key, parsed, min, max)?;
            Ok(ConfigValue::U64(parsed))
        }
        (ValueKind::ByteSize { min, max }, Value::Number(n)) => {
            let parsed = n.as_u64().ok_or_else(|| {
                format!(
                    "Invalid byte size '{n}' for '{}'. Expected non-negative integer bytes or size string.",
                    desc.key
                )
            })?;
            validate_u64_bounds(desc.key, parsed, min, max)?;
            Ok(ConfigValue::U64(parsed))
        }
        (ValueKind::OptionalByteSize { .. } | ValueKind::OptionalString, Value::Null) => {
            Ok(ConfigValue::Null)
        }
        (ValueKind::OptionalByteSize { min, max }, Value::Number(n)) => {
            let parsed = n.as_u64().ok_or_else(|| {
                format!(
                    "Invalid byte size '{n}' for '{}'. Expected non-negative integer bytes, size string, or null.",
                    desc.key
                )
            })?;
            if parsed == 0 {
                return Ok(ConfigValue::Null);
            }
            validate_u64_bounds(desc.key, parsed, min, max)?;
            Ok(ConfigValue::U64(parsed))
        }
        (
            ValueKind::F64 {
                min_millis,
                max_millis,
            },
            Value::Number(n),
        ) => {
            let parsed = n.as_f64().ok_or_else(|| {
                format!("Invalid floating-point number '{n}' for '{}'.", desc.key)
            })?;
            validate_f64_bounds(desc.key, parsed, min_millis, max_millis)?;
            Ok(ConfigValue::F64(parsed))
        }
        (ValueKind::OptionalString, Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Ok(ConfigValue::Null);
            }
            validate_safe_string_value(desc.key, trimmed)?;
            Ok(ConfigValue::String(trimmed.to_string()))
        }
        _ => Err(format!(
            "Invalid JSON type for '{}': expected {}.",
            desc.key,
            desc.kind.label()
        )),
    }
}

/// Strictly parse boolean literals (`true`/`false`, `1`/`0`, `yes`/`no`, `on`/`off`).
pub fn parse_strict_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn validate_u64_bounds(key: &str, val: u64, min: u64, max: u64) -> Result<(), String> {
    if val < min || val > max {
        return Err(format!(
            "Value {val} for '{key}' is out of range [{min}, {max}]."
        ));
    }
    Ok(())
}

fn validate_f64_bounds(key: &str, val: f64, min_millis: u64, max_millis: u64) -> Result<(), String> {
    let min = min_millis as f64 / 1000.0;
    let max = max_millis as f64 / 1000.0;
    if !val.is_finite() || val < min || val > max {
        return Err(format!(
            "Value {val} for '{key}' must be finite and within [{min:.2}, {max:.2}]."
        ));
    }
    Ok(())
}

fn validate_safe_string_value(key: &str, raw: &str) -> Result<(), String> {
    if raw.len() > 256 {
        return Err(format!("Value for '{key}' exceeds maximum length of 256 characters."));
    }
    if raw.bytes().any(|b| b.is_ascii_control()) {
        return Err(format!(
            "Value for '{key}' must not contain control characters."
        ));
    }
    if looks_like_restricted_path(raw) {
        return Err(format!(
            "Value for '{key}' references a restricted path and is rejected."
        ));
    }
    if redact_secret_patterns(raw) != raw {
        return Err(format!(
            "Value for '{key}' appears to contain a secret or credential and is rejected. Store secrets via 'ket secret' instead."
        ));
    }
    Ok(())
}

/// Return `true` when `text` looks like a sensitive or restricted filesystem path.
pub fn looks_like_restricted_path(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let normalized = lower.replace('\\', "/");
    normalized.contains("/.ket/")
        || normalized.starts_with(".ket/")
        || normalized.contains("/.ket-private-lens/")
        || normalized.starts_with(".ket-private-lens/")
        || normalized.contains("/.ssh/")
        || normalized.contains("/etc/ket/")
        || normalized.contains("programdata/ket/")
        || normalized.contains("identities/")
        || std::path::Path::new(&normalized)
            .extension()
            .is_some_and(|ext| {
                ext.eq_ignore_ascii_case("key")
                    || ext.eq_ignore_ascii_case("pem")
                    || ext.eq_ignore_ascii_case("p12")
                    || ext.eq_ignore_ascii_case("pfx")
            })
        || normalized.contains("private_key")
        || normalized.contains("signing_key")
        || normalized.contains("/home/")
        || normalized.contains("/users/")
        || normalized.contains("/root/")
        || normalized.starts_with("c:/users/")
        || normalized.contains("../")
}

/// Sanitize a string for safe display in CLI, MCP, and HTTP configuration reports.
pub fn sanitize_display_string(raw: &str) -> String {
    let secret_scrubbed = redact_secret_patterns(raw);
    if looks_like_restricted_path(&secret_scrubbed) {
        return REDACTED_RESTRICTED_PATH_MARKER.to_string();
    }
    if secret_scrubbed.contains(REDACTED_SECRET_MARKER) {
        return REDACTED_SECRET_MARKER.to_string();
    }
    secret_scrubbed
}

/// Sanitize a [`ConfigValue`] so secrets and restricted paths can never leak in outputs.
pub fn sanitize_config_value(val: &ConfigValue) -> ConfigValue {
    match val {
        ConfigValue::String(s) => ConfigValue::String(sanitize_display_string(s)),
        other => other.clone(),
    }
}

/// Sanitize a diagnostic message, redacting any secret patterns or restricted host paths.
pub fn sanitize_diagnostic_message(msg: &str) -> String {
    let scrubbed = redact_secret_patterns(msg);
    let mut words = Vec::new();
    for token in scrubbed.split_whitespace() {
        let trimmed = token.trim_matches(|c: char| matches!(c, '\'' | '"' | '(' | ')' | ',' | ';' | '.'));
        if looks_like_restricted_path(trimmed) {
            words.push(token.replace(trimmed, REDACTED_RESTRICTED_PATH_MARKER));
        } else {
            words.push(token.to_string());
        }
    }
    words.join(" ")
}

/// Return the ordinal rank of a monotonic enum value (higher rank = stricter).
pub(super) fn monotonic_enum_rank(desc: &SettingDescriptor, value: &str) -> Option<usize> {
    match desc.kind {
        ValueKind::Enum(allowed) => allowed.iter().position(|&v| v == value),
        _ => None,
    }
}
