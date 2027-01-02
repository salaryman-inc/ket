//! Canonical decision provenance (`--explain` / MCP `explain`) and verbose operational
//! diagnostics (`-v`, `-vv` / MCP `verbose`, `verbosity`, `diagnostics`) types, redaction,
//! and human formatters (`#428`).

use crate::redaction::RedactionRegistry;
use crate::telemetry::PhaseTimings;
use crate::types::{
    CheckDeterminismClass, EvidenceDecision, EvidenceOutcome, EvidenceReason, SandboxTelemetry,
    VerificationEvidenceSummary,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Schema version for structured decision explanations and verbose diagnostics.
pub const EXPLAIN_SCHEMA_VERSION: u32 = 1;

/// Replacement marker inserted when a dependency hop crosses outside the caller's permitted scope.
pub const REDACTED_RESTRICTED_DEPENDENCY_MARKER: &str = "<REDACTED:restricted_dependency>";

/// Replacement marker inserted when an absolute host filesystem path is scrubbed from diagnostics.
pub const REDACTED_HOST_PATH_MARKER: &str = "<REDACTED:host_path>";

/// Replacement marker inserted when a foreign or restricted actor identity is scrubbed.
pub const REDACTED_IDENTITY_MARKER: &str = "<REDACTED:identity>";

/// Maximum changed nodes included in a single [`DecisionExplanation`].
pub const MAX_EXPLAIN_CHANGED_NODES: usize = 64;

/// Maximum affected reverse-dependency nodes included in a single [`DecisionExplanation`].
pub const MAX_EXPLAIN_AFFECTED_NODES: usize = 64;

/// Maximum test selection provenance records included in a single [`DecisionExplanation`].
pub const MAX_EXPLAIN_TEST_SELECTIONS: usize = 64;

/// Maximum provenance hops kept in a single dependency path.
pub const MAX_EXPLAIN_PATH_HOPS: usize = 8;

/// Maximum dependency paths kept per test selection record.
pub const MAX_EXPLAIN_PATHS_PER_TEST: usize = 4;

/// Maximum conflict scope items included in a single [`DecisionExplanation`].
pub const MAX_EXPLAIN_CONFLICTS: usize = 32;

/// Maximum remediation hints included in a single [`DecisionExplanation`].
pub const MAX_EXPLAIN_REMEDIATION: usize = 16;

/// Maximum uncertainty records included in a single [`DecisionExplanation`].
pub const MAX_EXPLAIN_UNCERTAINTIES: usize = 32;

/// Maximum per-check evidence decisions included in [`EvidenceExplanation`] or [`DeepDiagnostics`].
pub const MAX_EXPLAIN_EVIDENCE_DECISIONS: usize = 64;

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false_bool(v: &bool) -> bool {
    !*v
}

/// Opt-in verbosity and explanation controls shared across CLI, MCP, and per-user service IPC.
///
/// When [`Self::is_disabled`] is `true` (the default), callers must skip expensive provenance
/// path reconstruction, trace formatting, and scoped service diagnostic lookups.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticOptions {
    /// `0` = normal concise output, `1` = `-v`/`--verbose`, `2+` = `-vv` diagnostics.
    #[serde(default)]
    pub verbosity: u8,
    /// When `true` (`--explain` or MCP `explain: true`), collect and emit decision provenance.
    #[serde(default)]
    pub explain: bool,
}

impl DiagnosticOptions {
    /// Construct options with explicit verbosity count and explain flag.
    pub const fn new(verbosity: u8, explain: bool) -> Self {
        Self { verbosity, explain }
    }

    /// Returns `true` when neither verbose diagnostics nor decision explanations were requested.
    pub const fn is_disabled(self) -> bool {
        self.verbosity == 0 && !self.explain
    }

    /// Returns `true` when execution details and timings (`-v` / `verbose`) were requested.
    pub const fn wants_verbose(self) -> bool {
        self.verbosity >= 1
    }

    /// Returns `true` when deep operational diagnostics (`-vv` / `diagnostic`) were requested.
    pub const fn wants_deep_diagnostics(self) -> bool {
        self.verbosity >= 2
    }

    /// Returns `true` when semantic decision provenance (`--explain`) was requested.
    pub const fn wants_explain(self) -> bool {
        self.explain
    }

    /// Canonical level label for serialized diagnostics payloads.
    pub const fn level_label(self) -> &'static str {
        if self.verbosity >= 2 {
            "diagnostic"
        } else if self.verbosity == 1 {
            "verbose"
        } else {
            "normal"
        }
    }

    /// Parse optional MCP tool arguments (`explain`, `verbose`, `diagnostics`, `verbosity`).
    ///
    /// Returns [`Self::default`] with zero allocations when none of the diagnostic fields are set.
    pub fn from_mcp_args(args: &Value) -> Result<Self, String> {
        let Some(obj) = args.as_object() else {
            return Ok(Self::default());
        };
        let explain = match obj.get("explain") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err("`explain` must be a boolean".to_owned()),
        };
        let mut verbosity = 0u8;
        match obj.get("verbose") {
            None | Some(Value::Null | Value::Bool(false)) => {}
            Some(Value::Bool(true)) => verbosity = verbosity.max(1),
            Some(Value::Number(n)) => {
                let raw = n
                    .as_u64()
                    .ok_or_else(|| "`verbose` must be a boolean or integer in 0..=2".to_owned())?;
                if raw > 2 {
                    return Err("`verbose` integer level must be in 0..=2".to_owned());
                }
                verbosity = verbosity.max(raw as u8);
            }
            Some(_) => return Err("`verbose` must be a boolean or integer in 0..=2".to_owned()),
        }
        match obj.get("diagnostics") {
            None | Some(Value::Null | Value::Bool(false)) => {}
            Some(Value::Bool(true)) => verbosity = verbosity.max(2),
            Some(_) => return Err("`diagnostics` must be a boolean".to_owned()),
        }
        match obj.get("verbosity") {
            None | Some(Value::Null) => {}
            Some(Value::String(raw)) => match raw.trim().to_ascii_lowercase().as_str() {
                "normal" | "concise" | "" => {}
                "verbose" | "v" => verbosity = verbosity.max(1),
                "diagnostic" | "diagnostics" | "debug" | "vv" => verbosity = verbosity.max(2),
                other => {
                    return Err(format!(
                        "Invalid `verbosity` '{other}': expected 'normal', 'verbose', or 'diagnostic'"
                    ));
                }
            },
            Some(_) => {
                return Err(
                    "`verbosity` must be a string ('normal', 'verbose', or 'diagnostic')"
                        .to_owned(),
                );
            }
        }
        Ok(Self { verbosity, explain })
    }
}

/// High-level semantic decision classification explaining why an operation ran, succeeded,
/// skipped, reused work, or was blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionOutcome {
    Ran,
    Verified,
    Landed,
    Resolved,
    Reverted,
    Synced,
    Reused,
    Skipped,
    NoOp,
    BlockedConflict,
    BlockedVerification,
    BlockedPolicy,
    BlockedStaleState,
    BlockedResourceLimit,
    BlockedMissingDependency,
    Failed,
}

/// Semantic node changed or targeted by an operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExplainedNode {
    pub node_id: String,
    pub symbol: String,
    pub module: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    pub change_kind: String,
}

/// Reverse-dependency node affected by one or more changed nodes, with shortest graph path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AffectedNodeProvenance {
    pub node_id: String,
    pub symbol: String,
    pub module: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    pub distance: usize,
    pub caused_by_node_id: String,
    pub caused_by_symbol: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub via_path: Vec<String>,
}

/// Execution disposition of a witness or test suite in [`TestSelectionProvenance`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestSelectionStatus {
    Selected,
    Skipped,
    Reused,
    ExecutedPassed,
    ExecutedFailed,
}

/// Provenance reason explaining why a witness or test suite was selected or skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestSelectionReason {
    DirectTarget,
    ReverseDependencyPath,
    GlobalWitness,
    ExplicitRequest,
    ModuleOrFileScope,
    TypecheckOnlySkipped,
    TestsOnlySkipped,
    NoChangedNodesSkipped,
    OutsideAffectedConeSkipped,
    RunnerMissing,
    UncertainScope,
}

/// Witness or project test suite selection path provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestSelectionProvenance {
    pub witness_id: String,
    pub kind: String,
    pub status: TestSelectionStatus,
    pub reason: TestSelectionReason,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_outcome: Option<EvidenceOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_reason: Option<EvidenceReason>,
}

/// Explained per-check reuse, recomputation, or invalidation decision derived from `#402`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceDecisionExplanation {
    pub check_id: String,
    pub class: CheckDeterminismClass,
    pub outcome: EvidenceOutcome,
    pub reason: EvidenceReason,
    pub actual_executed: bool,
    pub explanation: String,
    #[serde(default, skip_serializing_if = "is_false_bool")]
    pub uncertain: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Aggregate verification evidence reuse and invalidation explanation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceExplanation {
    pub checks_executed: u32,
    pub checks_reused: u32,
    pub checks_bypassed: u32,
    pub tampered_or_corrupt_rejected: u32,
    pub cache_hits: u32,
    pub cache_misses: u32,
    #[serde(default, skip_serializing_if = "is_false_bool")]
    pub fresh_bypass: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_job_coalesced: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decisions: Vec<EvidenceDecisionExplanation>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub omitted_decisions: usize,
}

/// Human-readable factual description of a `#402` [`EvidenceReason`].
pub const fn evidence_reason_human(reason: EvidenceReason) -> &'static str {
    match reason {
        EvidenceReason::CacheHitFull => "Reused verified evidence matching full graph, tool, policy, and environment digests.",
        EvidenceReason::CacheHitDirtyCone => "Reused verified evidence matching the exact affected dependency cone.",
        EvidenceReason::CacheHitNegative => "Reused verified negative cache result for unchanged failing inputs.",
        EvidenceReason::CacheMiss => "No valid prior evidence existed for these inputs; executed check.",
        EvidenceReason::FreshBypass => "Bypassed cached evidence because --fresh / fresh: true was requested.",
        EvidenceReason::CacheDisabled => "Verification evidence cache is disabled by configuration.",
        EvidenceReason::TamperedOrCorrupt => "Rejected tampered or corrupt cached evidence and recomputed.",
        EvidenceReason::ExpiredTtl => "Prior cached evidence exceeded its TTL and was recomputed.",
        EvidenceReason::PolicyChanged => "Verification, track, or sandbox policy changed since prior evidence was recorded.",
        EvidenceReason::ToolChanged => "Compiler, adapter, or test runner fingerprint changed; recomputed.",
        EvidenceReason::EnvironmentChanged => "Relevant dependency or environment fingerprint changed; recomputed.",
        EvidenceReason::NonDeterministicCheck => "Check is classified as non-deterministic and was not reused.",
        EvidenceReason::PolicyDisallowsNonDeterministicReuse => "Policy forbids reusing non-deterministic check results.",
        EvidenceReason::MutableExternalInput => "Check depends on mutable external inputs whose freshness is uncertain; recomputed.",
        EvidenceReason::UnknownInput => "One or more required tool or external inputs could not be fingerprinted with certainty; recomputed conservatively.",
        EvidenceReason::GeneratedOrNativeDependencyChanged => "Generated file or native dependency input changed; recomputed.",
        EvidenceReason::ConfidentialOrSecretBypass => "Evidence cache bypassed to avoid persisting confidential or secret-scoped inputs.",
        EvidenceReason::LocalCacheNotHostedAttestation => "Local cached evidence cannot satisfy hosted external attestation requirements.",
        EvidenceReason::ExternalAttestationValid => "Accepted current trusted external attestation matching candidate and environment digests.",
        EvidenceReason::ExternalAttestationRevokedOrUntrusted => "Rejected revoked, expired, or untrusted external attestation.",
    }
}

/// Returns `true` when `reason` reflects uncertainty about input stability or determinism.
pub const fn evidence_reason_is_uncertain(reason: EvidenceReason) -> bool {
    matches!(
        reason,
        EvidenceReason::UnknownInput
            | EvidenceReason::NonDeterministicCheck
            | EvidenceReason::MutableExternalInput
    )
}

impl EvidenceExplanation {
    /// Construct an [`EvidenceExplanation`] directly from real `#402` evidence counters and decisions.
    pub fn from_summary(
        summary: &VerificationEvidenceSummary,
        cache_hits: u32,
        cache_misses: u32,
        fresh_bypass: bool,
    ) -> Self {
        let mut decisions = Vec::new();
        let mut omitted = summary.omitted_decisions;
        for d in &summary.decisions {
            if decisions.len() < MAX_EXPLAIN_EVIDENCE_DECISIONS {
                decisions.push(EvidenceDecisionExplanation {
                    check_id: d.check_id.clone(),
                    class: d.class,
                    outcome: d.outcome,
                    reason: d.reason,
                    actual_executed: d.actual_executed,
                    explanation: evidence_reason_human(d.reason).to_owned(),
                    uncertain: evidence_reason_is_uncertain(d.reason),
                    detail: d.detail.clone(),
                });
            } else {
                omitted = omitted.saturating_add(1);
            }
        }
        Self {
            checks_executed: summary.checks_executed,
            checks_reused: summary.checks_reused,
            checks_bypassed: summary.checks_bypassed,
            tampered_or_corrupt_rejected: summary.tampered_or_corrupt_rejected,
            cache_hits,
            cache_misses,
            fresh_bypass,
            shared_job_coalesced: None,
            decisions,
            omitted_decisions: omitted,
        }
    }
}

/// Redacted conflict, policy, or contention scope record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConflictScopeItem {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub caused_by_patches: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalated: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assumption_source: Option<String>,
}

/// Real observed and configured resource constraints (sandbox, isolation, limits, service pressure).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceConstraintsExplanation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_enforced: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_backend: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_isolated: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filesystem_isolated: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_limited: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsafe_unsandboxed: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sandbox_violations: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_pressure_level: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_workers: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_limit: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queued_jobs: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl ResourceConstraintsExplanation {
    /// Populate resource constraints from observed [`SandboxTelemetry`].
    pub fn from_sandbox(sb: &SandboxTelemetry) -> Self {
        let mut notes = Vec::new();
        if let Some(ref detail) = sb.detail {
            let trimmed = detail.trim();
            if !trimmed.is_empty() {
                notes.push(trimmed.to_owned());
            }
        }
        let sandbox_violations = sb
            .violations
            .iter()
            .filter_map(|v| {
                serde_json::to_value(v)
                    .ok()
                    .and_then(|val| val.as_str().map(str::to_owned))
            })
            .collect();
        Self {
            sandbox_enforced: Some(sb.enforced),
            sandbox_backend: Some(sb.backend.clone()),
            network_isolated: Some(sb.network_isolated),
            filesystem_isolated: Some(sb.filesystem_isolated),
            resource_limited: Some(sb.resource_limited),
            unsafe_unsandboxed: Some(sb.unsafe_unsandboxed),
            sandbox_violations,
            service_pressure_level: None,
            active_workers: None,
            worker_limit: None,
            queued_jobs: None,
            notes,
        }
    }

    /// Returns `true` when no resource constraint fields are populated.
    pub const fn is_empty(&self) -> bool {
        self.sandbox_enforced.is_none()
            && self.sandbox_backend.is_none()
            && self.network_isolated.is_none()
            && self.filesystem_isolated.is_none()
            && self.resource_limited.is_none()
            && self.unsafe_unsandboxed.is_none()
            && self.sandbox_violations.is_empty()
            && self.service_pressure_level.is_none()
            && self.active_workers.is_none()
            && self.worker_limit.is_none()
            && self.queued_jobs.is_none()
            && self.notes.is_empty()
    }
}

/// Explicit uncertainty marker emitted whenever a cause, dependency, or input cannot be
/// established with certainty (rather than inventing a cause).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecisionUncertainty {
    pub code: String,
    pub scope: String,
    pub reason: String,
    pub impact: String,
}

/// Structured decision provenance emitted when `--explain` or MCP `explain: true` is requested.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecisionExplanation {
    pub schema_version: u32,
    pub operation: String,
    pub outcome: DecisionOutcome,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_nodes: Vec<ExplainedNode>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub omitted_changed_nodes: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub affected_nodes: Vec<AffectedNodeProvenance>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub omitted_affected_nodes: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub test_selection: Vec<TestSelectionProvenance>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub omitted_test_selections: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reuse_and_invalidation: Option<EvidenceExplanation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflict_scope: Vec<ConflictScopeItem>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub omitted_conflicts: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_constraints: Option<ResourceConstraintsExplanation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remediation: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uncertainties: Vec<DecisionUncertainty>,
    #[serde(default, skip_serializing_if = "is_false_bool")]
    pub restricted_scope_applied: bool,
}

impl DecisionExplanation {
    /// Construct a new empty explanation skeleton for `operation` and `outcome`.
    pub fn new(
        operation: impl Into<String>,
        outcome: DecisionOutcome,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: EXPLAIN_SCHEMA_VERSION,
            operation: operation.into(),
            outcome,
            summary: summary.into(),
            changed_nodes: Vec::new(),
            omitted_changed_nodes: 0,
            affected_nodes: Vec::new(),
            omitted_affected_nodes: 0,
            test_selection: Vec::new(),
            omitted_test_selections: 0,
            reuse_and_invalidation: None,
            conflict_scope: Vec::new(),
            omitted_conflicts: 0,
            resource_constraints: None,
            remediation: Vec::new(),
            uncertainties: Vec::new(),
            restricted_scope_applied: false,
        }
    }

    /// Push a bounded unique remediation step.
    pub fn push_remediation(&mut self, step: impl Into<String>) {
        let step = step.into();
        let trimmed = step.trim();
        if trimmed.is_empty()
            || self.remediation.len() >= MAX_EXPLAIN_REMEDIATION
            || self.remediation.iter().any(|existing| existing == trimmed)
        {
            return;
        }
        self.remediation.push(trimmed.to_owned());
    }

    /// Push a bounded unique uncertainty marker.
    pub fn push_uncertainty(&mut self, item: DecisionUncertainty) {
        if self.uncertainties.len() >= MAX_EXPLAIN_UNCERTAINTIES {
            return;
        }
        if self
            .uncertainties
            .iter()
            .any(|u| u.code == item.code && u.scope == item.scope)
        {
            return;
        }
        self.uncertainties.push(item);
    }

    /// Redact secrets, bearer/URL tokens, opaque scope identifiers, and absolute host paths
    /// across every text field in this explanation.
    pub fn redact(&mut self, registry: &RedactionRegistry) {
        self.summary = redact_diagnostic_string(registry, &self.summary);
        for node in &mut self.changed_nodes {
            node.node_id = redact_diagnostic_string(registry, &node.node_id);
            node.symbol = redact_diagnostic_string(registry, &node.symbol);
            node.module = redact_diagnostic_string(registry, &node.module);
            if let Some(ref mut fp) = node.file_path {
                *fp = redact_diagnostic_string(registry, fp);
            }
        }
        for node in &mut self.affected_nodes {
            node.node_id = redact_diagnostic_string(registry, &node.node_id);
            node.symbol = redact_diagnostic_string(registry, &node.symbol);
            node.module = redact_diagnostic_string(registry, &node.module);
            node.caused_by_node_id = redact_diagnostic_string(registry, &node.caused_by_node_id);
            node.caused_by_symbol = redact_diagnostic_string(registry, &node.caused_by_symbol);
            if let Some(ref mut fp) = node.file_path {
                *fp = redact_diagnostic_string(registry, fp);
            }
            for hop in &mut node.via_path {
                *hop = redact_diagnostic_string(registry, hop);
            }
        }
        for ts in &mut self.test_selection {
            ts.witness_id = redact_diagnostic_string(registry, &ts.witness_id);
            for path in &mut ts.paths {
                for hop in path {
                    *hop = redact_diagnostic_string(registry, hop);
                }
            }
        }
        if let Some(ref mut ev) = self.reuse_and_invalidation {
            for d in &mut ev.decisions {
                d.check_id = redact_diagnostic_string(registry, &d.check_id);
                d.explanation = redact_diagnostic_string(registry, &d.explanation);
                if let Some(ref mut detail) = d.detail {
                    *detail = redact_diagnostic_string(registry, detail);
                }
            }
        }
        for conflict in &mut self.conflict_scope {
            if let Some(ref mut nid) = conflict.node_id {
                *nid = redact_diagnostic_string(registry, nid);
            }
            if let Some(ref mut sym) = conflict.symbol {
                *sym = redact_diagnostic_string(registry, sym);
            }
            if let Some(ref mut fp) = conflict.file_path {
                *fp = redact_diagnostic_string(registry, fp);
            }
            conflict.reason = redact_diagnostic_string(registry, &conflict.reason);
            for pid in &mut conflict.caused_by_patches {
                *pid = redact_diagnostic_string(registry, pid);
            }
            if let Some(ref mut owner) = conflict.resolution_owner {
                *owner = redact_diagnostic_string(registry, owner);
            }
        }
        if let Some(ref mut rc) = self.resource_constraints {
            if let Some(ref mut backend) = rc.sandbox_backend {
                *backend = redact_diagnostic_string(registry, backend);
            }
            for note in &mut rc.notes {
                *note = redact_diagnostic_string(registry, note);
            }
        }
        for step in &mut self.remediation {
            *step = redact_diagnostic_string(registry, step);
        }
        for u in &mut self.uncertainties {
            u.scope = redact_diagnostic_string(registry, &u.scope);
            u.reason = redact_diagnostic_string(registry, &u.reason);
            u.impact = redact_diagnostic_string(registry, &u.impact);
        }
    }
}

/// Phase execution timing breakdown reported under `-v` / `--verbose` and `-vv`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionTimings {
    pub total_ms: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepare_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projection_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typecheck_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witnesses_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_total_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub solve_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_breakdown: Option<crate::RunnerTimingBreakdown>,
}

/// Verification cache & evidence reuse summary reported under `-v` and `-vv`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CacheDiagnosticsSummary {
    pub hits: u32,
    pub misses: u32,
    pub checks_executed: u32,
    pub checks_reused: u32,
    pub checks_bypassed: u32,
    pub tampered_or_corrupt_rejected: u32,
    #[serde(default, skip_serializing_if = "is_false_bool")]
    pub fresh_bypass: bool,
}

/// Workspace state snapshot reported under `-vv` / `verbosity: "diagnostic"`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceDiagnosticsState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frontier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_base: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clean: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_merkle_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_track: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_scope: Option<String>,
    #[serde(default, skip_serializing_if = "is_false_bool")]
    pub restricted_scope_applied: bool,
}

/// Deep diagnostic payload populated ONLY under `-vv` / MCP `verbosity: "diagnostic"` / `diagnostics: true`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeepDiagnostics {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<SandboxTelemetry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_decisions: Vec<EvidenceDecision>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub omitted_evidence_decisions: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_diagnostics: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_state: Option<WorkspaceDiagnosticsState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase_timings: Option<PhaseTimings>,
    #[serde(default)]
    pub redaction_applied: bool,
}

/// Structured verbose execution details (`-v`) and deep diagnostics (`-vv`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerboseDiagnostics {
    pub schema_version: u32,
    pub level: String,
    pub operation: String,
    pub execution_mode: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backend_notes: Vec<String>,
    pub timings: ExecutionTimings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_summary: Option<CacheDiagnosticsSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deep: Option<DeepDiagnostics>,
}

impl VerboseDiagnostics {
    /// Construct a new verbose diagnostics container for `operation`, `options`, and `execution_mode`.
    pub fn new(
        operation: impl Into<String>,
        options: DiagnosticOptions,
        execution_mode: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: EXPLAIN_SCHEMA_VERSION,
            level: options.level_label().to_owned(),
            operation: operation.into(),
            execution_mode: execution_mode.into(),
            backend_notes: Vec::new(),
            timings: ExecutionTimings::default(),
            cache_summary: None,
            deep: options.wants_deep_diagnostics().then(|| DeepDiagnostics {
                redaction_applied: true,
                ..DeepDiagnostics::default()
            }),
        }
    }

    /// Redact secrets, bearer/URL tokens, opaque identifiers, and absolute host paths.
    pub fn redact(&mut self, registry: &RedactionRegistry) {
        self.operation = redact_diagnostic_string(registry, &self.operation);
        self.execution_mode = redact_diagnostic_string(registry, &self.execution_mode);
        for note in &mut self.backend_notes {
            *note = redact_diagnostic_string(registry, note);
        }
        if let Some(ref mut rb) = self.timings.runner_breakdown {
            redact_runner_timing_breakdown(registry, rb);
        }
        if let Some(ref mut deep) = self.deep {
            if let Some(ref mut sb) = deep.sandbox {
                sb.backend = redact_diagnostic_string(registry, &sb.backend);
                if let Some(ref mut detail) = sb.detail {
                    *detail = redact_diagnostic_string(registry, detail);
                }
            }
            for d in &mut deep.evidence_decisions {
                d.check_id = redact_diagnostic_string(registry, &d.check_id);
                if let Some(ref mut detail) = d.detail {
                    *detail = redact_diagnostic_string(registry, detail);
                }
            }
            if let Some(ref mut svc) = deep.service_diagnostics {
                redact_diagnostic_json(registry, svc);
            }
            if let Some(ref mut ws_state) = deep.workspace_state {
                if let Some(ref mut track) = ws_state.target_track {
                    *track = redact_diagnostic_string(registry, track);
                }
                if let Some(ref mut scope) = ws_state.actor_scope {
                    *scope = redact_diagnostic_string(registry, scope);
                }
            }
            deep.redaction_applied = true;
        }
    }
}

/// Redact any sensitive tokens or host paths inside a [`crate::RunnerTimingBreakdown`].
pub fn redact_runner_timing_breakdown(
    registry: &RedactionRegistry,
    breakdown: &mut crate::RunnerTimingBreakdown,
) {
    let redact_phase = |phase: &mut crate::PhaseMeasurement| {
        if let crate::PhaseMeasurement::Unavailable { reason } = phase {
            *reason = redact_diagnostic_string(registry, reason);
        }
    };
    redact_phase(&mut breakdown.selection);
    redact_phase(&mut breakdown.runner_startup);
    redact_phase(&mut breakdown.discovery);
    redact_phase(&mut breakdown.compilation);
    redact_phase(&mut breakdown.test_execution);
    redact_phase(&mut breakdown.result_processing);
    for runner in &mut breakdown.runners {
        runner.runner_id = redact_diagnostic_string(registry, &runner.runner_id);
        runner.plugin_version = redact_diagnostic_string(registry, &runner.plugin_version);
        runner.execution_mode = redact_diagnostic_string(registry, &runner.execution_mode);
        redact_phase(&mut runner.selection);
        redact_phase(&mut runner.runner_startup);
        redact_phase(&mut runner.discovery);
        redact_phase(&mut runner.compilation);
        redact_phase(&mut runner.test_execution);
        redact_phase(&mut runner.result_processing);
    }
}

/// Scrub absolute host filesystem paths while preserving workspace-relative paths.
pub fn sanitize_host_paths(input: &str) -> String {
    if !input.contains('/') && !input.contains('\\') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        if let Some((prefix_end, end)) = match_absolute_host_path(input, i) {
            let segment = &input[i..end];
            if let Some(rel) = strip_temp_sources_prefix(segment) {
                out.push_str(rel);
            } else if prefix_end > i {
                out.push_str(REDACTED_HOST_PATH_MARKER);
            } else {
                out.push_str(segment);
            }
            i = end;
            continue;
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn strip_temp_sources_prefix(segment: &str) -> Option<&str> {
    for marker in ["/sources/", "\\sources\\"] {
        if let Some(pos) = segment.find(marker) {
            let prefix = &segment[..pos];
            if prefix.contains(".tmp")
                || prefix.contains("/tmp/")
                || prefix.contains("/var/tmp/")
                || prefix.contains("/var/folders/")
                || prefix.contains("ket-")
            {
                return Some(&segment[pos + marker.len()..]);
            }
        }
    }
    None
}

const fn is_path_boundary(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'"' | b'\'' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b',' | b';' | b'<' | b'>' | b'='
        )
}

fn match_absolute_host_path(input: &str, start: usize) -> Option<(usize, usize)> {
    let bytes = input.as_bytes();
    if start > 0 && !is_path_boundary(bytes[start - 1]) {
        return None;
    }
    let rest = &input[start..];
    let prefix_len = if rest.starts_with('/') && rest.len() > 1 && !is_path_boundary(bytes[start + 1]) {
        1
    } else if rest.starts_with(r"\\") {
        2
    } else if bytes.len() >= start + 3
        && bytes[start].is_ascii_alphabetic()
        && bytes[start + 1] == b':'
        && matches!(bytes[start + 2], b'\\' | b'/')
    {
        3
    } else {
        return None;
    };
    let quote = start.checked_sub(1).map(|i| bytes[i]).filter(|b| matches!(b, b'"' | b'\''));
    let mut end = start + prefix_len;
    while end < bytes.len() && !quote.map_or_else(|| is_path_boundary(bytes[end]), |q| bytes[end] == q) {
        end += 1;
    }
    Some((start + prefix_len, end))
}

/// Apply central secret/opaque redaction plus host-path scrubbing to a diagnostic string.
pub fn redact_diagnostic_string(registry: &RedactionRegistry, text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let stage1 = registry.redact_text(text);
    sanitize_host_paths(&stage1)
}

/// Recursively apply central secret/opaque redaction plus host-path scrubbing to JSON diagnostics.
pub fn redact_diagnostic_json(registry: &RedactionRegistry, value: &mut Value) {
    registry.redact_json_value(value);
    sanitize_host_paths_in_json(value);
}

fn sanitize_host_paths_in_json(value: &mut Value) {
    match value {
        Value::String(s) => *s = sanitize_host_paths(s),
        Value::Array(items) => {
            for item in items {
                sanitize_host_paths_in_json(item);
            }
        }
        Value::Object(map) => {
            let entries: Vec<(String, Value)> = std::mem::take(map).into_iter().collect();
            for (k, mut v) in entries {
                sanitize_host_paths_in_json(&mut v);
                map.insert(sanitize_host_paths(&k), v);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Format a [`DecisionExplanation`] as concise, structured human-readable lines.
pub fn format_explanation_human(exp: &DecisionExplanation) -> String {
    let mut out = String::new();
    let outcome = serde_json::to_value(exp.outcome)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".to_owned());
    let _ = writeln!(out, "Explanation ({}, outcome={outcome}):", exp.operation);
    let _ = writeln!(out, "  summary: {}", exp.summary);

    if !exp.changed_nodes.is_empty() || exp.omitted_changed_nodes > 0 {
        let _ = writeln!(
            out,
            "  changed nodes ({}{}):",
            exp.changed_nodes.len(),
            if exp.omitted_changed_nodes > 0 {
                format!(" +{} omitted", exp.omitted_changed_nodes)
            } else {
                String::new()
            }
        );
        for n in &exp.changed_nodes {
            let file_suffix = n
                .file_path
                .as_deref()
                .map_or_else(String::new, |fp| format!(" [{fp}]"));
            let _ = writeln!(out, "    - {} ({}) {}{file_suffix}", n.symbol, n.node_id, n.change_kind);
        }
    }

    if !exp.affected_nodes.is_empty() || exp.omitted_affected_nodes > 0 {
        let _ = writeln!(
            out,
            "  affected nodes ({}{}):",
            exp.affected_nodes.len(),
            if exp.omitted_affected_nodes > 0 {
                format!(" +{} omitted", exp.omitted_affected_nodes)
            } else {
                String::new()
            }
        );
        for n in &exp.affected_nodes {
            let path_text = if n.via_path.is_empty() {
                format!("{} -> {}", n.caused_by_symbol, n.symbol)
            } else {
                n.via_path.join(" -> ")
            };
            let _ = writeln!(out, "    - {} (depth {}): {path_text}", n.symbol, n.distance);
        }
    }

    if !exp.test_selection.is_empty() || exp.omitted_test_selections > 0 {
        let _ = writeln!(
            out,
            "  test selection ({}{}):",
            exp.test_selection.len(),
            if exp.omitted_test_selections > 0 {
                format!(" +{} omitted", exp.omitted_test_selections)
            } else {
                String::new()
            }
        );
        for ts in &exp.test_selection {
            let status = serde_json::to_value(ts.status)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_else(|| "selected".to_owned());
            let reason = serde_json::to_value(ts.reason)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_else(|| "unknown".to_owned());
            let ev_tag = match (ts.evidence_outcome, ts.evidence_reason) {
                (Some(o), Some(r)) => {
                    let o_str = serde_json::to_value(o)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default();
                    let r_str = serde_json::to_value(r)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default();
                    format!(" [evidence: {o_str}/{r_str}]")
                }
                _ => String::new(),
            };
            let _ = writeln!(
                out,
                "    - {} [{}] status={status} reason={reason}{ev_tag}",
                ts.witness_id, ts.kind
            );
            for path in &ts.paths {
                if !path.is_empty() {
                    let _ = writeln!(out, "      path: {}", path.join(" -> "));
                }
            }
        }
    }

    if let Some(ref ev) = exp.reuse_and_invalidation {
        let _ = writeln!(
            out,
            "  evidence: executed={}, reused={}, bypassed={}, cache_hits={}, cache_misses={}, fresh={}",
            ev.checks_executed,
            ev.checks_reused,
            ev.checks_bypassed,
            ev.cache_hits,
            ev.cache_misses,
            ev.fresh_bypass
        );
        for d in &ev.decisions {
            let outcome_s = serde_json::to_value(d.outcome)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default();
            let reason_s = serde_json::to_value(d.reason)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default();
            let unc = if d.uncertain { " [uncertain]" } else { "" };
            let _ = writeln!(
                out,
                "    - {}: {outcome_s} ({reason_s}){unc} — {}",
                d.check_id, d.explanation
            );
        }
        if ev.omitted_decisions > 0 {
            let _ = writeln!(out, "    ... (+{} more evidence decisions)", ev.omitted_decisions);
        }
    }

    if !exp.conflict_scope.is_empty() || exp.omitted_conflicts > 0 {
        let _ = writeln!(
            out,
            "  conflict scope ({}{}):",
            exp.conflict_scope.len(),
            if exp.omitted_conflicts > 0 {
                format!(" +{} omitted", exp.omitted_conflicts)
            } else {
                String::new()
            }
        );
        for c in &exp.conflict_scope {
            let target = c
                .symbol
                .as_deref()
                .or(c.node_id.as_deref())
                .unwrap_or("workspace");
            let _ = writeln!(out, "    - {} on {target}: {}", c.kind, c.reason);
        }
    }

    if let Some(ref rc) = exp.resource_constraints {
        if !rc.is_empty() {
            let mut parts = Vec::new();
            if let Some(enforced) = rc.sandbox_enforced {
                parts.push(format!("sandbox_enforced={enforced}"));
            }
            if let Some(ref backend) = rc.sandbox_backend {
                parts.push(format!("backend={backend}"));
            }
            if let Some(net) = rc.network_isolated {
                parts.push(format!("network_isolated={net}"));
            }
            if let Some(fs) = rc.filesystem_isolated {
                parts.push(format!("filesystem_isolated={fs}"));
            }
            if let Some(res) = rc.resource_limited {
                parts.push(format!("resource_limited={res}"));
            }
            if !rc.sandbox_violations.is_empty() {
                parts.push(format!("violations=[{}]", rc.sandbox_violations.join(",")));
            }
            if let Some(ref pressure) = rc.service_pressure_level {
                parts.push(format!("pressure={pressure}"));
            }
            if let Some(active) = rc.active_workers {
                if let Some(limit) = rc.worker_limit {
                    parts.push(format!("workers={active}/{limit}"));
                }
            }
            if !parts.is_empty() {
                let _ = writeln!(out, "  resource constraints: {}", parts.join(", "));
            }
            for note in &rc.notes {
                let _ = writeln!(out, "    - {note}");
            }
        }
    }

    if !exp.uncertainties.is_empty() {
        let _ = writeln!(out, "  uncertainties ({}):", exp.uncertainties.len());
        for u in &exp.uncertainties {
            let _ = writeln!(out, "    - [{}] {}: {} ({})", u.code, u.scope, u.reason, u.impact);
        }
    }

    if !exp.remediation.is_empty() {
        let _ = writeln!(out, "  remediation:");
        for step in &exp.remediation {
            let _ = writeln!(out, "    - {step}");
        }
    }

    out.trim_end().to_owned()
}

/// Format [`VerboseDiagnostics`] as concise structured lines for `stderr` in human mode.
pub fn format_diagnostics_human(diag: &VerboseDiagnostics) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "[{}] op={} mode={} total_ms={:.2}",
        diag.level, diag.operation, diag.execution_mode, diag.timings.total_ms
    );
    let mut timing_parts = Vec::new();
    if let Some(ms) = diag.timings.discovery_ms {
        timing_parts.push(format!("discovery={ms:.2}ms"));
    }
    if let Some(ms) = diag.timings.prepare_ms {
        timing_parts.push(format!("prepare={ms:.2}ms"));
    }
    if let Some(ms) = diag.timings.projection_ms {
        timing_parts.push(format!("projection={ms:.2}ms"));
    }
    if let Some(ms) = diag.timings.typecheck_ms {
        timing_parts.push(format!("typecheck={ms:.2}ms"));
    }
    if let Some(ms) = diag.timings.witnesses_ms {
        timing_parts.push(format!("witnesses={ms:.2}ms"));
    }
    if let Some(ms) = diag.timings.verification_total_ms {
        timing_parts.push(format!("verification={ms:.2}ms"));
    }
    if let Some(ms) = diag.timings.solve_ms {
        timing_parts.push(format!("solve={ms:.2}ms"));
    }
    if let Some(ms) = diag.timings.transport_ms {
        timing_parts.push(format!("transport={ms:.2}ms"));
    }
    if !timing_parts.is_empty() {
        let _ = writeln!(out, "[verbose] timings: {}", timing_parts.join(" "));
    }
    if let Some(ref rb) = diag.timings.runner_breakdown {
        let fmt_phase = |m: &crate::PhaseMeasurement| -> String {
            match m {
                crate::PhaseMeasurement::Measured { duration_ms } => format!("{duration_ms:.2}ms"),
                crate::PhaseMeasurement::Unavailable { reason } => format!("unavailable({reason})"),
            }
        };
        let _ = writeln!(
            out,
            "[verbose] runner_timings: selection={} startup={} discovery={} compile={} exec={} parse={} invocations={} batched={} worker_reuses={} artifact_reuses={} evidence_hits={} evidence_misses={}",
            fmt_phase(&rb.selection),
            fmt_phase(&rb.runner_startup),
            fmt_phase(&rb.discovery),
            fmt_phase(&rb.compilation),
            fmt_phase(&rb.test_execution),
            fmt_phase(&rb.result_processing),
            rb.invocations,
            rb.batched_invocations,
            rb.worker_reuses,
            rb.artifact_reuses,
            rb.evidence_hits,
            rb.evidence_misses,
        );
    }
    if let Some(ref cache) = diag.cache_summary {
        let _ = writeln!(
            out,
            "[verbose] cache: hits={} misses={} executed={} reused={} bypassed={} fresh={}",
            cache.hits,
            cache.misses,
            cache.checks_executed,
            cache.checks_reused,
            cache.checks_bypassed,
            cache.fresh_bypass
        );
    }
    for note in &diag.backend_notes {
        let _ = writeln!(out, "[verbose] {note}");
    }
    if let Some(ref deep) = diag.deep {
        if let Some(ref ws_state) = deep.workspace_state {
            let mut parts = Vec::new();
            if let Some(ref f) = ws_state.frontier {
                parts.push(format!("frontier={f}"));
            }
            if let Some(ref wb) = ws_state.working_base {
                parts.push(format!("workingBase={wb}"));
            }
            if let Some(clean) = ws_state.clean {
                parts.push(format!("clean={clean}"));
            }
            if let Some(ref track) = ws_state.target_track {
                parts.push(format!("track={track}"));
            }
            if let Some(ref scope) = ws_state.actor_scope {
                parts.push(format!("actorScope={scope}"));
            }
            if ws_state.restricted_scope_applied {
                parts.push("restrictedScope=true".to_owned());
            }
            if !parts.is_empty() {
                let _ = writeln!(out, "[diagnostic] workspace: {}", parts.join(" "));
            }
        }
        if let Some(ref sb) = deep.sandbox {
            let _ = writeln!(
                out,
                "[diagnostic] sandbox: enforced={} backend={} network_isolated={} filesystem_isolated={} resource_limited={} violations={}",
                sb.enforced,
                sb.backend,
                sb.network_isolated,
                sb.filesystem_isolated,
                sb.resource_limited,
                sb.violations.len()
            );
        }
        if !deep.evidence_decisions.is_empty() {
            let _ = writeln!(
                out,
                "[diagnostic] evidence_decisions ({}):",
                deep.evidence_decisions.len()
            );
            for d in &deep.evidence_decisions {
                let _ = writeln!(
                    out,
                    "  {} class={:?} outcome={:?} reason={:?} executed={}",
                    d.check_id, d.class, d.outcome, d.reason, d.actual_executed
                );
            }
        }
        if let Some(ref svc) = deep.service_diagnostics {
            if let Ok(compact) = serde_json::to_string(svc) {
                let _ = writeln!(out, "[diagnostic] service: {compact}");
            }
        }
    }
    out.trim_end().to_owned()
}

/// Deduplicate an ordered list of string identifiers preserving first-seen order.
pub fn dedup_preserve_order(items: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redaction::REDACTED_SECRET_MARKER;
    use serde_json::json;

    #[test]
    fn mcp_args_parsing_defaults_and_levels() {
        assert!(DiagnosticOptions::from_mcp_args(&json!({})).unwrap().is_disabled());
        let v1 = DiagnosticOptions::from_mcp_args(&json!({"verbose": true})).unwrap();
        assert_eq!(v1.verbosity, 1);
        assert!(!v1.explain);
        let v2 = DiagnosticOptions::from_mcp_args(&json!({"verbosity": "diagnostic", "explain": true})).unwrap();
        assert_eq!(v2.verbosity, 2);
        assert!(v2.explain);
        let v2_bool = DiagnosticOptions::from_mcp_args(&json!({"diagnostics": true})).unwrap();
        assert_eq!(v2_bool.verbosity, 2);
        assert!(DiagnosticOptions::from_mcp_args(&json!({"verbosity": "loud"})).is_err());
        assert!(DiagnosticOptions::from_mcp_args(&json!({"verbose": 5})).is_err());
        assert!(DiagnosticOptions::from_mcp_args(&json!({"explain": "yes"})).is_err());
    }

    #[test]
    fn redacts_secrets_opaque_identifiers_and_host_paths() {
        let mut reg = RedactionRegistry::new();
        reg.register_secret_str("super-secret-api-token-999");
        reg.register_opaque_identifier("secret_vault::decrypt");

        let mut exp = DecisionExplanation::new(
            "check",
            DecisionOutcome::BlockedVerification,
            "Failed in /home/alice/repo/src/app.py using token super-secret-api-token-999 and secret_vault::decrypt",
        );
        exp.push_remediation("Inspect /tmp/.tmpXYZ/sources/src/app.py and rerun `ket check`.");
        exp.redact(&reg);

        assert!(!exp.summary.contains("super-secret-api-token-999"));
        assert!(!exp.summary.contains("/home/alice"));
        assert!(!exp.summary.contains("secret_vault::decrypt"));
        assert!(exp.summary.contains(REDACTED_SECRET_MARKER));
        assert!(exp.summary.contains(REDACTED_HOST_PATH_MARKER));
        assert!(exp.remediation[0].contains("src/app.py"));
        assert!(!exp.remediation[0].contains("/tmp/.tmpXYZ"));
    }

    #[test]
    fn scrubs_custom_roots_and_quoted_network_paths() {
        for input in ["/data/private/repo", r#""\\server\private share\repo""#, r#""C:\User Files\repo""#] {
            let text = sanitize_host_paths(input);
            assert!(text.contains(REDACTED_HOST_PATH_MARKER));
            assert!(!text.contains("repo"));
        }
        assert_eq!(sanitize_host_paths("src/lib.rs"), "src/lib.rs");
    }

    #[test]
    fn evidence_reason_uncertainty_classification_is_conservative() {
        assert!(evidence_reason_is_uncertain(EvidenceReason::UnknownInput));
        assert!(evidence_reason_is_uncertain(EvidenceReason::NonDeterministicCheck));
        assert!(evidence_reason_is_uncertain(EvidenceReason::MutableExternalInput));
        assert!(!evidence_reason_is_uncertain(EvidenceReason::CacheHitFull));
        assert!(!evidence_reason_is_uncertain(EvidenceReason::ToolChanged));
    }
}
