//! Versioned test runner plugin contract (`ket.test-runner/v1`).

use crate::suites::CaseOutcome;
use ket_core::NodeId;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Current supported version of the test runner plugin contract.
pub const TEST_RUNNER_CONTRACT_VERSION: &str = "ket.test-runner/v1";

/// Signed package capability string identifying a test runner plugin package.
pub const TEST_RUNNER_CAPABILITY: &str = "test_runner";

/// Supported test selection and execution granularities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestGranularity {
    Case,
    File,
    Suite,
}

impl TestGranularity {
    /// Canonical lowercase label for serialization and cache keys.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Case => "case",
            Self::File => "file",
            Self::Suite => "suite",
        }
    }
}

/// Confidence level of a semantic node binding reported during test discovery.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingConfidence {
    /// Direct resolved import, call edge, or symbol reference.
    #[default]
    Exact,
    /// Heuristic or identifier-based binding.
    Inferred,
    /// Binding could not be narrowed safely; host must widen coverage.
    Uncertain,
}

/// Policy controlling how overlapping discovery across multiple runners is handled.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverlapPolicy {
    /// Fail closed with an actionable diagnostic when two runners claim the same suite without
    /// explicit disambiguation (`include`/`exclude` or `suiteOwners`).
    #[default]
    Error,
    /// Explicitly allow every matching runner to execute overlapping suites.
    RunAll,
}

impl OverlapPolicy {
    /// Return `true` when this equals the default policy.
    pub const fn is_default(&self) -> bool {
        matches!(self, Self::Error)
    }

    /// Canonical tag for cache and policy fingerprinting.
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::RunAll => "run_all",
        }
    }
}

/// Explicit per-runner plugin configuration in `.ket/config.json` under `tests.runnerPlugins`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct TestRunnerConfig {
    /// Optional explicit plugin ID when distinct from the map key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin: Option<String>,
    /// Explicit command argv executed by Ket inside the sandbox.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    /// Optional workspace-relative path prefixes or glob patterns included by this runner.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    /// Optional workspace-relative path prefixes or glob patterns excluded by this runner.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Optional language IDs this runner configuration is scoped to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<String>,
    /// Preferred selection granularity (`case`, `file`, or `suite`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub granularity: Option<TestGranularity>,
    /// Optional override for batching compatible selectors into one invocation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batching: Option<bool>,
    /// Optional override for negotiated persistent warm worker execution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warm_workers: Option<bool>,
    /// Optional override for validated compiled artifact reuse (Cargo).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reuse_compiled_artifacts: Option<bool>,
    /// Non-secret framework-specific options forwarded to the runner plugin.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub options: BTreeMap<String, String>,
}

impl TestRunnerConfig {
    /// Resolve the plugin ID referenced by this configuration entry.
    pub fn resolved_plugin_id<'a>(&'a self, config_key: &'a str) -> &'a str {
        self.plugin
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(config_key)
    }

    /// Return `true` when `path` matches this runner's `include` and `exclude` filters.
    pub fn matches_path(&self, path: &str) -> bool {
        let norm = path.trim_start_matches("./");
        if !self.include.is_empty()
            && !self
                .include
                .iter()
                .any(|pat| path_matches_pattern(norm, pat))
        {
            return false;
        }
        if self
            .exclude
            .iter()
            .any(|pat| path_matches_pattern(norm, pat))
        {
            return false;
        }
        true
    }

    /// Return `true` when this configuration explicitly scopes paths via `include` or `exclude`.
    pub const fn has_explicit_path_filter(&self) -> bool {
        !self.include.is_empty() || !self.exclude.is_empty()
    }
}

/// Simple deterministic glob/prefix matcher for workspace-relative paths.
pub fn path_matches_pattern(path: &str, pattern: &str) -> bool {
    let norm_path = path.trim_start_matches("./");
    let norm_pat = pattern.trim().trim_start_matches("./");
    if norm_pat.is_empty() {
        return false;
    }
    if !norm_pat.contains('*') {
        if norm_pat.ends_with('/') {
            return norm_path.starts_with(norm_pat);
        }
        return norm_path == norm_pat
            || norm_path
                .strip_prefix(norm_pat)
                .is_some_and(|rest| rest.starts_with('/'));
    }
    glob_match(norm_pat.as_bytes(), norm_path.as_bytes())
}

const fn glob_match(pat: &[u8], text: &[u8]) -> bool {
    let (mut pat_idx, mut text_idx) = (0usize, 0usize);
    let mut wildcard_pat: Option<usize> = None;
    let mut wildcard_text = 0usize;
    while text_idx < text.len() {
        if pat_idx < pat.len() && pat[pat_idx] == b'*' {
            wildcard_pat = Some(pat_idx);
            pat_idx += 1;
            wildcard_text = text_idx;
        } else if pat_idx < pat.len() && pat[pat_idx] == text[text_idx] {
            pat_idx += 1;
            text_idx += 1;
        } else if let Some(sp) = wildcard_pat {
            pat_idx = sp + 1;
            wildcard_text += 1;
            text_idx = wildcard_text;
        } else {
            return false;
        }
    }
    while pat_idx < pat.len() && pat[pat_idx] == b'*' {
        pat_idx += 1;
    }
    pat_idx == pat.len()
}

/// Capability block advertised by a test runner plugin during `plugin/capabilities`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestRunnerCapabilities {
    /// Contract version; must equal [`TEST_RUNNER_CONTRACT_VERSION`].
    pub contract_version: String,
    /// Framework identifier (e.g. `"pytest"`, `"jest"`, `"vitest"`, `"cargo"`, `"unittest"`).
    pub framework: String,
    /// Semantic version of the runner plugin implementation.
    pub plugin_version: String,
    /// Supported language IDs (or `["*"]` for polyglot frameworks).
    #[serde(default)]
    pub languages: Vec<String>,
    /// Supported selection granularities.
    #[serde(default)]
    pub granularities: Vec<TestGranularity>,
    /// Whether compatible selectors can be batched into one process invocation.
    #[serde(default)]
    pub supports_batching: bool,
    /// Whether the plugin negotiates persistent warm worker execution.
    #[serde(default)]
    pub supports_persistent_worker: bool,
    /// Whether the plugin supports compiled test binary artifact reuse.
    #[serde(default)]
    pub supports_compiled_artifacts: bool,
    /// Whether the plugin emits reliable per-case reports.
    #[serde(default)]
    pub supports_per_case_report: bool,
    /// Whether the plugin supports `redToGreen` base-vs-candidate verification.
    #[serde(default)]
    pub supports_red_to_green: bool,
    /// Whether the plugin reliably isolates individual test cases within a batch/file run.
    #[serde(default = "default_true")]
    pub supports_case_isolation: bool,
    /// Optional fixture payload for `ket plugin test` conformance verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixture: Option<TestRunnerConformanceFixture>,
}

const fn default_true() -> bool {
    true
}

impl TestRunnerCapabilities {
    /// Validate contract version and required capability fields, returning an actionable diagnostic on error.
    pub fn validate(&self, plugin_id: &str) -> Result<(), String> {
        if self.contract_version != TEST_RUNNER_CONTRACT_VERSION {
            return Err(format!(
                "Incompatible test runner contract version '{}' for plugin '{plugin_id}' (expected '{TEST_RUNNER_CONTRACT_VERSION}')",
                self.contract_version
            ));
        }
        if self.framework.trim().is_empty() {
            return Err(format!(
                "Test runner plugin '{plugin_id}' declared an empty framework name"
            ));
        }
        if self.plugin_version.trim().is_empty() {
            return Err(format!(
                "Test runner plugin '{plugin_id}' declared an empty pluginVersion"
            ));
        }
        if self.languages.is_empty() {
            return Err(format!(
                "Test runner plugin '{plugin_id}' must declare at least one language (or '*')"
            ));
        }
        if self.granularities.is_empty() {
            return Err(format!(
                "Test runner plugin '{plugin_id}' must declare at least one granularity"
            ));
        }
        Ok(())
    }

    /// Return `true` when this runner supports the given language ID.
    pub fn supports_language(&self, language: &str) -> bool {
        self.languages
            .iter()
            .any(|lang| lang == "*" || lang == language)
    }

    /// Return `true` when this runner supports the requested granularity.
    pub fn supports_granularity(&self, granularity: TestGranularity) -> bool {
        self.granularities.contains(&granularity)
    }
}

/// Optional embedded conformance fixture supplied by a test runner plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestRunnerConformanceFixture {
    /// Command argv executed by the conformance harness inside the sandbox.
    pub command: Vec<String>,
    /// Files written into the passing candidate workspace (`relativePath -> content`).
    pub files: BTreeMap<String, String>,
    /// Optional base-state file overrides for testing red-to-green transitions.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub base_files: BTreeMap<String, String>,
    /// Optional failing-state file overrides for verifying failure detection.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub failing_files: BTreeMap<String, String>,
    /// Expected passing case or suite ID substring in the passing fixture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_id: Option<String>,
}

/// Source code location for a discovered suite or test case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceLocation {
    pub file_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_byte: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_byte: Option<usize>,
}

/// Binding from a discovered test suite or case to an authorized semantic node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SemanticBinding {
    pub node_id: NodeId,
    #[serde(default)]
    pub confidence: BindingConfidence,
}

/// Diagnostic emitted by a runner plugin or Ket's discovery/selection phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunnerDiagnostic {
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub fatal: bool,
}

/// Authorized file view handed to a test runner plugin during discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryFileInput {
    pub path: String,
    pub language: String,
    pub node_id: NodeId,
    pub source: String,
}

/// Authorized semantic symbol summary handed to a test runner plugin during discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoverySymbolInput {
    pub node_id: NodeId,
    pub module: String,
    pub name: String,
    pub kind: String,
    pub language: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    pub exported: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edges: Vec<NodeId>,
}

/// Request payload for `test_runner/discover`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryRequest {
    pub runner_id: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub options: BTreeMap<String, String>,
    pub files: Vec<DiscoveryFileInput>,
    pub symbols: Vec<DiscoverySymbolInput>,
}

/// Individual discovered test case with stable ID, location, selector, and semantic bindings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredCase {
    pub id: String,
    pub case_key: String,
    pub group: String,
    pub name: String,
    pub file_path: String,
    pub location: SourceLocation,
    pub selector: String,
    #[serde(default)]
    pub bindings: Vec<SemanticBinding>,
    #[serde(default)]
    pub binding_uncertain: bool,
}

/// Discovered test suite containing optional per-case entries and semantic bindings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredSuite {
    pub id: String,
    pub name: String,
    pub file_path: String,
    pub language: String,
    pub source_node_id: NodeId,
    pub location: SourceLocation,
    pub selector: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub bindings: Vec<SemanticBinding>,
    #[serde(default)]
    pub binding_uncertain: bool,
    #[serde(default)]
    pub cases: Vec<DiscoveredCase>,
}

impl DiscoveredSuite {
    /// Collect all bound semantic node IDs from this suite and its cases.
    pub fn bound_node_ids(&self) -> BTreeSet<NodeId> {
        let mut ids = BTreeSet::new();
        for b in &self.bindings {
            ids.insert(b.node_id.clone());
        }
        for case in &self.cases {
            for b in &case.bindings {
                ids.insert(b.node_id.clone());
            }
        }
        ids
    }

    /// Return `true` when this suite or any of its bindings is flagged as uncertain.
    pub fn has_uncertain_binding(&self) -> bool {
        self.binding_uncertain
            || self
                .bindings
                .iter()
                .any(|b| b.confidence == BindingConfidence::Uncertain)
            || self.cases.iter().any(|c| {
                c.binding_uncertain
                    || c.bindings
                        .iter()
                        .any(|b| b.confidence == BindingConfidence::Uncertain)
            })
    }
}

/// Response payload for `test_runner/discover`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryResponse {
    #[serde(default)]
    pub suites: Vec<DiscoveredSuite>,
    #[serde(default)]
    pub diagnostics: Vec<RunnerDiagnostic>,
}

/// Execution mode negotiated between Ket and a test runner plugin.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunnerExecutionMode {
    #[default]
    OneShot,
    Batched,
    WarmWorker,
    CompiledArtifact,
}

impl RunnerExecutionMode {
    /// Canonical lowercase label for diagnostics and timing breakdowns.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OneShot => "one_shot",
            Self::Batched => "batched",
            Self::WarmWorker => "warm_worker",
            Self::CompiledArtifact => "compiled_artifact",
        }
    }
}

/// Selected suite and optional subset of case IDs passed from Ket to `test_runner/plan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelectedSuiteTarget {
    pub suite_id: String,
    pub file_path: String,
    pub selector: String,
    #[serde(default)]
    pub selected_case_ids: Vec<String>,
    #[serde(default)]
    pub selected_case_selectors: Vec<String>,
}

/// Request payload for `test_runner/plan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanRequest {
    pub runner_id: String,
    pub command: Vec<String>,
    pub workspace_root: String,
    pub report_dir: String,
    pub granularity: TestGranularity,
    pub allow_batching: bool,
    pub execution_mode: RunnerExecutionMode,
    pub targets: Vec<SelectedSuiteTarget>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub options: BTreeMap<String, String>,
}

/// One validated process or warm-worker invocation batch produced by `test_runner/plan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InvocationBatch {
    pub batch_id: String,
    pub program: String,
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_path: Option<String>,
    pub expected_suite_ids: Vec<String>,
    #[serde(default)]
    pub expected_case_ids: Vec<String>,
    pub granularity: TestGranularity,
    #[serde(default = "default_true")]
    pub case_isolated: bool,
    #[serde(default)]
    pub widened: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub widened_reason: Option<String>,
    #[serde(default)]
    pub use_warm_worker: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warm_selectors: Option<Vec<String>>,
}

/// Response payload for `test_runner/plan`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InvocationPlan {
    #[serde(default)]
    pub batches: Vec<InvocationBatch>,
    #[serde(default)]
    pub unsupported_selectors: Vec<String>,
    #[serde(default)]
    pub diagnostics: Vec<RunnerDiagnostic>,
}

/// Request payload for `test_runner/parse_results`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParseResultsRequest {
    pub runner_id: String,
    pub batch_id: String,
    pub expected_suite_ids: Vec<String>,
    #[serde(default)]
    pub expected_case_ids: Vec<String>,
    pub granularity: TestGranularity,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub status_desc: String,
    pub stdout: String,
    pub stderr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_content: Option<String>,
}

/// Normalized per-case result returned by a test runner plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalizedCaseResult {
    pub id: String,
    pub case_key: String,
    pub group: String,
    pub display_name: String,
    pub outcome: CaseOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

/// Normalized per-suite report returned by `test_runner/parse_results` or `test_runner/warm_run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalizedSuiteReport {
    pub suite_id: String,
    pub file_path: String,
    pub granularity: TestGranularity,
    #[serde(default = "default_true")]
    pub case_isolated: bool,
    #[serde(default)]
    pub cases: Vec<NormalizedCaseResult>,
    #[serde(default)]
    pub suite_errors: Vec<String>,
}

impl NormalizedSuiteReport {
    /// Convert into the legacy [`crate::suites::SuiteReport`] representation.
    pub fn to_suite_report(&self) -> crate::suites::SuiteReport {
        crate::suites::SuiteReport {
            cases: self
                .cases
                .iter()
                .map(|c| crate::suites::CaseResult {
                    id: c.id.clone(),
                    case_key: c.case_key.clone(),
                    group: c.group.clone(),
                    display_name: c.display_name.clone(),
                    outcome: c.outcome,
                    detail: c.detail.clone(),
                })
                .collect(),
            suite_errors: self.suite_errors.clone(),
        }
    }

    /// Look up a case by its stable ID.
    pub fn case_by_id(&self, id: &str) -> Option<&NormalizedCaseResult> {
        self.cases.iter().find(|c| c.id == id)
    }
}

/// Response payload for `test_runner/parse_results`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParseResultsResponse {
    #[serde(default)]
    pub suites: Vec<NormalizedSuiteReport>,
    #[serde(default)]
    pub diagnostics: Vec<RunnerDiagnostic>,
}

/// Request payload sent to a persistent warm worker via `test_runner/warm_run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WarmRunRequest {
    pub request_id: String,
    pub runner_id: String,
    pub workspace_root: String,
    pub granularity: TestGranularity,
    pub selectors: Vec<String>,
    pub expected_suite_ids: Vec<String>,
    #[serde(default)]
    pub expected_case_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub options: BTreeMap<String, String>,
}

/// Response payload returned by a persistent warm worker for `test_runner/warm_run`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WarmRunResponse {
    #[serde(default)]
    pub suites: Vec<NormalizedSuiteReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_forks: Option<u32>,
    #[serde(default)]
    pub isolation_guaranteed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation_note: Option<String>,
    #[serde(default)]
    pub duration_ms: Option<u64>,
    #[serde(default)]
    pub diagnostics: Vec<RunnerDiagnostic>,
}

/// Cryptographic and version identity of a test runner plugin mixed into cache keys.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunnerPluginIdentity {
    pub plugin_id: String,
    pub plugin_version: String,
    pub contract_version: String,
    pub framework: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_sha512: Option<String>,
    pub first_party: bool,
}

impl fmt::Display for RunnerPluginIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}@{} ({})",
            self.plugin_id, self.plugin_version, self.contract_version
        )
    }
}

/// Validate a workspace-relative source path reported by a plugin (no traversal or absolute paths).
pub fn validate_plugin_rel_path(path: &str) -> Result<(), String> {
    if path.is_empty() || path.starts_with('/') || path.starts_with('\\') {
        return Err(format!("Invalid non-relative plugin path '{path}'"));
    }
    if path.contains('\0') {
        return Err("Plugin path contains NUL byte".into());
    }
    for comp in path.split(['/', '\\']) {
        if comp == ".." {
            return Err(format!("Plugin path traversal rejected: '{path}'"));
        }
    }
    Ok(())
}

/// Validate a [`DiscoveryResponse`] against the authorized node set and path containment rules.
pub fn validate_discovery_response(
    plugin_id: &str,
    response: &DiscoveryResponse,
    authorized_node_ids: &BTreeSet<NodeId>,
) -> Result<(), String> {
    for diag in &response.diagnostics {
        if diag.fatal {
            return Err(format!(
                "Test runner plugin '{plugin_id}' discovery failed [{}]: {}",
                diag.code, diag.message
            ));
        }
    }
    let mut seen_suites = BTreeSet::new();
    for suite in &response.suites {
        if suite.id.trim().is_empty() {
            return Err(format!(
                "Test runner plugin '{plugin_id}' returned a suite with an empty id"
            ));
        }
        if !seen_suites.insert(suite.id.as_str()) {
            return Err(format!(
                "Test runner plugin '{plugin_id}' returned duplicate suite id '{}'",
                suite.id
            ));
        }
        validate_plugin_rel_path(&suite.file_path)?;
        validate_plugin_rel_path(&suite.location.file_path)?;
        if !authorized_node_ids.contains(&suite.source_node_id) {
            return Err(format!(
                "Test runner plugin '{plugin_id}' referenced unauthorized sourceNodeId '{}' in suite '{}'",
                suite.source_node_id, suite.id
            ));
        }
        for binding in &suite.bindings {
            if !authorized_node_ids.contains(&binding.node_id) {
                return Err(format!(
                    "Test runner plugin '{plugin_id}' referenced unauthorized binding '{}' in suite '{}'",
                    binding.node_id, suite.id
                ));
            }
        }
        let mut seen_cases = BTreeSet::new();
        for case in &suite.cases {
            if case.id.trim().is_empty() {
                return Err(format!(
                    "Test runner plugin '{plugin_id}' returned a case with an empty id in suite '{}'",
                    suite.id
                ));
            }
            if !seen_cases.insert(case.id.as_str()) {
                return Err(format!(
                    "Test runner plugin '{plugin_id}' returned duplicate case id '{}' in suite '{}'",
                    case.id, suite.id
                ));
            }
            validate_plugin_rel_path(&case.file_path)?;
            validate_plugin_rel_path(&case.location.file_path)?;
            for binding in &case.bindings {
                if !authorized_node_ids.contains(&binding.node_id) {
                    return Err(format!(
                        "Test runner plugin '{plugin_id}' referenced unauthorized binding '{}' in case '{}'",
                        binding.node_id, case.id
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Validate an [`InvocationPlan`] returned by a plugin before Ket executes any command.
pub fn validate_invocation_plan(
    plugin_id: &str,
    plan: &InvocationPlan,
    configured_command: &[String],
    workspace_root: &std::path::Path,
    report_dir: &std::path::Path,
    allow_compiled_binaries: bool,
) -> Result<(), String> {
    for diag in &plan.diagnostics {
        if diag.fatal {
            return Err(format!(
                "Test runner plugin '{plugin_id}' planning failed [{}]: {}",
                diag.code, diag.message
            ));
        }
    }
    let expected_program = configured_command.first().map(String::as_str);
    for batch in &plan.batches {
        if batch.batch_id.trim().is_empty() {
            return Err(format!(
                "Test runner plugin '{plugin_id}' returned an empty batchId"
            ));
        }
        if batch.expected_suite_ids.is_empty() && batch.expected_case_ids.is_empty() {
            return Err(format!(
                "Test runner plugin '{plugin_id}' planned empty batch '{}'",
                batch.batch_id
            ));
        }
        if !batch.use_warm_worker {
            if batch.program.trim().is_empty() {
                return Err(format!(
                    "Test runner plugin '{plugin_id}' planned empty executable in batch '{}'",
                    batch.batch_id
                ));
            }
            if !allow_compiled_binaries {
                if let Some(expected) = expected_program {
                    if batch.program != expected {
                        return Err(format!(
                            "Test runner plugin '{plugin_id}' attempted to execute '{}' instead of configured runner '{}'",
                            batch.program, expected
                        ));
                    }
                }
            }
        }
        if let Some(ref cwd) = batch.cwd {
            validate_plugin_rel_path(cwd)?;
            let joined = workspace_root.join(cwd);
            if !joined.starts_with(workspace_root) {
                return Err(format!(
                    "Test runner plugin '{plugin_id}' planned cwd outside workspace: '{cwd}'"
                ));
            }
        }
        if let Some(ref report_path) = batch.report_path {
            let p = std::path::Path::new(report_path);
            if !p.starts_with(report_dir) {
                return Err(format!(
                    "Test runner plugin '{plugin_id}' planned reportPath outside Ket report directory: '{report_path}'"
                ));
            }
        }
    }
    Ok(())
}
