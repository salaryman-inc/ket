//! File witnesses are derived from each graph, never stored as executable inline
//! code in a signed patch. This keeps selection correct across replay and deletion.

mod cases;
pub mod index;
mod plugins;
pub use index::{
    ExpandedWitnessSummary, WitnessIndex, WitnessIndexUpdateStats, WitnessSummaryOwned,
    WitnessSummaryRef, WITNESS_INDEX_FORMAT_VERSION, WITNESS_INDEX_SEMANTICS_VERSION,
};
pub use plugins::all_witnesses;
mod reports;
#[cfg(test)]
mod tests;

pub use reports::{
    parse_js_json_report, parse_pytest_junit_report, CaseOutcome, CaseResult, SuiteReport,
    SuiteReportError,
};

use crate::cache::{
    config_and_asset_digest_checked, hash_suite_spec, sandbox_policy_bypass_reason,
    subgraph_nondeterminism_reason, suite_subgraph_nodes, verifier_fingerprint_for_suite_checked,
    CacheLookupResult, CachedVerificationPayload, DeterminismTier, NonDeterminismPolicy,
    VerificationCache, VerificationCacheKey,
};
use crate::probes::{
    execute_behavioral_probe, execute_behavioral_probe_for_landing, BehavioralProbeConfig,
    ProbeFailure,
};
use crate::{
    aggregate_sandbox_telemetry, asset_bytes, run_sandboxed_witness_with_policy,
    verification::Workspace, LanguageRegistry, SandboxPolicy,
};
use cases::{build_evidence_plan, evaluate_suite_reports, EvidencePlan};
use ket_core::{
    render_node_body, CheckDeterminismClass, EvidenceDecision, EvidenceOutcome, EvidenceReason,
    NodeKind, SemanticGraph, VerificationResult, Witness, WitnessResult,
};
use reports::{command_with_report_args, parse_runner_report, report_file_name};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Ord, PartialOrd, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Runner {
    Vitest,
    Jest,
    Pytest,
    Cargo,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct TestPolicy {
    pub runners: BTreeMap<Runner, Vec<String>>,
    pub red_to_green: bool,
    pub probes: Vec<Vec<String>>,
    #[serde(
        default,
        alias = "behavioral_probes",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub behavioral_probes: Vec<BehavioralProbeConfig>,
    pub timeout_seconds: Option<u64>,
    #[serde(
        default,
        alias = "non_determinism_policy",
        skip_serializing_if = "NonDeterminismPolicy::is_default"
    )]
    pub non_determinism_policy: NonDeterminismPolicy,
}

impl TestPolicy {
    /// Returns `true` if any legacy raw probe or local-landing behavioral probe is configured.
    pub fn has_background_probes(&self) -> bool {
        self.has_local_landing_probes()
    }

    /// Returns `true` if any configured raw or behavioral probe runs on local landings.
    pub fn has_local_landing_probes(&self) -> bool {
        !self.probes.is_empty()
            || self
                .behavioral_probes
                .iter()
                .any(|probe| probe.run_as_background_probe)
    }

    /// Returns `true` if any probe must execute before local landing onto `target_track`.
    pub fn has_any_landing_probes(&self, target_track: Option<&str>) -> bool {
        self.has_local_landing_probes()
            || target_track.is_some_and(|track| self.has_integration_probes(track))
    }

    /// Returns `true` if any behavioral probe is required synchronously when integrating into `track`.
    pub fn has_integration_probes(&self, track: &str) -> bool {
        self.behavioral_probes
            .iter()
            .any(|probe| probe.requires_on_integrate(track))
    }

    /// Returns `true` when every landing/integration probe applicable to `target_track` is
    /// deterministically cacheable/coalesceable under `#402` rules (no raw probes, no unseeded
    /// or `allow_cache == false` behavioral probes, and policy does not disallow seeded reuse).
    pub fn all_applicable_probes_cacheable(&self, target_track: Option<&str>) -> bool {
        if !self.probes.is_empty() {
            return false;
        }
        let mut any_applicable = false;
        for probe in &self.behavioral_probes {
            let applies = probe.run_as_background_probe
                || target_track.is_some_and(|track| probe.requires_on_integrate(track));
            if applies {
                any_applicable = true;
                if !probe.allow_cache || probe.seed.is_none() {
                    return false;
                }
            }
        }
        !(any_applicable && self.non_determinism_policy == crate::NonDeterminismPolicy::DisallowAll)
    }

    /// Return deterministic names of configured test suite runners.
    pub fn configured_suite_names(&self) -> Vec<String> {
        self.runners
            .keys()
            .map(|r| format!("{r:?}").to_ascii_lowercase())
            .collect()
    }

    /// Return deterministic names/IDs of all raw and behavioral probes that execute for `target_track`.
    pub fn landing_probe_names(&self, target_track: Option<&str>) -> Vec<String> {
        let mut names = Vec::new();
        for (idx, cmd) in self.probes.iter().enumerate() {
            let label = cmd
                .first()
                .map_or_else(|| format!("probe_{idx}"), |bin| format!("probe:{bin}"));
            if !names.contains(&label) {
                names.push(label);
            }
        }
        for probe in &self.behavioral_probes {
            if (probe.run_as_background_probe
                || target_track.is_some_and(|track| probe.requires_on_integrate(track)))
                && !names.contains(&probe.id)
            {
                names.push(probe.id.clone());
            }
        }
        names
    }

    /// Collect all configured model-checking and property-based spec file patterns.
    pub fn configured_spec_files(&self) -> Vec<String> {
        let mut files = BTreeSet::new();
        for probe in &self.behavioral_probes {
            for spec in &probe.spec_files {
                if !spec.trim().is_empty() {
                    files.insert(spec.trim().to_string());
                }
            }
        }
        files.into_iter().collect()
    }

    /// Returns `true` if at least one configured runner handles `language` (`"ts"`, `"py"`, `"rs"`).
    pub fn has_runner_for_language(&self, language: &str) -> bool {
        self.runners.keys().any(|r| r.language() == language)
    }

    pub fn require_trust(&self) -> Result<(), String> {
        if (!self.runners.is_empty()
            || !self.probes.is_empty()
            || !self.behavioral_probes.is_empty())
            && std::env::var_os("KET_TRUST_PROJECT_RUNNERS").as_deref() != Some("1".as_ref())
        {
            return Err("Project runners disabled. Review .ket/config.json and the project before setting KET_TRUST_PROJECT_RUNNERS=1".into());
        }
        for cmd in self.runners.values().chain(&self.probes) {
            if cmd.first().is_none_or(String::is_empty) {
                return Err("Expected non-empty test command argv".into());
            }
        }
        for probe in &self.behavioral_probes {
            if probe.id.trim().is_empty() {
                return Err("Expected non-empty id on behavioral probe config".into());
            }
            probe.resolved_command()?;
        }
        Ok(())
    }

    fn timeout(&self) -> Duration {
        Duration::from_secs(self.timeout_seconds.unwrap_or(60).clamp(1, 3600))
    }

    fn effective_timeout(&self, policy: &SandboxPolicy) -> Duration {
        let configured = self.timeout();
        if policy.timeout < crate::DEFAULT_WITNESS_TIMEOUT {
            policy.timeout.min(configured)
        } else {
            configured
        }
    }
}

pub(super) fn python_file(path: &str) -> bool {
    Path::new(path)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("py"))
}

pub fn standalone_test(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or(path);
    (python_file(file) && (file.starts_with("test_") || file.ends_with("_test.py")))
        || [
            ".test.ts",
            ".test.tsx",
            ".spec.ts",
            ".spec.tsx",
            ".spec.js",
            ".test.js",
        ]
        .iter()
        .any(|s| file.ends_with(s))
}

#[derive(Debug)]
struct Suite {
    witness: Witness,
    node: String,
    path: String,
    selector: String,
    language: &'static str,
}

pub(super) fn relative_file(path: &str, specifier: &str) -> Option<String> {
    if !specifier.starts_with('.') {
        return None;
    }
    let mut parts: Vec<_> = path.split('/').collect();
    parts.pop();
    for part in specifier.split('/') {
        match part {
            "" | "." => (),
            ".." => {
                parts.pop()?;
            }
            _ => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

/// Resolve imports against the candidate graph even when files do not yet
/// exist on disk. Fall back to all matching symbols for ambiguous references.
fn targets_for(
    graph: &SemanticGraph,
    language: &str,
    path: &str,
    code: &str,
) -> Result<BTreeSet<String>, String> {
    let mut targets = BTreeSet::new();
    let mut bound = BTreeSet::new();
    if language == "ts" {
        for import in crate::ts::imports(path, code)? {
            let Some(file) = relative_file(path, &import.specifier) else {
                continue;
            };
            let stem = file.strip_suffix(".js").unwrap_or(&file);
            let module = crate::ts::file_to_ts_module(Path::new(""), Path::new(stem));
            let mut symbols = graph.get_nodes_by_module(&module);
            if symbols.is_empty() {
                symbols = graph.get_nodes_by_module(&format!("{module}__index"));
            }
            for symbol in symbols {
                if symbol.language == "ts"
                    && match import.imported_name.as_str() {
                        "default" => symbol.is_default_export,
                        "*" => symbol.exported,
                        name => name == symbol.name,
                    }
                {
                    bound.insert(import.imported_name.clone());
                    bound.insert(import.local_name.clone());
                    targets.insert(symbol.id.clone());
                }
            }
        }
        for literal in code.split(['\'', '"']).skip(1).step_by(2) {
            let Some(file) = relative_file(path, literal) else {
                continue;
            };
            for target in [
                file.clone(),
                format!("{file}.js"),
                format!("{file}/index.js"),
            ] {
                if let Some(asset) = graph.find_by_module_and_name("__assets__", &target) {
                    targets.insert(asset.id.clone());
                }
            }
        }
    } else if language == "py" {
        for (alias, (module, name)) in crate::python::imports(code)? {
            if let Some(symbol) = graph.find_by_module_and_name(&module.replace('.', "__"), &name) {
                bound.insert(name);
                bound.insert(alias);
                targets.insert(symbol.id.clone());
            }
        }
    }
    let mut seen_idents: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for ident in code
        .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '$')
        .filter(|word| {
            !word.is_empty()
                && !word.as_bytes()[0].is_ascii_digit()
                && !bound.contains(*word)
                && seen_idents.insert(*word)
        })
    {
        graph.visit_nodes_by_name(ident, |symbol| {
            if symbol.language == language {
                targets.insert(symbol.id.clone());
            }
        });
    }
    Ok(targets)
}

pub(super) fn extract_rust_cases(
    graph: &SemanticGraph,
    node: &ket_core::SemanticNode,
) -> Result<Vec<(String, String)>, String> {
    match node.kind {
        NodeKind::Function => {
            let trivia_has_test = node
                .leading_trivia
                .as_deref()
                .is_some_and(crate::rust_lang::has_test_attribute);
            if trivia_has_test && !node.body.trim_start().starts_with('#') {
                Ok(vec![(
                    node.name.clone(),
                    render_node_body(node, graph)?.trim().to_string(),
                )])
            } else if trivia_has_test || node.body.contains("#[test]") {
                let text = format!(
                    "{}\n{}",
                    node.leading_trivia.as_deref().unwrap_or_default(),
                    render_node_body(node, graph)?
                );
                Ok(crate::rust_lang::test_cases(&text))
            } else {
                Ok(Vec::new())
            }
        }
        NodeKind::Statement if node.body.contains("#[test]") => {
            let text = format!(
                "{}\n{}",
                node.leading_trivia.as_deref().unwrap_or_default(),
                render_node_body(node, graph)?
            );
            Ok(crate::rust_lang::test_cases(&text))
        }
        _ => Ok(Vec::new()),
    }
}

fn discover(graph: &SemanticGraph) -> Result<Vec<Suite>, String> {
    let mut suites = vec![];
    for node in graph.nodes.values() {
        let Some(path) = node.file_path.as_deref() else {
            continue;
        };
        let (language, cases) = if standalone_test(path) && node.kind == NodeKind::Asset {
            let Ok(source) = String::from_utf8(asset_bytes(node)?) else {
                continue;
            };
            (
                if python_file(path) { "py" } else { "ts" },
                vec![(format!("./{path}"), source)],
            )
        } else if node.language == "rs" {
            let cases = extract_rust_cases(graph, node)?;
            if cases.is_empty() {
                continue;
            }
            ("rs", cases)
        } else {
            continue;
        };
        for (selector, code) in cases {
            let mut targets = targets_for(graph, language, path, &code)?;
            if language != "rs" || node.kind != NodeKind::Statement || targets.is_empty() {
                targets.insert(node.id.clone());
            }
            if language == "rs" && node.kind == NodeKind::Function {
                targets.extend(node.edges.iter().map(|e| e.to.as_str().to_owned()));
            }
            let id = if language == "rs" {
                format!("suite:{path}:{selector}")
            } else {
                format!("suite:{path}")
            };
            suites.push(Suite {
                witness: Witness {
                    id,
                    description: selector.clone(),
                    code,
                    target_nodes: targets.into_iter().collect(),
                },
                selector,
                node: node.id.clone(),
                path: path.to_owned(),
                language,
            });
        }
    }
    Ok(suites)
}

/// Metadata for a discovered project test suite witness on a [`SemanticGraph`].
#[derive(Debug, Clone)]
pub struct DiscoveredSuiteInfo {
    pub witness: Witness,
    pub node_id: String,
    pub path: String,
    pub language: &'static str,
}

/// Discover all project test suites in `graph` along with their backing node ID, path, and language.
pub fn discover_suite_infos(graph: &SemanticGraph) -> Result<Vec<DiscoveredSuiteInfo>, String> {
    Ok(discover(graph)?
        .into_iter()
        .map(|s| DiscoveredSuiteInfo {
            witness: s.witness,
            node_id: s.node,
            path: s.path,
            language: s.language,
        })
        .collect())
}

pub fn discover_witnesses(graph: &SemanticGraph) -> Result<Vec<Witness>, String> {
    Ok(discover(graph)?.into_iter().map(|s| s.witness).collect())
}

fn projected(registry: &LanguageRegistry, graph: &SemanticGraph) -> Result<Workspace, String> {
    let mut workspace = Workspace::new(graph, &["package.json", "Cargo.toml", "pyproject.toml"])?;
    let files = registry.export_polyglot_graph(graph, &workspace.sources)?;
    let files = files.into_iter().map(Into::into).collect::<Vec<_>>();
    workspace.link_dependencies(&files)?;
    Ok(workspace)
}

fn execute(
    root: &Path,
    command: &[String],
    selector: Option<&str>,
    policy: &SandboxPolicy,
) -> Result<crate::WitnessExecOutput, String> {
    if policy.is_cancelled() {
        return Err("Verification cancelled".into());
    }
    let (program, args) = command.split_first().ok_or("Missing test command")?;
    let args: Vec<_> = args.iter().map(String::as_str).chain(selector).collect();
    let out = run_sandboxed_witness_with_policy(program, &args, root, policy)
        .map_err(|e| format!("Cannot run {program}: {e}"))?;
    if out.cancelled {
        return Err(format!("{program}: Verification cancelled"));
    }
    if out.timed_out || out.exit_code.is_none() {
        return Err(format!("{program}: {}", out.status_desc));
    }
    Ok(out)
}

impl Runner {
    pub(crate) const fn language(self) -> &'static str {
        match self {
            Self::Vitest | Self::Jest => "ts",
            Self::Pytest => "py",
            Self::Cargo => "rs",
        }
    }

    const fn supports_per_case_report(self) -> bool {
        matches!(self, Self::Vitest | Self::Jest | Self::Pytest)
    }

    fn run(
        self,
        workspace: &Workspace,
        cmd: &[String],
        suite: &Suite,
        policy: &SandboxPolicy,
    ) -> Result<WitnessResult, String> {
        let effective_policy = workspace.policy_with_deps(policy);
        let output = execute(&workspace.root, cmd, Some(&suite.selector), &effective_policy)?;
        if self == Self::Cargo {
            let ran = output.stdout.lines().any(|line| {
                line.starts_with("test ")
                    && line.contains(&suite.selector)
                    && (line.ends_with(" ... ok") || line.ends_with(" ... FAILED"))
            });
            if !ran {
                return Err(format!(
                    "Cargo did not run {}: {}",
                    suite.selector, output.stderr
                ));
            }
        }
        if !output.success && output.exit_code != Some(if self == Self::Cargo { 101 } else { 1 }) {
            return Err(format!(
                "{self:?}: {} {}",
                output.status_desc, output.stderr
            ));
        }
        Ok(WitnessResult {
            witness_id: suite.witness.id.clone(),
            description: format!("{self:?} {}", suite.selector),
            passed: output.success,
            error: (!output.success)
                .then(|| format!("{}: {}{}", output.status_desc, output.stdout, output.stderr)),
            sandbox: Some(output.telemetry),
            counterexample: None,
        })
    }

    fn run_with_report(
        self,
        workspace: &Workspace,
        cmd: &[String],
        suite: &Suite,
        policy: &SandboxPolicy,
    ) -> Result<(Result<SuiteReport, SuiteReportError>, ket_core::SandboxTelemetry), String> {
        let report_dir = tempfile::Builder::new()
            .prefix(".ket-report-")
            .tempdir_in(&workspace.root)
            .map_err(|e| e.to_string())?;
        let report_path = report_dir.path().join(report_file_name(self));
        let (program, args) = command_with_report_args(self, cmd, &report_path, &suite.selector)?;
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let effective_policy = workspace.policy_with_deps(policy);
        let output =
            run_sandboxed_witness_with_policy(&program, &arg_refs, &workspace.root, &effective_policy)
                .map_err(|e| format!("Cannot run {program}: {e}"))?;
        let parsed = parse_runner_report(self, &suite.path, &report_path, &output);
        Ok((parsed, output.telemetry))
    }
}

fn asset_source(graph: &SemanticGraph, node_id: &str) -> Result<Option<String>, String> {
    let Some(node) = graph.get_node(node_id) else {
        return Ok(None);
    };
    if node.kind != NodeKind::Asset {
        return Ok(None);
    }
    let bytes = asset_bytes(node)?;
    Ok(String::from_utf8(bytes).ok())
}

const SUITE_CONFIG_MARKERS: &[&str] = &["package.json", "Cargo.toml", "Cargo.lock", "pyproject.toml"];

#[allow(clippy::too_many_arguments)]
fn suite_cache_key_if_deterministic(
    cache: Option<&VerificationCache>,
    runner: Runner,
    cmd: &[String],
    mode: &str,
    graph: &SemanticGraph,
    suite: &Suite,
    code: &str,
    policy: &SandboxPolicy,
) -> Result<VerificationCacheKey, (CheckDeterminismClass, EvidenceReason)> {
    let Some(cache) = cache else {
        let (class, reason) = sandbox_policy_bypass_reason(policy).unwrap_or((
            CheckDeterminismClass::EnvironmentDependent,
            EvidenceReason::CacheDisabled,
        ));
        return Err((class, reason));
    };
    if let Some((class, reason)) = sandbox_policy_bypass_reason(policy) {
        cache.record_bypass();
        return Err((class, reason));
    }
    let subgraph = suite_subgraph_nodes(
        graph,
        &suite.node,
        &suite.path,
        suite.language,
        code,
        &suite.witness.target_nodes,
    );
    if let Some((class, reason)) = subgraph_nondeterminism_reason(graph, &subgraph) {
        cache.record_bypass();
        return Err((class, reason));
    }
    let tier = DeterminismTier::DeterministicUnit;
    let salt = Some(cache.effective_salt_for_policy(policy));
    let verifier_fingerprint =
        verifier_fingerprint_for_suite_checked(runner, cmd, graph, tier, salt.as_deref(), policy)
            .map_err(|reason| {
                cache.record_bypass();
                (CheckDeterminismClass::EnvironmentDependent, reason)
            })?;
    let config_and_asset_digest =
        config_and_asset_digest_checked(graph, SUITE_CONFIG_MARKERS, Some(&suite.node)).map_err(
            |reason| {
                cache.record_bypass();
                (CheckDeterminismClass::EnvironmentDependent, reason)
            },
        )?;
    Ok(VerificationCacheKey {
        verifier_fingerprint,
        witness_or_suite_hash: hash_suite_spec(
            runner,
            cmd,
            mode,
            &suite.witness.id,
            &suite.path,
            &suite.selector,
            code,
        ),
        transitive_subgraph_digest: graph.subgraph_digest(&subgraph),
        config_and_asset_digest,
    })
}

#[allow(clippy::too_many_arguments)]
fn run_simple_suite_cached(
    cache: Option<&VerificationCache>,
    registry: &LanguageRegistry,
    runner: Runner,
    cmd: &[String],
    graph: &SemanticGraph,
    suite: &Suite,
    workspace_slot: &mut Option<Workspace>,
    policy: &SandboxPolicy,
    result: &mut VerificationResult,
) -> Result<WitnessResult, String> {
    let tier = DeterminismTier::DeterministicUnit;
    let check_id = suite.witness.id.clone();
    let key_res = suite_cache_key_if_deterministic(
        cache,
        runner,
        cmd,
        "simple",
        graph,
        suite,
        &suite.witness.code,
        policy,
    );
    let (key_opt, miss_class, miss_outcome, miss_reason) = match (cache, key_res) {
        (Some(c), Ok(k)) => match c.get_detailed(&k, tier) {
            CacheLookupResult::Hit(payload) => {
                if let CachedVerificationPayload::SuiteWitness { result: cached } = *payload {
                    result.timings.cache_hits += 1;
                    result.timings.evidence.record(EvidenceDecision {
                        check_id,
                        class: CheckDeterminismClass::EnvironmentDependent,
                        outcome: EvidenceOutcome::Reused,
                        reason: if cached.passed {
                            EvidenceReason::CacheHitFull
                        } else {
                            EvidenceReason::CacheHitNegative
                        },
                        actual_executed: false,
                        detail: None,
                    });
                    return Ok(cached);
                }
                result.timings.cache_misses += 1;
                (
                    Some(k),
                    CheckDeterminismClass::EnvironmentDependent,
                    EvidenceOutcome::Recomputed,
                    EvidenceReason::CacheMiss,
                )
            }
            CacheLookupResult::Corrupt => {
                result.timings.cache_misses += 1;
                (
                    Some(k),
                    CheckDeterminismClass::EnvironmentDependent,
                    EvidenceOutcome::Recomputed,
                    EvidenceReason::TamperedOrCorrupt,
                )
            }
            CacheLookupResult::Expired => {
                result.timings.cache_misses += 1;
                (
                    Some(k),
                    CheckDeterminismClass::EnvironmentDependent,
                    EvidenceOutcome::Recomputed,
                    EvidenceReason::ExpiredTtl,
                )
            }
            CacheLookupResult::Bypassed(r) => (
                None,
                CheckDeterminismClass::EnvironmentDependent,
                EvidenceOutcome::Bypassed,
                r,
            ),
            CacheLookupResult::Miss => {
                result.timings.cache_misses += 1;
                (
                    Some(k),
                    CheckDeterminismClass::EnvironmentDependent,
                    EvidenceOutcome::Recomputed,
                    EvidenceReason::CacheMiss,
                )
            }
        },
        (_, Err((class, reason))) => (None, class, EvidenceOutcome::Bypassed, reason),
        (None, Ok(_)) => (
            None,
            CheckDeterminismClass::EnvironmentDependent,
            EvidenceOutcome::Bypassed,
            EvidenceReason::CacheDisabled,
        ),
    };
    if workspace_slot.is_none() {
        *workspace_slot = Some(projected(registry, graph)?);
    }
    let check = runner.run(workspace_slot.as_ref().unwrap(), cmd, suite, policy)?;
    result.timings.evidence.record(EvidenceDecision {
        check_id,
        class: miss_class,
        outcome: miss_outcome,
        reason: miss_reason,
        actual_executed: true,
        detail: None,
    });
    if let (Some(c), Some(k)) = (cache, key_opt.as_ref()) {
        c.put(
            k,
            tier,
            CachedVerificationPayload::SuiteWitness {
                result: check.clone(),
            },
        );
    }
    Ok(check)
}

#[allow(clippy::too_many_arguments)]
fn run_report_suite_cached(
    cache: Option<&VerificationCache>,
    registry: &LanguageRegistry,
    runner: Runner,
    cmd: &[String],
    graph: &SemanticGraph,
    suite: &Suite,
    code: &str,
    workspace_slot: &mut Option<Workspace>,
    policy: &SandboxPolicy,
    result: &mut VerificationResult,
) -> Result<(Result<SuiteReport, SuiteReportError>, Option<ket_core::SandboxTelemetry>), String> {
    let tier = DeterminismTier::DeterministicUnit;
    let check_id = suite.witness.id.clone();
    let key_res = suite_cache_key_if_deterministic(
        cache,
        runner,
        cmd,
        "per_case_report",
        graph,
        suite,
        code,
        policy,
    );
    let (key_opt, miss_class, miss_outcome, miss_reason) = match (cache, key_res) {
        (Some(c), Ok(k)) => match c.get_detailed(&k, tier) {
            CacheLookupResult::Hit(payload) => {
                if let CachedVerificationPayload::SuitePerCaseReport { report, telemetry } =
                    *payload
                {
                    result.timings.cache_hits += 1;
                    let positive = report.as_ref().is_ok_and(|rep| {
                        rep.suite_errors.is_empty()
                            && rep.cases.iter().all(|c| {
                                matches!(c.outcome, CaseOutcome::Passed | CaseOutcome::Skipped)
                            })
                    });
                    result.timings.evidence.record(EvidenceDecision {
                        check_id,
                        class: CheckDeterminismClass::EnvironmentDependent,
                        outcome: EvidenceOutcome::Reused,
                        reason: if positive {
                            EvidenceReason::CacheHitFull
                        } else {
                            EvidenceReason::CacheHitNegative
                        },
                        actual_executed: false,
                        detail: None,
                    });
                    return Ok((report, telemetry));
                }
                result.timings.cache_misses += 1;
                (
                    Some(k),
                    CheckDeterminismClass::EnvironmentDependent,
                    EvidenceOutcome::Recomputed,
                    EvidenceReason::CacheMiss,
                )
            }
            CacheLookupResult::Corrupt => {
                result.timings.cache_misses += 1;
                (
                    Some(k),
                    CheckDeterminismClass::EnvironmentDependent,
                    EvidenceOutcome::Recomputed,
                    EvidenceReason::TamperedOrCorrupt,
                )
            }
            CacheLookupResult::Expired => {
                result.timings.cache_misses += 1;
                (
                    Some(k),
                    CheckDeterminismClass::EnvironmentDependent,
                    EvidenceOutcome::Recomputed,
                    EvidenceReason::ExpiredTtl,
                )
            }
            CacheLookupResult::Bypassed(r) => (
                None,
                CheckDeterminismClass::EnvironmentDependent,
                EvidenceOutcome::Bypassed,
                r,
            ),
            CacheLookupResult::Miss => {
                result.timings.cache_misses += 1;
                (
                    Some(k),
                    CheckDeterminismClass::EnvironmentDependent,
                    EvidenceOutcome::Recomputed,
                    EvidenceReason::CacheMiss,
                )
            }
        },
        (_, Err((class, reason))) => (None, class, EvidenceOutcome::Bypassed, reason),
        (None, Ok(_)) => (
            None,
            CheckDeterminismClass::EnvironmentDependent,
            EvidenceOutcome::Bypassed,
            EvidenceReason::CacheDisabled,
        ),
    };
    if workspace_slot.is_none() {
        *workspace_slot = Some(projected(registry, graph)?);
    }
    let (report, telemetry) =
        runner.run_with_report(workspace_slot.as_ref().unwrap(), cmd, suite, policy)?;
    result.timings.evidence.record(EvidenceDecision {
        check_id,
        class: miss_class,
        outcome: miss_outcome,
        reason: miss_reason,
        actual_executed: true,
        detail: None,
    });
    if let (Some(c), Some(k)) = (cache, key_opt.as_ref()) {
        c.put(
            k,
            tier,
            CachedVerificationPayload::SuitePerCaseReport {
                report: report.clone(),
                telemetry: Some(telemetry.clone()),
            },
        );
    }
    Ok((report, Some(telemetry)))
}

impl TestPolicy {
    /// Compare against both cones so deleting a dependency still runs its callers.
    pub fn verify_suites(
        &self,
        registry: &LanguageRegistry,
        base: &SemanticGraph,
        red_base: &SemanticGraph,
        candidate: &SemanticGraph,
        result: &mut VerificationResult,
    ) -> Result<(), String> {
        self.verify_suites_cached_with_sandbox(
            registry,
            base,
            red_base,
            candidate,
            None,
            &SandboxPolicy::default(),
            result,
        )
    }

    /// Verify affected project test suites with optional content-addressed caching.
    ///
    /// Base-frontier and candidate-frontier executions are cached separately under their exact
    /// subgraph digests so per-case red-to-green proof obligations remain strictly sound.
    pub fn verify_suites_cached(
        &self,
        registry: &LanguageRegistry,
        base: &SemanticGraph,
        red_base: &SemanticGraph,
        candidate: &SemanticGraph,
        cache: Option<&VerificationCache>,
        result: &mut VerificationResult,
    ) -> Result<(), String> {
        self.verify_suites_cached_with_sandbox(
            registry,
            base,
            red_base,
            candidate,
            cache,
            &SandboxPolicy::default(),
            result,
        )
    }

    /// Compare against both cones and execute affected project suites under `policy`.
    pub fn verify_suites_with_sandbox(
        &self,
        registry: &LanguageRegistry,
        base: &SemanticGraph,
        red_base: &SemanticGraph,
        candidate: &SemanticGraph,
        policy: &SandboxPolicy,
        result: &mut VerificationResult,
    ) -> Result<(), String> {
        self.verify_suites_cached_with_sandbox(
            registry,
            base,
            red_base,
            candidate,
            None,
            policy,
            result,
        )
    }

    /// Verify affected project test suites under `policy` with optional content-addressed caching.
    ///
    /// Unsandboxed or network-enabled executions bypass the cache while deterministic sandboxed
    /// runs cache base-frontier and candidate-frontier reports separately.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_suites_cached_with_sandbox(
        &self,
        registry: &LanguageRegistry,
        base: &SemanticGraph,
        red_base: &SemanticGraph,
        candidate: &SemanticGraph,
        cache: Option<&VerificationCache>,
        policy: &SandboxPolicy,
        result: &mut VerificationResult,
    ) -> Result<(), String> {
        let _workers = crate::official::Scope::enter(registry, candidate)?;
        self.require_trust()?;
        let suite_timeout = self.effective_timeout(policy);
        if result.ok {
            plugins::verify(
                registry,
                candidate,
                self.red_to_green.then_some(red_base),
                None,
                (&self.behavioral_probes, cache),
                &policy.clone().with_timeout(suite_timeout),
                result,
            )?;
        }
        if self.runners.is_empty() || !result.ok {
            return Ok(());
        }
        let suite_policy = policy.clone().with_timeout(suite_timeout);
        let start = Instant::now();
        let diff = crate::semantic_key::semantic_diff_node_ids(registry, base, candidate);
        let changed = &diff.semantic_changed;
        let previous = discover_witnesses(base)?;
        let old_selected = base.select_affected_witnesses(changed, &previous);
        let suites = discover(candidate)?;
        let witnesses = suites.iter().map(|s| s.witness.clone()).collect::<Vec<_>>();
        let mut selected: BTreeSet<String> = candidate
            .select_affected_witnesses(changed, &witnesses)
            .into_iter()
            .chain(old_selected)
            .map(|w| w.id.clone())
            .collect();
        if !diff.cosmetic_only.is_empty() {
            selected.extend(crate::semantic_key::select_byte_sensitive_suite_ids(
                base,
                candidate,
                &diff.cosmetic_only,
                suites
                    .iter()
                    .map(|s| (s.node.as_str(), s.path.as_str(), &s.witness)),
            ));
        }
        let mut green = None;
        let mut old_base_workspace = None;
        for suite in suites
            .iter()
            .filter(|s| selected.contains(&s.witness.id) || changed.contains(&s.node))
        {
            for (runner, cmd) in self
                .runners
                .iter()
                .filter(|(r, _)| r.language() == suite.language)
            {
                if self.red_to_green && runner.supports_per_case_report() {
                    Self::verify_per_case_suite(
                        registry,
                        *runner,
                        cmd,
                        suite,
                        &previous,
                        red_base,
                        candidate,
                        cache,
                        &suite_policy,
                        &mut green,
                        &mut old_base_workspace,
                        result,
                    )?;
                    continue;
                }

                if self.red_to_green
                    && !previous
                        .iter()
                        .any(|w| w.id == suite.witness.id && w.code == suite.witness.code)
                {
                    let mut red = red_base.clone();
                    red.upsert_node(
                        candidate
                            .get_node(&suite.node)
                            .ok_or("Missing test node")?
                            .clone(),
                    );
                    let mut red_workspace = None;
                    let mut check = run_simple_suite_cached(
                        cache,
                        registry,
                        *runner,
                        cmd,
                        &red,
                        suite,
                        &mut red_workspace,
                        &suite_policy,
                        result,
                    )?;
                    if check.passed {
                        check.passed = false;
                        check.error = Some(
                            "Red-to-green rejected: already passes on the base frontier".into(),
                        );
                        result.ok = false;
                        result.witness_results.push(check);
                        continue;
                    }
                }
                let check = run_simple_suite_cached(
                    cache,
                    registry,
                    *runner,
                    cmd,
                    candidate,
                    suite,
                    &mut green,
                    &suite_policy,
                    result,
                )?;
                result.ok &= check.passed;
                result.witness_results.push(check);
            }
        }
        let ms = start.elapsed().as_secs_f64() * 1000.0;
        result.timings.witnesses_ms += ms;
        result.timings.total_ms += ms;
        result.sandbox = aggregate_sandbox_telemetry(&result.witness_results);
        Ok(())
    }

    /// Execute on-demand project test suites against `graph` under `policy` with content-addressed
    /// caching, running either all discovered suites (`suite_ids == None`) or only those whose
    /// witness ID is in `suite_ids`.
    ///
    /// Honors `KET_TRUST_PROJECT_RUNNERS=1` whenever runners or probes are configured and runs
    /// strictly inside Ket's OS sandbox without red-to-green edit rejection.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_selected_suites_cached_with_sandbox(
        &self,
        registry: &LanguageRegistry,
        graph: &SemanticGraph,
        suite_ids: Option<&BTreeSet<String>>,
        cache: Option<&VerificationCache>,
        policy: &SandboxPolicy,
        result: &mut VerificationResult,
    ) -> Result<(), String> {
        let _workers = crate::official::Scope::enter(registry, graph)?;
        self.require_trust()?;
        let suite_timeout = self.effective_timeout(policy);
        if result.ok {
            plugins::verify(
                registry,
                graph,
                None,
                suite_ids,
                (&self.behavioral_probes, cache),
                &policy.clone().with_timeout(suite_timeout),
                result,
            )?;
        }
        if self.runners.is_empty() || !result.ok {
            return Ok(());
        }
        let suite_policy = policy.clone().with_timeout(suite_timeout);
        let start = Instant::now();
        let suites = discover(graph)?;
        let mut green = None;
        for suite in suites
            .iter()
            .filter(|s| suite_ids.is_none_or(|ids| ids.contains(&s.witness.id)))
        {
            for (runner, cmd) in self
                .runners
                .iter()
                .filter(|(r, _)| r.language() == suite.language)
            {
                if runner.supports_per_case_report() {
                    let (parsed, telemetry) = run_report_suite_cached(
                        cache,
                        registry,
                        *runner,
                        cmd,
                        graph,
                        suite,
                        &suite.witness.code,
                        &mut green,
                        &suite_policy,
                        result,
                    )?;
                    match parsed {
                        Ok(report) => {
                            let plan = EvidencePlan {
                                unchanged: true,
                                ..EvidencePlan::default()
                            };
                            let (ok, mut cases) = evaluate_suite_reports(
                                *runner,
                                &suite.path,
                                None,
                                None,
                                &report,
                                &plan,
                            );
                            for c in &mut cases {
                                c.sandbox.clone_from(&telemetry);
                            }
                            result.ok &= ok;
                            result.witness_results.extend(cases);
                        }
                        Err(err) => {
                            result.ok = false;
                            result.witness_results.push(WitnessResult {
                                witness_id: suite.witness.id.clone(),
                                description: format!("{runner:?} {}", suite.selector),
                                passed: false,
                                error: Some(format!("{err}")),
                                sandbox: telemetry,
                                counterexample: None,
                            });
                        }
                    }
                    continue;
                }
                let check = run_simple_suite_cached(
                    cache,
                    registry,
                    *runner,
                    cmd,
                    graph,
                    suite,
                    &mut green,
                    &suite_policy,
                    result,
                )?;
                result.ok &= check.passed;
                result.witness_results.push(check);
            }
        }
        let ms = start.elapsed().as_secs_f64() * 1000.0;
        result.timings.witnesses_ms += ms;
        result.timings.total_ms += ms;
        result.sandbox = aggregate_sandbox_telemetry(&result.witness_results);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_per_case_suite(
        registry: &LanguageRegistry,
        runner: Runner,
        cmd: &[String],
        suite: &Suite,
        previous: &[Witness],
        red_base: &SemanticGraph,
        candidate: &SemanticGraph,
        cache: Option<&VerificationCache>,
        policy: &SandboxPolicy,
        green: &mut Option<Workspace>,
        old_base_workspace: &mut Option<Workspace>,
        result: &mut VerificationResult,
    ) -> Result<(), String> {
        let (green_parsed, green_telemetry) = run_report_suite_cached(
            cache,
            registry,
            runner,
            cmd,
            candidate,
            suite,
            &suite.witness.code,
            green,
            policy,
            result,
        )?;
        let green_report = match green_parsed {
            Ok(report) => report,
            Err(err) => {
                result.ok = false;
                result.witness_results.push(WitnessResult {
                    witness_id: suite.witness.id.clone(),
                    description: format!("{runner:?} {}", suite.selector),
                    passed: false,
                    error: Some(format!("{err}")),
                    sandbox: green_telemetry,
                    counterexample: None,
                });
                return Ok(());
            }
        };

        let old_source = asset_source(red_base, &suite.node)?;
        let same_as_base = previous
            .iter()
            .any(|w| w.id == suite.witness.id && w.code == suite.witness.code);
        let same_as_red = old_source.as_deref() == Some(suite.witness.code.as_str());

        if same_as_base && same_as_red {
            let plan = EvidencePlan {
                unchanged: true,
                ..EvidencePlan::default()
            };
            let (ok, mut cases) =
                evaluate_suite_reports(runner, &suite.path, None, None, &green_report, &plan);
            for c in &mut cases {
                c.sandbox.clone_from(&green_telemetry);
            }
            result.ok &= ok;
            result.witness_results.extend(cases);
            return Ok(());
        }

        let old_report = if let Some(ref old_code) = old_source {
            let (old_parsed, old_telemetry) = run_report_suite_cached(
                cache,
                registry,
                runner,
                cmd,
                red_base,
                suite,
                old_code,
                old_base_workspace,
                policy,
                result,
            )?;
            match old_parsed {
                Ok(report) => Some(report),
                Err(SuiteReportError::CollectionFailure(_)) => None,
                Err(err) => {
                    result.ok = false;
                    result.witness_results.push(WitnessResult {
                        witness_id: suite.witness.id.clone(),
                        description: format!("{runner:?} {}", suite.selector),
                        passed: false,
                        error: Some(format!(
                            "Red-to-green rejected: baseline suite failed on the base frontier ({err})"
                        )),
                        sandbox: old_telemetry,
                        counterexample: None,
                    });
                    return Ok(());
                }
            }
        } else {
            None
        };

        let mut red = red_base.clone();
        red.upsert_node(
            candidate
                .get_node(&suite.node)
                .ok_or("Missing test node")?
                .clone(),
        );
        let mut red_workspace = None;
        let (red_parsed, red_telemetry) = run_report_suite_cached(
            cache,
            registry,
            runner,
            cmd,
            &red,
            suite,
            &suite.witness.code,
            &mut red_workspace,
            policy,
            result,
        )?;
        let red_report = match red_parsed {
            Ok(report) => report,
            Err(err) => {
                result.ok = false;
                result.witness_results.push(WitnessResult {
                    witness_id: suite.witness.id.clone(),
                    description: format!("{runner:?} {}", suite.selector),
                    passed: false,
                    error: Some(format!(
                        "Red-to-green rejected on the base frontier: {err}"
                    )),
                    sandbox: red_telemetry,
                    counterexample: None,
                });
                return Ok(());
            }
        };

        let plan = build_evidence_plan(
            suite.language,
            &suite.path,
            old_source.as_deref(),
            &suite.witness.code,
            old_report.as_ref(),
            &green_report,
        );
        let (ok, mut cases) = evaluate_suite_reports(
            runner,
            &suite.path,
            old_report.as_ref(),
            Some(&red_report),
            &green_report,
            &plan,
        );
        for c in &mut cases {
            c.sandbox.clone_from(&green_telemetry);
        }
        result.ok &= ok;
        result.witness_results.extend(cases);
        Ok(())
    }

    /// Only a completed process reporting failure is evidence for rollback.
    pub fn probe(
        &self,
        registry: &LanguageRegistry,
        graph: &SemanticGraph,
    ) -> Result<Option<String>, String> {
        self.probe_with_sandbox(registry, graph, &SandboxPolicy::default())
    }

    /// Execute Loop-2 behavioral probes under `policy`, returning only a failure summary string.
    pub fn probe_with_sandbox(
        &self,
        registry: &LanguageRegistry,
        graph: &SemanticGraph,
        policy: &SandboxPolicy,
    ) -> Result<Option<String>, String> {
        Ok(self
            .probe_with_sandbox_detailed(registry, graph, policy)?
            .map(|failure| failure.reason))
    }

    /// Execute legacy and structured Loop-2 behavioral probes under `policy`, preserving
    /// any parsed minimal [`ket_core::CounterexampleTrace`] on failure.
    pub fn probe_with_sandbox_detailed(
        &self,
        registry: &LanguageRegistry,
        graph: &SemanticGraph,
        policy: &SandboxPolicy,
    ) -> Result<Option<ProbeFailure>, String> {
        self.probe_observed(registry, graph, policy, |_| {})
    }

    /// Forward kernel and canary observations without exposing probe output.
    pub fn probe_observed(
        &self,
        registry: &LanguageRegistry,
        graph: &SemanticGraph,
        policy: &SandboxPolicy,
        mut observe: impl FnMut(&ket_core::SandboxTelemetry),
    ) -> Result<Option<ProbeFailure>, String> {
        self.require_trust()?;
        if !self.has_background_probes() {
            return Ok(None);
        }
        let fallback_timeout = self.timeout();
        let workspace = projected(registry, graph)?;
        let probe_policy = workspace
            .policy_with_deps(policy)
            .with_timeout(fallback_timeout);
        for (index, command) in self.probes.iter().enumerate() {
            let output = execute(&workspace.root, command, None, &probe_policy)?;
            observe(&output.telemetry);
            if !output.success {
                return Ok(Some(ProbeFailure {
                    probe_id: format!("probe-{}", index + 1),
                    reason: format!("Loop-2 probe {} failed: {}", index + 1, output.status_desc),
                    counterexample: None,
                    is_structured_probe: false,
                }));
            }
        }
        let dep_policy = workspace.policy_with_deps(policy);
        for probe in self
            .behavioral_probes
            .iter()
            .filter(|p| p.run_as_background_probe)
        {
            let (res, _) = execute_behavioral_probe(
                &workspace.root,
                graph,
                probe,
                &dep_policy,
                fallback_timeout,
                None,
                true,
            )?;
            if let Some(t) = &res.sandbox {
                observe(t);
            }
            if !res.passed {
                return Ok(Some(ProbeFailure {
                    probe_id: probe.id.clone(),
                    reason: res
                        .error
                        .unwrap_or_else(|| format!("Behavioral probe '{}' failed", probe.id)),
                    counterexample: res.counterexample,
                    is_structured_probe: true,
                }));
            }
        }
        Ok(None)
    }

    /// Execute all configured local-landing raw and behavioral probes (plus any integration probes
    /// targeting `target_track`) synchronously before publication, running independent probes in
    /// parallel in isolated workspaces and failing closed on failure, timeout, cancellation,
    /// missing runners, or untrusted runner policy.
    pub fn verify_landing_probes_with_sandbox(
        &self,
        registry: &LanguageRegistry,
        graph: &SemanticGraph,
        target_track: Option<&str>,
        cache: Option<&VerificationCache>,
        policy: &SandboxPolicy,
        result: &mut VerificationResult,
    ) -> Result<(), String> {
        enum LandingProbeTask<'a> {
            Raw {
                index: usize,
                command: &'a [String],
            },
            Behavioral(&'a BehavioralProbeConfig),
        }

        let mut tasks: Vec<LandingProbeTask<'_>> = Vec::new();
        for (index, command) in self.probes.iter().enumerate() {
            tasks.push(LandingProbeTask::Raw { index, command });
        }
        for probe in &self.behavioral_probes {
            if probe.run_as_background_probe
                || target_track.is_some_and(|track| probe.requires_on_integrate(track))
            {
                tasks.push(LandingProbeTask::Behavioral(probe));
            }
        }
        if tasks.is_empty() {
            return Ok(());
        }
        self.require_trust()?;
        if policy.is_cancelled() {
            return Err("Verification cancelled before executing probes".into());
        }

        let start = Instant::now();
        let fallback_timeout = self.timeout();

        let run_task = |task: &LandingProbeTask<'_>| -> (WitnessResult, bool, bool) {
            if policy.is_cancelled() {
                let (id, desc) = match task {
                    LandingProbeTask::Raw { index, .. } => (
                        format!("probe:probe-{}", index + 1),
                        format!("probe {}", index + 1),
                    ),
                    LandingProbeTask::Behavioral(probe) => (
                        format!("probe:{}", probe.id),
                        format!("{} probe {}", probe.kind.as_str(), probe.id),
                    ),
                };
                return (
                    WitnessResult {
                        witness_id: id,
                        description: desc,
                        passed: false,
                        error: Some("Verification cancelled before executing probe".into()),
                        sandbox: None,
                        counterexample: None,
                    },
                    false,
                    false,
                );
            }
            let workspace = match projected(registry, graph) {
                Ok(ws) => ws,
                Err(err) => {
                    let (id, desc) = match task {
                        LandingProbeTask::Raw { index, .. } => (
                            format!("probe:probe-{}", index + 1),
                            format!("probe {}", index + 1),
                        ),
                        LandingProbeTask::Behavioral(probe) => (
                            format!("probe:{}", probe.id),
                            format!("{} probe {}", probe.kind.as_str(), probe.id),
                        ),
                    };
                    return (
                        WitnessResult {
                            witness_id: id,
                            description: desc,
                            passed: false,
                            error: Some(format!("Failed to project probe workspace: {err}")),
                            sandbox: None,
                            counterexample: None,
                        },
                        false,
                        false,
                    );
                }
            };
            match task {
                LandingProbeTask::Raw { index, command } => {
                    let probe_id = format!("probe:probe-{}", index + 1);
                    let description = format!("probe {}", index + 1);
                    let Some((program, rest_args)) = command.split_first() else {
                        return (
                            WitnessResult {
                                witness_id: probe_id,
                                description,
                                passed: false,
                                error: Some(format!("Probe {} has an empty command", index + 1)),
                                sandbox: None,
                                counterexample: None,
                            },
                            false,
                            false,
                        );
                    };
                    let arg_refs: Vec<&str> = rest_args.iter().map(String::as_str).collect();
                    let probe_policy = workspace
                        .policy_with_deps(policy)
                        .with_timeout(fallback_timeout);
                    let check = match run_sandboxed_witness_with_policy(
                        program,
                        &arg_refs,
                        &workspace.root,
                        &probe_policy,
                    ) {
                        Ok(output) if output.cancelled => WitnessResult {
                            witness_id: probe_id,
                            description,
                            passed: false,
                            error: Some(format!("Probe {} cancelled", index + 1)),
                            sandbox: Some(output.telemetry),
                            counterexample: None,
                        },
                        Ok(output) if output.timed_out => WitnessResult {
                            witness_id: probe_id,
                            description,
                            passed: false,
                            error: Some(format!(
                                "Probe {} timed out: {}",
                                index + 1,
                                output.status_desc
                            )),
                            sandbox: Some(output.telemetry),
                            counterexample: None,
                        },
                        Ok(output) if output.exit_code.is_none() => WitnessResult {
                            witness_id: probe_id,
                            description,
                            passed: false,
                            error: Some(format!(
                                "Probe {} did not complete cleanly: {}",
                                index + 1,
                                output.status_desc
                            )),
                            sandbox: Some(output.telemetry),
                            counterexample: None,
                        },
                        Ok(output) if output.success => WitnessResult {
                            witness_id: probe_id,
                            description,
                            passed: true,
                            error: None,
                            sandbox: Some(output.telemetry),
                            counterexample: None,
                        },
                        Ok(output) => {
                            let detail = if !output.stderr.trim().is_empty() {
                                format!(
                                    "Probe {} failed ({}): {}",
                                    index + 1,
                                    output.status_desc,
                                    output.stderr.trim()
                                )
                            } else if !output.stdout.trim().is_empty() {
                                format!(
                                    "Probe {} failed ({}): {}",
                                    index + 1,
                                    output.status_desc,
                                    output.stdout.trim()
                                )
                            } else {
                                format!("Probe {} failed: {}", index + 1, output.status_desc)
                            };
                            WitnessResult {
                                witness_id: probe_id,
                                description,
                                passed: false,
                                error: Some(detail),
                                sandbox: Some(output.telemetry),
                                counterexample: None,
                            }
                        }
                        Err(err) => WitnessResult {
                            witness_id: probe_id,
                            description,
                            passed: false,
                            error: Some(format!(
                                "Probe {} runner unavailable (Cannot run {program}: {err})",
                                index + 1
                            )),
                            sandbox: None,
                            counterexample: None,
                        },
                    };
                    (check, false, false)
                }
                LandingProbeTask::Behavioral(probe) => {
                    let dep_policy = workspace.policy_with_deps(policy);
                    let (check, cache_hit) = execute_behavioral_probe_for_landing(
                        &workspace.root,
                        graph,
                        probe,
                        &dep_policy,
                        fallback_timeout,
                        cache,
                    );
                    let cache_eligible = cache.is_some() && probe.allow_cache && probe.seed.is_some();
                    (check, cache_hit, cache_eligible)
                }
            }
        };

        let outcomes: Vec<(WitnessResult, bool, bool)> = if tasks.len() == 1 {
            vec![run_task(&tasks[0])]
        } else {
            let max_workers = std::thread::available_parallelism()
                .map_or(4, |n| n.get().clamp(2, 8))
                .min(tasks.len());
            let next_idx = std::sync::atomic::AtomicUsize::new(0);
            let slots: std::sync::Mutex<Vec<Option<(WitnessResult, bool, bool)>>> =
                std::sync::Mutex::new((0..tasks.len()).map(|_| None).collect());
            std::thread::scope(|scope| {
                for _ in 0..max_workers {
                    scope.spawn(|| loop {
                        let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        if idx >= tasks.len() {
                            break;
                        }
                        let outcome = run_task(&tasks[idx]);
                        let mut guard = slots
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        guard[idx] = Some(outcome);
                    });
                }
            });
            slots
                .into_inner()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .into_iter()
                .flatten()
                .collect()
        };

        for (check, cache_hit, cache_eligible) in outcomes {
            if cache_hit {
                result.timings.cache_hits += 1;
            } else if cache_eligible {
                result.timings.cache_misses += 1;
            }
            result.ok &= check.passed;
            result.witness_results.push(check);
        }

        let ms = start.elapsed().as_secs_f64() * 1000.0;
        result.timings.witnesses_ms += ms;
        result.timings.total_ms += ms;
        result.sandbox = aggregate_sandbox_telemetry(&result.witness_results);
        Ok(())
    }

    /// Synchronously execute behavioral probes configured with `requireOnIntegrateTracks` matching
    /// `target_track`, appending structured [`WitnessResult`] entries (with counterexamples) to `result`.
    pub fn verify_integration_probes_cached_with_sandbox(
        &self,
        registry: &LanguageRegistry,
        graph: &SemanticGraph,
        target_track: &str,
        cache: Option<&VerificationCache>,
        policy: &SandboxPolicy,
        result: &mut VerificationResult,
    ) -> Result<(), String> {
        if !self.has_integration_probes(target_track) {
            return Ok(());
        }
        self.require_trust()?;
        let start = Instant::now();
        let fallback_timeout = self.timeout();
        let workspace = projected(registry, graph)?;
        let dep_policy = workspace.policy_with_deps(policy);
        for probe in self
            .behavioral_probes
            .iter()
            .filter(|p| p.requires_on_integrate(target_track))
        {
            let (check, decision) = crate::probes::execute_behavioral_probe_detailed(
                &workspace.root,
                graph,
                probe,
                &dep_policy,
                fallback_timeout,
                cache,
                false,
            )?;
            match decision.outcome {
                EvidenceOutcome::Reused => {
                    result.timings.cache_hits += 1;
                }
                EvidenceOutcome::Recomputed => {
                    result.timings.cache_misses += 1;
                }
                _ => {}
            }
            result.timings.evidence.record(decision);
            result.ok &= check.passed;
            result.witness_results.push(check);
            if !result.ok {
                break;
            }
        }
        let ms = start.elapsed().as_secs_f64() * 1000.0;
        result.timings.witnesses_ms += ms;
        result.timings.total_ms += ms;
        result.sandbox = aggregate_sandbox_telemetry(&result.witness_results);
        Ok(())
    }
}
