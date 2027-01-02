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

pub(crate) use cases::{build_evidence_plan, evaluate_suite_reports, EvidencePlan};
use crate::cache::{NonDeterminismPolicy, VerificationCache};
use crate::probes::{
    execute_behavioral_probe, execute_behavioral_probe_for_landing, BehavioralProbeConfig,
    ProbeFailure,
};
use crate::test_runner::{OverlapPolicy, TestRunnerConfig};
use crate::{
    aggregate_sandbox_telemetry, asset_bytes, run_sandboxed_witness_with_policy,
    verification::Workspace, LanguageRegistry, SandboxPolicy,
};
use ket_core::{
    render_node_body, EvidenceOutcome, NodeKind, SemanticGraph, VerificationResult, Witness,
    WitnessResult,
};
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

impl Runner {
    /// Stable first-party plugin identifier corresponding to this runner variant.
    pub const fn as_plugin_id(self) -> &'static str {
        match self {
            Self::Vitest => "vitest",
            Self::Jest => "jest",
            Self::Pytest => "pytest",
            Self::Cargo => "cargo",
        }
    }

    /// Resolve a first-party plugin identifier back into its legacy [`Runner`] variant, if any.
    pub fn from_plugin_id(id: &str) -> Option<Self> {
        match id {
            "vitest" => Some(Self::Vitest),
            "jest" => Some(Self::Jest),
            "pytest" => Some(Self::Pytest),
            "cargo" => Some(Self::Cargo),
            _ => None,
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct TestPolicy {
    pub runners: BTreeMap<Runner, Vec<String>>,
    /// Independent versioned test runner plugin configurations (first-party or signed external).
    #[serde(
        default,
        alias = "runner_plugins",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub runner_plugins: BTreeMap<String, TestRunnerConfig>,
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
    /// Optional workspace-level toggle for batching compatible selectors into one invocation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batching: Option<bool>,
    /// Optional workspace-level toggle for negotiated persistent warm test workers.
    #[serde(
        default,
        alias = "warm_workers",
        skip_serializing_if = "Option::is_none"
    )]
    pub warm_workers: Option<bool>,
    /// Optional workspace-level toggle for Cargo compiled test artifact reuse.
    #[serde(
        default,
        alias = "reuse_cargo_artifacts",
        skip_serializing_if = "Option::is_none"
    )]
    pub reuse_cargo_artifacts: Option<bool>,
    /// Policy controlling overlapping discovery across multiple runners (`error` or `run_all`).
    #[serde(
        default,
        alias = "overlap_policy",
        skip_serializing_if = "OverlapPolicy::is_default"
    )]
    pub overlap_policy: OverlapPolicy,
    /// Optional explicit ownership mapping (`relativeFilePath -> runnerKey`) to disambiguate overlaps.
    #[serde(
        default,
        alias = "suite_owners",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub suite_owners: BTreeMap<String, String>,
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

    /// Returns `true` if any legacy or plugin test suite runner is configured.
    pub const fn has_configured_runners(&self) -> bool {
        !self.runners.is_empty() || !self.runner_plugins.is_empty()
    }

    /// Total number of configured test suite runners (legacy plus independent plugin entries).
    pub const fn configured_runner_count(&self) -> usize {
        self.runners.len() + self.runner_plugins.len()
    }

    /// Return deterministic names of configured test suite runners.
    pub fn configured_suite_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .runners
            .keys()
            .map(|r| format!("{r:?}").to_ascii_lowercase())
            .collect();
        for key in self.runner_plugins.keys() {
            if !names.contains(key) {
                names.push(key.clone());
            }
        }
        names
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
            || self.runner_plugins.values().any(|cfg| {
                cfg.languages.is_empty()
                    || cfg
                        .languages
                        .iter()
                        .any(|lang| lang == "*" || lang == language)
            })
    }

    pub fn require_trust(&self) -> Result<(), String> {
        if (self.has_configured_runners()
            || !self.probes.is_empty()
            || !self.behavioral_probes.is_empty())
            && std::env::var_os("KET_TRUST_PROJECT_RUNNERS").as_deref() != Some("1".as_ref())
        {
            return Err("Project runners disabled. Review .ket/config.json and the project before setting KET_TRUST_PROJECT_RUNNERS=1".into());
        }
        for cmd in self
            .runners
            .values()
            .chain(self.runner_plugins.values().map(|cfg| &cfg.command))
            .chain(&self.probes)
        {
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

pub(crate) fn python_file(path: &str) -> bool {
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
    language: &'static str,
}

pub(crate) fn relative_file(path: &str, specifier: &str) -> Option<String> {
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

pub(crate) fn extract_rust_cases(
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
                    description: selector,
                    code,
                    target_nodes: targets.into_iter().collect(),
                },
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
            let skip_blood_compat = self
                .runner_plugins
                .values()
                .any(|cfg| cfg.plugin.as_deref() == Some("blood"))
                || self.runner_plugins.contains_key("blood");
            plugins::verify(
                registry,
                candidate,
                self.red_to_green.then_some(red_base),
                None,
                (&self.behavioral_probes, cache),
                skip_blood_compat,
                &policy.clone().with_timeout(suite_timeout),
                result,
            )?;
        }
        if !self.has_configured_runners() || !result.ok {
            return Ok(());
        }
        let suite_policy = policy.clone().with_timeout(suite_timeout);
        crate::test_runner::verify_suites_via_plugins(
            self,
            registry,
            base,
            red_base,
            candidate,
            cache,
            &suite_policy,
            result,
        )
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
            let skip_blood_compat = self
                .runner_plugins
                .values()
                .any(|cfg| cfg.plugin.as_deref() == Some("blood"))
                || self.runner_plugins.contains_key("blood");
            plugins::verify(
                registry,
                graph,
                None,
                suite_ids,
                (&self.behavioral_probes, cache),
                skip_blood_compat,
                &policy.clone().with_timeout(suite_timeout),
                result,
            )?;
        }
        if !self.has_configured_runners() || !result.ok {
            return Ok(());
        }
        let suite_policy = policy.clone().with_timeout(suite_timeout);
        crate::test_runner::verify_selected_suites_via_plugins(
            self,
            registry,
            graph,
            suite_ids,
            cache,
            &suite_policy,
            result,
        )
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
