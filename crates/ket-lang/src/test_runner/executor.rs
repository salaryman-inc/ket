//! Unified Ket-owned test runner discovery, affected-test selection, batching, caching,
//! warm worker execution, Cargo artifact reuse, red-to-green evaluation, and timing breakdown.

use super::cargo_artifacts::{
    acquire_cargo_test_binaries, execute_validated_cargo_binary, parse_cargo_libtest_output,
    select_binaries_for_path, split_cargo_test_command,
};
use super::contract::{
    validate_discovery_response, validate_invocation_plan, DiscoveredSuite, DiscoveryFileInput,
    DiscoveryRequest, DiscoverySymbolInput, InvocationBatch, NormalizedCaseResult,
    NormalizedSuiteReport, ParseResultsRequest, PlanRequest, RunnerExecutionMode,
    RunnerPluginIdentity, SelectedSuiteTarget, TestGranularity, TestRunnerCapabilities,
    TestRunnerConfig, WarmRunRequest,
};
use super::registry::{check_overlapping_discovery, OverlapCheckEntry, TestRunnerPlugin};
use super::warm_worker::{
    compute_warm_worker_environment_fingerprint, run_on_warm_test_worker, WarmTestWorkerKey,
};
use crate::cache::{
    config_and_asset_digest_for_suite_checked, hash_plugin_suite_spec,
    sandbox_policy_bypass_reason, subgraph_nondeterminism_reason, suite_subgraph_nodes,
    verifier_fingerprint_for_runner_plugin_checked, CacheLookupResult, CachedVerificationPayload,
    DeterminismTier, VerificationCache, VerificationCacheKey,
};
use crate::suites::{
    build_evidence_plan, evaluate_suite_reports, extract_rust_cases, python_file, CaseOutcome,
    EvidencePlan, Runner, TestPolicy,
};
use crate::verification::Workspace;
use crate::{
    aggregate_sandbox_telemetry, asset_bytes, run_sandboxed_witness_with_policy, LanguageRegistry,
    SandboxPolicy,
};
use ket_core::{
    render_node_body, CheckDeterminismClass, EvidenceDecision, EvidenceOutcome, EvidenceReason,
    NodeId, NodeKind, PerRunnerTimingSummary, PhaseMeasurement, RunnerTimingBreakdown,
    SandboxTelemetry, SemanticGraph, VerificationResult, Witness, WitnessResult,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

const SUITE_CONFIG_MARKERS: &[&str] = &[
    "package.json",
    "Cargo.toml",
    "Cargo.lock",
    "pyproject.toml",
];

/// Effective resolved runner entry combining legacy `tests.runners` and `tests.runnerPlugins`.
#[derive(Debug, Clone)]
pub struct ResolvedRunnerEntry {
    pub runner_key: String,
    pub plugin_id: String,
    pub config: TestRunnerConfig,
    pub plugin: Arc<dyn TestRunnerPlugin>,
    pub capabilities: TestRunnerCapabilities,
    pub legacy_runner: Option<Runner>,
}

/// Authorized discovery snapshot built from a [`SemanticGraph`] excluding secrets and opaque scopes.
#[derive(Debug, Clone)]
pub struct AuthorizedDiscoverySnapshot {
    pub files: Vec<DiscoveryFileInput>,
    pub symbols: Vec<DiscoverySymbolInput>,
    pub authorized_node_ids: BTreeSet<NodeId>,
}

/// Build an authorized discovery input snapshot from `graph`, excluding secrets and confidential/opaque nodes.
pub fn build_authorized_discovery_snapshot(
    graph: &SemanticGraph,
) -> Result<AuthorizedDiscoverySnapshot, String> {
    let mut files = Vec::new();
    let mut symbols = Vec::new();
    let mut authorized_node_ids = BTreeSet::new();
    let mut asset_paths = BTreeSet::new();
    let mut non_asset_by_path: BTreeMap<String, Vec<&ket_core::SemanticNode>> = BTreeMap::new();

    for node in graph.nodes.values() {
        if node.kind.is_secret() || node.is_opaque_scope() || node.is_confidential() {
            continue;
        }
        authorized_node_ids.insert(node.id.clone());
        symbols.push(DiscoverySymbolInput {
            node_id: node.id.clone(),
            module: node.module.as_str().to_owned(),
            name: node.name.clone(),
            kind: format!("{:?}", node.kind),
            language: node.language.as_str().to_owned(),
            file_path: node.file_path.as_deref().map(str::to_owned),
            exported: node.exported,
            edges: node.edges.iter().map(|e| e.to.as_str().to_owned()).collect(),
        });

        let Some(path) = node.file_path.as_deref() else {
            continue;
        };
        if node.kind == NodeKind::Asset {
            if let Ok(bytes) = asset_bytes(node) {
                if let Ok(source) = String::from_utf8(bytes) {
                    asset_paths.insert(path.to_owned());
                    let lang = infer_asset_language(path, node.language.as_str());
                    files.push(DiscoveryFileInput {
                        path: path.to_owned(),
                        language: lang,
                        node_id: node.id.clone(),
                        source,
                    });
                }
            }
        } else if node.language == "rs" {
            let rust_cases = extract_rust_cases(graph, node)?;
            if !rust_cases.is_empty() {
                let text = format!(
                    "{}\n{}",
                    node.leading_trivia.as_deref().unwrap_or_default(),
                    render_node_body(node, graph)?
                );
                files.push(DiscoveryFileInput {
                    path: path.to_owned(),
                    language: "rs".to_owned(),
                    node_id: node.id.clone(),
                    source: text,
                });
            }
        } else {
            non_asset_by_path
                .entry(path.to_owned())
                .or_default()
                .push(node);
        }
    }

    for (path, mut nodes) in non_asset_by_path {
        if asset_paths.contains(&path) {
            continue;
        }
        nodes.sort_by(|a, b| a.order_rank.cmp(&b.order_rank).then(a.id.cmp(&b.id)));
        let Some(first) = nodes.first() else {
            continue;
        };
        let mut combined = String::new();
        for node in &nodes {
            if let Some(ref trivia) = node.leading_trivia {
                combined.push_str(trivia);
            }
            if let Ok(rendered) = render_node_body(node, graph) {
                combined.push_str(&rendered);
                if !combined.ends_with('\n') {
                    combined.push('\n');
                }
            }
        }
        files.push(DiscoveryFileInput {
            path,
            language: first.language.as_str().to_owned(),
            node_id: first.id.clone(),
            source: combined,
        });
    }

    files.sort_by(|a, b| a.path.cmp(&b.path).then(a.node_id.cmp(&b.node_id)));
    symbols.sort_by(|a, b| a.node_id.cmp(&b.node_id));
    Ok(AuthorizedDiscoverySnapshot {
        files,
        symbols,
        authorized_node_ids,
    })
}

fn infer_asset_language(path: &str, node_lang: &str) -> String {
    if python_file(path) {
        return "py".to_owned();
    }
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default();
    if ["ts", "tsx", "js", "jsx", "mjs", "cjs"]
        .iter()
        .any(|e| ext.eq_ignore_ascii_case(e))
    {
        return "ts".to_owned();
    }
    if ext.eq_ignore_ascii_case("rs") {
        return "rs".to_owned();
    }
    if ext.eq_ignore_ascii_case("blood") {
        return "blood".to_owned();
    }
    node_lang.to_owned()
}

/// Resolve all configured runners from `policy` (both legacy `tests.runners` and `tests.runnerPlugins`)
/// against `registry.test_runners()`, validating contract version and capabilities fail-closed.
pub fn resolve_configured_runners(
    policy: &TestPolicy,
    registry: &LanguageRegistry,
) -> Result<Vec<ResolvedRunnerEntry>, String> {
    let runners_reg = registry.test_runners();
    let mut resolved = Vec::new();
    let mut seen_keys = BTreeSet::new();

    for (runner, argv) in &policy.runners {
        let key = runner.as_plugin_id().to_owned();
        if policy.runner_plugins.contains_key(&key) {
            return Err(format!(
                "Runner '{key}' is configured in both `tests.runners` and `tests.runnerPlugins`; configure it in only one place"
            ));
        }
        let cfg = TestRunnerConfig {
            plugin: Some(key.clone()),
            command: argv.clone(),
            ..TestRunnerConfig::default()
        };
        let (plugin, capabilities) = runners_reg.resolve_and_validate(&key, &cfg)?;
        seen_keys.insert(key.clone());
        resolved.push(ResolvedRunnerEntry {
            runner_key: key.clone(),
            plugin_id: key,
            config: cfg,
            plugin,
            capabilities,
            legacy_runner: Some(*runner),
        });
    }

    for (key, cfg) in &policy.runner_plugins {
        if !seen_keys.insert(key.clone()) {
            continue;
        }
        let (plugin, capabilities) = runners_reg.resolve_and_validate(key, cfg)?;
        let plugin_id = cfg.resolved_plugin_id(key).to_owned();
        let legacy_runner = Runner::from_plugin_id(&plugin_id);
        resolved.push(ResolvedRunnerEntry {
            runner_key: key.clone(),
            plugin_id,
            config: cfg.clone(),
            plugin,
            capabilities,
            legacy_runner,
        });
    }

    Ok(resolved)
}

fn discover_for_runner(
    entry: &ResolvedRunnerEntry,
    snapshot: &AuthorizedDiscoverySnapshot,
) -> Result<Vec<DiscoveredSuite>, String> {
    let req = DiscoveryRequest {
        runner_id: entry.runner_key.clone(),
        options: entry.config.options.clone(),
        files: snapshot.files.clone(),
        symbols: snapshot.symbols.clone(),
    };
    let resp = entry.plugin.discover(&req)?;
    validate_discovery_response(&entry.plugin_id, &resp, &snapshot.authorized_node_ids)?;
    let suites = resp
        .suites
        .into_iter()
        .filter(|s| {
            entry.capabilities.supports_language(&s.language)
                && (entry.config.languages.is_empty()
                    || entry.config.languages.iter().any(|l| l == &s.language))
                && entry.config.matches_path(&s.file_path)
        })
        .collect();
    Ok(suites)
}

/// Discover all suites across all configured test runner plugins on `graph`.
pub fn discover_plugin_suites_for_policy(
    policy: &TestPolicy,
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
) -> Result<Vec<(ResolvedRunnerEntry, Vec<DiscoveredSuite>)>, String> {
    let runners = resolve_configured_runners(policy, registry)?;
    if runners.is_empty() {
        return Ok(Vec::new());
    }
    let snapshot = build_authorized_discovery_snapshot(graph)?;
    let mut all = Vec::with_capacity(runners.len());
    let mut overlap_entries = Vec::new();
    for entry in runners {
        let suites = discover_for_runner(&entry, &snapshot)?;
        all.push((entry, suites));
    }
    for (entry, suites) in &all {
        for suite in suites {
            overlap_entries.push(OverlapCheckEntry {
                runner_key: &entry.runner_key,
                plugin_id: &entry.plugin_id,
                file_path: &suite.file_path,
                suite_id: &suite.id,
                has_explicit_filter: entry.config.has_explicit_path_filter(),
            });
        }
    }
    check_overlapping_discovery(&overlap_entries, policy.overlap_policy, &policy.suite_owners)?;
    for (entry, suites) in &mut all {
        suites.retain(|suite| {
            policy
                .suite_owners
                .get(&suite.file_path)
                .is_none_or(|owner| owner == &entry.runner_key)
        });
    }
    Ok(all)
}

fn suite_to_witness(suite: &DiscoveredSuite) -> Witness {
    let mut targets: BTreeSet<String> = suite.bound_node_ids();
    if targets.is_empty() {
        targets.insert(suite.source_node_id.clone());
    }
    Witness {
        id: suite.id.clone(),
        description: suite.selector.clone(),
        code: suite.code.clone(),
        target_nodes: targets.into_iter().collect(),
    }
}

fn should_batch_runner(
    policy: &TestPolicy,
    entry: &ResolvedRunnerEntry,
) -> bool {
    if !entry.capabilities.supports_batching {
        return false;
    }
    if let Some(explicit) = entry.config.batching {
        return explicit;
    }
    if let Some(global) = policy.batching {
        return global;
    }
    if entry.legacy_runner.is_none() {
        return true;
    }
    match entry.legacy_runner {
        Some(Runner::Pytest) => {
            if policy.runner_plugins.contains_key(&entry.runner_key) {
                return true;
            }
            command_looks_like_standard_pytest(&entry.config.command)
        }
        Some(Runner::Jest) => {
            if policy.runner_plugins.contains_key(&entry.runner_key) {
                return true;
            }
            command_looks_like_standard_js_runner(&entry.config.command, "jest")
        }
        Some(Runner::Vitest) => {
            if policy.runner_plugins.contains_key(&entry.runner_key) {
                return true;
            }
            command_looks_like_standard_js_runner(&entry.config.command, "vitest")
        }
        Some(Runner::Cargo) | None => true,
    }
}

fn command_looks_like_standard_pytest(cmd: &[String]) -> bool {
    let Some((prog, rest)) = cmd.split_first() else {
        return false;
    };
    let name = Path::new(prog)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(prog);
    if name.eq_ignore_ascii_case("pytest") {
        return true;
    }
    rest.windows(2).any(|w| w[0] == "-m" && w[1] == "pytest")
}

fn command_looks_like_standard_js_runner(cmd: &[String], needle: &str) -> bool {
    cmd.iter().any(|arg| {
        let lower = arg.to_ascii_lowercase();
        (lower == needle || lower.ends_with(&format!("/{needle}")) || lower.contains(&format!("/{needle}.")))
            && !lower.contains("mock-runner")
    })
}

fn should_use_warm_worker(policy: &TestPolicy, entry: &ResolvedRunnerEntry) -> bool {
    if !entry.capabilities.supports_persistent_worker {
        return false;
    }
    if let Some(explicit) = entry.config.warm_workers {
        return explicit;
    }
    policy.warm_workers.unwrap_or(false)
}

fn should_reuse_cargo_artifacts(policy: &TestPolicy, entry: &ResolvedRunnerEntry) -> bool {
    if !entry.capabilities.supports_compiled_artifacts || entry.plugin_id != "cargo" {
        return false;
    }
    if let Some(explicit) = entry.config.reuse_compiled_artifacts {
        return explicit;
    }
    policy.reuse_cargo_artifacts.unwrap_or(true)
}

fn projected(registry: &LanguageRegistry, graph: &SemanticGraph) -> Result<Workspace, String> {
    let mut workspace = Workspace::new(graph, &["package.json", "Cargo.toml", "pyproject.toml"])?;
    let files = registry.export_polyglot_graph(graph, &workspace.sources)?;
    let files = files.into_iter().map(Into::into).collect::<Vec<_>>();
    workspace.link_dependencies(&files)?;
    Ok(workspace)
}

#[allow(clippy::too_many_arguments)]
fn plugin_suite_cache_key(
    cache: Option<&VerificationCache>,
    identity: &RunnerPluginIdentity,
    entry: &ResolvedRunnerEntry,
    mode: &str,
    graph: &SemanticGraph,
    suite: &DiscoveredSuite,
    code: &str,
    all_suite_node_ids: &BTreeSet<NodeId>,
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
    let targets: Vec<String> = suite.bound_node_ids().into_iter().collect();
    let subgraph = suite_subgraph_nodes(
        graph,
        &suite.source_node_id,
        &suite.file_path,
        &suite.language,
        code,
        &targets,
    );
    if let Some((class, reason)) = subgraph_nondeterminism_reason(graph, &subgraph) {
        cache.record_bypass();
        return Err((class, reason));
    }
    let tier = DeterminismTier::DeterministicUnit;
    let salt = Some(cache.effective_salt_for_policy(policy));
    let verifier_fingerprint = verifier_fingerprint_for_runner_plugin_checked(
        identity,
        &entry.runner_key,
        &entry.config.command,
        &entry.config.options,
        &suite.language,
        graph,
        tier,
        salt.as_deref(),
        policy,
    )
    .map_err(|reason| {
        cache.record_bypass();
        (CheckDeterminismClass::EnvironmentDependent, reason)
    })?;
    let config_and_asset_digest = config_and_asset_digest_for_suite_checked(
        graph,
        SUITE_CONFIG_MARKERS,
        Some(&suite.source_node_id),
        all_suite_node_ids,
    )
    .map_err(|reason| {
        cache.record_bypass();
        (CheckDeterminismClass::EnvironmentDependent, reason)
    })?;
    Ok(VerificationCacheKey {
        verifier_fingerprint,
        witness_or_suite_hash: hash_plugin_suite_spec(
            identity,
            &entry.runner_key,
            &entry.config.command,
            mode,
            &suite.id,
            &suite.file_path,
            &suite.selector,
            code,
        ),
        transitive_subgraph_digest: graph.subgraph_digest(&subgraph),
        config_and_asset_digest,
    })
}

type CachedReportLookup = (
    Option<(NormalizedSuiteReport, Option<SandboxTelemetry>)>,
    Option<VerificationCacheKey>,
    CheckDeterminismClass,
    EvidenceOutcome,
    EvidenceReason,
);

#[allow(clippy::too_many_arguments)]
fn lookup_cached_normalized_report(
    cache: Option<&VerificationCache>,
    identity: &RunnerPluginIdentity,
    entry: &ResolvedRunnerEntry,
    mode: &str,
    graph: &SemanticGraph,
    suite: &DiscoveredSuite,
    code: &str,
    all_suite_node_ids: &BTreeSet<NodeId>,
    policy: &SandboxPolicy,
    result: &mut VerificationResult,
) -> CachedReportLookup {
    let tier = DeterminismTier::DeterministicUnit;
    let check_id = suite.id.clone();
    let key_res = plugin_suite_cache_key(
        cache,
        identity,
        entry,
        mode,
        graph,
        suite,
        code,
        all_suite_node_ids,
        policy,
    );
    match (cache, key_res) {
        (Some(c), Ok(k)) => match c.get_detailed(&k, tier) {
            CacheLookupResult::Hit(payload) => {
                if let CachedVerificationPayload::SuitePerCaseReport {
                    report: Ok(rep),
                    telemetry,
                } = *payload
                {
                    result.timings.cache_hits += 1;
                    let positive = rep.suite_errors.is_empty()
                        && rep
                            .cases
                            .iter()
                            .all(|c| matches!(c.outcome, CaseOutcome::Passed | CaseOutcome::Skipped));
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
                    let normalized = NormalizedSuiteReport {
                        suite_id: suite.id.clone(),
                        file_path: suite.file_path.clone(),
                        granularity: if entry.capabilities.supports_case_isolation {
                            TestGranularity::Case
                        } else {
                            TestGranularity::Suite
                        },
                        case_isolated: entry.capabilities.supports_case_isolation,
                        cases: rep
                            .cases
                            .into_iter()
                            .map(|c| NormalizedCaseResult {
                                id: c.id,
                                case_key: c.case_key,
                                group: c.group,
                                display_name: c.display_name,
                                outcome: c.outcome,
                                detail: c.detail,
                                duration_ms: None,
                            })
                            .collect(),
                        suite_errors: rep.suite_errors,
                    };
                    return (
                        Some((normalized, telemetry)),
                        Some(k),
                        CheckDeterminismClass::EnvironmentDependent,
                        EvidenceOutcome::Reused,
                        EvidenceReason::CacheHitFull,
                    );
                }
                result.timings.cache_misses += 1;
                (
                    None,
                    Some(k),
                    CheckDeterminismClass::EnvironmentDependent,
                    EvidenceOutcome::Recomputed,
                    EvidenceReason::CacheMiss,
                )
            }
            CacheLookupResult::Corrupt => {
                result.timings.cache_misses += 1;
                (
                    None,
                    Some(k),
                    CheckDeterminismClass::EnvironmentDependent,
                    EvidenceOutcome::Recomputed,
                    EvidenceReason::TamperedOrCorrupt,
                )
            }
            CacheLookupResult::Expired => {
                result.timings.cache_misses += 1;
                (
                    None,
                    Some(k),
                    CheckDeterminismClass::EnvironmentDependent,
                    EvidenceOutcome::Recomputed,
                    EvidenceReason::ExpiredTtl,
                )
            }
            CacheLookupResult::Bypassed(r) => (
                None,
                None,
                CheckDeterminismClass::EnvironmentDependent,
                EvidenceOutcome::Bypassed,
                r,
            ),
            CacheLookupResult::Miss => {
                result.timings.cache_misses += 1;
                (
                    None,
                    Some(k),
                    CheckDeterminismClass::EnvironmentDependent,
                    EvidenceOutcome::Recomputed,
                    EvidenceReason::CacheMiss,
                )
            }
        },
        (_, Err((class, reason))) => (None, None, class, EvidenceOutcome::Bypassed, reason),
        (None, Ok(_)) => (
            None,
            None,
            CheckDeterminismClass::EnvironmentDependent,
            EvidenceOutcome::Bypassed,
            EvidenceReason::CacheDisabled,
        ),
    }
}

struct SuiteExecutionOutcome {
    report: Result<NormalizedSuiteReport, String>,
    telemetry: Option<SandboxTelemetry>,
}

struct BatchRunMetrics {
    invocations: u32,
    batched_invocations: u32,
    worker_spawns: u32,
    worker_reuses: u32,
    worker_discards: u32,
    artifact_builds: u32,
    artifact_reuses: u32,
    widened_selections: u32,
    runner_startup_ms: Option<f64>,
    compilation_ms: Option<f64>,
    test_execution_ms: Option<f64>,
    result_processing_ms: Option<f64>,
    execution_mode: String,
}

impl Default for BatchRunMetrics {
    fn default() -> Self {
        Self {
            invocations: 0,
            batched_invocations: 0,
            worker_spawns: 0,
            worker_reuses: 0,
            worker_discards: 0,
            artifact_builds: 0,
            artifact_reuses: 0,
            widened_selections: 0,
            runner_startup_ms: None,
            compilation_ms: None,
            test_execution_ms: None,
            result_processing_ms: None,
            execution_mode: "evidence_cache".to_owned(),
        }
    }
}

fn add_opt_ms(slot: &mut Option<f64>, ms: f64) {
    *slot = Some(slot.unwrap_or(0.0) + ms);
}

#[allow(clippy::too_many_arguments)]
fn execute_runner_suites_batch(
    policy: &TestPolicy,
    entry: &ResolvedRunnerEntry,
    suites: &[&DiscoveredSuite],
    graph: &SemanticGraph,
    registry: &LanguageRegistry,
    workspace_slot: &mut Option<Workspace>,
    sandbox_policy: &SandboxPolicy,
    run_role: &str,
    metrics: &mut BatchRunMetrics,
) -> Result<BTreeMap<String, SuiteExecutionOutcome>, String> {
    if suites.is_empty() {
        return Ok(BTreeMap::new());
    }
    if workspace_slot.is_none() {
        *workspace_slot = Some(projected(registry, graph)?);
    }
    let workspace = workspace_slot
        .as_ref()
        .expect("workspace must be projected before execution");
    let effective_policy = entry.plugin.effective_sandbox_policy(sandbox_policy);

    if should_reuse_cargo_artifacts(policy, entry) {
        if let Some((program, build_args, harness_args)) =
            split_cargo_test_command(&entry.config.command)
        {
            return execute_cargo_with_artifacts(
                workspace,
                &program,
                &build_args,
                &harness_args,
                suites,
                &effective_policy,
                should_batch_runner(policy, entry),
                metrics,
            );
        }
    }

    let allow_batching = should_batch_runner(policy, entry);
    let requested_warm = should_use_warm_worker(policy, entry);
    let warm_spec = if requested_warm {
        entry
            .plugin
            .warm_worker_launch(&entry.config.command, &entry.config.options)?
    } else {
        None
    };

    let execution_mode = if warm_spec.is_some() {
        RunnerExecutionMode::WarmWorker
    } else if allow_batching && suites.len() > 1 {
        RunnerExecutionMode::Batched
    } else {
        RunnerExecutionMode::OneShot
    };
    execution_mode
        .as_str()
        .clone_into(&mut metrics.execution_mode);

    let report_dir = tempfile::Builder::new()
        .prefix(".ket-report-")
        .tempdir_in(&workspace.root)
        .map_err(|e| e.to_string())?;

    let preferred_granularity = entry.config.granularity.unwrap_or_else(|| {
        if entry.legacy_runner.is_some_and(|r| {
            matches!(r, Runner::Pytest | Runner::Jest | Runner::Vitest)
        }) {
            TestGranularity::File
        } else if entry.capabilities.supports_granularity(TestGranularity::Case)
            && suites.iter().any(|s| !s.cases.is_empty())
        {
            TestGranularity::Case
        } else if entry.capabilities.supports_granularity(TestGranularity::File) {
            TestGranularity::File
        } else {
            TestGranularity::Suite
        }
    });

    let targets: Vec<SelectedSuiteTarget> = suites
        .iter()
        .map(|s| SelectedSuiteTarget {
            suite_id: s.id.clone(),
            file_path: s.file_path.clone(),
            selector: s.selector.clone(),
            selected_case_ids: s.cases.iter().map(|c| c.id.clone()).collect(),
            selected_case_selectors: s.cases.iter().map(|c| c.selector.clone()).collect(),
        })
        .collect();

    let use_legacy_simple = run_role != "check"
        && !policy.red_to_green
        && entry.legacy_runner.is_some_and(|r| {
            matches!(r, Runner::Pytest | Runner::Jest | Runner::Vitest)
                && policy.runners.contains_key(&r)
        })
        && !allow_batching;
    let mut plan_options = entry.config.options.clone();
    if use_legacy_simple {
        plan_options.insert("ketSimpleFileMode".to_owned(), "true".to_owned());
    }

    let plan = plan_with_safe_widening(
        entry,
        &workspace.root,
        report_dir.path(),
        preferred_granularity,
        allow_batching,
        execution_mode,
        &targets,
        &plan_options,
        metrics,
    )?;

    let mut outcomes: BTreeMap<String, SuiteExecutionOutcome> = BTreeMap::new();
    let identity = entry.plugin.identity();

    for batch in &plan.batches {
        if batch.widened {
            metrics.widened_selections = metrics.widened_selections.saturating_add(1);
        }
        if batch.use_warm_worker {
            if let Some(ref spec) = warm_spec {
                let env_fingerprint = compute_warm_worker_environment_fingerprint(
                    &spec.program,
                    &entry.config.command,
                    graph,
                    &workspace.linked_dep_paths,
                );
                let (key, scope) = WarmTestWorkerKey::for_current_scope(
                    &identity.plugin_id,
                    &identity.plugin_version,
                    identity.artifact_sha512.as_deref().unwrap_or("first-party"),
                    &spec.worker_fingerprint,
                    env_fingerprint,
                    &effective_policy,
                    run_role,
                    &entry.runner_key,
                )?;
                let warm_request = WarmRunRequest {
                    request_id: format!("{}-{}", run_role, batch.batch_id),
                    runner_id: entry.runner_key.clone(),
                    workspace_root: workspace.root.to_string_lossy().into_owned(),
                    granularity: batch.granularity,
                    selectors: batch.warm_selectors.clone().unwrap_or_default(),
                    expected_suite_ids: batch.expected_suite_ids.clone(),
                    expected_case_ids: batch.expected_case_ids.clone(),
                    timeout_ms: None,
                    options: entry.config.options.clone(),
                };
                let warm_outcome = run_on_warm_test_worker(
                    key,
                    scope,
                    spec,
                    &workspace.root,
                    &workspace.linked_dep_paths,
                    warm_request,
                    &effective_policy,
                    !effective_policy.bypass_verification_cache,
                )?;
                metrics.invocations = metrics.invocations.saturating_add(1);
                if batch.expected_suite_ids.len() > 1 {
                    metrics.batched_invocations = metrics.batched_invocations.saturating_add(1);
                }
                if warm_outcome.worker_reused {
                    metrics.worker_reuses = metrics.worker_reuses.saturating_add(1);
                } else {
                    metrics.worker_spawns = metrics.worker_spawns.saturating_add(1);
                }
                if warm_outcome.worker_discarded {
                    metrics.worker_discards = metrics.worker_discards.saturating_add(1);
                }
                if let Some(start_ms) = warm_outcome.startup_ms {
                    add_opt_ms(&mut metrics.runner_startup_ms, start_ms);
                }
                add_opt_ms(&mut metrics.test_execution_ms, warm_outcome.execution_ms);

                let parse_start = Instant::now();
                if let Some(fatal) = warm_outcome.response.diagnostics.iter().find(|d| d.fatal) {
                    let msg = format!(
                        "Warm runner '{}' failed [{}]: {}",
                        entry.runner_key, fatal.code, fatal.message
                    );
                    for sid in &batch.expected_suite_ids {
                        outcomes.insert(
                            sid.clone(),
                            SuiteExecutionOutcome {
                                report: Err(msg.clone()),
                                telemetry: Some(warm_outcome.telemetry.clone()),
                            },
                        );
                    }
                    add_opt_ms(
                        &mut metrics.result_processing_ms,
                        parse_start.elapsed().as_secs_f64() * 1000.0,
                    );
                    continue;
                }
                if !warm_outcome.telemetry.violations.is_empty() {
                    let msg = format!(
                        "Sandbox violation in warm runner '{}': {:?}",
                        entry.runner_key, warm_outcome.telemetry.violations
                    );
                    for sid in &batch.expected_suite_ids {
                        outcomes.insert(
                            sid.clone(),
                            SuiteExecutionOutcome {
                                report: Err(msg.clone()),
                                telemetry: Some(warm_outcome.telemetry.clone()),
                            },
                        );
                    }
                    add_opt_ms(
                        &mut metrics.result_processing_ms,
                        parse_start.elapsed().as_secs_f64() * 1000.0,
                    );
                    continue;
                }
                if let Err(consistency_err) = validate_warm_exit_consistency(
                    &entry.runner_key,
                    &entry.plugin_id,
                    &warm_outcome.response,
                ) {
                    for sid in &batch.expected_suite_ids {
                        outcomes.insert(
                            sid.clone(),
                            SuiteExecutionOutcome {
                                report: Err(consistency_err.clone()),
                                telemetry: Some(warm_outcome.telemetry.clone()),
                            },
                        );
                    }
                    add_opt_ms(
                        &mut metrics.result_processing_ms,
                        parse_start.elapsed().as_secs_f64() * 1000.0,
                    );
                    continue;
                }
                let validated = validate_batch_reports(
                    &entry.runner_key,
                    batch,
                    warm_outcome.response.suites,
                    Some(&warm_outcome.telemetry),
                );
                add_opt_ms(
                    &mut metrics.result_processing_ms,
                    parse_start.elapsed().as_secs_f64() * 1000.0,
                );
                outcomes.extend(validated);
                continue;
            }
        }

        let exec_cwd = batch
            .cwd
            .as_deref()
            .map_or_else(|| workspace.root.clone(), |rel| workspace.root.join(rel));
        let arg_refs: Vec<&str> = batch.args.iter().map(String::as_str).collect();
        let dep_policy = workspace.policy_with_deps(&effective_policy);
        let exec_start = Instant::now();
        let output =
            run_sandboxed_witness_with_policy(&batch.program, &arg_refs, &exec_cwd, &dep_policy)
                .map_err(|e| format!("Cannot run {}: {e}", batch.program))?;
        let exec_ms = exec_start.elapsed().as_secs_f64() * 1000.0;
        add_opt_ms(&mut metrics.test_execution_ms, exec_ms);
        metrics.invocations = metrics.invocations.saturating_add(1);
        if batch.expected_suite_ids.len() > 1 {
            metrics.batched_invocations = metrics.batched_invocations.saturating_add(1);
        }

        if output.cancelled {
            return Err(format!("{}: Verification cancelled", batch.program));
        }

        let parse_start = Instant::now();
        let report_content = batch
            .report_path
            .as_deref()
            .and_then(|p| fs::read_to_string(p).ok());
        let parse_req = ParseResultsRequest {
            runner_id: entry.runner_key.clone(),
            batch_id: batch.batch_id.clone(),
            expected_suite_ids: batch.expected_suite_ids.clone(),
            expected_case_ids: batch.expected_case_ids.clone(),
            granularity: batch.granularity,
            exit_code: output.exit_code,
            timed_out: output.timed_out,
            cancelled: output.cancelled,
            status_desc: output.status_desc.clone(),
            stdout: output.stdout.clone(),
            stderr: output.stderr.clone(),
            report_content,
        };
        let parsed = entry.plugin.parse_results(&parse_req);
        add_opt_ms(
            &mut metrics.result_processing_ms,
            parse_start.elapsed().as_secs_f64() * 1000.0,
        );

        match parsed {
            Ok(resp) => {
                if let Some(fatal) = resp.diagnostics.iter().find(|d| d.fatal) {
                    let msg = format!(
                        "Runner '{}' parse failed [{}]: {}",
                        entry.runner_key, fatal.code, fatal.message
                    );
                    for sid in &batch.expected_suite_ids {
                        outcomes.insert(
                            sid.clone(),
                            SuiteExecutionOutcome {
                                report: Err(msg.clone()),
                                telemetry: Some(output.telemetry.clone()),
                            },
                        );
                    }
                    continue;
                }
                if !output.telemetry.violations.is_empty() {
                    let msg = format!(
                        "Sandbox violation in runner '{}': {:?}",
                        entry.runner_key, output.telemetry.violations
                    );
                    for sid in &batch.expected_suite_ids {
                        outcomes.insert(
                            sid.clone(),
                            SuiteExecutionOutcome {
                                report: Err(msg.clone()),
                                telemetry: Some(output.telemetry.clone()),
                            },
                        );
                    }
                    continue;
                }
                if let Err(consistency_err) = validate_exit_consistency(
                    &entry.runner_key,
                    &entry.plugin_id,
                    &output,
                    &resp.suites,
                ) {
                    for sid in &batch.expected_suite_ids {
                        outcomes.insert(
                            sid.clone(),
                            SuiteExecutionOutcome {
                                report: Err(consistency_err.clone()),
                                telemetry: Some(output.telemetry.clone()),
                            },
                        );
                    }
                    continue;
                }
                let validated = validate_batch_reports(
                    &entry.runner_key,
                    batch,
                    resp.suites,
                    Some(&output.telemetry),
                );
                outcomes.extend(validated);
            }
            Err(err) => {
                for sid in &batch.expected_suite_ids {
                    outcomes.insert(
                        sid.clone(),
                        SuiteExecutionOutcome {
                            report: Err(err.clone()),
                            telemetry: Some(output.telemetry.clone()),
                        },
                    );
                }
            }
        }
    }

    for suite in suites {
        if !outcomes.contains_key(&suite.id) {
            outcomes.insert(
                suite.id.clone(),
                SuiteExecutionOutcome {
                    report: Err(format!(
                        "Incomplete execution plan from runner '{}': suite '{}' was never scheduled",
                        entry.runner_key, suite.id
                    )),
                    telemetry: None,
                },
            );
        }
    }

    Ok(outcomes)
}

#[allow(clippy::too_many_arguments)]
fn plan_with_safe_widening(
    entry: &ResolvedRunnerEntry,
    workspace_root: &Path,
    report_dir: &Path,
    preferred: TestGranularity,
    allow_batching: bool,
    execution_mode: RunnerExecutionMode,
    targets: &[SelectedSuiteTarget],
    plan_options: &BTreeMap<String, String>,
    metrics: &mut BatchRunMetrics,
) -> Result<super::contract::InvocationPlan, String> {
    let candidates = match preferred {
        TestGranularity::Case => [
            TestGranularity::Case,
            TestGranularity::File,
            TestGranularity::Suite,
        ],
        TestGranularity::File => [
            TestGranularity::File,
            TestGranularity::Suite,
            TestGranularity::Case,
        ],
        TestGranularity::Suite => [
            TestGranularity::Suite,
            TestGranularity::File,
            TestGranularity::Case,
        ],
    };
    let mut last_unsupported: Vec<String> = Vec::new();
    for (idx, gran) in candidates.into_iter().enumerate() {
        if !entry.capabilities.supports_granularity(gran) {
            continue;
        }
        let req = PlanRequest {
            runner_id: entry.runner_key.clone(),
            command: entry.config.command.clone(),
            workspace_root: workspace_root.to_string_lossy().into_owned(),
            report_dir: report_dir.to_string_lossy().into_owned(),
            granularity: gran,
            allow_batching,
            execution_mode,
            targets: targets.to_vec(),
            options: plan_options.clone(),
        };
        let mut plan = entry.plugin.plan(&req)?;
        validate_invocation_plan(
            &entry.plugin_id,
            &plan,
            &entry.config.command,
            workspace_root,
            report_dir,
            false,
        )?;
        if plan.unsupported_selectors.is_empty() && !plan.batches.is_empty() {
            if idx > 0 {
                metrics.widened_selections = metrics.widened_selections.saturating_add(1);
                for batch in &mut plan.batches {
                    batch.widened = true;
                    if batch.widened_reason.is_none() {
                        batch.widened_reason = Some(format!(
                            "Safely widened selection from '{}' to '{}' because plugin '{}' did not support narrower selectors",
                            preferred.as_str(),
                            gran.as_str(),
                            entry.plugin_id
                        ));
                    }
                }
            }
            return Ok(plan);
        }
        last_unsupported = plan.unsupported_selectors;
    }
    Err(format!(
        "Test runner plugin '{}' cannot execute selected targets (unsupported selectors: {:?})",
        entry.plugin_id, last_unsupported
    ))
}

fn validate_exit_consistency(
    runner_key: &str,
    plugin_id: &str,
    output: &crate::WitnessExecOutput,
    suites: &[NormalizedSuiteReport],
) -> Result<(), String> {
    if output.timed_out {
        return Err(format!("Runner '{runner_key}' timed out: {}", output.status_desc));
    }
    if !output.success && output.exit_code.is_none() {
        return Err(format!(
            "Runner '{runner_key}' terminated without an exit code: {}",
            output.status_desc
        ));
    }
    if plugin_id == "pytest" {
        if let Some(code) = output.exit_code {
            if !matches!(code, 0 | 1) {
                return Err(format!(
                    "Runner '{runner_key}' exited with unexpected pytest code {code}: {}",
                    output.status_desc
                ));
            }
        }
    }
    let any_problem = suites.iter().any(|s| {
        !s.suite_errors.is_empty()
            || s.cases.iter().any(|c| {
                matches!(
                    c.outcome,
                    CaseOutcome::Failed | CaseOutcome::Error | CaseOutcome::TimedOut
                )
            })
    });
    if !output.success && !any_problem {
        return Err(format!(
            "Runner '{runner_key}' exited non-zero ({}) with no failing or errored cases in report",
            output.status_desc
        ));
    }
    if output.success && any_problem {
        return Err(format!(
            "Runner '{runner_key}' exited 0 but normalized report contains failures or errors"
        ));
    }
    Ok(())
}

fn validate_warm_exit_consistency(
    runner_key: &str,
    plugin_id: &str,
    response: &super::contract::WarmRunResponse,
) -> Result<(), String> {
    let Some(code) = response.exit_code else {
        return Ok(());
    };
    if plugin_id == "pytest" && !matches!(code, 0 | 1) {
        return Err(format!(
            "Warm runner '{runner_key}' exited with unexpected pytest code {code}"
        ));
    }
    let any_problem = response.suites.iter().any(|s| {
        !s.suite_errors.is_empty()
            || s.cases.iter().any(|c| {
                matches!(
                    c.outcome,
                    CaseOutcome::Failed | CaseOutcome::Error | CaseOutcome::TimedOut
                )
            })
    });
    if code != 0 && !any_problem {
        return Err(format!(
            "Warm runner '{runner_key}' exited non-zero ({code}) with no failing or errored cases in report"
        ));
    }
    if code == 0 && any_problem {
        return Err(format!(
            "Warm runner '{runner_key}' exited 0 but normalized report contains failures or errors"
        ));
    }
    Ok(())
}

fn validate_batch_reports(
    runner_key: &str,
    batch: &InvocationBatch,
    reports: Vec<NormalizedSuiteReport>,
    telemetry: Option<&SandboxTelemetry>,
) -> BTreeMap<String, SuiteExecutionOutcome> {
    let mut by_suite: BTreeMap<String, NormalizedSuiteReport> = BTreeMap::new();
    for mut rep in reports {
        if !batch.case_isolated {
            rep.case_isolated = false;
        }
        by_suite.insert(rep.suite_id.clone(), rep);
    }

    let mut out = BTreeMap::new();
    for expected_sid in &batch.expected_suite_ids {
        match by_suite.remove(expected_sid) {
            None => {
                out.insert(
                    expected_sid.clone(),
                    SuiteExecutionOutcome {
                        report: Err(format!(
                            "Incomplete batch report from runner '{runner_key}': missing suite '{expected_sid}'; missing results never count as passes"
                        )),
                        telemetry: telemetry.cloned(),
                    },
                );
            }
            Some(rep) => {
                if rep.cases.is_empty() && rep.suite_errors.is_empty() {
                    out.insert(
                        expected_sid.clone(),
                        SuiteExecutionOutcome {
                            report: Err(format!(
                                "Runner '{runner_key}' reported zero executed test cases for '{expected_sid}'; zero executed tests never count as a pass"
                            )),
                            telemetry: telemetry.cloned(),
                        },
                    );
                    continue;
                }
                if batch.granularity == TestGranularity::Case
                    && !batch.expected_case_ids.is_empty()
                    && rep.suite_errors.is_empty()
                {
                    let expected_for_suite: Vec<&String> = batch
                        .expected_case_ids
                        .iter()
                        .filter(|cid| {
                            cid.starts_with(&format!("{expected_sid}:")) || *cid == expected_sid
                        })
                        .collect();
                    let reported_ids: BTreeSet<&str> =
                        rep.cases.iter().map(|c| c.id.as_str()).collect();
                    let missing: Vec<&str> = expected_for_suite
                        .iter()
                        .filter(|cid| !reported_ids.contains(cid.as_str()))
                        .map(|cid| cid.as_str())
                        .collect();
                    if !missing.is_empty() {
                        out.insert(
                            expected_sid.clone(),
                            SuiteExecutionOutcome {
                                report: Err(format!(
                                    "Incomplete batch report from runner '{runner_key}' for '{expected_sid}': missing expected case(s) [{}]; missing results never count as passes",
                                    missing.join(", ")
                                )),
                                telemetry: telemetry.cloned(),
                            },
                        );
                        continue;
                    }
                }
                out.insert(
                    expected_sid.clone(),
                    SuiteExecutionOutcome {
                        report: Ok(rep),
                        telemetry: telemetry.cloned(),
                    },
                );
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn execute_cargo_with_artifacts(
    workspace: &Workspace,
    program: &str,
    build_args: &[String],
    harness_args: &[String],
    suites: &[&DiscoveredSuite],
    policy: &SandboxPolicy,
    allow_batching: bool,
    metrics: &mut BatchRunMetrics,
) -> Result<BTreeMap<String, SuiteExecutionOutcome>, String> {
    RunnerExecutionMode::CompiledArtifact
        .as_str()
        .clone_into(&mut metrics.execution_mode);
    let acquired = acquire_cargo_test_binaries(
        workspace,
        program,
        build_args,
        policy,
        true,
    )?;
    if acquired.reused {
        metrics.artifact_reuses = metrics.artifact_reuses.saturating_add(1);
    } else {
        metrics.artifact_builds = metrics.artifact_builds.saturating_add(1);
        if let Some(ms) = acquired.compilation_ms {
            add_opt_ms(&mut metrics.compilation_ms, ms);
        }
    }

    let mut groups: BTreeMap<usize, Vec<&DiscoveredSuite>> = BTreeMap::new();
    for suite in suites {
        let matched = select_binaries_for_path(&acquired.binaries, &suite.file_path);
        let bin_idx = matched
            .first()
            .and_then(|b| {
                acquired
                    .binaries
                    .iter()
                    .position(|cand| cand.sha512 == b.sha512 && cand.target_name == b.target_name)
            })
            .unwrap_or(0);
        groups.entry(bin_idx).or_default().push(*suite);
    }

    let mut outcomes = BTreeMap::new();
    for (bin_idx, group_suites) in groups {
        let binary = &acquired.binaries[bin_idx];
        let chunks: Vec<Vec<&DiscoveredSuite>> = if allow_batching {
            vec![group_suites]
        } else {
            group_suites.into_iter().map(|s| vec![s]).collect()
        };
        for chunk in chunks {
            let selectors: Vec<String> = chunk.iter().map(|s| s.selector.clone()).collect();
            let exec_start = Instant::now();
            let output = execute_validated_cargo_binary(
                workspace,
                binary,
                &selectors,
                harness_args,
                policy,
            )?;
            let exec_ms = exec_start.elapsed().as_secs_f64() * 1000.0;
            add_opt_ms(&mut metrics.test_execution_ms, exec_ms);
            metrics.invocations = metrics.invocations.saturating_add(1);
            if chunk.len() > 1 {
                metrics.batched_invocations = metrics.batched_invocations.saturating_add(1);
            }
            let parse_start = Instant::now();
            let parsed = parse_cargo_libtest_output(&output.stdout);
            add_opt_ms(
                &mut metrics.result_processing_ms,
                parse_start.elapsed().as_secs_f64() * 1000.0,
            );
            for suite in chunk {
                let matched_outcome = parsed.get(&suite.selector).copied().or_else(|| {
                    parsed
                        .iter()
                        .find(|(name, _)| {
                            name.ends_with(&suite.selector) && name.contains(&suite.selector)
                        })
                        .map(|(_, o)| *o)
                });
                match matched_outcome {
                    Some(outcome) => {
                        let case = NormalizedCaseResult {
                            id: suite.id.clone(),
                            case_key: suite.selector.clone(),
                            group: suite.selector.clone(),
                            display_name: format!("Cargo {}", suite.selector),
                            outcome,
                            detail: (outcome != CaseOutcome::Passed).then(|| {
                                format!(
                                    "{}: {}{}",
                                    output.status_desc, output.stdout, output.stderr
                                )
                            }),
                            duration_ms: None,
                        };
                        outcomes.insert(
                            suite.id.clone(),
                            SuiteExecutionOutcome {
                                report: Ok(NormalizedSuiteReport {
                                    suite_id: suite.id.clone(),
                                    file_path: suite.file_path.clone(),
                                    granularity: TestGranularity::Case,
                                    case_isolated: true,
                                    cases: vec![case],
                                    suite_errors: Vec::new(),
                                }),
                                telemetry: Some(output.telemetry.clone()),
                            },
                        );
                    }
                    None => {
                        outcomes.insert(
                            suite.id.clone(),
                            SuiteExecutionOutcome {
                                report: Err(format!(
                                    "Cargo did not run {}: {}",
                                    suite.selector, output.stderr
                                )),
                                telemetry: Some(output.telemetry.clone()),
                            },
                        );
                    }
                }
            }
        }
    }
    Ok(outcomes)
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

fn evaluate_external_red_to_green(
    runner_label: &str,
    suite: &DiscoveredSuite,
    old_report: Option<&NormalizedSuiteReport>,
    red_report: Option<&NormalizedSuiteReport>,
    green_report: &NormalizedSuiteReport,
    unchanged: bool,
) -> (bool, Vec<WitnessResult>) {
    if !green_report.case_isolated {
        let mut results = Vec::new();
        let all_passed = green_report.suite_errors.is_empty()
            && !green_report.cases.is_empty()
            && green_report
                .cases
                .iter()
                .all(|c| c.outcome == CaseOutcome::Passed);
        if !all_passed {
            results.push(WitnessResult {
                witness_id: suite.id.clone(),
                description: format!("{runner_label} {}", suite.file_path),
                passed: false,
                error: Some(
                    green_report
                        .suite_errors
                        .first()
                        .cloned()
                        .or_else(|| {
                            green_report
                                .cases
                                .iter()
                                .find(|c| c.outcome != CaseOutcome::Passed)
                                .and_then(|c| c.detail.clone())
                        })
                        .unwrap_or_else(|| format!("Coarse suite '{}' failed", suite.id)),
                ),
                sandbox: None,
                counterexample: None,
            });
            return (false, results);
        }
        if !unchanged {
            if let Some(red) = red_report {
                let red_failed = !red.suite_errors.is_empty()
                    || red.cases.iter().any(|c| c.outcome == CaseOutcome::Failed);
                if !red_failed {
                    results.push(WitnessResult {
                        witness_id: suite.id.clone(),
                        description: format!("{runner_label} {}", suite.file_path),
                        passed: false,
                        error: Some(
                            "Red-to-green rejected: already passes on the base frontier".into(),
                        ),
                        sandbox: None,
                        counterexample: None,
                    });
                    return (false, results);
                }
            }
        }
        results.push(WitnessResult {
            witness_id: suite.id.clone(),
            description: format!("{runner_label} {} (coarse suite evidence)", suite.file_path),
            passed: true,
            error: None,
            sandbox: None,
            counterexample: None,
        });
        return (true, results);
    }

    let green_legacy = green_report.to_suite_report();
    let old_legacy = old_report.map(NormalizedSuiteReport::to_suite_report);
    let red_legacy = red_report.map(NormalizedSuiteReport::to_suite_report);
    let mut required_cases = BTreeSet::new();
    if !unchanged {
        let old_ids: BTreeSet<&str> = old_legacy
            .as_ref()
            .map_or_default(|r| r.cases.iter().map(|c| c.id.as_str()).collect());
        for c in &green_legacy.cases {
            if !old_ids.contains(c.id.as_str()) {
                required_cases.insert(c.id.clone());
            }
        }
    }
    let require_any_red = !unchanged && required_cases.is_empty();
    let plan = EvidencePlan {
        unchanged,
        required_cases,
        required_groups: Vec::new(),
        require_any_red,
    };
    evaluate_suite_reports(
        Runner::Pytest,
        &suite.file_path,
        old_legacy.as_ref(),
        red_legacy.as_ref(),
        &green_legacy,
        &plan,
    )
}

/// Execute affected test suites through Ket's plugin-based test runner architecture, recording
/// per-phase timings, reuse telemetry, and fail-closed verification evidence.
#[allow(clippy::too_many_arguments)]
pub fn verify_suites_via_plugins(
    policy: &TestPolicy,
    registry: &LanguageRegistry,
    base: &SemanticGraph,
    red_base: &SemanticGraph,
    candidate: &SemanticGraph,
    cache: Option<&VerificationCache>,
    sandbox_policy: &SandboxPolicy,
    result: &mut VerificationResult,
) -> Result<(), String> {
    let runners = resolve_configured_runners(policy, registry)?;
    if runners.is_empty() {
        return Ok(());
    }

    let total_start = Instant::now();
    let discovery_start = Instant::now();
    let base_snapshot = build_authorized_discovery_snapshot(base)?;
    let cand_snapshot = build_authorized_discovery_snapshot(candidate)?;

    let mut base_suites_by_runner: BTreeMap<String, Vec<DiscoveredSuite>> = BTreeMap::new();
    let mut cand_suites_by_runner: BTreeMap<String, Vec<DiscoveredSuite>> = BTreeMap::new();
    let mut overlap_entries = Vec::new();
    for entry in &runners {
        let base_suites = discover_for_runner(entry, &base_snapshot)?;
        let cand_suites = discover_for_runner(entry, &cand_snapshot)?;
        base_suites_by_runner.insert(entry.runner_key.clone(), base_suites);
        cand_suites_by_runner.insert(entry.runner_key.clone(), cand_suites);
    }
    for entry in &runners {
        if let Some(suites) = cand_suites_by_runner.get(&entry.runner_key) {
            for suite in suites {
                overlap_entries.push(OverlapCheckEntry {
                    runner_key: &entry.runner_key,
                    plugin_id: &entry.plugin_id,
                    file_path: &suite.file_path,
                    suite_id: &suite.id,
                    has_explicit_filter: entry.config.has_explicit_path_filter(),
                });
            }
        }
    }
    check_overlapping_discovery(&overlap_entries, policy.overlap_policy, &policy.suite_owners)?;
    for entry in &runners {
        if let Some(suites) = cand_suites_by_runner.get_mut(&entry.runner_key) {
            suites.retain(|s| {
                policy
                    .suite_owners
                    .get(&s.file_path)
                    .is_none_or(|owner| owner == &entry.runner_key)
            });
        }
    }
    let discovery_ms = discovery_start.elapsed().as_secs_f64() * 1000.0;

    let selection_start = Instant::now();
    let diff = crate::semantic_key::semantic_diff_node_ids(registry, base, candidate);
    let changed = &diff.semantic_changed;

    let mut selected_by_runner: BTreeMap<String, Vec<DiscoveredSuite>> = BTreeMap::new();
    let mut widened_count = 0u32;
    for entry in &runners {
        let base_suites = base_suites_by_runner
            .get(&entry.runner_key)
            .map_or_default(Vec::as_slice);
        let cand_suites = cand_suites_by_runner
            .get(&entry.runner_key)
            .map_or_default(Vec::as_slice);

        let base_witnesses: Vec<Witness> = base_suites.iter().map(suite_to_witness).collect();
        let cand_witnesses: Vec<Witness> = cand_suites.iter().map(suite_to_witness).collect();
        let old_selected = base.select_affected_witnesses(changed, &base_witnesses);
        let mut selected_ids: BTreeSet<String> = candidate
            .select_affected_witnesses(changed, &cand_witnesses)
            .into_iter()
            .chain(old_selected)
            .map(|w| w.id.clone())
            .collect();

        if !diff.cosmetic_only.is_empty() {
            let pairs: Vec<(String, String, Witness)> = cand_suites
                .iter()
                .map(|s| (s.source_node_id.clone(), s.file_path.clone(), suite_to_witness(s)))
                .collect();
            selected_ids.extend(crate::semantic_key::select_byte_sensitive_suite_ids(
                base,
                candidate,
                &diff.cosmetic_only,
                pairs
                    .iter()
                    .map(|(nid, path, w)| (nid.as_str(), path.as_str(), w)),
            ));
        }

        let mut chosen = Vec::new();
        for suite in cand_suites {
            let uncertain_widen = !changed.is_empty()
                && (suite.has_uncertain_binding()
                    || (suite.bindings.is_empty()
                        && suite.cases.iter().all(|c| c.bindings.is_empty())));
            if uncertain_widen && !selected_ids.contains(&suite.id) {
                widened_count = widened_count.saturating_add(1);
                chosen.push(suite.clone());
                continue;
            }
            if selected_ids.contains(&suite.id) || changed.contains(&suite.source_node_id) {
                chosen.push(suite.clone());
            }
        }
        selected_by_runner.insert(entry.runner_key.clone(), chosen);
    }
    let selection_ms = selection_start.elapsed().as_secs_f64() * 1000.0;

    let mut breakdown = RunnerTimingBreakdown {
        selection: PhaseMeasurement::measured(selection_ms),
        discovery: PhaseMeasurement::measured(discovery_ms),
        widened_selections: widened_count,
        ..RunnerTimingBreakdown::default()
    };

    let mut green_workspace = None;
    let mut old_base_workspace = None;
    let all_cand_suite_nodes: BTreeSet<NodeId> = cand_suites_by_runner
        .values()
        .flatten()
        .map(|s| s.source_node_id.clone())
        .collect();
    let all_base_suite_nodes: BTreeSet<NodeId> = base_suites_by_runner
        .values()
        .flatten()
        .map(|s| s.source_node_id.clone())
        .collect();

    for entry in &runners {
        let selected_suites = selected_by_runner
            .get(&entry.runner_key)
            .map_or_default(Vec::as_slice);
        if selected_suites.is_empty() {
            continue;
        }
        let base_suites = base_suites_by_runner
            .get(&entry.runner_key)
            .map_or_default(Vec::as_slice);
        let identity = entry.plugin.identity();
        let mut runner_metrics = BatchRunMetrics::default();
        let mut runner_hits = 0u32;
        let mut runner_misses = 0u32;

        let mut cached_green: BTreeMap<String, (NormalizedSuiteReport, Option<SandboxTelemetry>)> =
            BTreeMap::new();
        let mut missing_green: Vec<(
            &DiscoveredSuite,
            Option<VerificationCacheKey>,
            CheckDeterminismClass,
            EvidenceOutcome,
            EvidenceReason,
        )> = Vec::new();

        for suite in selected_suites {
            let mode = if policy.red_to_green && entry.capabilities.supports_per_case_report {
                "per_case_report"
            } else {
                "simple"
            };
            let (hit, key_opt, miss_class, miss_outcome, miss_reason) =
                lookup_cached_normalized_report(
                    cache,
                    &identity,
                    entry,
                    mode,
                    candidate,
                    suite,
                    &suite.code,
                    &all_cand_suite_nodes,
                    sandbox_policy,
                    result,
                );
            if let Some(cached) = hit {
                runner_hits = runner_hits.saturating_add(1);
                cached_green.insert(suite.id.clone(), cached);
            } else {
                runner_misses = runner_misses.saturating_add(1);
                missing_green.push((suite, key_opt, miss_class, miss_outcome, miss_reason));
            }
        }

        if !missing_green.is_empty() {
            let miss_refs: Vec<&DiscoveredSuite> = missing_green.iter().map(|m| m.0).collect();
            let executed = execute_runner_suites_batch(
                policy,
                entry,
                &miss_refs,
                candidate,
                registry,
                &mut green_workspace,
                sandbox_policy,
                "candidate",
                &mut runner_metrics,
            )?;
            for (suite, key_opt, miss_class, miss_outcome, miss_reason) in missing_green {
                result.timings.evidence.record(EvidenceDecision {
                    check_id: suite.id.clone(),
                    class: miss_class,
                    outcome: miss_outcome,
                    reason: miss_reason,
                    actual_executed: true,
                    detail: None,
                });
                if let Some(outcome) = executed.get(&suite.id) {
                    match &outcome.report {
                        Ok(rep) => {
                            if let (Some(c), Some(k)) = (cache, key_opt.as_ref()) {
                                c.put(
                                    k,
                                    DeterminismTier::DeterministicUnit,
                                    CachedVerificationPayload::SuitePerCaseReport {
                                        report: Ok(rep.to_suite_report()),
                                        telemetry: outcome.telemetry.clone(),
                                    },
                                );
                            }
                            cached_green
                                .insert(suite.id.clone(), (rep.clone(), outcome.telemetry.clone()));
                        }
                        Err(err) => {
                            result.ok = false;
                            result.witness_results.push(WitnessResult {
                                witness_id: suite.id.clone(),
                                description: format!("{} {}", entry.runner_key, suite.selector),
                                passed: false,
                                error: Some(err.clone()),
                                sandbox: outcome.telemetry.clone(),
                                counterexample: None,
                            });
                        }
                    }
                }
            }
        }

        for suite in selected_suites {
            let Some((green_report, green_telemetry)) = cached_green.get(&suite.id) else {
                continue;
            };
            let same_as_base = base_suites
                .iter()
                .any(|old| old.id == suite.id && old.code == suite.code);
            let old_source = asset_source(red_base, &suite.source_node_id)?;
            let same_as_red = old_source.as_deref() == Some(suite.code.as_str())
                || (old_source.is_none() && same_as_base);

            if !policy.red_to_green || (same_as_base && same_as_red) {
                let (ok, mut cases) = if let Some(legacy) = entry.legacy_runner {
                    if matches!(legacy, Runner::Pytest | Runner::Jest | Runner::Vitest)
                        && green_report.case_isolated
                    {
                        let plan = EvidencePlan {
                            unchanged: true,
                            ..EvidencePlan::default()
                        };
                        evaluate_suite_reports(
                            legacy,
                            &suite.file_path,
                            None,
                            None,
                            &green_report.to_suite_report(),
                            &plan,
                        )
                    } else {
                        emit_simple_suite_results(
                            &entry.runner_key,
                            suite,
                            green_report,
                            green_telemetry.as_ref(),
                        )
                    }
                } else {
                    evaluate_external_red_to_green(
                        &entry.runner_key,
                        suite,
                        None,
                        None,
                        green_report,
                        true,
                    )
                };
                for c in &mut cases {
                    if c.sandbox.is_none() {
                        c.sandbox.clone_from(green_telemetry);
                    }
                }
                result.ok &= ok;
                result.witness_results.extend(cases);
                continue;
            }

            let old_report = if let Some(ref old_code) = old_source {
                let mut old_suite = suite.clone();
                old_suite.code.clone_from(old_code);
                let (hit, key_opt, miss_class, miss_outcome, miss_reason) =
                    lookup_cached_normalized_report(
                        cache,
                        &identity,
                        entry,
                        "per_case_report",
                        red_base,
                        &old_suite,
                        old_code,
                        &all_base_suite_nodes,
                        sandbox_policy,
                        result,
                    );
                if let Some((rep, _)) = hit {
                    runner_hits = runner_hits.saturating_add(1);
                    Some(rep)
                } else {
                    runner_misses = runner_misses.saturating_add(1);
                    let old_exec = execute_runner_suites_batch(
                        policy,
                        entry,
                        &[&old_suite],
                        red_base,
                        registry,
                        &mut old_base_workspace,
                        sandbox_policy,
                        "base",
                        &mut runner_metrics,
                    )?;
                    result.timings.evidence.record(EvidenceDecision {
                        check_id: suite.id.clone(),
                        class: miss_class,
                        outcome: miss_outcome,
                        reason: miss_reason,
                        actual_executed: true,
                        detail: None,
                    });
                    match old_exec.get(&suite.id) {
                        Some(SuiteExecutionOutcome {
                            report: Ok(rep),
                            telemetry,
                        }) => {
                            if let (Some(c), Some(k)) = (cache, key_opt.as_ref()) {
                                c.put(
                                    k,
                                    DeterminismTier::DeterministicUnit,
                                    CachedVerificationPayload::SuitePerCaseReport {
                                        report: Ok(rep.to_suite_report()),
                                        telemetry: telemetry.clone(),
                                    },
                                );
                            }
                            Some(rep.clone())
                        }
                        Some(SuiteExecutionOutcome {
                            report: Err(err),
                            telemetry,
                        }) if err.contains("Collection failure") => {
                            let _ = telemetry;
                            None
                        }
                        Some(SuiteExecutionOutcome {
                            report: Err(err),
                            telemetry,
                        }) => {
                            result.ok = false;
                            result.witness_results.push(WitnessResult {
                                witness_id: suite.id.clone(),
                                description: format!("{} {}", entry.runner_key, suite.selector),
                                passed: false,
                                error: Some(format!(
                                    "Red-to-green rejected: baseline suite failed on the base frontier ({err})"
                                )),
                                sandbox: telemetry.clone(),
                                counterexample: None,
                            });
                            continue;
                        }
                        None => None,
                    }
                }
            } else {
                None
            };

            let mut red_graph = red_base.clone();
            red_graph.upsert_node(
                candidate
                    .get_node(&suite.source_node_id)
                    .ok_or("Missing test node")?
                    .clone(),
            );
            let mut red_workspace = None;
            let (red_hit, red_key_opt, red_class, red_outcome, red_reason) =
                lookup_cached_normalized_report(
                    cache,
                    &identity,
                    entry,
                    "per_case_report",
                    &red_graph,
                    suite,
                    &suite.code,
                    &all_base_suite_nodes,
                    sandbox_policy,
                    result,
                );
            let red_report = if let Some((rep, _)) = red_hit {
                runner_hits = runner_hits.saturating_add(1);
                rep
            } else {
                runner_misses = runner_misses.saturating_add(1);
                let red_exec = execute_runner_suites_batch(
                    policy,
                    entry,
                    &[suite],
                    &red_graph,
                    registry,
                    &mut red_workspace,
                    sandbox_policy,
                    "base",
                    &mut runner_metrics,
                )?;
                result.timings.evidence.record(EvidenceDecision {
                    check_id: suite.id.clone(),
                    class: red_class,
                    outcome: red_outcome,
                    reason: red_reason,
                    actual_executed: true,
                    detail: None,
                });
                match red_exec.get(&suite.id) {
                    Some(SuiteExecutionOutcome {
                        report: Ok(rep),
                        telemetry,
                    }) => {
                        if let (Some(c), Some(k)) = (cache, red_key_opt.as_ref()) {
                            c.put(
                                k,
                                DeterminismTier::DeterministicUnit,
                                CachedVerificationPayload::SuitePerCaseReport {
                                    report: Ok(rep.to_suite_report()),
                                    telemetry: telemetry.clone(),
                                },
                            );
                        }
                        rep.clone()
                    }
                    Some(SuiteExecutionOutcome {
                        report: Err(err),
                        telemetry,
                    }) => {
                        result.ok = false;
                        result.witness_results.push(WitnessResult {
                            witness_id: suite.id.clone(),
                            description: format!("{} {}", entry.runner_key, suite.selector),
                            passed: false,
                            error: Some(format!(
                                "Red-to-green rejected on the base frontier: {err}"
                            )),
                            sandbox: telemetry.clone(),
                            counterexample: None,
                        });
                        continue;
                    }
                    None => {
                        result.ok = false;
                        result.witness_results.push(WitnessResult {
                            witness_id: suite.id.clone(),
                            description: format!("{} {}", entry.runner_key, suite.selector),
                            passed: false,
                            error: Some(
                                "Red-to-green rejected: missing result on the base frontier".into(),
                            ),
                            sandbox: None,
                            counterexample: None,
                        });
                        continue;
                    }
                }
            };

            let (ok, mut cases) = if let Some(legacy) = entry.legacy_runner {
                if matches!(legacy, Runner::Pytest | Runner::Jest | Runner::Vitest)
                    && green_report.case_isolated
                {
                    let green_legacy = green_report.to_suite_report();
                    let old_legacy = old_report.as_ref().map(NormalizedSuiteReport::to_suite_report);
                    let red_legacy = red_report.to_suite_report();
                    let plan = build_evidence_plan(
                        &suite.language,
                        &suite.file_path,
                        old_source.as_deref(),
                        &suite.code,
                        old_legacy.as_ref(),
                        &green_legacy,
                    );
                    evaluate_suite_reports(
                        legacy,
                        &suite.file_path,
                        old_legacy.as_ref(),
                        Some(&red_legacy),
                        &green_legacy,
                        &plan,
                    )
                } else {
                    let red_passed = red_report.suite_errors.is_empty()
                        && !red_report.cases.is_empty()
                        && red_report
                            .cases
                            .iter()
                            .all(|c| c.outcome == CaseOutcome::Passed);
                    if red_passed {
                        (
                            false,
                            vec![WitnessResult {
                                witness_id: suite.id.clone(),
                                description: format!("{} {}", entry.runner_key, suite.selector),
                                passed: false,
                                error: Some(
                                    "Red-to-green rejected: already passes on the base frontier"
                                        .into(),
                                ),
                                sandbox: green_telemetry.clone(),
                                counterexample: None,
                            }],
                        )
                    } else {
                        emit_simple_suite_results(
                            &entry.runner_key,
                            suite,
                            green_report,
                            green_telemetry.as_ref(),
                        )
                    }
                }
            } else {
                evaluate_external_red_to_green(
                    &entry.runner_key,
                    suite,
                    old_report.as_ref(),
                    Some(&red_report),
                    green_report,
                    false,
                )
            };
            for c in &mut cases {
                if c.sandbox.is_none() {
                    c.sandbox.clone_from(green_telemetry);
                }
            }
            result.ok &= ok;
            result.witness_results.extend(cases);
        }

        let per_runner = build_per_runner_timing(
            entry,
            &identity,
            discovery_ms,
            selection_ms,
            &runner_metrics,
            runner_hits,
            runner_misses,
        );
        merge_per_runner_into_breakdown(&mut breakdown, &per_runner);
        breakdown.runners.push(per_runner);
    }

    let ms = total_start.elapsed().as_secs_f64() * 1000.0;
    result.timings.witnesses_ms += ms;
    result.timings.total_ms += ms;
    match result.timings.runner_breakdown {
        Some(ref mut existing) => existing.merge(&breakdown),
        None => result.timings.runner_breakdown = Some(breakdown),
    }
    result.sandbox = aggregate_sandbox_telemetry(&result.witness_results);
    Ok(())
}

/// Execute explicitly selected (or all) suites on `graph` through Ket's plugin-based test runner
/// architecture (used by on-demand `ket_check`).
#[allow(clippy::too_many_arguments)]
pub fn verify_selected_suites_via_plugins(
    policy: &TestPolicy,
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    suite_ids: Option<&BTreeSet<String>>,
    cache: Option<&VerificationCache>,
    sandbox_policy: &SandboxPolicy,
    result: &mut VerificationResult,
) -> Result<(), String> {
    let total_start = Instant::now();
    let discovery_start = Instant::now();
    let discovered = discover_plugin_suites_for_policy(policy, registry, graph)?;
    let discovery_ms = discovery_start.elapsed().as_secs_f64() * 1000.0;
    if discovered.is_empty() {
        return Ok(());
    }

    let selection_start = Instant::now();
    let mut selected_per_runner: Vec<(ResolvedRunnerEntry, Vec<DiscoveredSuite>)> = Vec::new();
    for (entry, suites) in discovered {
        let filtered: Vec<DiscoveredSuite> = suites
            .into_iter()
            .filter(|s| suite_ids.is_none_or(|ids| ids.contains(&s.id)))
            .collect();
        if !filtered.is_empty() {
            selected_per_runner.push((entry, filtered));
        }
    }
    let selection_ms = selection_start.elapsed().as_secs_f64() * 1000.0;

    let mut breakdown = RunnerTimingBreakdown {
        selection: PhaseMeasurement::measured(selection_ms),
        discovery: PhaseMeasurement::measured(discovery_ms),
        ..RunnerTimingBreakdown::default()
    };
    let mut green_workspace = None;
    let all_selected_suite_nodes: BTreeSet<NodeId> = selected_per_runner
        .iter()
        .flat_map(|(_, suites)| suites.iter().map(|s| s.source_node_id.clone()))
        .collect();

    for (entry, suites) in &selected_per_runner {
        let identity = entry.plugin.identity();
        let mut runner_metrics = BatchRunMetrics::default();
        let mut runner_hits = 0u32;
        let mut runner_misses = 0u32;
        let mut cached_green: BTreeMap<String, (NormalizedSuiteReport, Option<SandboxTelemetry>)> =
            BTreeMap::new();
        let mut missing_green = Vec::new();

        for suite in suites {
            let (hit, key_opt, miss_class, miss_outcome, miss_reason) =
                lookup_cached_normalized_report(
                    cache,
                    &identity,
                    entry,
                    "per_case_report",
                    graph,
                    suite,
                    &suite.code,
                    &all_selected_suite_nodes,
                    sandbox_policy,
                    result,
                );
            if let Some(cached) = hit {
                runner_hits = runner_hits.saturating_add(1);
                cached_green.insert(suite.id.clone(), cached);
            } else {
                runner_misses = runner_misses.saturating_add(1);
                missing_green.push((suite, key_opt, miss_class, miss_outcome, miss_reason));
            }
        }

        if !missing_green.is_empty() {
            let miss_refs: Vec<&DiscoveredSuite> = missing_green.iter().map(|m| m.0).collect();
            let executed = execute_runner_suites_batch(
                policy,
                entry,
                &miss_refs,
                graph,
                registry,
                &mut green_workspace,
                sandbox_policy,
                "check",
                &mut runner_metrics,
            )?;
            for (suite, key_opt, miss_class, miss_outcome, miss_reason) in missing_green {
                result.timings.evidence.record(EvidenceDecision {
                    check_id: suite.id.clone(),
                    class: miss_class,
                    outcome: miss_outcome,
                    reason: miss_reason,
                    actual_executed: true,
                    detail: None,
                });
                if let Some(outcome) = executed.get(&suite.id) {
                    match &outcome.report {
                        Ok(rep) => {
                            if let (Some(c), Some(k)) = (cache, key_opt.as_ref()) {
                                c.put(
                                    k,
                                    DeterminismTier::DeterministicUnit,
                                    CachedVerificationPayload::SuitePerCaseReport {
                                        report: Ok(rep.to_suite_report()),
                                        telemetry: outcome.telemetry.clone(),
                                    },
                                );
                            }
                            cached_green
                                .insert(suite.id.clone(), (rep.clone(), outcome.telemetry.clone()));
                        }
                        Err(err) => {
                            result.ok = false;
                            result.witness_results.push(WitnessResult {
                                witness_id: suite.id.clone(),
                                description: format!("{} {}", entry.runner_key, suite.selector),
                                passed: false,
                                error: Some(err.clone()),
                                sandbox: outcome.telemetry.clone(),
                                counterexample: None,
                            });
                        }
                    }
                }
            }
        }

        for suite in suites {
            let Some((green_report, green_telemetry)) = cached_green.get(&suite.id) else {
                continue;
            };
            let (ok, mut cases) = if let Some(legacy) = entry.legacy_runner {
                if matches!(legacy, Runner::Pytest | Runner::Jest | Runner::Vitest)
                    && green_report.case_isolated
                {
                    let plan = EvidencePlan {
                        unchanged: true,
                        ..EvidencePlan::default()
                    };
                    evaluate_suite_reports(
                        legacy,
                        &suite.file_path,
                        None,
                        None,
                        &green_report.to_suite_report(),
                        &plan,
                    )
                } else {
                    emit_simple_suite_results(
                        &entry.runner_key,
                        suite,
                        green_report,
                        green_telemetry.as_ref(),
                    )
                }
            } else {
                evaluate_external_red_to_green(
                    &entry.runner_key,
                    suite,
                    None,
                    None,
                    green_report,
                    true,
                )
            };
            for c in &mut cases {
                if c.sandbox.is_none() {
                    c.sandbox.clone_from(green_telemetry);
                }
            }
            result.ok &= ok;
            result.witness_results.extend(cases);
        }

        let per_runner = build_per_runner_timing(
            entry,
            &identity,
            discovery_ms,
            selection_ms,
            &runner_metrics,
            runner_hits,
            runner_misses,
        );
        merge_per_runner_into_breakdown(&mut breakdown, &per_runner);
        breakdown.runners.push(per_runner);
    }

    let ms = total_start.elapsed().as_secs_f64() * 1000.0;
    result.timings.witnesses_ms += ms;
    result.timings.total_ms += ms;
    match result.timings.runner_breakdown {
        Some(ref mut existing) => existing.merge(&breakdown),
        None => result.timings.runner_breakdown = Some(breakdown),
    }
    result.sandbox = aggregate_sandbox_telemetry(&result.witness_results);
    Ok(())
}

fn emit_simple_suite_results(
    runner_key: &str,
    suite: &DiscoveredSuite,
    report: &NormalizedSuiteReport,
    telemetry: Option<&SandboxTelemetry>,
) -> (bool, Vec<WitnessResult>) {
    if !report.suite_errors.is_empty() {
        return (
            false,
            vec![WitnessResult {
                witness_id: suite.id.clone(),
                description: format!("{runner_key} {}", suite.selector),
                passed: false,
                error: Some(report.suite_errors.join("; ")),
                sandbox: telemetry.cloned(),
                counterexample: None,
            }],
        );
    }
    if report.cases.is_empty() {
        return (
            false,
            vec![WitnessResult {
                witness_id: suite.id.clone(),
                description: format!("{runner_key} {}", suite.selector),
                passed: false,
                error: Some(format!("No passing test cases reported for {}", suite.id)),
                sandbox: telemetry.cloned(),
                counterexample: None,
            }],
        );
    }
    if !report.case_isolated {
        let ok = report.cases.iter().all(|c| c.outcome == CaseOutcome::Passed);
        return (
            ok,
            vec![WitnessResult {
                witness_id: suite.id.clone(),
                description: format!("{runner_key} {}", suite.selector),
                passed: ok,
                error: (!ok).then(|| {
                    report
                        .cases
                        .iter()
                        .find(|c| c.outcome != CaseOutcome::Passed)
                        .and_then(|c| c.detail.clone())
                        .unwrap_or_else(|| format!("Suite '{}' failed", suite.id))
                }),
                sandbox: telemetry.cloned(),
                counterexample: None,
            }],
        );
    }
    let mut ok = true;
    let mut out = Vec::with_capacity(report.cases.len());
    for case in &report.cases {
        let passed = case.outcome == CaseOutcome::Passed;
        ok &= passed;
        out.push(WitnessResult {
            witness_id: case.id.clone(),
            description: case.display_name.clone(),
            passed,
            error: (!passed).then(|| {
                case.detail
                    .clone()
                    .unwrap_or_else(|| format!("Test '{}' did not pass ({:?})", case.id, case.outcome))
            }),
            sandbox: telemetry.cloned(),
            counterexample: None,
        });
    }
    (ok, out)
}

fn build_per_runner_timing(
    entry: &ResolvedRunnerEntry,
    identity: &RunnerPluginIdentity,
    discovery_ms: f64,
    selection_ms: f64,
    metrics: &BatchRunMetrics,
    hits: u32,
    misses: u32,
) -> PerRunnerTimingSummary {
    let runner_startup = match metrics.runner_startup_ms {
        Some(ms) => PhaseMeasurement::measured(ms),
        None if metrics.worker_reuses > 0 => {
            PhaseMeasurement::unavailable("reused warm persistent worker")
        }
        None if metrics.invocations == 0 && hits > 0 => {
            PhaseMeasurement::unavailable("all selected tests reused cached evidence")
        }
        None => PhaseMeasurement::unavailable("one-shot process startup included in testExecution"),
    };
    let compilation = match metrics.compilation_ms {
        Some(ms) => PhaseMeasurement::measured(ms),
        None if metrics.artifact_reuses > 0 => {
            PhaseMeasurement::unavailable("reused validated compiled test artifacts")
        }
        None if !entry.capabilities.supports_compiled_artifacts => {
            PhaseMeasurement::unavailable("interpreted runner has no separate compilation step")
        }
        None if metrics.invocations == 0 && hits > 0 => {
            PhaseMeasurement::unavailable("all selected tests reused cached evidence")
        }
        None => PhaseMeasurement::unavailable("compilation combined with test invocation"),
    };
    let test_execution = match metrics.test_execution_ms {
        Some(ms) => PhaseMeasurement::measured(ms),
        None if hits > 0 => {
            PhaseMeasurement::unavailable("all selected tests reused cached evidence")
        }
        None => PhaseMeasurement::unavailable("no tests executed"),
    };
    let result_processing = match metrics.result_processing_ms {
        Some(ms) => PhaseMeasurement::measured(ms),
        None if hits > 0 => {
            PhaseMeasurement::unavailable("reused normalized evidence from cache")
        }
        None => PhaseMeasurement::unavailable("no results processed"),
    };
    PerRunnerTimingSummary {
        runner_id: entry.runner_key.clone(),
        plugin_version: identity.plugin_version.clone(),
        execution_mode: metrics.execution_mode.clone(),
        selection: PhaseMeasurement::measured(selection_ms),
        runner_startup,
        discovery: PhaseMeasurement::measured(discovery_ms),
        compilation,
        test_execution,
        result_processing,
        invocations: metrics.invocations,
        batched_invocations: metrics.batched_invocations,
        worker_spawns: metrics.worker_spawns,
        worker_reuses: metrics.worker_reuses,
        worker_discards: metrics.worker_discards,
        artifact_builds: metrics.artifact_builds,
        artifact_reuses: metrics.artifact_reuses,
        evidence_hits: hits,
        evidence_misses: misses,
        widened_selections: metrics.widened_selections,
    }
}

fn merge_per_runner_into_breakdown(
    breakdown: &mut RunnerTimingBreakdown,
    per: &PerRunnerTimingSummary,
) {
    breakdown.runner_startup.accumulate(&per.runner_startup);
    breakdown.compilation.accumulate(&per.compilation);
    breakdown.test_execution.accumulate(&per.test_execution);
    breakdown
        .result_processing
        .accumulate(&per.result_processing);
    breakdown.invocations = breakdown.invocations.saturating_add(per.invocations);
    breakdown.batched_invocations = breakdown
        .batched_invocations
        .saturating_add(per.batched_invocations);
    breakdown.worker_spawns = breakdown.worker_spawns.saturating_add(per.worker_spawns);
    breakdown.worker_reuses = breakdown.worker_reuses.saturating_add(per.worker_reuses);
    breakdown.worker_discards = breakdown
        .worker_discards
        .saturating_add(per.worker_discards);
    breakdown.artifact_builds = breakdown
        .artifact_builds
        .saturating_add(per.artifact_builds);
    breakdown.artifact_reuses = breakdown
        .artifact_reuses
        .saturating_add(per.artifact_reuses);
    breakdown.evidence_hits = breakdown.evidence_hits.saturating_add(per.evidence_hits);
    breakdown.evidence_misses = breakdown
        .evidence_misses
        .saturating_add(per.evidence_misses);
    breakdown.widened_selections = breakdown
        .widened_selections
        .saturating_add(per.widened_selections);
}

/// Discover suite info metadata across configured runner plugins (for `ket_check` and `explain`).
pub fn discover_plugin_suite_infos(
    policy: &TestPolicy,
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
) -> Result<Vec<crate::suites::DiscoveredSuiteInfo>, String> {
    let discovered = discover_plugin_suites_for_policy(policy, registry, graph)?;
    let mut infos = Vec::new();
    let mut seen = BTreeSet::new();
    for (_entry, suites) in discovered {
        for suite in suites {
            if !seen.insert(suite.id.clone()) {
                continue;
            }
            let witness = suite_to_witness(&suite);
            let static_lang: &'static str = match suite.language.as_str() {
                "py" => "py",
                "ts" => "ts",
                "rs" => "rs",
                "blood" => "blood",
                _ => "other",
            };
            infos.push(crate::suites::DiscoveredSuiteInfo {
                witness,
                node_id: suite.source_node_id,
                path: suite.file_path,
                language: static_lang,
            });
        }
    }
    Ok(infos)
}
