//! First-party test runner plugins (`pytest`, `jest`, `vitest`, `cargo`, and `blood` compatibility)
//! implementing the versioned `ket.test-runner/v1` contract.

use super::cargo_artifacts::parse_cargo_libtest_output;
use super::contract::{
    BindingConfidence, DiscoveredCase, DiscoveredSuite, DiscoveryFileInput, DiscoveryRequest,
    DiscoveryResponse, DiscoverySymbolInput, InvocationBatch, InvocationPlan, NormalizedCaseResult,
    NormalizedSuiteReport, ParseResultsRequest, ParseResultsResponse, PlanRequest,
    RunnerExecutionMode, RunnerPluginIdentity, SemanticBinding, SourceLocation, TestGranularity,
    TestRunnerCapabilities, TEST_RUNNER_CONTRACT_VERSION,
};
use super::registry::{TestRunnerPlugin, WarmWorkerLaunchSpec};
use super::warm_worker::PYTHON_PYTEST_WARM_WORKER_SCRIPT;
use crate::suites::{
    parse_js_json_report, parse_pytest_junit_report, python_file, relative_file, standalone_test,
    CaseOutcome, Runner,
};
use crate::WitnessExecOutput;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

/// First-party plugin version for Ket's bundled runner plugins.
pub const FIRST_PARTY_RUNNER_VERSION: &str = "1.0.0";

/// Construct all first-party test runner plugins registered by default.
pub fn first_party_plugins() -> Vec<Arc<dyn TestRunnerPlugin>> {
    vec![
        Arc::new(PytestRunnerPlugin),
        Arc::new(JestRunnerPlugin),
        Arc::new(VitestRunnerPlugin),
        Arc::new(CargoRunnerPlugin),
        Arc::new(BloodCompatRunnerPlugin),
    ]
}

fn synthetic_exec_output(req: &ParseResultsRequest) -> WitnessExecOutput {
    WitnessExecOutput {
        success: req.exit_code == Some(0) && !req.timed_out && !req.cancelled,
        exit_code: req.exit_code,
        timed_out: req.timed_out,
        cancelled: req.cancelled,
        status_desc: req.status_desc.clone(),
        stdout: req.stdout.clone(),
        stderr: req.stderr.clone(),
        stdout_truncated: false,
        stderr_truncated: false,
        stdout_total_bytes: req.stdout.len() as u64,
        stderr_total_bytes: req.stderr.len() as u64,
        telemetry: ket_core::SandboxTelemetry {
            backend: "ket-sandbox".to_owned(),
            enforced: true,
            network_isolated: true,
            filesystem_isolated: true,
            resource_limited: true,
            allow_network: false,
            unsafe_unsandboxed: false,
            violations: Vec::new(),
            detail: None,
        },
    }
}

fn suite_path_from_id(suite_id: &str) -> &str {
    suite_id.strip_prefix("suite:").unwrap_or(suite_id)
}

fn resolve_bindings_from_symbols(
    language: &str,
    path: &str,
    code: &str,
    symbols: &[DiscoverySymbolInput],
) -> Result<Vec<SemanticBinding>, String> {
    let mut bindings: BTreeMap<String, BindingConfidence> = BTreeMap::new();
    let mut bound_names = BTreeSet::new();

    if language == "ts" {
        for import in crate::ts::imports(path, code)? {
            let Some(file) = relative_file(path, &import.specifier) else {
                continue;
            };
            let stem = file.strip_suffix(".js").unwrap_or(&file);
            let module = crate::ts::file_to_ts_module(Path::new(""), Path::new(stem));
            let index_module = format!("{module}__index");
            let mut matched = false;
            for sym in symbols {
                if sym.language == "ts"
                    && (sym.module == module || sym.module == index_module)
                    && match import.imported_name.as_str() {
                        "default" | "*" => sym.exported,
                        name => name == sym.name,
                    }
                {
                    matched = true;
                    bound_names.insert(import.imported_name.clone());
                    bound_names.insert(import.local_name.clone());
                    bindings.insert(sym.node_id.clone(), BindingConfidence::Exact);
                }
            }
            if !matched {
                for sym in symbols {
                    if sym.language == "ts"
                        && sym.module == module
                        && (import.imported_name == "*" || import.imported_name == sym.name)
                    {
                        bound_names.insert(import.imported_name.clone());
                        bound_names.insert(import.local_name.clone());
                        bindings.insert(sym.node_id.clone(), BindingConfidence::Exact);
                    }
                }
            }
        }
        for literal in code.split(['\'', '"']).skip(1).step_by(2) {
            let Some(file) = relative_file(path, literal) else {
                continue;
            };
            let candidates = [
                file.clone(),
                format!("{file}.js"),
                format!("{file}/index.js"),
            ];
            for sym in symbols {
                if sym.module == "__assets__" && candidates.iter().any(|c| c == &sym.name) {
                    bindings.insert(sym.node_id.clone(), BindingConfidence::Exact);
                }
            }
        }
    } else if language == "py" {
        for (alias, (module, name)) in crate::python::imports(code)? {
            let dunder = module.replace('.', "__");
            for sym in symbols {
                if sym.module == dunder && sym.name == name {
                    bound_names.insert(name.clone());
                    bound_names.insert(alias.clone());
                    bindings.insert(sym.node_id.clone(), BindingConfidence::Exact);
                }
            }
        }
    }

    let mut by_name: BTreeMap<&str, Vec<&DiscoverySymbolInput>> = BTreeMap::new();
    for sym in symbols {
        if sym.language == language {
            by_name.entry(sym.name.as_str()).or_default().push(sym);
        }
    }
    let mut seen_idents = BTreeSet::new();
    for ident in code
        .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '$')
        .filter(|word| {
            !word.is_empty()
                && !word.as_bytes()[0].is_ascii_digit()
                && !bound_names.contains(*word)
                && seen_idents.insert(*word)
        })
    {
        if let Some(matches) = by_name.get(ident) {
            for sym in matches {
                bindings
                    .entry(sym.node_id.clone())
                    .or_insert(BindingConfidence::Inferred);
            }
        }
    }

    Ok(bindings
        .into_iter()
        .map(|(node_id, confidence)| SemanticBinding {
            node_id,
            confidence,
        })
        .collect())
}

fn extract_python_discovered_cases(file: &DiscoveryFileInput) -> Vec<DiscoveredCase> {
    let mut cases = Vec::new();
    let mut current_class: Option<String> = None;
    for (idx, line) in file.source.lines().enumerate() {
        let trimmed = line.trim();
        let indent = line.len() - line.trim_start().len();
        if indent == 0 && !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.starts_with('@')
        {
            if let Some(rest) = trimmed.strip_prefix("class ") {
                let class_name = rest
                    .split(['(', ':'])
                    .next()
                    .map_or_default(str::trim);
                if class_name.starts_with("Test") {
                    current_class = Some(class_name.to_owned());
                } else {
                    current_class = None;
                }
            } else {
                current_class = None;
            }
        }
        let fn_rest = trimmed
            .strip_prefix("def ")
            .or_else(|| trimmed.strip_prefix("async def "));
        if let Some(rest) = fn_rest {
            let fn_name = rest
                .split(['(', ':'])
                .next()
                .map_or_default(str::trim);
            if fn_name.starts_with("test_") {
                let (case_key, selector) = if indent > 0 {
                    if let Some(ref cls) = current_class {
                        (
                            format!("{cls}::{fn_name}"),
                            format!("{}::{cls}::{fn_name}", file.path),
                        )
                    } else {
                        continue;
                    }
                } else {
                    (fn_name.to_owned(), format!("{}::{fn_name}", file.path))
                };
                let line_no = (idx + 1) as u32;
                cases.push(DiscoveredCase {
                    id: format!("suite:{}:{case_key}", file.path),
                    case_key: case_key.clone(),
                    group: case_key,
                    name: fn_name.to_owned(),
                    file_path: file.path.clone(),
                    location: SourceLocation {
                        file_path: file.path.clone(),
                        start_line: Some(line_no),
                        end_line: Some(line_no),
                        start_byte: None,
                        end_byte: None,
                    },
                    selector,
                    bindings: Vec::new(),
                    binding_uncertain: false,
                });
            }
        }
    }
    cases
}

fn line_count(source: &str) -> u32 {
    source.lines().count().max(1) as u32
}

fn insert_report_args(base_args: &[String], extra: Vec<String>, targets: &[String]) -> Vec<String> {
    let mut args = Vec::with_capacity(base_args.len() + extra.len() + targets.len());
    if let Some(pos) = base_args.iter().position(|a| a == "--") {
        args.extend(base_args[..pos].iter().cloned());
        args.extend(extra);
        args.extend(base_args[pos..].iter().cloned());
    } else {
        args.extend(base_args.iter().cloned());
        args.extend(extra);
    }
    args.extend(targets.iter().cloned());
    args
}

/// Normalize a `JUnit` XML report that may contain results for one or multiple batched suites.
fn parse_batched_pytest_xml(
    expected_suite_ids: &[String],
    raw: &str,
    output: &WitnessExecOutput,
) -> Result<Vec<NormalizedSuiteReport>, String> {
    if expected_suite_ids.len() == 1 {
        let suite_id = &expected_suite_ids[0];
        let path = suite_path_from_id(suite_id);
        let rep = parse_pytest_junit_report(path, raw, output).map_err(|e| e.to_string())?;
        return Ok(vec![NormalizedSuiteReport {
            suite_id: suite_id.clone(),
            file_path: path.to_owned(),
            granularity: TestGranularity::Case,
            case_isolated: true,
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
        }]);
    }

    let synthetic_path = expected_suite_ids
        .first()
        .map_or("batch.py", |s| suite_path_from_id(s));
    let combined =
        parse_pytest_junit_report(synthetic_path, raw, output).map_err(|e| e.to_string())?;

    let mut suite_paths: Vec<(&str, &str, String, String)> = Vec::new();
    for sid in expected_suite_ids {
        let fpath = suite_path_from_id(sid);
        let trimmed = fpath.strip_prefix("./").unwrap_or(fpath);
        let stem = trimmed.strip_suffix(".py").unwrap_or(trimmed);
        let mod_name = stem.replace('/', ".");
        let leaf = stem.rsplit('/').next().unwrap_or(stem).to_owned();
        suite_paths.push((sid.as_str(), fpath, mod_name, leaf));
    }

    let mut grouped: BTreeMap<String, Vec<NormalizedCaseResult>> = BTreeMap::new();
    for sid in expected_suite_ids {
        grouped.insert(sid.clone(), Vec::new());
    }

    for case in combined.cases {
        let mut matched: Option<(&str, &str, String, String)> = None;
        for (sid, fpath, mod_name, leaf) in &suite_paths {
            let prefix_full = format!("{mod_name}::");
            let prefix_leaf = format!("{leaf}::");
            let mod_colon = mod_name.replace('.', "::");
            let prefix_colon = format!("{mod_colon}::");
            if let Some(rest) = case
                .case_key
                .strip_prefix(&prefix_full)
                .or_else(|| case.case_key.strip_prefix(&prefix_colon))
                .or_else(|| case.case_key.strip_prefix(&prefix_leaf))
            {
                let group = rest.split('[').next().unwrap_or(rest).to_owned();
                matched = Some((*sid, *fpath, rest.to_owned(), group));
                break;
            }
        }
        let (sid, fpath, normalized_key, normalized_group) = matched.unwrap_or_else(|| {
            let (sid, fpath, _, _) = &suite_paths[0];
            (*sid, *fpath, case.case_key.clone(), case.group.clone())
        });
        grouped
            .entry(sid.to_owned())
            .or_default()
            .push(NormalizedCaseResult {
                id: format!("suite:{fpath}:{normalized_key}"),
                case_key: normalized_key.clone(),
                group: normalized_group,
                display_name: format!("Pytest {fpath}::{normalized_key}"),
                outcome: case.outcome,
                detail: case.detail,
                duration_ms: None,
            });
    }

    let mut out = Vec::with_capacity(expected_suite_ids.len());
    for (idx, sid) in expected_suite_ids.iter().enumerate() {
        let fpath = suite_path_from_id(sid);
        let cases = grouped.remove(sid).unwrap_or_default();
        let suite_errors = if idx == 0 {
            combined.suite_errors.clone()
        } else {
            Vec::new()
        };
        out.push(NormalizedSuiteReport {
            suite_id: sid.clone(),
            file_path: fpath.to_owned(),
            granularity: TestGranularity::Case,
            case_isolated: true,
            cases,
            suite_errors,
        });
    }
    Ok(out)
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawJsReportEnvelope {
    #[serde(default)]
    num_runtime_error_test_suites: u64,
    #[serde(default)]
    success: Option<bool>,
    #[serde(default)]
    test_results: Vec<serde_json::Value>,
}

/// Normalize a Vitest/Jest JSON report for either a single suite or a multi-file batch.
fn parse_batched_js_json(
    runner: Runner,
    expected_suite_ids: &[String],
    raw: &str,
    output: &WitnessExecOutput,
) -> Result<Vec<NormalizedSuiteReport>, String> {
    if expected_suite_ids.len() == 1 {
        let suite_id = &expected_suite_ids[0];
        let path = suite_path_from_id(suite_id);
        let rep = parse_js_json_report(runner, path, raw, output).map_err(|e| e.to_string())?;
        return Ok(vec![NormalizedSuiteReport {
            suite_id: suite_id.clone(),
            file_path: path.to_owned(),
            granularity: TestGranularity::Case,
            case_isolated: true,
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
        }]);
    }

    let envelope: RawJsReportEnvelope = serde_json::from_str(raw)
        .map_err(|e| format!("{runner:?} batch JSON parse error: {e}"))?;
    let mut by_suite: BTreeMap<String, Vec<serde_json::Value>> = BTreeMap::new();
    for sid in expected_suite_ids {
        by_suite.insert(sid.clone(), Vec::new());
    }
    for entry in envelope.test_results {
        let raw_name = entry
            .get("name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .replace('\\', "/");
        let matched = expected_suite_ids.iter().find(|sid| {
            let fpath = suite_path_from_id(sid).trim_start_matches("./");
            raw_name == fpath || raw_name.ends_with(&format!("/{fpath}"))
        });
        if let Some(sid) = matched {
            by_suite.entry(sid.clone()).or_default().push(entry);
        }
    }

    let mut out = Vec::with_capacity(expected_suite_ids.len());
    for sid in expected_suite_ids {
        let fpath = suite_path_from_id(sid);
        let file_entries = by_suite.remove(sid).unwrap_or_default();
        if file_entries.is_empty() {
            out.push(NormalizedSuiteReport {
                suite_id: sid.clone(),
                file_path: fpath.to_owned(),
                granularity: TestGranularity::Case,
                case_isolated: true,
                cases: Vec::new(),
                suite_errors: Vec::new(),
            });
            continue;
        }
        let file_failed = file_entries.iter().any(|e| {
            e.get("status")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|s| s.eq_ignore_ascii_case("failed"))
        });
        let single_doc = serde_json::json!({
            "numRuntimeErrorTestSuites": i32::from(file_failed && envelope.num_runtime_error_test_suites > 0),
            "numFailedTestSuites": u64::from(file_failed),
            "success": !file_failed && envelope.success != Some(false),
            "testResults": file_entries,
        });
        let mut synthetic = output.clone();
        synthetic.success = !file_failed;
        synthetic.exit_code = Some(i32::from(file_failed));
        let single_raw = serde_json::to_string(&single_doc).map_err(|e| e.to_string())?;
        let rep = parse_js_json_report(runner, fpath, &single_raw, &synthetic)
            .map_err(|e| e.to_string())?;
        out.push(NormalizedSuiteReport {
            suite_id: sid.clone(),
            file_path: fpath.to_owned(),
            granularity: TestGranularity::Case,
            case_isolated: true,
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
        });
    }
    Ok(out)
}

/// First-party pytest runner plugin.
#[derive(Debug, Default)]
pub struct PytestRunnerPlugin;

impl TestRunnerPlugin for PytestRunnerPlugin {
    fn id(&self) -> &'static str {
        "pytest"
    }

    fn identity(&self) -> RunnerPluginIdentity {
        RunnerPluginIdentity {
            plugin_id: "pytest".to_owned(),
            plugin_version: FIRST_PARTY_RUNNER_VERSION.to_owned(),
            contract_version: TEST_RUNNER_CONTRACT_VERSION.to_owned(),
            framework: "pytest".to_owned(),
            artifact_sha512: None,
            first_party: true,
        }
    }

    fn capabilities(&self) -> Result<TestRunnerCapabilities, String> {
        Ok(TestRunnerCapabilities {
            contract_version: TEST_RUNNER_CONTRACT_VERSION.to_owned(),
            framework: "pytest".to_owned(),
            plugin_version: FIRST_PARTY_RUNNER_VERSION.to_owned(),
            languages: vec!["py".to_owned()],
            granularities: vec![
                TestGranularity::Case,
                TestGranularity::File,
                TestGranularity::Suite,
            ],
            supports_batching: true,
            supports_persistent_worker: cfg!(unix),
            supports_compiled_artifacts: false,
            supports_per_case_report: true,
            supports_red_to_green: true,
            supports_case_isolation: true,
            fixture: None,
        })
    }

    fn discover(&self, request: &DiscoveryRequest) -> Result<DiscoveryResponse, String> {
        let mut suites = Vec::new();
        for file in &request.files {
            if !python_file(&file.path) || !standalone_test(&file.path) {
                continue;
            }
            let mut bindings =
                resolve_bindings_from_symbols("py", &file.path, &file.source, &request.symbols)?;
            if !bindings.iter().any(|b| b.node_id == file.node_id) {
                bindings.push(SemanticBinding {
                    node_id: file.node_id.clone(),
                    confidence: BindingConfidence::Exact,
                });
            }
            let cases = extract_python_discovered_cases(file);
            suites.push(DiscoveredSuite {
                id: format!("suite:{}", file.path),
                name: file.path.clone(),
                file_path: file.path.clone(),
                language: "py".to_owned(),
                source_node_id: file.node_id.clone(),
                location: SourceLocation {
                    file_path: file.path.clone(),
                    start_line: Some(1),
                    end_line: Some(line_count(&file.source)),
                    start_byte: Some(0),
                    end_byte: Some(file.source.len()),
                },
                selector: format!("./{}", file.path),
                code: file.source.clone(),
                bindings,
                binding_uncertain: false,
                cases,
            });
        }
        Ok(DiscoveryResponse {
            suites,
            diagnostics: Vec::new(),
        })
    }

    fn plan(&self, request: &PlanRequest) -> Result<InvocationPlan, String> {
        let (program, base_args) = request
            .command
            .split_first()
            .ok_or("Missing pytest command")?;
        let simple_mode = request
            .options
            .get("ketSimpleFileMode")
            .is_some_and(|v| v == "true");
        let use_warm = !simple_mode && request.execution_mode == RunnerExecutionMode::WarmWorker;
        let report_dir = Path::new(&request.report_dir);
        let mut batches = Vec::new();

        if simple_mode {
            for (idx, target) in request.targets.iter().enumerate() {
                let mut args = base_args.to_vec();
                args.push(target.selector.clone());
                batches.push(InvocationBatch {
                    batch_id: format!("pytest-simple-{idx}"),
                    program: program.clone(),
                    args,
                    cwd: None,
                    report_path: None,
                    expected_suite_ids: vec![target.suite_id.clone()],
                    expected_case_ids: Vec::new(),
                    granularity: TestGranularity::File,
                    case_isolated: false,
                    widened: false,
                    widened_reason: None,
                    use_warm_worker: false,
                    warm_selectors: None,
                });
            }
            return Ok(InvocationPlan {
                batches,
                unsupported_selectors: Vec::new(),
                diagnostics: Vec::new(),
            });
        }

        if request.allow_batching && request.targets.len() > 1 {
            let selectors: Vec<String> = request
                .targets
                .iter()
                .flat_map(|t| {
                    if request.granularity == TestGranularity::Case
                        && !t.selected_case_selectors.is_empty()
                    {
                        t.selected_case_selectors.clone()
                    } else {
                        vec![t.selector.clone()]
                    }
                })
                .collect();
            let report_path = report_dir.join("batch-0.xml");
            let report_str = report_path.to_string_lossy().into_owned();
            let args = insert_report_args(
                base_args,
                vec![format!("--junitxml={report_str}")],
                &selectors,
            );
            batches.push(InvocationBatch {
                batch_id: "pytest-batch-0".to_owned(),
                program: program.clone(),
                args,
                cwd: None,
                report_path: (!use_warm).then_some(report_str),
                expected_suite_ids: request.targets.iter().map(|t| t.suite_id.clone()).collect(),
                expected_case_ids: request
                    .targets
                    .iter()
                    .flat_map(|t| t.selected_case_ids.iter().cloned())
                    .collect(),
                granularity: request.granularity,
                case_isolated: true,
                widened: false,
                widened_reason: None,
                use_warm_worker: use_warm,
                warm_selectors: use_warm.then_some(selectors),
            });
        } else {
            for (idx, target) in request.targets.iter().enumerate() {
                let selectors = if request.granularity == TestGranularity::Case
                    && !target.selected_case_selectors.is_empty()
                {
                    target.selected_case_selectors.clone()
                } else {
                    vec![target.selector.clone()]
                };
                let report_path = report_dir.join(format!("suite-{idx}.xml"));
                let report_str = report_path.to_string_lossy().into_owned();
                let args = insert_report_args(
                    base_args,
                    vec![format!("--junitxml={report_str}")],
                    &selectors,
                );
                batches.push(InvocationBatch {
                    batch_id: format!("pytest-{idx}"),
                    program: program.clone(),
                    args,
                    cwd: None,
                    report_path: (!use_warm).then_some(report_str),
                    expected_suite_ids: vec![target.suite_id.clone()],
                    expected_case_ids: target.selected_case_ids.clone(),
                    granularity: request.granularity,
                    case_isolated: true,
                    widened: false,
                    widened_reason: None,
                    use_warm_worker: use_warm,
                    warm_selectors: use_warm.then_some(selectors),
                });
            }
        }
        Ok(InvocationPlan {
            batches,
            unsupported_selectors: Vec::new(),
            diagnostics: Vec::new(),
        })
    }

    fn parse_results(&self, request: &ParseResultsRequest) -> Result<ParseResultsResponse, String> {
        let output = synthetic_exec_output(request);
        if output.timed_out {
            return Err(format!("Pytest timed out: {}", output.status_desc));
        }
        if request.batch_id.starts_with("pytest-simple-") {
            return parse_simple_file_exit("Pytest", request, &output);
        }
        let raw = request.report_content.as_deref().ok_or_else(|| {
            format!(
                "Missing test report for Pytest batch '{}' (exit {:?}): {}",
                request.batch_id, request.exit_code, request.stderr
            )
        })?;
        let suites = parse_batched_pytest_xml(&request.expected_suite_ids, raw, &output)?;
        Ok(ParseResultsResponse {
            suites,
            diagnostics: Vec::new(),
        })
    }

    fn warm_worker_launch(
        &self,
        command: &[String],
        options: &BTreeMap<String, String>,
    ) -> Result<Option<WarmWorkerLaunchSpec>, String> {
        let Some(resolved) = resolve_pytest_warm_invocation(command) else {
            return Ok(None);
        };
        let extra_args_json = serde_json::to_string(&resolved.pytest_args)
            .map_err(|e| format!("Serialize pytest warm args: {e}"))?;
        let mut h = Sha256::new();
        h.update(b"ket-pytest-warm-worker-v2:");
        h.update(resolved.python_program.as_bytes());
        h.update([0u8]);
        for arg in &resolved.python_pre_args {
            h.update(arg.as_bytes());
            h.update([0u8]);
        }
        h.update([1u8]);
        for arg in &resolved.pytest_args {
            h.update(arg.as_bytes());
            h.update([0u8]);
        }
        h.update([2u8]);
        for arg in command {
            h.update(arg.as_bytes());
            h.update([0u8]);
        }
        for (k, v) in options {
            h.update(k.as_bytes());
            h.update(*b"=");
            h.update(v.as_bytes());
            h.update([0u8]);
        }
        h.update(PYTHON_PYTEST_WARM_WORKER_SCRIPT.as_bytes());

        let mut launch_args = resolved.python_pre_args;
        if !launch_args.iter().any(|a| a == "-u") {
            launch_args.push("-u".to_owned());
        }
        launch_args.push("{STAGED_WORKER}".to_owned());
        launch_args.push("--pytest-args-json".to_owned());
        launch_args.push(extra_args_json);

        Ok(Some(WarmWorkerLaunchSpec {
            program: resolved.python_program,
            args: launch_args,
            staged_file: Some((
                "ket_pytest_warm_worker.py".to_owned(),
                PYTHON_PYTEST_WARM_WORKER_SCRIPT.as_bytes().to_vec(),
            )),
            worker_fingerprint: hex::encode(h.finalize()),
        }))
    }
}

#[derive(Debug, Clone)]
struct PytestWarmInvocation {
    python_program: String,
    python_pre_args: Vec<String>,
    pytest_args: Vec<String>,
}

fn is_python_binary_name(program: &str) -> bool {
    Path::new(program)
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|name| {
            let lower = name.to_ascii_lowercase();
            lower == "python"
                || lower == "python3"
                || lower.starts_with("python3.")
                || lower.starts_with("python2.")
        })
}

fn is_pytest_binary_name(program: &str) -> bool {
    Path::new(program)
        .file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|stem| {
            stem.eq_ignore_ascii_case("pytest")
                || stem.eq_ignore_ascii_case("pytest-3")
                || stem.eq_ignore_ascii_case("pytest3")
        })
}

fn python_pre_args_safe_for_warm(args: &[String]) -> bool {
    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if matches!(arg, "-u" | "-B" | "-O" | "-OO" | "-v" | "-q") {
            idx += 1;
        } else if matches!(arg, "-W" | "-X") {
            if idx + 1 >= args.len() {
                return false;
            }
            idx += 2;
        } else if (arg.starts_with("-W") || arg.starts_with("-X")) && arg.len() > 2 {
            idx += 1;
        } else {
            return false;
        }
    }
    true
}

fn pytest_args_safe_for_warm(args: &[String]) -> bool {
    for arg in args {
        if arg == "--"
            || arg == "--junitxml"
            || arg == "--junit-xml"
            || arg.starts_with("--junitxml=")
            || arg.starts_with("--junit-xml=")
            || arg == "--basetemp"
            || arg.starts_with("--basetemp=")
            || matches!(
                arg.as_str(),
                "-h" | "--help" | "-V" | "--version" | "--co" | "--collect-only"
                    | "--fixtures" | "--markers"
            )
        {
            return false;
        }
    }
    true
}

fn resolve_command_path(program: &str) -> Option<std::path::PathBuf> {
    let p = Path::new(program);
    if program.contains('/') || program.contains('\\') {
        return p.is_file().then(|| p.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(program);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn parse_pytest_console_script_shebang(exec_path: &Path) -> Option<(String, Vec<String>)> {
    use std::io::Read;
    let mut fh = std::fs::File::open(exec_path).ok()?;
    let mut buf = Vec::new();
    (&mut fh).take(8192).read_to_end(&mut buf).ok()?;
    let text = std::str::from_utf8(&buf).ok()?;
    let mut lines = text.lines();
    let first_line = lines.next()?.trim();
    let shebang = first_line.strip_prefix("#!")?.trim();
    if shebang.is_empty() {
        return None;
    }
    let body = text;
    if body.len() > 2048
        || !body.contains("pytest")
        || (!body.contains("console_main") && !body.contains("load_entry_point"))
        || body.contains("os.environ")
        || body.contains("subprocess")
    {
        return None;
    }

    let tokens: Vec<&str> = shebang.split_whitespace().collect();
    if tokens.is_empty() {
        return None;
    }
    let head_name = Path::new(tokens[0])
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(tokens[0]);
    if head_name == "env" {
        let mut rest = &tokens[1..];
        if rest.first().copied() == Some("-S") {
            rest = &rest[1..];
        }
        let interp = *rest.first()?;
        if !is_python_binary_name(interp) {
            return None;
        }
        let pre: Vec<String> = rest[1..].iter().map(|s| (*s).to_owned()).collect();
        if !python_pre_args_safe_for_warm(&pre) {
            return None;
        }
        return Some((interp.to_owned(), pre));
    }

    if !is_python_binary_name(tokens[0]) {
        return None;
    }
    let pre: Vec<String> = tokens[1..].iter().map(|s| (*s).to_owned()).collect();
    if !python_pre_args_safe_for_warm(&pre) {
        return None;
    }
    Some((tokens[0].to_owned(), pre))
}

fn resolve_pytest_warm_invocation(command: &[String]) -> Option<PytestWarmInvocation> {
    if !cfg!(unix) {
        return None;
    }
    let (program, rest) = command.split_first()?;
    if is_python_binary_name(program) {
        let m_pos = rest
            .windows(2)
            .position(|w| w[0] == "-m" && w[1] == "pytest")?;
        let pre_args = &rest[..m_pos];
        let pytest_args = &rest[m_pos + 2..];
        if !python_pre_args_safe_for_warm(pre_args) || !pytest_args_safe_for_warm(pytest_args) {
            return None;
        }
        return Some(PytestWarmInvocation {
            python_program: program.clone(),
            python_pre_args: pre_args.to_vec(),
            pytest_args: pytest_args.to_vec(),
        });
    }
    if is_pytest_binary_name(program) {
        if !pytest_args_safe_for_warm(rest) {
            return None;
        }
        let exec_path = resolve_command_path(program)?;
        let (python_program, python_pre_args) = parse_pytest_console_script_shebang(&exec_path)?;
        return Some(PytestWarmInvocation {
            python_program,
            python_pre_args,
            pytest_args: rest.to_vec(),
        });
    }
    None
}

fn discover_js_suites(request: &DiscoveryRequest) -> Result<DiscoveryResponse, String> {
    let mut suites = Vec::new();
    for file in &request.files {
        if python_file(&file.path) || !standalone_test(&file.path) {
            continue;
        }
        let mut bindings =
            resolve_bindings_from_symbols("ts", &file.path, &file.source, &request.symbols)?;
        if !bindings.iter().any(|b| b.node_id == file.node_id) {
            bindings.push(SemanticBinding {
                node_id: file.node_id.clone(),
                confidence: BindingConfidence::Exact,
            });
        }
        suites.push(DiscoveredSuite {
            id: format!("suite:{}", file.path),
            name: file.path.clone(),
            file_path: file.path.clone(),
            language: "ts".to_owned(),
            source_node_id: file.node_id.clone(),
            location: SourceLocation {
                file_path: file.path.clone(),
                start_line: Some(1),
                end_line: Some(line_count(&file.source)),
                start_byte: Some(0),
                end_byte: Some(file.source.len()),
            },
            selector: format!("./{}", file.path),
            code: file.source.clone(),
            bindings,
            binding_uncertain: false,
            cases: Vec::new(),
        });
    }
    Ok(DiscoveryResponse {
        suites,
        diagnostics: Vec::new(),
    })
}

fn parse_simple_file_exit(
    label: &str,
    request: &ParseResultsRequest,
    output: &WitnessExecOutput,
) -> Result<ParseResultsResponse, String> {
    if !output.success && output.exit_code != Some(1) {
        return Err(format!("{label}: {} {}", output.status_desc, output.stderr));
    }
    let outcome = if output.success {
        CaseOutcome::Passed
    } else {
        CaseOutcome::Failed
    };
    let detail = (!output.success)
        .then(|| format!("{}: {}{}", output.status_desc, output.stdout, output.stderr));
    let suites = request
        .expected_suite_ids
        .iter()
        .map(|sid| {
            let fpath = suite_path_from_id(sid);
            NormalizedSuiteReport {
                suite_id: sid.clone(),
                file_path: fpath.to_owned(),
                granularity: TestGranularity::File,
                case_isolated: false,
                cases: vec![NormalizedCaseResult {
                    id: sid.clone(),
                    case_key: fpath.to_owned(),
                    group: fpath.to_owned(),
                    display_name: format!("{label} ./{fpath}"),
                    outcome,
                    detail: detail.clone(),
                    duration_ms: None,
                }],
                suite_errors: Vec::new(),
            }
        })
        .collect();
    Ok(ParseResultsResponse {
        suites,
        diagnostics: Vec::new(),
    })
}

fn plan_js_runner(runner: Runner, request: &PlanRequest) -> Result<InvocationPlan, String> {
    let (program, base_args) = request
        .command
        .split_first()
        .ok_or("Missing JS test command")?;
    let report_dir = Path::new(&request.report_dir);
    let label = match runner {
        Runner::Jest => "jest",
        Runner::Vitest => "vitest",
        _ => "js",
    };
    if request
        .options
        .get("ketSimpleFileMode")
        .is_some_and(|v| v == "true")
    {
        let batches = request
            .targets
            .iter()
            .enumerate()
            .map(|(idx, target)| {
                let mut args = base_args.to_vec();
                args.push(target.selector.clone());
                InvocationBatch {
                    batch_id: format!("{label}-simple-{idx}"),
                    program: program.clone(),
                    args,
                    cwd: None,
                    report_path: None,
                    expected_suite_ids: vec![target.suite_id.clone()],
                    expected_case_ids: Vec::new(),
                    granularity: TestGranularity::File,
                    case_isolated: false,
                    widened: false,
                    widened_reason: None,
                    use_warm_worker: false,
                    warm_selectors: None,
                }
            })
            .collect();
        return Ok(InvocationPlan {
            batches,
            unsupported_selectors: Vec::new(),
            diagnostics: Vec::new(),
        });
    }
    let mut batches = Vec::new();
    if request.allow_batching && request.targets.len() > 1 {
        let report_path = report_dir.join(format!("{label}-batch-0.json"));
        let report_str = report_path.to_string_lossy().into_owned();
        let extra = match runner {
            Runner::Vitest => vec!["--reporter=json".into(), format!("--outputFile={report_str}")],
            Runner::Jest => vec!["--json".into(), format!("--outputFile={report_str}")],
            _ => Vec::new(),
        };
        let targets: Vec<String> = request.targets.iter().map(|t| t.selector.clone()).collect();
        let args = insert_report_args(base_args, extra, &targets);
        batches.push(InvocationBatch {
            batch_id: format!("{label}-batch-0"),
            program: program.clone(),
            args,
            cwd: None,
            report_path: Some(report_str),
            expected_suite_ids: request.targets.iter().map(|t| t.suite_id.clone()).collect(),
            expected_case_ids: request
                .targets
                .iter()
                .flat_map(|t| t.selected_case_ids.iter().cloned())
                .collect(),
            granularity: TestGranularity::File,
            case_isolated: true,
            widened: request.granularity == TestGranularity::Case
                && request
                    .targets
                    .iter()
                    .any(|t| !t.selected_case_ids.is_empty()),
            widened_reason: (request.granularity == TestGranularity::Case
                && request
                    .targets
                    .iter()
                    .any(|t| !t.selected_case_ids.is_empty()))
            .then(|| "JS runner executed file-level batch to preserve describe/hook fixture semantics".to_owned()),
            use_warm_worker: false,
            warm_selectors: None,
        });
    } else {
        for (idx, target) in request.targets.iter().enumerate() {
            let report_path = report_dir.join(format!("{label}-{idx}.json"));
            let report_str = report_path.to_string_lossy().into_owned();
            let extra = match runner {
                Runner::Vitest => {
                    vec!["--reporter=json".into(), format!("--outputFile={report_str}")]
                }
                Runner::Jest => vec!["--json".into(), format!("--outputFile={report_str}")],
                _ => Vec::new(),
            };
            let args = insert_report_args(base_args, extra, std::slice::from_ref(&target.selector));
            batches.push(InvocationBatch {
                batch_id: format!("{label}-{idx}"),
                program: program.clone(),
                args,
                cwd: None,
                report_path: Some(report_str),
                expected_suite_ids: vec![target.suite_id.clone()],
                expected_case_ids: target.selected_case_ids.clone(),
                granularity: TestGranularity::File,
                case_isolated: true,
                widened: false,
                widened_reason: None,
                use_warm_worker: false,
                warm_selectors: None,
            });
        }
    }
    Ok(InvocationPlan {
        batches,
        unsupported_selectors: Vec::new(),
        diagnostics: Vec::new(),
    })
}

/// First-party Jest runner plugin.
#[derive(Debug, Default)]
pub struct JestRunnerPlugin;

impl TestRunnerPlugin for JestRunnerPlugin {
    fn id(&self) -> &'static str {
        "jest"
    }

    fn identity(&self) -> RunnerPluginIdentity {
        RunnerPluginIdentity {
            plugin_id: "jest".to_owned(),
            plugin_version: FIRST_PARTY_RUNNER_VERSION.to_owned(),
            contract_version: TEST_RUNNER_CONTRACT_VERSION.to_owned(),
            framework: "jest".to_owned(),
            artifact_sha512: None,
            first_party: true,
        }
    }

    fn capabilities(&self) -> Result<TestRunnerCapabilities, String> {
        Ok(TestRunnerCapabilities {
            contract_version: TEST_RUNNER_CONTRACT_VERSION.to_owned(),
            framework: "jest".to_owned(),
            plugin_version: FIRST_PARTY_RUNNER_VERSION.to_owned(),
            languages: vec!["ts".to_owned()],
            granularities: vec![TestGranularity::File, TestGranularity::Suite],
            supports_batching: true,
            supports_persistent_worker: false,
            supports_compiled_artifacts: false,
            supports_per_case_report: true,
            supports_red_to_green: true,
            supports_case_isolation: true,
            fixture: None,
        })
    }

    fn discover(&self, request: &DiscoveryRequest) -> Result<DiscoveryResponse, String> {
        discover_js_suites(request)
    }

    fn plan(&self, request: &PlanRequest) -> Result<InvocationPlan, String> {
        plan_js_runner(Runner::Jest, request)
    }

    fn parse_results(&self, request: &ParseResultsRequest) -> Result<ParseResultsResponse, String> {
        let output = synthetic_exec_output(request);
        if output.timed_out {
            return Err(format!("Jest timed out: {}", output.status_desc));
        }
        if request.batch_id.starts_with("jest-simple-") {
            return parse_simple_file_exit("Jest", request, &output);
        }
        let raw = request.report_content.as_deref().ok_or_else(|| {
            format!(
                "Missing test report for Jest batch '{}' (exit {:?}): {}",
                request.batch_id, request.exit_code, request.stderr
            )
        })?;
        let suites = parse_batched_js_json(Runner::Jest, &request.expected_suite_ids, raw, &output)?;
        Ok(ParseResultsResponse {
            suites,
            diagnostics: Vec::new(),
        })
    }
}

/// First-party Vitest runner plugin.
#[derive(Debug, Default)]
pub struct VitestRunnerPlugin;

impl TestRunnerPlugin for VitestRunnerPlugin {
    fn id(&self) -> &'static str {
        "vitest"
    }

    fn identity(&self) -> RunnerPluginIdentity {
        RunnerPluginIdentity {
            plugin_id: "vitest".to_owned(),
            plugin_version: FIRST_PARTY_RUNNER_VERSION.to_owned(),
            contract_version: TEST_RUNNER_CONTRACT_VERSION.to_owned(),
            framework: "vitest".to_owned(),
            artifact_sha512: None,
            first_party: true,
        }
    }

    fn capabilities(&self) -> Result<TestRunnerCapabilities, String> {
        Ok(TestRunnerCapabilities {
            contract_version: TEST_RUNNER_CONTRACT_VERSION.to_owned(),
            framework: "vitest".to_owned(),
            plugin_version: FIRST_PARTY_RUNNER_VERSION.to_owned(),
            languages: vec!["ts".to_owned()],
            granularities: vec![TestGranularity::File, TestGranularity::Suite],
            supports_batching: true,
            supports_persistent_worker: false,
            supports_compiled_artifacts: false,
            supports_per_case_report: true,
            supports_red_to_green: true,
            supports_case_isolation: true,
            fixture: None,
        })
    }

    fn discover(&self, request: &DiscoveryRequest) -> Result<DiscoveryResponse, String> {
        discover_js_suites(request)
    }

    fn plan(&self, request: &PlanRequest) -> Result<InvocationPlan, String> {
        plan_js_runner(Runner::Vitest, request)
    }

    fn parse_results(&self, request: &ParseResultsRequest) -> Result<ParseResultsResponse, String> {
        let output = synthetic_exec_output(request);
        if output.timed_out {
            return Err(format!("Vitest timed out: {}", output.status_desc));
        }
        if request.batch_id.starts_with("vitest-simple-") {
            return parse_simple_file_exit("Vitest", request, &output);
        }
        let raw = request.report_content.as_deref().ok_or_else(|| {
            format!(
                "Missing test report for Vitest batch '{}' (exit {:?}): {}",
                request.batch_id, request.exit_code, request.stderr
            )
        })?;
        let suites =
            parse_batched_js_json(Runner::Vitest, &request.expected_suite_ids, raw, &output)?;
        Ok(ParseResultsResponse {
            suites,
            diagnostics: Vec::new(),
        })
    }
}

/// First-party Cargo runner plugin with validated compiled artifact reuse and test batching.
#[derive(Debug, Default)]
pub struct CargoRunnerPlugin;

impl TestRunnerPlugin for CargoRunnerPlugin {
    fn id(&self) -> &'static str {
        "cargo"
    }

    fn identity(&self) -> RunnerPluginIdentity {
        RunnerPluginIdentity {
            plugin_id: "cargo".to_owned(),
            plugin_version: FIRST_PARTY_RUNNER_VERSION.to_owned(),
            contract_version: TEST_RUNNER_CONTRACT_VERSION.to_owned(),
            framework: "cargo".to_owned(),
            artifact_sha512: None,
            first_party: true,
        }
    }

    fn capabilities(&self) -> Result<TestRunnerCapabilities, String> {
        Ok(TestRunnerCapabilities {
            contract_version: TEST_RUNNER_CONTRACT_VERSION.to_owned(),
            framework: "cargo".to_owned(),
            plugin_version: FIRST_PARTY_RUNNER_VERSION.to_owned(),
            languages: vec!["rs".to_owned()],
            granularities: vec![
                TestGranularity::Case,
                TestGranularity::File,
                TestGranularity::Suite,
            ],
            supports_batching: true,
            supports_persistent_worker: false,
            supports_compiled_artifacts: true,
            supports_per_case_report: true,
            supports_red_to_green: true,
            supports_case_isolation: true,
            fixture: None,
        })
    }

    fn discover(&self, request: &DiscoveryRequest) -> Result<DiscoveryResponse, String> {
        let mut suites = Vec::new();
        for file in &request.files {
            if file.language != "rs" {
                continue;
            }
            let cases = crate::rust_lang::test_cases(&file.source);
            if cases.is_empty() {
                continue;
            }
            for (selector, code) in cases {
                let mut bindings =
                    resolve_bindings_from_symbols("rs", &file.path, &code, &request.symbols)?;
                if !bindings.iter().any(|b| b.node_id == file.node_id) {
                    bindings.push(SemanticBinding {
                        node_id: file.node_id.clone(),
                        confidence: BindingConfidence::Exact,
                    });
                }
                if let Some(sym) = request.symbols.iter().find(|s| s.node_id == file.node_id) {
                    for edge_target in &sym.edges {
                        if !bindings.iter().any(|b| b.node_id == *edge_target) {
                            bindings.push(SemanticBinding {
                                node_id: edge_target.clone(),
                                confidence: BindingConfidence::Exact,
                            });
                        }
                    }
                }
                let id = format!("suite:{}:{selector}", file.path);
                suites.push(DiscoveredSuite {
                    id: id.clone(),
                    name: selector.clone(),
                    file_path: file.path.clone(),
                    language: "rs".to_owned(),
                    source_node_id: file.node_id.clone(),
                    location: SourceLocation {
                        file_path: file.path.clone(),
                        start_line: Some(1),
                        end_line: Some(line_count(&code)),
                        start_byte: None,
                        end_byte: None,
                    },
                    selector: selector.clone(),
                    code,
                    bindings,
                    binding_uncertain: false,
                    cases: vec![DiscoveredCase {
                        id,
                        case_key: selector.clone(),
                        group: selector.clone(),
                        name: selector.clone(),
                        file_path: file.path.clone(),
                        location: SourceLocation {
                            file_path: file.path.clone(),
                            start_line: Some(1),
                            end_line: Some(1),
                            start_byte: None,
                            end_byte: None,
                        },
                        selector,
                        bindings: Vec::new(),
                        binding_uncertain: false,
                    }],
                });
            }
        }
        Ok(DiscoveryResponse {
            suites,
            diagnostics: Vec::new(),
        })
    }

    fn plan(&self, request: &PlanRequest) -> Result<InvocationPlan, String> {
        let (program, base_args) = request
            .command
            .split_first()
            .ok_or("Missing cargo command")?;
        let mut batches = Vec::new();
        if request.allow_batching && request.targets.len() > 1 {
            let mut args = base_args.to_vec();
            let has_sep = args.iter().any(|a| a == "--");
            if !has_sep {
                args.push("--".to_owned());
            }
            for t in &request.targets {
                args.push(t.selector.clone());
            }
            if !args.iter().any(|a| a == "--exact") {
                args.push("--exact".to_owned());
            }
            batches.push(InvocationBatch {
                batch_id: "cargo-batch-0".to_owned(),
                program: program.clone(),
                args,
                cwd: None,
                report_path: None,
                expected_suite_ids: request.targets.iter().map(|t| t.suite_id.clone()).collect(),
                expected_case_ids: request.targets.iter().map(|t| t.suite_id.clone()).collect(),
                granularity: TestGranularity::Case,
                case_isolated: true,
                widened: false,
                widened_reason: None,
                use_warm_worker: false,
                warm_selectors: None,
            });
        } else {
            for (idx, target) in request.targets.iter().enumerate() {
                let mut args = base_args.to_vec();
                args.push(target.selector.clone());
                batches.push(InvocationBatch {
                    batch_id: format!("cargo-{idx}"),
                    program: program.clone(),
                    args,
                    cwd: None,
                    report_path: None,
                    expected_suite_ids: vec![target.suite_id.clone()],
                    expected_case_ids: vec![target.suite_id.clone()],
                    granularity: TestGranularity::Case,
                    case_isolated: true,
                    widened: false,
                    widened_reason: None,
                    use_warm_worker: false,
                    warm_selectors: None,
                });
            }
        }
        Ok(InvocationPlan {
            batches,
            unsupported_selectors: Vec::new(),
            diagnostics: Vec::new(),
        })
    }

    fn parse_results(&self, request: &ParseResultsRequest) -> Result<ParseResultsResponse, String> {
        if request.timed_out {
            return Err(format!("Cargo timed out: {}", request.status_desc));
        }
        if request.cancelled {
            return Err("Cargo: Verification cancelled".into());
        }
        if request.exit_code != Some(0) && request.exit_code != Some(101) {
            return Err(format!(
                "Cargo: {} {}",
                request.status_desc, request.stderr
            ));
        }
        let parsed = parse_cargo_libtest_output(&request.stdout);
        let mut suites = Vec::with_capacity(request.expected_suite_ids.len());
        for suite_id in &request.expected_suite_ids {
            let (fpath, selector) = parse_cargo_suite_id(suite_id);
            let outcome = parsed.get(selector).copied().or_else(|| {
                parsed
                    .iter()
                    .find(|(name, _)| name.ends_with(selector) && name.contains(selector))
                    .map(|(_, o)| *o)
            });
            let cases = if let Some(outcome) = outcome {
                vec![NormalizedCaseResult {
                    id: suite_id.clone(),
                    case_key: selector.to_owned(),
                    group: selector.to_owned(),
                    display_name: format!("Cargo {selector}"),
                    outcome,
                    detail: (outcome != CaseOutcome::Passed).then(|| {
                        format!(
                            "{}: {}{}",
                            request.status_desc, request.stdout, request.stderr
                        )
                    }),
                    duration_ms: None,
                }]
            } else {
                Vec::new()
            };
            suites.push(NormalizedSuiteReport {
                suite_id: suite_id.clone(),
                file_path: fpath.to_owned(),
                granularity: TestGranularity::Case,
                case_isolated: true,
                cases,
                suite_errors: Vec::new(),
            });
        }
        Ok(ParseResultsResponse {
            suites,
            diagnostics: Vec::new(),
        })
    }

    fn effective_sandbox_policy(&self, base: &crate::SandboxPolicy) -> crate::SandboxPolicy {
        base.for_compiler(
            crate::sandbox::DEFAULT_CARGO_TIMEOUT,
            crate::sandbox::DEFAULT_COMPILER_MEMORY_BYTES,
        )
    }
}

fn parse_cargo_suite_id(suite_id: &str) -> (&str, &str) {
    let rest = suite_id.strip_prefix("suite:").unwrap_or(suite_id);
    if let Some((path, sel)) = rest.split_once(':') {
        (path, sel)
    } else {
        (rest, rest)
    }
}

/// First-party compatibility bridge for Blood's language-provided tests (`test`/`prop`).
///
/// Retains Blood's strict query-v2 `Overlay` compiler/test execution while exposing standard
/// `ket.test-runner/v1` identity and capability metadata. Projects may migrate to a signed
/// external `blood` test runner plugin without modifying Ket core.
#[derive(Debug, Default)]
pub struct BloodCompatRunnerPlugin;

impl TestRunnerPlugin for BloodCompatRunnerPlugin {
    fn id(&self) -> &'static str {
        "blood"
    }

    fn identity(&self) -> RunnerPluginIdentity {
        RunnerPluginIdentity {
            plugin_id: "blood".to_owned(),
            plugin_version: FIRST_PARTY_RUNNER_VERSION.to_owned(),
            contract_version: TEST_RUNNER_CONTRACT_VERSION.to_owned(),
            framework: "blood".to_owned(),
            artifact_sha512: None,
            first_party: true,
        }
    }

    fn capabilities(&self) -> Result<TestRunnerCapabilities, String> {
        Ok(TestRunnerCapabilities {
            contract_version: TEST_RUNNER_CONTRACT_VERSION.to_owned(),
            framework: "blood".to_owned(),
            plugin_version: FIRST_PARTY_RUNNER_VERSION.to_owned(),
            languages: vec!["blood".to_owned()],
            granularities: vec![TestGranularity::Case, TestGranularity::Suite],
            supports_batching: false,
            supports_persistent_worker: false,
            supports_compiled_artifacts: false,
            supports_per_case_report: true,
            supports_red_to_green: true,
            supports_case_isolation: true,
            fixture: None,
        })
    }

    fn discover(&self, _request: &DiscoveryRequest) -> Result<DiscoveryResponse, String> {
        Ok(DiscoveryResponse::default())
    }

    fn plan(&self, _request: &PlanRequest) -> Result<InvocationPlan, String> {
        Err("Blood compatibility runner executes via Ket's query-v2 Blood overlay bridge".into())
    }

    fn parse_results(&self, _request: &ParseResultsRequest) -> Result<ParseResultsResponse, String> {
        Err("Blood compatibility runner parses query-v2 verdicts directly".into())
    }
}
