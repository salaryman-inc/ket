//! Conformance verification suite for `ket.test-runner/v1` plugins.

use super::contract::{
    validate_discovery_response, validate_invocation_plan, DiscoveryFileInput, DiscoveryRequest,
    DiscoverySymbolInput, ParseResultsRequest, PlanRequest, RunnerExecutionMode,
    SelectedSuiteTarget, TestGranularity, TestRunnerConformanceFixture,
    TEST_RUNNER_CONTRACT_VERSION,
};
use super::external::ExternalTestRunnerPlugin;
use super::registry::TestRunnerPlugin;
use super::warm_worker::{run_on_warm_test_worker, WarmTestWorkerKey};
use crate::plugin::ExternalPluginAdapter;
use crate::sandbox::{run_sandboxed_witness_with_policy, SandboxPolicy};
use crate::suites::CaseOutcome;
use ket_core::NodeId;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::Arc;

/// Structured report produced by [`run_test_runner_conformance`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestRunnerConformanceReport {
    pub plugin_id: String,
    pub plugin_version: String,
    pub contract_version: String,
    pub framework: String,
    pub discovered_suites: usize,
    pub discovered_cases: usize,
    pub verified_batching: bool,
    pub verified_warm_worker: bool,
    pub verified_red_to_green: bool,
}

fn infer_lang(path: &str) -> String {
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default();
    if ext.eq_ignore_ascii_case("py") {
        "py".to_owned()
    } else if ["ts", "tsx", "js", "jsx", "mjs", "cjs"]
        .iter()
        .any(|e| ext.eq_ignore_ascii_case(e))
    {
        "ts".to_owned()
    } else if ext.eq_ignore_ascii_case("rs") {
        "rs".to_owned()
    } else {
        "other".to_owned()
    }
}

fn write_fixture_files(root: &Path, files: &BTreeMap<String, String>) -> Result<(), String> {
    for (rel, content) in files {
        crate::files::write_output_file(root, rel, content)?;
    }
    Ok(())
}

fn build_fixture_discovery(
    runner_id: &str,
    files: &BTreeMap<String, String>,
) -> (DiscoveryRequest, BTreeSet<NodeId>) {
    let mut file_inputs = Vec::new();
    let mut symbols = Vec::new();
    let mut authorized = BTreeSet::new();
    for (path, source) in files {
        let lang = infer_lang(path);
        let node_id = format!("fixture:{path}");
        authorized.insert(node_id.clone());
        let stem = path
            .rsplit('/')
            .next()
            .unwrap_or(path)
            .split('.')
            .next()
            .unwrap_or("mod");
        symbols.push(DiscoverySymbolInput {
            node_id: node_id.clone(),
            module: stem.to_owned(),
            name: stem.to_owned(),
            kind: "Asset".to_owned(),
            language: lang.clone(),
            file_path: Some(path.clone()),
            exported: true,
            edges: Vec::new(),
        });
        file_inputs.push(DiscoveryFileInput {
            path: path.clone(),
            language: lang,
            node_id,
            source: source.clone(),
        });
    }
    (
        DiscoveryRequest {
            runner_id: runner_id.to_owned(),
            options: BTreeMap::new(),
            files: file_inputs,
            symbols,
        },
        authorized,
    )
}

/// Run the full `ket.test-runner/v1` conformance suite against `plugin` using `fixture` inside
/// Ket's OS sandbox.
pub fn run_test_runner_conformance(
    plugin: &dyn TestRunnerPlugin,
    fixture: &TestRunnerConformanceFixture,
    policy: &SandboxPolicy,
) -> Result<TestRunnerConformanceReport, String> {
    let caps = plugin.capabilities()?;
    caps.validate(plugin.id())?;
    if caps.contract_version != TEST_RUNNER_CONTRACT_VERSION {
        return Err(format!(
            "Conformance expected contractVersion '{TEST_RUNNER_CONTRACT_VERSION}', got '{}'",
            caps.contract_version
        ));
    }
    if fixture.command.is_empty() {
        return Err("Conformance fixture must specify a non-empty command".into());
    }
    if fixture.files.is_empty() {
        return Err("Conformance fixture must specify at least one file".into());
    }

    let (disc_req, authorized) = build_fixture_discovery(plugin.id(), &fixture.files);
    let first_disc = plugin.discover(&disc_req)?;
    validate_discovery_response(plugin.id(), &first_disc, &authorized)?;
    let second_disc = plugin.discover(&disc_req)?;
    if first_disc != second_disc {
        return Err(format!(
            "Test runner plugin '{}' returned nondeterministic discovery results",
            plugin.id()
        ));
    }
    if first_disc.suites.is_empty() {
        return Err(format!(
            "Test runner plugin '{}' discovered zero suites on its conformance fixture",
            plugin.id()
        ));
    }
    let discovered_cases: usize = first_disc.suites.iter().map(|s| s.cases.len()).sum();

    let work_dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    write_fixture_files(work_dir.path(), &fixture.files)?;
    let report_dir = tempfile::Builder::new()
        .prefix(".ket-report-")
        .tempdir_in(work_dir.path())
        .map_err(|e| e.to_string())?;

    let gran = if caps.supports_granularity(TestGranularity::Case) && discovered_cases > 0 {
        TestGranularity::Case
    } else if caps.supports_granularity(TestGranularity::File) {
        TestGranularity::File
    } else {
        TestGranularity::Suite
    };
    let targets: Vec<SelectedSuiteTarget> = first_disc
        .suites
        .iter()
        .map(|s| SelectedSuiteTarget {
            suite_id: s.id.clone(),
            file_path: s.file_path.clone(),
            selector: s.selector.clone(),
            selected_case_ids: s.cases.iter().map(|c| c.id.clone()).collect(),
            selected_case_selectors: s.cases.iter().map(|c| c.selector.clone()).collect(),
        })
        .collect();

    let one_shot_plan = plugin.plan(&PlanRequest {
        runner_id: plugin.id().to_owned(),
        command: fixture.command.clone(),
        workspace_root: work_dir.path().to_string_lossy().into_owned(),
        report_dir: report_dir.path().to_string_lossy().into_owned(),
        granularity: gran,
        allow_batching: false,
        execution_mode: RunnerExecutionMode::OneShot,
        targets: targets.clone(),
        options: BTreeMap::new(),
    })?;
    validate_invocation_plan(
        plugin.id(),
        &one_shot_plan,
        &fixture.command,
        work_dir.path(),
        report_dir.path(),
        false,
    )?;
    if one_shot_plan.batches.is_empty() {
        return Err(format!(
            "Test runner plugin '{}' returned an empty invocation plan",
            plugin.id()
        ));
    }

    let mut passed_ids = BTreeSet::new();
    for batch in &one_shot_plan.batches {
        let arg_refs: Vec<&str> = batch.args.iter().map(String::as_str).collect();
        let cwd = batch
            .cwd
            .as_deref()
            .map_or_else(|| work_dir.path().to_path_buf(), |c| work_dir.path().join(c));
        let out = run_sandboxed_witness_with_policy(&batch.program, &arg_refs, &cwd, policy)
            .map_err(|e| format!("Conformance sandbox execution failed: {e}"))?;
        if !out.telemetry.violations.is_empty() {
            return Err(format!(
                "Conformance sandbox violation in '{}': {:?}",
                plugin.id(),
                out.telemetry.violations
            ));
        }
        if !out.success {
            return Err(format!(
                "Conformance passing fixture failed ({}): stdout={} stderr={}",
                out.status_desc, out.stdout, out.stderr
            ));
        }
        let report_content = batch
            .report_path
            .as_deref()
            .and_then(|p| fs::read_to_string(p).ok());
        let parsed = plugin.parse_results(&ParseResultsRequest {
            runner_id: plugin.id().to_owned(),
            batch_id: batch.batch_id.clone(),
            expected_suite_ids: batch.expected_suite_ids.clone(),
            expected_case_ids: batch.expected_case_ids.clone(),
            granularity: batch.granularity,
            exit_code: out.exit_code,
            timed_out: out.timed_out,
            cancelled: out.cancelled,
            status_desc: out.status_desc,
            stdout: out.stdout,
            stderr: out.stderr,
            report_content,
        })?;
        for s in &parsed.suites {
            if !s.suite_errors.is_empty() {
                return Err(format!(
                    "Conformance passing fixture had suite errors: {:?}",
                    s.suite_errors
                ));
            }
            if s.cases.is_empty() {
                return Err(format!(
                    "Conformance passing fixture reported zero cases for '{}'",
                    s.suite_id
                ));
            }
            for c in &s.cases {
                if c.outcome != CaseOutcome::Passed {
                    return Err(format!(
                        "Conformance passing fixture case '{}' had outcome {:?}",
                        c.id, c.outcome
                    ));
                }
                passed_ids.insert(c.id.clone());
            }
        }
    }

    if let Some(ref expected) = fixture.expected_id {
        if !passed_ids.iter().any(|id| id.contains(expected)) {
            return Err(format!(
                "Conformance passing fixture did not report expected id containing '{expected}' (saw {passed_ids:?})"
            ));
        }
    }

    let malformed_check = plugin.parse_results(&ParseResultsRequest {
        runner_id: plugin.id().to_owned(),
        batch_id: "conformance-malformed".to_owned(),
        expected_suite_ids: vec![first_disc.suites[0].id.clone()],
        expected_case_ids: Vec::new(),
        granularity: gran,
        exit_code: Some(0),
        timed_out: false,
        cancelled: false,
        status_desc: "exit code 0".to_owned(),
        stdout: "<<<not valid output>>>".to_owned(),
        stderr: String::new(),
        report_content: Some("{malformed-json".to_owned()),
    });
    if let Ok(resp) = malformed_check {
        let falsely_passed = resp.suites.iter().any(|s| {
            s.suite_errors.is_empty()
                && !s.cases.is_empty()
                && s.cases.iter().all(|c| c.outcome == CaseOutcome::Passed)
        });
        if falsely_passed {
            return Err(format!(
                "Test runner plugin '{}' accepted a malformed report as passing (must fail closed)",
                plugin.id()
            ));
        }
    }

    if !fixture.failing_files.is_empty() {
        let fail_dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let mut fail_files = fixture.files.clone();
        fail_files.extend(fixture.failing_files.clone());
        write_fixture_files(fail_dir.path(), &fail_files)?;
        let fail_rep_dir = tempfile::Builder::new()
            .prefix(".ket-report-")
            .tempdir_in(fail_dir.path())
            .map_err(|e| e.to_string())?;
        let fail_plan = plugin.plan(&PlanRequest {
            runner_id: plugin.id().to_owned(),
            command: fixture.command.clone(),
            workspace_root: fail_dir.path().to_string_lossy().into_owned(),
            report_dir: fail_rep_dir.path().to_string_lossy().into_owned(),
            granularity: gran,
            allow_batching: false,
            execution_mode: RunnerExecutionMode::OneShot,
            targets: targets.clone(),
            options: BTreeMap::new(),
        })?;
        let mut saw_failure = false;
        for batch in &fail_plan.batches {
            let arg_refs: Vec<&str> = batch.args.iter().map(String::as_str).collect();
            let out = run_sandboxed_witness_with_policy(
                &batch.program,
                &arg_refs,
                fail_dir.path(),
                policy,
            )
            .map_err(|e| e.to_string())?;
            let report_content = batch
                .report_path
                .as_deref()
                .and_then(|p| fs::read_to_string(p).ok());
            match plugin.parse_results(&ParseResultsRequest {
                runner_id: plugin.id().to_owned(),
                batch_id: batch.batch_id.clone(),
                expected_suite_ids: batch.expected_suite_ids.clone(),
                expected_case_ids: batch.expected_case_ids.clone(),
                granularity: batch.granularity,
                exit_code: out.exit_code,
                timed_out: out.timed_out,
                cancelled: out.cancelled,
                status_desc: out.status_desc,
                stdout: out.stdout,
                stderr: out.stderr,
                report_content,
            }) {
                Ok(resp) => {
                    if resp.suites.iter().any(|s| {
                        !s.suite_errors.is_empty()
                            || s.cases.iter().any(|c| c.outcome != CaseOutcome::Passed)
                    }) {
                        saw_failure = true;
                    }
                }
                Err(_) => saw_failure = true,
            }
        }
        if !saw_failure {
            return Err(format!(
                "Test runner plugin '{}' failed to detect failing conformance fixture",
                plugin.id()
            ));
        }
    }

    let verified_batching = if caps.supports_batching && targets.len() > 1 {
        let batch_rep_dir = tempfile::Builder::new()
            .prefix(".ket-report-")
            .tempdir_in(work_dir.path())
            .map_err(|e| e.to_string())?;
        let batched_plan = plugin.plan(&PlanRequest {
            runner_id: plugin.id().to_owned(),
            command: fixture.command.clone(),
            workspace_root: work_dir.path().to_string_lossy().into_owned(),
            report_dir: batch_rep_dir.path().to_string_lossy().into_owned(),
            granularity: gran,
            allow_batching: true,
            execution_mode: RunnerExecutionMode::Batched,
            targets: targets.clone(),
            options: BTreeMap::new(),
        })?;
        validate_invocation_plan(
            plugin.id(),
            &batched_plan,
            &fixture.command,
            work_dir.path(),
            batch_rep_dir.path(),
            false,
        )?;
        if batched_plan.batches.len() >= one_shot_plan.batches.len() {
            return Err(format!(
                "Test runner plugin '{}' advertised supportsBatching=true but planned {} batches vs {} one-shot batches",
                plugin.id(),
                batched_plan.batches.len(),
                one_shot_plan.batches.len()
            ));
        }
        let mut batched_ids = BTreeSet::new();
        for batch in &batched_plan.batches {
            let arg_refs: Vec<&str> = batch.args.iter().map(String::as_str).collect();
            let out = run_sandboxed_witness_with_policy(
                &batch.program,
                &arg_refs,
                work_dir.path(),
                policy,
            )
            .map_err(|e| e.to_string())?;
            if !out.success {
                return Err(format!(
                    "Batched conformance run failed ({}): {}",
                    out.status_desc, out.stderr
                ));
            }
            let report_content = batch
                .report_path
                .as_deref()
                .and_then(|p| fs::read_to_string(p).ok());
            let parsed = plugin.parse_results(&ParseResultsRequest {
                runner_id: plugin.id().to_owned(),
                batch_id: batch.batch_id.clone(),
                expected_suite_ids: batch.expected_suite_ids.clone(),
                expected_case_ids: batch.expected_case_ids.clone(),
                granularity: batch.granularity,
                exit_code: out.exit_code,
                timed_out: out.timed_out,
                cancelled: out.cancelled,
                status_desc: out.status_desc,
                stdout: out.stdout,
                stderr: out.stderr,
                report_content,
            })?;
            for s in parsed.suites {
                for c in s.cases {
                    if c.outcome == CaseOutcome::Passed {
                        batched_ids.insert(c.id);
                    }
                }
            }
        }
        if batched_ids != passed_ids {
            return Err(format!(
                "Batched conformance outcomes ({batched_ids:?}) differed from isolated outcomes ({passed_ids:?})"
            ));
        }
        true
    } else {
        false
    };

    let mut verified_warm_worker = false;
    if caps.supports_persistent_worker {
        if let Some(spec) = plugin.warm_worker_launch(&fixture.command, &BTreeMap::new())? {
            let identity = plugin.identity();
            let (key, scope) = WarmTestWorkerKey::for_current_scope(
                &identity.plugin_id,
                &identity.plugin_version,
                identity.artifact_sha512.as_deref().unwrap_or("first-party"),
                &spec.worker_fingerprint,
                "conformance-env",
                policy,
                "conformance",
                "conformance-slot",
            )?;
            let selectors: Vec<String> = targets.iter().map(|t| t.selector.clone()).collect();
            let expected_suites: Vec<String> = targets.iter().map(|t| t.suite_id.clone()).collect();
            let req1 = super::contract::WarmRunRequest {
                request_id: "conformance-1".to_owned(),
                runner_id: plugin.id().to_owned(),
                workspace_root: work_dir.path().to_string_lossy().into_owned(),
                granularity: gran,
                selectors: selectors.clone(),
                expected_suite_ids: expected_suites.clone(),
                expected_case_ids: Vec::new(),
                timeout_ms: None,
                options: BTreeMap::new(),
            };
            let r1 = run_on_warm_test_worker(
                key.clone(),
                scope.clone(),
                &spec,
                work_dir.path(),
                &BTreeSet::new(),
                req1,
                policy,
                true,
            )?;
            if !r1.response.isolation_guaranteed || r1.worker_reused {
                return Err(format!(
                    "Warm worker first conformance call unexpected state: reused={} isolation={}",
                    r1.worker_reused, r1.response.isolation_guaranteed
                ));
            }
            let req2 = super::contract::WarmRunRequest {
                request_id: "conformance-2".to_owned(),
                runner_id: plugin.id().to_owned(),
                workspace_root: work_dir.path().to_string_lossy().into_owned(),
                granularity: gran,
                selectors,
                expected_suite_ids: expected_suites,
                expected_case_ids: Vec::new(),
                timeout_ms: None,
                options: BTreeMap::new(),
            };
            let r2 = run_on_warm_test_worker(
                key,
                scope,
                &spec,
                work_dir.path(),
                &BTreeSet::new(),
                req2,
                policy,
                true,
            )?;
            if !r2.worker_reused || !r2.response.isolation_guaranteed {
                return Err(format!(
                    "Warm worker second conformance call did not reuse warm worker cleanly: reused={} isolation={}",
                    r2.worker_reused, r2.response.isolation_guaranteed
                ));
            }
            verified_warm_worker = true;
        }
    }

    let verified_red_to_green = if caps.supports_red_to_green && !fixture.base_files.is_empty() {
        let base_dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let mut base_files = fixture.files.clone();
        base_files.extend(fixture.base_files.clone());
        write_fixture_files(base_dir.path(), &base_files)?;
        let base_rep_dir = tempfile::Builder::new()
            .prefix(".ket-report-")
            .tempdir_in(base_dir.path())
            .map_err(|e| e.to_string())?;
        let base_plan = plugin.plan(&PlanRequest {
            runner_id: plugin.id().to_owned(),
            command: fixture.command.clone(),
            workspace_root: base_dir.path().to_string_lossy().into_owned(),
            report_dir: base_rep_dir.path().to_string_lossy().into_owned(),
            granularity: gran,
            allow_batching: false,
            execution_mode: RunnerExecutionMode::OneShot,
            targets,
            options: BTreeMap::new(),
        })?;
        let mut saw_red = false;
        for batch in &base_plan.batches {
            let arg_refs: Vec<&str> = batch.args.iter().map(String::as_str).collect();
            let out = run_sandboxed_witness_with_policy(
                &batch.program,
                &arg_refs,
                base_dir.path(),
                policy,
            )
            .map_err(|e| e.to_string())?;
            let report_content = batch
                .report_path
                .as_deref()
                .and_then(|p| fs::read_to_string(p).ok());
            if let Ok(parsed) = plugin.parse_results(&ParseResultsRequest {
                runner_id: plugin.id().to_owned(),
                batch_id: batch.batch_id.clone(),
                expected_suite_ids: batch.expected_suite_ids.clone(),
                expected_case_ids: batch.expected_case_ids.clone(),
                granularity: batch.granularity,
                exit_code: out.exit_code,
                timed_out: out.timed_out,
                cancelled: out.cancelled,
                status_desc: out.status_desc,
                stdout: out.stdout,
                stderr: out.stderr,
                report_content,
            }) {
                if parsed
                    .suites
                    .iter()
                    .any(|s| s.cases.iter().any(|c| c.outcome == CaseOutcome::Failed))
                {
                    saw_red = true;
                }
            }
        }
        if !saw_red {
            return Err(format!(
                "Test runner plugin '{}' red-to-green conformance base fixture did not fail",
                plugin.id()
            ));
        }
        true
    } else {
        false
    };

    Ok(TestRunnerConformanceReport {
        plugin_id: plugin.id().to_owned(),
        plugin_version: caps.plugin_version,
        contract_version: caps.contract_version,
        framework: caps.framework,
        discovered_suites: first_disc.suites.len(),
        discovered_cases,
        verified_batching,
        verified_warm_worker,
        verified_red_to_green,
    })
}

/// Entrypoint used by `ket plugin test <binary> [--fixture <fixture.json>]` when a plugin
/// advertises `testRunner` capabilities.
pub fn conformance_external_test_runner(
    adapter: ExternalPluginAdapter,
    fixture_path: Option<&Path>,
) -> Result<(), String> {
    let plugin = ExternalTestRunnerPlugin::new(Arc::new(adapter))?;
    let caps = plugin.capabilities()?;
    let fixture = if let Some(path) = fixture_path {
        let bytes = fs::read(path).map_err(|e| format!("Read conformance fixture: {e}"))?;
        serde_json::from_slice::<TestRunnerConformanceFixture>(&bytes)
            .map_err(|e| format!("Parse conformance fixture JSON: {e}"))?
    } else {
        caps.fixture.ok_or(
            "Provide --fixture <fixture.json> or return `testRunner.fixture` from plugin/capabilities",
        )?
    };
    let report = run_test_runner_conformance(&plugin, &fixture, &SandboxPolicy::default())?;
    println!(
        "{} {} ({}) passed: suites={} cases={} batching={} warm_worker={} red_to_green={}",
        report.plugin_id,
        report.plugin_version,
        report.contract_version,
        report.discovered_suites,
        report.discovered_cases,
        report.verified_batching,
        report.verified_warm_worker,
        report.verified_red_to_green
    );
    Ok(())
}
