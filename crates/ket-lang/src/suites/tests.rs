use super::cases::{build_evidence_plan, evaluate_suite_reports, matches_js_template};
use super::reports::{
    command_with_report_args, parse_js_json_report, parse_pytest_junit_report, parse_runner_report,
    CaseOutcome, CaseResult, SuiteReport, SuiteReportError,
};
use super::Runner;
use crate::WitnessExecOutput;
use std::path::Path;

fn exec_out(exit_code: i32) -> WitnessExecOutput {
    WitnessExecOutput {
        success: exit_code == 0,
        exit_code: Some(exit_code),
        timed_out: false,
        cancelled: false,
        status_desc: format!("exit code {exit_code}"),
        stdout: String::new(),
        stderr: String::new(),
        stdout_truncated: false,
        stderr_truncated: false,
        stdout_total_bytes: 0,
        stderr_total_bytes: 0,
        telemetry: ket_core::SandboxTelemetry {
            backend: "test".to_string(),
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

fn case(suite: &str, key: &str, group: &str, outcome: CaseOutcome) -> CaseResult {
    CaseResult {
        id: format!("suite:{suite}:{key}"),
        case_key: key.to_owned(),
        group: group.to_owned(),
        display_name: format!("Pytest {suite}::{key}"),
        outcome,
        detail: None,
    }
}

#[test]
fn report_arg_injection_handles_vitest_jest_pytest_and_double_dash() {
    let report = Path::new("/tmp/out/report.json");
    let (prog, args) = command_with_report_args(
        Runner::Vitest,
        &["node".into(), "vitest.mjs".into(), "run".into()],
        report,
        "./a.test.ts",
    )
    .unwrap();
    assert_eq!(prog, "node");
    assert_eq!(
        args,
        vec![
            "vitest.mjs",
            "run",
            "--reporter=json",
            "--outputFile=/tmp/out/report.json",
            "./a.test.ts"
        ]
    );

    let (_, jest_args) = command_with_report_args(
        Runner::Jest,
        &[
            "node".into(),
            "jest.js".into(),
            "--runInBand".into(),
            "--".into(),
            "--color".into(),
        ],
        report,
        "./a.test.js",
    )
    .unwrap();
    assert_eq!(
        jest_args,
        vec![
            "jest.js",
            "--runInBand",
            "--json",
            "--outputFile=/tmp/out/report.json",
            "--",
            "--color",
            "./a.test.js"
        ]
    );

    let xml = Path::new("/tmp/out/report.xml");
    let (_, py_args) = command_with_report_args(
        Runner::Pytest,
        &["python".into(), "-m".into(), "pytest".into(), "-q".into()],
        xml,
        "./test_a.py",
    )
    .unwrap();
    assert_eq!(
        py_args,
        vec![
            "-m",
            "pytest",
            "-q",
            "--junitxml=/tmp/out/report.xml",
            "./test_a.py"
        ]
    );
}

#[test]
fn js_json_report_normalizes_stable_ids_and_distinguishes_outcomes() {
    let raw = r#"{
        "numRuntimeErrorTestSuites": 0,
        "numFailedTestSuites": 1,
        "success": false,
        "testResults": [{
            "name": "C:\\Users\\tmp\\work-123\\src\\pricing.test.ts",
            "status": "failed",
            "message": "",
            "assertionResults": [
                {"ancestorTitles": ["pricing"], "title": "base", "status": "passed", "failureMessages": []},
                {"ancestorTitles": ["pricing"], "title": "discount", "status": "failed", "failureMessages": ["AssertionError: expected 1 to be 2"]},
                {"ancestorTitles": ["pricing"], "title": "slow", "status": "failed", "failureMessages": ["Error: Test timed out in 5000ms."]},
                {"ancestorTitles": ["pricing"], "title": "hook", "status": "failed", "failureMessages": ["Error: failed in \"beforeEach\" hook: db down"]},
                {"ancestorTitles": ["pricing"], "title": "later", "status": "pending", "failureMessages": []},
                {"ancestorTitles": ["pricing"], "title": "base", "status": "passed", "failureMessages": []}
            ]
        }]
    }"#;

    let report = parse_js_json_report(Runner::Vitest, "src/pricing.test.ts", raw, &exec_out(1))
        .unwrap();
    assert_eq!(report.cases.len(), 6);
    assert_eq!(report.cases[0].id, "suite:src/pricing.test.ts:pricing::base");
    assert_eq!(report.cases[0].outcome, CaseOutcome::Passed);
    assert_eq!(
        report.cases[1].id,
        "suite:src/pricing.test.ts:pricing::discount"
    );
    assert_eq!(report.cases[1].outcome, CaseOutcome::Failed);
    assert_eq!(report.cases[2].outcome, CaseOutcome::TimedOut);
    assert_eq!(report.cases[3].outcome, CaseOutcome::Error);
    assert_eq!(report.cases[4].outcome, CaseOutcome::Skipped);
    assert_eq!(
        report.cases[5].id,
        "suite:src/pricing.test.ts:pricing::base#2"
    );
}

#[test]
fn js_json_report_detects_collection_and_runtime_suite_failures() {
    let runtime_err = r#"{
        "numRuntimeErrorTestSuites": 1,
        "numFailedTestSuites": 1,
        "success": false,
        "testResults": [{
            "name": "/tmp/a/pricing.test.js",
            "status": "failed",
            "message": "SyntaxError: Unexpected token",
            "assertionResults": []
        }]
    }"#;
    let err = parse_js_json_report(Runner::Jest, "pricing.test.js", runtime_err, &exec_out(1))
        .unwrap_err();
    assert!(
        matches!(err, SuiteReportError::CollectionFailure(ref m) if m.contains("SyntaxError")),
        "{err:?}"
    );

    let empty_suite = r#"{
        "numRuntimeErrorTestSuites": 0,
        "numFailedTestSuites": 0,
        "success": true,
        "testResults": [{"name": "/tmp/a/empty.test.ts", "status": "passed", "message": "", "assertionResults": []}]
    }"#;
    let err = parse_js_json_report(Runner::Vitest, "empty.test.ts", empty_suite, &exec_out(0))
        .unwrap_err();
    assert!(matches!(err, SuiteReportError::CollectionFailure(_)), "{err:?}");
}

#[test]
fn pytest_junit_xml_parses_classes_parameters_entities_and_distinguishes_outcomes() {
    let raw = r#"<?xml version="1.0" encoding="utf-8"?>
    <!-- pytest output -->
    <testsuites name="pytest tests">
      <testsuite name="pytest" errors="1" failures="2" skipped="1" tests="5" time="0.03">
        <testcase classname="tests.test_pricing" name="test_basic" time="0.001" />
        <testcase classname="tests.test_pricing.TestDiscount" name="test_tier[gold-10]" time="0.002">
          <failure message="AssertionError: assert 1 &lt; 2 &amp; ok"><![CDATA[assert 1 == 2]]></failure>
        </testcase>
        <testcase classname="tests.test_pricing" name="test_fixture_boom" time="0.001">
          <error message="failed on setup with RuntimeError: db down">traceback</error>
        </testcase>
        <testcase classname="tests.test_pricing" name="test_hang" time="1.000">
          <failure message="Failed: Timeout &gt;1.0s">timeout</failure>
        </testcase>
        <testcase classname="tests.test_pricing" name="test_skip" time="0.000">
          <skipped type="pytest.skip" message="not yet" />
        </testcase>
      </testsuite>
    </testsuites>"#;

    let report =
        parse_pytest_junit_report("tests/test_pricing.py", raw, &exec_out(1)).unwrap();
    assert_eq!(report.cases.len(), 5);
    assert_eq!(report.cases[0].id, "suite:tests/test_pricing.py:test_basic");
    assert_eq!(report.cases[0].outcome, CaseOutcome::Passed);
    assert_eq!(
        report.cases[1].id,
        "suite:tests/test_pricing.py:TestDiscount::test_tier[gold-10]"
    );
    assert_eq!(report.cases[1].group, "TestDiscount::test_tier");
    assert_eq!(report.cases[1].outcome, CaseOutcome::Failed);
    assert!(report.cases[1]
        .detail
        .as_deref()
        .unwrap()
        .contains("assert 1 < 2 & ok"));
    assert_eq!(report.cases[2].outcome, CaseOutcome::Error);
    assert_eq!(report.cases[3].outcome, CaseOutcome::TimedOut);
    assert_eq!(report.cases[4].outcome, CaseOutcome::Skipped);
}

#[test]
fn pytest_junit_xml_distinguishes_collection_failure_and_missing_report() {
    let collection_xml = r#"<testsuite name="pytest" errors="1" failures="0" tests="1">
      <testcase classname="" name="test_broken" time="0.0">
        <error message="collection failure">ImportError: cannot import name 'missing'</error>
      </testcase>
    </testsuite>"#;
    let err = parse_pytest_junit_report("test_broken.py", collection_xml, &exec_out(2))
        .unwrap_err();
    assert!(matches!(err, SuiteReportError::CollectionFailure(_)), "{err:?}");

    let missing_path = Path::new("definitely-missing-report-file.xml");
    let missing_err = parse_runner_report(
        Runner::Pytest,
        "test_price.py",
        missing_path,
        &exec_out(0),
    )
    .unwrap_err();
    assert!(matches!(missing_err, SuiteReportError::MissingReport(_)), "{missing_err:?}");

    let mut timed = exec_out(0);
    timed.success = false;
    timed.exit_code = None;
    timed.timed_out = true;
    timed.status_desc = "Witness timed out after 1000ms".into();
    let timeout_err =
        parse_runner_report(Runner::Vitest, "a.test.ts", missing_path, &timed).unwrap_err();
    assert!(matches!(timeout_err, SuiteReportError::TimedOut(_)), "{timeout_err:?}");

    let mut unicode_out = exec_out(1);
    unicode_out.stderr = "✗ ".repeat(300);
    let unicode_err =
        parse_runner_report(Runner::Vitest, "a.test.ts", missing_path, &unicode_out).unwrap_err();
    assert!(
        matches!(unicode_err, SuiteReportError::MissingReport(ref m) if m.ends_with("...)")),
        "{unicode_err:?}"
    );
}

#[test]
fn mixed_changes_reject_vacuous_new_or_modified_case_even_when_sibling_fails() {
    let old_src = "def test_keep():\n    assert tax() == 0\n\ndef test_price():\n    assert price() == 1\n";
    let new_src = "def test_keep():\n    assert tax() == 0\n\ndef test_price():\n    assert price() > 0\n\ndef test_exact():\n    assert price() == 2\n";

    let old_report = SuiteReport {
        cases: vec![
            case("test_p.py", "test_keep", "test_keep", CaseOutcome::Passed),
            case("test_p.py", "test_price", "test_price", CaseOutcome::Passed),
        ],
        suite_errors: vec![],
    };
    let green_report = SuiteReport {
        cases: vec![
            case("test_p.py", "test_keep", "test_keep", CaseOutcome::Passed),
            case("test_p.py", "test_price", "test_price", CaseOutcome::Passed),
            case("test_p.py", "test_exact", "test_exact", CaseOutcome::Passed),
        ],
        suite_errors: vec![],
    };
    let red_report = SuiteReport {
        cases: vec![
            case("test_p.py", "test_keep", "test_keep", CaseOutcome::Passed),
            case("test_p.py", "test_price", "test_price", CaseOutcome::Passed),
            case("test_p.py", "test_exact", "test_exact", CaseOutcome::Failed),
        ],
        suite_errors: vec![],
    };

    let plan = build_evidence_plan(
        "py",
        "test_p.py",
        Some(old_src),
        new_src,
        Some(&old_report),
        &green_report,
    );
    assert!(!plan.required_cases.contains("suite:test_p.py:test_keep"));
    assert!(plan.required_cases.contains("suite:test_p.py:test_price"));
    assert!(plan.required_cases.contains("suite:test_p.py:test_exact"));

    let (ok, results) = evaluate_suite_reports(
        Runner::Pytest,
        "test_p.py",
        Some(&old_report),
        Some(&red_report),
        &green_report,
        &plan,
    );
    assert!(!ok, "{results:?}");
    let rejected = results
        .iter()
        .find(|r| r.witness_id == "suite:test_p.py:test_price")
        .unwrap();
    assert!(!rejected.passed);
    assert!(rejected
        .error
        .as_deref()
        .unwrap()
        .contains("already passes"));
}

#[test]
fn parameterized_js_and_python_rows_and_body_edits_are_enforced_per_case() {
    assert!(matches_js_template("double(%i) = %i", "double(3) = 6"));
    assert!(matches_js_template("user $name ($#)", "user alice (0)"));
    assert!(!matches_js_template("double(%i) = %i", "triple(3) = 9"));

    let old_ts = "test.each([[1, 2]])('double(%i) = %i', (a, b) => { expect(double(a)).toBe(b); });\n";
    let new_ts = "test.each([[1, 2], [3, 6]])('double(%i) = %i', (a, b) => { expect(double(a)).toBe(b); });\n";

    let old_report = SuiteReport {
        cases: vec![case(
            "math.test.ts",
            "double(1) = 2",
            "double(1) = 2",
            CaseOutcome::Passed,
        )],
        suite_errors: vec![],
    };
    let green_report = SuiteReport {
        cases: vec![
            case(
                "math.test.ts",
                "double(1) = 2",
                "double(1) = 2",
                CaseOutcome::Passed,
            ),
            case(
                "math.test.ts",
                "double(3) = 6",
                "double(3) = 6",
                CaseOutcome::Passed,
            ),
        ],
        suite_errors: vec![],
    };
    let red_report = SuiteReport {
        cases: vec![
            case(
                "math.test.ts",
                "double(1) = 2",
                "double(1) = 2",
                CaseOutcome::Passed,
            ),
            case(
                "math.test.ts",
                "double(3) = 6",
                "double(3) = 6",
                CaseOutcome::Failed,
            ),
        ],
        suite_errors: vec![],
    };

    let plan = build_evidence_plan(
        "ts",
        "math.test.ts",
        Some(old_ts),
        new_ts,
        Some(&old_report),
        &green_report,
    );
    assert!(!plan
        .required_cases
        .contains("suite:math.test.ts:double(1) = 2"));
    assert!(plan
        .required_cases
        .contains("suite:math.test.ts:double(3) = 6"));
    assert!(plan.required_groups.is_empty());

    let (ok, results) = evaluate_suite_reports(
        Runner::Vitest,
        "math.test.ts",
        Some(&old_report),
        Some(&red_report),
        &green_report,
        &plan,
    );
    assert!(ok, "{results:?}");

    let tightened_ts = "test.each([[1, 2]])('double(%i) = %i', (a, b) => { expect(double(a)).toBe(b); expect(a).toBeGreaterThan(0); });\n";
    let tightened_plan = build_evidence_plan(
        "ts",
        "math.test.ts",
        Some(old_ts),
        tightened_ts,
        Some(&old_report),
        &old_report,
    );
    assert_eq!(tightened_plan.required_groups.len(), 1);
    let (ok, results) = evaluate_suite_reports(
        Runner::Vitest,
        "math.test.ts",
        Some(&old_report),
        Some(&old_report),
        &old_report,
        &tightened_plan,
    );
    assert!(!ok, "{results:?}");
    assert!(results
        .iter()
        .any(|r| r.error.as_deref().is_some_and(|e| e.contains("already passes"))));
}

#[test]
fn changed_suite_helper_requires_at_least_one_red_to_green_case() {
    let old_src = "def helper():\n    return price()\n\ndef test_a():\n    assert helper() >= 1\n";
    let new_src = "def helper():\n    return price() + 0\n\ndef test_a():\n    assert helper() >= 1\n";
    let report = SuiteReport {
        cases: vec![case("test_h.py", "test_a", "test_a", CaseOutcome::Passed)],
        suite_errors: vec![],
    };
    let plan = build_evidence_plan(
        "py",
        "test_h.py",
        Some(old_src),
        new_src,
        Some(&report),
        &report,
    );
    assert!(plan.require_any_red);

    let (ok, results) = evaluate_suite_reports(
        Runner::Pytest,
        "test_h.py",
        Some(&report),
        Some(&report),
        &report,
        &plan,
    );
    assert!(!ok);
    assert!(results[1]
        .error
        .as_deref()
        .unwrap()
        .contains("changed suite already passes"));

    let red_failed = SuiteReport {
        cases: vec![case("test_h.py", "test_a", "test_a", CaseOutcome::Failed)],
        suite_errors: vec![],
    };
    let (ok, _) = evaluate_suite_reports(
        Runner::Pytest,
        "test_h.py",
        Some(&report),
        Some(&red_failed),
        &report,
        &plan,
    );
    assert!(ok);
}

#[test]
fn skipped_errored_timed_out_and_missing_red_cases_are_rejected() {
    let green = SuiteReport {
        cases: vec![
            case("test_s.py", "test_err", "test_err", CaseOutcome::Passed),
            case("test_s.py", "test_to", "test_to", CaseOutcome::Passed),
            case("test_s.py", "test_skip", "test_skip", CaseOutcome::Passed),
            case("test_s.py", "test_miss", "test_miss", CaseOutcome::Passed),
        ],
        suite_errors: vec![],
    };
    let red = SuiteReport {
        cases: vec![
            case("test_s.py", "test_err", "test_err", CaseOutcome::Error),
            case("test_s.py", "test_to", "test_to", CaseOutcome::TimedOut),
            case("test_s.py", "test_skip", "test_skip", CaseOutcome::Skipped),
        ],
        suite_errors: vec![],
    };
    let plan = build_evidence_plan("py", "test_s.py", None, "def test_x(): pass", None, &green);
    let (ok, results) = evaluate_suite_reports(
        Runner::Pytest,
        "test_s.py",
        None,
        Some(&red),
        &green,
        &plan,
    );
    assert!(!ok);
    assert_eq!(results.len(), 4);
    assert!(results[0].error.as_deref().unwrap().contains("errored on the base"));
    assert!(results[1].error.as_deref().unwrap().contains("timed out on the base"));
    assert!(results[2].error.as_deref().unwrap().contains("skipped on the base"));
    assert!(results[3].error.as_deref().unwrap().contains("did not run on the base"));
}
