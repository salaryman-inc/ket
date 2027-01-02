//! Comprehensive integration tests for the independent versioned test runner plugin contract
//! (`ket.test-runner/v1`), first-party & external plugins, batching, persistent warm workers,
//! validated Cargo artifact reuse, partial cache hits, isolation, timing breakdowns, and
//! conformance verification.

use ket_core::{
    Contract, Edge, EdgeKind, NodeKind, PhaseMeasurement, RedactionRegistry, SemanticGraph,
    SemanticNode, VerificationResult, VerificationTimings,
};
use ket_lang::suites::{Runner, TestPolicy};
use ket_lang::test_runner::{
    clear_cargo_artifact_cache, retire_all_warm_test_workers, run_test_runner_conformance,
    warm_test_worker_stats, ExternalTestRunnerPlugin, TestGranularity, TestRunnerConfig,
    TestRunnerPlugin,
};
use ket_lang::{
    asset_node, create_default_language_registry, enter_worker_scope, sha512_hex, CancelFlag,
    ExternalLanguagePluginPin, ExternalPluginAdapter, SandboxPolicy, VerificationCache,
    VerificationCacheConfig, WorkerIsolationScope,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const PYTHON: &str = if cfg!(windows) { "python" } else { "python3" };

fn unittest_plugin_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("plugins/test-runners/unittest/ket_runner_unittest.py")
}

fn load_external_runner(id: &str, script_path: &Path) -> Arc<ExternalTestRunnerPlugin> {
    let bytes = fs::read(script_path).unwrap();
    let pin = ExternalLanguagePluginPin {
        id: id.to_owned(),
        extensions: Vec::new(),
        entry_path: script_path.display().to_string(),
        expected_sha512: sha512_hex(&bytes),
    };
    let adapter = ExternalPluginAdapter::new_resource(pin, SandboxPolicy::default()).unwrap();
    Arc::new(ExternalTestRunnerPlugin::new(Arc::new(adapter)).unwrap())
}

fn py_fn(id: &str, module: &str, name: &str, file_path: &str, body: &str, edges: Vec<Edge>) -> SemanticNode {
    SemanticNode {
        id: id.to_owned(),
        module: module.into(),
        kind: NodeKind::Function,
        name: name.to_owned(),
        language: "py".into(),
        file_path: Some(file_path.into()),
        directive: None,
        order_rank: Some(1),
        leading_trivia: None,
        previous_names: Vec::new(),
        exported: true,
        is_default_export: false,
        contract: Contract {
            signature: format!("def {name}()"),
            behavior_tags: Vec::new(),
            signature_spans: Vec::new(),
        },
        body: body.to_owned(),
        edges,
        external_imports: ket_core::SharedExternalImports::default(),
        symbol_spans: Vec::new(),
        span_indexed: false,
        assumptions: Vec::new(),
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
    }
}

fn ts_fn(id: &str, module: &str, name: &str, file_path: &str, body: &str) -> SemanticNode {
    SemanticNode {
        id: id.to_owned(),
        module: module.into(),
        kind: NodeKind::Function,
        name: name.to_owned(),
        language: "ts".into(),
        file_path: Some(file_path.into()),
        directive: None,
        order_rank: Some(1),
        leading_trivia: None,
        previous_names: Vec::new(),
        exported: true,
        is_default_export: false,
        contract: Contract {
            signature: format!("export function {name}()"),
            behavior_tags: Vec::new(),
            signature_spans: Vec::new(),
        },
        body: body.to_owned(),
        edges: Vec::new(),
        external_imports: ket_core::SharedExternalImports::default(),
        symbol_spans: Vec::new(),
        span_indexed: false,
        assumptions: Vec::new(),
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
    }
}

fn rs_node(
    id: &str,
    module: &str,
    kind: NodeKind,
    name: &str,
    file_path: &str,
    body: &str,
    order_rank: i64,
) -> SemanticNode {
    SemanticNode {
        id: id.to_owned(),
        module: module.into(),
        kind,
        name: name.to_owned(),
        language: "rs".into(),
        file_path: Some(file_path.into()),
        directive: None,
        order_rank: Some(order_rank),
        leading_trivia: None,
        previous_names: Vec::new(),
        exported: true,
        is_default_export: false,
        contract: Contract {
            signature: format!("pub fn {name}()"),
            behavior_tags: Vec::new(),
            signature_spans: Vec::new(),
        },
        body: body.to_owned(),
        edges: Vec::new(),
        external_imports: ket_core::SharedExternalImports::default(),
        symbol_spans: Vec::new(),
        span_indexed: false,
        assumptions: Vec::new(),
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
    }
}

fn fresh_result() -> VerificationResult {
    VerificationResult {
        ok: true,
        type_errors: Vec::new(),
        witness_results: Vec::new(),
        timings: VerificationTimings::default(),
        sandbox: None,
    }
}

fn with_trusted_runners<T>(f: impl FnOnce() -> T) -> T {
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let prev = std::env::var_os("KET_TRUST_PROJECT_RUNNERS");
    std::env::set_var("KET_TRUST_PROJECT_RUNNERS", "1");
    let out = f();
    match prev {
        Some(v) => std::env::set_var("KET_TRUST_PROJECT_RUNNERS", v),
        None => std::env::remove_var("KET_TRUST_PROJECT_RUNNERS"),
    }
    out
}

fn with_untrusted_runners<T>(f: impl FnOnce() -> T) -> T {
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let prev = std::env::var_os("KET_TRUST_PROJECT_RUNNERS");
    std::env::set_var("KET_TRUST_PROJECT_RUNNERS", "0");
    let out = f();
    match prev {
        Some(v) => std::env::set_var("KET_TRUST_PROJECT_RUNNERS", v),
        None => std::env::remove_var("KET_TRUST_PROJECT_RUNNERS"),
    }
    out
}

#[test]
fn conformance_suite_passes_for_sample_external_unittest_plugin() {
    let plugin_path = unittest_plugin_path();
    let plugin = load_external_runner("unittest", &plugin_path);
    let caps = plugin.capabilities().unwrap();
    let fixture = caps.fixture.expect("unittest plugin ships conformance fixture");
    let report =
        run_test_runner_conformance(plugin.as_ref(), &fixture, &SandboxPolicy::default()).unwrap();
    assert_eq!(report.plugin_id, "unittest");
    assert_eq!(report.contract_version, "ket.test-runner/v1");
    assert_eq!(report.discovered_suites, 2);
    assert_eq!(report.discovered_cases, 2);
    assert!(report.verified_batching, "batching conformance must pass");
    assert!(
        report.verified_warm_worker,
        "warm worker conformance must pass"
    );
    assert!(
        report.verified_red_to_green,
        "red-to-green conformance must pass"
    );
}

#[test]
fn contract_version_negotiation_unavailable_plugin_and_overlap_diagnostics() {
    let tmp = tempfile::tempdir().unwrap();
    let bad_ver_script = tmp.path().join("bad_ver.py");
    fs::write(
        &bad_ver_script,
        r#"import json, sys
for line in sys.stdin:
    req = json.loads(line)
    resp = {"jsonrpc": "2.0", "id": req["id"], "result": {
        "protocol": "ket.plugin/v2",
        "id": "badver",
        "extensions": [],
        "testRunner": {
            "contractVersion": "ket.test-runner/v99",
            "framework": "bad",
            "pluginVersion": "0.1.0",
            "languages": ["py"],
            "granularities": ["file"]
        }
    }}
    print(json.dumps(resp), flush=True)
"#,
    )
    .unwrap();
    let bytes = fs::read(&bad_ver_script).unwrap();
    let adapter = ExternalPluginAdapter::new_resource(
        ExternalLanguagePluginPin {
            id: "badver".into(),
            extensions: Vec::new(),
            entry_path: bad_ver_script.display().to_string(),
            expected_sha512: sha512_hex(&bytes),
        },
        SandboxPolicy::default(),
    )
    .unwrap();
    let err = ExternalTestRunnerPlugin::new(Arc::new(adapter)).unwrap_err();
    assert!(
        err.contains("Incompatible test runner contract version")
            && err.contains("ket.test-runner/v99")
            && err.contains("ket.test-runner/v1"),
        "{err}"
    );

    let registry = create_default_language_registry();
    let mut policy = TestPolicy::default();
    policy.runner_plugins.insert(
        "nonexistent".into(),
        TestRunnerConfig {
            command: vec![PYTHON.into()],
            ..TestRunnerConfig::default()
        },
    );
    let base = SemanticGraph::new(vec![py_fn("f1", "m", "f", "m.py", "def f():\n    return 1\n", vec![])]);
    let cand = SemanticGraph::new(vec![py_fn("f1", "m", "f", "m.py", "def f():\n    return 2\n", vec![])]);
    with_trusted_runners(|| {
        let mut res = fresh_result();
        let err = policy
            .verify_suites(&registry, &base, &base, &cand, &mut res)
            .unwrap_err();
        assert!(
            err.contains("Unavailable test runner plugin 'nonexistent'"),
            "{err}"
        );
    });

    let ut_plugin = load_external_runner("unittest", &unittest_plugin_path());
    registry.register_test_runner_plugin(ut_plugin);
    let shared_test = "import unittest\nfrom m import f\nclass TestF(unittest.TestCase):\n    def test_f(self):\n        self.assertEqual(f(), 2)\n";
    let base_ov = SemanticGraph::new(vec![
        py_fn("f1", "m", "f", "m.py", "def f():\n    return 1\n", vec![]),
        asset_node("test_overlap.py", shared_test.as_bytes()),
    ]);
    let cand_ov = SemanticGraph::new(vec![
        py_fn("f1", "m", "f", "m.py", "def f():\n    return 2\n", vec![]),
        asset_node("test_overlap.py", shared_test.as_bytes()),
    ]);
    let mut overlap_policy = TestPolicy::default();
    overlap_policy.runner_plugins.insert(
        "pytest".into(),
        TestRunnerConfig {
            command: vec![PYTHON.into(), "-c".into(), "pass".into()],
            ..TestRunnerConfig::default()
        },
    );
    overlap_policy.runner_plugins.insert(
        "unittest".into(),
        TestRunnerConfig {
            command: vec![PYTHON.into()],
            ..TestRunnerConfig::default()
        },
    );
    with_trusted_runners(|| {
        let mut res = fresh_result();
        let err = overlap_policy
            .verify_suites(&registry, &base_ov, &base_ov, &cand_ov, &mut res)
            .unwrap_err();
        assert!(
            err.contains("Overlapping test discovery detected") && err.contains("test_overlap.py"),
            "{err}"
        );
    });

    overlap_policy
        .suite_owners
        .insert("test_overlap.py".into(), "unittest".into());
    with_trusted_runners(|| {
        let mut res = fresh_result();
        overlap_policy
            .verify_suites(&registry, &base_ov, &base_ov, &cand_ov, &mut res)
            .unwrap();
        assert!(res.ok, "{res:?}");
        assert!(res
            .witness_results
            .iter()
            .any(|w| w.witness_id == "unittest:test_overlap.py:TestF::test_f" && w.passed));
    });
}

#[test]
fn multiple_frameworks_per_language_and_polyglot_framework_across_languages() {
    let registry = create_default_language_registry();
    let ut_plugin = load_external_runner("unittest", &unittest_plugin_path());
    registry.register_test_runner_plugin(ut_plugin);

    let pytest_xml_runner = r"
import sys, xml.etree.ElementTree as ET
xml_args = [a.split('=',1)[1] for a in sys.argv[1:] if a.startswith('--junitxml=')]
target = [a for a in sys.argv[1:] if not a.startswith('-')][0]
ns = {}
exec(compile(open(target).read(), target, 'exec'), ns)
ns['test_py']()
if xml_args:
    ts = ET.Element('testsuite', name='pytest', tests='1', failures='0', errors='0', skipped='0')
    ET.SubElement(ts, 'testcase', classname='test_py_suite', name='test_py')
    root = ET.Element('testsuites'); root.append(ts)
    ET.ElementTree(root).write(xml_args[0], encoding='utf-8', xml_declaration=True)
";

    let base = SemanticGraph::new(vec![
        py_fn("f1", "calc", "val", "calc.py", "def val():\n    return 1\n", vec![]),
        asset_node(
            "test_py_suite.py",
            b"from calc import val\ndef test_py():\n    assert val() == 2\n",
        ),
        asset_node(
            "ut_py_suite.py",
            b"import unittest\nfrom calc import val\nclass TestCalc(unittest.TestCase):\n    def test_ut(self):\n        self.assertEqual(val(), 2)\n",
        ),
    ]);
    let cand = SemanticGraph::new(vec![
        py_fn("f1", "calc", "val", "calc.py", "def val():\n    return 2\n", vec![]),
        asset_node(
            "test_py_suite.py",
            b"from calc import val\ndef test_py():\n    assert val() == 2\n",
        ),
        asset_node(
            "ut_py_suite.py",
            b"import unittest\nfrom calc import val\nclass TestCalc(unittest.TestCase):\n    def test_ut(self):\n        self.assertEqual(val(), 2)\n",
        ),
    ]);

    let mut policy = TestPolicy::default();
    policy.runners.insert(
        Runner::Pytest,
        vec![PYTHON.into(), "-c".into(), pytest_xml_runner.into()],
    );
    policy.runner_plugins.insert(
        "unittest".into(),
        TestRunnerConfig {
            command: vec![PYTHON.into()],
            include: vec!["ut_*.py".into()],
            ..TestRunnerConfig::default()
        },
    );
    with_trusted_runners(|| {
        let mut res = fresh_result();
        policy
            .verify_suites(&registry, &base, &base, &cand, &mut res)
            .unwrap();
        assert!(res.ok, "{res:?}");
        assert!(res
            .witness_results
            .iter()
            .any(|w| w.witness_id.contains("test_py_suite.py") && w.passed));
        assert!(res
            .witness_results
            .iter()
            .any(|w| w.witness_id == "unittest:ut_py_suite.py:TestCalc::test_ut" && w.passed));
    });

    let tmp = tempfile::tempdir().unwrap();
    let poly_script = tmp.path().join("polyglot_runner.py");
    fs::write(
        &poly_script,
        r#"import json, os, sys
for line in sys.stdin:
    req = json.loads(line)
    m = req["method"]
    p = req.get("params") or {}
    if m == "plugin/capabilities":
        res = {
            "protocol": "ket.plugin/v2",
            "id": "polycheck",
            "extensions": [],
            "testRunner": {
                "contractVersion": "ket.test-runner/v1",
                "framework": "polycheck",
                "pluginVersion": "1.0.0",
                "languages": ["py", "ts"],
                "granularities": ["file"],
                "supportsBatching": True,
                "supportsPerCaseReport": True
            }
        }
    elif m == "test_runner/discover":
        suites = []
        for f in p.get("files", []):
            if f["path"].endswith(".check.py") or f["path"].endswith(".check.ts"):
                lang = "py" if f["path"].endswith(".py") else "ts"
                bindings = [{"nodeId": f["nodeId"], "confidence": "exact"}]
                for s in p.get("symbols", []):
                    if s["language"] == lang and s["name"] in f["source"]:
                        bindings.append({"nodeId": s["nodeId"], "confidence": "inferred"})
                suites.append({
                    "id": f"poly:{f['path']}",
                    "name": f["path"],
                    "filePath": f["path"],
                    "language": lang,
                    "sourceNodeId": f["nodeId"],
                    "location": {"filePath": f["path"], "startLine": 1, "endLine": 1},
                    "selector": f["path"],
                    "code": f["source"],
                    "bindings": bindings,
                    "cases": []
                })
        res = {"suites": suites, "diagnostics": []}
    elif m == "test_runner/plan":
        cmd = p["command"]
        rep = os.path.join(p["reportDir"], "poly.json")
        sels = [t["selector"] for t in p["targets"]]
        sids = [t["suiteId"] for t in p["targets"]]
        harness = "import json, sys; open(sys.argv[1],'w').write(json.dumps({'ok': sys.argv[2:]}))"
        res = {
            "batches": [{
                "batchId": "poly-0",
                "program": cmd[0],
                "args": ["-c", harness, rep] + sels,
                "reportPath": rep,
                "expectedSuiteIds": sids,
                "expectedCaseIds": [],
                "granularity": "file",
                "caseIsolated": True
            }],
            "unsupportedSelectors": [],
            "diagnostics": []
        }
    elif m == "test_runner/parse_results":
        doc = json.loads(p["reportContent"])
        suites = []
        for sid in p["expectedSuiteIds"]:
            fp = sid[len("poly:"):]
            suites.append({
                "suiteId": sid,
                "filePath": fp,
                "granularity": "file",
                "caseIsolated": True,
                "cases": [{
                    "id": f"{sid}:ok",
                    "caseKey": "ok",
                    "group": "ok",
                    "displayName": f"polycheck {fp}",
                    "outcome": "passed" if fp in doc["ok"] else "failed"
                }],
                "suiteErrors": []
            })
        res = {"suites": suites, "diagnostics": []}
    print(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": res}), flush=True)
"#,
    )
    .unwrap();
    let poly_reg = create_default_language_registry();
    poly_reg.register_test_runner_plugin(load_external_runner("polycheck", &poly_script));
    let poly_base = SemanticGraph::new(vec![
        py_fn("p1", "a", "alpha", "a.py", "def alpha():\n    return 1\n", vec![]),
        ts_fn("t1", "b", "beta", "b.ts", "export function beta() { return 1; }\n"),
        asset_node("a.check.py", b"assert alpha() == 2\n"),
        asset_node("b.check.ts", b"beta();\n"),
    ]);
    let poly_cand = SemanticGraph::new(vec![
        py_fn("p1", "a", "alpha", "a.py", "def alpha():\n    return 2\n", vec![]),
        ts_fn("t1", "b", "beta", "b.ts", "export function beta() { return 2; }\n"),
        asset_node("a.check.py", b"assert alpha() == 2\n"),
        asset_node("b.check.ts", b"beta();\n"),
    ]);
    let mut poly_policy = TestPolicy::default();
    poly_policy.runner_plugins.insert(
        "polycheck".into(),
        TestRunnerConfig {
            command: vec![PYTHON.into()],
            ..TestRunnerConfig::default()
        },
    );
    with_trusted_runners(|| {
        let mut res = fresh_result();
        poly_policy
            .verify_suites(&poly_reg, &poly_base, &poly_base, &poly_cand, &mut res)
            .unwrap();
        assert!(res.ok, "{res:?}");
        assert!(res
            .witness_results
            .iter()
            .any(|w| w.witness_id == "poly:a.check.py:ok" && w.passed));
        assert!(res
            .witness_results
            .iter()
            .any(|w| w.witness_id == "poly:b.check.ts:ok" && w.passed));
        assert_eq!(res.timings.runner_breakdown.as_ref().unwrap().invocations, 1);
    });
}

#[test]
fn safe_widening_uncertain_bindings_unsupported_selectors_and_zero_tests_fail_closed() {
    let registry = create_default_language_registry();
    let ut_plugin = load_external_runner("unittest", &unittest_plugin_path());
    registry.register_test_runner_plugin(ut_plugin);

    let dynamic_test = b"import importlib, unittest\nclass TestDyn(unittest.TestCase):\n    def test_dyn(self):\n        m = importlib.import_module('calc')\n        self.assertEqual(m.val(), 2)\n";
    let base = SemanticGraph::new(vec![
        py_fn("f1", "calc", "val", "calc.py", "def val():\n    return 1\n", vec![]),
        asset_node("ut_dyn.py", dynamic_test),
    ]);
    let cand = SemanticGraph::new(vec![
        py_fn("f1", "calc", "val", "calc.py", "def val():\n    return 2\n", vec![]),
        asset_node("ut_dyn.py", dynamic_test),
    ]);
    let mut policy = TestPolicy::default();
    policy.runner_plugins.insert(
        "unittest".into(),
        TestRunnerConfig {
            command: vec![PYTHON.into()],
            ..TestRunnerConfig::default()
        },
    );
    with_trusted_runners(|| {
        let mut res = fresh_result();
        policy
            .verify_suites(&registry, &base, &base, &cand, &mut res)
            .unwrap();
        assert!(res.ok, "{res:?}");
        assert!(res
            .witness_results
            .iter()
            .any(|w| w.witness_id == "unittest:ut_dyn.py:TestDyn::test_dyn" && w.passed));
        assert!(
            res.timings
                .runner_breakdown
                .as_ref()
                .unwrap()
                .widened_selections
                >= 1,
            "uncertain binding must safely widen selection"
        );
    });

    let tmp = tempfile::tempdir().unwrap();
    let widen_and_zero = tmp.path().join("widen_zero.py");
    fs::write(
        &widen_and_zero,
        r#"import json, os, sys
for line in sys.stdin:
    req = json.loads(line)
    m = req["method"]
    p = req.get("params") or {}
    if m == "plugin/capabilities":
        res = {
            "protocol": "ket.plugin/v2",
            "id": "widenzero",
            "extensions": [],
            "testRunner": {
                "contractVersion": "ket.test-runner/v1",
                "framework": "widenzero",
                "pluginVersion": "1.0.0",
                "languages": ["py"],
                "granularities": ["case", "file"],
                "supportsBatching": False,
                "supportsPerCaseReport": True
            }
        }
    elif m == "test_runner/discover":
        suites = []
        for f in p.get("files", []):
            if f["path"].startswith("wz_"):
                suites.append({
                    "id": f"wz:{f['path']}",
                    "name": f["path"],
                    "filePath": f["path"],
                    "language": "py",
                    "sourceNodeId": f["nodeId"],
                    "location": {"filePath": f["path"], "startLine": 1, "endLine": 1},
                    "selector": f["path"],
                    "code": f["source"],
                    "bindings": [{"nodeId": s["nodeId"], "confidence": "exact"} for s in p.get("symbols", [])],
                    "cases": [{
                        "id": f"wz:{f['path']}:c1",
                        "caseKey": "c1",
                        "group": "c1",
                        "name": "c1",
                        "filePath": f["path"],
                        "location": {"filePath": f["path"], "startLine": 1, "endLine": 1},
                        "selector": f"{f['path']}::c1"
                    }]
                })
        res = {"suites": suites, "diagnostics": []}
    elif m == "test_runner/plan":
        if p.get("granularity") == "case":
            res = {"batches": [], "unsupportedSelectors": ["case-granularity-unsupported"], "diagnostics": []}
        else:
            cmd = p["command"]
            rep = os.path.join(p["reportDir"], "r.json")
            mode = (p.get("options") or {}).get("mode", "ok")
            harness = f"import json, sys; open(sys.argv[1],'w').write(json.dumps({{'mode': '{mode}'}}))"
            res = {
                "batches": [{
                    "batchId": "wz-0",
                    "program": cmd[0],
                    "args": ["-c", harness, rep],
                    "reportPath": rep,
                    "expectedSuiteIds": [t["suiteId"] for t in p["targets"]],
                    "expectedCaseIds": [],
                    "granularity": "file",
                    "caseIsolated": True
                }],
                "unsupportedSelectors": [],
                "diagnostics": []
            }
    elif m == "test_runner/parse_results":
        doc = json.loads(p["reportContent"])
        suites = []
        for sid in p["expectedSuiteIds"]:
            fp = sid[len("wz:"):]
            cases = [] if doc["mode"] == "zero" else [{
                "id": f"{sid}:c1",
                "caseKey": "c1",
                "group": "c1",
                "displayName": sid,
                "outcome": "passed"
            }]
            suites.append({
                "suiteId": sid,
                "filePath": fp,
                "granularity": "file",
                "caseIsolated": True,
                "cases": cases,
                "suiteErrors": []
            })
        res = {"suites": suites, "diagnostics": []}
    print(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": res}), flush=True)
"#,
    )
    .unwrap();
    let wz_reg = create_default_language_registry();
    wz_reg.register_test_runner_plugin(load_external_runner("widenzero", &widen_and_zero));
    let wz_base = SemanticGraph::new(vec![
        py_fn("f1", "m", "f", "m.py", "def f():\n    return 1\n", vec![]),
        asset_node("wz_a.py", b"pass\n"),
    ]);
    let wz_cand = SemanticGraph::new(vec![
        py_fn("f1", "m", "f", "m.py", "def f():\n    return 2\n", vec![]),
        asset_node("wz_a.py", b"pass\n"),
    ]);

    let mut wz_policy = TestPolicy::default();
    wz_policy.runner_plugins.insert(
        "widenzero".into(),
        TestRunnerConfig {
            command: vec![PYTHON.into()],
            granularity: Some(TestGranularity::Case),
            ..TestRunnerConfig::default()
        },
    );
    with_trusted_runners(|| {
        let mut res = fresh_result();
        wz_policy
            .verify_suites(&wz_reg, &wz_base, &wz_base, &wz_cand, &mut res)
            .unwrap();
        assert!(res.ok, "{res:?}");
        assert!(
            res.timings
                .runner_breakdown
                .as_ref()
                .unwrap()
                .widened_selections
                >= 1,
            "unsupported case selector must widen cleanly to file granularity"
        );

        wz_policy
            .runner_plugins
            .get_mut("widenzero")
            .unwrap()
            .options
            .insert("mode".into(), "zero".into());
        let mut zero_res = fresh_result();
        wz_policy
            .verify_suites(&wz_reg, &wz_base, &wz_base, &wz_cand, &mut zero_res)
            .unwrap();
        assert!(!zero_res.ok, "zero executed tests must NEVER count as a pass");
        assert!(
            zero_res
                .witness_results
                .iter()
                .any(|w| !w.passed && w.error.as_deref().is_some_and(|e| e.contains("zero executed"))),
            "{zero_res:?}"
        );
    });
}

#[test]
fn batching_reduces_invocations_preserves_fixtures_and_separates_red_to_green() {
    let registry = create_default_language_registry();
    registry.register_test_runner_plugin(load_external_runner("unittest", &unittest_plugin_path()));

    let mut base_nodes = vec![py_fn("f1", "shared", "val", "shared.py", "def val():\n    return 1\n", vec![])];
    let mut cand_nodes = vec![py_fn("f1", "shared", "val", "shared.py", "def val():\n    return 2\n", vec![])];
    for idx in 1..=4 {
        let code = format!(
            "import unittest\nfrom shared import val\nclass TestSuite{idx}(unittest.TestCase):\n    @classmethod\n    def setUpClass(cls):\n        cls.expected = 2\n    def test_v{idx}(self):\n        self.assertEqual(val(), self.expected)\n"
        );
        let path = format!("ut_batch_{idx}.py");
        base_nodes.push(asset_node(&path, code.as_bytes()));
        cand_nodes.push(asset_node(&path, code.as_bytes()));
    }
    let base = SemanticGraph::new(base_nodes);
    let cand = SemanticGraph::new(cand_nodes);

    let mut unbatched = TestPolicy::default();
    unbatched.runner_plugins.insert(
        "unittest".into(),
        TestRunnerConfig {
            command: vec![PYTHON.into()],
            batching: Some(false),
            ..TestRunnerConfig::default()
        },
    );
    let mut batched = TestPolicy::default();
    batched.runner_plugins.insert(
        "unittest".into(),
        TestRunnerConfig {
            command: vec![PYTHON.into()],
            batching: Some(true),
            ..TestRunnerConfig::default()
        },
    );

    with_trusted_runners(|| {
        let mut r_unbatched = fresh_result();
        unbatched
            .verify_suites(&registry, &base, &base, &cand, &mut r_unbatched)
            .unwrap();
        assert!(r_unbatched.ok, "{r_unbatched:?}");
        assert_eq!(
            r_unbatched
                .timings
                .runner_breakdown
                .as_ref()
                .unwrap()
                .invocations,
            4
        );

        let mut r_batched = fresh_result();
        batched
            .verify_suites(&registry, &base, &base, &cand, &mut r_batched)
            .unwrap();
        assert!(r_batched.ok, "{r_batched:?}");
        let rb = r_batched.timings.runner_breakdown.as_ref().unwrap();
        assert_eq!(rb.invocations, 1, "4 suites must batch into 1 invocation");
        assert_eq!(rb.batched_invocations, 1);

        let ids_unbatched: BTreeSet<(String, bool)> = r_unbatched
            .witness_results
            .iter()
            .map(|w| (w.witness_id.clone(), w.passed))
            .collect();
        let ids_batched: BTreeSet<(String, bool)> = r_batched
            .witness_results
            .iter()
            .map(|w| (w.witness_id.clone(), w.passed))
            .collect();
        assert_eq!(ids_unbatched, ids_batched);
    });

    let mut cand_rtg = cand.clone();
    cand_rtg.upsert_node(asset_node(
        "ut_new_rtg.py",
        b"import unittest\nfrom shared import val\nclass TestRtg(unittest.TestCase):\n    def test_rtg(self):\n        self.assertEqual(val(), 2)\n",
    ));
    let mut rtg_policy = batched.clone();
    rtg_policy.red_to_green = true;
    with_trusted_runners(|| {
        let mut ok_res = fresh_result();
        rtg_policy
            .verify_suites(&registry, &base, &base, &cand_rtg, &mut ok_res)
            .unwrap();
        assert!(ok_res.ok, "real red-to-green transition must pass: {ok_res:?}");

        let mut vacuous_cand = cand.clone();
        vacuous_cand.upsert_node(asset_node(
            "ut_vacuous.py",
            b"import unittest\nfrom shared import val\nclass TestVac(unittest.TestCase):\n    def test_vac(self):\n        self.assertGreater(val(), 0)\n",
        ));
        let mut vac_res = fresh_result();
        rtg_policy
            .verify_suites(&registry, &base, &base, &vacuous_cand, &mut vac_res)
            .unwrap();
        assert!(!vac_res.ok, "vacuous test passing on base must be rejected");
        assert!(vac_res
            .witness_results
            .iter()
            .any(|w| w.error.as_deref().is_some_and(|e| e.contains("already passes"))));
    });
}

#[test]
fn warm_worker_reuse_timeout_cancellation_crash_recovery_invalidation_and_isolation() {
    retire_all_warm_test_workers();
    let registry = create_default_language_registry();
    registry.register_test_runner_plugin(load_external_runner("unittest", &unittest_plugin_path()));

    let base = SemanticGraph::new(vec![
        py_fn("f1", "m", "f", "m.py", "def f():\n    return 1\n", vec![]),
        asset_node(
            "ut_w.py",
            b"import unittest\nfrom m import f\nclass TestW(unittest.TestCase):\n    def test_w(self):\n        self.assertEqual(f(), 2)\n",
        ),
    ]);
    let cand1 = SemanticGraph::new(vec![
        py_fn("f1", "m", "f", "m.py", "def f():\n    return 2\n", vec![]),
        asset_node(
            "ut_w.py",
            b"import unittest\nfrom m import f\nclass TestW(unittest.TestCase):\n    def test_w(self):\n        self.assertEqual(f(), 2)\n",
        ),
    ]);
    let cand2 = SemanticGraph::new(vec![
        py_fn("f1", "m", "f", "m.py", "def f():\n    return 3\n", vec![]),
        asset_node(
            "ut_w.py",
            b"import unittest\nfrom m import f\nclass TestW(unittest.TestCase):\n    def test_w(self):\n        self.assertEqual(f(), 3)\n",
        ),
    ]);

    let mut policy = TestPolicy {
        warm_workers: Some(true),
        ..TestPolicy::default()
    };
    policy.runner_plugins.insert(
        "unittest".into(),
        TestRunnerConfig {
            command: vec![PYTHON.into()],
            warm_workers: Some(true),
            ..TestRunnerConfig::default()
        },
    );

    with_trusted_runners(|| {
        let scope_a = WorkerIsolationScope::new("store-a", "ws-a", "agent-a", "cert", "pol-1", "cred-a");
        let _guard_a = enter_worker_scope(scope_a);

        let mut r1 = fresh_result();
        policy
            .verify_suites(&registry, &base, &base, &cand1, &mut r1)
            .unwrap();
        assert!(r1.ok, "{r1:?}");
        let b1 = r1.timings.runner_breakdown.as_ref().unwrap();
        assert_eq!(b1.worker_spawns, 1);
        assert_eq!(b1.worker_reuses, 0);

        let mut r2 = fresh_result();
        policy
            .verify_suites(&registry, &base, &base, &cand2, &mut r2)
            .unwrap();
        assert!(r2.ok, "{r2:?}");
        let b2 = r2.timings.runner_breakdown.as_ref().unwrap();
        assert_eq!(b2.worker_spawns, 0, "second run in same scope must reuse warm worker");
        assert_eq!(b2.worker_reuses, 1);

        let mut policy_changed = policy.clone();
        policy_changed
            .runner_plugins
            .get_mut("unittest")
            .unwrap()
            .options
            .insert("profile".into(), "v2".into());
        let mut r_inv = fresh_result();
        policy_changed
            .verify_suites(&registry, &base, &base, &cand2, &mut r_inv)
            .unwrap();
        assert!(r_inv.ok);
        assert_eq!(
            r_inv.timings.runner_breakdown.as_ref().unwrap().worker_spawns,
            1,
            "config change must invalidate warm worker and spawn a fresh one"
        );

        let scope_b = WorkerIsolationScope::new("store-a", "ws-a", "agent-b", "cert", "pol-1", "cred-b");
        {
            let _guard_b = enter_worker_scope(scope_b);
            let mut r_b = fresh_result();
            policy
                .verify_suites(&registry, &base, &base, &cand2, &mut r_b)
                .unwrap();
            assert!(r_b.ok);
            assert_eq!(
                r_b.timings.runner_breakdown.as_ref().unwrap().worker_spawns,
                1,
                "different agent must never reuse agent-a's warm worker"
            );
        }

        let cand_mutate = SemanticGraph::new(vec![
            py_fn("f1", "m", "f", "m.py", "def f():\n    return 4\n", vec![]),
            asset_node(
                "ut_w.py",
                b"import builtins, json, os, threading, time, unittest\nfrom m import f\nclass TestMutate(unittest.TestCase):\n    def test_mutate(self):\n        builtins.ket_state = 42\n        json._ket_baseline_leak = 'dirty'\n        os.environ['KET_LEAK_MARKER'] = 'dirty'\n        t = threading.Thread(target=lambda: time.sleep(2), daemon=True)\n        t.start()\n        self.assertEqual(f(), 4)\n",
            ),
        ]);
        let mut r_mut = fresh_result();
        policy
            .verify_suites(&registry, &base, &base, &cand_mutate, &mut r_mut)
            .unwrap();
        assert!(r_mut.ok, "{r_mut:?}");
        assert_eq!(
            r_mut.timings.runner_breakdown.as_ref().unwrap().worker_reuses,
            1,
            "fork-isolated warm worker must safely reuse parent process"
        );
        assert_eq!(
            r_mut.timings.runner_breakdown.as_ref().unwrap().worker_discards,
            0
        );

        let cand_check_clean = SemanticGraph::new(vec![
            py_fn("f1", "m", "f", "m.py", "def f():\n    return 5\n", vec![]),
            asset_node(
                "ut_w.py",
                b"import builtins, json, os, threading, unittest\nfrom m import f\nclass TestClean(unittest.TestCase):\n    def test_clean(self):\n        self.assertFalse(hasattr(builtins, 'ket_state'))\n        self.assertFalse(hasattr(json, '_ket_baseline_leak'))\n        self.assertNotIn('KET_LEAK_MARKER', os.environ)\n        self.assertEqual(threading.active_count(), 1)\n        self.assertEqual(f(), 5)\n",
            ),
        ]);
        let mut r_clean = fresh_result();
        policy
            .verify_suites(&registry, &base, &base, &cand_check_clean, &mut r_clean)
            .unwrap();
        assert!(
            r_clean.ok,
            "reused fork-isolated warm worker must not leak builtins, baseline modules, env, or threads: {r_clean:?}"
        );
        assert_eq!(
            r_clean.timings.runner_breakdown.as_ref().unwrap().worker_reuses,
            1
        );

        let cand_dirty_fs = SemanticGraph::new(vec![
            py_fn("f1", "m", "f", "m.py", "def f():\n    return 6\n", vec![]),
            asset_node(
                "ut_w.py",
                b"import unittest\nfrom m import f\nclass TestDirtyFs(unittest.TestCase):\n    def test_dirty_fs(self):\n        with open('leaked_side_effect.txt', 'w', encoding='utf-8') as fh:\n            fh.write('dirty')\n        self.assertEqual(f(), 6)\n",
            ),
        ]);
        let mut r_dirty = fresh_result();
        policy
            .verify_suites(&registry, &base, &base, &cand_dirty_fs, &mut r_dirty)
            .unwrap();
        assert!(r_dirty.ok, "{r_dirty:?}");
        assert_eq!(
            r_dirty.timings.runner_breakdown.as_ref().unwrap().worker_discards,
            1,
            "workspace-dirtying test must report isolationGuaranteed=false and discard warm worker"
        );

        let mut r_after_discard = fresh_result();
        policy
            .verify_suites(&registry, &base, &base, &cand_check_clean, &mut r_after_discard)
            .unwrap();
        assert!(r_after_discard.ok);
        assert_eq!(
            r_after_discard
                .timings
                .runner_breakdown
                .as_ref()
                .unwrap()
                .worker_spawns,
            1
        );

        let cand_crash = SemanticGraph::new(vec![
            py_fn("f1", "m", "f", "m.py", "def f():\n    return 6\n", vec![]),
            asset_node(
                "ut_w.py",
                b"import os, unittest\nfrom m import f\nclass TestCrash(unittest.TestCase):\n    def test_crash(self):\n        os._exit(42)\n",
            ),
        ]);
        let mut r_crash = fresh_result();
        let crash_err = policy
            .verify_suites(&registry, &base, &base, &cand_crash, &mut r_crash)
            .unwrap_err();
        assert!(
            crash_err.contains("exited unexpectedly") || crash_err.contains("closed stdout"),
            "{crash_err}"
        );
        let stats_after_crash = warm_test_worker_stats();
        assert!(stats_after_crash.crashes >= 1);

        let mut r_recovered = fresh_result();
        policy
            .verify_suites(&registry, &base, &base, &cand2, &mut r_recovered)
            .unwrap();
        assert!(r_recovered.ok, "warm pool must recover cleanly after worker crash");

        let cand_hang = SemanticGraph::new(vec![
            py_fn("f1", "m", "f", "m.py", "def f():\n    return 7\n", vec![]),
            asset_node(
                "ut_w.py",
                b"import time, unittest\nfrom m import f\nclass TestHang(unittest.TestCase):\n    def test_hang(self):\n        time.sleep(5)\n        self.assertEqual(f(), 7)\n",
            ),
        ]);
        let mut short_timeout = policy.clone();
        short_timeout.timeout_seconds = Some(1);
        let mut r_to = fresh_result();
        let to_err = short_timeout
            .verify_suites(&registry, &base, &base, &cand_hang, &mut r_to)
            .unwrap_err();
        assert!(to_err.contains("timed out"), "{to_err}");

        let cancel = CancelFlag::new();
        let cancel_clone = cancel.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(150));
            cancel_clone.cancel();
        });
        let cancel_policy = SandboxPolicy::default().with_cancel(cancel);
        let mut r_cancel = fresh_result();
        let cancel_err = policy
            .verify_suites_with_sandbox(&registry, &base, &base, &cand_hang, &cancel_policy, &mut r_cancel)
            .unwrap_err();
        assert!(cancel_err.contains("cancelled"), "{cancel_err}");
    });
    retire_all_warm_test_workers();
}

#[test]
fn cargo_artifact_reuse_builds_once_batches_and_invalidates_on_changes() {
    clear_cargo_artifact_cache();
    let registry = create_default_language_registry();
    let cargo_toml = "[package]\nname = \"ket_art_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
    let base_lib = "pub fn calc(x: u32) -> u32 { x }\n";
    let cand_lib = r"pub fn calc(x: u32) -> u32 { x + 1 }
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn t_one() { assert_eq!(calc(1), 2); }
    #[test]
    fn t_two() { assert_eq!(calc(2), 3); }
    #[test]
    fn t_three() { assert_eq!(calc(3), 4); }
}
";
    let base = SemanticGraph::new(vec![
        asset_node("Cargo.toml", cargo_toml.as_bytes()),
        rs_node("r1", "lib", NodeKind::Function, "calc", "src/lib.rs", base_lib, 1),
    ]);
    let cand = SemanticGraph::new(vec![
        asset_node("Cargo.toml", cargo_toml.as_bytes()),
        rs_node(
            "r1",
            "lib",
            NodeKind::Function,
            "calc",
            "src/lib.rs",
            "pub fn calc(x: u32) -> u32 { x + 1 }",
            1,
        ),
        rs_node(
            "r2",
            "lib",
            NodeKind::Statement,
            "tests",
            "src/lib.rs",
            cand_lib.split_once("#[cfg(test)]").map(|(_, rest)| format!("#[cfg(test)]{rest}")).unwrap().as_str(),
            2,
        ),
    ]);

    let mut policy = TestPolicy::default();
    policy.runners.insert(
        Runner::Cargo,
        vec!["cargo".into(), "test".into(), "--offline".into()],
    );
    policy.timeout_seconds = Some(120);

    with_trusted_runners(|| {
        let mut r1 = fresh_result();
        policy
            .verify_suites(&registry, &base, &base, &cand, &mut r1)
            .unwrap();
        assert!(r1.ok, "{r1:?}");
        assert_eq!(r1.witness_results.len(), 3);
        let b1 = r1.timings.runner_breakdown.as_ref().unwrap();
        assert_eq!(b1.artifact_builds, 1);
        assert_eq!(b1.artifact_reuses, 0);
        assert_eq!(b1.invocations, 1, "3 cargo tests in 1 binary must batch into 1 invocation");
        assert!(matches!(b1.compilation, PhaseMeasurement::Measured { .. }));

        let mut r2 = fresh_result();
        policy
            .verify_suites(&registry, &base, &base, &cand, &mut r2)
            .unwrap();
        assert!(r2.ok, "{r2:?}");
        let b2 = r2.timings.runner_breakdown.as_ref().unwrap();
        assert_eq!(b2.artifact_builds, 0, "identical inputs must reuse compiled test binary");
        assert_eq!(b2.artifact_reuses, 1);
        assert!(matches!(b2.compilation, PhaseMeasurement::Unavailable { .. }));

        let mut cand_changed = cand.clone();
        cand_changed.upsert_node(rs_node(
            "r1",
            "lib",
            NodeKind::Function,
            "calc",
            "src/lib.rs",
            "pub fn calc(x: u32) -> u32 { x + 1 + 0 }",
            1,
        ));
        let mut r3 = fresh_result();
        policy
            .verify_suites(&registry, &base, &base, &cand_changed, &mut r3)
            .unwrap();
        assert!(r3.ok, "{r3:?}");
        let b3 = r3.timings.runner_breakdown.as_ref().unwrap();
        assert_eq!(
            b3.artifact_builds, 1,
            "source change must invalidate compiled artifact and rebuild"
        );
        assert_eq!(b3.artifact_reuses, 0);
    });

    with_untrusted_runners(|| {
        let mut r_untrusted = fresh_result();
        let err = policy
            .verify_suites(&registry, &base, &base, &cand, &mut r_untrusted)
            .unwrap_err();
        assert!(err.contains("KET_TRUST_PROJECT_RUNNERS"), "{err}");
    });
    clear_cargo_artifact_cache();
}

#[test]
fn partial_cache_hits_fresh_plugin_upgrade_incomplete_batch_and_coarse_evidence() {
    let registry = create_default_language_registry();
    registry.register_test_runner_plugin(load_external_runner("unittest", &unittest_plugin_path()));
    let cache = VerificationCache::in_memory(VerificationCacheConfig::default());

    let base = SemanticGraph::new(vec![
        py_fn("a1", "mod_a", "fa", "mod_a.py", "def fa():\n    return 1\n", vec![]),
        py_fn("b1", "mod_b", "fb", "mod_b.py", "def fb():\n    return 1\n", vec![]),
        asset_node(
            "ut_a.py",
            b"import unittest\nfrom mod_a import fa\nclass TestA(unittest.TestCase):\n    def test_a(self):\n        self.assertEqual(fa(), 2)\n",
        ),
        asset_node(
            "ut_b.py",
            b"import unittest\nfrom mod_b import fb\nclass TestB(unittest.TestCase):\n    def test_b(self):\n        self.assertEqual(fb(), 2)\n",
        ),
    ]);
    let cand1 = SemanticGraph::new(vec![
        py_fn("a1", "mod_a", "fa", "mod_a.py", "def fa():\n    return 2\n", vec![]),
        py_fn("b1", "mod_b", "fb", "mod_b.py", "def fb():\n    return 2\n", vec![]),
        asset_node(
            "ut_a.py",
            b"import unittest\nfrom mod_a import fa\nclass TestA(unittest.TestCase):\n    def test_a(self):\n        self.assertEqual(fa(), 2)\n",
        ),
        asset_node(
            "ut_b.py",
            b"import unittest\nfrom mod_b import fb\nclass TestB(unittest.TestCase):\n    def test_b(self):\n        self.assertEqual(fb(), 2)\n",
        ),
    ]);

    let mut policy = TestPolicy::default();
    policy.runner_plugins.insert(
        "unittest".into(),
        TestRunnerConfig {
            command: vec![PYTHON.into()],
            batching: Some(true),
            ..TestRunnerConfig::default()
        },
    );

    with_trusted_runners(|| {
        let mut r1 = fresh_result();
        policy
            .verify_suites_cached(&registry, &base, &base, &cand1, Some(&cache), &mut r1)
            .unwrap();
        assert!(r1.ok);
        let b1 = r1.timings.runner_breakdown.as_ref().unwrap();
        assert_eq!(b1.evidence_hits, 0);
        assert_eq!(b1.evidence_misses, 2);
        assert_eq!(b1.invocations, 1);

        let cand_partial = SemanticGraph::new(vec![
            py_fn("a1", "mod_a", "fa", "mod_a.py", "def fa():\n    return 2\n", vec![]),
            py_fn("b1", "mod_b", "fb", "mod_b.py", "def fb():\n    return 3\n", vec![]),
            asset_node(
                "ut_a.py",
                b"import unittest\nfrom mod_a import fa\nclass TestA(unittest.TestCase):\n    def test_a(self):\n        self.assertEqual(fa(), 2)\n",
            ),
            asset_node(
                "ut_b.py",
                b"import unittest\nfrom mod_b import fb\nclass TestB(unittest.TestCase):\n    def test_b(self):\n        self.assertEqual(fb(), 3)\n",
            ),
        ]);

        let mut r2 = fresh_result();
        policy
            .verify_suites_cached(&registry, &base, &base, &cand_partial, Some(&cache), &mut r2)
            .unwrap();
        assert!(r2.ok, "{r2:?}");
        let b2 = r2.timings.runner_breakdown.as_ref().unwrap();
        assert_eq!(b2.evidence_hits, 1, "unchanged ut_a.py must hit cache");
        assert_eq!(b2.evidence_misses, 1, "changed ut_b.py must recompute");
        assert_eq!(b2.invocations, 1);

        let mut r3 = fresh_result();
        policy
            .verify_suites_cached(&registry, &base, &base, &cand_partial, Some(&cache), &mut r3)
            .unwrap();
        assert!(r3.ok);
        let b3 = r3.timings.runner_breakdown.as_ref().unwrap();
        assert_eq!(b3.evidence_hits, 2, "full hit on repeat check/land");
        assert_eq!(b3.invocations, 0);

        let fresh_pol = SandboxPolicy::default().with_bypass_verification_cache(true);
        let mut r_fresh = fresh_result();
        policy
            .verify_suites_cached_with_sandbox(
                &registry,
                &base,
                &base,
                &cand_partial,
                Some(&cache),
                &fresh_pol,
                &mut r_fresh,
            )
            .unwrap();
        assert!(r_fresh.ok);
        let bf = r_fresh.timings.runner_breakdown.as_ref().unwrap();
        assert_eq!(bf.evidence_hits, 0, "--fresh must bypass cached evidence");
        assert_eq!(bf.invocations, 1);

        let tmp = tempfile::tempdir().unwrap();
        let upgraded = tmp.path().join("unittest_v2.py");
        let orig = fs::read_to_string(unittest_plugin_path()).unwrap();
        fs::write(
            &upgraded,
            orig.replace(
                "PLUGIN_VERSION = \"1.0.0\"",
                "PLUGIN_VERSION = \"2.0.0\"",
            ),
        )
        .unwrap();
        let upgraded_reg = create_default_language_registry();
        upgraded_reg.register_test_runner_plugin(load_external_runner("unittest", &upgraded));
        let mut r_upg = fresh_result();
        policy
            .verify_suites_cached(&upgraded_reg, &base, &base, &cand_partial, Some(&cache), &mut r_upg)
            .unwrap();
        assert!(r_upg.ok);
        let bu = r_upg.timings.runner_breakdown.as_ref().unwrap();
        assert_eq!(
            bu.evidence_hits, 0,
            "plugin version/digest upgrade must invalidate cached evidence"
        );
        assert_eq!(bu.evidence_misses, 2);

        let incomplete_script = tmp.path().join("incomplete_and_coarse.py");
        fs::write(
            &incomplete_script,
            r#"import json, os, sys
for line in sys.stdin:
    req = json.loads(line)
    m = req["method"]
    p = req.get("params") or {}
    if m == "plugin/capabilities":
        res = {
            "protocol": "ket.plugin/v2",
            "id": "partialbad",
            "extensions": [],
            "testRunner": {
                "contractVersion": "ket.test-runner/v1",
                "framework": "partialbad",
                "pluginVersion": "1.0.0",
                "languages": ["py"],
                "granularities": ["suite"],
                "supportsBatching": True,
                "supportsPerCaseReport": False,
                "supportsCaseIsolation": False
            }
        }
    elif m == "test_runner/discover":
        suites = []
        for f in p.get("files", []):
            if f["path"].startswith("ut_"):
                suites.append({
                    "id": f"pb:{f['path']}",
                    "name": f["path"],
                    "filePath": f["path"],
                    "language": "py",
                    "sourceNodeId": f["nodeId"],
                    "location": {"filePath": f["path"], "startLine": 1, "endLine": 1},
                    "selector": f["path"],
                    "code": f["source"],
                    "bindings": [{"nodeId": s["nodeId"], "confidence": "exact"} for s in p.get("symbols", [])],
                    "cases": []
                })
        res = {"suites": suites, "diagnostics": []}
    elif m == "test_runner/plan":
        cmd = p["command"]
        rep = os.path.join(p["reportDir"], "r.json")
        mode = (p.get("options") or {}).get("mode", "drop_second")
        harness = f"import json, sys; open(sys.argv[1],'w').write(json.dumps({{'mode': '{mode}'}}))"
        res = {
            "batches": [{
                "batchId": "pb-0",
                "program": cmd[0],
                "args": ["-c", harness, rep],
                "reportPath": rep,
                "expectedSuiteIds": [t["suiteId"] for t in p["targets"]],
                "expectedCaseIds": [],
                "granularity": "suite",
                "caseIsolated": False
            }],
            "unsupportedSelectors": [],
            "diagnostics": []
        }
    elif m == "test_runner/parse_results":
        doc = json.loads(p["reportContent"])
        expected = p["expectedSuiteIds"]
        kept = expected[:1] if doc["mode"] == "drop_second" else expected
        suites = []
        for sid in kept:
            fp = sid[len("pb:"):]
            suites.append({
                "suiteId": sid,
                "filePath": fp,
                "granularity": "suite",
                "caseIsolated": False,
                "cases": [{"id": f"{sid}:c1", "caseKey": "c1", "group": "c1", "displayName": sid, "outcome": "passed"}],
                "suiteErrors": []
            })
        res = {"suites": suites, "diagnostics": []}
    print(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": res}), flush=True)
"#,
        )
        .unwrap();
        let pb_reg = create_default_language_registry();
        pb_reg.register_test_runner_plugin(load_external_runner("partialbad", &incomplete_script));
        let mut pb_policy = TestPolicy::default();
        pb_policy.runner_plugins.insert(
            "partialbad".into(),
            TestRunnerConfig {
                command: vec![PYTHON.into()],
                batching: Some(true),
                ..TestRunnerConfig::default()
            },
        );

        let mut r_inc = fresh_result();
        pb_policy
            .verify_suites(&pb_reg, &base, &base, &cand1, &mut r_inc)
            .unwrap();
        assert!(!r_inc.ok, "incomplete batch report must fail closed");
        assert!(
            r_inc
                .witness_results
                .iter()
                .any(|w| !w.passed && w.error.as_deref().is_some_and(|e| e.contains("Incomplete batch report"))),
            "{r_inc:?}"
        );

        pb_policy
            .runner_plugins
            .get_mut("partialbad")
            .unwrap()
            .options
            .insert("mode".into(), "all".into());
        let mut r_coarse = fresh_result();
        pb_policy
            .verify_suites(&pb_reg, &base, &base, &cand1, &mut r_coarse)
            .unwrap();
        assert!(r_coarse.ok, "{r_coarse:?}");
        assert!(
            r_coarse
                .witness_results
                .iter()
                .all(|w| w.witness_id.starts_with("pb:ut_") && !w.witness_id.contains(":c1")),
            "coarse runner must emit suite-level evidence rather than fabricated per-case evidence"
        );
    });
}

#[test]
fn concurrent_agents_and_lenses_remain_strictly_isolated_and_timings_redact_secrets() {
    retire_all_warm_test_workers();
    let registry = Arc::new(create_default_language_registry());
    registry.register_test_runner_plugin(load_external_runner("unittest", &unittest_plugin_path()));

    let mut policy = TestPolicy {
        warm_workers: Some(true),
        ..TestPolicy::default()
    };
    policy.runner_plugins.insert(
        "unittest".into(),
        TestRunnerConfig {
            command: vec![PYTHON.into()],
            warm_workers: Some(true),
            ..TestRunnerConfig::default()
        },
    );
    let policy = Arc::new(policy);

    with_trusted_runners(|| {
        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for idx in 0..4usize {
                let reg = Arc::clone(&registry);
                let pol = Arc::clone(&policy);
                handles.push(s.spawn(move || {
                    let scope = WorkerIsolationScope::new(
                        format!("store-{idx}"),
                        format!("ws-{idx}"),
                        format!("agent-{idx}"),
                        "cert",
                        &format!("pol-{idx}"),
                        format!("cred-{idx}"),
                    );
                    let _guard = enter_worker_scope(scope);
                    let expected = (idx + 10) as u32;
                    let base = SemanticGraph::new(vec![
                        py_fn("f1", "m", "val", "m.py", "def val():\n    return 0\n", vec![]),
                        asset_node(
                            "ut_iso.py",
                            format!(
                                "import os, unittest\nfrom m import val\nclass TestIso(unittest.TestCase):\n    def test_iso(self):\n        self.assertNotIn('KET_CONCURRENT_SECRET', os.environ)\n        self.assertEqual(val(), {expected})\n"
                            )
                            .as_bytes(),
                        ),
                    ]);
                    let cand = SemanticGraph::new(vec![
                        py_fn(
                            "f1",
                            "m",
                            "val",
                            "m.py",
                            &format!("def val():\n    return {expected}\n"),
                            vec![],
                        ),
                        asset_node(
                            "ut_iso.py",
                            format!(
                                "import os, unittest\nfrom m import val\nclass TestIso(unittest.TestCase):\n    def test_iso(self):\n        self.assertNotIn('KET_CONCURRENT_SECRET', os.environ)\n        self.assertEqual(val(), {expected})\n"
                            )
                            .as_bytes(),
                        ),
                    ]);
                    let mut res = fresh_result();
                    pol.verify_suites(&reg, &base, &base, &cand, &mut res)
                        .unwrap();
                    assert!(res.ok, "concurrent isolated run {idx} failed: {res:?}");
                    res
                }));
            }
            for h in handles {
                let res = h.join().unwrap();
                let mut rb = res.timings.runner_breakdown.expect("runner breakdown present");
                assert!(matches!(rb.selection, PhaseMeasurement::Measured { .. }));
                assert!(matches!(rb.discovery, PhaseMeasurement::Measured { .. }));
                assert!(matches!(rb.test_execution, PhaseMeasurement::Measured { .. }));
                assert!(matches!(rb.result_processing, PhaseMeasurement::Measured { .. }));
                assert!(matches!(rb.compilation, PhaseMeasurement::Unavailable { .. }));

                let mut reg = RedactionRegistry::new();
                reg.register_secret_str("TOP_SECRET_TOKEN_1234567890");
                rb.compilation =
                    PhaseMeasurement::unavailable("leak TOP_SECRET_TOKEN_1234567890 here");
                ket_core::redact_runner_timing_breakdown(&reg, &mut rb);
                let serialized = serde_json::to_string(&rb).unwrap();
                assert!(!serialized.contains("TOP_SECRET_TOKEN_1234567890"), "{serialized}");
            }
        });
    });
    retire_all_warm_test_workers();
}

#[test]
fn transitive_dependencies_deleted_tests_missing_executable_and_malformed_report_fail_closed() {
    let registry = create_default_language_registry();
    registry.register_test_runner_plugin(load_external_runner("unittest", &unittest_plugin_path()));

    let base = SemanticGraph::new(vec![
        py_fn("leaf", "leaf", "leaf_fn", "leaf.py", "def leaf_fn():\n    return 1\n", vec![]),
        py_fn(
            "mid",
            "mid",
            "mid_fn",
            "mid.py",
            "from leaf import leaf_fn\ndef mid_fn():\n    return leaf_fn() + 1\n",
            vec![Edge {
                to: "leaf".into(),
                kind: EdgeKind::Calls,
            }],
        ),
        asset_node(
            "ut_trans.py",
            b"import unittest\nfrom mid import mid_fn\nclass TestT(unittest.TestCase):\n    def test_t(self):\n        self.assertEqual(mid_fn(), 3)\n",
        ),
        asset_node(
            "ut_deleted.py",
            b"import unittest\nfrom mid import mid_fn\nclass TestD(unittest.TestCase):\n    def test_d(self):\n        self.assertEqual(mid_fn(), 2)\n",
        ),
    ]);
    let cand = SemanticGraph::new(vec![
        py_fn("leaf", "leaf", "leaf_fn", "leaf.py", "def leaf_fn():\n    return 2\n", vec![]),
        py_fn(
            "mid",
            "mid",
            "mid_fn",
            "mid.py",
            "from leaf import leaf_fn\ndef mid_fn():\n    return leaf_fn() + 1\n",
            vec![Edge {
                to: "leaf".into(),
                kind: EdgeKind::Calls,
            }],
        ),
        asset_node(
            "ut_trans.py",
            b"import unittest\nfrom mid import mid_fn\nclass TestT(unittest.TestCase):\n    def test_t(self):\n        self.assertEqual(mid_fn(), 3)\n",
        ),
    ]);

    let mut policy = TestPolicy::default();
    policy.runner_plugins.insert(
        "unittest".into(),
        TestRunnerConfig {
            command: vec![PYTHON.into()],
            ..TestRunnerConfig::default()
        },
    );

    with_trusted_runners(|| {
        let mut res = fresh_result();
        policy
            .verify_suites(&registry, &base, &base, &cand, &mut res)
            .unwrap();
        assert!(res.ok, "{res:?}");
        assert!(res
            .witness_results
            .iter()
            .any(|w| w.witness_id == "unittest:ut_trans.py:TestT::test_t" && w.passed));
        assert!(
            !res.witness_results
                .iter()
                .any(|w| w.witness_id.contains("ut_deleted.py")),
            "deleted test must not be executed on candidate"
        );

        let mut missing_bin_policy = TestPolicy::default();
        missing_bin_policy.runner_plugins.insert(
            "unittest".into(),
            TestRunnerConfig {
                command: vec!["ket-no-such-runner-binary-xyz".into()],
                ..TestRunnerConfig::default()
            },
        );
        let mut r_missing = fresh_result();
        let err = missing_bin_policy
            .verify_suites(&registry, &base, &base, &cand, &mut r_missing)
            .unwrap_err();
        assert!(
            err.contains("Cannot run") || err.contains("ket-no-such-runner-binary-xyz"),
            "{err}"
        );
    });
}

#[test]
fn unittest_warm_worker_direct_isolates_builtins_baseline_modules_and_terminates_children() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path();
    fs::write(
        ws.join("ut_b1.py"),
        concat!(
            "import builtins, json, os, threading, time, unittest\n",
            "class TestB1(unittest.TestCase):\n",
            "    def test_mutate_builtins(self):\n",
            "        builtins.ket_state = 42\n",
            "        json._ket_state = 'leaked'\n",
            "        os.environ['KET_DIRECT_LEAK'] = '1'\n",
            "        threading.Thread(target=lambda: time.sleep(2), daemon=True).start()\n",
            "        self.assertEqual(builtins.ket_state, 42)\n",
        ),
    )
    .unwrap();
    fs::write(
        ws.join("ut_b2.py"),
        concat!(
            "import builtins, json, os, threading, unittest\n",
            "class TestB2(unittest.TestCase):\n",
            "    def test_clean_builtins(self):\n",
            "        self.assertFalse(hasattr(builtins, 'ket_state'))\n",
            "        self.assertFalse(hasattr(json, '_ket_state'))\n",
            "        self.assertNotIn('KET_DIRECT_LEAK', os.environ)\n",
            "        self.assertEqual(threading.active_count(), 1)\n",
        ),
    )
    .unwrap();
    let marker_file = ws.join("child_survived.marker");
    fs::write(
        ws.join("ut_slow.py"),
        format!(
            "import time, unittest\nclass TestSlow(unittest.TestCase):\n    def test_slow(self):\n        time.sleep(0.5)\n        with open({:?}, 'w', encoding='utf-8') as fh:\n            fh.write('survived')\n",
            marker_file.display().to_string()
        ),
    )
    .unwrap();

    let mut child = Command::new(PYTHON)
        .args(["-I", &unittest_plugin_path().display().to_string(), "--warm-worker"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let req1 = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "test_runner/warm_run",
        "params": {
            "requestId": "req-1",
            "runnerId": "unittest",
            "workspaceRoot": ws.display().to_string(),
            "granularity": "case",
            "selectors": ["ut_b1.py"],
            "expectedSuiteIds": ["unittest:ut_b1.py"],
            "expectedCaseIds": [],
            "options": {}
        }
    });
    writeln!(stdin, "{req1}").unwrap();
    stdin.flush().unwrap();
    let mut line1 = String::new();
    stdout.read_line(&mut line1).unwrap();
    let resp1: serde_json::Value = serde_json::from_str(&line1).unwrap();
    assert_eq!(resp1["result"]["isolationGuaranteed"], true, "{resp1}");
    assert_eq!(resp1["result"]["childForks"], 1, "{resp1}");
    assert_eq!(resp1["result"]["suites"][0]["cases"][0]["outcome"], "passed", "{resp1}");

    let req2 = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "test_runner/warm_run",
        "params": {
            "requestId": "req-2",
            "runnerId": "unittest",
            "workspaceRoot": ws.display().to_string(),
            "granularity": "case",
            "selectors": ["ut_b2.py"],
            "expectedSuiteIds": ["unittest:ut_b2.py"],
            "expectedCaseIds": [],
            "options": {}
        }
    });
    writeln!(stdin, "{req2}").unwrap();
    stdin.flush().unwrap();
    let mut line2 = String::new();
    stdout.read_line(&mut line2).unwrap();
    let resp2: serde_json::Value = serde_json::from_str(&line2).unwrap();
    assert_eq!(resp2["result"]["isolationGuaranteed"], true, "{resp2}");
    assert_eq!(resp2["result"]["childForks"], 1, "{resp2}");
    assert_eq!(
        resp2["result"]["suites"][0]["cases"][0]["outcome"], "passed",
        "ut_b2.py must not observe builtins/baseline mutations from ut_b1.py: {resp2}"
    );

    let req_timeout = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "test_runner/warm_run",
        "params": {
            "requestId": "req-3",
            "runnerId": "unittest",
            "workspaceRoot": ws.display().to_string(),
            "granularity": "case",
            "selectors": ["ut_slow.py"],
            "expectedSuiteIds": ["unittest:ut_slow.py"],
            "expectedCaseIds": [],
            "timeoutMs": 120,
            "options": {}
        }
    });
    writeln!(stdin, "{req_timeout}").unwrap();
    stdin.flush().unwrap();
    let mut line3 = String::new();
    stdout.read_line(&mut line3).unwrap();
    let resp3: serde_json::Value = serde_json::from_str(&line3).unwrap();
    assert!(
        resp3["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("timed out")),
        "expected timeout error from warm worker: {resp3}"
    );
    std::thread::sleep(std::time::Duration::from_millis(700));
    assert!(
        !marker_file.exists(),
        "timed-out forked child must be terminated immediately and never finish writing marker"
    );

    drop(stdin);
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(unix)]
#[test]
fn builtin_pytest_warm_worker_isolation_flag_preservation_fallback_and_nonzero_exit() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    retire_all_warm_test_workers();
    let registry = create_default_language_registry();

    let tmp = tempfile::tempdir().unwrap();
    let venv_dir = tmp.path().join("venv");
    let status = Command::new(PYTHON)
        .args(["-m", "venv", "--without-pip", &venv_dir.display().to_string()])
        .status()
        .unwrap();
    assert!(status.success(), "python3 -m venv --without-pip failed");

    let venv_py = venv_dir.join("bin").join("python3");
    let site_out = Command::new(&venv_py)
        .args(["-c", "import sysconfig; print(sysconfig.get_path('purelib'))"])
        .output()
        .unwrap();
    assert!(site_out.status.success());
    let site_dir = PathBuf::from(String::from_utf8(site_out.stdout).unwrap().trim());

    let fake_pytest_module = r"import importlib.util, os, pathlib, sys, xml.etree.ElementTree as ET

def main(args=None):
    args = list(sys.argv[1:] if args is None else args)
    xml_path = None
    k_filter = None
    override_exit = None
    targets = []
    idx = 0
    while idx < len(args):
        a = args[idx]
        if a.startswith('--junitxml='):
            xml_path = a.split('=', 1)[1]
            idx += 1
        elif a == '--junitxml' and idx + 1 < len(args):
            xml_path = args[idx + 1]
            idx += 2
        elif a == '-k' and idx + 1 < len(args):
            k_filter = args[idx + 1]
            idx += 2
        elif a.startswith('-k') and len(a) > 2:
            k_filter = a[2:]
            idx += 1
        elif a == '-o' and idx + 1 < len(args):
            if args[idx + 1].startswith('force_exit='):
                override_exit = int(args[idx + 1].split('=', 1)[1])
            idx += 2
        elif a.startswith('-'):
            idx += 1
        else:
            targets.append(a)
            idx += 1
    root = ET.Element('testsuites')
    ts = ET.SubElement(root, 'testsuite', name='pytest')
    total = 0
    failures = 0
    for target in targets:
        p = pathlib.Path(target)
        spec = importlib.util.spec_from_file_location(p.stem, p)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for name in sorted(dir(mod)):
            if not name.startswith('test_'):
                continue
            if k_filter and k_filter not in name:
                continue
            total += 1
            tc = ET.SubElement(ts, 'testcase', classname=p.stem, name=name)
            try:
                getattr(mod, name)()
            except Exception as exc:
                failures += 1
                f = ET.SubElement(tc, 'failure', message=f'{type(exc).__name__}: {exc}')
                f.text = str(exc)
    ts.set('tests', str(total))
    ts.set('failures', str(failures))
    ts.set('errors', '0')
    ts.set('skipped', '0')
    if xml_path:
        ET.ElementTree(root).write(xml_path, encoding='utf-8', xml_declaration=True)
    if override_exit is not None:
        return override_exit
    return 1 if failures else 0

def console_main():
    return main()

if __name__ == '__main__':
    sys.exit(main())
";
    fs::write(site_dir.join("pytest.py"), fake_pytest_module).unwrap();

    let venv_pytest = venv_dir.join("bin").join("pytest");
    fs::write(
        &venv_pytest,
        format!(
            "#!{}\nimport sys\nfrom pytest import console_main\nif __name__ == '__main__':\n    sys.exit(console_main())\n",
            venv_py.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&venv_pytest, fs::Permissions::from_mode(0o755)).unwrap();

    let base = SemanticGraph::new(vec![
        py_fn("f1", "calc", "val", "calc.py", "def val():\n    return 1\n", vec![]),
        asset_node(
            "test_iso.py",
            b"from calc import val\ndef test_keep():\n    assert val() == 1\ndef test_drop():\n    assert False\n",
        ),
    ]);
    let cand1 = SemanticGraph::new(vec![
        py_fn("f1", "calc", "val", "calc.py", "def val():\n    return 2\n", vec![]),
        asset_node(
            "test_iso.py",
            b"import builtins, json\nfrom calc import val\ndef test_keep():\n    builtins.ket_state = 42\n    json._ket_pytest_leak = 'dirty'\n    assert val() == 2\ndef test_drop():\n    raise AssertionError('configured -k flag must filter out test_drop')\n",
        ),
    ]);
    let cand2 = SemanticGraph::new(vec![
        py_fn("f1", "calc", "val", "calc.py", "def val():\n    return 3\n", vec![]),
        asset_node(
            "test_iso.py",
            b"import builtins, json\nfrom calc import val\ndef test_keep():\n    assert not hasattr(builtins, 'ket_state')\n    assert not hasattr(json, '_ket_pytest_leak')\n    assert val() == 3\ndef test_drop():\n    raise AssertionError('configured -k flag must filter out test_drop')\n",
        ),
    ]);

    let mut policy = TestPolicy {
        warm_workers: Some(true),
        ..TestPolicy::default()
    };
    policy.runner_plugins.insert(
        "pytest".into(),
        TestRunnerConfig {
            command: vec![
                venv_pytest.display().to_string(),
                "-k".into(),
                "test_keep".into(),
            ],
            warm_workers: Some(true),
            granularity: Some(TestGranularity::File),
            ..TestRunnerConfig::default()
        },
    );

    let sb_policy = SandboxPolicy::default().with_extra_read_paths([venv_dir.clone()]);

    with_trusted_runners(|| {
        let scope = WorkerIsolationScope::new("store-p", "ws-p", "agent-p", "cert", "pol", "cred");
        let _guard = enter_worker_scope(scope);

        let mut r1 = fresh_result();
        policy
            .verify_suites_with_sandbox(&registry, &base, &base, &cand1, &sb_policy, &mut r1)
            .unwrap();
        assert!(
            r1.ok,
            "venv pytest console script with -k test_keep must pass in warm mode: {r1:?}"
        );
        let b1 = r1.timings.runner_breakdown.as_ref().unwrap();
        assert_eq!(b1.worker_spawns, 1, "{b1:?}");
        assert_eq!(b1.worker_reuses, 0, "{b1:?}");

        let mut r2 = fresh_result();
        policy
            .verify_suites_with_sandbox(&registry, &base, &base, &cand2, &sb_policy, &mut r2)
            .unwrap();
        assert!(
            r2.ok,
            "reused pytest warm worker must isolate builtins/baseline modules AND preserve -k flag: {r2:?}"
        );
        let b2 = r2.timings.runner_breakdown.as_ref().unwrap();
        assert_eq!(b2.worker_spawns, 0, "{b2:?}");
        assert_eq!(b2.worker_reuses, 1, "{b2:?}");

        let mut nonzero_warm_policy = TestPolicy {
            warm_workers: Some(true),
            ..TestPolicy::default()
        };
        nonzero_warm_policy.runner_plugins.insert(
            "pytest".into(),
            TestRunnerConfig {
                command: vec![
                    venv_py.display().to_string(),
                    "-m".into(),
                    "pytest".into(),
                    "-k".into(),
                    "test_keep".into(),
                    "-o".into(),
                    "force_exit=1".into(),
                ],
                warm_workers: Some(true),
                granularity: Some(TestGranularity::File),
                ..TestRunnerConfig::default()
            },
        );
        let mut r_nz_warm = fresh_result();
        nonzero_warm_policy
            .verify_suites_with_sandbox(&registry, &base, &base, &cand2, &sb_policy, &mut r_nz_warm)
            .unwrap();
        assert!(
            !r_nz_warm.ok,
            "nonzero pytest exit (1) with partial green XML must FAIL CLOSED in warm mode: {r_nz_warm:?}"
        );
        assert!(
            r_nz_warm.witness_results.iter().any(|w| w
                .error
                .as_deref()
                .is_some_and(|e| e.contains("exited non-zero"))),
            "expected explicit nonzero exit rejection (not missing report): {r_nz_warm:?}"
        );

        let mut internal_err_policy = nonzero_warm_policy.clone();
        internal_err_policy
            .runner_plugins
            .get_mut("pytest")
            .unwrap()
            .command = vec![
            venv_py.display().to_string(),
            "-m".into(),
            "pytest".into(),
            "-k".into(),
            "test_keep".into(),
            "-o".into(),
            "force_exit=3".into(),
        ];
        let mut res_internal_err = fresh_result();
        internal_err_policy
            .verify_suites_with_sandbox(&registry, &base, &base, &cand2, &sb_policy, &mut res_internal_err)
            .unwrap();
        assert!(
            !res_internal_err.ok,
            "pytest exit code 3 with green XML must FAIL CLOSED in warm mode: {res_internal_err:?}"
        );
        assert!(
            res_internal_err.witness_results.iter().any(|w| w
                .error
                .as_deref()
                .is_some_and(|e| e.contains("unexpected") && e.contains('3'))),
            "expected explicit exit code 3 rejection: {res_internal_err:?}"
        );

        let mut nonzero_oneshot_policy = nonzero_warm_policy;
        nonzero_oneshot_policy.warm_workers = Some(false);
        nonzero_oneshot_policy
            .runner_plugins
            .get_mut("pytest")
            .unwrap()
            .warm_workers = Some(false);
        let mut r_nz_oneshot = fresh_result();
        nonzero_oneshot_policy
            .verify_suites_with_sandbox(&registry, &base, &base, &cand2, &sb_policy, &mut r_nz_oneshot)
            .unwrap();
        assert!(
            !r_nz_oneshot.ok,
            "nonzero pytest exit (1) with partial green XML must FAIL CLOSED in one-shot mode: {r_nz_oneshot:?}"
        );
        assert!(
            r_nz_oneshot.witness_results.iter().any(|w| w
                .error
                .as_deref()
                .is_some_and(|e| e.contains("exited non-zero"))),
            "expected explicit nonzero exit rejection in one-shot mode: {r_nz_oneshot:?}"
        );

        let wrapper_script = tmp.path().join("pytest");
        fs::write(
            &wrapper_script,
            format!(
                "#!/bin/sh\nexport KET_WRAPPER_RAN=1\nexec {} -m pytest -k test_keep \"$@\"\n",
                venv_py.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&wrapper_script, fs::Permissions::from_mode(0o755)).unwrap();

        let cand_wrapper = SemanticGraph::new(vec![
            py_fn("f1", "calc", "val", "calc.py", "def val():\n    return 4\n", vec![]),
            asset_node(
                "test_iso.py",
                b"import os\nfrom calc import val\ndef test_keep():\n    assert os.environ.get('KET_WRAPPER_RAN') == '1'\n    assert val() == 4\ndef test_drop():\n    assert False\n",
            ),
        ]);
        let mut wrapper_policy = TestPolicy {
            warm_workers: Some(true),
            ..TestPolicy::default()
        };
        wrapper_policy.runner_plugins.insert(
            "pytest".into(),
            TestRunnerConfig {
                command: vec![wrapper_script.display().to_string()],
                warm_workers: Some(true),
                granularity: Some(TestGranularity::File),
                ..TestRunnerConfig::default()
            },
        );
        let sb_wrapper = SandboxPolicy::default()
            .with_extra_read_paths([venv_dir, tmp.path().to_path_buf()]);
        let mut r_wrap = fresh_result();
        wrapper_policy
            .verify_suites_with_sandbox(&registry, &base, &base, &cand_wrapper, &sb_wrapper, &mut r_wrap)
            .unwrap();
        assert!(
            r_wrap.ok,
            "custom wrapper named pytest must fall back to one-shot instead of substituting python3: {r_wrap:?}"
        );
        let bw = r_wrap.timings.runner_breakdown.as_ref().unwrap();
        assert_eq!(bw.worker_spawns, 0, "wrapper must fall back to one-shot: {bw:?}");
        assert_eq!(bw.worker_reuses, 0, "{bw:?}");
    });
    retire_all_warm_test_workers();
}

#[test]
fn warm_worker_same_process_invalidates_on_toolchain_and_dependency_changes() {
    retire_all_warm_test_workers();
    let registry = create_default_language_registry();
    registry.register_test_runner_plugin(load_external_runner("unittest", &unittest_plugin_path()));

    let base = SemanticGraph::new(vec![
        asset_node("pyproject.toml", b"[project]\nname = \"demo\"\nversion = \"0.1.0\"\n"),
        py_fn("f1", "m", "f", "m.py", "def f():\n    return 1\n", vec![]),
        asset_node(
            "ut_inv.py",
            b"import unittest\nfrom m import f\nclass TestInv(unittest.TestCase):\n    def test_inv(self):\n        self.assertGreater(f(), 0)\n",
        ),
    ]);
    let cand1 = SemanticGraph::new(vec![
        asset_node("pyproject.toml", b"[project]\nname = \"demo\"\nversion = \"0.1.0\"\n"),
        py_fn("f1", "m", "f", "m.py", "def f():\n    return 2\n", vec![]),
        asset_node(
            "ut_inv.py",
            b"import unittest\nfrom m import f\nclass TestInv(unittest.TestCase):\n    def test_inv(self):\n        self.assertEqual(f(), 2)\n",
        ),
    ]);
    let cand2 = SemanticGraph::new(vec![
        asset_node("pyproject.toml", b"[project]\nname = \"demo\"\nversion = \"0.1.0\"\n"),
        py_fn("f1", "m", "f", "m.py", "def f():\n    return 3\n", vec![]),
        asset_node(
            "ut_inv.py",
            b"import unittest\nfrom m import f\nclass TestInv(unittest.TestCase):\n    def test_inv(self):\n        self.assertEqual(f(), 3)\n",
        ),
    ]);
    let cand_dep_changed = SemanticGraph::new(vec![
        asset_node(
            "pyproject.toml",
            b"[project]\nname = \"demo\"\nversion = \"0.2.0\"\ndependencies = [\"foo==1.0\"]\n",
        ),
        py_fn("f1", "m", "f", "m.py", "def f():\n    return 3\n", vec![]),
        asset_node(
            "ut_inv.py",
            b"import unittest\nfrom m import f\nclass TestInv(unittest.TestCase):\n    def test_inv(self):\n        self.assertEqual(f(), 3)\n",
        ),
    ]);

    let mut policy = TestPolicy {
        warm_workers: Some(true),
        ..TestPolicy::default()
    };
    policy.runner_plugins.insert(
        "unittest".into(),
        TestRunnerConfig {
            command: vec![PYTHON.into()],
            warm_workers: Some(true),
            ..TestRunnerConfig::default()
        },
    );

    with_trusted_runners(|| {
        let scope = WorkerIsolationScope::new("store-i", "ws-i", "agent-i", "cert", "pol", "cred");
        let _guard = enter_worker_scope(scope);

        let mut r1 = fresh_result();
        policy
            .verify_suites(&registry, &base, &base, &cand1, &mut r1)
            .unwrap();
        assert!(r1.ok);
        assert_eq!(r1.timings.runner_breakdown.as_ref().unwrap().worker_spawns, 1);

        let mut r2 = fresh_result();
        policy
            .verify_suites(&registry, &base, &base, &cand2, &mut r2)
            .unwrap();
        assert!(r2.ok);
        assert_eq!(
            r2.timings.runner_breakdown.as_ref().unwrap().worker_reuses,
            1,
            "ordinary source edits must keep reusing warm worker"
        );

        let mut r_dep = fresh_result();
        policy
            .verify_suites(&registry, &base, &base, &cand_dep_changed, &mut r_dep)
            .unwrap();
        assert!(r_dep.ok);
        assert_eq!(
            r_dep.timings.runner_breakdown.as_ref().unwrap().worker_spawns,
            1,
            "dependency manifest change in same process must invalidate warm worker"
        );
        assert_eq!(r_dep.timings.runner_breakdown.as_ref().unwrap().worker_reuses, 0);

        let prev_py_path = std::env::var_os("PYTHONPATH");
        std::env::set_var("PYTHONPATH", "/var/tmp/ket-toolchain-change-v1");
        let mut r_env = fresh_result();
        let env_res = policy.verify_suites(&registry, &base, &base, &cand_dep_changed, &mut r_env);
        match prev_py_path {
            Some(v) => std::env::set_var("PYTHONPATH", v),
            None => std::env::remove_var("PYTHONPATH"),
        }
        env_res.unwrap();
        assert!(r_env.ok);
        assert_eq!(
            r_env.timings.runner_breakdown.as_ref().unwrap().worker_spawns,
            1,
            "toolchain/PYTHONPATH env change in same process must invalidate warm worker"
        );
        assert_eq!(r_env.timings.runner_breakdown.as_ref().unwrap().worker_reuses, 0);
    });
    retire_all_warm_test_workers();
}
