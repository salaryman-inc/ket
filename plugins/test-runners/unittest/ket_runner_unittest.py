#!/usr/bin/env python3
"""Independent Ket test runner plugin for Python stdlib unittest (ket.test-runner/v1)."""

import ast
import importlib
import importlib.util
import io
import json
import os
import sys
import time
import traceback
import unittest
from contextlib import redirect_stderr, redirect_stdout

CONTRACT_VERSION = "ket.test-runner/v1"
PLUGIN_ID = "unittest"
PLUGIN_VERSION = "1.0.0"

UNITTEST_HARNESS_CODE = r"""
import importlib.util
import io
import json
import os
import sys
import time
import traceback
import unittest
from contextlib import redirect_stderr, redirect_stdout

report_path = sys.argv[1]
specs = json.loads(sys.argv[2])
cwd = os.getcwd()
if cwd not in sys.path:
    sys.path.insert(0, cwd)


class KetJsonResult(unittest.TestResult):
    def __init__(self):
        super().__init__()
        self.outcomes = {}

    def _record(self, test, outcome, detail=None):
        cls = test.__class__.__name__
        method = getattr(test, "_testMethodName", str(test))
        self.outcomes[f"{cls}::{method}"] = (outcome, detail)

    def addSuccess(self, test):
        super().addSuccess(test)
        self._record(test, "passed", None)

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self._record(test, "failed", "".join(traceback.format_exception(*err)).strip())

    def addError(self, test, err):
        super().addError(test, err)
        self._record(test, "error", "".join(traceback.format_exception(*err)).strip())

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self._record(test, "skipped", str(reason) if reason else "skipped")

    def addExpectedFailure(self, test, err):
        super().addExpectedFailure(test, err)
        self._record(test, "skipped", "expected failure")

    def addUnexpectedSuccess(self, test):
        super().addUnexpectedSuccess(test)
        self._record(test, "failed", "unexpected success")


def load_module_from_path(rel_path):
    abs_path = os.path.abspath(rel_path)
    mod_name = "_ket_ut_" + rel_path.replace("/", "_").replace("\\", "_").replace(".", "_")
    spec = importlib.util.spec_from_file_location(mod_name, abs_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load unittest module {rel_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


suites_out = []
any_problem = False

for entry in specs:
    suite_id = entry["suiteId"]
    file_path = entry["filePath"]
    wanted_cases = entry.get("caseSelectors") or []
    cases_out = []
    suite_errors = []
    try:
        mod = load_module_from_path(file_path)
        loader = unittest.TestLoader()
        suite = unittest.TestSuite()
        if wanted_cases:
            for sel in wanted_cases:
                parts = sel.split("::")
                if len(parts) == 3:
                    _, cls_name, method_name = parts
                elif len(parts) == 2:
                    cls_name, method_name = parts
                else:
                    raise ValueError(f"Unsupported selector: {sel}")
                cls_obj = getattr(mod, cls_name, None)
                if cls_obj is None:
                    raise LookupError(f"Missing TestCase class {cls_name} in {file_path}")
                suite.addTest(cls_obj(method_name))
        else:
            suite = loader.loadTestsFromModule(mod)

        res = KetJsonResult()
        t0 = time.monotonic()
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            suite.run(res)
        elapsed_ms = int((time.monotonic() - t0) * 1000)

        for err_test, err_tb in getattr(res, "errors", []):
            key_cls = err_test.__class__.__name__
            if key_cls == "_ErrorHolder":
                suite_errors.append(str(err_tb).strip())
                any_problem = True

        for case_key, (outcome, detail) in sorted(res.outcomes.items()):
            if outcome in ("failed", "error", "timed_out"):
                any_problem = True
            cases_out.append({
                "id": f"unittest:{file_path}:{case_key}",
                "caseKey": case_key,
                "group": case_key,
                "displayName": f"unittest {file_path}::{case_key}",
                "outcome": outcome,
                "detail": detail,
                "durationMs": elapsed_ms,
            })
    except Exception as exc:
        any_problem = True
        suite_errors.append(f"{type(exc).__name__}: {exc}")

    suites_out.append({
        "suiteId": suite_id,
        "filePath": file_path,
        "granularity": entry.get("granularity", "case"),
        "caseIsolated": True,
        "cases": cases_out,
        "suiteErrors": suite_errors,
    })

with open(report_path, "w", encoding="utf-8") as fh:
    json.dump({"suites": suites_out}, fh)

sys.exit(1 if any_problem else 0)
"""


def _is_testcase_base(node):
    if isinstance(node, ast.Name):
        return node.id in ("TestCase", "IsolatedAsyncioTestCase")
    if isinstance(node, ast.Attribute):
        return node.attr in ("TestCase", "IsolatedAsyncioTestCase")
    return False


def _extract_bindings(source, symbols):
    bindings = {}
    bound_names = set()
    uncertain = False

    try:
        tree = ast.parse(source)
    except SyntaxError:
        return [], True

    sym_by_mod_name = {}
    sym_by_name = {}
    for sym in symbols:
        if sym.get("language") != "py":
            continue
        nid = sym["nodeId"]
        mod = sym.get("module", "")
        name = sym.get("name", "")
        sym_by_mod_name.setdefault((mod, name), []).append(nid)
        sym_by_name.setdefault(name, []).append(nid)

    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            dunder = node.module.replace(".", "__")
            for alias in node.names:
                if alias.name == "*":
                    uncertain = True
                    continue
                for nid in sym_by_mod_name.get((dunder, alias.name), []):
                    bindings[nid] = "exact"
                    bound_names.add(alias.name)
                    if alias.asname:
                        bound_names.add(alias.asname)
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in ("exec", "eval", "__import__"):
                uncertain = True
            elif isinstance(node.func, ast.Attribute) and node.func.attr == "import_module":
                uncertain = True

    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id not in bound_names:
            for nid in sym_by_name.get(node.id, []):
                bindings.setdefault(nid, "inferred")

    return (
        [{"nodeId": nid, "confidence": conf} for nid, conf in sorted(bindings.items())],
        uncertain,
    )


def discover(params):
    files = params.get("files") or []
    symbols = params.get("symbols") or []
    suites = []

    for f in files:
        path = f.get("path", "")
        if not path.lower().endswith(".py"):
            continue
        source = f.get("source", "")
        node_id = f.get("nodeId", "")
        try:
            tree = ast.parse(source, filename=path)
        except SyntaxError:
            continue

        cases = []
        for stmt in tree.body:
            if not isinstance(stmt, ast.ClassDef):
                continue
            if not any(_is_testcase_base(base) for base in stmt.bases):
                continue
            cls_name = stmt.name
            for member in stmt.body:
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)) and member.name.startswith("test_"):
                    case_key = f"{cls_name}::{member.name}"
                    cases.append({
                        "id": f"unittest:{path}:{case_key}",
                        "caseKey": case_key,
                        "group": case_key,
                        "name": member.name,
                        "filePath": path,
                        "location": {
                            "filePath": path,
                            "startLine": getattr(member, "lineno", 1),
                            "endLine": getattr(member, "end_lineno", getattr(member, "lineno", 1)),
                        },
                        "selector": f"{path}::{cls_name}::{member.name}",
                        "bindings": [],
                        "bindingUncertain": False,
                    })

        if not cases:
            continue

        bindings, uncertain = _extract_bindings(source, symbols)
        if not any(b["nodeId"] == node_id for b in bindings):
            bindings.append({"nodeId": node_id, "confidence": "exact"})

        line_count = max(1, len(source.splitlines()))
        suites.append({
            "id": f"unittest:{path}",
            "name": path,
            "filePath": path,
            "language": "py",
            "sourceNodeId": node_id,
            "location": {
                "filePath": path,
                "startLine": 1,
                "endLine": line_count,
                "startByte": 0,
                "endByte": len(source.encode("utf-8")),
            },
            "selector": path,
            "code": source,
            "bindings": bindings,
            "bindingUncertain": uncertain,
            "cases": cases,
        })

    return {"suites": suites, "diagnostics": []}


def plan(params):
    command = params.get("command") or []
    if not command:
        raise ValueError("Missing python command for unittest runner")
    program = command[0]
    base_args = list(command[1:])
    report_dir = params["reportDir"]
    granularity = params.get("granularity", "case")
    allow_batching = bool(params.get("allowBatching", False))
    execution_mode = params.get("executionMode", "one_shot")
    use_warm = execution_mode == "warm_worker"
    targets = params.get("targets") or []

    def target_spec(t):
        case_sels = t.get("selectedCaseSelectors") or []
        return {
            "suiteId": t["suiteId"],
            "filePath": t["filePath"],
            "granularity": granularity,
            "caseSelectors": case_sels if granularity == "case" and case_sels else [],
        }

    batches = []
    if allow_batching and len(targets) > 1:
        specs = [target_spec(t) for t in targets]
        report_path = os.path.join(report_dir, "unittest-batch-0.json")
        args = base_args + ["-c", UNITTEST_HARNESS_CODE, report_path, json.dumps(specs)]
        warm_sels = [json.dumps(s) for s in specs]
        batches.append({
            "batchId": "unittest-batch-0",
            "program": program,
            "args": args,
            "cwd": None,
            "reportPath": None if use_warm else report_path,
            "expectedSuiteIds": [t["suiteId"] for t in targets],
            "expectedCaseIds": [cid for t in targets for cid in (t.get("selectedCaseIds") or [])],
            "granularity": granularity,
            "caseIsolated": True,
            "widened": False,
            "widenedReason": None,
            "useWarmWorker": use_warm,
            "warmSelectors": warm_sels if use_warm else None,
        })
    else:
        for idx, t in enumerate(targets):
            spec = target_spec(t)
            report_path = os.path.join(report_dir, f"unittest-{idx}.json")
            args = base_args + ["-c", UNITTEST_HARNESS_CODE, report_path, json.dumps([spec])]
            batches.append({
                "batchId": f"unittest-{idx}",
                "program": program,
                "args": args,
                "cwd": None,
                "reportPath": None if use_warm else report_path,
                "expectedSuiteIds": [t["suiteId"]],
                "expectedCaseIds": list(t.get("selectedCaseIds") or []),
                "granularity": granularity,
                "caseIsolated": True,
                "widened": False,
                "widenedReason": None,
                "useWarmWorker": use_warm,
                "warmSelectors": [json.dumps(spec)] if use_warm else None,
            })

    return {"batches": batches, "unsupportedSelectors": [], "diagnostics": []}


def parse_results(params):
    if params.get("timedOut"):
        raise ValueError(f"unittest timed out: {params.get('statusDesc', '')}")
    if params.get("cancelled"):
        raise ValueError("unittest cancelled")
    raw = params.get("reportContent")
    if raw is None or not raw.strip():
        raise ValueError(
            f"Missing unittest JSON report for batch {params.get('batchId')} "
            f"(exit {params.get('exitCode')}): {params.get('stderr', '')}"
        )
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed unittest JSON report: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("suites"), list):
        raise ValueError("Malformed unittest report: expected object with 'suites' list")
    return {"suites": doc["suites"], "diagnostics": []}


def capabilities():
    py = "python" if os.name == "nt" else "python3"
    return {
        "protocol": "ket.plugin/v2",
        "id": PLUGIN_ID,
        "extensions": [],
        "spanIndexed": False,
        "supportsVerify": False,
        "supportsResources": False,
        "discoverTests": False,
        "testRunner": {
            "contractVersion": CONTRACT_VERSION,
            "framework": "unittest",
            "pluginVersion": PLUGIN_VERSION,
            "languages": ["py"],
            "granularities": ["case", "file", "suite"],
            "supportsBatching": True,
            "supportsPersistentWorker": True,
            "supportsCompiledArtifacts": False,
            "supportsPerCaseReport": True,
            "supportsRedToGreen": True,
            "supportsCaseIsolation": True,
            "fixture": {
                "command": [py],
                "files": {
                    "math_ops.py": "def add(a, b):\n    return a + b\n\ndef mul(a, b):\n    return a * b\n",
                    "ut_add.py": "import unittest\nfrom math_ops import add\n\nclass TestAdd(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(add(2, 3), 5)\n",
                    "ut_mul.py": "import unittest\nfrom math_ops import mul\n\nclass TestMul(unittest.TestCase):\n    def test_mul(self):\n        self.assertEqual(mul(3, 4), 12)\n",
                },
                "baseFiles": {
                    "math_ops.py": "def add(a, b):\n    return a - b\n\ndef mul(a, b):\n    return 0\n",
                },
                "failingFiles": {
                    "math_ops.py": "def add(a, b):\n    return 999\n\ndef mul(a, b):\n    return 999\n",
                },
                "expectedId": "unittest:ut_add.py:TestAdd::test_add",
            },
        },
    }


class _WarmResult(unittest.TestResult):
    def __init__(self):
        super().__init__()
        self.outcomes = {}

    def _record(self, test, outcome, detail=None):
        cls = test.__class__.__name__
        method = getattr(test, "_testMethodName", str(test))
        self.outcomes[f"{cls}::{method}"] = (outcome, detail)

    def addSuccess(self, test):
        super().addSuccess(test)
        self._record(test, "passed", None)

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self._record(test, "failed", "".join(traceback.format_exception(*err)).strip())

    def addError(self, test, err):
        super().addError(test, err)
        self._record(test, "error", "".join(traceback.format_exception(*err)).strip())

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self._record(test, "skipped", str(reason) if reason else "skipped")


def _snapshot_tree(root):
    snap = set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != "__pycache__"]
        for fn in filenames:
            if fn.endswith(".pyc"):
                continue
            rel = os.path.relpath(os.path.join(dirpath, fn), root)
            snap.add(rel)
    return snap


def run_warm_worker_loop():
    baseline_env = dict(os.environ)
    baseline_modules = set(sys.modules.keys())
    baseline_path = list(sys.path)
    base_cwd = os.getcwd()

    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        req = json.loads(raw)
        req_id = req.get("id")
        method = req.get("method")
        try:
            if method != "test_runner/warm_run":
                raise ValueError(f"Unsupported warm worker method: {method}")
            params = req.get("params") or {}
            ws_root = params["workspaceRoot"]
            selectors = params.get("selectors") or []
            expected_suites = params.get("expectedSuiteIds") or []
            granularity = params.get("granularity", "case")

            before_files = _snapshot_tree(ws_root)
            t0 = time.monotonic()
            suites_out = []
            isolation_ok = True
            isolation_note = None

            try:
                os.chdir(ws_root)
                if ws_root not in sys.path:
                    sys.path.insert(0, ws_root)

                specs = []
                for sel in selectors:
                    if isinstance(sel, str) and sel.startswith("{"):
                        specs.append(json.loads(sel))
                    else:
                        sid = f"unittest:{sel}"
                        specs.append({
                            "suiteId": sid,
                            "filePath": sel,
                            "granularity": granularity,
                            "caseSelectors": [],
                        })
                if not specs and expected_suites:
                    for sid in expected_suites:
                        fp = sid[len("unittest:"):] if sid.startswith("unittest:") else sid
                        specs.append({
                            "suiteId": sid,
                            "filePath": fp,
                            "granularity": granularity,
                            "caseSelectors": [],
                        })

                for entry in specs:
                    suite_id = entry["suiteId"]
                    file_path = entry["filePath"]
                    wanted_cases = entry.get("caseSelectors") or []
                    cases_out = []
                    suite_errors = []
                    try:
                        abs_path = os.path.abspath(file_path)
                        mod_name = "_ket_warm_ut_" + file_path.replace("/", "_").replace("\\", "_").replace(".", "_")
                        spec = importlib.util.spec_from_file_location(mod_name, abs_path)
                        if spec is None or spec.loader is None:
                            raise ImportError(f"Cannot load {file_path}")
                        mod = importlib.util.module_from_spec(spec)
                        sys.modules[mod_name] = mod
                        spec.loader.exec_module(mod)

                        loader = unittest.TestLoader()
                        suite = unittest.TestSuite()
                        if wanted_cases:
                            for sel in wanted_cases:
                                parts = sel.split("::")
                                cls_name, method_name = parts[-2], parts[-1]
                                cls_obj = getattr(mod, cls_name)
                                suite.addTest(cls_obj(method_name))
                        else:
                            suite = loader.loadTestsFromModule(mod)

                        res = _WarmResult()
                        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                            suite.run(res)
                        for case_key, (outcome, detail) in sorted(res.outcomes.items()):
                            cases_out.append({
                                "id": f"unittest:{file_path}:{case_key}",
                                "caseKey": case_key,
                                "group": case_key,
                                "displayName": f"unittest {file_path}::{case_key}",
                                "outcome": outcome,
                                "detail": detail,
                            })
                    except Exception as exc:
                        suite_errors.append(f"{type(exc).__name__}: {exc}")

                    suites_out.append({
                        "suiteId": suite_id,
                        "filePath": file_path,
                        "granularity": entry.get("granularity", granularity),
                        "caseIsolated": True,
                        "cases": cases_out,
                        "suiteErrors": suite_errors,
                    })
            finally:
                os.chdir(base_cwd)
                after_files = _snapshot_tree(ws_root)
                if after_files != before_files:
                    isolation_ok = False
                    isolation_note = "test created or modified workspace files; discarding warm worker"
                if dict(os.environ) != baseline_env:
                    isolation_ok = False
                    isolation_note = "test mutated process environment; discarding warm worker"
                    os.environ.clear()
                    os.environ.update(baseline_env)
                for mod_name in list(sys.modules.keys()):
                    if mod_name not in baseline_modules:
                        sys.modules.pop(mod_name, None)
                sys.path[:] = list(baseline_path)
                importlib.invalidate_caches()

            elapsed_ms = int((time.monotonic() - t0) * 1000)
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "suites": suites_out,
                    "isolationGuaranteed": isolation_ok,
                    "isolationNote": isolation_note,
                    "durationMs": elapsed_ms,
                    "diagnostics": [],
                },
            }
        except Exception as exc:
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": str(exc)},
            }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


def main():
    if "--warm-worker" in sys.argv[1:]:
        run_warm_worker_loop()
        return

    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        req = json.loads(raw)
        req_id = req.get("id")
        method = req.get("method")
        params = req.get("params") or {}
        try:
            if method == "plugin/capabilities":
                result = capabilities()
            elif method == "test_runner/discover":
                result = discover(params)
            elif method == "test_runner/plan":
                result = plan(params)
            elif method == "test_runner/parse_results":
                result = parse_results(params)
            else:
                raise ValueError(f"Unsupported method: {method}")
            resp = {"jsonrpc": "2.0", "id": req_id, "result": result}
        except Exception as exc:
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": str(exc)},
            }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
