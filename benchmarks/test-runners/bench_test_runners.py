#!/usr/bin/env python3
"""Focused, reproducible benchmark for Ket independent test runner plugins (#587).

Compares:
- Separate invocations vs batched invocations vs persistent warm workers (Python unittest plugin)
- Direct per-test Cargo runs vs compiled Cargo artifact reuse + batching
- 1 selected test vs many selected tests (8 unittest suites / 6 Cargo tests)
- Cache misses vs cache hits
- Unchanged `ket check` followed by `ket land` (standalone evidence reuse)

Reports invocation counts, reuse counters, median and p95 wall times, sample size, and environment.
"""

import argparse
import hashlib
import json
import math
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
UNITTEST_PLUGIN = REPO_ROOT / "plugins" / "test-runners" / "unittest" / "ket_runner_unittest.py"


def percentile(values, p):
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil(len(ordered) * (p / 100.0)) - 1))
    return round(ordered[idx], 2)


def run_cmd(args, cwd, env, check=True):
    t0 = time.perf_counter()
    proc = subprocess.run(
        args,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {args}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc, elapsed_ms


def make_env(home_dir):
    env = os.environ.copy()
    env["KET_HOME"] = str(home_dir)
    env["KET_TRUST_PROJECT_RUNNERS"] = "1"
    env.pop("KET_SIGNING_KEY", None)
    env.pop("KET_AUTO_INSTALL_PLUGINS", None)
    env.pop("NO_COLOR", None)
    return env


def summarize_samples(name, mode, selected_tests, samples_ms, invocations, extra):
    return {
        "scenario": name,
        "mode": mode,
        "selectedTests": selected_tests,
        "samples": len(samples_ms),
        "invocationsPerRun": invocations,
        "medianMs": round(statistics.median(samples_ms), 2),
        "p95Ms": percentile(samples_ms, 95),
        "minMs": round(min(samples_ms), 2),
        "maxMs": round(max(samples_ms), 2),
        **extra,
    }


def setup_python_repo(ket_bin, tmp_root, suite_count, batching, warm_workers):
    repo = tmp_root / f"py_n{suite_count}_b{int(batching)}_w{int(warm_workers)}"
    home = tmp_root / f"home_py_n{suite_count}_b{int(batching)}_w{int(warm_workers)}"
    repo.mkdir(parents=True, exist_ok=True)
    env = make_env(home)

    (repo / "shared.py").write_text("def value():\n    return 1\n", encoding="utf-8")
    for i in range(1, suite_count + 1):
        (repo / f"test_s{i}.py").write_text(
            f"from shared import value\n\ndef test_s{i}():\n    assert value() > 0\n",
            encoding="utf-8",
        )
    run_cmd([ket_bin, "init", "--actor", "alice"], repo, env)

    batch_py_runner = r"""
import os, sys, xml.etree.ElementTree as ET
xml_path = [a.split('=', 1)[1] for a in sys.argv[1:] if a.startswith('--junitxml=')][0]
targets = [a for a in sys.argv[1:] if not a.startswith('-')]
ts = ET.Element('testsuite', name='pytest')
count = 0
for target in targets:
    mod_name = os.path.splitext(os.path.basename(target))[0]
    ns = {}
    exec(compile(open(target, encoding='utf-8').read(), target, 'exec'), ns)
    for name, obj in list(ns.items()):
        if name.startswith('test_') and callable(obj):
            count += 1
            obj()
            ET.SubElement(ts, 'testcase', classname=mod_name, name=name)
ts.set('tests', str(count))
ts.set('failures', '0')
ts.set('errors', '0')
ts.set('skipped', '0')
root = ET.Element('testsuites')
root.append(ts)
ET.ElementTree(root).write(xml_path, encoding='utf-8', xml_declaration=True)
"""
    cfg_path = repo / ".ket" / "config.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg["tests"] = {
        "runnerPlugins": {
            "pytest": {
                "command": [sys.executable, "-c", batch_py_runner],
                "batching": batching,
                "warmWorkers": warm_workers,
            }
        },
        "batching": batching,
        "warmWorkers": warm_workers,
        "redToGreen": False,
    }
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    return repo, env


def bench_python_cli_scenarios(ket_bin, tmp_root, samples):
    results = []
    for count in (1, 8):
        for label, batching in (("separate", False), ("batched", True)):
            repo, env = setup_python_repo(ket_bin, tmp_root, count, batching, False)
            times = []
            inv_counts = []
            for idx in range(samples):
                (repo / "shared.py").write_text(
                    f"def value():\n    return {idx + 2}\n", encoding="utf-8"
                )
                proc, ms = run_cmd([ket_bin, "--json", "-v", "check", "."], repo, env)
                doc = json.loads(proc.stdout)
                assert doc["ok"] is True, doc
                wits = doc.get("verification", {}).get("witnessResults", [])
                assert len(wits) == count and all(w.get("passed") is True for w in wits), (
                    f"Expected {count} passing witnesses, got {wits}"
                )
                rb = doc["diagnostics"]["timings"]["runnerBreakdown"]
                inv_counts.append(rb["invocations"])
                times.append(ms)
            results.append(
                summarize_samples(
                    f"cli_python_{count}_tests_{label}_miss",
                    label,
                    count,
                    times,
                    inv_counts[-1],
                    {"cacheState": "miss"},
                )
            )

    repo_hit, env_hit = setup_python_repo(ket_bin, tmp_root / "hit", 8, True, False)
    (repo_hit / "shared.py").write_text("def value():\n    return 42\n", encoding="utf-8")
    run_cmd([ket_bin, "--json", "-v", "check", "."], repo_hit, env_hit)
    hit_times = []
    hit_invs = []
    hit_ev = []
    for _ in range(samples):
        proc, ms = run_cmd([ket_bin, "--json", "-v", "check", "."], repo_hit, env_hit)
        doc = json.loads(proc.stdout)
        assert doc["ok"] is True, doc
        rb = doc["diagnostics"]["timings"]["runnerBreakdown"]
        hit_invs.append(rb["invocations"])
        hit_ev.append(rb["evidenceHits"])
        hit_times.append(ms)
    results.append(
        summarize_samples(
            "cli_python_8_tests_cache_hit",
            "evidence_cache",
            8,
            hit_times,
            hit_invs[-1],
            {"cacheState": "hit", "evidenceHitsPerRun": hit_ev[-1]},
        )
    )

    check_times = []
    land_times = []
    land_reused = []
    for idx in range(samples):
        repo_cl, env_cl = setup_python_repo(
            ket_bin, tmp_root / f"cl_{idx}", 8, True, False
        )
        (repo_cl / "shared.py").write_text(
            f"def value():\n    return {idx + 10}\n", encoding="utf-8"
        )
        p_chk, ms_chk = run_cmd([ket_bin, "--json", "-v", "check", "."], repo_cl, env_cl)
        assert json.loads(p_chk.stdout)["ok"] is True
        p_lnd, ms_lnd = run_cmd(
            [ket_bin, "--json", "land", "-m", f"land {idx}"], repo_cl, env_cl
        )
        land_doc = json.loads(p_lnd.stdout)
        assert land_doc["status"] == "landed", land_doc
        check_times.append(ms_chk)
        land_times.append(ms_lnd)
        land_reused.append(land_doc.get("evidence", {}).get("checksReused", 0))
    results.append(
        summarize_samples(
            "cli_python_8_tests_check_then_land_check",
            "batched",
            8,
            check_times,
            1,
            {"cacheState": "miss"},
        )
    )
    results.append(
        summarize_samples(
            "cli_python_8_tests_check_then_land_land",
            "evidence_reuse",
            8,
            land_times,
            0,
            {"cacheState": "reused_from_check", "checksReusedMedian": int(statistics.median(land_reused))},
        )
    )
    return results


def bench_cargo_cli_scenarios(ket_bin, tmp_root, samples):
    results = []
    cargo_toml = "[package]\nname = \"ket_bench_rs\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"

    def make_lib(val, count):
        tests = "\n".join(
            f"    #[test]\n    fn t_{i}() {{ assert!(calc({i}) > 0); }}"
            for i in range(1, count + 1)
        )
        return f"pub fn calc(x: u32) -> u32 {{ x + {val} }}\n#[cfg(test)]\nmod tests {{\n    use super::*;\n{tests}\n}}\n"

    for label, batching, reuse_art, count in (
        ("cargo_6_tests_separate_no_artifact_reuse", False, False, 6),
        ("cargo_6_tests_batched_artifact_reuse", True, True, 6),
        ("cargo_1_test_batched_artifact_reuse", True, True, 1),
    ):
        repo = tmp_root / f"rs_{label}"
        home = tmp_root / f"home_rs_{label}"
        (repo / "src").mkdir(parents=True, exist_ok=True)
        (repo / "Cargo.toml").write_text(cargo_toml, encoding="utf-8")
        (repo / "src" / "lib.rs").write_text(make_lib(1, count), encoding="utf-8")
        env = make_env(home)
        run_cmd([ket_bin, "init", "--actor", "alice"], repo, env)
        cfg_path = repo / ".ket" / "config.json"
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        cfg["tests"] = {
            "runners": {"cargo": ["cargo", "test", "--offline"]},
            "batching": batching,
            "reuseCargoArtifacts": reuse_art,
            "redToGreen": False,
            "timeoutSeconds": 120,
        }
        cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")

        times = []
        invs = []
        art_builds = []
        for idx in range(samples):
            (repo / "src" / "lib.rs").write_text(make_lib(idx + 2, count), encoding="utf-8")
            proc, ms = run_cmd([ket_bin, "--json", "-v", "check", "."], repo, env)
            doc = json.loads(proc.stdout)
            assert doc["ok"] is True, doc
            wits = doc.get("verification", {}).get("witnessResults", [])
            assert len(wits) == count and all(w.get("passed") is True for w in wits), (
                f"Expected {count} passing Cargo witnesses, got {wits}"
            )
            rb = doc["diagnostics"]["timings"]["runnerBreakdown"]
            invs.append(rb["invocations"])
            art_builds.append(rb["artifactBuilds"])
            times.append(ms)
        results.append(
            summarize_samples(
                label,
                "compiled_artifact" if reuse_art else "separate_cargo",
                count,
                times,
                invs[-1],
                {"artifactBuildsPerRun": art_builds[-1]},
            )
        )

    repo_warm = tmp_root / "rs_warm_artifact_reuse"
    home_warm = tmp_root / "home_rs_warm_artifact_reuse"
    (repo_warm / "src").mkdir(parents=True, exist_ok=True)
    (repo_warm / "Cargo.toml").write_text(cargo_toml, encoding="utf-8")
    (repo_warm / "src" / "lib.rs").write_text(make_lib(1, 6), encoding="utf-8")
    env_warm = make_env(home_warm)
    run_cmd([ket_bin, "init", "--actor", "alice"], repo_warm, env_warm)
    cfg_path = repo_warm / ".ket" / "config.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg["tests"] = {
        "runners": {"cargo": ["cargo", "test", "--offline"]},
        "batching": True,
        "reuseCargoArtifacts": True,
        "redToGreen": False,
        "timeoutSeconds": 120,
    }
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")

    run_cmd([ket_bin, "daemon", "start"], repo_warm, env_warm)
    try:
        (repo_warm / "src" / "lib.rs").write_text(make_lib(2, 6), encoding="utf-8")
        p_cold, ms_cold = run_cmd([ket_bin, "--json", "-v", "check", "."], repo_warm, env_warm)
        cold_doc = json.loads(p_cold.stdout)
        assert cold_doc["ok"] is True, cold_doc
        cold_rb = cold_doc["diagnostics"]["timings"]["runnerBreakdown"]

        hit_times = []
        hit_invs = []
        for _ in range(samples):
            p_hit, ms_hit = run_cmd([ket_bin, "--json", "-v", "check", "."], repo_warm, env_warm)
            hit_doc = json.loads(p_hit.stdout)
            assert hit_doc["ok"] is True, hit_doc
            hit_invs.append(hit_doc["diagnostics"]["timings"]["runnerBreakdown"]["invocations"])
            hit_times.append(ms_hit)
        results.append(
            summarize_samples(
                "cargo_6_tests_service_cold_build",
                "compiled_artifact_build",
                6,
                [ms_cold],
                cold_rb["invocations"],
                {"artifactBuildsPerRun": cold_rb["artifactBuilds"]},
            )
        )
        results.append(
            summarize_samples(
                "cargo_6_tests_service_cache_hit",
                "evidence_cache",
                6,
                hit_times,
                hit_invs[-1],
                {"cacheState": "hit"},
            )
        )
    finally:
        run_cmd([ket_bin, "daemon", "stop"], repo_warm, env_warm, check=False)

    return results


def bench_warm_worker_direct(tmp_root, samples):
    """Benchmark direct warm worker vs separate vs batched invocations via the real unittest plugin."""
    ws = tmp_root / "warm_ws"
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "shared.py").write_text("def val():\n    return 2\n", encoding="utf-8")
    suites = []
    for i in range(1, 9):
        fp = f"ut_b{i}.py"
        (ws / fp).write_text(
            f"import unittest\nfrom shared import val\nclass TestB{i}(unittest.TestCase):\n    def test_v{i}(self):\n        self.assertEqual(val(), 2)\n",
            encoding="utf-8",
        )
        suites.append((f"unittest:{fp}", fp))

    def assert_all_cases_passed(suites_out, selected):
        expected_ids = [sid for sid, _ in selected]
        by_id = {s["suiteId"]: s for s in suites_out}
        assert len(suites_out) == len(expected_ids), f"Expected {len(expected_ids)} suites, got {suites_out}"
        for idx_s, (sid, fp) in enumerate(selected, start=1):
            assert sid in by_id, f"Missing suite {sid} in {suites_out}"
            suite_rep = by_id[sid]
            assert not suite_rep.get("suiteErrors"), f"Unexpected suite errors for {sid}: {suite_rep}"
            cases = suite_rep.get("cases") or []
            assert len(cases) == 1, f"Expected 1 case for {sid}, got {cases}"
            case = cases[0]
            assert case.get("outcome") == "passed", f"Case did not pass for {sid}: {case}"
            assert case.get("caseKey") == f"TestB{idx_s}::test_v{idx_s}", f"Unexpected caseKey: {case}"

    def measure_warm(count):
        proc = subprocess.Popen(
            [sys.executable, "-I", str(UNITTEST_PLUGIN), "--warm-worker"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert proc.stdin and proc.stdout
        selected = suites[:count]
        times = []
        child_forks_total = 0
        try:
            for idx in range(samples + 1):
                req = {
                    "jsonrpc": "2.0",
                    "id": idx + 1,
                    "method": "test_runner/warm_run",
                    "params": {
                        "requestId": f"req-{idx}",
                        "runnerId": "unittest",
                        "workspaceRoot": str(ws),
                        "granularity": "case",
                        "selectors": [fp for _, fp in selected],
                        "expectedSuiteIds": [sid for sid, _ in selected],
                        "expectedCaseIds": [],
                        "options": {},
                    },
                }
                t0 = time.perf_counter()
                proc.stdin.write(json.dumps(req) + "\n")
                proc.stdin.flush()
                line = proc.stdout.readline()
                ms = (time.perf_counter() - t0) * 1000.0
                resp = json.loads(line)
                result = resp["result"]
                assert result["isolationGuaranteed"] is True, resp
                assert result.get("exitCode") == 0, resp
                assert result.get("childForks") == 1, resp
                assert_all_cases_passed(result.get("suites") or [], selected)
                if idx > 0:
                    times.append(ms)
                    child_forks_total += int(result.get("childForks", 1))
        finally:
            proc.terminate()
            proc.wait(timeout=5)
        return times, child_forks_total

    def measure_oneshot(count, batched):
        selected = suites[:count]
        proc = subprocess.Popen(
            [sys.executable, "-I", str(UNITTEST_PLUGIN)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert proc.stdin and proc.stdout
        rep_dir = tmp_root / f"rep_{count}_{int(batched)}"
        rep_dir.mkdir(parents=True, exist_ok=True)
        plan_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "test_runner/plan",
            "params": {
                "runnerId": "unittest",
                "command": [sys.executable],
                "workspaceRoot": str(ws),
                "reportDir": str(rep_dir),
                "granularity": "case",
                "allowBatching": batched,
                "executionMode": "batched" if batched else "one_shot",
                "targets": [
                    {
                        "suiteId": sid,
                        "filePath": fp,
                        "selector": fp,
                        "selectedCaseIds": [],
                        "selectedCaseSelectors": [],
                    }
                    for sid, fp in selected
                ],
                "options": {},
            },
        }
        proc.stdin.write(json.dumps(plan_req) + "\n")
        proc.stdin.flush()
        plan = json.loads(proc.stdout.readline())["result"]
        proc.terminate()
        proc.wait(timeout=5)

        times = []
        for _ in range(samples):
            t0 = time.perf_counter()
            collected_suites = []
            for batch in plan["batches"]:
                run_cmd([batch["program"]] + batch["args"], ws, os.environ.copy())
                rep_doc = json.loads(Path(batch["reportPath"]).read_text(encoding="utf-8"))
                collected_suites.extend(rep_doc.get("suites") or [])
            times.append((time.perf_counter() - t0) * 1000.0)
            assert_all_cases_passed(collected_suites, selected)
        return times, len(plan["batches"])

    out = []
    for count in (1, 8):
        sep_times, sep_invs = measure_oneshot(count, False)
        out.append(
            summarize_samples(
                f"unittest_plugin_{count}_tests_separate",
                "separate_invocations",
                count,
                sep_times,
                sep_invs,
                {
                    "workerReused": False,
                    "coldProcessesPerRun": sep_invs,
                    "persistentWorkersSpawned": 0,
                    "isolatedChildForksPerRun": 0,
                    "verifiedCasesPerRun": count,
                },
            )
        )
        bat_times, bat_invs = measure_oneshot(count, True)
        out.append(
            summarize_samples(
                f"unittest_plugin_{count}_tests_batched",
                "batched",
                count,
                bat_times,
                bat_invs,
                {
                    "workerReused": False,
                    "coldProcessesPerRun": bat_invs,
                    "persistentWorkersSpawned": 0,
                    "isolatedChildForksPerRun": 0,
                    "verifiedCasesPerRun": count,
                },
            )
        )
        warm_times, child_forks_total = measure_warm(count)
        out.append(
            summarize_samples(
                f"unittest_plugin_{count}_tests_warm_worker",
                "warm_worker",
                count,
                warm_times,
                1,
                {
                    "workerReused": True,
                    "workerSpawns": 1,
                    "workerReuses": samples,
                    "coldProcessesPerRun": 0,
                    "persistentWorkersSpawned": 1,
                    "isolatedChildForksPerRun": child_forks_total // samples,
                    "verifiedCasesPerRun": count,
                },
            )
        )
    return out


def environment_info(ket_bin):
    rustc = subprocess.run(["rustc", "--version"], capture_output=True, text=True).stdout.strip()
    cargo = subprocess.run(["cargo", "--version"], capture_output=True, text=True).stdout.strip()
    return {
        "os": platform.platform(),
        "machine": platform.machine(),
        "cpuCount": os.cpu_count(),
        "python": platform.python_version(),
        "rustc": rustc,
        "cargo": cargo,
        "ketBin": str(ket_bin),
    }


def main():
    parser = argparse.ArgumentParser(description="Ket #587 test runner benchmark")
    parser.add_argument("--ket-bin", default=str(REPO_ROOT / "target" / "debug" / "ket"))
    parser.add_argument("--samples", type=int, default=7)
    parser.add_argument("--cargo-samples", type=int, default=3)
    parser.add_argument("--out-json", default="")
    args = parser.parse_args()

    ket_bin = Path(args.ket_bin).resolve()
    if not ket_bin.is_file():
        raise SystemExit(f"ket binary not found at {ket_bin}; run cargo build -p ket-cli first")

    tmp = Path(tempfile.mkdtemp(prefix="ket-bench-587-"))
    try:
        rows = []
        rows.extend(bench_warm_worker_direct(tmp, args.samples))
        rows.extend(bench_python_cli_scenarios(str(ket_bin), tmp, args.samples))
        rows.extend(bench_cargo_cli_scenarios(str(ket_bin), tmp, args.cargo_samples))
        report = {
            "benchmark": "ket-test-runners-587",
            "samples": args.samples,
            "cargoSamples": args.cargo_samples,
            "environment": environment_info(ket_bin),
            "results": rows,
        }
        if args.out_json:
            Path(args.out_json).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
