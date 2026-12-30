#!/usr/bin/env python3
"""Manual/nightly benchmark harness for Issue #351:
Release inactive managed workspaces and resume safely on demand.

Measures actual managed-daemon (`ket daemon start`) behavior separately from
foreground `ket serve`:
  1. Single-workspace idle & wake comparison (BEFORE vs AFTER Stage 1 dormant
     listener vs AFTER Stage 2 hard-idle exit) on pinned rust-lang/rust and
     elastic/kibana clones.
  2. Multi-repository concurrent managed daemons (4 workspaces: rust, kibana,
     rs0, ts0) under mixed hot + idle dormancy and all-dormant states.
  3. Language-worker retirement (`ket-lang-rust`) and committed-state
     preservation after semantic edit -> unload -> wake.

Samples main `ket` process RSS and child worker RSS separately, reports peak
and idle RSS separately from live attributed baseline/cache bytes, and tracks
warm search p50/p95, release latency, and first response after wake.
"""

import argparse
import json
import os
import statistics
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path


def ps_rows():
    out = subprocess.check_output(["ps", "-axo", "pid=,ppid=,rss=,comm="], text=True)
    return [line.split(None, 3) for line in out.splitlines() if line.strip()]


def sample_tree_rss(root_pid: int) -> dict:
    rows = ps_rows()
    root = str(root_pid)
    alive = any(r[0] == root for r in rows)
    if not alive:
        return {
            "alive": False,
            "main_bytes": 0,
            "workers_bytes": {},
            "total_bytes": 0,
        }
    ids = {root}
    for _ in range(5):
        ids.update(r[0] for r in rows if r[1] in ids)
    main_bytes = 0
    workers = {}
    for r in rows:
        if r[0] in ids:
            comm = os.path.basename(r[3].strip())
            rss = int(r[2]) * 1024
            if r[0] == root or comm in ("ket", "ket-before", "ket-after"):
                main_bytes += rss
            else:
                workers[comm] = workers.get(comm, 0) + rss
    return {
        "alive": True,
        "main_bytes": main_bytes,
        "workers_bytes": workers,
        "total_bytes": main_bytes + sum(workers.values()),
    }


def percentile(values, p: float):
    if not values:
        return None
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int((p / 100.0) * len(s) + 0.999999) - 1))
    return round(s[idx], 3)


def read_descriptor(ws_dir: Path) -> dict:
    path = ws_dir / ".ket" / "daemon.json"
    return json.loads(path.read_text())


def http_json(method: str, url: str, token: str, payload=None, timeout: float = 60.0):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {"Authorization": f"Bearer {token}"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        body = json.loads(raw.decode("utf-8")) if raw else None
        return resp.status, body, elapsed_ms


def daemon_rpc(desc: dict, req_id: int, tool: str, **kwargs):
    status, resp, ms = http_json(
        "POST",
        f"{desc['addr']}/rpc",
        desc["token"],
        {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": tool, "arguments": kwargs},
        },
    )
    if status != 200 or "error" in resp:
        raise RuntimeError(f"RPC error ({tool}): status={status} resp={resp}")
    res = resp["result"]
    if res.get("isError"):
        raise RuntimeError(f"Tool error ({tool}): {res}")
    return json.loads(res["content"][0]["text"]), ms


def daemon_metrics(desc: dict):
    try:
        _, body, _ = http_json("GET", f"{desc['addr']}/api/metrics", desc["token"], timeout=10.0)
        return body
    except Exception:
        return None


def stop_daemon(ket_bin: Path, ws_dir: Path, env: dict):
    subprocess.run(
        [str(ket_bin), "daemon", "stop"],
        cwd=ws_dir,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    deadline = time.time() + 10.0
    while (ws_dir / ".ket" / "daemon.json").exists() and time.time() < deadline:
        time.sleep(0.05)


def start_managed_daemon(ket_bin: Path, ws_dir: Path, extra_args: list, env: dict):
    stop_daemon(ket_bin, ws_dir, env)
    t0 = time.perf_counter()
    res = subprocess.run(
        [str(ket_bin), "daemon", "start", str(ws_dir.resolve()), "--profile", "full", *extra_args],
        cwd=ws_dir,
        env=env,
        capture_output=True,
        text=True,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if res.returncode != 0:
        raise RuntimeError(
            f"ket daemon start failed ({ws_dir}): rc={res.returncode}\n"
            f"stdout={res.stdout}\nstderr={res.stderr}"
        )
    return read_descriptor(ws_dir), elapsed_ms


class PeakSampler:
    def __init__(self, pid: int, interval: float = 0.2):
        self.pid = pid
        self.interval = interval
        self.stop_ev = threading.Event()
        self.peak_main = 0
        self.peak_workers = 0
        self.peak_total = 0
        self.thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self.thread.start()

    def _run(self):
        while not self.stop_ev.is_set():
            s = sample_tree_rss(self.pid)
            self.peak_main = max(self.peak_main, s["main_bytes"])
            w = sum(s["workers_bytes"].values())
            self.peak_workers = max(self.peak_workers, w)
            self.peak_total = max(self.peak_total, s["total_bytes"])
            self.stop_ev.wait(self.interval)

    def stop(self):
        self.stop_ev.set()
        self.thread.join(timeout=2.0)
        return {
            "peak_main_bytes": self.peak_main,
            "peak_workers_bytes": self.peak_workers,
            "peak_total_bytes": self.peak_total,
        }


def run_single_workspace_managed(
    ket_bin: Path,
    name: str,
    ws_dir: Path,
    probe_file: str,
    extra_args: list,
    env_overrides: dict,
    idle_secs: float,
    expect_dormant: bool = False,
    expect_exit: bool = False,
):
    env = os.environ.copy()
    env.update(env_overrides)
    desc, start_ms = start_managed_daemon(ket_bin, ws_dir, extra_args, env)
    pid = desc["pid"]
    sampler = PeakSampler(pid)
    sampler.start()
    samples = {}
    try:
        time.sleep(3.0)
        samples["before_request"] = sample_tree_rss(pid)
        _, first_ms = daemon_rpc(desc, 1, "ket_search", query="get", limit=5)
        samples["after_first_search"] = sample_tree_rss(pid)

        warm = []
        for i in range(100):
            _, ms = daemon_rpc(desc, 2 + i, "ket_search", query="get", limit=5)
            warm.append(ms)
        samples["after_101_searches"] = sample_tree_rss(pid)

        sym_res, _ = daemon_rpc(desc, 200, "ket_search", query="get", limit=5, file=probe_file)
        sym = sym_res["matches"][0]["symbol"]
        _, plain_ms = daemon_rpc(desc, 201, "ket_read", symbol=sym, includeContext=False)
        samples["after_plain_read"] = sample_tree_rss(pid)
        _, ctx_ms = daemon_rpc(desc, 202, "ket_read", symbol=sym, includeContext=True)
        samples["after_context_read"] = sample_tree_rss(pid)
        active_metrics = daemon_metrics(desc)

        idle_start = time.perf_counter()
        release_wall_ms = None
        exit_wall_ms = None
        while time.perf_counter() - idle_start < idle_secs:
            if expect_dormant and release_wall_ms is None:
                m = daemon_metrics(desc)
                if m and (m.get("workspaceLifecycle") or {}).get("state") == "dormant":
                    release_wall_ms = round((time.perf_counter() - idle_start) * 1000.0, 2)
            if expect_exit and exit_wall_ms is None:
                if not sample_tree_rss(pid)["alive"]:
                    exit_wall_ms = round((time.perf_counter() - idle_start) * 1000.0, 2)
            time.sleep(0.25)

        samples["idle_15s"] = sample_tree_rss(pid)
        idle_metrics = daemon_metrics(desc) if samples["idle_15s"]["alive"] else None

        wake_info = None
        if expect_dormant and samples["idle_15s"]["alive"]:
            _, wake_first_ms = daemon_rpc(desc, 300, "ket_search", query="get", limit=5)
            post_wake_warm = []
            for i in range(25):
                _, ms = daemon_rpc(desc, 301 + i, "ket_search", query="get", limit=5)
                post_wake_warm.append(ms)
            wake_metrics = daemon_metrics(desc)
            samples["after_wake"] = sample_tree_rss(pid)
            wake_info = {
                "mode": "listener_wake",
                "first_response_after_wake_ms": round(wake_first_ms, 3),
                "post_wake_warm_search_p50_ms": round(statistics.median(post_wake_warm), 3),
                "post_wake_warm_search_p95_ms": percentile(post_wake_warm, 95),
                "lifecycle_after_wake": (wake_metrics or {}).get("workspaceLifecycle"),
            }
        elif expect_exit and not samples["idle_15s"]["alive"]:
            t_restart = time.perf_counter()
            desc2, restart_start_ms = start_managed_daemon(ket_bin, ws_dir, extra_args, env)
            _, first_after_restart_ms = daemon_rpc(desc2, 400, "ket_search", query="get", limit=5)
            total_restart_wake_ms = (time.perf_counter() - t_restart) * 1000.0
            samples["after_restart_wake"] = sample_tree_rss(desc2["pid"])
            wake_info = {
                "mode": "process_restart",
                "daemon_start_ms": round(restart_start_ms, 3),
                "first_search_after_start_ms": round(first_after_restart_ms, 3),
                "total_first_response_after_wake_ms": round(total_restart_wake_ms, 3),
            }

        peak = sampler.stop()
        return {
            "name": name,
            "daemon_start_ms": round(start_ms, 3),
            "first_search_ms": round(first_ms, 3),
            "warm_search_p50_ms": round(statistics.median(warm), 3),
            "warm_search_p95_ms": percentile(warm, 95),
            "plain_read_ms": round(plain_ms, 3),
            "context_read_ms": round(ctx_ms, 3),
            "samples": samples,
            "peak": peak,
            "active_memory_attribution": (active_metrics or {}).get("memoryAttribution"),
            "idle_memory_attribution": (idle_metrics or {}).get("memoryAttribution"),
            "idle_lifecycle": (idle_metrics or {}).get("workspaceLifecycle"),
            "release_wall_ms": release_wall_ms,
            "exit_wall_ms": exit_wall_ms,
            "wake": wake_info,
        }
    finally:
        sampler.stop()
        stop_daemon(ket_bin, ws_dir, env)


def run_multi_repo_managed(
    ket_bin: Path,
    workspaces: list,
    extra_args: list,
    env_overrides: dict,
    idle_secs: float,
    expect_dormant: bool,
    expect_exit: bool,
):
    env = os.environ.copy()
    env.update(env_overrides)
    descs = {}
    try:
        for ws in workspaces:
            desc, _ = start_managed_daemon(ket_bin, Path(ws["dir"]), extra_args, env)
            descs[ws["name"]] = (desc, ws)

        time.sleep(2.0)

        def snap_all(label: str):
            per = {}
            agg_main = 0
            agg_workers = 0
            alive_count = 0
            dormant_count = 0
            live_attr_total = 0
            for name, (desc, _) in descs.items():
                s = sample_tree_rss(desc["pid"])
                m = daemon_metrics(desc) if s["alive"] else None
                lc = (m or {}).get("workspaceLifecycle") or {}
                ma = (m or {}).get("memoryAttribution")
                if s["alive"]:
                    alive_count += 1
                if lc.get("state") == "dormant":
                    dormant_count += 1
                if ma:
                    live_attr_total += ma.get("totalAttributedLiveBytes", 0)
                per[name] = {
                    "rss": s,
                    "state": lc.get("state", "exited" if not s["alive"] else "active"),
                    "live_attributed_bytes": ma.get("totalAttributedLiveBytes", 0) if ma else 0,
                    "last_unload_duration_us": lc.get("lastUnloadDurationUs"),
                }
                agg_main += s["main_bytes"]
                agg_workers += sum(s["workers_bytes"].values())
            return {
                "label": label,
                "alive_daemons": alive_count,
                "dormant_workspaces": dormant_count,
                "aggregate_main_bytes": agg_main,
                "aggregate_workers_bytes": agg_workers,
                "aggregate_total_bytes": agg_main + agg_workers,
                "aggregate_live_attributed_bytes": live_attr_total,
                "per_workspace": per,
            }

        timeline = [snap_all("before_requests")]

        def exercise(name, desc, ws):
            for i, q in enumerate(["get", "set", "new", "init", "parse", "build"]):
                daemon_rpc(desc, 10 + i, "ket_search", query=q, limit=5)
            if ws.get("probe_file"):
                sym_res, _ = daemon_rpc(desc, 50, "ket_search", query="get", limit=5, file=ws["probe_file"])
                sym = sym_res["matches"][0]["symbol"]
                daemon_rpc(desc, 51, "ket_read", symbol=sym, includeContext=False)
                daemon_rpc(desc, 52, "ket_read", symbol=sym, includeContext=True)
            else:
                daemon_rpc(desc, 53, "ket_status")

        threads = [
            threading.Thread(target=exercise, args=(name, desc, ws))
            for name, (desc, ws) in descs.items()
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        timeline.append(snap_all("after_active_burst"))

        start_idle = time.perf_counter()
        while time.perf_counter() - start_idle < idle_secs:
            if not expect_exit:
                daemon_rpc(descs["rust-hot"][0], 900, "ket_search", query="get", limit=5)
            time.sleep(1.5)

        timeline.append(snap_all("mixed_hot_and_dormant" if not expect_exit else "all_idle"))

        wake_latencies = {}
        if expect_dormant and not expect_exit:
            for name in ["kibana-cold", "rs0-cold", "ts0-cold"]:
                desc = descs[name][0]
                _, ms = daemon_rpc(desc, 950, "ket_search", query="get", limit=5)
                wake_latencies[name] = round(ms, 3)
            timeline.append(snap_all("after_cold_wakes"))

        return {"timeline": timeline, "wake_latencies_ms": wake_latencies}
    finally:
        for ws in workspaces:
            stop_daemon(ket_bin, Path(ws["dir"]), env)


def run_worker_retirement_probe(ket_bin: Path):
    """Spawn a real ket-lang-rust worker via semantic edit in a managed daemon,
    verify worker RSS drops to 0.00 MB on unload, and verify committed state survives wake.
    """
    tmp = Path(tempfile.mkdtemp(prefix="ket-351-worker-"))
    env = os.environ.copy()
    env["KET_HOME"] = str(tmp / "home")
    repo = tmp / "repo"
    repo.mkdir()
    (repo / "lib.rs").write_text("pub fn answer(x: i64) -> i64 {\n    x + 1\n}\n")
    try:
        subprocess.run(
            [str(ket_bin), "init", "--actor", "bench"],
            cwd=repo,
            env=env,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        desc, _ = start_managed_daemon(
            ket_bin,
            repo,
            ["--workspace-unload-secs", "3", "--idle-timeout-secs", "120"],
            env,
        )
        pid = desc["pid"]
        before_edit = sample_tree_rss(pid)

        (repo / "lib.rs").write_text("pub fn answer(x: i64) -> i64 {\n    x + 42\n}\n")
        subprocess.run(
            [str(ket_bin), "land"],
            cwd=repo,
            env=env,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        after_edit = sample_tree_rss(pid)

        deadline = time.time() + 12.0
        idle_metrics = None
        while time.time() < deadline:
            m = daemon_metrics(desc)
            if m and (m.get("workspaceLifecycle") or {}).get("state") == "dormant":
                idle_metrics = m
                break
            time.sleep(0.25)
        after_unload = sample_tree_rss(pid)

        read_res, wake_ms = daemon_rpc(
            desc, 1, "ket_read", symbol="lib::answer", includeContext=False
        )
        status_res, _ = daemon_rpc(desc, 2, "ket_status")
        after_wake = sample_tree_rss(pid)
        return {
            "before_edit": before_edit,
            "after_edit": after_edit,
            "after_unload": after_unload,
            "after_wake": after_wake,
            "idle_lifecycle": (idle_metrics or {}).get("workspaceLifecycle"),
            "wake_read_ms": round(wake_ms, 3),
            "frontier_after_wake": status_res.get("frontier"),
            "committed_edit_preserved": "x + 42" in read_res.get("code", ""),
        }
    finally:
        stop_daemon(ket_bin, repo, env)
        subprocess.run(["rm", "-rf", str(tmp)], check=False)


def main():
    ap = argparse.ArgumentParser(description="Manual/nightly managed-daemon lifecycle benchmark (#351)")
    ap.add_argument("--before-bin", required=True)
    ap.add_argument("--after-bin", required=True)
    ap.add_argument("--rust-ws", required=True)
    ap.add_argument("--kibana-ws", required=True)
    ap.add_argument("--rs0-ws", required=True)
    ap.add_argument("--ts0-ws", required=True)
    ap.add_argument("--idle-secs", type=float, default=15.0)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    before_bin = Path(args.before_bin).resolve()
    after_bin = Path(args.after_bin).resolve()
    rust_probe = "compiler/rustc_abi/src/callconv.rs"
    kibana_probe = "src/core/packages/application/browser-internal/src/scoped_history.ts"

    multi_workspaces = [
        {"name": "rust-hot", "dir": args.rust_ws, "probe_file": rust_probe},
        {"name": "kibana-cold", "dir": args.kibana_ws, "probe_file": kibana_probe},
        {"name": "rs0-cold", "dir": args.rs0_ws},
        {"name": "ts0-cold", "dir": args.ts0_ws},
    ]

    results = {"single_workspace": {}, "multi_repository": {}, "worker_retirement": {}}

    for repo_name, ws_dir, probe_file in [
        ("rust", Path(args.rust_ws), rust_probe),
        ("kibana", Path(args.kibana_ws), kibana_probe),
    ]:
        print(f"=== Single workspace: {repo_name} (BEFORE managed default) ===", flush=True)
        before_res = run_single_workspace_managed(
            before_bin, repo_name, ws_dir, probe_file, [], {}, args.idle_secs
        )
        print(f"=== Single workspace: {repo_name} (AFTER Stage 1 unload=5s, exit=1200s) ===", flush=True)
        after_s1 = run_single_workspace_managed(
            after_bin,
            repo_name,
            ws_dir,
            probe_file,
            ["--workspace-unload-secs", "5", "--idle-timeout-secs", "1200"],
            {},
            args.idle_secs,
            expect_dormant=True,
        )
        print(f"=== Single workspace: {repo_name} (AFTER Stage 1 pressure 4MiB, pressure=5s) ===", flush=True)
        after_pressure = run_single_workspace_managed(
            after_bin,
            repo_name,
            ws_dir,
            probe_file,
            [
                "--cache-budget-bytes",
                "4MiB",
                "--workspace-unload-secs",
                "60",
                "--pressure-idle-secs",
                "5",
                "--idle-timeout-secs",
                "1200",
            ],
            {},
            args.idle_secs,
            expect_dormant=True,
        )
        print(f"=== Single workspace: {repo_name} (AFTER Stage 2 unload=4s, exit=10s) ===", flush=True)
        after_s2 = run_single_workspace_managed(
            after_bin,
            repo_name,
            ws_dir,
            probe_file,
            ["--workspace-unload-secs", "4", "--idle-timeout-secs", "10"],
            {},
            args.idle_secs,
            expect_dormant=True,
            expect_exit=True,
        )
        results["single_workspace"][repo_name] = {
            "before_managed_default": before_res,
            "after_stage1_unload": after_s1,
            "after_pressure_unload": after_pressure,
            "after_stage2_exit": after_s2,
        }

    print("=== Multi-repository (BEFORE managed default) ===", flush=True)
    results["multi_repository"]["before_managed_default"] = run_multi_repo_managed(
        before_bin, multi_workspaces, [], {}, 12.0, False, False
    )
    print("=== Multi-repository (AFTER Stage 1 mixed hot + 3 dormant) ===", flush=True)
    results["multi_repository"]["after_stage1_mixed_hot_dormant"] = run_multi_repo_managed(
        after_bin,
        multi_workspaces,
        ["--workspace-unload-secs", "5", "--idle-timeout-secs", "1200"],
        {},
        12.0,
        True,
        False,
    )
    print("=== Multi-repository (AFTER Stage 2 all-dormant exit) ===", flush=True)
    results["multi_repository"]["after_stage2_all_exit"] = run_multi_repo_managed(
        after_bin,
        multi_workspaces,
        ["--workspace-unload-secs", "4", "--idle-timeout-secs", "10"],
        {},
        14.0,
        True,
        True,
    )

    print("=== Worker retirement & committed-state probe ===", flush=True)
    results["worker_retirement"] = run_worker_retirement_probe(after_bin)

    out_path = Path(args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(results, indent=2) + "\n")
    print(f"Wrote {out_path}", flush=True)


if __name__ == "__main__":
    main()
