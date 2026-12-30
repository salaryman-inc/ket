#!/usr/bin/env python3
"""Manual/nightly benchmark harness for Issue #349:
Bound workspace caches and measure memory under concurrent repository load.

Samples main `ket` process and language workers separately, reports peak and
idle RSS alongside live attributed baseline vs evictable cache bytes, and
sweeps configurable byte budgets across concurrent hot/cold workspaces.
"""

import argparse
import json
import os
import re
import statistics
import subprocess
import tempfile
import threading
import time
from pathlib import Path


def sample_tree_rss(root_pid: int) -> dict:
    out = subprocess.check_output(["ps", "-axo", "pid=,ppid=,rss=,comm="], text=True)
    rows = [line.split(None, 3) for line in out.splitlines() if line.strip()]
    ids = {str(root_pid)}
    for _ in range(5):
        ids.update(r[0] for r in rows if r[1] in ids)
    procs = []
    for r in rows:
        if r[0] in ids:
            comm = os.path.basename(r[3].strip())
            if comm == "time":
                continue
            procs.append((comm, int(r[2]) * 1024))
    main_bytes = sum(b for c, b in procs if c == "ket")
    workers = {}
    for c, b in procs:
        if c != "ket":
            workers[c] = workers.get(c, 0) + b
    return {
        "main_bytes": main_bytes,
        "workers_bytes": workers,
        "total_bytes": main_bytes + sum(workers.values()),
    }


def parse_time_l(path: Path) -> dict:
    text = path.read_text(errors="replace")
    max_rss = None
    footprint = None
    m = re.search(r"(\d+)\s+maximum resident set size", text)
    if m:
        max_rss = int(m.group(1))
    m2 = re.search(r"(\d+)\s+peak memory footprint", text)
    if m2:
        footprint = int(m2.group(1))
    return {"max_rss_bytes": max_rss, "peak_footprint_bytes": footprint}


def percentile(values, p: float):
    if not values:
        return None
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int((p / 100.0) * len(s) + 0.999999) - 1))
    return round(s[idx], 3)


def rpc(proc, req_id: int, tool: str, **kwargs):
    t0 = time.perf_counter()
    msg = json.dumps({
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {"name": tool, "arguments": kwargs},
    })
    proc.stdin.write(msg + "\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if not line:
        raise RuntimeError(f"EOF waiting for {tool}")
    resp = json.loads(line)
    if "error" in resp:
        raise RuntimeError(f"RPC error for {tool}: {resp['error']}")
    res = resp["result"]
    if res.get("isError"):
        raise RuntimeError(f"Tool error for {tool}: {res}")
    return json.loads(res["content"][0]["text"]), elapsed_ms


def run_idle_probe(ket_bin: Path, name: str, ws_dir: Path, probe_file: str, budget_env: dict, idle_secs: float):
    env = os.environ.copy()
    env.update(budget_env)
    with tempfile.NamedTemporaryFile(prefix=f"ket-idle-{name}-", suffix=".time", delete=False) as tf:
        time_path = Path(tf.name)
    try:
        with open(time_path, "w") as stderr_f:
            proc = subprocess.Popen(
                ["/usr/bin/time", "-l", str(ket_bin), "serve", str(ws_dir.resolve()), "--profile", "full"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=stderr_f,
                text=True,
                env=env,
            )
            samples = {}
            try:
                time.sleep(3.0)
                samples["before_request"] = sample_tree_rss(proc.pid)
                _, first_ms = rpc(proc, 1, "ket_search", query="get", limit=5)
                samples["after_first_search"] = sample_tree_rss(proc.pid)
                warm = []
                for i in range(100):
                    _, ms = rpc(proc, 2 + i, "ket_search", query="get", limit=5)
                    warm.append(ms)
                samples["after_101_searches"] = sample_tree_rss(proc.pid)
                sym_res, _ = rpc(proc, 200, "ket_search", query="get", limit=5, file=probe_file)
                sym = sym_res["matches"][0]["symbol"]
                _, plain_ms = rpc(proc, 201, "ket_read", symbol=sym, includeContext=False)
                samples["after_plain_read"] = sample_tree_rss(proc.pid)
                _, ctx_ms = rpc(proc, 202, "ket_read", symbol=sym, includeContext=True)
                samples["after_context_read"] = sample_tree_rss(proc.pid)
                metrics, _ = rpc(proc, 203, "ket_metrics")
                time.sleep(idle_secs)
                samples["idle"] = sample_tree_rss(proc.pid)
                proc.stdin.close()
                proc.wait(timeout=30)
            except Exception:
                proc.kill()
                proc.wait()
                raise
        return {
            "name": name,
            "first_search_ms": round(first_ms, 3),
            "warm_search_p50_ms": round(statistics.median(warm), 3),
            "warm_search_p95_ms": percentile(warm, 95),
            "plain_read_ms": round(plain_ms, 3),
            "context_read_ms": round(ctx_ms, 3),
            "samples": samples,
            "time_l": parse_time_l(time_path),
            "memory_attribution": metrics.get("memoryAttribution"),
        }
    finally:
        time_path.unlink(missing_ok=True)


def run_concurrent_churn(ket_bin: Path, workspaces: list, budget_env: dict, rounds: int):
    env = os.environ.copy()
    env.update(budget_env)
    queries = [
        "get", "set", "new", "init", "parse", "build", "check", "render",
        "update", "create", "delete", "handle", "format", "verify", "resolve", "load",
        "encode", "decode", "index", "search", "state", "config", "client", "server",
    ]
    tmpdir = Path(tempfile.mkdtemp(prefix="ket-349-churn-"))
    procs = {}
    time_paths = {}
    try:
        for ws in workspaces:
            tp = tmpdir / f"{ws['name']}.time"
            time_paths[ws["name"]] = tp
            fh = open(tp, "w")
            p = subprocess.Popen(
                ["/usr/bin/time", "-l", str(ket_bin), "serve", str(Path(ws["dir"]).resolve()), "--profile", "full"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=fh,
                text=True,
                env=env,
            )
            procs[ws["name"]] = (p, fh, ws)

        time.sleep(2.0)
        timeline = []
        latencies = {
            ws["name"]: {"search_ms": [], "plain_read_ms": [], "context_read_ms": [], "status_ms": []}
            for ws in workspaces
        }
        final_attribution = {}

        def snap_all(label: str):
            per_ws = {}
            agg_main = 0
            agg_workers = 0
            for name, (p, _, _) in procs.items():
                s = sample_tree_rss(p.pid)
                per_ws[name] = s
                agg_main += s["main_bytes"]
                agg_workers += sum(s["workers_bytes"].values())
            timeline.append({
                "label": label,
                "per_workspace": per_ws,
                "aggregate_main_bytes": agg_main,
                "aggregate_workers_bytes": agg_workers,
                "aggregate_total_bytes": agg_main + agg_workers,
            })

        snap_all("before_churn")
        for r in range(rounds):
            def worker(name, p, ws, rnd):
                base_id = (rnd + 1) * 1000
                is_hot = ws["role"] == "hot"
                q_count = 6 if is_hot else 2
                syms = []
                for qi in range(q_count):
                    q = queries[(rnd * 5 + qi * 3) % len(queries)]
                    res, ms = rpc(p, base_id + qi, "ket_search", query=q, limit=5)
                    latencies[name]["search_ms"].append(ms)
                    for m in res.get("matches", [])[:2]:
                        if "symbol" in m:
                            syms.append(m["symbol"])
                if ws.get("probe_file"):
                    res, ms = rpc(p, base_id + 50, "ket_search", query="get", limit=5, file=ws["probe_file"])
                    latencies[name]["search_ms"].append(ms)
                    for m in res.get("matches", [])[:2]:
                        if "symbol" in m:
                            syms.insert(0, m["symbol"])
                for si, sym in enumerate(syms[: (6 if is_hot else 2)]):
                    _, ms = rpc(p, base_id + 100 + si, "ket_read", symbol=sym, includeContext=False)
                    latencies[name]["plain_read_ms"].append(ms)
                    if si < (2 if is_hot else 1):
                        _, cms = rpc(p, base_id + 200 + si, "ket_read", symbol=sym, includeContext=True)
                        latencies[name]["context_read_ms"].append(cms)
                if ws.get("small_status") and rnd % 2 == 0:
                    _, sms = rpc(p, base_id + 300, "ket_status")
                    latencies[name]["status_ms"].append(sms)
                if rnd == rounds - 1:
                    m, _ = rpc(p, base_id + 400, "ket_metrics")
                    final_attribution[name] = m.get("memoryAttribution")

            threads = [
                threading.Thread(target=worker, args=(name, p, ws, r))
                for name, (p, _, ws) in procs.items()
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            snap_all(f"round_{r + 1}")

        time.sleep(5.0)
        snap_all("after_churn_idle_5s")
        for name, (p, fh, _) in procs.items():
            p.stdin.close()
            p.wait(timeout=30)
            fh.close()

        summary = {}
        for ws in workspaces:
            name = ws["name"]
            l = latencies[name]
            summary[name] = {
                "role": ws["role"],
                "search_p50_ms": round(statistics.median(l["search_ms"]), 3) if l["search_ms"] else None,
                "search_p95_ms": percentile(l["search_ms"], 95),
                "plain_read_p50_ms": round(statistics.median(l["plain_read_ms"]), 3) if l["plain_read_ms"] else None,
                "plain_read_p95_ms": percentile(l["plain_read_ms"], 95),
                "context_read_p50_ms": round(statistics.median(l["context_read_ms"]), 3) if l["context_read_ms"] else None,
                "context_read_p95_ms": percentile(l["context_read_ms"], 95),
                "status_p50_ms": round(statistics.median(l["status_ms"]), 3) if l["status_ms"] else None,
                "time_l": parse_time_l(time_paths[name]),
                "memory_attribution": final_attribution.get(name),
            }
        return {"timeline": timeline, "summary": summary}
    finally:
        for _, (p, fh, _) in procs.items():
            if p.poll() is None:
                p.kill()
                p.wait()
            try:
                fh.close()
            except Exception:
                pass


def main():
    ap = argparse.ArgumentParser(description="Manual/nightly cache-memory benchmark (#349)")
    ap.add_argument("--ket-bin", default="target/release/ket")
    ap.add_argument("--rust-ws", required=True)
    ap.add_argument("--kibana-ws", required=True)
    ap.add_argument("--rs0-ws", required=True)
    ap.add_argument("--ts0-ws", required=True)
    ap.add_argument("--budgets", default="4MiB,16MiB,64MiB,default")
    ap.add_argument("--rounds", type=int, default=6)
    ap.add_argument("--idle-secs", type=float, default=15.0)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    ket_bin = Path(args.ket_bin).resolve()
    workspaces = [
        {"name": "rust-hot", "dir": args.rust_ws, "role": "hot", "probe_file": "compiler/rustc_abi/src/callconv.rs"},
        {"name": "kibana-hot", "dir": args.kibana_ws, "role": "hot", "probe_file": "src/core/packages/application/browser-internal/src/scoped_history.ts"},
        {"name": "rs0-cold", "dir": args.rs0_ws, "role": "cold", "small_status": True},
        {"name": "ts0-cold", "dir": args.ts0_ws, "role": "cold", "small_status": True},
    ]

    results = {"budgets": {}}
    for label in [b.strip() for b in args.budgets.split(",") if b.strip()]:
        budget_env = {} if label == "default" else {"KET_WORKSPACE_CACHE_BUDGET_BYTES": label}
        print(f"=== Running budget={label} ===", flush=True)
        idle_rust = run_idle_probe(ket_bin, "rust", Path(args.rust_ws), workspaces[0]["probe_file"], budget_env, args.idle_secs)
        idle_kibana = run_idle_probe(ket_bin, "kibana", Path(args.kibana_ws), workspaces[1]["probe_file"], budget_env, args.idle_secs)
        churn = run_concurrent_churn(ket_bin, workspaces, budget_env, args.rounds)
        results["budgets"][label] = {
            "env": budget_env,
            "idle": {"rust": idle_rust, "kibana": idle_kibana},
            "concurrent_churn": churn,
        }

    out_path = Path(args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(results, indent=2) + "\n")
    print(f"Wrote {out_path}", flush=True)


if __name__ == "__main__":
    main()
