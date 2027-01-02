#!/usr/bin/env python3
"""Manual/nightly partitioned file & module search benchmark harness for Issue #380.

Measures cold and 100-sample warm file-filtered, module-filtered, and unfiltered
searches across 8 MiB / 16 MiB / 32 MiB search bucket budgets and the default
total workspace cache budget, comparing before and after release binaries on
disposable copies of pinned rust-lang/rust and elastic/kibana workspaces.
"""

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path


DEFAULT_PROBES = {
    "rust": {
        "file": "compiler/rustc_abi/src/callconv.rs",
        "module": "compiler__rustc_abi__src__callconv",
        "prefix_file": "compiler/rustc_abi/src/",
        "miss_file": "compiler/rustc_abi/src/does_not_exist_380.rs",
        "large_module": "__assets__",
        "large_module_query": "rustdoc",
    },
    "kibana": {
        "file": "src/core/packages/application/browser-internal/src/scoped_history.ts",
        "module": "src__core__packages__application__browser-internal__src__scoped_history",
        "prefix_file": "src/core/packages/application/browser-internal/src/",
        "miss_file": "src/core/packages/application/browser-internal/src/does_not_exist_380.ts",
        "large_module": "__assets__",
        "large_module_query": "button_links",
    },
}

DEFAULT_BUDGETS = ["default", "8MiB", "16MiB", "32MiB"]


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


def percentile(values: list[float], p: float):
    if not values:
        return None
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int((p / 100.0) * len(s) + 0.999999) - 1))
    return round(s[idx], 3)


def rpc(proc, req_id: int, tool: str, **kwargs):
    t0 = time.perf_counter()
    msg = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": tool, "arguments": kwargs},
        }
    )
    proc.stdin.write(msg + "\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if not line:
        stderr = proc.stderr.read() if proc.stderr else ""
        raise RuntimeError(f"EOF waiting for {tool}: {stderr}")
    resp = json.loads(line)
    if "error" in resp:
        raise RuntimeError(f"RPC error for {tool}: {resp['error']}")
    res = resp["result"]
    if res.get("isError"):
        raise RuntimeError(f"Tool error for {tool}: {res}")
    return json.loads(res["content"][0]["text"]), elapsed_ms


def extract_cache(metrics: dict, name: str) -> dict | None:
    attr = metrics.get("memoryAttribution") or {}
    for entry in attr.get("caches") or []:
        if entry.get("name") == name:
            return entry
    return None


def delta_dict(after: dict | None, before: dict | None) -> dict | None:
    if not isinstance(after, dict):
        return None
    if not isinstance(before, dict):
        return dict(after)
    out = {}
    for k, v in after.items():
        if isinstance(v, (int, float)) and isinstance(before.get(k), (int, float)):
            out[k] = v - before[k]
    return out


def search_dir_bytes(ws_dir: Path) -> dict:
    sdir = ws_dir / ".ket" / "search"
    if not sdir.is_dir():
        return {"total_bytes": 0, "files": {}}
    files = {}
    total = 0
    for p in sorted(sdir.iterdir()):
        if p.is_file():
            sz = p.stat().st_size
            files[p.name] = sz
            total += sz
    return {"total_bytes": total, "files": files}


def summarize_search(payload: dict) -> dict:
    matches = payload.get("matches") or []
    return {
        "totalMatching": payload.get("totalMatching"),
        "count": payload.get("count"),
        "filtered": payload.get("filtered"),
        "symbols": [m.get("symbol") for m in matches],
        "nodeIds": [m.get("nodeId") for m in matches],
    }


def run_query_session(
    ket_bin: Path,
    ws_dir: Path,
    budget_label: str,
    query_kwargs: dict,
    samples: int,
    expect_non_empty: bool = True,
) -> dict:
    env = os.environ.copy()
    for key in list(env):
        if key.startswith("KET_CACHE_") or key == "KET_WORKSPACE_CACHE_BUDGET_BYTES":
            env.pop(key, None)
    if budget_label != "default":
        env["KET_CACHE_SEARCH_BUCKET_BYTES"] = budget_label

    stop = threading.Event()
    rss_samples = []
    proc = subprocess.Popen(
        [str(ket_bin), "serve", str(ws_dir.resolve()), "--profile", "full"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )

    def monitor():
        while not stop.is_set():
            try:
                rss_samples.append(sample_tree_rss(proc.pid))
            except Exception:
                return
            stop.wait(0.05)

    thread = threading.Thread(target=monitor, daemon=True)
    thread.start()
    try:
        # Match benchmarks/resources/run.py reopen step: first unfiltered search opens the workspace.
        first_search, reopen_ms = rpc(proc, 1, "ket_search", query="get", limit=5)
        if not first_search.get("matches"):
            raise RuntimeError(f"Expected matches on reopen search for {ws_dir}")
        metrics_before, _ = rpc(proc, 2, "ket_metrics")
        rss_before = sample_tree_rss(proc.pid)

        cold_payload, cold_ms = rpc(proc, 3, "ket_search", **query_kwargs)
        if not cold_payload.get("ok"):
            raise RuntimeError(f"Cold search failed: {cold_payload}")
        if expect_non_empty and not cold_payload.get("matches"):
            raise RuntimeError(f"Expected non-empty matches for {query_kwargs}: {cold_payload}")
        metrics_after_cold, _ = rpc(proc, 4, "ket_metrics")

        warm_ms = []
        last_payload = cold_payload
        for i in range(samples):
            last_payload, ms = rpc(proc, 10 + i, "ket_search", **query_kwargs)
            warm_ms.append(ms)

        metrics_after_warm, _ = rpc(proc, 10000, "ket_metrics")
        rss_after = sample_tree_rss(proc.pid)
        rss_samples.append(rss_after)

        stop.set()
        thread.join(timeout=5)
        proc.stdin.close()
        rc = proc.wait(timeout=30)
        if rc != 0:
            raise RuntimeError(f"ket serve exited with {rc}: {proc.stderr.read()}")

        peak = max(rss_samples, key=lambda s: s["total_bytes"])
        return {
            "budget": budget_label,
            "query": query_kwargs,
            "reopen_ms": round(reopen_ms, 3),
            "cold_ms": round(cold_ms, 3),
            "warm_samples": len(warm_ms),
            "warm_median_ms": round(statistics.median(warm_ms), 3),
            "warm_p95_ms": percentile(warm_ms, 95),
            "warm_min_ms": round(min(warm_ms), 3),
            "warm_max_ms": round(max(warm_ms), 3),
            "rss_before_mib": round(rss_before["total_bytes"] / (1024 * 1024), 2),
            "rss_after_mib": round(rss_after["total_bytes"] / (1024 * 1024), 2),
            "rss_peak_mib": round(peak["total_bytes"] / (1024 * 1024), 2),
            "search_directory_bytes": (
                (metrics_after_warm.get("memoryAttribution") or {})
                .get("baseline", {})
                .get("searchDirectoryBytes")
            ),
            "search_buckets_cold": extract_cache(metrics_after_cold, "search_buckets"),
            "search_buckets_warm": extract_cache(metrics_after_warm, "search_buckets"),
            "search_telemetry_cold_delta": delta_dict(
                metrics_after_cold.get("searchIndexTelemetry"),
                metrics_before.get("searchIndexTelemetry"),
            ),
            "search_telemetry_warm_delta": delta_dict(
                metrics_after_warm.get("searchIndexTelemetry"),
                metrics_after_cold.get("searchIndexTelemetry"),
            ),
            "result_summary": summarize_search(last_payload),
        }
    finally:
        stop.set()
        thread.join(timeout=5)
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def probe_workspace(
    ket_bin: Path,
    ws_dir: Path,
    repo_key: str,
    budgets: list[str],
    samples: int,
) -> dict:
    p = DEFAULT_PROBES[repo_key]
    out = {
        "workspace": str(ws_dir),
        "search_disk": search_dir_bytes(ws_dir),
        "budgets": {},
    }
    for budget in budgets:
        b_res = {
            "unfiltered": run_query_session(
                ket_bin, ws_dir, budget, {"query": "get", "limit": 5}, samples, True
            ),
            "file_exact": run_query_session(
                ket_bin,
                ws_dir,
                budget,
                {"query": "get", "limit": 5, "file": p["file"]},
                samples,
                True,
            ),
            "module_exact": run_query_session(
                ket_bin,
                ws_dir,
                budget,
                {"query": "get", "limit": 5, "module": p["module"]},
                samples,
                True,
            ),
        }
        if budget == "default":
            b_res["file_prefix"] = run_query_session(
                ket_bin,
                ws_dir,
                budget,
                {"query": "get", "limit": 5, "file": p["prefix_file"]},
                samples,
                True,
            )
            b_res["file_miss"] = run_query_session(
                ket_bin,
                ws_dir,
                budget,
                {"query": "get", "limit": 5, "file": p["miss_file"]},
                samples,
                False,
            )
            b_res["large_module_selective"] = run_query_session(
                ket_bin,
                ws_dir,
                budget,
                {
                    "query": p["large_module_query"],
                    "limit": 5,
                    "module": p["large_module"],
                },
                samples,
                True,
            )
            b_res["large_module_broad"] = run_query_session(
                ket_bin,
                ws_dir,
                budget,
                {
                    "query": "get",
                    "limit": 5,
                    "module": p["large_module"],
                },
                samples,
                True,
            )
        out["budgets"][budget] = b_res
    return out


def verify_parity(before_ws: dict, after_ws: dict, label: str):
    for budget, b_queries in before_ws["budgets"].items():
        if budget not in after_ws["budgets"]:
            continue
        for qname, b_run in b_queries.items():
            a_run = after_ws["budgets"][budget].get(qname)
            if not a_run:
                continue
            if b_run["result_summary"] != a_run["result_summary"]:
                raise RuntimeError(
                    f"Parity mismatch on {label}/{budget}/{qname}:\n"
                    f"  before={b_run['result_summary']}\n"
                    f"  after ={a_run['result_summary']}"
                )


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--before-bin", type=Path, default=None)
    ap.add_argument("--after-bin", type=Path, required=True)
    ap.add_argument("--before-rust-ws", type=Path, default=None)
    ap.add_argument("--after-rust-ws", type=Path, default=None)
    ap.add_argument("--before-kibana-ws", type=Path, default=None)
    ap.add_argument("--after-kibana-ws", type=Path, default=None)
    ap.add_argument("--budgets", default=",".join(DEFAULT_BUDGETS))
    ap.add_argument("--samples", type=int, default=100)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()

    budgets = [b.strip() for b in args.budgets.split(",") if b.strip()]
    results = {
        "host": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python": sys.version.split()[0],
        },
        "samples": args.samples,
        "budgets": budgets,
        "before": {},
        "after": {},
    }

    if args.before_bin and args.before_rust_ws:
        results["before"]["rust"] = probe_workspace(
            args.before_bin.resolve(), args.before_rust_ws, "rust", budgets, args.samples
        )
    if args.after_rust_ws:
        results["after"]["rust"] = probe_workspace(
            args.after_bin.resolve(), args.after_rust_ws, "rust", budgets, args.samples
        )
    if "rust" in results["before"] and "rust" in results["after"]:
        verify_parity(results["before"]["rust"], results["after"]["rust"], "rust")

    if args.before_bin and args.before_kibana_ws:
        results["before"]["kibana"] = probe_workspace(
            args.before_bin.resolve(), args.before_kibana_ws, "kibana", budgets, args.samples
        )
    if args.after_kibana_ws:
        results["after"]["kibana"] = probe_workspace(
            args.after_bin.resolve(), args.after_kibana_ws, "kibana", budgets, args.samples
        )
    if "kibana" in results["before"] and "kibana" in results["after"]:
        verify_parity(results["before"]["kibana"], results["after"]["kibana"], "kibana")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(results, indent=2) + "\n")
    print(f"Wrote {args.out}")
    for repo in ("rust", "kibana"):
        if repo not in results["after"]:
            continue
        print(f"\n=== {repo} ===")
        for side in ("before", "after"):
            if repo not in results[side]:
                continue
            r = results[side][repo]
            disk_mb = r["search_disk"]["total_bytes"] / 1e6
            print(f"  [{side}] search_dir={disk_mb:.2f} MB")
            for b, qs in r["budgets"].items():
                fe = qs["file_exact"]
                un = qs["unfiltered"]
                me = qs["module_exact"]
                sb = fe.get("search_buckets_warm") or {}
                print(
                    f"    budget={b:7s} "
                    f"unfilt={un['warm_median_ms']:.3f}/{un['warm_p95_ms']:.3f}ms "
                    f"file_cold={fe['cold_ms']:.3f}ms file_warm={fe['warm_median_ms']:.3f}/{fe['warm_p95_ms']:.3f}ms "
                    f"mod_warm={me['warm_median_ms']:.3f}/{me['warm_p95_ms']:.3f}ms "
                    f"bypasses={sb.get('oversizedBypasses')} reloads={sb.get('reloads')} "
                    f"res={sb.get('residentBytes', 0)/1024:.1f}KiB rss={fe['rss_peak_mib']:.1f}MiB"
                )


if __name__ == "__main__":
    main()
