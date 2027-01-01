#!/usr/bin/env python3
"""Manual/nightly asset context read benchmark harness for Issue #379.

Repeats the rustdoc.md (rust-lang/rust) and button_links.md (elastic/kibana)
probes at default workspace cache budgets, measuring cold context latency,
100-sample warm context median and p95 latency, plain read comparison, peak
session RSS, cache attribution, and returned relationship comparison for
before/after binaries.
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


def summarize_context(payload: dict) -> dict:
    ctx = payload.get("context") or {}
    rels = ctx.get("relationships")
    callees = ctx.get("callees") or []
    callers = ctx.get("callers") or []
    imports_internal = (ctx.get("imports") or {}).get("internal") or []
    imports_external = (ctx.get("imports") or {}).get("external") or []
    types = ctx.get("types") or []
    witnesses = ctx.get("witnesses") or []
    rc = ctx.get("resourceContext")
    return {
        "provider": rc.get("provider") if isinstance(rc, dict) else "legacy_sibling_scan",
        "relationships_count": len(rels) if isinstance(rels, list) else None,
        "relationships_sample": [
            {
                "name": r.get("name"),
                "direction": r.get("direction"),
                "relation": r.get("relation"),
                "depth": r.get("depth"),
            }
            for r in (rels or [])[:10]
        ],
        "callees_count": len(callees),
        "callees_truncated": ctx.get("calleesTruncated"),
        "callers_count": len(callers),
        "callers_truncated": ctx.get("callersTruncated"),
        "imports_internal_count": len(imports_internal),
        "imports_external_count": len(imports_external),
        "types_count": len(types),
        "witnesses_count": len(witnesses),
        "relationships_truncated": ctx.get("relationshipsTruncated"),
        "truncation_reason": ctx.get("truncationReason"),
    }


def extract_meta_cache(metrics: dict) -> dict | None:
    attr = metrics.get("memoryAttribution") or {}
    for entry in attr.get("caches") or []:
        if entry.get("name") == "graph_meta_blocks":
            return entry
    return None


def run_session(
    ket_bin: Path,
    ws_dir: Path,
    symbol: str,
    include_context: bool,
    samples: int,
    prime_source_symbol: str | None = None,
) -> dict:
    env = os.environ.copy()
    for key in list(env):
        if key.startswith("KET_CACHE_") or key == "KET_WORKSPACE_CACHE_BUDGET_BYTES":
            env.pop(key, None)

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
        first_search, reopen_ms = rpc(proc, 1, "ket_search", query="get", limit=5)
        if not first_search.get("matches"):
            raise RuntimeError(f"Expected matches on reopen search for {ws_dir}")
        first_context_ms = None
        if prime_source_symbol:
            _, first_context_ms = rpc(
                proc, 1500, "ket_read", symbol=prime_source_symbol, includeContext=True
            )
        rss_before = sample_tree_rss(proc.pid)

        cold_payload, cold_ms = rpc(
            proc, 2, "ket_read", symbol=symbol, includeContext=include_context
        )
        if not cold_payload.get("ok"):
            raise RuntimeError(f"ket_read failed for {symbol}: {cold_payload}")

        warm_ms = []
        last_payload = cold_payload
        for i in range(samples):
            last_payload, ms = rpc(
                proc, 3 + i, "ket_read", symbol=symbol, includeContext=include_context
            )
            warm_ms.append(ms)

        rss_after = sample_tree_rss(proc.pid)
        rss_samples.append(rss_after)
        metrics, _ = rpc(proc, 10000, "ket_metrics")

        stop.set()
        thread.join(timeout=5)
        proc.stdin.close()
        rc = proc.wait(timeout=30)
        if rc != 0:
            raise RuntimeError(f"ket serve exited with {rc}: {proc.stderr.read()}")

        peak = max(rss_samples, key=lambda s: s["total_bytes"])
        return {
            "reopen_ms": round(reopen_ms, 3),
            "prime_source_context_ms": round(first_context_ms, 3) if first_context_ms is not None else None,
            "cold_ms": round(cold_ms, 3),
            "warm_samples": len(warm_ms),
            "warm_median_ms": round(statistics.median(warm_ms), 3),
            "warm_p95_ms": percentile(warm_ms, 95),
            "warm_min_ms": round(min(warm_ms), 3),
            "warm_max_ms": round(max(warm_ms), 3),
            "rss_before_mib": round(rss_before["total_bytes"] / (1024 * 1024), 2),
            "rss_after_mib": round(rss_after["total_bytes"] / (1024 * 1024), 2),
            "rss_peak_mib": round(peak["total_bytes"] / (1024 * 1024), 2),
            "rss_peak_main_mib": round(peak["main_bytes"] / (1024 * 1024), 2),
            "context_summary": summarize_context(last_payload) if include_context else None,
            "graph_meta_blocks_cache": extract_meta_cache(metrics),
            "code_bytes": len(last_payload.get("code") or ""),
        }
    finally:
        stop.set()
        thread.join(timeout=5)
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def probe_workspace(
    ket_bin: Path, ws_dir: Path, symbol: str, source_symbol: str | None, samples: int
) -> dict:
    plain = run_session(ket_bin, ws_dir, symbol, include_context=False, samples=samples)
    context_first = run_session(ket_bin, ws_dir, symbol, include_context=True, samples=samples)
    out = {
        "symbol": symbol,
        "plain": plain,
        "context_first": context_first,
    }
    if source_symbol:
        out["context_after_source"] = run_session(
            ket_bin,
            ws_dir,
            symbol,
            include_context=True,
            samples=samples,
            prime_source_symbol=source_symbol,
        )
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--before-bin", type=Path, default=None)
    ap.add_argument("--after-bin", type=Path, required=True)
    ap.add_argument("--rust-ws", type=Path, default=None)
    ap.add_argument("--kibana-ws", type=Path, default=None)
    ap.add_argument(
        "--rust-symbol",
        default="__assets__::.github/ISSUE_TEMPLATE/rustdoc.md",
    )
    ap.add_argument(
        "--kibana-symbol",
        default="__assets__::.agents/skills/accessibility/references/components/button_links.md",
    )
    ap.add_argument(
        "--rust-source-symbol",
        default="compiler__rustc_abi__src__callconv::impl_TyAndLayout",
    )
    ap.add_argument(
        "--kibana-source-symbol",
        default="src__core__packages__application__browser-internal__src__scoped_history::CoreScopedHistory",
    )
    ap.add_argument("--samples", type=int, default=100)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()

    workloads = []
    if args.rust_ws:
        workloads.append(("rust", args.rust_ws.resolve(), args.rust_symbol, args.rust_source_symbol))
    if args.kibana_ws:
        workloads.append(("kibana", args.kibana_ws.resolve(), args.kibana_symbol, args.kibana_source_symbol))
    if not workloads:
        ap.error("Provide at least one of --rust-ws or --kibana-ws")

    binaries = []
    if args.before_bin:
        binaries.append(("before", args.before_bin.resolve()))
    binaries.append(("after", args.after_bin.resolve()))

    bundle = {
        "issue": 379,
        "platform": platform.platform(),
        "machine": platform.machine(),
        "samples": args.samples,
        "targets": {
            "warm_median_ms": 2.0,
            "warm_p95_ms": 5.0,
            "cold_context_ms": 25.0,
        },
        "results": {},
    }

    for label, binary in binaries:
        bundle["results"][label] = {}
        for name, ws_dir, sym, src_sym in workloads:
            print(f"Probing {label} / {name} ({sym}) ...", flush=True)
            bundle["results"][label][name] = probe_workspace(binary, ws_dir, sym, src_sym, args.samples)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(bundle, indent=2) + "\n")

    print("\n| Build | Workload | Mode | Cold (ms) | Warm p50 (ms) | Warm p95 (ms) | Peak RSS (MiB) | Rels / Internal Imports |")
    print("|---|---|---|---:|---:|---:|---:|---|")
    for label, _ in binaries:
        for name, _, _, _ in workloads:
            entry = bundle["results"][label][name]
            for mode in ("plain", "context_after_source", "context_first"):
                if mode not in entry:
                    continue
                m = entry[mode]
                cs = m["context_summary"]
                rel_desc = (
                    "—"
                    if cs is None
                    else f"rels={cs['relationships_count']} callees={cs['callees_count']} callers={cs['callers_count']} int_imp={cs['imports_internal_count']} ({cs['provider']})"
                )
                print(
                    f"| {label} | {name} | {mode} | {m['cold_ms']} | {m['warm_median_ms']} | {m['warm_p95_ms']} | {m['rss_peak_mib']} | {rel_desc} |"
                )


if __name__ == "__main__":
    main()
