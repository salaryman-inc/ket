#!/usr/bin/env python3
"""Manual/nightly static-vs-adaptive shared workspace cache benchmark harness (#381).

Compares KET_WORKSPACE_CACHE_MODE=static against KET_WORKSPACE_CACHE_MODE=adaptive
on top of the #380 partitioned v4 search index across:
  1. Standalone mode (ket serve) at 4MiB, 16MiB, 64MiB, and locked default budgets
  2. Pooled service mode (per-user ket service / multi-repository host under #412/#423)
  3. Pressure mode (tight budgets and multi-workspace concurrent churn)

Samples main process and child language workers separately (Linux PSS + RSS when
available, RSS fallback), verifies exact result parity between static and adaptive
modes, and reports reloads, reload time, evictions, bypasses, borrowed bytes,
pressure levels, and nearest-rank p95 latency.
"""

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


DEFAULT_PROBES = {
    "rust": {
        "file": "compiler/rustc_abi/src/callconv.rs",
        "module": "compiler__rustc_abi__src__callconv",
        "source": "compiler__rustc_abi__src__callconv::impl_TyAndLayout",
        "asset": "__assets__::.github/ISSUE_TEMPLATE/rustdoc.md",
        "large_module": "__assets__",
        "large_module_query": "rustdoc",
        "broad_queries": ["get", "new", "fmt", "len", "parse", "check", "build", "emit"],
    },
    "kibana": {
        "file": "src/core/packages/application/browser-internal/src/scoped_history.ts",
        "module": "src__core__packages__application__browser-internal__src__scoped_history",
        "source": "src__core__packages__application__browser-internal__src__scoped_history::CoreScopedHistory",
        "asset": "__assets__::.agents/skills/accessibility/references/components/button_links.md",
        "large_module": "__assets__",
        "large_module_query": "button_links",
        "broad_queries": ["get", "set", "create", "render", "update", "config", "state", "search"],
    },
}

DEFAULT_BUDGETS = ["4MiB", "16MiB", "64MiB", "default"]


def percentile(values: list[float], p: float):
    if not values:
        return None
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int((p / 100.0) * len(s) + 0.999999) - 1))
    return round(s[idx], 3)


def read_linux_pss_bytes(pid: int) -> int | None:
    smaps = Path(f"/proc/{pid}/smaps_rollup")
    if not smaps.is_file():
        return None
    try:
        for line in smaps.read_text(errors="replace").splitlines():
            if line.startswith("Pss:"):
                parts = line.split()
                if len(parts) >= 2:
                    return int(parts[1]) * 1024
    except OSError:
        return None
    return None


def sample_tree_memory(root_pid: int) -> dict:
    out = subprocess.check_output(["ps", "-axo", "pid=,ppid=,rss=,comm="], text=True)
    rows = [line.split(None, 3) for line in out.splitlines() if line.strip()]
    ids = {str(root_pid)}
    for _ in range(5):
        ids.update(r[0] for r in rows if r[1] in ids)
    main_rss = 0
    main_pss = 0
    pss_available = True
    workers_rss: dict[str, int] = {}
    workers_pss: dict[str, int] = {}
    for r in rows:
        if r[0] not in ids:
            continue
        pid = int(r[0])
        rss_bytes = int(r[2]) * 1024
        comm = os.path.basename(r[3].strip())
        pss = read_linux_pss_bytes(pid)
        if pss is None:
            pss_available = False
        if comm in ("ket", "ket-daemon"):
            main_rss += rss_bytes
            if pss is not None:
                main_pss += pss
        else:
            workers_rss[comm] = workers_rss.get(comm, 0) + rss_bytes
            if pss is not None:
                workers_pss[comm] = workers_pss.get(comm, 0) + pss
    total_rss = main_rss + sum(workers_rss.values())
    total_pss = (main_pss + sum(workers_pss.values())) if pss_available else None
    return {
        "main_rss_bytes": main_rss,
        "workers_rss_bytes": workers_rss,
        "total_rss_bytes": total_rss,
        "main_pss_bytes": main_pss if pss_available else None,
        "workers_pss_bytes": workers_pss if pss_available else None,
        "total_pss_bytes": total_pss,
    }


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


def summarize_attribution(metrics: dict) -> dict:
    attr = metrics.get("memoryAttribution") or {}
    caches = {}
    for c in attr.get("caches") or []:
        caches[c["name"]] = {
            "budgetBytes": c.get("budgetBytes", 0),
            "baselineBudgetBytes": c.get("baselineBudgetBytes", 0),
            "borrowedBytes": c.get("borrowedBytes", 0),
            "lentBytes": c.get("lentBytes", 0),
            "residentBytes": c.get("residentBytes", 0),
            "pinnedBytes": c.get("pinnedResidentBytes", 0) + c.get("pinnedEvictedBytes", 0),
            "inFlightReservedBytes": c.get("inFlightReservedBytes", 0),
            "hits": c.get("hits", 0),
            "misses": c.get("misses", 0),
            "evictions": c.get("evictions", 0),
            "reclaimEvictions": c.get("reclaimEvictions", 0),
            "oversizedBypasses": c.get("oversizedBypasses", 0),
            "pressureBypasses": c.get("pressureBypasses", 0),
            "backpressureEvents": c.get("backpressureEvents", 0),
            "reloads": c.get("reloads", 0),
            "reloadUsSum": c.get("reloadUsSum", 0),
            "pressureScore": round(float(c.get("pressureScore", 0.0)), 4),
            "pressureLevel": c.get("pressureLevel", "normal"),
        }
    return {
        "cachePool": attr.get("cachePool") or {},
        "totalBaselineBytes": (attr.get("baseline") or {}).get("totalBaselineBytes", 0),
        "totalCacheBudgetBytes": attr.get("totalCacheBudgetBytes", 0),
        "totalCacheResidentBytes": attr.get("totalCacheResidentBytes", 0),
        "totalCacheEffectiveLiveBytes": attr.get("totalCacheEffectiveLiveBytes", 0),
        "totalAttributedLiveBytes": attr.get("totalAttributedLiveBytes", 0),
        "totalHits": attr.get("totalHits", 0),
        "totalMisses": attr.get("totalMisses", 0),
        "totalEvictions": attr.get("totalEvictions", 0),
        "totalReloads": attr.get("totalReloads", 0),
        "totalReloadBytes": attr.get("totalReloadBytes", 0),
        "totalReloadUs": attr.get("totalReloadUs", 0),
        "totalOversizedBypasses": attr.get("totalOversizedBypasses", 0),
        "totalPressureBypasses": attr.get("totalPressureBypasses", 0),
        "totalBackpressureEvents": attr.get("totalBackpressureEvents", 0),
        "caches": caches,
    }


def parity_signature(payload: dict) -> dict:
    if "matches" in payload:
        return {
            "totalMatching": payload.get("totalMatching"),
            "filtered": payload.get("filtered"),
            "symbols": [m.get("symbol") for m in payload.get("matches", [])],
        }
    return {
        "ok": payload.get("ok"),
        "symbol": payload.get("symbol"),
        "nodeId": payload.get("nodeId"),
        "codeLen": len(payload.get("code", "")),
    }


def run_standalone_workload(
    ket_bin: Path,
    ws_dir: Path,
    store_dir: Path | None,
    probe: dict,
    budget_label: str,
    mode: str,
    samples: int,
    read_samples: int,
) -> dict:
    env = os.environ.copy()
    env.pop("KET_WORKSPACE_CACHE_BUDGET_BYTES", None)
    for k in list(env.keys()):
        if k.startswith("KET_CACHE_"):
            env.pop(k, None)
    env["KET_WORKSPACE_CACHE_MODE"] = mode
    if budget_label != "default":
        env["KET_WORKSPACE_CACHE_BUDGET_BYTES"] = budget_label

    cmd = [str(ket_bin), "serve", str(ws_dir.resolve()), "--profile", "full"]
    if store_dir is not None:
        cmd.extend(["--store", str(store_dir.resolve())])

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    peak_rss = 0
    peak_pss = 0
    stop_sampler = threading.Event()

    def sampler():
        nonlocal peak_rss, peak_pss
        while not stop_sampler.is_set():
            try:
                m = sample_tree_memory(proc.pid)
                peak_rss = max(peak_rss, m["total_rss_bytes"])
                if m["total_pss_bytes"] is not None:
                    peak_pss = max(peak_pss, m["total_pss_bytes"])
            except Exception:
                pass
            time.sleep(0.05)

    t = threading.Thread(target=sampler, daemon=True)
    t.start()
    try:
        req_id = 1
        rpc(proc, req_id, "ket_status")
        req_id += 1
        before_mem = sample_tree_memory(proc.pid)

        signatures = {}

        # 1. Skewed large-module selective search (hammers search_doc_blocks)
        lm_cold_res, lm_cold_ms = rpc(
            proc,
            req_id,
            "ket_search",
            query=probe["large_module_query"],
            module=probe["large_module"],
            limit=5,
        )
        req_id += 1
        signatures["large_module_selective"] = parity_signature(lm_cold_res)
        lm_warm = []
        for _ in range(samples):
            res, ms = rpc(
                proc,
                req_id,
                "ket_search",
                query=probe["large_module_query"],
                module=probe["large_module"],
                limit=5,
            )
            req_id += 1
            lm_warm.append(ms)
        after_lm_metrics, _ = rpc(proc, req_id, "ket_metrics")
        req_id += 1

        # 2. Exact file-filtered search (verifies #380 partitioned path stays fast)
        fe_cold_res, fe_cold_ms = rpc(
            proc, req_id, "ket_search", query="get", file=probe["file"], limit=5
        )
        req_id += 1
        signatures["file_exact"] = parity_signature(fe_cold_res)
        fe_warm = []
        for _ in range(samples):
            _, ms = rpc(
                proc, req_id, "ket_search", query="get", file=probe["file"], limit=5
            )
            req_id += 1
            fe_warm.append(ms)

        # 3. Phase change: broad symbol reads + contextual reads (graph_nodes + graph_meta_blocks)
        candidate_symbols = []
        for q in probe["broad_queries"]:
            sr, _ = rpc(proc, req_id, "ket_search", query=q, limit=10)
            req_id += 1
            for match in sr.get("matches", []):
                sym = match.get("symbol")
                if sym and sym not in candidate_symbols:
                    candidate_symbols.append(sym)
        if probe.get("source") and probe["source"] not in candidate_symbols:
            candidate_symbols.insert(0, probe["source"])
        candidate_symbols = candidate_symbols[:24]

        read_warm = []
        ctx_warm = []
        for r_idx in range(read_samples):
            sym = candidate_symbols[r_idx % len(candidate_symbols)]
            res_r, ms_r = rpc(proc, req_id, "ket_read", symbol=sym, includeContext=False)
            req_id += 1
            if r_idx == 0:
                signatures["first_read"] = parity_signature(res_r)
            read_warm.append(ms_r)
            if r_idx < min(12, len(candidate_symbols)):
                res_c, ms_c = rpc(proc, req_id, "ket_read", symbol=sym, includeContext=True)
                req_id += 1
                if r_idx == 0:
                    signatures["first_context"] = parity_signature(res_c)
                ctx_warm.append(ms_c)

        final_metrics, _ = rpc(proc, req_id, "ket_metrics")
        after_mem = sample_tree_memory(proc.pid)
        peak_rss = max(peak_rss, after_mem["total_rss_bytes"])
        if after_mem["total_pss_bytes"] is not None:
            peak_pss = max(peak_pss, after_mem["total_pss_bytes"])

        proc.stdin.close()
        proc.wait(timeout=30)
        return {
            "mode": mode,
            "budget": budget_label,
            "samples": samples,
            "read_samples": read_samples,
            "large_module_selective": {
                "cold_ms": round(lm_cold_ms, 3),
                "warm_p50_ms": round(statistics.median(lm_warm), 3),
                "warm_p95_ms": percentile(lm_warm, 95),
                "after_phase_attribution": summarize_attribution(after_lm_metrics),
            },
            "file_exact": {
                "cold_ms": round(fe_cold_ms, 3),
                "warm_p50_ms": round(statistics.median(fe_warm), 3),
                "warm_p95_ms": percentile(fe_warm, 95),
            },
            "phase_change_reads": {
                "plain_p50_ms": round(statistics.median(read_warm), 3),
                "plain_p95_ms": percentile(read_warm, 95),
                "context_p50_ms": round(statistics.median(ctx_warm), 3) if ctx_warm else None,
                "context_p95_ms": percentile(ctx_warm, 95) if ctx_warm else None,
            },
            "memory": {
                "before_rss_mib": round(before_mem["total_rss_bytes"] / (1024 * 1024), 2),
                "after_rss_mib": round(after_mem["total_rss_bytes"] / (1024 * 1024), 2),
                "peak_rss_mib": round(peak_rss / (1024 * 1024), 2),
                "peak_pss_mib": round(peak_pss / (1024 * 1024), 2) if peak_pss > 0 else None,
                "workers_rss_bytes": after_mem["workers_rss_bytes"],
            },
            "final_attribution": summarize_attribution(final_metrics),
            "signatures": signatures,
        }
    except Exception:
        proc.kill()
        proc.wait()
        raise
    finally:
        stop_sampler.set()
        t.join(timeout=2.0)


def compare_static_vs_adaptive(static_run: dict, adaptive_run: dict) -> dict:
    parity_mismatches = []
    for k, sv in static_run.get("signatures", {}).items():
        av = adaptive_run.get("signatures", {}).get(k)
        if sv != av:
            parity_mismatches.append({"probe": k, "static": sv, "adaptive": av})

    s_lm = static_run["large_module_selective"]
    a_lm = adaptive_run["large_module_selective"]
    s_attr = static_run["final_attribution"]
    a_attr = adaptive_run["final_attribution"]

    def pct_delta(after_val: float, before_val: float):
        if before_val == 0:
            return 0.0 if after_val == 0 else None
        return round(((after_val - before_val) / before_val) * 100.0, 2)

    return {
        "parity_ok": len(parity_mismatches) == 0,
        "parity_mismatches": parity_mismatches,
        "large_module_warm_p50_ms": {
            "static": s_lm["warm_p50_ms"],
            "adaptive": a_lm["warm_p50_ms"],
            "delta_pct": pct_delta(a_lm["warm_p50_ms"], s_lm["warm_p50_ms"]),
        },
        "large_module_warm_p95_ms": {
            "static": s_lm["warm_p95_ms"],
            "adaptive": a_lm["warm_p95_ms"],
            "delta_pct": pct_delta(a_lm["warm_p95_ms"], s_lm["warm_p95_ms"]),
        },
        "total_reloads": {
            "static": s_attr["totalReloads"],
            "adaptive": a_attr["totalReloads"],
            "delta_pct": pct_delta(a_attr["totalReloads"], s_attr["totalReloads"]),
        },
        "total_reload_us": {
            "static": s_attr["totalReloadUs"],
            "adaptive": a_attr["totalReloadUs"],
            "delta_pct": pct_delta(a_attr["totalReloadUs"], s_attr["totalReloadUs"]),
        },
        "peak_rss_mib": {
            "static": static_run["memory"]["peak_rss_mib"],
            "adaptive": adaptive_run["memory"]["peak_rss_mib"],
            "delta_pct": pct_delta(
                adaptive_run["memory"]["peak_rss_mib"],
                static_run["memory"]["peak_rss_mib"],
            ),
        },
        "adaptive_borrowed_bytes": (a_attr.get("cachePool") or {}).get("totalBorrowedBytes", 0),
        "adaptive_borrow_grants": (a_attr.get("cachePool") or {}).get("totalBorrowGrants", 0),
    }


def mint_bench_agent_cert(
    ket_bin: Path,
    repo: dict,
    out_dir: Path,
    actor_id: str,
) -> tuple[Path, Path]:
    embed_env = os.environ.copy()
    embed_env["KET_SERVICE_MODE"] = "embedded"
    store_path = str(repo["store"].resolve())
    key_path = out_dir / f"{repo['name']}-{actor_id}.key.json"
    pub_path = out_dir / f"{repo['name']}-{actor_id}.pub.json"
    cert_path = out_dir / f"{repo['name']}-{actor_id}.cert.json"

    subprocess.run(
        [
            str(ket_bin),
            "actor",
            "--store",
            store_path,
            "keygen",
            actor_id,
            "--key",
            str(key_path),
            "--public-out",
            str(pub_path),
        ],
        env=embed_env,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    subprocess.run(
        [
            str(ket_bin),
            "actor",
            "--store",
            store_path,
            "add",
            actor_id,
            "--role",
            "agent",
            "--public-key",
            str(pub_path),
        ],
        env=embed_env,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    subprocess.run(
        [
            str(ket_bin),
            "cert",
            "--store",
            store_path,
            "issue",
            actor_id,
            "--public-key",
            str(pub_path),
            "--out",
            str(cert_path),
            "--ttl",
            "3600",
        ],
        env=embed_env,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    return cert_path, key_path


def run_pooled_service_comparison(
    ket_bin: Path,
    repos: list[dict],
    aggregate_cache_label: str,
    per_ws_budget_label: str,
    mode: str,
    samples: int,
) -> dict:
    with tempfile.TemporaryDirectory(prefix="ket-381-service-", dir="/var/tmp" if Path("/var/tmp").is_dir() else None) as state_dir:
        certs_dir = Path(state_dir) / "bench-certs"
        certs_dir.mkdir(parents=True, exist_ok=True)
        actor_id = f"bench-381-{mode}-{os.getpid()}-{int(time.time() * 1000) % 100000}"
        creds_by_repo: dict[str, tuple[Path, Path]] = {}
        for r in repos:
            creds_by_repo[r["name"]] = mint_bench_agent_cert(
                ket_bin, r, certs_dir, actor_id
            )

        env = os.environ.copy()
        env.pop("KET_WORKSPACE_CACHE_BUDGET_BYTES", None)
        for k in list(env.keys()):
            if k.startswith("KET_CACHE_"):
                env.pop(k, None)
        env["KET_WORKSPACE_CACHE_MODE"] = mode
        env["KET_SERVICE_STATE_DIR"] = state_dir
        env["KET_SERVICE_MODE"] = "service"
        env["KET_SERVICE_AGGREGATE_CACHE_BYTES"] = aggregate_cache_label
        if per_ws_budget_label != "default":
            env["KET_WORKSPACE_CACHE_BUDGET_BYTES"] = per_ws_budget_label

        cmd = [
            str(ket_bin),
            "service",
            "start",
            "--foreground",
            "--state-dir",
            state_dir,
            "--port",
            "0",
            "--workspace-unload-secs",
            "300",
        ]
        svc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        peak_rss = 0
        peak_pss = 0
        stop_flag = threading.Event()
        clients = []

        def sampler():
            nonlocal peak_rss, peak_pss
            while not stop_flag.is_set():
                try:
                    m = sample_tree_memory(svc.pid)
                    peak_rss = max(peak_rss, m["total_rss_bytes"])
                    if m["total_pss_bytes"] is not None:
                        peak_pss = max(peak_pss, m["total_pss_bytes"])
                except Exception:
                    pass
                time.sleep(0.05)

        t = threading.Thread(target=sampler, daemon=True)
        t.start()
        try:
            service_json = Path(state_dir) / "service.json"
            control_json = Path(state_dir) / "control.json"
            deadline = time.time() + 20.0
            while (not service_json.is_file() or not control_json.is_file()) and time.time() < deadline:
                if svc.poll() is not None:
                    raise RuntimeError(
                        f"ket service exited early: {svc.stderr.read() if svc.stderr else ''}"
                    )
                time.sleep(0.05)
            if not service_json.is_file():
                raise RuntimeError("Timed out waiting for ket service.json")

            for r in repos:
                cert_path, key_path = creds_by_repo[r["name"]]
                serve_cmd = [
                    str(ket_bin),
                    "serve",
                    str(r["src"].resolve()),
                    "--profile",
                    "full",
                    "--backend",
                    "service",
                    "--cert",
                    str(cert_path),
                    "--key",
                    str(key_path),
                ]
                if r["store"].resolve() != r["src"].resolve():
                    serve_cmd.extend(["--store", str(r["store"].resolve())])
                cproc = subprocess.Popen(
                    serve_cmd,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    env=env,
                )
                clients.append((r, cproc))
                init_msg = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": {},
                            "clientInfo": {"name": "ket-381-pooled", "version": "1.0"},
                        },
                    }
                )
                cproc.stdin.write(init_msg + "\n")
                cproc.stdin.flush()
                init_line = cproc.stdout.readline()
                if not init_line:
                    raise RuntimeError(
                        f"EOF initializing service MCP client for {r['name']}: "
                        f"{cproc.stderr.read() if cproc.stderr else ''}"
                    )

            latencies_by_repo: dict[str, list[float]] = {r["name"]: [] for r in repos}
            signatures_by_repo: dict[str, dict] = {}
            req_id = 10
            for idx in range(samples + 1):
                for r, cproc in clients:
                    res, elapsed_ms = rpc(
                        cproc,
                        req_id,
                        "ket_search",
                        query=r["probe"]["large_module_query"],
                        module=r["probe"]["large_module"],
                        limit=5,
                    )
                    req_id += 1
                    if idx == 0:
                        signatures_by_repo[r["name"]] = parity_signature(res)
                    else:
                        latencies_by_repo[r["name"]].append(elapsed_ms)

            per_repo_attribution = {}
            for r, cproc in clients:
                metrics, _ = rpc(cproc, req_id, "ket_metrics")
                req_id += 1
                per_repo_attribution[r["name"]] = summarize_attribution(metrics)

            status_out = subprocess.check_output(
                [str(ket_bin), "service", "status", "--state-dir", state_dir, "--json"],
                env=env,
                text=True,
            )
            status_json = json.loads(status_out)
            end_mem = sample_tree_memory(svc.pid)
            peak_rss = max(peak_rss, end_mem["total_rss_bytes"])
            if end_mem["total_pss_bytes"] is not None:
                peak_pss = max(peak_pss, end_mem["total_pss_bytes"])
            return {
                "mode": mode,
                "aggregate_cache_cap": aggregate_cache_label,
                "per_workspace_budget": per_ws_budget_label,
                "samples": samples,
                "latencies_ms": {
                    name: {
                        "p50_ms": round(statistics.median(vals), 3),
                        "p95_ms": percentile(vals, 95),
                    }
                    for name, vals in latencies_by_repo.items()
                },
                "memory": {
                    "end_rss_mib": round(end_mem["total_rss_bytes"] / (1024 * 1024), 2),
                    "peak_rss_mib": round(peak_rss / (1024 * 1024), 2),
                    "peak_pss_mib": round(peak_pss / (1024 * 1024), 2) if peak_pss > 0 else None,
                    "workers_rss_bytes": end_mem["workers_rss_bytes"],
                },
                "per_repo_attribution": per_repo_attribution,
                "signatures": signatures_by_repo,
                "service_status": status_json,
            }
        finally:
            stop_flag.set()
            t.join(timeout=2.0)
            for _, cproc in clients:
                try:
                    if cproc.stdin and not cproc.stdin.closed:
                        cproc.stdin.close()
                    cproc.wait(timeout=5)
                except Exception:
                    cproc.kill()
                    cproc.wait()
            subprocess.run(
                [str(ket_bin), "service", "stop", "--state-dir", state_dir],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
            )
            try:
                svc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                svc.kill()
                svc.wait()


def summarize_repeats(runs: list[dict]) -> dict:
    p50s = [r["large_module_selective"]["warm_p50_ms"] for r in runs]
    p95s = [r["large_module_selective"]["warm_p95_ms"] for r in runs]
    fe_p50s = [r["file_exact"]["warm_p50_ms"] for r in runs]
    fe_p95s = [r["file_exact"]["warm_p95_ms"] for r in runs]
    peak_rss = [r["memory"]["peak_rss_mib"] for r in runs]
    peak_pss = [
        r["memory"]["peak_pss_mib"]
        for r in runs
        if r["memory"].get("peak_pss_mib") is not None
    ]
    reloads = [r["final_attribution"]["totalReloads"] for r in runs]
    reload_us = [r["final_attribution"]["totalReloadUs"] for r in runs]
    return {
        "count": len(runs),
        "large_module_warm_p50_ms": {
            "median": round(statistics.median(p50s), 3),
            "min": round(min(p50s), 3),
            "max": round(max(p50s), 3),
            "values": p50s,
        },
        "large_module_warm_p95_ms": {
            "median": round(statistics.median(p95s), 3),
            "min": round(min(p95s), 3),
            "max": round(max(p95s), 3),
            "values": p95s,
        },
        "file_exact_warm_p50_ms": {
            "median": round(statistics.median(fe_p50s), 3),
            "min": round(min(fe_p50s), 3),
            "max": round(max(fe_p50s), 3),
        },
        "file_exact_warm_p95_ms": {
            "median": round(statistics.median(fe_p95s), 3),
            "min": round(min(fe_p95s), 3),
            "max": round(max(fe_p95s), 3),
        },
        "peak_rss_mib": {
            "median": round(statistics.median(peak_rss), 2),
            "min": round(min(peak_rss), 2),
            "max": round(max(peak_rss), 2),
            "values": peak_rss,
        },
        "peak_pss_mib": (
            {
                "median": round(statistics.median(peak_pss), 2),
                "min": round(min(peak_pss), 2),
                "max": round(max(peak_pss), 2),
                "values": peak_pss,
            }
            if peak_pss
            else None
        ),
        "total_reloads": {
            "median": int(round(statistics.median(reloads))),
            "min": min(reloads),
            "max": max(reloads),
        },
        "total_reload_us": {
            "median": int(round(statistics.median(reload_us))),
            "min": min(reload_us),
            "max": max(reload_us),
        },
    }


def main():
    ap = argparse.ArgumentParser(description="Static vs Adaptive Workspace Cache Benchmark (#381)")
    ap.add_argument("--ket-bin", required=True, type=Path)
    ap.add_argument("--rust-src", type=Path)
    ap.add_argument("--rust-store", type=Path)
    ap.add_argument("--kibana-src", type=Path)
    ap.add_argument("--kibana-store", type=Path)
    ap.add_argument("--budgets", default=",".join(DEFAULT_BUDGETS))
    ap.add_argument("--samples", type=int, default=30)
    ap.add_argument("--read-samples", type=int, default=24)
    ap.add_argument("--repeats", type=int, default=1)
    ap.add_argument("--pooled-aggregate-caps", default=None)
    ap.add_argument("--pooled-samples", type=int, default=20)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()

    budgets = [b.strip() for b in args.budgets.split(",") if b.strip()]
    repeats = max(1, args.repeats)
    targets = []
    if args.rust_src:
        targets.append(
            {
                "name": "rust",
                "src": args.rust_src,
                "store": args.rust_store or args.rust_src,
                "probe": DEFAULT_PROBES["rust"],
            }
        )
    if args.kibana_src:
        targets.append(
            {
                "name": "kibana",
                "src": args.kibana_src,
                "store": args.kibana_store or args.kibana_src,
                "probe": DEFAULT_PROBES["kibana"],
            }
        )
    if not targets:
        ap.error("Provide at least one of --rust-src or --kibana-src")

    report = {
        "schemaVersion": 1,
        "issue": 381,
        "host": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "cpu_count": os.cpu_count(),
            "python": sys.version.split()[0],
        },
        "ket_bin": str(args.ket_bin.resolve()),
        "budgets": budgets,
        "repeats": repeats,
        "standalone": {},
        "pooled": {},
    }

    for t in targets:
        name = t["name"]
        report["standalone"][name] = {}
        for b in budgets:
            static_runs = []
            adaptive_runs = []
            for rep in range(repeats):
                order = ("static", "adaptive") if rep % 2 == 0 else ("adaptive", "static")
                for mode in order:
                    res = run_standalone_workload(
                        args.ket_bin,
                        t["src"],
                        t["store"] if t["store"] != t["src"] else None,
                        t["probe"],
                        b,
                        mode,
                        args.samples,
                        args.read_samples,
                    )
                    if mode == "static":
                        static_runs.append(res)
                    else:
                        adaptive_runs.append(res)
            static_res = sorted(
                static_runs, key=lambda r: r["large_module_selective"]["warm_p50_ms"]
            )[len(static_runs) // 2]
            adaptive_res = sorted(
                adaptive_runs, key=lambda r: r["large_module_selective"]["warm_p50_ms"]
            )[len(adaptive_runs) // 2]
            entry = {
                "static": static_res,
                "adaptive": adaptive_res,
                "comparison": compare_static_vs_adaptive(static_res, adaptive_res),
            }
            if repeats > 1:
                entry["repeats"] = {
                    "static": summarize_repeats(static_runs),
                    "adaptive": summarize_repeats(adaptive_runs),
                    "all_parity_ok": all(
                        compare_static_vs_adaptive(s_r, a_r)["parity_ok"]
                        for s_r, a_r in zip(static_runs, adaptive_runs)
                    ),
                }
            report["standalone"][name][b] = entry

    if args.pooled_aggregate_caps and len(targets) >= 1:
        caps = [c.strip() for c in args.pooled_aggregate_caps.split(",") if c.strip()]
        for cap in caps:
            report["pooled"][cap] = {}
            for mode in ("static", "adaptive"):
                report["pooled"][cap][mode] = run_pooled_service_comparison(
                    args.ket_bin,
                    targets,
                    cap,
                    "default",
                    mode,
                    args.pooled_samples,
                )

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n")
    print(f"Wrote #381 benchmark report to {args.out}")


if __name__ == "__main__":
    main()
