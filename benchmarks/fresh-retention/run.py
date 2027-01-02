#!/usr/bin/env python3
"""Manual/nightly benchmark harness for Issue #378:
Release fresh ingestion memory in foreground MCP and persistent workspace hosts.

Copies read-only source fixtures into disposable disk-backed scratch directories
(never mutating fixture sources and avoiding tight /tmp quotas when --scratch-dir
is placed on disk), then measures:
  1. Fresh foreground MCP (`ket serve <dir> --profile full|agent`) through first search,
     100 warm searches, plain + contextual reads, and 15 s idle retention.
  2. Reopened foreground MCP against the published `.ket` store.
  3. Standalone CLI natural exit (`ket ingest <dir>`) verifying zero post-exit residue.

Reports process-tree peak RSS separately from 15 s idle RSS, Linux PSS/Private_Dirty/
Anonymous footprint (`/proc/<pid>/smaps_rollup` and `/proc/<pid>/status`), live
attributed allocations (`memoryAttribution`), and startup/search latency.
"""

import argparse
import json
import os
import shutil
import statistics
import subprocess as sp
import threading
import time
from pathlib import Path

DEFAULT_FIXTURES = {
    "rust": {
        "file": "compiler/rustc_abi/src/callconv.rs",
        "source": "compiler__rustc_abi__src__callconv::impl_TyAndLayout",
    },
    "kibana": {
        "file": "src/core/packages/application/browser-internal/src/scoped_history.ts",
        "source": "src__core__packages__application__browser-internal__src__scoped_history::CoreScopedHistory",
    },
}


def read_proc_linux(pid: int) -> dict:
    info = {}
    status_path = Path(f"/proc/{pid}/status")
    if status_path.exists():
        try:
            for line in status_path.read_text().splitlines():
                for key in ("VmRSS", "VmHWM", "VmData", "VmSize", "RssAnon", "RssFile", "RssShmem", "Threads"):
                    if line.startswith(key + ":"):
                        parts = line.split()
                        val = int(parts[1])
                        if len(parts) >= 3 and parts[2].lower() == "kb":
                            val *= 1024
                        info[key] = val
        except OSError:
            pass
    smaps_path = Path(f"/proc/{pid}/smaps_rollup")
    if smaps_path.exists():
        try:
            for line in smaps_path.read_text().splitlines():
                for key in ("Rss", "Pss", "Pss_Anon", "Private_Dirty", "Private_Clean", "Anonymous", "LazyFree"):
                    if line.startswith(key + ":"):
                        parts = line.split()
                        val = int(parts[1])
                        if len(parts) >= 3 and parts[2].lower() == "kb":
                            val *= 1024
                        info["smaps_" + key] = val
        except OSError:
            pass
    return info


def sample_tree(root_pid: int) -> dict:
    out = sp.check_output(["ps", "-axo", "pid=,ppid=,rss=,comm="], text=True)
    rows = [line.split(None, 3) for line in out.splitlines() if line.strip()]
    root = str(root_pid)
    alive = any(r[0] == root for r in rows)
    if not alive:
        return {
            "alive": False,
            "main_rss_bytes": 0,
            "child_ket_rss_bytes": 0,
            "workers_rss_bytes": {},
            "total_rss_bytes": 0,
            "descendant_pids": [],
            "main_proc": {},
        }
    ids = {root}
    for _ in range(6):
        ids.update(r[0] for r in rows if r[1] in ids)
    main_rss = 0
    child_ket_rss = 0
    workers = {}
    desc = []
    for r in rows:
        if r[0] in ids:
            pid = int(r[0])
            rss = int(r[2]) * 1024
            comm = os.path.basename(r[3].strip())
            if r[0] == root:
                main_rss = rss
            else:
                desc.append({"pid": pid, "comm": comm, "rss_bytes": rss})
                if comm == "ket":
                    child_ket_rss += rss
                else:
                    workers[comm] = workers.get(comm, 0) + rss
    total = main_rss + child_ket_rss + sum(workers.values())
    return {
        "alive": True,
        "main_rss_bytes": main_rss,
        "child_ket_rss_bytes": child_ket_rss,
        "workers_rss_bytes": workers,
        "total_rss_bytes": total,
        "descendant_pids": desc,
        "main_proc": read_proc_linux(root_pid),
    }


def mib(b: int) -> float:
    return round(b / (1024 * 1024), 2)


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
        stderr = proc.stderr.read() if proc.stderr else ""
        raise RuntimeError(f"EOF waiting for {tool}; stderr={stderr[:1000]}")
    resp = json.loads(line)
    if "error" in resp:
        raise RuntimeError(f"RPC error for {tool}: {resp['error']}")
    res = resp["result"]
    if res.get("isError"):
        raise RuntimeError(f"Tool error for {tool}: {res}")
    return json.loads(res["content"][0]["text"]), elapsed_ms


def run_serve_session(binary: Path, root: Path, fixture: dict, fresh: bool, profile: str, idle_secs: float, env: dict):
    stop = threading.Event()
    samples = []
    start = time.perf_counter()
    proc = sp.Popen(
        [str(binary), "serve", str(root), "--profile", profile],
        stdin=sp.PIPE,
        stdout=sp.PIPE,
        stderr=sp.PIPE,
        text=True,
        env=env,
    )

    def monitor():
        while not stop.is_set():
            try:
                samples.append(sample_tree(proc.pid))
            except Exception:
                return
            stop.wait(0.1)

    thread = threading.Thread(target=monitor, daemon=True)
    thread.start()
    try:
        first, _ = rpc(proc, 1, "ket_search", query="get", limit=5)
        first_search_ms = round((time.perf_counter() - start) * 1000.0, 2)
        if not first.get("matches"):
            raise RuntimeError("No search matches returned")

        if fresh:
            stop.set()
            thread.join(timeout=5.0)
            samples.append(sample_tree(proc.pid))

        warm_search_ms = []
        for i in range(100):
            _, ms = rpc(proc, 2 + i, "ket_search", query="get", limit=5)
            warm_search_ms.append(ms)

        filtered_res, _ = rpc(proc, 200, "ket_search", query="get", limit=5, file=fixture["file"])
        if not filtered_res.get("matches"):
            raise RuntimeError("Empty filtered search")

        _, plain_ms = rpc(proc, 201, "ket_read", symbol=fixture["source"], includeContext=False)
        _, ctx_ms = rpc(proc, 202, "ket_read", symbol=fixture["source"], includeContext=True)

        metrics_attr = None
        if profile == "full":
            m, _ = rpc(proc, 203, "ket_metrics")
            metrics_attr = m.get("memoryAttribution")

        if not fresh:
            stop.set()
            thread.join(timeout=5.0)
            samples.append(sample_tree(proc.pid))

        after_workload = sample_tree(proc.pid)
        time.sleep(idle_secs)
        idle15 = sample_tree(proc.pid)

        metrics_attr_after = None
        if profile == "full":
            m2, _ = rpc(proc, 205, "ket_metrics")
            metrics_attr_after = m2.get("memoryAttribution")

        proc.stdin.close()
        rc = proc.wait(timeout=30)
        stderr_out = proc.stderr.read()
        if rc != 0:
            raise RuntimeError(f"ket serve exited with rc={rc}; stderr={stderr_out[:1000]}")
        after_exit = sample_tree(proc.pid)

        peak_total = max(samples, key=lambda s: s["total_rss_bytes"])
        peak_main = max(s["main_rss_bytes"] for s in samples)
        peak_child_ket = max(s["child_ket_rss_bytes"] for s in samples)
        peak_workers = max(sum(s["workers_rss_bytes"].values()) for s in samples)

        return {
            "mode": "fresh" if fresh else "reopen",
            "profile": profile,
            "first_search_ms": first_search_ms,
            "warm_search_p50_ms": round(statistics.median(warm_search_ms), 3),
            "warm_search_p95_ms": percentile(warm_search_ms, 95),
            "plain_read_ms": round(plain_ms, 3),
            "context_read_ms": round(ctx_ms, 3),
            "peak": {
                "samples": len(samples),
                "tree_total_rss_mib": mib(peak_total["total_rss_bytes"]),
                "tree_total_breakdown": {
                    "main_mib": mib(peak_total["main_rss_bytes"]),
                    "child_ket_mib": mib(peak_total["child_ket_rss_bytes"]),
                    "workers_mib": {k: mib(v) for k, v in peak_total["workers_rss_bytes"].items()},
                },
                "max_main_rss_mib": mib(peak_main),
                "max_child_ket_rss_mib": mib(peak_child_ket),
                "max_workers_rss_mib": mib(peak_workers),
            },
            "after_workload": {
                "total_rss_mib": mib(after_workload["total_rss_bytes"]),
                "main_rss_mib": mib(after_workload["main_rss_bytes"]),
                "descendants": after_workload["descendant_pids"],
                "proc_mib": {k: mib(v) for k, v in after_workload["main_proc"].items() if k != "Threads"},
                "threads": after_workload["main_proc"].get("Threads"),
            },
            "idle15": {
                "total_rss_mib": mib(idle15["total_rss_bytes"]),
                "main_rss_mib": mib(idle15["main_rss_bytes"]),
                "descendants": idle15["descendant_pids"],
                "proc_mib": {k: mib(v) for k, v in idle15["main_proc"].items() if k != "Threads"},
                "threads": idle15["main_proc"].get("Threads"),
            },
            "after_exit_alive": after_exit["alive"],
            "memory_attribution_active_mib": (
                mib(metrics_attr["totalAttributedLiveBytes"]) if metrics_attr else None
            ),
            "memory_attribution_idle_mib": (
                mib(metrics_attr_after["totalAttributedLiveBytes"]) if metrics_attr_after else None
            ),
            "stderr_tail": stderr_out[-500:] if stderr_out else "",
        }
    finally:
        stop.set()
        thread.join(timeout=2.0)
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def run_standalone_exit_check(binary: Path, root: Path, env: dict):
    t0 = time.perf_counter()
    proc = sp.Popen(
        [str(binary), "ingest", str(root)],
        stdout=sp.PIPE,
        stderr=sp.PIPE,
        text=True,
        env=env,
    )
    peak = 0
    while proc.poll() is None:
        s = sample_tree(proc.pid)
        peak = max(peak, s["total_rss_bytes"])
        time.sleep(0.1)
    stdout, stderr = proc.communicate()
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    after = sample_tree(proc.pid)
    return {
        "rc": proc.returncode,
        "elapsed_ms": elapsed_ms,
        "peak_tree_rss_mib": mib(peak),
        "post_exit_alive": after["alive"],
        "post_exit_rss_mib": mib(after["total_rss_bytes"]),
        "stdout_summary": [l for l in stdout.splitlines() if "nodesExtracted" in l or "filesIngested" in l],
        "stderr_tail": stderr[-300:] if stderr else "",
    }


def main():
    ap = argparse.ArgumentParser(description="Manual/nightly fresh vs reopened MCP retention benchmark (#378)")
    ap.add_argument("--binary", type=Path, required=True)
    ap.add_argument("--scratch-dir", type=Path, required=True)
    ap.add_argument("--rust-src", type=Path)
    ap.add_argument("--kibana-src", type=Path)
    ap.add_argument("--profile", choices=["full", "agent"], default="full")
    ap.add_argument("--idle-secs", type=float, default=15.0)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--extra-env", action="append", default=[])
    args = ap.parse_args()

    sources = {}
    if args.rust_src:
        sources["rust"] = args.rust_src.resolve()
    if args.kibana_src:
        sources["kibana"] = args.kibana_src.resolve()
    if not sources:
        ap.error("Provide at least one of --rust-src or --kibana-src")

    binary = args.binary.resolve()
    scratch_root = args.scratch_dir.resolve()
    scratch_root.mkdir(parents=True, exist_ok=True)
    tmp_dir = scratch_root / "tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["TMPDIR"] = str(tmp_dir)
    env["KET_HOME"] = str(scratch_root / "ket_home")
    for item in args.extra_env:
        k, v = item.split("=", 1)
        env[k] = v

    results = {"binary": str(binary), "profile": args.profile, "idle_secs": args.idle_secs, "fixtures": {}}

    for name, src_dir in sources.items():
        fix = DEFAULT_FIXTURES[name]
        ws_dir = scratch_root / f"ws-{name}"
        if ws_dir.exists():
            shutil.rmtree(ws_dir)
        shutil.copytree(src_dir, ws_dir, symlinks=True, ignore=shutil.ignore_patterns(".git", ".ket"))
        try:
            fresh_res = run_serve_session(binary, ws_dir, fix, True, args.profile, args.idle_secs, env)
            reopen_res = run_serve_session(binary, ws_dir, fix, False, args.profile, args.idle_secs, env)
            standalone_res = run_standalone_exit_check(binary, ws_dir, env)
            results["fixtures"][name] = {
                "fresh": fresh_res,
                "reopen": reopen_res,
                "standalone_ingest": standalone_res,
            }
        finally:
            if ws_dir.exists():
                shutil.rmtree(ws_dir, ignore_errors=True)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(results, indent=2) + "\n")
    print(f"Wrote {args.out}", flush=True)


if __name__ == "__main__":
    main()
