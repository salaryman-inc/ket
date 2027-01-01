#!/usr/bin/env python3
"""Manual/nightly benchmark harness for Issue #382:
Stream fresh ingestion with bounded queues, staged bodies, and backpressure.

Measures simultaneous Ket process-tree peak RSS/PSS, throughput (files/s, nodes/s),
temporary disk overhead ratio (peak temp / final .ket size), fresh-to-search time,
and 15 s idle retention (#378) comparing BEFORE vs AFTER binaries across host profiles
(8gib / 16gib / 32gib) and standalone `ket ingest`.

Supports:
  - `--corpus ket-repo`: disposable copy of the real Ket repository (Rust + TS + Py + MD + JSON).
  - `--corpus synthetic-skewed`: deterministic large polyglot corpus with skewed file sizes
    (many small files + oversized multi-MiB source file + binary asset + cross-file contracts).
  - `--corpus custom --fixture-dir <path>`: external fixture (e.g. rust-lang/rust or elastic/kibana).
"""

import argparse
import hashlib
import json
import os
import platform
import select
import shutil
import signal
import statistics
import subprocess as sp
import sys
import tempfile
import threading
import time
from pathlib import Path

HOST_PROFILE_CEILINGS_MIB = {
    "8gib": 1536.0,
    "16gib": 3072.0,
    "32gib": 6144.0,
}

TEMP_PREFIXES = (
    ".staging-",
    ".tmp",
    ".ket-pack-tmp-",
    ".ket-kgraph-tmp-",
    ".ket-sseg-tmp-",
    "search-tg-part-",
    "search-v4-sections",
)


def mib(b: int) -> float:
    return round(b / (1024 * 1024), 2)


def read_proc_pss(pid: int) -> int:
    smaps = Path(f"/proc/{pid}/smaps_rollup")
    if smaps.exists():
        try:
            for line in smaps.read_text().splitlines():
                if line.startswith("Pss:"):
                    parts = line.split()
                    val = int(parts[1])
                    if len(parts) >= 3 and parts[2].lower() == "kb":
                        val *= 1024
                    return val
        except OSError:
            pass
    return 0


def read_proc_status(pid: int) -> dict:
    info = {}
    status_path = Path(f"/proc/{pid}/status")
    if status_path.exists():
        try:
            for line in status_path.read_text().splitlines():
                for key in ("VmRSS", "VmHWM", "RssAnon", "RssFile"):
                    if line.startswith(key + ":"):
                        parts = line.split()
                        val = int(parts[1])
                        if len(parts) >= 3 and parts[2].lower() == "kb":
                            val *= 1024
                        info[key] = val
        except OSError:
            pass
    return info


def sample_tree(root_pid: int) -> dict:
    out = sp.check_output(["ps", "-axo", "pid=,ppid=,rss=,comm="], text=True)
    rows = [line.split(None, 3) for line in out.splitlines() if line.strip()]
    root = str(root_pid)
    if not any(r[0] == root for r in rows):
        return {
            "alive": False,
            "main_rss_bytes": 0,
            "child_ket_rss_bytes": 0,
            "workers_rss_bytes": {},
            "total_rss_bytes": 0,
            "total_pss_bytes": 0,
            "descendants": 0,
            "main_proc": {},
        }
    ids = {root}
    for _ in range(8):
        ids.update(r[0] for r in rows if r[1] in ids)
    main_rss = 0
    child_ket_rss = 0
    workers = {}
    total_pss = 0
    desc = 0
    for r in rows:
        if r[0] in ids:
            pid = int(r[0])
            rss = int(r[2]) * 1024
            pss = read_proc_pss(pid)
            total_pss += pss if pss > 0 else rss
            comm = os.path.basename(r[3].strip())
            if r[0] == root:
                main_rss = rss
            else:
                desc += 1
                if comm == "ket":
                    child_ket_rss += rss
                else:
                    workers[comm] = workers.get(comm, 0) + rss
    total_rss = main_rss + child_ket_rss + sum(workers.values())
    return {
        "alive": True,
        "main_rss_bytes": main_rss,
        "child_ket_rss_bytes": child_ket_rss,
        "workers_rss_bytes": workers,
        "total_rss_bytes": total_rss,
        "total_pss_bytes": total_pss,
        "descendants": desc,
        "main_proc": read_proc_status(root_pid),
    }


def is_temp_path(rel_parts: tuple[str, ...]) -> bool:
    for part in rel_parts:
        if part == "nodes-spool.bin" or any(part.startswith(p) for p in TEMP_PREFIXES):
            return True
    return False


def scan_ket_disk_usage(ket_dir: Path) -> tuple[int, int]:
    total_bytes = 0
    temp_bytes = 0
    if not ket_dir.exists():
        return 0, 0
    for dirpath, _, filenames in os.walk(ket_dir):
        rel_dir = Path(dirpath).relative_to(ket_dir).parts
        dir_is_temp = is_temp_path(rel_dir)
        for fname in filenames:
            fpath = os.path.join(dirpath, fname)
            try:
                sz = os.lstat(fpath).st_size
            except OSError:
                continue
            total_bytes += sz
            if dir_is_temp or is_temp_path((fname,)):
                temp_bytes += sz
    return total_bytes, temp_bytes


def check_disk_capacity(path: Path, min_free_gib: float = 4.0) -> float:
    path.mkdir(parents=True, exist_ok=True)
    usage = shutil.disk_usage(path)
    free_gib = usage.free / (1024**3)
    if free_gib < min_free_gib:
        raise RuntimeError(
            f"Insufficient free disk space in {path}: {free_gib:.2f} GiB < {min_free_gib:.2f} GiB"
        )
    return round(free_gib, 2)


def copy_ket_repo(repo_root: Path, dest: Path, hardlink: bool = False) -> dict:
    ignore_dirs = {".git", ".ket", ".ket-lens", "target", "node_modules", ".pytest_cache"}
    files_copied = 0
    total_bytes = 0
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = [d for d in dirnames if d not in ignore_dirs]
        rel = Path(dirpath).relative_to(repo_root)
        target_dir = dest / rel
        target_dir.mkdir(parents=True, exist_ok=True)
        for fname in filenames:
            src = Path(dirpath) / fname
            if src.is_symlink():
                continue
            dst = target_dir / fname
            if hardlink:
                try:
                    os.link(src, dst)
                except OSError:
                    shutil.copy2(src, dst)
            else:
                shutil.copy2(src, dst)
            files_copied += 1
            total_bytes += src.stat().st_size
    return {
        "name": "ket-repo",
        "files": files_copied,
        "source_mib": mib(total_bytes),
        "query": "ByteBudgetGate",
    }


def generate_synthetic_skewed_corpus(dest: Path, modules: int) -> dict:
    """Generate a deterministic polyglot skewed corpus with Rust + TS + Python + contracts +
    oversized individual source files + binary assets."""
    files_written = 0
    total_bytes = 0

    def put(rel: str, data: bytes):
        nonlocal files_written, total_bytes
        p = dest / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        files_written += 1
        total_bytes += len(data)

    put(
        "Cargo.toml",
        b'[package]\nname = "skewed_bench"\nversion = "0.1.0"\nedition = "2021"\n',
    )
    put(
        "openapi.yaml",
        b"openapi: 3.0.0\ninfo:\n  title: Skewed Bench\n  version: 1.0.0\npaths:\n  /api/v1/items:\n    get:\n      operationId: listItems\n      responses:\n        '200':\n          description: ok\n",
    )
    put(
        "prisma/schema.prisma",
        b"model Item {\n  id String @id\n  qty Int\n}\n",
    )
    put(
        ".env.example",
        b"BENCH_API_HOST=api.bench.local\nBENCH_REGION=us-east\n",
    )

    rust_count = int(modules * 0.45)
    ts_count = int(modules * 0.35)
    py_count = max(1, modules - rust_count - ts_count)

    for i in range(rust_count):
        bucket = i // 50
        lines = [f"// deterministic rust module {i}\n"]
        for f in range(18):
            lines.append(
                f"pub fn compute_rs_{i:04}_{f:02}(input: i64, scale: i64) -> i64 {{\n"
                f"    let base = input.wrapping_mul({f + 3}).wrapping_add({i});\n"
                f"    let tag = \"rs_payload_{i:04}_{f:02}_streaming_ingest_bench\";\n"
                f"    base.wrapping_add(scale).wrapping_add(tag.len() as i64)\n"
                f"}}\n"
            )
        lines.append(
            f"#[test]\nfn test_rs_{i:04}() {{ assert_eq!(compute_rs_{i:04}_00(1, 2), compute_rs_{i:04}_00(1, 2)); }}\n"
        )
        put(f"crates/mod_{bucket:03}/src/rs_{i:04}.rs", "".join(lines).encode())

    for i in range(ts_count):
        bucket = i // 50
        lines = []
        for f in range(18):
            lines.append(
                f"export function computeTs_{i:04}_{f:02}(input: number, scale: number): number {{\n"
                f"  const host = process.env.BENCH_API_HOST ?? 'local';\n"
                f"  const tag = `ts_payload_{i:04}_{f:02}_${{host}}`;\n"
                f"  return input * {f + 2} + scale + tag.length;\n"
                f"}}\n"
            )
        put(f"packages/pkg_{bucket:03}/src/ts_{i:04}.ts", "".join(lines).encode())

    for i in range(py_count):
        bucket = i // 50
        lines = ["import os\n\n"]
        for f in range(16):
            lines.append(
                f"def compute_py_{i:04}_{f:02}(value, scale):\n"
                f"    region = os.environ.get('BENCH_REGION', 'local')\n"
                f"    tag = f'py_payload_{i:04}_{f:02}_{{region}}'\n"
                f"    return value * {f + 5} + scale + len(tag)\n\n"
            )
        put(f"py/pkg_{bucket:03}/py_{i:04}.py", "".join(lines).encode())

    oversized_rs = []
    for i in range(3500):
        oversized_rs.append(
            f"pub fn mega_skewed_rs_{i:05}(x: i64) -> i64 {{\n"
            f"    let payload = \"oversized_skewed_rust_file_marker_{i:05}_padding_bytes_0123456789abcdef\";\n"
            f"    x.wrapping_add(payload.len() as i64).wrapping_add({i})\n"
            f"}}\n"
        )
    put("crates/oversized/src/mega_generated.rs", "".join(oversized_rs).encode())

    oversized_ts = []
    for i in range(3500):
        oversized_ts.append(
            f"export function megaSkewedTs_{i:05}(x: number): number {{\n"
            f"  const payload = 'oversized_skewed_ts_file_marker_{i:05}_padding_bytes_0123456789abcdef';\n"
            f"  return x + payload.length + {i};\n"
            f"}}\n"
        )
    put("packages/oversized/src/mega_generated.ts", "".join(oversized_ts).encode())

    binary = bytearray(4 * 1024 * 1024)
    for idx in range(len(binary)):
        binary[idx] = ((idx * 131) ^ (idx >> 5)) & 0xFF
    binary[0] = 0
    binary[1] = 0xFF
    put("assets/skewed_weights.bin", bytes(binary))

    put(
        "docs/overview.md",
        b"# Skewed Bench Corpus\n\nReferences `compute_rs_0000_00`, `computeTs_0000_00`, and `compute_py_0000_00`.\n",
    )

    return {
        "name": f"synthetic-skewed-{modules}m",
        "files": files_written,
        "source_mib": mib(total_bytes),
        "query": "compute_rs_0000_00",
    }


def kill_process_tree(proc: sp.Popen):
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=10)
    except sp.TimeoutExpired:
        pass


def rpc(proc, req_id: int, tool: str, timeout_secs: float = 300.0, **kwargs):
    t0 = time.perf_counter()
    msg = json.dumps({
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {"name": tool, "arguments": kwargs},
    })
    proc.stdin.write(msg + "\n")
    proc.stdin.flush()
    ready, _, _ = select.select([proc.stdout], [], [], timeout_secs)
    if not ready:
        kill_process_tree(proc)
        raise TimeoutError(f"RPC {tool} exceeded deadline of {timeout_secs}s")
    line = proc.stdout.readline()
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if not line:
        stderr = proc.stderr.read() if proc.stderr else ""
        raise RuntimeError(f"EOF waiting for {tool}; stderr={stderr[:1200]}")
    resp = json.loads(line)
    if "error" in resp:
        raise RuntimeError(f"RPC error for {tool}: {resp['error']}")
    res = resp["result"]
    if res.get("isError"):
        raise RuntimeError(f"Tool error for {tool}: {res}")
    return json.loads(res["content"][0]["text"]), elapsed_ms


def run_fresh_serve(
    binary: Path,
    workspace_dir: Path,
    query: str,
    idle_secs: float,
    extra_env: dict,
    file_count: int,
    timeout_secs: float = 300.0,
) -> dict:
    ket_dir = workspace_dir / ".ket"
    if ket_dir.exists():
        shutil.rmtree(ket_dir)

    env = os.environ.copy()
    env.pop("KET_GENESIS_IN_PROCESS", None)
    env.update(extra_env)

    stop = threading.Event()
    tree_samples = []
    peak_ket_total = 0
    peak_ket_temp = 0

    start = time.perf_counter()
    proc = sp.Popen(
        [str(binary), "serve", str(workspace_dir), "--profile", "full"],
        stdin=sp.PIPE,
        stdout=sp.PIPE,
        stderr=sp.PIPE,
        text=True,
        env=env,
        start_new_session=True,
    )

    def monitor():
        nonlocal peak_ket_total, peak_ket_temp
        while not stop.is_set():
            try:
                tree_samples.append(sample_tree(proc.pid))
                tot, tmp = scan_ket_disk_usage(ket_dir)
                if tot > peak_ket_total:
                    peak_ket_total = tot
                if tmp > peak_ket_temp:
                    peak_ket_temp = tmp
            except Exception:
                return
            stop.wait(0.05)

    t = threading.Thread(target=monitor, daemon=True)
    t.start()
    try:
        search_res, _ = rpc(
            proc, 1, "ket_search", timeout_secs=timeout_secs, query=query, limit=5
        )
        first_search_ms = round((time.perf_counter() - start) * 1000.0, 2)
        if not search_res.get("matches"):
            raise RuntimeError(f"No matches for query={query}")

        stop.set()
        t.join(timeout=5.0)
        tree_samples.append(sample_tree(proc.pid))

        status_res, _ = rpc(proc, 2, "ket_status")
        nodes = int(status_res.get("nodeCount", 0))
        genesis_manifest = ket_dir / "checkpoints" / "genesis.json"
        if not genesis_manifest.is_file():
            raise RuntimeError(f"Missing published genesis manifest at {genesis_manifest}")
        manifest_bytes = genesis_manifest.read_bytes()
        genesis_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
        if manifest_bytes.startswith(b"KETCP1\x00\x00"):
            if len(manifest_bytes) < 32:
                raise RuntimeError(f"Truncated KETCP1 genesis manifest at {genesis_manifest}")
            meta_json_len = int.from_bytes(manifest_bytes[16:20], "little")
            meta_slice = manifest_bytes[32 : 32 + meta_json_len]
            manifest_doc = json.loads(meta_slice.decode("utf-8"))
        else:
            manifest_doc = json.loads(manifest_bytes.decode("utf-8"))
        merkle = (
            status_res.get("merkleRoot")
            or status_res.get("graphMerkleRoot")
            or status_res.get("merkleRootHex")
            or manifest_doc.get("merkleRootHex")
            or manifest_doc.get("merkle_root_hex")
            or ""
        )
        if not merkle:
            raise RuntimeError(
                f"Fail-closed: empty merkle_root from status and {genesis_manifest}"
            )

        warm_lat = []
        for i in range(25):
            _, ms = rpc(proc, 10 + i, "ket_search", query=query, limit=5)
            warm_lat.append(ms)

        final_ket_total, leftover_temp = scan_ket_disk_usage(ket_dir)

        time.sleep(idle_secs)
        idle_sample = sample_tree(proc.pid)

        proc.stdin.close()
        rc = proc.wait(timeout=30)
        stderr = proc.stderr.read()
        if rc != 0:
            raise RuntimeError(f"ket serve exited rc={rc}: {stderr[:1000]}")

        peak_rss_sample = max(tree_samples, key=lambda s: s["total_rss_bytes"])
        peak_pss_sample = max(tree_samples, key=lambda s: s["total_pss_bytes"])
        secs = max(0.001, first_search_ms / 1000.0)
        temp_ratio = round(peak_ket_temp / max(1, final_ket_total), 3)
        disk_overshoot = max(0, peak_ket_total - final_ket_total)
        disk_overshoot_ratio = round(disk_overshoot / max(1, final_ket_total), 3)

        return {
            "first_search_ms": first_search_ms,
            "warm_search_p50_ms": round(statistics.median(warm_lat), 3),
            "nodes": nodes,
            "merkle_root": merkle,
            "genesis_manifest_sha256": genesis_sha256,
            "files_per_sec": round(file_count / secs, 1),
            "nodes_per_sec": round(nodes / secs, 1),
            "peak_tree_rss_mib": mib(peak_rss_sample["total_rss_bytes"]),
            "peak_tree_pss_mib": mib(peak_pss_sample["total_pss_bytes"]),
            "peak_tree_breakdown_mib": {
                "main": mib(peak_rss_sample["main_rss_bytes"]),
                "child_ket": mib(peak_rss_sample["child_ket_rss_bytes"]),
                "workers": {k: mib(v) for k, v in peak_rss_sample["workers_rss_bytes"].items()},
            },
            "idle_rss_mib": mib(idle_sample["total_rss_bytes"]),
            "idle_pss_mib": mib(idle_sample["total_pss_bytes"]),
            "idle_descendants": idle_sample["descendants"],
            "final_ket_mib": mib(final_ket_total),
            "peak_temp_mib": mib(peak_ket_temp),
            "peak_temp_ratio": temp_ratio,
            "disk_overshoot_mib": mib(disk_overshoot),
            "disk_overshoot_ratio": disk_overshoot_ratio,
            "leftover_temp_bytes": leftover_temp,
        }
    finally:
        stop.set()
        kill_process_tree(proc)


def run_standalone_ingest(
    binary: Path,
    workspace_dir: Path,
    extra_env: dict,
    timeout_secs: float = 300.0,
) -> dict:
    env = os.environ.copy()
    env.update(extra_env)
    stop = threading.Event()
    tree_samples = []

    start = time.perf_counter()
    proc = sp.Popen(
        [str(binary), "ingest", str(workspace_dir)],
        stdin=sp.DEVNULL,
        stdout=sp.PIPE,
        stderr=sp.PIPE,
        text=True,
        env=env,
        start_new_session=True,
    )

    def monitor():
        while not stop.is_set():
            try:
                tree_samples.append(sample_tree(proc.pid))
            except Exception:
                return
            stop.wait(0.05)

    t = threading.Thread(target=monitor, daemon=True)
    t.start()
    try:
        try:
            stdout, stderr = proc.communicate(timeout=timeout_secs)
        except sp.TimeoutExpired as exc:
            kill_process_tree(proc)
            raise TimeoutError(f"ket ingest exceeded deadline of {timeout_secs}s") from exc
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        stop.set()
        t.join(timeout=5.0)
        if proc.returncode != 0:
            raise RuntimeError(f"ket ingest failed rc={proc.returncode}: {stderr[:1000]}")
        nodes = 0
        files = 0
        for line in stdout.splitlines():
            if "nodesExtracted:" in line:
                nodes = int(line.split(":")[1].strip())
            elif "filesIngested:" in line:
                files = int(line.split(":")[1].strip())
        peak_rss = max((s["total_rss_bytes"] for s in tree_samples), default=0)
        peak_pss = max((s["total_pss_bytes"] for s in tree_samples), default=0)
        secs = max(0.001, elapsed_ms / 1000.0)
        return {
            "elapsed_ms": elapsed_ms,
            "files": files,
            "nodes": nodes,
            "nodes_per_sec": round(nodes / secs, 1),
            "peak_tree_rss_mib": mib(peak_rss),
            "peak_tree_pss_mib": mib(peak_pss),
        }
    finally:
        stop.set()
        kill_process_tree(proc)


def aggregate_samples(
    runs: list[dict], numeric_keys: tuple[str, ...], require_merkle: bool = False
) -> dict:
    if not runs:
        raise RuntimeError("aggregate_samples requires at least one run")
    first_nodes = runs[0].get("nodes")
    for idx, run in enumerate(runs):
        if run.get("nodes") != first_nodes:
            raise RuntimeError(
                f"Fail-closed: sample {idx} node count {run.get('nodes')} != sample 0 count {first_nodes}"
            )
    if require_merkle:
        first_root = runs[0].get("merkle_root") or ""
        first_manifest = runs[0].get("genesis_manifest_sha256") or ""
        if not first_root:
            raise RuntimeError("Fail-closed: sample 0 has empty merkle_root")
        if not first_manifest:
            raise RuntimeError("Fail-closed: sample 0 has empty genesis_manifest_sha256")
        if not isinstance(first_nodes, int) or first_nodes <= 0:
            raise RuntimeError(f"Fail-closed: sample 0 has invalid node count {first_nodes!r}")
        for idx, run in enumerate(runs[1:], start=1):
            root = run.get("merkle_root") or ""
            manifest = run.get("genesis_manifest_sha256") or ""
            if not root:
                raise RuntimeError(f"Fail-closed: sample {idx} has empty merkle_root")
            if not manifest:
                raise RuntimeError(
                    f"Fail-closed: sample {idx} has empty genesis_manifest_sha256"
                )
            if root != first_root:
                raise RuntimeError(
                    f"Fail-closed: sample {idx} merkle_root {root} != sample 0 {first_root}"
                )

    base = dict(runs[-1])
    base["sample_count"] = len(runs)
    if "leftover_temp_bytes" in runs[0]:
        base["leftover_temp_bytes"] = max(int(r.get("leftover_temp_bytes", 0)) for r in runs)
    for key in numeric_keys:
        vals = [r[key] for r in runs if key in r and isinstance(r[key], (int, float))]
        if vals:
            base[key] = round(statistics.median(vals), 3)
            base[f"{key}_min"] = round(min(vals), 3)
            base[f"{key}_max"] = round(max(vals), 3)
    return base


def evaluate_profile_gates(serve_res: dict, before_serve: dict, profile: str) -> dict:
    ceiling = HOST_PROFILE_CEILINGS_MIB.get(profile, 3072.0)
    if not serve_res.get("merkle_root") or not before_serve.get("merkle_root"):
        raise RuntimeError("Fail-closed: missing merkle_root during parity check")
    if (
        not serve_res.get("genesis_manifest_sha256")
        or not before_serve.get("genesis_manifest_sha256")
    ):
        raise RuntimeError("Fail-closed: missing genesis_manifest_sha256 during parity check")
    max_peak_rss = serve_res.get("peak_tree_rss_mib_max", serve_res["peak_tree_rss_mib"])
    max_temp_ratio = serve_res.get("peak_temp_ratio_max", serve_res["peak_temp_ratio"])
    serve_res["ceiling_mib"] = ceiling
    serve_res["within_peak_ceiling"] = max_peak_rss <= ceiling
    serve_res["within_temp_target_0_5x"] = max_temp_ratio <= 0.5
    serve_res["within_temp_ceiling_1_0x"] = max_temp_ratio <= 1.0
    serve_res["merkle_matches_before"] = (
        serve_res["merkle_root"] == before_serve["merkle_root"]
        and serve_res["nodes"] == before_serve["nodes"]
    )
    serve_res["manifest_sha256_matches_before"] = (
        serve_res["genesis_manifest_sha256"] == before_serve["genesis_manifest_sha256"]
    )
    return serve_res


def main():
    parser = argparse.ArgumentParser(description="Benchmark #382 streaming fresh ingestion")
    parser.add_argument("--before-bin", type=Path, required=True)
    parser.add_argument("--after-bin", type=Path, required=True)
    parser.add_argument(
        "--corpus",
        choices=["ket-repo", "synthetic-skewed", "custom"],
        default="ket-repo",
    )
    parser.add_argument("--fixture-dir", type=Path, default=None)
    parser.add_argument("--query", type=str, default=None)
    parser.add_argument("--modules", type=int, default=1200)
    parser.add_argument("--idle-secs", type=float, default=15.0)
    parser.add_argument("--samples", type=int, default=1)
    parser.add_argument("--timeout-secs", type=float, default=300.0)
    parser.add_argument("--hardlink-copy", action="store_true")
    parser.add_argument("--skip-ingest", action="store_true")
    parser.add_argument("--profiles", nargs="+", default=["8gib", "16gib", "32gib"])
    parser.add_argument("--scratch-dir", type=Path, default=Path("/var/tmp/ket382-bench"))
    parser.add_argument("--keep-scratch", action="store_true")
    parser.add_argument("--output-json", type=Path, default=None)
    args = parser.parse_args()

    free_gib = check_disk_capacity(args.scratch_dir, min_free_gib=4.0)
    run_dir = Path(tempfile.mkdtemp(prefix="run-", dir=args.scratch_dir))
    repo_root = Path(__file__).resolve().parents[2]
    corpus_dir = run_dir / "corpus"
    corpus_dir.mkdir(parents=True, exist_ok=True)

    serve_keys = (
        "first_search_ms",
        "warm_search_p50_ms",
        "files_per_sec",
        "nodes_per_sec",
        "peak_tree_rss_mib",
        "peak_tree_pss_mib",
        "idle_rss_mib",
        "idle_pss_mib",
        "final_ket_mib",
        "peak_temp_mib",
        "peak_temp_ratio",
        "disk_overshoot_mib",
    )
    ingest_keys = ("elapsed_ms", "nodes_per_sec", "peak_tree_rss_mib", "peak_tree_pss_mib")

    try:
        if args.corpus == "ket-repo":
            corpus_info = copy_ket_repo(repo_root, corpus_dir, hardlink=args.hardlink_copy)
        elif args.corpus == "synthetic-skewed":
            corpus_info = generate_synthetic_skewed_corpus(corpus_dir, args.modules)
        else:
            if not args.fixture_dir or not args.fixture_dir.is_dir():
                raise RuntimeError("--fixture-dir is required for --corpus custom")
            corpus_info = copy_ket_repo(args.fixture_dir, corpus_dir, hardlink=args.hardlink_copy)
            corpus_info["name"] = args.fixture_dir.name
        if args.query:
            corpus_info["query"] = args.query

        before_serve_runs = [
            run_fresh_serve(
                args.before_bin,
                corpus_dir,
                corpus_info["query"],
                args.idle_secs if s == args.samples - 1 else 0.2,
                {},
                corpus_info["files"],
                timeout_secs=args.timeout_secs,
            )
            for s in range(args.samples)
        ]
        before_serve = aggregate_samples(before_serve_runs, serve_keys, require_merkle=True)
        before_serve["idle_rss_mib"] = before_serve_runs[-1]["idle_rss_mib"]
        before_serve["idle_pss_mib"] = before_serve_runs[-1]["idle_pss_mib"]

        before_ingest = None
        if not args.skip_ingest:
            before_ingest_runs = [
                run_standalone_ingest(
                    args.before_bin, corpus_dir, {}, timeout_secs=args.timeout_secs
                )
                for _ in range(args.samples)
            ]
            before_ingest = aggregate_samples(before_ingest_runs, ingest_keys)

        results = {
            "host": {
                "platform": platform.platform(),
                "cpu_count": os.cpu_count(),
                "free_disk_gib_before": free_gib,
                "samples": args.samples,
            },
            "corpus": corpus_info,
            "before_serve": before_serve,
            "before_ingest": before_ingest,
            "after_serve_by_profile": {},
            "after_ingest_by_profile": {},
        }

        for prof in args.profiles:
            env = {
                "KET_INGEST_BUDGET_PROFILE": prof,
                "KET_INGEST_SPOOL_THRESHOLD": "1",
            }
            serve_runs = [
                run_fresh_serve(
                    args.after_bin,
                    corpus_dir,
                    corpus_info["query"],
                    args.idle_secs if s == args.samples - 1 else 0.2,
                    env,
                    corpus_info["files"],
                    timeout_secs=args.timeout_secs,
                )
                for s in range(args.samples)
            ]
            serve_res = aggregate_samples(serve_runs, serve_keys, require_merkle=True)
            serve_res["idle_rss_mib"] = serve_runs[-1]["idle_rss_mib"]
            serve_res["idle_pss_mib"] = serve_runs[-1]["idle_pss_mib"]
            evaluate_profile_gates(serve_res, results["before_serve"], prof)
            results["after_serve_by_profile"][prof] = serve_res
            if not args.skip_ingest:
                ingest_runs = [
                    run_standalone_ingest(
                        args.after_bin, corpus_dir, env, timeout_secs=args.timeout_secs
                    )
                    for _ in range(args.samples)
                ]
                results["after_ingest_by_profile"][prof] = aggregate_samples(
                    ingest_runs, ingest_keys
                )

        encoded = json.dumps(results, indent=2)
        if args.output_json:
            args.output_json.parent.mkdir(parents=True, exist_ok=True)
            args.output_json.write_text(encoded + "\n")
        print(encoded)
    finally:
        if not args.keep_scratch:
            shutil.rmtree(run_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
