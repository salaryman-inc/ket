#!/usr/bin/env python3
"""Manual/nightly pre-change baseline harness for Issue #397.

Benchmarks CLI startup, workspace opens, phase breakdowns, simultaneous
process-tree peak memory, and surviving daemon/worker lifetimes for:
  Commands: status, check, land, sync, lens_spawn, watch_once
  States:   absent, cold, warm, dormant
  Fixtures: small (built-in), rust_verify, ts_verify (built-in pinned), rs0..rs2, ts0..ts2, rust, kibana

All runs operate exclusively on disposable temporary copies with an isolated
KET_HOME and stop every managed daemon they spawn before exiting.
"""
import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess as sp
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.append(str(HERE.parent / "resources"))

import corpus  # noqa: E402
from report import (  # noqa: E402
    COMMANDS,
    MINIMUM_LATENCY_SAMPLES,
    SCHEMA_VERSION,
    STATES,
    V1_CONTRACT,
    aggregate_trace,
    parse_trace_lines,
    render,
)

clock = time.perf_counter
WORKER_PREFIXES = ("ket-lang-", "ket-resource-", "ket-probe")


def host_cpu():
    if platform.system() == "Darwin":
        try:
            return sp.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip()
        except Exception:
            pass
    elif platform.system() == "Linux":
        try:
            for line in Path("/proc/cpuinfo").read_text().splitlines():
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
        except Exception:
            pass
    return platform.processor() or platform.machine()


def host_ram_bytes():
    if platform.system() == "Darwin":
        try:
            return int(sp.check_output(["sysctl", "-n", "hw.memsize"]))
        except Exception:
            pass
    elif platform.system() == "Linux":
        try:
            for line in Path("/proc/meminfo").read_text().splitlines():
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) * 1024
        except Exception:
            pass
    return 0


def sha512_file(path: Path):
    h = hashlib.sha512()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def ps_rows():
    out = sp.check_output(["ps", "-axo", "pid=,ppid=,rss=,comm="], text=True)
    rows = []
    for line in out.splitlines():
        parts = line.split(None, 3)
        if len(parts) == 4:
            rows.append((int(parts[0]), int(parts[1]), int(parts[2]) * 1024, os.path.basename(parts[3].strip())))
    return rows


def pid_tree_rss(rows, root_pid, exclude_pids=None):
    if root_pid is None:
        return {"alive": False, "main_bytes": 0, "workers_bytes": {}, "total_bytes": 0, "worker_count": 0}
    excluded = set(exclude_pids or ())
    by_pid = {pid: (ppid, rss, comm) for pid, ppid, rss, comm in rows}
    if root_pid not in by_pid or root_pid in excluded:
        return {"alive": False, "main_bytes": 0, "workers_bytes": {}, "total_bytes": 0, "worker_count": 0}
    ids = {root_pid}
    for _ in range(6):
        added = {
            pid for pid, ppid, _, _ in rows
            if ppid in ids and pid not in ids and pid not in excluded
        }
        if not added:
            break
        ids.update(added)
    main_bytes = 0
    workers = {}
    worker_count = 0
    for pid in ids:
        _, rss, comm = by_pid[pid]
        if pid == root_pid:
            main_bytes += rss
        else:
            workers[comm] = workers.get(comm, 0) + rss
            if comm.startswith(WORKER_PREFIXES):
                worker_count += 1
    return {
        "alive": True,
        "main_bytes": main_bytes,
        "workers_bytes": workers,
        "total_bytes": main_bytes + sum(workers.values()),
        "worker_count": worker_count,
    }


def read_daemon_descriptor(ws_dir: Path):
    path = ws_dir / ".ket" / "daemon.json"
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text())
    except Exception:
        return None


def http_json(method, url, token, payload=None, timeout=60.0):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {"Authorization": f"Bearer {token}"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
        return resp.status, (json.loads(raw.decode("utf-8")) if raw else None)


def daemon_metrics(desc):
    if not desc:
        return None
    try:
        _, body = http_json("GET", f"{desc['addr']}/api/metrics", desc["token"], timeout=10.0)
        return body
    except Exception:
        return None


def daemon_rpc(desc, req_id, tool, **kwargs):
    status, resp = http_json(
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
        raise RuntimeError(f"Daemon RPC failed ({tool}): status={status} resp={resp}")
    res = resp["result"]
    if res.get("isError"):
        raise RuntimeError(f"Daemon tool error ({tool}): {res}")
    return json.loads(res["content"][0]["text"])


def stop_daemon(ket_bin: Path, ws_dir: Path, env: dict):
    desc = read_daemon_descriptor(ws_dir)
    sp.run(
        [str(ket_bin), "daemon", "stop"],
        cwd=ws_dir,
        env=env,
        stdout=sp.DEVNULL,
        stderr=sp.DEVNULL,
        check=False,
    )
    deadline = time.time() + 10.0
    while time.time() < deadline:
        if not (ws_dir / ".ket" / "daemon.json").exists():
            break
        time.sleep(0.05)
    # Fallback kill if a wedged test daemon did not exit cleanly.
    if desc and desc.get("pid"):
        rows = ps_rows()
        if any(pid == desc["pid"] for pid, _, _, _ in rows):
            try:
                os.kill(desc["pid"], 15)
                time.sleep(0.2)
            except OSError:
                pass


PINNED_VERIFY_FIXTURES = {
    "rust_verify": "fb50b4b8e9cb972a8f2e7c43460c4303210097f30ffd22234c38c7cc66823558",
    "ts_verify": "5cb9fef61e407c98ea1ec0c5a60074b80ef5ae0ec5cf08cbcd1ff91f0fda1b22",
}


def build_small_fixture(dest: Path):
    """Create a deterministic, self-contained small Rust repository."""
    src = dest / "src"
    src.mkdir(parents=True, exist_ok=True)
    for i in range(6):
        (src / f"mod_{i}.rs").write_text(
            f"pub fn compute_{i}(x: i64) -> i64 {{\n"
            f"    let base = x + {i + 1};\n"
            f"    base * 2\n"
            f"}}\n\n"
            f"pub fn verify_pair_{i}(a: i64, b: i64) -> i64 {{\n"
            f"    compute_{i}(a) + b\n"
            f"}}\n"
        )
    (src / "target.rs").write_text(
        "pub fn entry_value(x: i64) -> i64 {\n"
        "    x + 1\n"
        "}\n"
    )
    (dest / "README.md").write_text("# Small Startup Baseline Fixture\n")
    return {
        "files": 8,
        "target_rel": "src/target.rs",
        "edit_kind": "rust",
        "edit_mode": "replace_target",
        "self_consistent": True,
    }


def build_rust_verify_fixture(dest: Path):
    """Create a deterministic, pinned, self-consistent Cargo Rust fixture for verify.run."""
    src = dest / "src"
    src.mkdir(parents=True, exist_ok=True)
    (dest / "Cargo.toml").write_text(
        "[package]\n"
        "name = \"ket_startup_rust_verify\"\n"
        "version = \"0.1.0\"\n"
        "edition = \"2021\"\n"
        "\n"
        "[lib]\n"
        "path = \"src/lib.rs\"\n"
    )
    (dest / ".env").write_text("KET_BENCH_MODE=verify\n")
    mod_count = 28
    lib_lines = []
    for i in range(mod_count):
        lib_lines.append(f"pub mod mod_{i:02d};")
        if i == 0:
            body = (
                "#[derive(Debug, Clone, Copy, PartialEq, Eq)]\n"
                "pub struct MetricSample00 {\n"
                "    pub base: i64,\n"
                "    pub weight: i64,\n"
                "}\n\n"
                "pub fn compute_00(x: i64) -> i64 {\n"
                "    let sample = MetricSample00 { base: x + 1, weight: 2 };\n"
                "    sample.base * sample.weight\n"
                "}\n"
            )
        else:
            prev = f"mod_{i - 1:02d}"
            body = (
                f"use crate::{prev}::compute_{i - 1:02d};\n\n"
                f"#[derive(Debug, Clone, Copy, PartialEq, Eq)]\n"
                f"pub struct MetricSample{i:02d} {{\n"
                f"    pub input: i64,\n"
                f"    pub delta: i64,\n"
                f"}}\n\n"
                f"pub fn compute_{i:02d}(x: i64) -> i64 {{\n"
                f"    let sample = MetricSample{i:02d} {{ input: compute_{i - 1:02d}(x), delta: {i + 1} }};\n"
                f"    sample.input + sample.delta\n"
                f"}}\n"
            )
        (src / f"mod_{i:02d}.rs").write_text(body)
    lib_lines.append("pub mod target;")
    lib_lines.append("")
    lib_lines.append("pub fn summary_value(x: i64) -> i64 {")
    lib_lines.append(f"    mod_{mod_count - 1:02d}::compute_{mod_count - 1:02d}(x) + target::entry_value(x)")
    lib_lines.append("}")
    lib_lines.append("")
    (src / "lib.rs").write_text("\n".join(lib_lines))
    (src / "target.rs").write_text(
        "use crate::mod_00::compute_00;\n\n"
        "pub fn bench_mode() -> String {\n"
        "    std::env::var(\"KET_BENCH_MODE\").unwrap_or_else(|_| \"verify\".to_string())\n"
        "}\n\n"
        "pub fn entry_value(x: i64) -> i64 {\n"
        "    compute_00(x) + 1\n"
        "}\n"
    )
    digest, source_bytes = corpus.fingerprint(dest)
    expected = PINNED_VERIFY_FIXTURES["rust_verify"]
    if expected is not None and digest != expected:
        raise ValueError(
            f"rust_verify fixture digest {digest} does not match pinned {expected}"
        )
    return {
        "files": mod_count + 4,
        "tree_sha256": digest,
        "source_bytes": source_bytes,
        "target_rel": "src/target.rs",
        "edit_kind": "rust",
        "edit_mode": "append_rust",
        "self_consistent": True,
        "pinned": True,
    }


def build_ts_verify_fixture(dest: Path):
    """Create a deterministic, pinned, self-consistent TypeScript fixture for verify.run."""
    src = dest / "src"
    src.mkdir(parents=True, exist_ok=True)
    (dest / "tsconfig.json").write_text(
        json.dumps(
            {
                "compilerOptions": {
                    "target": "ES2023",
                    "module": "NodeNext",
                    "moduleResolution": "NodeNext",
                    "strict": True,
                    "noEmit": True,
                    "allowImportingTsExtensions": True,
                    "skipLibCheck": True,
                    "types": [],
                },
                "include": ["src/**/*.ts"],
            },
            indent=2,
        )
        + "\n"
    )
    (dest / ".env").write_text("KET_BENCH_MODE=verify\n")
    (src / "env.d.ts").write_text(
        "declare const process: {\n"
        "  readonly env: Record<string, string | undefined>;\n"
        "};\n"
    )
    mod_count = 27
    for i in range(mod_count):
        if i == 0:
            body = (
                "export interface MetricSample00 {\n"
                "  readonly base: number;\n"
                "  readonly weight: number;\n"
                "}\n\n"
                "export function compute00(x: number): number {\n"
                "  const sample: MetricSample00 = { base: x + 1, weight: 2 };\n"
                "  return sample.base * sample.weight;\n"
                "}\n"
            )
        else:
            prev = f"mod_{i - 1:02d}"
            body = (
                f"import {{ compute{i - 1:02d} }} from './{prev}.ts';\n\n"
                f"export interface MetricSample{i:02d} {{\n"
                f"  readonly input: number;\n"
                f"  readonly delta: number;\n"
                f"}}\n\n"
                f"export function compute{i:02d}(x: number): number {{\n"
                f"  const sample: MetricSample{i:02d} = {{ input: compute{i - 1:02d}(x), delta: {i + 1} }};\n"
                f"  return sample.input + sample.delta;\n"
                f"}}\n"
            )
        (src / f"mod_{i:02d}.ts").write_text(body)
    (src / "target.ts").write_text(
        "import { compute00 } from './mod_00.ts';\n\n"
        "export function benchMode(): string {\n"
        "  return process.env.KET_BENCH_MODE ?? 'verify';\n"
        "}\n\n"
        "export function entryValue(x: number): number {\n"
        "  return compute00(x) + 1;\n"
        "}\n"
    )
    (src / "index.ts").write_text(
        f"import {{ compute{mod_count - 1:02d} }} from './mod_{mod_count - 1:02d}.ts';\n"
        "import { benchMode, entryValue } from './target.ts';\n\n"
        "export function summaryValue(x: number): number {\n"
        f"  const modeLen = benchMode().length;\n"
        f"  return compute{mod_count - 1:02d}(x) + entryValue(x) + modeLen;\n"
        "}\n"
    )
    digest, source_bytes = corpus.fingerprint(dest)
    expected = PINNED_VERIFY_FIXTURES["ts_verify"]
    if expected is not None and digest != expected:
        raise ValueError(
            f"ts_verify fixture digest {digest} does not match pinned {expected}"
        )
    return {
        "files": mod_count + 5,
        "tree_sha256": digest,
        "source_bytes": source_bytes,
        "target_rel": "src/target.ts",
        "edit_kind": "ts",
        "edit_mode": "append_ts",
        "self_consistent": True,
        "pinned": True,
    }


def copy_sample_400(source_root: Path, dest: Path, sample: str):
    fixture = V1_CONTRACT["fixtures"]["rust" if sample.startswith("rs") else "kibana"]
    digest = hashlib.sha256()
    paths = (HERE.parent / "resources" / f"{sample}.txt").read_text().splitlines()
    if len(paths) != 400 or len(set(paths)) != 400:
        raise ValueError(f"Expected 400 unique paths in {sample}")
    for rel in paths:
        data = (source_root / fixture["prefix"] / rel).read_bytes()
        digest.update(rel.encode() + b"\0" + hashlib.sha256(data).digest())
        out = dest / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)
    if digest.hexdigest() != fixture[sample]:
        raise ValueError(f"Sample {sample} digest mismatch vs locked v1.json")
    return {
        "files": 400,
        "revision": fixture["revision"],
        "target_rel": paths[0],
        "edit_kind": "rust" if sample.startswith("rs") else "ts",
    }


def prepare_source_tree(fixture_name: str, source_dir: Path | None, dest: Path):
    if fixture_name == "small":
        return build_small_fixture(dest)
    if fixture_name == "rust_verify":
        return build_rust_verify_fixture(dest)
    if fixture_name == "ts_verify":
        return build_ts_verify_fixture(dest)
    if source_dir is None:
        raise ValueError(f"Fixture {fixture_name!r} requires --source-dir")
    if fixture_name in ("rs0", "rs1", "rs2", "ts0", "ts1", "ts2"):
        return copy_sample_400(source_dir, dest, fixture_name)
    fixture = V1_CONTRACT["fixtures"][fixture_name]
    shutil.copytree(source_dir, dest, symlinks=True, ignore=shutil.ignore_patterns(".git", ".ket"))
    digest, source_bytes = corpus.fingerprint(dest)
    if digest != fixture["tree_sha256"]:
        raise ValueError(
            f"Source tree digest {digest} does not match locked v1.json {fixture['tree_sha256']}"
        )
    return {
        "revision": fixture["revision"],
        "nodes": fixture["nodes"],
        "expected_nodes": fixture["nodes"],
        "source_bytes": source_bytes,
        "target_rel": fixture["file"],
        "edit_kind": "rust" if fixture_name == "rust" else "ts",
        "probe_source": fixture["source"],
    }


def init_workspace(ket_bin: Path, ws_dir: Path, env: dict, taskset_cpus: str | None = None):
    argv = [str(ket_bin), "init", "--actor", "bench"]
    if taskset_cpus and platform.system() == "Linux" and shutil.which("taskset"):
        argv = ["taskset", "-c", taskset_cpus, *argv]
    res = sp.run(
        argv,
        cwd=ws_dir,
        env=env,
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        raise RuntimeError(f"ket init failed: rc={res.returncode}\n{res.stdout}\n{res.stderr}")


def setup_service_state(ket_bin: Path, ws_dir: Path, state: str, env: dict, trace_path: Path, fixture_meta: dict):
    """Prepare the requested service state (absent, cold, warm, dormant)."""
    stop_daemon(ket_bin, ws_dir, env)
    if state == "absent":
        return {"daemon_pid": None, "daemon_start_ms": None}

    daemon_env = dict(env)
    if trace_path is not None:
        daemon_env["KET_PROFILE_STARTUP_FILE"] = str(trace_path)

    extra = ["--profile", "full", "--idle-timeout-secs", "1200"]
    if state == "dormant":
        extra.extend(["--workspace-unload-secs", "2", "--pressure-idle-secs", "1"])
    else:
        extra.extend(["--workspace-unload-secs", "0"])

    t0 = clock()
    res = sp.run(
        [str(ket_bin), "daemon", "start", str(ws_dir.resolve()), *extra],
        cwd=ws_dir,
        env=daemon_env,
        capture_output=True,
        text=True,
    )
    start_ms = round((clock() - t0) * 1000.0, 3)
    if res.returncode != 0:
        raise RuntimeError(
            f"ket daemon start failed ({state}): rc={res.returncode}\n{res.stdout}\n{res.stderr}"
        )
    desc = read_daemon_descriptor(ws_dir)
    if not desc:
        raise RuntimeError("Missing .ket/daemon.json after daemon start")

    if state == "warm":
        daemon_rpc(desc, 1, "ket_search", query="get", limit=5)
        if fixture_meta.get("probe_source"):
            daemon_rpc(desc, 2, "ket_read", symbol=fixture_meta["probe_source"], includeContext=False)
    elif state == "dormant":
        # Wait until Stage 1 unload finishes and the daemon reports dormant residency.
        deadline = time.time() + 30.0
        while time.time() < deadline:
            m = daemon_metrics(desc)
            if m and (m.get("workspaceLifecycle") or {}).get("state") == "dormant":
                break
            time.sleep(0.2)
        else:
            raise RuntimeError("Managed daemon did not reach dormant state within 30s")

    return {"daemon_pid": desc["pid"], "daemon_start_ms": start_ms}


def apply_small_edit(ws_dir: Path, fixture_meta: dict, seq: int):
    """Apply a tiny valid additive edit to a fixture file for check/land."""
    edit_mode = fixture_meta.get("edit_mode")
    if fixture_meta.get("edit_kind") == "rust":
        target = ws_dir / fixture_meta["target_rel"]
        original = target.read_text()
        if edit_mode == "replace_target" or (edit_mode is None and fixture_meta["target_rel"] == "src/target.rs"):
            edited = f"pub fn entry_value(x: i64) -> i64 {{\n    x + {seq + 10}\n}}\n"
        else:
            edited = original + f"\n#[allow(dead_code)]\nfn ket_bench_probe_{seq}(v: i64) -> i64 {{ v + {seq} }}\n"
        target.write_text(edited)
        return target, original
    else:
        target = ws_dir / fixture_meta["target_rel"]
        original = target.read_text()
        edited = original + f"\nexport function ketBenchProbe_{seq}(v: number): number {{ return v + {seq}; }}\n"
        target.write_text(edited)
        return target, original


def run_timed_command(
    ket_bin: Path,
    cmd_name: str,
    argv: list[str],
    ws_dir: Path,
    env: dict,
    trace_path: Path | None,
    initial_daemon_pid: int | None,
    allow_nonzero: bool = False,
):
    run_env = dict(env)
    trace_offset = 0
    if trace_path is not None:
        run_env["KET_PROFILE_STARTUP_FILE"] = str(trace_path)
        trace_offset = trace_path.stat().st_size if trace_path.exists() else 0
    else:
        run_env.pop("KET_PROFILE_STARTUP", None)
        run_env.pop("KET_PROFILE_STARTUP_FILE", None)

    stop = threading.Event()
    peak = {"total_bytes": 0, "cli_bytes": 0, "daemon_bytes": 0, "workers_bytes": 0}
    sample_count = 0

    def parse_os_max_rss_bytes(stderr_text: str):
        # GNU time -v reports KiB; BSD/macOS time -l reports bytes.
        m_v = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", stderr_text)
        if m_v:
            return int(m_v.group(1)) * 1024
        m_l = re.search(r"(\d+)\s+maximum resident set size", stderr_text)
        if m_l:
            return int(m_l.group(1))
        return 0

    time_bin = Path("/usr/bin/time")
    time_log = None
    launch_argv = [str(ket_bin), *argv]
    if time_bin.is_file():
        time_flag = "-l" if platform.system() == "Darwin" else "-v"
        if platform.system() == "Linux":
            fd, tmp_t = tempfile.mkstemp(prefix="ket-397-time-", suffix=".log")
            os.close(fd)
            time_log = Path(tmp_t)
            launch_argv = [str(time_bin), "-v", "-o", str(time_log), str(ket_bin), *argv]
        else:
            launch_argv = [str(time_bin), time_flag, str(ket_bin), *argv]

    t0 = clock()
    proc = sp.Popen(
        launch_argv,
        cwd=ws_dir,
        env=run_env,
        stdin=sp.DEVNULL,
        stdout=sp.PIPE,
        stderr=sp.PIPE,
        text=True,
    )

    def sampler():
        nonlocal sample_count
        while not stop.is_set():
            try:
                rows = ps_rows()
                desc = read_daemon_descriptor(ws_dir)
                dpid = desc["pid"] if desc else initial_daemon_pid
                # Exclude the managed daemon subtree from the CLI tree to prevent double-counting
                # while the spawned daemon still has ppid == cli_pid.
                exclude = {dpid} if (dpid and dpid != proc.pid) else set()
                # If launched under /usr/bin/time, resolve the actual ket child PID for cli_main.
                cli_root = proc.pid
                if time_bin.is_file():
                    ket_children = [
                        pid for pid, ppid, _, comm in rows
                        if ppid == proc.pid and comm == ket_bin.name and pid not in exclude
                    ]
                    if ket_children:
                        cli_root = ket_children[0]
                cli_s = pid_tree_rss(rows, cli_root, exclude_pids=exclude)
                dae_s = pid_tree_rss(rows, dpid) if (dpid and dpid != cli_root) else {
                    "alive": False, "main_bytes": 0, "workers_bytes": {}, "total_bytes": 0, "worker_count": 0
                }
                cli_main = cli_s["main_bytes"]
                dae_main = dae_s["main_bytes"]
                workers_b = sum(cli_s["workers_bytes"].values()) + sum(dae_s["workers_bytes"].values())
                total_b = cli_main + dae_main + workers_b
                peak["cli_bytes"] = max(peak["cli_bytes"], cli_main)
                peak["daemon_bytes"] = max(peak["daemon_bytes"], dae_main)
                peak["workers_bytes"] = max(peak["workers_bytes"], workers_b)
                peak["total_bytes"] = max(peak["total_bytes"], total_b)
                sample_count += 1
            except Exception:
                pass
            stop.wait(0.015)

    thread = threading.Thread(target=sampler, daemon=True)
    thread.start()
    try:
        stdout, stderr = proc.communicate(timeout=300)
        wall_ms = round((clock() - t0) * 1000.0, 3)
    finally:
        stop.set()
        thread.join(timeout=2.0)

    os_max_rss = 0
    if time_log is not None:
        try:
            os_max_rss = parse_os_max_rss_bytes(time_log.read_text(errors="replace"))
        finally:
            time_log.unlink(missing_ok=True)
    elif time_bin.is_file():
        os_max_rss = parse_os_max_rss_bytes(stderr)
    if os_max_rss > peak["cli_bytes"]:
        peak["cli_bytes"] = os_max_rss
        peak["total_bytes"] = max(peak["total_bytes"], peak["cli_bytes"] + peak["daemon_bytes"] + peak["workers_bytes"])

    if proc.returncode != 0 and not allow_nonzero:
        raise RuntimeError(
            f"Command {cmd_name} ({argv}) failed: rc={proc.returncode}\n"
            f"stdout={stdout[:600]}\nstderr={stderr[:600]}"
        )

    # Brief settle to inspect surviving daemon & worker processes after CLI exit.
    time.sleep(0.05)
    rows_after = ps_rows()
    desc_after = read_daemon_descriptor(ws_dir)
    surv_daemons = 0
    surv_workers = 0
    if desc_after and desc_after.get("pid"):
        dae_after = pid_tree_rss(rows_after, desc_after["pid"])
        if dae_after["alive"]:
            surv_daemons = 1
            surv_workers = dae_after["worker_count"]
            peak["daemon_bytes"] = max(peak["daemon_bytes"], dae_after["main_bytes"])
            peak["workers_bytes"] = max(peak["workers_bytes"], sum(dae_after["workers_bytes"].values()))
            peak["total_bytes"] = max(peak["total_bytes"], dae_after["total_bytes"])

    trace_summary = None
    if trace_path is not None and trace_path.exists():
        raw = trace_path.read_bytes()[trace_offset:].decode("utf-8", errors="replace")
        records = parse_trace_lines(raw)
        # Identify the actual CLI PID from the cli.startup span (important when wrapped by /usr/bin/time).
        cli_pid = next((r["pid"] for r in records if r["phase"] == "cli.startup"), proc.pid)
        trace_summary = aggregate_trace(records, cli_pid)
        trace_summary["counters"]["surviving_daemons"] = surv_daemons
        trace_summary["counters"]["surviving_workers"] = surv_workers

    error_line = None
    if proc.returncode != 0:
        error_line = next(
            (ln.strip()[:240] for ln in stderr.splitlines() if ln.startswith("ket error")),
            None,
        )
    return {
        "wall_ms": wall_ms,
        "returncode": proc.returncode,
        **({"error": error_line} if error_line else {}),
        "rss_samples": sample_count,
        "memory": {
            "total_peak_mib": round(peak["total_bytes"] / 2**20, 3),
            "cli_peak_mib": round(peak["cli_bytes"] / 2**20, 3),
            "daemon_peak_mib": round(peak["daemon_bytes"] / 2**20, 3),
            "workers_peak_mib": round(peak["workers_bytes"] / 2**20, 3),
        },
        "phases_ms": trace_summary["phases_ms"] if trace_summary else {},
        "counters": trace_summary["counters"] if trace_summary else {
            "surviving_daemons": surv_daemons,
            "surviving_workers": surv_workers,
        },
    }


def _replace_with_copy(src: Path, dst: Path):
    if dst.is_dir() and not dst.is_symlink():
        shutil.rmtree(dst)
    else:
        dst.unlink(missing_ok=True)
    if src.is_dir() and not src.is_symlink():
        shutil.copytree(src, dst, symlinks=True)
    elif src.is_file():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)


def clone_workspace_isolated(base_ws: Path, ws_dir: Path, target_rel: str | None = None):
    """Create a fast isolated copy of `base_ws` without mutating source files in `base_ws`."""
    if platform.system() == "Darwin":
        res = sp.run(["cp", "-cR", str(base_ws), str(ws_dir)], capture_output=True)
        if res.returncode == 0:
            return
        shutil.rmtree(ws_dir, ignore_errors=True)
    elif platform.system() == "Linux":
        res = sp.run(["cp", "-a", "--reflink=always", str(base_ws), str(ws_dir)], capture_output=True)
        if res.returncode == 0:
            return
        shutil.rmtree(ws_dir, ignore_errors=True)
        # Fallback on ext4: hardlink immutable source files and `.ket-lens/base/`,
        # real-copy `.ket/` (pack/graph stores require nlink == 1), `.ket-lens/` metadata,
        # and the edited target file.
        res_hl = sp.run(["cp", "-al", str(base_ws), str(ws_dir)], capture_output=True)
        if res_hl.returncode == 0:
            if (base_ws / ".ket").is_dir():
                _replace_with_copy(base_ws / ".ket", ws_dir / ".ket")
            src_lens = base_ws / ".ket-lens"
            dst_lens = ws_dir / ".ket-lens"
            if src_lens.is_dir():
                for entry in src_lens.iterdir():
                    if entry.is_file():
                        _replace_with_copy(entry, dst_lens / entry.name)
            if target_rel:
                src_t = base_ws / target_rel
                dst_t = ws_dir / target_rel
                if src_t.is_file():
                    _replace_with_copy(src_t, dst_t)
            return
        shutil.rmtree(ws_dir, ignore_errors=True)
    shutil.copytree(base_ws, ws_dir, symlinks=True)


def benchmark_command_state(
    ket_bin: Path,
    base_ws: Path,
    ket_home: Path,
    fixture_meta: dict,
    cmd_name: str,
    state: str,
    runs: int,
    tmp_root: Path,
    enable_trace: bool = True,
):
    trials = []
    for run_idx in range(runs):
        run_dir = tmp_root / f"run-{cmd_name}-{state}-{run_idx}"
        ws_dir = run_dir / "ws"
        run_dir.mkdir(parents=True, exist_ok=True)
        clone_workspace_isolated(base_ws, ws_dir, fixture_meta.get("target_rel"))
        run_home = run_dir / "home"
        shutil.copytree(ket_home, run_home, symlinks=True)
        env = os.environ.copy()
        env["KET_HOME"] = str(run_home)
        env["KET_UNSAFE_UNSANDBOXED_WITNESSES"] = "1"
        sys_tmp = run_dir / "sys-tmp"
        sys_tmp.mkdir(parents=True, exist_ok=True)
        env["TMPDIR"] = str(sys_tmp)
        trace_path = (run_dir / "trace.jsonl") if enable_trace else None

        try:
            svc = setup_service_state(ket_bin, ws_dir, state, env, trace_path, fixture_meta)
            lens_out = run_dir / "spawned-lens"
            if cmd_name == "status":
                argv = ["status"]
                allow_nonzero = False
            elif cmd_name == "check":
                apply_small_edit(ws_dir, fixture_meta, run_idx)
                argv = ["check", "--unsafe-unsandboxed-witnesses"]
                # Large external repos and partial 400-file slices may not compile standalone or declare env keys.
                allow_nonzero = not fixture_meta.get("self_consistent", False)
            elif cmd_name == "land":
                apply_small_edit(ws_dir, fixture_meta, run_idx)
                argv = ["land", "-m", f"bench-{run_idx}", "--unsafe-unsandboxed-witnesses"]
                allow_nonzero = not fixture_meta.get("self_consistent", False)
            elif cmd_name == "sync":
                argv = ["sync"]
                allow_nonzero = False
            elif cmd_name == "lens_spawn":
                argv = ["lens", "spawn", f"agent-{run_idx}", str(lens_out)]
                allow_nonzero = False
            elif cmd_name == "watch_once":
                argv = ["watch", "--once"]
                allow_nonzero = False
            else:
                raise ValueError(f"Unsupported command {cmd_name}")

            trial = run_timed_command(
                ket_bin,
                cmd_name,
                argv,
                ws_dir,
                env,
                trace_path,
                svc["daemon_pid"],
                allow_nonzero=allow_nonzero,
            )
            trial["daemon_start_ms"] = svc["daemon_start_ms"]
            trials.append(trial)
        finally:
            stop_daemon(ket_bin, ws_dir, env)
            shutil.rmtree(run_dir, ignore_errors=True)
    return {"trials": trials}


def run_uninstrumented_check(unmod_bin: Path, traced_bin: Path, base_ws: Path, ket_home: Path, fixture_meta: dict, tmp_root: Path, runs: int):
    checks = []
    for cmd_name, state in (("status", "absent"), ("sync", "absent"), ("land", "warm")):
        u = benchmark_command_state(unmod_bin, base_ws, ket_home, fixture_meta, cmd_name, state, runs, tmp_root / "u", enable_trace=False)
        toff = benchmark_command_state(traced_bin, base_ws, ket_home, fixture_meta, cmd_name, state, runs, tmp_root / "toff", enable_trace=False)
        ton = benchmark_command_state(traced_bin, base_ws, ket_home, fixture_meta, cmd_name, state, runs, tmp_root / "ton", enable_trace=True)
        checks.append({
            "command": cmd_name,
            "state": state,
            "unmodified_wall_ms": [t["wall_ms"] for t in u["trials"]],
            "traced_off_wall_ms": [t["wall_ms"] for t in toff["trials"]],
            "traced_on_wall_ms": [t["wall_ms"] for t in ton["trials"]],
        })
    return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "fixture",
        choices=[
            "small",
            "rust_verify",
            "ts_verify",
            "rs0",
            "rs1",
            "rs2",
            "ts0",
            "ts1",
            "ts2",
            "rust",
            "kibana",
        ],
    )
    parser.add_argument("out", type=Path, help="Output JSON bundle path")
    parser.add_argument("--source-dir", type=Path, default=None, help="Unpacked source archive for rust/kibana/sample fixtures")
    parser.add_argument("--binary", type=Path, default=Path("target/release/ket"))
    parser.add_argument("--unmodified-binary", type=Path, default=None, help="Optional unmodified starting-commit binary for overhead verification")
    parser.add_argument("--commands", default=",".join(COMMANDS))
    parser.add_argument("--states", default=",".join(STATES))
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--reference-latency", action="store_true")
    parser.add_argument("--markdown-out", type=Path, default=None)
    parser.add_argument("--tmp-dir", type=Path, default=None, help="Parent directory for disposable benchmark temp folders")
    parser.add_argument("--init-taskset", default=None, help="Optional Linux taskset CPU list for ket init (e.g. 0-3 for #439)")
    parser.add_argument("--baseline-kind", choices=["pre-change", "standalone-default"], default="standalone-default")
    parser.add_argument("--notes", default=None, help="Optional environment notes string")
    args = parser.parse_args()

    commands = [c.strip() for c in args.commands.split(",") if c.strip()]
    states = [s.strip() for s in args.states.split(",") if s.strip()]
    for c in commands:
        if c not in COMMANDS:
            parser.error(f"Unknown command {c!r}; expected subset of {COMMANDS}")
    for s in states:
        if s not in STATES:
            parser.error(f"Unknown state {s!r}; expected subset of {STATES}")
    if args.runs < 1:
        parser.error("--runs must be positive")

    ket_bin = args.binary.resolve()
    if not ket_bin.is_file():
        parser.error(f"Binary not found: {ket_bin}")

    git_commit = "unknown"
    try:
        git_commit = sp.check_output(["git", "rev-parse", "--short", "HEAD"], text=True).strip()
    except Exception:
        pass
    compiler = "unknown"
    try:
        compiler = sp.check_output(["rustc", "-V"], text=True).strip()
    except Exception:
        pass

    binaries = [ket_bin, *sorted(ket_bin.parent.glob("ket-lang-*"))]
    bundle = {
        "version": SCHEMA_VERSION,
        "minimum_latency_samples": MINIMUM_LATENCY_SAMPLES,
        "reference_latency": args.reference_latency,
        "environment": {
            "baseline_kind": args.baseline_kind,
            "git_commit": git_commit,
            "platform": platform.platform(),
            "cpu": host_cpu(),
            "ram_gib": round(host_ram_bytes() / 2**30, 1),
            "compiler": compiler,
            "sha512": {p.name: sha512_file(p) for p in binaries if p.is_file() and os.access(p, os.X_OK)},
            **({"notes": args.notes} if args.notes else {}),
        },
        "fixtures": {},
        "gaps": [],
    }

    if args.tmp_dir:
        args.tmp_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f"ket-397-{args.fixture}-", dir=args.tmp_dir) as tmp:
        tmp_root = Path(tmp)
        base_ws = tmp_root / "base-ws"
        ket_home = tmp_root / "base-home"
        ket_home.mkdir()
        fixture_meta = prepare_source_tree(args.fixture, args.source_dir, base_ws)
        if args.init_taskset:
            fixture_meta["init_taskset"] = args.init_taskset

        init_env = os.environ.copy()
        init_env["KET_HOME"] = str(ket_home)
        init_sys_tmp = tmp_root / "init-sys-tmp"
        init_sys_tmp.mkdir(parents=True, exist_ok=True)
        init_env["TMPDIR"] = str(init_sys_tmp)
        t_init = clock()
        init_workspace(ket_bin, base_ws, init_env, taskset_cpus=args.init_taskset)
        fixture_meta["init_ms"] = round((clock() - t_init) * 1000.0, 3)

        if args.unmodified_binary and args.fixture == "small":
            bundle["uninstrumented_check"] = run_uninstrumented_check(
                args.unmodified_binary.resolve(),
                ket_bin,
                base_ws,
                ket_home,
                fixture_meta,
                tmp_root / "uninst",
                min(args.runs, 5),
            )

        results = {}
        for cmd in commands:
            results[cmd] = {}
            for state in states:
                print(f"[{args.fixture}] {cmd} ({state}, runs={args.runs})...", flush=True)
                results[cmd][state] = benchmark_command_state(
                    ket_bin, base_ws, ket_home, fixture_meta, cmd, state, args.runs, tmp_root
                )

        bundle["fixtures"][args.fixture] = {
            "metadata": fixture_meta,
            "results": results,
        }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(bundle, indent=2) + "\n")
    md = render(bundle)
    if args.markdown_out:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text(md + "\n")
    print(md)


if __name__ == "__main__":
    main()
