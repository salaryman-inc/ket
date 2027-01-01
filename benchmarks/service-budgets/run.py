#!/usr/bin/env python3
"""Isolated manual/nightly benchmark runner for Ket service resource budgets (#423).

Measures a single per-user `ket-daemon` service and compares against standalone `ket`
execution inside strictly isolated temporary directories (`KET_HOME`, `KET_SERVICE_STATE_DIR`,
`HOME`, `XDG_CONFIG_HOME`). Never touches user configuration, `~/.ket`, or OS service managers.

Covers:
  - Regime 1 (quiet_idle): zero-IPC window measurement of deduplicated PSS, RSS upper bound,
    sustained CPU %, process-tree wakeups/s, surviving workers, disk writes, unsolicited
    non-loopback network activity, cold workspace processes, loaded graphs, and repo polls.
  - Regime 2 (configured_subscriptions): separated measurement with an active MCP subscription.
  - Regime 3 (active_jobs): multi-repository churn, verification, foreground responsiveness,
    and aggregate memory / cache accounting.
  - Service vs standalone comparisons: discovery, cold wake, warm cache reuse, synchronous
    verification latency, multi-repository churn, and foreground responsiveness.
  - Separate per-workspace and incremental-session measurements referencing locked #377 v1.
"""
import argparse
import hashlib
import hmac
import json
import os
import platform
import secrets
import shutil
import signal
import socket
import struct
import subprocess as sp
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from report import (  # noqa: E402
    SERVICE_CONTRACT,
    deduplicated_tree_memory_mib,
    host_tier_for_ram,
    render,
    validate_bundle,
)

clock = time.perf_counter
WORKER_PREFIXES = ("ket-lang-", "ket-resource-", "ket-probe")


def host_cpu() -> str:
    if platform.system() == "Darwin":
        try:
            return sp.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip()
        except Exception:
            pass
    elif platform.system() == "Linux":
        try:
            for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
        except Exception:
            pass
    return platform.processor() or platform.machine()


def effective_ram_bytes() -> int:
    if platform.system() == "Darwin":
        try:
            return int(sp.check_output(["sysctl", "-n", "hw.memsize"]))
        except Exception:
            return 0
    if platform.system() == "Linux":
        host_mem = 0
        try:
            for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
                if line.startswith("MemTotal:"):
                    host_mem = int(line.split()[1]) * 1024
                    break
        except OSError:
            pass
        for cg_path in (
            Path("/sys/fs/cgroup/memory.max"),
            Path("/sys/fs/cgroup/memory/memory.limit_in_bytes"),
        ):
            try:
                raw = cg_path.read_text(encoding="utf-8").strip()
                if raw.isdigit():
                    limit = int(raw)
                    if 0 < limit < host_mem:
                        return limit
            except OSError:
                pass
        return host_mem
    return 0


def sha512_file(path: Path) -> str:
    h = hashlib.sha512()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_proc_stat(pid: int):
    raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    rparen = raw.rfind(")")
    comm = raw[raw.find("(") + 1 : rparen]
    rest = raw[rparen + 2 :].split()
    ppid = int(rest[1])
    utime = int(rest[11])
    stime = int(rest[12])
    return comm, ppid, utime + stime


def read_proc_status(pid: int) -> dict:
    info = {}
    try:
        for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8").splitlines():
            if ":" not in line:
                continue
            key, val = line.split(":", 1)
            val = val.strip()
            if key in ("VmRSS", "VmHWM", "RssAnon", "RssFile", "RssShmem"):
                parts = val.split()
                n = int(parts[0])
                if len(parts) >= 2 and parts[1].lower() == "kb":
                    n *= 1024
                info[key] = n
            elif key in ("Threads", "voluntary_ctxt_switches", "nonvoluntary_ctxt_switches"):
                info[key] = int(val.split()[0])
    except OSError:
        pass
    return info


def read_proc_thread_csw(pid: int) -> tuple:
    """Sum voluntary and nonvoluntary context switches across all threads of `pid`."""
    task_dir = Path(f"/proc/{pid}/task")
    vol_total = 0
    invol_total = 0
    found = False
    try:
        for tid_dir in task_dir.iterdir():
            status_path = tid_dir / "status"
            try:
                for line in status_path.read_text(encoding="utf-8").splitlines():
                    if line.startswith("voluntary_ctxt_switches:"):
                        vol_total += int(line.split(":", 1)[1].strip().split()[0])
                        found = True
                    elif line.startswith("nonvoluntary_ctxt_switches:"):
                        invol_total += int(line.split(":", 1)[1].strip().split()[0])
                        found = True
            except OSError:
                continue
    except OSError:
        pass
    if found:
        return vol_total, invol_total
    st = read_proc_status(pid)
    return st.get("voluntary_ctxt_switches", 0), st.get("nonvoluntary_ctxt_switches", 0)


def read_proc_smaps_pss(pid: int):
    try:
        for line in Path(f"/proc/{pid}/smaps_rollup").read_text(encoding="utf-8").splitlines():
            if line.startswith("Pss:"):
                parts = line.split()
                val = int(parts[1])
                if len(parts) >= 3 and parts[2].lower() == "kb":
                    val *= 1024
                return val
    except OSError:
        pass
    return None


def read_proc_io(pid: int) -> dict:
    info = {}
    try:
        for line in Path(f"/proc/{pid}/io").read_text(encoding="utf-8").splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                info[k.strip()] = int(v.strip())
    except OSError:
        pass
    return info


def is_loopback_hex_ipv4(hex_addr: str) -> bool:
    try:
        packed = bytes.fromhex(hex_addr)
        if len(packed) != 4:
            return False
        ip = socket.inet_ntoa(packed[::-1])
        return ip.startswith("127.") or ip == "0.0.0.0"
    except Exception:
        return False


def is_loopback_hex_ipv6(hex_addr: str) -> bool:
    if len(hex_addr) != 32:
        return False
    zero = "0" * 32
    loopback_le = "00000000000000000000000001000000"
    loopback_be = "00000000000000000000000000000001"
    return hex_addr in (zero, loopback_le, loopback_be)


def count_non_loopback_sockets_linux(pids) -> int:
    inodes = set()
    for pid in pids:
        fd_dir = Path(f"/proc/{pid}/fd")
        try:
            for entry in fd_dir.iterdir():
                try:
                    target = os.readlink(entry)
                    if target.startswith("socket:[") and target.endswith("]"):
                        inodes.add(target[8:-1])
                except OSError:
                    continue
        except OSError:
            continue
    if not inodes:
        return 0
    non_loopback = 0
    tables = [
        ("/proc/net/tcp", is_loopback_hex_ipv4),
        ("/proc/net/udp", is_loopback_hex_ipv4),
        ("/proc/net/tcp6", is_loopback_hex_ipv6),
        ("/proc/net/udp6", is_loopback_hex_ipv6),
    ]
    for path, check_fn in tables:
        try:
            lines = Path(path).read_text(encoding="utf-8").splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 10:
                continue
            inode = parts[9]
            if inode not in inodes:
                continue
            local_ip = parts[1].split(":")[0]
            remote_ip = parts[2].split(":")[0]
            if not check_fn(local_ip) or not check_fn(remote_ip):
                non_loopback += 1
    return non_loopback


def sample_process_tree(root_pid: int) -> dict:
    if platform.system() == "Linux":
        children_by_ppid = {}
        stats = {}
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            try:
                comm, ppid, ticks = parse_proc_stat(pid)
                stats[pid] = (comm, ppid, ticks)
                children_by_ppid.setdefault(ppid, []).append(pid)
            except OSError:
                continue
        if root_pid not in stats:
            return {"alive": False, "procs": [], "worker_count": 0}
        tree_pids = []
        queue = [root_pid]
        seen = {root_pid}
        while queue:
            cur = queue.pop(0)
            tree_pids.append(cur)
            for child in children_by_ppid.get(cur, ()):
                if child not in seen:
                    seen.add(child)
                    queue.append(child)

        clk_tck = float(os.sysconf("SC_CLK_TCK"))
        procs = []
        total_cpu_secs = 0.0
        total_vol_csw = 0
        total_invol_csw = 0
        total_io_write_bytes = 0
        total_io_wchar = 0
        worker_count = 0
        cold_subprocesses = 0

        for pid in tree_pids:
            comm, _, ticks = stats[pid]
            st = read_proc_status(pid)
            pss = read_proc_smaps_pss(pid)
            io_info = read_proc_io(pid)
            rss = st.get("VmRSS", 0)
            is_main = pid == root_pid
            if not is_main:
                if comm.startswith(WORKER_PREFIXES):
                    worker_count += 1
                else:
                    cold_subprocesses += 1
            total_cpu_secs += ticks / clk_tck
            vol_csw, invol_csw = read_proc_thread_csw(pid)
            total_vol_csw += vol_csw
            total_invol_csw += invol_csw
            total_io_write_bytes += io_info.get("write_bytes", 0)
            total_io_wchar += io_info.get("wchar", 0)
            procs.append({
                "pid": pid,
                "comm": comm,
                "is_main": is_main,
                "rss_bytes": rss,
                "pss_bytes": pss,
                "threads": st.get("Threads", 0),
            })

        mem = deduplicated_tree_memory_mib(procs)
        return {
            "alive": True,
            "timestamp": clock(),
            "procs": procs,
            "memory": mem,
            "cpu_secs": total_cpu_secs,
            "voluntary_ctxt_switches": total_vol_csw,
            "nonvoluntary_ctxt_switches": total_invol_csw,
            "io_write_bytes": total_io_write_bytes,
            "io_wchar": total_io_wchar,
            "worker_count": worker_count,
            "non_worker_children": cold_subprocesses,
            "non_loopback_sockets": count_non_loopback_sockets_linux(tree_pids),
        }

    # Portable ps fallback (e.g. macOS; RSS upper bound, no PSS deduplication).
    out = sp.check_output(["ps", "-axo", "pid=,ppid=,rss=,comm="], text=True)
    rows = []
    for line in out.splitlines():
        parts = line.split(None, 3)
        if len(parts) == 4:
            rows.append((int(parts[0]), int(parts[1]), int(parts[2]) * 1024, os.path.basename(parts[3].strip())))
    by_pid = {p: (pp, rss, comm) for p, pp, rss, comm in rows}
    if root_pid not in by_pid:
        return {"alive": False, "procs": [], "worker_count": 0}
    ids = {root_pid}
    for _ in range(6):
        added = {p for p, pp, _, _ in rows if pp in ids and p not in ids}
        if not added:
            break
        ids.update(added)
    procs = []
    worker_count = 0
    for pid in sorted(ids):
        _, rss, comm = by_pid[pid]
        is_main = pid == root_pid
        if not is_main and comm.startswith(WORKER_PREFIXES):
            worker_count += 1
        procs.append({"pid": pid, "comm": comm, "is_main": is_main, "rss_bytes": rss, "pss_bytes": None})
    mem = deduplicated_tree_memory_mib(procs)
    return {
        "alive": True,
        "timestamp": clock(),
        "procs": procs,
        "memory": mem,
        "cpu_secs": 0.0,
        "voluntary_ctxt_switches": 0,
        "nonvoluntary_ctxt_switches": 0,
        "io_write_bytes": 0,
        "io_wchar": 0,
        "worker_count": worker_count,
        "non_worker_children": max(0, len(procs) - 1 - worker_count),
        "non_loopback_sockets": 0,
    }


def snapshot_dir_tree(roots) -> dict:
    snap = {}
    for root in roots:
        root = Path(root)
        if not root.exists():
            continue
        for dirpath, _, filenames in os.walk(root):
            for name in filenames:
                p = Path(dirpath) / name
                try:
                    st = p.lstat()
                    snap[str(p)] = (st.st_size, st.st_mtime_ns)
                except OSError:
                    continue
    return snap


def diff_dir_snapshots(before: dict, after: dict) -> dict:
    changed = []
    added_or_grown_bytes = 0
    for path, (size_after, mtime_after) in after.items():
        prev = before.get(path)
        if prev is None:
            changed.append(path)
            added_or_grown_bytes += size_after
        elif prev != (size_after, mtime_after):
            changed.append(path)
            added_or_grown_bytes += max(0, size_after - prev[0])
    return {"changed_files": changed, "written_bytes_lower_bound": added_or_grown_bytes}


class ServiceControlClient:
    """Minimal authenticated client for `ket-daemon`'s `/control/*` loopback endpoint."""

    def __init__(self, state_dir: Path):
        self.state_dir = state_dir
        self.desc = json.loads((state_dir / "control.json").read_text(encoding="utf-8"))
        self.secret = bytes.fromhex(self.desc["controlSecretHex"])
        self.service_id = self.desc["serviceId"]
        self.service_epoch = int(self.desc["serviceEpoch"])
        self.addr = self.desc["addr"]

    def _mac(self, method: str, path: str, nonce: str, body: bytes) -> str:
        msg = (
            b"ket-service-control-v1:"
            + self.service_id.encode("utf-8")
            + b"\x00"
            + struct.pack(">Q", self.service_epoch)
            + b"\x00"
            + method.encode("utf-8")
            + b"\x00"
            + path.encode("utf-8")
            + b"\x00"
            + nonce.encode("utf-8")
            + b"\x00"
            + body
        )
        return hmac.new(self.secret, msg, hashlib.sha256).hexdigest()

    def request(self, method: str, path: str, payload=None, timeout: float = 15.0):
        body = b"" if payload is None else json.dumps(payload).encode("utf-8")
        nonce = secrets.token_hex(16)
        mac = self._mac(method, path, nonce, body)
        headers = {
            "X-Ket-Control-Nonce": nonce,
            "X-Ket-Control-Mac": mac,
        }
        if payload is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(
            f"{self.addr}{path}",
            data=(body if method == "POST" else None),
            headers=headers,
            method=method,
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw.decode("utf-8")) if raw else None)

    def status(self):
        _, body = self.request("GET", "/control/status")
        return body

    def register(self, repo_path: Path, trigger: str = "clone"):
        _, body = self.request("POST", "/control/register", {"path": str(repo_path), "trigger": trigger})
        return body

    def sweep(self):
        _, body = self.request("POST", "/control/sweep", {})
        return body

    def disable(self):
        _, body = self.request("POST", "/control/disable", {})
        return body


def build_synthetic_repo(dest: Path, repo_index: int, modules_per_repo: int, ket_bin: Path, env: dict):
    src = dest / "src"
    src.mkdir(parents=True, exist_ok=True)
    for m in range(modules_per_repo):
        (src / f"mod_{m}.rs").write_text(
            f"pub fn get_value_{repo_index}_{m}(x: i64) -> i64 {{\n"
            f"    let step = x + {m + 1};\n"
            f"    step * 2 + {repo_index}\n"
            f"}}\n\n"
            f"pub fn check_pair_{repo_index}_{m}(a: i64, b: i64) -> i64 {{\n"
            f"    get_value_{repo_index}_{m}(a) + b\n"
            f"}}\n",
            encoding="utf-8",
        )
    (dest / "helper.py").write_text(
        f"def get_summary_{repo_index}(n):\n"
        f"    return n + {repo_index + 1}\n",
        encoding="utf-8",
    )
    (dest / "README.md").write_text(f"# Service Budget Fixture Repo {repo_index}\n", encoding="utf-8")
    init_env = dict(env)
    init_env["KET_SERVICE_MODE"] = "embedded"
    res = sp.run(
        [str(ket_bin), "init", "--actor", "bench-user"],
        cwd=dest,
        env=init_env,
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"ket init failed in {dest}: {res.stderr}\n{res.stdout}")


def mcp_rpc(proc, req_id: int, method: str, params: dict):
    t0 = clock()
    msg = json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params})
    proc.stdin.write(msg + "\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    elapsed_ms = (clock() - t0) * 1000.0
    if not line:
        stderr = proc.stderr.read() if proc.stderr else ""
        raise RuntimeError(f"EOF on MCP {method}; stderr={stderr[:800]}")
    resp = json.loads(line)
    if "error" in resp:
        raise RuntimeError(f"MCP RPC error on {method}: {resp['error']}")
    return resp["result"], elapsed_ms


def start_mcp_serve(ket_bin: Path, repo: Path, env: dict, cert_file: Path = None, key_file: Path = None, backend: str = None):
    cmd = [str(ket_bin), "serve", str(repo), "--profile", "agent"]
    if backend:
        cmd.extend(["--backend", backend])
    if cert_file and key_file:
        cmd.extend(["--cert", str(cert_file), "--key", str(key_file)])
    proc = sp.Popen(
        cmd,
        stdin=sp.PIPE,
        stdout=sp.PIPE,
        stderr=sp.PIPE,
        text=True,
        env=env,
    )
    mcp_rpc(
        proc,
        1,
        "initialize",
        {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "ket-423-bench", "version": "1.0"},
        },
    )
    return proc


def stop_proc(proc, timeout: float = 10.0):
    if proc is None:
        return
    try:
        if proc.stdin and not proc.stdin.closed:
            proc.stdin.close()
    except OSError:
        pass
    try:
        proc.wait(timeout=timeout)
    except sp.TimeoutExpired:
        proc.terminate()
        try:
            proc.wait(timeout=3.0)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()


def run_cli_timed(ket_bin: Path, args: list, cwd: Path, env: dict) -> tuple:
    t0 = clock()
    res = sp.run(
        [str(ket_bin), *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    elapsed_ms = (clock() - t0) * 1000.0
    if res.returncode != 0:
        raise RuntimeError(
            f"CLI command failed ({' '.join(args)}, rc={res.returncode}): "
            f"stderr={res.stderr[:800]} stdout={res.stdout[:400]}"
        )
    return elapsed_ms, res.stdout


def wait_for_service_ready(state_dir: Path, proc, timeout: float = 15.0):
    deadline = clock() + timeout
    while clock() < deadline:
        if proc.poll() is not None:
            stderr = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"ket-daemon exited early (rc={proc.returncode}): {stderr[:800]}")
        if (state_dir / "service.json").is_file() and (state_dir / "control.json").is_file():
            try:
                ctl = ServiceControlClient(state_dir)
                ctl.status()
                return ctl
            except Exception:
                pass
        time.sleep(0.05)
    raise RuntimeError("Timed out waiting for ket-daemon service.json and control.json")


def ensure_all_cold(ctl: ServiceControlClient, wait_secs: float = 6.0):
    deadline = clock() + wait_secs
    while clock() < deadline:
        ctl.sweep()
        st = ctl.status()
        if st["host"]["residentCount"] == 0:
            return st
        time.sleep(0.25)
    return ctl.status()


def run_benchmark(args) -> dict:
    ket_bin = args.ket_bin.resolve()
    daemon_bin = args.daemon_bin.resolve()
    if not ket_bin.is_file():
        raise FileNotFoundError(f"ket binary not found: {ket_bin}")
    if not daemon_bin.is_file():
        raise FileNotFoundError(f"ket-daemon binary not found: {daemon_bin}")

    tmp_parent = args.tmp_dir if args.tmp_dir else (Path("/var/tmp") if Path("/var/tmp").is_dir() else None)
    if tmp_parent:
        Path(tmp_parent).mkdir(parents=True, exist_ok=True)
    tmp_root = Path(tempfile.mkdtemp(prefix="ket-423-service-", dir=tmp_parent))

    daemon_proc = None
    extra_procs = []
    try:
        home_dir = tmp_root / "home"
        ket_home = tmp_root / "ket-home"
        state_dir = tmp_root / "service-state"
        std_state_dir = tmp_root / "standalone-state"
        repos_dir = tmp_root / "repos"
        std_repos_dir = tmp_root / "std-repos"
        for d in (home_dir, ket_home, state_dir, std_state_dir, repos_dir, std_repos_dir):
            d.mkdir(parents=True, exist_ok=True)

        orig_home = os.environ.get("HOME")
        base_env = os.environ.copy()
        if orig_home:
            base_env.setdefault("RUSTUP_HOME", str(Path(orig_home) / ".rustup"))
            base_env.setdefault("CARGO_HOME", str(Path(orig_home) / ".cargo"))
        base_env.update({
            "HOME": str(home_dir),
            "XDG_CONFIG_HOME": str(home_dir / ".config"),
            "XDG_DATA_HOME": str(home_dir / ".local" / "share"),
            "KET_HOME": str(ket_home),
            "KET_SERVICE_STATE_DIR": str(state_dir),
        })
        if tmp_parent:
            base_env["TMPDIR"] = str(tmp_parent)
        svc_env = dict(base_env, KET_SERVICE_MODE="service")
        std_env = dict(base_env, KET_SERVICE_MODE="embedded", KET_SERVICE_STATE_DIR=str(std_state_dir))

        # Build isolated disposable repositories (and identical copies for the standalone arm).
        repos = []
        std_repos = []
        for i in range(args.repo_count):
            repo_dir = repos_dir / f"repo_{i}"
            build_synthetic_repo(repo_dir, i, args.modules_per_repo, ket_bin, std_env)
            repos.append(repo_dir)
            std_repo_dir = std_repos_dir / f"repo_{i}"
            shutil.copytree(repo_dir, std_repo_dir)
            std_repos.append(std_repo_dir)

        # Provision an isolated scoped agent cert+key on repos[0] for authenticated service MCP probes.
        spawn_out = sp.check_output(
            [str(ket_bin), "lens", "spawn", "bench-agent", str(tmp_root / "agent-lens"), "--json"],
            cwd=repos[0],
            env=std_env,
            text=True,
        )
        spawn_info = json.loads(spawn_out)
        agent_cert_file = Path(spawn_info["certFile"])
        agent_key_file = Path(spawn_info["keyFile"])

        # Capture host baseline before starting service.
        ram_bytes = effective_ram_bytes()
        tier = host_tier_for_ram(ram_bytes)
        load_1m = os.getloadavg()[0] if hasattr(os, "getloadavg") else None
        cores = os.cpu_count() or 1
        noisy_host = bool(args.noisy_host or (load_1m is not None and load_1m > max(0.5, cores * 0.1)))

        # Launch isolated ket-daemon with fast unload for deterministic cold transitions.
        daemon_cmd = [
            str(daemon_bin),
            "run",
            "--state-dir",
            str(state_dir),
            "--port",
            "0",
            "--workspace-unload-secs",
            str(args.workspace_unload_secs),
            "--pressure-idle-secs",
            "1",
            "--log-file",
            str(state_dir / "service.log"),
        ]
        if args.max_resident:
            daemon_cmd.extend(["--max-resident", str(args.max_resident)])
        daemon_proc = sp.Popen(
            daemon_cmd,
            stdin=sp.DEVNULL,
            stdout=sp.PIPE,
            stderr=sp.PIPE,
            text=True,
            env=svc_env,
        )
        ctl = wait_for_service_ready(state_dir, daemon_proc)

        # Register all repos in Cold state without opening or warming any of them.
        for repo in repos:
            reg = ctl.register(repo, trigger="clone")
            if reg.get("wasResident"):
                raise RuntimeError(f"Expected cold registration for {repo}")

        # Verify instrumentation snapshot cost before quiet idle window.
        snap_times_ms = []
        for _ in range(5):
            t0 = clock()
            sample_process_tree(daemon_proc.pid)
            snap_times_ms.append((clock() - t0) * 1000.0)
        proc_snapshot_ms = round(sum(snap_times_ms) / len(snap_times_ms), 3)

        # ---- Regime 1: Quiet idle (0 resident repos, N cold repos, zero IPC during window) ----
        st_pre_idle = ctl.status()
        pre_open_counts = {s["storeKey"]: s["openCount"] for s in st_pre_idle["host"]["slots"]}
        if st_pre_idle["host"]["residentCount"] != 0:
            raise RuntimeError(f"Expected 0 resident repos before quiet idle, got {st_pre_idle['host']['residentCount']}")

        time.sleep(args.warmup_secs)
        watched_dirs = [state_dir, *[r / ".ket" for r in repos]]
        fs_t0 = snapshot_dir_tree(watched_dirs)
        t0_snap = sample_process_tree(daemon_proc.pid)
        t0_wall = clock()
        time.sleep(args.idle_window_secs)
        t1_wall = clock()
        t1_snap = sample_process_tree(daemon_proc.pid)
        fs_t1 = snapshot_dir_tree(watched_dirs)
        st_post_idle = ctl.status()

        idle_elapsed = max(1e-6, t1_wall - t0_wall)
        cpu_delta = max(0.0, t1_snap["cpu_secs"] - t0_snap["cpu_secs"])
        idle_cpu_pct = round((cpu_delta / idle_elapsed) * 100.0, 4)
        csw_delta = max(
            0,
            (t1_snap["voluntary_ctxt_switches"] + t1_snap["nonvoluntary_ctxt_switches"])
            - (t0_snap["voluntary_ctxt_switches"] + t0_snap["nonvoluntary_ctxt_switches"]),
        )
        idle_wakeups_per_sec = round(csw_delta / idle_elapsed, 3)
        fs_diff = diff_dir_snapshots(fs_t0, fs_t1)
        io_write_delta = max(0, t1_snap["io_write_bytes"] - t0_snap["io_write_bytes"])
        idle_disk_write_bytes = max(io_write_delta, fs_diff["written_bytes_lower_bound"])
        idle_unsolicited_net = max(t0_snap["non_loopback_sockets"], t1_snap["non_loopback_sockets"])
        post_open_counts = {s["storeKey"]: s["openCount"] for s in st_post_idle["host"]["slots"]}
        idle_repo_polls = sum(
            max(0, post_open_counts.get(k, 0) - pre_open_counts.get(k, 0))
            for k in post_open_counts
        )
        idle_mem_samples = [t0_snap["memory"]["total_mib"], t1_snap["memory"]["total_mib"]]
        idle_rss_max = max(t0_snap["memory"]["rss_total_mib"], t1_snap["memory"]["rss_total_mib"])
        idle_workers = max(t0_snap["worker_count"], t1_snap["worker_count"])
        idle_cold_procs = max(t0_snap["non_worker_children"], t1_snap["non_worker_children"])
        idle_loaded_graphs = st_post_idle["host"]["residentCount"]

        # Compare instrumentation overhead: 1 Hz control-polled idle over a short 3s window.
        polled_t0 = sample_process_tree(daemon_proc.pid)
        polled_w0 = clock()
        for _ in range(3):
            ctl.status()
            time.sleep(1.0)
        polled_w1 = clock()
        polled_t1 = sample_process_tree(daemon_proc.pid)
        polled_elapsed = max(1e-6, polled_w1 - polled_w0)
        polled_cpu_pct = round(((polled_t1["cpu_secs"] - polled_t0["cpu_secs"]) / polled_elapsed) * 100.0, 4)
        polled_wakeups = round(
            (
                (polled_t1["voluntary_ctxt_switches"] + polled_t1["nonvoluntary_ctxt_switches"])
                - (polled_t0["voluntary_ctxt_switches"] + polled_t0["nonvoluntary_ctxt_switches"])
            )
            / polled_elapsed,
            3,
        )

        # ---- Regime 2: Configured subscriptions (separated from quiet_idle) ----
        sub_proc = start_mcp_serve(
            ket_bin, repos[0], svc_env, cert_file=agent_cert_file, key_file=agent_key_file, backend="service"
        )
        extra_procs.append(sub_proc)
        res_list, _ = mcp_rpc(sub_proc, 2, "resources/list", {})
        sub_uri = res_list["resources"][0]["uri"]
        mcp_rpc(
            sub_proc,
            3,
            "resources/subscribe",
            {"uri": sub_uri},
        )
        time.sleep(1.0)
        sub_fs0 = snapshot_dir_tree(watched_dirs)
        sub_t0 = sample_process_tree(daemon_proc.pid)
        sub_w0 = clock()
        time.sleep(args.subscription_window_secs)
        sub_w1 = clock()
        sub_t1 = sample_process_tree(daemon_proc.pid)
        sub_fs1 = snapshot_dir_tree(watched_dirs)
        sub_st = ctl.status()
        sub_elapsed = max(1e-6, sub_w1 - sub_w0)
        sub_regime = {
            "active_subscriptions": max(1, sub_st.get("activeSessions", 1)),
            "resident_repos": sub_st["host"]["residentCount"],
            "cpu_percent": round(max(0.0, sub_t1["cpu_secs"] - sub_t0["cpu_secs"]) / sub_elapsed * 100.0, 4),
            "wakeups_per_sec": round(
                max(
                    0,
                    (sub_t1["voluntary_ctxt_switches"] + sub_t1["nonvoluntary_ctxt_switches"])
                    - (sub_t0["voluntary_ctxt_switches"] + sub_t0["nonvoluntary_ctxt_switches"]),
                )
                / sub_elapsed,
                3,
            ),
            "resident_pss_mib": max(sub_t0["memory"]["total_mib"], sub_t1["memory"]["total_mib"]),
            "resident_rss_mib": max(sub_t0["memory"]["rss_total_mib"], sub_t1["memory"]["rss_total_mib"]),
            "idle_workers": max(sub_t0["worker_count"], sub_t1["worker_count"]),
            "disk_write_bytes": max(
                max(0, sub_t1["io_write_bytes"] - sub_t0["io_write_bytes"]),
                diff_dir_snapshots(sub_fs0, sub_fs1)["written_bytes_lower_bound"],
            ),
            "unsolicited_network": max(sub_t0["non_loopback_sockets"], sub_t1["non_loopback_sockets"]),
            "notes": "Live `ket serve` MCP session with `resources/subscribe` routed through per-user service.",
        }
        stop_proc(sub_proc)
        extra_procs.remove(sub_proc)

        # Wait for workspace to unload back to cold so subsequent cold-wake probes start cold.
        time.sleep(args.workspace_unload_secs + 0.5)
        ensure_all_cold(ctl, wait_secs=max(4.0, args.workspace_unload_secs + 4.0))

        # ---- Phase 3: Discovery, Cold Wake, Warm Cache Reuse, Verification Latency ----
        discovery_ms = []
        for _ in range(args.samples):
            ms, _ = run_cli_timed(ket_bin, ["service", "status", "--json"], repos[0], svc_env)
            discovery_ms.append(round(ms, 3))

        cold_wake_svc_ms = []
        cold_wake_std_ms = []
        for i in range(min(args.samples, len(repos))):
            ms_std, _ = run_cli_timed(ket_bin, ["status", "--json"], std_repos[i], std_env)
            cold_wake_std_ms.append(round(ms_std, 3))
            ms_svc, _ = run_cli_timed(ket_bin, ["status", "--json"], repos[i], svc_env)
            cold_wake_svc_ms.append(round(ms_svc, 3))

        # Warm cache reuse on repos[0] (already resident in service).
        warm_reuse_svc_ms = []
        warm_reuse_std_ms = []
        run_cli_timed(ket_bin, ["status", "--json"], repos[0], svc_env)
        for _ in range(args.samples):
            ms_svc, _ = run_cli_timed(ket_bin, ["status", "--json"], repos[0], svc_env)
            warm_reuse_svc_ms.append(round(ms_svc, 3))
            ms_std, _ = run_cli_timed(ket_bin, ["status", "--json"], std_repos[0], std_env)
            warm_reuse_std_ms.append(round(ms_std, 3))

        # Synchronous verification latency (`ket check --json`): service vs standalone.
        verif_svc_ms = []
        verif_std_ms = []
        for _ in range(args.verification_samples):
            ms_svc, _ = run_cli_timed(ket_bin, ["check", "--json"], repos[0], svc_env)
            verif_svc_ms.append(round(ms_svc, 3))
            ms_std, _ = run_cli_timed(ket_bin, ["check", "--json"], std_repos[0], std_env)
            verif_std_ms.append(round(ms_std, 3))

        # ---- Phase 4: Multi-repo churn, aggregate memory, and foreground responsiveness ----
        stop_mon = threading.Event()
        mon_samples = []

        def monitor_daemon():
            while not stop_mon.is_set():
                try:
                    snap = sample_process_tree(daemon_proc.pid)
                    if snap.get("alive"):
                        mon_samples.append(snap)
                except Exception:
                    pass
                stop_mon.wait(0.1)

        mon_thread = threading.Thread(target=monitor_daemon, daemon=True)
        mon_thread.start()
        churn_t0 = sample_process_tree(daemon_proc.pid)
        churn_w0 = clock()

        churn_svc_ms = []
        churn_std_ms = []
        agg_cache_mib_samples = []
        agg_resident_mib_samples = []
        for r in range(args.churn_rounds):
            for repo in repos:
                ms_svc, _ = run_cli_timed(ket_bin, ["status", "--json"], repo, svc_env)
                churn_svc_ms.append(round(ms_svc, 3))
                st = ctl.status()
                agg_cache_mib_samples.append(
                    round(
                        (st["host"]["totalScopedCacheBytes"] + st["host"]["totalAttributedLiveBytes"])
                        / (2**20),
                        3,
                    )
                )
                snap = sample_process_tree(daemon_proc.pid)
                if snap.get("alive"):
                    agg_resident_mib_samples.append(snap["memory"]["total_mib"])
            if r == 0:
                for repo in std_repos:
                    ms_std, _ = run_cli_timed(ket_bin, ["status", "--json"], repo, std_env)
                    churn_std_ms.append(round(ms_std, 3))

        # Foreground responsiveness: interactive `ket_search` on repos[0] while background churn hits repos[1..].
        fg_svc_proc = start_mcp_serve(
            ket_bin, repos[0], svc_env, cert_file=agent_cert_file, key_file=agent_key_file, backend="service"
        )
        extra_procs.append(fg_svc_proc)
        mcp_rpc(fg_svc_proc, 2, "tools/call", {"name": "ket_search", "arguments": {"query": "get", "limit": 5}})

        bg_stop = threading.Event()

        def bg_churn_loop(env_map, repo_list, stop_ev):
            idx = 1
            while not stop_ev.is_set():
                target_repo = repo_list[idx % len(repo_list)]
                if target_repo == repo_list[0] and len(repo_list) > 1:
                    idx += 1
                    target_repo = repo_list[idx % len(repo_list)]
                sp.run(
                    [str(ket_bin), "status", "--json"],
                    cwd=target_repo,
                    env=env_map,
                    stdout=sp.DEVNULL,
                    stderr=sp.DEVNULL,
                    check=False,
                )
                idx += 1

        bg_thread = threading.Thread(target=bg_churn_loop, args=(svc_env, repos, bg_stop), daemon=True)
        bg_thread.start()
        fg_svc_ms = []
        try:
            for i in range(args.foreground_samples):
                _, ms = mcp_rpc(
                    fg_svc_proc,
                    10 + i,
                    "tools/call",
                    {"name": "ket_search", "arguments": {"query": "get", "limit": 5}},
                )
                fg_svc_ms.append(round(ms, 3))
        finally:
            bg_stop.set()
            bg_thread.join(timeout=10.0)
        stop_proc(fg_svc_proc)
        extra_procs.remove(fg_svc_proc)

        # Standalone foreground responsiveness counterpart.
        fg_std_proc = start_mcp_serve(ket_bin, std_repos[0], std_env, backend="embedded")
        extra_procs.append(fg_std_proc)
        mcp_rpc(fg_std_proc, 2, "tools/call", {"name": "ket_search", "arguments": {"query": "get", "limit": 5}})
        bg_stop_std = threading.Event()
        bg_thread_std = threading.Thread(target=bg_churn_loop, args=(std_env, std_repos, bg_stop_std), daemon=True)
        bg_thread_std.start()
        fg_std_ms = []
        try:
            for i in range(args.foreground_samples):
                _, ms = mcp_rpc(
                    fg_std_proc,
                    10 + i,
                    "tools/call",
                    {"name": "ket_search", "arguments": {"query": "get", "limit": 5}},
                )
                fg_std_ms.append(round(ms, 3))
        finally:
            bg_stop_std.set()
            bg_thread_std.join(timeout=10.0)
        stop_proc(fg_std_proc)
        extra_procs.remove(fg_std_proc)

        churn_w1 = clock()
        churn_t1 = sample_process_tree(daemon_proc.pid)
        stop_mon.set()
        mon_thread.join(timeout=5.0)

        active_elapsed = max(1e-6, churn_w1 - churn_w0)
        peak_mon_pss = max((s["memory"]["total_mib"] for s in mon_samples), default=churn_t1["memory"]["total_mib"])
        peak_mon_rss = max((s["memory"]["rss_total_mib"] for s in mon_samples), default=churn_t1["memory"]["rss_total_mib"])
        peak_mon_workers = max((s["worker_count"] for s in mon_samples), default=0)
        active_st = ctl.status()
        active_jobs_regime = {
            "concurrent_jobs": 2,
            "resident_repos": active_st["host"]["residentCount"],
            "cpu_percent": round(max(0.0, churn_t1["cpu_secs"] - churn_t0["cpu_secs"]) / active_elapsed * 100.0, 4),
            "wakeups_per_sec": round(
                max(
                    0,
                    (churn_t1["voluntary_ctxt_switches"] + churn_t1["nonvoluntary_ctxt_switches"])
                    - (churn_t0["voluntary_ctxt_switches"] + churn_t0["nonvoluntary_ctxt_switches"]),
                )
                / active_elapsed,
                3,
            ),
            "peak_pss_mib": peak_mon_pss,
            "peak_rss_mib": peak_mon_rss,
            "peak_workers": peak_mon_workers,
            "notes": f"Multi-repo churn ({args.repo_count} repos x {args.churn_rounds} rounds) + concurrent foreground MCP search.",
        }

        # ---- Phase 5: Separate per-workspace & incremental session measurements ----
        # Single-workspace standalone active_small sample (strictly separate from aggregate service).
        pw_proc = start_mcp_serve(ket_bin, std_repos[0], std_env, backend="embedded")
        extra_procs.append(pw_proc)
        mcp_rpc(pw_proc, 2, "tools/call", {"name": "ket_search", "arguments": {"query": "get", "limit": 5}})
        pw_snap = sample_process_tree(pw_proc.pid)
        stop_proc(pw_proc)
        extra_procs.remove(pw_proc)

        # Incremental session cost: 1 vs 3 concurrent MCP sessions attached to same resident repo in service.
        sess1 = start_mcp_serve(
            ket_bin, repos[0], svc_env, cert_file=agent_cert_file, key_file=agent_key_file, backend="service"
        )
        extra_procs.append(sess1)
        mcp_rpc(sess1, 2, "tools/call", {"name": "ket_search", "arguments": {"query": "get", "limit": 5}})
        snap_1_daemon = sample_process_tree(daemon_proc.pid)
        snap_1_client = sample_process_tree(sess1.pid)
        base_1_mib = snap_1_daemon["memory"]["total_mib"] + snap_1_client["memory"]["total_mib"]

        sess2 = start_mcp_serve(
            ket_bin, repos[0], svc_env, cert_file=agent_cert_file, key_file=agent_key_file, backend="service"
        )
        sess3 = start_mcp_serve(
            ket_bin, repos[0], svc_env, cert_file=agent_cert_file, key_file=agent_key_file, backend="service"
        )
        extra_procs.extend([sess2, sess3])
        mcp_rpc(sess2, 2, "tools/call", {"name": "ket_search", "arguments": {"query": "get", "limit": 5}})
        mcp_rpc(sess3, 2, "tools/call", {"name": "ket_search", "arguments": {"query": "get", "limit": 5}})
        snap_3_daemon = sample_process_tree(daemon_proc.pid)
        snap_3_clients = sum(sample_process_tree(p.pid)["memory"]["total_mib"] for p in (sess1, sess2, sess3))
        total_3_mib = snap_3_daemon["memory"]["total_mib"] + snap_3_clients
        inc_per_session_mib = round(max(0.0, (total_3_mib - base_1_mib) / 2.0), 3)
        for p in (sess3, sess2, sess1):
            stop_proc(p)
            extra_procs.remove(p)

        # Clean shutdown of ket-daemon.
        try:
            ctl.disable()
        except Exception:
            pass
        stop_proc(daemon_proc, timeout=10.0)
        daemon_proc = None

        git_rev = "unknown"
        try:
            git_rev = sp.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=HERE.parent.parent, text=True).strip()
        except Exception:
            pass
        rustc_v = "unknown"
        try:
            rustc_v = sp.check_output(["rustc", "-V"], text=True).strip()
        except Exception:
            pass

        hardware_gaps = [
            f"Only local host tier `{tier['name']}` ({ram_bytes / (2**30):.2f} GiB effective RAM, {platform.system()} {platform.machine()}) was measured; physical 8 GiB and 16 GiB laptops remain unmeasured.",
            "Apple M4 Max 64 GiB macOS arm64 reference host (#377 latency reference) and Windows user-context Scheduled Task host were not measured on this machine.",
            "Full pinned #377 rust-lang/rust (260,548 nodes) and elastic/kibana (442,527 nodes) corpora were not ingested locally in this synthetic multi-repo run; aggregate ingestion peak reflects synthetic repos only.",
            f"Quiet idle window was {args.idle_window_secs} s (warmup {args.warmup_secs} s); multi-minute/multi-hour manual or nightly soak runs on an idle host are required before freezing limits.",
            "Observed wakeups include `ket-daemon`'s current 250 ms `serve_until_shutdown` idle sweep loop (~4 Hz); eliminating periodic wakeups belongs to #412 and was intentionally not changed here.",
        ]
        if noisy_host:
            hardware_gaps.insert(
                0,
                f"Shared/noisy host warning: 1-minute load average was {load_1m:.2f} across {cores} cores before the run; timings are observational only.",
            )

        workload_name = f"synthetic_{args.repo_count}repos_{args.modules_per_repo}mods"
        bundle = {
            "contract_id": "ket-service-budgets",
            "version": 1,
            "description": (
                f"Local isolated measurement at {git_rev} · {platform.platform()} · "
                f"{args.repo_count} synthetic Rust+Python repos ({args.modules_per_repo} Rust modules each) · "
                f"N={args.samples} discovery/warm, N={args.foreground_samples} foreground, "
                f"N={args.verification_samples} verification. Observational only; proposed limits unfrozen."
            ),
            "git_revision": git_rev,
            "compiler": rustc_v,
            "binaries": {
                ket_bin.name: sha512_file(ket_bin),
                daemon_bin.name: sha512_file(daemon_bin),
            },
            "reference_host": False,
            "ram": ram_bytes,
            "warmup_secs": args.warmup_secs,
            "observation_window_secs": args.idle_window_secs,
            "host_baseline": {
                "os": platform.platform(),
                "cpu": host_cpu(),
                "cores": cores,
                "effective_ram_bytes": ram_bytes,
                "idle_load_avg_1m": round(load_1m, 2) if load_1m is not None else None,
                "noisy_host": noisy_host,
                "competing_processes_note": (
                    "Shared developer/worker host; background activity may add latency jitter."
                    if noisy_host
                    else "Low pre-run load average on isolated temp directories."
                ),
            },
            "instrumentation_overhead": {
                "quiet_idle_sampling_mode": "window_endpoints_only_zero_ipc",
                "proc_snapshot_ms": proc_snapshot_ms,
                "ipc_calls_during_quiet_window": 0,
                "polled_1hz_comparison": {
                    "cpu_percent": polled_cpu_pct,
                    "wakeups_per_sec": polled_wakeups,
                },
                "notes": (
                    f"Zero IPC or control requests during the {args.idle_window_secs}s quiet idle window. "
                    f"Separate 1 Hz `/control/status` polling observed {polled_cpu_pct}% CPU and {polled_wakeups} wakeups/s."
                ),
            },
            "hardware_gaps": hardware_gaps,
            "regimes": {
                "quiet_idle": {
                    "cold_registered_repos": args.repo_count,
                    "resident_repos": 0,
                    "active_subscriptions": 0,
                    "active_jobs": 0,
                    "memory_accounting_method": t1_snap["memory"]["accounting_method"],
                    "rss_upper_bound_mib": idle_rss_max,
                    "series": {
                        "service_idle_resident_mib": idle_mem_samples,
                        "service_idle_cold_processes": [idle_cold_procs],
                        "service_idle_loaded_graphs": [idle_loaded_graphs],
                        "service_idle_workers": [idle_workers],
                        "service_idle_cpu_percent": [idle_cpu_pct],
                        "service_idle_wakeups_per_sec": [idle_wakeups_per_sec],
                        "service_idle_disk_write_bytes": [idle_disk_write_bytes],
                        "service_idle_unsolicited_network": [idle_unsolicited_net],
                        "service_idle_repo_polls": [idle_repo_polls],
                    },
                },
                "configured_subscriptions": sub_regime,
                "active_jobs": active_jobs_regime,
            },
            "aggregate_service": {
                workload_name: {
                    "service_aggregate_cache_mib": agg_cache_mib_samples or [0.0],
                    "service_normal_resident_mib": agg_resident_mib_samples or [peak_mon_pss],
                    "service_aggregate_ingestion_peak_mib": [peak_mon_pss],
                    "service_multi_repo_churn_resident_mib": [peak_mon_pss],
                    "service_discovery_ms": discovery_ms,
                    "service_cold_wake_ms": cold_wake_svc_ms,
                    "service_warm_cache_reuse_ms": warm_reuse_svc_ms,
                    "service_verification_latency_ms": verif_svc_ms,
                    "service_multi_repo_churn_ms": churn_svc_ms,
                    "service_foreground_responsiveness_ms": fg_svc_ms,
                }
            },
            "standalone_comparisons": {
                "service_cold_wake_ms": {
                    "workload": workload_name,
                    "unit": "ms",
                    "service_samples": cold_wake_svc_ms,
                    "standalone_samples": cold_wake_std_ms,
                },
                "service_warm_cache_reuse_ms": {
                    "workload": workload_name,
                    "unit": "ms",
                    "service_samples": warm_reuse_svc_ms,
                    "standalone_samples": warm_reuse_std_ms,
                },
                "service_verification_latency_ms": {
                    "workload": workload_name,
                    "unit": "ms",
                    "service_samples": verif_svc_ms,
                    "standalone_samples": verif_std_ms,
                },
                "service_multi_repo_churn_ms": {
                    "workload": workload_name,
                    "unit": "ms",
                    "service_samples": churn_svc_ms,
                    "standalone_samples": churn_std_ms,
                },
                "service_foreground_responsiveness_ms": {
                    "workload": workload_name,
                    "unit": "ms",
                    "service_samples": fg_svc_ms,
                    "standalone_samples": fg_std_ms,
                },
            },
            "per_workspace": {
                "single_synthetic_repo": {
                    "active_small": [pw_snap["memory"]["total_mib"]],
                }
            },
            "incremental_session": {
                "shared_synthetic_repo_1_to_3_mcp_sessions": {
                    "additional_agent": [inc_per_session_mib],
                }
            },
            "notes": [
                "Standalone comparison runs used identical disposable repositories with KET_SERVICE_MODE=embedded.",
                "Per-workspace (`active_small`) and incremental-session (`additional_agent`) metrics are reported separately from aggregate multi-repo service metrics.",
                "Production defaults and #412 eviction/wakeup internals were not altered for this measurement.",
            ],
        }
        validate_bundle(bundle)
        return bundle
    finally:
        for p in extra_procs:
            stop_proc(p, timeout=3.0)
        if daemon_proc is not None and daemon_proc.poll() is None:
            try:
                daemon_proc.send_signal(signal.SIGTERM)
                daemon_proc.wait(timeout=5.0)
            except Exception:
                daemon_proc.kill()
                daemon_proc.wait()
        if not args.keep_tmp:
            shutil.rmtree(tmp_root, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="Output JSON bundle path")
    parser.add_argument("--markdown-out", type=Path, help="Optional Markdown report output path")
    parser.add_argument("--ket-bin", type=Path, default=Path("target/release/ket"))
    parser.add_argument("--daemon-bin", type=Path, default=Path("target/release/ket-daemon"))
    parser.add_argument("--tmp-dir", type=Path, default=None)
    parser.add_argument("--keep-tmp", action="store_true")
    parser.add_argument("--repo-count", type=int, default=6)
    parser.add_argument("--modules-per-repo", type=int, default=8)
    parser.add_argument("--warmup-secs", type=float, default=3.0)
    parser.add_argument("--idle-window-secs", type=float, default=10.0)
    parser.add_argument("--subscription-window-secs", type=float, default=5.0)
    parser.add_argument("--workspace-unload-secs", type=int, default=2)
    parser.add_argument("--max-resident", type=int, default=None)
    parser.add_argument("--samples", type=int, default=15)
    parser.add_argument("--verification-samples", type=int, default=5)
    parser.add_argument("--foreground-samples", type=int, default=100)
    parser.add_argument("--churn-rounds", type=int, default=2)
    parser.add_argument("--noisy-host", action="store_true")
    args = parser.parse_args()

    bundle = run_benchmark(args)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
    md, _ = render(bundle)
    if args.markdown_out:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text(md + "\n", encoding="utf-8")
    else:
        print(md)


if __name__ == "__main__":
    main()
