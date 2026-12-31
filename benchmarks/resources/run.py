"""Manual v1 reference probes on macOS. All writes use disposable copies."""
import argparse
import hashlib
import json
import os
import platform
import re
import runpy
import shutil
import subprocess as sp
import tempfile
import threading
import time
from pathlib import Path

from corpus import fingerprint
from report import HERE, V1, render

cache = runpy.run_path(str(HERE.parent / "cache-memory/run.py"))
clock = time.perf_counter


def copy_sample(root, dest, sample, fixture):
    digest = hashlib.sha256()
    paths = (HERE / (sample + ".txt")).read_text().splitlines()
    if len(set(paths)) != 400 or len(paths) != 400:
        raise ValueError(sample)
    for path in paths:
        if Path(path).is_absolute() or ".." in Path(path).parts:
            raise ValueError(path)
        data = (root / fixture["prefix"] / path).read_bytes()
        digest.update(path.encode() + b"\0" + hashlib.sha256(data).digest())
        (dest / path).parent.mkdir(parents=True, exist_ok=True)
        (dest / path).write_bytes(data)
    if digest.hexdigest() != fixture[sample]:
        raise ValueError("Sample contents differ from v1")


def files(root):
    return [p for p in root.rglob("*") if p.is_file() and not p.is_symlink()]


def check_export(root, out):
    expected = {p.relative_to(root) for p in files(root) if ".ket" not in p.relative_to(root).parts}
    if expected != {p.relative_to(out) for p in files(out)} or any(
            (root / p).read_bytes() != (out / p).read_bytes() for p in expected):
        raise ValueError("Export fidelity failure")


def storage(root):
    totals = {}
    for path in files(root):
        group = path.relative_to(root).parts[0]
        stat = path.stat()
        group_data = totals.setdefault(group, {"logical": 0, "allocated": 0})
        group_data["logical"] += stat.st_size
        group_data["allocated"] += stat.st_blocks * 512
    return totals


def serve(binary, root, name, fresh, add, detail):
    fixture = V1["fixtures"][name]
    stop = threading.Event()
    samples = []
    start = clock()
    proc = sp.Popen([binary, "serve", root, "--profile", "agent"],
                    stdin=sp.PIPE, stdout=sp.PIPE, text=True)

    errors = []

    def monitor():
        while not stop.is_set():
            try:
                samples.append(cache["sample_tree_rss"](proc.pid))
            except Exception as error:
                errors.append(error)
                return
            stop.wait(.1)

    thread = threading.Thread(target=monitor)
    thread.start()
    try:
        rpc = cache["rpc"]
        first, _ = rpc(proc, 1, "ket_search", query="get", limit=5)
        elapsed = (clock() - start) * 1000
        if not first["matches"]:
            raise ValueError("No get results")
        add("fresh_" + name if fresh else "reopen", elapsed)
        if fresh:
            # Keep the fresh peak bounded by first search, before the retention workload.
            stop.set()
            thread.join()
            samples.append(cache["sample_tree_rss"](proc.pid))
            for i in range(100):
                rpc(proc, i+2, "ket_search", query="get", limit=5)
            for context in (False, True):
                rpc(proc, 103 + int(context), "ket_read", symbol=fixture["source"], includeContext=context)
        else:
            queries = [
                ("search", "ket_search", dict(query="get", limit=5)),
                ("filtered", "ket_search", dict(query="get", limit=5, file=fixture["file"])),
                ("source", "ket_read", dict(symbol=fixture["source"], includeContext=False)),
                ("first_context", "ket_read", dict(symbol=fixture["source"], includeContext=True)),
                ("asset_context", "ket_read", dict(symbol=fixture["asset"], includeContext=True)),
            ]
            for key, tool, kwargs in queries:
                result, elapsed = rpc(proc, 2, tool, **kwargs)
                if key == "filtered" and not result["matches"]:
                    raise ValueError("Empty filtered search")
                if key == "first_context":
                    add(key, elapsed)
                else:
                    for i in range(100):
                        add(key, rpc(proc, 3+i, tool, **kwargs)[1])
        stop.set()
        thread.join()
        if errors:
            raise errors[0]
        if not fresh:
            samples.append(cache["sample_tree_rss"](proc.pid))
        peak = max(samples, key=lambda s: s["total_bytes"])
        add("peak_" + name if fresh else "active_large", peak["total_bytes"] / 2**20)
        detail["fresh" if fresh else "reopen"] = dict(
            samples=len(samples), simultaneous_peak=peak,
            main_peak=max(s["main_bytes"] for s in samples))
        time.sleep(15)
        idle = cache["sample_tree_rss"](proc.pid)
        detail["fresh" if fresh else "reopen"]["idle15"] = idle
        add("idle15", idle["total_bytes"] / 2**20)
        proc.stdin.close()
        if proc.wait(timeout=30):
            raise RuntimeError("Server exited unsuccessfully")
    finally:
        stop.set()
        thread.join()
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def trial(args, tmp, add):
    root = tmp / "input"
    name = args.name
    small = name not in V1["fixtures"]
    fixture = V1["fixtures"]["rust" if name.startswith(("rs", "rust")) else "kibana"]
    detail = {}
    if small:
        copy_sample(args.root, root, name, fixture)
    else:
        shutil.copytree(args.root, root, symlinks=True, ignore=shutil.ignore_patterns(".git", ".ket"))
        digest, detail["source"] = fingerprint(root)
        if digest != fixture["tree_sha256"]:
            raise ValueError("Source tree differs from the pinned archive")
        detail["revision"] = fixture["revision"]
        serve(args.binary, root, name, True, add, detail)
        totals = storage(root / ".ket")
        detail["storage"] = totals
        add("disk_" + name, sum(v["logical"] for v in totals.values()) / 1e6)
        serve(args.binary, root, name, False, add, detail)
        # Measure standalone CLI on another fresh workspace.
        shutil.rmtree(root / ".ket")
    out = tmp / "export"
    start = clock()
    result = sp.run(["/usr/bin/time", "-l", args.binary, "ingest", root],
                    text=True, capture_output=True, check=True)
    elapsed = (clock() - start) * 1000
    log = tmp / "time.log"
    log.write_text(result.stderr)
    detail["cli"] = cache["parse_time_l"](log)
    detail["nodes"] = int(re.search(r"nodesExtracted:\s+(\d+)", result.stdout)[1])
    if small:
        add("ingest400", elapsed)
        start = clock()
        sp.run([args.binary, "export", root, out], check=True, capture_output=True)
        add("export400", (clock() - start) * 1000)
        check_export(root, out)
    else:
        detail["node_delta"] = detail["nodes"] - fixture["nodes"]
        if detail["node_delta"]:
            detail["warning"] = "Node count changed. Explain drift before accepting comparisons."
        indexes = ("graph", "search", "witness-index.bin")
        add("derived", sum(totals[k]["logical"] for k in indexes) / detail["nodes"])
    return detail


def sha512(path):
    with path.open("rb") as data:
        return hashlib.file_digest(data, "sha512").hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name", choices=["rust", "kibana", "rs0", "ts0", "rs1", "ts1", "rs2", "ts2"])
    parser.add_argument("root", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--binary", type=Path, default=Path("target/release/ket"))
    parser.add_argument("--reference-latency", action="store_true",
                        help="Confirm controlled M4 Max 64 GiB reference conditions")
    parser.add_argument("--runs", type=int, default=1)
    args = parser.parse_args()
    args.binary = args.binary.resolve()
    if args.runs < 1 or args.out.exists() or args.out.resolve().is_relative_to(args.root.resolve()):
        parser.error("Use positive runs and a new output outside the input tree")
    series = {}
    binaries = [args.binary, *sorted(args.binary.parent.glob("ket-lang-*"))]
    bundle = dict(version=1, description=f"{platform.platform()} · warm filesystem · concurrency 1 · {args.runs} runs",
                  cpu=sp.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip(),
                  ram=int(sp.check_output(["sysctl", "-n", "hw.memsize"])),
                  compiler=sp.check_output(["rustc", "-Vv"], text=True),
                  sha512={p.name: sha512(p)
                          for p in binaries if p.is_file() and os.access(p, os.X_OK)},
                  series={args.name: series}, trials=[])
    if args.reference_latency and (bundle["cpu"] != "Apple M4 Max" or bundle["ram"] != 64 * 2**30):
        parser.error("Reference latency requires the 64 GiB M4 Max")
    bundle["reference_latency"] = args.reference_latency
    for _ in range(args.runs):
        with tempfile.TemporaryDirectory() as tmp:
            bundle["trials"].append(trial(args, Path(tmp), lambda k, v: series.setdefault(k, []).append(v)))
    report, _ = render(bundle)
    with args.out.open("x") as output:
        json.dump(bundle, output, indent=2)
    print(report)


if __name__ == "__main__":
    main()
