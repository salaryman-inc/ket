#!/usr/bin/env python3
"""Manual/nightly derived index compaction benchmark harness for Issue #383.

Compares before/after release binaries on disposable copies of pinned
rust-lang/rust and elastic/kibana workspaces:
- Logical and allocated bytes total, authoritative (objects/checkpoints/log),
  and derived (graph/search/witness-index.bin) plus sub-section breakdowns.
- Authoritative bytes vs matching single-snapshot packed Git.
- Independent derived-index rebuild time and peak RSS (after deleting
  .ket/graph, .ket/search, and .ket/witness-index.bin).
- Reopen, cold, and warm random-access latencies (p50/p95), peak RSS, cache
  directory sizes, and strict result parity across search and read probes.
"""

import argparse
import json
import os
import platform
import shutil
import statistics
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path


LOCKED_V1_TARGETS = {
    "derived_b_per_node_target": 400.0,
    "derived_b_per_node_ceiling": 600.0,
    "rust_total_mb_target": 200.0,
    "rust_total_mb_ceiling": 225.0,
    "kibana_total_mb_target": 850.0,
    "kibana_total_mb_ceiling": 950.0,
    "packed_git_ref_mb": {
        "rust": 65.7,
        "kibana": 560.7,
    },
}

DEFAULT_PROBES = {
    "rust": {
        "search_unfiltered": {"query": "get", "limit": 5},
        "search_file": {
            "query": "get",
            "file": "compiler/rustc_abi/src/callconv.rs",
            "limit": 5,
        },
        "search_module": {
            "query": "get",
            "module": "compiler__rustc_abi__src__callconv",
            "limit": 5,
        },
        "read_symbol": "compiler__rustc_abi__src__callconv::impl_TyAndLayout",
        "read_asset": "__assets__::.github/ISSUE_TEMPLATE/rustdoc.md",
    },
    "kibana": {
        "search_unfiltered": {"query": "get", "limit": 5},
        "search_file": {
            "query": "get",
            "file": "src/core/packages/application/browser-internal/src/scoped_history.ts",
            "limit": 5,
        },
        "search_module": {
            "query": "get",
            "module": "src__core__packages__application__browser-internal__src__scoped_history",
            "limit": 5,
        },
        "read_symbol": "src__core__packages__application__browser-internal__src__scoped_history::CoreScopedHistory",
        "read_asset": "__assets__::.agents/skills/accessibility/references/components/button_links.md",
    },
}


def zstd_decompress(data: bytes) -> bytes:
    try:
        from compression import zstd as std_zstd

        return std_zstd.decompress(data)
    except Exception:
        pass
    try:
        import zstandard

        return zstandard.ZstdDecompressor().decompress(data)
    except Exception:
        pass
    proc = subprocess.run(
        ["zstd", "-dc"],
        input=data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    return proc.stdout


class ByteReader:
    def __init__(self, buf: bytes):
        self.buf = buf
        self.pos = 0

    def read_bytes(self, n: int) -> bytes:
        end = self.pos + n
        if end > len(self.buf):
            raise ValueError("Unexpected EOF")
        out = self.buf[self.pos : end]
        self.pos = end
        return out

    def read_u8(self) -> int:
        b = self.buf[self.pos]
        self.pos += 1
        return b

    def read_u32(self) -> int:
        v = struct.unpack_from("<I", self.buf, self.pos)[0]
        self.pos += 4
        return v

    def read_u64(self) -> int:
        v = struct.unpack_from("<Q", self.buf, self.pos)[0]
        self.pos += 8
        return v

    def read_varint_u32(self) -> int:
        val = 0
        shift = 0
        while True:
            b = self.read_u8()
            val |= (b & 0x7F) << shift
            if (b & 0x80) == 0:
                return val
            shift += 7

    def read_str_u32(self) -> str:
        n = self.read_u32()
        return self.read_bytes(n).decode("utf-8", errors="replace")

    def read_str_varint(self) -> str:
        n = self.read_varint_u32()
        return self.read_bytes(n).decode("utf-8", errors="replace")

    def skip_section_desc(self) -> tuple[int, int]:
        _rel = self.read_u64()
        comp_len = self.read_u32()
        uncomp_len = self.read_u32()
        self.pos += 32
        return comp_len, uncomp_len

    def skip_opt_section_desc(self) -> tuple[int, int]:
        tag = self.read_u8()
        if tag == 0:
            return 0, 0
        return self.skip_section_desc()


def inspect_kgraph(path: Path) -> dict:
    raw = path.read_bytes()
    magic = raw[:8]
    if magic != b"KETGRPH1":
        raise ValueError(f"Unexpected kgraph magic: {magic!r}")
    ver, _flags, node_count, hdr_comp, hdr_uncomp, _res, file_len = struct.unpack_from(
        "<IIIIIIQ", raw, 8
    )
    hdr = zstd_decompress(raw[104 : 104 + hdr_comp])
    r = ByteReader(hdr)
    r.pos += 48 + 64
    _kpack_flags = r.read_u32()
    _kpack_len = r.read_u64()
    kpack_blk_cnt = r.read_u32()
    r.pos += kpack_blk_cnt * (48 if ver >= 4 else 16)

    def skip_str_vec():
        n = r.read_u32()
        for _ in range(n):
            r.read_str_u32()

    for _ in range(5):
        skip_str_vec()
    map_len = r.read_u32()
    for _ in range(map_len):
        r.read_str_u32()
        skip_str_vec()

    r.pos += 256 * (4 + 1 + 64)

    def skip_fixed_desc_512() -> int:
        _rel = r.read_u64()
        comp_len = r.read_u32()
        _uncomp_len = r.read_u32()
        r.pos += 64
        return comp_len

    def skip_opt_fixed_desc_512() -> int:
        if r.read_u8() == 0:
            return 0
        return skip_fixed_desc_512()

    def skip_keyed_dir_512() -> int:
        cnt = r.read_u32()
        total = 0
        for _ in range(cnt):
            r.read_str_u32()
            total += skip_fixed_desc_512()
        return total

    sections = {
        "preamble_and_header": 104 + hdr_comp,
        "node_id_blocks": 0,
        "node_meta": 0,
        "module_blocks": 0,
        "all_modules": 0,
        "file_blocks": 0,
        "all_files": 0,
        "name_blocks": 0,
        "rev_edge_blocks": 0,
        "merkle_shards": 0,
    }
    if ver >= 4:
        id_blk_cnt = r.read_u32()
        for _ in range(id_blk_cnt):
            sections["node_id_blocks"] += skip_fixed_desc_512()

    sections["node_meta"] = skip_keyed_dir_512()
    sections["module_blocks"] = skip_keyed_dir_512()
    sections["all_modules"] = skip_opt_fixed_desc_512()
    sections["file_blocks"] = skip_keyed_dir_512()
    sections["all_files"] = skip_opt_fixed_desc_512()
    sections["name_blocks"] = skip_keyed_dir_512()
    sections["rev_edge_blocks"] = skip_keyed_dir_512()
    for _ in range(256):
        sections["merkle_shards"] += skip_opt_fixed_desc_512()

    return {
        "schema_version": ver,
        "node_count": node_count,
        "file_bytes": file_len,
        "header_uncomp_bytes": hdr_uncomp,
        "sections": sections,
    }


def inspect_search_dir(sdir: Path) -> dict:
    if not sdir.is_dir():
        return {"format_version": None, "doc_count": 0, "file_bytes": 0, "sections": {}}
    seg_files = sorted(
        p
        for p in sdir.iterdir()
        if p.is_file() and p.name.startswith("seg-") and p.name.endswith(".bin")
    )
    if not seg_files:
        return {"format_version": None, "doc_count": 0, "file_bytes": 0, "sections": {}}
    seg = seg_files[0]
    raw = seg.read_bytes()
    ver, _flags, doc_count, hdr_comp, hdr_uncomp, _res, file_len = struct.unpack_from(
        "<IIIIIIQ", raw, 8
    )
    hdr = zstd_decompress(raw[72 : 72 + hdr_comp])
    r = ByteReader(hdr)
    _merkle = r.read_str_u32()
    _opaque = r.read_u32()
    _mod_cnt = r.read_u32()
    _file_cnt = r.read_u32()
    scope_cnt = r.read_u32()
    for _ in range(scope_cnt):
        r.read_str_u32()
    for _ in range(3):
        n = r.read_u32()
        r.pos += n * 4
    dep_cnt = r.read_u32()
    for _ in range(dep_cnt):
        r.read_str_u32()
        dc = r.read_u32()
        for _ in range(dc):
            r.read_str_u32()

    sections = {
        "preamble_and_header": 72 + hdr_comp,
        "module_blocks": 0,
        "file_blocks": 0,
        "overflow_sections": 0,
        "doc_blocks": 0,
        "trigram_blocks": 0,
    }
    if ver == 3:
        sections["module_blocks"] = r.skip_opt_section_desc()[0]
        sections["file_blocks"] = r.skip_opt_section_desc()[0]
    else:
        _bflags = r.read_u8()
        mb_cnt = r.read_u32()
        for _ in range(mb_cnt):
            _fi = r.read_u32()
            _mc = r.read_u32()
            _fs = r.read_str_u32()
            _ls = r.read_str_u32()
            _acl = r.read_u8()
            sections["module_blocks"] += r.skip_section_desc()[0]
        mo_cnt = r.read_u32()
        for _ in range(mo_cnt):
            sections["overflow_sections"] += r.skip_section_desc()[0]
        fb_cnt = r.read_u32()
        for _ in range(fb_cnt):
            _fi = r.read_u32()
            _fc = r.read_u32()
            _fp = r.read_str_u32()
            _lp = r.read_str_u32()
            sections["file_blocks"] += r.skip_section_desc()[0]
        fo_cnt = r.read_u32()
        for _ in range(fo_cnt):
            sections["overflow_sections"] += r.skip_section_desc()[0]

    db_cnt = r.read_u32()
    for _ in range(db_cnt):
        _fd = r.read_u32()
        _dc = r.read_u32()
        _fm = r.read_str_u32()
        _fn = r.read_str_u32()
        _fid = r.read_str_u32()
        sections["doc_blocks"] += r.skip_section_desc()[0]

    tb_cnt = r.read_u32()
    for _ in range(tb_cnt):
        _ft = r.read_u32()
        _lt = r.read_u32()
        sections["trigram_blocks"] += r.skip_section_desc()[0]

    return {
        "format_version": ver,
        "doc_count": doc_count,
        "file_bytes": file_len,
        "header_uncomp_bytes": hdr_uncomp,
        "sections": sections,
    }


def inspect_witness_file(path: Path) -> dict:
    if not path.is_file():
        return {"format_version": None, "file_bytes": 0, "sections": {}}
    raw = path.read_bytes()
    if raw[:8] != b"KETWIDX\x00":
        raise ValueError(f"Unexpected witness magic: {raw[:8]!r}")
    ver, flags, hdr_comp, hdr_uncomp, total_len, _res = struct.unpack_from("<IIIIQQ", raw, 8)
    hdr = zstd_decompress(raw[104 : 104 + hdr_comp])
    r = ByteReader(hdr)
    _merkle = r.read_str_varint()
    _sem_ver = r.read_u32()
    fp_cnt = r.read_u32()
    for _ in range(fp_cnt):
        r.read_str_varint()
        r.read_str_varint()
    suite_count = r.read_u32()
    fb_cnt = r.read_u32()
    for _ in range(fb_cnt):
        r.read_str_varint()
        sc = r.read_varint_u32()
        for _ in range(sc):
            r.read_varint_u32()

    sections = {
        "preamble_header_trailer": 104 + hdr_comp + 64,
        "suite_blocks": 0,
        "direct_blocks": 0,
        "ident_blocks": 0,
        "hot_v2": 0,
        "intern_table": 0,
        "sources_meta": 0,
        "edit_section": 0,
        "suite_target_blocks": 0,
    }
    def skip_witness_block_desc() -> int:
        _rel = r.read_u64()
        comp_len = r.read_u32()
        _uncomp_len = r.read_u32()
        r.pos += 64
        return comp_len

    sb_cnt = r.read_u32()
    for _ in range(sb_cnt):
        r.read_u32()
        r.read_u32()
        sections["suite_blocks"] += skip_witness_block_desc()
    db_cnt = r.read_u32()
    for _ in range(db_cnt):
        r.read_str_varint()
        r.read_str_varint()
        sections["direct_blocks"] += skip_witness_block_desc()
    ib_cnt = r.read_u32()
    for _ in range(ib_cnt):
        r.read_str_varint()
        r.read_str_varint()
        sections["ident_blocks"] += skip_witness_block_desc()

    if ver >= 4:
        sections["intern_table"] = skip_witness_block_desc()
        sections["sources_meta"] = skip_witness_block_desc()
        sections["edit_section"] = skip_witness_block_desc()
    else:
        sections["hot_v2"] = skip_witness_block_desc()
        sections["edit_section"] = skip_witness_block_desc()

    if ver >= 4 or (flags & 4) != 0:
        stb_cnt = r.read_u32()
        for _ in range(stb_cnt):
            r.read_u32()
            r.read_u32()
            sections["suite_target_blocks"] += skip_witness_block_desc()

    return {
        "format_version": ver,
        "suite_count": suite_count,
        "file_bytes": total_len,
        "header_uncomp_bytes": hdr_uncomp,
        "sections": sections,
    }


def dir_usage(root: Path) -> tuple[int, int]:
    logical = 0
    alloc = 0
    if not root.exists():
        return 0, 0
    if root.is_file():
        st = root.lstat()
        return st.st_size, st.st_blocks * 512
    for dp, _dns, fns in os.walk(root):
        for fn in fns:
            p = Path(dp) / fn
            try:
                st = p.lstat()
            except FileNotFoundError:
                continue
            logical += st.st_size
            alloc += st.st_blocks * 512
    return logical, alloc


def inventory_ket_store(ws_dir: Path) -> dict:
    ket = ws_dir / ".ket"
    total_log, total_alloc = dir_usage(ket)
    graph_log, graph_alloc = dir_usage(ket / "graph")
    search_log, search_alloc = dir_usage(ket / "search")
    witness_log, witness_alloc = dir_usage(ket / "witness-index.bin")
    objects_log, objects_alloc = dir_usage(ket / "objects")
    checkpoints_log, checkpoints_alloc = dir_usage(ket / "checkpoints")

    derived_log = graph_log + search_log + witness_log
    derived_alloc = graph_alloc + search_alloc + witness_alloc
    auth_log = total_log - derived_log
    auth_alloc = total_alloc - derived_alloc

    kgraphs = sorted((ket / "graph").glob("*.kgraph")) if (ket / "graph").is_dir() else []
    kgraph_info = inspect_kgraph(kgraphs[0]) if kgraphs else None
    search_info = inspect_search_dir(ket / "search")
    witness_info = inspect_witness_file(ket / "witness-index.bin")

    node_count = (kgraph_info or {}).get("node_count") or search_info.get("doc_count") or 0
    derived_b_per_node = round(derived_log / node_count, 2) if node_count else None
    derived_alloc_b_per_node = round(derived_alloc / node_count, 2) if node_count else None

    return {
        "node_count": node_count,
        "total_logical_bytes": total_log,
        "total_alloc_bytes": total_alloc,
        "authoritative_logical_bytes": auth_log,
        "authoritative_alloc_bytes": auth_alloc,
        "authoritative_breakdown": {
            "objects_logical_bytes": objects_log,
            "objects_alloc_bytes": objects_alloc,
            "checkpoints_logical_bytes": checkpoints_log,
            "checkpoints_alloc_bytes": checkpoints_alloc,
            "other_logical_bytes": auth_log - objects_log - checkpoints_log,
        },
        "derived_logical_bytes": derived_log,
        "derived_alloc_bytes": derived_alloc,
        "derived_b_per_node_logical": derived_b_per_node,
        "derived_b_per_node_alloc": derived_alloc_b_per_node,
        "derived_breakdown": {
            "graph_logical_bytes": graph_log,
            "graph_alloc_bytes": graph_alloc,
            "search_logical_bytes": search_log,
            "search_alloc_bytes": search_alloc,
            "witness_logical_bytes": witness_log,
            "witness_alloc_bytes": witness_alloc,
        },
        "kgraph_detail": kgraph_info,
        "search_detail": search_info,
        "witness_detail": witness_info,
    }


def sample_tree_rss(root_pid: int) -> dict:
    out = subprocess.check_output(["ps", "-axo", "pid=,ppid=,rss=,comm="], text=True)
    rows = [line.split(None, 3) for line in out.splitlines() if line.strip()]
    ids = {str(root_pid)}
    for _ in range(5):
        ids.update(r[0] for r in rows if r[1] in ids)
    main_bytes = 0
    worker_bytes = 0
    for r in rows:
        if r[0] in ids:
            comm = os.path.basename(r[3].strip())
            b = int(r[2]) * 1024
            if comm == "ket":
                main_bytes += b
            else:
                worker_bytes += b
    return {
        "main_bytes": main_bytes,
        "worker_bytes": worker_bytes,
        "total_bytes": main_bytes + worker_bytes,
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


def summarize_search(payload: dict) -> dict:
    matches = payload.get("matches") or []
    return {
        "totalMatching": payload.get("totalMatching"),
        "count": payload.get("count"),
        "symbols": [m.get("symbol") for m in matches],
        "nodeIds": [m.get("nodeId") for m in matches],
    }


def summarize_read(payload: dict) -> dict:
    ctx = payload.get("context") or {}
    witnesses = sorted(w.get("id") for w in (ctx.get("witnesses") or []) if isinstance(w, dict))
    callers = sorted(c.get("symbol") or c.get("id") for c in (ctx.get("callers") or []) if isinstance(c, dict))
    callees = sorted(c.get("symbol") or c.get("id") for c in (ctx.get("callees") or []) if isinstance(c, dict))
    return {
        "symbol": payload.get("symbol"),
        "code_len": len(payload.get("code") or ""),
        "witness_count": len(witnesses),
        "witness_ids_head": witnesses[:10],
        "caller_count": len(callers),
        "callee_count": len(callees),
    }


def run_read_benchmark(ket_bin: Path, ws_dir: Path, probes: dict, samples: int) -> dict:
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
    req_id = 1
    try:
        reopen_payload, reopen_ms = rpc(proc, req_id, "ket_search", **probes["search_unfiltered"])
        req_id += 1
        results = {}
        summaries = {}

        for label, tool, kwargs in [
            ("search_unfiltered", "ket_search", probes["search_unfiltered"]),
            ("search_file", "ket_search", probes["search_file"]),
            ("search_module", "ket_search", probes["search_module"]),
            ("read_plain", "ket_read", {"symbol": probes["read_symbol"], "includeContext": False}),
            ("read_context", "ket_read", {"symbol": probes["read_symbol"], "includeContext": True}),
            ("read_asset_context", "ket_read", {"symbol": probes["read_asset"], "includeContext": True}),
        ]:
            cold_payload, cold_ms = rpc(proc, req_id, tool, **kwargs)
            req_id += 1
            warm_ms = []
            last_payload = cold_payload
            for _ in range(samples):
                last_payload, ms = rpc(proc, req_id, tool, **kwargs)
                req_id += 1
                warm_ms.append(ms)
            results[label] = {
                "cold_ms": round(cold_ms, 3),
                "warm_p50_ms": round(statistics.median(warm_ms), 3),
                "warm_p95_ms": percentile(warm_ms, 95),
            }
            summaries[label] = (
                summarize_search(last_payload)
                if tool == "ket_search"
                else summarize_read(last_payload)
            )

        metrics, _ = rpc(proc, req_id, "ket_metrics")
        rss_samples.append(sample_tree_rss(proc.pid))
        stop.set()
        thread.join(timeout=5)
        proc.stdin.close()
        rc = proc.wait(timeout=30)
        if rc != 0:
            raise RuntimeError(f"ket serve exited with {rc}: {proc.stderr.read()}")

        peak = max(rss_samples, key=lambda s: s["total_bytes"])
        baseline_mem = (metrics.get("memoryAttribution") or {}).get("baseline") or {}
        return {
            "reopen_ms": round(reopen_ms, 3),
            "peak_rss_mib": round(peak["total_bytes"] / (1024 * 1024), 2),
            "peak_main_rss_mib": round(peak["main_bytes"] / (1024 * 1024), 2),
            "baseline_memory_attribution": baseline_mem,
            "probes": results,
            "summaries": summaries,
            "reopen_summary": summarize_search(reopen_payload),
        }
    finally:
        stop.set()
        thread.join(timeout=5)
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def run_independent_rebuild(ket_bin: Path, ws_dir: Path, probes: dict) -> dict:
    ket = ws_dir / ".ket"
    for p in (ket / "graph", ket / "search"):
        if p.is_dir():
            shutil.rmtree(p)
    w = ket / "witness-index.bin"
    if w.is_file():
        w.unlink()

    env = os.environ.copy()
    for key in list(env):
        if key.startswith("KET_CACHE_") or key == "KET_WORKSPACE_CACHE_BUDGET_BYTES":
            env.pop(key, None)

    stop = threading.Event()
    rss_samples = []
    t_start = time.perf_counter()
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
        _, graph_and_search_ms = rpc(proc, 1, "ket_search", **probes["search_unfiltered"])
        _, witness_ms = rpc(
            proc,
            2,
            "ket_read",
            symbol=probes["read_symbol"],
            includeContext=True,
        )
        total_ms = (time.perf_counter() - t_start) * 1000.0
        rss_samples.append(sample_tree_rss(proc.pid))
        stop.set()
        thread.join(timeout=5)
        proc.stdin.close()
        rc = proc.wait(timeout=60)
        if rc != 0:
            raise RuntimeError(f"ket serve rebuild exited with {rc}: {proc.stderr.read()}")

        peak = max(rss_samples, key=lambda s: s["total_bytes"])
        return {
            "graph_and_search_rebuild_ms": round(graph_and_search_ms, 2),
            "witness_rebuild_ms": round(witness_ms, 2),
            "total_rebuild_ms": round(total_ms, 2),
            "peak_rss_mib": round(peak["total_bytes"] / (1024 * 1024), 2),
            "peak_main_rss_mib": round(peak["main_bytes"] / (1024 * 1024), 2),
        }
    finally:
        stop.set()
        thread.join(timeout=5)
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def verify_parity(corpus: str, before_reads: dict, after_reads: dict) -> list[str]:
    mismatches = []
    for label, b_sum in before_reads["summaries"].items():
        a_sum = after_reads["summaries"].get(label)
        if b_sum != a_sum:
            mismatches.append(f"{corpus}:{label}: before={b_sum} != after={a_sum}")
    return mismatches


def main():
    ap = argparse.ArgumentParser(description="Benchmark Ket derived index compaction (#383)")
    ap.add_argument("--before-bin", type=Path, required=True)
    ap.add_argument("--after-bin", type=Path, required=True)
    ap.add_argument("--rust-ws", type=Path, help="Disposable rust-lang/rust workspace")
    ap.add_argument("--kibana-ws", type=Path, help="Disposable elastic/kibana workspace")
    ap.add_argument("--samples", type=int, default=100)
    ap.add_argument("--skip-rebuild", action="store_true")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()

    out = {
        "host": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python": platform.python_version(),
        },
        "locked_v1_targets": LOCKED_V1_TARGETS,
        "samples": args.samples,
        "corpora": {},
        "parity_mismatches": [],
    }

    for corpus, ws in (("rust", args.rust_ws), ("kibana", args.kibana_ws)):
        if ws is None:
            continue
        probes = DEFAULT_PROBES[corpus]
        before_inv = inventory_ket_store(ws)
        before_reads = run_read_benchmark(args.before_bin, ws, probes, args.samples)
        rebuild_before = None
        rebuild_after = None
        if not args.skip_rebuild:
            rebuild_before = run_independent_rebuild(args.before_bin, ws, probes)
            rebuild_after = run_independent_rebuild(args.after_bin, ws, probes)
        after_inv = inventory_ket_store(ws)
        after_reads = run_read_benchmark(args.after_bin, ws, probes, args.samples)
        mismatches = verify_parity(corpus, before_reads, after_reads)
        out["parity_mismatches"].extend(mismatches)
        out["corpora"][corpus] = {
            "before_inventory": before_inv,
            "after_inventory": after_inv,
            "before_reads": before_reads,
            "after_reads": after_reads,
            "before_rebuild": rebuild_before,
            "after_rebuild": rebuild_after,
        }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(out, indent=2) + "\n")
    print(f"Wrote {args.out}")
    if out["parity_mismatches"]:
        print("PARITY MISMATCHES:", out["parity_mismatches"], file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
