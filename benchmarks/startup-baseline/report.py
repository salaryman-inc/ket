"""Aggregate #397 lifecycle traces and render Markdown reports using #377 conventions.

This module enforces the locked #377 sampling discipline:
- Latency reports median and nearest-rank p95 (rank ceil(0.95 * N)).
- p95 requires at least 100 independent samples (minimum_latency_samples = 100);
  smaller series report p95 as unavailable ("—") and status as "insufficient".
- Off controlled M4 Max 64 GiB reference hardware, latency series with N >= 100
  are labeled "observational".
- Memory reports observed simultaneous process-tree peaks (max).
- Baseline reports do not propose new latency or memory limits.
"""
import argparse
import json
import math
from pathlib import Path
from statistics import median

HERE = Path(__file__).resolve().parent
V1_CONTRACT = json.loads((HERE.parent / "resources" / "v1.json").read_text())
MINIMUM_LATENCY_SAMPLES = V1_CONTRACT["minimum_latency_samples"]
SCHEMA_VERSION = 1

COMMANDS = ("status", "check", "land", "sync", "lens_spawn", "watch_once")
STATES = ("absent", "cold", "warm", "dormant")
PHASE_KEYS = (
    "startup_ms",
    "discovery_ms",
    "workspace_load_ms",
    "lock_wait_ms",
    "graph_hydration_ms",
    "signing_ms",
    "verification_ms",
    "persistence_ms",
)
COUNTER_KEYS = (
    "cli_workspace_loads",
    "daemon_workspace_loads",
    "total_workspace_loads",
    "graph_hydrations",
    "daemon_discovers",
    "daemon_spawns",
    "daemon_wakes",
    "lock_acquisitions",
    "lock_contentions",
    "worker_spawns",
    "sign_ops",
    "verify_ops",
    "persist_ops",
    "surviving_daemons",
    "surviving_workers",
)


def number(value):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError(f"Invalid nonnegative measurement {value!r}")
    return float(value)


def parse_detail(detail):
    fields = {}
    if not detail:
        return fields
    for token in str(detail).split():
        if "=" in token:
            k, v = token.split("=", 1)
            fields[k] = v
    return fields


def parse_trace_lines(text):
    records = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        if line.startswith("KET_PROFILE "):
            line = line[len("KET_PROFILE "):].strip()
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid trace JSON at line {lineno}: {exc}") from exc
        if not isinstance(rec, dict) or "phase" not in rec or "dur_ms" not in rec:
            raise ValueError(f"Malformed trace record at line {lineno}: {rec!r}")
        number(rec["dur_ms"])
        if "start_ms" in rec:
            number(rec["start_ms"])
        if "end_ms" in rec:
            number(rec["end_ms"])
        records.append(rec)
    return records


def _span_inside(inner, outer):
    return (
        "start_ms" in inner
        and "end_ms" in inner
        and "start_ms" in outer
        and "end_ms" in outer
        and inner["start_ms"] >= outer["start_ms"] - 0.05
        and inner["end_ms"] <= outer["end_ms"] + 0.05
    )


def aggregate_trace(records, cli_pid):
    """Aggregate raw trace records from one command invocation into phases and counters."""
    cli = [r for r in records if r.get("pid") == cli_pid]
    other = [r for r in records if r.get("pid") != cli_pid]

    def sum_dur(rows, *phases):
        return round(sum(float(r["dur_ms"]) for r in rows if r["phase"] in phases), 3)

    def count_phase(rows, *phases):
        return sum(1 for r in rows if r["phase"] in phases)

    startup_ms = sum_dur(cli, "cli.startup")
    cli_discovery_ms = sum_dur(cli, "cli.discovery")
    daemon_owner_spans = [
        r for r in cli if r["phase"] in ("daemon.ensure", "daemon.active_owner")
    ]
    daemon_ensure_ms = round(sum(float(r["dur_ms"]) for r in daemon_owner_spans), 3)
    # Only add standalone daemon.discover durations not nested inside daemon.ensure / daemon.active_owner.
    standalone_discover_spans = [
        r
        for r in cli
        if r["phase"] == "daemon.discover"
        and not any(_span_inside(r, outer) for outer in daemon_owner_spans)
    ]
    standalone_discover_ms = round(
        sum(float(r["dur_ms"]) for r in standalone_discover_spans),
        3,
    )
    discovery_ms = round(cli_discovery_ms + daemon_ensure_ms + standalone_discover_ms, 3)

    cli_workspace_load_spans = [r for r in cli if r["phase"] == "workspace.load"]
    cli_workspace_load_ms = round(sum(float(r["dur_ms"]) for r in cli_workspace_load_spans), 3)
    daemon_workspace_load_ms = sum_dur(other, "workspace.load")
    workspace_load_ms = round(cli_workspace_load_ms + daemon_workspace_load_ms, 3)

    daemon_spawn_ms = sum_dur(cli, "daemon.spawn")
    daemon_wake_ms = sum_dur(other, "daemon.wake")

    lock_rows = [r for r in records if r["phase"] in ("workspace.lock_wait", "daemon.lock_wait")]
    lock_wait_ms = round(sum(float(r["dur_ms"]) for r in lock_rows), 3)
    lock_contentions = sum(
        1 for r in lock_rows if int(parse_detail(r.get("detail", "")).get("contended", "0")) > 0
    )

    graph_hydration_ms = sum_dur(records, "workspace.hydrate_graph")
    signing_ms = sum_dur(records, "crypto.sign")
    verification_ms = sum_dur(records, "verify.run")
    persistence_ms = sum_dur(records, "workspace.persist")
    lens_projection_ms = sum_dur(records, "lens.project")
    lens_materialization_ms = sum_dur(records, "lens.materialize")

    cmd_spans = [r for r in cli if r["phase"] == "cli.command_work"]
    raw_command_work_ms = round(sum(float(r["dur_ms"]) for r in cmd_spans), 3)

    nested_cli_loads_ms = sum(
        float(r["dur_ms"])
        for r in cli_workspace_load_spans
        if any(_span_inside(r, outer) for outer in cmd_spans)
    )
    nested_discover_ms = sum(
        float(r["dur_ms"])
        for r in standalone_discover_spans
        if any(_span_inside(r, outer) for outer in cmd_spans)
    )
    # If a daemon RPC ran inside cli.command_work (e.g. `land` or `observed_upstream`
    # hitting a dormant daemon), attribute daemon wake time to workspace initialization
    # rather than command work.
    rpc_in_cmd = any(
        r["phase"] == "daemon.rpc" and any(_span_inside(r, outer) for outer in cmd_spans)
        for r in cli
    )
    nested_wake_ms = daemon_wake_ms if rpc_in_cmd else 0.0
    nested_init_in_cmd_ms = min(
        raw_command_work_ms, nested_cli_loads_ms + nested_discover_ms + nested_wake_ms
    )

    workspace_init_ms = round(
        startup_ms + discovery_ms + cli_workspace_load_ms + daemon_wake_ms, 3
    )
    command_work_ms = round(max(0.0, raw_command_work_ms - nested_init_in_cmd_ms), 3)

    cli_loads = len(cli_workspace_load_spans)
    daemon_loads = count_phase(other, "workspace.load")

    return {
        "phases_ms": {
            "startup_ms": startup_ms,
            "discovery_ms": discovery_ms,
            "daemon_ensure_ms": daemon_ensure_ms,
            "daemon_spawn_ms": daemon_spawn_ms,
            "daemon_wake_ms": daemon_wake_ms,
            "workspace_load_ms": workspace_load_ms,
            "cli_workspace_load_ms": cli_workspace_load_ms,
            "daemon_workspace_load_ms": daemon_workspace_load_ms,
            "lock_wait_ms": lock_wait_ms,
            "graph_hydration_ms": graph_hydration_ms,
            "signing_ms": signing_ms,
            "verification_ms": verification_ms,
            "persistence_ms": persistence_ms,
            "lens_projection_ms": lens_projection_ms,
            "lens_materialization_ms": lens_materialization_ms,
            "workspace_init_ms": workspace_init_ms,
            "command_work_ms": command_work_ms,
        },
        "counters": {
            "cli_workspace_loads": cli_loads,
            "daemon_workspace_loads": daemon_loads,
            "total_workspace_loads": cli_loads + daemon_loads,
            "graph_hydrations": count_phase(records, "workspace.hydrate_graph"),
            "cli_graph_hydrations": count_phase(cli, "workspace.hydrate_graph"),
            "daemon_graph_hydrations": count_phase(other, "workspace.hydrate_graph"),
            "daemon_discovers": count_phase(cli, "daemon.discover"),
            "daemon_spawns": count_phase(cli, "daemon.spawn"),
            "daemon_wakes": count_phase(other, "daemon.wake"),
            "lock_acquisitions": len(lock_rows),
            "lock_contentions": lock_contentions,
            "worker_spawns": count_phase(records, "worker.spawn"),
            "sign_ops": count_phase(records, "crypto.sign"),
            "verify_ops": count_phase(records, "verify.run"),
            "persist_ops": count_phase(records, "workspace.persist"),
            "lens_project_ops": count_phase(records, "lens.project"),
            "lens_materialize_ops": count_phase(records, "lens.materialize"),
        },
    }


def summarize_latency(samples, reference_latency=False):
    if not isinstance(samples, list) or not samples:
        raise ValueError("Expected a non-empty list of latency samples")
    values = sorted(number(x) for x in samples)
    n = len(values)
    med = median(values)
    if n < MINIMUM_LATENCY_SAMPLES:
        return med, None, "insufficient"
    p95 = values[math.ceil(0.95 * n) - 1]
    state = "reference" if reference_latency is True else "observational"
    return med, p95, state


def summarize_max(samples):
    if not isinstance(samples, list) or not samples:
        raise ValueError("Expected a non-empty list of numeric samples")
    return max(number(x) for x in samples)


def summarize_counter(values):
    if not values:
        return "—"
    ints = [int(v) for v in values]
    lo, hi = min(ints), max(ints)
    return str(lo) if lo == hi else f"{lo}..{hi}"


def fmt_num(value):
    if value is None:
        return "—"
    return f"{value:.4g}" if value < 100 else f"{value:.1f}"


def validate_bundle(bundle):
    if not isinstance(bundle, dict) or bundle.get("version") != SCHEMA_VERSION:
        raise ValueError("Expected a version 1 startup baseline bundle")
    if bundle.get("minimum_latency_samples") != MINIMUM_LATENCY_SAMPLES:
        raise ValueError(
            f"Bundle minimum_latency_samples must match #377 ({MINIMUM_LATENCY_SAMPLES})"
        )
    fixtures = bundle.get("fixtures")
    if not isinstance(fixtures, dict) or not fixtures:
        raise ValueError("Bundle must contain at least one fixture")
    for fixture_name, fixture in fixtures.items():
        results = fixture.get("results")
        if not isinstance(results, dict) or not results:
            raise ValueError(f"Fixture {fixture_name!r} has no results")
        for cmd, state_map in results.items():
            if cmd not in COMMANDS:
                raise ValueError(f"Unknown command {cmd!r}")
            for state, entry in state_map.items():
                if state not in STATES:
                    raise ValueError(f"Unknown service state {state!r}")
                trials = entry.get("trials")
                if not isinstance(trials, list) or not trials:
                    raise ValueError(f"Empty trials for {fixture_name}/{cmd}/{state}")
                for trial in trials:
                    number(trial["wall_ms"])
                    for key in PHASE_KEYS + ("workspace_init_ms", "command_work_ms"):
                        number(trial["phases_ms"][key])
                    for opt_key in ("lens_projection_ms", "lens_materialization_ms"):
                        if opt_key in trial["phases_ms"]:
                            number(trial["phases_ms"][opt_key])
                    for key in ("total_peak_mib", "cli_peak_mib", "daemon_peak_mib", "workers_peak_mib"):
                        number(trial["memory"][key])
                    for key in COUNTER_KEYS:
                        val = trial["counters"][key]
                        if type(val) is not int or val < 0:
                            raise ValueError(f"Invalid counter {key}={val!r}")


def render(bundle):
    """Render a deterministic Markdown baseline report from a validated JSON bundle."""
    validate_bundle(bundle)
    ref_lat = bundle.get("reference_latency") is True
    env = bundle.get("environment", {})
    lead = (
        "Standalone-default baseline only — no new latency or memory limits are proposed in this report. "
        if env.get("baseline_kind") == "standalone-default"
        else "Pre-change baseline only — no new latency or memory limits are proposed in this report. "
    )
    rows = [
        "# Ket CLI Startup, Workspace Open & Process Lifetime Baseline (#397)",
        "",
        lead
        + f"Uses #377 sampling conventions (median / nearest-rank p95 with N >= {MINIMUM_LATENCY_SAMPLES} "
        "sample floor; observed max for simultaneous process-tree peak memory).",
        "",
        "## Environment",
        "",
        f"- **Baseline commit:** `{env.get('git_commit', 'unknown')}`",
        f"- **Host:** {env.get('platform', 'unknown')} · {env.get('cpu', 'unknown')} · "
        f"{env.get('ram_gib', '?')} GiB RAM",
        f"- **Compiler:** `{env.get('compiler', 'unknown')}`",
        f"- **Reference latency hardware:** `{'true' if ref_lat else 'false (observational only)'}`",
    ]
    if env.get("notes"):
        rows.append(f"- **Notes:** {env['notes']}")

    uninst = bundle.get("uninstrumented_check")
    if uninst:
        rows.extend([
            "",
            "## Unmodified vs Traced Binary Overhead Check",
            "",
            "Compares unmodified starting-commit binary (`KET_PROFILE_STARTUP_FILE` unset) against "
            "the traced binary with tracing disabled and enabled on the small fixture.",
            "",
            "| Command | State | Unmodified med (ms) | Traced-off med (ms) | Traced-on med (ms) | N |",
            "|---|---|---:|---:|---:|---:|",
        ])
        for item in uninst:
            rows.append(
                f"| `{item['command']}` | {item['state']} | "
                f"{fmt_num(median(item['unmodified_wall_ms']))} | "
                f"{fmt_num(median(item['traced_off_wall_ms']))} | "
                f"{fmt_num(median(item['traced_on_wall_ms']))} | "
                f"{len(item['unmodified_wall_ms'])} |"
            )

    missing_combos = []
    for fixture_name, fixture in bundle["fixtures"].items():
        meta = fixture.get("metadata", {})
        nodes = meta.get("nodes")
        rev = meta.get("revision")
        header_extra = []
        if rev:
            header_extra.append(f"rev `{rev[:12]}`")
        elif meta.get("tree_sha256"):
            header_extra.append(f"pinned `{meta['tree_sha256'][:12]}`")
        if nodes is not None:
            header_extra.append(f"{nodes:,} nodes")
        if meta.get("files") is not None:
            header_extra.append(f"{meta['files']:,} files")
        suffix = f" ({', '.join(header_extra)})" if header_extra else ""

        rows.extend([
            "",
            f"## Fixture: `{fixture_name}`{suffix}",
            "",
            "### Wall Time, Initialization vs Command Work, Memory & Surviving Processes",
            "",
            "| Command | State | N | Wall med (ms) | Wall p95 (ms) | Init med (ms) | Work med (ms) | Peak tree (MiB) | CLI / Daemon / Workers (MiB) | Surviving (D/W) | Status |",
            "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|",
        ])

        results = fixture["results"]
        has_lens_phases = any(
            "lens_projection_ms" in t["phases_ms"] or "lens_materialization_ms" in t["phases_ms"]
            for state_map in results.values()
            for entry in state_map.values()
            for t in entry["trials"]
        )
        phase_keys = (
            PHASE_KEYS + ("lens_projection_ms", "lens_materialization_ms")
            if has_lens_phases
            else PHASE_KEYS
        )
        phase_rows = []
        counter_rows = []
        for cmd in COMMANDS:
            for state in STATES:
                entry = results.get(cmd, {}).get(state)
                if not entry:
                    missing_combos.append(f"{fixture_name}/{cmd}/{state}")
                    continue
                trials = entry["trials"]
                n = len(trials)
                wall_med, wall_p95, status = summarize_latency(
                    [t["wall_ms"] for t in trials], reference_latency=ref_lat
                )
                init_med = median(t["phases_ms"]["workspace_init_ms"] for t in trials)
                work_med = median(t["phases_ms"]["command_work_ms"] for t in trials)
                peak_total = summarize_max([t["memory"]["total_peak_mib"] for t in trials])
                peak_cli = summarize_max([t["memory"]["cli_peak_mib"] for t in trials])
                peak_daemon = summarize_max([t["memory"]["daemon_peak_mib"] for t in trials])
                peak_workers = summarize_max([t["memory"]["workers_peak_mib"] for t in trials])
                surv_d = summarize_counter([t["counters"]["surviving_daemons"] for t in trials])
                surv_w = summarize_counter([t["counters"]["surviving_workers"] for t in trials])
                failed = sorted({t.get("returncode", 0) for t in trials} - {0})
                if failed:
                    status = f"{status}, exit {'/'.join(str(rc) for rc in failed)}"

                rows.append(
                    f"| `{cmd}` | {state} | {n} | {fmt_num(wall_med)} | {fmt_num(wall_p95)} | "
                    f"{fmt_num(init_med)} | {fmt_num(work_med)} | {fmt_num(peak_total)} | "
                    f"{fmt_num(peak_cli)} / {fmt_num(peak_daemon)} / {fmt_num(peak_workers)} | "
                    f"{surv_d} / {surv_w} | {status} |"
                )

                p_meds = []
                for pk in phase_keys:
                    vals = [t["phases_ms"][pk] for t in trials if pk in t["phases_ms"]]
                    p_meds.append(fmt_num(median(vals)) if len(vals) == len(trials) else "—")
                phase_rows.append(f"| `{cmd}` | {state} | " + " | ".join(p_meds) + " |")

                c_cli = summarize_counter([t["counters"]["cli_workspace_loads"] for t in trials])
                c_dae = summarize_counter([t["counters"]["daemon_workspace_loads"] for t in trials])
                c_tot = summarize_counter([t["counters"]["total_workspace_loads"] for t in trials])
                c_hyd = summarize_counter([t["counters"]["graph_hydrations"] for t in trials])
                c_spw = summarize_counter([t["counters"]["daemon_spawns"] for t in trials])
                c_wak = summarize_counter([t["counters"]["daemon_wakes"] for t in trials])
                c_wrk = summarize_counter([t["counters"]["worker_spawns"] for t in trials])
                c_lck = summarize_counter([t["counters"]["lock_acquisitions"] for t in trials])
                c_cnt = summarize_counter([t["counters"]["lock_contentions"] for t in trials])
                c_sgn = summarize_counter([t["counters"]["sign_ops"] for t in trials])
                c_ver = summarize_counter([t["counters"]["verify_ops"] for t in trials])
                c_pst = summarize_counter([t["counters"]["persist_ops"] for t in trials])
                counter_rows.append(
                    f"| `{cmd}` | {state} | {c_cli} | {c_dae} | {c_tot} | {c_hyd} | "
                    f"{c_spw} | {c_wak} | {c_wrk} | {c_lck} ({c_cnt}) | "
                    f"{c_sgn} | {c_ver} | {c_pst} | {surv_d}/{surv_w} |"
                )

        phase_header = (
            "| Command | State | Startup | Discovery | WS Load | Lock Wait | Hydrate | Sign | Verify | Persist | Lens Proj | Lens Mat |"
            if has_lens_phases
            else "| Command | State | Startup | Discovery | WS Load | Lock Wait | Hydrate | Sign | Verify | Persist |"
        )
        phase_sep = (
            "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"
            if has_lens_phases
            else "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|"
        )
        rows.extend([
            "",
            "### Phase Breakdown (Median ms)",
            "",
            phase_header,
            phase_sep,
            *phase_rows,
            "",
            "### Deterministic Process & Workspace Open Counters",
            "",
            "| Command | State | CLI Opens | Daemon Opens | Total Opens | Hydrations | Daemon Spawns | Wakes | Worker Spawns | Locks (Contended) | Sign | Verify | Persist | Surviving (D/W) |",
            "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
            *counter_rows,
        ])

    rows.extend([
        "",
        "## Coverage & Gaps",
        "",
        "- **Missing command/state pairs:** "
        + (", ".join(missing_combos) if missing_combos else "none"),
    ])
    for gap in bundle.get("gaps", []):
        rows.append(f"- {gap}")
    return "\n".join(rows)


def merge_bundles(bundles):
    """Merge multiple validated single-fixture bundles sharing one environment."""
    if not bundles:
        raise ValueError("Expected at least one bundle to merge")
    for b in bundles:
        validate_bundle(b)
    merged = json.loads(json.dumps(bundles[0]))
    for b in bundles[1:]:
        merged["reference_latency"] = bool(
            merged.get("reference_latency") and b.get("reference_latency")
        )
        for fname, fdata in b["fixtures"].items():
            merged["fixtures"][fname] = fdata
        if b.get("uninstrumented_check") and not merged.get("uninstrumented_check"):
            merged["uninstrumented_check"] = b["uninstrumented_check"]
        for gap in b.get("gaps", []):
            if gap not in merged["gaps"]:
                merged["gaps"].append(gap)
    validate_bundle(merged)
    return merged


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path, nargs="+")
    parser.add_argument("--merge-out", type=Path, default=None, help="Write merged JSON bundle to this path")
    parser.add_argument("--markdown-out", type=Path, default=None, help="Write rendered Markdown report to this path")
    args = parser.parse_args()
    bundles = [json.loads(p.read_text()) for p in args.inputs]
    bundle = bundles[0] if len(bundles) == 1 else merge_bundles(bundles)
    if args.merge_out:
        args.merge_out.parent.mkdir(parents=True, exist_ok=True)
        args.merge_out.write_text(json.dumps(bundle, indent=2) + "\n")
    md = render(bundle)
    if args.markdown_out:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text(md + "\n")
    print(md)


if __name__ == "__main__":
    main()
