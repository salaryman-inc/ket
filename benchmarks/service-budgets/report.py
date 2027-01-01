#!/usr/bin/env python3
"""Validate and render Ket separately versioned service resource budget reports (#423).

Extends the locked Ket v1 contract (#377) without modifying v1 fixtures or thresholds.
All service thresholds remain explicitly `proposed` until reviewed across reference hardware.
"""
import argparse
import hashlib
import json
import math
from pathlib import Path
from statistics import median

HERE = Path(__file__).resolve().parent
CONTRACT_PATH = HERE / "service-v1.json"
V1_PATH = (HERE / "../resources/v1.json").resolve()

SERVICE_CONTRACT = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
LOCKED_V1 = json.loads(V1_PATH.read_text(encoding="utf-8"))

EXPECTED_HOST_TIERS = [
    (8, 128, 512, 1536),
    (16, 512, 1024, 3072),
    (32, 1024, 2048, 6144),
]

EXPECTED_QUIET_IDLE_METRICS = {
    "service_idle_resident_mib": ("MiB", 32, 64, "max"),
    "service_idle_cold_processes": ("processes", 0, 0, "max"),
    "service_idle_loaded_graphs": ("graphs", 0, 0, "max"),
    "service_idle_workers": ("processes", 0, 0, "max"),
    "service_idle_cpu_percent": ("%_of_1_core", 0.1, 0.1, "max"),
    "service_idle_wakeups_per_sec": ("wakeups/s", None, None, "observational_max"),
    "service_idle_disk_write_bytes": ("bytes", 0, 0, "max"),
    "service_idle_unsolicited_network": ("events", 0, 0, "max"),
    "service_idle_repo_polls": ("polls", 0, 0, "max"),
}

EXPECTED_AGGREGATE_METRICS = {
    "service_aggregate_cache_mib": ("MiB", "tier_cache_max"),
    "service_normal_resident_mib": ("MiB", "tier_resident_target"),
    "service_aggregate_ingestion_peak_mib": ("MiB", "tier_ingestion_ceiling"),
    "service_discovery_ms": ("ms", "observational_median_p95"),
    "service_cold_wake_ms": ("ms", "observational_median_p95"),
    "service_warm_cache_reuse_ms": ("ms", "observational_median_p95"),
    "service_verification_latency_ms": ("ms", "observational_median_p95"),
    "service_multi_repo_churn_ms": ("ms", "observational_median_p95"),
    "service_multi_repo_churn_resident_mib": ("MiB", "tier_resident_target"),
    "service_foreground_responsiveness_ms": ("ms", "observational_median_p95"),
}


def number(value):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError(f"Invalid nonnegative measurement {value!r}")
    return float(value)


def nonneg_int(value, label="value"):
    if type(value) is not int or value < 0:
        raise ValueError(f"Invalid nonnegative integer for {label}: {value!r}")
    return value


def canonical_sha256(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode("utf-8")).hexdigest()


def verify_locked_v1_unchanged(contract=None, v1_obj=None) -> str:
    contract = SERVICE_CONTRACT if contract is None else contract
    v1_obj = LOCKED_V1 if v1_obj is None else v1_obj
    actual = canonical_sha256(v1_obj)
    expected = contract.get("extends_v1_sha256")
    if actual != expected:
        raise ValueError(
            f"Locked #377 v1 contract hash drift: expected {expected}, observed {actual}"
        )
    if v1_obj.get("status") != "locked" or v1_obj.get("version") != 1:
        raise ValueError("Referenced #377 v1 contract must remain version 1 locked")
    return actual


def validate_contract(contract=None, v1_obj=None):
    contract = SERVICE_CONTRACT if contract is None else contract
    v1_obj = LOCKED_V1 if v1_obj is None else v1_obj

    if contract.get("contract_id") != "ket-service-budgets" or contract.get("version") != 1:
        raise ValueError("Unexpected service contract_id or version")
    if contract.get("status") != "proposed" or contract.get("requires_review_before_freeze") is not True:
        raise ValueError("Service v1 contract must remain proposed until explicitly reviewed")
    if contract.get("minimum_latency_samples") != 100:
        raise ValueError("Service contract must preserve #377 minimum_latency_samples=100")
    verify_locked_v1_unchanged(contract, v1_obj)

    if contract.get("operating_regimes") != ["quiet_idle", "configured_subscriptions", "active_jobs"]:
        raise ValueError("Contract must separate quiet_idle, configured_subscriptions, and active_jobs")

    tiers = contract.get("host_tiers")
    if not isinstance(tiers, list) or len(tiers) != 3:
        raise ValueError("Expected exactly 3 host tiers (8/16/32+ GiB)")
    observed_tiers = [
        (
            nonneg_int(t["min_ram_gib"], "min_ram_gib"),
            nonneg_int(t["aggregate_cache_mib"], "aggregate_cache_mib"),
            nonneg_int(t["normal_resident_target_mib"], "normal_resident_target_mib"),
            nonneg_int(t["aggregate_ingestion_ceiling_mib"], "aggregate_ingestion_ceiling_mib"),
        )
        for t in tiers
    ]
    if observed_tiers != EXPECTED_HOST_TIERS:
        raise ValueError(f"Host tiers mismatch: expected {EXPECTED_HOST_TIERS}, got {observed_tiers}")

    quiet = contract.get("quiet_idle_metrics", {})
    if set(quiet) != set(EXPECTED_QUIET_IDLE_METRICS):
        raise ValueError("Missing or unknown quiet_idle_metrics")
    for name, (unit, target, ceiling, stat) in EXPECTED_QUIET_IDLE_METRICS.items():
        rule = quiet[name]
        if rule.get("unit") != unit or rule.get("stat") != stat:
            raise ValueError(f"Invalid quiet idle metric rule for {name}")
        if rule.get("proposed_target") != target or rule.get("proposed_ceiling") != ceiling:
            raise ValueError(f"Unexpected proposed limit for {name}")
        if target is not None and ceiling is not None and number(target) > number(ceiling):
            raise ValueError(f"Target exceeds ceiling for {name}")

    agg = contract.get("aggregate_service_metrics", {})
    if set(agg) != set(EXPECTED_AGGREGATE_METRICS):
        raise ValueError("Missing or unknown aggregate_service_metrics")
    for name, (unit, stat) in EXPECTED_AGGREGATE_METRICS.items():
        rule = agg[name]
        if rule.get("unit") != unit or rule.get("stat") != stat:
            raise ValueError(f"Invalid aggregate metric rule for {name}")

    pw_metrics = set(contract.get("per_workspace_v1_reference_metrics", {}).get("metrics", []))
    inc_metrics = set(contract.get("incremental_session_v1_reference_metrics", {}).get("metrics", []))
    if pw_metrics != {"active_small", "active_large", "active_million", "idle15"}:
        raise ValueError("Unexpected per_workspace_v1_reference_metrics set")
    if inc_metrics != {"additional_agent"}:
        raise ValueError("Unexpected incremental_session_v1_reference_metrics set")
    all_sets = [set(quiet), set(agg), pw_metrics, inc_metrics]
    if sum(len(s) for s in all_sets) != len(set().union(*all_sets)):
        raise ValueError("Metric namespaces must remain strictly disjoint")
    for key in pw_metrics | inc_metrics:
        if key not in v1_obj["metrics"]:
            raise ValueError(f"Referenced v1 metric missing from locked v1.json: {key}")


def host_tier_for_ram(ram_bytes, contract=None):
    contract = SERVICE_CONTRACT if contract is None else contract
    gib = number(ram_bytes) / (2**30)
    for tier in reversed(contract["host_tiers"]):
        if gib >= tier["min_ram_gib"]:
            return tier
    raise ValueError(f"No reference host tier below 8 GiB (observed {gib:.2f} GiB)")


def deduplicated_tree_memory_mib(proc_entries):
    """Attribute simultaneous process-tree memory counting shared pages once via PSS.

    Each entry is a dict with `pid`, `rss_bytes`, and optional `pss_bytes` (Linux smaps_rollup).
    Returns a dict with `accounting_method`, `shared_pages_deduplicated`, `total_mib`,
    `rss_total_mib`, `pss_total_mib`, `main_mib`, and `workers_mib`.
    """
    if not isinstance(proc_entries, list) or not proc_entries:
        raise ValueError("Expected non-empty proc_entries list")
    rss_total = 0
    pss_total = 0
    all_have_pss = True
    main_rss = 0
    main_pss = 0
    workers_rss = 0
    workers_pss = 0
    for idx, entry in enumerate(proc_entries):
        rss = number(entry["rss_bytes"])
        pss_raw = entry.get("pss_bytes")
        is_main = bool(entry.get("is_main", idx == 0))
        rss_total += rss
        if is_main:
            main_rss += rss
        else:
            workers_rss += rss
        if pss_raw is None:
            all_have_pss = False
        else:
            pss = number(pss_raw)
            pss_total += pss
            if is_main:
                main_pss += pss
            else:
                workers_pss += pss
    mib = float(2**20)
    if all_have_pss:
        return {
            "accounting_method": "pss_mib",
            "shared_pages_deduplicated": True,
            "total_mib": round(pss_total / mib, 3),
            "rss_total_mib": round(rss_total / mib, 3),
            "pss_total_mib": round(pss_total / mib, 3),
            "main_mib": round(main_pss / mib, 3),
            "workers_mib": round(workers_pss / mib, 3),
        }
    return {
        "accounting_method": "rss_mib_upper_bound",
        "shared_pages_deduplicated": False,
        "total_mib": round(rss_total / mib, 3),
        "rss_total_mib": round(rss_total / mib, 3),
        "pss_total_mib": None,
        "main_mib": round(main_rss / mib, 3),
        "workers_mib": round(workers_rss / mib, 3),
    }


def nearest_rank_p95(sorted_values):
    return sorted_values[math.ceil(0.95 * len(sorted_values)) - 1]


def score_metric(rule, samples, tier=None, reference_host=False, min_samples=100):
    if not isinstance(samples, list) or not samples:
        raise ValueError("Expected non-empty raw sample array")
    values = sorted(number(x) for x in samples)
    stat = rule["stat"]
    if stat == "max":
        peak = values[-1]
        target = rule["proposed_target"]
        ceiling = rule["proposed_ceiling"]
        if peak > ceiling:
            state = "proposed ceiling exceeded"
        elif peak > target:
            state = "proposed target missed"
        else:
            state = "proposed within target"
        return peak, peak, f"{target} / {ceiling}", state

    if stat == "observational_max":
        peak = values[-1]
        return peak, peak, "observational / —", "observational"

    if stat == "tier_cache_max":
        if tier is None:
            raise ValueError("Host tier required for tier_cache_max")
        limit = tier["aggregate_cache_mib"]
        peak = values[-1]
        state = "proposed ceiling exceeded" if peak > limit else "proposed within target"
        return peak, peak, f"<= {limit} ({tier['name']})", state

    if stat == "tier_resident_target":
        if tier is None:
            raise ValueError("Host tier required for tier_resident_target")
        target = tier["normal_resident_target_mib"]
        peak = values[-1]
        state = "proposed target missed" if peak > target else "proposed within target"
        return peak, peak, f"<= {target} target ({tier['name']})", state

    if stat == "tier_ingestion_ceiling":
        if tier is None:
            raise ValueError("Host tier required for tier_ingestion_ceiling")
        ceiling = tier["aggregate_ingestion_ceiling_mib"]
        peak = values[-1]
        state = "proposed ceiling exceeded" if peak > ceiling else "proposed within target"
        return peak, peak, f"— / {ceiling} ({tier['name']})", state

    if stat == "observational_median_p95":
        med = median(values)
        if len(values) < min_samples:
            return med, None, "unfrozen (review required)", "insufficient"
        p95 = nearest_rank_p95(values)
        label = "observational (reference)" if reference_host else "observational"
        return med, p95, "unfrozen (review required)", label

    raise ValueError(f"Unsupported metric stat: {stat}")


def score_v1_reference(rule, samples):
    if not isinstance(samples, list) or not samples:
        raise ValueError("Expected non-empty raw sample array for v1 reference metric")
    values = sorted(number(x) for x in samples)
    peak = values[-1]
    target = rule["target"]
    ceiling = rule["ceiling"]
    if peak > ceiling:
        state = "v1 ceiling exceeded"
    elif peak > target:
        state = "v1 target missed"
    else:
        state = "v1 within budget"
    return peak, peak, f"{target} / {ceiling} (v1 locked)", state


def validate_bundle(bundle, contract=None):
    contract = SERVICE_CONTRACT if contract is None else contract
    validate_contract(contract)
    if not isinstance(bundle, dict):
        raise ValueError("Bundle must be a JSON object")
    if bundle.get("contract_id") != "ket-service-budgets" or bundle.get("version") != 1:
        raise ValueError("Bundle contract_id or version mismatch")
    if not isinstance(bundle.get("description"), str) or not bundle["description"].strip():
        raise ValueError("Bundle requires non-empty description")
    number(bundle.get("ram"))
    for key in contract["required_bundle_metadata"]:
        if key not in bundle:
            raise ValueError(f"Missing required bundle metadata field: {key}")
    number(bundle["warmup_secs"])
    if number(bundle["observation_window_secs"]) <= 0:
        raise ValueError("observation_window_secs must be > 0")
    if not isinstance(bundle["host_baseline"], dict):
        raise ValueError("host_baseline must be an object")
    if not isinstance(bundle["instrumentation_overhead"], dict):
        raise ValueError("instrumentation_overhead must be an object")
    if not isinstance(bundle["hardware_gaps"], list) or not bundle["hardware_gaps"]:
        raise ValueError("hardware_gaps must be a non-empty list documenting unmeasured hardware or limitations")

    regimes = bundle.get("regimes")
    if not isinstance(regimes, dict):
        raise ValueError("Bundle requires regimes object")
    for regime in contract["operating_regimes"]:
        if regime not in regimes or not isinstance(regimes[regime], dict):
            raise ValueError(f"Missing separated regime section: {regime}")

    qi = regimes["quiet_idle"]
    nonneg_int(qi.get("cold_registered_repos"), "quiet_idle.cold_registered_repos")
    if nonneg_int(qi.get("resident_repos"), "quiet_idle.resident_repos") != 0:
        raise ValueError("quiet_idle must have resident_repos == 0 (separate active states)")
    if nonneg_int(qi.get("active_subscriptions"), "quiet_idle.active_subscriptions") != 0:
        raise ValueError("quiet_idle must have active_subscriptions == 0 (use configured_subscriptions)")
    if nonneg_int(qi.get("active_jobs"), "quiet_idle.active_jobs") != 0:
        raise ValueError("quiet_idle must have active_jobs == 0 (use active_jobs)")
    if not isinstance(qi.get("series"), dict) or not qi["series"]:
        raise ValueError("quiet_idle.series must be a non-empty mapping")
    for key in qi["series"]:
        if key not in contract["quiet_idle_metrics"]:
            raise ValueError(f"Unknown quiet_idle metric: {key}")

    agg = bundle.get("aggregate_service", {})
    if not isinstance(agg, dict):
        raise ValueError("aggregate_service must be a mapping")
    for workload, series in agg.items():
        if not isinstance(series, dict) or not series:
            raise ValueError(f"aggregate_service.{workload} must be a non-empty mapping")
        for key in series:
            if key not in contract["aggregate_service_metrics"]:
                raise ValueError(f"Metric {key!r} is not in aggregate_service namespace")

    pw = bundle.get("per_workspace", {})
    if not isinstance(pw, dict):
        raise ValueError("per_workspace must be a mapping")
    allowed_pw = set(contract["per_workspace_v1_reference_metrics"]["metrics"])
    for workload, series in pw.items():
        if not isinstance(series, dict) or not series:
            raise ValueError(f"per_workspace.{workload} must be a non-empty mapping")
        for key in series:
            if key not in allowed_pw:
                raise ValueError(f"Metric {key!r} is not in per_workspace namespace")

    inc = bundle.get("incremental_session", {})
    if not isinstance(inc, dict):
        raise ValueError("incremental_session must be a mapping")
    allowed_inc = set(contract["incremental_session_v1_reference_metrics"]["metrics"])
    for workload, series in inc.items():
        if not isinstance(series, dict) or not series:
            raise ValueError(f"incremental_session.{workload} must be a non-empty mapping")
        for key in series:
            if key not in allowed_inc:
                raise ValueError(f"Metric {key!r} is not in incremental_session namespace")


def fmt_num(val) -> str:
    if val is None:
        return "—"
    if isinstance(val, int):
        return str(val)
    return f"{val:.5g}"


def render(bundle, contract=None):
    contract = SERVICE_CONTRACT if contract is None else contract
    validate_bundle(bundle, contract)
    tier = host_tier_for_ram(bundle["ram"], contract)
    reference_host = bundle.get("reference_host") is True
    min_samples = contract["minimum_latency_samples"]

    proposed_ceiling_breaches = []
    proposed_target_misses = []
    v1_reference_breaches = []
    insufficient_metrics = []
    seen_quiet = set()
    seen_agg = set()

    hb = bundle["host_baseline"]
    inst = bundle["instrumentation_overhead"]
    ram_gib = bundle["ram"] / (2**30)
    rows = [
        f"# Ket Service Resource Budgets v{contract['version']} · {contract['status']} (extends locked #377 v1)",
        "",
        "> **Status:** `proposed` — limits are **not frozen** and production defaults are unchanged. "
        "Validate across 8/16/32+ GiB and reference hardware and complete explicit review before freezing.",
        f"> **Locked #377 v1 contract:** `{contract['extends_v1_contract']}` "
        f"(verified unchanged SHA-256 `{contract['extends_v1_sha256']}`).",
        "",
        bundle["description"],
        "",
        "## Host baseline, warmup, observation window & instrumentation overhead",
        "",
        "| Field | Observed value |",
        "|---|---|",
        f"| OS | {hb.get('os', 'unknown')} |",
        f"| CPU | {hb.get('cpu', 'unknown')} ({hb.get('cores', 'unknown')} cores) |",
        f"| Effective RAM | {ram_gib:.2f} GiB -> host tier `{tier['name']}` |",
        f"| Reference host | {'yes' if reference_host else 'no (latencies observational only)'} |",
        f"| Noisy / shared host | {'yes — ' + str(hb.get('competing_processes_note', '')) if hb.get('noisy_host') else 'no (' + str(hb.get('competing_processes_note', 'idle')) + ')'} |",
        f"| Idle load average (1m) | {hb.get('idle_load_avg_1m', 'unavailable')} |",
        f"| Warmup window | {bundle['warmup_secs']} s |",
        f"| Observation window | {bundle['observation_window_secs']} s |",
        f"| Quiet-idle sampling mode | {inst.get('quiet_idle_sampling_mode', 'unknown')} |",
        f"| IPC calls during quiet window | {inst.get('ipc_calls_during_quiet_window', 'unknown')} |",
        f"| Snapshot instrumentation overhead | {inst.get('proc_snapshot_ms', 'unavailable')} ms/sample ({inst.get('notes', '')}) |",
        "",
        "## Proposed host-tier aggregate budgets (not yet frozen)",
        "",
        "| Host RAM tier | Aggregate cache | Normal resident target | Aggregate ingestion ceiling | Active tier for this run |",
        "|---|---:|---:|---:|---|",
    ]
    for t in contract["host_tiers"]:
        ram_label = f"{t['min_ram_gib']} to <{t['max_ram_gib_exclusive']} GiB" if t["max_ram_gib_exclusive"] else f"{t['min_ram_gib']}+ GiB"
        ing_gib = t["aggregate_ingestion_ceiling_mib"] / 1024.0
        mark = "**matched**" if t["name"] == tier["name"] else "not tested on this host"
        rows.append(
            f"| {ram_label} (`{t['name']}`) | {t['aggregate_cache_mib']} MiB | "
            f"{t['normal_resident_target_mib']} MiB | {ing_gib:g} GiB ({t['aggregate_ingestion_ceiling_mib']} MiB) | {mark} |"
        )

    qi = bundle["regimes"]["quiet_idle"]
    rows.extend([
        "",
        "## Regime 1: Quiet idle per-user service",
        "",
        f"Cold registered repositories: **{qi['cold_registered_repos']}** · "
        f"Resident repositories: **{qi['resident_repos']}** · "
        f"Active subscriptions: **{qi['active_subscriptions']}** · "
        f"Active jobs: **{qi['active_jobs']}** · "
        f"Memory accounting: `{qi.get('memory_accounting_method', 'pss_mib')}`"
        + (f" (RSS upper bound: {fmt_num(qi['rss_upper_bound_mib'])} MiB)" if "rss_upper_bound_mib" in qi else ""),
        "",
        "| Metric | Unit | N | Observed max | Proposed target / ceiling | Result |",
        "|---|---|---:|---:|---:|---|",
    ])
    for key, values in qi["series"].items():
        rule = contract["quiet_idle_metrics"][key]
        typical, _, bounds, state = score_metric(rule, values, tier, reference_host, min_samples)
        if (qi.get("endpoint_proxies") and key in ("service_idle_unsolicited_network", "service_idle_repo_polls")
                and state == "proposed within target"):
            state = "endpoint proxy only (inconclusive)"
        else:
            seen_quiet.add(key)
        if state == "proposed ceiling exceeded":
            proposed_ceiling_breaches.append(f"quiet_idle.{key}")
        elif state == "proposed target missed":
            proposed_target_misses.append(f"quiet_idle.{key}")
        rows.append(
            f"| {key} | {rule['unit']} | {len(values)} | {fmt_num(typical)} | {bounds} | {state} |"
        )

    sub = bundle["regimes"]["configured_subscriptions"]
    act = bundle["regimes"]["active_jobs"]
    rows.extend([
        "",
        "## Regime separation: Quiet idle vs configured subscriptions vs active jobs",
        "",
        "| Regime | Active subs / jobs | Resident repos | CPU (% of 1 core) | Wakeups/s | Deduplicated PSS (MiB) | RSS upper bound (MiB) | Workers | Disk writes (B) | Unsolicited net | Notes |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
        f"| `quiet_idle` | 0 / 0 | {qi['resident_repos']} | "
        f"{fmt_num(max(qi['series'].get('service_idle_cpu_percent', [0])))} | "
        f"{fmt_num(max(qi['series'].get('service_idle_wakeups_per_sec', [0])))} | "
        f"{fmt_num(max(qi['series'].get('service_idle_resident_mib', [0])))} | "
        f"{fmt_num(qi.get('rss_upper_bound_mib'))} | "
        f"{fmt_num(max(qi['series'].get('service_idle_workers', [0])))} | "
        f"{fmt_num(max(qi['series'].get('service_idle_disk_write_bytes', [0])))} | "
        f"{fmt_num(max(qi['series'].get('service_idle_unsolicited_network', [0])))} | "
        f"{qi['cold_registered_repos']} cold registered repos, zero IPC during window |",
        f"| `configured_subscriptions` | {sub.get('active_subscriptions', 0)} / 0 | {sub.get('resident_repos', 0)} | "
        f"{fmt_num(sub.get('cpu_percent'))} | {fmt_num(sub.get('wakeups_per_sec'))} | "
        f"{fmt_num(sub.get('resident_pss_mib'))} | {fmt_num(sub.get('resident_rss_mib'))} | "
        f"{fmt_num(sub.get('idle_workers'))} | {fmt_num(sub.get('disk_write_bytes'))} | "
        f"{fmt_num(sub.get('unsolicited_network'))} | {sub.get('notes', '')} |",
        f"| `active_jobs` | 0 / {act.get('concurrent_jobs', 0)} | {act.get('resident_repos', 0)} | "
        f"{fmt_num(act.get('cpu_percent'))} | {fmt_num(act.get('wakeups_per_sec'))} | "
        f"{fmt_num(act.get('peak_pss_mib'))} | {fmt_num(act.get('peak_rss_mib'))} | "
        f"{fmt_num(act.get('peak_workers'))} | — | — | {act.get('notes', '')} |",
    ])

    rows.extend([
        "",
        "## Aggregate service metrics (separate from per-workspace & incremental session metrics)",
        "",
        "| Workload | Metric | Unit | N | Median or max | p95 or max | Proposed bound | Result |",
        "|---|---|---|---:|---:|---:|---:|---|",
    ])
    if bundle.get("aggregate_service"):
        for workload, series in bundle["aggregate_service"].items():
            for key, values in series.items():
                rule = contract["aggregate_service_metrics"][key]
                typical, tail, bounds, state = score_metric(
                    rule, values, tier, reference_host, min_samples
                )
                seen_agg.add(key)
                if state == "proposed ceiling exceeded":
                    proposed_ceiling_breaches.append(f"aggregate_service.{workload}.{key}")
                elif state == "proposed target missed":
                    proposed_target_misses.append(f"aggregate_service.{workload}.{key}")
                elif state == "insufficient":
                    insufficient_metrics.append(f"aggregate_service.{workload}.{key}")
                rows.append(
                    f"| {workload} | {key} | {rule['unit']} | {len(values)} | "
                    f"{fmt_num(typical)} | {fmt_num(tail)} | {bounds} | {state} |"
                )
    else:
        rows.append("| — | none recorded | — | 0 | — | — | — | unmeasured |")

    comps = bundle.get("standalone_comparisons", {})
    rows.extend([
        "",
        "## Service vs standalone comparison",
        "",
        "| Metric | Workload | Unit | N (svc / std) | Service median | Standalone median | Delta (svc - std) | Speedup (std / svc) | Sampling note |",
        "|---|---|---|---:|---:|---:|---:|---:|---|",
    ])
    if comps:
        for key, item in comps.items():
            svc_vals = sorted(number(x) for x in item["service_samples"])
            std_vals = sorted(number(x) for x in item["standalone_samples"])
            if not svc_vals or not std_vals:
                raise ValueError(f"Empty standalone comparison samples for {key}")
            svc_med = median(svc_vals)
            std_med = median(std_vals)
            delta = svc_med - std_med
            speedup = (std_med / svc_med) if svc_med > 0 else float("inf")
            sample_note = (
                "observational"
                if min(len(svc_vals), len(std_vals)) >= min_samples
                else f"insufficient (N<{min_samples})"
            )
            rows.append(
                f"| {key} | {item.get('workload', 'default')} | {item.get('unit', 'ms')} | "
                f"{len(svc_vals)} / {len(std_vals)} | {fmt_num(svc_med)} | {fmt_num(std_med)} | "
                f"{delta:+.4g} | {speedup:.2f}x | {sample_note} |"
            )
    else:
        rows.append("| — | none recorded | — | 0 / 0 | — | — | — | — | unmeasured |")

    rows.extend([
        "",
        "## Per-workspace metrics (locked #377 v1 reference — kept separate from aggregate service)",
        "",
        "| Workload | Metric | Unit | N | Observed max | Locked v1 target / ceiling | Result |",
        "|---|---|---|---:|---:|---:|---|",
    ])
    if bundle.get("per_workspace"):
        for workload, series in bundle["per_workspace"].items():
            for key, values in series.items():
                rule = LOCKED_V1["metrics"][key]
                peak, _, bounds, state = score_v1_reference(rule, values)
                if state == "v1 ceiling exceeded":
                    v1_reference_breaches.append(f"per_workspace.{workload}.{key}")
                rows.append(
                    f"| {workload} | {key} | {rule['unit']} | {len(values)} | {fmt_num(peak)} | {bounds} | {state} |"
                )
    else:
        rows.append("| — | none recorded | — | 0 | — | — | unmeasured |")

    rows.extend([
        "",
        "## Incremental session metrics (locked #377 v1 reference — kept separate from multi-repo aggregate)",
        "",
        "| Workload | Metric | Unit | N | Observed max | Locked v1 target / ceiling | Result |",
        "|---|---|---|---:|---:|---:|---|",
    ])
    if bundle.get("incremental_session"):
        for workload, series in bundle["incremental_session"].items():
            for key, values in series.items():
                rule = LOCKED_V1["metrics"][key]
                peak, _, bounds, state = score_v1_reference(rule, values)
                if state == "v1 ceiling exceeded":
                    v1_reference_breaches.append(f"incremental_session.{workload}.{key}")
                rows.append(
                    f"| {workload} | {key} | {rule['unit']} | {len(values)} | {fmt_num(peak)} | {bounds} | {state} |"
                )
    else:
        rows.append("| — | none recorded | — | 0 | — | — | unmeasured |")

    unmeasured_quiet = sorted(set(contract["quiet_idle_metrics"]) - seen_quiet)
    unmeasured_agg = sorted(set(contract["aggregate_service_metrics"]) - seen_agg)
    unmeasured_all = [f"quiet_idle.{k}" for k in unmeasured_quiet] + [
        f"aggregate_service.{k}" for k in unmeasured_agg
    ]

    rows.extend([
        "",
        "## Coverage, hardware gaps & review gate before freezing limits",
        "",
        f"- **Unmeasured service metrics:** {', '.join(unmeasured_all) if unmeasured_all else 'none'}",
        f"- **Undersampled latency metrics (`N < {min_samples}`):** {', '.join(insufficient_metrics) if insufficient_metrics else 'none'}",
        f"- **Proposed ceiling breaches:** {', '.join(proposed_ceiling_breaches) if proposed_ceiling_breaches else 'none'}",
        f"- **Proposed target misses:** {', '.join(proposed_target_misses) if proposed_target_misses else 'none'}",
        f"- **Locked v1 reference breaches (per-workspace / incremental session):** {', '.join(v1_reference_breaches) if v1_reference_breaches else 'none'}",
        "",
        "### Remaining hardware gaps & measurement caveats",
        "",
    ])
    for gap in bundle["hardware_gaps"]:
        rows.append(f"- {gap}")

    if bundle.get("notes"):
        rows.extend(["", "### Additional run notes", ""])
        for note in bundle["notes"]:
            rows.append(f"- {note}")

    rows.extend([
        "",
        "### Review requirement before freezing limits",
        "",
        "Do not change `status` from `proposed` to `locked`, alter production defaults, or modify "
        "`benchmarks/resources/v1.json` without collecting equivalent measurements across 8 GiB, "
        "16 GiB, and 32+ GiB hosts (plus the M4 Max 64 GiB reference host), reviewing #412 memory "
        "enforcement/wakeup elimination changes, and recording explicit review approval.",
    ])

    summary = {
        "contract_id": contract["contract_id"],
        "version": contract["version"],
        "status": contract["status"],
        "locked_v1_sha256": contract["extends_v1_sha256"],
        "host_tier": tier["name"],
        "proposed_ceiling_breaches": proposed_ceiling_breaches,
        "proposed_target_misses": proposed_target_misses,
        "v1_reference_breaches": v1_reference_breaches,
        "insufficient_metrics": insufficient_metrics,
        "unmeasured_metrics": unmeasured_all,
    }
    return "\n".join(rows), summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="Path to a service-budgets JSON bundle")
    parser.add_argument("--markdown-out", type=Path, help="Write rendered Markdown report to path")
    parser.add_argument("--json-summary-out", type=Path, help="Write evaluation summary JSON to path")
    parser.add_argument(
        "--fail-on-proposed-ceiling",
        action="store_true",
        help="Exit non-zero if any proposed service ceiling or locked v1 reference ceiling is exceeded",
    )
    args = parser.parse_args()
    bundle = json.loads(args.input.read_text(encoding="utf-8"))
    report_md, summary = render(bundle)
    if args.markdown_out:
        args.markdown_out.write_text(report_md + "\n", encoding="utf-8")
    else:
        print(report_md)
    if args.json_summary_out:
        args.json_summary_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    failed = bool(summary["proposed_ceiling_breaches"] or summary["v1_reference_breaches"])
    raise SystemExit(int(args.fail_on_proposed_ceiling and failed))


if __name__ == "__main__":
    main()
