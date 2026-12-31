"""Evaluator, validator, #387 reconciliation model, and Markdown renderer for #388.

Reads the frozen #377 v1 contract (benchmarks/resources/v1.json) strictly read-only,
validates measured-vs-modeled separation, representative-fixture vs opt-in dogfooding
separation, privacy-preserving distributions, exact byte accounting, selective revert
and excision correctness gates, and #402 reuse isolation.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
V1_PATH = HERE.parent / "resources" / "v1.json"
FROZEN_V1_SHA256 = "26147f8cb07c66d544d0f457d1b17eeb7ceab4c13b910feec3d487dfe3e6cde0"
RAW_ML_DSA_87_SIG_BYTES = 4627

ALLOWED_DOGFOOD_KEYS = {
    "measurement_kind",
    "data_provenance",
    "privacy_guarantee",
    "total_patches",
    "inferred_landings",
    "singleton_landing_share",
    "multi_patch_landing_share",
    "operations_per_patch",
    "patches_per_landing",
    "per_patch_serialized_bytes",
    "modeled_post_compact_per_patch_bytes",
    "modeled_post_compact_change_set_bytes",
    "modeled_savings_percent",
}

ALLOWED_DIST_KEYS = {"count", "min", "p50", "p95", "max", "mean", "histogram"}
ALLOWED_BUCKET_KEYS = {"upper_bound", "count"}


def load_frozen_v1() -> dict[str, Any]:
    """Load benchmarks/resources/v1.json read-only and verify its frozen SHA-256 digest."""
    v1 = json.loads(V1_PATH.read_text(encoding="utf-8"))
    canonical = json.dumps(v1, sort_keys=True).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()
    if digest != FROZEN_V1_SHA256:
        raise ValueError(
            f"Frozen v1 contract {V1_PATH} digest mismatch: expected {FROZEN_V1_SHA256}, got {digest}"
        )
    return v1


def score_budget(value: float, target: float, ceiling: float) -> str:
    """Classify a numeric observation against target/ceiling using #377 labels."""
    if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(value) or value < 0:
        raise ValueError(f"Invalid non-negative finite metric value: {value!r}")
    if value <= target:
        return "within budget"
    if value <= ceiling:
        return "target missed"
    return "ceiling exceeded"


def _validate_distribution(dist: Any, label: str) -> None:
    if not isinstance(dist, dict):
        raise ValueError(f"{label} must be a dict")
    extra = set(dist.keys()) - ALLOWED_DIST_KEYS
    missing = ALLOWED_DIST_KEYS - set(dist.keys())
    if extra or missing:
        raise ValueError(f"{label} keys mismatch (extra={extra}, missing={missing})")
    for key in ("count", "min", "p50", "p95", "max", "mean"):
        val = dist[key]
        if not isinstance(val, (int, float)) or isinstance(val, bool) or not math.isfinite(val) or val < 0:
            raise ValueError(f"{label}.{key} must be a non-negative finite number, got {val!r}")
    if not isinstance(dist["histogram"], list):
        raise ValueError(f"{label}.histogram must be a list")
    for bucket in dist["histogram"]:
        if not isinstance(bucket, dict) or set(bucket.keys()) != ALLOWED_BUCKET_KEYS:
            raise ValueError(f"{label}.histogram contains invalid bucket: {bucket!r}")
        for bkey in ("upper_bound", "count"):
            bval = bucket[bkey]
            if not isinstance(bval, (int, float)) or isinstance(bval, bool) or not math.isfinite(bval) or bval < 0:
                raise ValueError(f"{label}.histogram.{bkey} invalid: {bval!r}")


def validate_opt_in_dogfooding(dogfood: dict[str, Any]) -> None:
    """Ensure opt-in dogfooding records contain strictly privacy-preserving numeric aggregates."""
    if not isinstance(dogfood, dict):
        raise ValueError("opt_in_dogfooding must be a dict")
    extra = set(dogfood.keys()) - ALLOWED_DOGFOOD_KEYS
    missing = ALLOWED_DOGFOOD_KEYS - set(dogfood.keys())
    if extra or missing:
        raise ValueError(
            f"opt_in_dogfooding keys violation (extra={sorted(extra)}, missing={sorted(missing)})"
        )
    if dogfood["data_provenance"] != "opt_in_dogfooding":
        raise ValueError(
            f"opt_in_dogfooding must have data_provenance='opt_in_dogfooding', got {dogfood['data_provenance']!r}"
        )
    if dogfood["measurement_kind"] != "measured_distributions_with_modeled_projection":
        raise ValueError(
            f"Unexpected opt_in_dogfooding measurement_kind: {dogfood['measurement_kind']!r}"
        )
    for key in ("operations_per_patch", "patches_per_landing", "per_patch_serialized_bytes"):
        _validate_distribution(dogfood[key], f"opt_in_dogfooding.{key}")
    for key in (
        "total_patches",
        "inferred_landings",
        "singleton_landing_share",
        "multi_patch_landing_share",
        "modeled_post_compact_per_patch_bytes",
        "modeled_post_compact_change_set_bytes",
        "modeled_savings_percent",
    ):
        val = dogfood[key]
        if not isinstance(val, (int, float)) or isinstance(val, bool) or not math.isfinite(val):
            raise ValueError(f"opt_in_dogfooding.{key} must be numeric, got {val!r}")


def extract_details(bundle: dict[str, Any]) -> dict[str, Any]:
    """Accept either raw ket bench.json (with change_set_details) or direct details payload."""
    if "change_set_details" in bundle and isinstance(bundle["change_set_details"], dict):
        return bundle["change_set_details"]
    if "patch_count_sweep" in bundle and "encoding_assumptions" in bundle:
        return bundle
    raise ValueError("Input JSON does not contain change_set_details or ChangeSetBenchReport fields")


def validate_and_evaluate(
    bundle: dict[str, Any],
    v1: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate structural invariants, provenance separation, correctness gates, and budgets.

    Returns a structured evaluation dict containing budget verdicts and ceiling breach list.
    Raises ValueError on any structural, provenance, privacy, or correctness invariant failure.
    """
    contract = v1 if v1 is not None else load_frozen_v1()
    details = extract_details(bundle)

    if details.get("issue") != "salaryman-inc/ket#388":
        raise ValueError(f"Unexpected issue tag: {details.get('issue')!r}")

    assumptions = details.get("encoding_assumptions")
    if not isinstance(assumptions, dict):
        raise ValueError("Missing encoding_assumptions")
    if assumptions.get("signature_algorithm") != "ML-DSA-87":
        raise ValueError("Mandatory ML-DSA-87 signing must be preserved")
    if assumptions.get("ml_dsa_87_raw_sig_bytes") != RAW_ML_DSA_87_SIG_BYTES:
        raise ValueError("Expected raw ML-DSA-87 signature floor of 4627 bytes")
    if assumptions.get("v1_contract_unchanged") is not True:
        raise ValueError("Frozen v1 contract must remain unchanged")

    env_budget = contract["change_set_accounting"]["envelope"]
    payload_metric_name = contract["change_set_accounting"]["payload_metric"]
    payload_budget = contract["metrics"][payload_metric_name]
    v1_signed_budget = contract["metrics"]["signed"]

    if (
        env_budget["target"] != 5120
        or env_budget["ceiling"] != 6144
        or payload_budget["target"] != 512
        or payload_budget["ceiling"] != 1024
    ):
        raise ValueError("Unexpected successor budget values in v1.json")

    sweep = details.get("patch_count_sweep")
    if not isinstance(sweep, list) or not sweep:
        raise ValueError("patch_count_sweep must be a non-empty list")

    ceiling_breaches: list[str] = []
    target_misses: list[str] = []
    sweep_verdicts: list[dict[str, Any]] = []

    for case in sweep:
        k = case["patches_per_landing"]
        if case.get("measurement_kind") != "measured":
            raise ValueError(f"Sweep k={k} must have measurement_kind='measured'")
        if case.get("data_provenance") != "representative_fixture":
            raise ValueError(f"Sweep k={k} must have data_provenance='representative_fixture'")

        if not case.get("identical_output_ok"):
            raise ValueError(f"Sweep k={k} failed identical_output_ok")
        if not case.get("full_historical_verification_ok"):
            raise ValueError(f"Sweep k={k} failed full_historical_verification_ok")
        rev = case.get("revert_and_excision") or {}
        for gate in (
            "spec_v1_vectors_aligned_ok",
            "selective_revert_ok",
            "selective_revert_envelope_preserved_post_compact",
            "actor_excision_ok",
            "actor_excision_envelope_preserved_post_compact",
            "tamper_fail_closed_ok",
        ):
            if rev.get(gate) is not True:
                raise ValueError(f"Sweep k={k} failed correctness gate {gate}")

        total_cs = case["post_compact_change_set_bytes"]
        env_total = case["cs_envelope_total_bytes"]
        mem_total = case["cs_member_total_bytes_excluding_envelope"]
        if total_cs != env_total + mem_total:
            raise ValueError(
                f"Sweep k={k} KETL2 accounting mismatch: {total_cs} != {env_total} + {mem_total}"
            )

        landings = case["landings"]
        total_patches = case["total_patches"]
        if total_patches != k * landings:
            raise ValueError(f"Sweep k={k} total_patches mismatch: {total_patches} != {k}*{landings}")
        if case["per_patch_raw_sig_bytes"] != RAW_ML_DSA_87_SIG_BYTES * total_patches:
            raise ValueError(f"Sweep k={k} per-patch raw ML-DSA-87 floor mismatch")
        if case["cs_raw_envelope_sig_bytes"] != RAW_ML_DSA_87_SIG_BYTES * landings:
            raise ValueError(f"Sweep k={k} change-set raw ML-DSA-87 floor mismatch")
        if case["pre_compact_base64_envelope_bytes_per_change_set"] <= case["cs_envelope_bytes_per_change_set"]:
            raise ValueError(f"Sweep k={k} Base64 wire envelope must exceed compacted raw-sig KETL2 envelope")

        env_per_cs = float(case["cs_envelope_bytes_per_change_set"])
        mem_per_patch = float(case["cs_member_bytes_per_patch_excluding_envelope"])
        v1_pp = float(case["post_compact_per_patch_bytes"]) / float(total_patches)

        env_status = score_budget(env_per_cs, env_budget["target"], env_budget["ceiling"])
        mem_status = score_budget(mem_per_patch, payload_budget["target"], payload_budget["ceiling"])
        v1_status = score_budget(v1_pp, v1_signed_budget["target"], v1_signed_budget["ceiling"])

        if env_status == "ceiling exceeded":
            ceiling_breaches.append(
                f"sweep k={k} envelope={env_per_cs:.1f} B > {env_budget['ceiling']} B ceiling"
            )
        elif env_status == "target missed":
            target_misses.append(
                f"sweep k={k} envelope={env_per_cs:.1f} B > {env_budget['target']} B target"
            )
        if mem_status == "ceiling exceeded":
            ceiling_breaches.append(
                f"sweep k={k} small_patch={mem_per_patch:.1f} B > {payload_budget['ceiling']} B ceiling"
            )
        elif mem_status == "target missed":
            target_misses.append(
                f"sweep k={k} small_patch={mem_per_patch:.1f} B > {payload_budget['target']} B target"
            )

        sweep_verdicts.append(
            {
                "patches_per_landing": k,
                "v1_per_patch_status": v1_status,
                "successor_envelope_status": env_status,
                "successor_small_patch_status": mem_status,
            }
        )

    sensitivity = details.get("modeled_encoding_sensitivity", [])
    if not isinstance(sensitivity, list):
        raise ValueError("modeled_encoding_sensitivity must be a list")
    for idx, row in enumerate(sensitivity):
        if row.get("measurement_kind") != "modeled":
            raise ValueError(
                f"modeled_encoding_sensitivity[{idx}] must be labeled measurement_kind='modeled'"
            )

    workflows = details.get("workflows", [])
    if not isinstance(workflows, list):
        raise ValueError("workflows must be a list")
    for wf in workflows:
        slug = wf.get("workflow_slug", "?")
        if wf.get("measurement_kind") != "measured":
            raise ValueError(f"Workflow {slug} must have measurement_kind='measured'")
        if wf.get("data_provenance") != "representative_fixture":
            raise ValueError(f"Workflow {slug} must have data_provenance='representative_fixture'")
        if wf.get("verification_failures", 0) != 0:
            raise ValueError(f"Workflow {slug} had verification failures")
        if not wf.get("identical_output_ok") or not wf.get("full_historical_verification_ok") or not wf.get("fsck_ok"):
            raise ValueError(f"Workflow {slug} failed correctness or fsck gate")
        if not wf.get("cross_author_batching_prevented"):
            raise ValueError(f"Workflow {slug} violated single-author change-set invariant")
        for dist_key in (
            "operations_per_patch",
            "patches_per_landing",
            "per_patch_bytes_per_landing",
            "change_set_bytes_per_landing",
            "per_patch_sign_us_per_landing",
            "change_set_sign_us_per_landing",
        ):
            _validate_distribution(wf[dist_key], f"workflow.{slug}.{dist_key}")

    modes = details.get("execution_modes", [])
    if not isinstance(modes, list):
        raise ValueError("execution_modes must be a list")
    if modes and details.get("cross_mode_source_parity_ok") is not True:
        raise ValueError("Execution modes failed cross_mode_source_parity_ok")
    for mode in modes:
        name = mode.get("mode", "?")
        if mode.get("measurement_kind") != "measured":
            raise ValueError(f"Execution mode {name} must have measurement_kind='measured'")
        if mode.get("data_provenance") != "representative_fixture":
            raise ValueError(f"Execution mode {name} must have data_provenance='representative_fixture'")
        if not mode.get("daemon_artifacts_absent_ok") or not mode.get("fsck_ok") or not mode.get("projected_source_parity_ok"):
            raise ValueError(f"Execution mode {name} failed isolation/fsck/parity gate")
        if "reuse_402_savings_ms" not in mode or "signing_savings_us" not in mode:
            raise ValueError(f"Execution mode {name} must report #402 reuse and signing savings separately")

    dogfood = details.get("opt_in_dogfooding")
    if dogfood is not None:
        validate_opt_in_dogfooding(dogfood)

    if details.get("all_correctness_gates_passed") is not True:
        raise ValueError(f"Correctness gates failed: {details.get('correctness_failures')}")

    return {
        "v1_contract_sha256": FROZEN_V1_SHA256,
        "v1_contract_unchanged": True,
        "all_correctness_gates_passed": True,
        "sweep_verdicts": sweep_verdicts,
        "target_misses": target_misses,
        "ceiling_breaches": ceiling_breaches,
        "ceiling_exceeded": len(ceiling_breaches) > 0,
    }


def reconcile_encoding(
    details: dict[str, Any],
    delta_envelope_bytes: int,
    delta_member_bytes_per_patch: int,
    v1: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Deterministically model how a #387 encoding delta shifts budgets, singleton overhead, and break-even k*."""
    contract = v1 if v1 is not None else load_frozen_v1()
    env_budget = contract["change_set_accounting"]["envelope"]
    payload_budget = contract["metrics"][contract["change_set_accounting"]["payload_metric"]]

    sweep = details["patch_count_sweep"]
    base_k1 = next((c for c in sweep if c["patches_per_landing"] == 1), sweep[0])
    base_k10 = next((c for c in sweep if c["patches_per_landing"] == 10), sweep[-1])

    pp_per_patch = base_k10["per_patch_bytes_per_logical_change"] / base_k10["patches_per_landing"]
    new_env = max(1.0, float(base_k10["cs_envelope_bytes_per_change_set"]) + delta_envelope_bytes)
    new_mem = max(
        1.0,
        float(base_k10["cs_member_bytes_per_patch_excluding_envelope"]) + delta_member_bytes_per_patch,
    )
    singleton_pp = float(base_k1["post_compact_per_patch_bytes"]) / max(1, base_k1["landings"])
    singleton_cs = float(base_k1["post_compact_change_set_bytes"]) / max(1, base_k1["landings"])
    new_singleton_overhead = (singleton_cs - singleton_pp) + delta_envelope_bytes + delta_member_bytes_per_patch
    denom = max(1.0, pp_per_patch - new_mem)
    break_even_k = new_env / denom

    return {
        "measurement_kind": "modeled",
        "delta_envelope_bytes": delta_envelope_bytes,
        "delta_member_bytes_per_patch": delta_member_bytes_per_patch,
        "modeled_envelope_bytes": round(new_env, 2),
        "modeled_envelope_status": score_budget(new_env, env_budget["target"], env_budget["ceiling"]),
        "modeled_member_bytes_excluding_envelope": round(new_mem, 2),
        "modeled_small_patch_status": score_budget(
            new_mem, payload_budget["target"], payload_budget["ceiling"]
        ),
        "modeled_singleton_overhead_bytes": round(new_singleton_overhead, 2),
        "modeled_break_even_k": round(break_even_k, 4),
    }


def render_markdown(bundle: dict[str, Any], evaluation: dict[str, Any] | None = None) -> str:
    """Render a deterministic Markdown report separating MEASURED and MODELED data."""
    v1 = load_frozen_v1()
    ev = evaluation if evaluation is not None else validate_and_evaluate(bundle, v1)
    details = extract_details(bundle)
    env_meta = bundle.get("environment", {})
    assumptions = details["encoding_assumptions"]
    sbe = details["singleton_and_break_even"]

    lines: list[str] = [
        "# Change-Set Signing Savings & History Budget Evaluation (#388)",
        "",
        f"- **Issue:** `{details['issue']}`",
        f"- **Frozen `#377` v1 contract:** `{assumptions['v1_contract_path']}` (`sha256:{ev['v1_contract_sha256'][:16]}...`, untouched)",
        f"- **Active v1 budget (retained until reviewed):** `5,120 B` target / `6,144 B` ceiling per signed patch",
        f"- **Evaluated `#377` successor budgets:** `5,120 B` target / `6,144 B` ceiling per signed envelope; `512 B` target / `1,024 B` ceiling per small patch excluding shared envelope",
        f"- **All correctness gates passed:** `{ev['all_correctness_gates_passed']}`",
        f"- **Successor ceiling exceeded:** `{ev['ceiling_exceeded']}`",
    ]
    if env_meta:
        lines.append("")
        lines.append("## Environment")
        lines.append("")
        for key in sorted(env_meta.keys()):
            lines.append(f"- `{key}` = `{env_meta[key]}`")

    lines.extend(
        [
            "",
            "## `#387` (`ket-change-set-v1`, commit `d6848f3`) Encoding Alignment",
            "",
            f"> `{assumptions['spec_status']}` — {assumptions['reconciliation_note']}",
            "",
            "| Parameter | Value |",
            "| --- | --- |",
            f"| Protocol & commit | `{assumptions['protocol']}` v`{assumptions['protocol_version']}` (`{assumptions['spec_commit']}`: `{assumptions['spec_document']}`, `{assumptions['spec_vectors']}`) |",
            f"| Signature algorithm | `{assumptions['signature_algorithm']}` (`ctx={assumptions['ml_dsa_context']}`, `{assumptions['ml_dsa_87_raw_sig_bytes']} B` raw / `{assumptions['ml_dsa_87_b64_sig_bytes']} B` Base64, `+{assumptions['ml_dsa_87_b64_inflation_bytes']} B` Base64 inflation) |",
            f"| Hash & Merkle rule | `{assumptions['hash_algorithm']}` (`{assumptions['hash_raw_bytes']} B` raw / `{assumptions['hash_hex_bytes']} B` hex); `{assumptions['merkle_tree_rule']}` |",
            f"| Domain tags | `{assumptions['patch_digest_domain_tag']}`, `{assumptions['merkle_leaf_domain_tag']}`, `{assumptions['merkle_node_domain_tag']}`, `{assumptions['change_set_id_domain_tag']}`, `{assumptions['envelope_domain_tag']}`, `{assumptions['cosign_domain_tag']}`, `{assumptions['log_entry_v2_domain_tag']}` |",
            f"| Wire (Base64) vs compacted (raw) | `{assumptions['pre_compact_wire_encoding']}` vs `{assumptions['compacted_per_patch_magic']}`/`{assumptions['compacted_change_set_magic']}` (zstd level `{assumptions['compacted_zstd_level']}`, `{assumptions['compacted_block_entries']}` entries/block, raw sigs outside zstd=`{assumptions['raw_signatures_outside_zstd']}`) |",
            f"| Non-circular ID rule | `{assumptions['non_circular_id_rule']}` |",
            f"| Bound header fields | `{', '.join(assumptions['bound_envelope_fields'])}` |",
            f"| Default constraints | `landingMode={assumptions['application_constraints_default']['landingMode']}`, `orderSemantics={assumptions['application_constraints_default']['orderSemantics']}`, `persistentGrouping={assumptions['application_constraints_default']['persistentGrouping']}`, `subsetApplication={assumptions['application_constraints_default']['subsetApplication']}` |",
            "",
            "## [MEASURED] Patch-Count Sweep (`k = 1, 5, 10, 20, 100`, Representative Fixtures)",
            "",
            "| `k` | Per-patch KETL1 (B/change) | Change-set KETL2 (B/change) | Savings (%) | Base64 JCS env (B/CS) | Raw KETL2 env (B/CS) | Base64->Raw env savings (B) | KETL2 env budget | Member excl. env (B/patch) | Small-patch budget | Proof compact / JSON (1 / all B) | Full sync zstd PP vs CS (B) | Sign PP vs CS (µs/change) | Cold verify PP vs CS (µs) |",
            "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: | --- | --- | --- | --- | --- |",
        ]
    )

    for c in details["patch_count_sweep"]:
        be = c["budget_evaluation"]
        lines.append(
            f"| {c['patches_per_landing']} | {c['per_patch_bytes_per_logical_change']:.1f} | "
            f"{c['change_set_bytes_per_logical_change']:.1f} | {c['post_compact_savings_percent']:.2f}% | "
            f"{c['pre_compact_base64_envelope_bytes_per_change_set']:.1f} | "
            f"{c['cs_envelope_bytes_per_change_set']:.1f} | "
            f"{c['base64_vs_raw_envelope_savings_bytes']:.1f} | "
            f"{be['successor_envelope_status']} | "
            f"{c['cs_member_bytes_per_patch_excluding_envelope']:.1f} | {be['successor_small_patch_status']} | "
            f"{c['single_member_compact_proof_bytes']}/{c['all_members_compact_proof_bundle_bytes']} B (JSON {c['single_member_json_proof_bytes']}/{c['all_members_json_proof_bundle_bytes']} B) | "
            f"{c['network_full_sync_per_patch_zstd_bytes']} vs {c['network_full_sync_change_set_zstd_bytes']} | "
            f"{c['per_patch_sign_per_landing_us']:.1f} vs {c['change_set_sign_per_landing_us']:.1f} | "
            f"{c['per_patch_cold_verify_us']:.1f} vs {c['change_set_cold_verify_us']:.1f} |"
        )

    lines.extend(
        [
            "",
            "### [MEASURED] Base64 JSONL vs Raw `KETL1`/`KETL2` Storage, Indexes, Compaction & Live Memory",
            "",
            "| `k` | Pre-compact Base64 JSONL PP vs CS (B) | Base64 sig inflation PP vs CS (B) | Post-compact KETL1 vs KETL2 (B) | CS env / patch index (B) | Subset sync w/ proofs zstd (B) | Compact PP vs CS (µs) | Retained serialized PP vs CS (B) | Process RSS (B) |",
            "| ---: | --- | --- | --- | --- | ---: | --- | --- | ---: |",
        ]
    )
    for c in details["patch_count_sweep"]:
        rss = str(c["live_memory_process_rss_bytes"]) if c["live_memory_process_rss_bytes"] is not None else "unavailable"
        lines.append(
            f"| {c['patches_per_landing']} | "
            f"{c['pre_compact_base64_per_patch_bytes']} vs {c['pre_compact_base64_change_set_bytes']} | "
            f"{c['base64_signature_inflation_per_patch_bytes']} vs {c['base64_signature_inflation_change_set_bytes']} | "
            f"{c['post_compact_per_patch_bytes']} vs {c['post_compact_change_set_bytes']} | "
            f"{c['cs_envelope_index_bytes']} / {c['cs_patch_to_envelope_index_bytes']} | "
            f"{c['network_subset_after_revert_change_set_with_proofs_zstd_bytes']} | "
            f"{c['per_patch_compact_us']:.1f} vs {c['change_set_compact_us']:.1f} | "
            f"{c['live_memory_per_patch_retained_serialized_bytes']} vs {c['live_memory_change_set_retained_serialized_bytes']} | "
            f"{rss} |"
        )

    lines.extend(
        [
            "",
            "## [MEASURED + MODELED] Singleton Overhead & Break-Even Distribution",
            "",
            f"- **[MEASURED] Singleton (`k=1`) post-compaction bytes:** per-patch `{sbe['singleton_per_patch_post_compact_bytes']} B` vs change-set `{sbe['singleton_change_set_post_compact_bytes']} B` (`{sbe['singleton_overhead_bytes']:+d} B`, `{sbe['singleton_overhead_percent']:+.2f}%`)",
            f"- **[MEASURED] Singleton (`k=1`) latency delta:** signing `{sbe['singleton_signing_overhead_us']:+.1f} µs`, cold verify `{sbe['singleton_cold_verify_overhead_us']:+.1f} µs`",
            f"- **[MEASURED] Lowest tested `k` with net storage savings:** `{sbe['measured_break_even_patches_per_landing']}`",
            f"- **[MODELED] Break-even formula (`{sbe['modeled_break_even_formula']}`):** `k* = {sbe['modeled_break_even_patches_exact']:.3f}` patches/landing (any landing with `k >= 2` patches wins)",
            f"- **[MODELED] Workload break-even multi-patch share:** `{sbe['modeled_break_even_multi_patch_share_at_k2'] * 100.0:.2f}%` when multi-patch landings average `k=2`; `{sbe['modeled_break_even_multi_patch_share_at_k5'] * 100.0:.2f}%` when multi-patch landings average `k=5`",
            "",
            "## [MEASURED] Agent Workflows (Privacy-Preserving Distributions, Representative Fixtures)",
            "",
            "| Workflow | Path category | Landings | Patches | Ops/patch (p50/mean) | Patches/landing (p50/mean) | PP vs CS (B/logical change) | Savings (%) | Envelope (B/CS) | Member excl. env (B/patch) | Verify PP vs CS (µs) |",
            "| --- | --- | ---: | ---: | --- | --- | --- | ---: | ---: | ---: | --- |",
        ]
    )
    for wf in details["workflows"]:
        lines.append(
            f"| `{wf['workflow_slug']}` | `{wf['path_category']}` | {wf['landings']} | {wf['total_patches']} | "
            f"{wf['operations_per_patch']['p50']:.1f} / {wf['operations_per_patch']['mean']:.2f} | "
            f"{wf['patches_per_landing']['p50']:.1f} / {wf['patches_per_landing']['mean']:.2f} | "
            f"{wf['total_bytes_per_logical_change_per_patch']:.1f} vs {wf['total_bytes_per_logical_change_cs']:.1f} | "
            f"{wf['savings_percent']:.2f}% | {wf['cs_envelope_bytes_per_change_set']:.1f} | "
            f"{wf['cs_member_bytes_per_patch_excluding_envelope']:.1f} | "
            f"{wf['per_patch_verify_us_total']:.1f} vs {wf['change_set_verify_us_total']:.1f} |"
        )

    lines.extend(
        [
            "",
            "## [MEASURED] Execution Modes & Independent `#402` Evidence Reuse Isolation",
            "",
            f"- **Cross-mode projected source parity:** `{details['cross_mode_source_parity_ok']}`",
            "",
        ]
    )
    if details["execution_modes"]:
        lines.extend(
            [
                "| Mode | Patches emitted | Fresh land (ms) | Check (ms) | Reused land (ms) | `#402` evidence status | `#402` reuse delta (ms) | Signing PP vs CS (µs) | Signing delta (µs) | Storage delta (B) |",
                "| --- | ---: | ---: | ---: | ---: | --- | ---: | --- | ---: | ---: |",
            ]
        )
        for m in details["execution_modes"]:
            ev_status = m.get("evidence_402_status", "reused" if m.get("evidence_402_reuse_observed") else "not_reused")
            lines.append(
                f"| `{m['mode']}` | {m['patches_emitted_fresh_arm']} | {m['fresh_land_ms']:.2f} | "
                f"{m['check_before_land_ms']:.2f} | {m['reused_land_ms']:.2f} | "
                f"`{ev_status}` | {m['reuse_402_savings_ms']:+.2f} | "
                f"{m['per_patch_signing_us']:.1f} vs {m['change_set_signing_us']:.1f} | "
                f"{m['signing_savings_us']:+.1f} | {m['storage_savings_bytes']:+d} |"
            )
    else:
        lines.append("_Execution mode probes were skipped (`--skip-modes`)._")

    lines.extend(
        [
            "",
            "## [MEASURED] Correctness, `#387` Vector Parity, Selective Revert & Actor Excision Gates",
            "",
            "| `k` | `#387` vectors | Identical output | Full historical verify | Selective revert | Envelope preserved (revert) | Actor excision | Envelope preserved (excision) | Tamper fail-closed |",
            "| ---: | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for c in details["patch_count_sweep"]:
        r = c["revert_and_excision"]
        lines.append(
            f"| {c['patches_per_landing']} | `{r['spec_v1_vectors_aligned_ok']}` | `{c['identical_output_ok']}` | `{c['full_historical_verification_ok']}` | "
            f"`{r['selective_revert_ok']}` | `{r['selective_revert_envelope_preserved_post_compact']}` | "
            f"`{r['actor_excision_ok']}` | `{r['actor_excision_envelope_preserved_post_compact']}` | "
            f"`{r['tamper_fail_closed_ok']}` |"
        )

    lines.extend(
        [
            "",
            "## [MODELED] `#387` Encoding Reconciliation Sensitivity",
            "",
            "| Scenario (`modeled`) | Delta env (B) | Delta member (B/patch) | Singleton overhead (B) | Envelope @ k=10 (B) | Member @ k=10 (B/patch) | Savings @ k=5 (%) | Savings @ k=10 (%) | Break-even `k*` |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for row in details["modeled_encoding_sensitivity"]:
        lines.append(
            f"| {row['scenario']} | {row['extra_envelope_bytes']:+d} | {row['extra_member_bytes_per_patch']:+d} | "
            f"{row['modeled_singleton_overhead_bytes']:+d} | {row['modeled_envelope_bytes_at_k10']} | "
            f"{row['modeled_member_bytes_at_k10']} | {row['modeled_savings_percent_at_k5']:.2f}% | "
            f"{row['modeled_savings_percent_at_k10']:.2f}% | {row['modeled_break_even_k']:.3f} |"
        )

    dogfood = details.get("opt_in_dogfooding")
    if dogfood is not None:
        lines.extend(
            [
                "",
                "## [OPT-IN DOGFOODING] Privacy-Preserving Repository Distributions",
                "",
                f"> {dogfood['privacy_guarantee']}",
                "",
                f"- **Data provenance:** `{dogfood['data_provenance']}` (kept strictly separate from representative fixtures)",
                f"- **Total patches:** `{dogfood['total_patches']}` across `{dogfood['inferred_landings']}` inferred landings",
                f"- **Singleton vs multi-patch landing share:** `{dogfood['singleton_landing_share'] * 100.0:.1f}%` singleton / `{dogfood['multi_patch_landing_share'] * 100.0:.1f}%` multi-patch",
                f"- **Operations / patch (p50 / p95 / mean):** `{dogfood['operations_per_patch']['p50']:.1f}` / `{dogfood['operations_per_patch']['p95']:.1f}` / `{dogfood['operations_per_patch']['mean']:.2f}`",
                f"- **Patches / landing (p50 / p95 / mean):** `{dogfood['patches_per_landing']['p50']:.1f}` / `{dogfood['patches_per_landing']['p95']:.1f}` / `{dogfood['patches_per_landing']['mean']:.2f}`",
                f"- **[MODELED] Projected post-compaction savings:** `{dogfood['modeled_savings_percent']:.2f}%` (`{dogfood['modeled_post_compact_per_patch_bytes']} B` -> `{dogfood['modeled_post_compact_change_set_bytes']} B`)",
            ]
        )

    lines.extend(
        [
            "",
            "## Coverage, Gaps & Limitations",
            "",
            "- **`#387` alignment:** Measurements implement `#387` `ket-change-set-v1` (`d6848f3:docs/change-sets/spec-v1.md`) and verify byte-for-byte digest/Merkle alignment against `vectors.json`; Base64 wire/JSONL envelopes (`~7.7 KiB`) exceed the 6 KiB ceiling until `KETL2` compaction strips Base64 inflation (`1,545 B/sig`) and stores raw 4,627 B signatures outside zstd.",
            "- **Production paths unchanged:** Production `ket land`, `ket_edit`, `log.klog`, and frozen `benchmarks/resources/v1.json` are untouched.",
            "- **Latency qualification:** Follow `#377` rules — only idle-host, release-pinned runs with sufficient samples should be cited for latency decisions; debug or shared-host timings are observational only.",
            "- **Live memory scope:** Process RSS snapshots include allocator retention and harness state; exact serialized retained bytes are reported separately.",
        ]
    )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate and render #388 change-set signing report")
    parser.add_argument("input_json", type=Path, help="Path to ket bench --suite change-set-signing bench.json")
    parser.add_argument("--markdown-out", type=Path, help="Optional path to write rendered Markdown")
    parser.add_argument("--eval-out", type=Path, help="Optional path to write evaluation JSON")
    parser.add_argument("--fail-on-ceiling", action="store_true", help="Exit non-zero on successor ceiling breach")
    args = parser.parse_args(argv)

    bundle = json.loads(args.input_json.read_text(encoding="utf-8"))
    evaluation = validate_and_evaluate(bundle)
    markdown = render_markdown(bundle, evaluation)

    if args.markdown_out is not None:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text(markdown, encoding="utf-8")
    else:
        sys.stdout.write(markdown)

    if args.eval_out is not None:
        args.eval_out.parent.mkdir(parents=True, exist_ok=True)
        args.eval_out.write_text(json.dumps(evaluation, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if args.fail_on_ceiling and evaluation["ceiling_exceeded"]:
        sys.stderr.write(
            "Ceiling breach(es) detected:\n" + "\n".join(evaluation["ceiling_breaches"]) + "\n"
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
