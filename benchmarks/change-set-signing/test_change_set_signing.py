"""Deterministic CI accounting, privacy, provenance, and regression tests for #388."""

from __future__ import annotations

import copy
import json
import math
import unittest

from report import (
    FROZEN_V1_SHA256,
    RAW_ML_DSA_87_SIG_BYTES,
    load_frozen_v1,
    reconcile_encoding,
    render_markdown,
    score_budget,
    validate_and_evaluate,
)


def _dist(val: float, count: int = 3) -> dict:
    return {
        "count": count,
        "min": val,
        "p50": val,
        "p95": val,
        "max": val,
        "mean": val,
        "histogram": [{"upper_bound": max(1.0, val), "count": count}],
    }


def _synthetic_sweep_case(k: int, landings: int = 1, env_meta: int = 420, mem_per_patch: int = 180) -> dict:
    total_patches = k * landings
    pp_sig = RAW_ML_DSA_87_SIG_BYTES * total_patches
    pp_payload = 150 * total_patches
    pp_idx = 280
    pp_total = pp_sig + pp_payload + pp_idx

    cs_sig = RAW_ML_DSA_87_SIG_BYTES * landings
    cs_env_meta = env_meta * landings
    cs_env_idx = 184
    cs_framing = 120
    cs_env_total = cs_sig + cs_env_meta + cs_env_idx + cs_framing
    cs_mem_payload = (mem_per_patch - 30) * total_patches
    cs_patch_idx = 30 * total_patches
    cs_mem_total = cs_mem_payload + cs_patch_idx
    cs_total = cs_env_total + cs_mem_total

    depth = 0 if k <= 1 else math.ceil(math.log2(k))
    single_compact_proof = 8 + depth * 65
    single_json_proof = 190 + depth * 158
    b64_env_per_cs = 6172.0 + 1150.0 + 380.0
    return {
        "measurement_kind": "measured",
        "data_provenance": "representative_fixture",
        "patches_per_landing": k,
        "landings": landings,
        "total_patches": total_patches,
        "operations_per_patch": 1,
        "identical_output_ok": True,
        "full_historical_verification_ok": True,
        "revert_and_excision": {
            "spec_v1_vectors_aligned_ok": True,
            "selective_revert_ok": True,
            "selective_revert_envelope_preserved_post_compact": True,
            "selective_revert_proofs_verified": max(0, total_patches - 1),
            "selective_revert_compact_proof_bundle_bytes": single_compact_proof * max(0, total_patches - 1),
            "selective_revert_json_proof_bundle_bytes": single_json_proof * max(0, total_patches - 1),
            "actor_excision_ok": True,
            "actor_excision_envelope_preserved_post_compact": True,
            "actor_excision_excised_patches": 2,
            "actor_excision_tainted_patches": 1,
            "actor_excision_surviving_patches": 4,
            "actor_excision_compact_proof_bundle_bytes": 4 * (8 + 65),
            "actor_excision_json_proof_bundle_bytes": 4 * (190 + 158),
            "tamper_fail_closed_ok": True,
        },
        "pre_compact_base64_per_patch_bytes": pp_total + 2000 * total_patches,
        "pre_compact_base64_change_set_bytes": cs_total + 2200 * landings + 400 * total_patches,
        "pre_compact_base64_envelope_bytes_per_change_set": b64_env_per_cs,
        "pre_compact_jcs_header_bytes_per_change_set": 1150.0,
        "pre_compact_jcs_member_bytes_per_patch": 560.0,
        "base64_signature_inflation_per_patch_bytes": 1545 * total_patches,
        "base64_signature_inflation_change_set_bytes": 1545 * landings,
        "base64_vs_raw_envelope_savings_bytes": b64_env_per_cs - (cs_env_total / landings),
        "base64_vs_raw_total_savings_bytes": 2200 * landings + 400 * total_patches,
        "post_compact_per_patch_bytes": pp_total,
        "post_compact_change_set_bytes": cs_total,
        "per_patch_raw_sig_bytes": pp_sig,
        "per_patch_compressed_payload_bytes": pp_payload,
        "per_patch_index_and_framing_bytes": pp_idx,
        "cs_raw_envelope_sig_bytes": cs_sig,
        "cs_compressed_envelope_metadata_bytes": cs_env_meta,
        "cs_compressed_member_payload_bytes": cs_mem_payload,
        "cs_envelope_index_bytes": cs_env_idx,
        "cs_patch_to_envelope_index_bytes": cs_patch_idx,
        "cs_framing_and_footer_bytes": cs_framing,
        "cs_envelope_total_bytes": cs_env_total,
        "cs_member_total_bytes_excluding_envelope": cs_mem_total,
        "cs_envelope_bytes_per_change_set": cs_env_total / landings,
        "cs_member_bytes_per_patch_excluding_envelope": cs_mem_total / total_patches,
        "per_patch_bytes_per_logical_change": pp_total / landings,
        "change_set_bytes_per_logical_change": cs_total / landings,
        "post_compact_savings_bytes_per_logical_change": (pp_total - cs_total) / landings,
        "post_compact_savings_percent": ((pp_total - cs_total) / pp_total) * 100.0,
        "merkle_tree_depth": depth,
        "single_member_compact_proof_bytes": single_compact_proof,
        "all_members_compact_proof_bundle_bytes": single_compact_proof * k,
        "single_member_json_proof_bytes": single_json_proof,
        "all_members_json_proof_bundle_bytes": single_json_proof * k,
        "network_full_sync_per_patch_raw_bytes": pp_total + 2000 * total_patches,
        "network_full_sync_change_set_raw_bytes": cs_total + 2200 * landings + 400 * total_patches,
        "network_full_sync_per_patch_zstd_bytes": pp_total + 300 * total_patches,
        "network_full_sync_change_set_zstd_bytes": cs_total + 300 * landings,
        "network_incremental_landing_per_patch_zstd_bytes": pp_total,
        "network_incremental_landing_change_set_zstd_bytes": cs_total,
        "network_subset_after_revert_per_patch_zstd_bytes": pp_total if k > 1 else 0,
        "network_subset_after_revert_change_set_with_proofs_zstd_bytes": cs_total + single_json_proof * (k - 1) if k > 1 else 0,
        "per_patch_sign_total_us": 500.0 * total_patches,
        "change_set_sign_total_us": 520.0 * landings,
        "per_patch_sign_per_landing_us": 500.0 * k,
        "change_set_sign_per_landing_us": 520.0,
        "per_patch_compact_us": 100.0 * total_patches,
        "change_set_compact_us": 120.0 * landings + 20.0 * total_patches,
        "per_patch_cold_verify_us": 300.0 * total_patches,
        "change_set_cold_verify_us": 330.0 * landings + 15.0 * total_patches,
        "live_memory_process_rss_bytes": 64 * 1024 * 1024,
        "live_memory_per_patch_retained_serialized_bytes": pp_total + 2000 * total_patches,
        "live_memory_change_set_retained_serialized_bytes": cs_total + 2200 * landings,
        "budget_evaluation": {
            "v1_current_per_patch_bytes": pp_total / total_patches,
            "v1_current_status": "within budget",
            "pre_compact_base64_envelope_bytes": b64_env_per_cs,
            "pre_compact_base64_envelope_status": "ceiling exceeded",
            "successor_envelope_bytes": cs_env_total / landings,
            "successor_envelope_status": score_budget(cs_env_total / landings, 5120, 6144),
            "successor_small_patch_bytes_excluding_envelope": cs_mem_total / total_patches,
            "successor_small_patch_status": score_budget(cs_mem_total / total_patches, 512, 1024),
        },
    }


def _synthetic_bundle() -> dict:
    sweep = [_synthetic_sweep_case(k) for k in (1, 5, 10, 20, 100)]
    return {
        "schema_version": 1,
        "environment": {"platform": "linux-x86_64", "debug assertions": "false"},
        "change_set_details": {
            "schema_version": 1,
            "issue": "salaryman-inc/ket#388",
            "encoding_assumptions": {
                "spec_status": "aligned-with-387-spec-v1-d6848f3",
                "spec_commit": "d6848f3",
                "spec_document": "docs/change-sets/spec-v1.md",
                "spec_vectors": "docs/change-sets/vectors/v1/vectors.json",
                "reconciliation_note": "Aligned to #387 ket-change-set-v1 (d6848f3).",
                "protocol": "ket-change-set-v1",
                "protocol_version": 1,
                "signature_algorithm": "ML-DSA-87",
                "ml_dsa_context": "ket-cnsa-2.0",
                "ml_dsa_87_raw_sig_bytes": 4627,
                "ml_dsa_87_b64_sig_bytes": 6172,
                "ml_dsa_87_b64_inflation_bytes": 1545,
                "hash_algorithm": "SHA-512",
                "hash_raw_bytes": 64,
                "hash_hex_bytes": 128,
                "patch_digest_domain_tag": "ket-cs-patch-v1:",
                "merkle_leaf_domain_tag": "ket-cs-leaf-v1:",
                "merkle_node_domain_tag": "ket-cs-node-v1:",
                "change_set_id_domain_tag": "ket-change-set-id-v1:",
                "envelope_domain_tag": "ket-change-set-v1:",
                "cosign_domain_tag": "ket-change-set-cosign-v1:",
                "log_entry_v2_domain_tag": "ket-log-entry-v2:",
                "merkle_tree_rule": "RFC 9162 left-balanced split",
                "canonical_encoding": "JCS-Ket-v1 + KETL2 sealed archive",
                "pre_compact_wire_encoding": "JCS-Ket-v1 JSONL with Base64 signatureB64 (6,172 B/sig)",
                "compacted_per_patch_magic": "KETL1",
                "compacted_change_set_magic": "KETL2",
                "compacted_block_entries": 64,
                "compacted_zstd_level": 3,
                "raw_signatures_outside_zstd": True,
                "compact_proof_header_bytes": 8,
                "compact_proof_sibling_bytes": 65,
                "patch_to_envelope_index_entry_bytes": 44,
                "non_circular_id_rule": "cs1_ || hex_lower(SHA-512(ket-change-set-id-v1: || JCS(ChangeSetHeader)))",
                "bound_envelope_fields": ["applicationConstraints", "author", "authorizationContext", "baseFrontier", "memberCount", "membersRootSha512", "repository"],
                "application_constraints_default": {
                    "landingMode": "atomic_all",
                    "orderSemantics": "serialization_only_non_causal",
                    "persistentGrouping": "none",
                    "prePublicationVerified": True,
                    "requiresIndependentCosign": False,
                    "subsetApplication": "requires_explicit_authorization",
                },
                "v1_contract_path": "benchmarks/resources/v1.json",
                "v1_contract_unchanged": True,
                "v1_current_signed_target_bytes": 5120,
                "v1_current_signed_ceiling_bytes": 6144,
                "successor_envelope_target_bytes": 5120,
                "successor_envelope_ceiling_bytes": 6144,
                "successor_small_patch_target_bytes": 512,
                "successor_small_patch_ceiling_bytes": 1024,
            },
            "patch_count_sweep": sweep,
            "singleton_and_break_even": {
                "measurement_kind": "measured_with_modeled_break_even_curve",
                "singleton_per_patch_post_compact_bytes": sweep[0]["post_compact_per_patch_bytes"],
                "singleton_change_set_post_compact_bytes": sweep[0]["post_compact_change_set_bytes"],
                "singleton_overhead_bytes": sweep[0]["post_compact_change_set_bytes"]
                - sweep[0]["post_compact_per_patch_bytes"],
                "singleton_overhead_percent": 9.3,
                "singleton_signing_overhead_us": 20.0,
                "singleton_cold_verify_overhead_us": 45.0,
                "measured_break_even_patches_per_landing": 5,
                "modeled_break_even_formula": "k* = E_envelope / (B_per_patch - B_member_excluding_envelope)",
                "modeled_break_even_patches_exact": 1.16,
                "modeled_break_even_multi_patch_share_at_k2": 0.11,
                "modeled_break_even_multi_patch_share_at_k5": 0.03,
            },
            "modeled_encoding_sensitivity": [
                {
                    "measurement_kind": "modeled",
                    "scenario": "Provisional baseline",
                    "extra_envelope_bytes": 0,
                    "extra_member_bytes_per_patch": 0,
                    "modeled_singleton_overhead_bytes": 474,
                    "modeled_envelope_bytes_at_k10": 5351,
                    "modeled_member_bytes_at_k10": 180,
                    "modeled_savings_percent_at_k5": 74.1,
                    "modeled_savings_percent_at_k10": 85.1,
                    "modeled_break_even_k": 1.15,
                }
            ],
            "workflows": [
                {
                    "workflow_slug": "pure-mcp-batched",
                    "workflow_title": "Pure MCP batch",
                    "measurement_kind": "measured",
                    "data_provenance": "representative_fixture",
                    "path_category": "mcp_changes_batch",
                    "landings": 2,
                    "total_patches": 2,
                    "total_change_sets": 2,
                    "verification_failures": 0,
                    "identical_output_ok": True,
                    "full_historical_verification_ok": True,
                    "fsck_ok": True,
                    "cross_author_batching_prevented": True,
                    "operations_per_patch": _dist(5.0, 2),
                    "patches_per_landing": _dist(1.0, 2),
                    "per_patch_bytes_per_landing": _dist(5057.0, 2),
                    "change_set_bytes_per_landing": _dist(5531.0, 2),
                    "per_patch_sign_us_per_landing": _dist(500.0, 2),
                    "change_set_sign_us_per_landing": _dist(520.0, 2),
                    "per_patch_verify_us_total": 600.0,
                    "change_set_verify_us_total": 650.0,
                    "pre_compact_per_patch_bytes": 15000,
                    "pre_compact_change_set_bytes": 16000,
                    "post_compact_per_patch_bytes": 10114,
                    "post_compact_change_set_bytes": 11062,
                    "cs_envelope_bytes_per_change_set": 5351.0,
                    "cs_member_bytes_per_patch_excluding_envelope": 180.0,
                    "total_bytes_per_logical_change_per_patch": 5057.0,
                    "total_bytes_per_logical_change_cs": 5531.0,
                    "savings_percent": -9.37,
                    "ket_store_compacted_bytes": 40000,
                    "budget_evaluation": {
                        "v1_current_per_patch_bytes": 5057.0,
                        "v1_current_status": "within budget",
                        "successor_envelope_bytes": 5351.0,
                        "successor_envelope_status": "target missed",
                        "successor_small_patch_bytes_excluding_envelope": 180.0,
                        "successor_small_patch_status": "within budget",
                    },
                }
            ],
            "execution_modes": [
                {
                    "mode": "standalone",
                    "measurement_kind": "measured",
                    "data_provenance": "representative_fixture",
                    "modules_modified": 3,
                    "patches_emitted_fresh_arm": 3,
                    "patches_emitted_reuse_arm": 3,
                    "daemon_artifacts_absent_ok": True,
                    "fsck_ok": True,
                    "projected_source_parity_ok": True,
                    "fresh_land_ms": 180.0,
                    "check_before_land_ms": 170.0,
                    "reused_land_ms": 40.0,
                    "evidence_checks_executed_on_fresh": 1,
                    "evidence_checks_reused_on_fresh": 0,
                    "evidence_checks_executed_on_reuse_land": 0,
                    "evidence_checks_reused_on_reuse_land": 1,
                    "evidence_402_reuse_observed": True,
                    "reuse_402_savings_ms": 140.0,
                    "per_patch_signing_us": 1500.0,
                    "change_set_signing_us": 520.0,
                    "signing_savings_us": 980.0,
                    "per_patch_compacted_log_bytes": 14611,
                    "change_set_compacted_log_bytes": 5891,
                    "storage_savings_bytes": 8720,
                    "separation_note": "isolated",
                }
            ],
            "cross_mode_source_parity_ok": True,
            "all_correctness_gates_passed": True,
            "correctness_failures": [],
        },
    }


class ChangeSetSigningAccountingTests(unittest.TestCase):
    def test_frozen_v1_untouched_and_successor_budgets_loaded(self) -> None:
        v1 = load_frozen_v1()
        self.assertEqual(v1["change_set_accounting"]["envelope"]["target"], 5120)
        self.assertEqual(v1["change_set_accounting"]["envelope"]["ceiling"], 6144)
        self.assertEqual(v1["metrics"]["unsigned_payload"]["target"], 512)
        self.assertEqual(v1["metrics"]["unsigned_payload"]["ceiling"], 1024)

    def test_valid_bundle_passes_and_renders_deterministically(self) -> None:
        bundle = _synthetic_bundle()
        ev = validate_and_evaluate(bundle)
        self.assertEqual(ev["v1_contract_sha256"], FROZEN_V1_SHA256)
        self.assertTrue(ev["all_correctness_gates_passed"])
        self.assertFalse(ev["ceiling_exceeded"])

        md1 = render_markdown(bundle, ev)
        md2 = render_markdown(bundle, ev)
        self.assertEqual(md1, md2)
        self.assertIn("[MEASURED] Patch-Count Sweep", md1)
        self.assertIn("[MODELED] `#387` Encoding Reconciliation Sensitivity", md1)
        self.assertIn("#402", md1)

    def test_rejects_accounting_mismatch_and_correctness_regression(self) -> None:
        bad_sum = _synthetic_bundle()
        bad_sum["change_set_details"]["patch_count_sweep"][0]["post_compact_change_set_bytes"] += 1
        with self.assertRaisesRegex(ValueError, "accounting mismatch"):
            validate_and_evaluate(bad_sum)

        bad_revert = _synthetic_bundle()
        bad_revert["change_set_details"]["patch_count_sweep"][1]["revert_and_excision"][
            "selective_revert_ok"
        ] = False
        with self.assertRaisesRegex(ValueError, "selective_revert_ok"):
            validate_and_evaluate(bad_revert)

        bad_excision = _synthetic_bundle()
        bad_excision["change_set_details"]["patch_count_sweep"][1]["revert_and_excision"][
            "actor_excision_envelope_preserved_post_compact"
        ] = False
        with self.assertRaisesRegex(ValueError, "actor_excision_envelope_preserved_post_compact"):
            validate_and_evaluate(bad_excision)

        bad_sig_floor = _synthetic_bundle()
        bad_sig_floor["change_set_details"]["patch_count_sweep"][2]["per_patch_raw_sig_bytes"] -= 1
        with self.assertRaisesRegex(ValueError, "ML-DSA-87 floor"):
            validate_and_evaluate(bad_sig_floor)

    def test_enforces_measured_vs_modeled_and_dogfooding_privacy(self) -> None:
        mixed_prov = _synthetic_bundle()
        mixed_prov["change_set_details"]["modeled_encoding_sensitivity"][0][
            "measurement_kind"
        ] = "measured"
        with self.assertRaisesRegex(ValueError, "measurement_kind='modeled'"):
            validate_and_evaluate(mixed_prov)

        with_dogfood = _synthetic_bundle()
        with_dogfood["change_set_details"]["opt_in_dogfooding"] = {
            "measurement_kind": "measured_distributions_with_modeled_projection",
            "data_provenance": "opt_in_dogfooding",
            "privacy_guarantee": "Numeric aggregates only.",
            "total_patches": 20,
            "inferred_landings": 8,
            "singleton_landing_share": 0.25,
            "multi_patch_landing_share": 0.75,
            "operations_per_patch": _dist(2.0, 20),
            "patches_per_landing": _dist(2.5, 8),
            "per_patch_serialized_bytes": _dist(7200.0, 20),
            "modeled_post_compact_per_patch_bytes": 95540,
            "modeled_post_compact_change_set_bytes": 43176,
            "modeled_savings_percent": 54.81,
        }
        ev = validate_and_evaluate(with_dogfood)
        md = render_markdown(with_dogfood, ev)
        self.assertIn("[OPT-IN DOGFOODING]", md)

        leaky_dogfood = copy.deepcopy(with_dogfood)
        leaky_dogfood["change_set_details"]["opt_in_dogfooding"]["actor_names"] = ["alice"]
        with self.assertRaisesRegex(ValueError, "keys violation"):
            validate_and_evaluate(leaky_dogfood)

    def test_detects_successor_budget_ceiling_breaches(self) -> None:
        breach_env = _synthetic_bundle()
        breach_env["change_set_details"]["patch_count_sweep"][0] = _synthetic_sweep_case(
            1, env_meta=1600, mem_per_patch=180
        )
        ev_env = validate_and_evaluate(breach_env)
        self.assertTrue(ev_env["ceiling_exceeded"])
        self.assertTrue(any("envelope=" in b for b in ev_env["ceiling_breaches"]))

        breach_mem = _synthetic_bundle()
        breach_mem["change_set_details"]["patch_count_sweep"][1] = _synthetic_sweep_case(
            5, env_meta=420, mem_per_patch=1200
        )
        ev_mem = validate_and_evaluate(breach_mem)
        self.assertTrue(ev_mem["ceiling_exceeded"])
        self.assertTrue(any("small_patch=" in b for b in ev_mem["ceiling_breaches"]))

    def test_387_encoding_reconciliation_model(self) -> None:
        details = _synthetic_bundle()["change_set_details"]
        base = reconcile_encoding(details, 0, 0)
        cbor = reconcile_encoding(details, -96, -32)
        cosig = reconcile_encoding(details, 4627, 0)
        self.assertEqual(base["measurement_kind"], "modeled")
        self.assertLess(cbor["modeled_envelope_bytes"], base["modeled_envelope_bytes"])
        self.assertLess(cbor["modeled_break_even_k"], base["modeled_break_even_k"])
        self.assertEqual(cosig["modeled_envelope_status"], "ceiling exceeded")
        self.assertGreater(cosig["modeled_break_even_k"], 2.0)


if __name__ == "__main__":
    unittest.main()
