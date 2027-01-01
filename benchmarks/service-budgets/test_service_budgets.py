"""Fast deterministic PR CI unit tests for the versioned service measurement contract (#423)."""
import copy
import json
import unittest
from unittest.mock import patch
from pathlib import Path

from report import (
    HERE,
    LOCKED_V1,
    SERVICE_CONTRACT,
    deduplicated_tree_memory_mib,
    host_tier_for_ram,
    render,
    score_metric,
    validate_bundle,
    validate_contract,
    verify_locked_v1_unchanged,
)
import run as runner

FIXTURES = HERE / "fixtures"


class ServiceBudgetsContractTests(unittest.TestCase):
    def test_locked_v1_contract_preserved_unchanged(self):
        digest = verify_locked_v1_unchanged(SERVICE_CONTRACT, LOCKED_V1)
        self.assertEqual(
            digest,
            "26147f8cb07c66d544d0f457d1b17eeb7ceab4c13b910feec3d487dfe3e6cde0",
        )
        self.assertEqual(LOCKED_V1["status"], "locked")

    def test_service_contract_is_proposed_and_valid(self):
        validate_contract(SERVICE_CONTRACT, LOCKED_V1)
        self.assertEqual(SERVICE_CONTRACT["contract_id"], "ket-service-budgets")
        self.assertEqual(SERVICE_CONTRACT["version"], 1)
        self.assertEqual(SERVICE_CONTRACT["status"], "proposed")
        self.assertTrue(SERVICE_CONTRACT["requires_review_before_freeze"])
        self.assertEqual(SERVICE_CONTRACT["minimum_latency_samples"], 100)

    def test_rejects_premature_freeze_or_v1_drift(self):
        frozen = copy.deepcopy(SERVICE_CONTRACT)
        frozen["status"] = "locked"
        with self.assertRaises(ValueError):
            validate_contract(frozen, LOCKED_V1)

        drifted_v1 = copy.deepcopy(LOCKED_V1)
        drifted_v1["metrics"]["idle15"]["target"] = 999
        with self.assertRaises(ValueError):
            validate_contract(SERVICE_CONTRACT, drifted_v1)

    def test_host_tiers_8_16_32_plus_gib(self):
        expectations = [
            (8, "budget_8gib", 128, 512, 1536),
            (15, "budget_8gib", 128, 512, 1536),
            (16, "standard_16gib", 512, 1024, 3072),
            (31, "standard_16gib", 512, 1024, 3072),
            (32, "workstation_32plus_gib", 1024, 2048, 6144),
            (64, "workstation_32plus_gib", 1024, 2048, 6144),
        ]
        for gib, name, cache_mib, resident_mib, ingest_mib in expectations:
            tier = host_tier_for_ram(gib * 2**30)
            self.assertEqual(tier["name"], name)
            self.assertEqual(tier["aggregate_cache_mib"], cache_mib)
            self.assertEqual(tier["normal_resident_target_mib"], resident_mib)
            self.assertEqual(tier["aggregate_ingestion_ceiling_mib"], ingest_mib)
        with self.assertRaises(ValueError):
            host_tier_for_ram(4 * 2**30)

    def test_shared_page_deduplication_pss_vs_rss_fallback(self):
        # Main + worker share 10 MiB; RSS double-counts (30 + 20 = 50 MiB), PSS counts once (25 + 15 = 40 MiB).
        mib = 2**20
        dedup = deduplicated_tree_memory_mib([
            {"pid": 100, "is_main": True, "rss_bytes": 30 * mib, "pss_bytes": 25 * mib},
            {"pid": 101, "is_main": False, "rss_bytes": 20 * mib, "pss_bytes": 15 * mib},
        ])
        self.assertTrue(dedup["shared_pages_deduplicated"])
        self.assertEqual(dedup["accounting_method"], "pss_mib")
        self.assertEqual(dedup["total_mib"], 40.0)
        self.assertEqual(dedup["rss_total_mib"], 50.0)
        self.assertEqual(dedup["main_mib"], 25.0)
        self.assertEqual(dedup["workers_mib"], 15.0)

        # Fallback when PSS unavailable (e.g. macOS) explicitly reports non-deduplicated RSS upper bound.
        fallback = deduplicated_tree_memory_mib([
            {"pid": 100, "is_main": True, "rss_bytes": 30 * mib, "pss_bytes": None},
            {"pid": 101, "is_main": False, "rss_bytes": 20 * mib, "pss_bytes": None},
        ])
        self.assertFalse(fallback["shared_pages_deduplicated"])
        self.assertEqual(fallback["accounting_method"], "rss_mib_upper_bound")
        self.assertEqual(fallback["total_mib"], 50.0)
        self.assertIsNone(fallback["pss_total_mib"])

    def test_regression_fixture_passing_16gib(self):
        bundle = json.loads((FIXTURES / "passing_proposed_16gib.json").read_text(encoding="utf-8"))
        md, summary = render(bundle)
        self.assertEqual(summary["host_tier"], "standard_16gib")
        self.assertEqual(summary["proposed_ceiling_breaches"], [])
        self.assertEqual(summary["proposed_target_misses"], [])
        self.assertEqual(summary["v1_reference_breaches"], [])
        self.assertEqual(summary["insufficient_metrics"], [])
        self.assertIn("Status:** `proposed`", md)
        self.assertIn("Service vs standalone comparison", md)
        self.assertIn("Per-workspace metrics", md)
        self.assertIn("Incremental session metrics", md)

    def test_regression_fixture_idle_memory_cpu_and_polling_breaches(self):
        bundle = json.loads((FIXTURES / "breach_idle_memory_and_cpu.json").read_text(encoding="utf-8"))
        _, summary = render(bundle)
        expected_breaches = {
            "quiet_idle.service_idle_resident_mib",
            "quiet_idle.service_idle_cold_processes",
            "quiet_idle.service_idle_loaded_graphs",
            "quiet_idle.service_idle_workers",
            "quiet_idle.service_idle_cpu_percent",
            "quiet_idle.service_idle_disk_write_bytes",
            "quiet_idle.service_idle_unsolicited_network",
            "quiet_idle.service_idle_repo_polls",
        }
        self.assertEqual(set(summary["proposed_ceiling_breaches"]), expected_breaches)

    def test_regression_fixture_8gib_tier_breaches_and_separate_v1_breach(self):
        bundle = json.loads((FIXTURES / "breach_tier_8gib_ingestion.json").read_text(encoding="utf-8"))
        _, summary = render(bundle)
        self.assertEqual(summary["host_tier"], "budget_8gib")
        self.assertIn("quiet_idle.service_idle_resident_mib", summary["proposed_target_misses"])
        self.assertIn("aggregate_service.budget_8gib_churn.service_normal_resident_mib", summary["proposed_target_misses"])
        self.assertIn("aggregate_service.budget_8gib_churn.service_aggregate_cache_mib", summary["proposed_ceiling_breaches"])
        self.assertIn("aggregate_service.budget_8gib_churn.service_aggregate_ingestion_peak_mib", summary["proposed_ceiling_breaches"])
        self.assertEqual(
            summary["v1_reference_breaches"],
            ["incremental_session.shared_large_repo.additional_agent"],
        )

    def test_regression_fixture_insufficient_and_observational(self):
        bundle = json.loads((FIXTURES / "insufficient_and_observational.json").read_text(encoding="utf-8"))
        md, summary = render(bundle)
        self.assertEqual(summary["host_tier"], "workstation_32plus_gib")
        self.assertEqual(
            set(summary["insufficient_metrics"]),
            {
                "aggregate_service.small_local_smoke.service_discovery_ms",
                "aggregate_service.small_local_smoke.service_cold_wake_ms",
                "aggregate_service.small_local_smoke.service_warm_cache_reuse_ms",
            },
        )
        self.assertIn("insufficient", md)
        self.assertIn("Noisy / shared host | yes", md)

    def test_sampling_p95_boundary_and_invalid_inputs(self):
        rule = SERVICE_CONTRACT["aggregate_service_metrics"]["service_discovery_ms"]
        med, p95, _, state = score_metric(rule, [1.0] * 95 + [9.0] * 5, reference_host=True)
        self.assertEqual((med, p95, state), (1.0, 1.0, "observational (reference)"))
        med2, p95_2, _, state2 = score_metric(rule, [1.0] * 94 + [9.0] * 6, reference_host=False)
        self.assertEqual((med2, p95_2, state2), (1.0, 9.0, "observational"))
        _, p95_short, _, state_short = score_metric(rule, [1.0] * 99)
        self.assertIsNone(p95_short)
        self.assertEqual(state_short, "insufficient")

        for bad in (-1, float("nan"), float("inf"), True, "1"):
            with self.assertRaises(ValueError):
                score_metric(rule, [bad])

    def test_enforces_regime_and_namespace_separation(self):
        base = json.loads((FIXTURES / "passing_proposed_16gib.json").read_text(encoding="utf-8"))

        # Conflating active subscriptions into quiet_idle must fail validation.
        bad_sub = copy.deepcopy(base)
        bad_sub["regimes"]["quiet_idle"]["active_subscriptions"] = 1
        with self.assertRaises(ValueError):
            validate_bundle(bad_sub)

        # Conflating resident repos into quiet_idle must fail validation.
        bad_res = copy.deepcopy(base)
        bad_res["regimes"]["quiet_idle"]["resident_repos"] = 1
        with self.assertRaises(ValueError):
            validate_bundle(bad_res)

        # Mixing per_workspace metric into aggregate_service must fail validation.
        bad_ns = copy.deepcopy(base)
        bad_ns["aggregate_service"]["multi_repo_16gib"]["active_large"] = [100.0]
        with self.assertRaises(ValueError):
            validate_bundle(bad_ns)

        # Missing required metadata (warmup/window/host_baseline/instrumentation_overhead/hardware_gaps) must fail.
        for field in SERVICE_CONTRACT["required_bundle_metadata"]:
            missing = copy.deepcopy(base)
            del missing[field]
            with self.assertRaises(ValueError):
                validate_bundle(missing)

    def test_runner_dir_snapshot_and_loopback_helpers(self):
        before = {"/tmp/a": (10, 100), "/tmp/b": (20, 200)}
        after_same = {"/tmp/a": (10, 100), "/tmp/b": (20, 200)}
        self.assertEqual(runner.diff_dir_snapshots(before, after_same)["changed_files"], [])
        self.assertEqual(runner.diff_dir_snapshots(before, after_same)["written_bytes_lower_bound"], 0)

        after_write = {"/tmp/a": (10, 100), "/tmp/b": (36, 205), "/tmp/c": (64, 210)}
        diff = runner.diff_dir_snapshots(before, after_write)
        self.assertEqual(set(diff["changed_files"]), {"/tmp/b", "/tmp/c"})
        self.assertEqual(diff["written_bytes_lower_bound"], 80)

        self.assertTrue(runner.is_loopback_hex_ipv4("0100007F"))
        self.assertTrue(runner.is_loopback_hex_ipv4("00000000"))
        self.assertFalse(runner.is_loopback_hex_ipv4("08080808"))
        self.assertTrue(runner.is_loopback_hex_ipv6("00000000000000000000000001000000"))
        self.assertFalse(runner.is_loopback_hex_ipv6("20014860486000000000000000008888"))

    def test_unavailable_counters_are_not_zero(self):
        with patch.object(runner.platform, "system", return_value="Darwin"):
            with self.assertRaisesRegex(RuntimeError, "procfs"):
                runner.sample_process_tree(1)

    def test_committed_baseline_report_matches_bundle(self):
        baseline_json = HERE / "baseline.json"
        baseline_md = HERE / "BASELINE.md"
        self.assertTrue(baseline_json.is_file(), "baseline.json must exist")
        self.assertTrue(baseline_md.is_file(), "BASELINE.md must exist")
        bundle = json.loads(baseline_json.read_text(encoding="utf-8"))
        rendered, _ = render(bundle)
        self.assertEqual(rendered.count("endpoint proxy only (inconclusive)"), 2)
        for measures in bundle["aggregate_service"].values():
            self.assertNotIn("service_aggregate_ingestion_peak_mib", measures)
        self.assertEqual(rendered + "\n", baseline_md.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
