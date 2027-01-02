#!/usr/bin/env python3
"""Deterministic unit tests for benchmarks/fresh-streaming/run.py verification logic."""

import importlib.util
from pathlib import Path
import unittest


def load_run_module():
    path = Path(__file__).resolve().parent / "run.py"
    spec = importlib.util.spec_from_file_location("fresh_streaming_run", path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


RUN = load_run_module()

SERVE_KEYS = (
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


def sample_serve(
    *,
    merkle_root="a" * 128,
    manifest_sha="b" * 64,
    nodes=1000,
    peak_rss=900.0,
    temp_ratio=0.4,
    leftover=0,
):
    return {
        "first_search_ms": 1000.0,
        "warm_search_p50_ms": 1.0,
        "nodes": nodes,
        "merkle_root": merkle_root,
        "genesis_manifest_sha256": manifest_sha,
        "files_per_sec": 500.0,
        "nodes_per_sec": 1000.0,
        "peak_tree_rss_mib": peak_rss,
        "peak_tree_pss_mib": peak_rss - 10.0,
        "idle_rss_mib": 60.0,
        "idle_pss_mib": 55.0,
        "final_ket_mib": 100.0,
        "peak_temp_mib": round(100.0 * temp_ratio, 2),
        "peak_temp_ratio": temp_ratio,
        "disk_overshoot_mib": 0.0,
        "leftover_temp_bytes": leftover,
    }


class TestFreshStreamingHarness(unittest.TestCase):
    def test_mismatched_first_repeat_merkle_root_fails_closed(self):
        runs = [
            sample_serve(merkle_root="1" * 128),
            sample_serve(merkle_root="a" * 128),
            sample_serve(merkle_root="a" * 128),
        ]
        with self.assertRaises(RuntimeError) as ctx:
            RUN.aggregate_samples(runs, SERVE_KEYS, require_merkle=True)
        self.assertIn("merkle_root", str(ctx.exception))

    def test_mismatched_first_repeat_node_count_fails_closed(self):
        runs = [
            sample_serve(nodes=999),
            sample_serve(nodes=1000),
        ]
        with self.assertRaises(RuntimeError) as ctx:
            RUN.aggregate_samples(runs, SERVE_KEYS, require_merkle=True)
        self.assertIn("node count", str(ctx.exception))

    def test_empty_merkle_root_fails_closed(self):
        runs = [
            sample_serve(merkle_root=""),
            sample_serve(merkle_root="a" * 128),
        ]
        with self.assertRaises(RuntimeError) as ctx:
            RUN.aggregate_samples(runs, SERVE_KEYS, require_merkle=True)
        self.assertIn("empty merkle_root", str(ctx.exception))

    def test_over_budget_first_repeat_fails_hard_ceilings_even_when_median_passes(self):
        before = RUN.aggregate_samples(
            [sample_serve(peak_rss=2500.0), sample_serve(peak_rss=2500.0)],
            SERVE_KEYS,
            require_merkle=True,
        )
        after_runs = [
            sample_serve(peak_rss=1600.0, temp_ratio=1.15, leftover=4096),
            sample_serve(peak_rss=1200.0, temp_ratio=0.40, leftover=0),
            sample_serve(peak_rss=1180.0, temp_ratio=0.38, leftover=0),
        ]
        agg = RUN.aggregate_samples(after_runs, SERVE_KEYS, require_merkle=True)
        RUN.evaluate_profile_gates(agg, before, "8gib")
        self.assertLessEqual(agg["peak_tree_rss_mib"], 1536.0)
        self.assertEqual(agg["peak_tree_rss_mib_max"], 1600.0)
        self.assertFalse(agg["within_peak_ceiling"])
        self.assertLessEqual(agg["peak_temp_ratio"], 0.5)
        self.assertEqual(agg["peak_temp_ratio_max"], 1.15)
        self.assertFalse(agg["within_temp_target_0_5x"])
        self.assertFalse(agg["within_temp_ceiling_1_0x"])
        self.assertEqual(agg["leftover_temp_bytes"], 4096)
        self.assertTrue(agg["merkle_matches_before"])

    def test_consistent_in_budget_repeats_pass_all_gates(self):
        before = RUN.aggregate_samples(
            [sample_serve(peak_rss=2500.0), sample_serve(peak_rss=2480.0)],
            SERVE_KEYS,
            require_merkle=True,
        )
        after = RUN.aggregate_samples(
            [
                sample_serve(peak_rss=1340.0, temp_ratio=0.45),
                sample_serve(peak_rss=1310.0, temp_ratio=0.42),
            ],
            SERVE_KEYS,
            require_merkle=True,
        )
        RUN.evaluate_profile_gates(after, before, "8gib")
        self.assertTrue(after["within_peak_ceiling"])
        self.assertTrue(after["within_temp_target_0_5x"])
        self.assertTrue(after["within_temp_ceiling_1_0x"])
        self.assertTrue(after["merkle_matches_before"])
        self.assertEqual(after["leftover_temp_bytes"], 0)


if __name__ == "__main__":
    unittest.main()
