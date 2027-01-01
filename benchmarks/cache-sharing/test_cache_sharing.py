import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run as harness


class CacheSharingHarnessTests(unittest.TestCase):
    def test_nearest_rank_percentile(self):
        self.assertIsNone(harness.percentile([], 95))
        vals = [float(i) for i in range(1, 101)]
        self.assertEqual(harness.percentile(vals, 50), 50.0)
        self.assertEqual(harness.percentile(vals, 95), 95.0)

    def test_compare_static_vs_adaptive_detects_parity_and_deltas(self):
        static_run = {
            "large_module_selective": {"warm_p50_ms": 10.0, "warm_p95_ms": 12.0},
            "final_attribution": {
                "totalReloads": 200,
                "totalReloadUs": 500_000,
                "cachePool": {"totalBorrowedBytes": 0, "totalBorrowGrants": 0},
            },
            "memory": {"peak_rss_mib": 60.0},
            "signatures": {"large_module_selective": {"totalMatching": 3, "symbols": ["a"]}},
        }
        adaptive_run = {
            "large_module_selective": {"warm_p50_ms": 2.5, "warm_p95_ms": 3.0},
            "final_attribution": {
                "totalReloads": 10,
                "totalReloadUs": 25_000,
                "cachePool": {"totalBorrowedBytes": 16 * 1024 * 1024, "totalBorrowGrants": 40},
            },
            "memory": {"peak_rss_mib": 62.0},
            "signatures": {"large_module_selective": {"totalMatching": 3, "symbols": ["a"]}},
        }
        cmp_ok = harness.compare_static_vs_adaptive(static_run, adaptive_run)
        self.assertTrue(cmp_ok["parity_ok"])
        self.assertEqual(cmp_ok["total_reloads"]["delta_pct"], -95.0)
        self.assertEqual(cmp_ok["large_module_warm_p95_ms"]["delta_pct"], -75.0)

        bad_adaptive = dict(adaptive_run)
        bad_adaptive["signatures"] = {
            "large_module_selective": {"totalMatching": 2, "symbols": ["b"]}
        }
        cmp_bad = harness.compare_static_vs_adaptive(static_run, bad_adaptive)
        self.assertFalse(cmp_bad["parity_ok"])
        self.assertEqual(len(cmp_bad["parity_mismatches"]), 1)

    def test_summarize_repeats_computes_median_and_range(self):
        runs = [
            {
                "large_module_selective": {"warm_p50_ms": 3.0, "warm_p95_ms": 3.5},
                "file_exact": {"warm_p50_ms": 0.21, "warm_p95_ms": 0.27},
                "memory": {"peak_rss_mib": 180.0, "peak_pss_mib": 177.0},
                "final_attribution": {"totalReloads": 100, "totalReloadUs": 10000},
            },
            {
                "large_module_selective": {"warm_p50_ms": 3.4, "warm_p95_ms": 4.1},
                "file_exact": {"warm_p50_ms": 0.25, "warm_p95_ms": 0.31},
                "memory": {"peak_rss_mib": 190.0, "peak_pss_mib": 187.0},
                "final_attribution": {"totalReloads": 110, "totalReloadUs": 11000},
            },
            {
                "large_module_selective": {"warm_p50_ms": 3.1, "warm_p95_ms": 3.7},
                "file_exact": {"warm_p50_ms": 0.22, "warm_p95_ms": 0.29},
                "memory": {"peak_rss_mib": 185.0, "peak_pss_mib": 182.0},
                "final_attribution": {"totalReloads": 105, "totalReloadUs": 10500},
            },
        ]
        summary = harness.summarize_repeats(runs)
        self.assertEqual(summary["count"], 3)
        self.assertEqual(summary["large_module_warm_p50_ms"]["median"], 3.1)
        self.assertEqual(summary["large_module_warm_p95_ms"]["min"], 3.5)
        self.assertEqual(summary["large_module_warm_p95_ms"]["max"], 4.1)
        self.assertEqual(summary["peak_rss_mib"]["median"], 185.0)
        self.assertEqual(summary["peak_pss_mib"]["median"], 182.0)


if __name__ == "__main__":
    unittest.main()
