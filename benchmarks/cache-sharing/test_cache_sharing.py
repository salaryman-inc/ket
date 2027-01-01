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


if __name__ == "__main__":
    unittest.main()
