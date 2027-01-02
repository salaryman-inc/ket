"""Deterministic unit tests for benchmarks/search-partition/run.py helpers."""

import importlib.util
from pathlib import Path
import unittest


def load_runner():
    path = Path(__file__).resolve().parent / "run.py"
    spec = importlib.util.spec_from_file_location("search_partition_run", path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


class TestSearchPartitionHelpers(unittest.TestCase):
    def setUp(self):
        self.mod = load_runner()

    def test_percentile_nearest_rank(self):
        values = [float(i) for i in range(1, 101)]
        self.assertEqual(self.mod.percentile(values, 95), 95.0)
        self.assertEqual(self.mod.percentile(values, 50), 50.0)
        self.assertIsNone(self.mod.percentile([], 95))

    def test_delta_dict(self):
        before = {"fileBlocksRead": 2, "fileDiskBytesRead": 100}
        after = {"fileBlocksRead": 3, "fileDiskBytesRead": 450}
        self.assertEqual(
            self.mod.delta_dict(after, before),
            {"fileBlocksRead": 1, "fileDiskBytesRead": 350},
        )
        self.assertIsNone(self.mod.delta_dict(None, before))

    def test_verify_parity_passes_and_detects_mismatch(self):
        summary = {
            "totalMatching": 2,
            "count": 2,
            "filtered": False,
            "symbols": ["a::f", "a::g"],
            "nodeIds": ["n1", "n2"],
        }
        before = {"budgets": {"default": {"file_exact": {"result_summary": summary}}}}
        after_ok = {"budgets": {"default": {"file_exact": {"result_summary": dict(summary)}}}}
        self.mod.verify_parity(before, after_ok, "kibana")

        bad = dict(summary)
        bad["totalMatching"] = 3
        after_bad = {"budgets": {"default": {"file_exact": {"result_summary": bad}}}}
        with self.assertRaises(RuntimeError):
            self.mod.verify_parity(before, after_bad, "kibana")


if __name__ == "__main__":
    unittest.main()
