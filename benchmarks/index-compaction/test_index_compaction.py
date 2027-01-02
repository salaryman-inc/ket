"""Deterministic PR-CI unit tests for benchmarks/index-compaction/run.py."""

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path


def load_run_module():
    path = Path(__file__).with_name("run.py")
    spec = importlib.util.spec_from_file_location("index_compaction_run", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["index_compaction_run"] = mod
    spec.loader.exec_module(mod)
    return mod


class TestIndexCompactionHarness(unittest.TestCase):
    def setUp(self):
        self.mod = load_run_module()

    def test_locked_v1_targets_match_contract(self):
        t = self.mod.LOCKED_V1_TARGETS
        self.assertEqual(t["derived_b_per_node_target"], 400.0)
        self.assertEqual(t["derived_b_per_node_ceiling"], 600.0)
        self.assertEqual(t["rust_total_mb_target"], 200.0)
        self.assertEqual(t["rust_total_mb_ceiling"], 225.0)
        self.assertEqual(t["kibana_total_mb_target"], 850.0)
        self.assertEqual(t["kibana_total_mb_ceiling"], 950.0)

    def test_byte_reader_varint_and_strings(self):
        buf = bytes([0xAC, 0x02, 0x03]) + b"ket"
        r = self.mod.ByteReader(buf)
        self.assertEqual(r.read_varint_u32(), 300)
        self.assertEqual(r.read_str_varint(), "ket")

    def test_inventory_separates_authoritative_and_derived(self):
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            (ws / ".ket/objects/packs").mkdir(parents=True)
            (ws / ".ket/checkpoints").mkdir(parents=True)
            (ws / ".ket/graph").mkdir(parents=True)
            (ws / ".ket/search").mkdir(parents=True)
            (ws / ".ket/objects/packs/a.kpack").write_bytes(b"x" * 1000)
            (ws / ".ket/checkpoints/genesis.pack").write_bytes(b"y" * 200)
            (ws / ".ket/config.json").write_bytes(b"{}")
            (ws / ".ket/graph/dummy.txt").write_bytes(b"z" * 300)
            (ws / ".ket/search/dummy.txt").write_bytes(b"w" * 400)
            inv = self.mod.inventory_ket_store(ws)
            self.assertEqual(inv["authoritative_logical_bytes"], 1202)
            self.assertEqual(inv["derived_logical_bytes"], 700)
            self.assertEqual(inv["total_logical_bytes"], 1902)
            self.assertGreaterEqual(inv["total_alloc_bytes"], inv["total_logical_bytes"])

    def test_verify_parity_detects_drift(self):
        before = {"summaries": {"search_file": {"totalMatching": 5, "count": 5}}}
        after_ok = {"summaries": {"search_file": {"totalMatching": 5, "count": 5}}}
        after_bad = {"summaries": {"search_file": {"totalMatching": 4, "count": 4}}}
        self.assertEqual(self.mod.verify_parity("rust", before, after_ok), [])
        self.assertEqual(len(self.mod.verify_parity("rust", before, after_bad)), 1)


if __name__ == "__main__":
    unittest.main()
