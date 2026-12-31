import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from report import HERE, V1, render, score, validate
from run import check_export


class BudgetTests(unittest.TestCase):
    def test_frozen_v1(self):
        # Add a new reviewed contract version when changing limits or fixtures.
        canonical = json.dumps(V1, sort_keys=True).encode()
        self.assertEqual(hashlib.sha256(canonical).hexdigest(),
                         "26147f8cb07c66d544d0f457d1b17eeb7ceab4c13b910feec3d487dfe3e6cde0")

    def test_contract_and_reference(self):
        validate(V1)
        report, exceeded = render(json.loads((HERE / "baseline.json").read_text()))
        self.assertTrue(exceeded)
        self.assertEqual(report + "\n", (HERE / "BASELINE.md").read_text())
        for name, fixture in V1["fixtures"].items():
            self.assertRegex(fixture["revision"], "^[a-f0-9]{40}$")
            self.assertRegex(fixture["tree_sha256"], "^[a-f0-9]{64}$")
            paths = set()
            for i in range(3):
                sample = ("rs" if name == "rust" else "ts") + str(i)
                self.assertRegex(fixture[sample], "^[a-f0-9]{64}$")
                group = (HERE / (sample + ".txt")).read_text().splitlines()
                self.assertEqual(len(group), 400)
                paths.update(group)
            self.assertEqual(len(paths), 1200)

    def test_tail_regression_and_boundary(self):
        rule = V1["metrics"]["search"]
        self.assertEqual(score(rule, [.5]*95 + [9]*5), (.5, .5, "within budget"))
        self.assertEqual(score(rule, [.5]*94 + [9]*6), (.5, 9, "ceiling exceeded"))
        self.assertEqual(score(rule, [.8]*100)[2], "target missed")
        self.assertEqual(score(rule, [1]*99)[2], "insufficient")
        self.assertEqual(score(V1["metrics"]["idle15"], [30]*100 + [129])[2], "ceiling exceeded")

    def test_invalid_inputs(self):
        for value in [-1, float("nan"), float("inf"), True, "1"]:
            with self.assertRaises(ValueError):
                score(V1["metrics"]["search"], [value])
        for change in [{"target": 10}, {"unit": "s"}, {"stat": "mean"}]:
            contract = copy.deepcopy(V1)
            contract["metrics"]["search"].update(change)
            with self.assertRaises(ValueError):
                validate(contract)

    def test_fidelity(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, dst = Path(tmp, "src"), Path(tmp, "dst")
            for root in (src, dst):
                root.mkdir()
                (root / "test.rs").write_bytes(b"// exact\r\n")
            check_export(src, dst)
            (dst / "test.rs").write_bytes(b"// exact\n")
            with self.assertRaises(ValueError):
                check_export(src, dst)

    def test_capacity(self):
        data = dict(version=1, description="test", series={"rust": {"idle15": [128]}})
        report, exceeded = render(data, ram=2, disk=0, dormant=64)
        self.assertFalse(exceeded)
        self.assertIn("| 5 | 0.625 | 1.000 |", report)
        self.assertIn("| 3.25 | 1.25 |", report)

    def test_history_rejects_incomplete_verification(self):
        from history import convert
        rows = []
        for name in ("rs-single", "ts-single"):
            for n in (20, 100):
                m = dict(workload_slug=name, fixture_source=f"synthetic-{name}-40files",
                         accepted_edits=n, retained_log_entries=n, verification_failures=0,
                         fsck_ok=True, historical_checkout_ok=True, source_parity_ok=True,
                         ml_dsa_87_sig_floor_bytes=4627*n, post_total_bytes=100000+5000*n)
                rows.append(dict(system="ket", size=n, metrics=m))
        self.assertEqual(convert(dict(rows=rows))["series"]["rs-single"]["unsigned_payload"], [373])
        rows[0]["metrics"]["historical_checkout_ok"] = False
        with self.assertRaises(ValueError):
            convert(dict(rows=rows))

    def test_foreground_phases(self):
        from unittest.mock import patch
        import run
        samples = {}
        detail = {}
        calls = []

        def rpc(proc, req_id, tool, **kwargs):
            calls.append((tool, kwargs))
            return {"matches": [{"symbol": "example"}]}, .25

        def rss(pid):
            return {"total_bytes": 2**20, "main_bytes": 2**20, "workers_bytes": {}}

        def add(metric, value):
            samples.setdefault(metric, []).append(value)

        with patch.dict(run.cache, rpc=rpc, sample_tree_rss=rss), patch("run.time.sleep"), \
                patch("run.sp.Popen") as process:
            process.return_value.wait.return_value = 0
            process.return_value.poll.return_value = 0
            run.serve("ket", "input", "rust", True, add, detail)
            self.assertEqual(len(calls), 103)
            self.assertEqual(calls[0], ("ket_search", {"query": "get", "limit": 5}))
            self.assertEqual(calls[-1][1]["includeContext"], True)
            run.serve("ket", "input", "rust", False, add, detail)
        self.assertEqual(samples["idle15"], [1, 1])
        self.assertEqual(samples["peak_rust"], [1])
        self.assertEqual(samples["active_large"], [1])
        self.assertEqual(len(samples["first_context"]), 1)
        for key in ("search", "filtered", "source", "asset_context"):
            self.assertEqual(len(samples[key]), 100)

    def test_profile_limits(self):
        from report import import_profile
        for gib, ceiling, cache in [(8, 1536, 48), (15, 1536, 48), (16, 3072, 80),
                                    (32, 6144, 128), (64, 6144, 128)]:
            profile = import_profile(gib * 2**30)
            self.assertEqual(profile["cache_mib"], cache)
            data = dict(version=1, description="test", ram=gib * 2**30,
                        series={"rust": {"peak_rust": [ceiling]}})
            self.assertFalse(render(data)[1])
            data["series"]["rust"]["peak_rust"].append(ceiling + 1)
            self.assertTrue(render(data)[1])
        with self.assertRaises(ValueError):
            import_profile(4 * 2**30)

    def test_separate_latency_populations(self):
        data = dict(version=1, description="test", series={"rust": {"search": [2]*100}})
        self.assertIn("observational", render(data)[0])
        data["reference_latency"] = True
        self.assertTrue(render(data)[1])

    def test_history_transition_and_shared_sessions(self):
        self.assertEqual(V1["change_set_accounting"]["envelope"],
                         dict(unit="B/change set", target=5120, ceiling=6144))
        self.assertEqual(V1["metrics"]["signed"]["unit"], "B/patch")
        self.assertEqual(score(V1["metrics"]["additional_agent"], [16, 33])[2], "ceiling exceeded")
