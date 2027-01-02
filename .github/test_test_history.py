"""Exercise live and historical nextest evidence, including controlled failures."""
import json
from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET

import test_history as history


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        self.smoke = "ket-cli::standalone_cli"
        self.target = "ket-lang::sandbox"
        self.plan = dict(head="a" * 40, category="isolated", mode="shadow",
                         packages=["ket-lang"], binaries=[self.target],
                         jobs={os: {"predicted": [self.smoke, self.target]}
                               for os in ("Linux", "Windows", "macOS")})
        self.report = dict(sha=self.plan["head"], os="Linux", tests=[
            dict(name=b + "::case", seconds=1, failed=False)
            for b in [self.smoke, self.target, self.target + "_policy"]])

    def test_injected_miss_and_prefix_collision(self):
        for os in self.plan["jobs"]:
            self.report["os"] = os
            self.report["tests"][1]["failed"] = True
            self.report["tests"][2]["failed"] = True
            result = history.compare(self.report, self.plan)
            self.assertEqual(result["caught"], [self.target + "::case"])
            self.assertEqual(result["missed"], [self.target + "_policy::case"])
            self.assertEqual(result["excluded_seconds"], 1)
            self.assertTrue(result["errors"])

    def test_smoke_and_linux_binary_required(self):
        self.plan["mode"] = "selective"
        self.report["tests"].pop()
        self.assertFalse(history.compare(self.report, self.plan)["errors"])
        for test in self.report["tests"]:
            self.assertTrue(history.compare(dict(self.report, tests=[test]), self.plan)["errors"])

    def test_packages_and_full(self):
        self.plan.update(category="packages", binaries=[])
        self.plan["jobs"]["Linux"]["predicted"] = [self.smoke, "ket-lang::*"]
        self.assertEqual(history.compare(self.report, self.plan)["excluded"], 0)
        self.plan.update(category="full", mode="full")
        self.assertEqual(history.compare(self.report, self.plan)["excluded"], 0)

    def test_invalid_evidence(self):
        for update in ({"sha": None}, {"sha": "stale"}, {"tests": []}, {"os": "unknown"}):
            with self.assertRaises(ValueError):
                history.compare(dict(self.report, **update), self.plan)

    def test_live_and_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p = root / "plan.json"
            p.write_text(json.dumps(self.plan))
            xml = root / "junit.xml"
            xml.write_text("invalid")
            with self.assertRaises(ET.ParseError):
                history.record(xml)
            xml.write_text(f'<testsuite><testcase classname="{self.smoke}" name="test" time="1"/>'
                           f'<testcase classname="{self.target}" name="case" time="1"><skipped/></testcase>'
                           '<testcase classname="other" name="case" time="2"><error/></testcase></testsuite>')
            report = history.record(xml)
            report.update(sha=self.plan["head"], os="Linux")
            self.assertEqual(len(report["tests"]), 2)
            self.assertEqual(history.compare(report, self.plan)["missed"], ["other::case"])
            path = root / "history.json"
            path.write_text(json.dumps(report))
            self.assertEqual(history.main(["replay", str(p), str(path)]), 1)
