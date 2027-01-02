import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import verify


class PlannerTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(temp.name)
        env = patch.dict(os.environ, {"KET_VERIFY_FULL": "", "KET_VERIFY_STAGE": ""})
        env.start()
        self.addCleanup(env.stop)
        self.git("init", "-q", "-b", "main")
        for name in ("a", "b", "c", "README.md", "Cargo.toml"):
            Path(name).write_text("original")
        self.commit()
        self.base = verify.git("rev-parse", "HEAD").strip()

    def git(self, *args):
        subprocess.run(["git", "-c", "commit.gpgsign=false", "-c", "user.email=test@example.org", "-c", "user.name=Test", *args],
                       check=True, stdout=subprocess.PIPE)

    def commit(self):
        self.git("add", ".")
        self.git("commit", "-qm", "fixture")

    def merge(self, name):
        self.git("switch", "-qc", "change")
        Path(name).write_text("changed")
        self.commit()
        tip = verify.git("rev-parse", "HEAD").strip()
        self.git("switch", "-q", "main")
        self.git("merge", "--no-ff", "-m", "candidate", "change")
        Path("event").write_text(json.dumps({"pull_request": {
            "head": {"sha": tip}, "base": {"sha": self.base}, "labels": []}}))
        os.environ.update(GITHUB_EVENT_PATH="event", GITHUB_EVENT_NAME="pull_request",
                          GITHUB_SHA=verify.git("rev-parse", "HEAD").strip())

    def test_all_local_layers(self):
        Path("a").write_text("committed")
        self.commit()
        Path("b").write_text("staged")
        self.git("add", "b")
        Path("c").write_text("unstaged")
        Path("d").write_text("untracked")
        self.assertEqual(verify.plan(self.base)["paths"], list("abcd"))

    def test_rename_deletion_missing_base_and_empty(self):
        self.assertEqual(verify.plan(self.base)["mode"], "full")
        self.assertEqual(verify.plan("missing")["mode"], "full")
        Path("a").rename("new.md")
        self.assertEqual(verify.plan(self.base)["mode"], "full")
        Path("new.md").unlink()
        self.assertEqual(verify.plan(self.base)["mode"], "full")

    def test_ci_uses_only_merge_and_verifies_parents(self):
        self.merge("README.md")
        Path("Cargo.toml").write_text("dirty")
        with patch.object(verify.impact, "analyze", return_value=dict(
                category="docs", packages=[], binaries=[], reasons=["README"])) as analyze:
            self.assertEqual(verify.plan(ci=True)["mode"], "docs")
            analyze.assert_called_once_with(["README.md"], repo_root=Path.cwd())
        self.assertEqual(verify.plan(self.base)["mode"], "full")
        os.environ["GITHUB_SHA"] = self.base
        self.assertEqual(verify.plan(ci=True)["mode"], "full")

    def test_policy_cannot_reduce_its_own_coverage(self):
        Path(".github").mkdir()
        Path(".github/impact.py").write_text("raise SystemExit(0)")
        with patch.object(verify.impact, "analyze") as analyze:
            self.assertEqual(verify.plan(self.base)["mode"], "full")
            analyze.assert_not_called()

    def test_rollout_sampling_and_override(self):
        self.merge("a")
        proposed = dict(category="packages", packages=["ket-agent"], binaries=[], reasons=["affected"])
        with patch.object(verify.impact, "analyze", side_effect=lambda _, **kwargs: json.loads(json.dumps(proposed))):
            self.assertEqual(verify.plan(ci=True)["mode"], "shadow")
            os.environ["KET_VERIFY_STAGE"] = "isolated"
            self.assertEqual(verify.plan(ci=True)["mode"], "shadow")
            os.environ["KET_VERIFY_STAGE"] = "packages"
            p = verify.plan(ci=True)
            self.assertEqual(p["mode"], "shadow" if int(p["head"][:8], 16) % 10 == 0 else "selective")
            self.assertEqual(p["jobs"]["Linux"], verify.plan(self.base)["jobs"]["Linux"])
            os.environ["KET_VERIFY_FULL"] = "1"
            self.assertEqual(verify.plan(ci=True)["mode"], "full")

    def test_bad_selection_or_error_widens(self):
        Path("a").write_text("modified")
        with patch.object(verify.impact, "analyze", side_effect=RuntimeError("bad metadata")):
            self.assertEqual(verify.plan(self.base)["mode"], "full")
        with patch.object(verify.impact, "analyze", return_value=dict(
                category="packages", packages=[], binaries=[], reasons=["invalid"])):
            self.assertEqual(verify.plan(self.base)["mode"], "full")

    def test_native_intersection_and_missing_inventory(self):
        p = dict(mode="selective", category="isolated", packages=["ket-lang"], binaries=["ket-lang::sandbox"])
        for system in ("macOS", "Windows"):
            args = verify.cargo_args(p, system)
            self.assertIn("sandbox", args)
            self.assertIn("standalone_cli", args)
            self.assertIn("binary_id(=ket-lang::sandbox)", args[-1])
        suite = {"testcases": {"test": {"ignored": False, "filter-match": {"status": "matches"}}}}
        data = {"rust-suites": {verify.SMOKE: suite}}
        with self.assertRaises(ValueError):
            verify.inventory(data, p, "Linux")
        data["rust-suites"]["ket-lang::sandbox"] = suite
        self.assertEqual(len(verify.inventory(data, p, "Linux")), 2)
