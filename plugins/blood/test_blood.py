"""Protocol edge cases. Compiler output below is synthetic."""

import os
import unittest
from unittest.mock import patch

import blood


class BloodTests(unittest.TestCase):
    def test_effects_are_declaration_only(self):
        source = """namespace shop
fn pure(x: str) -> str {
    // needs { std.db.Table }
    "needs { std.net.Http }"
}
fn work() needs { std.network.Other, sql.Db, std.sys.Net }
    fails { std.net.Error } { }
"""
        nodes = blood.handle(
            "plugin/parse_files",
            {"files": [{"module": "m", "filePath": "m.blood", "source": source}]},
        )["files"][0]["nodes"]
        self.assertEqual(nodes[1]["edges"], [])
        self.assertEqual(
            nodes[2]["edges"],
            [
                {"kind": "effect_db", "to": "effect:db:sql.Db"},
                {"kind": "effect_net", "to": "effect:net:std.sys.Net"},
            ],
        )

    def verify(self, path="main.blood"):
        code = 'namespace demo\ntest "ok" { assert true }\n'
        return blood.handle(
            "plugin/verify",
            {
                "files": [{"moduleName": "main", "filePath": path, "code": code}],
                "witnesses": [
                    {"id": 'blood:main:test "ok"', "description": "ok", "code": code}
                ],
            },
        )

    def test_missing_compiler_and_path_escape(self):
        with patch.dict(os.environ, PATH=""):
            self.assertIn("blood", self.verify()["typeErrors"][0])
            self.assertIn("unsafe", self.verify("../main.blood")["typeErrors"][0])

    def test_runner_errors_never_count_as_red_or_green(self):
        for status, output in [
            (
                0,
                "ok listed=0 picked=1 executed=0 passed=0 failed=0 skipped=1 refused=0",
            ),
            (1, "compiler crashed"),
            (2, "refused request: no matching tests"),
            (
                0,
                "ok listed=0 picked=2 executed=2 passed=2 failed=0 skipped=0 refused=0",
            ),
        ]:
            with patch.object(
                blood, "run", side_effect=[(0, "ok: check"), (status, output)]
            ):
                self.assertIn("typeErrors", self.verify())


if __name__ == "__main__":
    unittest.main()
