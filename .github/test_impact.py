"""Comprehensive unit, policy-bypass, controlled-mutation, and replay tests for .github/impact.py."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

GITHUB_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = GITHUB_DIR.parent
if str(GITHUB_DIR) not in sys.path:
    sys.path.insert(0, str(GITHUB_DIR))

import impact  # noqa: E402


def _make_fake_package(
    ws_root: pathlib.Path,
    name: str,
    rel_dir: str,
    *,
    deps: list[dict] | None = None,
    tests: list[tuple[str, str]] | None = None,
    has_lib: bool = True,
) -> dict:
    pkg_dir = ws_root / rel_dir
    targets: list[dict] = []
    if has_lib:
        targets.append(
            {
                "name": name.replace("-", "_"),
                "kind": ["lib"],
                "src_path": str(pkg_dir / "src" / "lib.rs"),
            }
        )
    for target_name, rel_test_path in tests or []:
        targets.append(
            {
                "name": target_name,
                "kind": ["test"],
                "src_path": str(pkg_dir / rel_test_path),
            }
        )
    return {
        "id": f"path+file://{pkg_dir}#{name}@0.1.0",
        "name": name,
        "manifest_path": str(pkg_dir / "Cargo.toml"),
        "dependencies": deps or [],
        "targets": targets,
        "features": {},
    }


def _make_fake_metadata(
    ws_root: pathlib.Path,
    packages: list[dict],
    *,
    extra_packages: list[dict] | None = None,
    resolve_nodes: list[dict] | None = None,
) -> dict:
    meta: dict = {
        "version": 1,
        "workspace_root": str(ws_root),
        "workspace_members": [p["id"] for p in packages],
        "packages": [*packages, *(extra_packages or [])],
        "resolve": {"nodes": resolve_nodes} if resolve_nodes is not None else None,
    }
    return meta


def _write(base: pathlib.Path, rel_path: str, content: str = "") -> pathlib.Path:
    full = base / rel_path
    full.parent.mkdir(parents=True, exist_ok=True)
    full.write_text(content, encoding="utf-8")
    return full


class RealRepoMixin:
    """Shared real-repo metadata and reference index for fast deterministic assertions."""

    metadata: dict
    workspace: impact.WorkspaceModel
    ref_index: impact.RustReferenceIndex
    all_packages: list[str]

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.metadata = impact.load_cargo_metadata(REPO_ROOT)
        cls.workspace = impact.WorkspaceModel(cls.metadata, REPO_ROOT)
        cls.ref_index = impact.RustReferenceIndex(cls.workspace)
        cls.all_packages = cls.workspace.all_package_names

    def analyze_fast(self, paths: list[str]) -> dict:
        result = impact.analyze(
            paths,
            repo_root=REPO_ROOT,
            metadata=self.metadata,
            _ref_index=self.ref_index,
        )
        self.assert_valid_result(result)
        return result

    def assert_valid_result(self, result: dict) -> None:
        self.assertEqual(set(result.keys()), {"category", "packages", "binaries", "reasons"})
        self.assertIn(result["category"], {"full", "docs", "isolated", "packages"})
        self.assertIsInstance(result["packages"], list)
        self.assertIsInstance(result["binaries"], list)
        self.assertIsInstance(result["reasons"], list)
        self.assertEqual(result["packages"], sorted(set(result["packages"])))
        self.assertEqual(result["binaries"], sorted(set(result["binaries"])))
        self.assertGreater(len(result["reasons"]), 0)
        for reason in result["reasons"]:
            self.assertIsInstance(reason, str)
            self.assertTrue(reason.strip())

        if result["category"] == "docs":
            self.assertEqual(result["packages"], [])
            self.assertEqual(result["binaries"], [])
        elif result["category"] == "isolated":
            self.assertGreater(len(result["binaries"]), 0)
            for bid in result["binaries"]:
                self.assertIn("::", bid)
            expected_pkgs = sorted({bid.split("::", 1)[0] for bid in result["binaries"]})
            self.assertEqual(result["packages"], expected_pkgs)
        elif result["category"] == "packages":
            self.assertGreater(len(result["packages"]), 0)
            self.assertEqual(result["binaries"], [])
        elif result["category"] == "full":
            self.assertEqual(result["binaries"], [])


class TestEndToEndPublicAPI(unittest.TestCase):
    """Exercise the uncached 1-argument public API analyze(paths) and CLI entrypoint."""

    def test_public_single_arg_api_all_categories(self) -> None:
        docs_res = impact.analyze(["README.md"])
        self.assertEqual(docs_res["category"], "docs")
        self.assertEqual(docs_res["packages"], [])
        self.assertEqual(docs_res["binaries"], [])

        iso_res = impact.analyze(["crates/ket-cli/tests/tracks.rs"])
        self.assertEqual(iso_res["category"], "isolated")
        self.assertEqual(iso_res["packages"], ["ket-cli"])
        self.assertEqual(iso_res["binaries"], ["ket-cli::tracks"])

        pkg_res = impact.analyze(["crates/ket-cli/src/watch.rs"])
        self.assertEqual(pkg_res["category"], "packages")
        self.assertEqual(pkg_res["packages"], ["ket-cli"])
        self.assertEqual(pkg_res["binaries"], [])

        full_res = impact.analyze(["Cargo.toml"])
        self.assertEqual(full_res["category"], "full")
        self.assertGreaterEqual(len(full_res["packages"]), 26)
        self.assertEqual(full_res["binaries"], [])

    def test_cli_entrypoint_outputs_deterministic_json(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(GITHUB_DIR / "impact.py"), "README.md", "docs/VISION.md"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        self.assertEqual(data["category"], "docs")
        self.assertEqual(data["packages"], [])
        self.assertEqual(data["binaries"], [])
        self.assertTrue(data["reasons"])


class TestDocsAndPolicyBypass(RealRepoMixin, unittest.TestCase):
    def test_verified_docs_only_paths(self) -> None:
        for paths in [
            ["README.md"],
            ["BENCHMARKS.md", "SYNC.md"],
            ["docs/VISION.md", "docs/architecture-overview.md"],
            ["docs/change-sets/spec-v1.md"],
            ["site/index.html", "site/style.css", "site/ket.svg", "site/site.js"],
            [".gitignore"],
            ["./README.md", "docs\\VISION.md"],
        ]:
            with self.subTest(paths=paths):
                res = self.analyze_fast(paths)
                self.assertEqual(res["category"], "docs")
                self.assertEqual(res["packages"], [])
                self.assertEqual(res["binaries"], [])

    def test_determinism_under_reordering_and_duplicates(self) -> None:
        r1 = self.analyze_fast(["crates/ket-cli/tests/tracks.rs", "README.md"])
        r2 = self.analyze_fast(["README.md", "./crates/ket-cli/tests/tracks.rs", "README.md"])
        self.assertEqual(r1, r2)

    def test_signing_vectors_under_docs_are_never_docs_only(self) -> None:
        for path in [
            "docs/change-sets/vectors/v1/vectors.json",
            "docs/change-sets/vectors/v1/schema.json",
            "docs/change-sets/vectors/v1/test_vectors.py",
        ]:
            with self.subTest(path=path):
                res = self.analyze_fast([path])
                self.assertEqual(res["category"], "full")
                self.assertEqual(res["packages"], self.all_packages)

    def test_self_hosting_doc_read_by_packaging_test_is_not_docs_only(self) -> None:
        res = self.analyze_fast(["docs/self-hosting-ket-server.md"])
        self.assertEqual(res["category"], "packages")
        self.assertEqual(res["packages"], ["ket-cli"])
        self.assertEqual(res["binaries"], [])

    def test_non_doc_files_smuggled_under_docs_or_site_fail_closed(self) -> None:
        for path in [
            "docs/dependency-inventory-v1.schema.json",
            "docs/exploit.py",
            "docs/helper.rs",
            "docs/script.sh",
            "site/exploit.py",
            "site/config.toml",
        ]:
            with self.subTest(path=path):
                res = self.analyze_fast([path])
                self.assertEqual(res["category"], "full")

    def test_invalid_inputs_and_traversal_attempts_fail_closed(self) -> None:
        bad_inputs: list[object] = [
            [],
            [""],
            ["   "],
            ["/etc/passwd"],
            ["C:\\Windows\\System32\\cmd.exe"],
            ["../Cargo.toml"],
            ["docs/../../Cargo.toml"],
            ["crates/ket-cli/src/main.rs\x00.md"],
            [123],
            None,
            "README.md",
        ]
        for bad in bad_inputs:
            with self.subTest(bad=bad):
                res = impact.analyze(
                    bad,  # type: ignore[arg-type]
                    repo_root=REPO_ROOT,
                    metadata=self.metadata,
                    _ref_index=self.ref_index,
                )
                self.assert_valid_result(res)
                self.assertEqual(res["category"], "full")

    def test_docs_traversal_normalized_to_manifest_triggers_full(self) -> None:
        res = self.analyze_fast(["docs/../Cargo.toml"])
        self.assertEqual(res["category"], "full")

    def test_mixed_docs_and_code_never_downgrades(self) -> None:
        res_iso = self.analyze_fast(["README.md", "crates/ket-cli/tests/tracks.rs"])
        self.assertEqual(res_iso["category"], "packages")
        self.assertEqual(res_iso["packages"], ["ket-cli"])
        self.assertEqual(res_iso["binaries"], [])

        res_pkg = self.analyze_fast(["README.md", "crates/ket-cli/src/watch.rs"])
        self.assertEqual(res_pkg["category"], "packages")
        self.assertEqual(res_pkg["packages"], ["ket-cli"])

        res_full = self.analyze_fast(["README.md", "Cargo.lock"])
        self.assertEqual(res_full["category"], "full")


class TestFullEscalationsAndFailClosed(RealRepoMixin, unittest.TestCase):
    def test_full_suite_triggers(self) -> None:
        full_paths = [
            "Cargo.toml",
            "Cargo.lock",
            "crates/ket-cli/Cargo.toml",
            "plugins/languages/rust/Cargo.toml",
            "crates/ket-cli/build.rs",
            ".cargo/config.toml",
            ".config/nextest.toml",
            ".gitattributes",
            "plugins/resources/fixtures/.gitattributes",
            "rust-toolchain.toml",
            "clippy.toml",
            ".github/workflows/ci.yml",
            ".github/impact.py",
            ".github/test_impact.py",
            ".github/test_history.py",
            ".github/CODEOWNERS",
            "crates/ket-core/src/algebra.rs",
            "crates/ket-core/src/lib.rs",
            "crates/ket-crypto/src/lib.rs",
            "crates/ket-crypto/src/change_set/verify.rs",
            "crates/ket-lang/src/sandbox.rs",
            "crates/ket-lang/src/sandbox/recipe.rs",
            "crates/ket-lang/src/filesystem/containment.rs",
            "spec/KetSpec/ChangeSet.lean",
            "spec/Main.lean",
            "spec/lean-toolchain",
            "sdk/typescript/index.ts",
            "sdk/typescript/change-set.ts",
            "sdk/typescript/package-lock.json",
            "benchmarks/resources/baseline.json",
            "benchmarks/mcp-latency/suite.test.mjs",
            "examples/pure-agent-swarm/model.mjs",
            "examples/resumable-scoped-watcher/watcher.mjs",
            "packaging/test-language-bundle.sh",
            "packaging/language-digests.py",
            "plugins/resources/check.sh",
            "plugins/resources/check-binary.sh",
            "plugins/resources/containers.py",
            "unknown/brand_new_file.txt",
            "examples/dependency_inventory.py",
            "tests/fixtures/unknown/sample.txt",
        ]
        for path in full_paths:
            with self.subTest(path=path):
                res = self.analyze_fast([path])
                self.assertEqual(res["category"], "full")
                self.assertEqual(res["packages"], self.all_packages)
                self.assertEqual(res["binaries"], [])

    def test_corrupted_metadata_fails_closed(self) -> None:
        for bad_meta in [{}, {"workspace_root": "/tmp", "workspace_members": [], "packages": []}]:
            res = impact.analyze(["README.md"], repo_root=REPO_ROOT, metadata=bad_meta)
            self.assertEqual(res["category"], "full")
            self.assertEqual(res["packages"], [])
            self.assertEqual(res["binaries"], [])
            self.assertTrue(any("metadata" in r.lower() for r in res["reasons"]))

    def test_missing_repo_metadata_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = impact.analyze(["README.md"], repo_root=tmp)
            self.assertEqual(res["category"], "full")
            self.assertEqual(res["packages"], [])
            self.assertEqual(res["binaries"], [])

    def test_locked_failure_does_not_bypass_to_no_deps(self) -> None:
        locked_fail = subprocess.CompletedProcess(
            args=["cargo", "metadata"],
            returncode=101,
            stdout="",
            stderr="error: the lock file /repo/Cargo.lock needs to be updated but --locked was passed",
        )
        with (
            mock.patch.object(impact, "_detect_host_triple", return_value="x86_64-unknown-linux-gnu"),
            mock.patch.object(impact.subprocess, "run", return_value=locked_fail) as mocked_run,
        ):
            res = impact.analyze(["README.md"], repo_root=REPO_ROOT)
            self.assertEqual(res["category"], "full")
            self.assertEqual(res["packages"], [])
            # Must NOT retry with --no-deps when --locked explicitly rejected Cargo.lock.
            self.assertEqual(mocked_run.call_count, 1)

    def test_offline_cache_miss_falls_back_to_no_deps_without_downloading(self) -> None:
        offline_miss = subprocess.CompletedProcess(
            args=["cargo", "metadata"],
            returncode=101,
            stdout="",
            stderr="error: failed to download `block2 v0.6.2`\nattempting to make an HTTP request, but --offline was specified",
        )
        no_deps_ok = subprocess.CompletedProcess(
            args=["cargo", "metadata"],
            returncode=0,
            stdout=json.dumps(self.metadata),
            stderr="",
        )
        calls: list[list[str]] = []

        def fake_run(cmd, **_kwargs):
            calls.append(list(cmd))
            return offline_miss if "--filter-platform" in cmd else no_deps_ok

        with (
            mock.patch.object(impact, "_detect_host_triple", return_value="x86_64-unknown-linux-gnu"),
            mock.patch.object(impact.subprocess, "run", side_effect=fake_run),
        ):
            res = impact.analyze(["README.md"], repo_root=REPO_ROOT)
            self.assertEqual(res["category"], "docs")
            self.assertEqual(len(calls), 2)
            self.assertIn("--locked", calls[0])
            self.assertIn("--all-features", calls[0])
            self.assertIn("--offline", calls[0])
            self.assertIn("--locked", calls[1])
            self.assertIn("--all-features", calls[1])
            self.assertIn("--no-deps", calls[1])


class TestReverseDepsAndDynamicDependencies(RealRepoMixin, unittest.TestCase):
    def test_leaf_and_transitive_cargo_reverse_deps(self) -> None:
        self.assertEqual(
            self.analyze_fast(["crates/ket-cli/src/watch.rs"])["packages"],
            ["ket-cli"],
        )
        # ket-cli has a dev-dependency on ket-server!
        self.assertEqual(
            self.analyze_fast(["crates/ket-server/src/http.rs"])["packages"],
            ["ket-cli", "ket-server"],
        )
        self.assertEqual(
            self.analyze_fast(["crates/ket-agent/src/client.rs"])["packages"],
            ["ket-agent", "ket-cli"],
        )
        self.assertEqual(
            self.analyze_fast(["crates/ket-daemon/src/server/ui/app.js"])["packages"],
            ["ket-cli", "ket-daemon"],
        )
        self.assertEqual(
            self.analyze_fast(["crates/ket-workspace-host/src/scheduler.rs"])["packages"],
            ["ket-cli", "ket-daemon", "ket-server", "ket-workspace-host"],
        )
        self.assertEqual(
            self.analyze_fast(["crates/ket-workspace/src/engine.rs"])["packages"],
            ["ket-cli", "ket-daemon", "ket-server", "ket-workspace", "ket-workspace-host"],
        )
        lang_pkgs = self.analyze_fast(["crates/ket-lang/src/cache.rs"])["packages"]
        self.assertTrue(
            {
                "ket-agent",
                "ket-cli",
                "ket-daemon",
                "ket-lang",
                "ket-lang-blood",
                "ket-lang-python",
                "ket-lang-rust",
                "ket-lang-svelte",
                "ket-lang-ts",
                "ket-resource-archive",
                "ket-resource-markdown",
                "ket-resource-pdf",
                "ket-resource-structured",
                "ket-server",
                "ket-workspace",
                "ket-workspace-host",
            }.issubset(lang_pkgs)
        )
        self.assertNotIn("ket-core", lang_pkgs)
        self.assertNotIn("ket-crypto", lang_pkgs)

    def test_dev_build_feature_platform_and_indirect_resolve_deps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for name in ("base", "win-consumer", "mac-consumer", "build-consumer", "opt-consumer", "indirect-consumer"):
                _write(root, f"crates/{name}/src/lib.rs", "pub fn x() {}\n")

            base = _make_fake_package(root, "base", "crates/base")
            ext_bridge = {
                "id": "registry+https://crates.io#bridge@0.1.0",
                "name": "bridge",
                "manifest_path": "/cargo/bridge/Cargo.toml",
                "dependencies": [],
                "targets": [],
                "features": {},
            }
            win_c = _make_fake_package(
                root,
                "win-consumer",
                "crates/win-consumer",
                deps=[{"name": "base", "kind": None, "target": "cfg(windows)", "optional": False}],
            )
            mac_c = _make_fake_package(
                root,
                "mac-consumer",
                "crates/mac-consumer",
                deps=[{"name": "base", "kind": "dev", "target": 'cfg(target_os = "macos")', "optional": False}],
            )
            build_c = _make_fake_package(
                root,
                "build-consumer",
                "crates/build-consumer",
                deps=[{"name": "base", "kind": "build", "target": None, "optional": False}],
            )
            opt_c = _make_fake_package(
                root,
                "opt-consumer",
                "crates/opt-consumer",
                deps=[{"name": "base", "kind": None, "target": None, "optional": True}],
            )
            indirect_c = _make_fake_package(root, "indirect-consumer", "crates/indirect-consumer")

            meta = _make_fake_metadata(
                root,
                [base, win_c, mac_c, build_c, opt_c, indirect_c],
                extra_packages=[ext_bridge],
                resolve_nodes=[
                    {"id": indirect_c["id"], "deps": [{"pkg": ext_bridge["id"]}]},
                    {"id": ext_bridge["id"], "deps": [{"pkg": base["id"]}]},
                    {"id": base["id"], "deps": []},
                ],
            )

            res = impact.analyze(["crates/base/src/lib.rs"], repo_root=root, metadata=meta)
            self.assertEqual(res["category"], "packages")
            self.assertEqual(
                res["packages"],
                [
                    "base",
                    "build-consumer",
                    "indirect-consumer",
                    "mac-consumer",
                    "opt-consumer",
                    "win-consumer",
                ],
            )

    def test_language_workers_and_shared_helpers(self) -> None:
        consumers = set(impact.LANGUAGE_WORKER_CONSUMERS)

        rust_res = self.analyze_fast(["plugins/languages/rust/src/rust_lang.rs"])
        self.assertEqual(rust_res["category"], "packages")
        self.assertEqual(set(rust_res["packages"]), consumers | {"ket-lang-rust"})

        # ket-lang-svelte depends on ket-lang-ts via Cargo.toml!
        ts_res = self.analyze_fast(["plugins/languages/ts/src/ts.rs"])
        self.assertEqual(ts_res["category"], "packages")
        self.assertEqual(set(ts_res["packages"]), consumers | {"ket-lang-ts", "ket-lang-svelte"})

        # ket-lang-hcl has NO Cargo dep on ket-lang, yet is spawned dynamically.
        hcl_res = self.analyze_fast(["plugins/languages/hcl/src/parse.rs"])
        self.assertEqual(hcl_res["category"], "packages")
        self.assertEqual(set(hcl_res["packages"]), consumers | {"ket-lang-hcl"})

        # Shared language worker helper included by 5 workers.
        worker_res = self.analyze_fast(["plugins/languages/worker.rs"])
        self.assertEqual(worker_res["category"], "packages")
        self.assertEqual(
            set(worker_res["packages"]),
            consumers
            | {
                "ket-lang-blood",
                "ket-lang-python",
                "ket-lang-rust",
                "ket-lang-svelte",
                "ket-lang-ts",
            },
        )

        # Shared evidence helper included via #[path] by container & kubernetes workers.
        ev_res = self.analyze_fast(["plugins/languages/evidence.rs"])
        self.assertEqual(ev_res["category"], "packages")
        self.assertEqual(
            set(ev_res["packages"]),
            consumers | {"ket-lang-container", "ket-lang-kubernetes"},
        )

    def test_resource_plugins_shared_helpers_fixtures_and_examples(self) -> None:
        res_consumers = set(impact.RESOURCE_BUNDLE_CONSUMERS)

        media_res = self.analyze_fast(["plugins/resources/media/src/main.rs"])
        self.assertEqual(media_res["category"], "packages")
        self.assertEqual(set(media_res["packages"]), res_consumers | {"ket-resource-media"})

        worker_res = self.analyze_fast(["plugins/resources/worker.rs"])
        self.assertEqual(
            set(worker_res["packages"]),
            res_consumers | {"ket-resource-markdown", "ket-resource-structured"},
        )

        bin_res = self.analyze_fast(["plugins/resources/binary.rs"])
        self.assertEqual(
            set(bin_res["packages"]),
            res_consumers
            | {"ket-resource-database", "ket-resource-dataset", "ket-resource-model"},
        )

        cont_res = self.analyze_fast(["plugins/resources/container.rs"])
        self.assertEqual(
            set(cont_res["packages"]),
            res_consumers | {"ket-resource-archive", "ket-resource-pdf"},
        )

        part_res = self.analyze_fast(["plugins/resources/partition.rs"])
        self.assertEqual(
            set(part_res["packages"]),
            res_consumers | {"ket-resource-media", "ket-resource-vector"},
        )

        self.assertEqual(
            self.analyze_fast(["plugins/resources/records.py"])["packages"],
            ["ket-cli", "ket-lang", "ket-server"],
        )
        self.assertEqual(
            self.analyze_fast(["plugins/resources/header.py"])["packages"],
            ["ket-cli", "ket-daemon"],
        )

        fix_res = self.analyze_fast(["plugins/resources/fixtures/sample.parquet"])
        self.assertTrue(
            {
                "ket-cli",
                "ket-daemon",
                "ket-lang",
                "ket-resource-database",
                "ket-resource-dataset",
                "ket-resource-model",
            }.issubset(fix_res["packages"])
        )

        ex_res = self.analyze_fast(["crates/ket-lang/examples/resource_manifests.rs"])
        self.assertTrue(self.workspace.all_resource_packages().issubset(ex_res["packages"]))
        self.assertTrue(res_consumers.issubset(ex_res["packages"]))

    def test_cross_crate_fixtures_test_runners_examples_and_packaging(self) -> None:
        self.assertEqual(
            self.analyze_fast(["tests/fixtures/typescript/basic/pricing.ts"])["packages"],
            ["ket-daemon", "ket-lang"],
        )
        # Included by ket-cli/tests/plugins.rs via include_bytes!("../../ket-lang/tests/fixtures/plugin_v2.py")!
        self.assertEqual(
            self.analyze_fast(["crates/ket-lang/tests/fixtures/plugin_v2.py"])["packages"],
            ["ket-cli", "ket-lang"],
        )
        self.assertEqual(
            self.analyze_fast(["plugins/test-runners/unittest/ket_runner_unittest.py"])["packages"],
            ["ket-cli", "ket-lang"],
        )
        self.assertEqual(
            self.analyze_fast(["examples/ci-standalone/check_and_land.py"])["packages"],
            ["ket-cli"],
        )
        for pkg_file in [
            "packaging/homebrew/ket.rb",
            "packaging/install.sh",
            "packaging/install.ps1",
        ]:
            self.assertEqual(self.analyze_fast([pkg_file])["packages"], ["ket-cli"])
        self.assertEqual(
            self.analyze_fast(["packaging/server/Dockerfile"])["packages"],
            ["ket-cli", "ket-server"],
        )


class TestIsolatedTests(RealRepoMixin, unittest.TestCase):
    def test_single_and_multiple_isolated_integration_tests(self) -> None:
        r1 = self.analyze_fast(["crates/ket-cli/tests/tracks.rs"])
        self.assertEqual(r1["category"], "isolated")
        self.assertEqual(r1["packages"], ["ket-cli"])
        self.assertEqual(r1["binaries"], ["ket-cli::tracks"])

        r_dir = self.analyze_fast(["crates/ket-crypto/tests/lms_hss_kat/main.rs"])
        self.assertEqual(r_dir["category"], "isolated")
        self.assertEqual(r_dir["packages"], ["ket-crypto"])
        self.assertEqual(r_dir["binaries"], ["ket-crypto::lms_hss_kat"])

        # Multiple changed files widen cleanly to package-level selection.
        r2 = self.analyze_fast(
            [
                "crates/ket-cli/tests/tracks.rs",
                "crates/ket-lang/tests/sandbox.rs",
                "crates/ket-crypto/tests/lms_hss_kat/main.rs",
            ]
        )
        self.assertEqual(r2["category"], "packages")
        self.assertEqual(r2["packages"], ["ket-cli", "ket-crypto", "ket-lang"])
        self.assertEqual(r2["binaries"], [])

    def test_nextest_ci_excluded_binaries_widen_to_package(self) -> None:
        for path in [
            "crates/ket-cli/tests/bench_mcp.rs",
            "crates/ket-cli/tests/bench_proposals.rs",
            "crates/ket-cli/tests/bench_proxy_concurrency.rs",
        ]:
            with self.subTest(path=path):
                res = self.analyze_fast([path])
                self.assertEqual(res["category"], "packages")
                self.assertEqual(res["packages"], ["ket-cli"])
                self.assertEqual(res["binaries"], [])

        # `bench` only excludes individual tests via `binary(=bench) & test(...)`,
        # so the binary itself still executes in `[profile.ci]`.
        res_bench = self.analyze_fast(["crates/ket-cli/tests/bench.rs"])
        self.assertEqual(res_bench["category"], "isolated")
        self.assertEqual(res_bench["binaries"], ["ket-cli::bench"])

    def test_test_submodules_are_never_isolated(self) -> None:
        cases = [
            ("crates/ket-cli/tests/plugins/official_resources.rs", ["ket-cli"]),
            ("crates/ket-crypto/tests/lms_hss_kat/vectors.rs", ["ket-crypto"]),
            ("crates/ket-daemon/tests/web_ui/media.rs", ["ket-daemon"]),
            ("crates/ket-daemon/tests/web_ui/resource_summaries.rs", ["ket-daemon"]),
            ("crates/ket-daemon/tests/inventory/hcl.rs", ["ket-daemon"]),
            ("crates/ket-daemon/tests/inventory/deployment.rs", ["ket-daemon"]),
            ("crates/ket-lang/tests/resource_plugins/binary.rs", ["ket-lang"]),
            ("crates/ket-lang/tests/resource_adapters/spatial_media.rs", ["ket-lang"]),
        ]
        for path, expected_pkgs in cases:
            with self.subTest(path=path):
                res = self.analyze_fast([path])
                self.assertEqual(res["category"], "packages")
                self.assertEqual(res["packages"], expected_pkgs)
                self.assertEqual(res["binaries"], [])

    def test_isolated_plus_package_edit_widens_to_packages(self) -> None:
        res = self.analyze_fast(["crates/ket-cli/tests/tracks.rs", "crates/ket-agent/src/client.rs"])
        self.assertEqual(res["category"], "packages")
        self.assertEqual(res["packages"], ["ket-agent", "ket-cli"])
        self.assertEqual(res["binaries"], [])

    def test_all_real_integration_test_targets_verify_cleanly(self) -> None:
        test_targets = sorted(
            (src, entries[0])
            for src, entries in self.workspace.targets_by_src.items()
            if len(entries) == 1 and entries[0][2] == ("test",)
        )
        self.assertGreater(len(test_targets), 150)
        for src, (pkg, target_name, _) in test_targets:
            ok, detail = self.ref_index.prove_test_file_isolated(src, pkg)
            self.assertTrue(ok, f"expected {src} ({pkg}::{target_name}) isolated, got: {detail}")


class TestControlledMutations(unittest.TestCase):
    """Controlled mutation experiments proving isolation checks and dynamic mappings fail closed."""

    def _build_mini_workspace(self, root: pathlib.Path) -> dict:
        _write(root, "crates/app/src/lib.rs", "pub fn answer() -> i32 { 42 }\n")
        _write(root, "crates/app/tests/helper.rs", "#[test] fn smoke() { assert_eq!(app::answer(), 42); }\n")
        _write(root, "crates/app/tests/feature.rs", "#[test] fn feat() { assert_eq!(app::answer(), 42); }\n")
        _write(root, "crates/other/src/lib.rs", "pub fn other() {}\n")
        _write(root, "crates/other/tests/basic.rs", "#[test] fn ok() {}\n")
        _write(root, "crates/downstream/src/lib.rs", "pub fn ds() { other::other(); }\n")

        app = _make_fake_package(
            root,
            "app",
            "crates/app",
            tests=[("helper", "tests/helper.rs"), ("feature", "tests/feature.rs")],
        )
        other = _make_fake_package(
            root,
            "other",
            "crates/other",
            tests=[("basic", "tests/basic.rs")],
        )
        downstream = _make_fake_package(
            root,
            "downstream",
            "crates/downstream",
            deps=[{"name": "other", "kind": None, "target": None, "optional": False}],
        )
        return _make_fake_metadata(root, [app, other, downstream])

    def test_mutation_mod_declaration_breaks_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            meta = self._build_mini_workspace(root)

            before = impact.analyze(["crates/app/tests/helper.rs"], repo_root=root, metadata=meta)
            self.assertEqual(before["category"], "isolated")
            self.assertEqual(before["binaries"], ["app::helper"])

            # Controlled mutation: another integration test imports `mod helper;`.
            _write(root, "crates/app/tests/feature.rs", "mod helper;\n#[test] fn feat() {}\n")
            after = impact.analyze(["crates/app/tests/helper.rs"], repo_root=root, metadata=meta)
            self.assertEqual(after["category"], "packages")
            self.assertEqual(after["packages"], ["app"])
            self.assertEqual(after["binaries"], [])

    def test_mutation_nested_inline_mod_breaks_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            meta = self._build_mini_workspace(root)
            _write(root, "crates/app/tests/feature.rs", "mod inner { mod helper; }\n#[test] fn feat() {}\n")

            after = impact.analyze(["crates/app/tests/helper.rs"], repo_root=root, metadata=meta)
            self.assertEqual(after["category"], "packages")
            self.assertEqual(after["packages"], ["app"])

    def test_mutation_cross_package_path_attr_widens_to_both_packages(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            meta = self._build_mini_workspace(root)
            _write(
                root,
                "crates/other/tests/basic.rs",
                '#[path = "../../app/tests/helper.rs"]\nmod borrowed;\n#[test] fn ok() {}\n',
            )

            after = impact.analyze(["crates/app/tests/helper.rs"], repo_root=root, metadata=meta)
            self.assertEqual(after["category"], "packages")
            self.assertEqual(after["packages"], ["app", "other"])
            self.assertEqual(after["binaries"], [])

    def test_mutation_cfg_attr_path_breaks_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            meta = self._build_mini_workspace(root)
            _write(
                root,
                "crates/app/tests/feature.rs",
                '#[cfg_attr(all(unix, not(target_os = "macos")), path = "helper.rs")]\nmod h;\n',
            )

            after = impact.analyze(["crates/app/tests/helper.rs"], repo_root=root, metadata=meta)
            self.assertEqual(after["category"], "packages")
            self.assertEqual(after["packages"], ["app"])

    def test_mutation_include_macros_break_isolation_and_propagate_reverse_deps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            meta = self._build_mini_workspace(root)

            # 1) Relative include! in same package tests.
            _write(root, "crates/app/tests/feature.rs", 'include!("helper.rs");\n')
            r1 = impact.analyze(["crates/app/tests/helper.rs"], repo_root=root, metadata=meta)
            self.assertEqual(r1["category"], "packages")
            self.assertEqual(r1["packages"], ["app"])

            # 2) concat!(env!("CARGO_MANIFEST_DIR"), ...) in same package tests.
            _write(
                root,
                "crates/app/tests/feature.rs",
                'const S: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/helper.rs"));\n',
            )
            r2 = impact.analyze(["crates/app/tests/helper.rs"], repo_root=root, metadata=meta)
            self.assertEqual(r2["category"], "packages")
            self.assertEqual(r2["packages"], ["app"])

            # 3) Cross-package include_str! from `other/src/lib.rs` must propagate to `downstream` too!
            _write(root, "crates/app/tests/feature.rs", "#[test] fn feat() {}\n")
            _write(
                root,
                "crates/other/src/lib.rs",
                'pub const EMBED: &str = include_str!("../../app/tests/helper.rs");\n',
            )
            r3 = impact.analyze(["crates/app/tests/helper.rs"], repo_root=root, metadata=meta)
            self.assertEqual(r3["category"], "packages")
            self.assertEqual(r3["packages"], ["app", "downstream", "other"])

    def test_mutation_comments_and_non_path_strings_do_not_falsely_block_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            meta = self._build_mini_workspace(root)
            _write(
                root,
                "crates/app/tests/feature.rs",
                (
                    "// mod helper;\n"
                    "/* outer /* mod helper; #[path = \"helper.rs\"] */ inner */\n"
                    '#[test] fn feat() {\n'
                    '    let snippet = "mod helper; include!(\\"helper.rs\\");";\n'
                    '    let raw = r#"mod helper;"#;\n'
                    '    assert!(!snippet.is_empty() && !raw.is_empty());\n'
                    "}\n"
                ),
            )
            res = impact.analyze(["crates/app/tests/helper.rs"], repo_root=root, metadata=meta)
            self.assertEqual(res["category"], "isolated")
            self.assertEqual(res["binaries"], ["app::helper"])

            # Conversely, an explicit repo-relative path literal DOES conservatively block isolation.
            _write(
                root,
                "crates/other/tests/basic.rs",
                '#[test] fn reads_it() { let _ = "crates/app/tests/helper.rs"; }\n',
            )
            res2 = impact.analyze(["crates/app/tests/helper.rs"], repo_root=root, metadata=meta)
            self.assertEqual(res2["category"], "packages")
            self.assertEqual(res2["packages"], ["app"])

    def test_mutation_unresolvable_path_attr_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            meta = self._build_mini_workspace(root)
            _write(root, "crates/app/tests/feature.rs", "#[path = dynamic_path!()]\nmod mystery;\n")

            res = impact.analyze(["crates/app/tests/helper.rs"], repo_root=root, metadata=meta)
            self.assertEqual(res["category"], "packages")
            self.assertEqual(res["packages"], ["app"])

    def test_mutation_deleted_test_file_cannot_be_isolated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            meta = self._build_mini_workspace(root)
            (root / "crates/app/tests/helper.rs").unlink()

            res = impact.analyze(["crates/app/tests/helper.rs"], repo_root=root, metadata=meta)
            self.assertEqual(res["category"], "packages")
            self.assertEqual(res["packages"], ["app"])
            self.assertEqual(res["binaries"], [])

    def test_mutation_cross_crate_fixture_include_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            meta = self._build_mini_workspace(root)
            _write(root, "crates/app/tests/fixtures/data.bin", "payload")
            _write(
                root,
                "crates/other/tests/basic.rs",
                'const DATA: &[u8] = include_bytes!("../../app/tests/fixtures/data.bin");\n',
            )

            res = impact.analyze(["crates/app/tests/fixtures/data.bin"], repo_root=root, metadata=meta)
            self.assertEqual(res["category"], "packages")
            self.assertEqual(res["packages"], ["app", "other"])

    def test_mutation_non_rust_script_referencing_test_file_blocks_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            meta = self._build_mini_workspace(root)
            _write(root, "packaging/check.sh", "cat crates/app/tests/helper.rs\n")

            res = impact.analyze(["crates/app/tests/helper.rs"], repo_root=root, metadata=meta)
            self.assertEqual(res["category"], "packages")
            self.assertEqual(res["packages"], ["app"])

    def test_mutation_real_cargo_metadata_workspace(self) -> None:
        """Run real `cargo metadata --locked --all-features` on a temporary Cargo workspace."""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "Cargo.toml",
                '[workspace]\nresolver = "2"\nmembers = ["crates/core-lib", "crates/app-bin"]\n',
            )
            _write(
                root,
                "crates/core-lib/Cargo.toml",
                '[package]\nname = "core-lib"\nversion = "0.1.0"\nedition = "2021"\n',
            )
            _write(root, "crates/core-lib/src/lib.rs", "pub fn v() -> i32 { 1 }\n")
            _write(
                root,
                "crates/app-bin/Cargo.toml",
                '[package]\nname = "app-bin"\nversion = "0.1.0"\nedition = "2021"\n'
                '[dev-dependencies]\ncore-lib = { path = "../core-lib" }\n',
            )
            _write(root, "crates/app-bin/src/main.rs", "fn main() {}\n")
            _write(root, "crates/app-bin/tests/solo.rs", "#[test] fn t() { assert_eq!(core_lib::v(), 1); }\n")
            _write(root, "crates/app-bin/tests/other.rs", "#[test] fn o() {}\n")
            # Generate Cargo.lock cleanly offline (zero external deps).
            subprocess.run(
                ["cargo", "generate-lockfile", "--offline"],
                cwd=root,
                capture_output=True,
                text=True,
                check=True,
            )

            # Isolated test edit -> isolated binary.
            r_iso = impact.analyze(["crates/app-bin/tests/solo.rs"], repo_root=root)
            self.assertEqual(r_iso["category"], "isolated")
            self.assertEqual(r_iso["packages"], ["app-bin"])
            self.assertEqual(r_iso["binaries"], ["app-bin::solo"])

            # Dev-dependency reverse edge -> both core-lib and app-bin.
            r_dev = impact.analyze(["crates/core-lib/src/lib.rs"], repo_root=root)
            self.assertEqual(r_dev["category"], "packages")
            self.assertEqual(r_dev["packages"], ["app-bin", "core-lib"])

            # Mutate other.rs to reference solo.rs -> isolation must break!
            _write(root, "crates/app-bin/tests/other.rs", "mod solo;\n#[test] fn o() {}\n")
            r_mut = impact.analyze(["crates/app-bin/tests/solo.rs"], repo_root=root)
            self.assertEqual(r_mut["category"], "packages")
            self.assertEqual(r_mut["packages"], ["app-bin"])
            self.assertEqual(r_mut["binaries"], [])


class TestControlledFailureInjectionAndHistoricalReplay(RealRepoMixin, unittest.TestCase):
    """Verify zero missed attributable failures across controlled runtime failure injections
    and real historical commits from salaryman-inc/ket.
    """

    def test_controlled_runtime_dependency_failure_injection_matrix(self) -> None:
        # Each tuple: (mutated_file, expected_failing_packages, allowed_categories)
        injected_faults: list[tuple[str, set[str], set[str]]] = [
            (
                "plugins/languages/rust/src/canonical_format.rs",
                {"ket-lang-rust", "ket-lang", "ket-workspace", "ket-daemon", "ket-cli"},
                {"packages", "full"},
            ),
            (
                "plugins/languages/ts/src/ts.rs",
                {"ket-lang-ts", "ket-lang-svelte", "ket-lang", "ket-workspace", "ket-cli"},
                {"packages", "full"},
            ),
            (
                "plugins/languages/worker.rs",
                {"ket-lang-rust", "ket-lang-ts", "ket-lang-python", "ket-lang-blood", "ket-lang-svelte", "ket-lang", "ket-cli"},
                {"packages", "full"},
            ),
            (
                "plugins/languages/evidence.rs",
                {"ket-lang-container", "ket-lang-kubernetes", "ket-daemon", "ket-cli"},
                {"packages", "full"},
            ),
            (
                "plugins/languages/hcl/fixtures/aws/main.tf",
                {"ket-lang-hcl", "ket-daemon"},
                {"packages", "full"},
            ),
            (
                "plugins/resources/records.py",
                {"ket-lang", "ket-cli", "ket-server"},
                {"packages", "full"},
            ),
            (
                "plugins/resources/header.py",
                {"ket-daemon", "ket-cli"},
                {"packages", "full"},
            ),
            (
                "plugins/resources/binary.rs",
                {"ket-resource-database", "ket-resource-dataset", "ket-resource-model", "ket-lang", "ket-cli"},
                {"packages", "full"},
            ),
            (
                "plugins/resources/media/fixture.wav",
                {"ket-resource-media", "ket-lang", "ket-cli"},
                {"packages", "full"},
            ),
            (
                "plugins/test-runners/unittest/ket_runner_unittest.py",
                {"ket-lang", "ket-cli"},
                {"packages", "full"},
            ),
            (
                "crates/ket-lang/tests/fixtures/plugin_v2.py",
                {"ket-lang", "ket-cli"},
                {"packages", "full"},
            ),
            (
                "tests/fixtures/typescript/basic/customers.ts",
                {"ket-lang", "ket-daemon"},
                {"packages", "full"},
            ),
            (
                "docs/change-sets/vectors/v1/vectors.json",
                {"ket-crypto", "ket-cli"},
                {"full"},
            ),
            (
                "docs/self-hosting-ket-server.md",
                {"ket-cli"},
                {"packages", "full"},
            ),
            (
                "spec/KetSpec/ChangeSet.lean",
                {"ket-core", "ket-crypto", "ket-workspace"},
                {"full"},
            ),
            (
                "sdk/typescript/change-set.ts",
                {"ket-cli", "ket-crypto"},
                {"full"},
            ),
            (
                "examples/ci-standalone/check_and_land.py",
                {"ket-cli"},
                {"packages", "full"},
            ),
            (
                "packaging/install.sh",
                {"ket-cli"},
                {"packages", "full"},
            ),
        ]

        missed_failures: list[str] = []
        for mutated_path, attributable_consumers, allowed_cats in injected_faults:
            res = self.analyze_fast([mutated_path])
            if res["category"] not in allowed_cats:
                missed_failures.append(
                    f"{mutated_path}: unexpected category {res['category']!r} (expected {sorted(allowed_cats)})"
                )
            selected = set(res["packages"])
            missing = sorted(attributable_consumers - selected)
            if missing:
                missed_failures.append(
                    f"{mutated_path}: missed attributable consumer packages {missing}"
                )

        self.assertEqual(missed_failures, [], "Controlled mutations missed failures:\n" + "\n".join(missed_failures))

    def _git_commit_files(self, sha: str, fallback: list[str]) -> list[str]:
        proc = subprocess.run(
            ["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        return fallback

    def test_historical_commit_replay(self) -> None:
        # Real historical commits from salaryman-inc/ket across every category.
        # Fallback file lists keep replay deterministic even in shallow clones.
        replays: list[tuple[str, list[str], str, set[str], set[str]]] = [
            (
                "7381e1b",
                ["README.md", "site/ket.svg"],
                "docs",
                set(),
                set(),
            ),
            (
                "834c772",
                [
                    "docs/VISION.md",
                    "docs/languages-and-polyglot.md",
                    "docs/semantic-graph-and-patch-algebra.md",
                ],
                "docs",
                set(),
                set(),
            ),
            (
                "ca841da",
                [
                    "crates/ket-cli/src/bench/change_set/modes.rs",
                    "crates/ket-cli/src/bench/change_set/spec.rs",
                    "crates/ket-cli/src/bench/change_set/workloads.rs",
                ],
                "packages",
                {"ket-cli"},
                {"ket-core", "ket-crypto", "ket-lang", "ket-daemon", "ket-server"},
            ),
            (
                "03d5c6b",
                [
                    "crates/ket-server/src/http.rs",
                    "crates/ket-server/src/lib.rs",
                    "crates/ket-server/src/main.rs",
                    "crates/ket-server/src/storage.rs",
                    "crates/ket-server/src/tenant.rs",
                ],
                "packages",
                {"ket-server", "ket-cli"},
                {"ket-core", "ket-crypto", "ket-lang", "ket-daemon"},
            ),
            (
                "545a101",
                [
                    "crates/ket-cli/src/main.rs",
                    "crates/ket-cli/src/service.rs",
                    "crates/ket-cli/tests/bench_change_set_signing.rs",
                    "crates/ket-cli/tests/daemon_land_evidence.rs",
                    "crates/ket-daemon/src/lib.rs",
                    "crates/ket-daemon/src/server/descriptor.rs",
                    "crates/ket-daemon/src/server/http.rs",
                    "crates/ket-daemon/src/server/state.rs",
                    "crates/ket-daemon/src/user_service/client.rs",
                    "crates/ket-daemon/src/user_service/handler.rs",
                    "crates/ket-workspace/src/engine.rs",
                    "crates/ket-workspace/src/lib.rs",
                    "crates/ket-workspace/src/workspace.rs",
                    "crates/ket-workspace/src/workspace/lens.rs",
                    "crates/ket-workspace/src/workspace/lens/land.rs",
                ],
                "packages",
                {"ket-workspace", "ket-workspace-host", "ket-daemon", "ket-server", "ket-cli"},
                {"ket-core", "ket-crypto", "ket-lang", "ket-agent"},
            ),
            (
                "59cc173",
                [
                    "crates/ket-cli/src/lens.rs",
                    "crates/ket-daemon/src/lib.rs",
                    "crates/ket-lang/src/filesystem/materialize.rs",
                    "crates/ket-lang/src/lib.rs",
                    "crates/ket-workspace/src/workspace/lens/materialize.rs",
                ],
                "packages",
                {"ket-lang", "ket-workspace", "ket-daemon", "ket-server", "ket-cli", "ket-lang-rust"},
                {"ket-core", "ket-crypto"},
            ),
            (
                "b50adab",
                [
                    "crates/ket-core/src/projection.rs",
                    "crates/ket-lang/src/canonical_cache.rs",
                    "plugins/languages/worker.rs",
                    "plugins/languages/rust/src/canonical_format.rs",
                ],
                "full",
                set(self.all_packages),
                set(),
            ),
            (
                "82c0716",
                [
                    ".github/workflows/ci.yml",
                    "sdk/typescript/change-set.ts",
                    "spec/KetSpec/ChangeSet.lean",
                ],
                "full",
                set(self.all_packages),
                set(),
            ),
            (
                "e7018ce",
                [
                    "crates/ket-core/src/types.rs",
                    "crates/ket-lang/src/sandbox.rs",
                    "plugins/test-runners/unittest/ket_runner_unittest.py",
                    "benchmarks/test-runners/bench_test_runners.py",
                ],
                "full",
                set(self.all_packages),
                set(),
            ),
            (
                "08bd50a",
                [
                    "benchmarks/change-set-signing/results/bench.json",
                    "crates/ket-cli/src/bench/change_set/workloads.rs",
                ],
                "full",
                set(self.all_packages),
                set(),
            ),
        ]

        for sha, fallback, expected_cat, must_include, must_exclude in replays:
            with self.subTest(commit=sha):
                paths = self._git_commit_files(sha, fallback)
                res = self.analyze_fast(paths)
                self.assertEqual(res["category"], expected_cat, f"commit {sha}: {res}")
                selected = set(res["packages"])
                self.assertTrue(
                    must_include.issubset(selected),
                    f"commit {sha}: missing {sorted(must_include - selected)}",
                )
                self.assertTrue(
                    must_exclude.isdisjoint(selected),
                    f"commit {sha}: unexpectedly included {sorted(must_exclude & selected)}",
                )


if __name__ == "__main__":
    unittest.main()
