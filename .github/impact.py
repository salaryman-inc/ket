"""Conservative, fail-closed change impact analysis for Cargo and nextest (#596).

Public API:
    analyze(paths: list[str]) -> dict

Returns a deterministic dictionary:
    {
        "category": "full" | "docs" | "isolated" | "packages",
        "packages": list[str],   # sorted Cargo package names
        "binaries": list[str],   # sorted nextest binary IDs ("pkg::target") for
                                 # category == "isolated"; empty list otherwise
        "reasons": list[str],    # human-readable explanation for every decision
    }

The caller is responsible for computing git diffs, escalating renames/deletions
to full verification, CI orchestration, execution, and rollout policy.
"""

from __future__ import annotations

import collections
import json
import os
import pathlib
import posixpath
import re
import subprocess
import sys
from typing import Any, Iterable

VALID_CATEGORIES = frozenset({"full", "docs", "isolated", "packages"})

# Packages that dynamically load and execute standalone language/evidence workers
# (plugins/languages/*) at runtime via ket-lang::official without a Cargo edge.
LANGUAGE_WORKER_CONSUMERS: tuple[str, ...] = (
    "ket-agent",
    "ket-cli",
    "ket-daemon",
    "ket-lang",
    "ket-server",
    "ket-workspace",
    "ket-workspace-host",
)

# Packages that dynamically test or consume standalone resource plugin binaries
# (plugins/resources/*) and resource bundles.
RESOURCE_BUNDLE_CONSUMERS: tuple[str, ...] = (
    "ket-cli",
    "ket-daemon",
    "ket-lang",
    "ket-server",
)

# Explicit shared helper mappings outside Cargo package directories.
# Static workspace include!/#[path] scanning augments these automatically.
SHARED_LANGUAGE_HELPERS: dict[str, tuple[str, ...]] = {
    "plugins/languages/worker.rs": (
        "ket-lang-blood",
        "ket-lang-python",
        "ket-lang-rust",
        "ket-lang-svelte",
        "ket-lang-ts",
    ),
    "plugins/languages/evidence.rs": (
        "ket-lang-container",
        "ket-lang-kubernetes",
    ),
}

SHARED_RESOURCE_HELPERS: dict[str, tuple[str, ...]] = {
    "plugins/resources/worker.rs": (
        "ket-resource-markdown",
        "ket-resource-structured",
    ),
    "plugins/resources/binary.rs": (
        "ket-resource-database",
        "ket-resource-dataset",
        "ket-resource-model",
    ),
    "plugins/resources/container.rs": (
        "ket-resource-archive",
        "ket-resource-pdf",
    ),
    "plugins/resources/partition.rs": (
        "ket-resource-media",
        "ket-resource-vector",
    ),
}

# Explicit file/prefix dynamic dependencies mapped to affected Cargo packages.
EXPLICIT_DYNAMIC_FILE_DEPS: dict[str, tuple[tuple[str, ...], str]] = {
    "docs/self-hosting-ket-server.md": (
        ("ket-cli",),
        "read and asserted by ket-cli::packaging_and_ci",
    ),
    "examples/ci-standalone/check_and_land.py": (
        ("ket-cli",),
        "executed by ket-cli::ci_standalone_contract",
    ),
    "packaging/homebrew/ket.rb": (
        ("ket-cli",),
        "validated by ket-cli::packaging_and_ci",
    ),
    "packaging/install.sh": (
        ("ket-cli",),
        "validated and executed by ket-cli::packaging_and_ci",
    ),
    "packaging/install.ps1": (
        ("ket-cli",),
        "validated and executed by ket-cli::packaging_and_ci",
    ),
    "plugins/resources/records.py": (
        ("ket-cli", "ket-lang", "ket-server"),
        "embedded via include_str!/include_bytes! in resource plugin tests",
    ),
    "plugins/resources/header.py": (
        ("ket-cli", "ket-daemon"),
        "embedded via include_str!/include_bytes! in resource plugin tests",
    ),
}

EXPLICIT_DYNAMIC_PREFIX_DEPS: tuple[tuple[str, tuple[str, ...], str], ...] = (
    (
        "packaging/server/",
        ("ket-cli", "ket-server"),
        "server deployment packaging validated by ket-cli::packaging_and_ci",
    ),
    (
        "tests/fixtures/typescript/",
        ("ket-daemon", "ket-lang"),
        "shared TypeScript fixtures read by ket-lang and ket-daemon unit tests",
    ),
    (
        "crates/ket-lang/tests/fixtures/",
        ("ket-cli", "ket-lang"),
        "shared test fixtures embedded by ket-lang and ket-cli tests",
    ),
    (
        "plugins/test-runners/",
        ("ket-cli", "ket-lang"),
        "runtime test runner plugin executed by ket-lang and ket-cli tests",
    ),
    (
        "plugins/resources/fixtures/",
        (
            "ket-cli",
            "ket-daemon",
            "ket-lang",
            "ket-resource-database",
            "ket-resource-dataset",
            "ket-resource-model",
        ),
        "shared binary resource fixtures read by ket-lang tests and resource checks",
    ),
)

# Example binaries executed by plugins/resources/check.sh across all resource packages.
RESOURCE_BUNDLE_EXAMPLE_FILES: dict[str, str] = {
    "crates/ket-lang/examples/resource_manifests.rs": "ket-lang",
    "crates/ket-daemon/examples/resource_catalog.rs": "ket-daemon",
}

# Exact files and prefixes that always require full verification.
FULL_EXACT_PATHS: dict[str, str] = {
    "Cargo.toml": "workspace manifest change requires full verification",
    "Cargo.lock": "workspace lockfile change requires full verification",
    ".gitattributes": "git attributes change requires full verification",
    "rust-toolchain": "Rust toolchain change requires full verification",
    "rust-toolchain.toml": "Rust toolchain change requires full verification",
    "clippy.toml": "Clippy configuration change requires full verification",
    ".clippy.toml": "Clippy configuration change requires full verification",
    "rustfmt.toml": "rustfmt configuration change requires full verification",
    ".rustfmt.toml": "rustfmt configuration change requires full verification",
    "crates/ket-lang/src/sandbox.rs": "sandbox enforcement change requires full verification",
    "crates/ket-lang/src/filesystem/containment.rs": (
        "filesystem containment enforcement change requires full verification"
    ),
    "packaging/test-language-bundle.sh": (
        "offline language bundle CI verification script requires full verification"
    ),
    "packaging/language-digests.py": (
        "release language digest script requires full verification"
    ),
    "plugins/resources/check.sh": (
        "resource bundle CI verification script requires full verification"
    ),
    "plugins/resources/check-binary.sh": (
        "binary resource CI verification script requires full verification"
    ),
    "plugins/resources/containers.py": (
        "resource container CI verification script requires full verification"
    ),
}

FULL_PREFIXES: tuple[tuple[str, str], ...] = (
    (".cargo/", "Cargo configuration change requires full verification"),
    (".config/", "nextest/tool configuration change requires full verification"),
    (".github/", "workflow, CI, or planner change requires full verification"),
    (
        "spec/",
        "Lean 4 specification and differential oracle (ket-core, ket-crypto, ket-workspace) "
        "requires full verification",
    ),
    (
        "docs/change-sets/vectors/",
        "signing test vectors (ket-crypto, Lean oracle, sdk/typescript) require full verification",
    ),
    (
        "sdk/",
        "SDK consumer suite (runs against ket-cli and signing vectors) requires full verification",
    ),
    (
        "benchmarks/",
        "benchmark harness/fixture validation runs outside Cargo nextest and requires full verification",
    ),
    (
        "examples/pure-agent-swarm/",
        "Node swarm harness tests run outside Cargo nextest and require full verification",
    ),
    (
        "examples/resumable-scoped-watcher/",
        "imported by benchmarks/mcp-latency Node test suite and requires full verification",
    ),
    (
        "crates/ket-core/src/",
        "core algebra change in ket-core requires full verification",
    ),
    (
        "crates/ket-crypto/src/",
        "cryptography change in ket-crypto requires full verification",
    ),
    (
        "crates/ket-lang/src/sandbox/",
        "sandbox enforcement change requires full verification",
    ),
)

VERIFIED_DOC_EXTENSIONS = frozenset(
    {".md", ".txt", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".webp"}
)

VERIFIED_SITE_EXTENSIONS = frozenset(
    {
        ".html",
        ".css",
        ".js",
        ".svg",
        ".woff",
        ".woff2",
        ".txt",
        ".md",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
    }
)

NON_RUST_REF_SCAN_ROOTS = ("plugins", "packaging", "examples", "sdk", "benchmarks")
NON_RUST_REF_EXTENSIONS = frozenset({".py", ".sh", ".mjs", ".js", ".ts", ".ps1", ".rb"})

_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_RUST_FAST_SCAN_RE = re.compile(
    r"""
    (?P<line_comment>//[^\n]*)
    | (?P<block_open>/\*)
    | (?P<raw_str>(?<![A-Za-z0-9_])(?:b|c)?r(?P<raw_hashes>\#*)"(?P<raw_body>.*?)"(?P=raw_hashes))
    | (?P<str>(?:b|c)?"(?P<str_body>(?:\\.|[^"\\])*)")
    | (?P<char>b?'(?:\\(?:x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f_]+\}|.)|[^'\\])')
    | (?P<attr>\#!?\s*\[\s*(?:path\b|cfg_attr\b))
    | (?P<include>\binclude(?:_str|_bytes)?\s*!\s*[\(\[\{])
    | (?P<mod>\bmod\b)
    """,
    re.VERBOSE | re.DOTALL,
)

_RUST_PREFILTER_RE = re.compile(
    r"\binclude(?:_str|_bytes)?\s*!|\#\s*!?\s*\[\s*(?:path|cfg_attr)\b|\bmod\s+[A-Za-z_]"
)

_RUST_TOKEN_RE = re.compile(
    r"""
    (?P<line_comment>//[^\n]*)
    | (?P<block_open>/\*)
    | (?P<raw_str>(?:b|c)?r(?P<raw_hashes>\#*)"(?P<raw_body>.*?)"(?P=raw_hashes))
    | (?P<str>(?:b|c)?"(?P<str_body>(?:\\.|[^"\\])*)")
    | (?P<char>b?'(?:\\(?:x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f_]+\}|.)|[^'\\])')
    | (?P<lifetime>'[A-Za-z_][A-Za-z0-9_]*)
    | (?P<path_sep>::)
    | (?P<ident>[A-Za-z_][A-Za-z0-9_]*)
    | (?P<punct>[#\[\]\(\)\{\};=!,.\-])
    """,
    re.VERBOSE | re.DOTALL,
)


class ImpactError(RuntimeError):
    """Raised internally when metadata or analysis preconditions fail."""


_NEXTEST_EXCLUDED_BINARY_RE = re.compile(r"\bbinary\s*\(\s*=\s*([A-Za-z0-9_-]+)\s*\)")


def _load_nextest_ci_excluded_binaries(repo_root: pathlib.Path) -> set[str]:
    """Return binary target names excluded wholesale by `.config/nextest.toml`
    `[profile.ci]` `default-filter` (e.g. `binary(=bench_mcp)`).
    """
    cfg_path = repo_root / ".config" / "nextest.toml"
    if not cfg_path.is_file():
        return set()
    try:
        text = cfg_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return set()
    # Extract `[profile.ci]` section up to the next TOML table header.
    ci_match = re.search(r"(?m)^\[profile\.ci\]\s*$", text)
    if not ci_match:
        return set()
    rest = text[ci_match.end() :]
    next_tbl = re.search(r"(?m)^\[", rest)
    section = rest[: next_tbl.start()] if next_tbl else rest
    df_match = re.search(r"(?ms)^default-filter\s*=\s*('''.*?'''|\"\"\".*?\"\"\"|'[^']*'|\"[^\"]*\")", section)
    if not df_match:
        return set()
    filt = df_match.group(1)
    excluded: set[str] = set()
    for m in _NEXTEST_EXCLUDED_BINARY_RE.finditer(filt):
        # Skip compound `(binary(=bench) & (test(...)))` which only excludes specific tests.
        after = filt[m.end() : m.end() + 20].lstrip()
        if after.startswith("&"):
            continue
        excluded.add(m.group(1))
    return excluded


def _default_repo_root() -> pathlib.Path:
    return pathlib.Path(__file__).resolve().parent.parent


def _normalize_repo_path(raw: Any) -> str:
    if not isinstance(raw, str):
        raise ImpactError(f"path entry must be a string, got {type(raw).__name__}")
    if not raw or not raw.strip() or "\x00" in raw:
        raise ImpactError(f"invalid empty or control-character path: {raw!r}")
    if raw.startswith(("/", "\\")) or _DRIVE_RE.match(raw):
        raise ImpactError(f"absolute path is not allowed: {raw!r}")

    normalized = raw.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    normalized = posixpath.normpath(normalized)
    if (
        not normalized
        or normalized == "."
        or normalized == ".."
        or normalized.startswith("../")
        or "/../" in normalized
        or normalized.startswith("/")
    ):
        raise ImpactError(f"path escapes repository root: {raw!r}")
    return normalized


def _detect_host_triple(cwd: pathlib.Path) -> str | None:
    try:
        proc = subprocess.run(
            ["rustc", "-vV"],
            cwd=cwd,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    for line in proc.stdout.splitlines():
        if line.startswith("host:"):
            triple = line.split(":", 1)[1].strip()
            if triple:
                return triple
    return None


def _is_offline_cache_miss(stderr: str) -> bool:
    lower = stderr.lower()
    if "needs to be updated" in lower and "--locked" in lower:
        return False
    return (
        "--offline" in lower
        or "offline mode" in lower
        or "failed to download" in lower
        or "no matching package" in lower
        or "failed to select a version" in lower
    )


def load_cargo_metadata(repo_root: pathlib.Path) -> dict[str, Any]:
    """Load Cargo workspace metadata using --locked --all-features without
    downloading non-host platform dependencies.
    """
    manifest = repo_root / "Cargo.toml"
    base_cmd = [
        "cargo",
        "metadata",
        "--format-version",
        "1",
        "--locked",
        "--all-features",
        "--manifest-path",
        str(manifest),
    ]

    host_triple = _detect_host_triple(repo_root)
    if host_triple:
        cmd = [*base_cmd, "--filter-platform", host_triple, "--offline"]
        try:
            proc = subprocess.run(
                cmd, cwd=repo_root, capture_output=True, text=True, check=False
            )
        except OSError as exc:
            raise ImpactError(f"failed to invoke cargo metadata: {exc}") from exc

        if proc.returncode == 0:
            try:
                return json.loads(proc.stdout)
            except json.JSONDecodeError as exc:
                raise ImpactError(f"invalid JSON from cargo metadata: {exc}") from exc

        if not _is_offline_cache_miss(proc.stderr):
            detail = (proc.stderr or proc.stdout).strip().splitlines()
            msg = detail[-1] if detail else f"exit code {proc.returncode}"
            raise ImpactError(f"cargo metadata --locked --all-features failed: {msg}")

    # Cold Cargo cache fallback: --no-deps reads every workspace member's
    # Cargo.toml (including dev, build, feature, and cross-platform cfg deps)
    # with zero network access.
    cmd = [*base_cmd, "--no-deps"]
    try:
        proc = subprocess.run(
            cmd, cwd=repo_root, capture_output=True, text=True, check=False
        )
    except OSError as exc:
        raise ImpactError(f"failed to invoke cargo metadata --no-deps: {exc}") from exc

    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip().splitlines()
        msg = detail[-1] if detail else f"exit code {proc.returncode}"
        raise ImpactError(f"cargo metadata --locked --all-features --no-deps failed: {msg}")

    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ImpactError(f"invalid JSON from cargo metadata --no-deps: {exc}") from exc


def _to_workspace_rel(abs_or_rel: str, workspace_root: str) -> str | None:
    p = abs_or_rel.replace("\\", "/")
    ws = workspace_root.replace("\\", "/").rstrip("/")
    if p == ws:
        return ""
    if p.startswith(ws + "/"):
        return posixpath.normpath(p[len(ws) + 1 :])
    try:
        rel = pathlib.Path(abs_or_rel).resolve().relative_to(pathlib.Path(workspace_root).resolve())
        return rel.as_posix()
    except (ValueError, OSError):
        return None


class WorkspaceModel:
    """Validated Cargo workspace topology extracted from cargo metadata."""

    def __init__(self, metadata: dict[str, Any], repo_root: pathlib.Path) -> None:
        if not isinstance(metadata, dict):
            raise ImpactError("cargo metadata must be a JSON object")

        ws_root_raw = metadata.get("workspace_root")
        ws_members_raw = metadata.get("workspace_members")
        packages_raw = metadata.get("packages")
        if (
            not isinstance(ws_root_raw, str)
            or not ws_root_raw
            or not isinstance(ws_members_raw, list)
            or not ws_members_raw
            or not isinstance(packages_raw, list)
            or not packages_raw
        ):
            raise ImpactError("cargo metadata missing required workspace fields")

        self.workspace_root = ws_root_raw
        self.repo_root = repo_root
        ws_member_ids = set(ws_members_raw)
        id_to_pkg: dict[str, dict[str, Any]] = {}
        self.ws_packages: dict[str, dict[str, Any]] = {}
        self.pkg_dir: dict[str, str] = {}
        self.dir_to_pkg: dict[str, str] = {}
        self.all_package_names: list[str] = []

        # Map src_path -> list of (pkg_name, target_name, kinds)
        self.targets_by_src: dict[str, list[tuple[str, str, tuple[str, ...]]]] = (
            collections.defaultdict(list)
        )
        # Valid nextest binary IDs ("pkg::target") for integration test targets.
        self.test_binary_ids: set[str] = set()

        for pkg in packages_raw:
            if not isinstance(pkg, dict):
                raise ImpactError("invalid package entry in cargo metadata")
            pkg_id = pkg.get("id")
            pkg_name = pkg.get("name")
            if not isinstance(pkg_id, str) or not isinstance(pkg_name, str):
                raise ImpactError("package entry missing id or name")
            id_to_pkg[pkg_id] = pkg
            if pkg_id not in ws_member_ids:
                continue

            manifest_path = pkg.get("manifest_path")
            targets = pkg.get("targets")
            dependencies = pkg.get("dependencies")
            if (
                not isinstance(manifest_path, str)
                or not isinstance(targets, list)
                or not isinstance(dependencies, list)
            ):
                raise ImpactError(f"workspace package {pkg_name!r} missing required metadata fields")

            rel_manifest = _to_workspace_rel(manifest_path, ws_root_raw)
            if rel_manifest is None:
                raise ImpactError(
                    f"manifest path {manifest_path!r} is outside workspace root {ws_root_raw!r}"
                )
            pdir = posixpath.dirname(rel_manifest)
            self.ws_packages[pkg_name] = pkg
            self.pkg_dir[pkg_name] = pdir
            self.dir_to_pkg[pdir] = pkg_name

            for target in targets:
                if not isinstance(target, dict):
                    raise ImpactError(f"invalid target entry in package {pkg_name!r}")
                t_name = target.get("name")
                t_kinds = target.get("kind")
                t_src = target.get("src_path")
                if (
                    not isinstance(t_name, str)
                    or not isinstance(t_kinds, list)
                    or not isinstance(t_src, str)
                ):
                    raise ImpactError(f"target entry in {pkg_name!r} missing name/kind/src_path")
                rel_src = _to_workspace_rel(t_src, ws_root_raw)
                if rel_src is not None:
                    kinds_tuple = tuple(str(k) for k in t_kinds)
                    self.targets_by_src[rel_src].append((pkg_name, t_name, kinds_tuple))
                    if "test" in kinds_tuple:
                        self.test_binary_ids.add(f"{pkg_name}::{t_name}")

        if len(self.ws_packages) != len(ws_member_ids):
            raise ImpactError("cargo metadata workspace_members do not all resolve to packages")

        self.all_package_names = sorted(self.ws_packages)
        # Longest directory prefix first for accurate nested package ownership.
        self._sorted_dirs = sorted(self.dir_to_pkg.items(), key=lambda item: len(item[0]), reverse=True)

        # Build reverse dependency graph over workspace packages combining:
        # 1) Manifest dependencies (normal, dev, build, optional/feature, and
        #    ALL target/cfg platform dependencies across Linux/macOS/Windows).
        # 2) Resolved graph edges (when present, capturing indirect transitive
        #    edges through non-workspace or patched crates).
        self.reverse_deps: dict[str, set[str]] = {name: set() for name in self.all_package_names}
        self._build_reverse_deps(metadata, ws_member_ids, id_to_pkg)

    def _build_reverse_deps(
        self,
        metadata: dict[str, Any],
        ws_member_ids: set[str],
        id_to_pkg: dict[str, dict[str, Any]],
    ) -> None:
        ws_names = set(self.ws_packages)
        for pkg_name, pkg in self.ws_packages.items():
            for dep in pkg["dependencies"]:
                if not isinstance(dep, dict):
                    continue
                dep_ws_name: str | None = None
                dep_path = dep.get("path")
                if isinstance(dep_path, str):
                    rel_dep_dir = _to_workspace_rel(dep_path, self.workspace_root)
                    if rel_dep_dir is not None and rel_dep_dir in self.dir_to_pkg:
                        dep_ws_name = self.dir_to_pkg[rel_dep_dir]
                if dep_ws_name is None:
                    dep_name = dep.get("name")
                    if isinstance(dep_name, str) and dep_name in ws_names:
                        dep_ws_name = dep_name
                if dep_ws_name is not None and dep_ws_name != pkg_name:
                    self.reverse_deps[dep_ws_name].add(pkg_name)

        resolve = metadata.get("resolve")
        if isinstance(resolve, dict) and isinstance(resolve.get("nodes"), list):
            forward: dict[str, set[str]] = collections.defaultdict(set)
            for node in resolve["nodes"]:
                if not isinstance(node, dict) or not isinstance(node.get("id"), str):
                    continue
                nid = node["id"]
                for dep in node.get("deps", []):
                    if isinstance(dep, dict) and isinstance(dep.get("pkg"), str):
                        forward[nid].add(dep["pkg"])
                for dep_id in node.get("dependencies", []):
                    if isinstance(dep_id, str):
                        forward[nid].add(dep_id)

            for ws_id in ws_member_ids:
                owner_name = id_to_pkg[ws_id]["name"]
                seen: set[str] = {ws_id}
                queue: collections.deque[str] = collections.deque(forward.get(ws_id, ()))
                while queue:
                    cur = queue.popleft()
                    if cur in seen:
                        continue
                    seen.add(cur)
                    if cur in ws_member_ids:
                        dep_name = id_to_pkg[cur]["name"]
                        if dep_name != owner_name:
                            self.reverse_deps[dep_name].add(owner_name)
                    for nxt in forward.get(cur, ()):
                        if nxt not in seen:
                            queue.append(nxt)

    def owner_package(self, rel_path: str) -> str | None:
        for pdir, pkg_name in self._sorted_dirs:
            if pdir == "":
                return pkg_name
            if rel_path.startswith(pdir + "/"):
                return pkg_name
        return None

    def transitive_reverse_deps(self, seeds: Iterable[str]) -> set[str]:
        visited: set[str] = set()
        queue: collections.deque[str] = collections.deque()
        for seed in seeds:
            if seed in self.ws_packages and seed not in visited:
                visited.add(seed)
                queue.append(seed)
        while queue:
            cur = queue.popleft()
            for rev in self.reverse_deps.get(cur, ()):
                if rev not in visited:
                    visited.add(rev)
                    queue.append(rev)
        return visited

    def existing_packages(self, names: Iterable[str]) -> set[str]:
        return {name for name in names if name in self.ws_packages}

    def all_resource_packages(self) -> set[str]:
        return {name for name in self.all_package_names if name.startswith("ket-resource-")}

    def is_in_package_tests(self, rel_path: str, pkg_name: str) -> bool:
        pdir = self.pkg_dir[pkg_name]
        prefix = f"{pdir}/tests/" if pdir else "tests/"
        return rel_path.startswith(prefix)

    def isolated_test_target(self, rel_path: str) -> tuple[str, str] | None:
        """Return (pkg_name, target_name) iff rel_path is the sole Cargo
        integration test target with that src_path across the entire workspace.
        """
        entries = self.targets_by_src.get(rel_path)
        if not entries or len(entries) != 1:
            return None
        pkg_name, target_name, kinds = entries[0]
        if kinds != ("test",):
            return None
        return pkg_name, target_name


def _unescape_rust_string(body: str) -> str:
    return (
        body.replace("\\\\", "\\")
        .replace('\\"', '"')
        .replace("\\n", "\n")
        .replace("\\r", "\r")
        .replace("\\t", "\t")
    )


def _skip_block_comment(source: str, pos: int) -> int:
    n = len(source)
    depth = 1
    while pos < n and depth > 0:
        next_open = source.find("/*", pos)
        next_close = source.find("*/", pos)
        if next_close == -1:
            return n
        if next_open != -1 and next_open < next_close:
            depth += 1
            pos = next_open + 2
        else:
            depth -= 1
            pos = next_close + 2
    return pos


_DELIM_PATTERNS: dict[tuple[str, str], re.Pattern[str]] = {
    (o, c): re.compile(
        r"""
        (?P<line_comment>//[^\n]*)
        | (?P<block_open>/\*)
        | (?P<raw_str>(?:b|c)?r(?P<raw_hashes>\#*)"(?P<raw_body>.*?)"(?P=raw_hashes))
        | (?P<str>(?:b|c)?"(?:\\.|[^"\\])*")
        | (?P<char>b?'(?:\\(?:x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f_]+\}|.)|[^'\\])')
        | (?P<delim>["""
        + re.escape(o + c)
        + r"""])
        """,
        re.VERBOSE | re.DOTALL,
    )
    for o, c in (("[", "]"), ("(", ")"), ("{", "}"))
}


def _find_matching_source_delim(
    source: str, open_pos: int, open_ch: str, close_ch: str
) -> int | None:
    """Find the index of the matching closing delimiter in Rust source while
    skipping comments, char literals, and string/raw-string literals.
    """
    pat = _DELIM_PATTERNS[(open_ch, close_ch)]
    n = len(source)
    depth = 1
    pos = open_pos + 1
    while pos < n:
        match = pat.search(source, pos)
        if match is None:
            return None
        kind = match.lastgroup
        pos = match.end()
        if kind == "block_open":
            pos = _skip_block_comment(source, pos)
        elif kind == "delim":
            ch = match.group(0)
            if ch == open_ch:
                depth += 1
            else:
                depth -= 1
                if depth == 0:
                    return match.start()
    return None


def _prev_non_ws(source: str, idx: int) -> str:
    j = idx - 1
    while j >= 0 and source[j].isspace():
        j -= 1
    if j < 0:
        return ""
    if j >= 1 and source[j - 1 : j + 1] == "::":
        return "::"
    return source[j]


def _tokenize_rust(source: str) -> list[tuple[str, str]]:
    """Tokenize a Rust source slice while accurately skipping line comments,
    nested block comments, char literals, and lifetimes.
    """
    tokens: list[tuple[str, str]] = []
    pos = 0
    n = len(source)
    while pos < n:
        match = _RUST_TOKEN_RE.search(source, pos)
        if match is None:
            break
        kind = match.lastgroup
        pos = match.end()
        if kind == "line_comment" or kind == "char" or kind == "lifetime":
            continue
        if kind == "block_open":
            pos = _skip_block_comment(source, pos)
            continue
        if kind == "raw_str":
            tokens.append(("str", match.group("raw_body")))
        elif kind == "str":
            tokens.append(("str", _unescape_rust_string(match.group("str_body"))))
        elif kind == "path_sep":
            tokens.append(("punct", "::"))
        elif kind == "ident":
            tokens.append(("ident", match.group(0)))
        elif kind == "punct":
            tokens.append(("punct", match.group(0)))
    return tokens


def _find_matching_delim(
    tokens: list[tuple[str, str]], open_idx: int, open_ch: str, close_ch: str
) -> int | None:
    depth = 0
    for idx in range(open_idx, len(tokens)):
        if tokens[idx][0] == "punct":
            if tokens[idx][1] == open_ch:
                depth += 1
            elif tokens[idx][1] == close_ch:
                depth -= 1
                if depth == 0:
                    return idx
    return None


def _resolve_relative_path(base_dir: str, rel: str) -> str | None:
    rel_clean = rel.replace("\\", "/")
    if not rel_clean or rel_clean.startswith("/") or _DRIVE_RE.match(rel_clean):
        return None
    joined = posixpath.normpath(posixpath.join(base_dir, rel_clean))
    if joined == ".." or joined.startswith("../"):
        return None
    return joined


def _evaluate_include_expr(
    inner: list[tuple[str, str]], file_dir: str, pkg_dir: str | None
) -> tuple[str | None, bool]:
    """Evaluate an include!/include_str!/include_bytes! argument token slice.

    Returns (resolved_repo_path, is_dynamic_unresolvable).
    """
    if len(inner) == 1 and inner[0][0] == "str":
        return _resolve_relative_path(file_dir, inner[0][1]), False

    if (
        len(inner) >= 4
        and inner[0] == ("ident", "concat")
        and inner[1] == ("punct", "!")
        and inner[2] == ("punct", "(")
        and inner[-1] == ("punct", ")")
    ):
        args = inner[3:-1]
        parts: list[str] = []
        used_manifest_dir = False
        i = 0
        while i < len(args):
            tok = args[i]
            if tok == ("punct", ","):
                i += 1
                continue
            if tok[0] == "str":
                parts.append(tok[1])
                i += 1
                continue
            if (
                i + 4 < len(args)
                and args[i] == ("ident", "env")
                and args[i + 1] == ("punct", "!")
                and args[i + 2] == ("punct", "(")
                and args[i + 3][0] == "str"
                and args[i + 4] == ("punct", ")")
            ):
                env_name = args[i + 3][1]
                if env_name == "CARGO_MANIFEST_DIR" and pkg_dir is not None:
                    parts.append(pkg_dir)
                    used_manifest_dir = True
                    i += 5
                    continue
                if env_name == "OUT_DIR":
                    return None, False
                return None, True
            return None, True

        combined = "".join(parts).replace("\\", "/")
        if used_manifest_dir:
            norm = posixpath.normpath(combined)
            if norm.startswith("../") or norm == "..":
                return None, True
            return norm, False
        return _resolve_relative_path(file_dir, combined), False

    return None, True


class RustReferenceIndex:
    """Workspace-wide static Rust reference index for isolation proofs and
    automatic discovery of cross-file include!/#[path]/mod edges.
    """

    def __init__(
        self,
        workspace: WorkspaceModel,
        *,
        target_needles: Iterable[str] | None = None,
    ) -> None:
        self.workspace = workspace
        self._target_needles: tuple[str, ...] = (
            tuple(sorted(set(target_needles))) if target_needles is not None else ()
        )
        self._filter_by_needles = target_needles is not None
        # target_path -> set of referencing .rs paths
        self.referenced_by: dict[str, set[str]] = collections.defaultdict(set)
        # (pkg_name, mod_ident) -> set of .rs paths inside that package's tests/ declaring `mod <ident>;`
        self.pkg_test_mod_decls: dict[tuple[str, str], set[str]] = collections.defaultdict(set)
        # packages containing an unresolvable #[path = ...] attribute
        self.unresolvable_path_pkgs: set[str | None] = set()
        # file -> list of raw dynamic include token strings
        self.dynamic_includes: dict[str, list[str]] = collections.defaultdict(list)
        # file -> set of path-like string literals (for runtime fs::read reference checks)
        self.path_literals: dict[str, set[str]] = collections.defaultdict(set)
        self._scan_workspace()

    def _scan_workspace(self) -> None:
        root = self.workspace.repo_root
        rs_files: list[tuple[str, pathlib.Path]] = []
        seen_paths: set[str] = set()

        scan_roots: list[pathlib.Path] = []
        for pdir in self.workspace.dir_to_pkg:
            candidate = root / pdir if pdir else root
            if candidate.is_dir():
                scan_roots.append(candidate)
        for top in ("crates", "plugins"):
            top_dir = root / top
            if top_dir.is_dir():
                scan_roots.append(top_dir)

        for base in scan_roots:
            for dirpath, dirnames, filenames in os.walk(base):
                dirnames[:] = [
                    d for d in dirnames if d not in (".git", "target", "node_modules", ".lake")
                ]
                for fname in filenames:
                    if not fname.endswith(".rs"):
                        continue
                    full = pathlib.Path(dirpath) / fname
                    try:
                        rel = full.relative_to(root).as_posix()
                    except ValueError:
                        continue
                    if rel not in seen_paths:
                        seen_paths.add(rel)
                        rs_files.append((rel, full))

        for rel_path, full_path in rs_files:
            self._scan_file(rel_path, full_path)

    def _scan_file(self, rel_path: str, full_path: pathlib.Path) -> None:
        try:
            text = full_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return

        has_syntax = (
            ("include" in text or "path" in text or "cfg_attr" in text or "mod" in text)
            and _RUST_PREFILTER_RE.search(text) is not None
        )
        has_literal_needle = (
            any(needle in text for needle in self._target_needles)
            if self._filter_by_needles
            else (".rs" in text or "tests/" in text)
        )
        if not has_syntax and not has_literal_needle:
            return

        owner_pkg = self.workspace.owner_package(rel_path)
        pkg_dir = self.workspace.pkg_dir.get(owner_pkg) if owner_pkg is not None else None
        in_pkg_tests = owner_pkg is not None and self.workspace.is_in_package_tests(
            rel_path, owner_pkg
        )
        file_dir = posixpath.dirname(rel_path)
        file_stem = posixpath.splitext(posixpath.basename(rel_path))[0]

        self._scan_source_block(
            text,
            rel_path,
            owner_pkg,
            pkg_dir,
            in_pkg_tests,
            file_dir,
            file_stem,
            [],
        )

    def _scan_source_block(
        self,
        text: str,
        rel_path: str,
        owner_pkg: str | None,
        pkg_dir: str | None,
        in_pkg_tests: bool,
        file_dir: str,
        file_stem: str,
        inline_mods: list[str],
    ) -> None:
        pending_path_attr: str | None = None
        pending_unresolvable_path = False
        pending_attr_end = -1

        pos = 0
        n = len(text)
        while pos < n:
            match = _RUST_FAST_SCAN_RE.search(text, pos)
            if match is None:
                break
            kind = match.lastgroup
            start = match.start()
            pos = match.end()

            if kind == "line_comment" or kind == "char":
                continue

            if kind == "block_open":
                pos = _skip_block_comment(text, pos)
                continue

            if kind == "raw_str":
                val = match.group("raw_body")
                if ".rs" in val or "tests/" in val:
                    self.path_literals[rel_path].add(val.replace("\\", "/"))
                continue

            if kind == "str":
                val = match.group("str_body")
                if ".rs" in val or "tests/" in val:
                    self.path_literals[rel_path].add(_unescape_rust_string(val).replace("\\", "/"))
                continue

            if kind == "attr":
                open_pos = text.find("[", start)
                if open_pos == -1:
                    continue
                end_pos = _find_matching_source_delim(text, open_pos, "[", "]")
                if end_pos is None:
                    continue
                pos = end_pos + 1
                attr_slice = text[open_pos + 1 : end_pos]
                if "path" in attr_slice:
                    inner = _tokenize_rust(attr_slice)
                    self._handle_attribute(inner, rel_path, file_dir, owner_pkg)
                    attr_path, attr_unres = self._extract_path_attr(inner, file_dir)
                    if attr_path is not None:
                        pending_path_attr = attr_path
                        pending_attr_end = pos
                    if attr_unres:
                        pending_unresolvable_path = True
                        pending_attr_end = pos
                continue

            if kind == "include":
                if _prev_non_ws(text, start) == ".":
                    continue
                open_pos = pos - 1
                open_ch = text[open_pos]
                close_ch = {"(": ")", "[": "]", "{": "}"}[open_ch]
                end_pos = _find_matching_source_delim(text, open_pos, open_ch, close_ch)
                if end_pos is None:
                    continue
                pos = end_pos + 1
                inner = _tokenize_rust(text[open_pos + 1 : end_pos])
                resolved, is_dynamic = _evaluate_include_expr(inner, file_dir, pkg_dir)
                if resolved is not None:
                    self.referenced_by[resolved].add(rel_path)
                elif is_dynamic:
                    raw_expr = " ".join(v for _, v in inner)
                    self.dynamic_includes[rel_path].append(raw_expr)
                continue

            if kind == "mod":
                prev = _prev_non_ws(text, start)
                if prev in ("::", "."):
                    continue
                applies = False
                if pending_path_attr is not None or pending_unresolvable_path:
                    between = _tokenize_rust(text[pending_attr_end:start])
                    applies = self._is_item_prefix(between)
                lookahead = _tokenize_rust(text[pos : min(n, pos + 256)])
                if len(lookahead) >= 2 and lookahead[0][0] == "ident":
                    mod_name = lookahead[0][1]
                    after = lookahead[1]
                    if after == ("punct", ";"):
                        if applies and pending_path_attr is not None:
                            self.referenced_by[pending_path_attr].add(rel_path)
                        elif not (applies and pending_unresolvable_path):
                            self._record_mod_targets(
                                rel_path,
                                file_dir,
                                file_stem,
                                mod_name,
                                inline_mods,
                            )
                        if in_pkg_tests and owner_pkg is not None:
                            self.pkg_test_mod_decls[(owner_pkg, mod_name)].add(rel_path)
                    elif after == ("punct", "{"):
                        brace_idx = text.find("{", pos)
                        if brace_idx != -1:
                            end_brace = _find_matching_source_delim(text, brace_idx, "{", "}")
                            if end_brace is not None:
                                self._scan_source_block(
                                    text[brace_idx + 1 : end_brace],
                                    rel_path,
                                    owner_pkg,
                                    pkg_dir,
                                    in_pkg_tests,
                                    file_dir,
                                    file_stem,
                                    [*inline_mods, mod_name],
                                )
                                pos = end_brace + 1
                pending_path_attr = None
                pending_unresolvable_path = False
                pending_attr_end = -1
                continue

    @staticmethod
    def _is_item_prefix(tokens: list[tuple[str, str]]) -> bool:
        i = 0
        n = len(tokens)
        while i < n:
            if tokens[i] == ("punct", "#"):
                b = i + 1
                if b < n and tokens[b] == ("punct", "!"):
                    b += 1
                if b < n and tokens[b] == ("punct", "["):
                    end = _find_matching_delim(tokens, b, "[", "]")
                    if end is None:
                        return False
                    i = end + 1
                    continue
                return False
            if tokens[i] == ("ident", "pub"):
                i += 1
                if i < n and tokens[i] == ("punct", "("):
                    end = _find_matching_delim(tokens, i, "(", ")")
                    if end is None:
                        return False
                    i = end + 1
                continue
            return False
        return True

    def _extract_path_attr(
        self, inner: list[tuple[str, str]], file_dir: str
    ) -> tuple[str | None, bool]:
        if len(inner) >= 3 and inner[0] == ("ident", "path") and inner[1] == ("punct", "="):
            if len(inner) == 3 and inner[2][0] == "str":
                resolved = _resolve_relative_path(file_dir, inner[2][1])
                return (resolved, resolved is None)
            return None, True

        # Check cfg_attr(..., path = "...")
        if (
            len(inner) >= 5
            and inner[0] == ("ident", "cfg_attr")
            and inner[1] == ("punct", "(")
            and inner[-1] == ("punct", ")")
        ):
            sub = inner[2:-1]
            for j in range(len(sub) - 2):
                if sub[j] == ("ident", "path") and sub[j + 1] == ("punct", "="):
                    if sub[j + 2][0] == "str":
                        resolved = _resolve_relative_path(file_dir, sub[j + 2][1])
                        return (resolved, resolved is None)
                    return None, True
        return None, False

    def _handle_attribute(
        self,
        inner: list[tuple[str, str]],
        rel_path: str,
        file_dir: str,
        owner_pkg: str | None,
    ) -> None:
        resolved, unresolvable = self._extract_path_attr(inner, file_dir)
        if resolved is not None:
            self.referenced_by[resolved].add(rel_path)
        if unresolvable:
            self.unresolvable_path_pkgs.add(owner_pkg)

    def _record_mod_targets(
        self,
        rel_path: str,
        file_dir: str,
        file_stem: str,
        mod_name: str,
        inline_mods: list[str],
    ) -> None:
        search_bases: list[str] = []
        base = file_dir
        if inline_mods:
            search_bases.append(posixpath.join(base, *inline_mods))
            if file_stem not in ("lib", "main", "mod"):
                search_bases.append(posixpath.join(base, file_stem, *inline_mods))
        else:
            search_bases.append(base)
            if file_stem not in ("lib", "main", "mod"):
                search_bases.append(posixpath.join(base, file_stem))

        for sb in search_bases:
            for suffix in (f"{mod_name}.rs", f"{mod_name}/mod.rs"):
                resolved = _resolve_relative_path(sb, suffix)
                if resolved is not None:
                    self.referenced_by[resolved].add(rel_path)

    def external_referrers(self, target_path: str) -> set[str]:
        """Return all .rs files (other than target_path) with a direct static
        include!/#[path]/mod reference to target_path.
        """
        return {ref for ref in self.referenced_by.get(target_path, ()) if ref != target_path}

    def prove_test_file_isolated(self, rel_path: str, pkg_name: str) -> tuple[bool, str]:
        """Prove that rel_path is not referenced by any other file in the workspace."""
        full_path = self.workspace.repo_root / rel_path
        if not full_path.is_file():
            return False, f"{rel_path} does not exist as a regular file on disk"
        try:
            full_path.resolve().relative_to(self.workspace.repo_root.resolve())
        except (ValueError, OSError):
            return False, f"{rel_path} resolves outside repository root"

        # 1. Direct #[path = ...], include*!, or resolved `mod` reference from any other file.
        direct_refs = sorted(self.external_referrers(rel_path))
        if direct_refs:
            return False, f"{rel_path} is referenced by {', '.join(direct_refs)}"

        # 2. Unresolvable #[path = ...] anywhere in the same package -> fail closed.
        if pkg_name in self.unresolvable_path_pkgs:
            return False, f"package {pkg_name} contains unresolvable #[path] attribute"

        # 3. Any other file in the same package declaring `mod <stem>;` (or
        #    `mod <parent>;` for tests/<dir>/main.rs).
        basename = posixpath.basename(rel_path)
        stem = posixpath.splitext(basename)[0]
        candidate_mod_names = {stem}
        if basename in ("main.rs", "mod.rs"):
            parent_name = posixpath.basename(posixpath.dirname(rel_path))
            if parent_name and parent_name != "tests":
                candidate_mod_names.add(parent_name)

        for mod_name in sorted(candidate_mod_names):
            declarers = sorted(
                r for r in self.pkg_test_mod_decls.get((pkg_name, mod_name), ()) if r != rel_path
            )
            if declarers:
                return (
                    False,
                    f"{rel_path} matches `mod {mod_name};` declared in {', '.join(declarers)}",
                )

        # 4. Dynamic include*! inside the same package's tests/ mentioning the
        #    file/stem or using unresolvable paths inside tests/.
        for other_file, exprs in self.dynamic_includes.items():
            if other_file == rel_path:
                continue
            other_pkg = self.workspace.owner_package(other_file)
            in_same_tests = other_pkg == pkg_name and self.workspace.is_in_package_tests(
                other_file, pkg_name
            )
            for expr in exprs:
                if basename in expr or (in_same_tests and "CARGO_MANIFEST_DIR" in expr):
                    return (
                        False,
                        f"{rel_path} may be referenced by dynamic include in {other_file}",
                    )

        # 5. Runtime string literal referencing rel_path (or pkg-relative tests/<subpath>)
        #    in another Rust file.
        pdir = self.workspace.pkg_dir[pkg_name]
        pkg_rel = rel_path[len(pdir) + 1 :] if pdir and rel_path.startswith(pdir + "/") else rel_path
        for other_file, literals in self.path_literals.items():
            if other_file == rel_path:
                continue
            other_pkg = self.workspace.owner_package(other_file)
            for lit in literals:
                if rel_path in lit:
                    return (
                        False,
                        f"{rel_path} path literal referenced by {other_file}",
                    )
                if other_pkg == pkg_name and pkg_rel.startswith("tests/") and (
                    lit == pkg_rel or lit.endswith("/" + pkg_rel)
                ):
                    return (
                        False,
                        f"{rel_path} relative test path referenced by {other_file}",
                    )

        # 6. Non-Rust repo scripts referencing the exact repo-relative path.
        script_ref = _find_non_rust_path_reference(self.workspace.repo_root, rel_path)
        if script_ref is not None:
            return False, f"{rel_path} referenced by script {script_ref}"

        return True, "verified no external references"


def _find_non_rust_path_reference(repo_root: pathlib.Path, target_rel: str) -> str | None:
    for top in NON_RUST_REF_SCAN_ROOTS:
        base = repo_root / top
        if not base.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "dist", "target")]
            for fname in filenames:
                ext = posixpath.splitext(fname)[1].lower()
                if ext not in NON_RUST_REF_EXTENSIONS:
                    continue
                full = pathlib.Path(dirpath) / fname
                try:
                    content = full.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                if target_rel in content:
                    try:
                        return full.relative_to(repo_root).as_posix()
                    except ValueError:
                        return str(full)
    return None


def _is_verified_doc_path(rel_path: str) -> tuple[bool, str | None]:
    if rel_path == ".gitignore":
        return True, f"{rel_path}: verified root gitignore (docs-only path)"
    if "/" not in rel_path and rel_path.lower().endswith(".md"):
        return True, f"{rel_path}: verified top-level documentation"
    if rel_path.startswith("docs/"):
        if rel_path.startswith("docs/change-sets/vectors/"):
            return False, None
        if rel_path == "docs/self-hosting-ket-server.md":
            return False, None
        ext = posixpath.splitext(rel_path)[1].lower()
        if ext in VERIFIED_DOC_EXTENSIONS:
            return True, f"{rel_path}: verified documentation under docs/"
        return False, None
    if rel_path.startswith("site/"):
        ext = posixpath.splitext(rel_path)[1].lower()
        if ext in VERIFIED_SITE_EXTENSIONS:
            return True, f"{rel_path}: verified static site asset under site/"
        return False, None
    return False, None


def _check_full_trigger(rel_path: str) -> str | None:
    if rel_path in FULL_EXACT_PATHS:
        return f"{rel_path}: {FULL_EXACT_PATHS[rel_path]}"
    basename = posixpath.basename(rel_path)
    if basename in ("Cargo.toml", "Cargo.lock"):
        return f"{rel_path}: Cargo manifest or lockfile change requires full verification"
    if basename == "build.rs":
        return f"{rel_path}: Cargo build script change requires full verification"
    if basename == ".gitattributes":
        return f"{rel_path}: git attributes change requires full verification"
    for prefix, reason in FULL_PREFIXES:
        if rel_path.startswith(prefix):
            return f"{rel_path}: {reason}"
    return None


def _expand_package_with_dynamic_consumers(
    pkg_name: str,
    workspace: WorkspaceModel,
    reasons: list[str],
    source_path: str,
) -> set[str]:
    affected = workspace.transitive_reverse_deps([pkg_name])
    if len(affected) > 1:
        revs = sorted(affected - {pkg_name})
        reasons.append(
            f"{source_path}: package {pkg_name} impacts transitive reverse deps {', '.join(revs)}"
        )
    else:
        reasons.append(f"{source_path}: impacts package {pkg_name}")

    # Standalone language workers (plugins/languages/*) are spawned dynamically at runtime.
    lang_workers = sorted(p for p in affected if p.startswith("ket-lang-"))
    if lang_workers:
        consumers = workspace.existing_packages(LANGUAGE_WORKER_CONSUMERS)
        added = sorted(consumers - affected)
        affected |= consumers
        if added:
            reasons.append(
                f"{source_path}: runtime language worker(s) {', '.join(lang_workers)} "
                f"add dynamic consumers {', '.join(added)}"
            )

    # Standalone resource plugins (plugins/resources/*) are exercised dynamically by resource suites.
    res_plugins = sorted(p for p in affected if p.startswith("ket-resource-"))
    if res_plugins:
        consumers = workspace.existing_packages(RESOURCE_BUNDLE_CONSUMERS)
        added = sorted(consumers - affected)
        affected |= consumers
        if added:
            reasons.append(
                f"{source_path}: runtime resource plugin(s) {', '.join(res_plugins)} "
                f"add dynamic consumers {', '.join(added)}"
            )

    return affected


def _apply_static_referrers(
    rel_path: str,
    ref_index: RustReferenceIndex,
    workspace: WorkspaceModel,
    affected: set[str],
    reasons: list[str],
) -> None:
    referrers = sorted(ref_index.external_referrers(rel_path))
    for ref_file in referrers:
        ref_pkg = workspace.owner_package(ref_file)
        if ref_pkg is None:
            continue
        if workspace.is_in_package_tests(ref_file, ref_pkg):
            if ref_pkg not in affected:
                affected.add(ref_pkg)
                reasons.append(f"{rel_path}: statically referenced by test {ref_file} ({ref_pkg})")
        else:
            extra = _expand_package_with_dynamic_consumers(ref_pkg, workspace, reasons, rel_path)
            if extra - affected:
                reasons.append(
                    f"{rel_path}: statically referenced by {ref_file} ({ref_pkg})"
                )
            affected |= extra


def _finalize_result(
    category: str,
    packages: Iterable[str],
    binaries: Iterable[str],
    reasons: list[str],
    workspace: WorkspaceModel | None,
) -> dict[str, Any]:
    """Validate output invariants and fail closed to full verification on any violation."""
    dedup_reasons = list(dict.fromkeys(r for r in reasons if r))
    if not dedup_reasons:
        dedup_reasons = ["no reasons recorded; failing closed to full verification"]
        category = "full"

    pkg_list = sorted(set(packages))
    bin_list = sorted(set(binaries))

    if category not in VALID_CATEGORIES:
        return {
            "category": "full",
            "packages": workspace.all_package_names if workspace else [],
            "binaries": [],
            "reasons": [*dedup_reasons, f"invalid category {category!r}; failing closed"],
        }

    if category == "docs":
        if pkg_list or bin_list:
            return {
                "category": "full",
                "packages": workspace.all_package_names if workspace else [],
                "binaries": [],
                "reasons": [
                    *dedup_reasons,
                    "docs category produced non-empty packages/binaries; failing closed",
                ],
            }
        return {"category": "docs", "packages": [], "binaries": [], "reasons": dedup_reasons}

    if category == "isolated":
        valid_bins = (
            bool(bin_list)
            and workspace is not None
            and all(b in workspace.test_binary_ids for b in bin_list)
        )
        expected_pkgs = sorted({b.split("::", 1)[0] for b in bin_list}) if valid_bins else []
        if not valid_bins or pkg_list != expected_pkgs:
            return {
                "category": "full",
                "packages": workspace.all_package_names if workspace else [],
                "binaries": [],
                "reasons": [
                    *dedup_reasons,
                    "isolated selection failed validation; failing closed to full verification",
                ],
            }
        return {
            "category": "isolated",
            "packages": pkg_list,
            "binaries": bin_list,
            "reasons": dedup_reasons,
        }

    if category == "packages":
        if (
            not pkg_list
            or bin_list
            or workspace is None
            or not set(pkg_list).issubset(workspace.ws_packages)
        ):
            return {
                "category": "full",
                "packages": workspace.all_package_names if workspace else [],
                "binaries": [],
                "reasons": [
                    *dedup_reasons,
                    "package selection empty or invalid; failing closed to full verification",
                ],
            }
        return {
            "category": "packages",
            "packages": pkg_list,
            "binaries": [],
            "reasons": dedup_reasons,
        }

    # category == "full"
    return {
        "category": "full",
        "packages": workspace.all_package_names if workspace else [],
        "binaries": [],
        "reasons": dedup_reasons,
    }


def analyze(
    paths: list[str],
    *,
    repo_root: str | pathlib.Path | None = None,
    metadata: dict[str, Any] | None = None,
    _ref_index: RustReferenceIndex | None = None,
) -> dict[str, Any]:
    """Classify changed repository paths into verification impact.

    Args:
        paths: Repository-relative changed file paths.
        repo_root: Optional repository root path (defaults to repo containing .github/).
        metadata: Optional pre-loaded `cargo metadata --format-version 1` dict.

    Returns:
        dict with keys:
            - category: 'full' | 'docs' | 'isolated' | 'packages'
            - packages: sorted list of Cargo package names
            - binaries: sorted list of nextest binary IDs ('pkg::target') for
              'isolated', empty list otherwise
            - reasons: list of human-readable reason strings
    """
    root = pathlib.Path(repo_root).resolve() if repo_root is not None else _default_repo_root()
    workspace: WorkspaceModel | None = None

    try:
        raw_metadata = metadata if metadata is not None else load_cargo_metadata(root)
        workspace = WorkspaceModel(raw_metadata, root)
    except Exception as exc:  # noqa: BLE001 - fail closed on any metadata error
        return _finalize_result(
            "full",
            [],
            [],
            [f"cargo metadata unavailable or invalid (failing closed): {exc}"],
            None,
        )

    try:
        if not isinstance(paths, (list, tuple, set)):
            raise ImpactError(f"paths must be a list of strings, got {type(paths).__name__}")
        if not paths:
            return _finalize_result(
                "full",
                workspace.all_package_names,
                [],
                ["no changed paths provided; failing closed to full verification"],
                workspace,
            )

        normalized_paths = sorted({_normalize_repo_path(p) for p in paths})
    except Exception as exc:  # noqa: BLE001 - fail closed on invalid inputs
        return _finalize_result(
            "full",
            workspace.all_package_names,
            [],
            [f"invalid path input (failing closed): {exc}"],
            workspace,
        )

    try:
        return _analyze_normalized(normalized_paths, workspace, prebuilt_ref_index=_ref_index)
    except Exception as exc:  # noqa: BLE001 - fail closed on unexpected planner error
        return _finalize_result(
            "full",
            workspace.all_package_names,
            [],
            [f"impact analysis internal error (failing closed): {exc}"],
            workspace,
        )


def _analyze_normalized(
    normalized_paths: list[str],
    workspace: WorkspaceModel,
    *,
    prebuilt_ref_index: RustReferenceIndex | None = None,
) -> dict[str, Any]:
    full_reasons: list[str] = []
    doc_reasons: list[str] = []
    package_reasons: list[str] = []
    isolated_reasons: list[str] = []

    affected_packages: set[str] = set()
    isolated_packages: set[str] = set()
    isolated_binaries: set[str] = set()
    has_package_impact = False

    # First pass: detect immediate full-suite escalations before scanning workspace files.
    non_doc_paths: list[str] = []
    for rel_path in normalized_paths:
        full_reason = _check_full_trigger(rel_path)
        if full_reason is not None:
            full_reasons.append(full_reason)
            continue

        is_doc, doc_reason = _is_verified_doc_path(rel_path)
        if is_doc and doc_reason is not None:
            doc_reasons.append(doc_reason)
            continue

        non_doc_paths.append(rel_path)

    if full_reasons:
        return _finalize_result("full", workspace.all_package_names, [], full_reasons, workspace)

    if not non_doc_paths:
        return _finalize_result("docs", [], [], doc_reasons, workspace)

    # Lazily build workspace Rust static reference index only when needed.
    ref_index: RustReferenceIndex | None = prebuilt_ref_index
    target_needles = tuple(sorted({posixpath.basename(p) for p in non_doc_paths}))
    nextest_excluded_bins: set[str] | None = None

    def get_ref_index() -> RustReferenceIndex:
        nonlocal ref_index
        if ref_index is None:
            ref_index = RustReferenceIndex(workspace, target_needles=target_needles)
        return ref_index

    def get_nextest_excluded_bins() -> set[str]:
        nonlocal nextest_excluded_bins
        if nextest_excluded_bins is None:
            nextest_excluded_bins = _load_nextest_ci_excluded_binaries(workspace.repo_root)
        return nextest_excluded_bins

    for rel_path in non_doc_paths:
        # 1. Shared language worker helper files outside package directories.
        if rel_path in SHARED_LANGUAGE_HELPERS:
            has_package_impact = True
            owners = workspace.existing_packages(SHARED_LANGUAGE_HELPERS[rel_path])
            if not owners:
                full_reasons.append(
                    f"{rel_path}: expected language worker packages missing from workspace"
                )
                continue
            package_reasons.append(
                f"{rel_path}: shared language helper included by {', '.join(sorted(owners))}"
            )
            for pkg in sorted(owners):
                affected_packages |= _expand_package_with_dynamic_consumers(
                    pkg, workspace, package_reasons, rel_path
                )
            _apply_static_referrers(
                rel_path, get_ref_index(), workspace, affected_packages, package_reasons
            )
            continue

        # 2. Shared resource plugin helper files outside package directories.
        if rel_path in SHARED_RESOURCE_HELPERS:
            has_package_impact = True
            owners = workspace.existing_packages(SHARED_RESOURCE_HELPERS[rel_path])
            if not owners:
                full_reasons.append(
                    f"{rel_path}: expected resource plugin packages missing from workspace"
                )
                continue
            package_reasons.append(
                f"{rel_path}: shared resource helper included by {', '.join(sorted(owners))}"
            )
            for pkg in sorted(owners):
                affected_packages |= _expand_package_with_dynamic_consumers(
                    pkg, workspace, package_reasons, rel_path
                )
            _apply_static_referrers(
                rel_path, get_ref_index(), workspace, affected_packages, package_reasons
            )
            continue

        # 3. Resource bundle example binaries run by plugins/resources/check.sh.
        if rel_path in RESOURCE_BUNDLE_EXAMPLE_FILES:
            has_package_impact = True
            owner = RESOURCE_BUNDLE_EXAMPLE_FILES[rel_path]
            pkgs = (
                workspace.existing_packages([owner])
                | workspace.all_resource_packages()
                | workspace.existing_packages(RESOURCE_BUNDLE_CONSUMERS)
            )
            if not pkgs:
                full_reasons.append(f"{rel_path}: resource bundle packages missing from workspace")
                continue
            affected_packages |= pkgs
            package_reasons.append(
                f"{rel_path}: resource bundle example impacts all resource plugins and consumers"
            )
            continue

        # 4. Explicit file-level dynamic dependencies.
        if rel_path in EXPLICIT_DYNAMIC_FILE_DEPS:
            has_package_impact = True
            raw_pkgs, desc = EXPLICIT_DYNAMIC_FILE_DEPS[rel_path]
            pkgs = workspace.existing_packages(raw_pkgs)
            if not pkgs:
                full_reasons.append(
                    f"{rel_path}: mapped dynamic dependency packages missing from workspace"
                )
                continue
            affected_packages |= pkgs
            package_reasons.append(f"{rel_path}: {desc} -> {', '.join(sorted(pkgs))}")
            _apply_static_referrers(
                rel_path, get_ref_index(), workspace, affected_packages, package_reasons
            )
            continue

        # 5. Explicit prefix-level dynamic dependencies.
        matched_prefix = False
        for prefix, raw_pkgs, desc in EXPLICIT_DYNAMIC_PREFIX_DEPS:
            if rel_path.startswith(prefix):
                matched_prefix = True
                has_package_impact = True
                pkgs = workspace.existing_packages(raw_pkgs)
                if not pkgs:
                    full_reasons.append(
                        f"{rel_path}: mapped dynamic prefix packages missing from workspace"
                    )
                else:
                    affected_packages |= pkgs
                    package_reasons.append(f"{rel_path}: {desc} -> {', '.join(sorted(pkgs))}")
                    _apply_static_referrers(
                        rel_path, get_ref_index(), workspace, affected_packages, package_reasons
                    )
                break
        if matched_prefix:
            continue

        # 6. Cargo workspace package ownership.
        owner_pkg = workspace.owner_package(rel_path)
        if owner_pkg is None:
            full_reasons.append(
                f"{rel_path}: unknown or unowned file; failing closed to full verification"
            )
            continue

        # 7. Integration test files inside a package's tests/ directory.
        if workspace.is_in_package_tests(rel_path, owner_pkg):
            target_match = workspace.isolated_test_target(rel_path)
            idx = get_ref_index()
            if target_match is not None:
                pkg_name, target_name = target_match
                if target_name in get_nextest_excluded_bins():
                    has_package_impact = True
                    affected_packages.add(pkg_name)
                    package_reasons.append(
                        f"{rel_path}: {pkg_name}::{target_name} is excluded by "
                        f".config/nextest.toml [profile.ci]; widening to package {pkg_name}"
                    )
                    _apply_static_referrers(
                        rel_path, idx, workspace, affected_packages, package_reasons
                    )
                    continue
                is_isolated, proof_detail = idx.prove_test_file_isolated(rel_path, pkg_name)
                if is_isolated:
                    binary_id = f"{pkg_name}::{target_name}"
                    isolated_packages.add(pkg_name)
                    isolated_binaries.add(binary_id)
                    isolated_reasons.append(
                        f"{rel_path}: proven isolated integration test {binary_id} ({proof_detail})"
                    )
                    continue
                # Failed isolation proof -> widen conservatively to package level
                # (plus any static referrers discovered across packages).
                has_package_impact = True
                affected_packages.add(pkg_name)
                package_reasons.append(
                    f"{rel_path}: cannot prove isolation ({proof_detail}); "
                    f"widening to package {pkg_name}"
                )
                _apply_static_referrers(
                    rel_path, idx, workspace, affected_packages, package_reasons
                )
                continue

            # Non-target file under tests/ (shared test submodule, helper, or fixture).
            has_package_impact = True
            affected_packages.add(owner_pkg)
            package_reasons.append(
                f"{rel_path}: non-isolated test helper/submodule under {owner_pkg}/tests; "
                f"selecting package {owner_pkg}"
            )
            _apply_static_referrers(rel_path, idx, workspace, affected_packages, package_reasons)
            if owner_pkg.startswith("ket-lang-"):
                affected_packages |= workspace.existing_packages(LANGUAGE_WORKER_CONSUMERS)
            elif owner_pkg.startswith("ket-resource-"):
                affected_packages |= workspace.existing_packages(RESOURCE_BUNDLE_CONSUMERS)
            continue

        # 8. Regular package source/asset file: transitive reverse Cargo deps + dynamic consumers.
        has_package_impact = True
        affected_packages |= _expand_package_with_dynamic_consumers(
            owner_pkg, workspace, package_reasons, rel_path
        )
        _apply_static_referrers(
            rel_path, get_ref_index(), workspace, affected_packages, package_reasons
        )

    if full_reasons:
        return _finalize_result("full", workspace.all_package_names, [], full_reasons, workspace)

    if has_package_impact:
        combined_packages = affected_packages | isolated_packages
        combined_reasons = [*package_reasons, *isolated_reasons, *doc_reasons]
        return _finalize_result("packages", combined_packages, [], combined_reasons, workspace)

    if isolated_binaries:
        if len(normalized_paths) == 1 and len(isolated_binaries) == 1:
            return _finalize_result(
                "isolated", isolated_packages, isolated_binaries, isolated_reasons, workspace
            )
        combined_reasons = [
            *isolated_reasons,
            *doc_reasons,
            "multiple changed paths present; widening isolated test selection to package level",
        ]
        return _finalize_result("packages", isolated_packages, [], combined_reasons, workspace)

    return _finalize_result(
        "full",
        workspace.all_package_names,
        [],
        ["unexpected empty impact selection; failing closed to full verification"],
        workspace,
    )


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    result = analyze(args)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
