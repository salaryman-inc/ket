"""Isolated runner for #388 change-set signing savings benchmark.

Runs `ket bench --suite change-set-signing` inside a disposable temporary workspace with
an isolated KET_HOME (never touching user data), validates outputs against the frozen #377
v1 contract, and renders deterministic Markdown + JSON reports.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from report import render_markdown, validate_and_evaluate


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run isolated #388 change-set signing benchmark")
    parser.add_argument("--ket-bin", type=Path, default=Path("target/release/ket"), help="Path to ket binary")
    parser.add_argument("--out", type=Path, required=True, help="Output directory for bench.json, report.md, eval.json")
    parser.add_argument("--patch-counts", default="1,5,10,20,100", help="Comma-separated patch counts per landing")
    parser.add_argument("--landings", type=int, default=5, help="Landings per patch-count case")
    parser.add_argument("--workflow-rounds", type=int, default=3, help="Rounds per agent workflow")
    parser.add_argument("--ci-fixture", action="store_true", help="Run fast deterministic smoke settings")
    parser.add_argument("--skip-modes", action="store_true", help="Skip standalone/foreground-mcp/service probes")
    parser.add_argument("--dogfood-store", type=Path, help="Optional opt-in read-only .ket directory for anonymous distributions")
    parser.add_argument("--tmp-dir", type=Path, help="Base temp directory (defaults to TMPDIR or /var/tmp)")
    parser.add_argument("--require-release-pinned", action="store_true", help="Fail if ket binary was built with debug_assertions")
    parser.add_argument("--fail-on-ceiling", action="store_true", help="Fail on successor budget ceiling breach")
    args = parser.parse_args(argv)

    ket_bin = args.ket_bin.resolve()
    if not ket_bin.is_file():
        sys.stderr.write(f"ket binary not found: {ket_bin}\n")
        return 2

    out_dir = args.out.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    tmp_base = args.tmp_dir or Path(os.environ.get("TMPDIR", "/var/tmp"))
    tmp_base.mkdir(parents=True, exist_ok=True)

    work_dir = Path(tempfile.mkdtemp(prefix="ket-388-", dir=str(tmp_base)))
    home_dir = work_dir / "ket-home"
    home_dir.mkdir(parents=True, exist_ok=True)

    try:
        cmd = [
            str(ket_bin),
            "bench",
            "--suite",
            "change-set-signing",
            "--patch-counts",
            args.patch_counts,
            "--out",
            str(out_dir),
            "--json",
            "--check-regressions",
        ]
        if args.ci_fixture:
            cmd.append("--ci-fixture")
        else:
            cmd.extend(["--landings", str(args.landings), "--workflow-rounds", str(args.workflow_rounds)])
        if args.skip_modes:
            cmd.append("--skip-modes")
        if args.dogfood_store is not None:
            cmd.extend(["--dogfood-store", str(args.dogfood_store.resolve())])

        env = os.environ.copy()
        env["KET_HOME"] = str(home_dir)
        env["TMPDIR"] = str(tmp_base)
        for key in ("KET_SIGNING_KEY", "KET_DAEMON_TOKEN", "KET_WEBHOOK_SECRET", "KET_SERVICE_MODE"):
            env.pop(key, None)

        proc = subprocess.run(cmd, cwd=str(work_dir), env=env, capture_output=True, text=True)
        if proc.returncode != 0:
            sys.stderr.write(f"ket bench failed (rc={proc.returncode}):\n{proc.stderr}\n")
            return proc.returncode

        bench_json_path = out_dir / "bench.json"
        bundle = json.loads(bench_json_path.read_text(encoding="utf-8"))
        bundle.setdefault("environment", {})
        bundle["environment"]["runner_host_os"] = platform.platform()
        bundle["environment"]["ket_bin_sha256"] = _sha256_file(ket_bin)
        bench_json_path.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")

        if args.require_release_pinned and (
            bundle["environment"].get("debug assertions") != "false"
            or not bundle["environment"].get("pinned rust worker sha512")
        ):
            sys.stderr.write("Refusing debug or unpinned build under --require-release-pinned\n")
            return 1

        evaluation = validate_and_evaluate(bundle)
        markdown = render_markdown(bundle, evaluation)
        (out_dir / "report.md").write_text(markdown, encoding="utf-8")
        (out_dir / "eval.json").write_text(json.dumps(evaluation, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        if args.fail_on_ceiling and evaluation["ceiling_exceeded"]:
            sys.stderr.write(
                "Ceiling breach(es) detected:\n" + "\n".join(evaluation["ceiling_breaches"]) + "\n"
            )
            return 1
        return 0
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
