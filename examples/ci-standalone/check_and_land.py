#!/usr/bin/env python3
"""Portable standalone Ket CI helper for `ket check` and `ket land`.

Consumes #426 structured JSON output on Linux, macOS, and Windows with closed
stdin, explicit credentials, deterministic summary fields, and exact exit code
propagation. Never weakens or bypasses mandatory verification.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from typing import Any


def build_command(args: argparse.Namespace) -> list[str]:
    cmd = [args.ket_bin, args.mode]
    if args.mode == "check":
        cmd.append(args.dir)
        if args.local:
            cmd.append("--local")
    else:
        cmd.extend([args.dir, "-m", args.message])
    if args.src:
        cmd.extend(["--src", args.src])
    if args.store:
        cmd.extend(["--store", args.store])
    if args.actor:
        cmd.extend(["--actor", args.actor])
    if args.key_file:
        cmd.extend(["--key-file", args.key_file])
    if args.cert_file:
        cmd.extend(["--cert-file", args.cert_file])
    if args.fresh:
        cmd.append("--fresh")
    cmd.append("--json")
    return cmd


def parse_json_or_none(raw: str) -> dict[str, Any] | None:
    stripped = raw.strip()
    if not stripped:
        return None
    try:
        parsed = json.loads(stripped)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        return None


def summarize_deterministic(
    mode: str,
    exit_code: int,
    stdout_doc: dict[str, Any] | None,
    stderr_doc: dict[str, Any] | None,
) -> dict[str, Any]:
    if stdout_doc is not None:
        summary: dict[str, Any] = {
            "mode": mode,
            "ok": bool(stdout_doc.get("ok", False)),
            "exitCode": exit_code,
        }
        if "frontier" in stdout_doc:
            summary["frontier"] = stdout_doc["frontier"]
        if "workingBase" in stdout_doc:
            summary["workingBase"] = stdout_doc["workingBase"]
        if "status" in stdout_doc:
            summary["status"] = stdout_doc["status"]
        if "files" in stdout_doc:
            summary["files"] = stdout_doc["files"]
        if mode == "check":
            summary["checkedAgainstFrontier"] = stdout_doc.get("checkedAgainstFrontier")
            if "clean" in stdout_doc:
                summary["clean"] = stdout_doc["clean"]
            verification = stdout_doc.get("verification")
            if isinstance(verification, dict):
                summary["verificationOk"] = bool(verification.get("ok", False))
                summary["typeErrorCount"] = len(verification.get("typeErrors", []))
                witnesses = verification.get("witnessResults", [])
                summary["witnessSummary"] = [
                    {
                        "witnessId": w.get("witnessId"),
                        "passed": bool(w.get("passed", False)),
                    }
                    for w in witnesses
                    if isinstance(w, dict)
                ]
            candidate = stdout_doc.get("candidate")
            if isinstance(candidate, dict):
                summary["candidateMerkleRoot"] = candidate.get("candidateMerkleRoot")
                summary["patchDigests"] = candidate.get("patchDigests", [])
        else:
            summary["landedPatches"] = stdout_doc.get("landedPatches", [])
            summary["reconciled"] = bool(stdout_doc.get("reconciled", False))
        if not summary["ok"]:
            summary["errorCode"] = stdout_doc.get("errorCode")
            summary["exitCategory"] = stdout_doc.get("exitCategory")
            summary["nextSteps"] = stdout_doc.get("nextSteps", [])
        return summary

    if stderr_doc is not None and isinstance(stderr_doc.get("error"), dict):
        err = stderr_doc["error"]
        return {
            "mode": mode,
            "ok": False,
            "exitCode": exit_code,
            "errorCode": err.get("code"),
            "exitCategory": err.get("category"),
            "message": err.get("message"),
            "nextSteps": err.get("nextSteps", []),
        }

    return {
        "mode": mode,
        "ok": exit_code == 0,
        "exitCode": exit_code,
        "errorCode": None if exit_code == 0 else "E_GENERAL",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run standalone `ket check` or `ket land` in CI with structured #426 output."
    )
    parser.add_argument("mode", choices=["check", "land"])
    parser.add_argument("--dir", default=".", help="Workspace or lens directory")
    parser.add_argument("--ket-bin", default=os.environ.get("KET_BIN", "ket"))
    parser.add_argument("--src", help="Explicit backing workspace source directory")
    parser.add_argument("--store", help="Explicit backing .ket store root")
    parser.add_argument("--actor", help="Explicit actor ID")
    parser.add_argument("--key-file", help="Explicit ML-DSA-87 key file path")
    parser.add_argument("--cert-file", help="Explicit short-lived certificate file path")
    parser.add_argument("-m", "--message", default="CI verified landing")
    parser.add_argument("--fresh", action="store_true", help="Bypass verification caches")
    parser.add_argument(
        "--local",
        action="store_true",
        help="Check local files only without Frontier reconciliation (check mode only)",
    )
    parser.add_argument(
        "--timeout-secs",
        type=float,
        default=300.0,
        help="Outer CI wall-clock timeout in seconds",
    )
    args = parser.parse_args(argv)
    if args.local and args.mode != "check":
        parser.error("--local is only valid in check mode")

    cmd = build_command(args)
    try:
        completed = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            timeout=args.timeout_secs,
            check=False,
        )
    except subprocess.TimeoutExpired:
        summary = {
            "mode": args.mode,
            "ok": False,
            "exitCode": 130,
            "errorCode": "E_CANCELLED",
            "exitCategory": "cancelled",
            "message": f"ket {args.mode} exceeded outer CI timeout ({args.timeout_secs}s)",
        }
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 130

    stdout_doc = parse_json_or_none(completed.stdout)
    stderr_doc = parse_json_or_none(completed.stderr)
    summary = summarize_deterministic(args.mode, completed.returncode, stdout_doc, stderr_doc)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
