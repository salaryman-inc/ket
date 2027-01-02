"""Git inputs, policy and Cargo execution for Ket development verification."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

import impact

SMOKE = "ket-cli::standalone_cli"
SYSTEMS = ("Linux", "macOS", "Windows")
# Native CI exercises this subset on both non-Linux platforms.
NATIVE = {
    "ket-lang": "sandbox path_safety filesystem",
    "ket-daemon": "http sandbox_policy file_backed_storage_invariants service_ipc user_service_runtime service_idle_and_worker_retirement native_service_adapters native_clone_parity",
    "ket-cli": "standalone_cli persistence cross_process_commits_and_recovery ci_standalone_contract access maintenance packaging_and_ci user_service_cli native_service_lifecycle",
}
WORKERS = ["ket-daemon", *("ket-lang-" + lang for lang in
            "ts rust python svelte blood hcl container kubernetes".split())]


def git(*args):
    return subprocess.check_output(["git", *args], timeout=10).decode("utf-8")


def changed(base, head, ci):
    comparisons = [(base, head)] if ci else [(base, head), ("--cached", head), ()]
    paths = set()
    for args in comparisons:
        fields = git("diff", "--no-ext-diff", "--no-renames", "--name-status", "-z", *args, "--").split("\0")
        for status, path in zip(fields[::2], fields[1::2]):
            if status not in ("M", "A") or (status == "A" and not path.endswith(".md")):
                # A new integration target can change the inventory or shadow a helper.
                raise ValueError("addition, deletion, move or type change")
            paths.add(path)
    if not ci:
        paths.update(filter(None, git("ls-files", "-z", "--others", "--exclude-standard").split("\0")))
    return sorted(paths)


def full(reason):
    return dict(category="full", packages=[], binaries=[], reasons=[reason])


def analyze(paths):
    if not paths:
        return full("empty change set")
    for name in paths:
        p = Path(name)
        if (not p.is_file() or p.is_symlink() or p.resolve() != p.absolute()
                or name.startswith((".github/", ".cargo/", ".config/", "spec/"))
                or p.name in ("Cargo.toml", "Cargo.lock", "build.rs", "rust-toolchain", "rust-toolchain.toml")):
            return full("protected input or unresolved file")
    result = impact.analyze(paths, repo_root=Path.cwd())
    category = result["category"]
    if category in ("isolated", "packages"):
        packages, binaries = result["packages"], result["binaries"]
        if (not packages or not all(re.fullmatch(r"[a-zA-Z0-9_-]+", x) for x in packages)
                or (category == "isolated" and (len(paths) != 1 or len(binaries) != 1))
                or (category == "packages" and binaries)
                or any(not re.fullmatch(r"[\w-]+::[\w-]+", b) or b.split("::")[0] not in packages
                       for b in binaries)):
            return full("invalid or empty impact selection")
    elif category not in ("docs", "full"):
        return full("unknown category")
    if not result["reasons"]:
        return full("no decision evidence")
    return result


def plan(base=None, ci=False, force=False):
    head = git("rev-parse", "HEAD").strip()
    resolved = None
    paths = []
    try:
        if ci:
            event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
            resolved = git("rev-parse", "--verify", "HEAD^1").strip()
            if (os.environ["GITHUB_EVENT_NAME"] != "pull_request" or head != os.environ["GITHUB_SHA"]
                    or resolved != event["pull_request"]["base"]["sha"]
                    or git("rev-parse", "--verify", "HEAD^2").strip() != event["pull_request"]["head"]["sha"]):
                raise ValueError("not the expected pull request merge")
            force |= any(label["name"] == "verify-full" for label in event["pull_request"]["labels"])
        else:
            resolved = git("merge-base", base or "origin/main", head).strip()
        paths = changed(resolved, head, ci)
        result = analyze(paths)
    except Exception as exc:
        print(f"Verification widened: {exc}", file=sys.stderr)
        result = full("missing history or planner failure")
    category = result["category"]
    stage = os.getenv("KET_VERIFY_STAGE", "") if ci else "packages"
    if force or os.getenv("KET_VERIFY_FULL") or stage not in ("", "shadow", "isolated", "packages"):
        result = full("full verification requested or invalid rollout configuration")
        category = "full"
    mode = category
    if category in ("isolated", "packages"):
        enabled = stage == "packages" or stage == category
        sampled = ci and int(head[:8], 16) % 10 == 0
        mode = "selective" if enabled and not sampled else "shadow"
        result["reasons"].append({
            "selective": "run affected tests plus mandatory smoke, retain all platform setup",
            "shadow": "sampled full run" if sampled else "rollout gate closed, run full suite",
        }[mode])
    jobs = {}
    for system in SYSTEMS:
        native = system != "Linux"
        targets = sorted(f"{pkg}::{t}" for pkg, names in NATIVE.items() for t in names.split())
        selection = targets if native else ["workspace"]
        if category in ("isolated", "packages"):
            binaries = result["binaries"]
            if native:
                selection = [b for b in targets if (b in binaries if binaries else b.split("::")[0] in result["packages"])]
            else:
                selection = binaries or [p + "::*" for p in result["packages"]]
            selection = sorted(set(selection + [SMOKE, "ket-cli::language_packages"]))
        jobs[system] = {
            "predicted": [] if mode == "docs" else selection,
            "setup": [] if mode == "docs" else [
                "rust", "nextest", "node", "python", "workers", "signed bundle", "clippy",
                *([] if native else ["lean", "bubblewrap", "resources", "doctests", "sdk"]),
            ],
        }
    return dict(result, head=head, base=resolved, paths=paths, mode=mode, jobs=jobs)


def cargo_args(p, system):
    args = ["--profile", "ci", "--locked"]
    if system in ("macOS", "Windows"):
        for package, names in NATIVE.items():
            args += ["-p", package]
            for name in names.split():
                args += ["--test", name]
    else:
        args.append("--workspace")
    if p["mode"] == "selective":
        selectors = [f"binary_id(={b})" for b in (SMOKE, "ket-cli::language_packages")]
        if p["binaries"]:
            selectors += [f"binary_id(={b})" for b in p["binaries"]]
            if system == "Linux":
                for binary in sorted(set(p["binaries"] + [SMOKE, "ket-cli::language_packages"])):
                    args += ["--test", binary.split("::")[1]]
        else:
            selectors += [f"package(={pkg})" for pkg in p["packages"]]
        args += ["-E", " | ".join(selectors)]
    return args


def inventory(data, p, system):
    cases = set()
    for binary, suite in data["rust-suites"].items():
        for test, details in suite["testcases"].items():
            if not details["ignored"] and details["filter-match"]["status"] == "matches":
                cases.add((binary, test))
    present = {binary for binary, _ in cases}
    required = {SMOKE}
    if system == "Linux" and p["category"] in ("isolated", "packages"):
        required.update(p["binaries"])
        if not any(b.split("::")[0] in p["packages"] for b in present):
            raise ValueError("no affected tests found")
    if not required <= present:
        raise ValueError(f"missing binaries: {required - present}")
    return cases


def run_tests(p, system, exhaustive=False):
    args = cargo_args(p, system)
    if exhaustive:
        args.append("--ignore-default-filter")
    report = Path("target/nextest/ci/junit.xml")
    report.unlink(missing_ok=True)
    listing = subprocess.check_output(["cargo", "nextest", "list", *args, "--message-format", "json"])
    expected = inventory(json.loads(listing), p, system)
    subprocess.run(["cargo", "nextest", "run", *args, "--no-fail-fast", "--no-tests", "fail"], check=True)
    cases = [c for c in ET.parse(report).iter("testcase") if c.find("skipped") is None]
    if not cases or any(c.find("failure") is not None or c.find("error") is not None for c in cases):
        raise ValueError("empty or unsuccessful JUnit report")
    actual = {(c.attrib["classname"], c.attrib["name"]) for c in cases}
    if expected != actual or len(cases) != len(expected):
        raise ValueError(f"nextest and JUnit differ: {sorted(expected ^ actual)[:10]}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("plan", "test", "check", "full", "exhaustive", "ci-run"))
    parser.add_argument("--ci", action="store_true")
    parser.add_argument("--base")
    parser.add_argument("--full", action="store_true")
    opts = parser.parse_args()
    if opts.command == "ci-run":
        p = json.loads(os.environ["KET_VERIFY_PLAN"])
        if p["head"] != git("rev-parse", "HEAD").strip() or p["mode"] not in ("full", "shadow", "selective"):
            raise ValueError("invalid CI plan")
        run_tests(p, os.environ["RUNNER_OS"])
        return
    p = plan(opts.base, opts.ci, opts.full or opts.command in ("full", "exhaustive"))
    print(json.dumps(p, indent=2, sort_keys=True), flush=True)
    if opts.ci:
        # Paths may be untrusted, large or contain GitHub expression delimiters.
        del p["paths"]
        with open(os.environ["GITHUB_OUTPUT"], "a") as out:
            print("code_changed=" + str(p["mode"] != "docs").lower(), file=out)
            print("plan=" + json.dumps(p, sort_keys=True), file=out)
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
            print(f"Verification **{p['mode']}** ({p['category']}) on {p['head']}.", file=out)
            print("All three native jobs and bundle " + ("skipped for documentation." if p["mode"] == "docs"
                  else "retained with full setup and smoke coverage."), file=out)
    if opts.command == "plan" or p["mode"] == "docs":
        return
    if opts.command != "test":
        subprocess.run(["cargo", "clippy", "--locked", "--workspace", "--all-targets", "--", "-D", "warnings"], check=True)
    subprocess.run(["cargo", "build", "--locked", *[a for pkg in WORKERS for a in ("-p", pkg)]], check=True)
    run_tests(p, "Linux", opts.command == "exhaustive")
    if opts.command != "test":
        subprocess.run(["cargo", "test", "--doc", "--workspace", "--locked"], check=True)


if __name__ == "__main__":
    main()
