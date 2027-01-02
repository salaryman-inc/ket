"""Record Nextest timings, or aggregate downloaded run reports by OS and test."""
import collections
import json
import os
import pathlib
import platform
import statistics
import sys
import xml.etree.ElementTree as ET


def record(path):
    tests = []
    for case in ET.parse(path).iter("testcase"):
        if case.find("skipped") is not None:
            continue
        tests.append({
            "binary": case.attrib["classname"],
            "name": case.attrib["classname"] + "::" + case.attrib["name"],
            "seconds": float(case.attrib["time"]),
            "failed": any(case.find(tag) is not None for tag in ("error", "failure")),
        })
    report = {
        "os": os.environ.get("RUNNER_OS", sys.platform),
        "arch": os.environ.get("RUNNER_ARCH", platform.machine()),
        "sha": os.environ.get("GITHUB_SHA"),
        "run": os.environ.get("GITHUB_RUN_ID"),
        "attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
        "tests": tests,
    }
    path.with_name("test-history.json").write_text(json.dumps(report), encoding="utf-8")
    return report


def summarize(reports):
    groups = collections.defaultdict(list)
    outcomes = collections.defaultdict(set)
    for report in reports:
        for test in report["tests"]:
            key = report["os"], report["arch"], test["name"]
            groups[key].append(test)
            if report["sha"]:
                outcomes[key, report["sha"]].add(test["failed"])
    mixed = collections.Counter(key for (key, _), values in outcomes.items() if len(values) > 1)
    rows = []
    for key, tests in groups.items():
        times = [test["seconds"] for test in tests]
        failures = sum(test["failed"] for test in tests)
        rows.append((mixed[key], failures, statistics.median(times), max(times), len(times), *key))
    return sorted(rows, reverse=True)


def compare(report, plan):
    """Use the same predicted targets for live JUnit and historical replay."""
    sha, system = report["sha"], report["os"]
    if not sha or sha != plan["head"] or not report["tests"]:
        raise ValueError("missing tests or mismatched revision")
    if system not in ("Linux", "macOS", "Windows"):
        raise ValueError("unknown runner")
    mode = plan["mode"]
    selected = set(plan["jobs"][system]["predicted"])
    if not selected or mode not in ("full", "shadow", "selective"):
        raise ValueError("invalid selection for executed tests")
    if mode != "full" and plan["category"] not in ("isolated", "packages"):
        raise ValueError("invalid change category")

    missed, unexpected, caught = [], [], []
    observed = set()
    saved = 0.0
    for test in report["tests"]:
        name = test["name"]
        # Older reports contain only the joined name. An exact binary match
        # needs a trailing separator to distinguish foo from foo_extra.
        package = name.split("::", 1)[0]
        binary = test.get("binary")
        matches = {binary} if binary else {b for b in selected if name.startswith(b + "::")}
        observed.update(matches)
        affected = mode == "full" or package + "::*" in selected or bool(matches & selected)
        if test["failed"]:
            (caught if affected else missed).append(name)
        if not affected:
            unexpected.append(name)
            saved += test["seconds"]

    errors = []
    if mode != "full":
        if "ket-cli::standalone_cli" not in observed:
            errors.append("missing standalone CLI smoke")
        if system == "Linux":
            # Native suites have a smaller inventory. The signed language
            # round trip is also executed independently on all three OSes.
            if set(plan["binaries"]) - observed:
                errors.append("missing planned integration binary")
            if not any(t["name"].split("::", 1)[0] in plan["packages"] for t in report["tests"]):
                errors.append("no affected package ran")
        if mode == "selective" and unexpected:
            errors.append("unexpected tests in selective run")
        if missed:
            errors.append("missed failures")
    return dict(head=sha, os=system, mode=mode, total=len(report["tests"]),
                excluded=len(unexpected), excluded_seconds=round(saved, 3),
                caught=caught, missed=missed, errors=errors)


def reconcile(report, plan):
    result = compare(report, plan)
    line = (f"{result['os']} {result['head'][:12]} ({result['mode']}) — "
            f"{len(result['caught'])} failures covered, {len(result['missed'])} missed. "
            f"Predicted exclusions from observed tests: {result['excluded']}/{result['total']} "
            f"({result['excluded_seconds']} summed test seconds).")
    print(line)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as out:
            print(line, file=out)
    if result["errors"]:
        print(json.dumps(result), file=sys.stderr)
    return not result["errors"]


def main(args):
    if args[:1] == ["replay"]:
        if len(args) < 3:
            raise SystemExit("replay PLAN.json REPORT.json [REPORT.json ...]")
        plan = json.loads(pathlib.Path(args[1]).read_text(encoding="utf-8"))
        results = [reconcile(json.loads(pathlib.Path(p).read_text(encoding="utf-8")), plan)
                   for p in args[2:]]
        return int(not all(results))

    paths = [pathlib.Path(arg) for arg in args]
    if paths:
        reports = [json.loads(p.read_text(encoding="utf-8")) for p in paths]
    else:
        report = record(pathlib.Path("target/nextest/ci/junit.xml"))
        if not report["tests"]:
            raise ValueError("empty JUnit report")
        if os.getenv("KET_VERIFY_PLAN"):
            if not reconcile(report, json.loads(os.environ["KET_VERIFY_PLAN"])):
                return 1
        reports = [report]
    rows = summarize(reports)
    print("mixed_commits failures median_s max_s runs OS arch test")
    for row in rows if paths else rows[:15]:
        print(*row)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
