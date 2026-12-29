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


if __name__ == "__main__":
    paths = [pathlib.Path(arg) for arg in sys.argv[1:]]
    if paths:
        reports = [json.loads(p.read_text(encoding="utf-8")) for p in paths]
    else:
        reports = [record(pathlib.Path("target/nextest/ci/junit.xml"))]
    rows = summarize(reports)
    print("mixed_commits failures median_s max_s runs OS arch test")
    for row in rows if paths else rows[:15]:
        print(*row)
