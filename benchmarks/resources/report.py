"""Evaluate one v1 measurement bundle without changing the budget."""
import argparse
import json
import math
from pathlib import Path
from statistics import median

HERE = Path(__file__).resolve().parent
V1 = json.loads((HERE / "v1.json").read_text())
GROUPS = {
    "ms": "fresh_rust fresh_kibana reopen wake search filtered source first_context asset_context projection ingest400 export400",
    "MiB": "inactive listener idle15 active_small active_large active_million additional_agent peak_rust peak_kibana peak_million verification",
    "MB": "disk_rust disk_kibana",
    "ratio": "authoritative_git temporary_final",
    "B/node": "derived",
    "B/patch": "signed unsigned_payload",
}


def number(value):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError(f"Invalid nonnegative measurement {value!r}")
    return value


def validate(contract):
    if contract["version"] != 1 or contract["minimum_latency_samples"] != 100:
        raise ValueError("Unexpected contract version or sample floor")
    if contract["status"] != "locked" or contract["required_percent"] != {
        "authenticated_accepted_patches": 100, "historical_checkout_fidelity": 100
    }:
        raise ValueError("Invalid release requirements")
    profiles = contract["import_profiles"]
    if [p["min_ram_gib"] for p in profiles] != [8, 16, 32]:
        raise ValueError("Invalid import profile boundaries")
    for profile in profiles:
        if not 0 < number(profile["cache_mib"]) < number(profile["peak_mib"]):
            raise ValueError("Invalid cache or import size")
    expected = {key: unit for unit, names in GROUPS.items() for key in names.split()}
    if set(contract["metrics"]) != set(expected):
        raise ValueError("Missing or unknown v1 metrics")
    for key, unit in expected.items():
        rule = contract["metrics"][key]
        if key.startswith("peak_"):
            if rule != {"unit": "MiB", "stat": "profile_max"}:
                raise ValueError(key)
            continue
        stat = "median/p95" if unit == "ms" else "max"
        if rule["unit"] != unit or rule["stat"] != stat or number(rule["target"]) > number(rule["ceiling"]):
            raise ValueError(key)


def import_profile(ram_bytes):
    gib = number(ram_bytes) / 2**30
    for profile in reversed(V1["import_profiles"]):
        if gib >= profile["min_ram_gib"]:
            return profile
    raise ValueError("No reference profile below 8 GiB")


def score(rule, samples):
    if not isinstance(samples, list):
        raise ValueError("Expected raw samples as an array")
    values = sorted(number(x) for x in samples)
    if not values:
        raise ValueError("Empty sample series")
    if rule["stat"] == "profile_max":
        peak = values[-1]
        return peak, peak, "ceiling exceeded" if peak > rule["ceiling"] else "within budget"
    if rule["stat"] == "max":
        typical = tail = values[-1]
    else:
        typical = median(values)
        tail = values[math.ceil(.95 * len(values)) - 1]
        if len(values) < V1["minimum_latency_samples"]:
            return typical, None, "insufficient"
    state = "ceiling exceeded" if tail > rule["ceiling"] else (
        "target missed" if typical > rule["target"] else "within budget")
    return typical, tail, state


def render(bundle, ram=0, disk=0, dormant=1000):
    validate(V1)
    if bundle["version"] != 1 or not bundle["series"]:
        raise ValueError("Expected a non-empty v1 series")
    for amount in (ram, disk, dormant):
        number(amount)
    rules = V1["metrics"]
    rows = ["# Ket v1 · " + V1["status"], "", bundle["description"], "",
            "| Workload | Metric | Unit | N | Median or max | p95 or max | Target / ceiling | Result |",
            "|---|---|---|---:|---:|---:|---:|---|"]
    seen = set()
    exceeded = False
    for workload, series in bundle["series"].items():
        if not series:
            raise ValueError("Missing workload metrics")
        for key, values in series.items():
            rule = rules[key]
            if rule["stat"] == "profile_max":
                profile = import_profile(bundle["ram"])
                rule = dict(rule, target="—", ceiling=profile["peak_mib"])
            typical, tail, state = score(rule, values)
            if rule["unit"] == "ms" and bundle.get("reference_latency") is not True:
                state = "observational" if tail is not None else "insufficient"

            exceeded |= state == "ceiling exceeded"
            seen.add(key)
            high = "—" if tail is None else f"{tail:.5g}"
            rows.append(f"| {workload} | {key} | {rule['unit']} | {len(values)} | {typical:.5g} | "
                        f"{high} | {rule['target']} / {rule['ceiling']} | {state} |")
    if "trials" in bundle:
        rows.extend(["", "## Trial details", "", f"{bundle['cpu']} · {bundle['ram']/2**30:g} GiB · "
                     + bundle["compiler"].splitlines()[0]])
        for i, trial in enumerate(bundle["trials"], 1):
            rows.extend(["", f"### Trial {i}", "", "```json", json.dumps(trial, indent=2), "```"])
        rows.extend(["", "All trial detail sizes are bytes. Missing counters are unavailable."])
    rows.extend(["", "Unmeasured across all workloads — " + (", ".join(sorted(rules.keys()-seen)) or "none"),
                 "", f"## Capacity planning · {dormant} dormant repositories",
                 "", "Large active workspaces and dedicated dormant listeners at target, one Kibana-sized store per repository.",
                 f"RAM rate {ram:g} and disk rate {disk:g} per GiB per period. Zero rates omit costs.",
                 "", "| Active | Active GiB | Listener GiB saved by full exit | Disk GiB | Cost with listeners | Cost after exit |",
                 "|---:|---:|---:|---:|---:|---:|"])
    for n in (5, 10, 25, 100):
        active = n * rules["active_large"]["target"] / 1024
        listeners = dormant * rules["listener"]["target"] / 1024
        storage = (dormant + n) * rules["disk_kibana"]["target"] * 1e6 / 2**30
        cost = ram * active + disk * storage
        rows.append(f"| {n} | {active:.3f} | {listeners:.3f} | {storage:.2f} | {cost+ram*listeners:.2f} | {cost:.2f} |")
    return "\n".join(rows), exceeded


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--ram", type=float, default=0)
    parser.add_argument("--disk", type=float, default=0)
    parser.add_argument("--dormant", type=int, default=1000)
    parser.add_argument("--fail-on-ceiling", action="store_true")
    args = parser.parse_args()
    report, failed = render(json.loads(args.input.read_text()), args.ram, args.disk, args.dormant)
    print(report)
    raise SystemExit(int(args.fail_on_ceiling and failed))
