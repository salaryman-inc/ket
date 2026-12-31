"""Convert the pinned ket bench history endpoints to a v1 measurement bundle."""
import json
import sys
from pathlib import Path


def convert(data):
    series = {}
    for name in ("rs-single", "ts-single"):
        endpoints = {}
        for row in data["rows"]:
            m = row["metrics"]
            if row["system"] != "ket" or m["workload_slug"] != name:
                continue
            n = row["size"]
            if (m["fixture_source"] != f"synthetic-{name}-40files"
                    or m["accepted_edits"] != n or m["retained_log_entries"] != n
                    or m["verification_failures"] or not m["fsck_ok"]
                    or not m["historical_checkout_ok"] or not m["source_parity_ok"]
                    or m["ml_dsa_87_sig_floor_bytes"] != 4627 * n or n in endpoints):
                raise ValueError(f"Invalid history endpoint {name} {n}")
            endpoints[n] = m["post_total_bytes"]
        if set(endpoints) != {20, 100}:
            raise ValueError(f"Expected 20 and 100 edits for {name}")
        slope = (endpoints[100] - endpoints[20]) / 80
        series[name] = {"signed": [slope], "unsigned_payload": [slope - 4627]}
    return dict(version=1, description="Compacted growth per edit, 20 to 100 signed patches", series=series)


if __name__ == "__main__":
    print(json.dumps(convert(json.loads(Path(sys.argv[1]).read_text())), indent=2))
