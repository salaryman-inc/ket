"""Build an in-memory index from ket or an authenticated repository URL."""

import argparse
import http.client
import json
import os
import subprocess
from urllib.parse import urlencode, urlsplit


def fetch(repo, query):
    if repo is None:
        args = ["ket", "inventory"]
        for key, value in query.items():
            args.extend(["--base-pin" if key == "basePin" else "--" + key, value])
        return json.loads(subprocess.check_output(args))
    url = urlsplit(repo)
    if url.scheme != "https" or url.username or url.query or url.fragment:
        raise ValueError("Use an HTTPS repository URL without credentials or query")
    conn = http.client.HTTPSConnection(url.hostname, url.port, timeout=60)
    try:
        path = url.path.rstrip("/") + "/inventory?" + urlencode(query)
        conn.request("GET", path, headers={"Authorization": "Bearer " + os.environ["KET_TOKEN"]})
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError(f"Inventory unavailable ({response.status})")
        return json.load(response)
    finally:
        conn.close()


def build(repo, at, previous=None):
    query = {"at": at, "limit": "100"}
    rows = {}
    if previous is not None:
        source, base_pin, old = previous
        query.update({"from": source, "basePin": base_pin})
        rows = old.copy()
    pin = None
    while True:
        page = fetch(repo, query)
        if page["schemaVersion"] != 1 or page["basePin"] != query.get("basePin"):
            raise ValueError("Incompatible inventory")
        if pin is not None and pin != page["pin"]:
            raise ValueError("Snapshot changed")
        pin = page["pin"]
        for change in page["changes"]:
            key = change["id"]
            if change["op"] == "remove":
                del rows[key]
            elif change["op"] == "put":
                rows[key] = change["value"]
            else:
                raise ValueError("Unknown operation")
        if page["nextCursor"] is None:
            return (at, pin, rows), page["gaps"]
        query["cursor"] = page["nextCursor"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("at")
    parser.add_argument("--repo", help="https://host/v1/repos/org/repo (default uses local ket)")
    parser.add_argument("--start", help="Build here first and apply a delta to AT")
    args = parser.parse_args()
    base = build(args.repo, args.start)[0] if args.start else None
    (_, _, index), gaps = build(args.repo, args.at, base)
    print(json.dumps({"rows": index, "gaps": gaps}, sort_keys=True))
