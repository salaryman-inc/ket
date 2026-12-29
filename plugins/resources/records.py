"""One lossless entity per line. An @path#key value references a resource."""
import base64
import hashlib
import json
import sys


def handle(method, params):
    if method == "plugin/capabilities":
        return dict(protocol="ket.plugin/v2", id="records", extensions=[".records"],
                    resource=dict(semanticSchema=1, storageVersion=1,
                                  operations=["ingest", "bind", "contracts", "verify",
                                              "project", "decompose"]),
                    fixture="title=Demo\r\nprice=@items.json#price\r\n",
                    companions={"items.json": '{"price": 42}\n'})
    data = b"".join(base64.b64decode(r["base64"]) for r in params["ranges"])
    if len(data) < params["sizes"][0]:
        return dict(read=dict(input=0, offset=len(data),
                              length=min(65536, params["sizes"][0] - len(data))))
    digest = dict(length=len(data), sha512=hashlib.sha512(data).hexdigest())
    if method == "resource/project":
        return digest
    if method == "resource/decompose":
        return dict(version=1, ends=sorted({len(data) // 2, len(data)} - {0}), **digest)
    parts, links = [], []
    offset = 0
    for line in data.splitlines(keepends=True):
        key, sep, value = line.rstrip(b"\r\n").partition(b"=")
        if not sep:
            raise ValueError("Expected key=value")
        key = key.decode()
        offset += len(line)
        parts.append(dict(key=key, end=offset))
        if value.startswith(b"@"):
            path, target = value[1:].decode().split("#", 1)
            links.append({"from": key, "relation": "lookup", "path": path, "key": target})
    if method in ("resource/ingest", "resource/bind"):
        return dict(parts=parts)
    if method == "resource/contracts":
        return dict(links=links)
    if method == "resource/verify":
        return dict(passed=b"=INVALID" not in data)
    raise ValueError(method)


for line in sys.stdin:
    msg = json.loads(line)
    print(json.dumps(dict(jsonrpc="2.0", id=msg["id"],
                          result=handle(msg["method"], msg["params"]))), flush=True)
