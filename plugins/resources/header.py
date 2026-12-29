"""A read-only third-party header viewer."""
import base64
import json
import sys


def handle(method, params):
    if method == "plugin/capabilities":
        return dict(protocol="ket.plugin/v2", id="header", extensions=[".hdr"],
                    resource=dict(semanticSchema=1, storageVersion=1,
                                  operations=["inspect", "diff"]), fixture="KET1payload")
    headers = []
    for index, size in enumerate(params["sizes"]):
        if not size:
            headers.append("empty")
            continue
        if len(headers) - headers.count("empty") == len(params["ranges"]):
            return dict(read=dict(input=index, offset=0, length=min(4, size)))
        item = next(r for r in params["ranges"] if r["read"]["input"] == index)
        headers.append(base64.b64decode(item["base64"]).hex())
    if method == "resource/inspect":
        return dict(header=headers[0])
    if method == "resource/diff":
        return dict(summary="Header " + " -> ".join(headers))
    raise ValueError(method)


for line in sys.stdin:
    msg = json.loads(line)
    print(json.dumps(dict(jsonrpc="2.0", id=msg["id"],
                          result=handle(msg["method"], msg["params"]))), flush=True)
