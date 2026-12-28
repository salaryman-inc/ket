import json
import re
import sys
import time

def node(module, path, code):
    source = code.rstrip()
    name = re.search(r"fn (\w+)", source)[1]
    span = dict(start=3, end=3+len(name), target=dict(kind="self_decl"),
                kind="declaration", bindingMode="direct")
    return dict(id="toy_"+module+"_"+name, module=module, filePath=path,
                name=name, kind="function", language="toy", body=source,
                exported=True, isDefaultExport=False, spanIndexed=True, symbolSpans=[span])

def handle(method, p):
    if method == "plugin/capabilities":
        return dict(protocol="ket.plugin/v2", id="toy", extensions=[".toy"],
                    spanIndexed=True, discoverTests=True, supportsVerify=True,
                    structuralMerge="ket.merge/v1", fixture="fn example() {}\n")
    if method == "plugin/parse_files":
        return dict(files=[dict(nodes=[node(f["module"], f["filePath"], f["source"])]) for f in p["files"]])
    if method == "plugin/project_files":
        return dict(files=[dict(moduleName=f["module"],fileName=f["filePath"],filePath=f["filePath"],
                                generatedImports=[],code="\n".join(f["renderedBodies"].values())+"\n")
                           for f in p["files"]])
    if method == "plugin/bind_edit":
        if p["code"] == "crash":
            sys.exit(1)
        n = node(p["module"],p["module"]+".toy",p["code"])
        if any(old["id"] == n["id"] for old in p["nodes"]):
            return dict(ops=[dict(kind="MutateBody",nodeId=n["id"],newBody=n["body"],newEdges=[],newSymbolSpans=n["symbolSpans"])])
        return dict(ops=[dict(kind="AddNode",node=n)])
    if method == "plugin/merge":
        if p["base"] == "slow":
            time.sleep(10)
        if p["base"] == "abstain":
            return dict(status="abstain")
        if p["base"] == "conflict":
            return dict(status="incompatible")
        return dict(status="candidate",code="AB" if p["base"] == "ab" else "forged",
                    units=[[dict(start=0,end=1)]]*4)
    if method == "plugin/discover_tests":
        return dict(cases=[dict(nodeId=n["id"],witness=dict(id="toy:case",code="green",description="test"))
                           for n in p["nodes"] if n["name"] == "case"])
    if method == "plugin/verify":
        passed = any("green" in f["code"] for f in p["files"])
        return dict(ok=passed or not p["witnesses"], witnessResults=[
            dict(witnessId=w["id"],description="test",passed=passed) for w in p["witnesses"]])
    raise ValueError(method)

for line in sys.stdin:
    req = json.loads(line)
    print(json.dumps(dict(jsonrpc="2.0",id=req["id"],result=handle(req["method"],req["params"]))),flush=True)
