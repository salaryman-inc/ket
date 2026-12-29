"""Ket v2 adapter for Blood. Keep the entire executable inside the SHA-512 pin."""

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

TOKEN = re.compile(
    r"""'(?:\\.|[^'\\])*'|//[^\n]*|r(#+)".*?"\1|"(?:\\.|[^"\\])*"|r#\w+|\w+|->|=>|[!<>=]=|\S""",
    re.DOTALL,
)
KINDS = {
    "fn": "function",
    "struct": "type",
    "enum": "type",
    "type": "type",
    "namespace": "statement",
    "test": "statement",
    "const": "const",
    "impl": "statement",
    "trait": "type",
    "service": "type",
}
PAIRS = {"(": ")", "[": "]", "{": "}"}


def lex(source):
    """Index balanced groups, skipping comments and treating literals atomically."""
    tokens, ends, stack = [], {}, []
    for match in TOKEN.finditer(source):
        word = match[0]
        if word.startswith("//"):
            continue
        i = len(tokens)
        if word in PAIRS:
            stack.append(i)
        elif word in PAIRS.values():
            if not stack or PAIRS[tokens[stack[-1]][0]] != word:
                raise ValueError("unmatched delimiter")
            ends[stack.pop()] = i
        tokens.append(match)
    if stack:
        raise ValueError("unterminated group")
    return tokens, ends


def declarations(source):
    tokens, ends = lex(source)
    starts, prefix, i = [], None, 0
    while i < len(tokens):
        word = tokens[i][0]
        if word in ("pub", "priv", "linear", "@") and prefix is None:
            prefix = i
        if (
            word in KINDS
            and (not i or tokens[i - 1][0] != ".")
            and not (word == "fn" and i + 1 < len(tokens) and tokens[i + 1][0] == "(")
        ):
            starts.append((prefix if prefix is not None else i, i))
            prefix = None
        i = ends.get(i, i) + 1
    start = 0
    for pos, (first, keyword) in enumerate(starts):
        last = starts[pos + 1][0] if pos + 1 < len(starts) else len(tokens)
        end = tokens[last].start() if last < len(tokens) else len(source)
        yield source[start:end], describe(tokens[first:last], keyword - first, start)
        start = end
    if not starts:
        yield source, None


def describe(tokens, keyword, offset):
    words = [m[0] for m in tokens]
    kind = words[keyword]
    first = last = keyword + 1
    if kind == "impl":
        return None
    while last + 2 < len(words) and words[last + 1] == ".":
        last += 2
    name = "".join(words[first : last + 1])
    if kind == "test":
        name = "test " + name
    return kind, name, tokens[first].start() - offset, tokens[last].end() - offset


def parse(file, rank=0):
    names = {}
    for index, (body, decl) in enumerate(declarations(file["source"])):
        kind, name = decl[:2] if decl else ("", f"$source{rank + index}")
        module = file["module"]
        occurrence = names.get(name, 0)
        names[name] = occurrence + 1
        suffix = f":{occurrence}" if occurrence else ""
        yield (
            {
                "id": f"blood:{module}:{name}{suffix}",
                "language": "blood",
                "module": module,
                "filePath": file["filePath"],
                "name": name,
                "orderRank": rank + index,
                "kind": KINDS.get(kind, "statement"),
                "body": body,
                "spanIndexed": True,
                "exported": not re.search(r"\bpriv\s+" + kind + r"\b", body[: decl[2]])
                if decl
                else False,
            },
            decl,
        )


def effects(words, ends, start, stop):
    """Only top-level service paths in a function's needs list grant effects."""
    i = start
    while i < stop:
        if words[i : i + 2] == ["needs", "{"]:
            j = i + 2
            while j < ends[i + 1]:
                end = j + 1
                while end < ends[i + 1] and words[end] == ".":
                    end += 2
                path = "".join(words[j:end])
                effect = {
                    "std.sys.Net": "net",
                    "std.sys.Db": "db",
                    "sql.Db": "db",
                    "http.Client": "net",
                    "std.sys.Fs": "fs",
                    "std.sys.Env": "env",
                }.get(path)
                if path.startswith("std.net."):
                    effect = "net"
                elif path.startswith(("std.sql.", "std.db.")):
                    effect = "db"
                if effect:
                    yield {"kind": "effect_" + effect, "to": f"effect:{effect}:{path}"}
                j = end
                while j < ends[i + 1] and words[j] != ",":
                    j = ends.get(j, j) + 1
                j += 1
        i = ends.get(i, i) + 1


def index_nodes(nodes):
    scopes, symbols, current = {}, {}, {}
    for n in sorted(nodes, key=lambda n: n["orderRank"]):
        module, name = n["module"], n["name"]
        if n["kind"] == "statement" and not name.startswith(("test ", "$")):
            current[module] = name
            key = name
        else:
            key = ".".join(filter(None, (current.get(module), name)))
        scopes[n["id"]] = current.get(module, "")
        symbols.setdefault(key, []).append(n)
    return scopes, symbols


def resolve(node, decl, index):
    scopes, symbols = index
    body = node["body"]
    tokens, ends = lex(body)
    words = [t[0] for t in tokens]
    spans, edges = [], []
    role, _, lo, hi = decl or ("", "", -1, -1)
    limit = len(words)
    if role in ("fn", "test"):
        limit = next(
            (i for i, end in ends.items() if end == len(words) - 1 and words[i] == "{"),
            None,
        )
        if limit is None or words[limit - 1] in ("needs", "fails", "ensures"):
            raise ValueError("missing Blood body")
        if role == "fn":
            edges.extend(effects(words, ends, words.index("fn") + 1, limit))
    offsets = [0]
    for ch in body:
        offsets.append(offsets[-1] + len(ch.encode()))

    def span(start, end, target, kind):
        ref = (
            {"kind": "self_decl"}
            if target == node
            else {"kind": "node", "nodeId": target["id"]}
        )
        spans.append(
            {
                "start": offsets[start],
                "end": offsets[end],
                "target": ref,
                "kind": kind,
                "bindingMode": "direct",
            }
        )

    if decl and role != "test":
        span(lo, hi, node, "declaration")
    scope = scopes[node["id"]]
    locals_ = set()
    i = 0
    while i < len(words):
        word = words[i]
        prev = words[i - 1] if i else ""
        following = words[i + 1] if i + 1 < len(words) else ""
        if prev == "let" or (role == "fn" and i < limit and following == ":"):
            locals_.add(word)
        if (
            lo <= tokens[i].start() < hi
            or not re.fullmatch(r"\w+", word)
            or following == ":"
            or (prev != "." and word in locals_)
        ):
            i += 1
            continue
        start = i
        while (
            start >= 2
            and words[start - 1] == "."
            and re.fullmatch(r"\w+", words[start - 2])
        ):
            start -= 2
        path = "".join(words[start : i + 1])
        choices = symbols.get(scope + "." + path) or symbols.get(path, [])
        if len(choices) == 1 and (prev != "." or start != i):
            target = choices[0]
            is_type = target["kind"] == "type"
            length = len(target["name"].split(".")) * 2 - 1
            if (
                length > 1
                and spans
                and spans[-1]["end"] > offsets[tokens[i - length + 1].start()]
            ):
                spans.pop()
            span(
                tokens[i - length + 1].start(),
                tokens[i].end(),
                target,
                "type_reference" if is_type else "reference",
            )
            if target != node:
                edge = {
                    "to": target["id"],
                    "kind": "uses_type"
                    if is_type
                    else "calls"
                    if following in ("(", "<")
                    else "references",
                }
                if edge not in edges:
                    edges.append(edge)
        i += 1
    signature = (
        " ".join(
            "$self" if t.start() == lo else t[0]
            for t in tokens[:limit]
            if not lo < t.start() < hi
        )
        if decl
        else ""
    )
    node.update(
        edges=edges,
        symbolSpans=sorted(spans, key=lambda s: s["start"]),
        contract={"signature": signature, "behaviorTags": []},
    )


def assumption(n):
    c = n["contract"]
    canonical = json.dumps(
        {
            "behaviorTags": sorted(c.get("behaviorTags", [])),
            "signature": c["signature"].strip(),
        },
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return {
        "kind": "contract",
        "nodeId": n["id"],
        "expectedSummary": c["signature"],
        "expectedContractHash": hashlib.sha384(canonical.encode()).hexdigest(),
    }


def renamed_body(old, name):
    body = old["body"].encode()
    for span in reversed(old.get("symbolSpans", [])):
        if span["target"]["kind"] == "self_decl":
            body = body[: span["start"]] + name.encode() + body[span["end"] :]
    return body


def bind(p):
    nodes = {n["id"]: n for n in p["nodes"] if n["language"] == "blood"}
    module = p["module"]
    local = [n for n in nodes.values() if n["module"] == module]
    path = local[0]["filePath"] if local else module.replace("__", "/") + ".blood"
    pairs = list(
        parse(
            {"module": module, "filePath": path, "source": p["code"]},
            max((n["orderRank"] for n in local), default=-1) + 1,
        )
    )
    if len(pairs) != 1 or not pairs[0][1]:
        raise ValueError("bind one named Blood declaration")
    n, decl = pairs[0]
    matches = [x["id"] for x in local if x["name"] == n["name"]]
    if not p.get("targetNodeId") and len(matches) > 1:
        raise ValueError("ambiguous Blood declaration, specify targetNodeId")
    target = p.get("targetNodeId") or next(iter(matches), None)
    ops = []
    if target:
        old = nodes[target]
        if old["module"] != module or n["kind"] != old["kind"]:
            raise ValueError("Blood target mismatch")
        n.update(id=target, orderRank=old["orderRank"])
        if old["name"] != n["name"]:
            ops.append({"kind": "RenameSymbol", "nodeId": target, "newName": n["name"]})
        previous_tokens, _ = lex(old["body"])
        if previous_tokens and not n["body"].endswith(("\n", "\r")):
            trailing = old["body"][previous_tokens[-1].end() :]
            if not n["body"].endswith(trailing):
                n["body"] += trailing
    elif local and not max(local, key=lambda x: x["orderRank"])["body"].endswith("\n"):
        n["body"] = "\n" + n["body"]
        decl = (*decl[:2], decl[2] + 1, decl[3] + 1)
    nodes[n["id"]] = n
    resolve(n, decl, index_nodes(nodes.values()))
    n["contract"]["behaviorTags"] = p.get("behaviorTags") or (
        old["contract"].get("behaviorTags", []) if target else []
    )
    if target:
        op = {
            "kind": "MutateBody",
            "nodeId": target,
            "newBody": n["body"],
            "newEdges": n["edges"],
            "newSymbolSpans": n["symbolSpans"],
        }
        if n["contract"] != old["contract"]:
            op.update(kind="ChangeContract", newContract=n["contract"])
        elif ops and renamed_body(old, n["name"]) == n["body"].encode():
            return {"ops": ops}
        ops.append(op)
    else:
        ops.append({"kind": "AddNode", "node": n})
    refs = [e for e in n["edges"] if e["to"] in nodes]
    return {
        "ops": ops,
        "assumes": [assumption(nodes[k]) for k in sorted({e["to"] for e in refs})],
        "boundSymbols": [
            {
                "identifier": nodes[e["to"]]["name"],
                "resolvedNodeId": e["to"],
                "resolvedModule": nodes[e["to"]]["module"],
                "edgeKind": e["kind"],
            }
            for e in refs
        ],
    }


def discover(nodes):
    for n in nodes:
        if n["kind"] == "statement" and n["name"].startswith("test "):
            yield {
                "nodeId": n["id"],
                "witness": {
                    "id": n["id"],
                    "description": n["name"],
                    "code": n["body"],
                    "targetNodes": [n["id"]] + [e["to"] for e in n["edges"]],
                },
            }


def counterexample(w, report):
    def capture(pattern):
        match = re.search(pattern, report, re.MULTILINE)
        return match[1].strip() if match else None

    steps = []
    for i, transition in re.findall(r"^\s*(\d+)\. (.+ --> .+)$", report, re.MULTILINE):
        before, state = transition.rsplit(" --> ", 1)
        steps.append(
            {
                "step": int(i),
                "state": state,
                "action": before.partition(" -- ")[2] or None,
            }
        )
    model = steps or re.search(r"\bverify\s*\.\s*spec\b", w["code"])
    reduced = capture(r"^\s*reduced: (.+)$")
    return {
        "runnerKind": "blood-model" if model else "blood-test",
        "probeId": w["id"],
        "propertyName": w["description"],
        "targetNodes": w.get("targetNodes", []),
        "seed": capture(r"\b(?:seed=|trial_seed )(\d+)"),
        "steps": steps,
        "minimalInput": reduced or capture(r'replay token: "([^"]+)"'),
        "shrunk": bool(reduced),
        "replayCode": capture(r"^\s*rerun: (.+)$"),
        "invariantViolated": capture(r"(?:^FAIL |got violated )(.+)$"),
        "rawExcerpt": report,
    }


def run(root, *args):
    env = dict(
        os.environ,
        HOME=str(root.parent),
        TMPDIR=str(root.parent),
        BLOOD_TOOLCHAIN="local",
    )
    proc = subprocess.run(
        ["blood", *args],
        check=False,
        cwd=root,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=30,
    )
    return proc.returncode, proc.stdout.decode(errors="replace").strip()


def verify(p):
    results = []
    with tempfile.TemporaryDirectory(dir=".") as tmp:
        root = Path(tmp).resolve() / "project"
        root.mkdir()
        files = {}
        for f in p["files"]:
            rel = Path(f["filePath"])
            if (
                rel.is_absolute()
                or ".." in rel.parts
                or rel.suffix != ".blood"
                or rel in files
            ):
                raise ValueError("unsafe or duplicate Blood path")
            files[rel] = f["code"]
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_bytes(f["code"].encode())
        if not any(path.name in ("package.blood", "workspace.blood") for path in files):
            (root / "package.blood").write_text('Package { name: "ket" }\n')
        status, output = run(root, "check")
        if status:
            return {"ok": False, "typeErrors": ["blood check: " + output]}
        for w in p["witnesses"]:
            if not w["id"].startswith("blood:"):
                continue
            tag = "ket_" + os.urandom(12).hex()
            selected = []
            for f in p["files"]:
                offset = 0
                for n, decl in parse(
                    {
                        "module": f["moduleName"],
                        "filePath": f["filePath"],
                        "source": f["code"],
                    }
                ):
                    if decl and decl[0] == "test" and n["id"] == w["id"]:
                        keyword = next(
                            t.start() for t in lex(n["body"])[0] if t[0] == "test"
                        )
                        selected.append((Path(f["filePath"]), offset + keyword))
                    offset += len(n["body"])
            if len(selected) != 1:
                raise ValueError("expected exactly one projected Blood test")
            path, at = selected[0]
            code = files[path]
            (root / path).write_bytes(
                (code[:at] + f'@tag("{tag}")\n' + code[at:]).encode()
            )
            status, output = run(root, "test", "--tag", tag)
            (root / path).write_bytes(code.encode())
            rows = re.findall(
                r"^(?:ok )?listed=0 picked=1 executed=1 passed=([01]) failed=([01]) skipped=0 refused=0\b",
                output,
                re.MULTILINE,
            )
            if not (
                (status == 0 and rows == [("1", "0")])
                or (status == 1 and rows == [("0", "1")])
            ):
                raise ValueError("blood test did not execute one case: " + output)
            row = {
                "witnessId": w["id"],
                "description": w["description"],
                "passed": status == 0,
            }
            if status:
                row.update(error=output, counterexample=counterexample(w, output))
            results.append(row)
    return {"ok": all(r["passed"] for r in results), "witnessResults": results}


def handle(method, p):
    if method == "plugin/capabilities":
        return {
            "protocol": "ket.plugin/v2",
            "id": "blood",
            "extensions": [".blood"],
            "spanIndexed": True,
            "supportsVerify": True,
            "discoverTests": True,
            "packageContext": True,
            "verifierExecutable": "blood",
            "fixture": "pub fn example() -> u64 { 1 }\n",
        }
    if method == "plugin/parse_files":
        batches = [list(parse(f)) for f in p["files"]]
        index = index_nodes(n for batch in batches for n, _ in batch)
        for batch in batches:
            for n, decl in batch:
                resolve(n, decl, index)
        return {"files": [{"nodes": [n for n, _ in batch]} for batch in batches]}
    if method == "plugin/bind_edit":
        return bind(p)
    if method == "plugin/project_files":
        return {
            "files": [
                {
                    "moduleName": f["module"],
                    "fileName": f["filePath"],
                    "filePath": f["filePath"],
                    "generatedImports": [],
                    "code": "".join(
                        f["renderedBodies"][n["id"]]
                        for n in sorted(f["nodes"], key=lambda n: n["orderRank"])
                    ),
                }
                for f in p["files"]
            ]
        }
    if method == "plugin/discover_tests":
        return {"cases": list(discover(p["nodes"]))}
    if method == "plugin/verify":
        try:
            return verify(p)
        except (ValueError, OSError, subprocess.TimeoutExpired) as err:
            return {
                "ok": False,
                "typeErrors": [f"Blood verification unavailable: {err}"],
            }
    raise ValueError(method)


if __name__ == "__main__":
    for line in sys.stdin:
        request = json.loads(line)
        response = {"jsonrpc": "2.0", "id": request["id"]}
        try:
            response["result"] = handle(request["method"], request["params"])
        except (ValueError, KeyError, IndexError, TypeError) as error:
            response["error"] = {"code": -32602, "message": str(error)}
        print(json.dumps(response), flush=True)
