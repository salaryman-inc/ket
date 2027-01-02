"""Exercise native container workers using only test keys and a disposable home."""
import hashlib
import io
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import zipfile
import zlib
import urllib.request


def archive(word, bomb=0, member="word/document.xml"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(zipfile.ZipInfo(member),
                   f"<p>{word}</p>", compress_type=zipfile.ZIP_DEFLATED)
        z.writestr(zipfile.ZipInfo("assets/photo"), pixels)
        if bomb:
            z.writestr(zipfile.ZipInfo("bomb"), bytes(bomb), compress_type=zipfile.ZIP_DEFLATED)
    return buf.getvalue()


def stream(data, fields=b""):
    return (b"<< " + fields + b" /Length %d >>\nstream\n" % len(data)
            + data + b"\nendstream")


def pdf(word, compressed=False):
    buf = bytearray(b"%PDF-1.7\n%\xe3\xe2\xcf\xd3\n")
    offsets = []
    page = b"<< /Type /Page /Parent 2 0 R /Contents %d 0 R >>"
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 /MediaBox [0 0 256 256] "
        b"/Resources << /XObject << /Im 7 0 R >> /Font << /F 8 0 R >> >> >>",
        page % 5, page % 6, stream(b"/Im Do"), stream(b"BT /F 12 Tf (" + word + b") Tj ET"),
        stream(pixels, b"/Type /XObject /Subtype /Image /Width 256 /Height 256 "
                       b"/ColorSpace /DeviceGray /BitsPerComponent 8"),
        b"<< /Type /Font /Subtype /TrueType /BaseFont /Fixture /FontDescriptor 9 0 R >>",
        b"<< /Type /FontDescriptor /FontName /Fixture /FontFile2 10 0 R >>",
        stream(b"synthetic font payload"),
    ]
    for i, obj in enumerate(objects, 1):
        offsets.append(len(buf))
        buf.extend(b"%d 0 obj\n" % i + obj + b"\nendobj\n")
    start = len(buf)
    if compressed:
        rows = b"\0" * 7 + b"".join(b"\1" + n.to_bytes(4, "big") + b"\0\0"
                                     for n in offsets + [start])
        buf.extend(b"11 0 obj\n" + stream(zlib.compress(rows), b"/Type /XRef /W [1 4 2] "
                   b"/Filter /FlateDecode /Size 12 /Root 1 0 R") + b"\nendobj\n")
    else:
        buf.extend(b"xref\n0 11\n0000000000 65535 f \n")
        for n in offsets:
            buf.extend(b"%010d 00000 n \n" % n)
        buf.extend(b"trailer\n<< /Size 11 /Root 1 0 R >>\n")
    return bytes(buf) + b"startxref\n%d\n" % start + b"%%EOF\n"


def run(*args, cwd=None):
    return subprocess.check_output([ket, *args], cwd=cwd or root, text=True)


def audit_summaries(repo):
    daemon = json.loads((repo / ".ket/daemon.json").read_bytes())
    req = urllib.request.Request(daemon["addr"] + "/api/ui/state",
                                 headers={"Authorization": "Bearer " + daemon["token"]})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=15) as response:
        audit = json.load(response)["auditLog"]["entries"]
    return [s for entry in audit for s in entry["resourceSummaries"].values()]


def assert_container_summaries(summaries):
    assert any("changed word/document.xml" in s for s in summaries), summaries
    assert all(any("changed " + member in s for s in summaries) for member in members.values()), summaries
    assert sum("changed page 2" in s for s in summaries) == 2, summaries


def manifests(repo=None):
    chunks = (repo or root) / ".ket/objects/chunks"
    paths = [*(chunks / "manifests").glob("*/*.json"), *(chunks / "packs").glob("*.kcpack")]
    output = subprocess.check_output([reader, *paths], cwd=repo or root, text=True)
    return {m["sha512"]: m for m in map(json.loads, output.splitlines())}


def leaves(index, data):
    return {item["sha512"]: item["byteLen"] for item in
            index[hashlib.sha512(data).hexdigest()]["tree"]["leaves"]}


ket, scratch, key, binaries, reader = sys.argv[1:]
tmp = Path(scratch)
root = tmp / "containers"
root.mkdir()
home = tmp / "container-home"
os.environ["KET_HOME"] = str(home)
pixels = random.Random(165).randbytes(65536)
run("plugin", "source", "add", "fixture", tmp / "catalog", "--public-key", key)
(root / "NOTICE").write_text("unclaimed")
run("init", "--auto-install-plugins")
assert not any((home / "plugins" / name).exists() for name in ("archive", "pdf"))
root = tmp / "documents"
root.mkdir()
members = {"a.docx": "word/document.xml", "a.xlsx": "xl/worksheets/sheet1.xml",
           "a.epub": "OEBPS/chapter.xhtml", "a.usdz": "metadata.xml"}
before = {name: archive("old", member=member) for name, member in members.items()}
after = {name: archive("new text", member=member) for name, member in members.items()}
for name in ["a.pdf", "stream.pdf"]:
    before[name] = pdf(b"old", name == "stream.pdf")
    after[name] = pdf(b"new text", name == "stream.pdf")
bad = {"bomb.zip": archive("old", 2**21), "ratio.zip": archive("old", 65536), "bad.zip": before["a.docx"][:-2],
       "encrypted.zip": before["a.docx"].replace(b"PK\x03\x04\x14\0\0", b"PK\x03\x04\x14\0\1"),
       "cycle.pdf": before["a.pdf"].replace(b"[3 0 R", b"[2 0 R"),
       "bad.pdf": before["a.pdf"][:-6],
       "encrypted.pdf": before["a.pdf"].replace(b"trailer\n<<", b"trailer\n<< /Encrypt 6 0 R")}
for name, data in {**before, **bad}.items():
    (root / name).write_bytes(data)
for worker, fixture in [("archive", "a.docx"), ("pdf", "a.pdf")]:
    run("plugin", "test", Path(binaries) / (worker + (".exe" if os.name == "nt" else "")),
        "--fixture", fixture)
run("init", "--auto-install-plugins")
assert all((home / "plugins" / name).exists() for name in ("archive", "pdf"))
old = manifests()
for name, data in bad.items():
    assert len(leaves(old, data)) == 1, name
for name, data in after.items():
    (root / name).write_bytes(data)
diff = run("diff")
assert all("changed " + member in diff for member in members.values()), diff
assert diff.count("changed page 2") == 2 and "changed page 1" not in diff, diff
assert "old" in diff and "new text" in diff, diff
run("daemon", "start", ".")
try:
    run("land", "-m", "Edit containers")
    assert_container_summaries(audit_summaries(root))
finally:
    run("daemon", "stop")
new = manifests()
for name, data in after.items():
    a, b = leaves(old, before[name]), leaves(new, data)
    assert len(a) >= (10 if name.endswith(".pdf") else 5), (name, a)
    assert sum(a[k] for k in a.keys() & b.keys()) >= len(pixels) * .9
    if name.endswith(".pdf"):
        assert len(a.keys() & b.keys()) == 10
        font = b"10 0 obj\n" + stream(b"synthetic font payload") + b"\nendobj\n"
        assert hashlib.sha512(font).hexdigest() in a.keys() & b.keys()
    else:
        assert hashlib.sha512(pixels).hexdigest() in a.keys() & b.keys()
        assert hashlib.sha512(b"<p>old</p>").hexdigest() in a
standalone = tmp / "documents-standalone"
standalone.mkdir()
for name, data in {**before, **bad}.items():
    (standalone / name).write_bytes(data)
run("init", "--auto-install-plugins", cwd=standalone)
for name, data in after.items():
    (standalone / name).write_bytes(data)
standalone_diff = run("diff", cwd=standalone)
assert all("changed " + member in standalone_diff for member in members.values()), standalone_diff
assert standalone_diff.count("changed page 2") == 2 and "changed page 1" not in standalone_diff, standalone_diff
run("land", "-m", "Edit containers", cwd=standalone)
assert not (standalone / ".ket/daemon.json").exists(), "standalone land must not start a daemon"
run("daemon", "start", ".", cwd=standalone)
try:
    assert_container_summaries(audit_summaries(standalone))
finally:
    run("daemon", "stop", cwd=standalone)
(home / "plugins").rename(home / "absent")
(tmp / "catalog").rename(tmp / "disconnected")
os.environ["KET_OFFLINE"] = "1"
run("checkout", "F0", "--offline", "--out", "../recovered")
for name, data in {**before, **bad}.items():
    assert (tmp / "recovered" / name).read_bytes() == data
frontier = json.loads((root / ".ket-lens/manifest.json").read_bytes())["baseFrontier"]
run("checkout", frontier, "--offline", "--out", "../updated")
for name, data in after.items():
    assert (tmp / "updated" / name).read_bytes() == data
run("checkout", "F0", "--offline", "--out", "../standalone-recovered", cwd=standalone)
for name, data in {**before, **bad}.items():
    assert (tmp / "standalone-recovered" / name).read_bytes() == data
standalone_frontier = json.loads((standalone / ".ket-lens/manifest.json").read_bytes())["baseFrontier"]
run("checkout", standalone_frontier, "--offline", "--out", "../standalone-updated", cwd=standalone)
for name, data in after.items():
    assert (tmp / "standalone-updated" / name).read_bytes() == data
(tmp / "disconnected").rename(tmp / "catalog")
