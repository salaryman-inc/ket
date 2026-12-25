"""Run the counterexamples against a disposable copy of the working tree."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

review = Path(__file__).resolve().parent
root = review.parent
with tempfile.TemporaryDirectory(prefix="ket-review-") as scratch:
    work = Path(scratch)
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copyfile(root / name, work / name)
    shutil.copytree(root / "crates", work / "crates",
                    ignore=shutil.ignore_patterns(".ket", "target", ".git"))
    shutil.copytree(root / "sample-messy-app" / "src", work / "sample-messy-app" / "src")
    tests = work / "crates" / "ket-daemon" / "tests"
    tests.mkdir(exist_ok=True)
    shutil.copyfile(review / "counterexamples.rs", tests / "counterexamples.rs")
    print("A passing probe reproduces the defect. Recheck failures after fixes.", flush=True)
    result = subprocess.run([
        "cargo", "test", "--locked", "--target-dir", root / "target",
        "-p", "ket-daemon", "--test", "counterexamples", "--",
        *sys.argv[1:],
    ], cwd=work)
    sys.exit(result.returncode)
