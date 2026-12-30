"""Bind the optional compatibility workers to a specific CLI build."""

import hashlib
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
for name in ("ts", "rust", "python", "svelte", "blood", "hcl", "container", "kubernetes"):
    binary = root / f"ket-lang-{name}"
    if not binary.is_file():
        binary = binary.with_suffix(".exe")
    print(f"{name}={hashlib.sha512(binary.read_bytes()).hexdigest()}")
