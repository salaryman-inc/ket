"""Content fingerprint of a disposable source tree, independent of timestamps."""
import hashlib
import os


def fingerprint(root):
    digest = hashlib.sha256()
    size = 0
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            value = b"L" + os.readlink(path).encode()
        elif path.is_file():
            value = b"F" + path.read_bytes()
            size += len(value) - 1
        else:
            continue
        digest.update(path.relative_to(root).as_posix().encode() + b"\0" + hashlib.sha256(value).digest())
    return digest.hexdigest(), size
