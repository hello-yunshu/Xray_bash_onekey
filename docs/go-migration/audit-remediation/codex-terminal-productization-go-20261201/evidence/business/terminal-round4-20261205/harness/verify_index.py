#!/usr/bin/env python3
"""Verify the delivered round-4 evidence against its own index.

Two independent checks, both read-only:

1. every file listed in the index still has the recorded SHA-256 and byte size,
2. no file in the tree has gained one the index does not know about.

The credential rescan lives in index_round4.py and is re-run there; this script
answers the narrower question "is this tree the one that was hashed".

Usage: verify_index.py --root <evidence dir> --index <index.json>
"""
import argparse
import hashlib
import json
from pathlib import Path


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--index", type=Path, required=True)
    args = parser.parse_args()

    index = json.loads(args.index.read_text(encoding="utf-8"))
    expected = {entry["path"]: entry for entry in index["files"]}
    actual = {
        path.relative_to(args.root).as_posix(): path
        for path in args.root.rglob("*")
        if path.is_file() and path.name != args.index.name
    }

    missing = sorted(set(expected) - set(actual))
    extra = sorted(set(actual) - set(expected))
    changed = []
    for relative, entry in sorted(expected.items()):
        path = actual.get(relative)
        if path is None:
            continue
        if path.stat().st_size != entry["bytes"] or sha256(path) != entry["sha256"]:
            changed.append(relative)

    print("index files: %d, tree files: %d" % (len(expected), len(actual)))
    print("missing: %d, extra: %d, changed: %d" % (len(missing), len(extra), len(changed)))
    for label, rows in (("MISSING", missing), ("EXTRA", extra), ("CHANGED", changed)):
        for relative in rows:
            print("  %s %s" % (label, relative))
    print("candidate: %s" % index.get("candidate", {}).get("productCommit", "not embedded"))
    ok = not (missing or extra or changed)
    print("RESULT: %s" % ("evidence tree matches its index" if ok else "MISMATCH"))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
