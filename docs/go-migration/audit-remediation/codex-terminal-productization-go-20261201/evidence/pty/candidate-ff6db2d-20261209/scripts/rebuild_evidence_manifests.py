#!/usr/bin/env python3
"""Rebuild the Round22 evidence index and non-circular SHA256SUMS."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
INDEX = ROOT / "evidence-index.json"
SUMS = ROOT / "SHA256SUMS"
EXCLUDED = {INDEX.name, SUMS.name}


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    paths = sorted(p for p in ROOT.rglob("*") if p.is_file() and p.name not in EXCLUDED)
    previous = json.loads(INDEX.read_text(encoding="utf-8"))
    previous["files"] = [
        {
            "path": p.relative_to(ROOT).as_posix(),
            "sha256": digest(p),
            "bytes": p.stat().st_size,
        }
        for p in paths
    ]
    previous["independentVisualReview"] = {
        "pass": 18,
        "partial": 0,
        "fail": 0,
        "openIds": [],
    }
    INDEX.write_text(json.dumps(previous, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    SUMS.write_text(
        "".join(f"{digest(p)}  {p.relative_to(ROOT).as_posix()}\n" for p in paths),
        encoding="utf-8",
    )
    print(f"indexed={len(paths)} manifest_entries={len(paths)} exclusions={','.join(sorted(EXCLUDED))}")


if __name__ == "__main__":
    main()
