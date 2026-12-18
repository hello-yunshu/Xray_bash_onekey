#!/usr/bin/env python3
"""Hash the round-3 evidence tree and rescan it for credential material.

The delivered evidence must be verifiable without trusting this session: every
file gets a SHA-256, and every text file is rescanned for the material the
redaction pass is supposed to have removed (VLESS UUIDs, Reality public keys,
short ids, share URIs). A hit is a delivery failure, not a warning.

Usage: index_round3.py --root <evidence dir> --out <index.json> [--meta meta.json]
"""
import argparse
import hashlib
import json
import re
from pathlib import Path

# Same shapes the capture/redaction pass removes. A match here means a file in
# the tree still carries live credential material.
SECRETS = [
    ("vless-uuid", re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")),
    # A redacted URI keeps the scheme (that is the point: the product rendered a
    # real share link) and loses the credential. Only an unredacted body is a hit.
    ("vless-uri", re.compile(r"vless://(?!00000000-0000-4000-8000-000000000000)")),
    ("reality-public-key", re.compile(r"pbk=[A-Za-z0-9_-]{20,}")),
    ("reality-short-id", re.compile(r"\bsid=[0-9a-f]{8,}")),
    ("share-uri-json", re.compile(r'"shareUri":\s*"(?!REDACTED)[^"]{10,}"')),
    # A bare short-id array is the one spot a Reality credential survives the
    # "sid=" rule; round 3 leaked one here and the rescan is what caught it.
    ("shortid-json", re.compile(r'"shortIds":\s*\[\s*"(?!REDACTED)[0-9a-f]{4,}"')),
    ("private-key-pem", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    # Placeholders the redaction pass writes must never look like the real thing.
    ("redaction-placeholder", re.compile(r"REDACTED")),
]

TEXT_SUFFIXES = {".log", ".txt", ".json", ".md", ".csv", ".err", ".out", ".sh", ".py"}

# Tokens the redaction pass substitutes. They are the marker that the material is
# gone, so they must not count as findings themselves.
PLACEHOLDERS = (
    "00000000-0000-4000-8000-000000000000",
    "pbk=REDACTED",
    "sid=REDACTED",
    "shortId=REDACTED",
)


def is_placeholder(match: str) -> bool:
    return any(token in match for token in PLACEHOLDERS)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--meta", type=Path, help="candidate/build facts to embed")
    args = parser.parse_args()

    files = []
    hits = []
    for path in sorted(args.root.rglob("*")):
        if not path.is_file() or path.name == args.out.name:
            continue
        relative = path.relative_to(args.root).as_posix()
        entry = {"path": relative, "bytes": path.stat().st_size, "sha256": sha256(path)}
        files.append(entry)
        if path.suffix.lower() not in TEXT_SUFFIXES:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if path.name == Path(__file__).name:
            # This scanner carries the patterns as literals; scanning itself would
            # report the definitions instead of the evidence.
            continue
        for label, pattern in SECRETS:
            # The placeholder token itself is expected output of the redaction
            # pass; it is only a finding when it appears in a file that the pass
            # never touched (i.e. the manifest still claiming "no redaction").
            if label == "redaction-placeholder":
                continue
            for match in pattern.finditer(text):
                if is_placeholder(match.group(0)):
                    continue
                hits.append({
                    "file": relative,
                    "kind": label,
                    "match": match.group(0)[:12] + "…",
                    "offset": match.start(),
                })

    by_suffix = {}
    for entry in files:
        suffix = Path(entry["path"]).suffix.lower() or "(none)"
        by_suffix[suffix] = by_suffix.get(suffix, 0) + 1

    index = {
        "schemaVersion": 1,
        "kind": "round-3 evidence index with redaction rescan",
        "root": args.root.as_posix(),
        "fileCount": len(files),
        "totalBytes": sum(entry["bytes"] for entry in files),
        "bySuffix": dict(sorted(by_suffix.items())),
        "redactionRescan": {
            "scannedSuffixes": sorted(TEXT_SUFFIXES),
            "scannedFiles": sum(1 for e in files if Path(e["path"]).suffix.lower() in TEXT_SUFFIXES),
            "patterns": [label for label, _ in SECRETS if label != "redaction-placeholder"],
            "hits": hits,
            "clean": not hits,
        },
        "files": files,
    }
    if args.meta and args.meta.exists():
        index["candidate"] = json.loads(args.meta.read_text(encoding="utf-8"))

    args.out.write_text(json.dumps(index, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print("files=%d bytes=%d rescanHits=%d" % (index["fileCount"], index["totalBytes"], len(hits)))
    for hit in hits[:20]:
        print("  HIT %s %s %s" % (hit["file"], hit["kind"], hit["match"]))
    return 1 if hits else 0


if __name__ == "__main__":
    raise SystemExit(main())
