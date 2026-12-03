#!/usr/bin/env python3
"""Build a SHA-256 index of every evidence file in this run.

The index is the redaction gate as well: any file that contains a live share
URI, a UUID or the fixture mailbox fails the build instead of being indexed, so
the committed evidence cannot leak a credential.

Usage: build_index.py --root <evidence dir> --out <json> --run-id <id> [--extra k=v]
"""
import argparse
import hashlib
import json
import os
import re
import sys

FORBIDDEN = [
    (re.compile(rb"vless://(?!<redacted>)"), "unredacted share URI"),
    (re.compile(rb"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"), "uuid"),
    (re.compile(rb"[A-Za-z0-9._%+-]+@hey\.run"), "fixture mailbox"),
    (re.compile(rb"BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY"), "private key"),
]
TEXT_SUFFIXES = {".log", ".txt", ".json", ".sh", ".py", ".md", ".jsonl"}

# The tools below necessarily contain the detection patterns themselves (the
# share-URI regex, the fixture mailbox literal). They are source, not captured
# output, so they are exempt from the scan; everything else is not.
PATTERN_SOURCES = {"build_index.py", "pty_capture.py", "png_cell_check.py",
                   "pty_render.py", "rtl_render.py", "gap_classify.py"}

UUID_RE = re.compile(rb"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
URI_RE = re.compile(rb"vless://[^\s\"']+")
MAIL_RE = re.compile(rb"[A-Za-z0-9._%+-]+@hey\.run")
# Reality public material: not a secret on its own, but evidence should not
# carry a usable-looking profile either.
HOST_RE = re.compile(rb"/(?:home|Users|root)/[A-Za-z0-9._-]+")
REALITY_RE = re.compile(rb"(public-key:\s*|pbk=|publicKey[\"']?\s*[:=]\s*[\"']?|short-id:\s*|sid=)[A-Za-z0-9_\-]{6,}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--extra", action="append", default=[])
    ap.add_argument("--redact", action="store_true",
                    help="rewrite credentials in captured text files before indexing")
    args = ap.parse_args()

    redacted = []
    if args.redact:
        for dirpath, _dirnames, filenames in os.walk(args.root):
            for name in sorted(filenames):
                path = os.path.join(dirpath, name)
                if os.path.splitext(name)[1].lower() not in TEXT_SUFFIXES:
                    continue
                if name in PATTERN_SOURCES:
                    continue
                raw = open(path, "rb").read()
                new = UUID_RE.sub(b"<uuid>", raw)
                new = URI_RE.sub(b"vless://<redacted>", new)
                new = MAIL_RE.sub(b"<email>", new)
                new = REALITY_RE.sub(lambda m: m.group(1) + b"<redacted>", new)
                new = HOST_RE.sub(b"/home/<user>", new)
                if new != raw:
                    open(path, "wb").write(new)
                    redacted.append({"path": os.path.relpath(path, args.root),
                                     "bytes": len(new)})

    files = []
    violations = []
    total = 0
    # The index must not list itself: it is written after this walk, so any
    # self-entry would carry the previous run's hash and fail verification.
    out_abs = os.path.abspath(args.out)
    for dirpath, _dirnames, filenames in os.walk(args.root):
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            if os.path.abspath(path) == out_abs:
                continue
            rel = os.path.relpath(path, args.root)
            if rel.endswith(".pyc") or "/__pycache__/" in rel:
                continue
            data = open(path, "rb").read()
            total += len(data)
            entry = {
                "path": rel,
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
            if name in PATTERN_SOURCES:
                pass
            elif os.path.splitext(name)[1].lower() in TEXT_SUFFIXES:
                for pattern, label in FORBIDDEN + [(REALITY_RE, "reality public key"), (HOST_RE, "host home path")]:
                    if pattern.search(data):
                        violations.append({"path": rel, "reason": label})
            files.append(entry)

    payload = {
        "schemaVersion": 1,
        "runId": args.run_id,
        "fileCount": len(files),
        "totalBytes": total,
        "redactedFiles": redacted,
        "redactionViolations": violations,
        "files": files,
    }
    for item in args.extra:
        key, _, value = item.partition("=")
        payload[key] = value
    json.dump(payload, open(args.out, "w", encoding="utf-8"), indent=2)
    print("indexed %d files (%d bytes) -> %s" % (len(files), total, args.out))
    if redacted:
        print("redacted %d captured file(s)" % len(redacted))
    if violations:
        for v in violations[:10]:
            print("REDACTION %s: %s" % (v["path"], v["reason"]))
        return 1
    print("redaction: clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
