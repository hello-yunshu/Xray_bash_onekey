#!/usr/bin/env python3
"""Scan the closure evidence trees for raw ANSI/terminal control bytes.

Rules:
* Text-like files: a file is treated as text unless it contains a NUL byte or
  has one of the binary suffixes below.  Every text file must be free of ESC
  (0x1b) and of C0 control bytes other than TAB/LF/CR.
* Binary files (archives, DER certificate requests, signatures, compiled
  caches) are listed under "binary (skipped)" with the reason and are not
  expected to be terminal logs.
* Symbolic links are reported as findings: evidence must contain regular files
  only (a link to a host path is not portable evidence).
* Exit code 0 only when zero text findings and zero symlinks.

Usage: python3 scan_evidence_ansi.py [--root DIR ...]
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
EVID = HERE.parent
DEFAULT_ROOTS = [
    "measured-rework-20261224",
    "real-systemd-223-3047",
    "gate02-vm87-3047",
    "arm64-qemu-87-3047",
    "real-systemd-223-c1f7678",
    "gate02-vm87-c1f7678",
    "arm64-qemu-87-c1f7678",
]
BINARY_SUFFIXES = {
    ".gz", ".tgz", ".tar", ".zip", ".xz", ".zst", ".bin", ".pyc", ".png", ".jpg",
    ".jpeg", ".gif", ".pdf", ".o", ".a", ".so", ".csr", ".der", ".p12", ".key",
}
ALLOWED = {0x09, 0x0A, 0x0D}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", action="append", default=[])
    args = parser.parse_args()
    roots = [EVID / r for r in (args.root or DEFAULT_ROOTS)]
    text_findings: list[str] = []
    symlinks: list[str] = []
    binaries: list[str] = []
    scanned = 0
    for root in roots:
        if not root.exists():
            print(f"MISSING ROOT: {root}")
            text_findings.append(f"MISSING ROOT {root}")
            continue
        for p in sorted(root.rglob("*")):
            rel = p.relative_to(EVID)
            if p.is_symlink():
                symlinks.append(f"{rel} -> {p.readlink()}")
                continue
            if not p.is_file():
                continue
            data = p.read_bytes()
            scanned += 1
            if p.suffix.lower() in BINARY_SUFFIXES or b"\x00" in data:
                binaries.append(f"{rel} ({len(data)} bytes)")
                continue
            bad = [(i, b) for i, b in enumerate(data) if b == 0x1B or (b < 0x20 and b not in ALLOWED) or b == 0x7F]
            if bad:
                text_findings.append(f"{rel}: {len(bad)} control byte(s), first at offset {bad[0][0]} = 0x{bad[0][1]:02x}")
    print(f"scanned files: {scanned}")
    print(f"text files with ANSI/control bytes: {len(text_findings)}")
    for item in text_findings:
        print("  FINDING " + item)
    print(f"symbolic links: {len(symlinks)}")
    for item in symlinks:
        print("  FINDING symlink " + item)
    print(f"binary files skipped (not terminal logs): {len(binaries)}")
    for item in binaries:
        print("  binary " + item)
    ok = not text_findings and not symlinks
    print("RESULT:", "PASS (0 ANSI/control findings, 0 symlinks)" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())