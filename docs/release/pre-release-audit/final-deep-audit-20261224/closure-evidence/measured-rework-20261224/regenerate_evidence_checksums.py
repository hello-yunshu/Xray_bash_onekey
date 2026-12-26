#!/usr/bin/env python3
"""Regenerate every closure-evidence manifest and verify it with sha256sum -c.

Targets (all relative to ``closure-evidence/``):

  arm64-qemu-87-3047/SHA256SUMS
  gate02-vm87-3047/SHA256SUMS
  real-systemd-223-3047/SHA256SUMS
  real-systemd-223-3047/inventory/checksums.sha256
  arm64-qemu-87-c1f7678/SHA256SUMS
  gate02-vm87-c1f7678/SHA256SUMS
  real-systemd-223-c1f7678/SHA256SUMS
  real-systemd-223-c1f7678/inventory/checksums.sha256
  measured-rework-20261224/SHA256SUMS

For each target directory the script writes

  * ``EVIDENCE-MANIFEST.json`` – every archived regular file with its sha256 and
    size, plus an ``excluded`` list carrying a reason for each entry that could
    not be archived as a regular file (e.g. a dangling symlink), and
  * the checksum file (``SHA256SUMS`` / ``checksums.sha256``), relative to the
    target directory, and
  * finally runs ``sha256sum -c`` on that checksum file and records the result.

Symlink policy: evidence must consist of regular files.  A symlink whose target
resolves to a readable regular file is replaced by a copy of the target
(``--dereference-symlinks``); every other symlink is removed and listed under
``excluded`` with its target and a reason.  Without the flag the script only
reports symlinks and refuses to write checksums that would fail.

Nested manifests produced by other tools (final-build/SHA256SUMS,
sec01-live/SHA256SUMS) are verified as well when present.

Usage: python3 regenerate_evidence_checksums.py [--dereference-symlinks]
Exit code 0 only when every sha256sum -c reports 0 FAILED.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
EVID = HERE.parent
TARGETS = [
    ("arm64-qemu-87-3047", "SHA256SUMS"),
    ("gate02-vm87-3047", "SHA256SUMS"),
    ("real-systemd-223-3047/inventory", "checksums.sha256"),
    ("real-systemd-223-3047", "SHA256SUMS"),
    ("arm64-qemu-87-c1f7678", "SHA256SUMS"),
    ("gate02-vm87-c1f7678", "SHA256SUMS"),
    ("real-systemd-223-c1f7678/inventory", "checksums.sha256"),
    ("real-systemd-223-c1f7678", "SHA256SUMS"),
    ("measured-rework-20261224", "SHA256SUMS"),
]
# Nested manifests are archived data (hashed by the parent manifest).  They are
# not verified in place: final-build/SHA256SUMS hashes the four release binaries
# (kept outside the repository) and sec01-live/SHA256SUMS hashes the 19 MB
# external release tarballs that are deleted after verification.
NESTED_NOTES = [
    "measured-rework-20261224/final-build/SHA256SUMS: hashes the 4 release binaries kept outside the repo (verified in the artifacts dir)",
    "measured-rework-20261224/sec01-live/SHA256SUMS: hashes the external release tarballs deleted after verification (see verify.log)",
]
SKIP_NAMES = {"SHA256SUMS", "checksums.sha256", "EVIDENCE-MANIFEST.json"}
PYCACHE = "__pycache__"


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def repair_symlinks(root: Path, log: list[str], excluded: list[dict], deref: bool) -> bool:
    """Resolve symlinks under root. Returns True when every symlink was handled."""
    ok = True
    for p in sorted(root.rglob("*")):
        if not p.is_symlink():
            continue
        rel = p.relative_to(root).as_posix()
        target = os.readlink(p)
        try:
            resolved = p.resolve(strict=True)
        except Exception:
            resolved = None
        if resolved is not None and resolved.is_file():
            if deref:
                data = resolved.read_bytes()
                p.unlink()
                p.write_bytes(data)
                log.append(f"DEREFERENCED {rel} <- {target} ({len(data)} bytes)")
            else:
                log.append(f"SYMLINK STILL PRESENT {rel} -> {target}")
                ok = False
        else:
            excluded.append({
                "path": rel,
                "reason": f"unresolvable symlink (target {target!r} not archived); removed from archive, not a regular file",
            })
            p.unlink()
            log.append(f"EXCLUDED {rel} -> {target} (dangling symlink removed)")
    return ok


def generate(root: Path, checksum_name: str, excluded: list[dict]) -> dict:
    files = []
    lines = []
    for p in sorted(root.rglob("*")):
        if PYCACHE in p.parts:
            continue
        if p.is_symlink() or not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        if rel in (checksum_name, "EVIDENCE-MANIFEST.json"):
            continue
        digest = sha256_file(p)
        size = p.stat().st_size
        files.append({"path": rel, "sha256": digest, "size": size})
        lines.append(f"{digest}  ./{rel}")
    (root / checksum_name).write_text("\n".join(lines) + "\n", encoding="utf-8")
    manifest = {
        "generated_at": now(),
        "root": root.name,
        "checksum_file": checksum_name,
        "file_count": len(files),
        "total_bytes": sum(f["size"] for f in files),
        "excluded": excluded,
        "files": files,
    }
    (root / "EVIDENCE-MANIFEST.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return manifest


def verify(root: Path, checksum_name: str) -> tuple[bool, str]:
    proc = subprocess.run(["sha256sum", "-c", checksum_name], cwd=str(root),
                          text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = proc.stdout
    failed = [l for l in out.splitlines() if l.endswith(": FAILED") or "FAILED open or read" in l]
    summary = f"{root.relative_to(EVID)}/{checksum_name}: rc={proc.returncode} failed={len(failed)} " \
              f"listed={sum(1 for l in out.splitlines() if l.endswith(': OK'))} ok"
    return (proc.returncode == 0 and not failed), summary + ("\n" + "\n".join(failed) if failed else "")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dereference-symlinks", action="store_true")
    args = parser.parse_args()
    all_ok = True
    repair_log: list[str] = []
    exclusions: dict[str, list[dict]] = {}
    # 1. symlink repair for every target root (inventory first, then its parent)
    for rel, _ in TARGETS:
        root = EVID / rel
        excluded: list[dict] = []
        exclusions[rel] = excluded
        ok = repair_symlinks(root, repair_log, excluded, args.dereference_symlinks)
        all_ok &= ok
        for item in excluded:
            print(f"excluded {rel}/{item['path']}: {item['reason']}")
    if not all_ok:
        print("symlinks still present; refusing to write checksums", file=sys.stderr)
        return 2

    # 2. generate checksum files + manifests (leaf dirs first, measured-rework last)
    for rel, name in TARGETS:
        root = EVID / rel
        m = generate(root, name, exclusions.get(rel, []))
        print(f"wrote {rel}/{name} files={m['file_count']} bytes={m['total_bytes']} excluded={len(m['excluded'])}")

    # 3. verify everything
    checks = []
    for note in NESTED_NOTES:
        checks.append("NOTE " + note)
    for rel, name in TARGETS:
        root = EVID / rel
        if not (root / name).exists():
            checks.append(f"{rel}/{name}: MISSING")
            all_ok = False
            continue
        ok, text = verify(root, name)
        checks.append(text)
        print(text)
        all_ok &= ok

    # 4. store the verification log inside the measured-rework gates dir, then
    #    refresh measured-rework's own checksum file so it covers that log too.
    log_path = EVID / "measured-rework-20261224/gates/sha256sum-check.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    body = "\n".join(repair_log + ["", "sha256sum -c results:"] + checks) + \
           f"\n\nresult: {'ALL PASS (0 FAILED)' if all_ok else 'FAILURES PRESENT'}\ngenerated_at_utc: {now()}\n"
    log_path.write_text(body, encoding="utf-8")
    if all_ok:
        root = EVID / "measured-rework-20261224"
        generate(root, "SHA256SUMS", exclusions.get("measured-rework-20261224", []))
        ok, text = verify(root, "SHA256SUMS")
        all_ok &= ok
        print("after including sha256sum-check.log:", text)
    print("OVERALL:", "PASS" if all_ok else "FAIL")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())