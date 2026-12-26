#!/usr/bin/env python3
"""Re-run the SEC-01 live external manifest-signature check on the candidate commit.

Fetches the latest external ``hello-yunshu/Xray_bash_onekey_Nginx`` release
manifest, its SHA256SUMS and both arch assets into a temporary directory,
verifies the Ed25519 manifest signature with the repository's own preflight
script (same trust anchor: internal/release/signature.go), verifies all asset
checksums, archives release-manifest.json + SHA256SUMS + verify.log under
``sec01-live/`` and deletes the ~19 MB tarballs afterwards.

Usage: python3 verify_sec01_live.py [--tag vYYYY.MM.DD.NNNN]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[5]
OUT = HERE / "sec01-live"
REPO_NAME = "hello-yunshu/Xray_bash_onekey_Nginx"
ASSETS = ("xray-nginx-custom-arm.tar.gz", "xray-nginx-custom-x86.tar.gz")


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def git(*args: str) -> str:
    return subprocess.check_output(["git", "-C", str(REPO), *args], text=True).strip()


def fetch(url: str, dest: Path) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "xray-audit-sec01"})
    with urllib.request.urlopen(req, timeout=120) as resp, dest.open("wb") as fh:
        shutil.copyfileobj(resp, fh)


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tag", default="")
    args = parser.parse_args()
    commit = git("rev-parse", "HEAD")
    tree = git("rev-parse", "HEAD^{tree}")
    tag = args.tag
    if not tag and (OUT / "release-manifest.json").exists():
        tag = json.loads((OUT / "release-manifest.json").read_text(encoding="utf-8")).get("tag", "")
    if not tag:
        print("no tag given and no previous manifest available", file=sys.stderr)
        return 2
    base = f"https://github.com/{REPO_NAME}/releases/download/{tag}"
    tmp = Path(tempfile.mkdtemp(prefix="sec01-live-"))
    try:
        fetch(f"{base}/release-manifest.json", tmp / "release-manifest.json")
        fetch(f"{base}/SHA256SUMS", tmp / "SHA256SUMS")
        for name in ASSETS:
            fetch(f"{base}/{name}", tmp / name)
        sig = subprocess.run(
            ["bash", "scripts/preflight_manifest_signature.sh", str(tmp / "release-manifest.json"),
             "internal/release/signature.go"],
            cwd=str(REPO), text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        sums = subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=str(tmp), text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        sums_lines = [l for l in sums.stdout.splitlines() if l.strip()]
        sums_failed = [l for l in sums_lines if "FAILED" in l]
        manifest = json.loads((tmp / "release-manifest.json").read_text(encoding="utf-8"))
        sums_map = {}
        for line in (tmp / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
            m = re.match(r"^([0-9a-f]{64})\s+\*?(\S+)$", line.strip())
            if m:
                sums_map[m.group(2)] = m.group(1)
        manifest_sha = sha256_file(tmp / "release-manifest.json")
        sizes = {n: (tmp / n).stat().st_size for n in ASSETS}
        hashes = {n: sha256_file(tmp / n) for n in ASSETS}
        ok = sig.returncode == 0 and sums.returncode == 0 and not sums_failed \
            and sums_map.get("release-manifest.json") == manifest_sha
        OUT.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(tmp / "release-manifest.json", OUT / "release-manifest.json")
        shutil.copyfile(tmp / "SHA256SUMS", OUT / "SHA256SUMS")
        lines = [
            f"verified_at_utc: {now()}",
            f"candidate_commit: {commit}",
            f"product_commit: {commit}",
            f"source_tree_hash: {tree}",
            f"tag: {tag}",
            f"source: https://github.com/{REPO_NAME}/releases/tag/{tag}",
            "signature_command: bash scripts/preflight_manifest_signature.sh release-manifest.json internal/release/signature.go",
            f"signature_rc: {sig.returncode}",
            f"signature_output: {sig.stdout.strip()}",
            "sha256sums_command: sha256sum -c SHA256SUMS",
            f"sha256sums_rc: {sums.returncode}",
            *sums_lines,
            f"manifest_sha256_matches_sha256sums: {manifest_sha}",
            f"downloaded_assets_sha256arm: {hashes[ASSETS[0]]}",
            f"downloaded_assets_sha256x86: {hashes[ASSETS[1]]}",
            f"downloaded_bytes: arm={sizes[ASSETS[0]]} x86={sizes[ASSETS[1]]}",
            "download_method: direct GitHub release asset URL via urllib (HTTP 200); 19MB tarballs deleted after verification",
            "manifest_tags_and_assets:",
            f"{manifest.get('tag')}",
        ]
        for a in manifest.get("assets", []):
            lines.append(f"{a.get('filename')} {a.get('size_bytes')} {a.get('sha256')}")
        lines.append(f"result: {'PASS' if ok else 'FAIL'}")
        (OUT / "verify.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
        print("\n".join(lines))
        return 0 if ok else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())