#!/usr/bin/env python3
"""Build the final candidate release artifacts and archive their manifest.

Runs the repository's own ``packaging/build-go-release.sh`` with the candidate
VERSION into a directory OUTSIDE the repository (work/ must not pollute git
status), then copies manifest.json, SHA256SUMS and the complete build stdout into
``final-build/``.  ``build.log`` is prefixed with the candidate commit and tree
hash so the archived build is explicitly bound to the frozen candidate.

Usage: python3 build_candidate_artifacts.py [--out DIR] [--version X]
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[5]
DEFAULT_VERSION = "0.3.0-rc.3-measured-rework-20261226"


def pick_go() -> str:
    """Return a go binary that is really go1.27.4 under GOTOOLCHAIN=local."""
    import glob
    cands = []
    for root in (os.environ.get("GOMODCACHE"), str(Path(os.environ.get("GOPATH", "")) / "pkg/mod"),
                 "/home/user/gopath/pkg/mod"):
        if root:
            cands += glob.glob(str(Path(root) / "golang.org/toolchain@v0.0.1-go1.27.4.*/bin/go"))
    cands += ["/opt/go/bin/go", "/usr/local/go/bin/go"]
    for cand in cands:
        if not Path(cand).exists():
            continue
        try:
            ver = subprocess.check_output([cand, "version"], text=True,
                                          env={**os.environ, "GOTOOLCHAIN": "local"})
        except Exception:
            continue
        if "go1.27.4" in ver:
            return cand
    return "go"


def git(*args: str) -> str:
    return subprocess.check_output(["git", "-C", str(REPO), *args], text=True).strip()


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="")
    parser.add_argument("--version", default=DEFAULT_VERSION)
    args = parser.parse_args()
    commit = git("rev-parse", "HEAD")
    tree = git("rev-parse", "HEAD^{tree}")
    dirty = git("status", "--porcelain", "--untracked-files=no")
    if dirty:
        print("error: tracked working tree is dirty; refusing to build the candidate artifacts", file=sys.stderr)
        return 2
    out = Path(args.out) if args.out else Path(tempfile.mkdtemp(prefix=f"final-build-{commit[:10]}-"))
    out = out.resolve()
    if str(out).startswith(str(REPO) + os.sep):
        print("error: --out must be outside the repository so git status stays clean", file=sys.stderr)
        return 2
    env = dict(os.environ)
    env["VERSION"] = args.version
    env["GO"] = pick_go()
    started = now()
    proc = subprocess.run(["bash", "packaging/build-go-release.sh", str(out)], cwd=str(REPO),
                          env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    body = proc.stdout
    if proc.returncode != 0:
        print(body, file=sys.stderr)
        return 1
    for name in ("manifest.json", "SHA256SUMS"):
        shutil.copyfile(out / name, HERE / "final-build" / name)
    log_lines = [
        f"candidate_commit: {commit}",
        f"source_tree_hash: {tree}",
        f"started_at_utc: {started}",
        f"finished_at_utc: {now()}",
        f"command: VERSION={args.version} packaging/build-go-release.sh {out}",
        f"binary_sha256: {(__import__('json')).dumps({k: v for k, v in __import__('json').loads((out / 'manifest.json').read_text())['assets'].items()}, sort_keys=True)}",
        "--- build output ---",
        body.rstrip("\n"),
        f"exit_code: {proc.returncode}",
    ]
    (HERE / "final-build" / "build.log").write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    print(f"artifacts written to {out}")
    print((out / "SHA256SUMS").read_text())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())