#!/usr/bin/env python3
"""Clean-source snapshot check (audit items H-01 / H-02).

Release evidence must be produced from a clean checkout at a frozen commit,
not from a dirty working tree. This script:

  * resolves HEAD in the given repository,
  * refuses a dirty tree (uncommitted/untracked files) unless --allow-dirty
    is explicitly passed for development,
  * compares HEAD against the expected commit (--expected-commit or the
    GITHUB_SHA environment variable) when one is supplied,
  * records the HEAD SHA, short SHA, UTC timestamp and any dirty paths into
    a JSON report for later review.

It does NOT re-run the full release gate or the six acceptance suites. Those
must be executed by the protected CI on the frozen final HEAD; evidence from
older commits (rc-final-20261220, round-20261222, rc.1/rc.2) cannot be reused
as current-candidate pass evidence.

Exit codes: 0 clean and matching, 2 snapshot mismatch / dirty tree, 3 bad input.
"""
import argparse
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]


def git(repo, *args):
    try:
        return subprocess.run(["git", "-C", str(repo), *args], capture_output=True,
                             text=True, timeout=120)
    except subprocess.TimeoutExpired:
        raise SystemExit("SNAPSHOT ERROR: git command timed out; retry on a normal runner")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=ROOT, help="repository checkout to verify")
    parser.add_argument("--expected-commit", default="",
                        help="HEAD must match this commit SHA (defaults to GITHUB_SHA)")
    parser.add_argument("--out", type=Path, help="write JSON snapshot report here")
    parser.add_argument("--allow-dirty", action="store_true",
                        help="development only: record a dirty tree instead of refusing")
    args = parser.parse_args()

    repo = args.repo.resolve()
    errors = []

    head = git(repo, "rev-parse", "HEAD")
    if head.returncode:
        print(f"SNAPSHOT ERROR: cannot resolve HEAD in {repo}: {head.stderr.strip()}", file=sys.stderr)
        return 3
    commit = head.stdout.strip()

    status = git(repo, "status", "--porcelain", "--untracked-files=normal")
    if status.returncode:
        print(f"SNAPSHOT ERROR: git status failed: {status.stderr.strip()}", file=sys.stderr)
        return 3
    dirty_paths = [ln for ln in status.stdout.splitlines() if ln.strip()]

    expected = args.expected_commit or os.environ.get("GITHUB_SHA", "").strip()
    if expected and commit != expected:
        errors.append(f"HEAD {commit} != expected frozen commit {expected}")
    if dirty_paths and not args.allow_dirty:
        errors.append(f"working tree is dirty ({len(dirty_paths)} uncommitted/untracked path(s)); "
                      "evidence must come from a clean checkout")

    report = {
        "schemaVersion": 1,
        "checkedAt": datetime.now(timezone.utc).isoformat(),
        "repo": str(repo),
        "headCommit": commit,
        "shortSha": commit[:12],
        "expectedCommit": expected or None,
        "clean": not dirty_paths,
        "dirtyPaths": dirty_paths,
        "allowDirty": bool(args.allow_dirty),
        "matching": (not expected or commit == expected),
        "note": "Full release gate and six acceptance suites must be re-run by protected CI on this "
                "frozen HEAD; historical evidence bound to older commits is not reused as pass evidence.",
    }

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if errors:
        print("SNAPSHOT REJECTED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 2

    print(f"SNAPSHOT OK: clean checkout at {commit[:12]}; expected={expected or '(not pinned)'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
