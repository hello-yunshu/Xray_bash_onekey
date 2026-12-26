#!/usr/bin/env python3
"""Regenerate the local gate logs for the final-deep-audit-20261224 closure.

Every log records ``candidate_commit`` (the frozen candidate F), the candidate
``source_tree_hash``, start/finish UTC timestamps and the exact command that was
executed.  The script only writes files under ``closure-evidence/
measured-rework-20261224/gates/``; product source is never modified.

Preconditions: the repository working tree must be clean (``git status
--porcelain`` empty) when the script starts, so the captured status snapshot and
every gate result describe the exact frozen candidate tree.

Usage: python3 run_local_gates.py [--only name,name]
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[5]
AUD = REPO / "docs/release/pre-release-audit/final-deep-audit-20261224"
GATES = HERE / "gates"
def _pick_go() -> str:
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


GO = _pick_go()
GOTOOL = str(Path(GO).with_name("gofmt")) if Path(GO).with_name("gofmt").exists() else "gofmt"
ESC = chr(27)
BEL = chr(7)
ANSI_RE = re.compile(ESC + r"\[[0-9;?]*[ -/]*[@-~]|" + ESC + r"\][^" + BEL + r"]*(?:" + BEL + r"|" + ESC + r"\\)|" + ESC + r"[@-Z\\-_]")
CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def git(*args: str) -> str:
    return subprocess.check_output(["git", "-C", str(REPO), *args], text=True).strip()


CANDIDATE_COMMIT = "c1f76783f817581d439bc4c2b35e58788dcba9c2"
WORKTREE_HEAD = git("rev-parse", "HEAD")
COMMIT = CANDIDATE_COMMIT
TREE = git("rev-parse", f"{CANDIDATE_COMMIT}^{{tree}}")


def clean(text: str) -> str:
    text = ANSI_RE.sub("", text.replace("\r\n", "\n").replace("\r", "\n"))
    text = CTRL_RE.sub("", text)
    text = text.replace(str(REPO), "<REPO>")
    for home in {str(Path.home()), "/home/user", "/root"}:
        text = text.replace(home, "<HOME>")
    return text


def write_gate(name: str, command: str, body: str, rc: int, started: str, note: str | None = None) -> None:
    lines = [
        f"candidate_commit: {COMMIT}",
        f"product_commit: {COMMIT}",
        f"source_tree_hash: {TREE}",
        f"gate_worktree_head: {WORKTREE_HEAD}",
        f"started_at_utc: {started}",
        f"command: {command}",
    ]
    if note:
        lines.append(f"note: {note}")
    if body.strip():
        lines.append(body.rstrip("\n"))
    lines.append(f"exit_code: {rc}")
    lines.append(f"finished_at_utc: {now()}")
    GATES.mkdir(parents=True, exist_ok=True)
    (GATES / f"{name}.log").write_text("\n".join(lines) + "\n", encoding="utf-8")


def run_cmd(name: str, command: str, *, note: str | None = None, timeout: int = 3600) -> int:
    started = now()
    proc = subprocess.run(command, shell=True, cwd=str(REPO), text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    write_gate(name, command, clean(proc.stdout), proc.returncode, started, note)
    print(f"{name}: rc={proc.returncode}", flush=True)
    return proc.returncode


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--only", default="")
    args = parser.parse_args()
    dirty = git("status", "--porcelain")
    if dirty:
        print("error: working tree is not clean; refusing to capture gate logs", file=sys.stderr)
        print(dirty, file=sys.stderr)
        return 2
    product_diff = git("diff", CANDIDATE_COMMIT, WORKTREE_HEAD, "--", ".", ":(exclude)docs")
    if product_diff:
        print("error: product/test source differs from frozen candidate F", file=sys.stderr)
        print(product_diff, file=sys.stderr)
        return 2
    todo = [x.strip() for x in args.only.split(",") if x.strip()]
    failures: list[str] = []

    # The status snapshot must come from a clean tree, so capture it first.
    status_text = git("status", "--short", "--branch")
    write_gate("git-status-snapshot", "git status --short --branch", status_text, 0, now(),
               note="captured on the clean worktree before any gate log was written; working tree clean (no tracked modifications, no untracked files); product/test source equals frozen candidate F")

    def want(name: str) -> bool:
        return not todo or name in todo

    i18n_archive = (
        f"tmp=$(mktemp -d /tmp/xa-archive-XXXXXX) && git archive {COMMIT} | tar -x -C \"$tmp\" && "
        "(cd \"$tmp\" && git init -q && git add -A && git -c user.name=archive -c user.email=archive@local commit -qm archive && python3 i18n/tools/check_go_user_messages.py); "
        "rc=$?; rm -rf \"$tmp\"; exit $rc"
    )
    steps = [
        ("gofmt", f'out=$({GOTOOL} -l cmd internal); printf "%s\\n" "$out"; test -z "$out"', None, 600),
        ("go-vet", f"{GO} vet ./...", None, 1800),
        ("go-test-all",
         f"unshare -Urn sh -c 'ip link set lo up; ip link add v0 type veth peer name v1; "
         f"ip addr add 10.255.255.1/24 dev v0; ip link set v0 up; {GO} test ./... -count=1'",
         "host network has no global-unicast address; go test runs in a private user+net namespace with lo up and a veth carrying 10.255.255.1/24; no product source change",
         3600),
        ("i18n-check-messages", "python3 i18n/tools/check_go_user_messages.py", None, 1800),
        ("i18n-translate-check", "python3 i18n/tools/translate_go.py --check", None, 600),
        ("i18n-unittest", "python3 -m unittest discover -s i18n/tests", None, 1800),
        ("i18n-archive-standalone", i18n_archive,
         f"git archive {COMMIT} export of frozen candidate F has no .git; a fresh local git repo was initialized solely to provide the tracked-file enumeration required by check_go_user_messages.py; no source repository metadata is reused",
         1800),
        ("recompute-stats", "python3 docs/release/pre-release-audit/final-deep-audit-20261224/recompute_stats.py", None, 600),
        ("git-diff-check", "git diff --check", None, 300),
        ("ansi-scan", f"python3 {HERE / 'scan_evidence_ansi.py'}",
         "scans measured-rework-20261224, both old -3047 trees and the F-rerun -c1f7678 trees for ESC/C0 control bytes in text files and for symlinks; binary archives/certificates are listed as skipped",
         1800),
        ("evidence-hygiene", "python3 tests/go-parity/parity/scripts/check_evidence_hygiene.py --mask .",
         "scan covers the complete final evidence tree on the clean worktree whose product/test source equals frozen candidate F; allowlist values are documented inline in tests/go-parity/parity/scripts/evidence_hygiene_allowlist.txt",
         3600),
    ]
    for name, cmd, note, timeout in steps:
        if not want(name):
            continue
        rc = run_cmd(name, cmd, note=note, timeout=timeout)
        if rc != 0:
            failures.append(name)
    print(f"gates finished; failures={failures or 'none'}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())