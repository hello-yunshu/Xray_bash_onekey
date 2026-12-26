#!/usr/bin/env python3
"""Re-run the 155 test-type matrix rows as strictly targeted Go/CLI tests.

Every row is driven by ``tests_plan.json``.  Go test commands MUST carry a
fully anchored ``-run`` expression (``^TestX$`` or ``^(TestX|TestY)$``); the
script derives the expected test names from that expression and requires each
one to appear as a top-level ``--- PASS: <name>`` line.  Missing tests, any
``--- SKIP`` line, a non-zero exit code, or an unfiltered ``go test`` command
all fail the row.  Package-wide Go runs are only allowed through the explicit
``PACKAGE_WIDE_ALLOWLIST`` below (currently empty; no row uses one).

Each row log records the full candidate commit and its source tree hash, a SHA-256 digest over all
tracked Go/i18n sources, the exact command, exit code, expected tests and the
observed PASS lines.  A machine-readable ``tests_summary.json`` records every
row result and the targeted-filter coverage ratio.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[6]
AUD = REPO / "docs/release/pre-release-audit/final-deep-audit-20261224"
OUT = AUD / "closure-evidence/measured-rework-20261224/tests"
EVIDENCE = OUT.parent
PLAN = EVIDENCE / "tests_plan.json"
MATRIX = AUD / "04-FEATURE-PARITY-MATRIX.csv"
GO = "/usr/local/go/bin/go" if Path("/usr/local/go/bin/go").exists() else "go"
ESC = chr(27)
BEL = chr(7)
ANSI = re.compile(ESC + r"\[[0-9;?]*[ -/]*[@-~]|" + ESC + r"\][^" + BEL + r"]*(?:" + BEL + r"|" + ESC + r"\\)|" + ESC + r"[@-Z\\-_]")
CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
RESULT_RE = re.compile(r"^--- (PASS|SKIP): (Test[A-Za-z0-9_]+)\b", re.M)
ANCHORED_MULTI = re.compile(r"^\^\((Test[A-Za-z0-9_]+(?:\|Test[A-Za-z0-9_]+)*)\)\$$")
ANCHORED_SINGLE = re.compile(r"^\^(Test[A-Za-z0-9_]+)\$$")

# Package-wide Go test runs are forbidden unless explicitly listed here with
# the concrete assertion that makes the package run a row-scope proof.  Every
# current row is covered by fully anchored -run filters, so this is empty.
PACKAGE_WIDE_ALLOWLIST: dict[str, str] = {}


def clean(text: str) -> str:
    text = ANSI.sub("", text).replace("\r", "")
    text = CTRL.sub("", text)
    text = text.replace(str(REPO), "<REPO>")
    for home in {str(Path.home()), "/home/user", "/root"}:
        text = text.replace(home, "<HOME>")
    return text


def git(*args: str) -> str:
    return subprocess.check_output(["git", "-C", str(REPO), *args], text=True).strip()


def source_digest() -> str:
    h = hashlib.sha256()
    files = git("ls-files", "cmd", "internal", "i18n", "go.mod", "go.sum").splitlines()
    for rel in sorted(files):
        if rel.endswith("__pycache__") or "/tests/" in rel:
            continue
        p = REPO / rel
        if not p.is_file():
            continue
        h.update(rel.encode("utf-8"))
        h.update(b"\0")
        h.update(p.read_bytes())
        h.update(b"\0")
    return h.hexdigest()


def parse_go_test(cmd: str):
    """Return (ok, reason, packages, expected_tests, regex)."""
    try:
        argv = shlex.split(cmd)
    except ValueError as exc:
        return False, f"unparseable command: {exc}", [], [], ""
    if not argv or argv[0] != "go" or len(argv) < 2 or argv[1] != "test":
        return False, "not a go test command", [], [], ""
    regex = ""
    i = 2
    pkgs: list[str] = []
    while i < len(argv):
        tok = argv[i]
        if tok == "-run":
            if i + 1 >= len(argv):
                return False, "-run without value", [], [], ""
            regex = argv[i + 1]
            i += 2
            continue
        if tok.startswith("-run="):
            regex = tok.split("=", 1)[1]
            i += 1
            continue
        if tok.startswith("-"):
            i += 1
            continue
        pkgs.append(tok)
        i += 1
    if not regex:
        return False, "go test command has no -run filter", pkgs, [], ""
    m = ANCHORED_MULTI.match(regex) or ANCHORED_SINGLE.match(regex)
    if not m:
        return False, f"-run expression is not a fully anchored test-name filter: {regex}", pkgs, [], regex
    names = [n for n in m.group(1).split("|") if n]
    if not names or any(not n.startswith("Test") for n in names):
        return False, f"-run expression does not enumerate Go test names: {regex}", pkgs, [], regex
    return True, "", pkgs, names, regex


def validate_command(cmd: str, rid: str) -> tuple[bool, str, list[str]]:
    if cmd.startswith("go test"):
        ok, reason, _pkgs, names, _regex = parse_go_test(cmd)
        if not ok:
            if rid in PACKAGE_WIDE_ALLOWLIST and "no -run filter" in reason:
                return True, PACKAGE_WIDE_ALLOWLIST[rid], []
            return False, reason, []
        return True, "", names
    return True, "", []


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--all", action="store_true", help="accepted for compatibility; the plan always covers all rows")
    parser.add_argument("--only", default="", help="comma-separated matrix IDs for a partial debug run")
    args = parser.parse_args()

    release_commit = git("rev-parse", "HEAD")
    source_tree_hash = git("rev-parse", "HEAD^{tree}")
    dirty = git("status", "--porcelain", "--untracked-files=no")
    allow_dirty = os.environ.get("ALLOW_DIRTY_TESTS") == "1"
    if dirty and not allow_dirty:
        print("error: tracked working tree is dirty; refuse to bind test evidence to HEAD", file=sys.stderr)
        print(dirty, file=sys.stderr)
        return 2
    plan = json.loads(PLAN.read_text())
    rows = list(csv.DictReader(open(MATRIX)))
    test_ids = [r["ID"] for r in rows if "/tests/" in r["Evidence"]]
    if set(plan) != set(test_ids) or len(test_ids) != 155:
        print(f"error: plan/matrix mismatch plan={len(plan)} matrix={len(test_ids)}", file=sys.stderr)
        return 2
    wanted = [x.strip() for x in args.only.split(",") if x.strip()] or test_ids
    missing_ids = [x for x in wanted if x not in plan]
    if missing_ids:
        print("unknown IDs:", ",".join(missing_ids), file=sys.stderr)
        return 2

    OUT.mkdir(parents=True, exist_ok=True)
    gv = subprocess.check_output([GO, "version"], text=True).strip()
    digest = source_digest()
    cache: dict[str, tuple[int, str]] = {}
    results = []
    failures: list[str] = []
    unfiltered_rows: list[str] = []

    for idx, rid in enumerate(wanted, 1):
        cmds = plan[rid]
        lines = [
            f"matrix_id: {rid}",
            f"candidate_commit: {release_commit}",
            f"product_commit: {release_commit}",
            f"source_tree_hash: {source_tree_hash}",
            f"generated_at: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}",
            f"go: {gv}",
            f"source_sha256: {digest}",
            "mode: targeted Go/CLI tests with fully anchored -run filter; SKIP or missing PASS fails the row",
            "assertions:",
        ]
        row_ok = bool(cmds)
        row_filtered = True
        row_expected: list[str] = []
        row_observed: list[str] = []
        row_reason = ""
        if not cmds:
            row_ok = False
            row_reason = "no commands in tests_plan.json"
            row_filtered = False
            lines.append("  [FAIL] no command planned for this row")

        for cmd in cmds:
            ok_cmd, reason, expected = validate_command(cmd, rid)
            if not ok_cmd:
                row_ok = False
                row_filtered = False
                row_reason = reason
                lines.append(f"  [FAIL] command rejected by strict filter validation: {cmd}")
                lines.append(f"  reason: {reason}")
                continue
            for name in expected:
                if name not in row_expected:
                    row_expected.append(name)
            if cmd not in cache:
                pr = subprocess.run(cmd, cwd=REPO, shell=True, text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600)
                cache[cmd] = (pr.returncode, clean(pr.stdout))
            rc, out = cache[cmd]
            passes = {m.group(2) for m in RESULT_RE.finditer(out) if m.group(1) == "PASS"}
            skips = {m.group(2) for m in RESULT_RE.finditer(out) if m.group(1) == "SKIP"}
            missing = [n for n in expected if n not in passes]
            skipped = sorted(skips)
            package_warning = "warning: no tests to run" in out
            good = rc == 0 and not missing and not skipped and not package_warning
            for name in sorted(passes):
                if name not in row_observed:
                    row_observed.append(name)
            lines.append(f"  [{'PASS' if good else 'FAIL'}] command: {cmd}")
            lines.append(f"  expected_tests: {', '.join(expected) if expected else '(non-Go CLI assertion; rc=0 required)'}")
            lines.append(f"  observed_pass: {', '.join(sorted(passes)) if passes else '(none)'}")
            if expected or skipped:
                lines.append(f"  skipped_tests: {', '.join(skipped) if skipped else '(none)'}")
            lines.append(f"  exit_code: {rc}")
            if missing:
                lines.append(f"  missing_passes: {', '.join(missing)}")
            if package_warning:
                lines.append("  failure: go test reported 'no tests to run'")
            if not good:
                row_ok = False
                row_reason = row_reason or ("missing PASS: " + ",".join(missing) if missing
                                            else "SKIP observed" if skipped
                                            else "no tests to run" if package_warning
                                            else f"exit code {rc}")
                lines.append("  output_begin")
                lines.extend("    " + l for l in out.splitlines()[:120])
                lines.append("  output_end")
            else:
                observed_tail = [l for l in out.splitlines()
                                 if l.startswith(("--- PASS", "=== RUN", "PASS", "ok\t", "ok  "))]
                lines.append(("  observed: " + " | ".join(observed_tail[-16:])[:1600]).rstrip())

        if row_ok:
            lines.append("  [PASS] every planned command exited 0 with all expected --- PASS lines and zero --- SKIP")
        else:
            lines.append(f"  [FAIL] row failed: {row_reason or 'see command failures above'}")
        (OUT / f"{rid}.log").write_text("\n".join(lines) + "\n")
        result = "PASS" if row_ok else "FAIL"
        if not row_ok:
            failures.append(rid)
        if not row_filtered:
            unfiltered_rows.append(rid)
        results.append({
            "id": rid, "result": result, "commands": cmds,
            "expected_tests": row_expected, "observed_tests": row_observed,
            "targeted_filter": row_filtered, "reason": row_reason,
            "log": f"tests/{rid}.log",
        })
        print(f"[{idx}/{len(wanted)}] {rid} {result} filtered={row_filtered} "
              f"expected={len(row_expected)} observed={len(row_observed)}", flush=True)

    filtered_count = sum(1 for r in results if r["targeted_filter"])
    summary = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "candidate_commit": release_commit,
        "product_commit": release_commit,
        "source_tree_hash": source_tree_hash,
        "go": gv,
        "source_sha256": digest,
        "total_rows": len(results),
        "passed": sum(1 for r in results if r["result"] == "PASS"),
        "failed": len(failures),
        "failed_ids": sorted(set(failures)),
        "targeted_filter_rows": filtered_count,
        "unfiltered_rows": len(unfiltered_rows),
        "unfiltered_ids": sorted(set(unfiltered_rows)),
        "targeted_filter_coverage": f"{filtered_count}/{len(results)}",
        "rows": results,
    }
    (EVIDENCE / "tests_summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    print(f"SUMMARY rows={len(results)} pass={summary['passed']} fail={summary['failed']} "
          f"targeted_filter_coverage={summary['targeted_filter_coverage']} unfiltered={len(unfiltered_rows)} "
          f"failed_ids={','.join(summary['failed_ids']) or '-'}")
    return 1 if failures or unfiltered_rows else 0


if __name__ == "__main__":
    raise SystemExit(main())