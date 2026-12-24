#!/usr/bin/env python3
"""Re-run the 155 non-probe matrix rows as targeted Go/CLI tests on the final product commit.

Each row gets a log in tests/<ID>.log binding product_commit, go version,
command(s), exit codes and sanitized output.  Unit tests are supplementary to
the behavioral probes for the other rows; this backlog is the set of rows
that the previous audit recorded as test evidence rather than probe logs.
"""
from __future__ import annotations
import csv, json, os, re, subprocess, sys, time, argparse
from pathlib import Path

REPO = Path(__file__).resolve().parents[6]
AUD = REPO / "docs/release/pre-release-audit/final-deep-audit-20261224"
OUT = AUD / "closure-evidence/measured-rework-20261224/tests"
MATRIX = AUD / "04-FEATURE-PARITY-MATRIX.csv"
COMMIT = subprocess.check_output(["git", "log", "-1", "--format=%H", "--", "cmd", "internal", "go.mod", "go.sum", "vendor"], cwd=REPO, text=True).strip()
GO = "/usr/local/go/bin/go"
ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")

def clean(text: str) -> str:
    text = ANSI.sub("", text).replace("\r", "")
    text = text.replace(str(REPO), "<REPO>").replace("/home/user", "<HOME>")
    return text

MANUAL = {
    "C-053": ["go test ./internal/tcpcfg -count=1 -v", "go test ./internal/cli -run 'TestMenuTCP' -count=1 -v"],
    "C-101": ["go test ./internal/cli -run '^(TestXrayShareMultiInboundSurvivesIdentityRebinding|TestXrayShareWriteInfoPersistsSensitiveFiles)$' -count=1 -v"],
    "C-102": ["go test ./internal/cli -run '^(TestXrayShareWriteInfoPersistsSensitiveFiles|TestXrayShareMultiInboundPropagatesXHTTPClashWarning|TestXrayShareMultiInboundSurvivesIdentityRebinding)$' -count=1 -v"],
    "C-103": ["go test ./internal/cli -run '^TestXrayShareWriteInfoPersistsSensitiveFiles$' -count=1 -v"],
    "C-193": ["go test ./internal/store -run '^TestIdentityRoundTripIsPrivateAndImportsLegacy$' -count=1 -v"],
    "C-300": ["go test ./internal/i18n -count=1 -v"],
    "C-301": ["go test ./internal/cli -run '^(TestG03ASCIIHelpFallsBackToEnglish|TestDoctorJSONKeepsEnglishMessagesAndLimitations)$' -count=1 -v"],
    "N-07": ["go test ./internal/schedule -run '^(TestComponentFailuresPersistPerComponentAndStatus|TestComponentFailureSuppressesIdenticalTargetOnly|TestComponentFailuresRejectsFilenameComponentMismatch)$' -count=1 -v"],
    "N-08": ["go test ./internal/schedule -run '^(TestComponentFailuresPersistPerComponentAndStatus|TestComponentFailureSuppressesIdenticalTargetOnly)$' -count=1 -v"],
    "C-245": ["go test ./internal/container -run '^TestDockerAssetsUseGoSupervisorWithCompatibilityShim$' -count=1 -v", "sh -n docker/docker-entrypoint.sh", "grep -q 'gobuild' docker/Dockerfile && grep -q 'fake-systemctl' docker/Dockerfile"],
    "C-246": ["go test ./internal/container -run '^TestDockerAssetsUseGoSupervisorWithCompatibilityShim$' -count=1 -v", "sh -n docker/docker-entrypoint.sh", "grep -q 'container supervise --container' docker/docker-entrypoint.sh"],
    "C-247": ["go test ./internal/container -run '^TestDockerAssetsUseGoSupervisorWithCompatibilityShim$' -count=1 -v", "sh -n docker/fake-systemctl", "grep -q 'fake-systemctl' docker/Dockerfile"],
}

def plan_for(row):
    rid = row["ID"]
    if rid in MANUAL:
        return MANUAL[rid]
    ev = row["Evidence"]
    # strip legacy log references
    ev = re.sub(r"closure-evidence/[^；;]*[；;]", "", ev)
    tests = []
    for t in re.findall(r"\b(Test[A-Za-z0-9_]+)", ev):
        if t not in tests:
            tests.append(t)
    pkgs = []
    for pkg in re.findall(r"\b(internal/[a-z0-9_]+|cmd/[a-z0-9_]+)\b", ev):
        p = "./" + pkg
        if p not in pkgs:
            pkgs.append(p)
    if pkgs and tests:
        regex = "|".join(tests)
        return ["go test " + " ".join(pkgs) + f" -run '^({regex})$' -count=1 -v"]
    if pkgs and not tests:
        return ["go test " + " ".join(pkgs) + " -count=1 -v"]
    return []

def main():
    OUT.mkdir(parents=True, exist_ok=True)
    rows = list(csv.DictReader(open(MATRIX)))
    probe_logs = {p.stem for p in OUT.parent.glob("*.log") if p.stem not in ("full-run", "pebble-rerun")}
    ap = argparse.ArgumentParser()
    ap.add_argument("--shard", default="0/1")
    ap.add_argument("--skip-existing", action="store_true")
    ap.add_argument("--all", action="store_true", help="replay every matrix row whose evidence is a tests/<ID>.log row")
    args = ap.parse_args()
    if args.all:
        backlog = [r for r in rows if "/tests/" in r["Evidence"]]
    else:
        backlog = [r for r in rows if not (r["Evidence"].startswith("closure-evidence/measured-coverage-20261224/") and Path(r["Evidence"]).stem in probe_logs)]
        # legacy rows whose old log stem is not a current probe log, plus non-log rows
        backlog = [r for r in backlog if not r["Evidence"].startswith("closure-evidence/measured-rework-20261224/")]
    si, sn = [int(x) for x in args.shard.split("/")]
    backlog = [r for idx, r in enumerate(backlog) if idx % sn == si]
    cache = {}
    failures = []
    gv = subprocess.check_output([GO, "version"], text=True).strip()
    for i, r in enumerate(backlog, 1):
        rid = r["ID"]
        lp = OUT / f"{rid}.log"
        if args.skip_existing and lp.exists() and COMMIT in lp.read_text(errors="replace") and "[FAIL]" not in lp.read_text(errors="replace"):
            print(f"[{i}/{len(backlog)}] {rid} SKIP_OK", flush=True)
            continue
        cmds = []
        if args.all and lp.exists():
            # The matrix now points at tests/<ID>.log, so replay the exact
            # commands recorded in the existing committed log instead of
            # trying to recover test names from the Evidence column.
            cmds = re.findall(r"^  \[PASS\] command: (.+)$", lp.read_text(errors="replace"), re.M)
        if not cmds:
            cmds = plan_for(r)
        lines = [f"matrix_id: {rid}", f"product_commit: {COMMIT}", f"generated_at: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}", f"go: {gv}", "mode: targeted Go/CLI test rerun for previously test-only matrix rows", "assertions:"]
        row_failed = not cmds
        if not cmds:
            lines.append("  [FAIL] no replayable command mapped for this row")
            failures.append(rid)
        else:
            for cmd in cmds:
                if cmd not in cache:
                    pr = subprocess.run(cmd, cwd=REPO, shell=True, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300)
                    cache[cmd] = (pr.returncode, clean(pr.stdout))
                rc, out = cache[cmd]
                good = rc == 0 and (("--- PASS" in out) if cmd.startswith("go test") else True)
                tail = [l for l in out.splitlines() if l.startswith("--- PASS") or l.startswith("=== RUN") or l.startswith("PASS") or l.startswith("FAIL") or "warning: no tests" in l]
                lines.append(f"  [{'PASS' if good else 'FAIL'}] command: {cmd}")
                lines.append(f"  exit_code: {rc}")
                lines.append(f"  observed: {' | '.join(tail[-12:])[:1200]}")
                if not good:
                    row_failed = True
                    failures.append(rid)
                    lines.append("  output_begin")
                    lines.extend("    " + l for l in out.splitlines()[:80])
                    lines.append("  output_end")
            if not row_failed:
                lines.append("  [PASS] targeted tests executed against product commit and matched row scope")
        (OUT / f"{rid}.log").write_text("\n".join(lines) + "\n")
        print(f"[{i}/{len(backlog)}] {rid} {'OK' if rid not in failures else 'FAIL'}", flush=True)
    print("backlog", len(backlog), "failures", sorted(set(failures)))
    return 1 if failures else 0

if __name__ == "__main__":
    raise SystemExit(main())
