#!/usr/bin/env python3
"""Recompute release-readiness statistics from 04-FEATURE-PARITY-MATRIX.csv.

Denominator rules (template v2 §5.4):
- total = all matrix rows minus NOT_APPLICABLE.
- UNVERIFIED and DESIGN_DIFFERENCE_PENDING are in the denominator and never pass.
- pass = EQUIVALENT + BETTER + user-approved INTENTIONAL_DIFFERENCE only.
Exits non-zero on duplicate IDs, invalid enums, or mismatch with the recorded
05-FEATURE-PARITY-STATS.json; prints MATCHES only after all checks pass.
"""
import csv, json, sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
CSV_PATH = HERE / "04-FEATURE-PARITY-MATRIX.csv"
JSON_PATH = HERE / "04-FEATURE-PARITY-MATRIX.json"
STATS_PATH = HERE / "05-FEATURE-PARITY-STATS.json"
RESULTS = {"BETTER", "EQUIVALENT", "REGRESSION", "PARTIAL", "MISSING", "BROKEN",
           "UNVERIFIED", "DESIGN_DIFFERENCE_PENDING", "INTENTIONAL_DIFFERENCE", "NOT_APPLICABLE"}
APPROVED_REFS = {"N11", "R11", "USER-APPROVED-20261224"}
LEVELS = {"实测", "静态推断", "未验证"}
PASS = {"BETTER", "EQUIVALENT", "INTENTIONAL_DIFFERENCE"}

rows = list(csv.DictReader(open(CSV_PATH, encoding="utf-8")))
assert rows and len(rows) == len({r["ID"] for r in rows}), "missing or duplicate ID"
assert all(set(r) >= {"ID", "Go Result", "Evidence Level", "Severity", "Fix Commit", "Decision Ref"} for r in rows)
assert all(r["Go Result"] in RESULTS for r in rows), sorted({r["Go Result"] for r in rows} - RESULTS)
assert all(r["Evidence Level"] in LEVELS for r in rows)
assert json.loads(JSON_PATH.read_text(encoding="utf-8")) == rows, "CSV/JSON matrix mismatch"
for r in rows:
    if r["Go Result"] == "INTENTIONAL_DIFFERENCE":
        assert r["Decision Ref"] in APPROVED_REFS, f"unauthorised intentional {r['ID']}"
    if r["Go Result"] == "UNVERIFIED":
        assert r["Evidence Level"] == "未验证", f"UNVERIFIED without level {r['ID']}"

applicable = [r for r in rows if r["Go Result"] != "NOT_APPLICABLE"]
bash = [r for r in applicable if r["Go Only"] == "No"]
go_only = [r for r in applicable if r["Go Only"] == "Yes"]

def dist(items, key):
    return dict(sorted(Counter(r[key] for r in items).items()))

by_result = dist(applicable, "Go Result")
by_result_bash = dist(bash, "Go Result")
by_result_go_only = dist(go_only, "Go Result")
by_sev = dict(sorted(Counter(r["Severity"] or "N/A" for r in rows).items()))
fixed = [r for r in rows if (r["Fix Commit"] or "").strip() not in ("", "—")]
measured = [r for r in applicable if r["Evidence Level"] == "实测"]
measured_pass = [r for r in measured if r["Go Result"] in PASS]
pass_bash = sum(1 for r in bash if r["Go Result"] in PASS)
impl_bash = [r for r in bash if r["Go Result"] not in ("MISSING", "NOT_APPLICABLE")]

def open_sev(level):
    # Open means an applicable row whose behavior is not an accepted pass. Approved
    # design differences and measured EQUIVALENT/BETTER rows are not open defects.
    return sum(1 for r in applicable if r["Severity"] == level and r["Go Result"] not in PASS)

stats = {
    "total": len(applicable),
    "matrixRows": len(rows),
    "notApplicable": len(rows) - len(applicable),
    "bashCovered": len(bash),
    "goOnly": len(go_only),
    "byResult": by_result,
    "byResultBash": by_result_bash,
    "byResultGoOnly": by_result_go_only,
    "bySeverity": by_sev,
    "evidenceLevel": dist(rows, "Evidence Level"),
    "verifiedRows": len(measured),
    "verifiedPassRows": len(measured_pass),
    "fixed": len(fixed),
    "pendingDecision": by_result.get("DESIGN_DIFFERENCE_PENDING", 0),
    "authorizedIntentional": by_result.get("INTENTIONAL_DIFFERENCE", 0),
    "p0Open": open_sev("P0"),
    "p1Open": open_sev("P1"),
    "p2Open": open_sev("P2"),
    "p3Open": open_sev("P3"),
    "goImplementationCoveragePct": round(100.0 * len(impl_bash) / len(bash), 1),
    "behaviorVerifiedCoveragePct": round(100.0 * len(measured) / len(applicable), 1),
    "bashEquivalenceOrBetterPct": round(100.0 * pass_bash / len(bash), 1),
    "unverifiedPct": round(100.0 * by_result.get("UNVERIFIED", 0) / len(applicable), 1),
}
print(json.dumps(stats, ensure_ascii=False, indent=1))
if "--write" in sys.argv:
    STATS_PATH.write_text(json.dumps(stats, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print("WROTE 05-FEATURE-PARITY-STATS.json")
elif not STATS_PATH.exists():
    print("STATS FILE MISSING; run with --write", file=sys.stderr)
    sys.exit(1)
else:
    recorded = json.loads(STATS_PATH.read_text(encoding="utf-8"))
    for k, v in stats.items():
        assert recorded.get(k) == v, f"mismatch {k}: recorded={recorded.get(k)} computed={v}"
    print("MATCHES 05-FEATURE-PARITY-STATS.json")