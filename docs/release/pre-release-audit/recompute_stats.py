#!/usr/bin/env python3
"""Recompute feature-parity statistics from 04-FEATURE-PARITY-MATRIX.csv.
Usage: python3 recompute_stats.py
Exits non-zero if CSV structure/result enum/unique ids are invalid.
"""
import csv, json, sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
CSV_PATH = HERE / "04-FEATURE-PARITY-MATRIX.csv"
STATS_PATH = HERE / "05-FEATURE-PARITY-STATS.json"
VALID = {
    "FULL_EQUIVALENT", "FULL_BETTER", "PARTIAL", "MISSING", "REGRESSION",
    "UNVERIFIED", "NOT_APPLICABLE", "INTENTIONAL_DIFFERENCE",
}

rows = list(csv.DictReader(open(CSV_PATH, newline="", encoding="utf-8")))
assert len(rows[0]) == 18, len(rows[0])
assert len({r["编号"] for r in rows}) == len(rows), "duplicate 编号"
assert set(r["结果"] for r in rows) <= VALID, set(r["结果"] for r in rows) - VALID
bash = [r for r in rows if r["Go独有"] == "否"]
go_only = [r for r in rows if r["Go独有"] == "是"]
assert len(bash) == 171 and len(go_only) == 12 and len(rows) == 183

by_result = Counter(r["结果"] for r in rows)
by_result_bash = Counter(r["结果"] for r in bash)
by_sev = Counter(r["严重级别"] for r in rows)
p1_open = [r for r in rows if r["严重级别"] == "P1" and r["修复提交"] == "-"]
stats = {
    "total": len(rows),
    "bashCovered": len(bash),
    "goOnly": len(go_only),
    "byResult": dict(sorted(by_result.items())),
    "byResultBash": dict(sorted(by_result_bash.items())),
    "bySeverity": dict(sorted(by_sev.items())),
    "bashImplemented": len(bash) - by_result_bash.get("MISSING", 0),
    "goParityAchieved": by_result_bash.get("FULL_EQUIVALENT", 0) + by_result_bash.get("FULL_BETTER", 0),
    "verifiedRows": by_result.get("FULL_EQUIVALENT", 0) + by_result.get("FULL_BETTER", 0),
    "fixed": sum(1 for r in rows if r["修复提交"] != "-"),
    "partialFixed": sum(1 for r in rows if r["修复提交"] == "-" and "41db2b30b" in r["复测结果"]),
    "retested": sum(1 for r in rows if r["结果"] != "UNVERIFIED"),
    "p1Open": len(p1_open),
    "p1OpenMissing": sum(1 for r in p1_open if r["结果"] == "MISSING"),
    "p1OpenRegression": sum(1 for r in p1_open if r["结果"] == "REGRESSION"),
    "p1OpenPartial": sum(1 for r in p1_open if r["结果"] == "PARTIAL"),
    "p1OpenUnverified": sum(1 for r in p1_open if r["结果"] == "UNVERIFIED"),
    "p0Open": sum(1 for r in rows if r["严重级别"] == "P0" and r["修复提交"] == "-"),
    "p2Open": sum(1 for r in rows if r["严重级别"] == "P2" and r["修复提交"] == "-"),
    "p3Open": sum(1 for r in rows if r["严重级别"] == "P3" and r["修复提交"] == "-"),
    "goImplementationCoveragePct": round(100.0 * len(bash) / len(bash) * 0 + 100.0 * (len(bash) - by_result_bash.get("MISSING", 0)) / len(bash), 1),
    "behaviorVerifiedCoveragePct": round(100.0 * (by_result.get("FULL_EQUIVALENT", 0) + by_result.get("FULL_BETTER", 0)) / len(rows), 1),
    "bashEquivalenceOrBetterPct": round(100.0 * (by_result_bash.get("FULL_EQUIVALENT", 0) + by_result_bash.get("FULL_BETTER", 0)) / len(bash), 1),
    "unverifiedPct": round(100.0 * by_result.get("UNVERIFIED", 0) / len(rows), 1),
}
print(json.dumps(stats, ensure_ascii=False, indent=2))
if STATS_PATH.exists():
    recorded = json.loads(STATS_PATH.read_text(encoding="utf-8"))
    for k, v in stats.items():
        assert recorded.get(k) == v, f"mismatch {k}: recorded={recorded.get(k)} computed={v}"
    print("MATCHES 05-FEATURE-PARITY-STATS.json")
