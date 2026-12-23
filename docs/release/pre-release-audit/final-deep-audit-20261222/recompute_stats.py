#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
独立重算脚本：仅读取本轮产物 parity-matrix.csv 与 coverage.json，
输出 stats.json。不读取历史矩阵、不读取其他 agent 工作目录。

用法：
    python3 recompute_stats.py [--matrix parity-matrix.csv] [--coverage coverage.json] [--out stats.json]
"""
import csv
import json
import os
import sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_MATRIX = os.path.join(HERE, "parity-matrix.csv")
DEFAULT_COV = os.path.join(HERE, "coverage.json")
DEFAULT_OUT = os.path.join(HERE, "stats.json")

ALLOWED_RESULTS = {"FULL_EQUIVALENT", "FULL_BETTER", "PARTIAL", "MISSING",
                   "INTENTIONAL_DIFFERENCE", "UNVERIFIED"}
OPEN_RESULTS = {"PARTIAL", "MISSING", "UNVERIFIED"}
SEVERITY_LEVELS = ["P0", "P1", "P2", "P3"]


def main(argv=None):
    argv = argv or sys.argv[1:]
    matrix = DEFAULT_MATRIX
    cov = DEFAULT_COV
    out = DEFAULT_OUT
    verify = False
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--matrix":
            matrix = argv[i + 1]; i += 2
        elif a == "--coverage":
            cov = argv[i + 1]; i += 2
        elif a == "--out":
            out = argv[i + 1]; i += 2
        elif a == "--verify":
            verify = True; i += 1
        else:
            i += 1

    with open(matrix, encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))

    with open(cov, encoding="utf-8") as f:
        coverage = json.load(f)

    by_result = Counter(r["结果"] for r in rows)
    by_severity = Counter(r["严重级别"] for r in rows)
    open_rows = [r for r in rows if r["结果"] in OPEN_RESULTS]
    open_by_sev = Counter(r["严重级别"] for r in open_rows)

    sev_open = {sev: open_by_sev.get(sev, 0) for sev in SEVERITY_LEVELS}
    sev_open["P0"] = open_by_sev.get("P0", 0)

    go_only = [r["编号"] for r in rows if r["Go独有"] == "是"]

    # A 覆盖（来自 coverage.json 的权威归属）
    a_base = coverage["A_baseline"]
    a_total = a_base["total"]
    a_mapped = a_base["mapped_primary"]
    a_unmapped = a_base["unmapped"]
    a_dup = a_base["duplicate_ownership"]

    # B 处置计数
    b_base = coverage["B_baseline"]
    b_disp = b_base.get("disposition_counts", {})

    stats = {
        "matrix_rows": len(rows),
        "go_only_rows": len(go_only),
        "by_result": {k: by_result.get(k, 0) for k in sorted(by_result)},
        "by_severity": {k: by_severity.get(k, 0) for k in sorted(by_severity)},
        "open_results": {k: by_result.get(k, 0) for k in OPEN_RESULTS},
        "open_by_severity": {sev: sev_open[sev] for sev in SEVERITY_LEVELS},
        "open_total": len(open_rows),
        "missing": by_result.get("MISSING", 0),
        "partial": by_result.get("PARTIAL", 0),
        "unverified": by_result.get("UNVERIFIED", 0),
        "a_coverage": {
            "total": a_total,
            "mapped_primary": a_mapped,
            "unmapped": a_unmapped,
            "duplicate_ownership": a_dup,
            "coverage_ratio": round(a_mapped / a_total, 4) if a_total else 0,
        },
        "b_disposition": b_disp,
        "allowed_results": sorted(ALLOWED_RESULTS),
    }

    if verify:
        try:
            existing = json.load(open(out, encoding="utf-8"))
        except FileNotFoundError:
            existing = {}
        if existing != stats:
            print("MISMATCH")
            for k in sorted(set(existing) | set(stats)):
                if existing.get(k) != stats.get(k):
                    print(f"  {k}: stored={existing.get(k)!r} computed={stats.get(k)!r}")
            sys.exit(2)
        print(f"MATCHES: {out}")
    else:
        with open(out, "w", encoding="utf-8") as f:
            json.dump(stats, f, ensure_ascii=False, indent=2)

    print(f"matrix_rows: {stats['matrix_rows']}")
    print(f"go_only: {stats['go_only_rows']}")
    print(f"by_result: {stats['by_result']}")
    print(f"open_by_severity: {stats['open_by_severity']}")
    print(f"open_total: {stats['open_total']} (PARTIAL={stats['partial']} "
          f"MISSING={stats['missing']} UNVERIFIED={stats['unverified']})")
    print(f"A mapped: {a_mapped}/{a_total} unmapped={a_unmapped} dup={a_dup}")
    print(f"B disposition: {b_disp}")
    return stats


if __name__ == "__main__":
    main()
