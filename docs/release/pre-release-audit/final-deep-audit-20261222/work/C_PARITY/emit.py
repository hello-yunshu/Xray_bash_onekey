#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""汇总三批行，生成 parity-matrix.csv 与 coverage.json。"""
import csv
import json
import os
import re
import sys
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import build_matrix as m0          # noqa: E402
import rows_rest1 as m1            # noqa: E402
import rows_rest2 as m2            # noqa: E402
import rows_missing as m3          # noqa: E402

A_INV = os.path.join(ROOT, "A_BASH", "bash-inventory.json")
B_INV = os.path.join(ROOT, "B_GO", "go-inventory.json")
CSV_OUT = os.path.join(HERE, "parity-matrix.csv")
COV_OUT = os.path.join(HERE, "coverage.json")

ALLOWED_RESULTS = {"FULL_EQUIVALENT", "FULL_BETTER", "PARTIAL", "MISSING",
                   "INTENTIONAL_DIFFERENCE", "UNVERIFIED"}
OPEN_RESULTS = {"PARTIAL", "MISSING", "UNVERIFIED"}

rows = m0.ROWS + m1.ROWS + m2.ROWS + m3.ROWS

# 编号：对等行 C-001…；Go 独有行 G-01…
c_idx = 0
g_idx = 0
for r in rows:
    if r["Go独有"] == "是":
        g_idx += 1
        r["编号"] = f"G-{g_idx:02d}"
    else:
        c_idx += 1
        r["编号"] = f"C-{c_idx:03d}"

# ---- 加载 A/B 清单 ----
a_inv = json.load(open(A_INV, encoding="utf-8"))
b_inv = json.load(open(B_INV, encoding="utf-8"))
a_entries = {x["id"]: x for x in a_inv}
b_entries = {x["id"]: x for x in b_inv["entries"]}

# ---- A 归属校验：每条 A ID 必须恰好归入一行主映射 ----
a_primary = {}
a_dup = []
for r in rows:
    for aid in r["对应Bash清单"]:
        if aid in a_primary:
            a_dup.append(aid)
        else:
            a_primary[aid] = r["编号"]

a_ids = set(a_entries)
mapped = set(a_primary)
unmapped = sorted(a_ids - mapped)
orphan = sorted(mapped - a_ids)
assert not a_dup, f"重复归属: {a_dup}"
assert not orphan, f"清单外 A ID: {orphan}"
assert unmapped == [], f"未映射 A: {unmapped}"

# ---- B 处置 ----
b_id_re = re.compile(r"B-\d{3}")
b_to_rows = defaultdict(list)
for r in rows:
    blob = " ".join([r["Go源码位置"], r["Go默认行为差异"], r["证据引用"], r["功能名称"],
                      r["Go入口命令"], r["分类"]])
    for bid in set(b_id_re.findall(blob)):
        b_to_rows[bid].append(r["编号"])

UNREACHABLE = {"B-061"}
RESIDUAL = {"B-180", "B-181", "B-182", "B-183"}
b_disposition = {}
for bid, entry in b_entries.items():
    if bid in RESIDUAL:
        b_disposition[bid] = {"status": "residual-shell-dep",
                              "rows": b_to_rows.get(bid, []),
                              "note": "遗留脚本/镜像残留依赖，过渡期保留"}
    elif bid in UNREACHABLE:
        b_disposition[bid] = {"status": "unreachable", "rows": [],
                              "note": "schedule install-legacy 无分发分支（B-R1）"}
    elif bid in b_to_rows:
        b_disposition[bid] = {"status": "mapped", "rows": b_to_rows[bid]}
    else:
        b_disposition[bid] = {"status": "not_explicitly_cited", "rows": [],
                              "note": "Go 能力已实现，矩阵在兄弟行承载等价能力，B 编号未被显式引用"}

b_disp_counts = Counter(v["status"] for v in b_disposition.values())

# ---- 统计 ----
by_result = Counter(r["结果"] for r in rows)
by_severity = Counter(r["严重级别"] for r in rows)
by_category = Counter(r["分类"] for r in rows)
open_by_sev = Counter()
for r in rows:
    if r["结果"] in OPEN_RESULTS:
        open_by_sev[r["严重级别"]] += 1

go_only_rows = [r["编号"] for r in rows if r["Go独有"] == "是"]
go_only_b = sorted({bid for r in rows if r["Go独有"] == "是"
                    for bid in b_id_re.findall(" ".join([r["Go源码位置"], r["证据引用"]]))})

coverage = {
    "audit": "Agent C 对等映射（本轮独立成果）",
    "generated_from": ["work/A_BASH/bash-inventory.json", "work/B_GO/go-inventory.json",
                       "本轮源码只读核对"],
    "A_baseline": {
        "total": len(a_entries),
        "mapped_primary": len(a_primary),
        "unmapped": unmapped,
        "duplicate_ownership": a_dup,
        "orphan_ids": orphan,
        "primary_row_of": a_primary,
    },
    "B_baseline": {
        "total": len(b_entries),
        "disposition": b_disposition,
        "disposition_counts": dict(b_disp_counts),
        "unreachable": sorted(UNREACHABLE & set(b_entries)),
        "residual_shell_dep": sorted(RESIDUAL & set(b_entries)),
    },
    "counts": {
        "matrix_rows": len(rows),
        "by_result": dict(by_result),
        "by_severity": dict(by_severity),
        "by_category": dict(by_category),
        "open_by_severity": dict(open_by_sev),
        "go_only_rows": len(go_only_rows),
        "go_only_b_refs": go_only_b,
    },
    "allowed_results": sorted(ALLOWED_RESULTS),
    "open_results": sorted(OPEN_RESULTS),
}

# ---- 写 CSV ----
cols = ["编号", "分类", "功能名称", "Bash入口/命令", "Bash源码位置", "Bash默认行为/参数/配置项",
        "Go入口/命令", "Go源码位置", "Go默认行为/差异", "用户影响", "验证方式", "结果",
        "证据引用", "严重级别", "修复提交", "复测结果", "基线来源", "Go独有", "对应Bash清单",
        "also_appears_in"]
csv_keys = ["编号", "分类", "功能名称", "Bash入口命令", "Bash源码位置", "Bash默认行为",
            "Go入口命令", "Go源码位置", "Go默认行为差异", "用户影响", "验证方式", "结果",
            "证据引用", "严重级别", "修复提交", "复测结果", "基线来源", "Go独有",
            "对应Bash清单", "also_appears_in"]

with open(CSV_OUT, "w", encoding="utf-8-sig", newline="") as f:
    w = csv.writer(f)
    w.writerow(cols)
    for r in rows:
        out = []
        for k in csv_keys:
            v = r[k]
            if isinstance(v, list):
                v = " ".join(v)
            out.append(v)
        w.writerow(out)

with open(COV_OUT, "w", encoding="utf-8") as f:
    json.dump(coverage, f, ensure_ascii=False, indent=2)

print(f"matrix rows: {len(rows)}")
print(f"A mapped: {len(a_primary)}/{len(a_entries)}  unmapped={unmapped} dup={a_dup}")
print("by_result:", dict(by_result))
print("open_by_sev:", dict(open_by_sev))
print("go_only:", len(go_only_rows))
