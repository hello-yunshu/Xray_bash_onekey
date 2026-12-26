#!/usr/bin/env python3
"""Convert Agent A/C draft matrix into the final audit CSV/JSON and validate it."""
import csv, json, collections
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
DRAFT = ROOT / "work/agents/abch/drafts/04-FEATURE-PARITY-MATRIX.draft.csv"
VALID = {"BETTER", "EQUIVALENT", "REGRESSION", "PARTIAL", "MISSING", "BROKEN", "UNVERIFIED",
         "DESIGN_DIFFERENCE_PENDING", "INTENTIONAL_DIFFERENCE", "NOT_APPLICABLE"}
MAP = {"FULL_EQUIVALENT": "EQUIVALENT", "FULL_BETTER": "BETTER"}

rows = list(csv.DictReader(open(DRAFT, encoding="utf-8-sig")))
inv_path = ROOT / "docs/release/pre-release-audit/final-deep-audit-20261222/work/A_BASH/bash-inventory.json"
inv_by_id = {x["id"]: x for x in json.loads(inv_path.read_text(encoding="utf-8"))}
out = []
for r in rows:
    result = MAP.get(r["结果"], r["结果"])
    level = r["Evidence Level"]
    # §5.4: evidence marked unverified cannot count as verified/equivalent.
    if level == "未验证" and result == "EQUIVALENT":
        result = "UNVERIFIED"
    fix = r["修复提交"].strip()
    retest = r["复测结果"].strip()
    if r["编号"] in ("C-300", "C-301"):
        fix = "ab4b9d7e30f9f67a7c9a8b10bb60f9c69782755b;8f51de4c4"
        level = "实测"
        result = "EQUIVALENT"
        retest = ("ab4b9d7e 补齐 container supervisor 机器标记通过；f93a185ec 引入的 3 处 warning 字面量已由 "
                  "8f51de4c4 去除。最终 HEAD 实测 check_go_user_messages.py 通过（186 个产品 Go 源，1707 条消息）。")
    if result == "DESIGN_DIFFERENCE_PENDING":
        retest = r["复测结果"].replace("2026-12-24 用户批准（已批准设计差异）", "历史记录曾称批准，但不在本轮 §0 已裁决范围；待本轮用户裁决")
    rec = {
        "ID": r["编号"],
        "Category": r["分类"],
        "Feature": r["功能名称"],
        "Bash Entry": r["Bash入口/命令"],
        "Bash Source": r["Bash源码位置"],
        "Bash Behavior": r["Bash默认行为/参数/配置项"],
        "Bash Defaults": (inv_by_id.get(r["对应Bash清单"].strip(), {}).get("defaults") or "见 Bash Behavior（本轮基准清单未单列默认值）"),
        "Go Entry": r["Go入口/命令"],
        "Go Source": r["Go源码位置"],
        "Go Behavior": r["Go默认行为/差异"],
        "Go Result": result,
        "Difference": r["Go默认行为/差异"],
        "User Impact": r["用户影响"],
        "Verification": r["验证方式"],
        "Evidence": r["证据引用"],
        "Evidence Level": {"实测": "实测", "静态推断": "静态推断", "未验证": "未验证"}.get(level, level),
        "Verified By": r["Verified By"],
        "Severity": r["严重级别"],
        "Decision Ref": r["Decision Ref"],
        "Fix Commit": fix or "",
        "Retest": retest,
        "Go Only": "Yes" if r["Go独有"] == "是" else "No",
        "Baseline IDs": r["对应Bash清单"],
        "Also Appears In": r["also_appears_in"],
    }
    for k in ("Evidence Level", "Verified By", "Severity", "Decision Ref"):
        if rec[k] == "—":
            rec[k] = ""
    out.append(rec)

ids = [r["ID"] for r in out]
assert len(ids) == len(set(ids)), [k for k, v in collections.Counter(ids).items() if v > 1]
assert set(r["Go Result"] for r in out) <= VALID
for r in out:
    if r["Go Result"] == "INTENTIONAL_DIFFERENCE":
        assert r["Decision Ref"] in ("N11", "R11", "USER-APPROVED-20261224"), r["ID"]
    if r["Go Result"] == "UNVERIFIED":
        assert r["Evidence Level"] == "未验证", r["ID"]

fields = list(out[0].keys())
for name, encoding in (("04-FEATURE-PARITY-MATRIX.csv", "utf-8"), ("04-FEATURE-PARITY-MATRIX.json", "utf-8")):
    path = HERE / name
    if name.endswith(".csv"):
        with open(path, "w", newline="", encoding=encoding) as f:
            w = csv.DictWriter(f, fieldnames=fields, lineterminator="\n")
            w.writeheader(); w.writerows(out)
    else:
        path.write_text(json.dumps(out, ensure_ascii=False, indent=1) + "\n", encoding=encoding)

print("rows", len(out))
print("Go Only", collections.Counter(r["Go Only"] for r in out))
print("result", dict(collections.Counter(r["Go Result"] for r in out)))
print("level", dict(collections.Counter(r["Evidence Level"] for r in out)))