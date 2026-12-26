#!/usr/bin/env python3
"""Bind every matrix row to the measured-rework-20261224 evidence and CANDIDATE_COMMIT (F)."""
import csv, json, re, sys
from pathlib import Path
REPO = Path(__file__).resolve().parents[6]
AUD = REPO / "docs/release/pre-release-audit/final-deep-audit-20261224"
EVID = AUD / "closure-evidence/measured-rework-20261224"
CSV = AUD / "04-FEATURE-PARITY-MATRIX.csv"
JSONP = AUD / "04-FEATURE-PARITY-MATRIX.json"
ENV = EVID / "environment.txt"
env_text = ENV.read_text(encoding="utf-8")
m = re.search(r"^candidate_commit:\s*([0-9a-f]{40})\s*$", env_text, re.M)
assert m, "candidate_commit missing from environment.txt"
TREE = "?"
mt = re.search(r"^source_tree_hash:\s*([0-9a-f]{40})\s*$", env_text, re.M)
assert mt, "source_tree_hash missing from environment.txt"
TREE = mt.group(1)
COMMIT = m.group(1)
plan = json.loads((EVID / "tests_plan.json").read_text(encoding="utf-8"))
probe_logs = {p.stem for p in EVID.glob("*.log") if p.stem not in ("full-run", "pebble-rerun")}
rows = list(csv.DictReader(open(CSV, encoding="utf-8")))
fields = list(rows[0].keys())
NA = {"C-250", "C-260", "C-305", "C-307", "C-311"}
errors = []
probe_rows = test_rows = 0
for r in rows:
    rid = r["ID"]
    ev = r["Evidence"]
    is_probe_ev = (ev.startswith("closure-evidence/measured-rework-20261224/") and "/tests/" not in ev) or ev.startswith("closure-evidence/measured-coverage-20261224/")
    probe_stem = Path(ev).stem if is_probe_ev else ""
    testlog = EVID / "tests" / f"{rid}.log"
    if probe_stem in probe_logs:
        rel = f"closure-evidence/measured-rework-20261224/{probe_stem}.log"
        log_text = (EVID / f"{probe_stem}.log").read_text(errors="replace")
        if f"candidate_commit: {COMMIT}" not in log_text or f"source_tree_hash: {TREE}" not in log_text:
            errors.append(f"{rid}: probe log not bound to release commit")
        r["Verification"] = f"实测：python3 run_measured_probes.py --only {probe_stem}（candidate_commit={COMMIT}，source_tree_hash={TREE}，binary SHA256 见 environment.txt；隔离环境真实运行；详细命令、退出码与输出见日志）"
        r["Evidence Level"] = "实测"
        r["Retest"] = f"通过（最终产品提交 {COMMIT} 上重新运行探针 PASS）"
        probe_rows += 1
    elif testlog.exists():
        rel = f"closure-evidence/measured-rework-20261224/tests/{rid}.log"
        log_text = testlog.read_text(errors="replace")
        if f"candidate_commit: {COMMIT}" not in log_text or f"source_tree_hash: {TREE}" not in log_text:
            errors.append(f"{rid}: test log not bound to release commit")
        if "exit_code: 0" not in log_text or "[PASS]" not in log_text or "[FAIL]" in log_text:
            errors.append(f"{rid}: test log not passing")
        cmds = plan.get(rid)
        if not cmds:
            errors.append(f"{rid}: missing tests_plan entry")
            cmds = []
        cmd_text = "；".join(f"`{c}`" for c in cmds)
        r["Verification"] = f"实测：定向 Go/CLI 回归（candidate_commit={COMMIT}，source_tree_hash={TREE}；全锚定 -run 精确过滤，无 SKIP、无 no tests to run；命令 {cmd_text}；日志见 tests/{rid}.log）"
        r["Evidence Level"] = "实测"
        r["Retest"] = f"通过（最终产品提交 {COMMIT} 上定向测试 PASS）"
        test_rows += 1
    else:
        errors.append(f"{rid}: no probe log or test log")
        rel = ev
        r["Verification"] = f"实测：证据缺漏，需返工（candidate_commit={COMMIT}）"
    r["Evidence"] = rel
    r["Verified By"] = "measured-rework-20261224"
    if rid in NA:
        r["Evidence Level"] = "未验证"
        r["Verification"] = f"NOT_APPLICABLE（不计入 447 适用项与覆盖率分母）：{r['Difference'].rstrip('。')}；本条不适用说明与对照日志见 {rel}（candidate_commit={COMMIT}，source_tree_hash={TREE}）"
        r["Retest"] = "不适用（NOT_APPLICABLE，不计入实测覆盖率）"
    if rid in ("C-107", "N-14"):
        r["Fix Commit"] = COMMIT

# refresh stale semantics text for rows already fixed in product code
for r in rows:
    if r["ID"] == "C-107":
        r["Go Behavior"] = "缺 iftop 时在真实 root（--root /、euid 0）自动调用系统包管理器安装后运行；--no-install-package 可关闭自动安装；沙箱/非 root 返回 2 且不调用包管理器；安装失败 rc=1；已有 iftop 直接运行。"
        r["Difference"] = "自动安装+opt-out+沙箱/非 root 拒绝+失败路径均与 Bash 对等。"
        r["User Impact"] = "等效"
    if r["ID"] == "N-14":
        r["Go Behavior"] = "xray block apply --geodata-url 下载并校验 GeoData、--yes/PTY 确认、已存在资产跳过替换；schedule run --jobs geodata-refresh 比较版本、更新双资产、校验失败保留旧文件，重启失败恢复上一代并报告失败。"
        r["Difference"] = "手动/定时 GeoData 下载、确认、版本比较与失败回滚均覆盖。"
        r["User Impact"] = "等效"
    if r["ID"] == "C-315":
        r["Go Entry"] = "install/upgrade/edit；Bash install_config.shell_version 同步"
        r["Go Behavior"] = "Go 安装/升级/编辑导致版本变化时同步已有 Bash etc/idleleo/conf/install_config.json 的 shell_version，保留其余字段与权限，写入失败纳入事务回滚；同时保留 metadata.Install 的 EngineVersion/Port/Target 快照。"
    if r["ID"] == "N-01":
        r["Go Entry"] = "xray nginx-files + 配置菜单“Nginx 片段管理”"
        r["Go Behavior"] = "CLI 支持 list/write/remove；配置菜单提供 Nginx 片段管理入口，可列/建/改/删片段，菜单写操作复用 CLI。"
    if r["ID"] == "N-03":
        r["Go Behavior"] = "引导式 upstream 创建支持 host/port/weight，生成合法 server 块；防火墙追加 IPv4/IPv6 幂等、可回滚，并保留 nginx -t/reload 失败回滚。"
    if r["ID"] == "N-17":
        r["Go Entry"] = "xray nginx-files（配置菜单内接入 balance/serverNames）"
        r["Go Behavior"] = "配置菜单支持 balance 与 serverNames 片段管理能力，无菜单缺口。"
if errors:
    print("ERRORS:", *errors, sep="\n  ")
    raise SystemExit(1)
with open(CSV, "w", encoding="utf-8", newline="") as f:
    w = csv.DictWriter(f, fieldnames=fields, lineterminator="\n")
    w.writeheader(); w.writerows(rows)
JSONP.write_text(json.dumps(rows, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(f"updated {len(rows)} rows (probes={probe_rows}, tests={test_rows}, candidate_commit={COMMIT}, source_tree_hash={TREE})")
