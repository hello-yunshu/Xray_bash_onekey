# 05 — 功能对等矩阵最终统计（第六轮）

- 最终代码候选：`2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea`（审计分支 `audit/final-deep-audit-20261223`；矩阵/报告在后续审计文档提交中落盘，代码树不变）
- 统计来源：`python3 recompute_stats.py --verify` → `MATCHES`（只读 `parity-matrix.csv` + `coverage.json`）
- 行数：**406**（C-001…C-391 + G-01…G-15；Go 独有 15 行标 `FULL_BETTER`）
- 结果分布：**FULL_EQUIVALENT 315 / FULL_BETTER 15 / INTENTIONAL_DIFFERENCE 76**
- 开放项：`PARTIAL=0, MISSING=0, UNVERIFIED=0`，**open_total=0**（P0=0 / P1=0 / P2=0 / P3=0）
- 基线归属：A 434/434 mapped，unmapped=[]，duplicate_ownership=[]；B mapped=129 / not_explicitly_cited=49 / unreachable=1 / residual-shell-dep=4
- 红线核查：`tests/go-parity/parity/features` 相对恢复基线 `c3b24bdb8` 零差异；12 个上轮 `NEEDS_FIX` 已完成代码/测试/文档整改；矩阵关闭行不含“未发现/部分/无等价/外部 bundle 承担/待确认/未见/无对应入口/未确认”等未解决措辞；无模板证据豁免。
- 逐行证据见 `parity-matrix.csv`、`04-FEATURE-PARITY-MATRIX.csv`、`04-FEATURE-PARITY-MATRIX.json`、`05-FEATURE-PARITY-STATS.json` 与 `stats.json`。
