# 05 — 功能对等矩阵最终统计（第八轮审计退回修正）

- 本轮产品候选：`4be66828eced67b47cfac8ca1037d09e042b9f95`（审计分支 `audit/final-deep-audit-20261223`；矩阵/统计/报告在产品候选之后的 docs-only 提交落盘，代码树不变）
- 统计来源：`python3 recompute_stats.py --verify` → `MATCHES`（只读 `parity-matrix.csv` + `coverage.json`）
- 行数：**406**（C-001…C-391 + G-01…G-15；Go 独有 15 行标 `FULL_BETTER`）
- 结果分布：**FULL_EQUIVALENT 322 / FULL_BETTER 16 / INTENTIONAL_DIFFERENCE 68 / PARTIAL 0**
- 开放项：`PARTIAL=0, MISSING=0, UNVERIFIED=0`，**open_total=0**（P0=0 / P1=0 / P2=0 / P3=0）
- 120 项目标行：118 项 `FULL_EQUIVALENT`/`FULL_BETTER`（FE 117 + FB 1 C-304）+ 2 项已批准 `INTENTIONAL_DIFFERENCE`（C-256、C-315，2026-12-24 用户批准），**open=0**
- 基线归属：A 434/434 mapped，unmapped=[]，duplicate_ownership=[]；B mapped=129 / not_explicitly_cited=49 / unreachable=1 / residual-shell-dep=4
- 基线既有 66 项 `INTENTIONAL_DIFFERENCE` 保留原有批准状态；2026-12-24 用户批准新增 2 项（C-256、C-315），当前合计 68 项；批准记录见 `docs/release/pre-release-audit/15-P2-P3-FINAL-DISPOSITIONS.md`
- 逐行证据索引：`work/P2P3-final/VERIFICATION.md` 含 124 个 `### C-xxx` 小节（120 目标行 + C-274/C-295/C-296/C-380 恢复行），矩阵 124 处锚点引用全部可解析；`verify_refs.py` 核对测试名 172、源码路径 137，errors=0
- 红线核查：`tests/go-parity/parity/features` 相对恢复基线 `c3b24bdb8` 零差异；F01–F28 夹具期望未修改；无模板证据豁免；`C-034` 证据路径已指向真实文件
- 逐行证据见 `parity-matrix.csv`、`04-FEATURE-PARITY-MATRIX.csv`、`04-FEATURE-PARITY-MATRIX.json`、`05-FEATURE-PARITY-STATS.json` 与 `stats.json`；镜像与主矩阵/统计一致。
