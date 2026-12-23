# 05 — 功能对照结果（人读摘要）

机器可读真源：`04-FEATURE-PARITY-MATRIX.csv` / `.json`（452 行、452 唯一 ID），统计由 `recompute_stats.py` 重算并输出 **MATCHES**。

## 1. 最终统计（2026-12-24，最终本地 HEAD `8f51de4c4`）

| 指标 | 数量 |
|---|---:|
| 矩阵总行数 | 452 |
| 独立提取的 Bash v3.3.7 功能项 | 438 |
| 另保留的 N11 已裁决记录行（C-034） | 1 |
| Bash 矩阵行（含 C-034） | 439 |
| Go 独有新增行 | 13 |
| NOT_APPLICABLE | 5 |
| **统计分母（总项数 = 452−5）** | **447** |
| 其中 Bash 适用行 | 434 |
| 其中 Go 独有行 | 13 |
| BETTER | 16（Bash 3 + Go 独有 13） |
| EQUIVALENT | 349 |
| INTENTIONAL_DIFFERENCE（仅 N11/R11） | 34 |
| PARTIAL | 3 |
| DESIGN_DIFFERENCE_PENDING | 15 |
| UNVERIFIED | 30 |
| MISSING / BROKEN / REGRESSION | 0 / 0 / 0 |
| 新实现独有新增功能 | 13（全部 BETTER） |
| 已找到 Go 实现对应（Bash 适用行的实现覆盖率） | 100.0%（代码或接口映射存在；不等同于实测） |
| 实际行为验证覆盖率（Evidence Level=实测） | 27.1%（121 / 447） |
| 功能等价或更优比例（Bash 适用行） | 88.9%（386 / 434；含已批准 INTENTIONAL） |
| 未验证功能比例 | 6.7%（30 / 447） |
| 矩阵中 P0 / P1 / P2 / P3 未解决（按 Fix Commit 为空） | 0 / 0 / 3 / 0 |

> 说明：`EQUIVALENT` 中有较多行证据级别为“静态推断”（源码对照），不是本轮实跑；`UNVERIFIED` 的 30 行明确不计入通过。`fixed`=437 表示矩阵行带历史修复提交，不代表本轮修复 437 项；本轮新增修复为 3 个缺陷（见 12 号文档）。

## 2. 对照结论分布

- **EQUIVALENT 349**：主路径、参数与默认行为对齐；证据级别分为实测（本轮通过的相关单测/CLI 探测）与静态推断（源码对照），详见每行 `Evidence Level` / `Verified By`。
- **BETTER 16**：Go 独有的结构化/可验证能力 13 项；Bash 基准中 Go 实现更安全的 3 项（N-06 Nginx 片段原子写+nginx -t+reload 回滚、N-07 按组件持久失败记录更完整、W 系列失败状态修复后的更准确更新结果）。
- **INTENTIONAL_DIFFERENCE 34**：仅 `C-034`（N11，SNI Guard 默认值回填不做）与 33 项环境变量行为开关（R11，改由 `--root/--container/--json/--lang` 与显式环境变量承担）。其余历史自称“已批准”均未继承。
- **DESIGN_DIFFERENCE_PENDING 15**：`C-169`（Xray 安装器 URL）、`C-256`（脚本发布包）、`C-257`（Xray 官方安装器路径）、`C-315`（Shell 版本配置同步）以及 11 项运维/验证脚本分发能力。它们不是核心用户功能损失，但未经本轮用户裁决，不写成已批准。
- **PARTIAL 3（P2，待裁决）**：`N-01/N-03/N-17`——Go 已有 `xray nginx-files` CLI 与安全写入，但菜单树无入口，且缺 Bash 的交互式 host/port/weight 引导与附加 iptables 步骤。
- **UNVERIFIED 30**：真实 root/systemd/容器/物理 arm64、真实公网 ACME、真实存量迁移，以及本轮未复跑的历史 VM8/夹具证据项；不计入通过。
- **NOT_APPLICABLE 5**：容器文档、子脚本远程地址/下载/校验、stats 脚本确保等内部实现机制，Go 已自包含。

## 3. 完整矩阵

逐项字段见同目录 `04-FEATURE-PARITY-MATRIX.csv`（英文约定列 `Bash Entry / Bash Source / Bash Behavior / Bash Defaults / Go Entry / Go Source / Go Behavior / Go Result / Evidence Level / Verified By / Decision Ref` 等）。人工检索建议按 `Go Result != EQUIVALENT`、`Severity in (P1,P2)` 或 `Evidence Level=未验证` 过滤。