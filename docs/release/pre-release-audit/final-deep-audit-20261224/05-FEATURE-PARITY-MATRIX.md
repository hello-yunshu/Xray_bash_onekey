# 05 — 功能对照结果（人读摘要）

机器可读真源：`04-FEATURE-PARITY-MATRIX.csv` / `.json`（452 行、452 唯一 ID），统计由 `recompute_stats.py` 重算并输出 **MATCHES**。

## 1. 最终统计（2026-12-24，收口代码提交 `3e95f7a67`）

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
| BETTER | 17（Bash 4 + Go 独有 13） |
| EQUIVALENT | 381 |
| INTENTIONAL_DIFFERENCE（34 项 N11/R11 + 14 项本轮用户批准 + F25/ISSUE-02 用户确认） | 49 |
| PARTIAL / DESIGN_DIFFERENCE_PENDING / UNVERIFIED | 0 / 0 / 0 |
| MISSING / BROKEN / REGRESSION | 0 / 0 / 0 |
| 已找到 Go 实现对应（Bash 适用行的实现覆盖率） | 100.0%（代码或接口映射存在；不等同于实测） |
| 实际行为验证覆盖率（Evidence Level=实测） | 34.7%（155 / 447） |
| 功能等价或更优比例（Bash 适用行） | 100.0%（含已批准 INTENTIONAL 的行） |
| 未验证功能比例 | 0.0%（0 / 447） |
| 矩阵中 P0 / P1 / P2 / P3 未解决 | 0 / 0 / 0 / 0 |

> 说明：`EQUIVALENT` 中仍有 297 行为“静态推断”（源码对照），未计入实测覆盖率，也不声称有本轮运行证据；本轮把原 30 项 UNVERIFIED 与 C-315/N-01/N-03/N-17 全部补测并改为实测。14 项本轮用户批准的设计差异按 `USER-APPROVED-20261224` 记录，不新增其他批准项。

## 2. 对照结论分布

- **EQUIVALENT 381**：主路径、参数与默认行为对齐；`Verified By` 列给出具体命令/测试名，实测项证据位于 `closure-evidence/30-unverified-and-fixes.log` 等。
- **BETTER 17**：Go 独有结构化/可验证能力 13 项；Bash 基准中 Go 实现更安全的 4 项，其中本轮新增 `N-03`（引导式 upstream 生成、IPv4/IPv6 防火墙幂等追加与失败回滚）。
- **INTENTIONAL_DIFFERENCE 49**：
  - 原有 `C-034`（N11，SNI Guard 默认值回填不做）与 33 项环境变量行为开关（R11），继续有效；
  - 本轮用户明确批准的 14 项：`C-169`（Xray 安装器 URL）、`C-256`（脚本发布包）、`C-257`（Xray 官方安装器路径）、`C-316`–`C-326`（11 项构建/发布/验证脚本差异），统一 `Decision Ref=USER-APPROVED-20261224`；
  - 用户 2026-12-24 追加确认 `F25`/`ISSUE-02`：Go 不下载执行未固定远端 `tcp.sh`，改用本地、显式 `--confirm`、事务式 sysctl/BBR 配置与失败回滚；矩阵 `C-053` 记为 `INTENTIONAL_DIFFERENCE`（`USER-APPROVED-20261224`），`F25_test.py` 80/80。
  - 不再存在 `DESIGN_DIFFERENCE_PENDING`。
- **PARTIAL 0**：`N-01`、`N-03`、`N-17` 已由配置菜单内 Nginx 片段管理、引导式 upstream 与 balance/serverNames 接线关闭。
- **UNVERIFIED 0**：原 30 项逐项在当前代码提交上执行定向回归/夹具；`C-052`、`C-281`、`C-367-A-111`、`C-367-A-127` 补做本轮有效验证。
- **修复提交列**：`Fix Commit` 为历史实现提交或本轮 `eb23483a6`；`fixed=388` 不代表 388 个本轮修复，本轮产品修复见 `12-FIXES-AND-RETEST.md`。

## 3. 仍未列为产品通过的事项

- 真实 root/systemd 全量验收（.223）、隔离 ACME（.223 Pebble）和真实 Bash v3.3.7 存量迁移（.87 QEMU/KVM 独立 Ubuntu 24.04 VM）均已完成并留痕，详见 `13-REMAINING-LIMITATIONS.md`。
- 最终提交绑定的 GitHub Actions（GATE-05）已获用户授权推送收口分支并创建 PR #254；各关键 workflow 结论以最终提交绑定的运行记录为准（见 `14-RELEASE-READINESS.md`），历史提交的 SUCCESS 不计入最终证据。
- `F20` 已补齐自动/可选安装 fail2ban 包流程；`F25`/`ISSUE-02` 已获用户确认。