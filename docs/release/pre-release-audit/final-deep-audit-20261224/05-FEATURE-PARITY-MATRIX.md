# 05 — 功能对照结果（人读摘要）

机器可读真源：`04-FEATURE-PARITY-MATRIX.csv` / `.json`（452 行、452 唯一 ID），统计由 `recompute_stats.py` 重算并输出 **MATCHES**。

## 1. 最终统计（2026-12-24 实测覆盖率补齐，分支 `fix/final-deep-audit-20261224-measured-coverage`，产品修复提交 `eb23164f5`）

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
| 实际行为验证覆盖率（Evidence Level=实测） | 100.0%（447 / 447） |
| 功能等价或更优比例（Bash 适用行） | 100.0%（含已批准 INTENTIONAL 的行） |
| 未验证功能比例 | 0.0%（0 / 452） |
| 矩阵中 P0 / P1 / P2 / P3 未解决 | 0 / 0 / 0 / 0 |

> 说明：原 297 行“静态推断”已全部在隔离沙箱中实际运行产品二进制/Bash oracle/真实脚本流程，证据逐项保存在 `closure-evidence/measured-coverage-20261224/<ID>.log`，全部绑定产品提交 `eb23164f517fd66fce5608b12921635e68c9b76a`；因此矩阵 452/452 行为实测（其中 5 行为 NOT_APPLICABLE），适用项实测覆盖 447/447 = 100.0%，静态推断 0。14 项本轮用户批准的设计差异与用户追加确认的 F25/ISSUE-02 保持不变，未自行新增任何已批准差异。

## 2. 对照结论分布

- **EQUIVALENT 381**：主路径、参数与默认行为对齐；`Verified By` 列给出具体命令/测试名，本轮新增的证据位于 `closure-evidence/measured-coverage-20261224/<ID>.log`（命令、退出码、输出与环境）。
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
## 4. 实测覆盖率补齐说明（2026-12-24）

- 原 297 条静态推断已逐项转为“实测”：Verification 记录 `python3 run_measured_probes.py --only <ID>` 与绑定产品提交，Evidence 指向 `closure-evidence/measured-coverage-20261224/<ID>.log`；全量重跑结果 `PASS=297 FAIL=0`。
- 原静态行结果保持不变：EQUIVALENT 230、INTENTIONAL_DIFFERENCE 48、BETTER 14、NOT_APPLICABLE 5；未改动任何 Go Result、Decision Ref 或已批准差异集合。
- `C-037`、`C-388` 的 `Fix Commit` 记录为 `eb23164f517fd66fce5608b12921635e68c9b76a`（`xray cert status` 在 `etc/idleleo` 存在但 `schedule/jobs.json` 缺失时不再误判文件存在，补回归测试）。
- **C-253 措辞边界**：矩阵历史文字写“DNS 解析（DoH）/miekg/dns vendor”；本轮实测验证的是隔离环境中 `net dns` 系统双栈解析（`resolved4/resolved6/mode=dual`）以及生成配置包含 DoH 上游 `https+local://…`（`internal/xraycfg/xraycfg.go`），未把系统 resolver 冒充 DoH resolver，也未据此改动 Result 或新增已批准差异；详见 `closure-evidence/measured-coverage-20261224/C-253.log` 与 `13-REMAINING-LIMITATIONS.md`。
- 探针在隔离临时 root、独立用户/挂载/网络命名空间及本地 fixture 中运行；部分系统外部依赖（systemctl、logrotate、iptables-save、ACME CA、公网 IP 响应）使用隔离 shim/本地测试 CA，不接触生产端口、真实系统配置或生产服务器。真实 systemd/VM/Pebble 验收历史证据仍见 `closure-evidence/real-systemd-223-final/`、`gate02-vm87/`、`acme-local-pebble/`。
