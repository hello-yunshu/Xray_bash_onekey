# 01 — 基线、分支与环境

- 审计日期：2026-12-22 / 2026-12-23 / 2026-12-24（Asia/Shanghai）
- 仓库：`Xray_bash_onekey`；审计分支：`audit/final-deep-audit-20261223`
- 主 worktree：`/Users/yunshu/Doubao/chats/2026-12-23/new-chat-19/Xray_bash_onekey`
- 审计起点 `main`：`50a277cbb4a10ba5f1359d65e9439b02073cfa6a`
- 上一轮退回提交：`e9310bf52`（120 项统一 FULL_EQUIVALENT 与模板证据无效）
- 恢复矩阵基线：`d18f3daaa` 以常规提交恢复 `c3b24bdb8` 基线（未使用 force-push，未改写历史）
- 历史收口提交链：`159c74cc7`（实现/测试）、`6ea92373e`（收口与证据）、`b111ce6b6`（F 夹具修复）、`71784ec3e`、`b3b8788a2`、`2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea`（上一轮候选，历史记录，不再作为本轮最终候选）
- 本轮返工起点（旧审计 HEAD）：`4e4057fd285b4ef9a655ea805c1cdfcc52ac64a1`
- **本轮产品候选：`4be66828eced67b47cfac8ca1037d09e042b9f95`**（`feat(cli): add parity commands for audit rework`；15 files changed, 917 insertions(+), 52 deletions(-)）
- 本轮审计矩阵、统计与文档作为产品候选之后的 docs-only 常规提交落盘；不整体回退此前 114 个已通过项，不修改 F01–F28 夹具期望。
- Bash 稳定入口：v3.3.7 = `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc`（VM `/tmp/bashpin`；`install.sh` SHA256 `9341cd58e5656fe6a16f73e6ab2caafff1771c9b78d3ee43047f585c09c6cc22`）
- Go 预发布基线：`go-v0.3.0-rc.2`；本轮未创建任何 Go 正式 tag/Release
- 约束：Go 通道仅允许 RC 预发布；Bash v3.3.7 继续为默认入口；不修改远程 API bridge 清单、不使用生产签名私钥；不将静态核对写成真机实测。

## 本轮退工修正结论（基线状态）

- 10 项未批准 `INTENTIONAL_DIFFERENCE` 已逐项处置：8 项实现等价/改判为 `FULL_EQUIVALENT` 或 `FULL_BETTER`；**C-256、C-315 已于 2026-12-24 经用户批准按 Go 现有设计作为 `INTENTIONAL_DIFFERENCE` 处理**（批准依据见 `docs/release/pre-release-audit/15-P2-P3-FINAL-DISPOSITIONS.md`；不改代码、不发布）。
- 矩阵 406 行：`FULL_EQUIVALENT 322` / `FULL_BETTER 16` / `INTENTIONAL_DIFFERENCE 68` / `PARTIAL 0`；`open_total=0`（无开放项）。
- 基线既有 66 项 `INTENTIONAL_DIFFERENCE` 保留原有批准状态；2026-12-24 新增用户批准 2 项（C-256、C-315），当前 `INTENTIONAL_DIFFERENCE` 合计 68 项；不再作为待批准开放项。

## 最终干净候选与环境

- 产品候选：`4be66828eced67b47cfac8ca1037d09e042b9f95`（干净 checkout，detached；L0 证据由该候选源码构建 adapter）
- 二进制：VM `/tmp/gates-r9-idleleo`，SHA256 `2cb4efa8e41f4b4c3613541e0f137a246fcc534b4a86c92913372432541ac1ad`，`vcs.revision=4be66828eced67b47cfac8ca1037d09e042b9f95`，`vcs.modified=false`
- 构建命令：`CGO_ENABLED=0 go build -mod=vendor -trimpath -o /tmp/gates-r9-idleleo ./cmd/idleleo`（go1.27.4 linux/arm64）
- L0 adapter 二进制 SHA256：`78a0751305770ef91b95e8c7499bd4940b6075e0fdac28d11f9348dd04f2e91b`（`SOURCE_BUILT_NATIVE_GO_L0`，`productCommit=4be66828eced67b47cfac8ca1037d09e042b9f95`）
- 验证环境：OrbStack VM `audit-vm`（Linux arm64，Ubuntu 24.04.5，root + systemd + 真实 xray `/opt/xray/xray`、GeoData `/opt/idleleo-geodata`、Rill 管理二进制 `/opt/rill-xray-agent/bin/rill-xray-agent-manage`）
- 最终证据目录：`work/P2P3-final/VM8/`（`l0/`、`f-inventory/`、`l0.log`、`f.log`）、`test-output-full-clean.log`（4321 行）、`test-output.log`、`VERIFICATION.md`
- `work/P2P3-final/VM7/` 为上一轮（旧候选 `2a161ed4d...` / 旧二进制 `b1c50a9e...`）历史证据，仅作背景保留，不作为本轮最终证据。
