# 01 — 基线、分支与环境

- 审计日期：2026-12-22 / 2026-12-23（Asia/Shanghai）
- 仓库：`Xray_bash_onekey`；审计分支：`audit/final-deep-audit-20261223`
- 主 worktree：`/Users/yunshu/Doubao/chats/2026-12-23/new-chat-19/Xray_bash_onekey`
- 审计起点 `main`：`50a277cbb4a10ba5f1359d65e9439b02073cfa6a`
- 上一轮退回提交：`e9310bf52`（120 项统一 FULL_EQUIVALENT 与模板证据无效）
- 恢复矩阵基线：`d18f3daaa` 以常规提交恢复 `c3b24bdb8` 基线（未使用 force-push，未改写历史）
- 收口提交链：`159c74cc7`（实现/测试）、`6ea92373e`（收口与证据）、`b111ce6b6`（F 夹具修复）、`71784ec3e`（恢复 F10/F16/F21/F24 原期望并补齐 C-035/C-088/C-125/C-126/C-146/C-155 等测试）、`b3b8788a2`（删除 nginxtls stale i18n allowlist 条目）、**`2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea`（最终代码候选：保留 F14 原始期望且不声称旧 cron 保留的 degraded 文案）**
- 远端审计分支推送前 HEAD：`d82fb948b064995666d0b67df4a8208a4ef382c1`；最终以常规 `git push origin audit/final-deep-audit-20261223` 更新（无 force-push、不改 main、不打 tag/Release）
- Bash 稳定入口：v3.3.7 = `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc`（VM `/tmp/bashpin`）
- Go 预发布基线：`go-v0.3.0-rc.2`；本轮未创建任何 Go 正式 tag/Release
- 约束：Go 通道仅允许 RC 预发布；Bash v3.3.7 继续为默认入口；不修改远程 API bridge 清单、不使用生产签名私钥；N11/R11 维持已批准 `INTENTIONAL_DIFFERENCE`；不将静态核对写成真机实测。

## 最终干净候选与环境

- 干净 worktree：`/Users/yunshu/Doubao/chats/2026-12-23/new-chat-19/p2p3-r8`（detached `2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea`，`git status` 为空）
- 二进制：VM `/tmp/gates-r8-idleleo`，SHA256 `b1c50a9e4080e3720f9335788e40001942c2fb7fa5494b1773109f8aac860888`，`vcs.revision=2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea`，`vcs.modified=false`
- 构建命令：`CGO_ENABLED=0 go build -mod=vendor -trimpath -o /tmp/gates-r8-idleleo ./cmd/idleleo`
- 验证环境：OrbStack VM `audit-vm`（Linux arm64，root + systemd + 真实 xray `/opt/xray/xray`、GeoData `/opt/idleleo-geodata`、Rill 管理二进制 `/opt/rill-xray-agent/bin/rill-xray-agent-manage`）
- 证据目录：`work/P2P3-final/VM7/`（`l0/`、`f-inventory/`、`l0.log`、`f.log`）、`test-output-full-clean.log`、`test-output.log`
- 未提交旧失败目录 `work/P2P3-final/VM6/` 不纳入交付、不宣称通过。
