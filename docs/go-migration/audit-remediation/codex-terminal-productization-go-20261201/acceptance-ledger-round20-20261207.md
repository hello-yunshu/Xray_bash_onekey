# 第二十轮增量验收账本 · 2026-12-07

本账本承接[第十九轮完整账本](acceptance-ledger-round19-20261207.md)，历史 UX、菜单、OPS 与证据分类沿用 Round19 判定，不将本轮局部修复传播为整体验收。详见[本轮报告](report-round20-20261207.md)和[证据索引](evidence-index-round20-20261207.json)。

| ID | 当前判定 | Round20 状态 / 边界 |
| --- | --- | --- |
| D2-07 | BLOCKED / OPEN | 没有实现 Bash 自动更新 writer/cron 的安全 handoff；缺 Go scheduler 对 Xray/Nginx 的定时签名更新、每日 cadence/retry、明确无人值守授权、cron 无损回滚 handoff 和真实较新官方版本验证。Held-lock API 准备不能关闭本项。 |
| D2-14 | PARTIAL | 修复了 Bridge Audit 对 Ubuntu vendor systemd unit 的漏检、root Xray 私钥 `0640 -> 0640` 无效修复，以及显式 GID 0 被跳过的问题。新回归用例和 `aec743dc62` 的 8 条 CI 通过。真实修复后 Bash-owned same-root Docker/Go 迁移复验受 `.223` 根盘 100% 使用率、仅 502MB 可用阻断；旧候选运行仅为 bug 复现，不计修复后通过。仍缺完整 Go 菜单证书生命周期及真实数据面前后验证。 |
| D2-13 | PARTIAL | 缺可安全使用的高版本官方 Xray 制品，正向更新及 Bash/Go apply 同任务对照未完成；不模拟较新版本或伪造结果。 |
| VIS-OWNER | PASS | 用户已明确接受 `d036074` 实际终端界面；只关闭负责人视觉签收，不改变业务验收状态。 |
| CI-ROUND20 | PASS（源码 SHA `aec743dc62`） | 8 条 push/PR 工作流 success，Run ID 在 Round20 报告中逐条列出。文档 HEAD 后续变化不改变该源码 SHA 的 CI 结论。 |
| ENV-DOCKER223 | BLOCKED | `.223` `/dev/sda1` 96G/96G、约 502MB 可用；主机存在不属于本轮的活动容器。没有删除、停止或清理共享资源；不使用本机 Docker 代替。 |
| I18N / PLATFORM | OPEN / BLOCKED | 在线 Actions 翻译缺少凭据；原生 bidi、Windows/PuTTY、移动端 SSH 覆盖仍缺环境或凭据。具体沿用 Round19 报告。 |
| GOAL-OVERALL | NO_GO / OPEN | D2-07、D2-13、D2-14 及外部平台缺口未关闭；CI 全绿不代表完整 Goal 完成。 |

## Round20 已做与未做

- 已做：基于真实迁移输出定位两条审计缺陷；改进 unit 搜索和 root-scoped symlink 解析；修正私钥权限策略和 GID 0 应用；新增定向回归；推送开发分支；精确源码 SHA 的 CI 全绿；对复现证据目录完成隐私卫生扫描。
- 未做：当前修复候选在 `.223` Bash-owned root 上的重新运行。原因是主机磁盘容量，不以旧候选运行结果或 CI 替代。
- 未授权/未执行：主线合并、tag、正式发布、生产 VPS 操作。
