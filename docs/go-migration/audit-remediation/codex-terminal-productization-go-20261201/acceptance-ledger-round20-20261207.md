# 第二十轮增量验收账本 · 2026-12-07

本账本承接[第十九轮完整账本](acceptance-ledger-round19-20261207.md)，历史 UX、菜单、OPS 与证据分类沿用 Round19 判定，不将本轮局部修复传播为整体验收。详见[本轮报告](report-round20-20261207.md)和[证据索引](evidence-index-round20-20261207.json)。

| ID | 当前判定 | Round20 状态 / 边界 |
| --- | --- | --- |
| D2-07 | BLOCKED / OPEN | 没有实现 Bash 自动更新 writer/cron 的安全 handoff；缺 Go scheduler 对 Xray/Nginx 的定时签名更新、每日 cadence/retry、明确无人值守授权、cron 无损回滚 handoff 和真实较新官方版本验证。Held-lock API 准备不能关闭本项。 |
| D2-14 | PARTIAL | 修复 Bridge Audit 对 Ubuntu vendor systemd unit 的漏检、root Xray 私钥 `0640 -> 0640` 无效修复、snapshot 硬编码 `/etc/systemd/system` 路径和显式 GID 0 被跳过。`963a6f8413` 8 条 CI 全绿；修复后同一 Bash-owned TLS root 的真实 Docker/Go prepare/activate、key mode `0600`、证书/cron SHA 不变、双服务 active、TLS HTTP 200 verify 0、Xray-over-WS HTTP 200/46 bytes 通过。普通菜单已实走 status 与 cleanup preview；未执行 deletion、renewal handoff、失败保留或 Bash cron 移除对照。 |
| D2-13 | PARTIAL | 缺可安全使用的高版本官方 Xray 制品，正向更新及 Bash/Go apply 同任务对照未完成；不模拟较新版本或伪造结果。 |
| VIS-OWNER | PASS for `d036074b`; OPEN for `963a6f8413` | 用户明确接受的实机界面绑定 `d036074b`。其后 `menu_components.go`、`menu_port.go` 与 `catalog.json` 有可见变化，Round20 尚无当前候选这两页的实机 PTY 和候选级复核；不将旧接受扩展到 `963a6f8413`。 |
| CI-ROUND20 | PASS（源码 SHA `963a6f8413`） | 8 条 push/PR 工作流 success，Run ID 在 Round20 报告中逐条列出。文档 HEAD 后续变化不改变该源码 SHA 的 CI 结论。 |
| ENV-DOCKER223 | CONSTRAINED | 安全清理后 `/dev/sda1` 96G 使用、3.7GB 可用（97%）；清理 apt、Go/Playwright 可再生缓存、重复未挂载 tar 归档和两张无容器引用的旧 Xray smoke 镜像。16 个活动容器、工作树、冻结候选及 `/srv` 其他项目数据未动。完整同根复验已运行；未来大体积构建仍需控量。 |
| I18N / PLATFORM | OPEN / BLOCKED | 在线 Actions 翻译缺少凭据；原生 bidi、Windows/PuTTY、移动端 SSH 覆盖仍缺环境或凭据。具体沿用 Round19 报告。 |
| GOAL-OVERALL | NO_GO / OPEN | D2-07、D2-13、D2-14 及外部平台缺口未关闭；CI 全绿不代表完整 Goal 完成。 |

## Round20 已做与未做

- 已做：基于真实迁移输出定位并修复三处 Bridge 缺陷；改进 vendor unit 查找、root-scoped snapshot、私钥权限策略与 GID 0 应用；新增定向回归；同根 Docker 迁移与 Xray/Nginx/TLS/client 数据面复验；清理 Ubuntu 可再生缓存和明确重复物；推送开发分支；精确源码 SHA 的 CI 全绿；新增证据隐私扫描为 0 finding。
- 未做：在已迁移同根环境真实执行 Go-owned 证书删除与续期，验证失败保留并完成 Bash SSL cron writer handoff；D2-07 的定时组件 writer handoff；D2-13 的安全正向更新对照。
- 未授权/未执行：主线合并、tag、正式发布、生产 VPS 操作。
