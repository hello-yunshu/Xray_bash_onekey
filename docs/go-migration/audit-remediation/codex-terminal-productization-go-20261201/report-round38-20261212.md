# Round38：流量统计结构化结果页

日期：2026-12-12。分支：`work/go-hardening-parity-20261119`。

**整体仍为 NO_GO / OPEN。** 本轮只推进 `stats` 一个路由，不代表 ops、18 屏或六语总体验收完成。

## 实际改动

- 产品提交：`fe99e82f87025b2364e3b3a299ec2f8d4e73db75`。
- 候选：`8ea029a51e805b107dcbd2bd53fd0d706b5673891325d0f8322c872cbbd1f87e`。已从 `fe99e82f8` 干净归档重建并逐字节比对，与 PTY 候选完全一致。
- catalog：**1080**，新增 7 个六语 `menu.stats.*` 词条。
- `5 → L → 1` 按 route ID 进入结构化 stats 页，复用 `stats --json` 与既有 `stat[]` schema，不直接查询 Xray API，不重置计数器。
- inbound 上下行累计值按对象分组并转换为 B/KiB/MiB 等可读单位；其他命名空间计数保留为“其他计数”。
- API/命令失败显示“不可用，不代表流量为零”及脱敏原因；空数组显示“未返回 inbound 计数器”；坏 JSON 明确报告不可解析。
- `R` 真正重新执行只读查询；结果页支持 `?/L/0`，语言切换会重绘当前报告。

## 真实 PTY

容器：`.223` 的一次性 `idleleo-r34-visual`，Xray active，但真实配置没有 `api/stats`，因此采集到的是真实不可用状态，不是伪造的零流量或示例数值。

- [中文 80×24](evidence/round38-20261212/screenshots/stats-unavailable-zh-80x24.png)
- [English 40×24](evidence/round38-20261212/screenshots/stats-unavailable-en-40x24.png)

页面明确显示：`无法读取流量统计；这不代表流量为零。`，原因 `未配置 stats/api.listen`，以及 R/0/?/L。

## 验证

- `TestMenuStatsRowsAggregateInboundCounters`：上行/下行、0 值、非 inbound 计数。
- `TestMenuStatsFailureAndEmptyDoNotClaimZero`：失败、空、坏 JSON 不伪装成功。
- `TestMenuStatsNameRejectsAmbiguousRoute`：修复了初版误把 `outbound>>>` 当 inbound 的解析问题。
- `TestMenuStatsRefreshQueriesAgain`、`TestMainMenuStatsIDOpensStructuredPage`、`TestMenuStatsLanguageSwitchRepaintsRows`。
- `go test ./internal/cli`、`go vet ./internal/cli`、`go test -race ./internal/cli`：PASS。
- 全仓 `go test -count=1 ./...`：补齐精简验证树遗漏的 `tests/fixtures` 与 `.github/test/fixtures` 后 **PASS rc=0**。首次失败仅由验证树缺文件导致，日志保留，不冒充产品回归。
- catalog 1080 PASS；130 个产品 Go 源扫描 PASS；证据卫生 0 findings。

## 限制

1. 真实 Xray 未启用 stats API，因此**真实有数据页面未经 PTY 验证**；聚合值仅由 JSON fixture 单元测试证明。当前核心没有 `stats enable` 菜单/命令，本轮未另写配置修改逻辑。
2. 未验证真实计数增长、计数器重置、Xray 重启后累计语义或长时间采样。
3. 只拍中文 80×24 与英文 40×24；六语词条存在并通过结构检查，不等于全部语言真实终端验收。
4. ops/rill 等仍为原始输出；18 屏最终签收、全拓扑业务复验、在线翻译和外部终端验证继续开放。
