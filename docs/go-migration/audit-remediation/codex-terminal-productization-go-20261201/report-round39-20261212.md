# Round39：运维摘要结构化与审计日志分类修复

日期：2026-12-12。分支：`work/go-hardening-parity-20261119`。

**整体仍 NO_GO / OPEN。** 本轮改善 `ops` 摘要，并修复证据日志触发的 ANSI 扫描误分类；不表示 rill、18 屏、六语或全拓扑验收完成。

## 产品改动

- ops 提交：`5fa64fb9ce20cc0a24046e66f33e83e86d58e951`。
- 测试分类修复：`3300e735615bb25794f1ddbf3efddc0003875e6a`。
- ops 候选：`3ead119f455099a10213bcfde2c239a315d953a51c0250a060b0ef4b787f855e`。已从 `5fa64fb9c` 干净归档重建，与 PTY 候选逐字节一致。
- catalog：**1099**，新增 19 个六语 ops 词条。
- `5 → D → 2` 进入 typed ops 页面，复用 `ops summary --json` 和 `ops.Report`，不新增第二套状态采集。
- 首页显示引擎/角色/TLS/传输、Xray/Nginx/autostart、证书、重启次数、漂移/警告/失败/alerts 计数。
- 警告与漂移、端口、最近变更/失败拆成后续页；`N/P` 翻页，`?/L/0` 可用，语言切换从原 JSON 重建报告且不重新执行命令。
- `AlertsUnreadable` 明确显示“不能把告警数视为零”；失败/坏 JSON/未安装分别反馈。

## 真实 PTY

容器：`.223` 一次性 `idleleo-r34-visual`，Xray active、Nginx inactive、受管证书不存在、2 条自定义 DNS/路由警告。页面显示的是这些真实状态，不是设计样例。

- [ops 中文 80×24](evidence/round39-20261212/screenshots/ops-summary-zh-80x24.png)
- [警告页中文 80×24](evidence/round39-20261212/screenshots/ops-next-zh-80x24.png)
- [ops English 40×24](evidence/round39-20261212/screenshots/ops-summary-en-40x24.png)

## 验证

- `TestMenuOpsPagesPreserveStateAndDetails`：摘要、全部警告、端口、事务和失败原因。
- `TestMenuOpsFailureAndInvalidReport`：命令失败与坏 JSON。
- `TestMenuOpsMainRouteAndLanguageSwitch`：`5/D/2` 可达，语言切换不重复 dispatch。
- `go test ./internal/cli`、`go vet ./internal/cli`、`go test -race ./internal/cli`：PASS。
- 全仓 `go test -count=1 ./...`：补齐干净归档遗漏的 tests/release fixtures 后 PASS rc=0。
- catalog 1099 PASS；131 个产品 Go 源扫描 PASS；证据卫生 0 findings。
- `test_color_output.py`：**101 passed, 0 failed**。

## CI 失败与修复

`fe99e82f8` 的 8 条可见 workflow 中 7 条 success、Test Install failure。失败不是 stats 业务代码，而是 Round37 提交的 `gates/test-install-failure.log` 内含 ANSI 扫描输出，被归类为新的 `production-output-risk`（5 项）。

`3300e7356` 将范围严格限定为审计证据树 `/evidence/.../gates/*.log` 的 captured test output，并增加反例：证据目录中的 `.py`/Go 源码和其他 Go 输出仍为风险。未删除失败日志、未放宽产品 ANSI 门禁。

## 限制

- ops 首页仍是较多事实卡片的列表，视觉层级和“下一步建议”还未达到设计样例的最终要求。
- 未覆盖真实证书临期、事务待恢复、alerts 读取失败的宿主故障 PTY；这些由 typed fixture 测试覆盖。
- 只拍中文 80×24 与英文 40×24，未完成六语全尺寸矩阵。
- rill 仍为原始输出；stats 真实有数据页面未验证。
- 18 屏独立/owner 签收、全拓扑业务复验、在线翻译、Windows/RTL/手机、D2-07/D2-13、正式 OPS 对账继续开放。
