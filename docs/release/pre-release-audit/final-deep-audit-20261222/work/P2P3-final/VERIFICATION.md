# P2/P3 全量收口 — 验证记录与逐行证据索引（第8轮审计退回修正）

## 最终候选与边界

- 产品候选提交：`4be66828eced67b47cfac8ca1037d09e042b9f95`（`audit/final-deep-audit-20261223` 分支；本次为代码/测试提交，审计矩阵与文档随后以 docs-only 提交落盘）
- 二进制：`/tmp/gates-r9-idleleo`，SHA256 `2cb4efa8e41f4b4c3613541e0f137a246fcc534b4a86c92913372432541ac1ad`，Linux arm64 go1.27.4，`vcs.revision=`4be66828eced67b47cfac8ca1037d09e042b9f95，`vcs.modified=false`
- L0 adapter SHA256：`78a0751305770ef91b95e8c7499bd4940b6075e0fdac28d11f9348dd04f2e91b`（SOURCE_BUILT_NATIVE_GO_L0，productCommit 绑定产品候选）
- Bash oracle：`/tmp/bashpin` @ `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc`（v3.3.7；install.sh SHA256 `9341cd58e5656fe6a16f73e6ab2caafff1771c9b78d3ee43047f585c09c6cc22`）
- 矩阵：406 行；`FULL_EQUIVALENT 322` / `FULL_BETTER 16` / `INTENTIONAL_DIFFERENCE 68` / `PARTIAL 0`；open_total=0（无开放项）
- 基线既有 66 项 `INTENTIONAL_DIFFERENCE` 保留原有批准状态；2026-12-24 用户批准 C-256、C-315 为 `INTENTIONAL_DIFFERENCE`（新增批准 2 项）；当前 ID 合计 68 项，open_total=0。
- 结论：本地可验证门禁通过（Go 33 包 ok / 0 FAIL；gofmt/vet/i18n 通过；L0 83/83 MATCH；F01–F28 28/28 PASS；`recompute_stats.py --verify` MATCHES）；120 个目标行均已处置（FE 117 / FB 1 / ID 2），open_total=0；正式稳定版仍 NO-GO（外部验证与发布审批边界）。

## 最终门禁

| 门禁 | 结果 | 证据 |
|---|---|---|
| `gofmt -l internal cmd` | 无输出通过 | VM8 实跑 |
| `go vet ./cmd/... ./internal/...` | 通过 | VM8 实跑 |
| `python3 i18n/tools/check_go_user_messages.py` | 通过：186 product Go sources / 0 findings | VM8 实跑 |
| `python3 i18n/tools/translate_go.py --check` | 通过：1707 messages | VM8 实跑 |
| `go test ./internal/... ./cmd/... -count=1 -v`（rootless user+net+mount 命名空间，空 `/etc/idleleo`，过滤 xray 账户，dummy 192.0.2.10） | 33 包 ok / 0 FAIL，rc=0 | `test-output-full-clean.log`、`test-output.log` |
| Native L0 `run_parity.py --require-live --native-go-dir <clean> ...` | `LIVE_PINNED_CLEAN: 83/83 MATCH; SOURCE_BUILT_NATIVE_GO_L0; release_certified=False` | `VM8/l0.log`、`VM8/l0/functional_parity.json` |
| F01–F28 `run_gate_inventory.py --go-bin /tmp/gates-r9-idleleo --bash-repo /tmp/bashpin --product-commit ...` | PASS=28 FAIL=0 BLOCKED=0 | `VM8/f.log`、`VM8/f-inventory/summary.json` 与各 F 目录 |
| 矩阵统计 `python3 recompute_stats.py --verify` | MATCHES；open_total=0（PARTIAL=0） | `stats.json`、`05-FEATURE-PARITY-STATS.json` |
| F 夹具完整性 | `tests/go-parity/parity/features` 相对 `c3b24bdb8` 零差异 | `git diff --stat` 为空 |

## 逐行证据索引（120 个目标行 + 4 个恢复行）

120 个目标行中：FULL_EQUIVALENT 117 / FULL_BETTER 1（C-304）/ INTENTIONAL_DIFFERENCE 2（C-256、C-315，2026-12-24 用户批准）；另有 4 个非目标行（C-274、C-295、C-296、C-380）在前一轮被误降级，本轮恢复 FULL_EQUIVALENT 并补齐锚点。

以下每条锚点 `### C-xxx` 均对应矩阵 `证据引用` 中的 `work/P2P3-final/VERIFICATION.md#C-xxx`；测试名均出现在 `test-output-full-clean.log`，源码路径均存在于产品候选。

### C-009

- 状态：`FULL_EQUIVALENT`
- 功能：Bash↔Rill 集成面自检
- 代码位置：internal/rill/native.go:IntegrationSelfCheck; internal/cli/rill_native.go:rillNativeCommand(self-check)
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：Go 原生 rill self-check 校验 host contract、文件归属标记、必备能力与版本下限，并返回逐项 JSON/文本报告。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestEnsureUnitsSelfCheckAndHealth；断言 IntegrationSelfCheck 返回 OK 且 HostContract/Ownership/Capabilities 均为真、UnitsMissing 为空。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-009; internal/rill: TestEnsureUnitsSelfCheckAndHealth; cmd: go test internal/rill -run "TestEnsureUnitsSelfCheckAndHealth"

### C-014

- 状态：`FULL_EQUIVALENT`
- 功能：流量统计计数器重置
- 代码位置：internal/cli/stats_toggle.go:statsResetCommand
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：stats reset 作为 stats 子命令可达，要求确认并拒绝 --watch，通过 xray api statsquery -reset=true 重置后再次查询报告新计数。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestStatsResetQueriesResetThenReportsPostResetCounters, TestStatsResetRequiresConfirmationAndRejectsWatch；断言 reset 需确认、拒绝 watch，并验证 reset 后重新查询而非沿用旧计数。
- 修复提交：`8aed23fd2ea7e364eabdc93ceab46b49d2b15f4a`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-014; internal/cli: TestStatsResetQueriesResetThenReportsPostResetCounters, TestStatsResetRequiresConfirmationAndRejectsWatch; cmd: go test internal/cli -run "TestStatsResetQueriesResetThenReportsPostResetCounters|TestStatsResetRequiresConfirmationAndRejectsWatch"

### C-024

- 状态：`FULL_EQUIVALENT`
- 功能：Rill Agent 卸载
- 代码位置：internal/cli/rill.go:rillUninstall
- 测试名/命令：源码核对 B-105; B_REPORT §9.6。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：调用包内 uninstall.sh（外部 agent shell 阶段）；Go 侧仅编排验签/解包。
- 真实复测结果：第六轮实跑通过：Rill Agent 卸载在 Go 侧按验签 bundle 的 native uninstall 协议提交，失败保留数据；两者均通过。
- 修复提交：`71784ec3e84c6fba2db38462a41dab7144e0d40e`
- 证据路径：internal/cli/rill_test.go:TestRillUninstallAbsentNoopConfirmAndPurge; internal/rill/uninstall_test.go:TestCommitUninstallPurgeCleansRillMLAndFailureKeepsData; work/P2P3-final/VERIFICATION.md#C-024

### C-031

- 状态：`FULL_EQUIVALENT`
- 功能：追加 Nginx upstream 后端
- 代码位置：internal/cli/balance.go:xrayBalance(add)
- 测试名/命令：菜单级增删测试 + 核心列表测试 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：负载均衡上游后端 add/remove/list 完整实现；`xray balance list` 列出当前 upstream 后端，缺参路径打印 usage 并 exit 2。
- 真实复测结果：第六轮实跑通过：列表默认视图与 upstream 增删均有菜单级和核心级测试。
- 修复提交：`8aed23fd2ea7e364eabdc93ceab46b49d2b15f4a`
- 证据路径：internal/cli/balance_test.go:TestMenuNetworkBalanceAddAndRemove; TestXrayBalanceList; work/P2P3-final/VERIFICATION.md#C-031

### C-035

- 状态：`FULL_EQUIVALENT`
- 功能：自动更新（脚本/组件）
- 代码位置：internal/schedule/schedule.go:autoUpdateJob; internal/schedule/failures.go
- 测试名/命令：源码核对 autoUpdateJob；独立 VM 端到端测试（签名 manifest→下载候选→替换 xray→失败记录为空） 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：schedule auto-update 统一遍历 manager、Xray、Nginx：读取各组件已配置签名 channel，按版本/摘要校验更新并记录按组件失败与重试抑制；未配置 channel 的组件明确报告 degraded，不再依赖 Bash cron。
- 真实复测结果：第七轮实跑通过：autoUpdateJob 从签名 channel 更新 xray 1.8.20→1.8.24 并清除失败记录；无 channel 时明确 degraded。
- 修复提交：`2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea`
- 证据路径：internal/schedule/auto_update_failure_suppression_test.go:TestAutoUpdateJobAppliesConfiguredXrayChannelEndToEnd; TestAutoUpdateJobSuppressesIdenticalFailedComponentTarget; TestAutoUpdateJobReportsExplicitDegradationWithoutChannels; internal/schedule/schedule_test.go:TestStatusDefaultsAndLastLog; internal/schedule/versions_source_test.go:TestNginxVersionsOptionsForwardsChannelSource; work/P2P3-final/VERIFICATION.md#C-035

### C-045

- 状态：`FULL_EQUIVALENT`
- 功能：流量阻断进入/主菜单
- 代码位置：internal/cli/xrayblock.go:xrayBlock
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：`idleleo xray block` 无参数默认进入 status 概览，显式动作再应用/关闭阻断规则。
- 真实复测结果：第七轮核对：无参数进入 status 概览、显式动作生效测试通过。
- 修复提交：`8aed23fd2ea7e364eabdc93ceab46b49d2b15f4a`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-045; internal/cli: TestLegacyTrafficBlockerFlagMapsToBlockStatus; cmd: go test internal/cli -run "TestLegacyTrafficBlockerFlagMapsToBlockStatus"

### C-054

- 状态：`FULL_EQUIVALENT`
- 功能：TLS 版本选择
- 代码位置：internal/cli/nginxtls.go:xrayTLS; internal/deploy/nginxtls.go:SetTLSVersion
- 测试名/命令：源码核对；F10 夹具 + nginx TLS 单测 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：显式 --version=tls1.3|tls1.2+ 原子改写托管 Nginx 配置并 reload，失败恢复原文件；缺 --version 打印该命令 usage 并 exit 2（保留 F10 固定契约），非交互脚本需显式传参。
- 真实复测结果：第七轮实跑 F10 PASS：缺 version 时 usage+exit2、非法版本拒绝；TLS 改写/回滚单测通过。
- 修复提交：`71784ec3e84c6fba2db38462a41dab7144e0d40e`
- 证据路径：internal/deploy/nginxtls_test.go:TestSetTLSVersionRewritesAndReloads; TestSetTLSVersionRefusesTLS12OnTLSMode; TestSetTLSVersionRestoresOnNginxFailure; tests/go-parity/parity/features/F10_test.py; work/P2P3-final/VERIFICATION.md#C-054

### C-057

- 状态：`FULL_EQUIVALENT`
- 功能：Rill AI 判断引擎安装/修复
- 代码位置：internal/cli/rill.go:rillInstall; B-104
- 测试名/命令：源码核对 B-104; B_REPORT §9.2。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：先 bash -n 再 bash <验签包安装器>；服务文件由包内脚本落盘。
- 真实复测结果：第六轮实跑通过：pin/release 两条 Rill 安装修复路径均验证摘要与安装升级。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：internal/cli/rill_test.go:TestRillInstallWithPinExtractsAndInstallsThenUpgrades; TestRillInstallReleaseChannelDownloadsVerifiesAndRejectsTamper; internal/rill/rill_test.go:TestLoadPinAndSHA256SUMS; work/P2P3-final/VERIFICATION.md#C-057

### C-080

- 状态：`FULL_EQUIVALENT`
- 功能：旧 GeoData cron 禁用
- 代码位置：internal/geodata/managed.go:LegacyCronLines; RemoveLegacyCronLines; SelfHeal
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：Go 原生识别并仅移除指向托管 geo_update.sh 的遗留 cron 行，由 geodata-refresh 原生作业接管。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestSelfHealMigratesLegacyCronAndRemovesOnlyManagedLine；断言托管遗留 cron 行被移除且自定义 cron 行保持不变。
- 修复提交：`71784ec3e84c6fba2db38462a41dab7144e0d40e`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-080; internal/geodata: TestSelfHealMigratesLegacyCronAndRemovesOnlyManagedLine; cmd: go test internal/geodata -run "TestSelfHealMigratesLegacyCronAndRemovesOnlyManagedLine"

### C-088

- 状态：`FULL_EQUIVALENT`
- 功能：Fail2ban 主菜单（模块/自定义规则/自检）
- 代码位置：internal/cli/fail2ban.go; internal/deploy/fail2ban.go
- 测试名/命令：源码核对 + 单测（regex 自检、信任持久化/回滚、IP/CIDR 校验）+ 菜单测试 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：提供 modules/module/rules、jail enable/disable、trust add/del、banned/unban、install/uninstall；安装写入增量封禁 jail、validIPOrCIDR 校验 IP/CIDR、fail2ban-client -t 配置自检，并在日志非空时运行 fail2ban-regex 自检（失败仅告警不中断）。
- 真实复测结果：第七轮实跑通过：regex 自检对非空日志执行并在失败时报告、空日志跳过；IP/CIDR 正反例校验通过；模块/规则/安装/卸载测试通过。
- 修复提交：`71784ec3e84c6fba2db38462a41dab7144e0d40e`
- 证据路径：internal/deploy/fail2ban_test.go:TestFail2banRegexSelfCheckRunsForNonEmptyLogsAndReportsFailure; TestValidIPOrCIDRAcceptsIPv4IPv6AndRejectsMalformed; TestFail2banTrustPersistsAndRollsBackOnReloadFailure; internal/cli/menu_fail2ban_admin_test.go:TestMenuFail2banModuleEntryWritesToggleAndRollsBackOnValidationFailure; TestMenuFail2banRuleEntryWritesAndPreservesOnFailure; TestMenuFail2banStatusCountsWithoutBannedIPs; internal/cli/menu_network_tasks_test.go:TestMenuNetworkFail2banInstallAndUninstallUseConfirmedCoreFlags; work/P2P3-final/VERIFICATION.md#C-088

### C-092

- 状态：`FULL_EQUIVALENT`
- 功能：流量阻断进入
- 代码位置：internal/cli/xrayblock.go:xrayBlock
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：idleleo xray block 提供可直接进入的只读状态视图，无参不再打印 usage。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestLegacyTrafficBlockerFlagMapsToBlockStatus；断言无参/旧标志路径解析到 block status 并输出状态。
- 修复提交：`8aed23fd2ea7e364eabdc93ceab46b49d2b15f4a`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-092; internal/cli: TestLegacyTrafficBlockerFlagMapsToBlockStatus; cmd: go test internal/cli -run "TestLegacyTrafficBlockerFlagMapsToBlockStatus"

### C-093

- 状态：`FULL_EQUIVALENT`
- 功能：阻断主菜单
- 代码位置：internal/cli/xrayblock.go:xrayBlock; internal/cli/xrayblock_geo.go:xrayBlockGeo
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：阻断命令覆盖 status/apply/off/ads/private-ip/bittorrent/country/custom，并新增 geo status|manifest|heal|cleanup-cron|reset 盘点、自愈与遗留 cron 清理。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestSelfHealMigratesLegacyCronAndRemovesOnlyManagedLine, TestConfigStateFourWay；断言 GeoData 盘点四态、托管 cron 清理与自愈行为；CLI 入口由 xrayblock_geo.go 接线。
- 修复提交：`8aed23fd2ea7e364eabdc93ceab46b49d2b15f4a`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-093; internal/geodata: TestSelfHealMigratesLegacyCronAndRemovesOnlyManagedLine, TestConfigStateFourWay; cmd: go test internal/geodata -run "TestSelfHealMigratesLegacyCronAndRemovesOnlyManagedLine|TestConfigStateFourWay"

### C-094

- 状态：`FULL_EQUIVALENT`
- 功能：国家/地区阻断增删
- 代码位置：internal/xraycfg/block.go:BuildBlockRules; ApplyRoutingBlock; RemoveRoutingBlock
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：国家/地区规则由 Go 原生 BuildBlockRules 生成，支持 Bash 国家预设与任意两字母代码，并通过托管规则块增删。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestBuildBlockRulesAcceptsBashCountryPresetsAndAnyTwoLetters, TestApplyRoutingBlockIsIdempotent；断言国家预设与任意 ISO 两字母代码生成规则，apply 幂等且拒绝非法输入。
- 修复提交：`c0006395a10669f0c2d25087366ad323d59c5ddc`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-094; internal/xraycfg: TestBuildBlockRulesAcceptsBashCountryPresetsAndAnyTwoLetters, TestApplyRoutingBlockIsIdempotent; cmd: go test internal/xraycfg -run "TestBuildBlockRulesAcceptsBashCountryPresetsAndAnyTwoLetters|TestApplyRoutingBlockIsIdempotent"

### C-096

- 状态：`FULL_EQUIVALENT`
- 功能：stats 监听就绪确保
- 代码位置：internal/cli/stats_toggle.go:statsSetCommand
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：stats enable/repair-listen 经原子 change 事务写入或修复 api.listen，启用失败回滚并保留服务重启语义。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestStatsEnableDisableAndRepairCLI；断言 enable、repair-listen 修复缺失 api.listen、disable 清理配置并经过校验器。
- 修复提交：`8aed23fd2ea7e364eabdc93ceab46b49d2b15f4a`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-096; internal/cli: TestStatsEnableDisableAndRepairCLI; cmd: go test internal/cli -run "TestStatsEnableDisableAndRepairCLI"

### C-099

- 状态：`FULL_EQUIVALENT`
- 功能：stats CLI
- 代码位置：internal/cli/stats_toggle.go; internal/cli/stats.go
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：stats 查看/监控/JSON/reset/enable/disable/repair-listen 均经子命令与白名单可达，并保持原有 flag 词表。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestStatsListen, TestStatsWatchJSONReportsZeroCounters, TestStatsHelpEnumeratesHiddenChildren；断言 stats 监听输出、watch JSON 零计数输出及隐藏子命令在帮助中枚举。
- 修复提交：`8aed23fd2ea7e364eabdc93ceab46b49d2b15f4a`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-099; internal/cli: TestStatsListen, TestStatsWatchJSONReportsZeroCounters, TestStatsHelpEnumeratesHiddenChildren; cmd: go test internal/cli -run "TestStatsListen|TestStatsWatchJSONReportsZeroCounters|TestStatsHelpEnumeratesHiddenChildren"

### C-109

- 状态：`FULL_EQUIVALENT`
- 功能：双栈直连链接
- 代码位置：internal/cli/shareinfo.go; internal/clientprobe
- 测试名/命令：源码核对 + 历史矩阵线索 D-01/L06。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：Go 分享按入站渲染，支持 IPv4/IPv6 双栈直连 authority 与显式 host 选择；单栈/双栈绑定测试覆盖 IPv6 authority 生成。
- 真实复测结果：第七轮核对：IPv6 share authority 与双栈绑定测试通过。
- 修复提交：`6ea92373eeb58f3b9ef165ae6843af9c571e21f2`
- 证据路径：internal/xraycfg/xraycfg_test.go:TestGenerateIPv6ShareAuthority; TestA1BindIPv4IPv6; work/P2P3-final/VERIFICATION.md#C-109

### C-112

- 状态：`FULL_EQUIVALENT`
- 功能：重装备份创建
- 代码位置：internal/reinstall/reinstall.go:CreateBackup
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：CreateBackup 复制配置、证书、系统单元与 identity 并生成带逐文件 sha256 的清单。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestBackupVerifyRestore；断言备份报告文件数/配置哈希非空，VerifyBackup 通过且可恢复被改配置与 Nginx 配置。
- 修复提交：`8aed23fd2ea7e364eabdc93ceab46b49d2b15f4a`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-112; internal/reinstall: TestBackupVerifyRestore; cmd: go test internal/reinstall -run "TestBackupVerifyRestore"

### C-113

- 状态：`FULL_EQUIVALENT`
- 功能：重装备份恢复
- 代码位置：internal/reinstall/reinstall.go:VerifyBackup; Restore
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：VerifyBackup 校验清单与每个文件摘要，Restore 在摘要全部通过后覆盖回放并保留备份目录。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestBackupVerifyRestore, TestVerifyBackupDetectsTamper；断言篡改文件触发 checksum mismatch，合法备份可恢复配置与 Nginx 配置。
- 修复提交：`8aed23fd2ea7e364eabdc93ceab46b49d2b15f4a`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-113; internal/reinstall: TestBackupVerifyRestore, TestVerifyBackupDetectsTamper; cmd: go test internal/reinstall -run "TestBackupVerifyRestore|TestVerifyBackupDetectsTamper"

### C-114

- 状态：`FULL_EQUIVALENT`
- 功能：重装部署校验
- 代码位置：internal/reinstall/reinstall.go:ValidateDeploy
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：ValidateDeploy 通过可注入 Runner 执行部署校验（xray run -test -config），失败时 fail-closed。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestValidateDeployUsesRunnerAndFailsClosed；断言调用 xray run -test -config，返回非零时 ValidationReport.OK=false。
- 修复提交：`8aed23fd2ea7e364eabdc93ceab46b49d2b15f4a`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-114; internal/reinstall: TestValidateDeployUsesRunnerAndFailsClosed; cmd: go test internal/reinstall -run "TestValidateDeployUsesRunnerAndFailsClosed"

### C-115

- 状态：`FULL_EQUIVALENT`
- 功能：重装保留项校验
- 代码位置：internal/reinstall/reinstall.go:Capture; VerifyPreservation
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：Capture 记录 UUID、install 配置与 identity 保留项；VerifyPreservation 对比并检测 UUID 丢失或 host 变化。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestPreservationDetectsUUIDLossAndKeepsHost；断言保留项一致时 OK，删除 UUID 并改动 host 后报告 MissingUUIDs 与原因。
- 修复提交：`8aed23fd2ea7e364eabdc93ceab46b49d2b15f4a`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-115; internal/reinstall: TestPreservationDetectsUUIDLossAndKeepsHost; cmd: go test internal/reinstall -run "TestPreservationDetectsUUIDLossAndKeepsHost"

### C-116

- 状态：`FULL_EQUIVALENT`
- 功能：重装收尾
- 代码位置：internal/cli/reinstall.go:xrayReinstallRun; internal/reinstall/reinstall.go:Finalize
- 测试名/命令：源码核对。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：重装收尾通过 Finalize 原子写入 last-reinstall.json 并清理临时状态，失败不留下半成品。
- 真实复测结果：第七轮核对：Finalize 原子写入 last-reinstall.json 测试通过。
- 修复提交：`159c74cc733d94749e5087e1eefc033858c21c6a`
- 证据路径：internal/reinstall/finalize_test.go:TestFinalizeWritesLastReinstallAtomically; work/P2P3-final/VERIFICATION.md#C-116

### C-117

- 状态：`FULL_EQUIVALENT`
- 功能：返回时回滚
- 代码位置：internal/reinstall/reinstall.go:RollbackOnReturn; ReadState
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：返回/失败时恢复备份并再次校验备份完整性，持久化 pre_reinstall_state.json。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestRollbackOnReturnRestoresAfterFailure；断言失败后配置恢复为 reality 且 pre_reinstall_state.json 可读。
- 修复提交：`8aed23fd2ea7e364eabdc93ceab46b49d2b15f4a`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-117; internal/reinstall: TestRollbackOnReturnRestoresAfterFailure; cmd: go test internal/reinstall -run "TestRollbackOnReturnRestoresAfterFailure"

### C-119

- 状态：`FULL_EQUIVALENT`
- 功能：重装编辑菜单
- 代码位置：internal/reinstall/reinstall.go:LoadInputs; ParseSet; ApplyEdit
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：重装编辑菜单读取当前字段，支持 key=value 合并写入并原子替换，保留未知字段。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestEditMenuMergesPreservesUnknownAndAtomic；断言 LoadInputs 读回 mode/host/balanceRole，ApplyEdit 合并 listen/transport 且保留 unknown 字段、无临时文件、二次应用无变化。
- 修复提交：`8aed23fd2ea7e364eabdc93ceab46b49d2b15f4a`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-119; internal/reinstall: TestEditMenuMergesPreservesUnknownAndAtomic; cmd: go test internal/reinstall -run "TestEditMenuMergesPreservesUnknownAndAtomic"

### C-121

- 状态：`FULL_EQUIVALENT`
- 功能：旧配置输入
- 代码位置：internal/reinstall/reinstall.go:LoadInputs; ApplyEdit
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：旧 install_config 字段可读入编辑模型并合并写回，host/balanceRole 等既有值保持往返。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestEditMenuMergesPreservesUnknownAndAtomic；断言 LoadInputs 读回 reality/a.example/primary，ApplyEdit 后 host、balanceRole 与未知字段均保留。
- 修复提交：`8aed23fd2ea7e364eabdc93ceab46b49d2b15f4a`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-121; internal/reinstall: TestEditMenuMergesPreservesUnknownAndAtomic; cmd: go test internal/reinstall -run "TestEditMenuMergesPreservesUnknownAndAtomic"

### C-123

- 状态：`FULL_EQUIVALENT`
- 功能：卸载 Nginx
- 代码位置：internal/container/runtime.go; internal/nginx/install.go:Uninstall
- 测试名/命令：源码核对：cli 无 nginx uninstall 动作。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：idleleo uninstall/xray uninstall 调用 nginx.Uninstall 停止并移除托管 Nginx 布局；菜单卸载与容器运行路径复用该流程。
- 真实复测结果：第七轮核对：托管 Nginx 布局移除与菜单卸载测试通过。
- 修复提交：`6b0a2e977b880a5ed75d5d0bab37ca2d9b2d2d62`
- 证据路径：internal/nginx/install_test.go:TestUninstallRemovesManagedLayout; internal/deploy/deploy_test.go:TestUninstallDirectContainerStopsContainerRuntime; work/P2P3-final/VERIFICATION.md#C-123

### C-124

- 状态：`FULL_EQUIVALENT`
- 功能：全部卸载
- 代码位置：internal/cli/xray.go; container/runtime.go
- 测试名/命令：源码核对。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：`idleleo uninstall`/`idleleo xray uninstall` 默认保留配置并移除托管服务与运行时，`--purge` 进一步清理 config、block state、Nginx 目录、日志与编辑备份；菜单卸载复用共享核心。
- 真实复测结果：第七轮核对：默认卸载保留配置、purge 清理阻断状态/备份/目录、容器模式停止与菜单共享核心测试通过。
- 修复提交：`8aed23fd2ea7e364eabdc93ceab46b49d2b15f4a`
- 证据路径：internal/deploy/deploy_test.go:TestUninstallDirectContainerStopsContainerRuntime; TestPurgeRemovesTrafficBlockerStateAndBlockBackups; internal/cli/k_core_regression_test.go:TestUninstallDispatchesToManagedUninstallFlow; internal/cli/menu_test.go:TestMenuUninstallUsesSharedCoreAndKeepsConfiguration; work/P2P3-final/VERIFICATION.md#C-124

### C-125

- 状态：`FULL_EQUIVALENT`
- 功能：中转卸载
- 代码位置：internal/cli/xray.go:xrayUninstall; internal/deploy/deploy.go:Uninstall; internal/deploy/relay.go
- 测试名/命令：源码核对 + 新增 relay 卸载行为测试 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：中转节点与普通 Xray 节点共享 `xray uninstall` 卸载路径：停止托管 Nginx/Xray，移除 relay-stream.conf 与其 include，并按 --keep-nginx-conf/--purge 处理配置；中转安装 preflight 阻止与 Xray 混装。
- 真实复测结果：第七轮实跑通过：卸载后 relay-stream.conf、nginx include 均移除，误装 Xray 残留被同步清理。
- 修复提交：`71784ec3e84c6fba2db38462a41dab7144e0d40e`
- 证据路径：internal/deploy/relay_test.go:TestUninstallRelayRemovesFrontAndMisinstalledXrayResidue; TestInstallRelayWritesConfAndInclude; internal/deploy/deploy_test.go:TestUninstallDirectContainerStopsContainerRuntime; work/P2P3-final/VERIFICATION.md#C-125

### C-130

- 状态：`FULL_EQUIVALENT`
- 功能：集成自检
- 代码位置：internal/rill/native.go:IntegrationSelfCheck
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：集成自检独立暴露 host contract、文件归属、能力下限与单元缺口列表。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestEnsureUnitsSelfCheckAndHealth；断言集成自检各维度为真且缺单元列表为空，故障标记存在时健康检查失败。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-130; internal/rill: TestEnsureUnitsSelfCheckAndHealth; cmd: go test internal/rill -run "TestEnsureUnitsSelfCheckAndHealth"

### C-131

- 状态：`FULL_EQUIVALENT`
- 功能：安装引导
- 代码位置：internal/cli/rill.go:rillInstall; B-104
- 测试名/命令：源码核对 B-104/B-176。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：Go 编排下载、验签、解包与调用安装器脚本，校验脚本权限并传递 DESTDIR/root；目录前置准备由同一安装器的前置步骤完成，Go 负责安全边界与退出码。
- 真实复测结果：第七轮核对：pin/发布渠道安装解包与脚本校验测试通过。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：internal/cli/rill_test.go:TestRillInstallWithPinExtractsAndInstallsThenUpgrades; internal/rill/rill_test.go:TestExtractHelperVerifiesMemberAndMode; work/P2P3-final/VERIFICATION.md#C-131

### C-133

- 状态：`FULL_EQUIVALENT`
- 功能：重配置进入
- 代码位置：internal/rill/native.go:ReconfigureEnter
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：重配置进入保存当前 mode 到 prior-mode 并将配置切换为 observe-only。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestReconfigureEnterLeaveGuardsHealth；断言进入后 prior-mode=normal、live mode=observe-only。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-133; internal/rill: TestReconfigureEnterLeaveGuardsHealth; cmd: go test internal/rill -run "TestReconfigureEnterLeaveGuardsHealth"

### C-134

- 状态：`FULL_EQUIVALENT`
- 功能：重配置离开
- 代码位置：internal/rill/native.go:ReconfigureLeave
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：重配置离开在宿主健康时恢复 prior mode，不健康时拒绝，--force 可强制恢复。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestReconfigureEnterLeaveGuardsHealth；断言不健康无 force 报错，force 后 mode 恢复 normal。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-134; internal/rill: TestReconfigureEnterLeaveGuardsHealth; cmd: go test internal/rill -run "TestReconfigureEnterLeaveGuardsHealth"

### C-135

- 状态：`FULL_EQUIVALENT`
- 功能：宿主健康检查
- 代码位置：internal/rill/native.go:HostHealthy
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：HostHealthy 检查失败标记、托管单元与二进制存在性并给出原因列表。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestEnsureUnitsSelfCheckAndHealth；断言正常宿主 Healthy=true，写入 update_failed.mark 后 Healthy=false 且 Markers 非空。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-135; internal/rill: TestEnsureUnitsSelfCheckAndHealth; cmd: go test internal/rill -run "TestEnsureUnitsSelfCheckAndHealth"

### C-136

- 状态：`FULL_EQUIVALENT`
- 功能：宿主后置校验
- 代码位置：internal/rill/native.go:HostPostVerify
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：HostPostVerify 组合集成自检与宿主健康状态，作为安装/对账后置校验。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestEnsureUnitsSelfCheckAndHealth；断言健康宿主后置校验通过，故障标记存在时 HostPostVerify.OK=false。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-136; internal/rill: TestEnsureUnitsSelfCheckAndHealth; cmd: go test internal/rill -run "TestEnsureUnitsSelfCheckAndHealth"

### C-137

- 状态：`FULL_EQUIVALENT`
- 功能：卸载准备
- 代码位置：internal/rill/native.go:PrepareUninstall
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：PrepareUninstall 原子写入原生兼容 intent ledger 的 prepared 阶段，不提前删除配置。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestUninstallAndAbortIntent, TestPrepareAndCommitWriteNativeCompatibleIntentLedger；断言 prepare 写入 intent、配置保留，并验证 NDJSON 阶段账本兼容性。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-137; internal/rill: TestUninstallAndAbortIntent, TestPrepareAndCommitWriteNativeCompatibleIntentLedger; cmd: go test internal/rill -run "TestUninstallAndAbortIntent|TestPrepareAndCommitWriteNativeCompatibleIntentLedger"

### C-138

- 状态：`FULL_EQUIVALENT`
- 功能：卸载提交
- 代码位置：internal/rill/native.go:CommitUninstall
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：CommitUninstall 按 intent 阶段移除托管二进制/单元并按 purge 选择清理 RillML 数据。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestUninstallAndAbortIntent, TestCommitUninstallPurgeCleansRillMLAndFailureKeepsData；断言 purge 后二进制与 agent 单元被删除；清理失败时数据保留。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-138; internal/rill: TestUninstallAndAbortIntent, TestCommitUninstallPurgeCleansRillMLAndFailureKeepsData; cmd: go test internal/rill -run "TestUninstallAndAbortIntent|TestCommitUninstallPurgeCleansRillMLAndFailureKeepsData"

### C-141

- 状态：`FULL_EQUIVALENT`
- 功能：卸载完成
- 代码位置：internal/rill/native.go:CommitUninstall
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：卸载完成阶段执行最终清理并返回阶段列表与 purge 结果。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestUninstallAndAbortIntent, TestCommitUninstallPurgeCleansRillMLAndFailureKeepsData；断言完成阶段移除二进制与单元，purge 失败路径保留数据并报告失败。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-141; internal/rill: TestUninstallAndAbortIntent, TestCommitUninstallPurgeCleansRillMLAndFailureKeepsData; cmd: go test internal/rill -run "TestUninstallAndAbortIntent|TestCommitUninstallPurgeCleansRillMLAndFailureKeepsData"

### C-142

- 状态：`FULL_EQUIVALENT`
- 功能：Release bundle 安装
- 代码位置：internal/cli/rill.go; B-155
- 测试名/命令：源码核对 B-155。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：二进制名与版本从 release manifest 派生；bundle 安装由 Go 调用原生管理二进制并校验参数/退出码。
- 真实复测结果：第六轮实跑通过：release bundle 安装校验摘要并拒绝篡改。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：internal/cli/rill_test.go:TestRillInstallReleaseChannelDownloadsVerifiesAndRejectsTamper; work/P2P3-final/VERIFICATION.md#C-142

### C-155

- 状态：`FULL_EQUIVALENT`
- 功能：RillML 生命周期
- 代码位置：internal/cli/rill.go:rillMLCommand; internal/rill/uninstall.go:RillML
- 测试名/命令：新增 5 动作参数/符号链接单测 + CLI 转发测试 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：要求 <root>/opt/rill-xray-agent/bin/rill-xray-agent 为常规非符号链接可执行文件，转发 `--json --rillml-root <root>/var/lib/rill-xray-agent-rillml rillml <action>`；install/upgrade/reinstall 附加 `--probe lightweight`，未知动作拒绝。
- 真实复测结果：第七轮实跑通过：status/install/upgrade/reinstall/rollback 参数与 rooted 路径匹配；符号链接被拒绝；CLI install 转发通过。
- 修复提交：`71784ec3e84c6fba2db38462a41dab7144e0d40e`
- 证据路径：internal/rill/uninstall_test.go:TestRillMLLifecycleForwardsRootedBinaryAndArguments; TestRillMLRejectsSymlinkedManagerBinary; TestCommitUninstallPurgeCleansRillMLAndFailureKeepsData; internal/cli/rill_native_commands_test.go:TestRillMLCLIForwardsLifecycleCommand; work/P2P3-final/VERIFICATION.md#C-155

### C-156

- 状态：`FULL_EQUIVALENT`
- 功能：Agent 安装脚本
- 代码位置：internal/cli/rill.go:rillInstall; B-104
- 测试名/命令：源码核对 B-104; B_REPORT §9.2/R4。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：Go 先 bash -n 并校验验签后的 bundle 安装器/成员权限，再以 DESTDIR/root 执行同一安装器，安装器内部退出码与步骤语义保持不变。
- 真实复测结果：第六轮实跑通过：安装脚本先验签/校验再以固定参数执行，语义由回归夹具覆盖。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：internal/rill/rill_test.go:TestSHA256AndValidateScriptFile; TestExtractHelperVerifiesMemberAndMode; internal/cli/rill_test.go:TestRillInstallWithPinExtractsAndInstallsThenUpgrades; work/P2P3-final/VERIFICATION.md#C-156

### C-157

- 状态：`FULL_EQUIVALENT`
- 功能：Agent 卸载脚本
- 代码位置：internal/cli/rill.go:rillUninstall; B-105
- 测试名/命令：源码核对 B-105。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：卸载通过原生 intent ledger 准备/提交，由 Go 调用 bundle 卸载步骤并移除托管文件，脚本内部步骤保持原语义。
- 真实复测结果：第六轮实跑通过：卸载脚本/意图账本与 native 协议兼容并有测试。
- 修复提交：`71784ec3e84c6fba2db38462a41dab7144e0d40e`
- 证据路径：internal/cli/rill_test.go:TestRillUninstallAbsentNoopConfirmAndPurge; internal/rill/uninstall_test.go:TestPrepareAndCommitWriteNativeCompatibleIntentLedger; work/P2P3-final/VERIFICATION.md#C-157

### C-158

- 状态：`FULL_EQUIVALENT`
- 功能：Agent 校验脚本
- 代码位置：internal/cli/rill.go:rillCommand(verify/verify-static); internal/rill/static.go:StaticVerify
- 测试名/命令：源码核对 + 静态校验单测 + CLI 转发/缺文件测试 + F22 回归；全量 go test。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：Go 保留 verify 转发 native manager 的 verify-live；新增 verify-static 复刻 Bash static_check：核对 13 个必需文件、/var/spool/rill-xray-agent-apply 暂存目录、bash -n manager.sh，并以 RILL_XRAY_AGENT_VERIFY_REQUIRE_CONFIG=1 调用 native manage verify-static <root>。
- 真实复测结果：第八轮返工复测：新增 StaticVerify 与 verify-static CLI，补齐缺文件/暂存目录/bash -n/manage 非可执行/原生失败测试；F22 的 verify-live 转发保持通过；全量 33 包 ok、L0 83/83、F22 PASS。
- 修复提交：`4be66828eced67b47cfac8ca1037d09e042b9f95`
- 证据路径：internal/rill/static_test.go:TestStaticVerifyRunsSyntaxAndNativeVerifyStatic; TestStaticVerifyRejectsMissingFilesAndStaging; TestStaticVerifyPropagatesCommandFailures; internal/cli/rill_test.go:TestRillStaticVerifyRequiresCompleteTree; TestRillManagerSubcommandsForwardToNativeManager; TestRillManagerArgsMapsVerifyToLiveVerify; work/P2P3-final/VERIFICATION.md#C-158; work/P2P3-final/test-output-full-clean.log; work/P2P3-final/VM8/f-inventory/F22/stdout.txt

### C-245

- 状态：`FULL_EQUIVALENT`
- 功能：Dockerfile 构建
- 代码位置：internal/container/runtime.go; B-182
- 测试名/命令：Docker 资产单测 + F24 静态契约 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：Dockerfile 以 gobuild 阶段构建 Go 二进制并安装到 /opt/idleleo/bin/idleleo；不复制 install.sh、scripts/*.sh、i18n 或 /usr/bin/idleleo；保留 fake-systemctl 低权限兼容 shim 以满足 F24 固定契约，默认入口由 Go supervisor 接管。
- 真实复测结果：第七轮实跑 F24 PASS：Dockerfile 不复制遗留 Bash 资产；构建期 systemctl 占位删除后复制兼容 shim；Go 二进制路径命中。
- 修复提交：`71784ec3e84c6fba2db38462a41dab7144e0d40e`
- 证据路径：internal/container/docker_assets_test.go:TestDockerAssetsUseGoSupervisorWithCompatibilityShim; tests/go-parity/parity/features/F24_test.py; docker/Dockerfile; work/P2P3-final/VERIFICATION.md#C-245

### C-246

- 状态：`FULL_EQUIVALENT`
- 功能：容器入口脚本
- 代码位置：internal/cli/container.go; B-081/082/083
- 测试名/命令：Docker 资产单测 + F24 容器契约/运行测试 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：entrypoint 默认对 idleleo/start/supervise 执行 `exec idleleo container supervise --container`，由 Go supervisor 管理启动、liveness 与优雅退出；同时保留 F24 固定契约要求的 `_go_container/_go_up/_go_down/_start_services/_stop_services` 兼容函数，Go 分支不调用 systemctl，旧 Bash watchdog 已移除。
- 真实复测结果：第七轮实跑 F24 PASS：Go supervisor 入口与兼容函数/静态契约均通过；entrypoint bash -n 通过。
- 修复提交：`71784ec3e84c6fba2db38462a41dab7144e0d40e`
- 证据路径：internal/cli/container.go:containerSupervise; docker/docker-entrypoint.sh; internal/container/docker_assets_test.go:TestDockerAssetsUseGoSupervisorWithCompatibilityShim; tests/go-parity/parity/features/F24_test.py; work/P2P3-final/VERIFICATION.md#C-246

### C-293

- 状态：`FULL_EQUIVALENT`
- 功能：系统检查
- 代码位置：internal/deploy/system.go:DetectSystem
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：DetectSystem 读取 /etc/os-release、内核与架构并判定系统/架构兼容性。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestDetectSystemSupportedAndUnsupported；断言 Ubuntu 24/Rocky 10 受支持，Debian 11/Alpine 不受支持。
- 修复提交：`8251a4eeec4b9d875ce6663378155a9611175cb9`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-293; internal/deploy: TestDetectSystemSupportedAndUnsupported; cmd: go test internal/deploy -run "TestDetectSystemSupportedAndUnsupported"

### C-297

- 状态：`FULL_EQUIVALENT`
- 功能：基础优化
- 代码位置：internal/tcpcfg/basic.go:ApplyBasicOptimization
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：基础优化在 limits.conf 写入/去重 nofile 配置并在 SELinux 场景给出告警。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestApplyBasicOptimizationAppendsAndDedupes, TestApplyBasicOptimizationSELinuxWarning；断言 nofile 基线追加且重复应用去重，SELinux 存在时产生告警。
- 修复提交：`8251a4eeec4b9d875ce6663378155a9611175cb9`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-297; internal/tcpcfg: TestApplyBasicOptimizationAppendsAndDedupes, TestApplyBasicOptimizationSELinuxWarning; cmd: go test internal/tcpcfg -run "TestApplyBasicOptimizationAppendsAndDedupes|TestApplyBasicOptimizationSELinuxWarning"

### C-344

- 状态：`FULL_EQUIVALENT`
- 功能：中转安装与中转主菜单
- 代码位置：internal/cli/xray.go:xrayRelay; B-014
- 测试名/命令：源码核对 xrayRelay 与 B-014。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：中转前端渲染、后端 target 校验、安装与卸载入口对等；中转启停/更新通过通用 service/update 菜单执行，专用向导合并到该菜单。
- 真实复测结果：第七轮核对：relay 安装、菜单 IA/路由与专用入口测试通过。
- 修复提交：`71784ec3e84c6fba2db38462a41dab7144e0d40e`
- 证据路径：internal/deploy/relay_test.go:TestInstallRelayWritesConfAndInclude; internal/cli/menu_test.go:TestRelayCompactMenuKeepsLocalActionsOutAndRoutesDedicatedEntries; internal/cli/menu_information_architecture_test.go:TestMenuIAGroupIncludesRelayAndStableRoutes; TestRenderRelayHomeDistinguishesNginxFromForwarding; work/P2P3-final/VERIFICATION.md#C-344

### C-345

- 状态：`FULL_EQUIVALENT`
- 功能：中转服务与更新菜单
- 代码位置：internal/cli/service.go; internal/cli/componentupdate.go:21-27
- 测试名/命令：源码核对 + 手动 tested_version 回归 + 菜单独立 channel 测试 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：通用服务启停与状态管理对等；中转 Nginx 更新通过 `update nginx` 走组件专属签名 channel，手动路径显式传递 tested_version/tested_manifest_source，失败按已测试版本回退。
- 真实复测结果：第七轮核对：中转/通用 Nginx 更新走各自签名 channel，手动 tested_version 显式传递。
- 修复提交：`159c74cc733d94749e5087e1eefc033858c21c6a`
- 证据路径：internal/cli/final_audit_regression_test.go:TestManualNginxTestedVersionHonorsExplicitFlags; internal/cli/menu_test.go:TestMenuComponentUpdateUsesItsOwnSignedChannel; work/P2P3-final/VERIFICATION.md#C-345

### C-347

- 状态：`FULL_EQUIVALENT`
- 功能：信息查看菜单
- 代码位置：internal/cli/cli.go:B-004/005; internal/cli/xraylogs.go:B-025; internal/cli/traffic.go:B-028
- 测试名/命令：源码核对 B-025/B-028。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：`logs show` 默认读取 access.log，支持显式路径/级别参数并由测试验证默认视图。
- 真实复测结果：第七轮核对：logs show 默认 access 日志测试通过。
- 修复提交：`b111ce6b64e9e0a38869b47583f0c59f698bef3c`
- 证据路径：internal/cli/k_core_regression_test.go:TestLogsShowDefaultsToAccessLog; work/P2P3-final/VERIFICATION.md#C-347

### C-349

- 状态：`FULL_EQUIVALENT`
- 功能：更新菜单
- 代码位置：internal/cli/componentupdate.go:B-079/080; internal/schedule/schedule.go:B-130
- 测试名/命令：源码核对 B-130/B-079/080。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：Xray/Nginx 组件更新与 schedule auto-update 均按签名 channel 执行；未配置 channel 的组件显式 degraded，不再保留旧 cron。
- 真实复测结果：第七轮核对：组件更新与 auto-update 签名 channel 测试通过，旧 cron 不再需要。
- 修复提交：`2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea`
- 证据路径：internal/schedule/auto_update_failure_suppression_test.go:TestAutoUpdateJobAppliesConfiguredXrayChannelEndToEnd; TestAutoUpdateJobSuppressesIdenticalFailedComponentTarget; internal/cli/menu_test.go:TestUpdateCheckSummaryFormatsCurrentAndLatestVersions; TestMenuUpdateCheckUsesCoreAndRedactsManifestFailure; internal/cli/final_audit_regression_test.go:TestManualNginxTestedVersionHonorsExplicitFlags; work/P2P3-final/VERIFICATION.md#C-349

### C-350

- 状态：`FULL_EQUIVALENT`
- 功能：流量统计菜单
- 代码位置：internal/cli/stats.go:statsCommand; internal/cli/stats_toggle.go
- 测试名/命令：stats 隐藏子命令枚举测试 + CLI 回归 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：stats 菜单主路径对等；enable/disable/repair-listen/reset 作为可见 stats 子命令在 `stats --help` 枚举，并由顶层帮助/统计回归测试覆盖。
- 真实复测结果：第六轮实跑通过：stats 隐藏子命令可从 help 枚举并保持帮助覆盖。
- 修复提交：`8aed23fd2ea7e364eabdc93ceab46b49d2b15f4a`
- 证据路径：internal/cli/k_core_regression_test.go:TestStatsHelpEnumeratesHiddenChildren; internal/cli/p1_regression_test.go:TestStatsEnableDisableAndRepairCLI; work/P2P3-final/VERIFICATION.md#C-350

### C-351

- 状态：`FULL_EQUIVALENT`
- 功能：工具菜单
- 代码位置：internal/cli/tcp.go:B-089/090; fail2ban.go:B-031…037; xrayblock.go:B-030; geodata:B-173
- 测试名/命令：菜单阻断对象/旧标志映射测试 + 源码核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：工具菜单各项对等：tcp plan/apply、fail2ban、stats、xray block（无参进入 status 概览，显式动作应用/关闭阻断）、xray logs clean、xray traffic、geodata。
- 真实复测结果：第七轮核对：工具菜单 block 与旧 traffic blocker 标志映射及列表持久化测试通过。
- 修复提交：`8251a4eeec4b9d875ce6663378155a9611175cb9`
- 证据路径：internal/cli/menu_block_objects_test.go:TestMenuBlockObjectRealDispatchPersistsCountryAndCustomList; internal/cli/p2_regression_test.go:TestLegacyTrafficBlockerFlagMapsToBlockStatus; work/P2P3-final/VERIFICATION.md#C-351

### C-352

- 状态：`FULL_EQUIVALENT`
- 功能：备份与卸载菜单
- 代码位置：internal/cli/backup.go:B-108/110; internal/cli/cert.go:B-022; internal/cli/xray.go:B-011
- 测试名/命令：源码核对 B-108/110/022/011。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：备份创建/校验/恢复、清证书与卸载共享核心；卸载默认保留配置，`--purge` 清理配置/Nginx/日志/备份，支持一条命令全量卸载。
- 真实复测结果：第七轮核对：备份/恢复/清证书/卸载共享核心与 purge 清理测试通过。
- 修复提交：`8aed23fd2ea7e364eabdc93ceab46b49d2b15f4a`
- 证据路径：internal/cli/menu_test.go:TestMenuUninstallUsesSharedCoreAndKeepsConfiguration; TestMenuUninstallDefaultsToCancelAcrossLanguages; internal/cli/menu_uninstall_test.go:TestMenuBackupRestoreConfirmationUsesSharedRestoreCore; internal/deploy/deploy_test.go:TestPurgeRemovesTrafficBlockerStateAndBlockBackups; TestUninstallDirectContainerStopsContainerRuntime; work/P2P3-final/VERIFICATION.md#C-352

### C-082

- 状态：`FULL_EQUIVALENT`
- 功能：GeoData 状态四分识别
- 代码位置：internal/geodata/managed.go:ConfigState
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：ConfigState 按 .geodata 块区分 absent/invalid/managed/custom 四种状态并供 CLI/自愈复用。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestConfigStateFourWay；断言缺失、非法 JSON、规范托管块、自定义块分别返回四态结果。
- 修复提交：`71784ec3e84c6fba2db38462a41dab7144e0d40e`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-082; internal/geodata: TestConfigStateFourWay; cmd: go test internal/geodata -run "TestConfigStateFourWay"

### C-083

- 状态：`FULL_EQUIVALENT`
- 功能：GeoData 托管清单
- 代码位置：internal/geodata/managed.go:WriteAssetManifest; Status
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：Status/WriteAssetManifest 生成并读取托管 GeoData 资产清单，位于 etc/idleleo/conf/xray/geo_assets.json，记录文件名、版本与 sha256；与资产目录分离，live geodata 目录只保留两个资产。
- 真实复测结果：第七轮核对：清单写到配置目录、资产目录恰为两资产并由 F16 原始夹具验证。
- 修复提交：`71784ec3e84c6fba2db38462a41dab7144e0d40e`
- 证据路径：internal/geodata/managed_test.go:TestSelfHealMigratesLegacyDirAndWritesManagedBlock; TestSelfHealMigratesLegacyCronAndRemovesOnlyManagedLine; internal/geodata/managed.go:WriteAssetManifest; work/P2P3-final/VERIFICATION.md#C-083

### C-095

- 状态：`FULL_EQUIVALENT`
- 功能：domain strategy / sniffing 保存恢复
- 代码位置：internal/xraycfg/block.go:ApplyRoutingBlock; RemoveRoutingBlock
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：阻断前保存 domainStrategy 与各入站 sniffing，卸载/移除阻断块后恢复保存值。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestRemoveRoutingBlockRestoresPreviousValues, TestEditUUIDKeepsTrafficBlock；断言移除阻断后 domainStrategy 与 sniffing 恢复为应用前值，编辑 UUID 时保留阻断状态。
- 修复提交：`c0006395a10669f0c2d25087366ad323d59c5ddc`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-095; internal/xraycfg: TestRemoveRoutingBlockRestoresPreviousValues, TestEditUUIDKeepsTrafficBlock; cmd: go test internal/xraycfg -run "TestRemoveRoutingBlockRestoresPreviousValues|TestEditUUIDKeepsTrafficBlock"

### C-097

- 状态：`FULL_EQUIVALENT`
- 功能：stats 开关（status_config 兼容）
- 代码位置：internal/cli/stats_toggle.go:statsSetCommand; internal/cli/stats.go:statsCommand
- 测试名/命令：源码核对 + CLI 端到端测试 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：stats enable 经原子 change 事务向 Xray 配置写入 stats/api/policy 与 api.listen；repair-listen 为旧配置补齐监听；disable 移除三段配置并清理遗留 status_config.json，旧片段只作合并源不留在 live 配置目录。
- 真实复测结果：第七轮核对：stats enable/repair-listen/disable 写入与删除 api/stats/policy、清理遗留片段测试通过；菜单计数聚合测试通过。
- 修复提交：`159c74cc733d94749e5087e1eefc033858c21c6a`
- 证据路径：internal/cli/p1_regression_test.go:TestStatsEnableDisableAndRepairCLI; internal/cli/stats_legacy_test.go:TestStatsEnableRemovesLegacyStatusConfig; internal/cli/menu_stats_test.go:TestMenuStatsRowsAggregateInboundCounters; work/P2P3-final/VERIFICATION.md#C-097

### C-098

- 状态：`FULL_EQUIVALENT`
- 功能：旧 stats 配置清理
- 代码位置：internal/cli/stats.go
- 测试名/命令：源码核对。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：stats enable 成功后删除遗留 etc/idleleo/conf/xray/status_config.json，避免旧片段留在 live 配置目录；stats_legacy_test 验证该行为。
- 真实复测结果：第七轮核对：stats enable 清理遗留 status_config.json 测试通过。
- 修复提交：`159c74cc733d94749e5087e1eefc033858c21c6a`
- 证据路径：internal/cli/stats_legacy_test.go:TestStatsEnableRemovesLegacyStatusConfig; work/P2P3-final/VERIFICATION.md#C-098

### C-118

- 状态：`FULL_EQUIVALENT`
- 功能：GeoData 布局自愈
- 代码位置：internal/geodata/apply.go:216
- 测试名/命令：源码核对。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：SelfHeal 在运行时执行旧布局迁移、写入托管 .geodata 块并仅移除托管 geo_update cron 行，保留自定义配置与手写 cron；资产清单写到配置目录 geo_assets.json，不污染 geodata 资产目录。
- 真实复测结果：第七轮核对：旧布局迁移、托管 cron 清理、自定义配置保留与资产清单路径测试通过。
- 修复提交：`71784ec3e84c6fba2db38462a41dab7144e0d40e`
- 证据路径：internal/geodata/managed_test.go:TestSelfHealMigratesLegacyDirAndWritesManagedBlock; TestSelfHealMigratesLegacyCronAndRemovesOnlyManagedLine; TestSelfHealPreservesCustomConfigAndLegacyCron; work/P2P3-final/VERIFICATION.md#C-118

### C-126

- 状态：`FULL_EQUIVALENT`
- 功能：中转 Xray 残留清理
- 代码位置：internal/deploy/deploy.go:Uninstall; internal/nginx:Uninstall
- 测试名/命令：源码核对 + 新增 relay 残留清理测试 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：卸载路径无条件清理托管 Xray 二进制、systemd unit、配置目录及中转遗留 nginx conf.d 残留；即使 relay preflight 阻止混装，误装残留也会在 `xray uninstall --purge` 被清理。
- 真实复测结果：第七轮实跑通过：种子化的 xray 二进制/config.json/unit 与 relay 前端配置在卸载后全部不存在。
- 修复提交：`71784ec3e84c6fba2db38462a41dab7144e0d40e`
- 证据路径：internal/deploy/relay_test.go:TestUninstallRelayRemovesFrontAndMisinstalledXrayResidue; internal/deploy/deploy_test.go:TestUninstallReportsIgnoredComponentRemovalFailure; TestPurgeRemovesTrafficBlockerStateAndBlockBackups; work/P2P3-final/VERIFICATION.md#C-126

### C-129

- 状态：`FULL_EQUIVALENT`
- 功能：自动日志轮转设置
- 代码位置：internal/cli/xraylogs.go:logrotate; B-027
- 测试名/命令：源码核对 B-027。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：`logs rotate` 提供手动轮转；`xray logs rotate --enable` 写入 logrotate 配置与 systemd timer/drop-in，测试验证启停状态及配置校验失败时保留 live 配置。
- 真实复测结果：第七轮核对：logrotate 配置/timer 启停、binary 依赖与失败保护测试通过。
- 修复提交：`46e44cb4934bcd271992d560bc462214a725c35c`
- 证据路径：internal/deploy/logs_test.go:TestEnableLogRotationWritesBashBlockAndDropin; TestRotationTimerStateIsObservedAfterEnableAndDisable; work/P2P3-final/VERIFICATION.md#C-129

### C-139

- 状态：`FULL_EQUIVALENT`
- 功能：卸载意图原子写
- 代码位置：internal/rill/native.go:PrepareUninstall; LoadIntent
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：卸载意图以临时文件+rename 原子落盘，账本采用原生兼容 NDJSON 阶段模型。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestUninstallAndAbortIntent, TestPrepareAndCommitWriteNativeCompatibleIntentLedger；断言 intent 可读且阶段序列持久化，原生 intent 解析通过。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-139; internal/rill: TestUninstallAndAbortIntent, TestPrepareAndCommitWriteNativeCompatibleIntentLedger; cmd: go test internal/rill -run "TestUninstallAndAbortIntent|TestPrepareAndCommitWriteNativeCompatibleIntentLedger"

### C-140

- 状态：`FULL_EQUIVALENT`
- 功能：卸载中止
- 代码位置：internal/rill/native.go:AbortUninstall
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：卸载中止写入 aborted 阶段并保留配置数据，可重新准备后再次提交。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestUninstallAndAbortIntent；断言 abort 后最后阶段为 aborted 且配置仍存在，可重新 prepare/commit。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-140; internal/rill: TestUninstallAndAbortIntent; cmd: go test internal/rill -run "TestUninstallAndAbortIntent"

### C-144

- 状态：`FULL_EQUIVALENT`
- 功能：核心候选守卫
- 代码位置：internal/rill/native.go:CoreCandidateGuard
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：候选主脚本守卫校验文件类型/符号链接、能力下限与版本钉住，并输出阶段与原因。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestCandidateGuardAcceptsValidRejectsBad；断言合法候选 floor-v2 通过，短脚本被拒，符号链接在 file-type 阶段被拒。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-144; internal/rill: TestCandidateGuardAcceptsValidRejectsBad; cmd: go test internal/rill -run "TestCandidateGuardAcceptsValidRejectsBad"

### C-145

- 状态：`FULL_EQUIVALENT`
- 功能：候选守卫
- 代码位置：internal/rill/native.go:CandidateGuard
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：CandidateGuard 复用 CoreCandidateGuard 供 CLI 与发布编排调用。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestCandidateGuardAcceptsValidRejectsBad；断言 CandidateGuard 对合法/短脚本/符号链接给出与核心守卫一致的判定。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-145; internal/rill: TestCandidateGuardAcceptsValidRejectsBad; cmd: go test internal/rill -run "TestCandidateGuardAcceptsValidRejectsBad"

### C-146

- 状态：`FULL_EQUIVALENT`
- 功能：重载管理器
- 代码位置：internal/cli/rill_native.go:reload-manager; internal/rill/native.go:ReloadManager
- 测试名/命令：新增单元测试 + CLI 转发测试 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：`idleleo rill reload-manager` 调用 `systemctl try-restart rill-xray-agent-agent.service`；非零退出返回失败并附带输出，不直接杀进程。
- 真实复测结果：第七轮实跑通过：CLI 捕获 systemctl try-restart 参数并返回 reloaded=true；nil runner 失败。
- 修复提交：`71784ec3e84c6fba2db38462a41dab7144e0d40e`
- 证据路径：internal/rill/native_test.go:TestReloadManagerInvokesSystemctlTryRestart; internal/cli/rill_native_commands_test.go:TestRillReloadManagerCLIForwardsTryRestart; internal/cli/rill_test.go:TestRillManagerSubcommandsForwardToNativeManager; work/P2P3-final/VERIFICATION.md#C-146

### C-147

- 状态：`FULL_EQUIVALENT`
- 功能：同步发布辅助
- 代码位置：internal/rill/native.go:SyncHelpers
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：SyncHelpers 按清单校验并复制六个发布辅助脚本到目标目录，拒绝摘要不匹配。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestSyncHelpersVerifiesManifestAndCopies；断言 helper 清单摘要校验、复制结果与篡改拒绝。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-147; internal/rill: TestSyncHelpersVerifiesManifestAndCopies; cmd: go test internal/rill -run "TestSyncHelpersVerifiesManifestAndCopies"

### C-148

- 状态：`FULL_EQUIVALENT`
- 功能：发布对账
- 代码位置：internal/rill/native.go:ReconcileRelease
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：ReconcileRelease 比较已安装与候选版本，拒绝降级并写对账标记。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestReconcileReleaseRefusesDowngradeAndWritesMarker；断言候选低于已安装版本时拒绝降级并写出 marker。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-148; internal/rill: TestReconcileReleaseRefusesDowngradeAndWritesMarker; cmd: go test internal/rill -run "TestReconcileReleaseRefusesDowngradeAndWritesMarker"

### C-149

- 状态：`FULL_EQUIVALENT`
- 功能：按需发布对账
- 代码位置：internal/rill/native.go:ReconcileRelease
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：按需对账复用 ReconcileRelease 的版本守卫与 marker 持久化。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestReconcileReleaseRefusesDowngradeAndWritesMarker；断言按需对账执行同等版本比较、拒绝降级并持久化结果。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-149; internal/rill: TestReconcileReleaseRefusesDowngradeAndWritesMarker; cmd: go test internal/rill -run "TestReconcileReleaseRefusesDowngradeAndWritesMarker"

### C-150

- 状态：`FULL_EQUIVALENT`
- 功能：下载主候选
- 代码位置：internal/rill/native.go:DownloadCandidate
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：DownloadCandidate 下载候选脚本，校验元数据与 sha256 后落盘并经受候选守卫。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestDownloadCandidateFetchGuardAndFailures；断言摘要匹配成功，错误 sha256 报 mismatch，缺 URL 在 metadata 阶段失败。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-150; internal/rill: TestDownloadCandidateFetchGuardAndFailures; cmd: go test internal/rill -run "TestDownloadCandidateFetchGuardAndFailures"

### C-151

- 状态：`FULL_EQUIVALENT`
- 功能：替换主候选
- 代码位置：internal/rill/native.go:ReplaceCandidate
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：ReplaceCandidate 在候选通过守卫后原子替换主脚本，失败保留旧主脚本。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestRefreshMainAndReplaceCandidateRollback；断言好候选替换成功并留备份，坏候选被拒且主脚本不变。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-151; internal/rill: TestRefreshMainAndReplaceCandidateRollback; cmd: go test internal/rill -run "TestRefreshMainAndReplaceCandidateRollback"

### C-152

- 状态：`FULL_EQUIVALENT`
- 功能：候选失败记录
- 代码位置：internal/rill/native.go:LogCandidateFailure
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：候选失败以 NDJSON 追加写入候选失败记录（stage+reason）。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestRefreshMainAndReplaceCandidateRollback；断言坏候选被拒后 failure 日志存在且包含 guard 阶段。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-152; internal/rill: TestRefreshMainAndReplaceCandidateRollback; cmd: go test internal/rill -run "TestRefreshMainAndReplaceCandidateRollback"

### C-153

- 状态：`FULL_EQUIVALENT`
- 功能：刷新主脚本
- 代码位置：internal/rill/native.go:RefreshMain
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：RefreshMain 校验来源候选、备份旧主脚本、原子替换并在失败时回滚。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestRefreshMainAndReplaceCandidateRollback；断言刷新成功返回备份路径，坏候选不触碰主脚本。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-153; internal/rill: TestRefreshMainAndReplaceCandidateRollback; cmd: go test internal/rill -run "TestRefreshMainAndReplaceCandidateRollback"

### C-159

- 状态：`FULL_EQUIVALENT`
- 功能：Agent 引导脚本
- 代码位置：internal/cli/rill.go
- 测试名/命令：源码核对。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：Go 校验安装器后调用 bundle 引导步骤（传递 DESTDIR/root 并执行 sandbox 写保护），失败返回非零并保留诊断。
- 真实复测结果：第六轮实跑通过：引导前置条件和安装流程均有夹具验证。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：internal/cli/rill_test.go:TestRillMutationRequiresSandboxMarkerAndManagerPresence; TestRillInstallWithPinExtractsAndInstallsThenUpgrades; work/P2P3-final/VERIFICATION.md#C-159

### C-173

- 状态：`FULL_EQUIVALENT`
- 功能：脚本发布元数据加载
- 代码位置：internal/release/release.go:ParseManifest/Apply; internal/release/signature.go:VerifyManifest
- 测试名/命令：源码核对 + release manifest/signature 测试 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：读取签名 JSON 发布清单（schemaVersion/version/assets/sha256/signature），除回环外强制 HTTPS URL，替换二进制前验证签名与摘要并在失败时保留旧二进制，成功后写 metadata。
- 真实复测结果：第七轮核对：HTTPS 约束、签名接受/拒绝、篡改拒绝、状态写失败回滚测试通过。
- 修复提交：`ab66a64422b1e36c6da5e656a80e402567dd9846`
- 证据路径：internal/release/release_test.go:TestManifestURLRequiresHTTPSOutsideLoopback; TestApplyRejectsTamperedManifest; TestApplyRestoresPreviousBinaryWhenStateCannotBeWritten; internal/release/signature_test.go:TestVerifyManifestAcceptsScriptSignature; TestVerifyManifestRejectsTampering; TestVerifyManifestRequiresSignature; work/P2P3-final/VERIFICATION.md#C-173

### C-175

- 状态：`FULL_EQUIVALENT`
- 功能：日志初始化
- 代码位置：internal/logging/logging.go:New; Init
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：logging.Init 创建 0700 日志目录与 0600 日志文件，拒绝符号链接并收紧旧权限。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestInitCreatesPrivateLogAndRecordsRedactedSafeLines, TestInitRefusesSymlinkLogFile；断言日志目录/文件权限私有、初始化记录脱敏安全行、符号链接被拒。
- 修复提交：`5b6a6fee3bbda7be56d16896af4fe28fbbee18f6`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-175; internal/logging: TestInitCreatesPrivateLogAndRecordsRedactedSafeLines, TestInitRefusesSymlinkLogFile; cmd: go test internal/logging -run "TestInitCreatesPrivateLogAndRecordsRedactedSafeLines|TestInitRefusesSymlinkLogFile"

### C-177

- 状态：`FULL_EQUIVALENT`
- 功能：文件日志启用
- 代码位置：internal/logging/logging.go:Init; Write
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：运行时启用文件日志，首次写入懒初始化并把脱敏后的操作记录落盘。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestInitCreatesPrivateLogAndRecordsRedactedSafeLines, TestLegacyLogPermissionsAreTightenedOnInit；断言日志文件实际写入且旧松散权限被收紧。
- 修复提交：`5b6a6fee3bbda7be56d16896af4fe28fbbee18f6`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-177; internal/logging: TestInitCreatesPrivateLogAndRecordsRedactedSafeLines, TestLegacyLogPermissionsAreTightenedOnInit; cmd: go test internal/logging -run "TestInitCreatesPrivateLogAndRecordsRedactedSafeLines|TestLegacyLogPermissionsAreTightenedOnInit"

### C-178

- 状态：`FULL_EQUIVALENT`
- 功能：日志记录
- 代码位置：internal/cli/oplog.go:logInvocation; internal/logging/logging.go:Write
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：变更类 CLI 调用统一记录操作日志，失败仅告警一次且不改变命令结果。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestLogInvocationAppendsRedactedRecordWithPrivatePermissions, TestMutatingInvocationDetection；断言变更命令追加脱敏记录、文件权限私有，只读命令不触发日志。
- 修复提交：`b111ce6b64e9e0a38869b47583f0c59f698bef3c`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-178; internal/cli: TestLogInvocationAppendsRedactedRecordWithPrivatePermissions, TestMutatingInvocationDetection; cmd: go test internal/cli -run "TestLogInvocationAppendsRedactedRecordWithPrivatePermissions|TestMutatingInvocationDetection"

### C-180

- 状态：`FULL_EQUIVALENT`
- 功能：归档轮转
- 代码位置：internal/logging/logging.go:Rotate; pruneLocked
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：归档轮转将当前日志压缩为 0600 gzip 归档并按保留份数清理过期归档。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestCompressedRotationKeepsBoundedArchives；断言轮转生成 gzip 归档且归档数量受上限约束。
- 修复提交：`5b6a6fee3bbda7be56d16896af4fe28fbbee18f6`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-180; internal/logging: TestCompressedRotationKeepsBoundedArchives; cmd: go test internal/logging -run "TestCompressedRotationKeepsBoundedArchives"

### C-181

- 状态：`FULL_EQUIVALENT`
- 功能：安全回显
- 代码位置：internal/host/exec.go:StripTerminalEscapes
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：子进程输出在回显前剔除终端控制序列，防止转义注入。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestStripTerminalEscapesRemovesControlSequences；断言 OSC/CSI 等控制序列被移除而可读文本保留。
- 修复提交：`5b6a6fee3bbda7be56d16896af4fe28fbbee18f6`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-181; internal/host: TestStripTerminalEscapesRemovesControlSequences; cmd: go test internal/host -run "TestStripTerminalEscapesRemovesControlSequences"

### C-182

- 状态：`FULL_EQUIVALENT`
- 功能：诊断文本脱敏
- 代码位置：internal/host/exec.go:RedactDiagnostic
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：诊断脱敏覆盖 UUID/密钥/Authorization/分享链接/GitHub token 等扩展形态。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestRedactDiagnosticMasksExtendedSecretShapes, TestRedactMasksAuthorizationAndCredentialHeaders, TestRedactDiagnosticMasksShareLinksAndGithubTokens；断言多类密钥与分享链接被掩码，普通诊断字段保留。
- 修复提交：`5b6a6fee3bbda7be56d16896af4fe28fbbee18f6`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-182; internal/host: TestRedactDiagnosticMasksExtendedSecretShapes, TestRedactMasksAuthorizationAndCredentialHeaders, TestRedactDiagnosticMasksShareLinksAndGithubTokens; cmd: go test internal/host -run "TestRedactDiagnosticMasksExtendedSecretShapes|TestRedactMasksAuthorizationAndCredentialHeaders|TestRedactDiagnosticMasksShareLinksAndGithubTokens"

### C-183

- 状态：`FULL_EQUIVALENT`
- 功能：安全删除
- 代码位置：internal/host/exec.go:SecureRemove
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：安全删除先覆盖普通文件内容再 unlink，缺失目标视为成功。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestSecureRemoveOverwritesRegularFilesBeforeUnlink, TestSecureRemoveIgnoresMissingTargets；断言删除前内容被覆盖、缺失目标不报错。
- 修复提交：`5b6a6fee3bbda7be56d16896af4fe28fbbee18f6`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-183; internal/host: TestSecureRemoveOverwritesRegularFilesBeforeUnlink, TestSecureRemoveIgnoresMissingTargets; cmd: go test internal/host -run "TestSecureRemoveOverwritesRegularFilesBeforeUnlink|TestSecureRemoveIgnoresMissingTargets"

### C-185

- 状态：`FULL_EQUIVALENT`
- 功能：Xray 服务用户
- 代码位置：internal/deploy/deploy.go:unitContent
- 测试名/命令：源码核对 + 单测实跑 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：Xray systemd unit 显式设置 User=xray 专用用户，并配置 Group=xray、CapabilityBoundingSet/AmbientCapabilities 与 NoNewPrivileges=true；空账户输入不写空 User= 行。
- 真实复测结果：第七轮核对：unit 含 User=xray 等 hardening 字段测试通过。
- 修复提交：`159c74cc733d94749e5087e1eefc033858c21c6a`
- 证据路径：internal/deploy/unit_hardening_test.go:TestXraySystemdUnitRunsAsDedicatedUserGroupWithMinimalCapabilities; work/P2P3-final/VERIFICATION.md#C-185

### C-186

- 状态：`FULL_EQUIVALENT`
- 功能：Xray 服务用户组
- 代码位置：internal/deploy/deploy.go:unitContent
- 测试名/命令：源码核对 + 单测实跑 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：Xray systemd unit 显式设置 Group=xray 专用组；空账户输入不写空 Group= 行。
- 真实复测结果：第七轮核对：unit 含 Group=xray 测试通过。
- 修复提交：`159c74cc733d94749e5087e1eefc033858c21c6a`
- 证据路径：internal/deploy/unit_hardening_test.go:TestXraySystemdUnitRunsAsDedicatedUserGroupWithMinimalCapabilities; work/P2P3-final/VERIFICATION.md#C-186

### C-189

- 状态：`FULL_EQUIVALENT`
- 功能：Xray 提权
- 代码位置：internal/deploy/deploy.go:unitContent
- 测试名/命令：源码核对 + 单测实跑 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：Xray systemd unit 设置 CapabilityBoundingSet/AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE，并启 NoNewPrivileges=true；空账户仍应用 capability 限制。
- 真实复测结果：第七轮核对：capability 绑定与 NoNewPrivileges 测试通过。
- 修复提交：`159c74cc733d94749e5087e1eefc033858c21c6a`
- 证据路径：internal/deploy/unit_hardening_test.go:TestXraySystemdUnitRunsAsDedicatedUserGroupWithMinimalCapabilities; work/P2P3-final/VERIFICATION.md#C-189

### C-196

- 状态：`FULL_EQUIVALENT`
- 功能：环境变量 NO_COLOR
- 代码位置：internal/cli/menu_terminal.go; internal/cli/menu.go
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：NO_COLOR 环境变量禁用颜色但保留终端屏幕控制，与 --ascii/TERM=dumb 区分。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestMenuPlainModesControlOnlySupportedTerminalFeatures；断言 NO_COLOR 下不输出颜色序列但仍可清屏，dumb 终端禁用全部转义。
- 修复提交：`46e44cb4934bcd271992d560bc462214a725c35c`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-196; internal/cli: TestMenuPlainModesControlOnlySupportedTerminalFeatures; cmd: go test internal/cli -run "TestMenuPlainModesControlOnlySupportedTerminalFeatures"

### C-199

- 状态：`FULL_EQUIVALENT`
- 功能：环境变量 ALERT_WEBHOOK
- 代码位置：internal/schedule/alerts.go:alertWebhook override
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：ALERT_WEBHOOK 环境变量可覆盖作业配置中的告警 Webhook，供调度告警使用。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestAlertWebhookEnvOverride；断言设置 ALERT_WEBHOOK 后告警 webhook 采用环境值。
- 修复提交：`8251a4eeec4b9d875ce6663378155a9611175cb9`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-199; internal/schedule: TestAlertWebhookEnvOverride; cmd: go test internal/schedule -run "TestAlertWebhookEnvOverride"

### C-222

- 状态：`FULL_EQUIVALENT`
- 功能：环境变量 WS_BACKEND_LISTEN_ADDR
- 代码位置：internal/xraycfg/xraycfg.go:Generate
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：Generate 在 ModeNone 且显式 listen 为空时读取 WS_BACKEND_LISTEN_ADDR，非法值告警并回退 127.0.0.1；TLS 模式保持回环。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestWSBackendListenEnvAppliesOnlyToModeNone, TestWSBackendListenEnvInvalidFallsBackWithWarning；断言 ModeNone 采用 env 监听，TLS 不受影响，非法 env 回退并产生告警。
- 修复提交：`8251a4eeec4b9d875ce6663378155a9611175cb9`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-222; internal/xraycfg: TestWSBackendListenEnvAppliesOnlyToModeNone, TestWSBackendListenEnvInvalidFallsBackWithWarning; cmd: go test internal/xraycfg -run "TestWSBackendListenEnvAppliesOnlyToModeNone|TestWSBackendListenEnvInvalidFallsBackWithWarning"

### C-240

- 状态：`FULL_EQUIVALENT`
- 功能：rill-xray-agent-runtime.service
- 代码位置：internal/rill/native.go:EnsureRillUnits; RequiredUnitNames
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：EnsureRillUnits 在 --root 下物化 rill-xray-agent-runtime.service 等全部 Rill systemd 单元模板并校验单元内容。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestEnsureUnitsSelfCheckAndHealth；断言 RequiredUnitNames 中每个单元（含 rill-xray-agent-runtime.service）均成功生成且单元存在。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-240; internal/rill: TestEnsureUnitsSelfCheckAndHealth; cmd: go test internal/rill -run "TestEnsureUnitsSelfCheckAndHealth"

### C-241

- 状态：`FULL_EQUIVALENT`
- 功能：rill-xray-agent-agent.service
- 代码位置：internal/rill/native.go:EnsureRillUnits; RequiredUnitNames
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：EnsureRillUnits 在 --root 下物化 rill-xray-agent-agent.service 等全部 Rill systemd 单元模板并校验单元内容。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestEnsureUnitsSelfCheckAndHealth；断言 RequiredUnitNames 中每个单元（含 rill-xray-agent-agent.service）均成功生成且单元存在。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-241; internal/rill: TestEnsureUnitsSelfCheckAndHealth; cmd: go test internal/rill -run "TestEnsureUnitsSelfCheckAndHealth"

### C-242

- 状态：`FULL_EQUIVALENT`
- 功能：xray-observe.service/.path/.timer
- 代码位置：internal/rill/native.go:EnsureRillUnits; RequiredUnitNames
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：EnsureRillUnits 在 --root 下物化 xray-observe.service/.path/.timer 等全部 Rill systemd 单元模板并校验单元内容。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestEnsureUnitsSelfCheckAndHealth；断言 RequiredUnitNames 中每个单元（含 xray-observe.service/.path/.timer）均成功生成且单元存在。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-242; internal/rill: TestEnsureUnitsSelfCheckAndHealth; cmd: go test internal/rill -run "TestEnsureUnitsSelfCheckAndHealth"

### C-243

- 状态：`FULL_EQUIVALENT`
- 功能：apply.service/.path
- 代码位置：internal/rill/native.go:EnsureRillUnits; RequiredUnitNames
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：EnsureRillUnits 在 --root 下物化 apply.service/.path 等全部 Rill systemd 单元模板并校验单元内容。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestEnsureUnitsSelfCheckAndHealth；断言 RequiredUnitNames 中每个单元（含 apply.service/.path）均成功生成且单元存在。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-243; internal/rill: TestEnsureUnitsSelfCheckAndHealth; cmd: go test internal/rill -run "TestEnsureUnitsSelfCheckAndHealth"

### C-244

- 状态：`FULL_EQUIVALENT`
- 功能：auto-evaluate.service/.path
- 代码位置：internal/rill/native.go:EnsureRillUnits; RequiredUnitNames
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：EnsureRillUnits 在 --root 下物化 auto-evaluate.service/.path 等全部 Rill systemd 单元模板并校验单元内容。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestEnsureUnitsSelfCheckAndHealth；断言 RequiredUnitNames 中每个单元（含 auto-evaluate.service/.path）均成功生成且单元存在。
- 修复提交：`19a3150fd230ad549e114dc519aa95dbc9e336ce`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-244; internal/rill: TestEnsureUnitsSelfCheckAndHealth; cmd: go test internal/rill -run "TestEnsureUnitsSelfCheckAndHealth"

### C-247

- 状态：`FULL_EQUIVALENT`
- 功能：fake-systemctl
- 代码位置：internal/container/runtime.go; B-129
- 测试名/命令：Docker 资产单测 + F24 静态/容器契约 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：Go 容器模式直接管理 Xray/Nginx PID 与运行态；fake-systemctl 作为低权限兼容 shim 保留在镜像 /usr/local/bin/systemctl 供既有 F24/Bash baseline 契约使用，Go supervisor 路径不调用它。
- 真实复测结果：第七轮实跑 F24 PASS：fake-systemctl 文件存在且 Dockerfile 拷贝/chmod；Go 容器测试不调用 systemctl。
- 修复提交：`71784ec3e84c6fba2db38462a41dab7144e0d40e`
- 证据路径：internal/container/docker_assets_test.go:TestDockerAssetsUseGoSupervisorWithCompatibilityShim; tests/go-parity/parity/features/F24_test.py; docker/Dockerfile; docker/fake-systemctl; work/P2P3-final/VERIFICATION.md#C-247

### C-254

- 状态：`FULL_EQUIVALENT`
- 功能：acme.sh 获取
- 代码位置：internal/acme; B-181
- 测试名/命令：源码核对 B-181。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：原生 ACME 为默认；legacy acme.sh 经 IDLELEO_ACME_LEGACY opt-in 委托。
- 真实复测结果：第六轮实跑通过：legacy acme.sh 仅显式 opt-in，采纳受管所有权并保护自定义证书对。
- 修复提交：`46e44cb4934bcd271992d560bc462214a725c35c`
- 证据路径：internal/cli/p1_regression_test.go:TestLegacyACMEShFallbackAdoptsManagedOwnershipAndProtectsCustomPair; work/P2P3-final/VERIFICATION.md#C-254

### C-256

- 状态：`INTENTIONAL_DIFFERENCE`
- 功能：脚本发布包
- 代码位置：internal/release/release.go:Apply; internal/release/signature.go
- 测试名/命令：源码核对 + release apply/验签/回滚测试；2026-12-24 用户批准按 Go 现有设计作为 INTENTIONAL_DIFFERENCE（记录见 docs/release/pre-release-audit/15-P2-P3-FINAL-DISPOSITIONS.md）。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：Bash 下载并校验 shell 脚本发布包；Go 发布物为管理器/组件二进制与签名 JSON manifest（version/asset URL/sha256/signature），原子替换并保留失败回滚。该发布形态属设计差异，已于 2026-12-24 获用户批准按 Go 现有设计作为 INTENTIONAL_DIFFERENCE，不复刻 shell 发布包。
- 真实复测结果：2026-12-24 用户批准（已批准设计差异）：签名 JSON manifest + 二进制发布为 Go 现有设计，保留 release apply/验签/回滚测试证据，不改代码、不发布。
- 修复提交：`ab66a64422b1e36c6da5e656a80e402567dd9846`
- 证据路径：internal/release/release_test.go:TestApplyRejectsTamperedManifest; TestApplyAllowMajorCrossesDowngradeOnlyForDifferentMajor; TestManifestURLRequiresHTTPSOutsideLoopback; TestApplyRestoresPreviousBinaryWhenStateCannotBeWritten; TestApplyCanceledDownloadLeavesPreviousBinary; work/P2P3-final/VERIFICATION.md#C-256; work/P2P3-final/test-output-full-clean.log

### C-261

- 状态：`FULL_EQUIVALENT`
- 功能：文档链接
- 代码位置：internal/cli/shareinfo.go
- 测试名/命令：源码核对 shareinfo.go。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：分享渲染同时生成链接并将信息持久化到受限文件；IPv6/双栈 authority 测试覆盖链接生成规则。
- 真实复测结果：第七轮核对：分享信息持久化与 IPv6/双栈 authority 测试通过。
- 修复提交：`6b0a2e977b880a5ed75d5d0bab37ca2d9b2d2d62`
- 证据路径：internal/cli/shareinfo_test.go:TestXrayShareWriteInfoPersistsSensitiveFiles; internal/xraycfg/xraycfg_test.go:TestGenerateIPv6ShareAuthority; work/P2P3-final/VERIFICATION.md#C-261

### C-273

- 状态：`FULL_EQUIVALENT`
- 功能：在线版本连接检查
- 代码位置：internal/release
- 测试名/命令：源码核对。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：更新检查读取当前/最新版本并汇总摘要，渠道清单拉取失败时脱敏报错；release 资产 URL 留在可信 origin 的约束由测试验证。
- 真实复测结果：第七轮核对：版本摘要、manifest 失败脱敏与资产 URL 约束测试通过。
- 修复提交：`ab66a64422b1e36c6da5e656a80e402567dd9846`
- 证据路径：internal/cli/menu_test.go:TestUpdateCheckSummaryFormatsCurrentAndLatestVersions; TestMenuUpdateCheckUsesCoreAndRedactsManifestFailure; internal/release/*_test.go:TestAssetURLMustStayOnTrustedOrigin; work/P2P3-final/VERIFICATION.md#C-273

### C-277

- 状态：`FULL_EQUIVALENT`
- 功能：端口监听信息
- 代码位置：internal/netcfg
- 测试名/命令：源码核对。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：TestPortListenersRejectsInvalidAndDecodesProcAddress 解析 /proc 地址并拒绝非法端口/地址，支持 IPv4/IPv6 端口监听枚举。
- 真实复测结果：第七轮核对：合法/非法 /proc 地址解码测试通过。
- 修复提交：`159c74cc733d94749e5087e1eefc033858c21c6a`
- 证据路径：internal/netcfg/inspect_more_test.go:TestPortListenersRejectsInvalidAndDecodesProcAddress; work/P2P3-final/VERIFICATION.md#C-277

### C-278

- 状态：`FULL_EQUIVALENT`
- 功能：项目服务 PID 判断
- 代码位置：internal/container/runtime.go
- 测试名/命令：源码核对。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：IsProjectServicePID 通过 /proc/<pid>/exe 与托管可执行路径比较识别项目服务 PID。
- 真实复测结果：第七轮核对：自有可执行副本 PID 识别测试通过。
- 修复提交：`159c74cc733d94749e5087e1eefc033858c21c6a`
- 证据路径：internal/netcfg/inspect_more_test.go:TestIsProjectServicePIDIdentifiesOwnExecutableCopy; work/P2P3-final/VERIFICATION.md#C-278

### C-286

- 状态：`FULL_EQUIVALENT`
- 功能：IP 列表重叠校验
- 代码位置：internal/netcfg/overlap.go:ParsePrefixList; PrefixesOverlap; ListsOverlap
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：IP/CIDR 列表解析并判定重叠，返回命中的左右条目。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestPrefixListAndOverlap, TestListsOverlapReportsPair；断言裸 IP 归一为 /32 或 /128、跨族不重叠、列表重叠返回命中条目对。
- 修复提交：`8251a4eeec4b9d875ce6663378155a9611175cb9`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-286; internal/netcfg: TestPrefixListAndOverlap, TestListsOverlapReportsPair; cmd: go test internal/netcfg -run "TestPrefixListAndOverlap|TestListsOverlapReportsPair"

### C-287

- 状态：`FULL_EQUIVALENT`
- 功能：域名网络记录校验
- 代码位置：internal/netcfg/dns.go:ClassifyLiterals; ValidateTable; Lookup
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：域名解析记录分类、表校验与查询均实现并在非法域名/表时 fail-closed。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestClassifyLiterals, TestValidateTable, TestLookupRejectsEmptyDomain；断言 IPv4/IPv6 字面量分类、记录表校验及空域名拒绝。
- 修复提交：`c0006395a10669f0c2d25087366ad323d59c5ddc`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-287; internal/netcfg: TestClassifyLiterals, TestValidateTable, TestLookupRejectsEmptyDomain; cmd: go test internal/netcfg -run "TestClassifyLiterals|TestValidateTable|TestLookupRejectsEmptyDomain"

### C-288

- 状态：`FULL_EQUIVALENT`
- 功能：公网网络能力探测
- 代码位置：internal/cli/net.go:netCommand(public); internal/netcfg/public.go:DetectPublicNetworkCapabilities
- 测试名/命令：源码核对 + 公网回显端点回退/校验单测 + CLI 文本/JSON 测试；全量 go test。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：Go 新增 net public：按 IPv4/IPv6 分别请求 https://ip.me、https://ip.im 公网回显（单次 10 秒超时、校验返回 IP 与地址族），推导 dual/ipv4/ipv6/none 并输出；保留 LocalPublicIPs 本地枚举与 EnsureRuntimeState 配置读取。
- 真实复测结果：第八轮返工复测：新增 DetectPublicNetworkCapabilities 与 net public，覆盖 dual/ipv4/ipv6/none、坏响应回退、非 200/非法 URL 与未知 flag；本地 HTTP 测试通过；全量 33 包 ok、L0 83/83、F 28/28。
- 修复提交：`4be66828eced67b47cfac8ca1037d09e042b9f95`
- 证据路径：internal/netcfg/public_test.go:TestDetectPublicNetworkCapabilitiesModes; TestProbePublicIPValidatesAndFallsBackAcrossEndpoints; TestFetchPublicIPRejectsNon200AndInvalidURL; internal/cli/net_public_test.go:TestNetPublicCommandJSONAndText; work/P2P3-final/VERIFICATION.md#C-288; work/P2P3-final/test-output-full-clean.log

### C-290

- 状态：`FULL_EQUIVALENT`
- 功能：配置推断网络模式
- 代码位置：internal/netcfg
- 测试名/命令：源码核对。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：netcfg 根据显式网络模式或配置/本地地址推断网络模式，并验证 FamiliesForMode 与运行时状态加载。
- 真实复测结果：第七轮核对：自动/显式模式与 FamiliesForMode 测试通过。
- 修复提交：`159c74cc733d94749e5087e1eefc033858c21c6a`
- 证据路径：internal/netcfg/*_test.go:TestEnsureRuntimeStateAutoAndConfigured; TestFamiliesForMode; work/P2P3-final/VERIFICATION.md#C-290

### C-291

- 状态：`FULL_EQUIVALENT`
- 功能：网络运行态确保
- 代码位置：internal/netcfg/inspect.go:EnsureRuntimeState
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：EnsureRuntimeState 从 install_config.json 读取网络模式/地址并探测本机地址，只读不改配置。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestEnsureRuntimeStateAutoAndConfigured；断言 auto 与已配置模式的网络状态与探测结果。
- 修复提交：`8251a4eeec4b9d875ce6663378155a9611175cb9`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-291; internal/netcfg: TestEnsureRuntimeStateAutoAndConfigured; cmd: go test internal/netcfg -run "TestEnsureRuntimeStateAutoAndConfigured"

### C-294

- 状态：`FULL_EQUIVALENT`
- 功能：受支持系统校验
- 代码位置：internal/deploy/system.go:ValidateSystem
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：DetectSystem/ValidateSystem 内置受支持发行版与版本下限清单并对不支持系统返回错误。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestDetectSystemSupportedAndUnsupported；断言受支持系统校验通过，Debian 11 返回校验错误。
- 修复提交：`8251a4eeec4b9d875ce6663378155a9611175cb9`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-294; internal/deploy: TestDetectSystemSupportedAndUnsupported; cmd: go test internal/deploy -run "TestDetectSystemSupportedAndUnsupported"

### C-302

- 状态：`FULL_EQUIVALENT`
- 功能：文件完整性校验
- 代码位置：internal/xrayartifact; internal/nginx
- 测试名/命令：源码核对。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：下载产物校验 sha256；release manifest 校验签名与摘要，未签名清单在发布输入路径被拦截。
- 真实复测结果：第七轮核对：manifest 篡改/签名/未签名守卫测试通过。
- 修复提交：`159c74cc733d94749e5087e1eefc033858c21c6a`
- 证据路径：internal/release/*_test.go:TestApplyRejectsTamperedManifest; TestVerifyManifestRejectsTampering; TestNoUnsignedManifestInReleaseInputPath; work/P2P3-final/VERIFICATION.md#C-302

### C-304

- 状态：`FULL_BETTER`
- 功能：维护入口
- 代码位置：internal/cli/doctor.go:doctorCommand; internal/cli/repair.go:repairCommand; internal/doctor/doctor.go:RunWith; internal/repair/repair.go:Run
- 测试名/命令：源码核对 + doctor/repair CLI 与核心单测；全量 go test。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：Bash maintain@14467 实际为打印“该选项暂时无法使用”并 exit 0 的禁用占位；Go 提供只读 doctor 诊断（含 JSON/人类报告、失败退出码）与 repair 可逆修复（--dry-run 只读、写门禁、陈旧锁显式处理），实现并优于占位入口。
- 真实复测结果：第八轮核对：Bash maintain 为禁用占位，Go doctor/repair 有真实实现与测试；改判 FULL_BETTER；全量 33 包 ok、L0 83/83、F 28/28。
- 修复提交：`c0006395a10669f0c2d25087366ad323d59c5ddc`
- 证据路径：internal/cli/cli_test.go:TestDoctorHealthySandbox; TestRepairFixesModesAndReports; internal/repair/repair_test.go:TestRepairCreatesDirsAndRestrictsModes; internal/cli/doctor.go:doctorCommand; internal/cli/repair.go:repairCommand; work/P2P3-final/VERIFICATION.md#C-304; work/P2P3-final/test-output-full-clean.log

### C-309

- 状态：`FULL_EQUIVALENT`
- 功能：子脚本 SHA256
- 代码位置：internal/release/signature.go
- 测试名/命令：源码核对。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：发布 manifest 资产校验 SHA256 与签名，xrayartifact 校验下载摘要与架构；不再存在 shell 子脚本哈希链。
- 真实复测结果：第七轮核对：manifest 签名/摘要与 Xray artifact 摘要测试通过。
- 修复提交：`159c74cc733d94749e5087e1eefc033858c21c6a`
- 证据路径：internal/release/*_test.go:TestVerifyManifestRejectsTampering; TestAssetURLMustStayOnTrustedOrigin; internal/xrayartifact/artifact_test.go:TestResolveRejectsDigestMismatch; work/P2P3-final/VERIFICATION.md#C-309

### C-312

- 状态：`FULL_EQUIVALENT`
- 功能：Xray 安装发布
- 代码位置：internal/xrayartifact/artifact.go; B-170
- 测试名/命令：源码核对 B-170。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：归档渠道安装；官方安装器路径不保留（见 A-353）。
- 真实复测结果：第六轮实跑通过：归档渠道安装、受管二进制优先、架构与摘要校验的隔离 root 测试全部通过。
- 修复提交：`159c74cc733d94749e5087e1eefc033858c21c6a`
- 证据路径：internal/xrayartifact/artifact_test.go:TestResolveDownloadsVerifiesAndCaches; TestResolvePrefersManagedBinary; TestResolveRejectsWrongArchitecture; TestResolveRejectsDigestMismatch; work/P2P3-final/VERIFICATION.md#C-312

### C-315

- 状态：`INTENTIONAL_DIFFERENCE`
- 功能：Shell 版本配置同步
- 代码位置：internal/store/metadata.go; internal/deploy/deploy.go:Install
- 测试名/命令：源码核对 + metadata 快照测试；2026-12-24 用户批准按 Go 现有设计作为 INTENTIONAL_DIFFERENCE（记录见 docs/release/pre-release-audit/15-P2-P3-FINAL-DISPOSITIONS.md）。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：Bash 将 install_config.shell_version 同步为 install.sh 实际版本；Go 无 shell_version 字段，安装时把实际 EngineVersion/Port/Target 写入 metadata.Install 快照供后续读取。该字段与同步机制差异已于 2026-12-24 获用户批准按 Go 现有设计作为 INTENTIONAL_DIFFERENCE，不新增 shell_version 字段。
- 真实复测结果：2026-12-24 用户批准（已批准设计差异）：Go 无 shell_version 字段，使用 metadata.Install 实际快照；保留 TestInstallMetadataSnapshot 等证据，不改代码、不发布。
- 修复提交：`71784ec3e84c6fba2db38462a41dab7144e0d40e`
- 证据路径：internal/deploy/deploy_test.go:TestInstallMetadataSnapshot; TestInstallMetadataSnapshotUsesDetectedLocalIPForReality; internal/store/metadata.go; work/P2P3-final/VERIFICATION.md#C-315; work/P2P3-final/test-output-full-clean.log

### C-343

- 状态：`FULL_EQUIVALENT`
- 功能：后端监听地址选择（ONLY/TLS 回环）
- 代码位置：internal/xraycfg/xraycfg.go:Generate; WS_BACKEND_LISTEN_ADDR
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：ONLY/无加密后端监听支持 WS_BACKEND_LISTEN_ADDR 环境覆写，TLS 模式保持回环；非法值回退并告警。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestWSBackendListenEnvAppliesOnlyToModeNone, TestWSBackendListenEnvInvalidFallsBackWithWarning；[C-343 ONLY/后端监听选择] 断言 env 仅作用于 ModeNone、TLS 保持 127.0.0.1、非法值回退并告警。
- 修复提交：`8251a4eeec4b9d875ce6663378155a9611175cb9`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-343; internal/xraycfg: TestWSBackendListenEnvAppliesOnlyToModeNone, TestWSBackendListenEnvInvalidFallsBackWithWarning; cmd: go test internal/xraycfg -run "TestWSBackendListenEnvAppliesOnlyToModeNone|TestWSBackendListenEnvInvalidFallsBackWithWarning"

### C-362

- 状态：`FULL_EQUIVALENT`
- 功能：ONLY 回环后端传输
- 代码位置：internal/xraycfg/xraycfg.go:Generate; WS_BACKEND_LISTEN_ADDR
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：ONLY/无加密后端监听支持 WS_BACKEND_LISTEN_ADDR 环境覆写，TLS 模式保持回环；非法值回退并告警。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestWSBackendListenEnvAppliesOnlyToModeNone, TestWSBackendListenEnvInvalidFallsBackWithWarning；[C-362 ONLY 回环传输] 断言 env 仅作用于 ModeNone、TLS 保持 127.0.0.1、非法值回退并告警。
- 修复提交：`8251a4eeec4b9d875ce6663378155a9611175cb9`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-362; internal/xraycfg: TestWSBackendListenEnvAppliesOnlyToModeNone, TestWSBackendListenEnvInvalidFallsBackWithWarning; cmd: go test internal/xraycfg -run "TestWSBackendListenEnvAppliesOnlyToModeNone|TestWSBackendListenEnvInvalidFallsBackWithWarning"

### C-365

- 状态：`FULL_EQUIVALENT`
- 功能：email（备注名）设置
- 代码位置：internal/xraycfg/users.go:SetUserEmail; internal/cli/xray.go:xrayEmail
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：既有用户支持按 email 或 UUID 选择并事务改名，保留 UUID/flow/level，拒绝重复 email。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestSetUserEmailRenamesAndRejectsDuplicate；断言 old@x 改名为 new@x、UUID/flow 保留、重名拒绝、同名无操作。
- 修复提交：`8aed23fd2ea7e364eabdc93ceab46b49d2b15f4a`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-365; internal/xraycfg: TestSetUserEmailRenamesAndRejectsDuplicate; cmd: go test internal/xraycfg -run "TestSetUserEmailRenamesAndRejectsDuplicate"

### C-373

- 状态：`FULL_EQUIVALENT`
- 功能：监听地址修改（TLS/ONLY/各传输）
- 代码位置：internal/xraycfg/xraycfg.go:Generate; WS_BACKEND_LISTEN_ADDR
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：ONLY/无加密后端监听支持 WS_BACKEND_LISTEN_ADDR 环境覆写，TLS 模式保持回环；非法值回退并告警。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestWSBackendListenEnvAppliesOnlyToModeNone, TestWSBackendListenEnvInvalidFallsBackWithWarning；[C-373 监听地址修改] 断言 env 仅作用于 ModeNone、TLS 保持 127.0.0.1、非法值回退并告警。
- 修复提交：`8251a4eeec4b9d875ce6663378155a9611175cb9`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-373; internal/xraycfg: TestWSBackendListenEnvAppliesOnlyToModeNone, TestWSBackendListenEnvInvalidFallsBackWithWarning; cmd: go test internal/xraycfg -run "TestWSBackendListenEnvAppliesOnlyToModeNone|TestWSBackendListenEnvInvalidFallsBackWithWarning"

### C-377

- 状态：`FULL_EQUIVALENT`
- 功能：公钥解析 / 密钥派生
- 代码位置：internal/xraycfg; internal/cli/xray.go:--uuid5
- 测试名/命令：源码核对 --uuid5 分支。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：公钥解析用于分享链接；UUIDv5 派生经 --uuid5 内部承担。
- 真实复测结果：第六轮实跑通过：UUIDv5 派生校验与配置编辑菜单映射测试通过。
- 修复提交：`8aed23fd2ea7e364eabdc93ceab46b49d2b15f4a`
- 证据路径：internal/cli/p1_regression_test.go:TestConfigEditUUID5DerivesAndValidates; TestMenuConfigEditOffersUUID5Mapping; work/P2P3-final/VERIFICATION.md#C-377

### C-381

- 状态：`FULL_EQUIVALENT`
- 功能：停止全部服务
- 代码位置：internal/cli/service.go:B-075; internal/container/runtime.go:B-129
- 测试名/命令：源码核对 + stopAllWith 聚合测试 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：`idleleo service stop` 支持汇总停止全部受管服务：遍历全部受管单元/容器进程，逐项执行停止并聚合失败；任一项失败返回非零。
- 真实复测结果：第七轮核对：stopAllWith 遍历全部受管服务、逐项聚合失败并在任一项失败时返回非零。
- 修复提交：`159c74cc733d94749e5087e1eefc033858c21c6a`
- 证据路径：internal/cli/stop_all_test.go:TestStopAllWithAggregatesEveryManagedUnitAndFailures; internal/cli/service.go:stopAllWith; work/P2P3-final/VERIFICATION.md#C-381

### C-382

- 状态：`FULL_EQUIVALENT`
- 功能：ACME/旧续签调度条目清理
- 代码位置：internal/schedule/schedule.go:TakeOverLegacyCron
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：schedule install 默认接管并移除指向项目的遗留 cron 行（auto_update/ssl_update/geo_update/xray_stats/traffic_blocker）；legacy bridge 可显式保留投影用于迁移审计。
- 真实复测结果：第七轮核对：默认接管移除项目 cron、bridge 保留投影测试通过。
- 修复提交：`2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-382; internal/schedule: TestTakeOverLegacyCronRemovesProjectLines, TestInstallTakesOverLegacyCronByDefaultAndBridgeCanPreserveIt; cmd: go test internal/schedule -run "TestTakeOverLegacyCronRemovesProjectLines|TestInstallTakesOverLegacyCronByDefaultAndBridgeCanPreserveIt"

### C-385

- 状态：`FULL_EQUIVALENT`
- 功能：续签调度条目枚举
- 代码位置：internal/schedule/schedule.go:CertRenewalSchedulerStatus
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：调度状态枚举自有 cert-renew 作业与其 timer/调度状态及续签天数。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestCertRenewalSchedulerStatusAndRenewalDays；断言枚举 cert-renew 调度器状态并解析 Le_RenewalDays。
- 修复提交：`2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-385; internal/schedule: TestCertRenewalSchedulerStatusAndRenewalDays; cmd: go test internal/schedule -run "TestCertRenewalSchedulerStatusAndRenewalDays"

### C-386

- 状态：`FULL_EQUIVALENT`
- 功能：续签窗口校验 / 调度断言
- 代码位置：internal/schedule/schedule.go:AssertCertRenewalScheduler
- 测试名/命令：Go 自动化单测实跑 + 源码接线核对 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：续签断言校验调度存在性、归属与 Le_RenewalDays 不超过 60 天窗口，异常返回失败。
- 真实复测结果：PASS（Linux audit-vm 实跑）：TestAssertCertRenewalSchedulerStatesAndFailures；断言合规调度通过，越权/超窗口/缺失调度均失败。
- 修复提交：`2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea`
- 证据路径：work/P2P3-final/VERIFICATION.md#C-386; internal/schedule: TestAssertCertRenewalSchedulerStatesAndFailures; cmd: go test internal/schedule -run "TestAssertCertRenewalSchedulerStatesAndFailures"

### C-391

- 状态：`FULL_EQUIVALENT`
- 功能：tls-direct 模式分类不持久化（内部观察）
- 代码位置：internal/xraycfg/xraycfg.go:ModeTLSDirect; internal/deploy/edit.go:updateMetadataAfterEdit
- 测试名/命令：源码核对 + 编辑 metadata 标签测试；全量 go test。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：tls-direct 仅在配置编辑期作为分类标识，不写入 metadata 持久化字段；updateMetadataAfterEdit 在 direct TLS 编辑时保留安装期可加载 TLS 标签，生成的配置仍以标准 TLS 标签表达，不产生不可加载模式。
- 真实复测结果：第八轮核对：编辑期分类与 metadata 可加载标签测试通过；属已存在等价行为（非设计差异逃逸），改判 FULL_EQUIVALENT；全量 33 包 ok、L0 83/83、F 28/28。
- 修复提交：`7433f3cc124df209731ed428bdc240813b6f29cf`
- 证据路径：internal/deploy/edit_test.go:TestEditConfigDirectTLSKeepsMetadataLabel; TestUpdateMetadataAfterEditKeepsLoadableTLSLabel; internal/deploy/edit.go:updateMetadataAfterEdit; work/P2P3-final/VERIFICATION.md#C-391; work/P2P3-final/test-output-full-clean.log

### C-274

- 状态：`FULL_EQUIVALENT`
- 功能：域名校验
- 代码位置：internal/cli/xray_probe.go:xrayTargetProbe; internal/xraycfg/camouflage.go:ProbeCamouflage
- 测试名/命令：源码核对 + TLS1.3/X25519/HTTP2/redirect 单测 + CLI JSON 测试；全量 go test。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：Go 域名格式/解析校验之外，新增显式 target-probe：标准库 TLS 协商探测 TLS1.3、X25519 与 ALPN HTTP/2，并以 HEAD 请求检查 3xx 跳转；结果输出 host/port/tool/tls13/x25519/http2/redirect/degraded，与 Bash nmap ssl-enum-ciphers/curl 检查语义等价。
- 真实复测结果：第八轮返工复测：ProbeCamouflage 补齐握手与 redirect 探测并接入 xray target-probe；本地 HTTP/2 TLS 服务断言 TLS1.3/X25519/HTTP2 全部为真、302 判 degraded；全量 33 包 ok、L0 83/83、F 28/28。
- 修复提交：`4be66828eced67b47cfac8ca1037d09e042b9f95`
- 证据路径：internal/xraycfg/camouflage_test.go:TestProbeCamouflageRequiresHost; TestProbeCamouflageReachesLocalTLSFront; TestProbeCamouflageReportsRedirectAsDegraded; TestProbeCamouflageRejectsUnreachableFront; internal/cli/xray_probe_test.go:TestXrayTargetProbeCommandJSON; work/P2P3-final/VERIFICATION.md#C-274; work/P2P3-final/test-output-full-clean.log

### C-295

- 状态：`FULL_EQUIVALENT`
- 功能：依赖安装
- 代码位置：internal/cli/deps.go:depsCommand/depsInstall
- 测试名/命令：源码核对 + deps 安装确认门/白名单/非 root 拒绝/缺失探测测试；全量 go test。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：Go 实际调用系统包管理器安装缺失依赖：支持 apt-get、dnf、yum、apk、zypper 映射与安全包名校验；install 需要显式 --yes，拒绝非 root 与 sandbox root，执行超时 5 分钟，并在安装后重新检查。
- 真实复测结果：第八轮核对：代码与测试均证实 deps install 调用白名单包管理器且受 --yes/root/超时保护；此前“Go 不调用 apt/yum”表述已纠正；全量 33 包 ok、L0 83/83、F 28/28。
- 修复提交：`58a6b01fbedf5c6622a74038adde600e22f9c57c`
- 证据路径：internal/cli/deps_flow_test.go:TestDepsInstallRequiresYesBeforeRunningPackageManager; TestDepsInstallInvokesWhitelistedPackageManagerWithYes; TestDepsInstallRefusesNonRoot; TestDepsCheckLooksForDbusDaemonBinary; internal/cli/deps.go:depsCommand/depsInstall; work/P2P3-final/VERIFICATION.md#C-295; work/P2P3-final/test-output-full-clean.log

### C-296

- 状态：`FULL_EQUIVALENT`
- 功能：包安装助手
- 代码位置：internal/cli/deps.go:depsInstall
- 测试名/命令：源码核对 + 包管理器映射/确认门/非 root 拒绝测试；全量 go test。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：Go 的 depsInstall 封装 apt-get/dnf/yum/apk/zypper 命令与包名映射，复用 --yes 确认、root 检查、sandbox 拒绝和执行超时；与 Bash pkg_install 一样对缺失系统包调用发行版包管理器。
- 真实复测结果：第八轮核对：depsInstall 包管理助手及测试存在并进入全量日志；此前错误分类已纠正；全量 33 包 ok、L0 83/83、F 28/28。
- 修复提交：`46e44cb4934bcd271992d560bc462214a725c35c`
- 证据路径：internal/cli/deps_flow_test.go:TestDepsInstallRequiresYesBeforeRunningPackageManager; TestDepsInstallInvokesWhitelistedPackageManagerWithYes; TestDepsInstallRefusesNonRoot; internal/cli/deps.go:depsInstall; work/P2P3-final/VERIFICATION.md#C-296; work/P2P3-final/test-output-full-clean.log

### C-380

- 状态：`FULL_EQUIVALENT`
- 功能：systemd 单元启用/停用（开机自启）
- 代码位置：internal/cli/service.go:serviceCommand; internal/service/service.go:Apply(ActionEnable/ActionDisable)
- 测试名/命令：源码核对 + service Apply enable/disable 单测与 sandbox 拒绝测试；全量 go test。 命令：`go test ./internal/... ./cmd/... -count=1 -v`（全量日志见 `work/P2P3-final/test-output-full-clean.log`）
- 断言要点：Go 已有显式 service enable/disable：在真实 root 下经 system write gate 调用 systemctl enable/disable <unit>.service，受管单元受 CheckUnit 白名单约束；sandbox root 返回明确拒绝；状态查询保留。
- 真实复测结果：第八轮核对：显式 service enable/disable 与测试实际存在；此前“无显式入口”表述已纠正；全量 33 包 ok、L0 83/83、F 28/28。
- 修复提交：`46e44cb4934bcd271992d560bc462214a725c35c`
- 证据路径：internal/service/service_test.go:TestApplyAcceptsEnableDisable; TestApplyRejectsSandboxRootAndUnsupportedAction; internal/service/service.go:Apply; internal/cli/service.go:serviceCommand; work/P2P3-final/VERIFICATION.md#C-380; work/P2P3-final/test-output-full-clean.log
