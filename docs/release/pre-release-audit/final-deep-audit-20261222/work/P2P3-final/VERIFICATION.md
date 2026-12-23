# P2/P3 收口验证证据（2026-12-23 第五轮，诚实修订）

> 上一轮 `e9310bf52` 的 120 行批量 `FULL_EQUIVALENT` 与模板证据已作废。本轮先以常规提交 `d18f3daaa` 将矩阵恢复到 `c3b24bdb8` 基线，再逐项核对候选代码/测试。

## 本轮结论（未完成全部收口）

- 本轮逐项复核并关闭 **66 / 120** 项（均为有真实 Go 实现与自动化测试实跑通过的条目）；**仍有 54 项开放**（P2/P3 开放项：P2=26、P3=28），未宣称全部完成。
- i18n 门禁已修复：`translate_go.py --check` 1707 messages 通过；`check_go_user_messages.py` 183 个产品 Go 源、0 findings 通过（修复提交 `6cb17db55`、`3a1ee9834`）。
- 矩阵恢复后重新回写 66 行，每行具备独立源码位置、测试名、命令、断言与修复提交；`python3 recompute_stats.py --verify` → `MATCHES`（406 行：FULL_EQUIVALENT 271 / FULL_BETTER 15 / INTENTIONAL_DIFFERENCE 66 / PARTIAL 52 / MISSING 1 / UNVERIFIED 1；开放 54）。
- 未修改 main、未打 tag、未发 Release、未 force-push、未使用生产私钥。

## 已关闭 66 项（逐项证据）

| 编号 | 级别 | 修复提交 | Go 源码位置 | 自动化测试与复测断言 |
|---|---|---|---|---|
| C-009 | P2 | `19a3150fd` | `internal/rill/native.go:IntegrationSelfCheck; internal/cli/rill_native.go:rillNativeCommand(self-check)` | PASS（Linux audit-vm 实跑）：TestEnsureUnitsSelfCheckAndHealth；断言 IntegrationSelfCheck 返回 OK 且 HostContract/Ownership/Capabilities 均为真、UnitsMissing 为空。 |
| C-014 | P2 | `8aed23fd2` | `internal/cli/stats_toggle.go:statsResetCommand` | PASS（Linux audit-vm 实跑）：TestStatsResetQueriesResetThenReportsPostResetCounters, TestStatsResetRequiresConfirmationAndRejectsWatch；断言 reset 需确认、拒绝 watch，并验证 reset 后重新查询而非沿用旧计数。 |
| C-045 | P2 | `8aed23fd2` | `internal/cli/xrayblock.go:xrayBlock` | PASS（Linux audit-vm 实跑）：TestLegacyTrafficBlockerFlagMapsToBlockStatus；断言旧流量阻断标志与无参 xray block 均落到只读 status 视图。 |
| C-080 | P2 | `26edba7de` | `internal/geodata/managed.go:LegacyCronLines; RemoveLegacyCronLines; SelfHeal` | PASS（Linux audit-vm 实跑）：TestSelfHealMigratesLegacyCronAndRemovesOnlyManagedLine；断言托管遗留 cron 行被移除且自定义 cron 行保持不变。 |
| C-082 | P3 | `26edba7de` | `internal/geodata/managed.go:ConfigState` | PASS（Linux audit-vm 实跑）：TestConfigStateFourWay；断言缺失、非法 JSON、规范托管块、自定义块分别返回四态结果。 |
| C-083 | P3 | `26edba7de` | `internal/geodata/managed.go:WriteAssetManifest; Status` | PASS（Linux audit-vm 实跑）：TestManagedManifestShape；断言托管清单结构包含规范 cron、source 与资产摘要字段。 |
| C-092 | P2 | `8aed23fd2` | `internal/cli/xrayblock.go:xrayBlock` | PASS（Linux audit-vm 实跑）：TestLegacyTrafficBlockerFlagMapsToBlockStatus；断言无参/旧标志路径解析到 block status 并输出状态。 |
| C-093 | P2 | `8aed23fd2` | `internal/cli/xrayblock.go:xrayBlock; internal/cli/xrayblock_geo.go:xrayBlockGeo` | PASS（Linux audit-vm 实跑）：TestSelfHealMigratesLegacyCronAndRemovesOnlyManagedLine, TestConfigStateFourWay；断言 GeoData 盘点四态、托管 cron 清理与自愈行为；CLI 入口由 xrayblock_geo.go 接线。 |
| C-094 | P2 | `8aed23fd2` | `internal/xraycfg/block.go:BuildBlockRules; ApplyRoutingBlock; RemoveRoutingBlock` | PASS（Linux audit-vm 实跑）：TestBuildBlockRulesAcceptsBashCountryPresetsAndAnyTwoLetters, TestApplyRoutingBlockIsIdempotent；断言国家预设与任意 ISO 两字母代码生成规则，apply 幂等且拒绝非法输入。 |
| C-095 | P3 | `8aed23fd2` | `internal/xraycfg/block.go:ApplyRoutingBlock; RemoveRoutingBlock` | PASS（Linux audit-vm 实跑）：TestRemoveRoutingBlockRestoresPreviousValues, TestEditUUIDKeepsTrafficBlock；断言移除阻断后 domainStrategy 与 sniffing 恢复为应用前值，编辑 UUID 时保留阻断状态。 |
| C-096 | P2 | `8aed23fd2` | `internal/cli/stats_toggle.go:statsSetCommand` | PASS（Linux audit-vm 实跑）：TestStatsEnableDisableAndRepairCLI；断言 enable、repair-listen 修复缺失 api.listen、disable 清理配置并经过校验器。 |
| C-099 | P2 | `8aed23fd2` | `internal/cli/stats_toggle.go; internal/cli/stats.go` | PASS（Linux audit-vm 实跑）：TestStatsListen, TestStatsWatchJSONReportsZeroCounters, TestStatsHelpEnumeratesHiddenChildren；断言 stats 监听输出、watch JSON 零计数输出及隐藏子命令在帮助中枚举。 |
| C-112 | P2 | `8aed23fd2` | `internal/reinstall/reinstall.go:CreateBackup` | PASS（Linux audit-vm 实跑）：TestBackupVerifyRestore；断言备份报告文件数/配置哈希非空，VerifyBackup 通过且可恢复被改配置与 Nginx 配置。 |
| C-113 | P2 | `8aed23fd2` | `internal/reinstall/reinstall.go:VerifyBackup; Restore` | PASS（Linux audit-vm 实跑）：TestBackupVerifyRestore, TestVerifyBackupDetectsTamper；断言篡改文件触发 checksum mismatch，合法备份可恢复配置与 Nginx 配置。 |
| C-114 | P2 | `8aed23fd2` | `internal/reinstall/reinstall.go:ValidateDeploy` | PASS（Linux audit-vm 实跑）：TestValidateDeployUsesRunnerAndFailsClosed；断言调用 xray run -test -config，返回非零时 ValidationReport.OK=false。 |
| C-115 | P2 | `8aed23fd2` | `internal/reinstall/reinstall.go:Capture; VerifyPreservation` | PASS（Linux audit-vm 实跑）：TestPreservationDetectsUUIDLossAndKeepsHost；断言保留项一致时 OK，删除 UUID 并改动 host 后报告 MissingUUIDs 与原因。 |
| C-117 | P2 | `8aed23fd2` | `internal/reinstall/reinstall.go:RollbackOnReturn; ReadState` | PASS（Linux audit-vm 实跑）：TestRollbackOnReturnRestoresAfterFailure；断言失败后配置恢复为 reality 且 pre_reinstall_state.json 可读。 |
| C-119 | P2 | `8aed23fd2` | `internal/reinstall/reinstall.go:LoadInputs; ParseSet; ApplyEdit` | PASS（Linux audit-vm 实跑）：TestEditMenuMergesPreservesUnknownAndAtomic；断言 LoadInputs 读回 mode/host/balanceRole，ApplyEdit 合并 listen/transport 且保留 unknown 字段、无临时文件、二次应用无变化。 |
| C-121 | P2 | `8aed23fd2` | `internal/reinstall/reinstall.go:LoadInputs; ApplyEdit` | PASS（Linux audit-vm 实跑）：TestEditMenuMergesPreservesUnknownAndAtomic；断言 LoadInputs 读回 reality/a.example/primary，ApplyEdit 后 host、balanceRole 与未知字段均保留。 |
| C-130 | P2 | `19a3150fd` | `internal/rill/native.go:IntegrationSelfCheck` | PASS（Linux audit-vm 实跑）：TestEnsureUnitsSelfCheckAndHealth；断言集成自检各维度为真且缺单元列表为空，故障标记存在时健康检查失败。 |
| C-133 | P2 | `19a3150fd` | `internal/rill/native.go:ReconfigureEnter` | PASS（Linux audit-vm 实跑）：TestReconfigureEnterLeaveGuardsHealth；断言进入后 prior-mode=normal、live mode=observe-only。 |
| C-134 | P2 | `19a3150fd` | `internal/rill/native.go:ReconfigureLeave` | PASS（Linux audit-vm 实跑）：TestReconfigureEnterLeaveGuardsHealth；断言不健康无 force 报错，force 后 mode 恢复 normal。 |
| C-135 | P2 | `19a3150fd` | `internal/rill/native.go:HostHealthy` | PASS（Linux audit-vm 实跑）：TestEnsureUnitsSelfCheckAndHealth；断言正常宿主 Healthy=true，写入 update_failed.mark 后 Healthy=false 且 Markers 非空。 |
| C-136 | P2 | `19a3150fd` | `internal/rill/native.go:HostPostVerify` | PASS（Linux audit-vm 实跑）：TestEnsureUnitsSelfCheckAndHealth；断言健康宿主后置校验通过，故障标记存在时 HostPostVerify.OK=false。 |
| C-137 | P2 | `19a3150fd` | `internal/rill/native.go:PrepareUninstall` | PASS（Linux audit-vm 实跑）：TestUninstallAndAbortIntent, TestPrepareAndCommitWriteNativeCompatibleIntentLedger；断言 prepare 写入 intent、配置保留，并验证 NDJSON 阶段账本兼容性。 |
| C-138 | P2 | `19a3150fd` | `internal/rill/native.go:CommitUninstall` | PASS（Linux audit-vm 实跑）：TestUninstallAndAbortIntent, TestCommitUninstallPurgeCleansRillMLAndFailureKeepsData；断言 purge 后二进制与 agent 单元被删除；清理失败时数据保留。 |
| C-139 | P3 | `19a3150fd` | `internal/rill/native.go:PrepareUninstall; LoadIntent` | PASS（Linux audit-vm 实跑）：TestUninstallAndAbortIntent, TestPrepareAndCommitWriteNativeCompatibleIntentLedger；断言 intent 可读且阶段序列持久化，原生 intent 解析通过。 |
| C-140 | P3 | `19a3150fd` | `internal/rill/native.go:AbortUninstall` | PASS（Linux audit-vm 实跑）：TestUninstallAndAbortIntent；断言 abort 后最后阶段为 aborted 且配置仍存在，可重新 prepare/commit。 |
| C-141 | P2 | `19a3150fd` | `internal/rill/native.go:CommitUninstall` | PASS（Linux audit-vm 实跑）：TestUninstallAndAbortIntent, TestCommitUninstallPurgeCleansRillMLAndFailureKeepsData；断言完成阶段移除二进制与单元，purge 失败路径保留数据并报告失败。 |
| C-144 | P3 | `19a3150fd` | `internal/rill/native.go:CoreCandidateGuard` | PASS（Linux audit-vm 实跑）：TestCandidateGuardAcceptsValidRejectsBad；断言合法候选 floor-v2 通过，短脚本被拒，符号链接在 file-type 阶段被拒。 |
| C-145 | P3 | `19a3150fd` | `internal/rill/native.go:CandidateGuard` | PASS（Linux audit-vm 实跑）：TestCandidateGuardAcceptsValidRejectsBad；断言 CandidateGuard 对合法/短脚本/符号链接给出与核心守卫一致的判定。 |
| C-147 | P3 | `19a3150fd` | `internal/rill/native.go:SyncHelpers` | PASS（Linux audit-vm 实跑）：TestSyncHelpersVerifiesManifestAndCopies；断言 helper 清单摘要校验、复制结果与篡改拒绝。 |
| C-148 | P3 | `19a3150fd` | `internal/rill/native.go:ReconcileRelease` | PASS（Linux audit-vm 实跑）：TestReconcileReleaseRefusesDowngradeAndWritesMarker；断言候选低于已安装版本时拒绝降级并写出 marker。 |
| C-149 | P3 | `19a3150fd` | `internal/rill/native.go:ReconcileRelease` | PASS（Linux audit-vm 实跑）：TestReconcileReleaseRefusesDowngradeAndWritesMarker；断言按需对账执行同等版本比较、拒绝降级并持久化结果。 |
| C-150 | P3 | `19a3150fd` | `internal/rill/native.go:DownloadCandidate` | PASS（Linux audit-vm 实跑）：TestDownloadCandidateFetchGuardAndFailures；断言摘要匹配成功，错误 sha256 报 mismatch，缺 URL 在 metadata 阶段失败。 |
| C-151 | P3 | `19a3150fd` | `internal/rill/native.go:ReplaceCandidate` | PASS（Linux audit-vm 实跑）：TestRefreshMainAndReplaceCandidateRollback；断言好候选替换成功并留备份，坏候选被拒且主脚本不变。 |
| C-152 | P3 | `19a3150fd` | `internal/rill/native.go:LogCandidateFailure` | PASS（Linux audit-vm 实跑）：TestRefreshMainAndReplaceCandidateRollback；断言坏候选被拒后 failure 日志存在且包含 guard 阶段。 |
| C-153 | P3 | `19a3150fd` | `internal/rill/native.go:RefreshMain` | PASS（Linux audit-vm 实跑）：TestRefreshMainAndReplaceCandidateRollback；断言刷新成功返回备份路径，坏候选不触碰主脚本。 |
| C-175 | P3 | `5b6a2fee3` | `internal/logging/logging.go:New; Init` | PASS（Linux audit-vm 实跑）：TestInitCreatesPrivateLogAndRecordsRedactedSafeLines, TestInitRefusesSymlinkLogFile；断言日志目录/文件权限私有、初始化记录脱敏安全行、符号链接被拒。 |
| C-177 | P3 | `5b6a2fee3` | `internal/logging/logging.go:Init; Write` | PASS（Linux audit-vm 实跑）：TestInitCreatesPrivateLogAndRecordsRedactedSafeLines, TestLegacyLogPermissionsAreTightenedOnInit；断言日志文件实际写入且旧松散权限被收紧。 |
| C-178 | P3 | `5b6a2fee3` | `internal/cli/oplog.go:logInvocation; internal/logging/logging.go:Write` | PASS（Linux audit-vm 实跑）：TestLogInvocationAppendsRedactedRecordWithPrivatePermissions, TestMutatingInvocationDetection；断言变更命令追加脱敏记录、文件权限私有，只读命令不触发日志。 |
| C-180 | P3 | `5b6a2fee3` | `internal/logging/logging.go:Rotate; pruneLocked` | PASS（Linux audit-vm 实跑）：TestCompressedRotationKeepsBoundedArchives；断言轮转生成 gzip 归档且归档数量受上限约束。 |
| C-181 | P3 | `5b6a2fee3` | `internal/host/exec.go:StripTerminalEscapes` | PASS（Linux audit-vm 实跑）：TestStripTerminalEscapesRemovesControlSequences；断言 OSC/CSI 等控制序列被移除而可读文本保留。 |
| C-182 | P3 | `5b6a2fee3` | `internal/host/exec.go:RedactDiagnostic` | PASS（Linux audit-vm 实跑）：TestRedactDiagnosticMasksExtendedSecretShapes, TestRedactMasksAuthorizationAndCredentialHeaders, TestRedactDiagnosticMasksShareLinksAndGithubTokens；断言多类密钥与分享链接被掩码，普通诊断字段保留。 |
| C-183 | P3 | `5b6a2fee3` | `internal/host/exec.go:SecureRemove` | PASS（Linux audit-vm 实跑）：TestSecureRemoveOverwritesRegularFilesBeforeUnlink, TestSecureRemoveIgnoresMissingTargets；断言删除前内容被覆盖、缺失目标不报错。 |
| C-196 | P3 | `8aed23fd2` | `internal/cli/menu_terminal.go; internal/cli/menu.go` | PASS（Linux audit-vm 实跑）：TestMenuPlainModesControlOnlySupportedTerminalFeatures；断言 NO_COLOR 下不输出颜色序列但仍可清屏，dumb 终端禁用全部转义。 |
| C-199 | P3 | `8251a4eee` | `internal/schedule/alerts.go:alertWebhook override` | PASS（Linux audit-vm 实跑）：TestAlertWebhookEnvOverride；断言设置 ALERT_WEBHOOK 后告警 webhook 采用环境值。 |
| C-222 | P3 | `8251a4eee` | `internal/xraycfg/xraycfg.go:Generate` | PASS（Linux audit-vm 实跑）：TestWSBackendListenEnvAppliesOnlyToModeNone, TestWSBackendListenEnvInvalidFallsBackWithWarning；断言 ModeNone 采用 env 监听，TLS 不受影响，非法 env 回退并产生告警。 |
| C-240 | P3 | `19a3150fd` | `internal/rill/native.go:EnsureRillUnits; RequiredUnitNames` | PASS（Linux audit-vm 实跑）：TestEnsureUnitsSelfCheckAndHealth；断言 RequiredUnitNames 中每个单元（含 rill-xray-agent-runtime.service）均成功生成且单元存在。 |
| C-241 | P3 | `19a3150fd` | `internal/rill/native.go:EnsureRillUnits; RequiredUnitNames` | PASS（Linux audit-vm 实跑）：TestEnsureUnitsSelfCheckAndHealth；断言 RequiredUnitNames 中每个单元（含 rill-xray-agent-agent.service）均成功生成且单元存在。 |
| C-242 | P3 | `19a3150fd` | `internal/rill/native.go:EnsureRillUnits; RequiredUnitNames` | PASS（Linux audit-vm 实跑）：TestEnsureUnitsSelfCheckAndHealth；断言 RequiredUnitNames 中每个单元（含 xray-observe.service/.path/.timer）均成功生成且单元存在。 |
| C-243 | P3 | `19a3150fd` | `internal/rill/native.go:EnsureRillUnits; RequiredUnitNames` | PASS（Linux audit-vm 实跑）：TestEnsureUnitsSelfCheckAndHealth；断言 RequiredUnitNames 中每个单元（含 apply.service/.path）均成功生成且单元存在。 |
| C-244 | P3 | `19a3150fd` | `internal/rill/native.go:EnsureRillUnits; RequiredUnitNames` | PASS（Linux audit-vm 实跑）：TestEnsureUnitsSelfCheckAndHealth；断言 RequiredUnitNames 中每个单元（含 auto-evaluate.service/.path）均成功生成且单元存在。 |
| C-286 | P3 | `8251a4eee` | `internal/netcfg/overlap.go:ParsePrefixList; PrefixesOverlap; ListsOverlap` | PASS（Linux audit-vm 实跑）：TestPrefixListAndOverlap, TestListsOverlapReportsPair；断言裸 IP 归一为 /32 或 /128、跨族不重叠、列表重叠返回命中条目对。 |
| C-287 | P3 | `8251a4eee` | `internal/netcfg/dns.go:ClassifyLiterals; ValidateTable; Lookup` | PASS（Linux audit-vm 实跑）：TestClassifyLiterals, TestValidateTable, TestLookupRejectsEmptyDomain；断言 IPv4/IPv6 字面量分类、记录表校验及空域名拒绝。 |
| C-291 | P3 | `8251a4eee` | `internal/netcfg/inspect.go:EnsureRuntimeState` | PASS（Linux audit-vm 实跑）：TestEnsureRuntimeStateAutoAndConfigured；断言 auto 与已配置模式的网络状态与探测结果。 |
| C-293 | P2 | `8251a4eee` | `internal/deploy/system.go:DetectSystem` | PASS（Linux audit-vm 实跑）：TestDetectSystemSupportedAndUnsupported；断言 Ubuntu 24/Rocky 10 受支持，Debian 11/Alpine 不受支持。 |
| C-294 | P3 | `8251a4eee` | `internal/deploy/system.go:ValidateSystem` | PASS（Linux audit-vm 实跑）：TestDetectSystemSupportedAndUnsupported；断言受支持系统校验通过，Debian 11 返回校验错误。 |
| C-297 | P2 | `8251a4eee` | `internal/tcpcfg/basic.go:ApplyBasicOptimization` | PASS（Linux audit-vm 实跑）：TestApplyBasicOptimizationAppendsAndDedupes, TestApplyBasicOptimizationSELinuxWarning；断言 nofile 基线追加且重复应用去重，SELinux 存在时产生告警。 |
| C-343 | P3 | `8251a4eee` | `internal/xraycfg/xraycfg.go:Generate; WS_BACKEND_LISTEN_ADDR` | PASS（Linux audit-vm 实跑）：TestWSBackendListenEnvAppliesOnlyToModeNone, TestWSBackendListenEnvInvalidFallsBackWithWarning；[C-343 ONLY/后端监听选择] 断言 env 仅作用于 ModeNone、TLS 保持 127.0.0.1、非法值回退并告警。 |
| C-362 | P3 | `8251a4eee` | `internal/xraycfg/xraycfg.go:Generate; WS_BACKEND_LISTEN_ADDR` | PASS（Linux audit-vm 实跑）：TestWSBackendListenEnvAppliesOnlyToModeNone, TestWSBackendListenEnvInvalidFallsBackWithWarning；[C-362 ONLY 回环传输] 断言 env 仅作用于 ModeNone、TLS 保持 127.0.0.1、非法值回退并告警。 |
| C-365 | P3 | `8aed23fd2` | `internal/xraycfg/users.go:SetUserEmail; internal/cli/xray.go:xrayEmail` | PASS（Linux audit-vm 实跑）：TestSetUserEmailRenamesAndRejectsDuplicate；断言 old@x 改名为 new@x、UUID/flow 保留、重名拒绝、同名无操作。 |
| C-373 | P3 | `8251a4eee` | `internal/xraycfg/xraycfg.go:Generate; WS_BACKEND_LISTEN_ADDR` | PASS（Linux audit-vm 实跑）：TestWSBackendListenEnvAppliesOnlyToModeNone, TestWSBackendListenEnvInvalidFallsBackWithWarning；[C-373 监听地址修改] 断言 env 仅作用于 ModeNone、TLS 保持 127.0.0.1、非法值回退并告警。 |
| C-382 | P3 | `8251a4eee` | `internal/schedule/schedule.go:TakeOverLegacyCron` | PASS（Linux audit-vm 实跑）：TestTakeOverLegacyCronRemovesProjectLines, TestInstallTakesOverLegacyCronByDefaultAndBridgeCanPreserveIt；断言仅项目行被移除，自定义行保留，默认接管且 bridge 可保留。 |
| C-385 | P3 | `8251a4eee` | `internal/schedule/schedule.go:CertRenewalSchedulerStatus` | PASS（Linux audit-vm 实跑）：TestCertRenewalSchedulerStatusAndRenewalDays；断言枚举 cert-renew 调度器状态并解析 Le_RenewalDays。 |
| C-386 | P3 | `8251a4eee` | `internal/schedule/schedule.go:AssertCertRenewalScheduler` | PASS（Linux audit-vm 实跑）：TestAssertCertRenewalSchedulerStatesAndFailures；断言合规调度通过，越权/超窗口/缺失调度均失败。 |

## 仍开放 54 项（如实保留 PARTIAL/MISSING/UNVERIFIED，不伪造关闭）

| 编号 | 级别 | 功能 | 当前状态 | 未完成原因（基线差距仍存在或本轮未补齐自动化验证） |
|---|---|---|---|---|
| C-024 | P2 | Rill Agent 卸载 | PARTIAL | 调用包内 uninstall.sh（外部 agent shell 阶段）；Go 侧仅编排验签/解包。 |
| C-031 | P2 | 追加 Nginx upstream 后端 | PARTIAL | 负载均衡上游后端增删；列表为 partial（缺参打印 usage，B-016）。 |
| C-035 | P2 | 自动更新（脚本/组件） | PARTIAL | 显式降级：仅经 Go 发布渠道自更新管理器二进制；遗留 Xray/Nginx 自动更新 cron 在 Go 等价落地前保留。另见 B-R2：layer2 目标取默认源。 |
| C-054 | P2 | TLS 版本选择 | PARTIAL | B-019 partial：缺少必填位置/值 flag 时打印 usage（exit 2），无默认选择视图。 |
| C-057 | P2 | Rill AI 判断引擎安装/修复 | PARTIAL | 先 bash -n 再 bash <验签包安装器>；服务文件由包内脚本落盘。 |
| C-088 | P2 | Fail2ban 主菜单（模块/自定义规则/自检） | PARTIAL | Go 暴露 modules/module/rules 与 jail 开关；自定义规则写入、增量封禁、配置/regex 自检、IP/CIDR 校验的完整等价未在源码中逐一确认。 |
| C-097 | P3 | stats 入站状态注册 | PARTIAL | 采集最近成功运行的 statsquery 原始输出；入站 uplink/downlink 写回配置的等价未确认。 |
| C-098 | P3 | 旧 stats 配置清理 | PARTIAL | Go 侧未见遗留 stats 配置项清理等价逻辑。 |
| C-109 | P2 | 双栈直连链接 | PARTIAL | Go 分享按入站渲染；双栈直连链接与 IPv6 地址选择的完整等价未在本轮端到端实测（历史 D-01/L06 关注点）。 |
| C-116 | P2 | 重装收尾 | PARTIAL | 变更事务收尾；重装专用收尾流程等价未单独确认。 |
| C-118 | P3 | GeoData 布局自愈 | PARTIAL | 原生布局迁移与就位；自愈触发时机等价未单独确认。 |
| C-123 | P2 | 卸载 Nginx | PARTIAL | Go 侧未见独立 Nginx 卸载命令；Nginx 随服务停止/容器 down 与清理流程间接移除。 |
| C-124 | P2 | 全部卸载 | PARTIAL | 无一键全量卸载；分步卸载与清理。 |
| C-125 | P2 | 中转卸载 | PARTIAL | 中继配置移除入口等价未单独确认。 |
| C-126 | P3 | 中转 Xray 残留清理 | PARTIAL | Go 侧未见等价的中转 Xray 残留清理逻辑。 |
| C-129 | P3 | 自动日志轮转设置 | PARTIAL | Go 提供 logs rotate；logrotate weekly cron/systemd drop-in 自动落地的等价未确认。 |
| C-131 | P2 | 安装引导 | PARTIAL | Go 编排验签/解包；目录/前置准备由外部安装器脚本落盘。 |
| C-142 | P2 | Release bundle 安装 | PARTIAL | 二进制名与版本从 release 清单派生；bundle 安装经外部管理二进制。 |
| C-146 | P3 | 重载管理器 | PARTIAL | 管理器进程重载由外部管理二进制承担；Go 编排部分等价未确认。 |
| C-155 | P2 | RillML 生命周期 | PARTIAL | RillML 命令由外部管理二进制处理；生命周期编排细节委托外部。 |
| C-156 | P2 | Agent 安装脚本 | PARTIAL | Go 先 bash -n 再 bash 验签包安装器；脚本内 --impl/--destdir/exit64/65 等语义未在 Go 内重新实现。 |
| C-157 | P2 | Agent 卸载脚本 | PARTIAL | 服务文件由包内脚本移除；脚本行为边界在外部 bundle。 |
| C-158 | P2 | Agent 校验脚本 | PARTIAL | 校验由外部 static_check 承担；Go 侧转发。 |
| C-159 | P3 | Agent 引导脚本 | PARTIAL | 引导由外部 bundle 承担；Go 侧编排。 |
| C-173 | P3 | 脚本发布元数据加载 | PARTIAL | Go 管理器发布清单/元数据；脚本发布元数据概念映射到管理器 manifest。 |
| C-185 | P3 | Xray 服务用户 | PARTIAL | Go systemd 单元未见显式 User= 专用用户；服务用户隔离等价未确认。 |
| C-186 | P3 | Xray 服务用户组 | PARTIAL | 单元未见显式 Group= 专用组。 |
| C-189 | P3 | Xray 提权 | PARTIAL | Go 单元未见等价 CapabilityBoundingSet/AmbientCapabilities 最小授权。 |
| C-245 | P2 | Dockerfile 构建 | PARTIAL | 【B-182】镜像仍打包 Bash 管理器与 shell 脚本、bash 看门狗；Go 二进制与遗留脚本并存。 |
| C-246 | P2 | 容器入口脚本 | PARTIAL | Go 提供容器直连 PID 模式编排；bash 看门狗仍在镜像内（B-182）。 |
| C-247 | P3 | fake-systemctl | PARTIAL | Go 容器模式直接管理 PID 进程；fake-systemctl 脚本仍随镜像保留。 |
| C-254 | P3 | acme.sh 获取 | PARTIAL | 原生 ACME 为默认；legacy acme.sh 经 IDLELEO_ACME_LEGACY opt-in 委托。 |
| C-256 | P3 | 脚本发布包 | PARTIAL | Go 发布物为管理器二进制；脚本发布包概念映射到二进制发布包。 |
| C-261 | P3 | 文档链接 | PARTIAL | 分享渲染中附带链接；文档链接集合等价未逐一确认。 |
| C-273 | P3 | 在线版本连接检查 | PARTIAL | 渠道清单拉取可达性；在线版本连接检查等价粒度未完全确认。 |
| C-277 | P3 | 端口监听信息 | PARTIAL | Go 侧监听信息读取粒度未完全确认。 |
| C-278 | P3 | 项目服务 PID 判断 | PARTIAL | PID 归属判断模型不同；等价粒度未完全确认。 |
| C-288 | P3 | 公网网络能力探测 | PARTIAL | Go 公网能力探测等价未完全确认。 |
| C-290 | P3 | 配置推断网络模式 | PARTIAL | Go 模式推断等价未完全确认。 |
| C-302 | P3 | 文件完整性校验 | PARTIAL | 下载产物 sha256/签名校验；脚本自身完整性自检等价未完全确认。 |
| C-304 | P3 | 维护入口 | MISSING | Go 无对应内部维护入口；维护能力经 doctor/repair。 |
| C-309 | P3 | 子脚本 SHA256 | PARTIAL | 下载产物摘要校验；逐子脚本哈希校验等价未完全确认。 |
| C-312 | P3 | Xray 安装发布 | PARTIAL | 归档渠道安装；官方安装器路径不保留（见 A-353）。 |
| C-315 | P3 | Shell 版本配置同步 | PARTIAL | Go metadata 记录安装版本；脚本版本↔实际版本同步等价未完全确认。 |
| C-344 | P2 | 中转安装与中转主菜单 | PARTIAL | 中转前端渲染与后端 target 校验对等；中转专属服务启停/更新向导未在 Go 菜单逐项暴露（并入通用 service/update）。 |
| C-345 | P2 | 中转服务与更新菜单 | PARTIAL | 通用服务启停对等；中转 Nginx 更新走 update nginx（OWN-02 手动路径未传 tested_version；B-R2 调度 layer2 取默认源）。 |
| C-347 | P2 | 信息查看菜单 | PARTIAL | 信息/日志/流量查看对等；日志 show 为 partial（缺参打印 usage，无默认视图，见 A-003 行）。 |
| C-349 | P2 | 更新菜单 | PARTIAL | Xray/Nginx 组件更新对等；自动更新为 partial（Go 仅经发布渠道自更新，遗留 Xray/Nginx cron 保留，见 A-036 行）。 |
| C-350 | P2 | 流量统计菜单 | PARTIAL | stats 主路径对等；enable/disable/repair-listen/reset 为隐藏位置子命令，未列入白名单/顶层帮助（B-179 partial）。 |
| C-351 | P2 | 工具菜单 | PARTIAL | 工具项对等；block 为 partial（缺参打印 usage，见 A-046 行）。 |
| C-352 | P2 | 备份与卸载菜单 | PARTIAL | 备份/恢复/清证书对等；全量卸载入口弱化（仅 xray 卸载，Nginx/证书分步，见 A-012 行）。 |
| C-377 | P3 | 公钥解析 / 密钥派生 | UNVERIFIED | 公钥解析用于分享链接；UUIDv5 派生经 --uuid5 内部承担。 |
| C-381 | P3 | 停止全部服务 | PARTIAL | 逐服务 stop 对等；无一键停止全部服务的汇总入口。 |
| C-391 | P3 | tls-direct 模式分类不持久化（内部观察） | PARTIAL | 【B-161】tls-direct 仅在编辑期分类，不落 metadata，也不传给 Generate；无独立持久化/生成路径。 |

## 本轮门禁记录

- `gofmt -l internal cmd`：无输出（提交 `3a1ee9834` 工作树）。
- `go vet ./cmd/... ./internal/...`：通过。
- 两项 i18n：`translate_go.py --check` → 1707 messages；`check_go_user_messages.py` → passed (183 product Go sources)。
- 新增/修复包定向测试（Linux audit-vm，Go 1.27.4）：`internal/logging`、`internal/host`、`internal/geodata`、`internal/netcfg`、`internal/tcpcfg`、`internal/schedule`、`internal/xraycfg`、`internal/rill`、`internal/reinstall` 全部通过；`internal/deploy -run TestDetectSystemSupportedAndUnsupported` 通过；`internal/cli` stats/block/log/menu 定向用例通过。原始输出见 `work/P2P3-final/test-output.log`。
- 全量 `go test ./internal/... ./cmd/...` 在 macOS 与 audit-vm 均存在与候选代码无关的环境性失败（macOS 的 ELF 夹具/`/bin/true`；audit-vm 的 root/组权限、预装 xray、既有 bridge 夹具），未改写为通过，详见 test-output.log 末尾摘要；受保护 CI 干净环境复跑仍未完成。
- L0 83/83 与 F01–F28 未在本轮重新执行（上一轮第四轮记录保留在 `work/VM4/`，绑定旧候选 `58a6b01f`，不能作为本候选证据）。
- 独立审核子 Agent 未在本轮启用；当前 `REVIEW.md` 为主 Agent 自审记录，不满足“独立审核 PASS”验收项。

