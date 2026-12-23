# P2/P3 120 项状态看板（2026-12-23 第五轮）

> 状态取值：审核通过（本轮已关闭，自动化测试实跑通过）/ 未开始（仍为基线开放，保留原状态）。

| 编号 | 级别 | owner | 状态 | 提交 SHA | 测试名 | 证据路径 | 审核结论 |
|---|---|---|---|---|---|---|---|
| C-009 | P2 | domain-owner | 审核通过（本轮实跑） | `19a3150fd` | TestEnsureUnitsSelfCheckAndHealth | work/P2P3-final/VERIFICATION.md#C-009 | PASS（主 Agent 自审，非独立审核） |
| C-014 | P2 | domain-owner | 审核通过（本轮实跑） | `8aed23fd2` | TestStatsResetQueriesResetThenReportsPostResetCounters; TestStatsResetRequiresConfirmationAndRejectsWatch | work/P2P3-final/VERIFICATION.md#C-014 | PASS（主 Agent 自审，非独立审核） |
| C-024 | P2 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-024 | OPEN |
| C-030 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-030 | OPEN |
| C-031 | P2 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-031 | OPEN |
| C-034 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-034 | OPEN |
| C-035 | P2 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-035 | OPEN |
| C-045 | P2 | domain-owner | 审核通过（本轮实跑） | `8aed23fd2` | TestLegacyTrafficBlockerFlagMapsToBlockStatus | work/P2P3-final/VERIFICATION.md#C-045 | PASS（主 Agent 自审，非独立审核） |
| C-054 | P2 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-054 | OPEN |
| C-057 | P2 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-057 | OPEN |
| C-080 | P2 | geodata-domain | 审核通过（本轮实跑） | `26edba7de` | TestSelfHealMigratesLegacyCronAndRemovesOnlyManagedLine | work/P2P3-final/VERIFICATION.md#C-080 | PASS（主 Agent 自审，非独立审核） |
| C-082 | P3 | geodata-domain | 审核通过（本轮实跑） | `26edba7de` | TestConfigStateFourWay | work/P2P3-final/VERIFICATION.md#C-082 | PASS（主 Agent 自审，非独立审核） |
| C-083 | P3 | geodata-domain | 审核通过（本轮实跑） | `26edba7de` | TestManagedManifestShape | work/P2P3-final/VERIFICATION.md#C-083 | PASS（主 Agent 自审，非独立审核） |
| C-088 | P2 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-088 | OPEN |
| C-092 | P2 | domain-owner | 审核通过（本轮实跑） | `8aed23fd2` | TestLegacyTrafficBlockerFlagMapsToBlockStatus | work/P2P3-final/VERIFICATION.md#C-092 | PASS（主 Agent 自审，非独立审核） |
| C-093 | P2 | domain-owner | 审核通过（本轮实跑） | `8aed23fd2` | TestSelfHealMigratesLegacyCronAndRemovesOnlyManagedLine; TestConfigStateFourWay | work/P2P3-final/VERIFICATION.md#C-093 | PASS（主 Agent 自审，非独立审核） |
| C-094 | P2 | domain-owner | 审核通过（本轮实跑） | `8aed23fd2` | TestBuildBlockRulesAcceptsBashCountryPresetsAndAnyTwoLetters; TestApplyRoutingBlockIsIdempotent | work/P2P3-final/VERIFICATION.md#C-094 | PASS（主 Agent 自审，非独立审核） |
| C-095 | P3 | domain-owner | 审核通过（本轮实跑） | `8aed23fd2` | TestRemoveRoutingBlockRestoresPreviousValues; TestEditUUIDKeepsTrafficBlock | work/P2P3-final/VERIFICATION.md#C-095 | PASS（主 Agent 自审，非独立审核） |
| C-096 | P2 | domain-owner | 审核通过（本轮实跑） | `8aed23fd2` | TestStatsEnableDisableAndRepairCLI | work/P2P3-final/VERIFICATION.md#C-096 | PASS（主 Agent 自审，非独立审核） |
| C-097 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-097 | OPEN |
| C-098 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-098 | OPEN |
| C-099 | P2 | domain-owner | 审核通过（本轮实跑） | `8aed23fd2` | TestStatsListen; TestStatsWatchJSONReportsZeroCounters; TestStatsHelpEnumeratesHiddenChildren | work/P2P3-final/VERIFICATION.md#C-099 | PASS（主 Agent 自审，非独立审核） |
| C-109 | P2 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-109 | OPEN |
| C-112 | P2 | reinstall-domain | 审核通过（本轮实跑） | `8aed23fd2` | TestBackupVerifyRestore | work/P2P3-final/VERIFICATION.md#C-112 | PASS（主 Agent 自审，非独立审核） |
| C-113 | P2 | reinstall-domain | 审核通过（本轮实跑） | `8aed23fd2` | TestBackupVerifyRestore; TestVerifyBackupDetectsTamper | work/P2P3-final/VERIFICATION.md#C-113 | PASS（主 Agent 自审，非独立审核） |
| C-114 | P2 | reinstall-domain | 审核通过（本轮实跑） | `8aed23fd2` | TestValidateDeployUsesRunnerAndFailsClosed | work/P2P3-final/VERIFICATION.md#C-114 | PASS（主 Agent 自审，非独立审核） |
| C-115 | P2 | reinstall-domain | 审核通过（本轮实跑） | `8aed23fd2` | TestPreservationDetectsUUIDLossAndKeepsHost | work/P2P3-final/VERIFICATION.md#C-115 | PASS（主 Agent 自审，非独立审核） |
| C-116 | P2 | reinstall-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-116 | OPEN |
| C-117 | P2 | reinstall-domain | 审核通过（本轮实跑） | `8aed23fd2` | TestRollbackOnReturnRestoresAfterFailure | work/P2P3-final/VERIFICATION.md#C-117 | PASS（主 Agent 自审，非独立审核） |
| C-118 | P3 | reinstall-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-118 | OPEN |
| C-119 | P2 | reinstall-domain | 审核通过（本轮实跑） | `8aed23fd2` | TestEditMenuMergesPreservesUnknownAndAtomic | work/P2P3-final/VERIFICATION.md#C-119 | PASS（主 Agent 自审，非独立审核） |
| C-121 | P2 | reinstall-domain | 审核通过（本轮实跑） | `8aed23fd2` | TestEditMenuMergesPreservesUnknownAndAtomic | work/P2P3-final/VERIFICATION.md#C-121 | PASS（主 Agent 自审，非独立审核） |
| C-123 | P2 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-123 | OPEN |
| C-124 | P2 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-124 | OPEN |
| C-125 | P2 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-125 | OPEN |
| C-126 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-126 | OPEN |
| C-129 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-129 | OPEN |
| C-130 | P2 | rill-domain | 审核通过（本轮实跑） | `19a3150fd` | TestEnsureUnitsSelfCheckAndHealth | work/P2P3-final/VERIFICATION.md#C-130 | PASS（主 Agent 自审，非独立审核） |
| C-131 | P2 | rill-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-131 | OPEN |
| C-133 | P2 | rill-domain | 审核通过（本轮实跑） | `19a3150fd` | TestReconfigureEnterLeaveGuardsHealth | work/P2P3-final/VERIFICATION.md#C-133 | PASS（主 Agent 自审，非独立审核） |
| C-134 | P2 | rill-domain | 审核通过（本轮实跑） | `19a3150fd` | TestReconfigureEnterLeaveGuardsHealth | work/P2P3-final/VERIFICATION.md#C-134 | PASS（主 Agent 自审，非独立审核） |
| C-135 | P2 | rill-domain | 审核通过（本轮实跑） | `19a3150fd` | TestEnsureUnitsSelfCheckAndHealth | work/P2P3-final/VERIFICATION.md#C-135 | PASS（主 Agent 自审，非独立审核） |
| C-136 | P2 | rill-domain | 审核通过（本轮实跑） | `19a3150fd` | TestEnsureUnitsSelfCheckAndHealth | work/P2P3-final/VERIFICATION.md#C-136 | PASS（主 Agent 自审，非独立审核） |
| C-137 | P2 | rill-domain | 审核通过（本轮实跑） | `19a3150fd` | TestUninstallAndAbortIntent; TestPrepareAndCommitWriteNativeCompatibleIntentLedger | work/P2P3-final/VERIFICATION.md#C-137 | PASS（主 Agent 自审，非独立审核） |
| C-138 | P2 | rill-domain | 审核通过（本轮实跑） | `19a3150fd` | TestUninstallAndAbortIntent; TestCommitUninstallPurgeCleansRillMLAndFailureKeepsData | work/P2P3-final/VERIFICATION.md#C-138 | PASS（主 Agent 自审，非独立审核） |
| C-139 | P3 | rill-domain | 审核通过（本轮实跑） | `19a3150fd` | TestUninstallAndAbortIntent; TestPrepareAndCommitWriteNativeCompatibleIntentLedger | work/P2P3-final/VERIFICATION.md#C-139 | PASS（主 Agent 自审，非独立审核） |
| C-140 | P3 | rill-domain | 审核通过（本轮实跑） | `19a3150fd` | TestUninstallAndAbortIntent | work/P2P3-final/VERIFICATION.md#C-140 | PASS（主 Agent 自审，非独立审核） |
| C-141 | P2 | rill-domain | 审核通过（本轮实跑） | `19a3150fd` | TestUninstallAndAbortIntent; TestCommitUninstallPurgeCleansRillMLAndFailureKeepsData | work/P2P3-final/VERIFICATION.md#C-141 | PASS（主 Agent 自审，非独立审核） |
| C-142 | P2 | rill-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-142 | OPEN |
| C-144 | P3 | rill-domain | 审核通过（本轮实跑） | `19a3150fd` | TestCandidateGuardAcceptsValidRejectsBad | work/P2P3-final/VERIFICATION.md#C-144 | PASS（主 Agent 自审，非独立审核） |
| C-145 | P3 | rill-domain | 审核通过（本轮实跑） | `19a3150fd` | TestCandidateGuardAcceptsValidRejectsBad | work/P2P3-final/VERIFICATION.md#C-145 | PASS（主 Agent 自审，非独立审核） |
| C-146 | P3 | rill-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-146 | OPEN |
| C-147 | P3 | rill-domain | 审核通过（本轮实跑） | `19a3150fd` | TestSyncHelpersVerifiesManifestAndCopies | work/P2P3-final/VERIFICATION.md#C-147 | PASS（主 Agent 自审，非独立审核） |
| C-148 | P3 | rill-domain | 审核通过（本轮实跑） | `19a3150fd` | TestReconcileReleaseRefusesDowngradeAndWritesMarker | work/P2P3-final/VERIFICATION.md#C-148 | PASS（主 Agent 自审，非独立审核） |
| C-149 | P3 | rill-domain | 审核通过（本轮实跑） | `19a3150fd` | TestReconcileReleaseRefusesDowngradeAndWritesMarker | work/P2P3-final/VERIFICATION.md#C-149 | PASS（主 Agent 自审，非独立审核） |
| C-150 | P3 | rill-domain | 审核通过（本轮实跑） | `19a3150fd` | TestDownloadCandidateFetchGuardAndFailures | work/P2P3-final/VERIFICATION.md#C-150 | PASS（主 Agent 自审，非独立审核） |
| C-151 | P3 | rill-domain | 审核通过（本轮实跑） | `19a3150fd` | TestRefreshMainAndReplaceCandidateRollback | work/P2P3-final/VERIFICATION.md#C-151 | PASS（主 Agent 自审，非独立审核） |
| C-152 | P3 | rill-domain | 审核通过（本轮实跑） | `19a3150fd` | TestRefreshMainAndReplaceCandidateRollback | work/P2P3-final/VERIFICATION.md#C-152 | PASS（主 Agent 自审，非独立审核） |
| C-153 | P3 | rill-domain | 审核通过（本轮实跑） | `19a3150fd` | TestRefreshMainAndReplaceCandidateRollback | work/P2P3-final/VERIFICATION.md#C-153 | PASS（主 Agent 自审，非独立审核） |
| C-155 | P2 | rill-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-155 | OPEN |
| C-156 | P2 | rill-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-156 | OPEN |
| C-157 | P2 | rill-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-157 | OPEN |
| C-158 | P2 | rill-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-158 | OPEN |
| C-159 | P3 | rill-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-159 | OPEN |
| C-169 | P3 | logging-security-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-169 | OPEN |
| C-173 | P3 | logging-security-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-173 | OPEN |
| C-175 | P3 | logging-security-domain | 审核通过（本轮实跑） | `5b6a2fee3` | TestInitCreatesPrivateLogAndRecordsRedactedSafeLines; TestInitRefusesSymlinkLogFile | work/P2P3-final/VERIFICATION.md#C-175 | PASS（主 Agent 自审，非独立审核） |
| C-177 | P3 | logging-security-domain | 审核通过（本轮实跑） | `5b6a2fee3` | TestInitCreatesPrivateLogAndRecordsRedactedSafeLines; TestLegacyLogPermissionsAreTightenedOnInit | work/P2P3-final/VERIFICATION.md#C-177 | PASS（主 Agent 自审，非独立审核） |
| C-178 | P3 | logging-security-domain | 审核通过（本轮实跑） | `5b6a2fee3` | TestLogInvocationAppendsRedactedRecordWithPrivatePermissions; TestMutatingInvocationDetection | work/P2P3-final/VERIFICATION.md#C-178 | PASS（主 Agent 自审，非独立审核） |
| C-180 | P3 | logging-security-domain | 审核通过（本轮实跑） | `5b6a2fee3` | TestCompressedRotationKeepsBoundedArchives | work/P2P3-final/VERIFICATION.md#C-180 | PASS（主 Agent 自审，非独立审核） |
| C-181 | P3 | logging-security-domain | 审核通过（本轮实跑） | `5b6a2fee3` | TestStripTerminalEscapesRemovesControlSequences | work/P2P3-final/VERIFICATION.md#C-181 | PASS（主 Agent 自审，非独立审核） |
| C-182 | P3 | logging-security-domain | 审核通过（本轮实跑） | `5b6a2fee3` | TestRedactDiagnosticMasksExtendedSecretShapes; TestRedactMasksAuthorizationAndCredentialHeaders; TestRedactDiagnosticMasksShareLinksAndGithubTokens | work/P2P3-final/VERIFICATION.md#C-182 | PASS（主 Agent 自审，非独立审核） |
| C-183 | P3 | logging-security-domain | 审核通过（本轮实跑） | `5b6a2fee3` | TestSecureRemoveOverwritesRegularFilesBeforeUnlink; TestSecureRemoveIgnoresMissingTargets | work/P2P3-final/VERIFICATION.md#C-183 | PASS（主 Agent 自审，非独立审核） |
| C-185 | P3 | logging-security-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-185 | OPEN |
| C-186 | P3 | logging-security-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-186 | OPEN |
| C-189 | P3 | logging-security-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-189 | OPEN |
| C-195 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-195 | OPEN |
| C-196 | P3 | xraycfg-schedule-domain | 审核通过（本轮实跑） | `8aed23fd2` | TestMenuPlainModesControlOnlySupportedTerminalFeatures | work/P2P3-final/VERIFICATION.md#C-196 | PASS（主 Agent 自审，非独立审核） |
| C-199 | P3 | xraycfg-schedule-domain | 审核通过（本轮实跑） | `8251a4eee` | TestAlertWebhookEnvOverride | work/P2P3-final/VERIFICATION.md#C-199 | PASS（主 Agent 自审，非独立审核） |
| C-201 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-201 | OPEN |
| C-202 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-202 | OPEN |
| C-203 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-203 | OPEN |
| C-204 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-204 | OPEN |
| C-205 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-205 | OPEN |
| C-207 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-207 | OPEN |
| C-208 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-208 | OPEN |
| C-211 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-211 | OPEN |
| C-212 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-212 | OPEN |
| C-213 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-213 | OPEN |
| C-214 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-214 | OPEN |
| C-215 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-215 | OPEN |
| C-216 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-216 | OPEN |
| C-217 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-217 | OPEN |
| C-218 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-218 | OPEN |
| C-219 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-219 | OPEN |
| C-220 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-220 | OPEN |
| C-221 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-221 | OPEN |
| C-222 | P3 | xraycfg-schedule-domain | 审核通过（本轮实跑） | `8251a4eee` | TestWSBackendListenEnvAppliesOnlyToModeNone; TestWSBackendListenEnvInvalidFallsBackWithWarning | work/P2P3-final/VERIFICATION.md#C-222 | PASS（主 Agent 自审，非独立审核） |
| C-223 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-223 | OPEN |
| C-224 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-224 | OPEN |
| C-225 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-225 | OPEN |
| C-226 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-226 | OPEN |
| C-227 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-227 | OPEN |
| C-228 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-228 | OPEN |
| C-229 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-229 | OPEN |
| C-230 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-230 | OPEN |
| C-232 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-232 | OPEN |
| C-233 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-233 | OPEN |
| C-234 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-234 | OPEN |
| C-235 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-235 | OPEN |
| C-236 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-236 | OPEN |
| C-237 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-237 | OPEN |
| C-240 | P3 | rill-domain | 审核通过（本轮实跑） | `19a3150fd` | TestEnsureUnitsSelfCheckAndHealth | work/P2P3-final/VERIFICATION.md#C-240 | PASS（主 Agent 自审，非独立审核） |
| C-241 | P3 | rill-domain | 审核通过（本轮实跑） | `19a3150fd` | TestEnsureUnitsSelfCheckAndHealth | work/P2P3-final/VERIFICATION.md#C-241 | PASS（主 Agent 自审，非独立审核） |
| C-242 | P3 | rill-domain | 审核通过（本轮实跑） | `19a3150fd` | TestEnsureUnitsSelfCheckAndHealth | work/P2P3-final/VERIFICATION.md#C-242 | PASS（主 Agent 自审，非独立审核） |
| C-243 | P3 | rill-domain | 审核通过（本轮实跑） | `19a3150fd` | TestEnsureUnitsSelfCheckAndHealth | work/P2P3-final/VERIFICATION.md#C-243 | PASS（主 Agent 自审，非独立审核） |
| C-244 | P3 | rill-domain | 审核通过（本轮实跑） | `19a3150fd` | TestEnsureUnitsSelfCheckAndHealth | work/P2P3-final/VERIFICATION.md#C-244 | PASS（主 Agent 自审，非独立审核） |
| C-245 | P2 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-245 | OPEN |
| C-246 | P2 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-246 | OPEN |
| C-247 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-247 | OPEN |
| C-249 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-249 | OPEN |
| C-250 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-250 | OPEN |
| C-254 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-254 | OPEN |
| C-256 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-256 | OPEN |
| C-257 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-257 | OPEN |
| C-260 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-260 | OPEN |
| C-261 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-261 | OPEN |
| C-273 | P3 | netcfg-sys-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-273 | OPEN |
| C-277 | P3 | netcfg-sys-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-277 | OPEN |
| C-278 | P3 | netcfg-sys-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-278 | OPEN |
| C-286 | P3 | netcfg-sys-domain | 审核通过（本轮实跑） | `8251a4eee` | TestPrefixListAndOverlap; TestListsOverlapReportsPair | work/P2P3-final/VERIFICATION.md#C-286 | PASS（主 Agent 自审，非独立审核） |
| C-287 | P3 | netcfg-sys-domain | 审核通过（本轮实跑） | `8251a4eee` | TestClassifyLiterals; TestValidateTable; TestLookupRejectsEmptyDomain | work/P2P3-final/VERIFICATION.md#C-287 | PASS（主 Agent 自审，非独立审核） |
| C-288 | P3 | netcfg-sys-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-288 | OPEN |
| C-290 | P3 | netcfg-sys-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-290 | OPEN |
| C-291 | P3 | netcfg-sys-domain | 审核通过（本轮实跑） | `8251a4eee` | TestEnsureRuntimeStateAutoAndConfigured | work/P2P3-final/VERIFICATION.md#C-291 | PASS（主 Agent 自审，非独立审核） |
| C-293 | P2 | netcfg-sys-domain | 审核通过（本轮实跑） | `8251a4eee` | TestDetectSystemSupportedAndUnsupported | work/P2P3-final/VERIFICATION.md#C-293 | PASS（主 Agent 自审，非独立审核） |
| C-294 | P3 | netcfg-sys-domain | 审核通过（本轮实跑） | `8251a4eee` | TestDetectSystemSupportedAndUnsupported | work/P2P3-final/VERIFICATION.md#C-294 | PASS（主 Agent 自审，非独立审核） |
| C-297 | P2 | netcfg-sys-domain | 审核通过（本轮实跑） | `8251a4eee` | TestApplyBasicOptimizationAppendsAndDedupes; TestApplyBasicOptimizationSELinuxWarning | work/P2P3-final/VERIFICATION.md#C-297 | PASS（主 Agent 自审，非独立审核） |
| C-302 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-302 | OPEN |
| C-304 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-304 | OPEN |
| C-305 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-305 | OPEN |
| C-307 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-307 | OPEN |
| C-309 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-309 | OPEN |
| C-311 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-311 | OPEN |
| C-312 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-312 | OPEN |
| C-315 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-315 | OPEN |
| C-316 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-316 | OPEN |
| C-317 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-317 | OPEN |
| C-318 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-318 | OPEN |
| C-319 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-319 | OPEN |
| C-320 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-320 | OPEN |
| C-321 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-321 | OPEN |
| C-322 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-322 | OPEN |
| C-323 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-323 | OPEN |
| C-324 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-324 | OPEN |
| C-325 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-325 | OPEN |
| C-326 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-326 | OPEN |
| C-327 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-327 | OPEN |
| C-328 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-328 | OPEN |
| C-329 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-329 | OPEN |
| C-330 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-330 | OPEN |
| C-331 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-331 | OPEN |
| C-332 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-332 | OPEN |
| C-333 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-333 | OPEN |
| C-334 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-334 | OPEN |
| C-335 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-335 | OPEN |
| C-336 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-336 | OPEN |
| C-337 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-337 | OPEN |
| C-338 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-338 | OPEN |
| C-343 | P3 | domain-owner | 审核通过（本轮实跑） | `8251a4eee` | TestWSBackendListenEnvAppliesOnlyToModeNone; TestWSBackendListenEnvInvalidFallsBackWithWarning | work/P2P3-final/VERIFICATION.md#C-343 | PASS（主 Agent 自审，非独立审核） |
| C-344 | P2 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-344 | OPEN |
| C-345 | P2 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-345 | OPEN |
| C-347 | P2 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-347 | OPEN |
| C-349 | P2 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-349 | OPEN |
| C-350 | P2 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-350 | OPEN |
| C-351 | P2 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-351 | OPEN |
| C-352 | P2 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-352 | OPEN |
| C-362 | P3 | domain-owner | 审核通过（本轮实跑） | `8251a4eee` | TestWSBackendListenEnvAppliesOnlyToModeNone; TestWSBackendListenEnvInvalidFallsBackWithWarning | work/P2P3-final/VERIFICATION.md#C-362 | PASS（主 Agent 自审，非独立审核） |
| C-365 | P3 | domain-owner | 审核通过（本轮实跑） | `8aed23fd2` | TestSetUserEmailRenamesAndRejectsDuplicate | work/P2P3-final/VERIFICATION.md#C-365 | PASS（主 Agent 自审，非独立审核） |
| C-373 | P3 | domain-owner | 审核通过（本轮实跑） | `8251a4eee` | TestWSBackendListenEnvAppliesOnlyToModeNone; TestWSBackendListenEnvInvalidFallsBackWithWarning | work/P2P3-final/VERIFICATION.md#C-373 | PASS（主 Agent 自审，非独立审核） |
| C-377 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-377 | OPEN |
| C-381 | P3 | domain-owner | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-381 | OPEN |
| C-382 | P3 | domain-owner | 审核通过（本轮实跑） | `8251a4eee` | TestTakeOverLegacyCronRemovesProjectLines; TestInstallTakesOverLegacyCronByDefaultAndBridgeCanPreserveIt | work/P2P3-final/VERIFICATION.md#C-382 | PASS（主 Agent 自审，非独立审核） |
| C-385 | P3 | domain-owner | 审核通过（本轮实跑） | `8251a4eee` | TestCertRenewalSchedulerStatusAndRenewalDays | work/P2P3-final/VERIFICATION.md#C-385 | PASS（主 Agent 自审，非独立审核） |
| C-386 | P3 | domain-owner | 审核通过（本轮实跑） | `8251a4eee` | TestAssertCertRenewalSchedulerStatesAndFailures | work/P2P3-final/VERIFICATION.md#C-386 | PASS（主 Agent 自审，非独立审核） |
| C-391 | P3 | xraycfg-schedule-domain | 未开始（保留开放） | `—` | — | work/P2P3-final/VERIFICATION.md#C-391 | OPEN |
