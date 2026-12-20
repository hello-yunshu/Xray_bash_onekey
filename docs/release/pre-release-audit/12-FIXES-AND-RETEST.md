# 12 — 本轮修复与复测记录（P1 + P2 修复轮）

> 分支：`audit/pre-release-20261220`（基于 main `4b69b607` / 快照 `56bb9c74`；未改 main、未合并 PR、未发 Release、未推正式 tag、未用生产签名私钥、未改生产服务器）。
> 代码/测试/证据配置修复提交：`41db2b30bc4d2f2f0adbb563d27540e0bcf18594`（`41db2b30b`）。
> 测试稳定性提交：`be628ecbd4e4018abefc20975df0982805bd90d6`（仅 `internal/legacybridge/bridge_test.go`，不改变非测试 Go 源码与二进制）。
> 证据复跑提交：`be628ecbd4e4018abefc20975df0982805bd90d6`（gofmt/vet/go test/F02/F03/F07/F06/UX/i18n 均在该提交树重跑；`-buildvcs=false` 二进制哈希与 HEAD 重建一致）。
> 最终候选二进制：`/tmp/idleleo-p1`，SHA256 `728d2f2ecb45b6f51354baf34f594978158bc4abb73006a7465bd6cf9cd17673`（由 `41db2b30b` 的 Go 源以 `CGO_ENABLED=0 go build -trimpath -buildvcs=false` 构建；哈希见 `evidence/final-hashes.txt`）。
> 验证用 Xray：`/tmp/xraybin/xray`（v26.11.9，SHA256 `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`）。

## 1. 修复总览（45 个 P1：38 修复关闭 / 6 环境受限 UNVERIFIED / 1 上游顺序阻断 PARTIAL）

| 优先级 | P1 条目 | 修复内容与修改文件 | 对应回归测试/证据 | 结果 |
|---|---|---|---|---|
| 数据安全：证书所有权 | T01, T11, C13, T08 | `internal/acme/acme.go`（`.managed-by-idleleo`/`.user-managed`、AdoptManaged、Issue 拒绝无标记既有证书）；`internal/deploy/deploy.go`（保留自定义证书自动 MarkUserManaged，失败回滚）；`internal/cli/cert.go`（renew/auto-update 拒绝覆盖用户证书） | `TestIssueRefusesUnmarkedExistingAndUserManaged`、`TestMarkKeptCertificateCreatesUserManagedMarker`、`TestLegacyACMEShFallbackAdoptsManagedOwnershipAndProtectsCustomPair` | FULL_EQUIVALENT |
| 数据安全：备份范围 | G12 | `internal/backup/backup.go`：范围扩为 `etc/idleleo/{conf,cert,v1,info,alerts,acme,schedule,scripts}`、`usr/local/nginx`、xray/idleleo 二进制、systemd 单元、root crontab、`root/.acme.sh`、白名单 `usr/local/share/xray` symlink；manifest 记录 `Entry.Type/Link` | `TestBackupScopeCoversHostAssetsAndRestoreHardens`、`TestVerifyRejectsDisallowedSymlink` | FULL_EQUIVALENT |
| 数据安全：恢复确认/权限/回滚 | G13, M17 | `internal/cli/backup.go`：restore 非 dry-run 强制 `--yes`（rc=2 提示）；菜单自动带 `--yes`；`internal/backup/backup.go`/`transaction.go`：权限下限（cert 0640、敏感目录 0600、systemd 0644、屏蔽 world-write）、白名单 symlink 恢复、跨模式旧文件清理纳入事务回滚 | `TestBackupScopeCoversHostAssetsAndRestoreHardens`、`internal/backup/backup_test.go`、`internal/cli/backup_test.go` | FULL_EQUIVALENT |
| 迁移一致性：UUIDv5 | U05, U07, C19, M10 | `internal/xraycfg/xraycfg.go`（全零 namespace RFC4122 v5、默认随机映射串、`--uuid5` 自定义 ≤30）；`internal/xraycfg/edit.go`、`internal/cli/xrayedit.go`（`xray config edit --uuid5`、≤30 校验、冲突拒绝、sidecar 迁移）；`internal/cli/menu_config_edit.go`（连接配置菜单 UUIDv5 字段，空输入自动生成）；`internal/cli/xray.go`（`user uuid --uuid5` 单用户限制按任一 inbound >1 client 判断） | `TestUUIDv5DefaultMatchesRFC4122Vector`、`TestGenerateUUIDv5AndIDC`、`TestConfigEditUUID5DerivesAndValidates`、`TestMenuConfigEditOffersUUID5Mapping`、`TestEditConfigUUID5UpdatesIdentitySidecarAndMovesBinding`、F06 135/0 | FULL_EQUIVALENT |
| 迁移一致性：Reality 每用户映射 | U02, U03, U11, U12 | `internal/store/identity.go`（`etc/idleleo/v1/identity.json` 0600 原子写 + fsync，`.idc`/`.reality_clients` 导入/迁移）；`internal/xraycfg/users.go`（16hex shortId、per-user spiderX、删除联动、share 按用户绑定）；`internal/cli/xray.go`（add 自动 UUIDv5/flow/shortId/spiderX、remove 清理）；`internal/legacybridge`/`deploy` 导入与写回 sidecar | `TestIdentityRoundTripIsPrivateAndImportsLegacy`、`TestNewShortIDIs16Hex`、`TestRemoveUserRemovesBoundShortID`、F06 135/0、F07 95/0 | FULL_EQUIVALENT |
| 供应链：Rill pin/安装 | W10, W15 | `internal/rill/rill.go`：读取本地 canonical pin/kit，强制 bundle sha256 + native helper sha256 校验，拒绝冲突 `--bundle-sha256`，剥离 `RILL_*`/`IDLELEO_RILL_*`/`DESTDIR` 环境覆盖，失败不落盘 | `TestInstallVerifiesPinAndSanitizesEnv`、`TestInstallRejectsTamperedBundleAndHelperAndConflictingSHA` | FULL_EQUIVALENT |
| 供应链：Rill 两阶段卸载 | W11 | `internal/rill/rill.go`：prepare 写持久 intent 并冻结 observe-only → commit 卸载/purge；失败 abort 保留诊断并回滚 observe-only | `TestUninstallTwoPhaseAndPurge`、`TestPrepareUninstallFailsClosedOnCorruptConfig` | FULL_EQUIVALENT |
| 供应链：RillML/菜单 | W12, M18 | `internal/cli/rill.go`（status/install/uninstall/mode/verify/diagnose/timeline/rillml 生命周期，委托已安装二进制）；`internal/cli/menu_rill_status.go`（未安装提示 + 安装/升级/校验/诊断/时间线/模式/两阶段卸载/RillML 子菜单，默认 No 确认） | `TestRillMLDelegatesToInstalledBinary`、`TestMenuNewActionLabelsExistInAllLanguages`、i18n 1639×6 | FULL_EQUIVALENT |
| 供应链：自动更新 | W03, C10, M14 | `internal/schedule/schedule.go`：auto-update 聚合 Go manager + Xray + Nginx，独立组件 manifest URL，失败/降级显式记录；独立安装清理旧 `auto_update.sh`/`ssl_update.sh` 等 cron，桥接激活显式保留；`internal/componentupdate/channel.go` 支持 `Components map`；`internal/cli/menu.go`/`menu_maintenance_tasks.go` 增加 update-script / schedule-auto-update；`update apply --script` 走签名自更新 | `TestInstallTakesOverLegacyCronByDefaultAndBridgeCanPreserveIt`、`TestAutoUpdateJobReportsExplicitDegradationWithoutChannels`、`TestComponentChannelPerComponentManifestURLs` | FULL_EQUIVALENT |
| 功能：stats 启停/修复 | G05, G06, M15 | `internal/xraycfg/stats.go`（loopback 校验、enable/disable/repair-listen/reset、api.listen 修复）；`internal/cli/stats_toggle.go`/`stats.go`/`menu_stats.go`；`internal/app/app.go`（事务 + reload，E/D/X 菜单） | `TestStatsEnableRepairDisable`、`TestStatsEnableDisableAndRepairCLI` | FULL_EQUIVALENT |
| 功能：旧 CLI flags/帮助 | C02, C03, C04, C05, C19 | `internal/cli/legacy.go`：在 `cli.Run` 入口映射 `-1/-2/-3/--install-relay`、`-u/--update`、`-uu/--uuid-reset`、`-xa/-xe/--access-log/--error-log`、`-c/--clean-logs`、`-f/--set-fail2ban`、`--fail2ban-list/unban/trust-add/trust-del`、`--backup/--restore/--purge/--uninstall`、`--rill-agent-*` 等；`flags.go` 接受 `--uuid5/--script/--yes` 等 | `TestLegacyFlagAliasesTranslate` | FULL_EQUIVALENT |
| 功能：向导/路径/TLS | M03, M04, M06, M07, I07, I13, C14 | `internal/cli/menu_install.go`：类型 1 Reality/2 传输/3 中转/4 均衡；Reality 5 方案；传输 TLS+ONLY 确认/监听；5 协议；证书自动签发(`--standalone`)/已有/延后；`internal/xraycfg/xraycfg.go` 默认随机 4–15hex WS/xHTTP 路径与 gRPC serviceName；`internal/cli/cert.go` auto-update 30 天窗口调度与旧 cron 清理 | `TestMenuInstallTypeOrderingAndCertificateModes`、`TestMenuProtocolAndRealitySchemesCoverAllOptions`、`TestGenerateRandomDefaultPaths`、`TestCertAutoUpdateInstallsThirtyDayScheduleAndCleansLegacyCron`、F02 173/0、F03 160/0 | FULL_EQUIVALENT |
| 供应链：legacy acme.sh 回退 | T03 | `internal/cli/cert.go`：`IDLELEO_ACME_LEGACY=1`/`--legacy-acme-sh` 支持缺失时下载 `get.acme.sh`（可用 `IDLELEO_ACME_SH_BOOTSTRAP_URL` 覆盖）引导安装 acme.sh，再 `--issue`/`--install-cert` 并 `AdoptManaged`；用户证书保护复用 | `TestLegacyACMEShFallbackAdoptsManagedOwnershipAndProtectsCustomPair`（本地引导服务器；真实公网 CA 见 13） | FULL_EQUIVALENT |
| 供应链：仓库契约（部分） | R10 | 同步 PR #202 head `9837611f` 的 canonical 1.0.1（`e41f6fc`）资产：`assets/rill-xray-agent-xray-bundle.tar.gz`、`RILL_CANONICAL_PIN.json`、`HOST_CONTRACT.json`、`scripts/rill_xray_agent_install.sh`、`rill_payload/`、`systemd/`；`verify_rill_host_contract.py` PASS；bundle SHA 与 pin 一致。**#200 RillML 1.10 与 #202 修改同一资产/pin（c70f86bc vs e41f6fc），上游合并顺序未定，未合并 PR** | `evidence/rill-contract.txt`、`TestRill...` | **PARTIAL（P1 仍未关闭）** |
| 环境受限（不变） | I01, I04, I05, I06, N01, N05 | 本轮补充生成逻辑与单测对照，但本机无 nginx/systemd 数据面/公网环境，无法真实部署/握手/下载安装 | `evidence/race-blocker.txt`、`13-REMAINING-LIMITATIONS.md` | **UNVERIFIED（不计通过）** |

## 2. 复测命令与结果（最终二进制/提交）

| 命令 | 结果 | 证据 |
|---|---|---|
| `gofmt -l internal cmd` | 无输出（已格式化），退出 0 | `evidence/gofmt.txt` |
| `go vet ./...` | 退出 0，无诊断 | `evidence/go-vet.txt` |
| `go test -count=1 ./...` | 退出 0；全部包 ok/无测试包 | `evidence/go-test.txt` |
| `go test -count=1 -v -run '<P1 回归测试>' ...` | 32 PASS / 0 FAIL | `evidence/fix-tests.txt` |
| `go test -race ./...` | **UNVERIFIED（阻断）**：默认报 `go: -race requires cgo; enable cgo by setting CGO_ENABLED=1`；设 `CGO_ENABLED=1` 报 `cgo: C compiler "gcc" not found`；`gcc`/`clang` 均不存在，apt 镜像不可达 | `evidence/race-blocker.txt` |
| F02（root，xray v26.11.9） | 173 passed / 0 failed | `evidence/fixture-F02.out` |
| F03（root） | 160 passed / 0 failed | `evidence/fixture-F03.out` |
| F07（root） | 95 passed / 0 failed | `evidence/fixture-F07.out` |
| F06（root；UUIDv5 夹具改为真实断言） | 135 passed / 0 failed | `evidence/fixture-F06.out` |
| UX 216 例（6 语言×6 尺寸×6 屏 PTY） | 216 例：0 溢出 / 0 替换符 / 0 格式残留 / 特殊终端 0 溢出 | `evidence/ux-full.json` |
| i18n 全语言检查 | catalog **1639** 条 × 6 = **9834** 单元：0 缺失 / 0 空 / 0 格式错误 / 0 sourceHash 错误 / 0 未解析 key；`translate_go.py --check` PASS；`check_go_user_messages.py` PASS（157 sources）；`i18n/tests` 56 tests OK（`LC_ALL=C`） | `evidence/i18n-audit.json`、`evidence/i18n-gates.txt` |
| `python3 recompute_stats.py` | `MATCHES 05-FEATURE-PARITY-STATS.json` | `05-FEATURE-PARITY-STATS.json` |

## 3. 修复前后统计对比（由矩阵自动计算）

| 指标 | 修复前 | 修复后 | 变化 |
|---|---:|---:|---:|
| 矩阵总行数（Bash 171 + Go-only 12） | 183 | 183 | — |
| FULL_EQUIVALENT | 29 | **67** | +38 |
| FULL_BETTER | 13 | 13 | — |
| PARTIAL | 73 | **42** | -31 |
| MISSING | 10 | **5** | -5 |
| REGRESSION | 2 | **0** | -2 |
| UNVERIFIED | 56 | 56 | —（6 个 P1 仍为环境受限） |
| 已完全关闭修复条目（修复提交列非空） | 9 | **47** | +38 |
| **P1 未解决** | **45** | **7** | **-38**（38 修复；6 UNVERIFIED 环境受限；1 R10 上游顺序 PARTIAL） |
| P1 未解决分项（PARTIAL/MISSING/REGRESSION/UNVERIFIED） | 32/5/2/6 | **1/0/0/6** | — |
| P2 未解决 | 97 | 97 | — |
| P3 未解决 | 9 | 9 | — |
| Go 实现覆盖率（Bash 行） | 94.2% | **97.1%** | +2.9pp |
| 行为验证覆盖率（严格通过口径） | 23.0% | **43.7%** | +20.7pp |
| Bash 等价或更优比例 | 17.5% | **39.8%** | +22.3pp |

> 修复前基线数字来自上一轮 `05-FEATURE-PARITY-STATS.json`（FE 29 / FB 13 / PARTIAL 73 / MISSING 10 / REGRESSION 2 / UNVERIFIED 56；P1 45）。修复后由 `recompute_stats.py` 从本目录 `04-FEATURE-PARITY-MATRIX.csv` 重新解析，断言与 `05-FEATURE-PARITY-STATS.json` 完全一致。

## 4. 明确未验证/未关闭项（不伪造）

- **UNVERIFIED（6 个 P1）**：I01、I04、I05、I06（Reality+Nginx/传输+Nginx/负载均衡主/后端真实部署）、N01、N05（预编译 Nginx 真实下载安装、Reality Nginx stream 真实握手）。阻断原因：本机无 nginx、systemd offline、无公网入站/双机数据面、无预编译包资产；仅单测/生成逻辑通过，不计入通过。
- **UNVERIFIED（命令）**：`go test -race ./...` 因无 C 编译器（CGO 无法启用）未能执行，见 `evidence/race-blocker.txt`；未记为通过。
- **PARTIAL（1 个 P1）**：R10 已同步 #202 canonical 1.0.1 与 HOST_CONTRACT 并通过契约校验，但 #200 RillML 1.10 与 #202 冲突（不同 pin/bundle/installer 版本），需维护者决定上游合并顺序，未擅自合并 PR。
- **其他环境/生产专项**：真实 systemd/fail2ban/netfilter/BBR/Docker/Rill 运行时/Bash 真实迁移/公网 ACME/arm64 数据面等仍按 `13-REMAINING-LIMITATIONS.md` 标 UNVERIFIED；本轮未将其计入通过。
- **边界**：本轮仅本地提交（`audit/pre-release-20261220`），未合并 main、未推 tag、未发 Release、未用生产签名私钥、未改真实生产服务器；未改 upstream/vendor/third_party/lockfiles 与 CI 门禁规则；`install.sh` 仅同步 PR #202 的 canonical 接缝内容（如需以最终 main 合并结果为准）。


---

# P2 修复轮（2026-12-20，本地提交 `6b40e41d`）

> 范围：仅处理按用户优先级可安全本地修复并补回归测试的 P2 条目；需要真实 systemd/nginx/公网/arm64/真实数据或需产品取舍的 P2 单独归类（见 `13 §8`），不标已修复；P3 仅登记未动。
> 代码/测试提交：`6b40e41db01e7ed2473b1352ae2a6528a857d4e3`；候选二进制：`/tmp/idleleo-p2` SHA256 `9d4e52e80e0dac4c7eaf986de645bdfc88efd06e35001a3c9f8efb94cb1e709e`（`CGO_ENABLED=0 go build -trimpath -buildvcs=false`）。

## P2 已修复并关闭（14 项）

| 优先级 | P2 条目 | 修复内容与修改文件 | 对应回归测试/证据 | 结果 |
|---|---|---|---|---|
| 文案与错误提示 | C01 | `internal/cli/cli.go`：所有命令/容器/嵌套子命令 `--help` 由 `commandFlags` 生成用法与完整参数表，不执行、不写文件；新增 6 语言 `cli.help.command` | `TestSubcommandHelpPrintsUsageAndFlagTablesWithoutExecuting`；i18n 1655×6 | FULL_EQUIVALENT |
| 文案与错误提示 | C06 | `internal/cli/cli.go`：`-4/--install-xtls` 返回 rc=1 专属说明（失败步骤/原因/影响/无需回滚/下一步）；新增 `cli.xtls.removed` 6 语言 | `TestLegacyXTLSFlagReportsDedicatedRemovalReason` | FULL_EQUIVALENT |
| 文案与错误提示 | G16 | `internal/xraycfg/adopt.go`、`internal/deploy/deploy.go`：保留旧配置前拒绝遗留 XTLS（xtlsSettings/security=xtls/非 vision xtls flow），保留 Reality vision；原因/影响/下一步明确 | `TestAdoptRuntimeRejectsLegacyXTLSWithActionableError`；`TestAdoptRuntimePreservesEveryValue` | FULL_EQUIVALENT |
| 文案与错误提示 | T10 | `internal/schedule/schedule.go`、`internal/cli/menu_install.go`：新增 `AssertCertRenewalScheduler`（零调度硬失败、多调度警告、旧 ssl_update 30 天窗口校验）；TLS 菜单自动签发后自动写入 cert-renew 并断言 | `TestAssertCertRenewalSchedulerStatesAndFailures`；`TestMenuInstallTypeOrderingAndCertificateModes` | FULL_EQUIVALENT（真实 systemd timer 见 13 L-01） |
| 菜单与布局 | M02 | `internal/cli/menu.go`、`internal/cli/menu_relay_task.go`：relay 角色主菜单改为独立 8 项精简菜单（含中转信息页），不再显示通用 7 组 | `TestRelayCompactMenuKeepsLocalActionsOutAndRoutesDedicatedEntries`；UX 216/0 | FULL_EQUIVALENT |
| 菜单与布局 | M05 | `internal/cli/menu_install.go`：Reality 菜单第 6 项“均衡次级节点”，传递 `--role secondary`，跳过 backend 提示 | `TestMenuRealityBalanceSecondaryChoice`、`TestMenuProtocolAndRealitySchemesCoverAllOptions` | FULL_EQUIVALENT |
| 菜单与布局 | M19 | `internal/cli/menu.go`：顶部状态块新增 Rill 健康/RillML 安装态/本地公网端口 TCP 连通性（250ms 本地探测，未知=未验证） | `TestMenuHomeStatusExtrasReportsRillRillMLAndLocalPort`；UX 216/0 | FULL_EQUIVALENT |
| 菜单与布局 | M01 | P1 M15/M18 + 本轮 M02 后主菜单功能全部可达（7 组为 Go 分组 IA，无功能降级）；UX 216 例 0 溢出 | `evidence/ux-full.json`；`evidence/p2-fix-tests.txt` | FULL_EQUIVALENT |
| 冗余/边界 | S15 | `internal/deploy/deploy.go`：卸载 purge 清理 `traffic_blocker.json` 与 `block-*` 改写备份 | `TestPurgeRemovesTrafficBlockerStateAndBlockBackups` | FULL_EQUIVALENT |
| 非关键兼容 | C16 | `internal/cli/legacy.go`：`-tb/--traffic-blocker` 映射为 `xray block status`；国家预设接受任意 2 位 ISO 代码（F21 固定 geosite 数据限制见 13） | `TestLegacyTrafficBlockerFlagMapsToBlockStatus`；`TestPurgeRemovesTrafficBlockerStateAndBlockBackups` | FULL_EQUIVALENT |
| 数据完整性 | P10 | `internal/xraycfg/adopt.go`、`internal/deploy/deploy.go`、`internal/cli/xray.go`：adopt/保留旧配置自动补缺失 Reality `minClientVer=1.0.0`（不覆盖已有值，写迁移备份并告警） | `TestEnsureMinClientVerAddsDefaultWithoutOverwritingExisting`、`TestExistingConfigIsAdoptedByDefault`；F02/F06 | FULL_EQUIVALENT |
| 数据完整性 | G01 | `internal/geodata/apply.go`、`internal/schedule/schedule.go`：stage 目录 + `xray run -test`（XRAY_LOCATION_ASSET）预校验，失败不落盘；提交/元数据失败恢复旧资产 | `TestValidateStagedRunsXrayTestWithStagedAssets`、`TestGeodataJobPrevalidatesWithXrayAndRollsBackOnFailure`；F16 96/0 | FULL_EQUIVALENT |
| 数据完整性 | G02 | `internal/geodata/apply.go`、`internal/schedule/schedule.go`：旧 `/usr/local/share/xray` 合并迁移/冲突备份/软链切换，非普通条目不动旧树 | `TestMigrateLegacyDirMovesAndLinksWithBackupOnConflict`、`TestGeodataJobMigratesLegacyDirectoryBeforeRefresh`；F16 96/0 | FULL_EQUIVALENT |
| 数据完整性 | G04 | `internal/geodata/apply.go`、`internal/schedule/schedule.go`：解析不可变 release tag（默认 latest 重定向/自定义镜像末段），写 Bash 兼容 `conf/xray/geo_version.json`（保留既有键） | `TestResolveVersionPinsCustomPathAndMetadataPreservesKeys`、`TestGeodataJobPrevalidatesWithXrayAndRollsBackOnFailure`；F16 96/0 | FULL_EQUIVALENT |

## P2 复测命令与结果

- `gofmt -l internal cmd`：无输出（`evidence/gofmt.txt`）。
- `go vet ./...`：通过（`evidence/go-vet.txt`）。
- `go test -count=1 ./...`：全部包通过（`evidence/go-test.txt`，`test_exit=0`）。
- P2 定向回归：`evidence/p2-fix-tests.txt`（17 PASS/0 FAIL）。
- F02 **173/0**、F03 **160/0**、F06 **135/0**、F07 **95/0**、F16 **96/0**（`evidence/fixture-Fxx.out`；F21 需真实 systemd，本环境 offline 未能运行，见 13）。
- UX 216 例：`evidence/ux-full.json`（`cases=216 overflow=0 replacement=0 formatArtifacts=0 special_overflow=0`）。
- i18n：`evidence/i18n-gates.txt`（catalog 1655 条校验通过；158 product Go sources 扫描通过；i18n 单测 56 项 OK）；`evidence/i18n-audit.json`（1655×6=9930 单元，missing/empty/format/sourceHash 全 0）。
- `python3 recompute_stats.py`：`MATCHES 05-FEATURE-PARITY-STATS.json`。

## P2 前后统计对比

| 指标 | P2 修复前 | P2 修复后（`6b40e41d`） |
|---|---:|---:|
| FULL_EQUIVALENT | 67 | 81 |
| FULL_BETTER | 13 | 13 |
| PARTIAL | 42 | 29 |
| MISSING | 5 | 4 |
| UNVERIFIED | 56 | 56 |
| 验证通过行（FE+FB） | 80 | 94 |
| 完全关闭（修复提交非空） | 47 | 61 |
| p2Open（修复提交=-） | 97 | 83（其中 3 项 GO05/GO06/GO07 为 FULL_BETTER Go 增强且修复提交列为 -；实际差异未关闭 94→80） |
| p3Open | 9 | 9（仅登记） |
| P1 未关闭 | 7 | 7（6 UNVERIFIED + R10 PARTIAL） |

> 其余 80 项 P2 差异未关闭，按原因分类见 `13 §8`：50 项 UNVERIFIED 环境受限 + 30 项需真实 systemd/nginx/公网/数据或需产品取舍；均未标为已修复。


---

# P1 复验轮（2026-12-20，本地提交 `985e3b12`）

> 目标：对本 env 受限的 6 个 P1（I01/I04/I05/I06/N01/N05）在真实 nginx + 真实 xray 上做原生实测；用户要求的 QEMU/KVM 三系统/arm64 虚机矩阵因本会话缺少 QEMU/镜像/systemd/Docker 未能执行，明确记录阻断，不把宿主原生实测说成虚机实测。
> 先修复真实 nginx 暴露的两处部署缺陷（`internal/deploy/deploy.go`）：`streamModule` 只读 `nginx -V` 的 stdout，而 Debian/Ubuntu 将 configure arguments 打到 stderr，导致未加载 stream 模块；`load_module` 被写在 `events{}` 之后触发 nginx "load_module directive is specified too late"。修复后新增 `TestStreamModuleProbeReadsNginxVersionFromStderr`、`TestVerifyNginxLoadsDynamicStreamModuleBeforeEvents`。
> 复现脚本：`scripts/verify_p1_nginx_native.sh`（原生宿主）、`scripts/verify_p1_virtual_env.sh`（虚机矩阵探测/阻断记录）。
> 最终二进制：`/tmp/idleleo-p2` SHA256 `5eeec6c179fbc043d4e5545e817b2e15e9fc047caf88bdb61eaa0cab7280cfba`（P2 代码提交 `6b40e41d` 时中间二进制为 `9d4e52e80e0dac4c7eaf986de645bdfc88efd06e35001a3c9f8efb94cb1e709e`；最终 HEAD `985e3b12` 复核全部证据使用最终二进制）；xray `/tmp/xraybin/xray` v26.11.9 SHA256 `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`；nginx `/usr/sbin/nginx` 1.26.3（Debian trixie，stream 动态模块 `/usr/lib/nginx/modules/ngx_stream_module.so`）。

| P1 条目 | 验证方式 | 命令/证据 | 结论 |
|---|---|---|---|
| I01 reality_nginx | 原生宿主实测（真实 nginx -t + 真实 xray -test；非 VM/systemd） | `scripts/verify_p1_nginx_native.sh`；`RESULT I01 rc=0 nginxRequired=True nginxVerified=True validatorExit=0 mode=reality-nginx transport=raw`；`evidence/p1-native-nginx-verification.log` | 通过（原生；systemd 服务单元由 13 L-01 另计） |
| I04 reality_transport_nginx | 原生宿主实测（transport=xhttp，真实 nginx -t + xray -test） | 同上：`RESULT I04 rc=0 nginxRequired=True nginxVerified=True validatorExit=0 mode=reality-nginx transport=xhttp` | 通过（原生） |
| I05 reality_balance_primary | 原生宿主实测（role=primary backend=127.0.0.2:9444，真实 nginx -t + stream 路由） | 同上 install；另真实 nginx 运行配置：已知 SNI example.com 经上游 127.0.0.2:9444 TLS 握手成功（CONNECTION ESTABLISHED/CN=example.com），未知 SNI 拒绝；`evidence/p1-native-nginx-verification.log` | 通过（原生；非双机，后端为同机 127.0.0.2 回环） |
| I06 reality_balance_secondary | 原生宿主实测（真实 xray -test + 真实 xray 进程监听） | 同上：`RESULT I06 rc=0 nginxRequired=False nginxVerified=False validatorExit=0`；`RESULT I06 real xray process listening on 8443` | 通过（原生；无 nginx 为设计预期，secondary 仅 Reality 后端） |
| N01 安装自定义预编译 Nginx | 原生宿主实测（离线 artifact cache 含真实 nginx 二进制、SHA256/binary_sha256/版本，managed 安装后真实 nginx -t） | 同上：`RESULT N01 rc=0 nginxVerified=True nginxManaged=True validatorExit=0 warnings=4`（4 条警告源于脚本合成的极简 nginx.conf 无完整 http/server_tokens 锚点，非安装失败）；`evidence/p1-native-nginx-verification.log` | 通过（原生；离线缓存模拟发布资产，未走公网下载） |
| N05 Reality Nginx stream 模板 | 原生宿主实测（真实 nginx 运行生成的 stream map + isolate；openssl s_client 探测 SNI） | 同上：`RESULT N05 known_sni_handshake=1 unknown_sni_reject=1`；已知 SNI TLSv1.3 CONNECTION ESTABLISHED/CN=example.com，未知 SNI `tlsv1 unrecognized name ... alert 112`，`sni_error.log` 记录 evil.example | 通过（原生） |

**虚机矩阵阻断（不伪造）**：`scripts/verify_p1_virtual_env.sh probe` → `STATUS: BLOCKED`；本会话 `/dev/kvm` 缺失、qemu-system-x86_64/qemu-system-aarch64/qemu-img/cloud-localds/genisoimage/docker/systemd-nspawn/dnsmasq/pebble 均未安装、无 Debian/Ubuntu/CentOS Stream/arm64 云镜像、systemd NOT_RUNNING_OFFLINE（原始输出见 `evidence/p1-virtual-env-blocked.txt`）。因此 Debian/Ubuntu/CentOS Stream 三系统 guest、arm64 数据面、Docker-in-guest、Pebble ACME、dnsmasq、双虚机中转、guest 内 fail2ban/netfilter/BBR 均**未验证**，保持 13 中相应限制；未将其标为通过。
