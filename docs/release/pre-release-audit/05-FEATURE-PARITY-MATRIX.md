# 05 — 功能对照矩阵与自动统计

> 全部数字由脚本从 `04-FEATURE-PARITY-MATRIX.csv` 自动解析计算（`recompute_stats.py`），**不存在手写统计**。
> 统计文件：`05-FEATURE-PARITY-STATS.json`；逐项数据：`04-FEATURE-PARITY-MATRIX.csv` / `.json`。
> 本轮 P1 修复提交：`41db2b30bc4d2f2f0adbb563d27540e0bcf18594`（`41db2b30b`）；P2 安全修复提交：`6b40e41db01e7ed2473b1352ae2a6528a857d4e3`（`6b40e41d`）；P1 原生实测/部署修复提交：`985e3b12df877646f55c7886fa89e4fde9bed006`（`985e3b12`）；最终候选二进制 `/tmp/idleleo-p2` SHA256 `1f2792dc095212613ab14e7ec43191d57d787fc0d10b2fa290cd414c9f7cd6dd`；未验证项补齐轮代码提交 `4d0ec907`（本地 30 行 + GitHub Actions 6 类 run 50645574809/50645574799/50645574823/50645574829/50645574802/50645574793，详见 §6 与 `evidence/ci-audit-verify-runs.txt`）。

## 1. 总览

| 指标 | 数值 | 计算口径 |
|---|---:|---|
| 矩阵总行数 | 183 | Bash 基准 171 + Go 独有 12 |
| Bash 基准功能项（Go 对照行） | 171 | `Go独有=否` |
| Go 独有新增功能 | 12 | `Go独有=是`（GO01–GO12） |
| Go 验证项（FULL_EQUIVALENT + FULL_BETTER） | 141 | 结果列统计 |
| Bash 功能达到等价/更优 | 129 | `Go独有=否` 且结果 ∈ (FULL_EQUIVALENT / FULL_BETTER) |
| FULL_EQUIVALENT | 128 | 结果枚举 |
| FULL_BETTER | 13 | 结果枚举（含 12 Go-only 增强项） |
| PARTIAL | 31 | 结果枚举 |
| MISSING | 4 | 结果枚举 |
| REGRESSION | 0 | 结果枚举（本轮已全部关闭） |
| UNVERIFIED | 7 | 结果枚举（环境/权限受限，见 13） |
| NOT_APPLICABLE | 0 | 结果枚举 |
| INTENTIONAL_DIFFERENCE | 0 | 结果枚举 |
| 完全关闭条目（修复提交列非空） | 67 | 修复提交列非空（结果均为 FULL_EQUIVALENT/FULL_BETTER） |
| 部分修复条目（仍非 FULL 且修复提交列为 -） | 3 | 修复提交为空且复测结果注明 41db2b30b：C15/P04/R10 |
| 复测覆盖条目（结果≠UNVERIFIED，含未修复确认项） | 176 | 结果枚举非 UNVERIFIED |
| 未验证条目（结果=UNVERIFIED） | 7 | 结果枚举（T02/W02/W08/W09/W13/W14/W16，阻断原因见 13 §6/§10） |
| P0 / P1 / P2 / P3 | 0 / 45 / 99 / 9 | 严重级别列 |
| **未解决 P1（修复提交=-）** | 1 | P1 且修复提交为空：仅 R10 PARTIAL（上游 PR #202/#200 合并顺序）；原 6 项 UNVERIFIED 已原生实测通过（见 12/13 §9）；MISSING 0、REGRESSION 0 |
| **未解决 P2（修复提交=-）** | 83 | P2 且修复提交为空（含原 50 项 UNVERIFIED 中 43 项已实测通过但修复提交列未记提交；剩余 7 项 UNVERIFIED 见 13 §10） |
| **未解决 P3（修复提交=-）** | 9 | 仅登记，不扩大范围 |

### 结果枚举与计数规则

- `FULL_EQUIVALENT`：Bash 行为在 Go 中完整等价并通过本轮实跑/夹具/单测验证。
- `FULL_BETTER`：Go 在覆盖 Bash 能力基础上明确增强且通过本地单测/沙箱验证；公网/宿主端到端未验证部分在 13 列明，不外推到生产验收。
- `PARTIAL`：能力存在但不完整或存在用户可见差异；不计入通过。
- `MISSING`：Bash 功能未实现/入口缺失；不计入通过。
- `REGRESSION`：Go 已有实现但覆盖范围/行为显著退步；本轮原 2 项（G12/W03）已修复关闭。
- `UNVERIFIED`：受宿主/网络/特权环境限制，未能在本环境验证；一律不计入通过（见 13）。
- `NOT_APPLICABLE` / `INTENTIONAL_DIFFERENCE`：本轮无此类行（若出现必须写明理由，不计入通过）。
- 严重级别：P0=发布阻断（本轮 0 项）；P1=必须修复或正式接受后方可发布；P2=重要差异/未验证；P3=改进/低风险；`-`=无差异或 Go 增强低风险。

### 按分类统计

| 分类 | 行数 | FULL_EQUIVALENT | FULL_BETTER | PARTIAL | MISSING | REGRESSION | UNVERIFIED | P1 未关闭 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 菜单与导航 | 20 | 17 | 0 | 3 | 0 | 0 | 0 | 0 |
| CLI 参数与入口 | 24 | 19 | 0 | 5 | 0 | 0 | 0 | 0 |
| 安装模式 | 14 | 13 | 0 | 1 | 0 | 0 | 0 | 0 |
| 用户管理 | 13 | 12 | 0 | 1 | 0 | 0 | 0 | 0 |
| 连接参数 | 11 | 8 | 0 | 3 | 0 | 0 | 0 | 0 |
| Nginx/SNI | 13 | 7 | 0 | 5 | 1 | 0 | 0 | 0 |
| 证书/ACME | 14 | 10 | 1 | 2 | 0 | 0 | 1 | 0 |
| 网络与安全 | 17 | 11 | 0 | 4 | 2 | 0 | 0 | 0 |
| 数据与备份 | 16 | 13 | 0 | 2 | 1 | 0 | 0 | 0 |
| 更新与 Rill | 17 | 10 | 0 | 1 | 0 | 0 | 6 | 0 |
| 平台与交付 | 12 | 8 | 0 | 4 | 0 | 0 | 0 | 1 |
| Go 新增能力 | 12 | 0 | 12 | 0 | 0 | 0 | 0 | 0 |

## 2. Go 独有新增功能（12 项，单列计数）

| 编号 | 功能 | Go 入口 | 结果 | 严重级别 | 说明 |
|---|---|---|---|---|---|
| GO01 | DNS-01 exec 钩子（--dns-hook/--dns-provider exec） | xray cert issue --challenge dns-01 --dns-provider exec | FULL_BETTER | P3 | 本轮通过（增强）；环境限制项见 13 |
| GO02 | DNS-01 RFC2136 动态更新（TSIG/zone/resolver） | xray cert issue --challenge dns-01 --dns-provider rfc2136 ... | FULL_BETTER | P3 | 本轮通过（增强）；环境限制项见 13 |
| GO03 | ACME EAB（ZeroSSL/私有 CA） | xray cert issue --eab-kid/--eab-hmac | FULL_BETTER | P3 | 本轮通过（增强）；环境限制项见 13 |
| GO04 | 事务日志/更新锁/崩溃恢复 | idleleo repair / recover / change journal | FULL_BETTER | P3 | 本轮通过（增强）；环境限制项见 13 |
| GO05 | Go 自更新签名通道（Ed25519 清单） | idleleo update status|check|apply|configure | FULL_BETTER | P2 | 本轮通过（增强）；环境限制项见 13 |
| GO06 | 原生 TCP BBR+fq 计划/确认/回滚 | idleleo tcp status|plan|apply --confirm|rollback | FULL_BETTER | P2 | 本轮通过（增强）；环境限制项见 13 |
| GO07 | 声明式调度器（systemd timer） | idleleo schedule install|status|run|remove | FULL_BETTER | P2 | 本轮通过（增强）；环境限制项见 13 |
| GO08 | Go bridge prepare/audit/activate/deactivate 与回滚 | idleleo bridge prepare|audit|activate|deactivate|status | FULL_BETTER | P2 | bridge 单测通过（ACME 交接路径修正）；真实 Bash→Go 迁移未端到端（UNVERIFIED 范围见 08） |
| GO09 | 机器可读 JSON 输出与统一退出码 | 各命令 --json | FULL_BETTER | P3 | 本轮通过（增强）；环境限制项见 13 |
| GO10 | doctor / ops summary / status 诊断聚合 | idleleo doctor|ops summary|status | FULL_BETTER | P3 | 本轮通过（增强）；环境限制项见 13 |
| GO11 | 备份清单 SHA256/篡改检测与恢复事务 | idleleo backup create|verify|restore|recover | FULL_BETTER | P2 | 单测通过：acme/schedule 纳入备份、EXDEV 恢复回退；场景 verify 篡改拒绝/恢复 dry-run 通过 |
| GO12 | 容器根目录/沙箱安全模式（--root marker/--container） | idleleo --root ... --container | FULL_BETTER | P3 | 本轮通过（增强）；环境限制项见 13 |

## 3. 未解决 P1 清单（自动列出）

> P1 未解决（修复提交=-）不得计入“可发布”；最终裁决见 `14-RELEASE-READINESS.md`。

共 **1** 项（R10 为上游 PR 合并顺序阻断；原 6 项环境受限 P1 已原生实测通过，见 13 §9/§10）：

| 编号 | 功能 | 结果 | 严重级别 | 差异/影响 | 证据 |
|---|---|---|---|---|---|
| R10 | 仓库契约产物 | PARTIAL | P1 | Go 候选 pin cb84023a/HOST_CONTRACT 仍为旧版；main Sync Rill Canonical 失败待 #202；#200 RillML 1.10 未吸收 | evidence/rill-contract.txt；evidence/baseline.json |

## 4. 本轮已修复并复测的 P1 条目（修复提交 41db2b30b）

共 **38** 项；每项均有对应回归测试/夹具或环境阻断记录（UNVERIFIED 6 项不在本表）。

| 编号 | 功能 | 结果 | 修复提交 | 复测结果 | 证据 |
|---|---|---|---|---|---|
| M03 | 安装向导二级菜单 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：首启安装类型 1 Reality/2 传输/3 中转/4 Go 均衡主节点；TestMenuInstallTypeOrderingAndCertificateModes 验证编号/路由；UX 216 例 0 溢出 | evidence/ux-full.json；evidence/go-test.txt |
| M04 | Reality 部署三级菜单 5 方案 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：Reality 三级菜单 5 方案（Reality+Nginx/标准/传输/传输+Nginx/负载均衡）；TestMenuProtocolAndRealitySchemesCoverAllOptions 覆盖映射 | evidence/go-test.txt |
| M06 | 传输安装三级菜单 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：传输菜单 1 Nginx+TLS / 2 ONLY（确认+监听）；TLS 证书支持自动签发(--standalone)/已有路径/延后；TestMenuInstallTypeOrderingAndCertificateModes 通过；真实公网 ACME 仍见 13 | evidence/go-test.txt |
| M07 | 传输协议四级菜单 5 组合 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：菜单可选 ws/gRPC/xHTTP/ws+xHTTP/ws+gRPC+xHTTP；单测遍历 5 选项；F02 173 passed/0 failed | evidence/fixture-F02.out；evidence/go-test.txt |
| M10 | 连接配置变更三级菜单 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：连接配置菜单新增 UUIDv5 映射字段（留空自动生成、≤30 校验），映射到 xray config edit --uuid5 并更新 identity sidecar；TestMenuConfigEditOffersUUID5Mapping/TestConfigEditUUID5DerivesAndValidates/TestEditConfigUUID5UpdatesIdentitySidecarAndMovesBinding | evidence/go-test.txt |
| M14 | 更新向导菜单 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：更新菜单新增 update-script / schedule-auto-update 路由与 actionState；--script 走 Go manager 签名自更新；menu_test 路由通过 | evidence/go-test.txt |
| M15 | Xray 流量统计子菜单 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：菜单与 CLI 提供 stats enable/disable/repair-listen/reset 与实时采样；TestStatsEnableDisableAndRepairCLI/TestStatsEnableRepairDisable 验证写入/移除 stats/api/policy 与 api.listen 修复 | evidence/go-test.txt |
| M17 | 备份恢复与卸载菜单 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：backup restore 非 dry-run 强制 --yes（CLI rc=2 提示、菜单自动带 --yes），破坏性操作二次确认；backup 与 CLI 回归通过 | evidence/fixture-F02.out；evidence/go-test.txt |
| M18 | Rill 菜单与未安装回退菜单 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：Rill 菜单未安装显示安装提示，已安装提供安装/升级/校验/诊断/时间线/模式/两阶段卸载/RillML 子流程；6 语言文案齐全（1639×6 0 缺失） | evidence/i18n-audit.json；evidence/go-test.txt |
| C02 | -1/--install-tls | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：translateLegacyArgs 将 -1/--install-tls 映射为 xray install --mode tls；TestLegacyFlagAliasesTranslate 通过 | evidence/go-test.txt |
| C03 | -2/--install-reality | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：-2/--install-reality 映射为 xray install --mode reality；TestLegacyFlagAliasesTranslate 通过 | evidence/go-test.txt |
| C04 | -3/--install-none | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：-3/--install-none 映射为 xray install --mode none；TestLegacyFlagAliasesTranslate 通过 | evidence/go-test.txt |
| C05 | --install-relay | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：--install-relay 映射为 xray relay；TestLegacyFlagAliasesTranslate 通过 | evidence/go-test.txt |
| C10 | -au/--auto-update | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：schedule auto-update 聚合 Go manager + Xray + Nginx 组件更新并记录降级；独立安装接管旧 auto_update/ssl_update 等 cron；TestInstallTakesOverLegacyCronByDefaultAndBridgeCanPreserveIt/TestAutoUpdateJobReportsExplicitDegradationWithoutChannels 通过 | evidence/go-test.txt |
| C13 | -cu/--cert-update | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：安装保留自定义证书自动 MarkUserManaged；renew/schedule 拒绝覆盖 .user-managed；TestIssueRefusesUnmarkedExistingAndUserManaged/TestMarkKeptCertificateCreatesUserManagedMarker 通过 | evidence/go-test.txt |
| C14 | -cau/--cert-auto-update | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：xray cert auto-update 校验/补全 cert-renew 调度并报告 30 天窗口(720h0m0s)，清理旧 ssl_update cron；TestCertAutoUpdateInstallsThirtyDayScheduleAndCleansLegacyCron 通过 | evidence/go-test.txt |
| C19 | 配置变更快捷参数 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：新增 xray config edit --uuid5 与菜单入口，映射 -uu/--uuid-reset、-u/--update、-xa/-xe/--access-log/--error-log、-c、-f、fail2ban、--restore 等旧参数；TestLegacyFlagAliasesTranslate/TestConfigEditUUID5DerivesAndValidates 通过 | evidence/go-test.txt |
| I07 | transport_nginx_tls 方案 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：TLS+Nginx 菜单可选 5 种传输并支持自动签发/已有证书/延后；TestMenuProtocolAndRealitySchemesCoverAllOptions/TestMenuInstallTypeOrderingAndCertificateModes 通过；真实 nginx/公网 ACME 仍见 13 | evidence/go-test.txt |
| I13 | 端口与路径默认规则 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：WS 路径 /<4-15hex>/、xHTTP 双路径、gRPC serviceName 随机；TestGenerateRandomDefaultPaths 通过；F02 173/0、F03 160/0 | evidence/fixture-F02.out；evidence/fixture-F03.out；evidence/go-test.txt |
| U02 | 添加用户 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：添加用户生成 UUIDv5 映射、Reality 自动 shortId(16hex)+spiderX 与 vision flow 并写 identity sidecar；F06 135/0、F07 95/0 | evidence/fixture-F06.out；evidence/fixture-F07.out |
| U03 | 删除用户 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：删除用户清理关联 shortId 与 sidecar 绑定；TestRemoveUserRemovesBoundShortID 与 F07 95/0 通过 | evidence/fixture-F07.out；evidence/go-test.txt |
| U05 | UUIDv5 映射（安装时） | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：安装/生成默认随机映射串派生 RFC4122 UUIDv5，支持自定义 ≤30；F06 夹具改为真实断言并 135 passed/0 failed；TestUUIDv5DefaultMatchesRFC4122Vector 通过 | evidence/fixture-F06.out；evidence/go-test.txt |
| U07 | UUID 重置 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：user uuid/config edit --uuid5 重置并更新 sidecar；多用户按 Bash 语义（任一 inbound >1 client）拒绝；F06 135/0 通过 | evidence/fixture-F06.out；evidence/go-test.txt |
| U11 | Reality shortId（含每用户独立） | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：自动 shortId 16hex，每用户独立生成/记录/删除联动；F07 95/0、TestNewShortIDIs16Hex、TestRemoveUserRemovesBoundShortID | evidence/fixture-F07.out；evidence/go-test.txt |
| U12 | Reality spiderX（含每用户独立） | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：每用户独立 spiderX 持久化到 identity sidecar 且 share 按用户绑定；F07 95/0、TestIdentityRoundTripIsPrivateAndImportsLegacy | evidence/fixture-F07.out；evidence/go-test.txt |
| T01 | 已有自定义证书保留/删除 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：安装保留已有自定义证书并自动写 .user-managed；Issue/Renew 拒绝覆盖；TestMarkKeptCertificateCreatesUserManagedMarker/TestIssueRefusesUnmarkedExistingAndUserManaged 通过 | evidence/go-test.txt |
| T03 | legacy acme.sh 回退 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：--legacy-acme-sh/IDLELEO_ACME_LEGACY 缺失时下载引导(get.acme.sh，可用 IDLELEO_ACME_SH_BOOTSTRAP_URL 覆盖)并执行 issue/install-cert，成功后 AdoptManaged；TestLegacyACMEShFallbackAdoptsManagedOwnershipAndProtectsCustomPair 通过；真实公网 CA 仍见 13 | evidence/go-test.txt |
| T08 | 手动续期证书 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：renew/auto-update 拒绝覆盖 .user-managed 或无所有权标记的既有证书；acme/deploy/cli 回归通过 | evidence/go-test.txt |
| T11 | 证书所有权标记 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：生产流程写 .managed-by-idleleo/.user-managed 标记；Issue/AdoptManaged/MarkUserManaged 单测通过 | evidence/go-test.txt |
| G05 | Xray 流量统计开关 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：stats enable/disable/repair-listen/reset 写入/移除 stats/api/policy 并强制 api.listen=127.0.0.1:10085，事务+回滚；TestStatsEnableRepairDisable 通过 | evidence/go-test.txt |
| G06 | stats API api.listen 自动修复 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：stats repair-listen 检测缺失 api.listen 并补 127.0.0.1:10085 后重载，CLI/菜单提供入口；TestStatsEnableDisableAndRepairCLI/TestStatsEnableRepairDisable 通过 | evidence/go-test.txt |
| G12 | 备份托管文件 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：备份范围扩为 etc/idleleo/{conf,cert,v1,info,alerts,acme,schedule,scripts}、usr/local/nginx、xray/idleleo 二进制、systemd 单元、root crontab、$HOME/.acme.sh 与白名单 usr/local/share/xray symlink；TestBackupScopeCoversHostAssetsAndRestoreHardens 通过 | evidence/go-test.txt |
| G13 | 恢复托管文件 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：restore 强制 --yes，权限下限加固、白名单 symlink 校验、旧清单文件清理纳入事务回滚；TestBackupScopeCoversHostAssetsAndRestoreHardens/TestVerifyRejectsDisallowedSymlink 通过 | evidence/go-test.txt |
| W03 | 每日自动更新 cron | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：自动更新任务聚合 Go+Xray+Nginx，支持组件独立 manifest URL 与失败降级记录；旧 cron 默认接管、bridge 显式保留；schedule/componentupdate 回归通过 | evidence/go-test.txt |
| W10 | Rill 安装/修复 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：Rill 安装/升级读取本地 canonical pin/kit，校验 bundle+native helper SHA256，剥离 RILL_*/IDLELEO_RILL_*/DESTDIR 环境覆盖；TestInstallVerifiesPinAndSanitizesEnv/TestInstallRejectsTamperedBundleAndHelperAndConflictingSHA 通过 | evidence/go-test.txt |
| W11 | Rill 两阶段卸载 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：两阶段卸载 prepare(intent+observe-only 冻结)→commit(卸载+purge)/abort 保留诊断；TestUninstallTwoPhaseAndPurge/TestPrepareUninstallFailsClosedOnCorruptConfig 通过 | evidence/go-test.txt |
| W12 | RillML 管理子菜单 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：RillML 子菜单与 CLI 状态/安装/升级/重装/回滚委托已安装二进制；TestRillMLDelegatesToInstalledBinary 通过 | evidence/go-test.txt |
| W15 | Rill 信任 pin/原生 helper 合约 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：pin 校验 bundle/native helper SHA、拒绝冲突 --bundle-sha256、环境隔离；已同步 PR #202 canonical 1.0.1 的 pin/bundle/helper；#200 RillML 1.10 合并顺序仍见 R10 | evidence/go-test.txt |

## 5. 统计生成方式（可复算）

- 数据源：`04-FEATURE-PARITY-MATRIX.csv`（18 列；171 Bash + 12 Go-only = 183 行）。
- 运行 `python3 recompute_stats.py` 读取 CSV，按 `结果` / `严重级别` / `修复提交` / `Go独有` 分组计数并断言与 `05-FEATURE-PARITY-STATS.json` 完全一致。
- 原始 Bash 171 项清单与 Go 对照映射在脚本中 `assert`：无重复编号、Bash 171 项全覆盖、Go-only 12 项单列。

## 6. 未验证项补齐轮（2026-12-20，本地实测 + GitHub Actions）

> 统计由 `recompute_stats.py` 从 `04-FEATURE-PARITY-MATRIX.csv` 重算并校验（`MATCHES 05-FEATURE-PARITY-STATS.json`）。
> 原 50 项 UNVERIFIED 中：**43 项实测通过/部分通过**（41 FULL_EQUIVALENT + 2 PARTIAL：C08/C23），**7 项仍 UNVERIFIED**（T02/W02/W08/W09/W13/W14/W16）。
> 本地 30 行实测日志：`evidence/local-unverified-verification.log`（32 PASS / 0 FAIL，含 SETUP）；CI 证据：`evidence/ci-audit-verify-runs.txt`；定向单测：`evidence/audit-go-test.txt`；二进制 SHA256 `1f2792dc095212613ab14e7ec43191d57d787fc0d10b2fa290cd414c9f7cd6dd`。

| 类别 | Workflow / 脚本 | Run ID | 结论 | 覆盖矩阵行 |
|---|---|---|---|---|
| systemd 矩阵 | audit-verify-systemd.yml（debian-12/ubuntu-24.04/centos-stream-9 systemd PID1 容器） | 50645574809 | success（3/3 jobs） | N03 T13 G11 T09 T14 W17 |
| netfilter/fail2ban | audit-verify-network.yml（真实 nft/iptables + fail2ban 自动封禁/解封） | 50645574799 | success（2/2 jobs） | S01 S02 S03 S05 S06 S09 S10 S12 |
| BBR | audit-verify-bbr.yml（runner 内核 sysctl BBR/fq 持久化/回滚） | 50645574823 | success | S16 |
| 双机中转 | audit-verify-relay.yml（双 systemd 容器 origin/relay 转发、主备切换、异常节点、重启恢复） | 50645574829 | success | I09 W06 |
| arm64 | audit-verify-arm64.yml（qemu-aarch64-static 用户态 + qemu-system-aarch64 TCG Debian 12 cloud image 整机模拟） | 50645574802 | success（user + full-vm） | arm64 二进制/配置生成/服务/探针（模拟环境，非实机） |
| Docker | audit-verify-docker.yml（真实 build、entrypoint 生命周期、compose up/down） | 50645574793 | success | R01 R02 R03 |

> 详细断言、镜像固定版本/digest、失败迭代记录与阻断原因见 `evidence/ci-audit-verify-runs.txt` 与 `13-REMAINING-LIMITATIONS.md` §10。

| 编号 | 功能 | Verification（验证方式） | Evidence（证据引用） | Result（结果） | 复测说明 |
|---|---|---|---|---|---|
| C07 | -5/--add-upstream | 本地隔离根实测（真实 nginx -t） | evidence/local-unverified-verification.log（PASS C07） | FULL_EQUIVALENT | 实测通过：xray balance add/remove/list 写入真实 upstream fragment，配置与 metadata 更新，nginx -t 通过 |
| C08 | -6/--add-servernames | 本地隔离根实测（真实 nginx -t） | evidence/local-unverified-verification.log（PASS C08） | PARTIAL | 实测部分通过：xray config edit --server-names 更新运行时配置与 .serverNames fragment，nginx -t/xray -test 通过；仍无独立文件管理器（同 N12），多名称仅首个 fragment 的清理限制未消除 |
| C09 | -sg/--sni-guard | 本地隔离根实测（真实 nginx -t） | evidence/local-unverified-verification.log（PASS C09） | FULL_EQUIVALENT | 实测通过：xray guard show/reject/isolate 重写 stream fragment 与 deny 9404/9403，nginx -t 通过 |
| C11 | -c/--clean-logs | 本地隔离根实测（真实日志文件） | evidence/local-unverified-verification.log（PASS C11） | FULL_EQUIVALENT | 实测通过：xray logs clean --yes 截断真实 xray/nginx 日志，缺少 --yes 被拒绝 |
| C12 | -cs/--cert-status | 本地隔离根实测 | evidence/local-unverified-verification.log（PASS C12） | FULL_EQUIVALENT | 实测通过：cert clear --yes 删除部署证书并保留 root/.acme.sh 与托管标记 |
| C18 | -n/-x 更新组件 | 本地隔离根实测（真实 Ed25519 测试信任锚 + 本地 HTTP 资产） | evidence/local-unverified-verification.log（PASS C18） | FULL_EQUIVALENT | 实测通过：legacy -x 映射到 update xray，验签/下载/校验/健康检查/回滚全链路通过；生产签名通道见 W02 |
| C20 | 统计 CLI | 本地隔离根实测（真实 Xray API） | evidence/local-unverified-verification.log（PASS C20） | FULL_EQUIVALENT | 实测通过：stats query/reset 与 --watch 采样真实本地 Xray API，返回统计计数 |
| C21 | 信息与日志快捷参数 | 本地隔离根实测 | evidence/local-unverified-verification.log（PASS C21） | FULL_EQUIVALENT | 实测通过：xray share/show/logs show error/access/--follow/legacy -xe 均按预期输出；shareUri 为真实 vless:// |
| C23 | 卸载与脚本自更新 | 本地隔离根实测 + 回归单测 | evidence/local-unverified-verification.log（PASS C23）；evidence/audit-go-test.txt | PARTIAL | 实测部分通过：legacy --purge/--uninstall 翻译与卸载、--purge 清除配置通过；-u/--update 自更新仍依赖签名发布通道（W02） |
| I09 | 中转节点模式 | 本地隔离根实测 + GitHub Actions 双容器 systemd 中转 | evidence/local-unverified-verification.log（PASS I09）；evidence/ci-audit-verify-runs.txt#relay（run 50645574829） | FULL_EQUIVALENT | 实测通过：本地 nginx stream 真实转发；CI 双容器验证主备端点转发、config edit 切换主备、异常节点 curl 失败+doctor rc=1 提示、docker restart 后 systemd 自动恢复（run 50645574829） |
| U08 | 端口重置 | 本地隔离根实测（真实 nginx -t） | evidence/local-unverified-verification.log（PASS U08） | FULL_EQUIVALENT | 实测通过：xray config edit --port/--public-port 更新 nginx listen 与 metadata，nginxVerified=true |
| U10 | TLS 版本变更 | 本地隔离根实测（真实 nginx -t） | evidence/local-unverified-verification.log（PASS U10） | FULL_EQUIVALENT | 实测通过：xray tls --version 1.2+/1.3 正确修改 ssl_protocols 并 nginx -t 通过，非法值拒绝 |
| P03 | 主监听端口与内部端口变更 | 本地隔离根实测（真实 xray -test） | evidence/local-unverified-verification.log（PASS P03） | FULL_EQUIVALENT | 实测通过：change set-inbound-port COMMITTED 并更新监听端口，config edit --listen 后 xray -test 通过 |
| N02 | Nginx 更新与三层回滚 | 本地隔离根实测（真实 Ed25519 测试信任锚 + 本地 HTTP 资产） | evidence/local-unverified-verification.log（PASS N02） | FULL_EQUIVALENT | 实测通过：legacy -n 映射 update nginx，验签/下载、版本不匹配回滚且配置保留；生产签名通道见 W02 |
| N03 | Nginx systemd 与权限加固 | GitHub Actions systemd 矩阵（debian/ubuntu/centos systemd PID1 容器） | evidence/ci-audit-verify-runs.txt#systemd（run 50645574809） | FULL_EQUIVALENT | 实测通过：真实 systemd PID1 容器安装 managed nginx/xray，service enabled+active、ExecStartPre nginx -t、端口监听、restart 后自动恢复；3/3 matrix job success（run 50645574809） |
| N09 | SNI Guard 端口冲突检查 | 本地隔离根实测 | evidence/local-unverified-verification.log（PASS N09） | FULL_EQUIVALENT | 实测通过：config edit 使用保留端口 9403 被拒绝且 metadata 不变 |
| T02 | 原生 ACME 签发（lego） | 源码+单测（无法进行真实公网 ACME） | evidence/audit-go-test.txt；evidence/ci-audit-verify-runs.txt#blocked | UNVERIFIED | 仍 UNVERIFIED：需要公网域名指向与公共 CA（Let's Encrypt 等）挑战环境；本地与 GitHub runner 均无可用公网域名/CA 通道，未伪造签发结果（见 13） |
| T07 | 证书状态 | 本地隔离根实测 + 真实 openssl 证书 | evidence/local-unverified-verification.log（PASS T07） | FULL_EQUIVALENT | 实测通过：xray cert status 输出 notAfter/remainingDays，legacy -cs 映射一致 |
| T09 | 自动续期调度管理 | 本地隔离根实测 + GitHub Actions systemd 矩阵 | evidence/local-unverified-verification.log（PASS T09）；evidence/ci-audit-verify-runs.txt#systemd（run 50645574809） | FULL_EQUIVALENT | 实测通过：schedule install 写入 jobs.json 与 systemd service/timer 并可重启；CI idleleo-schedule.timer enabled+active（run 50645574809） |
| T12 | 清除证书文件 | 本地隔离根实测 | evidence/local-unverified-verification.log（PASS T12） | FULL_EQUIVALENT | 实测通过：cert clear --dry-run --include-plan-sha256 非破坏并输出计划摘要 |
| T13 | 证书权限分层加固 | 本地隔离根实测 + GitHub Actions systemd 矩阵 | evidence/local-unverified-verification.log（PASS T13）；evidence/ci-audit-verify-runs.txt#systemd（run 50645574809） | FULL_EQUIVALENT | 实测通过：conf/cert 目录 0750、文件 0640；CI 真实 root 下 owner/group 为 root:idleleo-nginx 与 idleleo-nginx:idleleo-nginx 全部通过（run 50645574809） |
| T14 | ssl_update.sh 定时续期 | 本地隔离根实测 + GitHub Actions systemd 矩阵 | evidence/local-unverified-verification.log（PASS T14）；evidence/ci-audit-verify-runs.txt#systemd（run 50645574809） | FULL_EQUIVALENT | 实测通过：cert-renew 任务读取已部署证书并返回 ok，CI timer 生效；真实公网 CA 签发/续期仍受 T02 限制（见 13） |
| S01 | 防火墙基线同步(iptables) | GitHub Actions runner 真实 nftables/iptables | evidence/ci-audit-verify-runs.txt#firewall（run 50645574799） | FULL_EQUIVALENT | 实测通过：root 下 nft drop 规则真实阻断 netns 客户端、清理后恢复；net firewall apply/revert 与 iptables/ip6tables 基线一致（run 50645574799） |
| S02 | 托管端口协调 | GitHub Actions runner 真实 nftables/iptables | evidence/ci-audit-verify-runs.txt#firewall（run 50645574799） | FULL_EQUIVALENT | 实测通过：apply --tcp 18080 后 reconcile 18080→18443、status checks=present，revert 后 persisted=true 且 tcp=[]（run 50645574799） |
| S03 | IPv6 防火墙族 | GitHub Actions runner 真实 nftables/iptables | evidence/ci-audit-verify-runs.txt#firewall（run 50645574799） | FULL_EQUIVALENT | 实测通过：dual family 同时写入 ipv4/ipv6 规则，切回 ipv4 清除 ip6 规则，revert 与基线一致（run 50645574799） |
| S05 | Nginx fail2ban jail 集 | GitHub Actions runner 真实 fail2ban 服务 | evidence/ci-audit-verify-runs.txt#fail2ban（run 50645574799） | FULL_EQUIVALENT | 实测通过：fail2ban install 写入 nginx-no-host/badbots/botsearch/tls-error jail、filter、manifest，fail2ban-client -t 与服务 active 通过（run 50645574799） |
| S06 | 渐进封禁策略 | GitHub Actions runner 真实 fail2ban 服务 | evidence/ci-audit-verify-runs.txt#fail2ban（run 50645574799） | FULL_EQUIVALENT | 实测通过：增量 local 配置写入并通过 fail2ban-client get 验证 bantime 生效（run 50645574799） |
| S09 | 查看封禁与快速解封 | GitHub Actions runner 真实 fail2ban 拦截 | evidence/ci-audit-verify-runs.txt#fail2ban（run 50645574799） | FULL_EQUIVALENT | 实测通过：netns 客户端 IP 触发 nginx-no-host 自动 ban，f2b 链生效，198.51.100.88 被封而 .89 与宿主不受影响；fail2ban banned/unban 可解除（run 50645574799） |
| S10 | Fail2ban 信任 IP 增删 | GitHub Actions runner 真实 fail2ban 服务 | evidence/ci-audit-verify-runs.txt#fail2ban（run 50645574799） | FULL_EQUIVALENT | 实测通过：trust add/del 写入 zzz-idleleo-trust.local 且 live ignoreip 同步增减（run 50645574799） |
| S12 | Fail2ban 服务控制/状态/卸载 | GitHub Actions runner 真实 fail2ban 服务 | evidence/ci-audit-verify-runs.txt#fail2ban（run 50645574799） | FULL_EQUIVALENT | 实测通过：fail2ban status 显示受管 jail，uninstall 清理 manifest/配置后服务仍 active（run 50645574799） |
| S16 | TCP 加速 | GitHub Actions runner 真实内核 sysctl/BBR | evidence/ci-audit-verify-runs.txt#bbr（run 50644614616） | FULL_EQUIVALENT | 实测通过：真实内核 tcp status/plan/apply --confirm 切到 bbr+fq，无 --confirm 拒绝；sysctl -p 重放后保持；rollback 恢复 cubic/fq_codel 并删托管文件，二次 rollback 幂等（run 50644614616） |
| S17 | 服务器测速 | 本地隔离根实测（本地 HTTP 测速源） | evidence/local-unverified-verification.log（PASS S17） | FULL_EQUIVALENT | 实测通过：对本地真实 HTTP 源测速，bytes=65536*2、samplesMbps/downMbps 字段正确 |
| G03 | 刷新 GeoData 菜单 | 本地隔离根实测（下载真实 GeoSite/GeoIP 数据） | evidence/local-unverified-verification.log（PASS G03） | FULL_EQUIVALENT | 实测通过：从官方 release 下载真实 geosite/geoip 并核对 sha256sums，schedule run geodata-refresh 安装后文件字节一致且 xray -test 通过 |
| G07 | 统计助手脚本与 CLI | 本地隔离根实测 + 真实 Xray API | evidence/local-unverified-verification.log（PASS G07） | FULL_EQUIVALENT | 实测通过：stats enable/disable/repair-listen 写入/移除 api/stats/policy 并可实时查询 |
| G09 | 实时访问/错误日志 | 本地隔离根实测 | evidence/local-unverified-verification.log（PASS G09） | FULL_EQUIVALENT | 实测通过：logs show --kind error/access 读取真实日志，legacy -xe 映射 follow |
| G11 | 清理日志与 logrotate | 本地隔离根实测 + GitHub Actions systemd 矩阵 | evidence/local-unverified-verification.log（PASS G11）；evidence/ci-audit-verify-runs.txt#systemd（run 50645574809） | FULL_EQUIVALENT | 实测通过：logrotate enable/disable 写删配置与 dropin，真实 logrotate -d 通过；CI systemd 容器 logrotate.timer 启用且强制 rotate 成功（run 50645574809） |
| G15 | 卸载 Xray/Nginx 细节 | 本地隔离根实测 | evidence/local-unverified-verification.log（PASS G15） | FULL_EQUIVALENT | 实测通过：uninstall 默认保留配置并移除二进制/单元/metadata；--purge 同时移除配置 |
| W02 | 远端元数据信任 | 源码+单测（本地以测试信任锚覆盖协议路径） | evidence/audit-go-test.txt；evidence/local-unverified-verification.log（测试锚覆盖 W04/C18/N02/W06）；evidence/ci-audit-verify-runs.txt#blocked | UNVERIFIED | 仍 UNVERIFIED：生产 release manifest 的 Ed25519 签名私钥与真实发布资产不存在；本地/CI 以测试信任锚验证了验签、回滚及生产锚拒签，但生产签名发布通道本身不可验证（见 13） |
| W04 | Xray 更新与回滚 | 本地隔离根实测（真实 Ed25519 测试信任锚 + 本地 HTTP 资产） | evidence/local-unverified-verification.log（PASS W04） | FULL_EQUIVALENT | 实测通过：Ed25519 签名 manifest 验签、下载、sha256 校验、reinstall/update、健康失败回滚；生产锚拒绝外部签名；生产信任锚/签名通道本身仍见 W02 |
| W06 | Nginx/中转更新 | 本地隔离根实测（真实 Ed25519 测试信任锚）+ GitHub Actions 双容器中转 | evidence/local-unverified-verification.log（PASS W06）；evidence/ci-audit-verify-runs.txt#relay（run 50645574829） | FULL_EQUIVALENT | 实测通过：relay nginx 更新保留 relay-stream.conf 且 nginx -t 通过；CI 中转容器 systemd 重启后恢复（run 50645574829） |
| W05 | Xray 安装/版本收敛 | 本地隔离根实测（真实二次安装/更新） | evidence/local-unverified-verification.log（PASS W05） | FULL_EQUIVALENT | 实测通过：metadata 记录 engineVersion/runtimeSha256，重装后 runtimeSha 一致且保留 config（preservedConfig） |
| W08 | Rill 工作模式切换 | 源码+单测（假 manager） | evidence/audit-go-test.txt；evidence/ci-audit-verify-runs.txt#blocked | UNVERIFIED | 仍 UNVERIFIED：缺真实 Rill runtime/manager 二进制与可运行 bundle，仅有假 manager 单测，无法验证真实模式切换（见 13） |
| W09 | Rill 校验与诊断 | 源码+单测（假 manager） | evidence/audit-go-test.txt；evidence/ci-audit-verify-runs.txt#blocked | UNVERIFIED | 仍 UNVERIFIED：缺真实 Rill runtime/bundle，无法执行真实 verify/diagnose（见 13） |
| W13 | Rill 路由辅助/自治 | 源码+单测（假 manager） | evidence/audit-go-test.txt；evidence/ci-audit-verify-runs.txt#blocked | UNVERIFIED | 仍 UNVERIFIED：缺真实 Rill runtime，路由阶段/自治状态无法真实驱动（见 13） |
| W14 | Rill 原生运行时 systemd 资产 | 源码+单测（资产校验/解包） | evidence/audit-go-test.txt；evidence/ci-audit-verify-runs.txt#blocked | UNVERIFIED | 仍 UNVERIFIED：缺 canonical Rill bundle/native helper 与真实 systemd 安装环境（runner 无 Rill kit/签名发布资产），未验证真实 bundle 安装（见 13） |
| W16 | Rill 主机生命周期钩子 | 源码+单测（钩子接口） | evidence/audit-go-test.txt；evidence/ci-audit-verify-runs.txt#blocked | UNVERIFIED | 仍 UNVERIFIED：需要真实 Rill 主机运行态集成才能验证 bridge reconfigure/observe 生命周期钩子（见 13） |
| W17 | Go 调度器安装 | 本地隔离根实测（install.sh 参数链 + 真实 CLI）+ GitHub Actions systemd 矩阵 | evidence/local-unverified-verification.log（PASS W17）；evidence/ci-audit-verify-runs.txt#systemd（run 50645574809） | FULL_EQUIVALENT | 实测通过：install.sh ensure_go_schedule_installed 传入相对路径与正确 flags，生成 jobs/units/alert；CI timer enabled+active（run 50645574809） |
| R01 | Docker 镜像构建 | GitHub Actions runner 真实 docker build + 镜像内验证 | evidence/ci-audit-verify-runs.txt#docker（run 50645574793） | FULL_EQUIVALENT | 实测通过：docker build 成功；镜像 entrypoint/cmd/healthcheck/ports、idleleo/xray/nginx 版本、build_versions、符号链接与状态目录（含修复后 /usr/local/share/xray 与 geo 数据）全部断言通过（run 50645574793） |
| R02 | Docker entrypoint 模式 | GitHub Actions runner 真实 Docker 容器生命周期 | evidence/ci-audit-verify-runs.txt#docker（run 50645574793） | FULL_EQUIVALENT | 实测通过：entrypoint idleleo/start/exec 模式；container status/up/down、写入门禁拒绝、幂等、watchdog 自动重启被杀 xray、SIGTERM 清理退出全部通过（run 50645574793） |
| R03 | Docker Compose | GitHub Actions runner 真实 docker compose up/down | evidence/ci-audit-verify-runs.txt#docker（run 50645574793） | FULL_EQUIVALENT | 实测通过：compose config 断言 host 网络/NET_ADMIN/TZ/11 个状态卷/2CPU 512M/logging；真实 up 容器 healthy、inspect 字段一致、down -v 清理含卷（run 50645574793） |
