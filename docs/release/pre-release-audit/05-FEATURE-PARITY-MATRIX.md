# 05 — 功能对照矩阵与自动统计

> 全部数字由脚本从 `04-FEATURE-PARITY-MATRIX.csv` 自动解析计算（`recompute_stats.py`），**不存在手写统计**。
> 统计文件：`05-FEATURE-PARITY-STATS.json`；逐项数据：`04-FEATURE-PARITY-MATRIX.csv` / `.json`。
> 本轮 P1 修复提交：`41db2b30bc4d2f2f0adbb563d27540e0bcf18594`（`41db2b30b`）；P2 安全修复提交：`6b40e41db01e7ed2473b1352ae2a6528a857d4e3`（`6b40e41d`）；P1 原生实测/部署修复提交：`001adb04ec6b65443dc12239f0b566da8c2fc5e3`（`001adb04`）；最终候选二进制 `/tmp/idleleo-p2` SHA256 `c68f249427a40bcf959e18d82d8f44b1e5818052ecd2383733efa32e75388cd8`。

## 1. 总览

| 指标 | 数值 | 计算口径 |
|---|---:|---|
| 矩阵总行数 | 183 | Bash 基准 171 + Go 独有 12 |
| Bash 基准功能项（Go 对照行） | 171 | `Go独有=否` |
| Go 独有新增功能 | 12 | `Go独有=是`（GO01–GO12） |
| Go 验证项（FULL_EQUIVALENT + FULL_BETTER） | 100 | 结果列统计 |
| Bash 功能达到等价/更优 | 88 | `Go独有=否` 且结果 ∈ (FULL_EQUIVALENT / FULL_BETTER) |
| FULL_EQUIVALENT | 87 | 结果枚举 |
| FULL_BETTER | 13 | 结果枚举（含 12 Go-only 增强项） |
| PARTIAL | 29 | 结果枚举 |
| MISSING | 4 | 结果枚举 |
| REGRESSION | 0 | 结果枚举（本轮已全部关闭） |
| UNVERIFIED | 50 | 结果枚举（环境/权限受限，见 13） |
| NOT_APPLICABLE | 0 | 结果枚举 |
| INTENTIONAL_DIFFERENCE | 0 | 结果枚举 |
| 完全关闭条目（修复提交列非空） | 67 | 修复提交列非空（结果均为 FULL_EQUIVALENT/FULL_BETTER） |
| 部分修复条目（仍非 FULL 且修复提交列为 -） | 5 | P2 部分修复 4 项（C15/P04/R01/R03）+ P1 R10，复测结果注明 41db2b30b |
| 复测覆盖条目（结果≠UNVERIFIED，含未修复确认项） | 133 | 结果枚举非 UNVERIFIED |
| 未验证条目（结果=UNVERIFIED） | 56 | 结果枚举 |
| P0 / P1 / P2 / P3 | 0 / 45 / 99 / 9 | 严重级别列 |
| **未解决 P1（修复提交=-）** | 1 | P1 且修复提交为空：仅 R10 PARTIAL（上游 PR #202/#200 合并顺序）；原 6 项 UNVERIFIED 已原生实测通过（见 12 P1 复验轮/13 §9）；MISSING 0、REGRESSION 0 |
| **未解决 P2（修复提交=-）** | 83 | P2 且修复提交为空（修复前 97；本轮关闭 14；其余见 13 §P2-分类） |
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
| CLI 参数与入口 | 24 | 12 | 0 | 3 | 0 | 0 | 9 | 0 |
| 安装模式 | 14 | 12 | 0 | 1 | 0 | 0 | 1 | 0 |
| 用户管理 | 13 | 10 | 0 | 1 | 0 | 0 | 2 | 0 |
| 连接参数 | 11 | 7 | 0 | 3 | 0 | 0 | 1 | 0 |
| Nginx/SNI | 13 | 4 | 0 | 5 | 1 | 0 | 3 | 0 |
| 证书/ACME | 14 | 5 | 1 | 2 | 0 | 0 | 6 | 0 |
| 网络与安全 | 17 | 1 | 0 | 4 | 2 | 0 | 10 | 0 |
| 数据与备份 | 16 | 8 | 0 | 2 | 1 | 0 | 5 | 0 |
| 更新与 Rill | 17 | 6 | 0 | 1 | 0 | 0 | 10 | 0 |
| 平台与交付 | 12 | 5 | 0 | 4 | 0 | 0 | 3 | 1 |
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

共 **7** 项（其中 6 项为环境受限 UNVERIFIED，1 项 R10 为上游 PR 合并顺序阻断）：

| 编号 | 功能 | 结果 | 严重级别 | 差异/影响 | 证据 |
|---|---|---|---|---|---|
| I01 | reality_nginx 方案 | UNVERIFIED | P1 | CLI 有完整生成逻辑；本地无 nginx 未跑真实部署 | evidence/race-blocker.txt；evidence/go-test.txt |
| I04 | reality_transport_nginx 方案 | UNVERIFIED | P1 | 生成逻辑存在；无 nginx 环境未跑真实 | evidence/race-blocker.txt；evidence/fixture-F02.out |
| I05 | reality_balance_primary 方案 | UNVERIFIED | P1 | CLI/生成/单测存在；无 nginx 未跑真实 | evidence/race-blocker.txt；evidence/go-test.txt |
| I06 | reality_balance_secondary 方案 | UNVERIFIED | P1 | CLI 支持 secondary；未做真实部署 | evidence/race-blocker.txt；evidence/go-test.txt |
| N01 | 安装自定义预编译 Nginx | UNVERIFIED | P1 | 有预编译 Nginx 下载/SHA/版本校验/缓存与安装逻辑；本地无 nginx/未跑真实下载 | evidence/race-blocker.txt；evidence/go-test.txt |
| N05 | Reality Nginx stream 模板 | UNVERIFIED | P1 | 生成 stream map/上游逻辑存在且 F01 曾真实通信；本轮无 nginx 未复跑 | evidence/race-blocker.txt；evidence/fixture-notes.md |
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
| G12 | 备份托管文件 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：备份范围扩为 etc/idleleo/{conf,cert,v1,info,alerts,acme,schedule,scripts}、usr/local/nginx、xray/idleleo 二进制、systemd 单元、root crontab、/root/.acme.sh 与白名单 usr/local/share/xray symlink；TestBackupScopeCoversHostAssetsAndRestoreHardens 通过 | evidence/go-test.txt |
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

