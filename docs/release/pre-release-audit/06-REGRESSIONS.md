# 06 — 回归与功能缺口清单（Regressions）


> **2026-12-22 独立复核更新**：本文件为历史回归记录，最终口径以 `16-INDEPENDENT-REAUDIT-20261222.md` 与修正后的 `04/05` 为准。独立复核恢复 4 项 PARTIAL（T03 更新失败治理/自动 acme 降级、W03 失败记录层、N02 三层回滚、G08 分享导出完整性）与 1 项 UNVERIFIED（I09 中转卸载残留），并新增更新失败记录 L03、tested_version L04、中转后端测试 L01、多传输分享 L06、卸载交互 L11 等缺口；F02:772 与 F20:353 存在无条件 `check(True)`；历史证据不绑定当前 HEAD；F20/F25 `APPROVED_SAFE_DIVERGENCE` 缺批准/损失/缓解记录。当前统计：FULL_EQUIVALENT 162 / FULL_BETTER 13 / PARTIAL 7 / UNVERIFIED 1。

> 定义：`REGRESSION` = Go 已有实现但覆盖/行为显著劣于 Bash；`MISSING` = Bash 功能未实现；`PARTIAL` = 实现不完整/存在用户可见差异；`UNVERIFIED` = 环境受限未验证。**PARTIAL/MISSING/UNVERIFIED 不计入通过。**
> `修复提交` 列仅记录“完全关闭（结果达到 FULL_EQUIVALENT/FULL_BETTER）”的条目；仍有残余缺口的条目修复提交记为 `-`。本轮 P1 修复提交：`41db2b30b`（`audit/pre-release-20261220` 本地提交，未合 main/未推 tag/未发 Release）。
> 数字由 `04-FEATURE-PARITY-MATRIX.csv` 自动计算（与 `05-FEATURE-PARITY-STATS.json` 一致）。证据位于 `docs/release/pre-release-audit/evidence/`。

## 1. 汇总

- P0 阻断回归：**0**（未发现 P0 级回归/默认配置注入/RCE/明文密钥泄露）。
- **P1 未解决：7 项**（PARTIAL 1 / UNVERIFIED 6 / MISSING 0 / REGRESSION 0）。
- 本轮 P1 已修复并关闭：**38 / 45**；严格枚举 REGRESSION：**0**（原 G12 备份范围、W03 自动更新均已修复关闭）。
- 完全关闭矩阵条目总数：**47**（修复提交列非空）；部分修复条目：**5**（P2 4 项：M01/P04/R01/R03 + P1 R10）。
- 总矩阵：183 行（Bash 171 + Go-only 12）；FULL_EQUIVALENT 67、FULL_BETTER 13（Bash 1 + Go-only 12）、PARTIAL 42、MISSING 5、REGRESSION 0、UNVERIFIED 56。

## 2. 高优先级回归/缺口（P1，未解决）

### 2.1 上游集成阻断（PARTIAL）

- **R10 仓库契约产物**（PARTIAL/P1）：Go 候选 pin cb84023a/HOST_CONTRACT 仍为旧版；main Sync Rill Canonical 失败待 #202；#200 RillML 1.10 未吸收；复测：部分修复（41db2b30b）：已同步 PR #202 canonical 1.0.1 pin/bundle/helper/installer 与 HOST_CONTRACT（verify_rill_host_contract.py 通过，bundle/helper SHA 与 pin 一致）；#200 RillML 1.10 与 #202 修改同一资产/pin（c70f86bc vs e41f6fc），上游合并顺序未定，无法同时吸收，保持 PARTIAL（P1 未关闭）；证据：evidence/rill-contract.txt；evidence/baseline.json。

### 2.2 环境受限未验证（UNVERIFIED）

- **I01 reality_nginx 方案**（UNVERIFIED/P1）：CLI 有完整生成逻辑；本地无 nginx 未跑真实部署；复测：仍未验证（UNVERIFIED）：本机无 nginx（command -v nginx 未找到）、systemd offline，无法跑真实前置部署；阻断原因见 13 L-02/L-11；仅单测/生成逻辑通过，不记通过；证据：evidence/race-blocker.txt；evidence/go-test.txt；解除条件见 13。
- **I04 reality_transport_nginx 方案**（UNVERIFIED/P1）：生成逻辑存在；无 nginx 环境未跑真实；复测：仍未验证（UNVERIFIED）：本机无 nginx，无法验证 Reality+传输+Nginx 真实部署；阻断原因见 13 L-02/L-11；仅生成逻辑经 F02 验证，不记通过；证据：evidence/race-blocker.txt；evidence/fixture-F02.out；解除条件见 13。
- **I05 reality_balance_primary 方案**（UNVERIFIED/P1）：CLI/生成/单测存在；无 nginx 未跑真实；复测：仍未验证（UNVERIFIED）：本机无 nginx，无法验证负载均衡主节点真实部署；阻断原因见 13 L-02/L-11；仅生成/单测通过，不记通过；证据：evidence/race-blocker.txt；evidence/go-test.txt；解除条件见 13。
- **I06 reality_balance_secondary 方案**（UNVERIFIED/P1）：CLI 支持 secondary；未做真实部署；复测：仍未验证（UNVERIFIED）：本机无 nginx/双机数据面，无法验证 Reality 负载均衡后端真实部署；阻断原因见 13 L-02/L-11；仅 CLI 生成逻辑通过，不记通过；证据：evidence/race-blocker.txt；evidence/go-test.txt；解除条件见 13。
- **N01 安装自定义预编译 Nginx**（UNVERIFIED/P1）：有预编译 Nginx 下载/SHA/版本校验/缓存与安装逻辑；本地无 nginx/未跑真实下载；复测：仍未验证（UNVERIFIED）：本机无 nginx、无预编译包缓存/公网发布资产，无法真实下载安装与 nginx -t；阻断原因见 13 L-02；仅代码/单测覆盖，不记通过；证据：evidence/race-blocker.txt；evidence/go-test.txt；解除条件见 13。
- **N05 Reality Nginx stream 模板**（UNVERIFIED/P1）：生成 stream map/上游逻辑存在且 F01 曾真实通信；本轮无 nginx 未复跑；复测：仍未验证（UNVERIFIED）：本机无 nginx，当前 head 无法复跑 stream map/SNI 真实通信；阻断原因见 13 L-02/L-11；仅生成逻辑通过，不记通过；证据：evidence/race-blocker.txt；evidence/fixture-notes.md；解除条件见 13。

### 2.3 已关闭的 P1（本轮修复，保留供对照）

以下 38 项已从“未解决 P1”移出，逐项修复说明见 `12-FIXES-AND-RETEST.md` 与 `04/05`：

| 编号 | 功能 | 结果 | 修复提交 | 复测结果 |
|---|---|---|---|---|
| M03 | 安装向导二级菜单 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：首启安装类型 1 Reality/2 传输/3 中转/4 Go 均衡主节点；TestMenuInstallTypeOrderingAndCertificateModes 验证编号/路由；UX 216 例 0 溢出 |
| M04 | Reality 部署三级菜单 5 方案 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：Reality 三级菜单 5 方案（Reality+Nginx/标准/传输/传输+Nginx/负载均衡）；TestMenuProtocolAndRealitySchemesCoverAllOptions 覆盖映射 |
| M06 | 传输安装三级菜单 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：传输菜单 1 Nginx+TLS / 2 ONLY（确认+监听）；TLS 证书支持自动签发(--standalone)/已有路径/延后；TestMenuInstallTypeOrderingAndCertificateModes 通过；真实公网 ACME 仍见 13 |
| M07 | 传输协议四级菜单 5 组合 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：菜单可选 ws/gRPC/xHTTP/ws+xHTTP/ws+gRPC+xHTTP；单测遍历 5 选项；F02 173 passed/0 failed |
| M10 | 连接配置变更三级菜单 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：连接配置菜单新增 UUIDv5 映射字段（留空自动生成、≤30 校验），映射到 xray config edit --uuid5 并更新 identity sidecar；TestMenuConfigEditOffersUUID5Mapping/TestConfigEditUUID5DerivesAndValidates/TestEditConfigUUID5UpdatesIdentitySidecarAndMovesBinding |
| M14 | 更新向导菜单 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：更新菜单新增 update-script / schedule-auto-update 路由与 actionState；--script 走 Go manager 签名自更新；menu_test 路由通过 |
| M15 | Xray 流量统计子菜单 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：菜单与 CLI 提供 stats enable/disable/repair-listen/reset 与实时采样；TestStatsEnableDisableAndRepairCLI/TestStatsEnableRepairDisable 验证写入/移除 stats/api/policy 与 api.listen 修复 |
| M17 | 备份恢复与卸载菜单 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：backup restore 非 dry-run 强制 --yes（CLI rc=2 提示、菜单自动带 --yes），破坏性操作二次确认；backup 与 CLI 回归通过 |
| M18 | Rill 菜单与未安装回退菜单 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：Rill 菜单未安装显示安装提示，已安装提供安装/升级/校验/诊断/时间线/模式/两阶段卸载/RillML 子流程；6 语言文案齐全（1639×6 0 缺失） |
| C02 | -1/--install-tls | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：translateLegacyArgs 将 -1/--install-tls 映射为 xray install --mode tls；TestLegacyFlagAliasesTranslate 通过 |
| C03 | -2/--install-reality | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：-2/--install-reality 映射为 xray install --mode reality；TestLegacyFlagAliasesTranslate 通过 |
| C04 | -3/--install-none | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：-3/--install-none 映射为 xray install --mode none；TestLegacyFlagAliasesTranslate 通过 |
| C05 | --install-relay | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：--install-relay 映射为 xray relay；TestLegacyFlagAliasesTranslate 通过 |
| C10 | -au/--auto-update | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：schedule auto-update 聚合 Go manager + Xray + Nginx 组件更新并记录降级；独立安装接管旧 auto_update/ssl_update 等 cron；TestInstallTakesOverLegacyCronByDefaultAndBridgeCanPreserveIt/TestAutoUpdateJobReportsExplicitDegradationWithoutChannels 通过 |
| C13 | -cu/--cert-update | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：安装保留自定义证书自动 MarkUserManaged；renew/schedule 拒绝覆盖 .user-managed；TestIssueRefusesUnmarkedExistingAndUserManaged/TestMarkKeptCertificateCreatesUserManagedMarker 通过 |
| C14 | -cau/--cert-auto-update | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：xray cert auto-update 校验/补全 cert-renew 调度并报告 30 天窗口(720h0m0s)，清理旧 ssl_update cron；TestCertAutoUpdateInstallsThirtyDayScheduleAndCleansLegacyCron 通过 |
| C19 | 配置变更快捷参数 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：新增 xray config edit --uuid5 与菜单入口，映射 -uu/--uuid-reset、-u/--update、-xa/-xe/--access-log/--error-log、-c、-f、fail2ban、--restore 等旧参数；TestLegacyFlagAliasesTranslate/TestConfigEditUUID5DerivesAndValidates 通过 |
| I07 | transport_nginx_tls 方案 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：TLS+Nginx 菜单可选 5 种传输并支持自动签发/已有证书/延后；TestMenuProtocolAndRealitySchemesCoverAllOptions/TestMenuInstallTypeOrderingAndCertificateModes 通过；真实 nginx/公网 ACME 仍见 13 |
| I13 | 端口与路径默认规则 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：WS 路径 /<4-15hex>/、xHTTP 双路径、gRPC serviceName 随机；TestGenerateRandomDefaultPaths 通过；F02 173/0、F03 160/0 |
| U02 | 添加用户 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：添加用户生成 UUIDv5 映射、Reality 自动 shortId(16hex)+spiderX 与 vision flow 并写 identity sidecar；F06 135/0、F07 95/0 |
| U03 | 删除用户 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：删除用户清理关联 shortId 与 sidecar 绑定；TestRemoveUserRemovesBoundShortID 与 F07 95/0 通过 |
| U05 | UUIDv5 映射（安装时） | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：安装/生成默认随机映射串派生 RFC4122 UUIDv5，支持自定义 ≤30；F06 夹具改为真实断言并 135 passed/0 failed；TestUUIDv5DefaultMatchesRFC4122Vector 通过 |
| U07 | UUID 重置 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：user uuid/config edit --uuid5 重置并更新 sidecar；多用户按 Bash 语义（任一 inbound >1 client）拒绝；F06 135/0 通过 |
| U11 | Reality shortId（含每用户独立） | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：自动 shortId 16hex，每用户独立生成/记录/删除联动；F07 95/0、TestNewShortIDIs16Hex、TestRemoveUserRemovesBoundShortID |
| U12 | Reality spiderX（含每用户独立） | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：每用户独立 spiderX 持久化到 identity sidecar 且 share 按用户绑定；F07 95/0、TestIdentityRoundTripIsPrivateAndImportsLegacy |
| T01 | 已有自定义证书保留/删除 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：安装保留已有自定义证书并自动写 .user-managed；Issue/Renew 拒绝覆盖；TestMarkKeptCertificateCreatesUserManagedMarker/TestIssueRefusesUnmarkedExistingAndUserManaged 通过 |
| T03 | legacy acme.sh 回退 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：--legacy-acme-sh/IDLELEO_ACME_LEGACY 缺失时下载引导(get.acme.sh，可用 IDLELEO_ACME_SH_BOOTSTRAP_URL 覆盖)并执行 issue/install-cert，成功后 AdoptManaged；TestLegacyACMEShFallbackAdoptsManagedOwnershipAndProtectsCustomPair 通过；真实公网 CA 仍见 13 |
| T08 | 手动续期证书 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：renew/auto-update 拒绝覆盖 .user-managed 或无所有权标记的既有证书；acme/deploy/cli 回归通过 |
| T11 | 证书所有权标记 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：生产流程写 .managed-by-idleleo/.user-managed 标记；Issue/AdoptManaged/MarkUserManaged 单测通过 |
| G05 | Xray 流量统计开关 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：stats enable/disable/repair-listen/reset 写入/移除 stats/api/policy 并强制 api.listen=127.0.0.1:10085，事务+回滚；TestStatsEnableRepairDisable 通过 |
| G06 | stats API api.listen 自动修复 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：stats repair-listen 检测缺失 api.listen 并补 127.0.0.1:10085 后重载，CLI/菜单提供入口；TestStatsEnableDisableAndRepairCLI/TestStatsEnableRepairDisable 通过 |
| G12 | 备份托管文件 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：备份范围扩为 etc/idleleo/{conf,cert,v1,info,alerts,acme,schedule,scripts}、usr/local/nginx、xray/idleleo 二进制、systemd 单元、root crontab、$HOME/.acme.sh 与白名单 usr/local/share/xray symlink；TestBackupScopeCoversHostAssetsAndRestoreHardens 通过 |
| G13 | 恢复托管文件 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：restore 强制 --yes，权限下限加固、白名单 symlink 校验、旧清单文件清理纳入事务回滚；TestBackupScopeCoversHostAssetsAndRestoreHardens/TestVerifyRejectsDisallowedSymlink 通过 |
| W03 | 每日自动更新 cron | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：自动更新任务聚合 Go+Xray+Nginx，支持组件独立 manifest URL 与失败降级记录；旧 cron 默认接管、bridge 显式保留；schedule/componentupdate 回归通过 |
| W10 | Rill 安装/修复 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：Rill 安装/升级读取本地 canonical pin/kit，校验 bundle+native helper SHA256，剥离 RILL_*/IDLELEO_RILL_*/DESTDIR 环境覆盖；TestInstallVerifiesPinAndSanitizesEnv/TestInstallRejectsTamperedBundleAndHelperAndConflictingSHA 通过 |
| W11 | Rill 两阶段卸载 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：两阶段卸载 prepare(intent+observe-only 冻结)→commit(卸载+purge)/abort 保留诊断；TestUninstallTwoPhaseAndPurge/TestPrepareUninstallFailsClosedOnCorruptConfig 通过 |
| W12 | RillML 管理子菜单 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：RillML 子菜单与 CLI 状态/安装/升级/重装/回滚委托已安装二进制；TestRillMLDelegatesToInstalledBinary 通过 |
| W15 | Rill 信任 pin/原生 helper 合约 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：pin 校验 bundle/native helper SHA、拒绝冲突 --bundle-sha256、环境隔离；已同步 PR #202 canonical 1.0.1 的 pin/bundle/helper；#200 RillML 1.10 合并顺序仍见 R10 |

## 3. 重点主题复核说明

1. **数据安全与完整性**：自定义证书保留自动写 `.user-managed`（T01/T11），Issue/Renew/auto-update 拒绝覆盖无标记或用户证书（C13/T08）；备份范围覆盖 Nginx 树、二进制、systemd、root crontab、scripts、`.acme.sh` 与白名单 symlink（G12）；restore 强制 `--yes`、权限下限、白名单 symlink 校验与事务回滚（G13/M17）。
2. **迁移一致性**：UUIDv5 默认随机映射串/自定义 ≤30 派生 RFC4122 v5（U05/U07）、identity sidecar 持久化 `.idc`/`.reality_clients`、Reality 每用户 shortId(16hex)/spiderX 增删联动与 share 绑定（U02/U03/U11/U12）；config edit UUID 变更同步迁移 sidecar 绑定。
3. **供应链与更新**：Rill canonical pin 校验 bundle + native helper SHA256、剥离 `RILL_*`/`IDLELEO_RILL_*`/`DESTDIR` 环境覆盖、拒绝冲突 `--bundle-sha256`（W10/W15）；两阶段卸载 prepare/commit/abort（W11）；RillML 子菜单/CLI（W12/M18）；自动更新聚合 Go+Xray+Nginx 并接管旧 cron（W03/C10）；更新脚本 `--script` 自更新与旧 flags 映射（M14/C02–C05/C19）。
4. **功能与向导**：安装类型/Reality 5 方案/传输 TLS+ONLY/5 协议/证书自动签发或已有或延后（M03–M07/I07）；默认随机路径与 serviceName（I13）；stats enable/disable/repair-listen/reset 与菜单（M15/G05/G06）；Rill 菜单与未安装回退（M18）。
5. **仍未验证**：I01/I04/I05/I06（Nginx 真实前置/负载均衡部署）与 N01/N05（Nginx 真实下载安装/stream 模板真实握手）因本机无 nginx、无 systemd 数据面与公网环境保持 UNVERIFIED；真实 systemd/fail2ban/netfilter/BBR/Docker/Rill 运行时/公网 ACME/arm64 见 `13`。
6. **未验证项不记通过**：`UNVERIFIED` 6 个 P1 不计入通过；`R10` 因上游 PR #200/#202 冲突保持 PARTIAL。

## 4. 本轮完全关闭的矩阵条目（修复提交 41db2b30b）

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
| I03 | reality_transport 方案 | FULL_EQUIVALENT | 41db2b30b | 通过：F02/F03/F07 + xray -test；Reality+ws+xhttp 生成 raw+ws+xhttp | evidence/fixture-F02.out；evidence/scenario.json |
| I07 | transport_nginx_tls 方案 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：TLS+Nginx 菜单可选 5 种传输并支持自动签发/已有证书/延后；TestMenuProtocolAndRealitySchemesCoverAllOptions/TestMenuInstallTypeOrderingAndCertificateModes 通过；真实 nginx/公网 ACME 仍见 13 | evidence/go-test.txt |
| I08 | transport_only 方案 | FULL_EQUIVALENT | 41db2b30b | 通过：非法 listen 被拒绝且零写入；127.0.0.1 默认；F03 160 pass | evidence/fixture-F03.out；evidence/scenario.json |
| I10 | 传输组合 5 种 | FULL_EQUIVALENT | 41db2b30b | 通过：F02 183 pass（含 ws+xhttp 真实 inbounds/Nginx/xray -test 断言） | evidence/fixture-F02.out |
| I11 | Reality 额外传输 reality_add_more | FULL_EQUIVALENT | 41db2b30b | 通过：share --inbound 0/1/2 = reality:8443 / ws:10000 none / xhttp:11000 none | evidence/scenario.json；evidence/fix-tests.txt |
| I13 | 端口与路径默认规则 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：WS 路径 /<4-15hex>/、xHTTP 双路径、gRPC serviceName 随机；TestGenerateRandomDefaultPaths 通过；F02 173/0、F03 160/0 | evidence/fixture-F02.out；evidence/fixture-F03.out；evidence/go-test.txt |
| I14 | 重装/保留配置/回滚 | FULL_EQUIVALENT | 41db2b30b | 通过：重装 adopt 后 metadata.transport 保持 ws+xhttp；config 保留且 xray -test 通过 | evidence/scenario.json；evidence/fix-tests.txt |
| U02 | 添加用户 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：添加用户生成 UUIDv5 映射、Reality 自动 shortId(16hex)+spiderX 与 vision flow 并写 identity sidecar；F06 135/0、F07 95/0 | evidence/fixture-F06.out；evidence/fixture-F07.out |
| U03 | 删除用户 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：删除用户清理关联 shortId 与 sidecar 绑定；TestRemoveUserRemovesBoundShortID 与 F07 95/0 通过 | evidence/fixture-F07.out；evidence/go-test.txt |
| U05 | UUIDv5 映射（安装时） | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：安装/生成默认随机映射串派生 RFC4122 UUIDv5，支持自定义 ≤30；F06 夹具改为真实断言并 135 passed/0 failed；TestUUIDv5DefaultMatchesRFC4122Vector 通过 | evidence/fixture-F06.out；evidence/go-test.txt |
| U07 | UUID 重置 | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：user uuid/config edit --uuid5 重置并更新 sidecar；多用户按 Bash 语义（任一 inbound >1 client）拒绝；F06 135/0 通过 | evidence/fixture-F06.out；evidence/go-test.txt |
| U11 | Reality shortId（含每用户独立） | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：自动 shortId 16hex，每用户独立生成/记录/删除联动；F07 95/0、TestNewShortIDIs16Hex、TestRemoveUserRemovesBoundShortID | evidence/fixture-F07.out；evidence/go-test.txt |
| U12 | Reality spiderX（含每用户独立） | FULL_EQUIVALENT | 41db2b30b | 已修复（41db2b30b）：每用户独立 spiderX 持久化到 identity sidecar 且 share 按用户绑定；F07 95/0、TestIdentityRoundTripIsPrivateAndImportsLegacy | evidence/fixture-F07.out；evidence/go-test.txt |
| P05 | 监听地址修改 | FULL_EQUIVALENT | 41db2b30b | 通过：not-an-ip/域名/带 zone 地址 rc=2 且不落盘；F03 160 pass | evidence/fixture-F03.out；evidence/scenario.json |
| N04 | TLS Nginx 模板 | FULL_EQUIVALENT | 41db2b30b | TLS 模板生成单测通过；生成阶段强制 --cert/--cert-key 成对（rc=2 零写入） | evidence/scenario.json；evidence/fixture-F02.out |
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
| GO08 | Go bridge prepare/audit/activate/deactivate 与回滚 | FULL_BETTER | 41db2b30b | bridge 单测通过（ACME 交接路径修正）；真实 Bash→Go 迁移未端到端（UNVERIFIED 范围见 08） | evidence/fix-tests.txt；evidence/review-issues.md |
| GO11 | 备份清单 SHA256/篡改检测与恢复事务 | FULL_BETTER | 41db2b30b | 单测通过：acme/schedule 纳入备份、EXDEV 恢复回退；场景 verify 篡改拒绝/恢复 dry-run 通过 | evidence/fix-tests.txt；evidence/scenario.json |

## 5. 部分修复条目（P2 4 项 + P1 R10，仍有残余缺口）

| 编号 | 功能 | 结果/级别 | 复测结果 | 证据 |
|---|---|---|---|---|
| M01 | 主菜单（1-9/0） | PARTIAL/P2 | 部分修复（41db2b30b）：通过：UX 216 例（6 语言×6 尺寸×6 屏）0 溢出；en/fr/ru 40 列修复 | evidence/ux-full.json |
| P04 | 向现有配置添加传输 inbound | PARTIAL/P2 | 部分修复（41db2b30b）：传输切换支持 ws+xhttp；仍无逐 inbound 追加模式（PARTIAL） | evidence/fixture-F02.out |
| R01 | Docker 镜像构建 | UNVERIFIED/P2 | 部分修复（41db2b30b）：仅静态检查：Dockerfile/Compose 已补 Go 状态卷；本机无 Docker 未构建（UNVERIFIED/P2） | evidence/final-hashes.txt |
| R03 | Docker Compose | UNVERIFIED/P2 | 部分修复（41db2b30b）：仅静态检查：Compose 已补状态卷；无 Docker 未运行（UNVERIFIED/P2） | evidence/final-hashes.txt |
| R10 | 仓库契约产物 | PARTIAL/P1 | 部分修复（41db2b30b）：已同步 PR #202 canonical 1.0.1 pin/bundle/helper/installer 与 HOST_CONTRACT（verify_rill_host_contract.py 通过，bundle/helper SHA 与 pin 一致）；#200 RillML 1.10 与 #202 修改同一资产/pin（c70f86bc vs e41f6fc），上游合并顺序未定，无法同时吸收，保持 PARTIAL（P1 未关闭） | evidence/rill-contract.txt；evidence/baseline.json |

## 6. 结论

- 本轮原 45 个 P1 中 **38 项修复关闭**，**6 项环境受限保持 UNVERIFIED**，**1 项 R10 因上游 PR 合并顺序保持 PARTIAL**；原 2 项 REGRESSION（G12/W03）已关闭。
- 按任务书标准：P1 未全部修复/正式接受、关键环境验证缺失时**不得宣布可发布**；最终裁决见 `14-RELEASE-READINESS.md`。


## 9. P2 修复轮（`6b40e41d`）

- P2 已关闭 14 项（C01/C06/M02/M05/M19/C16/P10/T10/G01/G02/G04/G16/S15/M01），逐项修复/测试见 `12-FIXES-AND-RETEST.md` P2 章节。
- P2 未关闭 80 项（p2Open 公式 83 含 3 项 FULL_BETTER）：50 项环境受限 UNVERIFIED + 30 项需真实 nginx/systemd/数据或产品取舍，分类见 `13 §8`。
- 回归（REGRESSION）仍为 0；P1 未解决仍为 7（6 UNVERIFIED + R10 PARTIAL）。


## 10. P1 复验轮（`985e3b12`）

- 原 6 个 UNVERIFIED P1（I01/I04/I05/I06/N01/N05）已原生日志实测通过（真 nginx + 真 xray，sandbox root，非 VM/systemd），详见 `12` P1 复验轮；P1 未关闭仅剩 R10（PARTIAL，上游合并顺序）。
- 虚机三系统/arm64/Docker/Pebble/fail2ban 等 guest 级验证仍阻断（`13 §9`、`evidence/p1-virtual-env-blocked.txt`），不计通过。REGRESSION 仍 0。
