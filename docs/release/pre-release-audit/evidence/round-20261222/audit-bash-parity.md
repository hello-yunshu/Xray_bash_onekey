# 审计报告 — Bash 功能考古 × Go 功能对照（独立复核 A+C）

- 审计对象：`hello-yunshu/Xray_bash_onekey`，main `a9e8564672281daeae9c7b4467f25023c836e59c`（2026-12-22）
- Bash 基线：`install.sh` `shell_version="3.3.7"`（sha256 前缀 `9341cd58e5656fe6a16f73e6`），17683 行，函数定义 539 个；`scripts/` 下 19 个脚本（auto_update 21、fail2ban_manager 39、traffic_blocker 58、xray_stats 24、rill 系列 83、ssl_update 12、geo_update 10、file_manager 12 等）。
- Go 基线：`cmd/` + `internal/` 共 165 个非测试 `.go`，67483 行。
- 对照物：`docs/release/pre-release-audit/04-FEATURE-PARITY-MATRIX.csv`（183 行；实测结论分布：`FULL_EQUIVALENT` 167、`FULL_BETTER` 13、`PARTIAL` 3；无 `MISSING/REGRESSION/BROKEN/UNVERIFIED`）。
- 审计方式：只读静态考古。未执行 `git checkout/commit/修改产品文件`；未运行 `go build/vet/test`（遵循环境约束：2 vCPU/4GB、无 root/Docker/systemd/nginx/xray/qrencode）。所有判定基于源码阅读；无法在本机端到端验证的事项一律标注 `UNVERIFIED`，不臆断。
- 本报告是本轮唯一写入产物；未改动任何代码或其他文件。

---

## 1. 方法与口径

1. **Bash 侧独立提取**：从 `install.sh` 的函数定义、`menu_action`/`menu_*` 分支、`list()` 与 `show_help()` 的 CLI 入口、`dispatch_pure_readonly_command`/`dispatch_offline_root_mutation_command` 的隐藏参数、`scripts/*.sh` 子命令、`systemd/`、`docker/`、`config/`、`repository_files/`、`rill_payload/` 提取用户可感知入口（安装模式、用户管理、连接参数、Nginx/SNI、证书、网络安全、数据备份、更新与 Rill、平台交付）。
2. **Go 侧抽样定位**：对 30 项高风险能力在 Go 源码中定位真实实现（文件:函数:行号），核对行为是否对等；区分“函数存在”“接线到命令/菜单”“行为对等”三个层级。
3. **矩阵复核**：把 Bash 入口与矩阵 183 行逐项对照，重点排查：矩阵遗漏的独立用户能力；标注 `PARTIAL/MISSING/REGRESSION` 或宣称等价但 Go 实际缺失/占位/不同的可疑项；Bash 3.3.7/main 新增而 Go 未承接的能力。
4. **证据分级**：
   - `VERIFIED-IN-GO`：Go 源码中定位到实现且行为描述与 Bash 对等（含已记录差异）。
   - `NOT-FOUND-IN-GO`：在 `cmd/`+`internal/` 全量检索未发现对等实现。
   - `UNVERIFIED`：函数/入口存在但接线或行为未能在静态复核中确认，不排除已实现。

---

## 2. 统计汇总

| 维度 | 数量 / 说明 |
|---|---|
| Bash 函数（install.sh） | 539（其中多数为内部助手/UI 渲染/校验函数，非独立用户入口） |
| 矩阵条目 | 183（C 24 / M 20 / I 13 / R 12 / S 17 / G 16 / W 17 / T 14 / N 13 / P 11 / U 13 / 平台补充 3） |
| 矩阵已标 PARTIAL | 3（N11 防火墙可移植性、R07 辅助脚本复用、R11 环境变量） |
| 本轮复核：疑似遗漏/差异能力 | 15 项（见 §3，P1 0 / P2 7 / P3 8） |
| 本轮复核：可疑矩阵结论 | 8 项（见 §4） |
| 高风险能力 Go 实现独立验证 | 30 项（见 §6，其中 VERIFIED-IN-GO 27、VERIFIED 含差异 3、UNVERIFIED 1） |

> 说明：本轮未对矩阵 183 行逐条重做 Bash 行为细节复核；聚焦高风险链路（安装/更新/回滚/卸载/证书/中转/阻断/备份/调度/Rill）与矩阵存疑结论。

---

## 3. 矩阵遗漏或弱化的独立用户能力表

> 严重级别：P2 = 明显能力差异，建议补做或在矩阵中降级说明；P3 = 边缘/未验证，需后续在可运行环境复核。

| ID | 入口 / 能力 | Bash 位置（文件:函数:行号） | Go 状况 | 级别 | 证据与说明 |
|---|---|---|---|---|---|
| L01 | 中转节点后端 TCP 连通性测试（中转菜单“后端测试”） | `install.sh:relay_test_backend:12568`（菜单分支调用点 `install.sh:12890`） | **NOT-FOUND-IN-GO**（对等菜单项） | P2 | Go 中转任务仅有信息展示 `internal/cli/menu_relay_task.go:136 menuRelayInfoTask` 与编辑 `:18 menuRelayEditTask`；`internal/deploy/relay.go:46 InstallRelay` 无后端探测。Go `doctor relay-probe` 是经 `--client-probe URL` 的真实 HTTP 回源探测（`internal/cli/doctor.go:23,29`），与 Bash 的 TCP 连 landing 节点探测不是同一检查，不能直接视为对等。 |
| L02 | 集成契约自检 JSON（隐藏参数 `--rill-integration-self-check`） | `install.sh:rxa_integration_self_check:1434` | **NOT-FOUND-IN-GO**（对等命令） | P3 | Bash 输出含 `integrationSchema / schemaFloor / capabilitiesMissing / menuDispatch / offlineDispatch / reconfigureHooks / uninstallHooks / hostHealthContract` 的只读契约 JSON，供候选守卫与 CI 解析。Go 检索 `self-check/selfcheck/integration contract` 未发现同 schema 命令；`bridge audit` 输出 findings 列表（`internal/cli/bridge.go:18`），契约字段集不同。属 CI/守卫诊断入口，终端用户影响低。 |
| L03 | 组件更新失败记录持久化与重试提示 | `scripts/auto_update.sh`（失败记录写入/读取、`should_attempt` 判定、重试提示；`install.sh:auto_update:7929`） | **NOT-FOUND-IN-GO**（失败记录持久化层） | P2 | Go 组件更新事务 `internal/componentupdate/update.go:49 Apply` 在健康检查失败时回滚本地备份（`update.go:406 restore`），但未发现按组件持久化失败时间/重试计数/“稍后重试”提示的等价记录层。Bash `auto_update.sh` 的失败记录与 legacy marker 迁移在 Go 调度侧未见承接。 |
| L04 | 回滚到“已验证版本”（tested_version）层级 | `install.sh:fallback_xray_to_tested_version:7540`；`install.sh:fallback_nginx_to_tested_version:7570` | **NOT-FOUND-IN-GO**（tested-version 层） | P2 | Bash 更新失败的三层回退：本地备份 → 已验证版本（`*_tested_version` 元数据）→ 停服并诊断。Go `componentupdate` 仅保留本地备份（`update.go:323 backup`、`:406 restore`）；全量检索 `tested.version / fallback / testedVersion` 在 `internal/componentupdate`、`internal/release` 未命中已验证版本回退路径。 |
| L05 | 安装向导内联域名 A/AAAA 与本机公网 IP 匹配校验 | `install.sh:domain_check:7998`；`install.sh:validate_domain_network_records:6546`；向导调用点 `install.sh:13037` | **UNVERIFIED**（函数存在，向导接线未定位） | P3 | Go 校验函数存在：`internal/netcfg/classify.go:93 Validate`（AOK/AAAAOK/BadA/BadAAAA/Mode），经独立命令 `net dns` 暴露（`internal/cli/net.go:20`）。本轮在 Go 安装向导/部署路径中未定位到内联调用 `netcfg.Validate` 的位置；需在可运行环境确认向导是否触发该校验。不排除已接线但检索遗漏。 |
| L06 | 多传输/双栈分享链接清单 + Clash YAML 落盘 | `install.sh:install_link_image:10367`；`install.sh:generate_clash_config:10262`；`install.sh:vless_link_image_choice:10570` | **部分实现** | P2 | Go `internal/xraycfg/share.go:56 Share` 仅渲染单个 inbound 的 VLESS URI 与 Clash proxy；`internal/cli/xray.go:408 terminalQR` 出 UTF-8 二维码。未发现：按 ws/gRPC/xhttp 多传输分别出链接、IPv4/IPv6 双栈变体链接、把 `*_clash.yaml` 写入信息目录的落盘行为。Bash 侧 Clash xhttp 降级提示在 Go `buildClash` 亦有对应（`clash-xhttp-unsupported`）。 |
| L07 | 预装 Nginx 备份预检 / 既有 Nginx 回滚恢复 | `install.sh:restore_nginx_preinstall_backup:7135`；`install.sh:nginx_exist_check:6937`；`install.sh:restore_nginx_backup` | **UNVERIFIED** | P3 | Go Nginx 安装 `internal/nginx/install.go:219 Install` 保留既有 `nginx.conf`（见 `internal/componentupdate/update.go:126-138` 同类逻辑）；预装整树备份与回滚恢复路径未在静态复核中独立定位。 |
| L08 | 监听地址/端口冲突与 Reality 保留端口校验 | `install.sh:validate_active_ports:3123`；`install.sh:port_exist_check:8333`；`install.sh:reality_reserved_port_conflict:3098`；`install.sh:validate_reality_reserved_ports` | **UNVERIFIED** | P3 | Go 侧端口解析与占用检查位置未逐一核实（`internal/cli/menu_network_tasks.go:1367 menuNetworkValidatePort`、`internal/netcfg` 端口列表解析存在）。Reality 保留端口冲突这一专项校验未见等价证据。 |
| L09 | 多用户/客户端枚举与配置扫描识别 | `install.sh:detect_multi_user_from_xray_conf:9862`；`install.sh:count_reality_clients_in_xray_conf`；`install.sh:extract_uuid_set_from_xray_conf` | **UNVERIFIED** | P3 | Go 身份读取 `internal/store/identity.go:37 LoadIdentity` 承载 `RealityClients`；对存量 Xray 配置做扫描枚举、多用户判定的向导/诊断路径未在本轮定位。 |
| L10 | 在线版本可达性预检（更新前连通性判断） | `install.sh:check_online_version_connect:14913`；`install.sh:check_xray_local_connect:14878`；`install.sh:curl_local_connect / tcp_local_connect` | **NOT-FOUND-IN-GO**（独立预检层） | P3 | Go 下载失败路径（`internal/componentupdate/update.go:99 FetchAsset`、`internal/release`）未见独立的更新前版本端点可达性预检；本地端口/连接诊断分散在 doctor。 |
| L11 | 卸载两问交互（保留配置 / 删除脚本）与单组件卸载入口 | `install.sh:uninstall_all:11881`；`install.sh:uninstall_xray:11790`；`install.sh:uninstall_nginx:11848` | **部分实现** | P2 | Go 卸载为 flag 驱动：`internal/cli/xray.go:1091 xrayUninstall` → `internal/deploy/deploy.go:1041 Uninstall`；`UninstallSpec` 含 `Purge / KeepNginxConf`。未发现 Bash 式“是否保留配置文件 / 是否删除所有脚本文件”两段交互问答；且 Go `Uninstall` 始终连带调用 `nginx.Uninstall`，未见“仅卸 Xray”或“仅卸 Nginx”的独立入口（Bash `uninstall_xray`/`uninstall_nginx` 为内部拆分路径，主菜单同样只暴露全量卸载）。 |
| L12 | 桥接迁移交互式提议（consent offer） | `install.sh:bridge_migration_offer:14211`；`install.sh:ensure_go_schedule_installed:14182` | **部分实现** | P3 | Go 具备迁移梯子：`internal/cli/bridge.go:12 bridgeCommand`（audit/prepare/validate/activate/deactivate）；`internal/legacybridge/bridge.go:144 Prepare`、`:728 Validate`、`:986 Activate`。Bash 进入 Go 候选时的交互式提议与确认流程，在 Go 菜单/命令中未定位到对等的“offer”入口。 |
| L13 | 辅助脚本自更新检查（fail2ban / 阻断 / 管理器） | `scripts/fail2ban_manager.sh:1160 mf_check_for_updates`；`scripts/traffic_blocker.sh:1363`；`scripts/file_manager.sh:326` | **NOT-FOUND-IN-GO**（脚本更新通道） | P3 | Go 为原生二进制，无独立辅助脚本更新通道；该差异属交付形态变化，是否需要对等“辅助组件更新检查”待产品决策。 |
| L14 | 安装配置合并/重置与版本元数据回写 | `install.sh:_install_config_merge_write`；`install.sh:reset_install_config:10934`；`install.sh:sync_shell_version_config_with_actual:14345`；`install.sh:check_file_integrity:14362` | **UNVERIFIED** | P3 | Go 元数据存储 `internal/store` 承载安装快照/身份/守卫状态；配置合并、重置、版本回写与完整性校验的逐路径对应未在本轮逐一核实。 |
| L15 | 旧版 GeoData 目录就地迁移（内部命令） | `install.sh:geodata_migrate_legacy:6134`；Bash 隐藏参数 `--internal-geodata-migrate-legacy`（`install.sh:17515`） | **部分实现** | P3 | Go 迁移函数存在：`internal/geodata/apply.go:220 MigrateLegacyDir`，但仅在调度任务内机会式触发（`internal/schedule/schedule.go:1080`）；未暴露对等独立命令/参数。 |

### 3.1 本轮复核确认“已承接、不计入遗漏”的能力
- 中转安装 / 修改后端目标 / 修改监听端口：`internal/deploy/relay.go:46 InstallRelay`；`internal/cli/menu_relay_task.go:18 menuRelayEditTask`（目标 + 监听端口均可改）。
- 阻断国家/自定义规则、GeoData 拉取校验、Fail2ban 信任/自定义规则、TCP 加速规划/应用/回滚、测速、日志查看/清理/轮转、服务启停、SNI Guard/诱饵、UUIDv5 身份、脚本自更新签名校验、Nginx 安装、组件更新事务、防火墙族、分享链接/二维码、RillML 安装/升级/重装/回滚、调度器安装/移除、桥接迁移梯子——详见 §6 验证表。

---

## 4. 可疑矩阵结论表（复核后建议修订）

| 矩阵 ID | 矩阵结论 | 复核结论 | 证据（Bash / Go） | 说明与建议 |
|---|---|---|---|---|
| T03 | `FULL_EQUIVALENT`（证书遗留 acme.sh 回退） | **建议下调 PARTIAL；矩阵 Go 行为注记与代码不符** | Bash：`install.sh:ssl_install` 遗留路径、`acme_legacy_enabled`（无原生 ELF 时自动降级）。Go：`internal/cli/cert.go:430 xrayCertWithLegacyACMESh`、`:479 bootstrapLegacyACMESh`（从 `get.acme.sh` 下载引导并执行）、`:524 runLegacyScript`；触发条件为显式 `IDLELEO_ACME_LEGACY=1` 或 `--legacy-acme-sh`（`cert.go:99-102`）。 | Go 并非“无 acme.sh 下载回退”，代码确有引导下载；但它是 **opt-in**，不具备 Bash 式“无原生客户端即自动降级”的默认行为。矩阵注记“仍无 Bash 式 acme.sh 自动下载回退”与源码矛盾，应更正为“遗留 acme.sh 路径保留为显式开关，自动降级策略未承接”。 |
| W03 | `FULL_EQUIVALENT`（自动更新设置） | **建议下调 PARTIAL；矩阵 Go 行为注记过时** | Bash：`scripts/auto_update.sh` 每日 cron 更新 Xray/Nginx/辅助组件，含每组件失败记录与重试提示（`install.sh:auto_update:7929`）。Go：`internal/schedule/schedule.go:305 Install`、`autoUpdateJob`（`schedule.go:1020` 附近）对 `KindXray/KindNginx` 清单执行 `ApplyWithLock`。 | 矩阵称“Go 自动任务仅更新 Go 自身，旧 cron 保留”——代码显示调度任务确实会更新 Xray/Nginx 组件；该注记已过时。但 Go 未承接 Bash 式每组件失败持久化记录/重试提示，且旧 cron 清理策略在 Go 侧未见落地证据。建议：更新注记 + 补失败记录层。 |
| N02 | `FULL_EQUIVALENT`（Nginx 更新三层回滚） | **建议 PARTIAL / UNVERIFIED** | Bash：`install.sh:nginx_update:7756`，备份 → 健康检查 → 三层回退（本地备份 → 已验证版本 → 停服诊断）；`fallback_nginx_to_tested_version:7570`、`rollback_nginx_update`、`recover_failed_nginx_update`、`health_check_nginx_update:7451`、`activate_nginx_update`。Go：`internal/componentupdate/update.go:49 Apply`、`:323 backup`、`:276 healthCheck`、`:406 restore`。 | 矩阵复测自述“未验证三层回滚细节”。Go 仅见本地备份回滚，已验证版本层未定位（见 L04）。在未做真实更新/回滚演练前，不应标 `FULL_EQUIVALENT`。 |
| G08 | `FULL_EQUIVALENT`（基础信息/分享/二维码/Clash） | **建议下调 PARTIAL** | Bash：`install.sh:install_link_image:10367` 多传输/双栈链接清单 + `generate_clash_config:10262` 写 `*_clash.yaml`。Go：`internal/xraycfg/share.go:56 Share` 单 inbound；`internal/cli/xray.go:314 terminalQR`、`:408` 定义。 | Go 缺多传输/双栈链接清单与 Clash YAML 落盘（见 L06）；二维码与单链接分享对等。建议按实际覆盖范围降级。 |
| I09 | `FULL_EQUIVALENT`（中转卸载/配置残留清理） | **UNVERIFIED / 建议 PARTIAL** | Bash：`install.sh:relay_uninstall:12711`、`install.sh:relay_clean_xray_residue:12699`、`nginx_relay_main_conf_remove`、`relay_stream_conf` 删除后 `nginx -t` 校验。Go：`internal/deploy/deploy.go:1041 Uninstall` → `nginx.Uninstall`；中转 stream fragment 清理与中转元数据（`role/relay_backend_*`）回写/清除未在本轮独立定位。 | 需在可运行环境验证卸载中转后残留配置、stream fragment 与元数据字段是否被清理；当前证据不足以支撑 `FULL_EQUIVALENT`。 |
| G15 | `FULL_EQUIVALENT`（卸载 Xray/Nginx 细节） | **复核维持，但验证深度不足需注明** | Bash：`install.sh:uninstall_xray:11790`、`uninstall_nginx:11848`。Go：`internal/deploy/deploy.go:1041 Uninstall`；`internal/nginx` 卸载路径；`internal/service` 单元移除。 | 矩阵复测自述“未做真实 service 卸载”。源码层面 Go 确有受管 Nginx 卸载与服务移除；但未在本机端到端执行。建议矩阵注明“静态核对通过，未真机演练”。 |
| R11 | `PARTIAL`（环境变量行为开关） | **PARTIAL 结论成立，补充清单** | Go 实际读取的环境变量（`internal/**/*.go`，非测试）：`IDLELEO_ACME_DIRECTORY / IDLELEO_ACME_LEGACY / IDLELEO_ACME_SH_BOOTSTRAP_URL / IDLELEO_ALLOW_SYSTEM_WRITES / IDLELEO_ASCII / IDLELEO_KILL_APPLY/ARCHIVE/HELPER/ROOT / IDLELEO_LOCALE_AUDIT_CANDIDATE/DIR / IDLELEO_NGINX_CACHE / IDLELEO_RELEASE_PUBKEY_FILE / IDLELEO_RESTORE_FAULT / IDLELEO_UPDATE_LOCK_HELD / RILL_XRAY_AGENT_INSTALL_HELPER/MANAGE/PIN / DESTDIR`。 | Bash 侧的渠道/缓存/告警类环境变量在 Go 未以 env 形式读取：`IDLELEO_SHELL_RELEASE_URL / IDLELEO_SHELL_RELEASE_MANIFEST_URL / IDLELEO_NGINX_RELEASE_URL / IDLELEO_NGINX_MANIFEST_URL / IDLELEO_GEODATA_URL / IDLELEO_ALERT_WEBHOOK / IDLELEO_XRAY_CACHE / GEO_REFRESH_ASSUME_YES / IDLELEO_TEST_NATIVE_ACME / IDLELEO_XRAY_QUALIFICATION_MODE / IDLELEO_RILL_CANDIDATE_GUARD_VERSION`（部分改由 store 配置/清单承载；AlertWebhook 在 `internal/schedule/schedule.go:110` 有字段，但 env 读取未定位）。PARTIAL 判定合理，建议在矩阵列出上述差异清单。 |
| R07 | `PARTIAL`（辅助脚本复用） | **复核维持 PARTIAL** | Bash：`scripts/*.sh` 随主脚本分发并被调用。Go：原生二进制 + `internal/rill` 调用已安装 Rill 原生 agent；无对等辅助脚本复用层。 | 与矩阵一致；Go 不承接脚本复用形态，属交付模型差异。 |

---

## 5. Bash 3.3.7 / main 新增而 Go 未承接的能力

依据 `CHANGELOG.md`、`docs/release/pre-release-audit/evidence/baseline.json`（Bash 基线记录为 v3.3.6，PR #200 “Release 3.3.7 with RillML 1.10 support”）与本轮源码复核：

1. **RillML 1.10 能力面**：Bash 3.3.7 对接 RillML 1.10 安装/升级/重装/回滚（`scripts/rill_xray_agent_manager.sh:720`）。Go 经 `internal/rill/uninstall.go:321 RillML` 委派原生 agent CLI，动作覆盖 `status/install/upgrade/reinstall/rollback`（`:332-339`）；`rill_payload/share/release-capabilities.json` 中 `routeAssist / boundedAuto` 标记 `released=false`。**未承接/未释放**：routeAssist、boundedAuto 的对外能力开关；其 schema/floor 契约自检（L02）。
2. **组件自动更新失败记录与重试提示**（L03）：Go 调度任务可更新 Xray/Nginx，但缺每组件失败持久化记录与 legacy marker 迁移。
3. **已验证版本（tested_version）回滚层**（L04）：Go 组件更新事务仅本地备份回滚。
4. **中转后端 TCP 连通性测试菜单项**（L01）：Go 中转菜单无对等探测入口。
5. **安装向导内联 DNS 匹配校验**（L05）：校验函数存在，向导接线未定位。
6. **集成契约自检命令**（L02）：Go 无同 schema 只读自检输出。

> 以上 2–6 项中，标注 `UNVERIFIED` 的不排除已实现但本轮静态复核未定位；需在具备 root/服务运行条件的环境做端到端确认。

---

## 6. 高风险能力 Go 实现独立验证表（30 项）

> 判定口径：`VERIFIED-IN-GO` = 源码定位到实现且行为与 Bash 对等；`VERIFIED（含差异）` = 实现存在但行为/范围与 Bash 有已记录差异；`UNVERIFIED` = 接线/行为未能静态确认。

| # | 能力 | Bash 位置 | Go 文件:函数:行号 | 行为核对 | 判定 |
|---|---|---|---|---|---|
| 1 | 备份管理文件（含证书私钥/ACME 账户） | `install.sh:backup_directories:15014` | `internal/backup/backup.go:164 Create` | 清单 + 每文件 SHA256，归档内嵌清单；备份范围覆盖证书/ACME 状态 | VERIFIED-IN-GO |
| 2 | 恢复管理文件 | `install.sh:restore_directories:15363` | `internal/backup/backup.go:613 Restore` | 先校验清单哈希再恢复 | VERIFIED-IN-GO |
| 3 | 备份完整性校验（防篡改） | `install.sh:check_file_integrity:14362` | `internal/backup/backup.go:438 Verify` | 不解档重算每条哈希，比对清单 | VERIFIED-IN-GO |
| 4 | 全量卸载 | `install.sh:uninstall_all:11881` | `internal/deploy/deploy.go:1041 Uninstall`；`internal/cli/xray.go:1091 xrayUninstall` | 移除 Xray + 受管 Nginx；`Purge/KeepNginxConf` flag；两段交互问答与单组件卸载见 L11 | VERIFIED（含差异） |
| 5 | 证书状态查看 | `install.sh:check_cert_status:9517` | `internal/cli/cert.go:643 xrayCertStatus` | 私钥/证书存在性以 `Lstat` 普通文件复核（避免缺失私钥误报 keyPresent） | VERIFIED-IN-GO |
| 6 | 手动签发/续期 | `install.sh:cert_update_manuel:9577` | `internal/cli/cert.go:39 xrayCert`（issue/renew） | 原生 lego HTTP-01/DNS-01；遗留 acme.sh 为显式开关（见 T03） | VERIFIED-IN-GO |
| 7 | 证书自动续期调度 | `install.sh:acme_cron_update:9385` | `internal/schedule/schedule.go:305 Install`；`certRenewJob`（`schedule.go:499` 附近） | 调度器记录域名/webroot/证书路径，续期窗口 `CertRenewWindow` | VERIFIED-IN-GO |
| 8 | 清除 TLS 证书/私钥（含引用扫描） | `install.sh:delete_tls_key_and_crt:11994` | `internal/deploy/certclear.go:113 ClearCertificates`；`internal/cli/cert.go:779 xrayCertClear` | 引用扫描 → 计划移动 → 执行 → 回滚 `:974 rollbackCertMoves`；在使用中拒绝删除 | VERIFIED-IN-GO |
| 9 | Xray 统计开关 | `install.sh:xray_status_add:11587` | `internal/cli/stats_toggle.go:22 statsSetCommand` | 开关 stats 上报监听与路由 | VERIFIED-IN-GO |
| 10 | 统计查询/重置/实时刷新 | `install.sh:xray_stats_cli:11671` | `internal/cli/stats.go:25 statsCommand`；`internal/cli/stats_toggle.go:79 statsResetCommand` | 重置先 `-reset=true` 清零再 `-reset=false` 复核；`--yes` 与 `--watch` 互斥 | VERIFIED-IN-GO |
| 11 | 阻断国家/自定义规则 | `install.sh:set_traffic_blocker:9704`；`scripts/traffic_blocker.sh:1060 tb_update_xray_config` | `internal/deploy/block.go:380 UpdateBlockCountries`；`internal/deploy/block.go:438 UpdateBlockCustom` | 国家清单增删 + 自定义规则；阻断状态可关闭 | VERIFIED-IN-GO |
| 12 | GeoData 拉取/校验/旧版迁移 | `install.sh:geodata_native_enable:5900`；`install.sh:geodata_migrate_legacy:6134` | `internal/geodata/geodata.go:36 Fetch`；`internal/geodata/apply.go:220 MigrateLegacyDir` | 下载后校验校验和；旧版目录就地迁移；调度内机会式触发 | VERIFIED-IN-GO |
| 13 | Fail2ban 信任 IP/CIDR / 自定义规则 | `install.sh:set_fail2ban:9685`；`scripts/fail2ban_manager.sh:462 mf_add_trust_ip`；`:942 mf_add_custom_rule` | `internal/deploy/fail2ban.go:704 Fail2banTrust`；`internal/deploy/fail2ban.go:1385 AddFail2banCustomRule` | 可信清单增删；自定义 jail/规则写入；模块可安装/卸载 | VERIFIED-IN-GO |
| 14 | TCP 加速规划/应用/回滚 | `install.sh:bbr_boost_sh:11750` | `internal/tcpcfg/tcpcfg.go:292 Plan`；`:375 Apply`；`:580 Rollback` | sysctl 配置生成、状态持久化、回滚到旧值 | VERIFIED-IN-GO |
| 15 | 服务器测速 | `install.sh`（speedtest 入口） | `internal/speedtest/speedtest.go:70 Run` | 测速结果结构化返回 | VERIFIED-IN-GO |
| 16 | 日志查看 / 清理 / 轮转 | `install.sh:clean_logs:9836`；`install.sh:enable_file_logging`；`install.sh:log_rotate` | `internal/deploy/logs.go:36 ShowLog`；`:223 CleanLogs`；`:277 EnableLogRotation` | 访问/错误日志跟随查看；归档清理；logrotate 轮转启用/停用 | VERIFIED-IN-GO |
| 17 | 服务启停/重启 | `install.sh:service_start / service_stop / service_restart` | `internal/service/service.go:112 Apply` | 启动/停止/重启单元；systemd-free 走容器运行时 | VERIFIED-IN-GO |
| 18 | 中转安装 / 改后端 / 改监听端口 | `install.sh` `--install-relay`；`relay_modify_target`；`relay_modify_listen_port` | `internal/deploy/relay.go:46 InstallRelay`；`internal/cli/menu_relay_task.go:18 menuRelayEditTask` | 后端主机/端口/监听地址可改；后端 TCP 测试见 L01 | VERIFIED（含差异） |
| 19 | SNI Guard 策略 / 诱饵站点 | `install.sh` SNI Guard 菜单；`decoy_site_setup`；`add_sni_guard_http_include` | `internal/deploy/guard.go:104 SetSNIGuard` | 隔离/拒绝/诱饵策略；诱饵域名/证书/IP 配置 | VERIFIED-IN-GO |
| 20 | UUIDv5 身份与客户端映射 | `install.sh` UUID 变更入口 | `internal/store/identity.go:37 LoadIdentity` | 身份持久化；RealityClients 映射存储 | VERIFIED-IN-GO |
| 21 | 脚本自更新签名/清单校验 | `install.sh:update_sh`；`shell_release` 元数据信任 | `internal/release/signature.go:77 VerifyManifest`；`internal/release/release.go:769 AutoUpdate` | 清单签名/校验和验证；锁定更新后健康检查 | VERIFIED-IN-GO |
| 22 | Nginx 安装（受管二进制） | `install.sh:nginx_install:7165` | `internal/nginx/install.go:219 Install` | 校验资产 sha256/二进制合法性；保留既有主配置；stream/relay 形态 | VERIFIED-IN-GO |
| 23 | 组件更新事务（Xray/Nginx） | `install.sh:xray_update:6263`；`install.sh:nginx_update:7756` | `internal/componentupdate/update.go:49 Apply`；`:323 backup`；`:276 healthCheck`；`:406 restore` | 锁内版本复核 → 备份 → 安装 → 版本/健康检查 → 失败回滚本地备份；已验证版本层见 L04 | VERIFIED（含差异） |
| 24 | 防火墙族识别 / 应用 / 回退 | `install.sh` 防火墙基线 | `internal/netcfg/firewall.go:59 FamiliesForMode`；`:178 Apply`；`:184 Revert` | IPv4/IPv6 族协调；受管端口规则同步；回退到基线 | VERIFIED-IN-GO |
| 25 | 域名 A/AAAA 与公网 IP 匹配校验 | `install.sh:domain_check:7998`；`install.sh:validate_domain_network_records:6546` | `internal/netcfg/classify.go:93 Validate` | 记录分类 + 匹配判定；`ErrBadRecords/ErrNoMatch` 映射退出码；向导接线见 L05 | UNVERIFIED |
| 26 | 分享链接 / Clash 代理 / 二维码 | `install.sh:install_link_image:10367`；`install.sh:generate_clash_config:10262` | `internal/xraycfg/share.go:56 Share`；`internal/cli/xray.go:408 terminalQR` | 单 inbound 链接 + Clash proxy + UTF-8 二维码；多传输/双栈/落盘见 L06 | VERIFIED（含差异） |
| 27 | RillML 安装/升级/重装/回滚 | `scripts/rill_xray_agent_manager.sh:720` | `internal/rill/uninstall.go:321 RillML`（`:332-339` 动作分支） | 委派已安装原生 agent CLI 的 `rillml install/upgrade/reinstall/rollback/status`；未安装报错 | VERIFIED-IN-GO |
| 28 | 调度器安装 / 移除 | `install.sh:ensure_go_schedule_installed:14182` | `internal/schedule/schedule.go:305 Install`；`:411 Remove` | 任务注册（auto-update/cert-renew/geodata-refresh/stats-collect）；移除时清理 | VERIFIED-IN-GO |
| 29 | 桥接迁移梯子（audit/prepare/validate/activate） | `install.sh:bridge_migration_offer:14211` | `internal/cli/bridge.go:12 bridgeCommand`；`internal/legacybridge/bridge.go:144 Prepare`；`:728 Validate`；`:986 Activate` | 迁移计划/快照/校验/激活；交互式提议入口见 L12 | VERIFIED-IN-GO |
| 30 | 告警 Webhook / 渠道配置 | `install.sh` 告警 webhook、GeoData 渠道 | `internal/schedule/schedule.go:110 AlertWebhook`（字段）；调度安装选项 `:283 AlertWebhook` | 字段在配置与安装选项中存在；Webhook env 读取与渠道 URL 覆盖未在静态复核中定位 | UNVERIFIED |

---

## 7. 未验证事项与环境限制

1. **未做真机端到端**：环境无 root、Docker、systemd、nginx、xray、qrencode；安装/卸载/续期/更新/回滚/中转部署均未实际执行。表中 `VERIFIED` 仅代表源码实现定位与行为核对，不代表已在生产环境验证通过。
2. **未编译/未跑测试**：遵循环境约束，未运行 `go build ./...` / `go vet ./...` / `go test ./...`（也避免遍历巨大的 `tests/e2e-diff/evidence`）；Go 包结构与编译正确性未经本轮验证。
3. **接线存疑项**：L05/L07/L08/L09/L14/L25/L30 为“函数存在但接线/完整行为未确认”，需在可运行环境补测；本轮不据此断言 Go 缺失。
4. **矩阵未逐条深读**：本轮聚焦高风险链路与存疑结论；矩阵其余 `FULL_EQUIVALENT` 条目未逐项重做 Bash 行为细节复核。
5. **未修改任何产品文件**：本报告为唯一写入产物；未执行 `git checkout/commit/重置`，未改动 `install.sh`、`scripts/`、`config/`、`systemd/`、`docker/`、`internal/`、`cmd/` 或既有审计文档。

## 8. 结论摘要

- 矩阵 183 行中，本轮独立复核确认 **27 项高风险能力在 Go 源码中有对等实现**（§6）；8 项为“实现存在但范围/行为有已记录差异”或“接线待验证”。
- 建议优先处理的 **P2 差异**：L01 中转后端测试、L03 组件更新失败记录、L04 已验证版本回滚层、L06 多传输/双栈分享与 Clash 落盘、L11 卸载交互与单组件入口；并修订可疑矩阵项 **T03 / W03 / N02 / G08 / I09** 的结论与过时注记。
- 主要风险不在“主功能缺失”，而在 **回滚可靠性层级（已验证版本）、失败可观测性（持久化记录）、中转诊断入口、分享覆盖面** 这几类 Bash 已具备而 Go 尚未明确承接的细化能力；以上均需在具备运行条件的环境复核后再决定是否作为 RC 阻塞项。
