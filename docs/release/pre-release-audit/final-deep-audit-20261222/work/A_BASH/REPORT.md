# Agent A — Bash 基准功能考古报告

> 独立审计角色：**Agent A（基准实现功能考古 / Bash）**
> 范围：仅 Bash 基准（`install.sh` 稳定 tag v3.3.7 ↔ main，及 `scripts/`、`config/`、`systemd/`、`repository_files/`、`docker/` 等 Bash 资产）。
> 约束遵守：产出前未阅读 Go 实现源码、既有 04/05 对照矩阵、既有功能清单；未修改任何产品代码或其他目录，仅写入本目录 `work/A_BASH/`。

## 1. 交付物

| 文件 | 内容 |
| --- | --- |
| `bash-inventory.json` | 细粒度用户能力清单，**434 条**，每条含 `id / category / entry / source / behavior / defaults / conditions / stable_or_main / verification_hint`。 |
| `coverage.json` | 范围证明：`install.sh` 函数/分支/交互统计、541 个函数起止行、55 个 Bash 资产清单（角色+行数）、v3.3.7↔main 差异块。 |
| `REPORT.md` | 本报告：摘要、覆盖统计、版本实质变化、易漏独立能力线索、局限。 |

## 2. 清单摘要

- **总条目**：434（install.sh 来源 385，其他资产来源 49）。
- **分类**：30 个 `category`。
- **版本归属**：`both`（v3.3.7 与 main 一致）421 条；`main-only` 13 条（1 个 Dockerfile 实质变更 + 12 个 main 新增的 CI/验证脚本）。

### 2.1 分类分布（条数）

| category | 条数 | category | 条数 |
| --- | ---: | --- | ---: |
| ENV_VAR | 43 | LINK_EXPORT | 10 |
| DETECTION_VALIDATION | 35 | GEODATA | 8 |
| CLI_ONLINE | 33 | UNINSTALL_CLEANUP | 8 |
| RILL_AGENT | 30 | GO_BRIDGE | 8 |
| CONFIG_FIELD | 28 | INSTALL_PROFILE | 7 |
| SECURITY_METADATA | 27 | SERVICE_LIFECYCLE | 7 |
| BUILD_RELEASE_VERIFY | 23 | SYSTEMD_UNIT | 7 |
| MENU_SUB | 22 | FAIL2BAN | 6 |
| CLI_OFFLINE_MUTATION | 16 | CONTAINER | 6 |
| TRANSPORT_PROTOCOL | 16 | FIREWALL | 4 |
| UPDATE_ROLLBACK | 16 | TRAFFIC_BLOCKER | 4 |
| HIDDEN_INTERNAL | 14 | STATS | 4 |
| BACKUP_RESTORE_REINSTALL | 12 | I18N_ENV | 4 |
| EXTERNAL_RESOURCE | 12 | MENU_TOP | 3 |
| CLI_READONLY | 11 | CERT_ACME | 10 |

## 3. 覆盖统计（范围证明）

### 3.1 `install.sh`（17,683 行）

| 指标 | 数值 | 正则/口径 |
| --- | ---: | --- |
| 函数定义 | 541 | `NAME() {` 或 `function NAME {`（含 2 个 `function name() {`） |
| `case` 分支语句 | 169 | `^\s*case ` |
| 内置 `read` 交互提示 | 108 | 独立 `read` 内建 |
| `read_optimize` 助手提示 | 73 | 封装助手 `read_optimize` |
| 交互提示合计 | 181 | 内置 read + read_optimize |
| 关联数组 `declare -A` | 1 | — |

- 541 个函数的名称、起止行、行数完整落在 `coverage.json → functions`（函数行合计 17,617 行，其余为顶层/全局配置与数据）。
- 菜单/命令分发已逐一绑定：
  - **纯只读早期派发**：`-h/--help`、`-s/--show`、`--access-log`、`--error-log`、`--stats`、`--stats-watch`、`--rill-agent-status/diagnose/timeline/auto-status`、`--rill-integration-self-check`。
  - **离线 root 变更派发**：`--purge/--uninstall`、`--service-start/stop/restart`、`--stats-reset`、`--backup`、`--restore`、`--rill-agent*`（status/verify/mode/route-stage/auto-confirm/auto-revoke/fuse-ack/uninstall）、`--internal-geodata-migrate-legacy`。
  - **在线 `list()` 快捷参数**：`-1/--install-tls`、`-2/--install-reality`、`-3/--install-none`、`--install-relay`、`-4/--install-xtls`(已取消)、`-5/--add-upstream`、`-6/--add-servernames`、`-sg/--sni-guard`、`-au/--auto-update`、`-c/--clean-logs`、`-cs/-cu/-cau`、`-f/--set-fail2ban`、`--fail2ban-list/unban/trust-add/trust-del`、`-tb/--traffic-blocker`、`-l/--language`、`-n/--nginx-update`、`-p/--port-reset`、`-pt/--port-traffic`、`--stats/--stats-reset/--stats-watch`、`-u/--update`(`--yes/-y`、`--allow-major`)、`--internal-bridge-offer`、`-t/--target-reset`、`-tcp/--tcp`、`-tls/--tls`、`-uu/--uuid-reset`、`-xa/-xe`、`-x/--xray-update`、`--rill-agent-install`。

### 3.2 Bash 资产清单（55 个，12,116 行）

| 角色 | 数量 | 代表文件 |
| --- | ---: | --- |
| runtime-ensured-script（宿主运行时确保/下载/source） | 12 | `fail2ban_manager.sh`(1249)、`traffic_blocker.sh`(1393)、`file_manager.sh`(370)、`auto_update.sh`(515)、`ssl_update.sh`(313)、`geo_update.sh`(244)、`xray_stats.sh`(854)、`rill_xray_agent_manager/install/uninstall/verify/bootstrap.sh` |
| build-release-verify（发布/签名/契约工具，非宿主产品） | 14 | `sign_json_ed25519.sh`、`preflight_manifest/versions_signature.sh`、`checkout_external_repo.sh`、`merge_checked_pr.sh`、`check_shell_release_intent.py`、`cleanup_workflow_runs.py`、`generate_rill_host_contract.py`、`native_payload_check.py`、`release_automation.py`、`verify_rill_host_contract.py`、`verify_p1_nginx_native.sh`、`verify_p1_virtual_env.sh`、`verify_unverified_local.sh` |
| ci-verify（main 新增 CI 校验） | 9 | `scripts/ci/{arm64_user,arm64_vm,bbr,build_nginx_cache,docker,fail2ban,firewall,relay,systemd_container}_checks.sh` |
| config-template | 3 | `config/vless_tls.json`(71)、`vless_reality.json`(76)、`status_config.json`(26) |
| systemd-unit | 9 | Rill runtime/agent + xray-observe(service/path/timer) + apply(service/path) + auto-evaluate(service/path) |
| release-contract | 2 | `repository_files/rill_integration/HOST_CONTRACT.json`、`RILL_CANONICAL_PIN.json` |
| container | 4 | `docker/Dockerfile`(146)、`docker-entrypoint.sh`(162)、`fake-systemctl`(152)、`DOCKER.md`(117) |
| container-or-release | 2 | `docker-compose.yml`、`packaging/build-go-release.sh` |

> 配置模板在安装时由发布 raw 树下载（`config/vless_tls.json`、`vless_reality.json`、`status_config.json`）；仓库内 `config/` 为发布源模板。

## 4. v3.3.7 ↔ main 实质变化（仅 Bash 产品资产）

`git diff --name-status v3.3.7 HEAD -- install.sh scripts config systemd repository_files docker docker-compose.yml packaging`：

### 4.1 完全一致（未变）
- **`install.sh` 与 12 个 runtime 子脚本字节一致**（`git diff` 为空）。
- `config/`、`systemd/`、`repository_files/` 未变。

### 4.2 main 修改的产品文件（3 个）
| 文件 | 实质变化 |
| --- | --- |
| `docker/Dockerfile` | 基础镜像 `debian:bookworm-slim` → `debian:bookworm-20261218-slim`；`/usr/local/share/xray` 改为「存在则拷贝到 `/etc/idleleo/share/xray` 后删目录并软链」；新增 `v1/acme/alerts/schedule/backup/var/lib/idleleo` 目录；`VOLUME` 扩展对应条目。 |
| `docker-compose.yml` | 新增 6 个具名卷：`xray-v1 / xray-acme / xray-alerts / xray-schedule / xray-backup / xray-state`。 |
| `packaging/build-go-release.sh` | 版本 `0.2.0-phase04` → `0.3.0-rc.2`；发布资产清单新增 `linux-<arch>-recover`（recover 二进制）条目。 |

### 4.3 main 新增（12 个，均为 CI/验证脚本，不在宿主作为产品运行）
- `scripts/ci/` 9 个：arm64 用户态/全系统、bbr、nginx 缓存、docker、fail2ban、firewall、relay、systemd 容器校验。
- `scripts/verify_p1_nginx_native.sh`、`verify_p1_virtual_env.sh`、`verify_unverified_local.sh`。

> 说明：Go 源码、文档、测试在本次审计范围之外，未读取、未比对；上方差异仅覆盖 Bash 资产路径。

## 5. 可能被历史 183 项矩阵漏掉的独立能力线索

以下为静态考古中识别出的、颗粒度较细或易被「宽泛 PASS」合并的独立能力，建议在 Bash↔Go 对照矩阵中逐条复核是否已覆盖：

### 5.1 监听/网络与双栈
1. **ONLY 模式后端监听地址覆写**：`WS_BACKEND_LISTEN_ADDR` 可覆写后端入站监听；非法地址回退 `127.0.0.1`；TLS 模式固定回环（`modify_listen_address` / `resolve_ws_backend_listen_addr` / `is_valid_listen_address`）。
2. **双栈直连链接**：Reality/None + `dual` 且含 IPv6 时生成双栈直连链接（`dual_direct_ip`）；区分 IPv4/IPv6 链接。
3. **网络模式推断与能力探测**：`infer_network_mode_from_config`、`detect_public_network_capabilities`、`classify_resolved_ips`、`ensure_network_runtime_state`、`get_public_ip`。

### 5.2 Reality / SNI 防护
4. **SNI 防护三策略**：`isolate`(默认) / `decoy`(诱饵站点) / `reject`(拒绝)；decoy 产物就绪检查失败时**回退 isolate**；reject 占用 9404、decoy 占用 9444，端口冲突即报错（`sni_guard_policy_choose`、`decoy_site_setup`、`write_isolate/decoy_site_config`、`decoy_site_artifacts_ready`、`sni_guard_port_conflicts`、`decoy_conf_remove`）。
5. **Reality `minClientVer` 自动修补**：`reality_min_client_ver_repair` 校正到 1.0.0。
6. **Reality 材料生成**：`generate_reality_short_id`、`generate_spiderx`、`parse_reality_public_key`、`UUIDv5_tranc`；保留端口/端口号/活动端口三层校验（`is_reality_reserved_port`、`validate_reality_reserved_ports`、`validate_port_number`、`validate_active_ports`）。

### 5.3 证书 / ACME
7. **证书归属标记**：`.managed-by-idleleo` 标记；legacy acme 证书识别；`cert_has_manager_ownership` 判定是否本工具管理。
8. **续签调度断言与窗口校验**：`cert_renewal_scheduler_entries` 枚举 cron/`/etc/cron.d`/timer；`cert_renewal_window_ok` 校验 `Le_RenewalDays ≤ 60`；`assert_cert_renewal_scheduler` 断言调度存在且归属正确。
9. **legacy acme 与原生 webroot 双路径**：`ssl_install`、`acme`、`acme_cron_update`；`.user-managed` 跳过；续签前停/恢复 Nginx。

### 5.4 重装 / 备份 / 回滚事务
10. **重装失败自动回滚**：`reinstall_backup_create` + `reinstall_rollback_on_return`（RETURN trap，非零退出回滚事务备份）；`reinstall_validate_deploy`、`reinstall_verify_preservation`、`reinstall_finalize`、`restore_geodata_layout_selfheal`。
11. **重装编辑菜单**：`reinstall_edit_menu` 展示配置摘要，未选项目保持原值（主端口/传输/路径/target/serverNames）。
12. **目录备份/恢复**：`backup_directories`、`restore_directories`（含还原清单与 GeoData 自愈）。

### 5.5 GeoData
13. **旧版 GeoData 迁移 fail-closed**：`geodata_migrate_legacy` 迁移旧引用到原生布局；`geodata_legacy_cron_disable` 关闭旧 cron；迁移失败不静默保留旧引用。
14. **GeoData 状态四分**：`absent / invalid / managed / custom`；托管清单 `geodata_managed_json`（cron `0 3 * * 1` + geoip/geosite 资产）。

### 5.6 Fail2ban / Traffic Blocker
15. **信任列表持久化**：`--trust-add/--trust-del <jail> <ip-or-cidr>` 写入 ignoreip；IP/CIDR 校验；活动 jail 列举；配置自检、regex 自检；模块管理、自定义规则、增量封禁。
16. **阻断规则与既有策略保存恢复**：国家/地区代码增删；阻断前保存既有 domain strategy 与 sniffing，卸载/重置后恢复（`traffic_blocker.sh`）。

### 5.7 更新 / 健康检查 / 回滚分层
17. **分层健康检查**：`health_check_xray_update` / `health_check_nginx_update` / `health_check_shell_update`；`activate_nginx_update` 通过后激活；失败 `fallback_*_to_tested_version` 回退已测试版本。
18. **更新锁串行化**：`with_update_lock`（`/run/lock/idleleo-update.lock`）；自动更新失败记录 `update_failed.json`。
19. **二进制/配置备份恢复**：`backup_xray_binary`、`restore_xray_binary_backup`、`restore_nginx_backup`、`rollback_nginx_update`、`recover_failed_nginx_update`。

### 5.8 Rill Agent 生命周期 / Go 桥接
20. **Agent 全生命周期**：安装引导 → 重配置进入/离开 → 宿主健康/后置校验 → 卸载准备/意图原子写/提交/中止/完成；候选守卫（`core_candidate_guard`、`candidate_guard`）；三模式 `normal / observe-only / safe-disabled`。
21. **RillML 生命周期**：安装/升级/重装/回滚/状态；安装脚本 `--impl zig|python`（python 拒绝退出 64）；升级守卫失败退出 65；DESTDIR 支持。
22. **宿主契约与 canonical pin**：`HOST_CONTRACT.json`（contract/digest/hostOwnedFiles/schemaVersion 2）、`RILL_CANONICAL_PIN.json`（bundleSha256/canonicalCommit/canonicalDigest/三架构 nativeHelpers）。
23. **Go 归属拒绝 Bash 变更（防双写）**：`idleleo_go_refuse_bash_mutation`、`idleleo_go_offline_mutation_policy`；入口归属判断 `rxa_entry_is_go_managed`、`rxa_set_bash_entry`、`rxa_keep_committed_entry`。
24. **桥接迁移提议审计**：`bridge_migration_offer` / `bridge_install_manifest`；同意前零网络；输出迁移审计日志与容器接受标记；桥接清单按架构 `asset-linux-<arch>.json`。

### 5.9 容器 / 中转
25. **容器伪 systemd**：`fake-systemctl` 以 pid 文件记录启停状态，start/stop xray/nginx；`docker-entrypoint.sh` 支持 Go 容器 up/down/status、`_start_services/_start_cron/_f2b_configured`。
26. **中转 Stream TCP 透传**：`install_nginx_relay` 只做 TCP 转发，**不解析/不终止 TLS/REALITY，不在本机装 Xray**；中转防火墙同步 `relay_firewall_sync`；后端连通测试 `relay_test_backend`；中转卸载 `relay_uninstall` + Xray 残留清理 `relay_clean_xray_residue`。

### 5.10 安全 / 日志 / 校验
27. **元数据签名与 SHA 契约**：`verified_installer_metadata_valid`、`versions_metadata_pubkey/trust`、`load_versions`、`load_shell_release_metadata`、`release_sha_contract_required`；公钥可由 `IDLELEO_VERSIONS_PUBKEY_FILE` 覆盖。
28. **权限加固与最小提权**：服务用户/组、配置目录/文件权限、敏感文件权限、`xray_privilege_escalation`；运行时密钥权限加固。
29. **日志安全**：文件日志启用、轮转/归档、`log_echo_secure` 安全回显、`redact_diagnostic_text` 诊断脱敏、`safe_rm` 受控删除。
30. **健康探测矩阵**：`curl_local_connect` / `curl_local_connect_xhttp` / `tcp_local_connect` / `check_xray_local_connect` / `check_online_version_connect`；端口占用 `port_exist_check`、监听信息 `port_listener_info`、项目进程 PID 判断；IP 重叠 `ip_lists_overlap`、域名记录一致性 `validate_domain_network_records`。

### 5.11 配置字段 / 多入站 / i18n
31. **多入站并存追加**：`add_ws/grpc/xhttp_inbound` 在现有配置追加传输入站；TLS+Nginx 可叠加 ws/grpc/xhttp 及组合。
32. **i18n 目录源与英文回退**：`_xray_i18n_source_catalog`、`_xray_i18n_fallback_en`；语言由 `LANG/LC_MESSAGES/LC_ALL/LC_CTYPE`、`TEXTDOMAIN/TEXTDOMAINDIR` 影响。

## 6. 静态分析局限与未决项

1. **未动态执行**：本次以源码静态考古为主，仅做必要的只读探测；网络连通、证书签发、容器构建、Rill Agent 安装/卸载、自动更新等动态路径**未在真实/仿真环境逐项实测**。`verification_hint` 为建议探测路径，不代表已验证通过。
2. **辅助函数未逐条展开**：541 个函数中，校验/解析/工具类辅助函数未全部升级为独立清单条目；完整函数起止行见 `coverage.json → functions`。清单聚焦用户可感知能力与关键机制。
3. **未做 Bash↔Go 对照**：按约束未读 Go 源码、既有 04/05 矩阵与既有清单，因此本报告**不判断 Bash 能力在 Go 侧是否对等**；对等性需由后续对照环节完成。
4. **口径以源码为准**：环境变量、脚本内常量、退出码、监听地址/端口默认值均来自源码读取；仿真态变量（`FAKE_ACTIVE/FAKE_LISTEN` 等）主要服务测试/容器路径。
5. **附件未纳入核对**：随会话附件《全面审计 xray.txt》本次未读取；若后续矩阵需对齐该文件口径，需另行取回核对。
6. **未决人工项**：签名/发布/桥接迁移等需要人工批准或外部环境的动作，本清单仅标注能力存在与触发入口，不替代发布审计。

## 7. 关键路径

- 输出目录：`Xray_bash_onekey/docs/release/pre-release-audit/final-deep-audit-20261222/work/A_BASH/`
  - `bash-inventory.json`（434 条）
  - `coverage.json`（541 函数 + 55 资产 + 版本差异）
  - `REPORT.md`（本文件）
