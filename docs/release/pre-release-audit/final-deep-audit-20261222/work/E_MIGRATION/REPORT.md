# E_MIGRATION — 迁移与数据完整性独立审计报告

- **审计角色**：Agent E（迁移 / 备份 / 恢复 / 回滚 / 数据完整性）
- **审计日期**：2026-12-23
- **审计对象**：`Xray_bash_onekey` Go 管理器（Bash v3.3.7 → Go 迁移桥、备份/恢复、metadata import/export、事务日志与崩溃恢复）
- **工作目录**：`work/E_MIGRATION/`（本目录）；构建产物与一次性沙箱在 `/tmp/idleleo-audit-e/`，未写宿主。
- **配套文件**：`findings.json`（E-01 … E-08，含 P0–P3、file:line、证据、修复建议）、`evidence/`（原始命令输出、快照与单元测试记录）。

## 1. 方法与环境

1. 通读 `internal/legacybridge/`、`internal/backup/`、`internal/store/`、`cmd/idleleo-recover/`，梳理 prepare/audit/activate/deactivate/status/recover、备份恢复、metadata 镜像、事务日志路径。
2. 在隔离沙箱根目录（`--root`，内含 `.idleleo-phase01-sandbox` 标记）构造 Bash 风格安装夹具，**不触碰宿主**；所有被管文件路径均落在沙箱根内。
3. 构建：`GOMAXPROCS=1 GOFLAGS=-mod=vendor GOPROXY=off go build -buildvcs=false`，产物 `/tmp/idleleo-audit-e/idleleo`、`/tmp/idleleo-audit-e/idleleo-recover`。
4. 每个用例记录输入夹具、命令、退出码、原始输出；对关键状态在前后做语义快照（受控文件 SHA256 清单），逐文件比对。
5. 已跑既有单元测试：`internal/legacybridge` ok 5.953s、`internal/backup` ok 0.343s（`evidence/e13-unit-tests.txt`）。

> 命令形式：`idleleo --root <sandbox-root> bridge <prepare|audit|validate|activate|deactivate|status|recover>`；备份：`idleleo --root <sandbox-root> backup <create|verify|restore|recover>`。

## 2. 场景表（输入 / 输出 / 结论）

### 2.1 Bridge 审计与迁移主路径（Reality / raw / node）

| 用例 | 夹具输入 | 命令与观察 | 结论 | 证据 |
|---|---|---|---|---|
| E-01 审计可转换 | install_config（role=node, tls=Reality, transport=raw, host=node.example.com, port=443, 2 个 reality_clients）；runtime config 含 2 client、Reality privateKey/shortIds/serverNames、自定义 dns/routing/outbounds；cert 目录含 xray.crt、xray.key(0644)、`.user-managed`；旧 geo 目录；systemd xray/nginx 单元；root crontab 4 条项目行 + 1 条无关行 | `bridge audit --json`：verdict=needs-fix，role=node，tls=Reality，transport=raw，userCount=2，port=443，customDns/customRouting/customOutbounds=true；certFiles 含 `.user-managed`/xray.crt/xray.key；customItems 含 2 条自定义段、user-managed-cert、legacy-geo-dir；projectCronLines=4；legacyVersion=3.3.7，xrayVersion=25.10.30 | 用户/UUID/shortId/密钥/域名/端口/自定义 dns-routing-outbounds/外部自管证书/旧 geo/cron/单元均被识别；唯一需修复项为私钥权限 0644→0600 | `e01-audit.json` |
| E-02 未确认自定义项拒绝 | 同 E-01，不带 `--acknowledge-custom` | `bridge prepare …`：退出码 6，提示 “5 custom item(s) need explicit human merge acknowledgment”；沙箱内无 `var/lib/idleleo/bridge/` 状态目录 | 未确认自定义内容时**拒绝进入**，不静默成功；原环境未被改写 | `e02-prepare-noack.exit/.err/.json` |
| E-03 Prepare 落盘 | 同 E-01，`--acknowledge-custom` | prepare 退出 0：state=PREPARED，candidateSha256 本地计算（未钉清单），recoverySha256 记录；写入 plan/snapshot/journal、metadata、identity；warnings 含自定义项确认、私钥权限收紧、候选未钉清单、2 条保留 cron、自动更新降级说明 | 迁移前证据快照、metadata 与身份侧car 落盘；降级项有显式提示 | `e03-prepare.json`、`e03-prepare.exit` |
| E-03b Prepare 重复进入 | E-03 之后再次 prepare | 退出 0，state=PREPARED；journal steps 重复 PREPARING/PREPARED，VALIDATED 被覆盖 | **问题**：Prepared/Validated 可重入并覆盖回滚证据（见 E-02） | `e03b-prepare-repeat.json/.exit` |
| E-04 Validate 预检 | E-03 状态，配 stub xray/nginx（退出 0） | `bridge validate --xray … --nginx …`：退出 0；xrayExit=0、nginxExit=0、candidateExit=0、candidateStatusExit=0、candidateInstalled=true、candidateMatchesMetadata=true、runtimeSha256 与 runtime 文件一致、rillStatus=absent、rillUnchanged=true | 候选二进制可在沙箱加载转换后的 metadata，且与 runtime 摘要一致；校验器本身为 stub，真实 schema 校验未覆盖（E-08） | `e04-validate.json/.exit` |
| E-05 Activate 提交 | 全新夹具 A2：prepare→validate→activate | activate 退出 0，state=COMMITTED；entry 由普通脚本变为指向 `opt/idleleo/bin/idleleo` 的符号链接；removedCronLines=2（geo_update、xray_stats）；retainedCronLines=auto_update/ssl_update；scheduledJobs=auto-update/cert-renew/geodata-refresh/stats-collect；degradedJobs 1 条；runtimeSha256 与迁移前一致；permissionFixes=1；certRenewalWriterHandedOff=false；rillUnchanged=true | 入口切换、cron 清理/保留、权限收紧完成；runtime config 字节不变；未执行的 Go 等效任务以降级项显式列出 | `e05a-prepare-A2.json`、`e05b-validate-A2.json`、`e05c-activate-A2.json/.exit`、`e05-pre-activate-A2.snapshot`、`e05-post-activate-A2.snapshot` |
| E-05b 已迁移环境拒绝 | 对 E-05 已提交环境再次 audit | verdict=blocked，finding=`already-migrated` | 已切换 Go 入口的环境不会被二次迁移 | `e12-audit-already-migrated.json` |
| E-06 Status / 已提交不可回退 | 已提交的 A2；故障回滚后的 B | `bridge status` 显示 COMMITTED；`idleleo-recover --root A2` 退出 3：“migration is committed; no implicit reverse”；对 ROLLED_BACK 状态再 recover 退出 0（幂等，无动作） | 已提交事务不做隐式反向；已回滚状态可重复 recover 收敛 | `e12-recover-committed.json/.err`、`e12-recover-rolledback.json/.err` |

### 2.2 故障注入与回滚（rootB）

| 用例 | 夹具输入 | 命令与观察 | 结论 | 证据 |
|---|---|---|---|---|
| E-07 激活中途崩溃 | 全新夹具 B：prepare→validate→`activate --fault=after-entry-switch` | activate 被 SIGKILL，退出 137；journal state=ACTIVATING，已记录 10 步证据 | 崩溃点在入口切换之后、cron 重写之前，证据链已落盘 | `e07a-prepare-B.json`、`e07b-validate-B.json`、`e07c-activate-fault.json` |
| E-07d Recover 回滚 | 对崩溃后的 B 运行 `idleleo-recover --root B` | recover 退出 0：previousState=ACTIVATING，state=ROLLED_BACK，actions=[restored 1 file mode(s), restored entry, restored project cron lines]，requiresManual=false，rillUnchanged=true | 入口、cron、私钥权限按快照还原；语义比对见 §3 | `e07d-recover-B.json/.exit/.err`、`e07-pre-prepare-B.snapshot`、`e07-post-recover-B.snapshot` |

### 2.3 备份 / 验证 / 恢复 / 跨模式修剪（rootC/D/E/F）

| 用例 | 夹具输入 | 命令与观察 | 结论 | 证据 |
|---|---|---|---|---|
| E-08 备份创建 | 夹具 C（Reality），先 `metadata import` | `backup create --out C-backup.tar.gz`：退出 0，files=10，archiveSha256=33da…，sensitive=true | 备份覆盖 conf/cert/v1/单元/crontab 等 10 个被管文件 | `e08-backup-create.json/.exit` |
| E-08 备份校验 | 同上归档 | `backup verify`：退出 0，entries=10，includeGeodata=false；条目含 `.user-managed`、xray.crt、xray.key、install_config.json、config.json、identity.json、metadata.json、nginx.service、xray.service、crontab；identity 0600、metadata 0640 | 清单与内容哈希一致；身份/元数据权限正确 | `e08-backup-verify.json` |
| E-08 内容篡改检测 | 解压归档，改 config.json 内容，保持清单原样重打包 | verify 退出 1：“archive content does not match its manifest: etc/idleleo/conf/xray/config.json” | 内容篡改被拒绝，错误明确 | `e08-verify-tampered.err/.json` |
| E-08 清单篡改检测 | 保持文件原样，把清单内 SHA256 全改为 0 | verify 退出 1：“archive content does not match its manifest: etc/idleleo/cert/.user-managed” | 清单侧篡改同样被检测 | `e12-verify-manifest-tampered.err/.json` |
| E-08 恢复到空环境 | 全新沙箱 D；先 dry-run 再 `restore --yes` | dry-run 10 条（unchanged/add）；真实恢复退出 0，files=10，preBackup 自动生成到 `etc/idleleo/backup/pre-restore-…tar.gz`；restored 列出 10 文件 | 跨环境恢复成功；恢复前自动留底；D 与 C 受控文件语义一致（差异仅 D 的 pre-restore 备份） | `e08-restore-dryrun-D.json`、`e08-restore-D.json/.exit`、`e08-snapshot-C.snapshot`、`e08-snapshot-D.snapshot` |
| E-08 重复恢复幂等 | 对 D 再次 `restore --yes` | 退出 0，restored 计数 10；受控文件无新增差异 | 重复恢复幂等，不产生二次改写 | `e08-restore-D-repeat.json/.err` |
| E-08 跨模式修剪 | 夹具 E 预埋陈旧脚本文件：nginx/00-xray.conf、nginx/relay-stream.conf、xray/status_config.json；另放自定义 nginx/99-custom.conf | 恢复 C 归档后：00-xray.conf、relay-stream.conf、status_config.json 被移除；99-custom.conf 保留；config.json 与归档一致 | 归档内不存在的脚本所有文件被修剪；未知自定义文件不误删 | `e08-restore-E-prune.json/.err` |
| E-09 恢复中途崩溃收敛 | 夹具 F：`IDLELEO_RESTORE_FAULT=after-half` 执行 restore | 退出 137；事务日志 state=APPLYING，files=10 | 中断点有事务记录 | `e09-restore-fault-F.json/.err` |
| E-09 恢复后 recover | 对 F 运行 `backup recover` | 退出 0：state=APPLYING→rolled-back，converged=true，warnings=[]；受控文件与恢复前一致（残留项见 E-06） | 被中断的恢复可收敛回滚，原环境受控文件不被破坏 | `e09-recover-F.json/.err`、`e09-pre-restore-F.snapshot`、`e09-post-recover-F.snapshot` |

### 2.4 Metadata Import / Export / Deactivate（rootG/H）

| 用例 | 夹具输入 | 命令与观察 | 结论 | 证据 |
|---|---|---|---|---|
| E-10 导入 | 全新夹具 G Reality | `metadata import`：退出 0，state=IMPORTED，provenance=legacy，role=node，tls=Reality，transport=raw，runtimeSha256 与 runtime 文件一致，sourcePath=install_config.json，sourceSha256 记录 | 元数据从 Bash 侧car 生成，runtime 摘要入镜像 | `e10-import-G.json/.err` |
| E-10 重复导入拒绝 | G 上再次 import | 退出 3：“manager metadata already exists; import never overwrites the single source of truth” | 单一事实来源不被覆盖 | `e10-import-G-repeat.err/.json` |
| E-10 导出一致性 | G（未漂移） | `metadata export`：matchesMetadata=true，metadataRuntimeSha256 与 runtimeSha256 一致 | metadata↔runtime 镜像一致 | `e10-export-G.json` |
| E-10 漂移检测 | 改动 runtime config 后导出 | matchesMetadata=false，runtimeSha256 变化 | 漂移可被识别并阻止后续交回 | `e10-export-G-drift.json` |
| E-10 漂移时 Deactivate 拒绝 | 带漂移导出执行 deactivate | 退出 6：“the runtime config changed since the export; export again before deactivating” | 漂移环境不允许交回 Bash | `e10-deactivate-G-drift.err/.json` |
| E-10 干净 Deactivate | 全新夹具 H：import→export→deactivate | 退出 0，state=RELEASED；actions=[no bridge transaction found; released manager metadata without touching entry or cron, archived manager metadata to …/snapshot/metadata.deactivated.json]；入口脚本与 crontab 原样保留 | 无事务的纯 metadata 交回：仅归档元数据，不动入口/cron；identity 残留见 E-05 | `e10-import-H.json`、`e10-export-H.json`、`e10-deactivate-H.json/.exit`、`e10-pre-deactivate-H.snapshot` |
| E-10 重复 Deactivate 拒绝 | H 上再次 deactivate | 退出 3：metadata 不可读（已归档） | 不重复归档 | `e10-deactivate-H-repeat.err/.json` |

### 2.5 不支持 / 异常配置（必须明确拒绝，不得静默成功）

| 用例 | 夹具输入 | 命令与观察 | 结论 | 证据 |
|---|---|---|---|---|
| E-11 XTLS 旧协议 | tls=XTLS | audit verdict=blocked，finding=`legacy-xtls-removed`；prepare 退出 3：“migration blocked by audit” | 已移除协议被阻断，不静默迁移 | `e11-audit-XTLS.json`、`e11-prepare-XTLS.err/.json` |
| E-11 未知 TLS | tls=Shadowsocks（未知） | audit verdict=blocked，finding=`legacy-tls-unknown`；prepare 退出 3 | 未知配置被阻断 | `e11-audit-Unknown.json`、`e11-prepare-Unknown.err/.json` |
| E-11 缺安装侧car | 删除 install_config.json | audit blocked，finding=`legacy-metadata-missing` | 缺元数据拒绝迁移 | `e11-audit-missing.json` |
| E-11 空用户 | runtime inbound clients=[] | audit blocked，finding=`runtime-users-empty` | 无用户拒绝迁移 | `e11-audit-nousers.json` |
| E-11 Reality 缺私钥 | 删除 realitySettings.privateKey | audit blocked，finding=`reality-key-missing` | 密钥缺失拒绝迁移 | `e11-audit-nokey.json` |
| E-11 Relay 角色 | role=relay，relay-stream.conf，tls=None | audit verdict=needs-fix，role=relay，transport=stream，relayConf 指纹记录；prepare→validate→activate 退出 0，state=COMMITTED；metadata：runtimeConfigPath=""，runtimeSha256=""，ownedResources 含 relay-stream.conf/cert/nginx/nginx.service | Relay 模式可迁移，无 runtime 摘要时以空值记录；Nginx 相关单元保留 | `e11-audit-relay.json`、`e11-prepare-R.json`、`e11-validate-R.json`、`e11-activate-R.json` |

## 3. 语义比较结果（前后快照逐文件比对）

快照方法：受控文件清单（排除 bridge 状态、事务、日志、临时目录）按 SHA256 列示，前后 diff。

### 3.1 迁移成功（rootA2：prepare 前 → activate 后）

| 类别 | 结果 |
|---|---|
| Runtime config（etc/idleleo/conf/xray/config.json） | **字节级一致**，SHA256 `a1e4dfb7…`；迁移未改写运行配置 |
| 身份侧car（identity.json） | 新增；2 个 UUID（1111…/2222…）及各自 shortIds、spiderX 全部保留 |
| Metadata（v1/metadata.json） | 新增；记录 role/tls/transport/runtimeSha256/ownedResources；install 段保留 port 443、target、serverNames、idc、spiderX、engineVersion（**未保留 host、balanceRole、redirectPort，见 E-01**） |
| 入口脚本（usr/bin/idleleo） | 普通脚本 → 符号链接到 `opt/idleleo/bin/idleleo`；安装二进制与候选二进制就位 |
| Crontab | geo_update、xray_stats 两条项目行移除；auto_update、ssl_update 保留；无关 housekeeping 行保留 |
| 私钥权限 | xray.key 0644 → 0600（权限修复记录 1 条） |
| 调度单元 | 新增 idleleo-schedule.service/.timer、idleleo-alert.service；Go 等效任务清单落盘 |
| 证书 / 旧 geo 目录 | 原样保留（自定义项，未被自动改写或移动） |

### 3.2 故障回滚（rootB：prepare 前 → recover 后）

| 类别 | 结果 |
|---|---|
| Runtime config | **字节级一致**，SHA256 `a1e4dfb7…` |
| 入口脚本 | 还原为普通脚本（45 字节，0755），与快照一致 |
| Crontab | 4 条项目行 + 1 条无关行内容集合还原；**行序被重排**（无关行前置，见 E-07），哈希与原件不同 |
| 私钥权限 | 0600 还原为 0644 |
| 残留暂存状态 | `opt/idleleo/bin/idleleo`、`idleleo.candidate`、`opt/idleleo/recovery/idleleo-recover`、`legacy-install.sh`、`v1/identity.json`、`v1/metadata.json` **未清理**（见 E-03） |

### 3.3 备份恢复（rootC → rootD）

| 类别 | 结果 |
|---|---|
| 10 个受控文件 | 内容、模式、权限在 D 与 C 间一致；唯一差异是 D 自动生成的 pre-restore 备份归档 |
| 重复恢复 | 幂等，无二次改写 |

### 3.4 中断恢复（rootF：恢复前 → recover 后）

| 类别 | 结果 |
|---|---|
| 受控文件 | 与恢复前一致；事务日志收敛为 ROLLED_BACK |
| 残留 | `var/tmp/restore-2474520868/` 暂存目录未清理（见 E-06） |

## 4. 数据丢失 / 静默成功风险汇总

| 编号 | 级别 | 风险 | 状态 |
|---|---|---|---|
| E-01 | P1 | install_config 的 `host`、`reality_balance_role`、`redirectPort` 未镜像到 metadata：Reality 分享主机名回退可能落空；balance 主/备角色丢失，Nginx 前端归属可能误判 | open，需补字段与 round-trip 夹具 |
| E-02 | P2 | Prepare 在 PREPARED/VALIDATED 可重入，覆盖快照/计划/元数据并把 VALIDATED 重置为 PREPARED；回滚证据链可被改写 | open |
| E-03 | P2 | 激活故障回滚后暂存 Go 二进制、metadata、identity、计划、快照残留；交回 Bash 后易混淆“迁移过”与“原始 Bash” | open |
| E-04 | P2 | 备份记录 SourceArch/SourceOS，恢复不校验；跨架构恢复静默通过，ELF 不匹配无警告 | open |
| E-05 | P3 | Deactivate 后 identity.json 残留 v1/，未随 metadata 归档 | open |
| E-06 | P3 | 中断恢复的 stage 目录在 recover 后未清理 | open |
| E-07 | P3 | crontab 恢复重排行序；内容集合一致，非字节级还原 | open |
| E-08 | P3 | ACME/证书交接、真实校验器、ws/grpc/xhttp 传输、服务属主 chown、geo 备份范围未端到端验证 | unverified |

**未发现 P0**：未观察到迁移后服务静默损坏、受控数据被静默清除或“报错却被当作成功”的路径；拒绝路径（未确认自定义、未完成事务、漂移、已迁移、篡改归档、空用户、缺密钥、未知协议）均给出明确错误码与提示。

## 5. 边界与未验证项

1. **校验器为 stub**：`validate` 中的 xray/nginx 检查使用退出 0 的占位脚本；真实配置 schema 校验、实际服务加载未覆盖。
2. **ACME / 证书交接未端到端**：夹具中证书续期库存 `inventoryComplete=false`，activate 后 `certRenewalWriterHandedOff=false`；lego 账户导入、续期回滚、外部自管证书（`.user-managed`）与 Go 证书流程并存的场景未在沙箱跑通。
3. **传输模式覆盖不足**：夹具仅覆盖 raw/Reality、raw/TLS、relay/stream；ws/grpc/xhttp 的路径、端口、用户配置迁移未验证。
4. **服务与属主**：systemd 单元启用/状态、xray/nginx 服务账号属主 chown 在沙箱内为 `sandbox-not-queried`；非 root 环境的恢复权限未实测。
5. **Geo 目录备份范围**：默认备份 geo 目录为 `etc/idleleo/share/xray`；旧位置 `etc/idleleo/geo` 作为已确认自定义项保留，不在默认备份范围；迁移后应核实 GeoData 文件位置与路由规则。
6. **Relay 配置**：仅验证单 TCP 目标 relay-stream.conf；relay 后端列表、平衡目标迁移未覆盖。
7. **网络隔离**：夹具未发起真实下载/更新；自动更新、GeoData 刷新、统计采集等 Go 调度任务的运行期行为不在本次迁移审计范围。

## 6. GO / NO-GO 差距判断（供发布审计汇总）

- **主路径可迁移性**：Reality node 与 relay 的 prepare→validate→activate→status→recover 闭环在隔离夹具中通过；runtime config、用户/UUID/shortId/密钥/cron/单元/权限的前后语义比对一致；备份校验、篡改检测、跨环境恢复、中断收敛、重复恢复幂等均通过。
- **发布前建议闭环**：
  1. 修复 E-01：补齐 metadata 字段导入，补 balance primary/secondary 与 Reality/TLS round-trip 夹具；
  2. 修复 E-02/E-03：收敛事务状态守卫与回滚后暂存清理；
  3. 修复 E-04：恢复侧架构/系统校验；
  4. 按 E-08 清单补 ACME 交接、真实校验器、非 raw 传输、服务属主与 geo 范围验证；
  5. E-05/E-06/E-07 为卫生项，可随上述修复一并处理。
- **审计局限**：以上结论基于隔离沙箱夹具与既有单元测试；真实主机（systemd、服务账号、ACME 账户、网络更新）行为需在发布候选环境复验。
