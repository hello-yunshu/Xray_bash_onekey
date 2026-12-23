# B-GO 审计报告：Go 候选 50a277cbb 源码与入口审计

- 审计角色：Agent B（独立源码/入口审计）
- 审计对象：`Xray_bash_onekey` Go 实现（`cmd/`、`internal/`、`packaging/`、`systemd/`、`docker/`、`install.sh` 的 Go 入口部分）
- 基线：`go-v0.3.0-rc.2` tag → 当前 HEAD（候选提交 `50a277cbb`）
- 方法：直接阅读 Go 源码与分发文件，不以历史报告替代源码事实；可构建二进制并执行 `--help`、子命令帮助与只读探测，未写宿主。
- 配套清单：`go-inventory.json`（183 条，含 `id`/`category`/`entry`/`source`/`behavior`/`defaults`/`status`/`runtime_deps`）。
- 证据目录：`evidence/`（帮助、只读探测、diff 清单、测试结果、构建记录）。

## 1. 代码结构统计

| 指标 | 值 | 来源 |
|---|---|---|
| Go 非测试源文件 | 168 | `find cmd internal -name '*.go' ! -name '*_test.go'` |
| Go 测试文件 | 161 | `find cmd internal -name '*_test.go'` |
| 非测试源码行数 | 68,978 | 同上 |
| 测试源码行数 | 44,916 | 同上 |
| `internal/` 业务包数 | 30 | 目录枚举 |
| 主入口 | 3 | `cmd/idleleo`、`cmd/idleleo-recover`、`cmd/parity-adapter` |
| 命令白名单路径 | 108 | `internal/cli/flags.go` `commandFlags` |
| 菜单组 | 11（7 个顶层 + 4 个 6 号子菜单） | `internal/cli/menu.go:44-151` |
| 调度器作业 | 4 | `internal/schedule/schedule.go:85` |
| 持久化条目 | 22 | 见第 6 节 |
| 内置依赖（vendor） | go-acme、go-jose、miekg/dns、cenkalti/backoff、golang.org/x/{crypto,net,sys,text} | `vendor/` |
| 工具链 | go 1.27.4，`CGO_ENABLED=0`，`-trimpath -buildvcs=false` | `evidence/07-build.txt` |

### 1.1 三个 main 入口

| 入口 | 路径 | 作用 | 状态 |
|---|---|---|---|
| 主管理器 CLI | `cmd/idleleo/main.go:17` | 解析 `--root/--lang/--json/--help/--version`，转交 `cli.Run`，按命令码退出 | implemented |
| 恢复二进制 | `cmd/idleleo-recover/main.go:2` | 安装于 `/opt/idleleo/recovery/idleleo-recover`；收敛 bridge/事务中断，调用 `legacybridge.Recover` | implemented |
| 奇偶校验适配器 | `cmd/parity-adapter/main.go:1` | 仅向 Phase 00 L0 差分测试暴露 `internal/compat` 纯函数；**不是**管理入口 | implemented |

> 构建说明：未带 release `-ldflags` 时二进制版本号显示源码默认值 `0.2.0-phase04`；`packaging/build-go-release.sh` 在发布构建时通过 `-ldflags` 覆盖版本（`evidence/01-help.txt`、`evidence/07-build.txt`）。

## 2. 命令 / 子命令 / flag 完整表

下表覆盖 `commandFlags` 白名单全部 108 条路径；逐条 `source`/`behavior`/`defaults` 见 `go-inventory.json`。flag 词表以 `flags.go` 白名单为准；多行 `append()` 形式下 value/bool 的拆分在清单中为近似标注。

| 命令路径 | 源码 | 状态 |
|---|---|---|
| `status` | internal/cli/cli.go | implemented |
| `show` | internal/cli/cli.go | implemented |
| `config inspect` | internal/cli/cli.go | implemented |
| `change set-inbound-port` | internal/cli/cli.go | implemented |
| `change recover` | internal/cli/cli.go | implemented |
| `xray generate` | internal/cli/xray.go | implemented |
| `xray install` | internal/cli/xray.go | implemented |
| `xray uninstall` | internal/cli/xray.go | implemented |
| `xray recover` | internal/cli/xray.go | implemented |
| `xray share` | internal/cli/xray.go | implemented |
| `xray relay` | internal/cli/xray.go | implemented |
| `xray user list` | internal/cli/xray.go | implemented |
| `xray balance list` | internal/cli/balance.go | partial |
| `xray balance add` | internal/cli/balance.go | implemented |
| `xray balance remove` | internal/cli/balance.go | implemented |
| `xray tls` | internal/cli/nginxtls.go | partial |
| `xray guard show` | internal/cli/guard.go | implemented |
| `xray guard set` | internal/cli/guard.go | implemented |
| `xray cert clear` | internal/cli/cert.go | implemented |
| `xray cert status` | internal/cli/cert.go | implemented |
| `xray config edit` | internal/cli/xrayedit.go | implemented |
| `xray logs show` | internal/cli/xraylogs.go | partial |
| `xray logs clean` | internal/cli/xraylogs.go | implemented |
| `xray logs rotate` | internal/cli/xraylogs.go | implemented |
| `xray traffic` | internal/cli/traffic.go | implemented |
| `xray nginx-files` | internal/cli/nginxfiles.go | implemented |
| `xray block` | internal/cli/xrayblock.go | partial |
| `fail2ban status` | internal/cli/fail2ban.go | implemented |
| `fail2ban install` | internal/cli/fail2ban.go | implemented |
| `fail2ban uninstall` | internal/cli/fail2ban.go | implemented |
| `fail2ban banned` | internal/cli/fail2ban.go | implemented |
| `fail2ban unban` | internal/cli/fail2ban.go | implemented |
| `fail2ban trust add` | internal/cli/fail2ban.go | implemented |
| `fail2ban trust del` | internal/cli/fail2ban.go | implemented |
| `fail2ban jail enable` | internal/cli/fail2ban.go | implemented |
| `fail2ban jail disable` | internal/cli/fail2ban.go | implemented |
| `xray user add` | internal/cli/xray.go | implemented |
| `xray user remove` | internal/cli/xray.go | implemented |
| `xray api status` | internal/cli/xray.go | implemented |
| `xray api enable` | internal/cli/xray.go | implemented |
| `xray user uuid` | internal/cli/xray.go | implemented |
| `xray cert issue` | internal/cli/cert.go | implemented |
| `xray cert revoke` | internal/cli/cert.go | implemented |
| `xray cert auto-update` | internal/cli/cert.go | implemented |
| `xray cert renew` | internal/cli/cert.go | implemented |
| `bridge audit` | internal/cli/bridge.go | implemented |
| `ops summary` | internal/cli/ops.go | implemented |
| `bridge prepare` | internal/cli/bridge.go | implemented |
| `bridge validate` | internal/cli/bridge.go | implemented |
| `bridge activate` | internal/cli/bridge.go | implemented |
| `bridge recover` | internal/cli/bridge.go | implemented |
| `bridge deactivate` | internal/cli/bridge.go | implemented |
| `bridge status` | internal/cli/bridge.go | implemented |
| `recover` | internal/cli/bridge.go | implemented |
| `metadata import` | internal/cli/metadata.go | implemented |
| `metadata export` | internal/cli/metadata.go | implemented |
| `schedule install` | internal/cli/schedule.go | implemented |
| `schedule install-legacy` | internal/cli/schedule.go | **unreachable** |
| `schedule remove` | internal/cli/schedule.go | implemented |
| `schedule run` | internal/cli/schedule.go | implemented |
| `schedule alert` | internal/cli/schedule.go | implemented |
| `schedule status` | internal/cli/schedule.go | implemented |
| `update status` | internal/cli/update.go | implemented |
| `update component` | internal/cli/update.go | implemented |
| `update check` | internal/cli/update.go | implemented |
| `update preflight` | internal/cli/componentupdate.go | implemented |
| `update configure` | internal/cli/update.go | implemented |
| `update apply` | internal/cli/update.go | implemented |
| `stats` | internal/cli/stats.go | implemented |
| `service status` | internal/cli/service.go | implemented |
| `service start` | internal/cli/service.go | implemented |
| `service stop` | internal/cli/service.go | implemented |
| `service restart` | internal/cli/service.go | implemented |
| `service reload` | internal/cli/service.go | implemented |
| `service logs` | internal/cli/service.go | implemented |
| `update xray` | internal/cli/componentupdate.go | implemented |
| `update nginx` | internal/cli/componentupdate.go | implemented |
| `container status` | internal/cli/container.go | implemented |
| `container up` | internal/cli/container.go | implemented |
| `container down` | internal/cli/container.go | implemented |
| `net dns` | internal/cli/net.go | implemented |
| `net firewall status` | internal/cli/net.go | implemented |
| `net firewall apply` | internal/cli/net.go | implemented |
| `net firewall revert` | internal/cli/net.go | implemented |
| `tcp status` | internal/cli/tcp.go | implemented |
| `tcp plan` | internal/cli/tcp.go | implemented |
| `tcp apply` | internal/cli/tcp.go | implemented |
| `tcp rollback` | internal/cli/tcp.go | implemented |
| `speedtest` | internal/cli/speedtest.go | implemented |
| `rill status` | internal/cli/rill.go | implemented |
| `rill verify` | internal/cli/rill.go | implemented |
| `rill diagnose` | internal/cli/rill.go | implemented |
| `rill timeline` | internal/cli/rill.go | implemented |
| `rill rillml` | internal/cli/rill.go | implemented |
| `rill fuse-ack` | internal/cli/rill.go | implemented |
| `rill mode` | internal/cli/rill.go | implemented |
| `rill route-stage` | internal/cli/rill.go | implemented |
| `rill auto status` | internal/cli/rill.go | implemented |
| `rill auto confirm` | internal/cli/rill.go | implemented |
| `rill auto revoke` | internal/cli/rill.go | implemented |
| `rill install` | internal/cli/rill.go | implemented |
| `rill uninstall` | internal/cli/rill.go | implemented |
| `doctor` | internal/cli/doctor.go | implemented |
| `repair` | internal/cli/repair.go | implemented |
| `backup create` | internal/cli/backup.go | implemented |
| `backup verify` | internal/cli/backup.go | implemented |
| `backup restore` | internal/cli/backup.go | implemented |
| `backup recover` | internal/cli/backup.go | implemented |

### 2.1 顶层分发（`dispatch`，`internal/cli/cli.go:328-361`）

`help`、`version`、`doctor`、`repair`、`backup`、`ops`、`status`、`show`、`config`、`language`、`change`、`xray`、`fail2ban`、`bridge`、`metadata`、`schedule`、`update`、`stats`、`service`、`container`、`net`、`tcp`、`speedtest`、`rill`、`recover`；未匹配进入 `usage`。

### 2.2 隐藏/未入帮助表的位置子命令

- `stats enable|disable|repair-listen|reset`：`internal/cli/stats.go:30-36` 在 `statsCommand` 内部处理，但未列入 `commandFlags` 白名单，顶层帮助不枚举。可作为位置参数触达，属于发现性缺口（清单类别 `cli-hidden-path`，partial）。

### 2.3 全局/共享 flag

- 全局：`--root PATH`、`--lang zh|en|fr|fa|ru|ko`；命令级共享：`--json`、`--help`。
- 语言：`zh en fr fa ru ko`（`i18n/go/user_messages.json`）；`language.conf` 缺省回落到 `zh`。

## 3. 菜单组与菜单项

菜单由 `menuActions`（`internal/cli/menu.go:44-151`）把分组键映射到 CLI 命令路径；交互 TTY 下解析选择。

| 菜单组 | 标题 | 关联命令（节选） |
|---|---|---|
| `1` | 节点与分享 | `show`、`xray share`、`config inspect`、`xray config edit`（public-port / config-edit） |
| `2` | 用户管理 | `xray user list`、`xray user add`、`xray user remove` |
| `3` | 网络与安全 | `xray guard show/set`、`net firewall status/apply/revert`、`tcp status/plan/apply/rollback`、`fail2ban status/install/uninstall`、`xray balance list/add/remove`、`xray block status/apply/off`、`xray config edit`（relay-edit） |
| `4` | 证书与调度 | `xray cert status/renew/issue/clear`、`schedule status/install/remove`、`schedule run --jobs cert-renew` |
| `5` | 运行与诊断 | `status`、`ops summary`、`doctor`、`stats`、`xray logs show`(+follow)、`service status/start/stop/restart`、`rill status`、`stats --watch --samples 3`、`speedtest`、`xray logs clean`、`service reload/logs`、`xray logs rotate`、`xray traffic` |
| `6` | 维护/更新/迁移 | 子菜单 `6-updates`、`6-components`、`6-backups`、`6-migration`，外加 `xray uninstall` |
| `6-updates` | 更新渠道 | `update status/check/apply --script/apply`、`schedule install --auto-update`、`update configure` |
| `6-components` | 组件与 GeoData | 组件渠道配置、`update xray/nginx`、`schedule run --jobs geodata-refresh`、`schedule status/install/remove` |
| `6-backups` | 备份恢复 | `backup create/verify/restore/recover` |
| `6-migration` | 迁移与修复 | 迁移阶梯、`repair --dry-run`、`bridge audit` |
| `7` | 系统设置 | `language`、`help`、`version`、终端设置、CLI 设置 |

> 菜单实现分散在 `internal/cli/menu_*.go`（约 70 个文件）；菜单动作最终仍调用上表 CLI 命令路径，未发现菜单层独立的未接线逻辑。

## 4. 服务 / 定时器 / 后台逻辑

| 单元 / 进程 | 来源 | 行为 | 运行依赖 |
|---|---|---|---|
| `xray.service` | `internal/runtime/systemd_xray.go:22` | 受管 Xray 服务；`Apply` 重启固定单元并校验 active 状态 | systemd 主机 |
| `nginx.service` | `internal/container/runtime.go:126` | 受管 Nginx 前端；状态/启停经 systemctl 或直连 PID 模式 | systemd 或容器直连 |
| `idleleo-schedule.service` | `internal/schedule/schedule.go:58` | 一次性调度单元；`ExecStart=idleleo schedule run`；`OnFailure=idleleo-alert.service` | systemd |
| `idleleo-schedule.timer` | `internal/schedule/schedule.go:59` | 按间隔配置 `OnUnitActiveSec` 驱动调度单元 | systemd |
| `idleleo-alert.service` | `internal/schedule/schedule.go:62` | `OnFailure` 一次性告警单元，落持久告警记录 | systemd |
| Rill agent 单元（5 个） | `rill_payload/systemd/` | `agent.service`、`runtime.service`、`apply.path/.service`、`auto-evaluate.path/.service`，由 Rill 安装器落盘 | 外部 Rill agent |
| 容器直连进程 | `internal/container/runtime.go:196` | 无 systemd 容器模式：直接拉起 xray/nginx，写 PID 文件并由看门狗巡检 | 容器 |

### 4.1 调度器作业（`internal/schedule/schedule.go:85`）

| 作业 | 状态 | 说明 |
|---|---|---|
| `auto-update` | **partial（显式降级）** | 仅经 Go 发布渠道自更新；遗留 Xray/Nginx 自动更新 cron 在 Go 等价能力落地前保留。源码注释：`schedule.go:91` |
| `cert-renew` | implemented | 原生 ACME 续期路径；缺域名/窗口时跳过并告警 |
| `geodata-refresh` | implemented | GeoIP/GeoSite 资产下载与应用 |
| `stats-collect` | implemented | 采集最近成功运行的 statsquery 原始输出 |

### 4.2 后台/看门狗

- 容器入口 `docker/docker-entrypoint.sh`：bash 看门狗每 30s 巡检 xray/nginx 存活，失败则拉起；Go 容器模式调用 `container up`。
- 调度服务自身失败由 `OnFailure=idleleo-alert.service` 兜底写告警。

## 5. 安装模式 / 传输 / 协议组合

### 5.1 安装模式（`internal/xraycfg/xraycfg.go:27-37`）

| 模式 | 说明 | 状态 |
|---|---|---|
| `reality` | Reality 原始公网入口 | implemented |
| `reality-nginx` | Reality 后置受管 Nginx 前端 | implemented |
| `reality-balance` | Reality 负载均衡主/备；主节点持有 Nginx stream 前端，后端固定回环 9443 | implemented |
| `tls` | 受管 Nginx TLS 前端 | implemented |
| `none` | 明文公网端口，无 TLS | implemented |
| `tls-direct` | 仅编辑期分类，**不写入**元数据、不传入 `Generate` | partial（分类用途） |

### 5.2 传输（`xraycfg.go:51-62`）

`ws`、`grpc`、`xhttp`、`raw`、`ws+xhttp`、`ws+grpc+xhttp`。

### 5.3 负载均衡角色（`xraycfg.go:41-43`）

`primary`、`secondary`。

### 5.4 安装标志词表（`internal/cli/flags.go:84-90` `installSpecValues`）

`mode, transport, domain, target, path, service-name, uuid, uuid5, email, flow, private-key, private-key-file, short-id, role, unknown-sni-policy, backend, listen, port, public-port, redirect-port, ws-port, grpc-port, xhttp-port, server-names, cert, cert-key`；安装布尔项：`keep-config, rewrite-config, external-nginx-managed, no-service, container, allow-non-loopback, no-freedom-allow-rule`。

## 6. 持久化字段与文件

清单 22 条见 `go-inventory.json`（类别 `persistence`）。汇总：

| 文件 / 目录 | 内容 | 来源 |
|---|---|---|
| `etc/idleleo/v1/metadata.json` | 管理器归属记录：`activeEngine/role/tls/transport/runtimeSha256/install snapshot/balanceRole/shareLinkOnly/sniGuard`；加载即拒绝密钥类字段 | `internal/store/metadata.go:25` |
| `etc/idleleo/conf/install_config.json` | 遗留 Bash 安装快照；`metadata import/export` 读写 | `internal/legacybridge/metadata.go` |
| `etc/idleleo/conf/xray/config.json` | 运行时 Xray 配置；状态/分享时与元数据指纹比对 | `internal/host/paths.go:94` |
| `etc/idleleo/conf/status_config.json` | 状态侧配置快照 | `internal/host/paths.go:95` |
| `etc/idleleo/conf/nginx/relay-stream.conf` | 中转 Nginx stream 前端配置 | `internal/host/paths.go:96` |
| `etc/idleleo/info/xray_info.inf` | key=value 信息文件；分享信息持久化写入（0600） | `paths.go:97`；`internal/cli/shareinfo.go:234` |
| `etc/idleleo/info/xray_info_clash.yaml` | Clash 代理片段；与 info 同写（0600） | `paths.go:98`；`shareinfo.go:234` |
| `etc/idleleo/v1/identity.json` | 按 UUID 键控的 Reality 绑定（shortIds、spiderXPath） | `internal/store/identity.go:21` |
| `etc/idleleo/schedule/jobs.json` | 调度定义：间隔、证书域/webroot/密钥对、ACME 目录/邮箱、告警 webhook、geodata URL | `internal/schedule/schedule.go:46` |
| `var/lib/idleleo/schedule/state.json` | 每个作业最近一次结果 | `schedule.go:48` |
| `var/log/idleleo/schedule/schedule.log` | 追加式人读调度日志 | `schedule.go:50` |
| `var/lib/idleleo/schedule/stats.json` | 最近成功运行的 statsquery 原始输出 | `schedule.go:52` |
| `etc/idleleo/alerts/*.json` | 持久作业告警（续期失败等） | `schedule.go:64` |
| `etc/idleleo/alerts/components/<component>.json` | 按组件持久化自动更新失败记录（version/source/manifestSha256/error/attempts/firstFailedAt/retryHint/manualRetry） | `internal/schedule/failures.go:20` |
| `etc/idleleo/share/xray/` | GeoIP/GeoSite 资产；`XRAY_LOCATION_ASSET` 目标 | `paths.go:103` |
| `etc/idleleo/cert/` | 受管证书对 `xray.crt/xray.key` 与 ACME 账户状态 | `schedule.go:56` |
| `etc/idleleo/backup/` | 手动备份归档（tar.gz，含私钥） | `internal/cli/backup.go:49` |
| `var/lib/idleleo/transactions/phase01.json` | 有界变更事务日志，供硬杀恢复 | `paths.go:117` |
| `etc/idleleo/language.conf` | CLI 语言偏好（`LANG/LC_MESSAGES`）；`zh` 删除该文件 | `internal/cli/language.go:17` |
| `run/lock/idleleo-update.lock` | 更新/变更写锁；与 Bash 锁名一致 | `paths.go:109` |
| `etc/rill-xray-agent/` | Rill agent 家目录/配置/状态/观测 | `internal/rill/rill.go:25` |
| `opt/rill-xray-agent/bin/rill-xray-agent-manage` | 外部 Rill 管理二进制，被各 rill 子命令调用 | `rill.go:32` |

### 6.1 元数据字段约束（`internal/store/metadata.go:115-131`）

- `activeEngine` 必须为 `xray`；`role` ∈ `node|relay`；`tls` ∈ `Reality|TLS|None`。
- `runtimeSha256` 必须为 64 位小写 hex；`install.port` ∈ 1..65535。
- 拒绝 `uuid/privatekey/private_key/shortid/shortids/password/secret` 密钥字段入库。

## 7. 更新 / 备份 / 迁移入口

### 7.1 更新（`internal/cli/update.go`、`internal/cli/componentupdate.go`）

| 入口 | 作用 | 状态 |
|---|---|---|
| `update status` | 读取发布渠道、当前版本/摘要/应用时间 | implemented |
| `update check` | 校验清单并探测最新资产（不落地） | implemented |
| `update configure` | 配置发布渠道与安装路径 | implemented |
| `update component status/configure` | 组件渠道查询/配置 | implemented |
| `update xray` / `update nginx` | 组件升级交易：清单校验→下载→备份→激活→健康检查→分层回滚 | implemented |
| `update preflight` | 组件升级预检（不激活） | implemented |
| `update apply [--script]` | Go 管理器二进制自更新；`--script` 保留遗留“更新脚本”入口语义，走同一签名自更新交易 | implemented |

组件回滚为三层（`internal/componentupdate/update.go:532` 起）：
1. 本地备份恢复 → 版本校验 → 健康检查 → 重启；
2. 仅 Nginx：按 API `tested_version` 验签下载已知良好版本，校验版本/健康/重启；
3. 失败关闭：停止故障服务，输出 layer1/2/3 诊断，保留备份。
返回值始终为错误并携带 `RollbackLayer/RestoredVersion/Diagnostics`；layer1 回滚保持 `health=false/restarted=false`，layer2 恢复成功保留 `health=true` 标记。

### 7.2 备份（`internal/cli/backup.go`）

`backup create`（含私钥归档，默认 `etc/idleleo/backup/manual-<UTC>.tar.gz`）、`backup verify`（只读）、`backup restore`（替换活文件，事务保护）、`backup recover`（事务中断收敛）。

### 7.3 迁移 / 桥接（`internal/cli/bridge.go`、`internal/legacybridge/`）

| 入口 | 作用 | 状态 |
|---|---|---|
| `bridge audit` | 只读审计遗留/Bash→Go 状态，输出 verdict、角色/TLS/传输、用户数、运行时摘要、Rill、证书续期清单、自定义项与权限修复 | implemented |
| `bridge prepare` | 候选二进制/清单/恢复路径准备，快照与计划落盘，项目化遗留 cron 行 | implemented |
| `bridge validate` | 候选与受管 xray/nginx 二进制校验、状态匹配核对 | implemented |
| `bridge activate` | 切到候选入口，移除已投影 cron，保留延迟任务，落服务状态 | implemented |
| `bridge recover` | 从桥接 journal 收敛中断 | implemented |
| `bridge deactivate` | 回退入口，导出元数据归档；元数据与运行时摘要不一致时拒绝导出 | implemented |
| `bridge status` | 只读桥接状态/调度作业/降级项/延迟任务 | implemented |
| `metadata import/export` | 唯一真相元数据导入/导出；`import` 只接受 `install_config.json`，不导入任意文件 | implemented |
| `change recover` / `change set-inbound-port` | 变更事务恢复 / 沙箱内改端口（真实 root 必须带 `--service`） | implemented |
| `recover` | 独立恢复入口，调 `legacybridge.Recover` | implemented |

## 8. 扩展组件入口

| 组件 | 来源 | 行为 | 状态 |
|---|---|---|---|
| Xray 引擎资产 | `internal/xrayartifact/artifact.go` | 下载/校验引擎二进制归档；版本解析、ELF/架构摘要校验 | implemented |
| 受管 Nginx 资产 | `internal/nginx/artifact.go` | 发布清单+资产下载、online/tested 版本解析、签名校验 | implemented |
| Fail2ban 集成 | `internal/cli/fail2ban.go` | 安装/卸载/封禁列表/解封/信任/jail 开关；Go 管理器**不**运行系统包管理器 | implemented |
| GeoData 刷新 | `internal/geodata/apply.go` | GeoIP/GeoSite 资产下载与应用 | implemented |
| 流量视图（iftop） | `internal/cli/traffic.go` | 经 iftop 二进制实时查看；缺 iftop 明确报错 | implemented |
| 测速 | `internal/cli/speedtest.go` | 纯 Go 只读网络测速，不写宿主 | implemented |
| Rill agent（外部组件） | `internal/rill/rill.go`；`internal/cli/rill.go` | 签名包 + 锁定原生 helper；helper 解包，bash 安装器落服务文件；Go 仅编排 status/verify/auto/mode/route-stage/timeline/rillml/fuse-ack/diagnose/install/uninstall | **partial** |
| ACME 客户端 | `internal/acme/acme.go` | 原生签发/续期/吊销；HTTP-01、DNS-01（exec/rfc2136）、EAB、账户密钥/状态管理 | implemented |
| 遗留桥接 | `internal/legacybridge/bridge.go` | 见 7.3 | implemented |

## 9. 未实现 / 部分实现 / 占位 / 不可达 / 残留依赖清单

### 9.1 不可达（白名单声明但无分发实现）

| 项 | 位置 | 事实 | 复现 |
|---|---|---|---|
| `schedule install-legacy` | `internal/cli/flags.go:196`；分发 `internal/cli/schedule.go:27-153` | 白名单声明该路径，但 `scheduleCommand` 的 `switch` 无 `install-legacy` 分支，恒落 `default` → usage（exit 2）。非测试 Go 中无任何实现引用 | `idleleo schedule install-legacy --help` 走白名单；`idleleo schedule install-legacy` 返回用法页，不执行安装 |

### 9.2 部分实现 / 条件性可用

| 项 | 位置 | 事实 |
|---|---|---|
| `auto-update` 调度作业 | `internal/schedule/schedule.go:91` | 显式降级：仅 Go 发布渠道自更新；遗留 Xray/Nginx cron 保留至 Go 等价落地 |
| Rill 安装/卸载 shell 阶段 | `internal/cli/rill.go:559,574,636`；`internal/rill/rill.go:28` | `rill install` 先 `bash -n` 再 `bash <安装器>`（来自验签包）；卸载调用包内 `rill_xray_agent_uninstall.sh`。属外部 agent 的 shell 阶段，不是 Go 运行时回退 |
| 遗留 acme.sh 回退（opt-in） | `internal/cli/cert.go:102,432-454` | `IDLELEO_ACME_LEGACY=1` 或 `--legacy-acme-sh`，且 domain/webroot/cert/key 齐全时，证书签发/续期委托遗留 acme.sh 引导脚本；无 ELF `idleleo` 的纯 Bash 主机在 `install.sh` 中回落 acme.sh |
| 容器镜像仍打包 Bash 管理器与 shell 脚本 | `docker/Dockerfile`；`docker/docker-entrypoint.sh` | 镜像仍带 `install.sh` 与 `scripts/{auto_update,fail2ban_manager,file_manager,traffic_blocker,ssl_update,geo_update}.sh`；入口看门狗为 bash，默认路径启动 `/etc/idleleo/install.sh`；Go 二进制位于 `/opt/idleleo/bin/idleleo` 并存 |
| `xray balance list` / `xray tls` / `xray logs show` / `xray block` | `balance.go`、`nginxtls.go`、`xraylogs.go`、`xrayblock.go` | 缺少必填位置/值 flag 时直接打印 usage（exit 2），不提供默认视图；与 Bash 契约一致，但属 CLI 易用性边界 |
| `tls-direct` 模式 | `internal/xraycfg/xraycfg.go:35` | 仅编辑期分类，不写入元数据、不进入生成器 |

### 9.3 占位 / 空分支 / 硬编码结果

- 非测试 Go 源码中**未发现** `TODO/FIXME/XXX/未实现/not implemented/coming soon` 标记（已全量 grep，见 `evidence/` 审计记录）。
- 未发现“仅返回空/nil 的占位命令”；各白名单命令均有对应业务包调用。
- 未发现硬编码成功结果；健康检查、版本校验、摘要比对均走真实实现。

### 9.4 运行时 panic 面（防御性，近不可达）

| 位置 | 触发条件 | 评估 |
|---|---|---|
| `internal/xraycfg/users.go:614` | JSON 编码 `map[string]any` 失败时 `panic(err)` | 编码内存对象，失败面极小；属防御性写法 |
| `internal/xraycfg/xraycfg.go:1685` | 同上，`mustJSON` 编码失败 `panic(err)` | 同上 |

### 9.5 故障注入钩子（测试/诊断用途，非产品缺陷）

- `internal/legacybridge/bridge.go:1038,1070,1167,1218`：`os.Exit(70)`，仅在显式 `--fault after-activating` 等故障标志下触发，供硬杀恢复测试收敛中断；正常路径不经过。

### 9.6 残留 Bash/sh 运行时依赖汇总

1. Rill 安装/卸载脚本经 `bash` 执行（外部 agent 阶段）。
2. 证书遗留 acme.sh 路径为 opt-in 委托。
3. Docker 镜像默认入口与看门狗仍为 Bash；Go 二进制并存。
4. 桥接读取/保留遗留 crontab 行；激活只移除已投影行，延迟任务保留。
5. Xray 官方 `install-release.sh` 仅出现在 Docker 基础镜像构建（`docker/Dockerfile`），Go 运行时不调用它。

## 10. `go-v0.3.0-rc.2` → HEAD 差异审计（41 文件）

### 10.1 分类统计（`evidence/04-rc2-to-head-files.txt`、`04-rc2-to-head-stat.txt`）

| 类别 | 文件数 | 说明 |
|---|---|---|
| 非测试产品 Go | 15 | 见 10.2 |
| 产品 i18n 资源 | 1 | `i18n/go/user_messages.json` |
| 测试 Go | 8 | 组件回滚层、分享信息、失败抑制、版本实测等配套测试 |
| 文档 / 矩阵 / 证据 / CI | 17 | 矩阵 CSV/JSON/MD、剩余限制、本地验证记录、证据目录、1 个签名 workflow |
| 合计 | 41 | — |

### 10.2 产品 Go 变更逐条核对

| 文件 | 变更性质 | 审计结论 |
|---|---|---|
| `internal/app/app.go` | `StatusReport` 增加 `ComponentFailures` 及 unreadable/error 字段；状态报告挂载组件失败记录 |  additive；损坏记录按 unreadable 处理，`status` 非零退出，与告警路径一致 |
| `internal/cli/cli.go` | 状态/调度输出打印组件失败；告警或失败记录不可读时退出 1 | 未改变既有 JSON 字段名；新增行键为机器可读格式 |
| `internal/cli/componentupdate.go` | 手动组件升级成功后清理对应失败记录；清理失败并入 warnings | 失败记录清理失败不阻断升级结果，仅告警 |
| `internal/cli/flags.go` | `xray share` 增加 `--write-info` 布尔；命令词表扩展 | 与 `shareinfo.go` 落盘入口对应 |
| `internal/cli/schedule.go` | 调度状态纳入组件失败不可读判定 | 与 `app.go` 一致 |
| `internal/cli/shareinfo.go`（新增） | 分享信息收集、identity 合并、Clash 片段合并去重、info/Clash 文件落盘（0600）、回退主机选择、持久化入口 | 新增能力；多入站逐条渲染、失败按入站上报；identity 重绑定不再覆盖 additionalShares（测试 `xray_share_multi_test.go`） |
| `internal/cli/xray.go` | 分享逻辑重构为 `collectShareInfo`；install/edit/user 变更后持久化分享信息 | 主入站/附加传输拓扑判断沿用既有元数据信任规则；未发现回归 |
| `internal/cli/xrayedit.go` | 配置编辑后持久化分享信息，失败并入 warnings | 与 install/user 路径一致 |
| `internal/componentupdate/update.go` | 三层回滚；备份改为复制而非 rename；layer2 按 `tested_version` 安装；`copyDir` 保留符号链接/权限；服务重启/停止改为可注入 seam | 备份在 layer1 失败后仍可供 layer3 保留；测试 `rollback_layers_test.go` 覆盖 layer1 重启失败转 layer2/3、Health 字段、备份保留、清单版本不匹配拒绝 |
| `internal/deploy/deploy.go` | 本地 IP 探测前移到托管 Nginx/分享主机都需要的位置；元数据写入 `Host`（Reality 用检测到的本机 IP，不再回落伪装 SNI/target） | 与 Bash `install_config.json` 主机选择对齐；探测失败分场景告警 |
| `internal/host/paths.go` | 新增 `InfoClashFile()` 路径 | 与 shareinfo 落盘对应 |
| `internal/nginx/artifact.go` | 版本解析同时读取 online/tested 字段；tested 可选，非空须为点分版本 | 旧元数据缺 tested 字段不报错；格式非法拒绝 |
| `internal/schedule/failures.go`（新增） | 按组件持久化失败记录；同版本+清单身份抑制重复重试；计数递增；文件名与组件名校验 | 空版本/无身份遗留记录不抑制；写入原子 0640 |
| `internal/schedule/schedule.go` | 自动更新接入失败记录/抑制/清理；Nginx 取 `tested_version` 作为 layer2 目标；状态报告增加组件失败字段 | 见 10.3 风险 R2 |
| `internal/store/metadata.go` | `InstallSnapshot` 增加 `Host` 字段（不导出到运行时配置） | 旧快照缺字段可读；仅作分享展示 |
| `i18n/go/user_messages.json` | 移除旧回滚错误链占位；新增组件失败机器可读行的本地化登记 | 与代码行键一致 |

### 10.3 文档 / 矩阵同步核对

- 矩阵 `04-FEATURE-PARITY-MATRIX.csv/.json`、`05-FEATURE-PARITY-MATRIX.md` 已更新：N02（三层回滚）、G08（info/Clash 落盘与 Reality 主机）、W03（按组件持久失败记录与重试提示）均标注 FULL_EQUIVALENT 及证据引用。
- 剩余限制 `13-REMAINING-LIMITATIONS.md` 同步记录本次修复与仍保留项（T03 真实公网 ACME、物理 arm64/真实 VPS/多发行版）。
- 未发现代码新增命令/字段而矩阵遗漏的情况；`--write-info`、`componentFailures`、`nginx_build_tested` 均在矩阵/证据中有对应。

## 11. 重点风险（含 file:line 与复现）

### R1 — 不可达命令 `schedule install-legacy`（中）
- 位置：`internal/cli/flags.go:196`；分发 `internal/cli/schedule.go:27-153`。
- 事实：白名单存在该路径，但无 `install-legacy` 分支，恒返回 usage；非测试 Go 无实现。
- 复现：`idleleo schedule install-legacy` → 用法页，exit 2；`idleleo schedule install-legacy --help` 虽能查词表，实际不执行安装。
- 建议：补齐分发实现，或从白名单移除该路径，避免脚本按旧入口调用时静默无效。

### R2 — layer2 `tested_version` 取默认版本端点，忽略渠道清单（低-中）
- 位置：`internal/schedule/schedule.go:636`：`nginx.FetchVersions(ctx, nginx.Options{})`。
- 事实：自动更新为 Nginx 取 layer2 已知良好版本时，使用默认版本端点；若渠道配置了自定义 versions/清单 URL，layer2 目标仍来自默认源。
- 复现：配置自定义组件渠道后触发 Nginx 升级失败，观察 layer2 恢复版本来源。
- 建议：把渠道清单/版本 URL 传入 `FetchVersions`，使 layer2 与渠道身份一致；不可用时显式降级跳过 layer2。

### R3 — 自动更新为显式降级，遗留 cron 仍保留（中，已知缺口）
- 位置：`internal/schedule/schedule.go:91`。
- 事实：Go 仅自更新管理器二进制；Xray/Nginx 自动更新 cron 在 Go 等价能力落地前保留。审计确认这是显式标注的降级，不是遗漏。
- 建议：发布说明明确“Go 渠道仅覆盖管理器自更新”，避免运维误判 Xray/Nginx 已由 Go 调度接管。

### R4 — Rill 组件仍依赖外部 bash 安装/卸载脚本（低-中）
- 位置：`internal/cli/rill.go:559,574,636`；`internal/rill/rill.go:28`。
- 事实：Rill agent 的服务文件由包内 shell 脚本落盘；Go 侧仅做验签、解包与编排。外部 agent 脚本缺陷会传导到本机服务层。
- 复现：`rill install` 流程中 helper 解包后执行 `bash <installer>`。
- 建议：保持对包摘要/签名的强校验；在审计矩阵中明确该组件的 shell 边界。

### R5 — 纯 Bash 主机证书回落 acme.sh（低，opt-in）
- 位置：`internal/cli/cert.go:102,432-454`。
- 事实：显式 `IDLELEO_ACME_LEGACY=1`/`--legacy-acme-sh` 才回落；无 ELF 的纯 Bash 安装在 `install.sh` 中回落 acme.sh。Go 原生 ACME 客户端为默认路径。
- 建议：在证书命令帮助中写明 legacy 回落的触发条件与安全边界。

### R6 — 测试固定回环端口与预存监听冲突（环境，非代码回归）
- 位置：`internal/deploy`、`internal/xraycfg` 测试（`evidence/05-go-test.txt`）。
- 事实：13 个测试失败均为固定端口 8080/10080/10000 被预存监听占用（caddy 8080、`mcp_vm_server` 10000、10080 监听），错误信息均为 “port already in use”；本环境另有并发测试进程。
- 复现：在端口被占用的本机直接 `go test ./internal/deploy/... ./internal/xraycfg/...`。
- 建议：CI/测试使用动态空闲端口或隔离网络命名空间；不要把本环境端口占用记为产品回归。

### R7 — 防御性 JSON 编码 panic（低）
- 位置：`internal/xraycfg/users.go:614`、`internal/xraycfg/xraycfg.go:1685`。
- 事实：内存 `map[string]any` 编码失败时 `panic`；实际失败面极小。
- 建议：可改为返回编码错误，避免极端情况下进程崩溃；当前不构成发布阻塞。

## 12. 构建与测试证据

### 12.1 构建（`evidence/07-build.txt`）

- 命令环境：`GOFLAGS=-mod=vendor GOPROXY=off GOMAXPROCS=1 CGO_ENABLED=0 go build -trimpath -buildvcs=false`。
- 产物：`/tmp/idleleo-audit-b`（22.7 MB）、`/tmp/idleleo-recover-audit-b`（9.0 MB）、`/tmp/parity-adapter-audit-b`（3.0 MB）。
- `go vet ./cmd/... ./internal/...`：无输出（干净）。

### 12.2 测试（`evidence/05-go-test.txt`）

- 28 个包 `ok`；2 个包 `FAIL`（`internal/deploy`、`internal/xraycfg`），13 个失败用例，全部为固定回环端口绑定冲突（见 R6）。
- `internal/service` 无测试文件；其余包测试覆盖见证据文件。

### 12.3 只读探测（`evidence/03-readonly-probe.txt`、`06-readonly-probe-2.txt`）

- 非 root、未安装沙箱下：`status` 报缺元数据（exit 3）；`show` 报权限不足（exit 6）；`schedule status/bridge status/audit/rill status/guard show/tcp plan/doctor/repair --dry-run` 等只读路径返回合理状态或明确缺失前置；写操作被 `RequireSystemWrite` 拒绝（audit 目录不可创建）。
- `rill verify/auto status` 在外部管理二进制缺失时退出 6（管理器不可用）。
- 未对宿主执行任何写入。

## 13. 审计局限

1. 未在真实 root、真实 systemd 主机或公网 ACME 环境执行安装/续期/组件升级；服务态与证书链结论基于源码与只读探测。
2. 组件三层回滚、分享多入站、失败抑制等路径的行为以配套测试与源码为准；本环境并发测试导致部分包未能跑通（R6）。
3. flag 的 value/bool 拆分在清单中为近似标注，权威词表以 `internal/cli/flags.go` 为准。
4. 未审计 Bash 侧脚本（`install.sh`、`scripts/`）内部正确性，仅核对 Go 入口与残留 shell 依赖边界。
5. Rill 外部 agent 自身代码与签名链不在本仓库审计范围。
