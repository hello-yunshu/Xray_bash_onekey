# 08 — 迁移与数据完整性审计（Bash → Go）


> **2026-12-22 独立复核补充**：迁移残余 M-02（自定义 dns/routing/outbounds 仅布尔标记）、M-04（旧 geo 目录不搬移）、M-05（外部自管证书衔接 UNVERIFIED）、M-06（非默认前缀）、M-07（跨模式恢复只清固定 8 文件）仍待处置；M-01/M-03 经核实不成立/非缺口。备份恢复权限已在本轮修复（不保留组/其他写位，敏感文件 0600）。详见 `16-INDEPENDENT-REAUDIT-20261222.md` §2.5/§3。

> 目标：核对 Bash 存量部署迁移到 Go 时的状态映射、桥接流程、证书/ACME 交接、备份恢复与数据一致性。
> 证据：`evidence/baseline.json`、`evidence/final-hashes.txt`、`evidence/scenario.json/.txt`、`evidence/fix-tests.txt`、`evidence/review-issues.md`；源码 `internal/legacybridge`、`internal/backup`、`internal/store`、`internal/deploy`、`internal/acme`。
> 限制：本机无 systemd/真实 Bash 部署；本轮**未完成真实 Bash 存量端到端迁移**；合成夹具/单测通过不等同真实迁移（明确标 UNVERIFIED）。

## 1. Bash 状态字段与 Go 映射

| 数据/状态 | Bash 位置/格式 | Go 对应 | 结论 |
|---|---|---|---|
| 运行配置 `config.json` | `/etc/idleleo/conf/xray/config.json`（reality/tls/none 模板） | 同路径；`xray adopt --from-config` 可原样采用；`metadata.runtimeSha256` 绑定 | 原样采用/保留已验证（场景 reinstall `preservedConfig=true`）；`ws+xhttp` 分类本轮修复 |
| 用户 client 列表 | `xray_conf` `inbounds[].settings.clients[]`（email/UUID/flow） | `xraycfg.ListUsers/AddUser/RemoveUser` 以配置为真源 | 列/增/删/重复拒绝实测通过；**Reality 每用户 shortId/`.reality_clients`/spiderX 未维护**（`internal/xraycfg/users.go:389`，P1） |
| UUIDv5 映射 | `install_config` 中映射串，安装时派生 UUID（可选自定义 ≤30 字符） | 无实现；F06 夹具自认 `not-implemented` | **MISSING P1**（U05/U07）；迁移时已有 UUID 仍可使用，但新装/重置语义不等价 |
| shortId | 自定义或 `openssl rand -hex 8`（16 hex）；每用户独立记录 | 本轮自动生成修为 16 hex；仅主入站/显式 shortId，用户级映射缺失 | 部分；U11/U12 P1 |
| 端口/路径/监听 | 主端口、ws/grpc 10000-10999、xhttp 11000-11999、随机 4–15 hex 路径、SNI Guard 保留端口 9403/9404/9444 | 端口范围/保留端口校验存在；默认路径固定 `/ray/`、`/xhttp/`；edit/classify 支持组合 | 端口等价，默认路径差异 P1（I13） |
| SNI Guard | `reality_sni_guard` 策略 isolate/decoy/reject，默认值回填，stream map | isolate/reject 支持；decoy 拒绝（需既有工件）；无默认回填 | PARTIAL（N07/N08/N11）；真实 Nginx 未验证 |
| TLS/证书 | `/etc/idleleo/cert/*`（fullchain/key）、`.managed-by-idleleo`/`.user-managed`、acme.sh 状态 `$HOME/.acme.sh` | 读取部署证书；`cert status/issue/renew/clear`；lego 原生 ACME 状态到 `etc/idleleo/acme` | **自定义证书不自动写 `.user-managed` → 续期覆盖风险 P1**（T01/T08/T11/C13）；ACME 账号交接路径本轮修复 |
| ACME 账号交接 | acme.sh 账号/配置在 `$HOME/.acme.sh` 或 bridge 暂存；原生 ACME 读取 `etc/idleleo/acme/account.{key,json}` | 本轮修复：bridge 从错误路径 `etc/idleleo/acme/acme/account.*` 改为 `etc/idleleo/acme/account.*` | 路径已对齐并有桥接单测（`fix-tests.txt`）；真实 acme.sh→lego 账号连续性未端到端验证（UNVERIFIED） |
| stats/api | `stats`/`api` 配置 + `stats_config.json`/统计脚本；`stats` 读取 loopback API | Go 生成模板不含 `.stats/.api`；无启用命令/菜单；`stats` 报未配置 | **MISSING P1**（G05/G06）；迁移后统计在新装/重建配置上不可用 |
| GeoData | `geoip.dat/geosite.dat` + 旧 `geo_update.sh`/旧目录迁移 + `geo_version.json` | 托管刷新/定时刷新存在；旧布局迁移与版本元数据缺失 | PARTIAL/MISSING（G01/G02/G04，P2） |
| 定时任务 | root crontab（auto_update/ssl_update/geo_update/旧 cron）、`logrotate`、脚本 | Go 声明式 systemd timer（`schedule`）；bridge activate 仅移除 Go 可执行的旧 cron，保留其余；auto-update 仅 Go | PARTIAL；auto-update 组件覆盖退化 P1/REGRESSION（W03）；真实 systemd 未验证 |
| 服务与单元 | systemd `xray.service`、`nginx.service`（root worker 组 `idleleo-nginx`） | Go 安装/卸载/事务生成单元；沙箱 `--no-service` 实测；真实 systemd 未运行 | 静态/沙箱部分通过；真实服务切换 UNVERIFIED（13） |
| 日志与权限 | `/var/log/xray`、0600/0640 权限分层、logrotate | 路径/权限模型存在；清理日志/轮转命令存在；真实 host 未验证 | UNVERIFIED（G11/T13/C11） |
| fail2ban/netfilter | iptables 基线/托管端口、fail2ban jails/filters | 原生托管记录/生成逻辑；真实执行未验证；模块启停/自定义规则缺失；流量拦截仅 cn 预设/卸载残留 | PARTIAL/UNVERIFIED（S01–S15，P2） |
| Rill/RillML | Bash 菜单 9/Rill + RillML 1.10（未合并 #200）；两阶段卸载 intent/observe-only | 仅有 Rill 状态/模式/诊断/假 manager 安装/直接卸载；pin/trust 组合不一致；无 RillML、无菜单入口 | P1（W10/W11/W12/W15/M18）；真实 Rill 未验证 |
| 元数据/版本 | `install_config`（shell_version、multi_user、reality_clients 等） | `metadata.json` v1（mode/tls/transport/install/runtimeSha256/shareLinkOnly 等）；schema 不同 | 迁移由 bridge 负责；合成测试通过，真实 Bash 迁移未端到端（R12，UNVERIFIED） |
| Docker 持久化 | Bash 镜像卷 conf/cert/info/log/… | 本轮补齐 Go 状态卷 `/etc/idleleo/{v1,acme,alerts,schedule,backup}`、`/var/lib/idleleo` | 静态补齐；无 Docker 未构建/未验证（R01/R03） |

## 2. Bridge 迁移流程审计（audit → prepare → activate → deactivate/recover）

- 实现：`internal/legacybridge/bridge.go`；阶段化事务日志、`prepare` 不覆盖恢复证据、`activate` 仅切换入口与 Go 可执行 cron、失败/漂移拒绝、`recover` 幂等；单测覆盖损坏 metadata、端口冲突、Reality key 缺失、已迁移、未完成 journal、激活后漂移、第三方 crontab 保留、metadata 崩溃恢复等（`evidence/go-test.txt`）。
- 本轮修复：ACME 账号交接目标路径改为 `etc/idleleo/acme/account.{key,json}`（原多一层 `acme/` 导致账号不连续），`TestRewriteCrontabRemovesCertWriterOnlyAfterHandoff` / `TestRollbackRemovesOnlyIdentityBoundStagedCertAccount` 通过。
- 已知缺口/风险：
  1. `bridge audit` 可能把项目自身 Nginx fragments 判为项目外修改（P2，未修，需后续验证）；
  2. 真实 Bash 主机（systemd、acme.sh、cron、Nginx、Rill 安装态）上的完整迁移在无 systemd/nginx 的容器内无法验证，历史 Phase 03 证据非当前 head（见 11/13）；
  3. Go 不维护 `install_config.reality_clients`/UUIDv5；迁移后 Reality 多用户 shortId 行为不等价；
  4. Bash 侧 `main` 的 `Sync Rill Canonical` 持续失败（待 #202），Go 候选 pin/HOST_CONTRACT/bundle 落后 #202/#200，桥接后 Rill 资源版本可能不一致。

## 3. 备份与恢复数据完整性

- 格式：tar.gz（0600），内含 manifest（schema、createdAt、sourceArch、sourceVersion、files 列表与每个文件 SHA256/size/mode）与归档内容；`backup verify` 校验路径白名单、符号链接/设备拒绝、内容 SHA256。
- 范围（本轮修复后）：`etc/idleleo/{conf,cert,acme,v1,info,alerts,schedule}`，可选 `--include-geodata`。
  - 覆盖：运行配置、metadata、证书、ACME 账号、告警、调度状态、geo 资产（可选）。
  - **不覆盖**：Nginx 配置树/二进制、Xray 二进制、systemd 单元、root crontab、辅助脚本。异地恢复需重装组件，完整性低于 Bash（G12，REGRESSION/P1）。
- 恢复：清单/路径/权限/事务回滚（journal + 快照 + 失败恢复）；本轮修复：
  1. 跨文件系统 EXDEV 回退：同目录临时文件复制+fsync+rename+删源（非 EXDEV 错误仍透传，保留故障注入语义），单测 `TestMoveRestoreFileFallsBackAcrossFilesystems`；
  2. 托管 Nginx 校验使用 `paths.Root/usr/local/nginx/sbin/nginx -t -c <root>/usr/local/nginx/conf/nginx.conf`，不再硬编码 `/usr/sbin/nginx -t`；
  3. 增加 `etc/idleleo/acme`、`etc/idleleo/schedule` 到托管备份范围。
- 实测（`evidence/scenario.json`）：`backup create` rc=0、`verify` rc=0、篡改内容后 `verify` rc=1（`archive content does not match its manifest`）、`restore --dry-run` rc=0。
- 仍存在：`backup restore` 无 `--yes` 确认；恢复为叠加合并，不删除旧清单外文件；不强制重加固敏感文件权限下限（O-08，P1）；真实多容器/跨文件系统恢复未端到端（只有单测/沙箱 dry-run）。

## 4. 幂等、回滚与数据一致性

- 重装 adopt（本轮修复）：重装 `--keep-config` 采用现有配置时 `classifyConfig` 保留 `ws+xhttp` transport，metadata 与 inbounds 一致；场景验证重装前后 `transport=ws+xhttp`、配置 SHA 不变、`xray -test` 通过。
- 失败回滚：`user add --validator /bin/false` 10 次失败回滚测试：rc=8、配置 SHA 前后一致（`evidence/perf.json` failure_rollback），无半写状态。
- 事务/锁：更新锁与 change journal 存在；写失败/回滚单测覆盖（F06 本地 122/0、`change_crash_test.go` 等）；真实断电/崩溃恢复仅单测，不伪造实机结论。
- 结论：配置/用户级事务与回滚有单测+沙箱证据；**迁移数据完整性整体判定：部分通过，存在 P1 缺口（UUIDv5/reality_clients/证书保护/stats/备份范围/Rill 资源同步），真实 Bash 迁移 UNVERIFIED**。
