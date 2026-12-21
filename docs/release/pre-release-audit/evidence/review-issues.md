# 独立复审问题清单（安全/可靠性/代码审计汇总）

> 来源：独立审计角色 F（可靠性与安全）与负责人集中修复阶段的源码对照 + 沙箱实跑；行号基于本地修复分支 `audit/pre-release-20261220`（代码修复提交 `17453135c8331ce985564912f43a2d1f00a09e6b`）。
> 状态标记：`FIXED(17453135c)` = 本轮已在本地审计分支修复并复测；`OPEN-P1` = 未修复，构成发布阻断；`OPEN-P2/P3` = 未修复，记录并接受/待排期。不得把 OPEN 项写成通过。

## 1. 本轮已修复（12 类）

| 编号 | 严重级别 | 问题 | 位置 | 修复与复测 |
|---|---|---|---|---|
| R-01 | P1 | 无 TLS/None 的 `ws+xhttp` 传输组合（Bash 菜单 4）不可生成；编辑/分类/重装会把组合退化为单传输或错误识别 | `internal/xraycfg/xraycfg.go`, `edit.go`, `internal/deploy/deploy.go` | 新增 `TransportWSXHTTP`、helper、inbound 生成、edit/classify 支持；`TestGenerateWSXHTTP*`、`TestTransportFromNetworksRecognizesWSXHTTP`、`TestClassifyConfigRecognizesBashTransportCombinations`、F02 183 pass |
| R-02 | P1 | `xray generate` 接受 `--listen not-an-ip`（Bash `is_valid_listen_address` 会校验） | `internal/xraycfg/xraycfg.go` | `validListenAddress` 要求 IPv4/IPv6 字面量（拒绝 zone/域名）；F03 160 pass；场景探针 rc=2 且不落盘 |
| R-03 | P1 | `--cert` 与 `--cert-key` 可单独提供，生成 Nginx 默认 key 引用（成对校验缺失） | `internal/xraycfg/xraycfg.go` | 必须成对提供，否则 rc=2 且零写入；`TestGenerateRequiresCertAndKeyTogether`、F02 |
| R-04 | P1 | Reality 自动 shortId 为 8 hex，Bash 为 `openssl rand -hex 8`（16 hex） | `internal/xraycfg/xraycfg.go` | `NewShortID` 改为 8 随机字节/16 hex；`TestNewShortIDMatchesBashShape`、F07 94 pass |
| R-05 | P1 | Reality 额外传输（ws/gRPC/xHTTP/ws+xhttp）的分享链接误用 Reality 公共端口/security | `internal/xraycfg/share.go`, `internal/cli/xray.go` | `ApplyShareMetadataDefaults` 按 inbound topology 处理：raw=reality+公共端口，额外传输=none+自身端口；`TestApplyShareMetadataDefaults*`、场景 inbound 0/1/2 实测 |
| R-06 | P1 | 重装 adopt `ws+xhttp` 配置时 metadata.transport 退化为 raw | `internal/deploy/deploy.go` | `classifyConfig` 识别 Reality/TLS/None 组合；场景重装 adopt 前后 transport 均 `ws+xhttp` |
| R-07 | P1 | bridge 把 ACME 账号交接写到 `etc/idleleo/acme/acme/account.*`，与原生 ACME 读取路径不一致，迁移后账号连续性丢失 | `internal/legacybridge/bridge.go` | 改为 `etc/idleleo/acme/account.{key,json}`；bridge 单测全部通过 |
| R-08 | P1 | 备份不包含 ACME 账号和调度状态，恢复后需重新签发/重配 | `internal/backup/backup.go` | `managedDirs` 增加 `etc/idleleo/acme`、`etc/idleleo/schedule`；`TestCreateIncludesACMEAccountAndScheduleState` |
| R-09 | P1 | 恢复事务 `os.Rename` 跨文件系统（EXDEV）直接失败，无法从 `/tmp` 等恢复；恢复时 Nginx 校验硬编码 `/usr/sbin/nginx -t` 与托管 root/二进制不一致 | `internal/backup/transaction.go`, `internal/cli/backup.go` | EXDEV 回退为同目录临时文件复制+fsync+rename（非 EXDEV 错误透传保持故障注入语义）；托管 Nginx 用 `paths.Root/usr/local/nginx/sbin/nginx -t -c ...`；`TestMoveRestoreFileFallsBackAcrossFilesystems`、场景 verify/restore dry-run |
| R-10 | P1 | 裸 `--` 后仍扫描 `--yes` 等 flag，可被 `-- --yes` 绕过确认 | `internal/cli/cli.go` | `hasFlag`/`flagValue` 遇裸 `--` 停止；`TestDoubleDashStopsFlagScanning`；CLI 探针 `xray logs clean -- --yes` rc=2 仍要求确认 |
| R-11 | P2 | 40 列终端下 en/fr/ru 节点菜单 warning/muted 行溢出（43/60/44 列） | `internal/cli/menu.go` | warning/muted 行加 `Wrap: true`；UX 216 例（6 语言×6 尺寸×6 屏）0 溢出 |
| R-12 | P2 | Docker 镜像/Compose 缺少 Go 状态目录卷（`acme`/`alerts`/`schedule`/`backup`/`v1`/`/var/lib/idleleo`） | `docker/Dockerfile`, `docker-compose.yml` | 补齐卷；仅静态核对，本机无 Docker 未构建（UNVERIFIED） |

## 2. 未修复问题（OPEN）

| 编号 | 级别 | 问题与用户影响 | 位置 | 处置 |
|---|---|---|---|---|
| O-01 | OPEN-P1 | 已有自定义证书不自动写 `.user-managed`，之后 `cert renew`/调度续期可能覆盖用户证书（T01/T08/T11/C13） | `internal/cli/cert.go:183,411`; `internal/cli/menu_maintenance_tasks.go:327`; `internal/schedule/schedule.go:791` | 未修；阻断发布（数据破坏风险） |
| O-02 | OPEN-P1 | 首启安装向导仅 3 项节点类型（Reality / TLS+xHTTP / Reality balance）；Reality 5 方案、传输 ONLY/secondary、TLS 自动签发证书缺失；TLS 菜单硬编码 xHTTP（M03–M07, I07） | `internal/cli/menu.go`（首启/安装向导） | 未修；阻断发布（普通用户无法通过菜单完成 Bash 等价安装） |
| O-03 | OPEN-P1 | 新装配置无 `.stats/.api`，`idleleo stats` 报“未配置 stats/api.listen”，且无启用 stats 的命令/菜单（G05/G06） | `internal/xraycfg/xraycfg.go` 生成模板；`internal/cli/stats.go`；`internal/cli/edit.go` | 未修；统计在全新安装不可用，阻断 |
| O-04 | OPEN-P1 | `xray user add/remove` 不生成/绑定/清理每用户 Reality shortId，不维护 `.reality_clients`；spiderX 无每用户持久化（U02/U03/U11/U12） | `internal/xraycfg/users.go:389` 注释明确“Go does not maintain” | 未修；与 Bash 多用户 Reality 语义不等价，阻断 |
| O-05 | OPEN-P1 | UUIDv5 映射串及安装时派生 UUID 未实现（U05/U07） | `internal/xraycfg` / `internal/deploy` 无实现；F06 自认 not-implemented | 未修；阻断（Bash 默认安装模式依赖） |
| O-06 | OPEN-P1 | Rill 菜单仅状态（无安装/管理/卸载），RillML 状态/安装/升级/重装/回滚完全缺失（M18/W12） | `internal/cli/menu.go:393`; `internal/cli/rill.go` | 未修；与 Bash 3.3.6 菜单 9 差距明显，阻断 |
| O-07 | OPEN-P1 | Rill 安装 pin/trust 组合不一致：release+pin 组合忽略 helper pin/`--bundle-sha256`，bundle+pin 可被 env 覆盖；Go 候选 canonical pin/HOST_CONTRACT/bundle 落后 main #202/#200；Rill `Installed()` 只看存在性；uninstall 直接执行无两阶段 intent/observe-only/host 验证（W10/W11/W15/R10） | `internal/cli/rill.go:356-472,570`; `internal/rill/rill.go:80-81`; `repository_files/rill_integration/*` | 未修；供应链/恢复语义风险，阻断 |
| O-08 | OPEN-P1 | 备份范围仅 `etc/idleleo/{conf,cert,acme,v1,info,alerts,schedule}(+geo)`，不含 Nginx 树、二进制、systemd 单元、root crontab、scripts；`backup restore` 无 `--yes` 确认、仅叠加无删除旧清单外文件、无权限下限加固（G12/G13/M17） | `internal/backup/backup.go`; `internal/cli/backup.go`; `internal/backup/transaction.go` | 部分修复（R-08/R-09/R-10）；范围/确认/权限仍不足，REGRESSION 阻断 |
| O-09 | OPEN-P1 | 默认路径固定 `/ray/`、`/xhttp/`（Bash 随机 4–15 hex 路径），可被指纹识别（I13） | `internal/xraycfg/xraycfg.go:213,343,553,762` | 未修；P1 安全隐私差异 |
| O-10 | OPEN-P1 | 自动更新调度仅更新 Go 二进制，Xray/Nginx/脚本旧 cron 保留，无人值守组件更新退化（W03/C10） | `internal/schedule/schedule.go:90-122` | 未修；REGRESSION |
| O-11 | OPEN-P1 | Go CLI 不兼容 Bash 旧参数 `-1/-2/-3/-uu/--backup/--restore`（rc=2 通用帮助）；多数子命令 `--help` 只打印总览无参数表（C01–C06/C23/R11） | `internal/cli/cli.go` 分发；`help.go` | 未修；迁移体验/可发现性 P1 |
| O-12 | OPEN-P1 | Nginx 真实部署/更新/权限/SNI Guard 与主流程（I01/I04/I05/I07/N01/N05）在本环境无 nginx 未验证；decoy 伪装站未生成（N08 MISSING） | `internal/deploy`, `internal/nginx`, `internal/cli/guard.go` | 未验证（见 13）；N08 缺失 |
| O-13 | OPEN-P2 | `bridge audit` 可能把项目自身 Nginx fragments 误判为项目外已修改（需后续验证） | `internal/legacybridge/bridge.go` | 未修；P2 记录 |
| O-14 | OPEN-P2 | GeoData 旧布局迁移/版本元数据/安装时 `xray -test` 预校验缺失（G01/G02/G04） | `internal/geodata` | 未修；P2 |
| O-15 | OPEN-P2 | fail2ban 模块启停/自定义规则缺失；流量拦截仅 cn 预设、卸载残留 `traffic_blocker.json`（S07/S08/S11/S14/S15） | `internal/cli/fail2ban.go`, `internal/cli/xrayblock.go` | 未修；P2 |
| O-16 | OPEN-P2 | Docker/真实 systemd/真实 fail2ban/真实 netfilter/TCP 内核/ACME 公共 CA/Rill 真运行时/Bash 真迁移未验证（R01–R03, G15, S01–S17, T02, W07–W09, 等） | 见 `13-REMAINING-LIMITATIONS.md` | 未验证，不计通过 |
| O-17 | OPEN-P3 | Go 工具链要求 1.27.4 与团队画像 Go 1.23 不一致（`go.mod` 与 CI 固定 1.27.4）；Bash 侧默认 random 端口策略与 Go 确定性端口选择差异（保持可接受） | `go.mod`; `internal/xraycfg/xraycfg.go` | 记录/待基线负责人确认 |

## 3. 已复核为安全（无问题或改进项）

- 沙箱安装配置/密钥/归档权限：生成配置 0600、事务 journal/备份 0600、`backup create` 输出 0600（见 `transaction.go` / `backup.go`；场景 stat 验证配置 0600）。
- 备份归档校验：篡改内容 verify 失败（rc=1，明确文件不一致）；恢复路径白名单/符号链接拒绝由 `internal/backup` 单测覆盖。
- 路径穿越/非法输入：`not-an-ip`、缺失 cert 对、重复 email、decoy 非托管根均被拒绝且不写目标文件；`-- --yes` 绕过已修。
- 密钥输出：help/JSON 分享不打印 Reality 私钥；EAB/TSIG 脱敏相关单测存在（未在本轮逐项复跑）。
- 容器/系统写入：`--root` sandbox marker 要求生效；`--container` 写入门禁存在（真实容器运行未验证）。
