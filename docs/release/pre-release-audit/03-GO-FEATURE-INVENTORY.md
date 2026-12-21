# 03 — Go 候选实现清单与独立代码审计

> 审计对象：本地修复分支 `audit/pre-release-20261220`（基于 PR #201 head `f4a9e73d11168db06bdf080adccdfbf833aaf720`，代码/测试修复提交 `17453135c8331ce985564912f43a2d1f00a09e6b`）。
> 最终候选二进制：`/tmp/idleleo-fix`（由上述提交构建，SHA256 `1760e37bf97e695be38afc24cec1c6eef9d32fbcbf42df2c44f56d5e74943171`）。
> 逐项 Go↔Bash 结果与证据见 `04-FEATURE-PARITY-MATRIX.csv`（183 行）与 `05-FEATURE-PARITY-MATRIX.md`。

## 1. 仓库内 Go 实现结构

| 位置 | 职责 | 备注 |
|---|---|---|
| `cmd/idleleo` | 主 CLI 入口；TTY/winsize 检查、参数解析、退出码 | 版本 `0.2.0-phase04`（Go） |
| `cmd/idleleo-recover` / `cmd/parity-adapter` | 恢复入口 / 对等测试适配器 | 非用户主路径 |
| `internal/cli`（122 个 .go 文件：69 个非测试源码 + 53 个测试） | 命令路由（`cli.go`）、`xray`/`xrayedit`/`cert`/`rill`/`backup`/`stats`/`schedule`/`update`/`guard`/`xrayblock`/`fail2ban`/`tcp`/`net`/`doctor`/`ops`、菜单（`menu*.go`、7 组 IA） | 本轮改：`cli.go`、`menu.go`、`xray.go`、`backup.go` |
| `internal/xraycfg` | 配置生成/校验/编辑/用户/分享（`Generate`、`buildInboundDefs`、`NewShortID`、`EditRuntime`、`AddUser`、`RemoveUser`、`ShareConfig`、`ApplyShareMetadataDefaults`） | 本轮改：`xraycfg.go`、`edit.go`、`share.go` + 新增单测 |
| `internal/deploy` | 安装/卸载/重装/分类/前端模式提升、fail2ban/nginx 资产、Relay | 本轮改：`classifyConfig` 等 |
| `internal/backup` | 备份创建/验证/恢复事务/崩溃恢复/清单 SHA256 | 本轮改：`backup.go`、`transaction.go` |
| `internal/acme` | lego ACME HTTP-01/DNS-01（exec/RFC2136+TSIG）、EAB、续期 | 公共 CA 未在本环境验证 |
| `internal/legacybridge` | Bash→Go `audit/prepare/activate/deactivate/status/recover` 与 cron/证书/ACME 交接 | 本轮修 ACME 账号路径 |
| `internal/rill` + `internal/cli/rill.go` | Rill 状态/模式/诊断/安装/卸载（假 manager 单测） | 真运行时未验证；RillML 未实现 |
| `internal/nginx` | 预编译 Nginx 资产/下载校验/安装/配置片段 | 无 nginx 环境，主路径未端到端 |
| `internal/geodata` / `internal/schedule` / `internal/release` / `internal/host` / `internal/store` / `internal/change` / `internal/runtime` / `internal/i18n` 等 | GeoData 托管、systemd timer 调度、Go 自更新签名校验、root/sandbox/container 路径与写入门禁、metadata、事务日志、服务运行时、6 语言目录（1582 条） | 详见 `evidence/baseline.json` 与 09 |

## 2. CLI 入口与子命令（以最终二进制 `--help` 与源码为准）

- 全局：`idleleo [--root PATH] [--lang zh|en|fr|fa|ru|ko] <command>`，另支持 `--version`、`--json`（按命令）、`--container`（受控写入）、沙箱 marker (`/.idleleo-phase01-sandbox`)。
- 节点与分享：`xray generate`（`--mode reality|reality-nginx|tls|none|reality-balance`、`--transport raw|ws|grpc|xhttp|ws+grpc+xhttp|ws+xhttp`、`--from-config` 采用、`--out`、`--nginx-out`、`--fragments-out`、`--port/--public-port`、`--cert/--cert-key`、`--listen` 等）、`xray share`（`--inbound`、`--host`、`--public-port`、`--public-security`）、`xray relay`、`show`。
- 用户：`xray user list|add|remove|uuid`、`xray config edit`（端口/target/TLS/UUID/路径/balance/SNI 等）。
- 网络与安全：`xray balance`、`xray guard show|set`、`xray tls`、`xray block status|apply|off`、`net`、`tcp status|plan|apply --confirm|rollback`、`fail2ban`。
- 证书：`xray cert status|issue|renew|clear`（HTTP-01/DNS-01 exec/RFC2136、EAB、`--takeover`、`--dry-run`）、`schedule`。
- 运行诊断：`status`、`ops summary`、`doctor`、`service`、`container up|down|status`、`stats`（`--reset --yes`、`--watch`）、`xray logs show|clean|rotate`、`speedtest`。
- 维护：`backup create|verify|restore|recover`、`update status|check|apply|configure`、`xray install|uninstall|recover`、`bridge prepare|audit|activate|deactivate|status`、`metadata import|export`、`repair`、`recover`。
- 设置：`language show|set`、`rill status|verify|diagnose|timeline|mode|route-stage|auto|fuse-ack|install|uninstall`。

### 本轮确认的接口/UX 差异（均计入矩阵）

- 旧 Bash 入口 `-1/-2/-3/-uu/--backup/--restore` 未映射，返回 rc=2 通用帮助（`evidence/legacy-flags.txt`，C02–C05/C23）。
- 多数子命令 `--help` 仅打印顶层总览，无参数表；`xray cert`/`rill`/`stats`/`update` 有简要 usage（`evidence/help-probe.txt`）。
- 首启菜单仅 `I/R/M/D`，节点类型仅 3 项（Reality / TLS+xHTTP / Reality balance）；无 Bash 的 Reality 5 方案、ONLY/secondary、TLS 自动证书（M03–M07/I07）。
- 菜单 7 组：主菜单/节点/网络/运行/维护/设置等；Rill 菜单仅状态（M18），RillML 无入口（W12）；统计菜单入口存在但新装配置无 stats API（G05/G06）。

## 3. Go 独有新增功能（12 项，单列计数，全部 FULL_BETTER）

| 编号 | 功能 | Go 入口 | 严重级别 | 证据/限制 |
|---|---|---|---|---|
| GO01 | DNS-01 exec 钩子 | `xray cert issue --challenge dns-01 --dns-provider exec` | P3 | 单测覆盖；公共 CA 未验证 |
| GO02 | DNS-01 RFC2136 动态更新（TSIG） | `--dns-provider rfc2136` | P3 | 单测覆盖；SOA 发现查询未签名；公共 CA 未验证 |
| GO03 | ACME EAB | `--eab-kid/--eab-hmac` | P3 | 单测覆盖；公共 CA 未验证 |
| GO04 | 事务日志/更新锁/崩溃恢复 | `repair`/`recover`/change journal | P3 | 单测通过 |
| GO05 | Go 自更新签名通道（Ed25519 清单） | `update status|check|apply|configure` | P2 | 需显式配置 manifest URL；真实发布未验证 |
| GO06 | 原生 TCP BBR+fq 计划/确认/回滚 | `tcp status|plan|apply --confirm|rollback` | P2 | 真实内核未验证 |
| GO07 | 声明式调度器（systemd timer） | `schedule install|status|run|remove` | P2 | 真实 systemd 未验证；auto-update 仅 Go（W03） |
| GO08 | Go bridge prepare/audit/activate/deactivate 与回滚 | `bridge ...` | P2 | 单测通过；本轮修 ACME 交接路径；真实 Bash 迁移未端到端 |
| GO09 | 机器可读 JSON 与统一退出码 | 各命令 `--json` | P3 | 多命令场景实测 |
| GO10 | doctor / ops summary / status 诊断聚合 | `doctor|ops summary|status` | P3 | 沙箱实测；真实 host 未全验证 |
| GO11 | 备份清单 SHA256/篡改检测与恢复事务 | `backup create|verify|restore|recover` | P2 | 单测+场景实测；本轮扩展 acme/schedule/EXDEV；范围仍窄（G12） |
| GO12 | 容器根/沙箱安全模式 | `--root ... --container` | P3 | 沙箱实测；Docker 镜像未构建/未运行 |

## 4. 独立代码审计结论（B 角色摘录）

- 结构：包边界清晰，配置生成/编辑、部署、备份事务、ACME、bridge、Rill 均独立成包；写操作普遍有 sandbox/system 写入门禁、事务日志与失败回滚；输出/错误支持 JSON 与本地化。
- 正确性风险（本轮修复后仍存在）：
  1. 生成模板不含 `.stats/.api`，且没有启用命令/菜单（G05/G06，P1）；
  2. UUIDv5、`reality_clients`/每用户 shortId/spiderX 持久化缺失（`internal/xraycfg/users.go:389` 明确注释不维护；U02/U03/U05/U11/U12，P1）；
  3. 自定义证书不自动写 `.user-managed`，续期保护不完整（`internal/cli/cert.go:183,411`，T01/T08/T11/C13，P1）；
  4. 默认路径固定 `/ray/`、`/xhttp/`（`internal/xraycfg/xraycfg.go:213,343,553,762`）与 Bash 随机路径差异（I13，P1）；
  5. 首启/安装菜单能力缩减与 TLS 菜单硬编码 xHTTP（M03–M07/I07，P1）；
  6. Rill pin/trust 组合与 `Installed()` 语义、两阶段卸载缺失（W10/W11/W15，P1）；RillML 缺失（W12/M18，P1）；
  7. 备份范围与恢复确认/权限下限不足（G12/G13，P1/REGRESSION）；自动更新仅 Go（W03，P1/REGRESSION）；
  8. 子命令帮助缺参数表、旧 flags 未映射（C01–C06/R11，P1/P2）。
- 安全/可靠性改进（已在本轮修复并加测）：见 `12-FIXES-AND-RETEST.md`（ws+xhttp、监听字面量校验、证书成对校验、16-hex shortId、分享端口/security、adopt transport、ACME 账号路径、备份范围 acme/schedule、EXDEV 恢复与托管 Nginx 校验、裸 `--` 停止扫描、40 列菜单换行、Docker 卷）。
- 测试/夹具：单元测试覆盖面广（`go test ./...` 通过）；但历史发布证据存在绑定旧提交/缺文件/只判退出码/夹具自认缺口仍标通过等问题，详见 `11-TEST-INTEGRITY.md`。
