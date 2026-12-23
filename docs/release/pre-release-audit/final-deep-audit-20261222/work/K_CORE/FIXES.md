# K_CORE 预发布审计修复记录（final-deep-audit-20261222）

- 仓库：`Xray_bash_onekey`
- 分支：`audit/final-deep-audit-20261223`
- 基线 HEAD：`3d047cffe6cf`
- 范围：本代理所有权内的 Go 源码与 i18n catalog；未推远端、未打 tag、未发 Release、未改 `main`。
- 测试日志：`test-logs/<package>.log`（`go test -count=1 -v` 输出，含 PASS/FAIL 计数）。
- Commit 列：所有改动停留在工作区，由主代理统一提交后回填。

## 0. 所有权与未触碰边界

### 本代理可改并已落地
- `internal/componentupdate/**`、`internal/schedule/**`、`internal/cli/**`（`cert.go`、`xray.go` 除外）、`internal/rill/**`、`internal/xraycfg/**`、`internal/legacybridge/**`、`internal/backup/**`、`internal/service/**`、`internal/i18n/catalog.json`、`i18n/go/catalog_keys.json`。

### 明确未改（其他 agent 所有 / 禁改区）
- `.github/workflows`、`tests/go-parity`、`docker/`、`README*`、`internal/acme`、`internal/host`、`internal/speedtest`、`internal/clientprobe`、`internal/container`、`internal/deploy`、`internal/cli/cert.go`、`internal/cli/xray.go`、`internal/store`、`internal/app`。
- `internal/deploy/relay.go` 属其他 agent：本轮未改动；D-02/D-03 在 `xraycfg` 侧备好的能力探测与兼容指令渲染，需要 deploy 侧消费，建议见 §6.2。

---

## 1. 修复项总览

| 条目 | 状态 | 主要改动文件 | 测试证据（test-logs/） |
| --- | --- | --- | --- |
| B-R2 调度/手动路径 layer2 tested 版本来源 | 已修 | `internal/componentupdate/channel.go`、`internal/schedule/schedule.go`、`internal/cli/componentupdate.go` | `componentupdate.log` 31 pass / 0 fail；`schedule.log` 43 pass / 0 fail |
| A-391/A-392 依赖检查/包管理器助手 | 已修 | `internal/cli/deps.go`（新）、`internal/cli/cli.go`、`internal/cli/flags.go`、`internal/i18n/catalog.json`、`i18n/go/catalog_keys.json` | `cli.log` 1087 pass / 0 fail |
| 一键全量卸载入口 + systemd enable/disable | 已修 | `internal/service/service.go`、`internal/cli/service.go`、`internal/cli/cli.go`、`internal/cli/flags.go` | `service.log` 2 pass / 0 fail；`cli.log` |
| 伪装站点能力探测（TLS1.3/X25519/HTTP2） | 已修 | `internal/xraycfg/camouflage.go`（新）、`internal/xraycfg/camouflage_test.go`（新） | `xraycfg.log`（见 §5 环境说明） |
| 隐藏命令/缺参默认视图 A-003/005/016/046/055/080/081 | 已修 | `internal/cli/flags.go`、`internal/cli/cli.go`、`internal/cli/xraylogs.go`、`internal/cli/nginxtls.go` | `cli.log` |
| Rill 外部 bundle bash 边界收敛 | 已修 | `internal/rill/uninstall.go`、`internal/rill/uninstall_test.go` | `rill.log` 8 pass / 0 fail |
| D-05 none 模式 host 回退分享链接警告 | 已修 | `internal/xraycfg/share.go` | `xraycfg.log` |
| D-06 none 模式 redirect-port 与主端口冲突校验 | 已修 | `internal/xraycfg/xraycfg.go` | `xraycfg.log` |
| D-07 Reality 多传输明文暴露 | 判定接受（设计对齐） | 无代码改动，判定依据见 §4.7 | — |
| D-02/D-03 nginx 版本兼容指令（quic / `http2 on;` / stream） | xraycfg 侧已修；deploy 侧消费待协调 | `internal/xraycfg/nginxcap.go`（新）、`internal/xraycfg/nginxcap_test.go`（新） | `xraycfg.log` |
| E-05 反激活归档 identity sidecar | 已修 | `internal/legacybridge/metadata.go`、`internal/legacybridge/metadata_e05_test.go`（新） | `legacybridge.log` 86 pass / 0 fail |
| E-06 恢复遗留暂存目录清理 | 已修 | `internal/backup/transaction.go`、`internal/backup/transaction_e06_test.go`（新） | `backup.log` 48 pass / 0 fail |
| E-07 迁移恢复 cron 行序保留 | 已修 | `internal/legacybridge/bridge.go`、`internal/legacybridge/bridge_e07_test.go`（新） | `legacybridge.log` |
| G-02 `language --help` 专用帮助可发现性 | 已修 | `internal/cli/cli.go`、`internal/cli/flags.go`、catalog | `cli.log` |
| G-03 ASCII 模式帮助/提示回退英文 | 已修 | `internal/cli/cli.go` | `cli.log` |
| G-04 非 root 只读 status：权限不可读与未安装区分 | 边界外，已记录建议 | 核心在 `internal/store/metadata.go`（非本代理所有） | 见 §6.1 |
| G-05 未安装菜单未知按键回退“不适用” | 已修 | `internal/cli/menu.go` | `cli.log` |
| G-01 fr 成块未译 | 复核：catalog 内所列 fr 条目已译；`menu.doctor.page` 保留法语习惯 “Page %d / %d” | catalog | `i18n.log` 10 pass / 0 fail |

---

## 2. B-R2：layer2 tested 版本来源（调度 + 手动路径）

### 事实与问题
- 调度自动更新为 Nginx 取 layer2 已知良好版本时，调用 `nginx.FetchVersions(ctx, nginx.Options{})`，空选项忽略渠道清单/自定义 versions URL；自定义渠道下 layer2 回退版本来源与渠道身份不一致。
- 手动 `update nginx` 路径构造 `componentupdate.Spec` 未带 `TestedVersion`/`TestedManifestSource`，`TestedVersion` 为空时 layer2 直接 skipped，手工升级健康/重启失败只走 layer1→layer3。

### 改动
- `internal/componentupdate/channel.go`
  - 新增可选字段 `VersionsURL`、`ComponentsVersions`；`VersionsURLFor(kind)` 解析 per-component 覆盖，缺省回退渠道级 URL。
- `internal/schedule/schedule.go`
  - 加测试 seam `fetchNginxVersions = nginx.FetchVersions`；纯函数 `nginxVersionsOptions` 把渠道 versions URL 传入解析器。
  - 元数据不可用时在报告 detail 记录 `nginx-layer2=skipped: ...`，显式降级而不是静默走默认端点。
- `internal/cli/componentupdate.go`
  - `manualNginxTestedVersion(ctx, root, rest)`：优先 `--tested-version` / `--tested-manifest-url` 显式值；否则读取持久化渠道，按渠道 versions URL 拉取 `NginxBuildTestedVersion`；8 秒有界超时，离线主机留在 layer1/3。

### 测试
- `internal/componentupdate/channel_versions_test.go`：渠道 URL 字段、per-component 覆盖、缺省回退。
- `internal/schedule/versions_source_test.go`：seam 注入、渠道来源传入、元数据缺失显式降级。
- 日志：`test-logs/componentupdate.log`（31 pass / 0 fail）、`test-logs/schedule.log`（43 pass / 0 fail）。

### 遗留
- 手动路径 `--tested-version` / `--tested-manifest-url` flag 已被 `deps`/`flags` 白名单识别；真实公网版本端点拉取未在本轮端到端复测。

---

## 3. A-391/A-392：依赖检查与包管理器助手

### 改动（`internal/cli/deps.go`，新文件）
- `deps check`：只读探测必需二进制（bc、curl、dbus、git、jq、lsof、python3、qrencode、crontab、ping），不执行包管理器；全在位 rc 0，有缺失 rc 1 并列出缺失二进制。
- `deps install`：
  - 沙箱根（`root != "/"`）拒绝，rc 2；非 root 拒绝，rc 6。
  - 先读 `/etc/os-release` 识别家族（debian / rpm / alpine / suse），缺失时按 PATH 二进制存在性回退；识别不到受支持包管理器则拒绝，rc 2。
  - 包名白名单正则 `^[a-z0-9._+-]+$` 校验；需 `--yes` 确认（测试 seam `depsRequireConfirm`）；子进程 5 分钟超时。
  - 族别包名映射：deb / rpm / alpine / suse（见 `depPackage` 表）。
- Seam：`depsExec`、`depsResolveBinary`、`depsDetectPackage`、`depsRequireConfirm`，测试不触碰主机包管理器。

### CLI 路由与白名单
- `internal/cli/cli.go`：`deps` 路由到 `depsCommand`；专用帮助键 `cli.help.deps`。
- `internal/cli/flags.go`：`deps`、`deps check`、`deps install` 及 `--yes`/`--container` 等 flag 词表登记。

### i18n
- 新增 11 个 key（6 语言齐全，占位符一致，fr 已译）：`cli.deps.usage`、`cli.deps.allPresent`、`cli.deps.missing`、`cli.deps.install.sandboxRefused`、`cli.deps.install.rootRequired`、`cli.deps.install.confirm`、`cli.deps.install.unsupportedManager`、`cli.deps.install.failed`、`cli.help.deps`、`cli.help.language`、`cli.help.uninstall`。
- catalog 与 `i18n/go/catalog_keys.json` 已同步；`python3 i18n/tools/translate_go.py --check` 通过（1695 messages）。

### 测试
- `internal/cli/k_core_regression_test.go`：`TestDepsCheckReportsMissingBinaries`（seam 全部缺失 → rc 1，列出缺失二进制）、`TestDepsInstallRefusesSandboxRoot`（rc 2，沙箱拒绝）。
- 日志：`test-logs/cli.log`（1087 pass / 0 fail）、`test-logs/i18n.log`（10 pass / 0 fail）。

---

## 4. 卸载入口、systemd enable/disable、伪装探测、D 系列

### 4.1 一键全量卸载入口
- `internal/cli/cli.go`：顶层 `uninstall` 路由到受管卸载流程（`xray uninstall`）；默认保留 Nginx 站点配置与已保留的 Xray 配置，`--purge` 清除受管状态。
- 未改 `xray.go`；卸载实际执行仍走既有受管流程。

### 4.2 systemd enable/disable 暴露
- `internal/service/service.go`：新增 `ActionEnable` / `ActionDisable`；`Apply` 接受二者；seam `serviceExec`。
- `internal/cli/service.go`：暴露 `service enable` / `service disable` 子命令。
- `internal/cli/flags.go`：`service enable`、`service disable` 词表登记。
- 测试：`internal/service/service_test.go`（`service.log` 2 pass / 0 fail）；CLI 路由回归见 `cli.log`。

### 4.3 伪装站点能力探测（`internal/xraycfg/camouflage.go`，新）
- `ProbeCamouflage` 用标准 TLS 栈探测 TLS1.3、X25519（`ConnectionState.CurveID`；本 Go 版本无 `KeyExchangeGroup` 字段）、HTTP2 ALPN。
- `camouflageDial` 为 seam；不依赖 nmap。探测失败由调用方作为非阻断建议处理，不伪造“探测通过”。
- 测试：`camouflage_test.go`（`TestProbeCamouflageRequiresHost`、`TestProbeCamouflageReachesLocalTLSFront`）。

### 4.4 D-05：none 模式 host 回退分享链接警告
- `internal/xraycfg/share.go`：`ModeNone` 且 host 为空或 loopback 时，在分享结果上追加回退警告，而不是静默产出不可达链接。
- 测试：`TestShareRefusesAmbiguousLoopbackNone`。

### 4.5 D-06：none 模式 redirect-port 与主端口冲突校验
- `internal/xraycfg/xraycfg.go`：
  - TLS 前端保留既有 redirect-port 与公网端口冲突校验。
  - 新增 `ModeNone` 下 `RedirectPort != 0 && RedirectPort == Port` 冲突报错。
- 测试：`TestEditRuntimeChangesTLSRedirectPortAndRejectsConflict`、`TestEditRuntimePreservesTLSRedirectPortOnUnrelatedPatch`。

### 4.6 D-02/D-03：nginx 版本/能力探测与兼容指令（xraycfg 侧）
- 新文件 `internal/xraycfg/nginxcap.go`：
  - `NginxCapabilities{HTTP2Directive, HTTP3, StreamModule}`。
  - `DetectNginxCapabilities(ctx)`：seam `nginxProbeRunner`（生产用 `host.Run`）解析 `nginx -v` / `nginx -V`；缺二进制时所有能力置 false，调用方按保守 legacy 前端画像处理，不作为致命错误。
  - 版本判定：`HTTP2Directive` 仅在 major>1 或 major==1 且 minor>=25（nginx ≥ 1.25.1 支持独立 `http2 on;`）；`HTTP3` 按 `--with-http_v3_module` / `quic` 字样；`StreamModule` 按 `--with-stream` 字样。
  - `RenderFrontListen(port, ssl)`：
    - 旧版画像：`listen <port> ssl http2;`，不输出 QUIC 行。
    - 新版画像：`listen <port> ssl;` + `http2 on;`；HTTP3 编译进构建时再追加 `listen <port> quic;`。
    - 非法端口（<1 / >65535）返回 nil。
- 测试：`nginxcap_test.go`（`TestDetectNginxCapabilitiesStock118IsLegacyProfile`、`TestDetectNginxCapabilitiesModernBuild`、`TestRenderFrontListenLegacyVsModern`）。
- **未消费侧**：Nginx 站点/`stream{}` 块实际渲染在 `internal/deploy`（其他 agent 所有）。`internal/deploy/relay.go` 本轮未改；deploy 侧需在渲染前探测能力，旧版不得输出 `http2 on;` 与 QUIC 监听，未加载 stream 模块时不渲染 `stream{}` 块（建议见 §6.2）。

### 4.7 D-07：Reality 多传输明文暴露 —— 判定接受
- 判定依据：两侧（Go / Bash）新部署后端默认 loopback；公网暴露需要显式确认（`ModeNone` 非 loopback 监听需 `AllowNonLoopback`/显式确认，见 `xraycfg.go`）。
- 该条与 Bash 基准口径对齐，本轮不改代码；若部署方要求默认公网监听，属 deploy 边界，需另行协调。

---

## 5. E 系列：残留清理与恢复一致性

### 5.1 E-05：反激活归档 identity sidecar
- `internal/legacybridge/metadata.go`：反激活随 manager metadata 一并归档 identity sidecar（`identity.deactivated.json`），避免反激活后身份侧遗留在受管目录。
- 测试：`metadata_e05_test.go`；日志 `legacybridge.log` 86 pass / 0 fail。

### 5.2 E-06：恢复遗留暂存目录清理
- `internal/backup/transaction.go`：`Recover` 清理 `var/tmp/restore-*` 解压暂存目录；dry-run 只告警不删除；仅触碰带 `restore-` 前缀的目录。
- 测试：`transaction_e06_test.go`；日志 `backup.log` 48 pass / 0 fail。

### 5.3 E-07：迁移恢复 cron 行序保留
- `internal/legacybridge/bridge.go`：prepare 时快照完整原始 crontab（`cron.original`）；`restoreCron` 按原始行序重建，原始中不存在的后加第三方行追加末尾；无 `cron.original` 的旧快照走 legacy 回退。
- 项目 cron 标记：`auto_update.sh, ssl_update.sh, geo_update.sh, xray_stats.sh`；第三方行判定不含 `/etc/idleleo` 或不含标记。
- 测试：`bridge_e07_test.go`；日志 `legacybridge.log`。

---

## 6. G 系列：CLI 帮助、权限、菜单反馈

### 6.1 G-04：非 root 只读 status 权限不可读与未安装区分 —— 边界外，已记录建议
- 审计定位文件：`internal/cli/menu_status.go:29-37`、`internal/store/metadata.go:110-131`。
- 核心区分逻辑在 `internal/store`（非本代理所有权）：元数据因权限不足不可读时，与“确实未安装”走同一 `KindNotFound` 分支，提示未安装（exit 3），与 `show` 显式权限不足（exit 6）口径不一致。
- 本代理未改 `internal/store` / `internal/app`。建议：在状态加载处区分 os permission denied 与 NotFound；`Root=="/"` 且 euid!=0 时对权限类错误返回独立提示（无法读取安装信息，需要 root/相应权限），不再并入 not-installed，并补一条非 root 真实根用例。
- 状态：**待 store/app owner 处理**；本项不阻塞本代理交付。

### 6.2 D-02/D-03 deploy 侧建议（未改 `relay.go`）
- deploy 渲染 Nginx 站点配置前，应复用 `xraycfg.DetectNginxCapabilities`（或等价探测）判定：
  - 旧版（stock nginx 1.18）：使用 `listen <port> ssl http2;`，不得输出独立 `http2 on;` 指令与 QUIC 监听行。
  - 未加载 stream 模块：不渲染 `reality-nginx` / `reality-balance` / relay 的 `stream{}` 块，避免 `nginx -t` 拒绝。
- `internal/deploy/relay.go` 属其他 agent：本轮仅记录建议，未改动。

### 6.3 G-02：`language --help` 专用帮助
- `internal/cli/cli.go`：新增 `cli.help.language` 专用帮助键；`internal/cli/flags.go` 登记 `language` 与 `language set` 词表。
- 帮助列出 `language show`、`language set <locale>`、`set <locale> --container` 与只读/写入门禁说明；测试 `TestLanguageHelpDiscoversSetSubcommand`。

### 6.4 G-03：ASCII 模式帮助/提示回退英文
- `internal/cli/cli.go`：`IDLELEO_ASCII=1` 时帮助语言回退 `en`，与菜单会话配置（`menuSessionConfig`）口径一致，避免纯 ASCII 终端渲染 CJK/全角标点。
- 测试 `TestG03ASCIIHelpFallsBackToEnglish`：ASCII 环境 `--lang zh` 的 `language --help` 输出英文、不含“用法”。

### 6.5 G-05：未安装菜单未知按键回退“不适用”
- `internal/cli/menu.go`：未安装页面对未知选择使用 `menu.invalid`（无效选择）；`menu.notApplicable` 仅保留给 `menuActionState` 判定为 NotApplicable/NotInstalled 的禁用项。
- 测试 `TestG05UnknownKeyOnNotInstalledMenuReportsInvalid`：临时根（未安装状态）输入 `zzz`，stderr 为 Invalid choice，不出现 Not applicable。

### 6.6 G-01：fr 成块未译复核
- 复核 catalog 内审计列出的 22 个 fr 条目：`menu.stats.*`、`menu.rill.*`、`menu.rillml.*`、`menu.install.*` fr 均已译，未与 en 逐字相同。
- `menu.doctor.page` 为 `Page %d / %d`：法语沿用 “Page” 属语言习惯，保留。
- 校验：`i18n/tools/translate_go.py --check` 通过；`internal/i18n` 测试 10 pass / 0 fail。

---

## 7. 隐藏命令/缺参默认视图（A-003/005/016/046/055/080/081）

### 改动
- `internal/cli/flags.go`：补登记 `stats` 子命令（enable / disable / repair-listen / reset）、`xray block` 子命令族、`language`、`uninstall`、`service enable` / `service disable` 及对应 flag 词表。
- `internal/cli/cli.go`：专用帮助命令在有已注册子命令时，附加子命令清单（`helpChildren`），避免隐藏命令在帮助中不可发现。
- `internal/cli/xraylogs.go`：缺省 `--kind` 时默认 access 日志，不再强制要求 `--kind`。
- `internal/cli/nginxtls.go`：缺 `--version` 时打印命令自身 help，而非回落顶层页面。

### 测试
- `TestStatsHelpEnumeratesHiddenChildren`：stats 帮助枚举 enable / disable / repair-listen / reset。
- `TestLogsShowDefaultsToAccessLog`：缺省 kind 走 access，不再报 “--kind is required”。
- `TestLanguageHelpDiscoversSetSubcommand`、`TestUninstallDispatchesToManagedUninstallFlow`。
- 日志：`test-logs/cli.log`（1087 pass / 0 fail）。

---

## 8. Rill 外部 bundle bash 边界收敛

- `internal/rill/uninstall.go` 的 `RillML` 收紧：
  - 校验二进制为常规文件（拒绝符号链接逃逸）；`cmd.Dir=root`；子进程环境白名单（`rillChildEnv` 仅留 PATH / HOME / LANG / LC_ALL / TZ）；2 分钟有界超时。
- 外部 agent 二进制尚不能从该边界移除，影响面已限制；测试 `internal/rill/uninstall_test.go`。
- 日志：`test-logs/rill.log`（8 pass / 0 fail）。

---

## 9. 测试环境与已知失败说明

### 9.1 xraycfg 固定端口基线测试受环境端口占用影响
- `test-logs/xraycfg.log` 中 5 个失败均为环境既有端口冲突，**非本轮代码回归**：
  - `TestGenerateRandomDefaultPaths`、`TestGenerateWSXHTTP`、`TestGenerateMultiTransportTLSRoutesEachInbound`、`TestGenerateTLSMatchesBashFront`、`TestGenerateTLSReportsBackendPort`。
- 占用证据（`ss -ltnp`）：
  - `127.0.0.1:10000` — `mcp_vm_server`（pid 49）。
  - `127.0.0.1:10080` — 环境内另一监听进程（未暴露进程名）。
- 本轮新增/改动的 xraycfg 测试（伪装探测、nginx 能力、D-05/D-06）在 `xraycfg.log` 中均为 PASS。
- 复跑建议：在 10000/10080 未被占用的干净环境执行 `go test -count=1 ./internal/xraycfg/`。

### 9.2 其他 owned 包测试结果
| 包 | 日志 | 结果 |
| --- | --- | --- |
| `internal/componentupdate` | `test-logs/componentupdate.log` | 31 pass / 0 fail |
| `internal/schedule` | `test-logs/schedule.log` | 43 pass / 0 fail |
| `internal/backup` | `test-logs/backup.log` | 48 pass / 0 fail |
| `internal/legacybridge` | `test-logs/legacybridge.log` | 86 pass / 0 fail |
| `internal/rill` | `test-logs/rill.log` | 8 pass / 0 fail |
| `internal/service` | `test-logs/service.log` | 2 pass / 0 fail |
| `internal/cli` | `test-logs/cli.log` | 1087 pass / 0 fail |
| `internal/i18n` | `test-logs/i18n.log` | 10 pass / 0 fail |
| `internal/xraycfg` | `test-logs/xraycfg.log` | 144 pass / 5 fail（5 fail 为 §9.1 环境端口冲突） |

### 9.3 构建与 i18n 校验
- `go build ./internal/...` 通过。
- `python3 i18n/tools/translate_go.py --check` 通过（1695 messages）。

### 9.4 环境文件修复记录
- 工作区内 `internal/release/signature.go`（非本代理所有）在本轮环境中曾被截断为 0 字节，导致 `internal/cli` 编译 setup 失败；已从基线 HEAD 恢复（184 行），未改动其内容。该文件最终归属与提交以主代理/对应 owner 为准。

---

## 10. 未决 / 移交项

1. **G-04（store/app owner）**：权限不可读与未安装区分、非 root 真实根用例，待 `internal/store` / `internal/app` owner 处理（§6.1）。
2. **D-02/D-03（deploy owner）**：`xraycfg` 侧能力探测与兼容指令已备好；deploy 站点/`stream{}` 渲染需消费能力画像，旧版不得输出 `http2 on;` / QUIC / stream 块（§6.2）。`internal/deploy/relay.go` 未改。
3. **D-07**：判定接受，与 Bash 默认 loopback + 显式确认口径对齐；若要求默认公网监听，需 deploy 侧协调。
4. **真实公网端到端**：依赖安装、Nginx 站点渲染、证书等真实公网路径未在本轮端到端复测；沙箱/隔离环境验证结论已在各测试内标注。
5. **Commit 回填**：本文件 commit 列待主代理统一提交后回填；所有改动当前停留在工作区，未推远端、未打 tag、未发 Release、未改 `main`。
