# 审计报告 B：Go 实现与代码质量静态审计（round-20261222）

> 角色：独立审计员 B（Go 实现与代码质量）。
> 审计对象：仓库 `/home/user/Doubao/chats/38461418136978434/Xray_bash_onekey`，被审范围 `cmd/` 与 `internal/`。
> 本报告只做静态审计与可离线复现的静态门禁；未在本机执行产品安装、服务重启或真实通信（环境无 root、无 systemd/nginx/xray/qrencode）。凡未实测运行的结论均标注 `UNVERIFIED`。

## 0. 基线与方法

### 0.1 被测对象

| 项 | 值 |
|---|---|
| Commit | `a9e8564672281daeae9c7b4467f25023c836e59c`（HEAD，`git rev-parse HEAD`） |
| Go 文件总数 | 317（`find cmd internal -name '*.go'`） |
| 非测试 Go 文件 | 165 |
| 测试 Go 文件 | 152 |
| Go 工具链 | go1.27.4 linux/amd64 |
| 运行环境 | 2 vCPU / 4GB，无 root，无 Docker/systemd/nginx/xray/qrencode |

### 0.2 执行的可复现静态门禁（离线、vendor 模式）

命令（仓库内，限定 `./cmd/... ./internal/...`，避免遍历 `tests/`）：

```text
GOPROXY=off GOFLAGS="-buildvcs=false -mod=vendor" go build ./cmd/... ./internal/...
GOPROXY=off GOFLAGS="-buildvcs=false -mod=vendor" go vet  ./cmd/... ./internal/...
gofmt -l cmd internal
```

| 门禁 | 结果 |
|---|---|
| `go build` | `BUILD_EXIT=0`（0 编译错误） |
| `go vet` | `VET_EXIT=0`（0 vet 诊断） |
| `gofmt -l` | 列表为空（格式干净） |

### 0.3 审计范围（对齐任务七类）

1. 未实现 / 占位 / 恒返回成功 / 空实现 / TODO / panic / 不可达分支；
2. 被忽略的 error、错误吞掉、假成功（写配置未 reload/未校验、部分成功报整体成功）；
3. 残留 Bash / 外部命令运行时依赖；
4. 状态来源不一致（重复读写不同状态文件、菜单与 CLI 业务层是否共用）；
5. 资源泄漏、超时缺失、并发/锁、临时文件清理；
6. 硬编码假结果 / 测试环境专用逻辑进入产品路径；
7. 依赖版本与 `go.mod` / `vendor` 一致性静态核对。

抽查包：`internal/cli`、`deploy`、`xraycfg`、`backup`、`legacybridge`、`change`、`release`、`acme`、`netcfg`、`rill`、`nginx`（另覆盖 `app`、`store`、`schedule`、`componentupdate`、`xrayartifact`、`host`、`runtime`、`service`、`ops`、`doctor`、`repair`、`hotuser`、`tcpcfg`、`geodata`、`clientprobe`、`container`、`speedtest`、`tcpcfg`）。

### 0.4 结论摘要

- **本维度未发现 P0**（无确认的核心功能缺失、确认的数据/密钥丢失、确认的安装假成功；安装/变更主路径在服务未激活时回滚并报错）。
- 新增发现 **14 项**：P2 × 6，P3 × 8；其中多数为健壮性 / 错误处理 / 隔离性改进项。未发现 P1 级“代码质量”新缺陷（与历史 OPEN 清单中功能等价性相关的 P1 由对照审计另行负责，本报告仅在 GO-B-11 标注关联）。
- 主交易链路（变更事务、自更新、组件更新、备份校验、服务包装器）在静态检查下具备事务性、签名/摘要校验与回滚设计（见第 4 节“已验证的正向控制”）。

### 0.5 严重级别定义（沿用发布门禁）

P0 发布阻塞；P1 发布前必须处理；P2 产品质量问题；P3 后续改进建议。`是否已实测` 仅区分“本机静态门禁已验证”与“仅静态推断、运行行为 UNVERIFIED”。

---

## 1. 缺陷明细

### GO-B-01 ｜ P2 ｜ 状态镜像写入失败被吞，identity 与 metadata 可能静默分叉

- **文件:行号**：`internal/deploy/edit.go:1196-1206`（`updateIdentityAfterEdit`）；对照 `internal/deploy/edit.go:1111-1167`（`updateMetadataAfterEdit`，同类写入失败会上报 Warning）。
- **代码证据**：

```go
// edit.go:1196-1206
if err := store.SaveIdentity(paths, identity); err != nil {
    return err
}
if req.UUID5 != "" {
    if meta, _, metaErr := store.LoadMetadata(paths); metaErr == nil && meta.Install != nil {
        meta.Install.IDC = req.UUID5
        if p, pathErr := paths.Join(paths.ManagerMetadata(), true); pathErr == nil {
            body, _ := json.MarshalIndent(meta, "", "  ")   // marshal error 被丢弃
            body = append(body, '\n')
            _ = writeFileAtomic(p, body, 0o644)            // 写入 error 被丢弃
        }
    }
}
return nil
```

- **触发条件**：UUID 编辑后携带 UUID5（`req.UUID5 != ""`），且随后 metadata.json 的二次镜像写盘失败（磁盘满、权限、只读 FS、路径不可写）；或 `LoadMetadata` 已报错（`metaErr != nil`）被静默跳过。
- **用户影响**：`identity.json` 已落盘新的 IDC/Reality 绑定，但 `metadata.json` 未同步；两份状态对同一事实记录不一致。后续以 metadata 指纹/快照为基线的变更会看到“外部漂移”，分享链接/状态页可能仍描述旧 IDC；且函数返回 `nil`（成功），调用方与用户都看不到这次镜像写入失败。
- **修复建议**：
  1. 与 `updateMetadataAfterEdit` 对齐：`writeFileAtomic` 与 `json.MarshalIndent` 的错误不得丢弃，写盘失败应作为 Warning 或错误返回；
  2. `LoadMetadata` 失败时不应静默跳过，应显式记录“metadata 缺失、镜像未更新”；
  3. 若 identity 已保存而 metadata 镜像失败，应在返回结果中暴露不一致，而非 `return nil`。
- **是否已实测**：仅静态阅读（代码路径与错误处理已核对）；运行态分叉行为 **UNVERIFIED**。

### GO-B-02 ｜ P2 ｜ 变更事务回滚只还原文件，未重新应用服务适配器加载回滚后配置

- **文件:行号**：`internal/change/change.go:239-255`（`rollback`）；对照 `internal/change/change.go:202-209`（服务应用失败触发回滚）。
- **代码证据**：

```go
// change.go:239-255
func rollback(req Request, entry Entry, before store.RuntimeSnapshot, rollbackPath string,
    code int, reason string, cause error) (Entry, error) {
    entry.ServiceExit = code
    entry.Reason = reason
    if err := writeAtomic(req.Target, before.Raw, before.Mode, before.UID, before.GID); err != nil {
        // ... RecoveryRequired
    }
    syncDir(filepath.Dir(req.Target))
    _ = os.Remove(rollbackPath)
    entry.State = StateRolledBack
    // 注意：此处没有再次调用 req.Service.Apply(...)
    _ = req.Journal.Record(entry)
    return entry, cause
}
```

- **触发条件**：提交新配置后 `req.Service.Apply(ctx)` 失败（或 Finalize 失败）进入回滚。文件被还原为旧字节，但回滚路径未再执行服务适配器（`SystemdXrayService.Apply` 等）。
- **用户影响**：若失败发生在“服务已用新配置重启成功、但随后校验/上报判为失败”的窗口，运行中的守护进程可能仍持有被拒绝的新配置在内存中；旧配置虽已回到磁盘，要等到下一次重启/重载才会被加载。对照 ACME 包 `reloadOrRestore`（`internal/acme/acme.go:222-246`）在回滚后会再次 reload 以加载旧证书，变更事务回滚缺这一步。
- **修复建议**：回滚写盘成功后，按与正向相同的适配器再次 `req.Service.Apply(ctx)`（加载还原后的旧配置）；若回滚后的再次服务应用也失败，升级为 `RecoveryRequired` 并在 Journal 中记录，避免“磁盘已回滚、进程仍跑新配置”的中间态。
- **是否已实测**：仅静态核对（`req.Service` 在 `rollback` 内无第二次引用，已用 grep 确认）；运行态行为 **UNVERIFIED**。

### GO-B-03 ｜ P2 ｜ 残留 Bash 运行时依赖：Rill 安装与旧版 acme.sh 回退仍经 `bash` 执行脚本；ACME reload 经 `sh -c`

- **文件:行号**：
  - `internal/cli/rill.go:526-546`（Rill Agent 安装：先 `bash -n` 语法检查，再 `bash <installer>` 执行）；
  - `internal/cli/cert.go:516`、`internal/cli/cert.go:525`（legacy acme.sh 回退：`bash` 运行 bootstrap 与 `acme.sh`）；
  - `internal/acme/acme.go:990-992`（`runReload`：`exec.CommandContext(ctx, "sh", "-c", command)`）。
- **代码证据**：

```go
// cli/rill.go:531-546
check, err := rillRun(ctx, host.ExecSpec{Path: "bash", Args: []string{"-n", installer}, Timeout: 30 * time.Second})
// ...
res, err = rillRun(ctx, host.ExecSpec{Path: "bash", Args: installerArgs, Env: env, Timeout: 300 * time.Second})

// cli/cert.go:516 / 525
cmd := exec.CommandContext(ctx, "bash", bootstrap, "email=")
cmd := exec.CommandContext(ctx, "bash", args...)

// acme.go:990-992
func runReload(ctx context.Context, command string) error {
    cmd := exec.CommandContext(ctx, "sh", "-c", command)
```

- **触发条件**：
  - Rill Agent 安装/升级/重装路径（`idleleo rill install` 等）；
  - 显式启用旧版 acme.sh 回退：`IDLELEO_ACME_LEGACY=1` 或 `--legacy-acme-sh`（`internal/cli/cert.go:98`）；
  - ACME 续签时通过 `--reload-command` 传入一条 shell 命令（`internal/cli/cert.go:185`）。
- **用户影响**：
  - Go 二进制在这些路径上仍要求宿主存在 `bash`；无 bash 的精简系统（或仅装 Go 二进制的镜像）上 Rill 安装与旧版 ACME 回退会失败。
  - `sh -c` 绕过了 `internal/host/exec.go` 的无 shell、固定 PATH、参数数组隔离设计；`--reload-command` 来自操作者命令行，属本机自有权限场景，但仍建议以 argv 数组执行（如 `systemctl reload nginx`）而非 shell 字符串。
  - 注：核心 ACME 签发/续签走 lego 原生路径，证书续期 job 使用原生 `ReloadFunc`（`internal/schedule/schedule.go:956-960`），不经 shell。
- **修复建议**：
  1. 评估将 Rill 安装脚本逻辑改为 Go 原生，或明确文档“Rill 安装需要 bash”；
  2. `runReload` 改为 argv 执行（解析为命令 + 参数），避免 `sh -c`；
  3. 若保留旧版 acme.sh 回退，在无 bash 时给出明确前置缺失提示，而非子进程报错堆栈。
- **是否已实测**：仅静态核对；bash 缺失时的实际报错与失败面 **UNVERIFIED**。历史评审（证据 `evidence/review-issues.md` O-07/O-10）已将 Rill 安装链与组件更新退化列为 P1 关联项，本项从“Go 独立运行/外部依赖”角度补充代码级证据。

### GO-B-04 ｜ P2 ｜ 测试/混沌故障注入钩子随产品二进制发布，未做构建标签隔离

- **文件:行号**：
  - CLI `--fault`：`internal/cli/bridge.go:59`、`internal/cli/bridge.go:101`；透传至 `internal/app/app.go:210,271,317,381,433`；
  - 故障白名单：`internal/change/change.go:77-79`（`allowedFaults`）；
  - 进程中断钩子：`internal/legacybridge/bridge.go:1035,1067,1164,1215`（`os.Exit(70)`）；`internal/backup/transaction.go:118-121`（`IDLELEO_RESTORE_FAULT` 命中后 `SIGKILL` 自进程）；
  - 锁持有模拟：`internal/legacybridge/bridge.go:91`（`IDLELEO_UPDATE_LOCK_HELD=1` 跳过加锁）。
- **代码证据**：

```go
// bridge.go:1035 / 1067 / 1164 / 1215
if opts.Fault == "after-activating" { os.Exit(70) }
// ...
// transaction.go:114-122
func restoreFault(root, name string) {
    if root == "/" { return }
    if os.Getenv("IDLELEO_RESTORE_FAULT") != name { return }
    _ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
}
```

- **触发条件**：产品二进制被以 `--fault <name>` 调用，或注入 `IDLELEO_RESTORE_FAULT` / `IDLELEO_UPDATE_LOCK_HELD` 环境变量。
- **用户影响**：故障注入是为崩溃恢复/事务回滚测试服务的，但它们随发布二进制进入产品路径；虽然 `restoreFault` 在 `root=="/"` 下不触发、未知 fault 名被拒绝（`change.go:78`），但显式 `--fault` 仍可在真实 root 上中途退出/自杀，属产品面的测试钩子暴露。
- **修复建议**：
  1. 故障注入路径用构建标签（如 `//go:build chaos`）隔离，正式发布构建不含该分支；或
  2. 在 CLI 层把 `--fault` 限定为 `idleleo bridge` 内部/测试子命令，并在帮助文案标注“仅测试用”；
  3. 复核 `IDLELEO_UPDATE_LOCK_HELD` 跳锁在正式路径的可达性。
- **是否已实测**：仅静态核对（钩子位置与守卫条件已读）；注入后的真实中断/恢复行为 **UNVERIFIED**。

### GO-B-05 ｜ P2 ｜ 发布校验信任根可被环境变量在运行时替换

- **文件:行号**：`internal/release/signature.go:130-138`（`IDLELEO_RELEASE_PUBKEY_FILE`）；该 `VerifyManifest` 同时被 `internal/componentupdate/manifest.go:76` 复用于组件（Xray/Nginx）清单校验。
- **代码证据**：

```go
func releasePublicKey() (ed25519.PublicKey, error) {
    pemBytes := []byte(releasePublicKeyPEM)
    if path := os.Getenv("IDLELEO_RELEASE_PUBKEY_FILE"); path != "" {
        b, err := os.ReadFile(path)
        // ...
        pemBytes = b
    }
    // ...
}
```

- **触发条件**：运行环境中设置 `IDLELEO_RELEASE_PUBKEY_FILE` 指向另一把公钥文件。
- **用户影响**：自更新与组件更新清单的 ed25519 校验锚点可被运行时替换；代码注释将其定位为测试/break-glass 口子，但它在产品二进制内可达。攻击者若能控制进程环境/该文件，即可替换校验公钥。
- **修复建议**：该覆盖仅在显式运维/调试构建下启用；正式路径固定内置公钥，或对覆盖动作记录审计告警并在帮助文案明示风险。
- **是否已实测**：仅静态核对；替换锚点后的实际校验行为 **UNVERIFIED**。

### GO-B-06 ｜ P3 ｜ 产品路径在编码/内嵌数据异常时直接 `panic`，未返回错误

- **文件:行号**：
  - `internal/xraycfg/users.go:613`（`encode`，`enc.Encode` 失败即 `panic(err)`）；
  - `internal/xraycfg/xraycfg.go:1672`（`mustJSON`，同上）；
  - `internal/i18n/catalog.go:46,49`（内嵌目录非法 UTF-8 / 解码失败 panic）；
  - `internal/cli/menu_information_architecture.go:152,293`（菜单 IA 引用未知路由 panic）。
- **代码证据**：

```go
// users.go:607-614
func encode(root map[string]any) []byte {
    var buf bytes.Buffer
    enc := json.NewEncoder(&buf)
    if err := enc.Encode(root); err != nil {
        panic(err)
    }
    return buf.Bytes()
}
```

- **触发条件**：JSON 编码器遇到不可序列化类型（channel/func/环结构），或内嵌 i18n 目录/菜单 IA 数据损坏。
- **用户影响**：`map[string]any` 编码在现实中几乎不失败，但产品代码以 panic 替代错误返回；一旦触发，进程直接崩溃而非给出可恢复的错误提示。
- **修复建议**：编码辅助函数改为返回 `([]byte, error)`；菜单 IA 引用错误在启动期校验并返回可读错误，而非运行期 panic。
- **是否已实测**：静态阅读；panic 触发路径未实测。

### GO-B-07 ｜ P3 ｜ 多处 best-effort 错误被丢弃（回滚/镜像写盘、chown/chmod、恢复记录落盘）

- **文件:行号与证据**：

| 位置 | 被丢弃的错误 | 说明 |
|---|---|---|
| `internal/deploy/balance.go:231-233` | `_ = writeFileAtomic(file, body, info.Mode().Perm())` | 移除后端且 `nginx -t`/reload 失败后的回滚闭包；若还原写盘失败，对外文案仍称“the removed backend was restored” |
| `internal/deploy/deploy.go:729` | `metaBytes, _ := json.MarshalIndent(meta, "", "  ")` | metadata 序列化错误丢弃 |
| `internal/deploy/deploy.go:632-648` | `_ = os.Chown / os.Chmod`（账号目录/日志/日志文件） | 属 best-effort 权限收敛，失败未上报 |
| `internal/backup/transaction.go:359,364,474` | `_ = saveRestoreRecord(root, rec)` | 失败/恢复路径中恢复记录二次落盘错误丢弃；若记录写失败，Journal 状态可能丢失 |
| `internal/legacybridge/bridge.go:1057,1062` | `_ = os.Remove(tmpLink)` | 符号链接临时文件清理 best-effort |
| 全局 CLI 输出 | `_ = writeJSONNoExit(...)`（`internal/cli/*.go` 多处） | 向 stdout 写 JSON 的错误丢弃；属输出 best-effort，风险低 |

- **触发条件 / 用户影响**：多为失败恢复路径；最需要关注的是 `balance.go:232` 与 `backup/transaction.go` 恢复记录两处：回滚/记录写盘失败若被吞，操作者会看到“已还原/已记录”，实际状态可能未落盘。
- **修复建议**：区分“可安全丢弃的清理错误”与“影响状态正确性的写盘错误”；后者必须返回或至少进入 Warning/审计记录。
- **是否已实测**：静态核对；未实测这些失败分支。

### GO-B-08 ｜ P3 ｜ 部分子进程调用缺少 context/超时/WaitDelay 或输出脱敏

- **文件:行号**：
  - `internal/cli/xray.go:408-422`（`terminalQR`：`exec.Command("qrencode", ...)`，无 `ctx`、无超时、无 `WaitDelay`）；
  - `internal/rill/uninstall.go:337`（`RillML`：`exec.CommandContext(ctx, cli, args...)`，无显式超时/`WaitDelay`，`CombinedOutput` 未脱敏）；
  - `internal/cli/cert.go:525`（`runLegacyScript`：`CommandContext(ctx, "bash", args...)`，无 `WaitDelay`，输出未脱敏）。
- **对照正向基线**：`internal/host/exec.go:84-124` 的 `Run` 已具备超时、`WaitDelay`、固定 PATH、输出上限与脱敏；上述三处绕开了该包装器。
- **触发条件**：qrencode 缺失/挂起；RillML 子命令挂起；旧版 acme.sh 脚本挂起。
- **用户影响**：本地诊断/工具类调用，风险有限；但缺少超时意味着挂起的子进程可能拖住命令，且输出可能携带未脱敏信息。
- **修复建议**：统一走 `host.Run` 包装器（带超时与 `WaitDelay`）；必要时对输出套用 `host.RedactDiagnostic`。
- **是否已实测**：静态核对；子进程挂起行为未实测。

### GO-B-09 ｜ P3 ｜ 菜单读入被中断时存在 goroutine 泄漏

- **文件:行号**：`internal/cli/menu.go:605-620`（`menuReadLine`）。
- **代码证据**：

```go
read := make(chan scanResult, 1)
go func() {
    ok := scanner.Scan()
    read <- scanResult{text: scanner.Text(), ok: ok}
}()
select {
case result = <-read:
case <-ctx.Done():
    // 关闭输入文件后返回；scanner.Scan 的 goroutine 仍阻塞在 Scan()
    ...
}
```

- **触发条件**：菜单阻塞读入期间 `ctx` 取消（输入关闭/超时/中断）。
- **用户影响**：退出分支上该 goroutine 仍阻塞在 `scanner.Scan()`；进程级退出，单次泄漏影响很小，但长驻/重复进入菜单的场景下会累积。
- **修复建议**：中断分支关闭输入句柄并回收 goroutine，或改用可中断的读入原语；注释已说明该 goroutine 不会派发命令，可接受当前低风险，建议排期清理。
- **是否已实测**：静态核对；goroutine 累积未实测。

### GO-B-10 ｜ P2 ｜ 防火墙持久化失败仅降级为 Warning，重启后运行态规则可能回退

- **文件:行号**：`internal/netcfg/firewall.go:268-277`。
- **代码证据**：

```go
report.Persisted = true
for _, fam := range canonicalFamilies(...) {
    if err := persist(ctx, root, fam); err != nil {
        report.Persisted = false
        report.Warnings = append(report.Warnings, fmt.Sprintf("persist %s: %v", fam, err))
    }
}
return report, nil
```

- **触发条件**：运行态 iptables/ip6tables 规则已生效，但写入 `rules.v4/rules.v6`（持久化文件）失败（权限/只读 FS/路径问题）。
- **用户影响**：操作返回成功（仅 Warning）；规则在运行中生效，但重启后未持久化的规则丢失，出现“开机后端口又不通”的难以定位问题。
- **修复建议**：评估将“持久化失败”提升为非致命错误（明确告知操作者运行态规则将在重启后失效），或在报告中以独立 `Persisted=false` 状态前置展示，避免被普通 Warning 淹没。
- **是否已实测**：静态核对；重启后规则回退行为 **UNVERIFIED**（本机无 iptables/无 root）。

### GO-B-11 ｜ P3 ｜ 退化声明（DegradedJobs）与现有组件更新实现存在标签漂移；“旧 cron 保留”说法待复核

- **文件:行号**：`internal/schedule/schedule.go:89-91`（`DegradedJobs` 文案）；对照 `internal/schedule/schedule.go:594-631`（`autoUpdateJob` 已通过 `componentupdate` 执行 Xray/Nginx 原生更新）；cron 接管标记 `internal/schedule/schedule.go:581-583`。
- **代码证据**：

```go
// schedule.go:89-91
var DegradedJobs = []string{
    "auto-update: updates the Go binary through the Go release channel only when one is configured; legacy Xray/Nginx auto-update cron is retained until a Go equivalent exists (explicit degradation)",
}
```

- **触发条件 / 疑点**：
  - `componentupdate.ApplyWithLock` 已在 auto-update job 内对 `KindXray`/`KindNginx` 做签名校验、摘要校验、健康检查与回滚（`internal/componentupdate/manifest.go:76-121`、`update.go:159-179`）；
  - 但 `DegradedJobs` 文案仍称“Go 等价物尚未存在、旧 Xray/Nginx 自动更新 cron 被保留”。
- **用户影响**：文档/对外状态描述与代码实现不一致：可能让操作者误以为组件更新仍退化；也需要复核 cron 接管后是否确有旧更新行残留（标记清单只移除 `auto_update.sh/ssl_update.sh/geo_update.sh/xray_stats.sh/traffic_blocker.sh`）。
- **修复建议**：复核当前是否仍有被保留的旧 cron 行；按现状更新 `DegradedJobs` 文案（区分“未配置通道时退化”与“已配置通道时原生更新”）。
- **是否已实测**：**UNVERIFIED**——未在本机 crontab/脚本中核实“旧 cron 保留”是否仍成立；与历史 OPEN 项 O-10（证据 `evidence/review-issues.md`）关联。

### GO-B-12 ｜ P3 ｜ 菜单 UUID 生成在 `crypto/rand` 失败时返回空串；调用方已拒绝空值，但错误归类偏弱

- **文件:行号**：`internal/cli/menu.go:1335-1342`（`newMenuUUID`）；调用方 `internal/cli/menu.go:3722-3724`。
- **代码证据**：

```go
// newMenuUUID
if _, err := rand.Read(b[:]); err != nil {
    return ""
}
// 调用点
newUUID, ok := readDefault(ctx, scanner, opts, cfg, "menu.prompt.newUUID", newMenuUUID())
if !ok || newUUID == "" {
    return "", nil, false
}
```

- **触发条件**：`rand.Read` 失败（Linux 上极罕见）。
- **用户影响**：调用点已用 `newUUID == ""` 拒绝空 UUID，空值不会进入后续新增流程；残余问题是：rand 失败与用户取消在调用方都落入“取消/空”分支，操作者看不到“随机数生成失败”这一具体原因。
- **修复建议**：`newMenuUUID` 改为返回 `(string, error)`，rand 失败时向上报出明确错误，而不是回退空串再被当作取消处理。
- **是否已实测**：静态阅读；未实测。

### GO-B-13 ｜ P3 ｜ 测试依赖未纳入 vendor；离线环境 `go test` 可能依赖模块缓存

- **文件:行号**：`go.sum`（含 `testify v1.12.1`、`go-cmp v0.7.0`、`go-yaml v3.0.5`、`golang.org/x/sync v0.24.0`）；`vendor/` 未包含这些测试依赖。
- **证据**：`go.sum` 中上述测试-only 模块有记录，但 `vendor/modules.txt` 仅 9 个运行时模块；`vendor/github.com/`、`vendor/golang.org/x/`、`vendor/software.sslmate.com/` 下无 testify/cmp/yaml/sync 目录。
- **触发条件**：在无模块缓存、`GOPROXY=off -mod=vendor` 的环境执行 `go test ./internal/...`。
- **用户影响**：不影响产品二进制构建与运行；仅影响离线测试可复现性。本审计按要求未并发跑全量 `go test`。
- **修复建议**：若发布门禁要求离线可测，将测试依赖一并 vendor，或在 CI/文档中声明测试需要模块缓存。
- **是否已实测**：已静态核对 `go.mod`/`go.sum`/`vendor`；离线 `go test` 未执行。

### GO-B-14 ｜ P3 ｜ （归类项）状态文件布局复核：`status_config.json` 未被 Go 读取，备份集合仍包含

- **文件:行号**：`internal/host/paths.go:95`（`StatusConfig`）；`internal/backup/backup.go:93`（备份集合含 `status_config.json`）；未见 Go 代码读取/写入该文件（除备份纳入）。
- **触发条件 / 用户影响**：Bash 历史可能写 `status_config.json`；Go 侧以 `metadata.json`/`identity.json` 为状态源。若旧状态读者仍依赖该文件，可能出现状态视图差异。该项主要属迁移/对照范畴（Agent E/C），此处登记供交叉核对。
- **是否已实测**：**UNVERIFIED**（未比对 Bash 侧对 `status_config.json` 的读写）。

---

## 2. 残留外部命令依赖清单（任务 3 专项）

### 2.1 Go 代码内外部二进制调用点（非测试文件）

| 二进制/包装 | 调用点 | 是否必经路径 | 缺失时行为 |
|---|---|---|---|
| `systemctl` | `internal/service/service.go`、`internal/runtime/runtime.go`、`internal/container/runtime.go`、`internal/schedule/schedule.go`、`internal/backup/backup.go`、`internal/cli/backup.go` 等 | 服务生命周期必经 | 命令返回 `systemctl` 不可用/非零退出；状态报 `unavailable` |
| `xray`（校验/探针/版本） | `internal/runtime/runtime.go`、`internal/clientprobe/clientprobe.go`、`internal/deploy/reality_probe.go`、`internal/deploy/deploy.go`、`internal/cli/xray.go` | 安装/变更校验必经 | 校验器路径为空时 `change.Apply` 直接拒绝（`change.go:80-82`）；版本/探针失败报错 |
| `nginx`（`-t` 校验） | `internal/nginx/install.go`、`internal/deploy/deploy.go`、`internal/doctor/doctor.go`、`internal/cli/backup.go` | Nginx 前置模式必经 | `nginx -t` 拒绝/缺失时报错并回滚/告警 |
| `fail2ban-client` / `journalctl` | `internal/deploy/fail2ban.go` | 可选 fail2ban 模块 | 工具缺失返回 `ErrToolMissing`/提示先安装（`fail2ban.go:42`） |
| `iftop` | `internal/cli/traffic.go:27-61` | 可选诊断 | 缺失显式提示安装 iftop，非零退出 |
| `qrencode` | `internal/cli/xray.go:409-412` | 可选 `--qr` | 缺失返回明确错误（非静默降级） |
| `bash` | `internal/cli/rill.go:531,546`；`internal/cli/cert.go:516,525` | Rill 安装；旧版 acme.sh 回退（opt-in） | 见 GO-B-03 |
| `sh -c` | `internal/acme/acme.go:991` | 仅 `--reload-command` 传入时 | 见 GO-B-03 |
| DNS hook（任意可执行文件） | `internal/acme/dns.go:68-88` | DNS-01 exec provider（opt-in） | hook 不存在/不可执行返回明确错误 |

### 2.2 未发现的残留依赖

- Go 产品代码内 **未出现 `curl` / `wget` / `jq`**；所有网络访问走标准库 `net/http`（`internal/xrayartifact`、`internal/release`、`internal/componentupdate`、`internal/cli/rill.go`、`internal/cli/cert.go`、`internal/speedtest` 等），且均设置 `http.Client.Timeout` 与 `io.LimitReader` 体量上限。
- 未发现 Go 代码直接解析 crontab 文件做业务判断；cron 接管为读取/裁剪 `/var/spool/cron/...` 文本行（`internal/schedule/schedule.go:519` 起）。

---

## 3. 状态一致性与业务层共用（任务 4 专项）

### 3.1 菜单与 CLI 共用同一业务核心（已验证，正向）

- 菜单分发 `dispatchMenuCommand` 直接复用 CLI 的 `dispatch`：`internal/cli/menu.go:1367-1371`：

```go
func dispatchMenuCommand(ctx context.Context, opts Options, cfg config, cmd string, args []string) {
    if code := dispatch(ctx, opts, cfg, cmd, args); code != 0 {
        fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "menu.command.failed"), code)
    }
}
```

- CLI 分发入口：`internal/cli/cli.go:248`（`dispatch`）。未发现菜单侧另起一套业务逻辑的平行实现。

### 3.2 状态文件与一致性观察

| 状态事实 | 写入/读取位置 | 观察 |
|---|---|---|
| 运行时配置 | `etc/idleleo/conf/xray/config.json`（`internal/host/paths.go:94`） | 变更事务以快照 SHA 做基线与漂移校验（`internal/change/change.go:111-178`） |
| 管理器元数据 | `etc/idleleo/v1/metadata.json`（`internal/host/paths.go:92`） | 含 `runtimeSha256`、安装快照、OwnedResources；变更前后刷新指纹 |
| 身份/Reality 绑定 | `etc/idleleo/v1/identity.json`（`internal/store/identity.go:17`） | 与 metadata 双写镜像，见 GO-B-01 分叉风险 |
| 调度状态 | `etc/idleleo/schedule`（备份纳入）；schedule 自身状态文件 | 未见第二份并行调度状态源 |
| 恢复 Journal | `run/lock` 同目录 `phase01.json`（`internal/host/paths.go:117`） | 变更/恢复事务共用 |
| 防火墙状态 | `etc/iptables/rules.v4/v6` + 内部状态文件（`internal/netcfg/firewall.go:25-26`） | 持久化失败 Warning，见 GO-B-10 |
| 旧版安装配置 | `etc/idleleo/conf/install_config.json`（`internal/host/paths.go:93`） | Go 侧作为遗留镜像读取/比对；`status_config.json` 见 GO-B-14 |

### 3.3 并发与锁（已验证，正向）

- 更新锁：`internal/host/lock.go:21-41`，`syscall.Flock` 排他非阻塞；`ErrLocked` 向上返回冲突错误，未发现锁内写路径绕过锁。
- 变更事务：`internal/change/change.go:87-99` 取锁、`defer lock.Release()`；先收敛上一笔未完成事务再读基线（`change.go:104-109`）。
- 临时文件：各包 `MkdirTemp` 均配对 `defer RemoveAll`（已抽查 `internal/cli/rill.go:383,388`、`internal/clientprobe/clientprobe.go:315-328`、`internal/componentupdate/preflight.go:249-280`、`internal/deploy/deploy.go:930,934`、`internal/deploy/fail2ban.go:928,932`、`internal/nginx/install.go:288,292`、`internal/hotuser/hotuser.go:312,316`、`internal/deploy/reality_probe.go:281-290`）。
- goroutine：菜单跟随日志/独立读入各有通道回收；唯一登记的泄漏见 GO-B-09。

---

## 4. 已验证的正向控制（静态检查下未发现问题）

1. **变更事务性**：`internal/change/change.go:76-228`——基线快照 → 候选暂存 → `xray -test` 校验 → 外部漂移复查 → 原子 rename → 服务应用 → Finalize；服务/Finalize 失败均回滚并记录 Journal。
2. **自更新签名与健康校验**：`internal/release/release.go:531-663`——清单 ed25519 验签（`signature.go:77-114`，fail-closed）、尺寸 + SHA256、ELF 架构核对、健康检查（`--version` 输出双匹配）、失败回滚旧二进制；状态写入失败也回滚。
3. **组件更新同源校验**：`internal/componentupdate/manifest.go:76-121`——复用 `release.VerifyManifest`，再核尺寸/摘要；`update.go:159-179` 健康检查失败回滚。
4. **备份完整性校验**：`internal/backup/backup.go:438-511`（`Verify`）——重算逐项哈希、路径逃逸/符号链接/重复条目/体量限制；创建后自检（`backup.go:364`）与恢复前校验（`backup.go:617`，`Restore` 入口）均调用。
5. **外部命令包装器硬化**：`internal/host/exec.go`——无 shell、固定 PATH、`context` 超时、`WaitDelay`、输出 64KiB 上限、密钥/UUID/链接脱敏。
6. **随机数来源**：UUID/shortID/Reality 密钥/自签证书序列均使用 `crypto/rand`（`internal/xraycfg/xraycfg.go:1552,1588`、`internal/deploy/guard.go:1089-1119`）；产品代码未使用 `math/rand`（grep 无命中）。
7. **密钥/文件权限**：ACME 私钥 0600、证书目录 0700/0750；备份/恢复记录 0600；签发前校验证书-私钥配对（`internal/acme/acme.go:184-186`）。
8. **回滚可追溯**：安装/变更/恢复失败均写 Journal 并区分 `RolledBack` / `RecoveryRequired`；恢复入口 `idleleo ... recover` 收敛中断事务。

---

## 5. 依赖一致性静态核对（任务 7 专项）

### 5.1 `go.mod` ↔ `vendor/modules.txt` ↔ `go.sum`

| 模块 | go.mod | vendor/modules.txt | go.sum | 核对 |
|---|---|---|---|---|
| github.com/go-acme/lego/v5 | v5.6.0 | v5.6.0 | 有 h1 + go.mod | 一致 |
| github.com/miekg/dns | v1.1.73 | v1.1.73 | 有 | 一致 |
| golang.org/x/sys | v0.49.0 | v0.49.0 | 有 | 一致 |
| github.com/cenkalti/backoff/v5 | v5.0.3（indirect） | v5.0.3 | 有 | 一致 |
| github.com/go-jose/go-jose/v4 | v4.1.6（indirect） | v4.1.6 | 有 | 一致 |
| golang.org/x/crypto | v0.58.0（indirect） | v0.58.0 | 有 | 一致 |
| golang.org/x/net | v0.62.0（indirect） | v0.62.0 | 有 | 一致 |
| golang.org/x/text | v0.43.0（indirect） | v0.43.0 | 有 | 一致 |
| software.sslmate.com/src/go-pkcs12 | v0.7.4（indirect） | v0.7.4 | 一致 | 一致 |

- 非测试第三方 import 仅：`go-acme/lego`、`miekg/dns`、`golang.org/x/sys`（`unix`/`windows` 两个子包）；与上表吻合。
- `go 1.27.4`，未声明 `toolchain` 指令；`GOTOOLCHAIN=auto`。
- 测试-only 依赖（testify/go-cmp/go-yaml/x/sync）在 `go.sum` 有记录但未 vendor，见 GO-B-13。
- 离线 `go build` / `go vet` 均通过（0.2 节），未发现 vendor 缺包或版本错配。

### 5.2 未做的核对（环境限制）

- 未比对各依赖版本对应的公开 CVE 公告（无联网检索条件）；该项需安全审计另列。
- 未执行 `go mod verify`（模块缓存不可用）；vendor 一致性以离线构建/vet 通过作为代理证据。

---

## 6. 未实测 / UNVERIFIED 清单

1. 所有服务重启、重载、端口监听、真实通信行为：本机无 root/systemd/nginx/xray，**未实测**。
2. GO-B-01 状态分叉、GO-B-02 回滚后进程配置、GO-B-10 重启后规则回退、GO-B-11 旧 cron 残留：均需隔离 root/容器环境复核。
3. GO-B-03 各外部工具/二进制缺失时的真实报错文案与失败面。
4. 故障注入钩子（GO-B-04）注入后的崩溃恢复路径，未在本机触发。
5. 备份/恢复在真实大目录、跨文件系统、权限下限场景下的行为（Agent E 主责）。
6. 测试真实性（断言是否可在产品出错时失败、是否存在 mock 过度）属 Agent H 范围，本报告未评估。

## 7. 附：本审计未改动产品代码

- 仅写入本报告：`docs/release/pre-release-audit/evidence/round-20261222/audit-go-quality.md`。
- 未修改 `cmd/`、`internal/` 及其他任何文件；未运行全量 `go test`；未安装/卸载任何系统组件。
