# Round158：沙箱余项收口（用户信号 / 非交互 / 五类命令六语 / D2 对照与影响分析）

- 日期：2026-12-18
- 分支：`work/go-hardening-parity-20261119`
- HEAD：`0fbd8e4ddab02b98ddc998c89b208a39d412c016`（父 `688946093`）
- 产品代码：**未修改**；本轮只新增证据装置、证据、D2 对照文档与收口文档
- 总体状态：**NO_GO / OPEN；RELEASE_AUTHORIZED=NO**

## 0. 本轮结论

| 项 | 结果 | 证据 |
|---|---|---|
| add-user / delete-user 各阶段信号矩阵（zh/en × SIGINT/Ctrl-C/EOF/`0`） | **PASS 40/40**，全部 `changedPaths=[]` | [p1a-user-signal-matrix.json](evidence/round158-20261218/p1a-user-signal-matrix.json) |
| 非交互矩阵（`/dev/null`、pipe、redirect、`--json`、open-stdin） | **PASS 36/36**（六语 × 六形态） | [p2-noninteractive-matrix.json](evidence/round158-20261218/p2-noninteractive-matrix.json) |
| doctor / service / update / stats / logs 六语人类输出 | **PASS 36/36**；其中 `service`/`update` 记录为**未本地化的稳定常量/机器契约** | [p3-human-output-six-language.json](evidence/round158-20261218/p3-human-output-six-language.json) |
| D2 七类对照分类表 + Git impact map | **已交付**；D2 整体仍 **OPEN** | [d2-task-parity-round158-20261218.md](d2-task-parity-round158-20261218.md) |

合计新增 **112 例**真实执行（40 PTY + 72 非 PTY），0 FAIL、0 SKIP。所有断言来自实际输出与前/后 root 快照，不使用 typed fixture 或示例。

## 1. 环境与二进制

| 项 | 值 |
|---|---|
| OS / arch | Linux 6.18.5 / x86_64，非 root uid 1000 |
| Go | go1.27.4 linux/amd64 |
| Python | 3.13.5 |
| 被测二进制 | `idleleo` SHA-256 `00795aa6c39869a7b33c29f0da7be50f7284dfc20e05e6035213bc1dccb1d379` |
| Xray-core | v26.11.9，SHA-256 `e87bce58…f6a66d`；发布 zip 的 SHA-256 `b651f7e1…5f82` 与官方 `.dgst` 一致 |
| 终端 | P1-A：`os.forkpty()` + `TIOCSWINSZ` 24×80，`TERM=xterm-256color`，未设 `NO_COLOR`；P2/P3：无 TTY |
| 隔离 | `unshare -rm`，tmpfs 覆盖 `/var/log` |
| 夹具 | 产品自身 `xray install --container --no-service`（mode=none transport=ws port=443），再用产品 `xray user add` 事务新增非 primary 用户 `r158-user2` |
| 服务 | 未调用 systemd；`systemctl_emu` 虽复制到 harness 但本组只读用例未触发，不得据此声称服务 PASS |

产品代码与 Round149 证据源 `8c36c7794` **逐字节一致**（`git diff --stat 8c36c7794..HEAD -- internal cmd` 为空）；`688946093..HEAD` 只有文档与一个 `.attachments/` 上传压缩包（不提交）。因此 Round157b 的端口/恢复/更新预检证据可直接沿用，而 Round147 的 360 显示组合因 `df8db2579..HEAD` 改了 `menu.go`/`catalog.json` 不可整体复用。

## 2. P1-A 用户流程信号矩阵（40/40 PASS）

菜单路径与"信号前的可见本地化 marker"：

| 阶段 | 路径 | marker |
|---|---|---|
| 添加：输入页 | `2` → `a` | `menu.addUser.prompt` + `menu.addUser.uuidAutoWithAdvanced` |
| 添加：确认页 | `2` → `a` → 名称 | `menu.confirm.addUser` + `menu.confirm.heading` |
| 添加：高级 UUID 页 | `2` → `a` → 名称 → `a` | `menu.prompt.newUUID` + `menu.addUser.uuidPrompt` |
| 删除：对象选择页 | `2`（未选对象） | `menu.users.chooseObject` + `menu.users.promptShort` |
| 删除：确认页 | `2` → `2`（非 primary） → `r` | `menu.userChange.confirmRemove` + `menu.userChange.removeApply` |

每例断言：rc 精确（SIGINT/Ctrl-C = 130；EOF 与 `0` = 0，且无终止信号）、marker 在注入前已上屏、无 `committed` 行与 `COMMITTED` token、root 逐文件快照完全一致。40/40 `changedPaths=[]`。

实测形态记录（非缺陷）：

- 输入/确认页 `0` 打印本地化 `menu.cancelled`；用户列表页 `0` 是"返回"，不打印取消帧。
- 高级 UUID 页 `0` 回到确认页（保留已暂存值），仍不 dispatch；harness 继续用 `0` 逐级退出，rc 0。
- Ctrl-D 后 scanner 持续 EOF，菜单自行收口退出 rc 0，无写入。

## 3. P2 非交互契约（36/36 PASS）

| 形态 | rc | 断言 |
|---|---|---|
| `stdin=/dev/null`、无子命令 | 2 | stderr 本地化 `no_tty`；stdout 用法；无菜单 prompt；无 ANSI |
| pipe 输入 `2\na\n…\n1\n` | 2 | 同上，且管道字节未被当成菜单指令 |
| stdin 为普通文件、stdout 为管道 | 2 | 同上 |
| `doctor --json` + `/dev/null` | 0 | stdout 是单个可解析 JSON，stderr 空，无菜单/散文 |
| `doctor --json` + 空但**保持打开**的 stdin | 0 | 远早于 60 s 超时退出：`--json` 不等待输入 |
| `stats --json` | 3 | stdout 为空，stderr 本地化 `cli.stats.nolisten` |

## 4. P3 五类命令六语人类输出（36/36 PASS）

| 命令 | 输出类别 | 结论 | 边界 |
|---|---|---|---|
| `doctor` | 本地化 | 六语各自的 `cli.doctor.check.*` 行；rc 0 | 沙箱根：service/nginx/证书检查 SKIPPED，不查宿主 systemd |
| `service status` | 稳定常量 | 六语相同英文常量 `service commands operate on the real system only (--root must be /)`；rc 2 | **未本地化**；真实服务控制 NOT_RUN |
| `update status` | 机器契约 | 六语相同 `configured/channel/installPath/current/sha256/appliedAt`；rc 0 | **未本地化**（有意）；通道未配置 |
| `stats` | 本地化 | `cli.stats.nolisten` 六语正确；rc 3 | 未配置 `stats/api.listen`，无真实计数 |
| `logs show --kind access` | 原始透传 | 夹具日志行六语一致；rc 0 | 夹具日志，非真实节点日志 |
| `logs show`（无日志文件） | 本地化 | 本地化 `operation_failed:` 前缀；rc 1 | 仅文件级失败 |

每例另断言：有界退出、rc 精确、默认输出无 ANSI、无未渲染 `menu.*` 键。

## 5. D2 与 Git impact map

见 [d2-task-parity-round158-20261218.md](d2-task-parity-round158-20261218.md)：七类任务均有分类（`HISTORICAL_BASH_PARITY` / `CURRENT_DUAL_ENTRY` / `GO_INDEPENDENT` / `GO_ONLY` / `BASH_DELEGATES_GO`）、冻结 Bash v3.3.6 blob 行号引用、当前 SHA 状态与证据路径；impact map 用 `git diff` 证明哪些旧证据可复用、哪些必须重拍或标 `NOT_RERUN`。

## 6. 明确未完成 / 阻断

| 项 | 状态 | 原因 |
|---|---|---|
| 真实 systemd 服务启停、`service` 本地化 | **NOT_RUN / OPEN** | 沙箱无 root/PID1；产品按设计拒绝沙箱根 |
| `update` 人类输出本地化 | **OPEN（本次记录）** | 现为 `key=value` 机器契约，本轮未改产品 |
| `stats` 真实流量数据 | **NOT_RUN** | `stats/api.listen` 未配置，无客户端数据面 |
| 端口变更完整客户端成功页 | **NOT_RUN** | Reality probe 需直连 `example.com:80/443`，本沙箱仅 HTTP 代理出网 |
| 可信正向签名更新 apply | **BLOCKED** | 生产 Ed25519 私钥不可得 |
| 迁移/secondary、公共 ACME、BBR、中断恢复 | **NOT_RUN / BLOCKED** | 环境不具备；沿用既有阻断记录 |
| Round147 360 显示组合 | **NOT_RERUN** | 影响分析见 D2 文档 §1 |
| Windows/手机/物理终端、原生 RTL、owner 视觉签收 | **NOT_TESTED** | 无设备；不由 CI 替代 |

## 7. 门禁与提交边界

- 本轮只新增 `evidence/round158-20261218/`、本报告、D2 对照文档，并在 `report.md`、`tasks.md`、`visual-review.md`、`agent-handoffs.md` 追加 Round158 段落；未改产品代码、测试、CI 或门禁。
- 源码中的 ESC 一律由 `chr(27)` 构造；PTY 原始日志保持 `.raw.log` 后缀（颜色门禁既有的 terminal-evidence 分类）。
- 未合并 main、未打 tag、未发布、未接触生产 VPS；未重签 OPS-14/27，未改 34 OPS 分母。

## 8. CI（真实，提交 `4fb5c6b8`）

| workflow | 运行 ID | 结论 |
|---|---|---|
| Test Install | 50244628469 | **success**；23 success / 1 skipped / 0 failure；`release-gate PASS` |
| Privacy Guard（push） | 50244601931 | success |
| Privacy Guard（PR） | 50244628934 | success |
| Go CLI catalog | 50244628429 | success |
| Go parity stage gate | 50244628346 | success |
| Go real-root change acceptance (container) | 50244628359 | success |
| Go preview qualification | 50244628382 | success |
| Go production parity release qualification | 50244628472 | success |

`security-regression` 原文：`PASS: no production output path carries a literal ANSI escape (found 0)`、`PASS: no README/doc example carries a literal ANSI escape (found 0)`、`Result: 101 passed, 0 failed`。本机同一门禁为 `101 passed, 0 failed`。

以上为 `4fb5c6b8` 的真实结果；本文档回填提交产生新 HEAD 后，其 CI 以远端实际 check runs 为准，不沿用本节。

