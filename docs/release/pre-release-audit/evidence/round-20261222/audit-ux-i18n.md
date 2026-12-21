# Agent G — 终端 UX 与国际化（i18n）审计报告

- 审计轮次：round-20261222
- 仓库：`/home/user/Doubao/chats/38461418136978434/Xray_bash_onekey`
- 基线提交：`a9e8564672281daeae9c7b4467f25023c836e59c`
- 审计角色：独立审计员 G（终端 UX / 国际化）
- 审计时间：2026-12-22（Asia/Shanghai）
- 被测二进制：`/tmp/idleleo-audit-g`，SHA-256 `684e8367c28f9fab4a8759d965c8e1ffb1d8a766dc8509f51f0ebedc331f4251`，22,743,619 字节
- 工具链：`go1.27.4 linux/amd64`；环境 2 vCPU / 4GB，无 root、无 Docker/systemd/nginx/xray/qrencode

> 说明：本报告所有结论均来自实际构建、PTY 运行、非 TTY 运行与 catalog 静态比对；未实测到的项一律标注 `UNVERIFIED`。探针脚本与原始转录/JSON 证据见同目录 `audit-ux-*` 与 `pty/`。未修改产品代码或其他审计文档。

---

## 1. 审计范围与方法

### 1.1 实际执行的构建与测试命令

```bash
GOFLAGS="-buildvcs=false -mod=vendor" GOPROXY=off GOTOOLCHAIN=auto \
  go build -o /tmp/idleleo-audit-g ./cmd/idleleo          # 构建成功，vet 干净
GOFLAGS="-buildvcs=false -mod=vendor" GOPROXY=off GOTOOLCHAIN=auto \
  go vet ./cmd/idleleo ./internal/cli ./internal/i18n     # 无输出，退出 0
GOFLAGS="-buildvcs=false -mod=vendor" GOPROXY=off GOTOOLCHAIN=auto \
  go test -count=1 ./internal/i18n/...                    # PASS
GOFLAGS="-buildvcs=false -mod=vendor" GOPROXY=off GOTOOLCHAIN=auto \
  go test ./internal/cli/ -run 'TestMenu|TestAuditLocale|TestUserMessage|TestUsage|TestLanguage|TestHelp' -count=1  # ok 1.345s
python3 -m unittest discover -s i18n/tests                 # 57 个 i18n Python 测试全部通过
```

### 1.2 动态 PTY 矩阵（真实伪终端，Python `pty` + `TIOCSWINSZ`）

- 主菜单 / 首启菜单：40×24、60×24、80×24、100×30、120×40、160×50（默认 zh）；en/fr/fa/ru/ko 各 100×30。
- 帮助：六种语言 80×24；zh 另测 40×24、120×40；子命令帮助（`xray --help`、`stats --help`、`backup --help`、`xray cert --help`、`xray logs clean --help`、`update --help`、`rill --help`）在 40/60/80 列下复测。
- 降级环境：`TERM=dumb`、`NO_COLOR=1`、`IDLELEO_ASCII=1`、非 TTY（管道 + `stdin=DEVNULL`）、未知 `--lang`。
- 错误路径：未知命令、未知 flag、非 root `show`、`xray install --mode xtls-removed`、沙箱 `status`、`fail2ban status`、`service status`、`doctor`、`metadata import`、`speedtest`、`update status`、`stats`、`xray traffic`。
- 隔离 HOME：`HOME=/tmp/idleleo-audit-home`、`XDG_CONFIG_HOME`/`XDG_STATE_HOME` 同目录，避免读取宿主配置；`--root` 指向该临时目录。

### 1.3 静态 i18n 比对

解析 `internal/i18n/catalog.json`（1683 条消息，源语言 en，语言 `zh/en/fr/fa/ru/ko`），独立复刻 Go `ValidateFormat` 的 `%` 占位符契约，检查：缺失/空译文、fmt 不匹配、双向控制字符、未替换 key、CLI flag/URL 保留、疑似未翻译散文、技术名词误译、RTL 标记。

---

## 2. 结论摘要

| 级别 | 数量 | 概要 |
|------|------|------|
| P0（阻断） | 0 | 无阻断性问题 |
| P1（关键交互破损） | 1 组 | fa/ru/ko 安装路径与确认对话框共 65 条散文仍为英文 |
| P2（主要 UX/i18n 缺口） | 3 项 | 子命令帮助窄终端溢出；权限/服务错误英文透传；诊断命令硬编码英文散文 |
| P3（轻微打磨） | 6 项 | 未知 flag 英文、个别标签残留、测试引用缺失 key、无效选项文案、退出换行时序、标识符截断 |

**通过项（正向验证）**：构建与 vet 干净；6 语言 1683 条消息无缺失/空译文；fmt 占位符契约六语言一致；无 bidi 控制符；CLI flag/URL/环境变量在译文中保留；主菜单在 40–160 列下无溢出；非 TTY、dumb、NO_COLOR、ASCII 降级行为符合设计；结构化拒绝消息（XTLS 移除）包含失败步骤、原因、影响（是否回滚）与下一步。

---

## 3. 动态终端 UX 发现

### F1〔P2〕子命令帮助不做软换行，40/60/80 列均出现横向溢出

**证据**：`audit-ux-pty-results.json`、`audit-ux-pty-help-narrow.json`、`pty/help-*.raw.txt`。

- 根因：`printCommandHelp` 把 catalog 帮助文本与子命令/flag 清单**直接 Fprint 到 Out**，未走主帮助使用的 `writeWrapped` 软换行：
  - `internal/cli/cli.go:170` — `fmt.Fprint(opts.Out, i18n.T(lang, key))`（`stats`/`update`/`rill`/`xray cert`/`xray logs clean`）
  - `internal/cli/cli.go:196` — 子命令清单 `strings.Join(children, " ")` 直出
  - `internal/cli/cli.go:211` — flag 清单 `strings.Join(flags, " ")` 直出
- 实测溢出（可见宽度 > 终端列数，含 CJK 宽字宽 2）：

| 用例 | 列数 | 溢出行宽（字符） |
|------|------|------------------|
| help-stats-zh | 40 | 80, 74, 60, 84, 48, 53 |
| help-cert-zh | 40 | 66, 70, 78, 77, 111, 173, 91 |
| help-xray-zh | 40 | 41, 126 |
| help-stats-zh | 60 | 80, 74, 84 |
| help-cert-zh | 60 | 66, 70, 78, 77, 111, 173, 91 |
| help-xray-zh | 60 | 126 |
| help-stats-zh | 80 | 84 |
| help-cert-zh | 80 | 111, 173, 91 |
| help-xray-zh | 80 | 126 |
| help-cert-en | 80 | 82, 135, 175, 112 |
| help-cert-fr | 80 | 83, 85, 155, 184, 138 |
| help-cert-fa | 80 | 135, 216, 126 |
| help-cert-ru | 80 | 159, 197, 119 |
| help-cert-ko | 80 | 82, 136, 187, 108 |

- 影响：窄终端下长帮助行被终端自动折行，缩进对齐被破坏；DNS-01/TSIG 一长串 flag 连在同一行，复制与对照阅读困难。顶层 `--help`（`cli.go:603-616` 经 `writeWrapped`）无此问题，可作为修复参照。
- 附注：`writeWrapped` 在切分超长 Latin 词时按字符断开（`internal/cli/menu.go:4209-4219`），可能把 `metadata`/`route-stage` 这类标识符从中截断（见 `pty/help-zh-40x24.raw.txt` 中 `metad/ata`、`rou/te-stage`）；建议超长 token 优先整词保留或在 `-`/`_` 处断行。

### F2〔P2〕权限拒绝与服务错误把内部英文原因直接透传给用户

- **证据 A**：`pty/err-show-nonroot.raw.txt`、`audit-ux-nontty-results.json`（`nontty-show-nonroot`，rc=6）。
  - 输出：`权限不足：root required`
  - 根因：`internal/cli/cli.go:299` 构造 `store.Error{Kind: store.KindPermission, Msg: "root required"}`；`fail()` 用 catalog `permission` 模板把英文 `Msg` 经 `%s` 嵌入本地化句子。模板已本地化，**原因从句仍是英文**。
- **证据 B**：`audit-ux-error-paths.txt`（`service status`，rc=2）。
  - 输出：`service commands operate on the real system only (--root must be /)`
  - 根因：`internal/cli/service.go:38` `fmt.Fprint(opts.Err, err.Error()+"\n")`，内部错误 `internal/service/service.go:24` `ErrRealRootOnly = errors.New(...)` 为英文，未走 i18n 映射。
- 影响：非英文用户看到“本地化标题 + 英文原因”的混合提示，无法从错误信息判断下一步。

### F3〔P2〕诊断命令存在硬编码英文散文（未走 catalog）

| 位置 | 实测输出（rc） | 说明 |
|------|----------------|------|
| `internal/cli/fail2ban.go:40` | `hint=install fail2ban first: apt-get install -y fail2ban`（rc=0） | 缺包提示英文；`installed=false/true` 为机器行，可保留英文 |
| `internal/cli/traffic.go:29` | `iftop is not installed; install it first (Debian/Ubuntu: apt-get install -y iftop) then re-run \`idleleo xray traffic\``（rc=2） | 缺包提示英文，见 `audit-ux-error-paths.txt` |
| `internal/cli/service.go:38` | 见 F2-B | 服务错误透传 |

- `internal/cli/update.go:155` 的 `no Go release channel configured; run ...` **注释明确说明该英文 token 被 Go-parity 测试套件固定、改动会破坏 stderr 契约**，属刻意保留，不计为缺陷；建议在 catalog 侧为该契约增加标注，避免后续误译。

### F4〔P3〕未知 flag / 未知命令的提示为英文或流向 stdout

- `internal/cli/flags.go:273`：`fmt.Fprintf(opts.Err, "unknown flag: %s\n", bad)`。实测 `status --root <home>`（root 置于命令之后）输出 `unknown flag: --root`（rc=2）。全局 `--root` 仅接受命令前位置（帮助行 `idleleo [--root PATH] <command>`），但报错文案未本地化，也未提示正确位置。
- 未知命令 `definitely-not-a-command`：退出码 2，完整帮助打到 **stdout**（`audit-ux-nontty-results.json`，`nontty-unknown` out=984/err=0）。脚本化判断时错误正文不在 stderr，建议错误摘要走 stderr。
- 附注：`--lang xx` 不报错，静默回退英文帮助（rc=2），与 `usage_i18n.go` 的回退设计一致；可考虑在 stderr 提示“语言回退到 en”。

### F5〔P3〕无效菜单选项的文案不够准确

- `pty/menu-zh-invalid-input.raw.txt`：首启（未安装）状态下输入 `999`，提示 `不适用` 后重绘菜单。
- 根因：`internal/cli/menu.go:310-313` 未安装态把非法选择归入 `menu.notApplicable`；而 catalog 另有 `menu.invalid`（`无效选项：请重新输入`）。对“输入了无法识别的选项”这一场景，`不适用` 语义偏弱，建议非法选项统一走 `invalid`。

### F6〔通过〕宽度钳制、主菜单排版与降级环境行为符合设计

- **宽度钳制**：`internal/cli/menu_terminal.go:35-37`、`:211-214` 把列数钳制在 20–120。实测 160×50 与 120×40 转录逐行一致（`pty/menu-zh-160x50.raw.txt` vs `pty/menu-zh-120x40.raw.txt`），160 被正确当作 120。
- **主菜单无溢出**：6 种宽度、6 种语言首启菜单 `line_width_overflow = 0`（`audit-ux-pty-results.json`）。40 列下页脚与分隔符自动收缩，未截断选项键。
- **非 TTY**：无参数进入非 TTY 时，stdout 输出帮助、stderr 输出 `未检测到 TTY：不进入交互菜单`，rc=2（`cli.go:117-129`）。
- **`TERM=dumb`**：无颜色 SGR、无清屏序列（`ansi=0`，`pty/menu-zh-term-dumb-80x24.raw.txt`）。
- **`NO_COLOR=1`**：去除颜色 SGR，保留 `\x1b[2J\x1b[H` 清屏序列（`ansi=2`，仅清屏控制码，`pty/menu-zh-no-color-80x24.raw.txt`）；与 `menu_terminal.go:120-126` 的能力探测一致。
- **`IDLELEO_ASCII=1`**：菜单刻意切换为英文 ASCII 文案以避免 CJK/符号被 `?` 替代（设计见 `internal/cli/menu.go:3996-4003`；`ascii()` 替换 `>0x7e` 字符为 `?`，`menu.go:666-675`）。实测 `pty/menu-zh-ascii-80x24.raw.txt` 为英文界面。
- **帮助/版本无颜色**：非 TTY 与 PTY 帮助输出 `ansi=0`；`--version` 六语言均正常输出。

### F7〔P3〕退出时末尾换行 / PTY 回显时序观察

- 部分 PTY 转录末尾缺少换行（`missing_trailing_newline`，如 `menu-zh-80x24`、`menu-zh-term-dumb`、fa/ru/ko 菜单）。提示行本身不带尾换行，退出后由 shell 提示符接续；疑似探针在输入回显换行到达前已排空。**真机复核前不判为产品缺陷**，建议在菜单退出路径补一次 `\n` 以保证裸终端下提示行不与提示符粘连。

---

## 4. i18n 静态审计发现

### 4.1 覆盖与格式契约（通过）

- 消息总数 **1683**；语言 `zh/en/fr/fa/ru/ko`；每语言条目数 1683，**缺失/空译文 0**（`audit-ux-i18n-catalog.json`，`perLang.*.empty = 0`）。
- `%` 占位符数量与位置参数契约六语言一致，**格式不匹配 0**；无 `%!` 输出（与 `catalog_test.go:50-73` 一致）。
- **双向控制字符 0**（U+202A–202E、U+2066–2069、U+200E/200F）；`internal/i18n/catalog.go` 的 `validateFormat` 在加载时拒绝。
- 源文不存在“译文回退成 raw key”的条目；Go 字面量引用的 key 除动态前缀外均存在于 catalog（见 4.3）。
- `i18n/go/catalog_keys.json`（1683 key）与 `internal/i18n/catalog.json` 键集合完全相等。
- CLI flag（`--domain`、`--webroot`、`--eab-kid`、`--dns-tsig-*` 等）、URL、环境变量名（`IDLELEO_ACME_EAB_KID/HMAC`）在各译文中保留；DNS/TSIG/EAB/CLI 参数未被翻译破坏。描述性占位符（`DIR`/`DOMAIN`/`FILE`/`KID` 等）允许按语义本地化，未误判为缺陷。

### 4.2〔P1〕fa/ru/ko 安装路径与确认对话框仍为英文（65 条散文）

**证据**：`audit-ux-i18n-untranslated.json`、`audit-ux-i18n-untranslated-classified.json`（`prose_untranslated`）。

分类规则：译文与英文源文逐字相同、且不含目标文字脚本（西里尔/谚文/波斯阿拉伯）；已剔除专有名词、格式占位符、枚举标签（`Nginx`/`Xray`/`UUID`/`Geosite`/`%s · %s`/`Reality + ws/gRPC/xHTTP` 等，共 62 条归 `noun_or_format`）。

| 语言 | 未译散文条数 |
|------|--------------|
| fa | 21 |
| ru | 22 |
| ko | 22 |
| zh | 1（`menu.doctor.probe.urlPrompt` 仅保留标签 `Origin URL`，P3） |

**关键路径条目（fa/ru/ko 共同缺失）**：

| key | 英文源文 | 对照 zh |
|-----|----------|---------|
| `menu.install.certPathPrompt` | Certificate file path | 证书文件路径 |
| `menu.install.keyPathPrompt` | Private key file path | 私钥文件路径 |
| `menu.install.listenPrompt` | Listen address (default 127.0.0.1) | 监听地址（默认 127.0.0.1） |
| `menu.install.invalidCertPath` | Enter an absolute path | 请输入绝对路径 |
| `menu.install.invalidListen` | Enter a valid IP address | 请输入有效 IP 地址 |
| `menu.install.only.warning` | ONLY mode has no transport encryption; continue only for trusted backends. | ONLY 模式没有传输层加密，仅适用于可信后端；是否继续？ |
| `menu.install.type.realitySub` | 5 deployment schemes | 5 种部署方案 |
| `menu.rill.action.done` | Rill action completed. | Rill 操作已完成。 |
| `menu.rill.action.failed` | Rill action failed; see details below. | （zh 已译） |
| `menu.rill.action.upgrade` | Upgrade Rill AI engine | （zh 已译） |
| `menu.rill.confirm.install` | Install or repair the Rill AI engine from the pinned bundle? | （zh 已译） |
| `menu.rill.confirm.uninstall` | Uninstall the Rill engine? The host config is frozen to observe-only first. | （zh 已译） |
| `menu.rillml.confirm.install` | Install RillML now? | 立即安装 RillML？ |
| `menu.rillml.confirm.reinstall` | Reinstall RillML now? | （zh 已译） |
| `menu.rillml.confirm.rollback` | Rollback RillML to the previous version now? | （zh 已译） |
| `menu.rillml.confirm.upgrade` | Upgrade RillML now? | （zh 已译） |
| `menu.rillml.unavailable` | RillML status is unavailable (agent not installed or not responding). | （zh 已译） |
| `menu.stats.actionDone` | Traffic statistics action completed: %s | （zh 已译） |
| `menu.stats.confirmDisable` | Disable traffic statistics and remove api/stats/policy from the runtime config? | （zh 已译） |
| `menu.stats.confirmEnable` | Enable the Xray stats API on 127.0.0.1:10085? Xray will validate the config and restart. | 启用 Xray 流量统计 API（127.0.0.1:10085）？Xray 将校验配置并重启。 |
| `menu.stats.confirmReset` | Reset all Xray traffic counters now? | （zh 已译） |

另有语言特定残留：
- ru：`menu.install.artifact.source` — `Runtime: %s %s sha256=%s`（zh/fa/ko 已译，ru 保留英文 `Runtime`）。
- ko：`menu.doctor.probe.urlPrompt` — `Origin URL(http://...)`（fa/ru 已译）。
- ru：`cli.api.enabled` — `API включён на %s (inbound %s)`，`inbound` 未本地化（zh/fa/ko 均已用“入站/ورودی/인바운드”）。

**根因观察**：现有 Go 测试（`catalog_test.go:10-22`）只校验“条目存在且非空”，不校验“译文是否真正译出”；逐字复制英文源文即可通过 CI。建议增加“非拉丁语言译文必须含目标脚本字符”的静态检查（本仓库 `audit_untranslated_detect.py` 可作为起点）。

### 4.3〔P3〕测试引用了 catalog 中不存在的 key

- `internal/cli/menu_task_flows_test.go:398` 引用 `menu.edit.result.clientOKTitle`；该 key **不在** `internal/i18n/catalog.json`（`audit-ux-i18n-catalog.json`，`goKeysMissingInCatalog`）。
- 现状：`i18n.T` 在缺 key 时回退返回 raw key 字符串（`internal/i18n/i18n.go:48-61`）。该测试是“不允许出现该标题”的防御性否定断言，当前可通过；但若后续实现发出此 key，用户界面会直接显示裸 key 名。建议补齐 catalog 条目或移除测试中的悬空引用。
- 另两个 `goKeysMissingInCatalog`（`menu.category.`、`menu.policy.`）是动态 key 前缀，其后缀（`menu.category.1`…`6`、`menu.policy.isolate/reject/decoy`）均已在 catalog 中，非缺陷。

### 4.4 评审状态分布（流程观察，非代码缺陷）

`reviewStatus` 分布：`owner-accepted` 394、`reviewed` 24、`unreviewed` 1265（占 75.2%）。未审查条目包含上述未译散文，建议在发布前把 fa/ru/ko 安装与确认类 key 提升为已审。

### 4.5 RTL（fa）与混合语言

- catalog 拒绝任何 bidi 控制符，译文中未发现 RTL 嵌入/覆盖标记；`fa` 菜单行把标签置于快捷键之前（`internal/cli/menu.go:735`）。
- **UNVERIFIED**：真实 RTL 终端中波斯文与 Latin token（`I/R/M/D`、数字、`127.0.0.1`）混排的视觉顺序；当前代码不主动设置段落方向，依赖终端自身 bidi 算法。`pty/menu-fa-100x30.raw.txt` 转录无乱码、无替换字符。
- 混合语言排查：`audit-ux-i18n-mixedlang-candidates.json` 为启发式候选清单（含协议名、包名、flag 等应保留英文的词），经人工复核未发现除 4.2 所列之外的成句英文残留；`cli.help.rill` 各语言在句间保留 `install`/`helper`/`pin`/`native` 等技术词，属可接受的半本地化，建议后续打磨。

### 4.6 错误提示完整性评估（步骤 / 原因 / 回滚 / 下一步）

| 场景 | 证据 | 步骤 | 原因 | 是否回滚 | 下一步 | 评价 |
|------|------|------|------|----------|--------|------|
| XTLS 模式移除 | `pty/err-xray-xtls-removed.raw.txt`、`audit-ux-nontty-results.json`（rc=1） | ✅ 旧入口 -4/--install-xtls | ✅ Xray 26.x 不再支持 XTLS | ✅ 未做任何更改，无需回滚 | ✅ 删除旧 XTLS 配置后用新命令 | 范本 |
| 未安装（status/doctor/stats） | `audit-ux-error-paths.txt` | ✅ 缺少管理器 metadata/运行配置 | ✅ 路径缺失 | ✅ 只读命令不创建文件 | ✅ 给出 `repair --dry-run`/`backup create` 建议 | 良好 |
| 权限不足 | F2-A | ⚠️ 仅“root required”英文 | ⚠️ 英文透传 | N/A | ❌ 未提示以 root 运行 | 需补本地化与下一步 |
| 服务仅限真实宿主 | F2-B | ❌ 未说明失败步骤 | ⚠️ 英文透传 | N/A | ❌ 未给出可操作建议 | 需改进 |
| 元数据写入被拒 | `audit-ux-error-paths.txt` `metadata import` | ✅ 沙箱标记缺失 | ✅ 原始诊断英文 | ✅ 未写入 | ⚠️ 通用“查看原始诊断” | 摘要已本地化，原始诊断按 `usage_i18n.go` 设计保留英文 |
| 缺包（fail2ban/iftop） | F3 | ❌ 未说明步骤 | ⚠️ 英文 | N/A | ✅ 给出安装命令 | 需本地化文案 |

---

## 5. UNVERIFIED 项清单

1. **已安装状态下的菜单/结果页/分享链接/QR 渲染**：探针环境无 root、无网络、无已安装 Xray；`renderHomeData` 的已安装分支、结果页（端口变更、回滚）、分享 URI 单行展示（`menu_share.go:144`，`MeasureTerminalWrap`）与二维码生成未实测。
2. **真实 RTL 终端的 fa 双向文本视觉排列**（见 4.5）。
3. **长域名/长分享链接在 40 列下的物理折行**：代码按“整 token 保留 + 预留物理行数”处理（`menu_terminal.go:397`），未用真实长链接验证。
4. **真实宿主 root 下的服务、证书、日志、定时器、容器命令交互**；探针均在普通非 root、隔离临时目录下运行。
5. **隔离 user namespace（`unshare -rmun`）内的 CLI 交互**：本轮探针在普通环境执行；未在命名空间内复测菜单与端口相关路径。
6. **Bash 侧 legacy 文案**：本审计覆盖 Go CLI；仓库 `po/`、`install.sh` 等 Bash 文案不在本轮范围内。
7. **`cmd/idleleo-recover`、`cmd/parity-adapter` 两个独立二进制**：仅确认 `idleleo recover --help` 正常出帮助，其余交互未测。

---

## 6. 证据文件清单（同目录）

| 文件 | 内容 |
|------|------|
| `audit-ux-i18n.md` | 本报告 |
| `audit-ux-i18n-catalog.json` | catalog 静态审计：覆盖、格式契约、bidi、flag 保留、评审分布、Go 引用 key 比对 |
| `audit-ux-i18n-untranslated.json` | 疑似未翻译条目（逐字相同 / 英文残留启发式） |
| `audit-ux-i18n-untranslated-classified.json` | 分类结果：`noun_or_format`（62）与 `prose_untranslated`（66，按语言分组） |
| `audit-ux-i18n-mixedlang-candidates.json` | 混合语言启发式候选（供人工复核） |
| `audit-ux-pty-results.json` | 主菜单/帮助/降级/错误路径 PTY 结果汇总（行数、ANSI 计数、溢出行、问题标签） |
| `audit-ux-pty-help-narrow.json` | 子命令帮助在 40/60/80 列与六语言下的溢出测量 |
| `audit-ux-nontty-results.json` | 非 TTY 各命令 stdout/stderr/退出码 |
| `audit-ux-error-paths.txt` | 错误路径原始终端输出（含退出码与环境头） |
| `pty/*.raw.txt`（55 份） | 各 PTY 用例原始转录（含 ANSI 序列与 `\r\n`） |
| `audit_catalog_static.py` | catalog 静态审计探针 |
| `audit_untranslated_detect.py` / `audit_untranslated_classify.py` | 未翻译检测与分类探针 |
| `audit_mixedlang_candidates.py` | 混合语言候选探针 |
| `audit_pty_run.py` / `audit_pty_help_narrow.py` / `audit_nontty_run.py` | PTY 与非 TTY 采集探针 |

### 复现要点

```bash
cd /home/user/Doubao/chats/38461418136978434/Xray_bash_onekey
GOFLAGS="-buildvcs=false -mod=vendor" GOPROXY=off GOTOOLCHAIN=auto \
  go build -o /tmp/idleleo-audit-g ./cmd/idleleo
python3 docs/release/pre-release-audit/evidence/round-20261222/audit_pty_run.py
python3 docs/release/pre-release-audit/evidence/round-20261222/audit_pty_help_narrow.py
python3 docs/release/pre-release-audit/evidence/round-20261222/audit_nontty_run.py
python3 docs/release/pre-release-audit/evidence/round-20261222/audit_catalog_static.py
python3 docs/release/pre-release-audit/evidence/round-20261222/audit_untranslated_detect.py
python3 docs/release/pre-release-audit/evidence/round-20261222/audit_untranslated_classify.py
```
