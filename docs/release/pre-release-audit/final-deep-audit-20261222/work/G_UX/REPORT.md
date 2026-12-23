# Agent G — 终端 UX 与国际化审计报告

- 审计对象：Xray_bash_onekey Go 管理器候选（`cmd/idleleo`、`internal/cli`、`internal/i18n`）
- 审计日期：2026-12-23
- 审计角色：独立第三方，只读审查；未修改产品代码，未打 tag / 发布 / 推送，未触碰生产私钥
- 交付物：`REPORT.md`、`findings.json`（G-01..G-06）、`evidence/`（PTY/pipe 原始日志、脚本、语言矩阵、校验记录）
- 工作根：`docs/release/pre-release-audit/final-deep-audit-20261222/work/G_UX/`

## 0. 基线与结论速览

| 项 | 值 |
|---|---|
| Bash 基准 | Release `v3.3.7`，commit `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc`（保持默认安装入口） |
| Go 候选 | main `50a277cbb4a10ba5f1359d65e9439b02073cfa6a`；最新 RC `go-v0.3.0-rc.2` `cf6d5b6e62cf9cc3fb3e10350a252c00fd257b35` |
| 构建 | `GOFLAGS="-mod=vendor" GOPROXY=off GOMAXPROCS=1 go build -buildvcs=false -o /tmp/idleleo-audit-g/idleleo ./cmd/idleleo` |
| 场景数 | 86 组 PTY/pipe 记录（6 档终端尺寸、NO_COLOR、TERM=dumb、ASCII、非 TTY、六语言、未安装/已安装、非法输入、错误路径） |

**结论**：终端渲染与交互骨架在六档宽度、NO_COLOR/dumb/ASCII/非 TTY 下行为一致；六语言无缺译/空译、无占位符契约分歧、无技术 token 丢失、无 RTL 控制符。主要遗留是 **法语（fr）在统计 / Rill / RillML / 安装流程存在成块未翻译英文正文（G-01，P2）**，其余为帮助可发现性、ASCII 降级覆盖、状态区分与菜单文案口径的 P3 项。无 P0/P1。

> 事实与主观建议已在每条发现内分开标注；G-03/G-04/G-05 的“修复建议”部分含主观 UX 取舍。

---

## 1. 范围、方法与环境

### 1.1 覆盖范围
- 顶层帮助与主要子命令帮助；首启（未安装）菜单、已安装菜单；错误提示；危险确认页的默认否/取消路径；安装状态变化后的菜单刷新。
- 六语言：`zh / en / fr / ru / ko / fa`（以 `internal/i18n/i18n.go:10` 支持表为准）。
- 终端能力：列宽钳制 20–120；颜色与屏幕控制随 `TERM`/`NO_COLOR`；`IDLELEO_ASCII=1` 触发 ASCII 回退；非 TTY 走只读帮助并退出 2。

### 1.2 方法
1. 离线 vendor 构建候选二进制；用自研 PTY harness（`evidence/pty_harness.py`，`pty.fork` + `TIOCSWINSZ`）按尺寸/环境/语言/状态驱动场景，原始字节落盘到 `evidence/pty/*.log`，ANSI 剥离副本汇总到 `evidence/pty_digest.json`。
2. 运行仓库既有 i18n 校验（等价 `.github/workflows/go-i18n.yml` verify 步骤），结果记录在 `evidence/validation.txt`。
3. 自研离线脚本 `evidence/i18n_matrix.py` 直接对 `internal/i18n/catalog.json` 做六语言矩阵：缺失/空译/占位符/受保护 token/禁用大小写/RTL 控制符/英文残留分类，输出 `evidence/i18n_matrix_report.json`。
4. 通读菜单/确认/帮助源码（`internal/cli/menu.go`、`cli.go`、`flags.go`、`internal/i18n/*`）核对 PTY 观察与实现口径。

### 1.3 限制（见 findings.json `limitations`）
- 未在真实 VPS/容器/上游设备动态验证；fixture 沙箱有 marker 门禁，菜单确认页（uninstall/backup/create/update apply）未逐帧 PTY 到达；共享确认逻辑在源码核对。
- 长域名/路径/错误/链接/提示符的极端长度截断未灌入；超长 token 行为属待补验证项。
- `i18n/tools/check_go_user_messages.py` 在本环境因 git 遍历未跟踪目录挂起（RC=124），未跑通；产品消息纪律由 catalog 单测、`ValidateCatalog` 与 `internal/cli` 单测兜底。
- N11/R11 维持“不做”为用户裁决的 INTENTIONAL_DIFFERENCE，本审计未重开为缺陷。

---

## 2. 终端渲染矩阵（PTY / pipe）

### 2.1 终端尺寸与能力

| 场景 | 尺寸 | 模式/环境 | 退出码 | 观察 |
|---|---|---|---|---|
| help-40x24 | 40×24 | PTY | 0 | 帮助按列宽换行；分组命令在窄列折行，略挤但可读；不溢出 |
| help-60x24 | 60×24 | PTY | 0 | 换行正常；底部快捷键单行容纳 |
| help-80x24 | 80×24 | PTY | 0 | 基线排版；分组命令完整一行 |
| help-100x30 | 100×30 | PTY | 0 | 换行正常，无多余折行 |
| help-120x40 | 120×40 | PTY | 0 | 换行正常 |
| help-160x50 | 160×50 | PTY | 0 | 换行正常；超宽列不拉伸布局 |
| help-no-color | 80×24 | PTY，`NO_COLOR=1` | 0 | 颜色抑制；屏幕控制保留 |
| help-dumb | 80×24 | PTY，`TERM=dumb` | 0 | 颜色与全部转义/控制序列关闭，纯文本 |
| help-ascii | 40×24 | PTY，`IDLELEO_ASCII=1` | 0 | 菜单符号回退；帮助正文仍按 zh 输出 CJK（见 G-03） |
| help-pipe | 80×24 | pipe（非 TTY） | 0 | 帮助逐字输出，不做终端宽度折行 |
| bare-pipe-non-tty | 80×24 | pipe，裸命令 | 2 | 非 TTY：`no_tty` 提示到 stderr，帮助到 stdout，exit 2（`cli.go:117-129`） |
| menu-empty-40/80/160 | 40/80/160 | PTY | 0 | 首启未安装页：I/R/M/D 四操作；窄列底部快捷键改双空格分隔 |
| menu-installed-40/80 | 40/80 | PTY | 0 | 已安装页：状态行（Xray/Nginx/Reality+tcp/证书/Rill/RillML/本地连通）+ 分类 1–7 |

### 2.2 菜单状态与非法输入

| 场景 | 状态 | 退出码 | 观察 |
|---|---|---|---|
| menu-empty-80x24 | 未安装 | 0 | 首启页：「尚未安装代理服务」；安装节点/中转/检查旧版/环境检查 |
| menu-installed-80x24 | 已安装（fixture metadata） | 0 | 分类 1 节点与分享 … 7 系统设置；状态行见上 |
| menu-invalid-input | 未安装 | 0 | 输入 `zzz` 后回退「不适用」提示并回到首启页（G-05：应为“无效选择”） |
| menu-lang-en/zh/fr/ru/ko/fa | 未安装 | 0 | 菜单标题、操作、底部快捷键、提示均按所选语言本地化 |

### 2.3 能力判定实现（核对源码）
- `internal/cli/menu_terminal.go:93 detectMenuTerminalCaps`：列宽钳制 20–120；ASCII 由 `IDLELEO_ASCII=1` 触发；颜色/屏幕控制要求 `TERM != dumb` 且未设 `NO_COLOR`。
- `main.go:28 isTTY`：以 TIOCGWINSZ 行列 > 0 判断；`cli.go:117-129` 仅当 `opts.TTY && !json` 进入交互菜单，否则 `no_tty` 提示并打印帮助、exit 2。
- 菜单每帧重新读取日数据（`menu.go:189 readMenuDailyData`），安装/卸载/状态变化在下次渲染时反映；`0/q/back` 返回上级（`menu.go:213-219`）。

---

## 3. 国际化矩阵

### 3.1 六语言统计（`evidence/i18n_matrix_report.json`）

| 语言 | 总条数 | 缺失 | 空译 | 占位符分歧 | 受保护 token 丢失 | 英文残留（prose） | 格式不变量 |
|---|---|---|---|---|---|---|---|
| en | 1684 | 0 | 0 | 0 | 0 | 0 | 0 |
| zh | 1684 | 0 | 0 | 0 | 0 | 1* | 7 |
| fr | 1684 | 0 | 0 | 0 | 0 | 25（21 条真实正文 + 4 条不变量/边界） | 13 |
| ru | 1684 | 0 | 0 | 0 | 0 | 3* | 9 |
| ko | 1684 | 0 | 0 | 0 | 0 | 3* | 9 |
| fa | 1684 | 0 | 0 | 0 | 0 | 3* | 7 |

\* 经逐条复核，zh/ru/ko/fa 的 prose 命中全部为格式/产品名不变量：`%s = %s`、`%s: %s`、`idleleo %s (Go)`，不构成缺陷。

### 3.2 法语残留分类（G-01）

**真实未翻译英文正文（21 条，建议补译）**

- 统计：`menu.stats.confirmEnable` / `confirmDisable` / `confirmReset` / `actionDone`
- Rill：`menu.rill.action.upgrade` / `action.failed` / `action.done` / `confirm.install` / `confirm.uninstall`
- RillML：`menu.rillml.unavailable` / `confirm.install` / `confirm.upgrade` / `confirm.reinstall` / `confirm.rollback`
- 安装：`menu.install.type.realitySub` / `only.warning` / `listenPrompt` / `invalidListen` / `certPathPrompt` / `keyPathPrompt` / `invalidCertPath`
- 边界项：`menu.doctor.page`（`Page %d / %d`，fr 沿用英文 Page）

**判为不变量、不计缺陷（4 条）**：`menu.stats.otherCounter`（`%s = %s`）、`version`（`idleleo %s (Go)`，产品名/版本标记）、`menu.certStatus.durationMinutes`（`%d minutes`，法语同形正确）。

**对照证据**：`menu.stats.confirmEnable`、`menu.install.listenPrompt`、`menu.rillml.confirm.rollback` 三处 fr 与 en 逐字相同而 zh 已译（catalog 原文可核）。

### 3.3 其他 i18n 检查结论
- **占位符/格式契约**：`ValidateCatalog`（`i18n.go:65`）与 `ValidateFormat`（`format.go:18`）通过；参数位置/类型 0 分歧，允许位置重排。
- **技术 token 保留**：DNS / TSIG / EAB / 路径 / 参数名 / 命令名 0 丢失；受保护术语（Nginx/TLS/Reality/VLESS/gRPC/xHTTP/ONLY/Cloudflare/AI）与禁用大小写由 glossary 测试兜底。
  - 注：矩阵脚本把 `reality-nginx` 这类复合上游名误报为小写 nginx；已人工排除，非缺陷。
- **RTL**：fa 为 RTL；catalog 内 0 个 RTL 控制符（0x202a–202e、0x2066–2069、200e/200f 一律拒绝）。LTR 终端下快捷键标签排序已做适配（`menu.go:735-740`）；fa 菜单在 LTR 终端可读，但属环境固有排版限制。
- **key 泄露 / 混合语言 / 格式化错误**：0。
- **有意保留的英文**：stderr `unknown flag: %s`（`flags.go:270`）为 parity F08/F18/F19 钉住的契约，已登记 `i18n/go/user_messages.json`，不计入本地化缺陷（G-06）。

### 3.4 已跑通的仓库校验（`evidence/validation.txt`）
1. `python3 -m unittest discover -s i18n/tests -p 'test_*.py'` — 57 tests OK。
2. `python3 i18n/tools/translate_go.py --check` — `Go catalog validated: 1684 messages`（RC=0）。
3. `go test -buildvcs=false ./internal/i18n` — ok（cached）。
4. `go test -buildvcs=false ./internal/cli` — `ok .../internal/cli 25.181s`（RC=0）。
5. `i18n/tools/check_go_user_messages.py` — 环境阻塞（git 遍历未跟踪目录挂起，RC=124），未跑通；详见 §1.3。

---

## 4. 任务路径对照（Go 入口 vs Bash 基准）

> 细粒度 Bash 步骤计数与 parity 矩阵归属 C_PARITY；本表只记录 Go 侧 UX 维度：入口可发现性、默认项、返回/取消、错误恢复、状态刷新。Bash 基准为 `install.sh` 脚本驱动的 `select` 菜单；Go 候选同时提供直接 CLI 与交互菜单两种入口。

| 常用任务 | Go 直接命令 | Go 菜单路径 | 确认 / 默认 / 取消 / 恢复 |
|---|---|---|---|
| 安装代理节点 | `xray install --mode reality|tls` | 首启页 `I` | 写入门禁先行；危险确认页仅 `1` 确认，空/0/q/b/back 取消（`menu.go:3966-3985`）；取消回到任务页 |
| 安装中转节点 | `xray relay` / `xray config edit`（relay-edit） | 首启页 `R`；分类 1 中继编辑 | 只读预览先行；变更经确认页 |
| 检查旧版安装 | `metadata import` / `repair` | 首启页 `M` | 缺失/损坏给专用说明页（失败步骤/原因/影响/下一步） |
| 环境检查 | `doctor` / `ops summary` | 首启页 `D`；分类 5 运行与诊断 | 只读；失败保留 stderr 首行作为细节（`menu.go:1281-1293`） |
| 查看节点/分享 | `show`、`xray share`、`xray generate` | 分类 1 节点与分享 | 未安装项标注 NotApplicable；分享可选入站/用户 |
| 用户管理 | `xray user list\|add\|remove\|uuid` | 分类 2 用户管理 | 增删走入站/用户选择；取消返回用户页 |
| 网络与安全 | `net firewall`、`tcp`、`xray guard`、`xray block`、`fail2ban` | 分类 3 网络与安全 | 变更类走 confirm-net / tcp-confirm / confirm-system；回滚项保留 |
| 证书管理 | `xray cert status\|issue\|renew\|clear`、`schedule` | 分类 4 证书管理 | 状态只读；签发/续期/清理经确认；调度安装/移除独立 |
| 运行与诊断 | `status`、`ops summary`、`doctor`、`service`、`stats`、`xray logs`、`speedtest` | 分类 5 运行与诊断 | 只读为主；`stats --reset --yes` 为写操作，未带 `--yes` 先说明范围 |
| 维护与更新 | `update`、`backup`、`xray install\|uninstall`、`bridge`、`metadata`、`repair` | 分类 6 维护与更新 | 子菜单：更新/组件/备份恢复/迁移修复/卸载；卸载/备份/更新应用经确认页，默认否 |
| 系统设置 | `language show\|set`、`rill` 子命令 | 分类 7 系统设置 | 语言会话内即时切换；Rill 状态/操作独立 |

### 4.1 交互体验观察
- **默认项**：危险确认页无默认“是”；必须显式输入 `1`；其余输入视为取消。确认页明确展示 `menu.confirm.defaultNo`（`menu.go:3940/3955`）。
- **返回/取消**：`0/q/back` 逐级返回上级；取消后渲染任务自身框架（`menuRenderTaskCancelled`），不丢上下文；非法按键重提示而非退出。
- **错误恢复**：写操作被门禁拒绝时，给出分类错误（缺沙箱 marker、权限不足、配置缺失），不据此判定“变更已完成”；专用 XTLS 移除页列出失败步骤/原因/影响/下一步。
- **安装状态刷新**：菜单每帧重读日数据；卸载/安装/更新后状态行与分类适用项随之更新（`menu.go:189`）。
- **可发现性缺口**：`language` 命令无专用帮助（G-02）；未安装页未知按键文案口径不准（G-05）。

---

## 5. 错误体验与退出码矩阵

| 场景 | 命令/输入 | 退出码 | stderr / 提示口径 | 证据 |
|---|---|---|---|---|
| 未知顶层命令 | `idleleo bogus` | 2 | 顶层帮助到 stdout；未知命令无独立报错 | `err-unknown-cmd.log` |
| 未知 flag | `status --bogus-flag` | 2 | `unknown flag: --bogus-flag`（有意保留英文契约，G-06） | `err-unknown-flag.log` |
| 非 root 只读 status | `status --root /` | 3 | 未安装：缺少管理器 metadata；只读命令不会创建文件（G-04：权限不可读与未安装合并） | `err-status-nonroot.log` |
| 非 root show | `show --root /` | 6 | 权限不足：此命令需要 root 权限 | `err-show-nonroot.log` |
| 变更缺沙箱 marker | `change set-inbound-port`（无 `--sandbox`） | 2 | 变更仅允许在带标记的一次性沙箱中执行 | `err-change-missing-sandbox.log` |
| XTLS 旧入口 | `xray install --mode xtls-removed` | 1 | 专用说明页：失败步骤/原因/影响/下一步，指引 reality/tls | `err-xtls-removed.log` |
| 统计重置无配置 | `stats --reset`（空 root） | 3 | 流量统计不可用：未找到运行配置文件 | `err-stats-reset-no-yes.log` |
| 非法 locale | `--lang xx` | 2 | 回退英文 usage；不进入菜单 | `err-bad-locale.log` / `bare-pipe-non-tty.log` |

### 5.1 错误体验备注
- `status` 与 `show` 口径不一致：前者非 root 报未安装，后者报权限不足（G-04）。
- 错误文案按所选语言本地化；仅 `unknown flag` 与底层命令名/路径/参数名保持英文。
- 空 root / 缺配置场景先报“配置不可用”，不创建文件；写操作的守卫顺序：root 与容器门禁 → 沙箱 marker → 业务确认。

---

## 6. 发现汇总（详见 findings.json）

| ID | 级别 | 标题 | 类别 |
|---|---|---|---|
| G-01 | P2 | 法语在统计/Rill/RillML/安装流程存在成块未翻译英文正文 | 国际化/文案 |
| G-02 | P3 | `idleleo language --help` 无专用帮助，回落顶层帮助 | 终端帮助/可发现性 |
| G-03 | P3 | ASCII 降级只覆盖菜单流程，帮助/CLI 正文未做字符降级 | 终端能力降级 |
| G-04 | P3 | 非 root 在真实根 `status`：权限不可读与“未安装”合并 | 错误体验/状态区分 |
| G-05 | P3 | 未安装菜单未知按键回退“不适用”而非“无效选择” | 菜单反馈文案 |
| G-06 | P3 | 观察项：英文 stderr 契约保留；六语言结构性检查结论 | 审计结论记录 |

**定级说明**：无 P0（阻断交付/安全）、无 P1（高可用性/数据一致性）。G-01 影响法语操作员在关键操作确认前读到非母语说明，定 P2；G-02..G-05 为可发现性、降级覆盖、状态区分与文案口径，定 P3。

---

## 7. 复现命令与证据清单

### 7.1 构建
```bash
GOFLAGS="-mod=vendor" GOPROXY=off GOMAXPROCS=1 \
  go build -buildvcs=false -o /tmp/idleleo-audit-g/idleleo ./cmd/idleleo
```

### 7.2 PTY / pipe 场景驱动
```bash
# 单场景（尺寸/环境/feed）
python3 evidence/pty_harness.py --name help-80x24 --rows 24 --cols 80 \
  --argv /tmp/idleleo-audit-g/idleleo --root /tmp/idleleo-audit-g/root-empty

# 非 TTY pipe
python3 evidence/pty_harness.py --mode pipe --name bare-pipe-non-tty \
  --argv /tmp/idleleo-audit-g/idleleo --root /tmp/idleleo-audit-g/root-empty
```
- 全量场景驱动：`evidence/run_matrix.py`；日志汇总重建：`evidence/rebuild_digest.py`。

### 7.3 i18n 校验
```bash
python3 -m unittest discover -s i18n/tests -p 'test_*.py'
python3 i18n/tools/translate_go.py --check
GOFLAGS="-mod=vendor" GOPROXY=off GOMAXPROCS=1 go test -buildvcs=false ./internal/i18n ./internal/cli
```

### 7.4 证据文件
| 文件 | 内容 |
|---|---|
| `evidence/pty/*.log` + `*.json` | 86 组原始 PTY/pipe 字节输出与元数据（退出码/尺寸/环境/feed/argv） |
| `evidence/pty_digest.json` | ANSI 剥离后的场景汇总（exit/mode/cols/rows/feed/argv/env/text） |
| `evidence/i18n_matrix.py` | 离线六语言矩阵分析脚本 |
| `evidence/i18n_matrix_report.json` | 语言矩阵问题与分语言统计（missing/empty/placeholder/token/RTL/residue） |
| `evidence/validation.txt` | 仓库既有 i18n 校验执行记录与环境阻塞说明 |
| `evidence/pty_harness.py` / `run_matrix.py` / `rebuild_digest.py` | PTY/pipe harness、场景驱动、digest 重建脚本（审计辅助，非产品代码） |
