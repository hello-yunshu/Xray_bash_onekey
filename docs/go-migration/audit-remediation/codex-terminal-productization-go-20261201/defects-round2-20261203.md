# 缺陷与阻断登记（第二轮冻结候选，供第三阶段定向修复）

候选 `3c6e0226…`，源码 `3e45358f4530143769224897a56184275bdef7e4`，交付 HEAD `673546ca9c9222d9f854bc2f9e18b01f533a6688`。分类口径：**产品缺陷**留给第三阶段改产品；**证据缺陷**是本轮验收自身的问题，已在第二轮内修正；**外部阻断**是环境/凭据不可得，只记录不修。

## A. 产品缺陷（7 条，全部有屏幕证据）

### P1 端口变更预览不给旧/新连接 URI

- 位置：`internal/cli/menu_port.go:117-122`（选模板 + 组页面）、`internal/cli/menu.go:1075`（`menuPublicPortConfirmPage`）
- 复现：`idleleo --root / --lang en` → `1` → `4` → 输入 `8443`
- 预期：GOAL.md 第 68 行要求"预览对外端口、旧/新连接 URI、影响"；换端口必然换客户端连接信息，预览应给出旧 URI 与新 URI（或至少给出 URI 已变化的明确提示与查看入口）
- 实际：页面只有 `Direct topology: the Xray listener moves from 443 to 8443 (raw).` 与影响描述，**没有任何 URI**
- 证据：`phase-h/pty/port-preview-80x24.render.txt`（10 行、最大 78 列、无 `vless://` 行）、`port-preview-80x24.png`

### P2 同一预览页族在两种拓扑下信息密度不一致

- 位置：`internal/cli/menu_port.go:117-121`，模板键 `menu.publicPort.preview`（Nginx 前置）vs `menu.publicPort.preview.direct`（直连）
- 预期：同族页面用同一套字段行
- 实际：Nginx 拓扑用三行结构化字段 `Current public port: %s` / `New public port: %s` / `Transport: %s`；直连拓扑把同样信息压成一句散文，旧值/新值不再可对齐阅读
- 证据：直连实拍 `port-preview-80x24.render.txt`；模板原文见 `internal/i18n/catalog.json` 的 `menu.publicPort.preview` 与 `menu.publicPort.preview.direct`

### P3 证书状态页把状态文本追加在菜单正文之后，并产生重复页脚

- 位置：`internal/cli/menu.go:567`（`menuCertStatus`，直接用 `writeWrapped(opts.Out, …)` 输出，不组页）、`internal/cli/menu.go:340`（分发后调 `menuPauseAfterOutput`）、`internal/cli/menu.go:2528`（`menuPauseAfterOutput` 打 `0 Back` + 提示符）
- 对照：同类只读页是组页渲染——`menuGeodataStatus`（`menu.go:694`）走 `menuRenderMaintenanceResult`（`menu.go:714`），`menuUpdateStatus`（`menu.go:724`）走 `menuRenderUpdateResult`，两者都有标题、分隔线和统一页脚
- 复现：`4` → `1`
- 预期：与其它只读页一致，状态作为页面主体呈现，只有一个页脚
- 实际：证书页正文之后直接追加三行状态（`Certificate: missing; …` / `Automatic renewal: scheduler no; …`），无标题无框架；随后再打一个**裸** `0  Back` + `Choose an action ›`，与页面自身的 `0  Back · ? Help · L Change language` 页脚重复且样式不同
- 证据：`phase-h/pty/cert-status-80x24.render.txt`（15 行，两处页脚可直接对照）、`cert-status-80x24.png`

### P4 "客户端未验证"的下一步措辞在两条业务线不同源

- 位置：端口结果页用 `menu.port.result.committed`（`internal/i18n/catalog.json`），加用户结果页用 `menu.result.verify.config` + `menu.result.verify.client` + `menu.result.nextStep`
- 预期：契约要求结果页"准确"，同类状态用同一套词
- 实际：端口页写 `Configuration committed; client connection not verified.` + `Update the client connection information.`；用户页写 `✓ Configuration committed.` + `! Client connection was not verified.` + `Next: return and verify the change from the target task.`
- 影响：语义都正确，但同一个"已提交/未验证"状态出现两套句式与两套下一步指引，六语翻译也各走各的键
- 证据：`result-ok-80x24.render.txt` 与 `add-user-confirm-80x24.render.txt` 对照

### P5 取消结果页缺标题与标准页脚

- 位置：`internal/cli/menu.go:531-541`（`menuRenderCancelled` 组页时既不设 `Title` 也不设 `Footer`），调用方随后仍走 `menuPauseAfterOutput`
- 预期：与 `result-ok` / `result-error` 一致（有标题、有 `0  Return to node management` 页脚）
- 实际：页面只有两行灰色文本 `Cancelled; no changes were made.` / `No changes were written.` + 裸 `0  Back`，无标题、无分隔线
- 证据：`result-cancel-80x24.render.txt`（4 行、最大 34 列）；六语对照 `result-cancel-{zh,fr,fa,ru,ko}-80x24.render.txt` 同样形态

### P6 证书续期确认页把长问句塞进选项行，导致选项缩进错位

- 位置：`internal/cli/menu_components.go:319`（`"1  " + i18n.T("menu.confirm.certRenewNow")`），而同类 `menuConfirm`（`internal/cli/menu.go:2916`）的选项行只放短的 `menu.confirm.yes`
- 实际：`1  Run the configured certificate renewal job? If renewal is due, it may contact the certificate authority and reload managed services.` 折成两行，紧跟其后的 `0  Cancel` 缩进被带偏（见还原文本第 9-11 行）
- 证据：`cert-renew-confirm-80x24.render.txt`

### P7 中文首页标点混用（ASCII 冒号与全角冒号并存）

- 位置：`internal/cli/menu.go:1734/1791/1798/1801`，状态行用 `fmt.Fprintf("%s: %s\n", i18n.T("menu.state"), …)` 把分隔符写死成 ASCII `:`；而同屏其它字段走 catalog 模板（`menu.home.…`），中文里是全角 `：`
- 实际（zh）：`● 状态: 已安装` 与 `用户数：2`、`证书：不适用` 同屏并存
- 预期：同一屏同类"标签: 值"用同一种冒号；分隔符应由 catalog 提供（如 `menu.state` 的译文带冒号），或统一在格式化处按语言取分隔符
- 证据：`phase-h/pty/home-zh-80x24.render.txt` 第 3 行与第 6-7 行

## B. 证据缺陷（本轮已修，留档说明改了什么）

| 编号 | 问题 | 修法 | 复核 |
| --- | --- | --- | --- |
| E1 | `add-user` / `add-user-confirm` 文件名与内容错位（前者确认页、后者结果页） | `menu-coverage-round2-20261203.json` 改标题并加 `gaps` 说明输入页未单帧 | 本文件 §A 与 `screen-semantics` §0 |
| E2 | `result-ok` 曾标"客户端已复验"，把验收侧行为写进产品页结论 | 改为"产品声明未验证；验收侧另做客户端复验" | `menu-coverage` 的 `proves` |
| E3 | 断言总数 141 与原始日志 146 条 `PASS` 差 5，未说明计数基础 | 明确 5 条是每阶段夹具预置 `manager metadata written` | `handoff` §5 |
| E4 | i18n 411 条与旧汇总四类相加 404 不一致 | 不再依赖旧汇总，改为从原始日志逐行重建：411 = 408 有行号规则行 + 3 条无行号动态键投诉；408 全部落桶（263+33+83+29），411 行全部带文件/行号/内容可索引 | `i18n/i18n-gap-ledger.csv`、`i18n-gap-ledger-summary.json` |
| E5 | Phase H 有一轮被重启打断 | 不引用该轮；只引用 00:09–00:15 完整运行，并说明中断轮无残留产物 | `handoff` §5.2 |
| E6 | 首推 3 次红/取消、"Test Install" 有一次无输出失败 | 全部保留在 CI 记录里，不用"最终全绿"覆盖历史 | `handoff` §9 |
| E7 | 首版索引含未脱敏 UUID / 分享 URI / 邮箱 / Reality 参数 / 家目录 | `build_index.py --redact` + 改夹具邮箱 + 脚本改 `$HOME` | 384 文件 `redaction: clean`，0 哈希不符 |

## C. 外部阻断（可复核的具体原因，不是"没做"）

| 编号 | 阻断 | 具体原因 | 现有可达证据 |
| --- | --- | --- | --- |
| X1 | 真实增量翻译未发生 | CI 侧只有离线校验：`go-i18n.yml` 在本分支的 5 次运行全部只跑 `python i18n/tools/translate_go.py --check`；真实生成需要 `LIBRETRANSLATE_URL` / `LIBRETRANSLATE_API_KEY`（`go-i18n.yml:102-104`、`translate_readme.yml:97-99`），而 `gh secret list` 中只有 `AI_API_KEY`、`RELEASE_AUTOMATION_TOKEN` 与两把 Ed25519 密钥，**没有这两个 libretranslate 凭据** | 离线 549 键 × 六语完整性校验全过（`catalogIncomplete: 0`）；`i18n-gap-ledger.csv` 提供 411 行待译/待判清单；`check-user-messages.log` 原件 |
| X2 | RTL 视觉签收不可得 | 本机与目标 Ubuntu 均无支持双向文本的终端（无 bidi 重排能力），产品输出是逻辑序码点 | `phase-h/pty/fa-rtl-reference-home.png` / `fa-rtl-reference-result.png`（libraqm 渲染，文件名带 `reference` 且在图内标注，**不是产品实拍**）；`home-fa-80x24.png` 为真实产品输出，仅能证明字形不重叠、不截断 |
| X3 | Windows Terminal / 手机 SSH 未实测 | 无可用设备；契约允许列为未实测 | 40/80/120 × 24/40 + ASCII + NO_COLOR 已覆盖终端能力维度 |
| X4 | `AGENTS.md` 全仓不存在 | `GOAL.md` 第 19 行明确要求核对该文件；仓库根、各子目录、历史提交均无此文件 | `git log --all -- AGENTS.md` 计数 0；`find . -name AGENTS.md`（排除 `.git`）计数 0；按契约记为**过程缺口**，需流程侧补，不影响候选哈希 |

## D. 一条容易误判的"非缺陷"

`result-ok` 页不声称客户端可用——这是**符合**契约的（GOAL.md 第 70 行"不要只因 COMMITTED 或 rc0 声称客户端可用"）。验收侧 `probe: port=10809 http=301 bytes=167` 证明的是数据面真的通，两者各自成立、不可互相替代。若第三阶段"优化"成在页面上写"客户端已验证"，反而会让产品在未验证时撒谎，属回归。
