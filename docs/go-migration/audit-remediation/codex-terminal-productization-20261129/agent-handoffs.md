# Agent 分工与交接

本轮使用 Codex 原生 subagents；所有最终改动由主 Agent 审阅并集成至当前开发分支。没有子 Agent 推送、合并、改动正式账本或修改验收标准。

| Agent | 职责 | 交付 / 验证 | 状态 |
|---|---|---|---|
| `terminal_renderer` | 终端行式渲染、真实 TTY、宽高/ASCII/无色、局部背景组件 | `internal/cli/menu_terminal.go`、对应测试和主菜单视觉实现；初版 PTY 40/80/120 与维护取消。 | 已交还；主 Agent 后续按 QA 反馈继续修订 |
| `daily_routes_audit` | 只读核对菜单任务路径、核心命令和安全契约 | 列出安装/relay/迁移/UUID/Guard 等缺口与不可安全猜测补齐项；未修改产品文件。 | 已交付，只读 |
| `visual_qa` | 独立 E QA，按最新五图与 18-screen 契约检查真实 PTY、PNG | 三轮均判 NO_GO。第三轮确认了局部背景/摘要/无色兼容改善，同时指出7个 screen ID 无真实页、用户操作条和结果页不完整、端口结果/维护状态仍缺，并报告旧 candidate SHA 与 120 列 PTY 日志过期。 | 已交付只读 QA；发现项已同步到账本并安排重采 |

主 Agent 另修复公有端口 dry-run 变更分类、用户结果目标格式化，更新真实 PTY capture 工具，运行 Go/i18n/Phase02 检查并生成审计账本。共享工作目录用于集成，不把 agent 各自 PASS 相加代替整体验收。

执行边界：没有 worker 改动 OPS 账本或 PR 结论；没有主线合并、tag、release 或生产环境操作。

## 第三轮独立 QA 摘要

- 审查输入：最新版局部分层背景五图、`SCREEN_SPEC.md`、18-screen IDs、SHA `e5bc3f680c2f2180f9ea7d7f8ce6043d087542eecff5f0a3766375ce9d7e095b` 的 PTY 原文与回放图。
- 实际证据核对：联系表 `evidence/pty/candidate/representative-contact-sheet.png` SHA `d136f0eb55ebc408e04b3fbc6e6054474a11ecfd0de2287ff98c7cf0eb602ee2`；最新用户新增和移除结果屏真实出现 `COMMITTED`、目标和 `0 Return to Users`。
- 主要视觉缺口：首页输入栏没有独立底色，窄屏快捷栏拆行；用户列表缺 A/S/U/R 区，端口预览为竖排且无执行/回滚结果，维护页没有状态摘要卡。
- 强制屏幕缺口：`home-new`、`home-legacy`、`home-fault`、`home-relay`、`result-error`、`result-partial`、`language` 没有实际页面证据；用户结果仍不展示校验步骤/下一步。总体 **NO_GO**。
- 新鲜度与修复验证：旧 `home-en-120x24.pty.log` 的分割线长度与最新源码不符、mtime 更早。QA 据此定位 `len(divider)` 误把 UTF-8 字节数当显示列。主 Agent 改用 `displayColumns(divider)` 并增加 40/80/120 列测试，全量 Go tests、vet、CLI race、双构建、Docker Phase02 42/42 及完整 PTY 矩阵重新通过；最新 QA 独立确认 120 列 PTY 分隔线宽度为80，并核对联系表 SHA。最终候选/联系表哈希见 `visual-review.md`、`menu-coverage.json`。

## 第四轮独立 QA 核对（2026-11-30）

- `visual_qa` 以只读方式重新对照当前候选、`menu-coverage.json`、`visual-review.md`、`report.md` 与现有 PTY 原文；确认候选二进制 SHA 为 `e5bc3f680c2f2180f9ea7d7f8ce6043d087542eecff5f0a3766375ce9d7e095b`，联系表 SHA 为 `d136f0eb55ebc408e04b3fbc6e6054474a11ecfd0de2287ff98c7cf0eb602ee2`。未改仓库、未运行写操作、未重跑 PTY。
- 复核结论仍 **NO_GO**。`18` 个 screen ID 中有 7 个未运行证据，另有 11 个仅部分覆盖；不得把健康 Node 的截图推断为未安装、故障、relay 或独立结果屏。
- 已证实源代码中的可用性误导：`menuActionState` 只门控 users/share/public-port，其它常规动作默认 `known`；未安装或 relay 时 `show`/`config inspect` 仍显示为可执行，但需要本地 Xray runtime config。QA 提供只读复核位置 `internal/cli/menu.go:34-80,1096-1160` 与 `internal/cli/cli.go:183-200,240-250`。本轮尚未修改该路由。
- 用户列表/add/remove 可通过真实 PTY 到达且结果已有 `COMMITTED`、目标和 `0 Return to Users`，因此不采纳“普通用户全不可达”的过宽结论；仍缺列表内 A/S/U/R 操作栏、UUID 修改路由和相应截图。分享可达性目前只有源码路径，缺实际 PTY。
- 结果页谨慎区分事务 `COMMITTED` 和业务可用，但错误/部分结果与端口数据面/失败回滚仍无实际页和运行验证。
- QA 指出 `visual-review.md` 仍写“缺显式返回”和“120列矩阵需重采”；主 Agent 已对照 add/remove PTY 原始日志和新候选重采日志修正文案。QA 还发现 candidate 下 `real-docker-home-zh-80x24.pty.log` 为 0 字节，已从证据索引移除并删除该空文件；有效的 baseline 文件保留。

## D 工作包：更新菜单六语与 Actions 可持续性（2026-11-30）

- `i18n_actions_audit` 独占修改 `internal/i18n/catalog.json`、`i18n/go/catalog_keys.json` 与 `i18n/tests/test_translate_go.py`；新增 19 个更新页 action/status/check/apply/cancel 词条，覆盖英文、波斯语、法语、韩语、俄语、中文。新增词条 `reviewStatus=unreviewed`，不冒称维护者或母语者已经审核；其文案及格式仍待主 Agent 独立复核。
- Actions 范围：未修改 workflow。离线测试新增真实 CLI 模式 fixture，覆盖 1 条既有变更项 + 1 条新增项、provider 失败时 catalog/cache 不落盘、第二次运行零 provider 调用且 catalog 字节不变。真实 provider invocation 未运行，不能据此宣称已跑在线 Actions 翻译。
- Agent 在 golang:1.27.4 Docker 容器只读挂载工作树运行 Python i18n 36 tests、`translate_go.py --check`（最新清单 217 keys）、`go test ./internal/i18n` 和 workflow safety checker，均 rc 0；`git diff --check` 通过。日志本轮尚未单独归档，主 Agent会在集成冻结后重跑并保存。
- 该 agent 并发期间另一次 `go test ./internal/cli` 在共享工作树中因菜单/backup/uninstall 断言与文件变更失败；该结果尚未由主 Agent重跑确认，不视作通过，也不标为已被替代。

## TRAE 宝直接会话反馈关联（2026-11-30）

- 对应项按同一 TRAE 宝直接会话中的任务标题 `Xray Go 菜单只读产品审查` 匹配；原请求消息时间为 01:37，明确给出项目路径 `<redacted-host-path>`、本轮主契约与只读要求。未把邻近的 `PM-B02-R33 只读 B02/B05 审计` 回复当作本轮反馈。
- TRAE 回复的范围是基于工作树的源码/文档只读审查，明确未构建、未运行 Go 二进制、未启 Docker/PTY，也未联网；因此仅将其作为审计意见，不作为任何 runtime 测试或验收通过证据。
- 该回复指出未安装/relay 的 show/inspect 适用性误导、菜单常用任务可达性缺口、结果和证书/更新文案问题、7屏无真实运行证据等。主 Agent 只采纳可由源码和现有证据独立复核的 finding，尤其把用户 `add/remove` 实际可达事实与其较宽泛表述区分开。下一次发往 TRAE 宝的请求会在正文附唯一任务标记，便于将多条反馈精确关联。

## 更新菜单词条语义复核（2026-11-30）

- `visual_qa` 对 18 个新 update menu keys 做只读六语审阅：最初发现 `menu.update.check.summary` 有 3 个 `%s` 而 caller 只传 2 个，存在 `%!s(MISSING)` 风险；主 Agent已要求改为只含 current/latest 的双参数词条，应用页上方另有独立状态卡。QA 还指出 Persian “asset digest” 直译可误解为内容摘要；D owner 已改为校验语境更准确的 `هش فایل`，并润色法语确认句。已在最新工作树真实 PTY 记录核对格式；视觉呈现仍需完整 PTY replay。
- 审阅确认确认语完整表达 fetch→验证发行签名和文件摘要→替换管理器二进制，并说明 managed Xray/Nginx 配置不变、Xray 客户端连接不在验证范围；成功词条仅声称 Go manager binary health check 通过并明确客户端连接未验证。未发现新增 URL、绝对路径、hash 或 credential 暴露；波斯语使用的 U+200C 为正常连接字符，不是 bidi 控制符。
- 六语字符串的 `reviewStatus` 仍为 `unreviewed`，本次静态用词复核不代表母语签收或视觉/业务验收。


## 最新工作树视觉 QA（2026-11-30）

- `visual_qa` 只读检查 `candidate-20261130-update-menu/` 最新 80×24 和 120×40 PTY 证据，独立结论为屏幕范围 **NO_GO**。日志支持部分更新、主页、用户、维护、端口预览文案/操作语义；更新成功只声明管理器 health check，不声称 Xray 连接验证；端口预览能区分 8443→9443 与 Xray inbound 并保留默认取消。
- QA 发现分段 ANSI 输出重建的 PNG 字距/行首错位且丢失 cursor context，不可分享或作视觉通过判断；修订后的报告明确以完整 PTY transcript 或现场重放为准。
- 仍缺 home-legacy/fault/relay、port result-ok/error/partial、用户新增 result-cancel、language 和同一 SHA 的 ASCII 首页。维护菜单 9 项且长解释多于设计样例的 5 个短分类；用户列表与操作分离且没有 A/S/U/R 同屏 action bar。整体仍 **NO_GO**。


## Current-candidate visual review handoff status (2026-11-30)

- The first visual QA worker reviewed earlier PTY fragments and correctly marked the scope NO_GO. Its requested follow-up on the CJK-corrected full-session images failed before execution because the agent service reported a usage limit; no fresh QA verdict is claimed from that attempt.
- The user-authorized TRAE 宝 direct chat has a new read-only request with unique marker `XRAY-VISUAL-QA-20261130-02`, repo path and exact screenshot/transcript/spec paths. The UI showed the message submitted and `正在推进中`. Any future reply will be associated only if it carries this exact marker in the same TRAE 宝 conversation; neighboring sidebar tasks are excluded.
- The primary agent inspected Chinese, French, Russian and Korean full-session PTY reconstructions. CJK text is now readable; Menlo is used for Cyrillic/Latin and Apple SD Gothic Neo for Hangul. Persian is intentionally excluded from image-based claims due to RTL shaping limits. These are primary-agent observations, not independent sign-off.

## TRAE 宝视觉复核 XRAY-VISUAL-QA-20261130-02（2026-11-30）

- 任务与回复在 TRAE 宝直接会话中通过唯一标记 `XRAY-VISUAL-QA-20261130-02` 匹配。TRAE 回复审查的是 `52ab1c721736aaa4566c3d9d54431e872314651d5643fa8135f5bdc0a256189b` 的旧 PTY/PNG，而非这轮新构建；未把其他任务反馈或旧候选意见标为当前候选签收。
- QA 认定 PNG 重建器不适用于 CJK/RTL/韩文字形评审；旧证据只有部分 80×24 zh/en 页面。它指出 `0` 被标为“退出”但在子页实际返回，结果页面重复编号，以及首页信息层级、视觉 token、语言页、端口流程和 18 屏证据仍有明显偏差。结论 **NO_GO**。
- 主 Agent 已按该意见修正快捷栏标签：主页明确显示 Exit；分类和维护子页显示 Back；用户与结果页显示 Return，并增加完整菜单导航回归。此修复未关闭其他视觉差异和屏幕覆盖缺口。最新候选需以这轮新 SHA/PTY 复核，不将旧 QA 说成对新候选的视觉认可。
- 另一独立路由审计 agent 初步检查 `52ab…` 旧候选的 raw PTY 与 PNG 内容并非完全一致（如 maintenance 英文标题、Components 页数字前缀）；该 agent 尚未给完 18 屏逐项结论。基于这些差异，PNG 只作查看辅助，raw PTY transcript 为可追溯运行证据，不能用还原 PNG 冒充物理终端截图。

## 独立视觉 QA：快捷栏修复候选 A072（2026-11-30）

- `daily_routes_audit` 完成了针对旧候选 `52ab…` 的只读视觉检查：五项维护短标签与 SCREEN_SPEC 一致，页面有左对齐、局部状态区、独立快捷栏和输入提示；但其时 GeoData 状态页同时显示 `0 Exit` 与 `0 Back`，PNG 重建内容与原始 PTY 不总一致，18 屏及尺寸覆盖不足，故 NO_GO。其后 Agent 收到新任务 `XRAY-VISUAL-QA-A0725241-20261130`，独立核对 `a0725241365c31b34df8c22fc4a87def38249cd72c18cb9237255811d0dc0fa2` 的 31 份 PTY/PNG；该复核尚待回复。
- A072 候选在实际容器 PTY 中显示维护组 `0 返回上一级`、更新结果 `0 Back`，已对上述导航标签做出运行态修正。其余 QA 缺口仍未关闭：只有 80×24；缺新装/legacy/fault/relay、用户变更结果矩阵、端口执行/失败回滚及部分/失败独立结果屏；RTL 波斯语 PNG 仍不具备字形证明力。整体不因单项修复而提升至 GO。


## TRAE 宝视觉复核请求 XRAY-VISUAL-QA-148F1239-20261130（2026-11-30）

- 主 Agent 在用户指定的 TRAE 宝直接会话输入了任务，明确附项目路径、主契约、18 屏设计规范、当前二进制 SHA、PTY/图片/manifest/Phase02 日志地址，以及只读范围。界面中的提交消息带该唯一标记，随后显示“正在推进中”。未点击左侧会话列表。
- 此会话可连续收到多个 TRAE 宝任务，因此只有同一直接会话中明确返回该完整任务标记的响应才关联本审查；邻近 OpenWrt DoH 任务和旧候选报告不当作本轮反馈。当前请求尚无最终 QA 回复。
- 本轮报告先记为 pending，不将其冒充独立签收；此前 52ab/A072 的 QA 结论仍只对其各自候选有效。

## 独立路由审计复核请求 XRAY-VISUAL-QA-148F1239-20261130

- 此复核已完成；结果和发现见下方“独立路由与视觉证据复核”。


## 独立路由与视觉证据复核 XRAY-VISUAL-QA-148F1239-20261130（2026-11-30）

- `daily_routes_audit` 已对指定 SHA `148f1239f1c17b68cd818f7d5c4d53de5715e4dbc4b3563fe2d74c485248a080` 完成只读审查，结论 **NO_GO**。候选 hash 与 build、PTY manifest 一致；复核确认六语 80×24 PTY 中 GeoData 状态只显示一个 `0 Back`，真实输入三次 `0` 顺序返回 Components & GeoData → Maintenance → Home。
- 复核发现 `49` 份 PTY 全为 80×24，缺 40×24/120×24；更新、端口和语言交互并非六语矩阵。screen 缺项包括 home-narrow 当前 SHA、home-new/legacy/fault/relay、users/add-user/remove-preview、result-ok/error/partial、ASCII 等，不应把相邻或旧候选日志推断成当前完整覆盖。
- PNG 与 PTY 字符并非处处一致：韩语维护 PNG 缺少菜单编号并截短 GeoData；端口预览 PNG 未呈现 PTY 日志中的端口差异。因此 PNG 只能视为辅助终端单元格重建，设计签收必须核 raw PTY/可信重放或真实截图。波斯语 PNG 的 RTL shaping 仍不可验证。
- 该结论只覆盖路由及证据审查，不是业务回归；真实 Docker Phase02 的 42/42 独立由当前 SHA 日志支持。整体保持 NO_GO。TRAE 宝 review request remains pending with the same marker.


## TRAE 宝独立视觉验收 XRAY-VISUAL-QA-148F1239-20261130（已按标记匹配，2026-11-30）

- 反馈首行完整匹配标记 `XRAY-VISUAL-QA-148F1239-20261130`，且来自 TRAE 宝直接会话中本 Agent 刚发送的消息；没有关联左侧栏其他任务或其 OpenWrt DoH 反馈。
- TRAE 独立重算 manifest 的 49 PTY 与 49 PNG SHA，全部匹配；候选 build SHA、Phase02 42/0、Go/i18n 38 项/226 条目录及五张参考图 SHA 均与归档值相符。独立确认 GeoData 六语结果页只有一条 `0` 返回提示，六语真实按键链为 Home→Maintenance→Components→GeoData status→Components→Maintenance→Home。此单项修复标记已验证。
- 总体 NO_GO：18 屏为 6 个部分、12 个缺页、0 个完整。缺 home-narrow/new/legacy/fault/relay、users/add-user/remove-preview、result-ok/error/partial、ASCII；只有健康首页、英语首页、端口预览、端口取消、维护、语言页为部分证据。
- 视觉设计仍有实质偏离：首页青色标题和独占版本行、3–4 条不等宽灰色状态条而非单状态卡、全粗体纯文本菜单、无服务状态点/协议安全摘要/证书天数；语言页仍为 `*` 编号列表；端口页缺当前→新端口影响卡；取消页缺状态结果卡；GeoData 结果页缺父级面包屑，状态块不等宽且返回栏是裸文本。总体局部背景已存在但没有形成参考图要求的卡片化与分区秩序。
- 证据全部是 80×24。PNG 为终端单元格重建，不是物理截图；中文宽字符/波斯 RTL 字形不可信，`home-zh` 和 01 首页参考图未能目视；端口预览 PNG 实际截到确认页。不得使用这些图宣称视觉 Go。
- `menu-coverage.json` 已据此只把当前候选有证据的六个 screen 标为 PARTIAL，其他十二个标为 NOT_RUN，并将旧候选证据另存为 historicalEvidence，不算作本候选覆盖。


## 最终候选 59d98ee4：独立审查记录（2026-11-30）

- `<redacted-host-path>` 对二进制 SHA-256 `59d98ee46f52c2306c1b1e3688b4187a58afe219c7aa76fd78fa04b021ec5a06` 做只读复核：37/37 首页矩阵文件 SHA 匹配；`home-ascii` 实际 80×24、不符合契约 40×24；用户列表仅一条 `0 Back`，脚本实际输入 `0` 后观察到上层菜单；相同候选 Phase02 为 42 passed / 0 failed。结论仍 **NO_GO**，并逐屏列明 12 部分、6 未运行、无完整通过页。
- `<redacted-host-path>` 对前一候选 9c94 复核了 18 屏缺口与用户操作栏/结果闭环等 NO_GO。对应发现已用于用户列表补丁和最终 QA 口径；它不是 59d 的第二份正式整体验收。
- `<redacted-host-path>` 本轮对六语 catalog 与自动翻译 workflow 相关修改运行 40 项 Python i18n tests、catalog 校验、`go test ./internal/i18n` 与 workflow safety check；报告其结果通过。已纳入 Go 总测试后，仍未解决所有六语菜单交互/持久化视觉验收缺口。
- `<redacted-host-path>` follow-up 因 agent 使用额度限制未执行；没有把此项记为通过。
- TRAE 宝通过其 TRAE 宝工作台 composer 收到任务 `XRAY-VISUAL-QA-59D98EE4-20261130`。TRAE 回复中确认同一完整标记，并说明会继续核对 candidate SHA、用户列表单一返回项和证据绑定；随后显示“已派出去审 59d98ee4”。截至账本更新时正式审查仍在进行中，未看到带完整标记的最终审查正文，故状态是 **PENDING**。历史 9c94 和 148f 的 TRAE NO_GO 只属旧 SHA，未转记为 59d 的独立正式判定。

- 为确保业务证据绑定确切产物，主 Agent 修改 Phase02 runner 支持只读预构建二进制参数；实际容器内 hash 在 E2E 前核对为 59d SHA，版本匹配，42/42。Bash `-n` 检查通过；新日志 `evidence/business/update-menu-20261130/final-candidate/phase02-59d98ee4-exact-binary.log`。

## TRAE 宝正式视觉验收 XRAY-VISUAL-QA-59D98EE4-20261130（最终结论，2026-11-30）

- 主 Agent 在 TRAE 宝直接会话中提交唯一标记 `XRAY-VISUAL-QA-59D98EE4-20261130`，包含项目本地路径和候选 SHA。只将反馈首行及标题含同一完整标记的正式答复关联到本任务；TRAE 宝已确认自己审查的是精确 SHA 的 follow-up，不把其早前接单消息当作 QA 结论，也未触碰侧栏会话。
- 正式反馈确认：用户页只显示一个 `0 Back`，按键顺序返回用户页父级和首页；GeoData 单一返回项路径通过。Phase02 日志 hash 链闭合：启动前构建哈希、容器内 `/bin/idleleo` SHA、版本、42/0 结果均相符；早先聚合清单的 155/155 文件 hash 匹配。
- TRAE 判定 18 屏为 11 个 PARTIAL、7 个 MISSING、0 个 FULL，最终 **NO_GO**。缺失包括 `home-new/home-legacy/home-fault/home-relay` 和 `result-ok/result-error/result-partial`。用户页同屏 A/S/U/R、标题/摘要、输入提示一致性、结构化事务取消与结果、首页协议/安全/证书摘要、语言当前项样式、端口前后值/数据面验证及整体分层视觉仍有差距。PNG 对 CJK/RTL 的字形证明力不足；端口当前只有预览/取消。TRAE 的 FAIL_OPEN 定性经本 Agent 真实复跑后不成立：Phase04 测试仍 42/1 失败，但失败源于 fixture/断言预期 degraded、而既有 Go 契约要求 failed 并落告警；见复跑证据。该测试失败仍未关闭。
- 审查还指出旧 PTY 容器 84189 与 SHA 记录容器 86613 不同，旧 PTY 集合未记录容器 `/bin/idleleo` hash，故旧集合的产物绑定属于自声明；该二进制也没有提交，dirty worktree 可复现性未证明。
- 审查后追加了精确二进制真实 Phase02 复跑和 ASCII 40×24 无 ANSI PTY，但 40×24 ASCII 运行时复用另一个容器 92415；只有该会话有容器内候选 hash 证据。其余 36 条矩阵仍明确标为未记录容器内 hash。复核新增证据没有改变上述 NO_GO。详细 evidence 在 `evidence/business/update-menu-20261130/final-candidate/phase02-59d98ee4-ascii-exact.log` 和 `evidence/pty/candidate-20261130-59d98ee4/`。

## 2026-11-30 终端收口轮（候选 52b8badd，无子 agent）

- 本轮未派生子 agent；主 Agent 直接完成源码、词条、测试与 PTY 采集。改动集中在 `internal/cli/menu.go`、`internal/cli/menu_terminal.go`、`internal/cli/menu_test.go`、`internal/i18n/catalog.json`、`i18n/go/catalog_keys.json`。
- 真实执行：`go vet ./...`、`go test ./...`、`go test -race ./internal/cli`、Python i18n 40 项全部通过；日志 `evidence/business/terminal-final-20261130/`。候选 SHA `52b8badd0e0b4b63c1095cdadfce2c76d8f5de53dd4392e412659ef3b17b9c83`，重建两次 SHA 一致。
- PTY：`evidence/pty/candidate-20261130-52b8badd/` 含 6 段真实 ANSI transcript 与 manifest（绑定候选 SHA 及文件哈希），覆盖未安装首页/安装指引、40 列未安装、中转首页与分类 2 阻断、语言 ✓ 当前、健康首页、用户页 A/S/R 与选择。
- 阻断：home-fault 仅单测无故障服务 PTY；home-legacy 缺可信旧版 fixture；result-ok/error/partial 未用新二进制重采；用户 U 未实现；语言持久化重启未验证；端口应用后数据面/回滚未做；Phase04 fixture 预期冲突未关闭。总体验收仍 **NO_GO**。

## 2026-11-30 整合轮（候选 47a39782；并行 worker 产出由主 Agent 接收）

- 16:02–16:37 期间另一 worker 将未提交产出写入同一工作树：`internal/cli/menu.go`、`xray.go`、`menu_daily_data.go`、`menu_test.go`、`internal/app/app.go`、`internal/deploy/edit.go`、`go.mod`、`catalog.json`、`tests/go-parity/phase04/run_phase04.sh`。主 Agent 未在这些文件上并发改写，先等待写入稳定（6 分钟无变化），再做整合验证。
- 整合验证：`gofmt` 无输出、`go build ./...`、`go vet ./...`、`go test -count=1 ./...`、Python i18n 40 项全部通过；候选 SHA `47a3978223e7a9d82bcccb8c8103ff4aa80c359cd82c41442c7fb3ad959968db`。
- 新能力：旧版只读发现页 M/B/D；用户 U 凭据修改（默认取消、systemd 受信重载）；公有端口直连拓扑同时修改 inbound 端口。
- 新 PTY：`evidence/pty/candidate-20261130-47a39782/` 8 段，含 legacy 与 U 取消；UUID 已脱敏。18 屏 14 PARTIAL / 4 NOT_RUN / 0 FULL，仍 **NO_GO**。
- 阻断：home-fault 真实故障、result 端到端、端口数据面/回滚、六语矩阵、Phase04 独立业务复跑与最终 CI 绑定仍未完成。

## 2026-11-30 云端验证缺陷修复（候选 9dbb1040）

- 输入：云端在 `bb400289` 的六语 × 40/80/120 矩阵报告 1 真 bug（ASCII Wrap 丢 ASCIIText）与 3 处 40 列超宽（zh 页脚 padding、fr 动作徽标、ru 维护长标签）。
- 修复仅限 `internal/cli/menu_terminal.go`、`internal/cli/menu.go`、`internal/cli/menu_terminal_test.go`；未动业务屏。
- 验证：build/vet/全量 go test PASS；PTY 14 段（六语 40 首页、en/zh 80、ru 120、ru 维护 40、3 个 ASCII 页）；宽度全部 ≤ 上限，ASCII 页无非 ASCII；en 80 字节哈希与上一轮一致。
- 证据：`evidence/pty/candidate-20261130-9dbb1040/`（含 measure.py）。18 屏与 NO_GO 不变。

## 2026-11-30 Docker 真实屏幕覆盖轮（候选 b23410e0）

- 环境：`ubuntu:24.04` systemd 容器（`--privileged --cgroupns=host`），Xray 26.11.9，nginx 1.24.0；容器内 `/bin/idleleo` SHA 每轮启动时与主机核对为 `b23410e0…`。
- 源码改动仅 `internal/cli/menu.go`：备份创建/恢复在真实 root 且 InContainer 时补 `--container`。修复前容器内备份返回 exit 2，修复后生成真实归档。
- 验证：gofmt 干净；golang:1.27.4-bookworm 内 `go vet ./...`、`go test -count=1 ./...` 通过；容器 round1 37/0、round2 60/0、round3 8/0、round4 7/0，共 112 项检查。
- 证据：68 段 PTY（`evidence/business/terminal-final-20261130/{pty,pty-round2,pty-round3,pty-round4}/`）、`manifest.json`、`logs/round*-run.log`。覆盖 18 屏全部、维护子页、真实签名更新、备份/恢复预览、卸载/重装、证书、doctor、用户 A/S/U/R 数据面、端口应用/回滚、语言持久化、ASCII。
- 18 屏更新为 18 PARTIAL / 0 NOT_RUN / 0 FULL，仍 **NO_GO**。
- 阻断：relay 未跑 TCP 转发；legacy 为文件 fixture；仅 arm64；RTL/Windows/手机 SSH/独立 VM/公网 ACME 未测；PNG/screen 为 PTY 转录；独立视觉签收与 Phase04 fixture 断言冲突未关闭。

## 2026-11-30 数据面与冲突收口轮（候选 b23410e0）

- 状态：整体仍 NO_GO；18 屏仍 18 PARTIAL / 0 NOT_RUN / 0 FULL。本轮未改产品功能，只补证据并关闭 Phase04 冲突。
- Relay：双容器真实转发（后端 Reality 8443，前端产品 managed nginx relay 9443）。真实 Reality 客户端成功；后端进程停止时数据面失败但浅层 doctor/首页仍显示 Nginx active，只有 `doctor --deep --client-probe` 报 relay-probe fail；后端容器停止时 nginx -t/服务/客户端均失败。28/0，证据 `evidence/business/terminal-final-20261130/relay-round5/`。
- Legacy：仓库真实 `install.sh` M1 Reality 活体安装；`bridge audit` convertible、`prepare` PREPARED（recovery=install.sh）、`validate` VALIDATED、`activate` COMMITTED；迁移后 xray active 且真实客户端通过。23/0，证据 `evidence/business/terminal-final-20261130/legacy-round6/`。
- Phase04：当前 runner 期望 `failed+certDomain`，与 Go fail-closed 契约一致；精确候选 b23410e0 重跑 44/0。旧 42/1 来自旧 runner 的 `degraded` 期望，按 runner 期望一侧关闭；未放宽断言。证据 `evidence/business/terminal-final-20261130/phase04/run.log`。
- 账本：76 段 PTY、163 项终端检查（112+28+23）+ Phase04 44；`menu-coverage.json` 新增 3 条 businessEvidence 与 `notEvaluated`（amd64/RTL/Windows/手机 SSH/独立 VM/公网 ACME/物理截图，含复测步骤）。
- 提交前已删除含真实 UUID/URI 的 relay backend share JSON；其余日志已 REDACTED。未合 main、未打 tag、未发布。


## 2026-12-01 终端收口 02（二进制 91ca221d；源码本地未推送）

- 主 Agent 直接完成；改动：`internal/cli/menu.go`、`internal/cli/menu_daily_data.go`、`internal/cli/menu_daily_data_test.go`、`internal/cli/menu_test.go`、`internal/doctor/doctor.go`（导出 `ParseRelayConf`）、`internal/i18n/catalog.json`、`i18n/go/catalog_keys.json`。
- 验证：gofmt 干净；build/vet/全量 test/race 通过；linux/arm64 二进制 `idleleo` SHA `91ca221dece6b5b789da5e51f4a365280964ddda510bd2679d5a3079302e8dd3`，`idleleo-recover` SHA `cd2b12187192612d03fd35753dbfdccb1c9c6dd2836d937395250b3e6509371c`。
- PTY：`evidence/pty/closeout02-20261130/` 9 段 transcript + PNG；覆盖首页分层、证书 due、relay 未验证、legacy、未安装、ASCII 40×24。
- 未闭合：U 数据面、端口前置拓扑、GeoData 刷新、备份验证/恢复、六语全矩阵、独立视觉签收；整体 NO_GO。
- 未推送；工作树 26 个历史未跟踪证据目录保留。

## 2026-12-07 当前候选独立视觉 QA 记录（d036074b）

- 主 Agent 将正式 5 张“局部分层背景”参考图、`SCREEN_SPEC.md`、`screens.json`、最新候选视觉映射和 18 屏 PTY 证据同步给独立只读 QA `full18_review`；另由独立只读 QA `result_shortcut_visual_qa` 复核结果快捷键页。
- QA 按 18 个契约 ID 逐一核对真实运行截图与语义：16 PASS、`home-relay` 以 c07430190 证据做影响分析复用（未冒称本候选实拍）、`language` PARTIAL（真实 RTL/bidi 终端布局未证明）。
- QA 指出并复核修正了输入页/预提交确认页/提交结果页/用户取消页的截图语义映射；修正帧来自候选 `d036074b` 的真实 Docker/Xray PTY，取消前后配置摘要相同。结果页仍准确标明客户端未验证；真实失败页保留“回滚请求未验证”的保守状态。
- QA 认为分层状态区、操作区、快捷键区层级清晰，窄终端单列合理；确认截图中的语言 glyph 回放不构成 native bidi 验证。该记录是独立证据审查，不是负责人最终视觉签收，也不代表 Goal 通过。
- 详细逐屏结论见 `codex-terminal-productization-go-20261201/visual-review-d036074-20261207.md`；结果页复核见 `result-shortcuts-recheck-20261207.md`。
