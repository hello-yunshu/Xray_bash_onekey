# 逐条验收账本（第四阶段）

> 2026-12-06 增量复验已补齐当前候选的 `result-partial` 运行证据，并纠正该页快捷键的覆盖范围。见[独立复验](final-round4-reverify-20261206.md)。

判定口径：**PASS** = 有本轮候选产生的可复算证据；**FAIL** = 实测未达要求；**OPEN** = 环境不可构造或
UI 不可触发，或差异需负责人裁定，已留下实际产物但不算已验证；**BLOCKED** = 缺凭据/依赖；
**复用** = 按影响分析沿用前一阶段证据，并给出新代码边界与复用理由。

候选：`516489b63` / `idleleo` `3af6995e…` / `idleleo-recover` `60a5accf…`。
证据根：`evidence/business/terminal-round4-20261205/`（206 个文件，复扫 0 命中）。
上一阶段账本 [acceptance-ledger-round3-20261204.md](acceptance-ledger-round3-20261204.md) 原样保留，
其 18 屏矩阵与逐条判定仍是历史记录；本文件只增不删，凡沿用第三阶段证据的都在 H 段写明理由。

## A. 接管与基线

| # | 要求 | 判定 | 证据 |
| --- | --- | --- | --- |
| A1 | 检查本地、`.223` 工作副本、远端分支与最新提交 | PASS | 本地 HEAD = `origin/work/go-hardening-parity-20261119` = `516489b63`；接管时为 `cf8fd9b52` |
| A2 | 保护既有工作区与未跟踪证据 | PASS | 43 条 `…-20261129/` 未跟踪路径全程未 `add`、未修改；本轮提交只含本轮文件 |
| A3 | 读 `final-reverify`、`README-round3`、`acceptance-ledger-round3`、`reverify-round3`、i18n 逐行账本、`source-contracts/` 与 5 张局部分层背景图 | PASS | 均已读；契约原文引用见 B2、B13 |
| A4 | `.223` 上独立工作目录 | PASS | `~/r4-work`（迭代）、`~/r4-freezeC`/`~/r4-freezeD`（干净导出）、`~/r4-harness`、`~/r4-frames2` |
| A5 | 记录相对 `cf8fd9b52` 的改动 | PASS | `candidate-round4-20261205.json` 的 `productCommits`（4 条）与 `superseded`（2 条） |
| A6 | 检索 `AGENTS.md` 并记录范围 | PASS | 第三阶段已记 5 处范围均不存在；本轮未新增目录约定 |
| A7 | 构建/集成/批量 PTY 只在 `.223`；本地只做轻量复核与渲染 | PASS | 构建与 PTY 全在 `.223`；本地只跑 `gofmt`/`go test`（容器内）与帧渲染 |
| A8 | 入口替换/端口/证书/服务重启只在一次性容器 | PASS | `idleleo-r4f/r4g/r4i`、`rtl-final`；均 `--privileged` 一次性容器，宿主与生产 VPS 未触碰 |
| A9 | `.87` 仅在确有不同架构/终端能力时使用 | PASS | 本轮探过 `.87`（见 E4），未在其上执行任何改动 |
| A10 | 不扩大授权、不改验收标准、不自我签收 | PASS | 本账本判定与报告“需负责人裁定”章节；视觉签收仍为未签署 |

## B. 详情页快捷键（第 1 项）

| # | 要求 | 判定 | 证据 |
| --- | --- | --- | --- |
| B1 | 找出只接受 `0` 的页面 | PASS | 只读详情/结果/取消类页面原先只认 `0`：证书状态详情、结果页与取消页、配置编辑详情、端口详情与链接页、迁移阶梯、二级分组页（页脚已宣传 `?`/`L` 却落 `menu.invalid`）。复现转录在 `before/` |
| B2 | 按契约确定必须支持 `?` 与 `L` 的页面 | PASS | `source-contracts/GOAL.md:41`「菜单 0 返回、主页 0 退出、L 语言、? 当前页面帮助；输入字段的取消必须明确并一致」；`SCREEN_SPEC.md:11`「局部上下文帮助；0/返回/退出语义稳定」。据此把“导航级页面”定义为必须支持的范围，确认页不在此列 |
| B3 | 用现有导航实现，不新造导航 | PASS | 新增 `menuNavKeys` 复用既有 `printHelp` 与 `chooseMenuLanguage`；`menuReadonlyPage` 只负责帧与按键，未引入第二套导航 |
| B4 | 先复现 | PASS | `before/redacted/repro-users-question-zh`（`?` 后掉到根级 `0 返回上一级`）、`repro-users-language-zh`、`probe-cert-q`（`无效选项`）、`probe-adduser-question-as-name`（`?` 被当用户名，直达 `操作确认`） |
| B5 | 再修复 | PASS | `69f997ca4`（页脚与可执行键一致）、`d67c4a30a`（会话内语言）、`516489b63`（整页随语言重建） |
| B6 | 真实 PTY 跑通 | PASS | `flows/users-shortcuts.png`、`flows/cert-detail-shortcuts.png`、`flows/input-page-shortcuts.png` 六格链路；`verify-*`/`input-page-*` 共 30 条转录在 `redacted/` |
| B7 | 帮助后返回原位 | PASS | `verify-users-help-return-zh`、`verify-cert-status-help-return-zh`、`input-page-help-return-zh` 三帧都回到原页，不再是根级 |
| B8 | 切换语言后的导航 | PASS | `verify-users-after-language-en`（同一用户管理页、纯英文）、`verify-cert-status-after-language-en`（证书状态页、纯英文）、`verify-cert-menu-return-en`（`0` 回到**英文**上级菜单）、`input-page-after-language-en`（输入页正文与页脚同语） |
| B9 | `0` 返回 | PASS | 上述四帧的末态；证书页 `0` 回到证书管理而不是用户列表（`menuDetailPageBack` 的 backKey 语义保留） |
| B10 | 非法输入 | PASS | `verify-cert-status-invalid-zh`（`x` 被拒、页面保留）；`input-page-help-zh`（`?` 不再被当成用户名，字段仍空） |
| B11 | 只读页零写入 | PASS | `redacted/zero-write.txt`：`identical=True`（帮助+切语言前后配置 SHA-256 一致）；`redacted/input-page-zero-write.txt`：`identical=True`（取消输入页不写配置） |
| B12 | UI 只宣传可执行的快捷键 | PASS | 每个宣传的键都有分支：`menuNavKeys` 接在 `menuReadonlyPage`、`menuReadInputPage`、用户页、配置编辑页、迁移阶梯；确认页反过来把 `?`/`L` 从页脚去掉（`menu_install.go` 两处），因为确认页除 `1` 外一律按 No |
| B13 | 记录契约含糊范围（页面 + 原文） | PASS | ① `SCREEN_SPEC.md` `### 添加用户 · 简化输入 (add-user)` 页脚原文 `0 取消    ? 帮助`（无 `L`），产品页脚为 `0 取消 · ? 帮助 · L 切换语言`；② 结果/取消类参考屏原文只有 `0 返回节点管理` / `0 返回用户管理`（`SCREEN_SPEC.md` 结果屏段），产品为 `0 返回 · ? 帮助 · L 切换语言`。两处都按 `SCREEN_SPEC.md:3`「具体颜色、数字以外快捷键可按现有实现微调」保留，是否算达标交负责人裁定 |
| B14 | 同一帧内不得混用两种语言 | PASS | 缺陷由本轮 PTY 发现并修复（`516489b63`）：原先输入页/取消页/详情页的正文按进入时语言构建，只有页脚跟随切换，出现「英文页脚 + 中文正文」 |

## C. 剩余英文 CLI 文案（第 2 项）

| # | 要求 | 判定 | 证据 |
| --- | --- | --- | --- |
| C1 | 逐条复核 40 条保留英文的记录 | PASS | 40 = 34 条菜单不可达的 CLI 参数路径 + 6 条被 go-parity 英文断言钉住的 stderr 文案（第三阶段账本 C1）；本轮逐条重看：18 条信息类文案本地化，其余按机器输出/契约保留，见 C4 表 |
| C2 | 安全本地化人类可读文本 | PASS | 新增 12 个 catalog 键（`cli.usage.*`），覆盖 18 条仍在源码中发出的参数校验文案、22 处调用点；词条在 `internal/i18n/catalog.json`，六语齐备 |
| C3 | 保持机器输出/JSON/错误码/退出码/stdout-stderr 契约 | PASS | 只在 `fail()` 的 `UsageError` 单点替换（`internal/cli/cli.go`），退出码仍 2；`cli-i18n/cli-i18n-check.txt` 显示六语译文 `rc=2`，而 `unknown flag: --bogus`（`rc=2`）与 `stats query requires root`（`rc=5`）保持英文（首次在宿主直接调用得到 `rc=127`，作废并保留为 `cli-i18n-check-attempt1-host-rc127.txt`；有效结果在容器内以 `nobody` 重跑，见 `cli-i18n/README.md`）；`Go production parity release qualification` 等 8 条 workflow 在最终提交全绿 |
| C4 | 逐条记录来源、调用者、处置与证据 | PASS | 见下方「C4 逐条处置表」与 `i18n/go/user_messages.json` 允许清单（每条形如“机器可解析的 key=value 行”“go-parity 套件钉住该英文 token”） |
| C5 | 不得改测试断言把缺口算通过 | PASS | 本轮提交只动 `internal/cli/*.go` 与 `i18n/`，未改任何 `*_test.go` 或 `tests/`；`git show --stat 516489b63 09629fed5` 可核 |
| C6 | 需业主批准的行为差异入账 | PASS | 见 H 段「需负责人裁定」：结果/取消页新增 `?`/`L`；输入页新增 `L`；取消输入页不再追加“无效选项”提示 |
| C7 | 在线增量翻译 | BLOCKED | 见 D 段 |
| C8 | 六语一致与离线校验 | PASS | 636 键 × 6 语言，`fa` 条目 636；`go test ./internal/i18n/` 通过；`check_go_user_messages.py` → `Go user-message source scan passed`；`check_go_i18n_workflow.py` 通过 |

### C4 逐条处置表

| 类别 | 条数 | 处置 | 证据 |
| --- | --- | --- | --- |
| 参数校验文案（10 条精确匹配） | 10 条文案 / 14 处调用 | 本地化（`cli.usage.overwrite/privateKeyEmpty/privateKeyTooLarge/privateKeyMutual/qrJSON/relayTarget/apiRealRootService/realRootService/realRootServiceHot/managedSystemdOnly`） | `internal/cli/usage_i18n.go`、`cli-i18n/cli-i18n-check.txt` |
| `<flag> must be an integer` 家族 | 7 处调用（`xray.go` 6、`xraylogs.go` 1） | 本地化，一个键带占位符 | 同上 |
| `cannot combine --from-config with …` 前缀家族 | 1 处 | 本地化，值原样保留 | 同上 |
| go-parity 套件钉住的 stderr | 6 族 / 8 条 | **保留英文**，理由写进允许清单：套件按英文 token 断言，翻译即改 stderr 契约 | `tests/e2e-diff/run_p2_matrix.sh`；`4dfb018e6`、`3acfc6206` 的还原记录 |
| 机器输出（JSON 字段、`key=value` 行、URI、flags、枚举、第三方原始诊断） | 允许清单 355 条 | 保留英文，逐条理由 | `i18n/go/user_messages.json::rawOutputAllowlist` |
| 菜单不可达的其余 CLI 参数路径 | 剩余条目 | 保留英文：菜单没有入口，翻译对操作者不可见，收益为零而风险落在契约上 | 同上，`kind: raw-diagnostic` |

## D. 在线增量翻译（第 3 项）

| # | 要求 | 判定 | 证据 |
| --- | --- | --- | --- |
| D1 | 检查配置项、凭据名、触发条件、安全边界 | PASS | `.github/workflows/go-i18n.yml` 的 `generate-review-artifact` 只在 `workflow_dispatch` + `github.ref_protected` 时跑；凭据为 `LIBRETRANSLATE_URL`、`LIBRETRANSLATE_API_KEY`、`AI_API_KEY`，变量 `TRANSLATION_PROVIDER_CHAIN`；`check_go_i18n_workflow.py` 通过（密钥边界与固定版本） |
| D2 | 有授权配置就跑一次真实增量回填并存脱敏证据 | BLOCKED | 本机与 `.223` 环境均无 `LIBRETRANSLATE_URL`/`LIBRETRANSLATE_API_KEY`；工作流需受保护分支上的手动触发，本轮授权不允许在他人分支上触发。未伪造译文、未向未授权服务发送仓库内容 |
| D3 | 不创建/打印/提交任何凭据 | PASS | 全流程未读取也未写入密钥；`Privacy Guard` 在 `516489b63` 的 push 与 PR 两个事件均 success |

## E. RTL / Windows / 移动端（第 4 项）

| # | 要求 | 判定 | 证据 |
| --- | --- | --- | --- |
| E1 | 盘点可用环境 | PASS | `rtl/NOTES.md` 环境表；Windows `.87`、Android `.17` 探测结果见 E4/E5 |
| E2 | 波斯语真实终端帧，同一候选 | PASS | `rtl/frame-fa-home.png`、`frame-fa-users.png`、`frame-fa-help.png`，对照组 `frame-en-home.png`；终端名/版本/尺寸/字体见 NOTES |
| E3 | 观测连写、RTL 重排、混合文本、按键可读性 | **PASS（文本层）/ OPEN（版面层）** | 连写与行内 RTL 顺序正确，数字与拉丁片段作为 LTR 片段正确嵌入；但版面按 LTR 计算：快捷键行的键位字符落到标签左侧、提示箭头 `›` 在行首、卡片与横线 LTR 锚定。是否需要 RTL 镜像属设计决策，交负责人裁定（`rtl/NOTES.md` 逐条列明） |
| E4 | Windows 终端 | BLOCKED | `192.168.3.87:22` 开放且 banner 为 `SSH-2.0-OpenSSH_for_Windows_9.5`，`:3389` RDP 开放，`:5985/:5986` WinRM 关闭；从本机与 `.223` 均无可用凭据（`Permission denied (publickey,password,keyboard-interactive)`），因此没有 Windows Terminal/ConPTY 的真实帧。未在其上做任何改动 |
| E5 | 移动端终端 | BLOCKED | `.17` 上 Android 17（`arm64-v8a`）经 adb 可达，但设备无 Termux/ConnectBot/JuiceSSH，且无内置 `ssh` 客户端；候选是 `linux/amd64`，无法在该设备执行。记录为未覆盖范围 |
| E6 | 参考渲染只作对照 | PASS | `design-reference-layered/` 未被当作运行证据；RTL 与其它对比只与真实帧比 |

## F. CI（第 5 项）

| # | 要求 | 判定 | 证据 |
| --- | --- | --- | --- |
| F1 | 最终提交上所有相关 workflow 的事件/结论/链接 | PASS | `516489b63` 上 8 条全 success：Privacy Guard（push 47487518770 / PR 47487529462）、Go CLI catalog 47487529455、Go preview qualification 47487529497、Go parity stage gate 47487529486、Go real-root change acceptance (container) 47487529482、Go production parity release qualification 47487529514、Test Install 47487529480 |
| F2 | 修掉本轮引入的回归 | PASS | `09629fed5`、`d67c4a30a` 各 8 条 workflow 全 success；`69f997ca4` 未留下 check-run 记录（紧跟的推送覆盖了它），因此不计入 CI 证据；最终 `516489b63` 8 条全 success。本轮没有出现红过的 workflow |
| F3 | 候选变更后从干净精确提交重建两个二进制 | PASS | `~/r4-freezeC`、`~/r4-freezeD` 两次 `git archive 516489b63` 构建，`idleleo` 同哈希 `3af6995e…`，`idleleo-recover` 同哈希 `60a5accf…` |
| F4 | 记录源码 SHA / 二进制 SHA-256 / 镜像 digest / 构建参数 | PASS | `candidate-round4-20261205.json` 的 `build` 段（含 `golang:1.27.4@sha256:6c84d962…`、`CGO_ENABLED=0`、`GOARCH=amd64`、`-mod=vendor -trimpath -buildvcs=false`） |
| F5 | 证据提交与产品提交分离 | PASS | 产品 4 条（`69f997ca4`、`09629fed5`、`d67c4a30a`、`516489b63`）；证据与文档单独一条 `5e23f6392` |
| F6 | 证据提交本身的事件/结论 | PASS | `5e23f6392` 上 8 条同样全 success：Privacy Guard（push 47491044034 / PR 47491058300）、Go CLI catalog 47491058265、Go preview qualification 47491058292、Go parity stage gate 47491058309、Go real-root change acceptance (container) 47491058512、Go production parity release qualification 47491058293、Test Install 47491058323。首版证据在宿主上跑 CLI 检查拿到 22 个 `rc=127`，推送前已改正为容器内非 root 重跑，Privacy Guard 两侧因此都是绿的 |

## G. 冻结与交付

| # | 要求 | 判定 | 证据 |
| --- | --- | --- | --- |
| G1 | 所有截图/转录可追溯到该候选 | PASS | 容器只读挂载 `3af6995e…`（`sha256sum` 与 `candidate-round4-20261205.json` 一致）；`frame-manifest.json` 与候选段绑定；`rtl/NOTES.md` 记录同一哈希 |
| G2 | 保留失败与重跑记录 | PASS | `before/`（改前复现）、`redacted/result-error-*`、`rtl/NOTES.md` 的失败尝试表；被取代候选 `d67c4a30a`（`9d64800c…`）记在 `superseded` |
| G3 | 脱敏后产出 SHA-256 索引并复扫 | PASS | `evidence-index-round4-20261205.json`：206 文件、108 个文本文件、6 类规则、0 命中；`SHA256SUMS` 205 条可 `sha256sum -c` |
| G4 | 中文主入口串联全部交付物 | PASS | `README-round4-20261205.md` |
| G5 | 可独立目录校验哈希并重跑关键路径 | PASS | `reverify-round4-20261205.md` 逐条命令 + 预期输出 |
| G6 | 逐项写清 PASS/FAIL/OPEN/BLOCKED 或复用理由 | PASS | 本账本 |
| G7 | 对照参考图说明关键页改前/改后、真实交互、合理终端适配 | PASS | `before-after/` 5 组 + `flows/` 3 组；`rtl/NOTES.md` 的版面差异 |
| G8 | 快进推送授权分支，不强推/不合并主线/不打标签/不发版 | PASS | `git push` 为 `d67c4a30a..516489b63` 快进；未合并 `main`、未打标签、未发版 |
| G9 | 不操作生产 VPS | PASS | 只在 `.223` 的一次性容器内做系统写入 |
| G10 | 视觉最终签收由负责人完成 | PASS | 状态：未签署；本账本不代签 |

## H. 复用第三阶段证据（按影响分析）

| 复用项 | 旧证据 | 新代码边界 | 复用理由 |
| --- | --- | --- | --- |
| 18 屏矩阵中的 `home-legacy`、`home-relay` | `terminal-final-20261205/{home-legacy,home-relay}.png` | 首页旧版/中转分支本轮未改（只改了导航键与页脚构建方式） | 页面结构、入口与文案键均未动；本轮 `home-*` 通用帧已重出 |
| `result-partial` | 第三阶段 OPEN + 单测 `TestPublicPortCommittedResultDoesNotClaimConnectivity` | 结果页标签与页脚本轮有改动（新增 `?`/`L`） | 状态本身仍不可在容器内稳定构造，保持 OPEN；本次改动只影响页脚，不改变“提交≠连通”的断言 |
| i18n 缺口账本 | `terminal-round2-20261203/i18n/i18n-gap-ledger.csv` | 本轮新增 12 键 | 账本是输入，处置与证据是本轮产物 |
| 端口业务方法学 | 第三阶段 `business_capture.sh` 与断言口径 | 脚本未改，容器与二进制作换 | 同一脚本、同一断言，换候选重跑即得新证据 |

## I. 计数口径

- 帧：77 张（18 屏 + 快捷键链路 + 尺寸/语言/降级变体），改前 8 张，对比图 5 组，交互链 3 组
- 转录：77 条（已脱敏）+ 改前 8 条
- 业务断言：9 份产物，含监听/服务态/配置 SHA-256/Reality 握手四类硬断言
- RTL：4 张真实终端帧（3 波斯语 + 1 英文对照）
- 证据文件：206 个；文本复扫 108 个、0 命中
- i18n：636 键 × 6 语言；本轮 +12 键、+18 条文案、22 处调用点
- CI：最终提交 8 条 workflow 全 success

## J. 2026-12-06 首页与取消页定向收尾

本节是候选 `idleleo` SHA-256 `1819ef654c5f50c4cf3b49f3ab27c70db661e859518c0563d22c329f4f7ca2ed` 的增量记录；不覆盖/改写 Round 4 冻结候选及其历史结果。完整说明见 [终端首页与取消反馈收尾](terminal-home-refinement-20261206.md)，原始运行证据和哈希见 `evidence/business/terminal-home-refinement-20261206/`。

| # | 验收项 | 判定 | 证据 / 限制 |
| --- | --- | --- | --- |
| J1 | 首页去掉冗余已安装状态与不适用服务；健康绿仅用于符号；健康双服务适宽并列、异常保持逐服务语义 | PASS（代码与单测）；PARTIAL（实拍） | `go test ./...`、`go vet ./...`、CLI/Deploy race 通过；真实 Xray-only 80×24 英文帧通过 QA。双服务及中转/故障拓扑未在本轮真实截图，不作通过声明。 |
| J2 | 输入取消保留任务上下文、单一未更改结果，并阻止继续写入 | PASS | 真实 Docker/PTy 添加用户输入中取消，最终帧独立只读 QA 通过；同一容器 `config.json` 前后 SHA-256 相同；用户列表仅作展示、容器已销毁。 |
| J3 | Go 检查、候选构建、用户文案扫描 | PASS | 固定 Go 1.27.4 摘要镜像；全量 `go vet`、`go test`、CLI/Deploy race、静态构建、gofmt 和用户文案扫描日志见新证据目录。候选 SHA-256 为 `1819ef65…`。 |
| J4 | 截图/PTY 日志脱敏、索引与哈希可核验 | PASS | 新目录 `evidence-index.json` 44 文件、32 文本文件、0 凭据命中；`SHA256SUMS` 全项通过。PTY 帧由真实运行转录经 ANSI/VT 渲染重建。 |
| J5 | 18 屏、双服务/故障/中转变体、多终端矩阵、负责人最终视觉签收 | OPEN | 本轮只读 QA 只通过英文 80×24 首页和添加用户取消页。40 列中文已在本轮候选 PTY 收帧；底栏宽度、宽屏告警色及拓扑截图仍有剩余差异/覆盖缺口。签收仍由负责人完成，本节不代签。 |
| J6 | 推送后 CI 与首次门禁失败处置 | PASS（记录首败并修复后重跑） | 首次 `9babc10b9` 的 Privacy Guard 与 parity gate 因构建主机路径失败；匿名化后 `aff24da3b` 的 8/8 Actions 全 success。`46dd4a345` 的 Test Install 安全回归首跑检测到 runner 系统 stamp 文件变化，失败 job 第 2 次通过；相同不稳定问题后由 J7 修复。失败、修复与所有运行 ID见新报告「CI 与失败记录」。 |
| J7 | S1 拒绝入口测试与主机后台写入隔离 | PASS | 在 `8d6268634` 上重复遇到 runner 创建 `var/lib/logrotate/status`，与前一轮的 xfs stamp 一样，都是被测进程之外的系统树创建。为保留完整快照、不加排除路径，S1 原测试改在一次性 Ubuntu 24.04 Docker 根文件系统运行；`.223` 实跑 PASS，`b3e0e94e6` 的 Test Install/security-regression 也通过，且该提交 8/8 workflow 全 success。 |

## K. 2026-12-06 relay、端口反馈与最终目录门禁收尾

完整增量结果和未完成项见[当前收尾状态](closeout-status-20261206.md)；真实 PTY 与屏幕证据见 `evidence/business/terminal-menu-polish-20261206/`。产品提交 `c07430190` 的二进制 SHA-256 为 `f6714057…`。目录元数据随后在 `4aa4539455abad8780b3cc452b8205e7a05f8c2e` 修正；修正不改变运行时文案、业务代码或布局。

| # | 验收项 | 判定 | 证据 / 限制 |
| --- | --- | --- | --- |
| K1 | relay 首页与安装结果定向排版 | PASS（定向修改）；OPEN（整体签收） | relay 健康状态符号单独着色；移除重复端口和不适用技术描述；安装版本信息改中性提示而保留 actionable warning。真机 Docker/Nginx/HTTP 客户端日志与 80×24、40×24、中文屏见 `terminal-menu-polish-20261206`。 |
| K2 | 端口失败文案 | PASS（预检拒绝）；OPEN（真实失败帧） | 9443 被预检占用时直接提示替换公开端口；该界面不是运行时回滚画面，不能替代事务回滚证据。 |
| K3 | 独立视觉审查 | PASS（4 个受影响页面的局部 QA） | QA 对照参考图、`SCREEN_SPEC.md` 与 `screens.json`；原因、下一步和按钮仍有少量重复。负责人签收未完成，全 18 屏不据此判通过。 |
| K4 | Go catalog sourceHash | PASS | `4aa4539455` 将摘要更新为工具要求的源句+上下文+格式签名摘要；此前 `c07430190` 的 Go CLI catalog CI 失败已保留，不隐藏。修复后的 Go CLI catalog run 47665563807 成功。 |
| K5 | 最新提交 CI | PASS | `4aa4539455` 上 PR 7 条（CLI catalog、preview、real-root、production parity、stage gate、Test Install、Privacy Guard）均成功；push Privacy Guard 47665547257 成功。运行链接见 `closeout-status-20261206.md`。 |
| K6 | 精确提交构建哈希 | OPEN | `.223` 当前 SSH 鉴权拒绝连接，本机无 Go；上一 `c07430190` Ubuntu 构建证据可按影响复用，但未声称得到 `4aa4539455` 新二进制 SHA。需在 Ubuntu 恢复后重建并补入候选清单。 |
| K7 | 完整 Goal | OPEN / BLOCKED | 负责人视觉签收、最新候选完整 18 屏审阅、在线增量翻译凭据、Windows/移动终端实测仍未完成；RTL 无 bidi 终端的布局限制仍注明。 |
| K8 | 证据脚本隐私与安全回归 | PASS（修复后 CI 通过） | `e71704c37` 的 evidence hygiene 检出 capture harness 固定主机路径（47666282696）；`47df33f1c` 检出 sanitizer 协议字面量；`f101dc1a8` 检出报告中的转义示例（47667537209，78/1）。路径改为参数、协议/ESC 模式动态构造、报告去除字面示例，脱敏合成夹具 PASS、索引重算；`731393c62` 的 Test Install、Privacy Guard、其余五条 PR workflow 与 push Privacy Guard 全部 PASS。门禁规则未更改。 |

## L. 2026-12-07 最新候选重建与端口结果快捷键复验

本节更新 `.223` 可达性及候选资格状态。产品提交 `d036074b1c8bb1cbc500ef106c32b3848cf7a140` 在独立干净 worktree 上构建，`idleleo` SHA-256 `d0aa6bfd86c76c155644b7c43e6dffe7891abc78325c02e3c7a57b5d80ad58a7`；恢复工具 SHA-256 `60a5accf141405bd88169270277238693f27c040bb72900f4b5efe4e1faf0739`。Go 全量测试、vet、CLI/Deploy race、六语 catalog check 和 44 项翻译工具测试均通过，原始日志列于 `evidence/business/terminal-result-shortcuts-20261207/evidence-index.json`。

| # | 验收项 | 判定 | 证据 / 限制 |
| --- | --- | --- | --- |
| L1 | 当前分支精确产品提交干净检出与构建 | PASS | Ubuntu `.223` 的 detached worktree 精确提交 `d036074b`；Go 1.27.4 固定镜像；`build-candidate.sha256` 与 `candidate.txt`。 |
| L2 | Go、race、i18n 回归 | PASS | 同证据目录 `go-test.log`、`go-vet.log`、`go-race.log`、`i18n-catalog-check.log`、`i18n-python-tests.log`；44 项离线工具测试，catalog 645 条。 |
| L3 | 真实结果页 `?` 上下文帮助及返回 | PASS | PTY 与 PNG 显示 `Help / Change public entry port`，只给端口结果对应的数据面下一步；`0` 返回原 partial 结果。 |
| L4 | 真实结果页 `L` 六语选择及本页重绘 | PASS | PTY 显示英文语言选择器；选中文后真实结果页以中文完整重绘。 |
| L5 | 快捷键导航没有改动代理配置 | PASS | `navigation-zero-write.txt` 保存 Xray/Nginx 配置 SHA-256；导航前后逐项一致。显式 `--lang en` 令语言选择仅作用于会话。 |
| L6 | 真实容器服务/TLS | PASS（有限范围） | Xray、Nginx active；8443 SNI/主机名验证 `Verify return code: 0 (ok)`。客户端连接特意仍标记未验证，本项不代表完整代理转发验收。 |
| L7 | 最新候选完整 18 屏视觉矩阵与独立 QA | OPEN | 本次只补结果、帮助及语言重绘这组受影响屏；既有其他屏按各自产品源码提交做影响分析复用。需完成针对最新候选的逐屏独立复核和负责人视觉签收后才关闭。 |
| L8 | Actions 在线增量翻译链路 | BLOCKED | 缺组织侧翻译服务凭据/地址；离线六语目录通过不等价于在线 Actions 实测。 |
| L9 | Windows/移动终端真实体验 | OPEN/BLOCKED | 当前没有这些环境的真实终端，不能以 PTY/Linux 结果替代。 |
| L10 | 整体 Goal 与负责人签收 | OPEN | 仍需最新 18 屏独立视觉审查及负责人签收；本节不代签，不宣称 Goal 完成。 |

较早 round4 记录中的 `?`/`L` Invalid-choice 结果绑定的是旧冻结候选；它们不适用于 `d036074b`。本次真实 PTY 已验证当前二进制接受两键，故旧 OPEN 只对旧候选成立，已由 L3/L4 关闭当前候选风险。详细边界见 [`result-shortcuts-recheck-20261207.md`](result-shortcuts-recheck-20261207.md)。

## M. 2026-12-07 精确候选 18 屏实机复验与语义修正

本节更新 L7-L10 和历史矩阵中误标帧的适用范围，不修改历史运行原始结论。产品提交仍是干净 Ubuntu detached worktree 构建的 `d036074b1c8bb1cbc500ef106c32b3848cf7a140`；候选哈希与 L 节一致。证据、37 个阶段帧、4 个语义补帧、测试日志和两层哈希索引见 [最新 Phase H 证据](evidence/business/terminal-final-matrix-d036074-20261207/evidence-index.json)。

| # | 验收项 | 判定 | 证据 / 限制 |
| --- | --- | --- | --- |
| M1 | 最新候选真实 Phase H / Xray 客户端 | PASS | 48/0，37 个 PTY 帧；Xray 客户端三次均 HTTP 301、167 字节；背景像素 37/37。运行证据在 `terminal-final-matrix-d036074-20261207/`。 |
| M2 | 18 个契约屏逐项视觉对应与独立只读 QA | PASS（局部适配见 M3） | 17 屏 d036 直接实拍；`home-relay` 因 c074→d036 仅 `internal/i18n/catalog.json` sourceHash 变化、无 UI 运行差异而按影响分析复用 c074 真画面。独立 QA 对照五张正式参考图，逐项表见 [`visual-review-d036074-20261207.md`](visual-review-d036074-20261207.md)。 |
| M3 | 六语语言页字形和 Persian RTL | PARTIAL | 六语原始内容正确；新版字体回放能显示简中、韩文和波斯文字符。回放的字体/reshaping 不是源终端真实 bidi 行为，原生 RTL 版面仍未签收。 |
| M4 | add-user 输入/确认/提交结果与契约取消帧 | PASS | 新鲜 PTY 单独收取四张正确状态；之前误标的 frame 改名为 supplemental；取消前后 Xray 配置 SHA-256 一致。 |
| M5 | 运行时端口失败与回滚证据 | PASS（UI保守提示） | 新候选真实占用端口触发事务失败，结果画面显示“Rollback requested but not verified”；随后真实配置仍 443、旧 Xray 客户端仍 HTTP 301。页面未冒称内部已验证回滚。 |
| M6 | 最新候选端口结果页 `?`/`L` | PASS | L3/L4 的真实 PTY 检查仍有效：上下文帮助、语言重绘和配置零变化。 |
| M7 | 证据索引、脱敏及 SHA-256 | PASS | 主索引 190/190、corrected 子索引 32/32；凭据模式文本扫描 clean。语言 PNG 重绘与错误帧改名后重建索引。 |
| M8 | Actions 在线增量翻译 | BLOCKED（保护上下文） | 重新核对 GitHub：`AI_API_KEY` secret 名称存在，但当前开发分支 `protected=false`；生成 job 要求受保护 ref 的 workflow_dispatch。无 LibreTranslate URL/key 或 provider-chain repo variable。未修改保护策略、未在不受保护代码下提供凭据/调用服务；在线翻译证据仍缺。 |
| M9 | Windows/移动终端与原生 bidi 终端 | OPEN/PARTIAL | 没有相应真实终端环境；Linux PTY/多脚本字体重建不能替代。 |
| M10 | 负责人最终视觉签收与整体 Goal | OPEN | 独立 QA 的 18 屏视觉映射完成，但 `home-relay` 明确为影响复用且语言页原生 bidi 为 PARTIAL；负责人最终签收仍需本人完成。 |

**语义映射更正：**Phase H 的原 `add-user-80x24` 实为预提交确认页，`add-user-confirm-80x24` 实为已提交结果页；原 `result-cancel-*` 是维护页的卸载取消。三组原证据仍保留并改名为 `supplemental-*`。当前契约 `add-user` 与 `result-cancel` 已各有真实正确画面，不能用旧文件名前缀代替语义核对。

## 2026-12-07 负责人签收与 Bash/Go 任务对照

- 负责人于 2026-12-07 明确回复“接受当前界面”；签收记录绑定 [d036074 18 屏视觉复核](visual-review-d036074-20261207.md)。此签收仅关闭视觉负责人确认，不关闭整体验收。
- 新增 [Bash/Go 菜单任务对照](evidence/business/bash-go-task-comparison-20261207/README.md)：冻结 Bash v3.3.6 与 d036074 在 `.223` 一次性 Docker/systemd/Xray 容器内实测添加用户；另实测 Bash 删除、Go 迁移准备与恢复拒绝。Go 添加事务 `COMMITTED`，真实 SOCKS 客户端回包 HTTP 301/167 字节。
- 该对照保留了迁移漂移的 fail-closed 结果：准备后交错写配置，验证拒绝激活；恢复拒绝删除准备后的管理器元数据并进入 `RECOVERY_REQUIRED`。Xray 仍 active、配置检查 rc=0。该状态只在一次性测试容器内，不能作为迁移成功证据。
- §D2 尚未满足：Go 删除用户本轮未能执行；Bash/Go 端口、服务/日志、更新、备份/恢复成对对照缺失。证书在此 Reality/raw 测试夹具不适用，但不能据此关闭整体证书对照项。
- **整体验收仍 OPEN / NO_GO。** 不因视觉签收或当前矩阵绿灯而标为完成。
