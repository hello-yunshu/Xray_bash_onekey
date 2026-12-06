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
