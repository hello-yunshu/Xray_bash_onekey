# 第四阶段收尾报告 · 2026-12-05

> 2026-12-06 增量复验已补齐当前候选的 `result-partial` 运行证据，并纠正该页快捷键的覆盖范围。见[独立复验](final-round4-reverify-20261206.md)。

接着第三阶段的账本继续做，只处理那本账上没有闭合的四类项：详情页快捷键、剩余英文 CLI 文案、
在线增量翻译、RTL/Windows/移动端终端覆盖；补上 CI 对账与冻结交付。第三阶段的文档、账本和
证据原样保留，本轮只增不改。

候选 **`516489b63`**：`idleleo` `3af6995e9b35abf68adb80a9db198891b677afdf64e59ec135bf7f9ec7317c2a`
（18,106,932 字节），`idleleo-recover` `60a5accf…`。两次独立 `git archive` 干净构建同哈希。

## 一、详情页快捷键（第 1 项）

### 1.1 复现

在同一套 PTY 驱动（`r3_capture.py`，与第三阶段同一份，没有第二套）下，先把手上的改前候选
`3acfc62`（`idleleo` `5d2f27ce…`）打了一遍，四个现象都能稳定重现：

| 页面 | 操作 | 改前实际发生 |
| --- | --- | --- |
| 用户管理 | `?` | 帮助打印完，底部变成根级的 `0 返回上一级`——用户页被丢掉了 |
| 用户管理 | `L` | 语言选择页出来，选完不回到用户页 |
| 证书状态（只读详情） | `?` | `无效选项，请输入菜单编号。`——页脚只写了 `0 返回上一级` |
| 添加用户（输入页） | `?` | **`?` 被当成用户名**，一路走到 `操作确认`，确认目标就是 `?` |
| 二级分组页 | `?` / `L` | 页脚宣传了这两个键，落 `menu.invalid` |

复现转录与帧在 `before/`（`repro-users-question-zh`、`repro-users-language-zh`、`probe-cert-q`、
`probe-adduser-question-as-name`）。

### 1.2 判定哪些页面必须支持

契约里没有逐页枚举，按两处原文定为“导航级页面必须支持”：

- `source-contracts/GOAL.md:41`：「菜单 0 返回、主页 0 退出、L 语言、? 当前页面帮助；输入字段的取消必须明确并一致」。
- `source-contracts/SCREEN_SPEC.md:11`：「局部上下文帮助；0/返回/退出语义稳定」。

据此，导航级只读页（详情、结果、取消）支持 `0 ? L`；确认页**不支持**，因为确认页除 `1` 外
一律按 No，宣传 `?`/`L` 就是把不可执行的键写进页脚——所以把 `menu_install.go` 两处确认页页脚
从 `menuShortcutRows` 改回单行 `0 默认取消`。

### 1.3 修复与真实 PTY 复核

三个产品提交：`69f997ca4`（页脚与可执行键一致：`menuNavKeys` 复用既有 `printHelp` /
`chooseMenuLanguage`，`menuReadonlyPage` 统一只读页循环）、`d67c4a30a`（会话内语言），
以及下面 1.4 的 `516489b63`。

真实 PTY 六格链路（`flows/`）：

- `users-shortcuts.png`：用户页 → `?` 帮助 → `0` 回到**同一个用户页** → `L` → `2` → 同一页变英文 → `0` 回英文上级页。
- `cert-detail-shortcuts.png`：证书状态页 → `?` 有页内帮助 → `x` 被拒但页面保留 → `L` → `2` → 整页英文 → `0` 回到**英文**证书菜单。
- `input-page-shortcuts.png`：输入页 → `?` 出帮助且字段仍空（不再被当用户名）→ `0` 回字段 → `L` → `2` → 整页英文 → `0` 取消 → 用户页（英文）。

零写入：`redacted/zero-write.txt` 与 `redacted/input-page-zero-write.txt` 均为 `identical=True`。

### 1.4 本轮自己引入、又被自己抓出来的缺陷

`d67c4a30a` 只让帧优先取会话语言，没管“整页按进入时语言构建”的页面。第一次跑输入页 PTY 就看到
**英文页脚 + 中文正文**，取消后调用方又用旧语言重绘一遍。这不是契约里的事，是本轮改出来的，
必须当场修：

`516489b63` 把页面构建器改成接收实时 `config`（输入页、取消页、详情页），并把会话语言折叠回
每个嵌套循环、取消提示与「按回车继续」暂停。修完后 `flows/input-page-shortcuts.png` 第 4、5、6 格
全英文，`verify-cert-menu-return-en` 回到英文上级菜单。

这一步也意味着**全部帧必须在 `516489b63` 上重出**——本报告的 77 张帧都是这个二进制产的，
`d67c4a30a`（`9d64800c…`）记为被取代。

## 二、剩余英文 CLI 文案（第 2 项）

第三阶段留了 40 条英文（34 条菜单不可达 + 6 条被 go-parity 英文断言钉住）。逐条重看后：

- **本地化 18 条**：12 个新 catalog 键（`cli.usage.*`），覆盖 10 条精确匹配（14 处调用）、
  `<flag> must be an integer` 家族（7 处）、`cannot combine --from-config with …` 前缀（1 处）。
  落在 `internal/cli/usage_i18n.go`，只在 `fail()` 的 `UsageError` 单点替换，退出码仍是 2。
- **保留英文 6 族**：`unknown flag`、`stats query requires root`、`runtime config is not valid JSON`、
  `stats query failed*`、`qrencode is not installed`、`no Go release channel …`、`invalid --timeout`。
  理由是 go-parity 套件按英文 token 断言（第三阶段 `47032bdc5` 被打红 12 条后还原的那批），
  翻译等于改 stderr 契约。
- **其余保持机器输出**：JSON 字段、`key=value` 行、URI、flags、枚举、第三方原始诊断，允许清单
  355 条逐条写理由。

真实二进制复核（`cli-i18n/cli-i18n-check.txt`）：六语下三条参数校验文案都译了、`rc=2`；
`unknown flag: --bogus` 与 `stats query requires root`（`rc=5`）仍是英文。

该文件的第一次尝试是在宿主 shell 里直接传容器内路径 `/opt/candidate/idleleo`，22 个采样全
`rc=127`（"No such file or directory"），不能算结果，原样保留为
`cli-i18n/cli-i18n-check-attempt1-host-rc127.txt`。有效结果是在容器 `idleleo-r4f` 内以
uid 65534 重跑得到的——`stats query requires root` 只有非 root 才走得到，root 下会落到
`stats --path must be a relative path inside --root (unsafe relative path)`、`rc=2` 这个另一个分支。
复跑条件、二进制 SHA-256 与命令见 `cli-i18n/README.md`。

本轮**没有改任何测试断言**：`git show --stat 516489b63 09629fed5` 只列 `internal/cli/*.go` 与 `i18n/`。

## 三、在线增量翻译（第 3 项）

`.github/workflows/go-i18n.yml` 的 `generate-review-artifact` 只在 `workflow_dispatch` 且在受保护
引用上跑，凭据是 `LIBRETRANSLATE_URL` / `LIBRETRANSLATE_API_KEY` / `AI_API_KEY`，供应商链由
`TRANSLATION_PROVIDER_CHAIN` 决定。本机与 `.223` 都没有这两个凭据，也没有在别人分支上手动触发
工作流的授权。按规则**保持 BLOCKED**，未伪造译文、未向未授权服务发仓库内容；离线键完整性
（636 × 6）与静态门禁单独通过。

## 四、RTL / Windows / 移动端（第 4 项）

**波斯语**：在一次性容器里用 `Xvfb` + `mlterm 3.9.3`（自带 BiDi/OTL，`--ctl` 默认开）跑最终候选，
拿到 3 张波斯语真实帧和 1 张同终端英文对照（`rtl/`）。

- 文本层通过：字母连写正确、行内 RTL 顺序正确、`443` / `Xray` / `0.2.0-phase04` 这类 LTR 片段
  嵌入正确，六语里最容易变豆腐块的这一种没有出问题。
- 版面层未达设计预期，记 **OPEN**：快捷键行的键位字符落在标签**左侧**（英文帧是“键→标签”，
  波斯语帧读起来是“标签→键”）、提示箭头 `›` 在行首、卡片与分隔线按 LTR 锚定导致重心右倾。
  要不要做 RTL 镜像属设计决策，交负责人裁定，本阶段不改版面。

**Windows**：`192.168.3.87:22` 开放，banner `SSH-2.0-OpenSSH_for_Windows_9.5`，`:3389` RDP 开、
`:5985/:5986` WinRM 关；从本机和 `.223` 都没有可用凭据（`Permission denied (publickey,password,
keyboard-interactive)`）。**没有 Windows Terminal/ConPTY 真实帧，记 BLOCKED**，未在其上做任何改动。

**移动端**：`.17` 的 Android 17（`arm64-v8a`）经 adb 可达，但设备没有 Termux/ConnectBot/JuiceSSH，
也没有内置 `ssh`；候选是 `linux/amd64`，无法在该设备执行。**记 BLOCKED**。

## 五、CI 与冻结

`516489b63` 上 8 条 workflow 全部 success：

| 事件 | workflow | 运行 |
| --- | --- | --- |
| push | Privacy Guard | 47487518770 |
| pull_request | Privacy Guard | 47487529462 |
| pull_request | Go CLI catalog | 47487529455 |
| pull_request | Go preview qualification (NOT FOR RELEASE) | 47487529497 |
| pull_request | Go parity stage gate | 47487529486 |
| pull_request | Go real-root change acceptance (container) | 47487529482 |
| pull_request | Go production parity release qualification | 47487529514 |
| pull_request | Test Install | 47487529480 |

证据提交 `5e23f6392` 上同样 8 条、同样全 success：Privacy Guard（push 47491044034 /
PR 47491058300）、Go CLI catalog 47491058265、Go preview qualification 47491058292、
Go parity stage gate 47491058309、Go real-root change acceptance (container) 47491058512、
Go production parity release qualification 47491058293、Test Install 47491058323。

构建参数与镜像：`golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5`，
`CGO_ENABLED=0 GOARCH=amd64`，`-mod=vendor -trimpath -buildvcs=false`。两次干净导出同哈希。

## 六、与参考图对照

参考渲染（`design-reference-layered/` 5 张 + `screens.json`）按契约只作对照，`screens.json` 自标
`design-reference-not-runtime-evidence`。三个关键页的差异逐条如下：

| 页面 | 参考图 | 本轮实际帧 | 差异与理由 |
| --- | --- | --- | --- |
| 添加用户输入页 | 页脚 `0 取消    ? 帮助`（无 `L`） | `0 取消 · ? 帮助 · L 切换语言` | 多一个 `L`。依据 `SCREEN_SPEC.md:3`「具体颜色、数字以外快捷键可按现有实现微调」，且切语言后整页同语（见 `flows/input-page-shortcuts.png`）。**需负责人确认** |
| 结果/取消页 | 只有 `0 返回节点管理` / `0 返回用户管理` | `0 返回 · ? 帮助 · L 切换语言` | 多 `?`/`L`，同一条依据。只读页零写入已验证。**需负责人确认** |
| 波斯语用户页 | 参考图为中文/英文样例，无波斯语版面基准 | `rtl/frame-fa-users.png` | 文本正确、版面不镜像（见第四节）。参考图本身不提供 RTL 基准，无法判“与参考一致” |

合理终端适配方面：40/80/120 列与 24/40 行都重出过帧；`NO_COLOR`、`IDLELEO_ASCII=1`+`TERM=dumb`
降级帧仍在 `screens/`；120 列内容宽度受上限约束，没有拉满。

## 七、仍未闭合与需负责人裁定

**仍未闭合（OPEN/BLOCKED）**

1. `result-partial`（配置已提交但客户端未验证）容器内仍不可稳定构造，沿用第三阶段 OPEN，只有单测
   `TestPublicPortCommittedResultDoesNotClaimConnectivity` 覆盖，不外推为业务已验证。
2. `home-legacy`、`home-relay` 沿用第三阶段证据（见账本 H 段复用理由）。
3. 在线增量翻译 **BLOCKED**（缺凭据与触发授权）。
4. Windows Terminal / ConPTY **BLOCKED**（主机可达、无凭据）。
5. 移动端终端 **BLOCKED**（设备无终端客户端，候选架构不匹配）。
6. 波斯语版面 **OPEN**（文本正确、版面不镜像）。

**需负责人逐项裁定**

| # | 事项 | 现状 | 为什么不能自行决定 |
| --- | --- | --- | --- |
| 1 | 结果/取消页新增 `?`/`L` | 已实现并验证可执行 | 参考屏页脚只有 `0 返回…`；属“行为/版面对设计的偏离”，超出本轮授权 |
| 2 | 添加用户输入页新增 `L` | 已实现并验证整页同语 | 参考屏页脚为 `0 取消    ? 帮助`，无 `L` |
| 3 | 取消输入页不再追加“无效选项” | 已改 | 属交互文案行为变更（原行为把主动取消说成输错） |
| 4 | 6 族 stderr 文案是否翻译 | 保持英文 | go-parity 套件钉住英文 token，翻译即改契约 |
| 5 | 波斯语版面是否做 RTL 镜像 | 未做 | 设计决策，涉及全部页面版式 |
| 6 | 视觉最终签收 | 未签署 | 签收权在负责人 |

## 八、入口

- 交付入口：[README-round4-20261205.md](README-round4-20261205.md)
- 逐条判定：[acceptance-ledger-round4-20261205.md](acceptance-ledger-round4-20261205.md)
- 独立复验：[reverify-round4-20261205.md](reverify-round4-20261205.md)
- 候选事实：[candidate-round4-20261205.json](candidate-round4-20261205.json)
- 证据树：[evidence/business/terminal-round4-20261205/](evidence/business/terminal-round4-20261205/)
- 第三阶段历史：[final-reverify-20261205.md](final-reverify-20261205.md)、
  [acceptance-ledger-round3-20261204.md](acceptance-ledger-round3-20261204.md)
