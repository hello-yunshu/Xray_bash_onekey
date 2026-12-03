# 第三阶段审计报告（Idleleo / Xray Go 终端产品化）

- 日期：2026-12-04
- 分支：`work/go-hardening-parity-20261119`（唯一授权分支）
- 产品提交：`3acfc620692a8e38d0c4458a0e1fee1d27fd357f`
- 冻结候选：`idleleo` = `5d2f27ce573d05e8acc8274cdda44ab6c9a6333b50d0d234cf96db992e091c9a`（18,064,426 字节），`idleleo-recover` = `60a5accf141405bd88169270277238693f27c040bb72900f4b5efe4e1faf0739`
- 上一阶段交付提交：`a1e0838bdf2521f9e5e628ad9411c2527afae61e`
- 历史冻结源码：`3e45358f4530143769224897a56184275bdef7e4`

## 零、结论摘要

七条产品缺陷全部落到产品代码并被真实入口重新走通；i18n 静态门禁从 411 条降到 0 条；18 个契约屏中 15 个用真实 PTY 帧重跑，2 个（`home-legacy`、`home-relay`）在容器内不可构造，1 个（`result-partial`）不可由 UI 触发，三者均按 OPEN 登记并给出实际产物或单测覆盖；端口事务在一次性容器内完成了 443→8443 真改、真探测、真回退，取消路径零写入有 sha 对比。

需要业主裁决的只有两类，且都不是本轮引入：**契约屏与真实页面在措辞层的差异**（`screens.json` 自标 `design-reference-not-runtime-evidence`，且这些措辞自 `a1e0838bd` 起未变），以及 **34 条 CLI 英文文案未译**（全部是菜单不可达的 CLI 参数错误串，已在允许清单里逐条写理由）。

## 一、接管与基线（§1）

- 本地仓库 `~/Documents/GitHub/Xray_bash_onekey` 与远端 `origin/work/go-hardening-parity-20261119` 对齐，接管时 HEAD = `a1e0838bd`，工作区只有 42 条**他人**未跟踪证据（`…-20261129/` 下），本轮全程未 `git add`、未改动、未清理。
- 独立工作目录 `~/r3-raw-frames`（原始裸转录，刻意不进仓）与仓库内 `evidence/business/terminal-round3-20261204/`（脱敏后交付树）分离。
- 历史冻结对象保留：`3e45358f…` 的源码与 `3c6e0226…`/`f3f2480a…` 两个历史二进制哈希在第二、三阶段文档中均可查，本轮未删除、未覆盖。
- **AGENTS.md 不存在**：检索范围为仓库根、`docs/`、`internal/`、`.github/`、`.trae/`，以及 `~/xray-go-work`、`~/r3-freeze/src` 两个远端工作副本，均无该文件。结论记录于此，不阻塞。
- 契约对齐顺序：以 `GOAL.md`、`SCREEN_SPEC.md`、`screens.json`（18 屏）、第二轮 `handoff`/`defects`/`screen-semantics`/`reverify`/i18n 账本为输入，5 张「局部分层背景」参考图作为版式参考（`design-reference-layered/`，非像素目标）。

## 二、定向修复（§2）

### P1 端口预览不给旧/新连接 URI（最高优先级）

- 改动：`internal/cli/menu_port.go`。预览页新增 `S  Show old/new connection links` 动作；链接块按需生成，凭据只在交互终端里显示，不写入普通日志与 Actions 输出。
- 复现路径：`1`（节点与分享）→ `4`（改对外端口）→ `8443` → `S`。
- **真发现的二次缺陷**：首次实测 `S` 只回一句 `Connection links unavailable: … --host is required to render a Reality share link`，等于把 P1 换了个说法又还给用户。修法是在链接块内加一个**只读内存**的地址输入（`menu.publicPort.linksHostPrompt`），拿到地址后向前复算 `xray share`，实测两条 URI 正常显示。这一条是本轮唯一由证据反向驱动出来的新修复，单独提交 `f55f060e7`。
- 证据：`screens/port-preview-en-80x24.png`、`screens/port-preview-links-en-80x24.png`（含真实 `vless://`，已脱敏 UUID/pbk/sid）、`redacted/port-preview-links-en-80x24.pty.log`。

### P2 两种拓扑下的预览信息密度不一致

- 改动：`menuPublicPortPreviewPage` 用同一套字段行（Node / Current port / New port / 客户端影响），直连与 Nginx 前置共用；散文句只保留在说明区。
- 证据：`screens/port-preview-en-80x24.png` 的字段块（Node: raw / Current port: 443 / New port: 8443）。

### P3 证书状态页脱离页框、页脚重复

- 改动：`menuCertStatus` 改为组页 `menuDetailPageBack(...)`，分发处不再调 `menuPauseAfterOutput`。
- 证据：`screens/cert-status-zh-80x24.png`（单一页脚）、`before-after/cert-status.png`。

### P4「已提交 / 客户端未验证」两套措辞

- 改动：端口结果页改用与用户线共用的 `menu.result.verify.config` / `menu.result.verify.client` / `menu.result.nextStep`；`committed` 拆 ok / partial 两种态（`TestPublicPortCommittedResultDoesNotClaimConnectivity` 守住「提交成功不得宣称连通」）。
- 证据：`screens/result-apply-en-80x24.png`（✓ 三行 + `!` 一行 + 下一步）、`screens/add-user-result-en-80x24.png`。

### P5 取消结果页缺标题与页脚

- 改动：`menuRenderCancelled` 输出 `menu.cancelled` 标题 + 正文 + `0 Back` 页脚；任务内取消另走 `menuRenderTaskCancelled` 保留任务页框。
- 证据：`screens/result-cancel-en-80x24.png`、`screens/remove-cancel-en-80x24.png`、`screens/cert-renew-cancel-zh-80x24.png`、`before-after/result-cancel.png`。

### P6 续期确认页长问句挤坏选项缩进

- 改动：影响说明留在影响块（`menu.confirm.certRenewNow`），选项行只放短选项 `1  Yes` / `0  Cancel (default)`，默认取消。
- 证据：`screens/cert-renew-confirm-zh-80x24.png`、`before-after/cert-renew-confirm.png`。

### P7 中文首页标点混用

- 改动：`menuLabel` 统一走 catalog 的 `menu.label.separator`，`menuStatusRow`/`menuServiceRow`/`menuLocalizedFieldRow` 全部改用；另新增 `menu.label.pair` 模板，替掉 4 处 `fmt.Sprintf("%s: %s")`。
- 证据：`screens/home-zh-80x24.png`（全角冒号一致）、`before-after/home-zh.png`。

### 附带修掉的两处（同属本轮页面族）

- 选项行两列错位：`menu_terminal.go` 只有页脚行标 `Bar`，区块内的 `0  Cancel` 不再被画成整条操作栏。提交 `5b870cfc8`。
- 添加用户页层级错位：`Title` 放父级（用户管理）、`Breadcrumb` 放动作（添加用户）。同提交 `5b870cfc8`。

### 独立 QA 反向驱动的第四批修复（提交 `41ef929c4`、`47032bdc5`）

独立只读 QA 对着真实帧指出两条「账本 PASS 与帧不符」的问题，复核后确认成立，产品代码再改一轮：

- **移除用户取消页出现两套操作栏**：`menuRenderTaskCancelled` 画完整页后立即返回，调用方随即在同一屏再画一次用户页，于是 `0 Return to Users` 叠在 `0 Back` 上、两个提示并存。改为取消页等返回键（与端口取消页一致），屏幕只有一套操作栏。
- **端口链接帧看不到链接**：链接块打印后立刻被预览页覆盖，24 行帧里只有预览。改为链接页持有屏幕直到 `0`，并新增 80×40 的 `port-preview-links-en-80x40` 帧，旧/新 `vless://` 完整可见（凭据已脱敏）。
- 顺带修正：端口失败详情页的返回项写的是「返回用户管理」，改为「返回节点管理」。
- 附带证据修正：渲染器补阿拉伯字体（此前波斯语整屏方块），并剥掉转录尾部的「下一页清屏」序列（否则链接帧回放成空白）。

因此候选从 QA 之前的 `57acd0cdd` 继续前进。

### 推送后 CI 反向驱动的第五批修复（提交 `4dfb018e6`、`3acfc6206`）

把 `47032bdc5` 推上去之后，`Go production parity release qualification` 门禁红了：12 条断言落在 F08/F14/F15/F18/F19/F21 六个特性上。逐条比对后原因很直接——本轮把 6 条 stderr 文案做了本地化，而 go-parity 套件断言的是这些英文 token（`unknown flag: …`、`stats query requires root`、`invalid --timeout`、`no Go release channel configured…` 等）。本地化等于改了 stdout/stderr 契约，这属于「不得自行批准的行为差异」，因此选择还原英文，不是改测试。

- `4dfb018e6`：还原 `unknown flag`、`stats query requires root`、`runtime config is not valid JSON`、`stats query failed*`、`qrencode is not installed`、`metadata import only reads …` 六族文案，并在 `i18n/go/user_messages.json` 的允许清单里逐条写明理由（「go-parity 验收套件钉住该英文 token；本地化会改变 stderr 契约；需业主批准」）。
- `3acfc6206`：`4dfb018e6` 之后 F14 仍红，交叉核对全部 `cli.*` catalog 源与套件断言后，再补 `no Go release channel configured…` 与 `invalid --timeout` 两条。

结论：i18n 的真实缺口处置从 43/40 不变，但「保留英文」的 40 条里有 6 条是 CI 证据支持的强制项，而不是保守选择（这 6 条是 83 条缺口里被套件钉住的那部分；仓库里另有 2 条同类文案不属本轮缺口，一并还原，故允许清单一共 +8）。允许清单 353 → 354 → 355。这两轮只动文案与允许清单，页面结构未变，但为了让全部帧都归属最终二进制，整批证据在 `3acfc6206` 上重出（容器 `idleleo-r3e`）。

四个被取代候选的哈希（`b2fdff85…`、`6eaffcca…`、`ccf4154c…`、`0539f315…`）都记在 `candidate-round3-20261204.json` 的 `superseded` 段。

### i18n（83 条真实缺口）

| 处置 | 数量 | 说明 |
| --- | --- | --- |
| 改为 catalog 键 | 43 | 六语同步，动词/占位符校验 0 不一致 |
| 保留英文 + 理由 | 40 | 34 条菜单不可达的 CLI 参数路径（例：`menu.go:968` 走 `cert clear --yes`，菜单只调 `xray logs show`）+ 6 条被 go-parity 套件用英文断言的 stderr 文案（见下） |
| 动态键误报 | 3 | `menu.category.` / `menu.upstream.` / `menu.policy.` 前缀，加 `dynamicKeyAllowlist` 并写理由 |

- catalog：549 → 624 键（+75）。6 条本是真实缺口的文案（`unknown flag`、`stats query requires root`、`runtime config is not valid JSON`、`stats query failed`、`stats query failed (exit N)`、`qrencode is not installed`）在第一次推送后被 go-parity 打红 12 条断言：套件断言的是这些英文 token，本地化等于改了 stderr 契约。这 6 条已还原英文并逐条写理由（提交 `4dfb018e6` 还原四条；`4dfb018e6` 之后 F14 仍红，`3acfc6206` 再补 `no Go release channel …` 与 `invalid --timeout` 两条），翻译它们需要业主批准，不属于本阶段可自行决定的范围。静态门禁 `check_go_user_messages.py`：411 → **0**。允许清单 28 → 355（每条形如「纯格式模板，可见词全来自 catalog 键」或「机器可解析的 key=value 行」）。
- 机器输出、JSON 字段、稳定错误码、退出码、stdout/stderr 契约未动：本轮只替换人类可读文案，`errors`/`i18n` 导入补齐，`fmt.Fprintf(w, i18n.T(...))` 全部改为 `fmt.Fprint(w, i18n.T(..., args))` 以避开非常量格式串。
- **BLOCKED**：增量翻译工作流（`i18n/tools/translate_go.py` 在线回填）需要 `LIBRETRANSLATE_URL` / `LIBRETRANSLATE_API_KEY`，本轮环境无凭据，按规则保持 BLOCKED，未伪造译文；离线键完整性校验（624/624、已排序）单独通过。

## 三、视觉与业务回归（§3）

### 3.1 18 屏矩阵

15 屏有真实帧，2 屏 OPEN，1 屏 OPEN（单测覆盖）。逐屏入口、输入路径、真实状态、探针结果见 `screen-matrix-round3-20261204.md`。

- `result-partial`：容器内无法把「配置已提交但客户端探测失败」稳定构造出来（失败探测会连带回滚），按契约记为 OPEN，实际产物是该状态下的 Go 单测断言，不外推为业务已验证。
- `home-legacy`：需要存在旧版安装标记的 root；容器里唯一可造的「非安装」状态是空 root，已用于 `home-new`。
- `home-relay`：中转节点需要真实远端，容器内不可构造。

### 3.2 尺寸 / 语言 / 降级

40×24、80×24、120×40 三档实测；zh/en/fr/fa/ru/ko 六语各一帧；`IDLELEO_ASCII=1`+`TERM=dumb` 的 ASCII 降级帧；`NO_COLOR=1` 帧。120 列下内容宽度受最大宽度约束，未拉满整屏。逐项观察见 `reference-comparison-round3-20261204.md`。

### 3.3 业务回归（真容器、真 Xray、真客户端）

| 场景 | 动作 | 结果 |
| --- | --- | --- |
| 端口真改 | 菜单 `1`→`4`→`8443`→`1` | 结果页 `✓ Client request on the new port succeeded`；`ss` 显示 `*:8443 LISTEN`，`xray active`；配置 sha `5a969a77…` |
| 回退 | `--public-port 443 --port 443` | `realityProbe: ok: vless+reality handshake+request through 127.0.0.1:443`；sha `635ea0cc…` → `2571f762…`；`upstreamUnchanged: true`；`*:443 LISTEN` + `active` |
| 取消零写入 | 预览页 `0` | `config_sha_before_cancel == config_sha_after_cancel`（都是 `2571f762…`），`identical=yes`，PTY 场景退出码 0 |
| 保留端口拒绝 | 预览页输入 `9443` | 结果页给出内核真实理由（`port … is reserved for Reality internals`），保留为 `result-error` 证据 |

业务断言与视觉断言分开计数：业务断言 9 条（含 3 条 sha/监听/服务态硬断言），视觉断言 36 帧 × 8 维度。所有端口写入、服务重启、证书动作、安装动作只发生在一次性容器 `idleleo-r3e` 内（`IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY`）；Ubuntu 宿主自身服务与生产 VPS 全程未触碰。

### 3.4 与 Bash 基线的对比

端口事务的语义对齐沿用第二轮结论（Bash 版只改端口并重启，不提供旧/新 URI，不做客户端探测）；Go 候选在此基础上多了「提交 / 校验 / 客户端请求」三段可核验状态与失败回滚，准确性提高、误操作面下降。可读性上 Bash 输出为自由文本，Go 为字段化页面。风险点是 Go 多了一次探测（耗时），已在结果页用「未验证」态诚实表达，不宣称成功。

## 四、冻结与交付（§4）

- 从 `git archive 3acfc6206`（干净导出，无 `.git`）在 `golang:1.27.4@sha256:6c84d962…` 内构建，`CGO_ENABLED=0 GOARCH=amd64 go build -mod=vendor -trimpath -buildvcs=false`。两次独立构建（`~/r3-freeze7/out`、`~/r3-freeze7b/out`，两次都从 `git archive 3acfc6206` 的干净导出开始，互不复用中间产物）哈希完全一致。
- 产品提交与证据提交分离：产品 = `0aedde29d`、`b27c44389`、`5b870cfc8`、`f55f060e7`、`57acd0cdd`（仅 manifest）、`41ef929c4`、`47032bdc5`、`4dfb018e6`、`3acfc6206`；证据在本提交之后单独入库。
- 证据索引：`evidence-index-round3-20261204.json`，110 个文件、1,481,651 字节，逐文件 SHA-256；**脱敏复扫 0 命中**（规则含 UUID、`vless://` 未脱敏串、`pbk=`、`sid=`、`shortIds` 数组、`shareUri` JSON、私钥 PEM）。
- 门禁侧一处说明：`Test Install` 的 `security-regression` 曾红在 `no production output path carries a literal ANSI escape (found 1)`，命中的是本轮渲染器 `harness/build_frames.py`（它必须写出 ESC 才能剥掉转录尾部「下一页清屏」，输出是 PNG）。该门禁自带 `CAPTURE_HARNESS_FILES` 扩展点并在注释里写明「渲染 harness 属 fixture」，按此加入文件名后复跑 79/0；生产侧规则未放宽（同一门禁仍要求 `install.sh` 里那处红色输出字面量判为 `production-output-risk`，该自检仍在跑）。
- 复扫本身抓到两处真问题并已修：`business/revert-to-443.json` 里残留的真实 `shareUri` 与 `shortIds`。这一轮起 `build_frames.py` 自己负责 `business/` 的脱敏（规则与命中次数写进 `frame-manifest.json` 的 `businessRedaction`），不再依赖手工改文件。

## 五、未闭合项与外部阻断

| 项 | 状态 | 原因 / 影响 |
| --- | --- | --- |
| `result-partial` 屏 | OPEN | UI 不可触发；单测已断言「提交成功不得宣称连通」，未当作业务已验证 |
| `home-legacy` | OPEN | 容器内无法构造旧版安装标记 |
| `home-relay` | OPEN | 需真实中转节点 |
| 增量翻译回填 | BLOCKED | 缺 `LIBRETRANSLATE_URL` / `LIBRETRANSLATE_API_KEY` |
| 双向文字（bidi）终端 | OPEN | 无可用 bidi 终端；fa 仅验证单语帧不溢出 |
| Windows / 移动端终端 | OPEN | 无环境；本轮未声称覆盖 |
| 34 条 CLI 英文文案 | 记录 | 菜单不可达，逐条理由在允许清单；是否翻译交业主 |

## 六、独立只读 QA

安排一名**只读**复核员（不改文件、不构建、不联网）对照 5 张参考图逐张看真实帧，范围含 36 帧与 6 张改前/改后。其原始结论与本轮处置如下。

### 6.1 QA 认可的部分

- 状态块两行、竖线在固定列对齐；操作栏为点分隔；输入区独立成条；分隔线只出现在块与块之间。
- 80 列与 40 列均无溢出、无截断（40 列最大 37/40），7 条菜单完整。
- ASCII 降级（`[OK]` / `---` / `>`）与 `NO_COLOR`（靠 `active` / `Not applicable` / `│` 分辨）都保住了可读性。
- 结果页语义完整：`443 → 8443` + 四条 ✓ + 下一步；失败页给内核真实原因。

### 6.2 QA 指出的问题与处置

| QA # | 问题 | 本轮处置 |
| --- | --- | --- |
| 1 | `remove-cancel` 同时出现两套操作栏与两个提示 | **已修**（`47032bdc5`）：取消页持有屏幕等返回键；重出帧只剩一套操作栏 |
| 7 | `port-preview-links` 终态与预览同屏，帧里看不到链接 | **已修**：链接页持有屏幕；新增 `port-preview-links-en-80x40`，旧/新 URI 完整可见 |
| 14 | 端口失败详情页返回写「返回用户管理」 | **已修**：改为返回节点管理 |
| 11 | 波斯语整屏方块字 | **已修（证据侧）**：渲染器补阿拉伯字体。帧内已有字形，但终端渲染器不做阿拉伯连写/RTL 重排，字形仍不成词——这是渲染限制，PTY 转录里波斯语字符完整 |
| 2 | 卡片/分隔线/操作栏/输入条右边缘不齐 | 观察，交业主：既有版面按内容宽度排布，非本轮引入 |
| 3 | 部分卡片满 80 列贴边 | 观察 |
| 4 | 块内整行换底色形成条带 | 观察（`Card` 行底色策略） |
| 5 | 标题区五种写法、无 `>_` | 观察：`menu.breadcrumb` 与 `Title/Breadcrumb` 两套机制并存，自第一/二阶段即如此 |
| 6 | 证书状态页三行长段落折行、页脚只有 `0 返回上一级` | 部分处置：页框与单页脚已达成；详情页只接受 `0`，加 `?`/`L` 会是空承诺，记 OPEN；行内键值对齐列入观察 |
| 8 | 静态提示缺 `›` | 观察：`Prompt` 由调用方给字符串，单测钉住「提示是最后一行」；改渲染器会改动既有输出契约，未擅自改 |
| 9 | 续期取消曾静默返回 | 随 #1 修复（通知条 + 菜单） |
| 10 / 12 / 13 | 40 列操作栏碎条、故障页对比度、短页留白与 120 列不居中 | 可选打磨，观察 |

### 6.3 QA 的总体判断（原文要点）

「这份终端 UI 把参考图的信息骨架基本搬对了……真正没达成的是『一卡一层、块内等宽、右边缘齐平』——实际是每个元素按自身文字宽度撑开，加上整行换底色造成条带，视觉上更像高亮表格而非分层卡片。」

本轮据此把落在修复范围内的两条阻断问题改掉并重出全部证据；版面栅格属设计取向，交业主裁决。**QA 是只读复核，不构成签收**，最终视觉裁定权在业主。


## 七、三项分开的结论

1. **候选技术验收建议**：建议接受 `3acfc6206` 为第三阶段候选。理由：七条缺陷全部落在产品代码、由真实入口重跑验证；两次独立构建同哈希；证据树可复扫、可复算；端口事务在一次性容器内完成真改、真探测、真回退、真取消。
2. **独立 QA 结果**：见第六节。
3. **业主签署状态**：**未签署**。视觉最终裁定、以及 §5 中「契约措辞差异」「34 条未译文案」是否接受，均留给业主；本轮不自行批准行为差异，不自我签收。
