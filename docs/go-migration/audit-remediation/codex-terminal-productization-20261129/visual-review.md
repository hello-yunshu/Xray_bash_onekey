# 分层视觉复核

## 参考图与评审方式

本轮正式视觉方向是新五张局部分层参考图，文件及 SHA-256 在 `design-reference-layered/REFERENCE_INDEX.md`。同时以任务包的 `design/SCREEN_SPEC.md`、18 个 `screens.json` ID 为交互契约。图片中的示例用户、端口、状态只用于设计，不被写入产品。

新候选截图来自 Go/Linux arm64 二进制在安装完成的 Docker PTY 中的真实字节流；PNG 是 ANSI/终端单元格还原，原始 transcript 同目录留存。还原器使用 pyte 解析 ANSI 状态与主机 CJK 字体绘制单元格，非实际物理终端照片；宽字符字体间距有差异，原始 PTY 才是文字/ANSI 权威证据。当前候选 SHA-256 为 `e5bc3f680c2f2180f9ea7d7f8ce6043d087542eecff5f0a3766375ce9d7e095b`；联系表 SHA-256 为 `d136f0eb55ebc408e04b3fbc6e6054474a11ecfd0de2287ff98c7cf0eb602ee2`。

## 改造前后

### 改造前

改造前历史转录的 ANSI 回放图：

![改造前中文首页 80×24](evidence/pty/baseline/zh-home-80x24-terminal-emulator.png)

该旧页为真实旧 PTY 输出还原：状态、分类和底部提示呈扁平长行/粗分隔；菜单项目较冗长。基线文件与 hash 留在 `evidence/pty/baseline/`。

### 前一轮 divider 候选（非最新）

以下联系表只对应旧候选 `e5bc3f68…`，不代表当前工作树：

![当前候选终端页面联系表](evidence/pty/candidate/representative-contact-sheet.png)

前一轮彩色首页单图：

![当前候选中文首页 80×24](evidence/pty/candidate/home-zh-80x24.png)

## 对五张新参考图逐项对照

| 参考方向 | 当前候选 | 结论 |
|---|---|---|
| 顶部干净、信息集中 | 标题简洁；版本位于下一行。健康状态经本轮合并为较短行；40 列保留逐行摘要。 | 部分对齐 |
| 中间核心信息轻度卡片/分层背景 | 真实状态摘要使用内容宽度的局部 256 色背景卡，不再整行填到 80/120 列。 | 改善；真实终端颜色观感仍需维护者目视确认 |
| 状态块/结果块突出 | 首页关键状态具独立背景；用户结果明确显示 `Transaction state`、`Target` 和 `0 Return to Users`。 | 部分对齐；仍缺校验项、可执行下一步及独立错误/部分结果页 |
| 分隔线清晰但不过重 | 分割线降至单行、最大 80 列；内容仍以行式文本输出。 | 部分对齐 |
| 菜单简洁，首页不堆解释 | 首页保留七类短标签与编号；普通首页未堆底层参数。 | 对齐主要原则；缺情境路由（首次部署、故障、relay 等） |
| 底部快捷键栏和输入栏独立 |快捷操作与输入提示采用独立局部背景区；40 列会因空间拆为多行。 | 部分对齐；窄屏纵向紧凑性仍需调整 |
| 用户页列表、简化表单与操作反馈 | 有真实对象列表、添加/移除确认和事务状态；认证连接信息默认隐藏。 | 部分对齐；列表返回后重复分类导航，缺图示 A/S/U/R 操作条与简化表单屏 |
| 公有端口预览、风险与结果 | 显示当前/新端口、与 Xray inbound 区别、默认取消；取消实测成功。 | 预览对齐语义；缺成功/失败恢复/业务未验证结果页及新旧数据面验证 |
| 维护菜单与取消 | 维护入口真实可见；共享确认默认取消。 | 菜单屏部分对齐；任务结果/取消专页未完整采集 |

用户参考中的四类首页分区与本轮七类导航并不等价。七类导航是强制产品 IA，保留七类，不为匹配示例中的四行而删减产品功能。

## 独立 QA

前两轮 Independent E QA 均判 **NO_GO**。第三轮按用户更新的五张“局部分层背景”参考图，独立核对联系表和 PTY 原文，仍判 **NO_GO**：确实改善了局部背景、摘要排列、分割线和 ASCII/无色兼容；真实增删结果新显示 `COMMITTED`、目标和 `0 Return to Users`。仍缺 `home-new`、`home-legacy`、`home-fault`、`home-relay`、`result-error`、`result-partial`、`language` 的实机页面；用户列表没有 A/S/U/R 操作区，添加缺独立简化表单/自动 UUID 屏，结果没有配置/服务/数据面逐项验证，端口预览竖排且没有结果/回滚屏，维护页没有更新检查状态卡。首页底部快捷栏和输入区也未形成设计图中的独立层。完整第三轮发现记录见 `agent-handoffs.md`。

第三轮 QA 发现先前 120 列 PTY 曾输出 120 个字符分割线。主 Agent 修复 UTF-8 字节长度误判为显示宽度的问题，增加 40/80/120 列单测并在新候选 `e5bc3f680c2f2180f9ea7d7f8ce6043d087542eecff5f0a3766375ce9d7e095b` 上重采完整 PTY；独立 QA 复核最新 `home-en-120x24.pty.log` 与 PNG，确认分割线为 80 个显示列，单点 **PASS**。该修复不关闭其余七个缺屏、用户/结果页面和业务覆盖差异；整体保持 **NO_GO**。

## 终端适配与未测范围

- 真 PTY 已在候选 `e5bc3f680c2f2180f9ea7d7f8ce6043d087542eecff5f0a3766375ce9d7e095b` 上重新捕获 6 语 × 40/80/120 列 × 24/40 行矩阵；独立 QA 确认 120 列首页分隔线为 80 个显示列。此前发现的旧 120 列日志差异已由新候选的完整重采替代；另有 `NO_COLOR`、`TERM=dumb` 与 40 列 ASCII 英文回退。
- 图片为基于 PTY 原始字节的 ANSI 屏幕重建，不是 HTML 设计稿或模拟数据截图。
- 终端单元格还原使用主机字体；波斯语视觉 shaping、真实 SSH/Windows Terminal/手机终端没有可用实测证据。
- `home-new`、`home-legacy`、`home-fault`、`home-relay`、`language`、`result-error`、`result-partial`、完整 `result-ok` 和专属 `result-cancel` 缺运行页面证据，见 `menu-coverage.json`。


## 最新工作树复核（2026-11-30，独立只读 QA）

最新工作树 fresh build 的候选 SHA 为 `86be8e2cc0b300ed7f95fee85e9f79947c416c07f1b0ab5f17ce48605b8fadd3`。80×24、120×40 实际 PTY transcript/screen fragments 已在 `evidence/pty/candidate-20261130-update-menu/` 保存。真实更新状态、手动检查、默认否取消、签名 fixture 更新确认与安装后执行路径可从原始 ANSI/PTy 记录核实；截图上的示例用户以外，当前任何对外图片仍须检查是否露出本机账户标识。

独立 QA 指出：此前从分段 `.screen.screen.log` 片段重建的 PNG 字距与行位不忠实，不能用于分享或视觉评定。片段缺进入页前 cursor/context；需使用完整会话 replay 或真实终端截图。`render_pty_screens.py` 的输出只作调试，不能作为最终图像证据。

这次运行证据支持的屏幕是 `home-healthy`、`home-narrow`、`home-new`（更新流程中的未安装首页）、`users`、部分 `add-user`、`remove-preview`、`port-preview`、`maintenance` 与 `home-en`。依旧缺少 `home-legacy`、`home-fault`、`home-relay`、端口 `result-ok`、`result-error`、`result-partial`、用户新增专属 `result-cancel`、`language`、同候选 ASCII 首页。用户流程只有列表页再进入 List/Add/Remove 菜单，没有参考图同页 A/S/U/R 操作条；添加输入状态捕获不完整。更新菜单取消和成功不替代 port/user 的契约结果屏。

此前维护页实际有 9 个项目；52ab1c72 候选已收敛成 5 个短分类。局部背景和状态卡语义可从 ANSI 序列与原始 PTY 文本核对。此前分段 PNG 不忠实，不能用于视觉评定。总体视觉 scope 仍 **NO_GO**，整体验收仍 **NO_GO**。


## 候选 52ab1c72 的六语实际 PTY 与完整会话图像还原（2026-11-30）

最新候选 SHA-256 `52ab1c721736aaa4566c3d9d54431e872314651d5643fa8135f5bdc0a256189b` 在 Phase02 安装态容器以 80×24 PTY 运行，记录六语首页、维护五组、Components & GeoData 及其状态结果。波斯语以原始 PTY 字节为准；当前还原器不处理 RTL shaping，不能用波斯语 PNG 证明文字成形。

![最新候选中文首页（真实 PTY 还原）](evidence/screenshots/candidate-20261130-52ab1c72/home-zh-80x24.png)

![最新候选中文维护菜单（真实 PTY 还原）](evidence/screenshots/candidate-20261130-52ab1c72/maintenance-zh-80x24.png)

![最新候选英语更新状态（真实 PTY 还原）](evidence/screenshots/candidate-20261130-52ab1c72/update-status-en-80x24.png)

![最新候选公有端口确认页（真实 PTY 还原；随后已默认取消）](evidence/screenshots/candidate-20261130-52ab1c72/public-port-preview-en-80x24.png)

![最新候选法语维护菜单（真实 PTY 还原）](evidence/screenshots/candidate-20261130-52ab1c72/maintenance-fr-80x24.png)

![最新候选俄语维护菜单（真实 PTY 还原）](evidence/screenshots/candidate-20261130-52ab1c72/maintenance-ru-80x24.png)

![最新候选韩语维护菜单（真实 PTY 还原）](evidence/screenshots/candidate-20261130-52ab1c72/maintenance-ko-80x24.png)

| 视觉契约项 | 当前证据 | 判断 |
|---|---|---|
| 标题区干净、菜单区与快捷栏分离 | 首页与 5 组维护页全会话 PTY PNG/日志 | 已改善；菜单项仍主要是平面清单，未达到所有参考页的分区丰富度 |
| 状态块局部突出 | 首页以灰底状态块呈现实际安装、Xray active、角色、传输、端口和用户数 | 对齐局部强调方向；首页仍缺一句明确的主建议/下一步状态 |
| 底部操作和输入区分层 | 80×24 多语真实 PTY | 操作栏与提示有独立底色/行；提示文本受终端输入行形式限制 |
| 更新状态与结果反馈 | `update-status-en-80x24.pty.log` 与 PNG | “无更新频道”事实准确且以结果块显示，但普通用户后续仍被引导至高级 CLI，常用配置动作未打通 |
| 六语维护标签与 GeoData 状态 | 六语 PTY 原文，共 24 个页面记录 | 六语实际输出已覆盖；本轮尚未进行 6 语×40/80/120 列，也未测语言选择后重启持久化 |
| 端口变更交互 | 英语预览后默认取消 | 默认取消与影响差异清晰；成功、监听、Nginx/Xray、客户端流量和回滚均未验证 |

改造前联系表仍保留在 `evidence/pty/candidate/representative-contact-sheet.png`，但旧 PNG 来自分段 ANSI 数据，不能与新全会话还原图进行像素对比。可证实的前后变化来自代码和原始 PTY：维护选项从 9 项收敛为 5 个短任务组；嵌套页面按层返回；结果页保留状态与明确返回；真实 CJK 全会话画面修复为可读。其余 18 屏和业务流程差异维持 NO_GO。当前视觉 QA 请求标记 `XRAY-VISUAL-QA-20261130-02` 已在 TRAE 宝直接会话提交，尚未收到该标记对应的反馈，故不记作本次独立通过。


## 最新候选 148f1239：返回修复实采与视觉边界（2026-11-30）

- 二进制 SHA-256：`148f1239f1c17b68cd818f7d5c4d53de5715e4dbc4b3563fe2d74c485248a080`；环境、49 份完整 PTY transcript 与 49 张终端单元格还原图由 `evidence/pty/candidate-20261130-148f1239/manifest.json` 逐项绑定。
- 修复前 A072 的 QA 发现子页 `0 Exit` 标签和实际返回语义冲突，GeoData 结果还重复显示返回项；本候选把子页快捷项显示为 Back/返回，结果页不再额外追加第二个返回条目。
- 新鲜真实 PTY 用实际按键序列验证：GeoData 状态页仅有一条 `0` 返回提示；输入 `0` 到 Components & GeoData，再输入 `0` 到维护，再输入 `0` 到首页。可查 `geodata-status-zh-80x24.pty.log`、`components-geodata-return-zh-80x24.pty.log`、`maintenance-return-zh-80x24.pty.log`、`home-return-zh-80x24.pty.log`。各六语代表路径也有相应 PTY。
- 视觉方向上，标题、状态区、菜单和底部快捷区仍延续局部背景方案；本次改动只修导航语义与结果页重复，不声称已经解决此前 QA 指出的首页状态层级、标题/缩进/字重统一、结果页模板、页面操作栏、普通用户任务覆盖和 18 屏缺页问题。完整设计符合性以 TRAE 和独立 QA 对当前 SHA 的只读复核为待处理事项。
- PNG 为 PTY transcript 解析后的单元格重建，不是物理终端截图；不得以它确认波斯语 RTL 或字体塑形。Windows Terminal、手机 SSH、真实远端终端以及 40/120 列下这些子页均未在本候选重采。
- 视觉结论仍 **NO_GO**。最新业务回归 42/42 只证明 Phase02 核心路径，不会替代 18-screen、六语、多尺寸和视觉质量门禁。


### 指定候选的独立复核补充（XRAY-VISUAL-QA-148F1239-20261130）

`daily_routes_audit` 对 148f1239 的 manifest、PTy transcript、screens.json 和 Phase02 日志作只读复核，判 **NO_GO**。它确认只有一个 GeoData 返回项，六语实际 `0` 输入按层返回；也发现这批 49 份 PTY 仅 80×24。PNG 与源会话内容存在可见不一致：韩语维护 PNG 缺菜单编号且将 `GeoData` 截成 `Ge`；端口预览 PNG 未显示 PTY 中的当前/新端口上下文。故这些 PNG 不可单独作视觉准确性证据，更不可当物理截图。

独立审查据 18 个 screen IDs 记录如下：健康首页、维护、Components & GeoData、状态和返回链、英文更新状态/菜单、英文端口预览取消及中文语言选择可部分核查；home-narrow 需最新候选屏、home-new/legacy/fault/relay、用户列表/新增/移除、完整成功/失败/部分结果、ASCII 等当前候选证据仍缺或仅有相关流程而非契约屏。真实端口操作未应用，业务配置和数据面成功未被此视觉审查声称。


## TRAE 宝对 148f1239 的独立对照（XRAY-VISUAL-QA-148F1239-20261130）

该独立审查的消息标记与本轮请求精确匹配。审查者逐项重算 49 个 PTY/49 张 PNG 的哈希，确认其均与 manifest 一致，并核对五张参考图 SHA、真实 Docker Phase02 与 i18n 验证记录。最终结论为视觉 **NO_GO**。

### 18 屏账本结论

| 状态 | screen IDs | 结论 |
|---|---|---|
| 部分覆盖（6） | `home-healthy`、`port-preview`、`result-cancel`、`maintenance`、`language`、`home-en` | 仅有局部运行屏或相关路径，不能代替完整 screen 契约 |
| 当前候选未运行（12） | `home-narrow`、`home-new`、`home-legacy`、`home-fault`、`home-relay`、`users`、`add-user`、`remove-preview`、`result-ok`、`result-error`、`result-partial`、`home-ascii` | 没有 148f1239 对应 PTY；较早候选证据只保留为 historical，不计当前覆盖 |

### 与五张分层参考的主要差距

- 已对齐：标题、状态、菜单、快捷栏、输入提示分区显示；状态/结果/底栏使用局部色块而非全屏同背景；GeoData 返回链真实运行正确；真实运行数据来自容器状态。
- 未对齐：首页仍是青色 `Idleleo · X` 标题与另起版本行；状态信息是多条宽度不齐的灰条，缺单一等宽状态卡、服务状态点、Reality+XHTTP/安全摘要和证书天数；菜单全粗体且没有参考中的编号徽章/面板感。
- 操作页：语言页仍为编号列表和 `*` 当前项；端口预览缺 current→new / 影响卡；确认、取消、GeoData 结果没有统一结果卡及完整面包屑/返回目标。普通端口截图实际是确认页，无法显示预览差异。
- 终端兼容性与证据：49 份 PTY 都是 80×24。韩文维护 PNG 缺少编号并截短 `GeoData`，端口 PNG 截到确认页；波斯语 RTL 和中文宽字符重叠；home-zh PNG 与首页参考图未能目视。图像均为单元格重建，不是物理截图。

因此即使 0 返回修复、Phase02 42/0、哈希绑定都独立通过，分层视觉质量和 12 个 screen 缺证据仍阻断菜单验收。


## 59d98ee4 用户列表修复后的复核（2026-11-30）

**真实候选：** Linux/arm64 `idleleo 0.2.0-phase04（Go）`，SHA-256 `59d98ee46f52c2306c1b1e3688b4187a58afe219c7aa76fd78fa04b021ec5a06`。真实运行原文在 `evidence/pty/candidate-20261130-59d98ee4/`，对应 15 张 PTY 单元格重建图在 `evidence/screenshots/candidate-20261130-59d98ee4/`。图像不是物理终端截图，不用于字体塑形或 RTL 通过结论。

### 本候选新关闭的具体项

- 9c94 候选的用户列表出现两个 `0` 返回提示；新候选页面只显示一个 `0 Back`。
- PTY 操作流程实际输入 `0`，等待上层“Choose an action”，随后继续增加用户；退出码 0。新增测试对列表页一次且仅一次返回文字作断言。
- 37 项首页 PTY 矩阵 manifest 中每项哈希均匹配 59d SHA。真实 Docker Phase02 相同 SHA 为 42/42。

### 仍然 NO_GO 的设计差距

`home-ascii` 是 80×24，违反 40×24 契约；`home-new/legacy/fault/relay`、`result-error`、`result-partial` 尚无候选运行证据。用户页缺 A/S/U/R 同页操作条；新增表单和结果、移除失败/回滚结果、语言持久切换、端口应用后结果/data-plane 等仍未达到任务书。现有首页摘要虽清楚且分层，但首页协议/安全/证书信息、成熟结果卡、完整菜单任务信息架构及整组视觉 token 仍和五张正式参考有显著差距。18 屏账本为 12 PARTIAL、6 NOT_RUN、0 PASS。

独立 `daily_routes_audit` 确认上述返回修复与用户按键流程；TRAE 宝收到标记 `XRAY-VISUAL-QA-59D98EE4-20261130` 并确认任务，尚未返回正式审查，不得把“已接单”记成“独立签收”。本候选的截图和说明只展示真实运行结果及限制，改造前后用户列表对照使用 9c94 与 59d 对应 PTY 重建图，不把设计样例冒充实际输出。


Phase02 的精确二进制身份已补证：新日志 `evidence/business/update-menu-20261130/final-candidate/phase02-59d98ee4-exact-binary.log` 在容器执行测试前记录 `/bin/idleleo` 的 SHA 与候选一致，并记录版本。42/42 是此精确制品的结果。

## 精确候选 59d 的 TRAE 宝正式审查结论

按唯一任务标记 `XRAY-VISUAL-QA-59D98EE4-20261130` 匹配的正式意见确认：单一 `0 Back` 与实际按键返回正常；但菜单仍未达到分层设计要求。首页缺协议、安全、证书剩余天数摘要；普通菜单层次仍以粗体文本堆叠，缺明确标题/摘要、轻状态块和一致 footer；语言页缺“当前”pill；端口页缺前后值和代理数据面结果；事务缺结构化成功/失败/部分/取消结果。屏幕设计契约 11 部分、7 缺失、0 完整，NO_GO。CJK/RTL PNG 重建不作字形验收证据。TRAE 对 Phase04 的 FAIL_OPEN 定性后续复核不成立：真实 Phase04 仍 42/1 失败，但现有 Go 安全契约要求缺域名时 failed 并写入告警，失败来自 runner 断言期望 degraded；见复跑日志。此测试失败仍未关闭。

补证：ASCII 首页按契约实采 40×24，使用 `TERM=dumb`、`NO_COLOR=1`、`IDLELEO_ASCII=1`，transcript ESC 数量为 0；见 `evidence/pty/candidate-20261130-59d98ee4/home-ascii-en-40x24.pty.log` 与同名 PNG。此只关闭尺寸采集错误，不改变视觉 NO_GO。

## 2026-11-30 候选 52b8badd 新增视觉证据

- `home-new`（`home-new-guidance-zh-80x24`、`home-new-en-40x24`）：未安装首页现在有“○ 尚未安装代理服务”状态、I/R/M/D 主行动和稳定 1–7 导航；按 I 显示明确安装边界并可在 0 返回。仍与设计稿“仅 I/R/M/D”不同，但保留了任务可达性，记为 PARTIAL。
- `home-relay`（`home-relay-en-80x24`）：显示 Nginx 状态、`Relay · public port Unknown`、`Local Xray and user management are not applicable.`，`2 Users (Not applicable)`；按 2 只输出 Not applicable，不进入、不写配置。fixture 无 Nginx 所有权与端口，未知项如实显示 Unknown。
- `language`（`language-en-80x24`）：六语本族名，`2 English ✓ Current` 单标记；显式 `--lang` 时提示仅本会话生效。
- `users`（`users-taskbar-en-80x24`）：同屏对象列表 + A/S/R 任务栏 + 单一 `0 Back`；选择编号后显示 `Selected: alice` 与 `▸` 标记；0 逐级返回 Users → home。契约要求的 U（修改凭据）仍缺。
- `home-healthy`（`home-healthy-node-en-80x24`）：已安装节点保留服务、Role/Transport、公共端口与用户数字段。
- 说明：以上为完整 PTY 转录的终端字节，保留 ANSI；不是物理终端照片，不能据此宣称 RTL/字形/粗体塑造已验收。`home-fault` 仅有单测，无故障服务 PTY；结构化成功/失败/取消结果页未用新二进制重采。18 屏仍为 13 PARTIAL / 5 NOT_RUN / 0 FULL，NO_GO 不变。

## 2026-11-30 整合轮候选 47a39782

- `home-legacy`（`home-legacy-en-80x24`）：Bash 3.3.6 fixture 显示 “Legacy install / Detected a Bash-managed installation”，明确现有服务不修改，提供 M 迁移方案、B 迁移前备份、D 检查服务，无自动接管。仍缺真实旧版迁移执行与备份数据面。
- `users`（`users-uuid-cancel-en-80x24`）：任务栏为 A/S/U/R；U 显示 “Change selected user's credentials (UUID)”，进入新 UUID 提示后 0 取消并零写入。自动生成 UUID 在证据中已替换为 `<uuid>`，未应用。
- `home-relay`/`home-new`/`language`/`home-healthy` 用新候选重采，行为与上一轮一致；node fixture 无 systemd，Xray 状态如实显示 Unknown。
- 18 屏更新为 14 PARTIAL / 4 NOT_RUN / 0 FULL。仍未采：home-fault 真实故障、result 成功/失败/部分端到端、端口变更后数据面/回滚、六语矩阵；NO_GO 不变。原生 ANSI 字节见 `evidence/pty/candidate-20261130-47a39782/`。

## 2026-11-30 云端验证缺陷修复（候选 9dbb1040）

- ASCII：`home-ascii` 状态卡由 `○ No managed proxy service is installed` 改为 `Status: Installed` 语义且无 `○`；`ascii-home-en-80x24`、`ascii-maintenance-en-80x24`、`ascii-language-en-80x24` 剥离 ANSI 后无任何非 ASCII 字符。
- 40 列：六语首页逐行量宽最大 40；fr 首页动作徽标超宽问题已由“标签折行 + 2 列预留”关闭；zh 页脚由“先扣 4 列 padding”关闭。
- ru 维护页：`3  Резервное копирование и восстановление` 现折为 `3  Резервное копирование и` / `   восстановление`，逐行 ≤40。
- 80/120：`home-en-80x24` 字节哈希与上一轮完全相同，`home-zh-80x24` 最大 80、`home-ru-120x24` 最大 80（分隔线按 80 限宽），说明宽屏未受折行改动影响。
- 证据：`evidence/pty/candidate-20261130-9dbb1040/`（14 段，含 measure.py 与宽度/ASCII 报告）。18 屏与 NO_GO 不变。

## 2026-11-30 Docker 真实屏幕轮（候选 b23410e0）

- 已安装首页：六语 40×24 与 80×24 在真实 Xray active 容器内采集；状态、Role/Transport、公共端口与用户数与本轮容器状态一致。
- 四类首页：未安装（`home-new-zh/en-80x24`，含卸载后首页）、legacy 文件 fixture（`home-legacy-zh/en`，显示 3.3.6 与只读边界）、relay（`home-relay-zh/en`，真实 nginx active，zh 显示“运行中”，本地 Xray/用户不适用）、failed（`home-fault-zh/en`，真实端口冲突进入 failed 后的恢复建议）。
- 维护与诊断：更新 status/check/apply/cancel/up-to-date、GeoData 状态、备份创建确认与结果、恢复预览取消、repair dry-run、bridge status/audit、卸载取消/真实卸载、证书状态/无需清理、doctor、服务、日志、统计、rill 均有真实结果页转录。
- 用户与端口：A/S/U/R 全路径真实对象选择；S 显示真实连接信息（URI 脱敏）；U 默认值预览并 0 取消；新增/删除后分别用真实 Reality 客户端验证 accept/reject。端口 8443→10443 的成功、取消、占用失败与回滚均有结果页。
- 语言与 ASCII：语言页 en/zh 本族名与当前标记；ko 持久化重启；ASCII 40×24 无 ANSI、无非 ASCII 字节。
- 说明：以上为 68 段完整 PTY 转录（ANSI），不是物理终端照片；仍未由独立视觉审查签收分层设计、RTL 字形、粗体塑造与六语×全尺寸矩阵。18 屏 18 PARTIAL / 0 NOT_RUN / 0 FULL，NO_GO 不变。

## 2026-11-30 补证轮：relay 失败态与 legacy 活体安装（候选 b23410e0）

- 新增 relay 屏幕：`home-relay-en/zh-80x24`（真实转发成功态）、`home-relay-upstream-down-en`（上游进程停止）、`home-relay-down-en/zh`（后端容器停止）。三者在 PTY 层级都保留 Nginx active；失败态只有 deep client-probe 能指出 relay-probe fail，首页本身不呈现该失败。
- 新增 legacy 屏幕：`home-legacy-real-en/zh`（真实 Bash 安装的只读发现页）、`home-after-migration-en`（迁移后首页不再显示 legacy 状态）。
- 这些仍是 ANSI PTY 转录，不是物理截图；新增屏幕没有独立视觉签收，因此不改变 18 屏 PARTIAL / 0 FULL 与整体 NO_GO。
- Phase04 冲突：独立视觉签收不约束 Phase04 fixture 的业务断言。以 b23410e0 重跑当前 runner 为 44/0，确认旧 42/1 来自旧 runner 的 `degraded` 期望；该冲突按 runner 期望一侧关闭，视觉签收范围不变。


## 2026-12-01 终端收口 02（候选 91ca221d）

- `home-node-en-80x24`：状态、Xray/Nginx 服务行、`Reality + xhttp`、`Public port: 443`、`Users: 2`、`Certificate: not applicable`；分层为服务 / 协议与端口 / 用户与证书。
- `home-node_tls-en-80x24`：`Certificate: 19 days` 且给出证书临期建议与 `4  Certificate management` 入口。
- `home-relay-en-80x24`：Nginx 行、`Listen: 0.0.0.0:8443`、`Relay target: 10.0.0.5:443`、`Forwarding: unverified (needs a real client check)`；未把转发显示为健康。
- `home-node-zh-40x24`、`home-relay-zh-40x24`：40 列单列可读；`home-node-en-40x24-ascii` 无 ANSI、无非 ASCII。
- `home-legacy-zh-80x24`、`home-empty-en-80x24` 保持只读边界。
- 仍为 PTY 转录 PNG，非物理截图；六语全尺寸矩阵与独立视觉签收未做，18 屏不重评，NO_GO 不变。

## 2026-12-01 closeout 03 当前运行界面对照（候选 8d698d48）

### 证据

本轮实际运行的候选是 linux/arm64 `8d698d48b9f73ca225deddf2d7ea305202f5d274be30edf432ee0d2e60493288`。PTY 字节经 `render_full_pty.py` 用 pyte/Pillow 还原成终端网格图；不是 OS 截图。用户列表的测试标识已脱敏。

- 首页：`evidence/business/terminal-final-20261201/screenshots/01-home-en-80x24.png`
- 用户列表：`evidence/business/terminal-final-20261201/screenshots/04-users-list-en-80x24.png`
- 公网端口失败/旧状态保留：`evidence/business/terminal-final-20261201/screenshots/03-public-port-failure-en-80x24.png`
- 以上图像大小及 SHA：`evidence/business/terminal-final-20261201/screenshots/manifest.json`

### 参照 5 张“局部分层背景”设计图的观察

1. **首页与安装状态（参考图 01）**：真实页面顶部标题干净，服务状态与协议/公网端口/用户数聚成状态区，下面用分隔线隔开七个主导航项；底部快捷键和输入提示独立成条。保留了轻量终端感。当前状态区只有局部底色，边界和重点状态块不如参考图明确；终端格线限制下没有圆角、投影或图标；下半屏留白较多。
2. **用户管理与语言（参考图 03）**：实际对象列表不显示 URI/凭据；A/S/U/R 任务动作清晰分离，底部有返回与输入提示。当前列表以文本行呈现，用户数与对象状态没有参考图那样的单独卡片/状态芯片；两用户 fixture 使垂直留白明显。多语 40/80/120×24/40 transcript 覆盖齐全，但本轮截图仅保留 English 80×24 代表页。
3. **端口修改与结果反馈（参考图 04）**：当前失败页能明确展示旧公网端口仍生效、没有提交和服务检查建议；本轮真实占用端口的客户端探测失败后，Nginx/metadata/旧客户端均回到旧端口。相比目标，结果卡片和多项校验状态没有独立分层；这是“能理解”但尚未达到参考图的完整结果呈现。
4. **维护与取消反馈（参考图 05）**：备份恢复与 GeoData 刷新已有真实业务命令证据，取消及结果矩阵有 PTY 覆盖；本轮未将维护页单独重建为截图，域名请求路径受容器 fake-DNS/DoH 与 finalrule 阻断；独立固定公网 IP 的真实恢复后客户端请求已通过，但域名解析路径仍未验收，不能宣称恢复全路径完整。
5. **兼容与中转（参考图 02）**：本轮代码没有改 relay 业务；历史真实 relay 数据面证据仍绑定 b234 候选，可按影响分析复用，但不当作 8d 候选的独立新验收或本轮新截图。

### 结论

对齐处：清洁标题区、状态摘要、清楚分隔、简短菜单、独立底栏/输入、基于真实状态，以及错误/取消的明确反馈。

适配处：普通 ANSI TTY 使用方形局部底色和细分隔线；不使用网页式圆角/阴影或大量图标；屏幕内容宽度跟随终端而不拉满 120 列。界面不伪造参考图中的示例运行数据。

未对齐处：局部层级仍较弱，状态/结果块的辨识度、菜单页面的纵向节奏与留白尚未达到设计样例。当前仅有主审观察，没有独立 QA/owner 签收；不能标菜单视觉验收 GO。也未验证颜色对比度、屏幕阅读器顺序或真实字体 shaping，不能据截图宣称无障碍合格。


## 局部状态底色改进复核材料（候选 `c2796d97`）

真实 Docker/systemd + Xray 安装态重新采集首页与用户菜单。成功状态现在使用暗绿局部底色，普通信息维持灰底，输入栏和快捷键栏分别独立；没有全屏铺色。图像为 PTY 网格还原。前后截图与 hashes 在 `evidence/business/terminal-final-20261201/screenshots/layered-colors-manifest.json`。测试用户标签已统一脱敏为 `primary@example.invalid`。本次只解决状态区同色的问题；菜单面板/编号、用户行芯片、失败/恢复结果卡、纵向留白及其余尺寸/平台仍待改。独立 QA follow-up 已完成：确认配色改进有限、没有回归，但整体视觉仍 NO_GO；复核记录见 `evidence/business/terminal-final-20261201/independent-qa-review.md`。
