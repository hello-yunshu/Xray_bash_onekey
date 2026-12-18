# Round147 增量：六语代表性画面与结果页

本轮归档 15 张由真实字节重建的 PNG：六语各两张 80×24 首页和非 primary 删除预览（12 张），以及英文 40×24 ok/partial/rolled-back 三个 typed 结果页（3 张）。来源、类型和 CRLF 处理见 [截图元数据](evidence/round147-20261217/screenshots/metadata.json)。它们不是设计样例、同一连续业务流程的录屏或物理终端照片；结果页也不是对应事务的真实截图。

**可直接核对的改进。** 六语首页都保留产品标题、Xray/Nginx 状态、协议/端口/用户/证书摘要、七组导航、0/?/L 页脚和输入提示符。删除预览都显示具体目标、inbound、影响范围、旧会话不保证立即断开、事务重启说明、确认与默认取消。英文 40×24 结果页把结论、端口变化、配置/服务/客户端检查、原因、下一步、D/2/0 动作和提示符分层保留；没有把 partial 写成客户端成功，也没有把 rolled-back 的恢复事实写成未经验证的“已回滚”。

**不能由结构 0 bad 推出的结论。** 40 列完整矩阵证明这些受控页面没有超过测量宽度的最终清屏行、没有空网格、裸 key 或丢失返回项，但不证明信息密度、措辞自然度、颜色对比、字形或波斯语阅读顺序已达到设计要求。波斯语 PNG 使用可用 Unicode 字体逐格重建，不能证明真实终端的原生 shaping/bidi；其余语言也尚未完成独立语义签收。本轮没有重新生成 before/after 像素级 A/B，沿用 Round145/146 的真实前后对照和 18 屏差异，不把不同节点状态包装成严格同状态比较。

**过程纠正。** 结果 PNG 初次直接用 LF-only 的 Go 测试缓冲区喂给 pyte，出现阶梯状错位；这些误导性图片已删除，改为仅在渲染输入中把 LF 规范为 CRLF，并逐张查看最终文本/PNG。原始 `.raw.log` 未改动，结构校验本来就按最终清屏帧而非 pyte 网格测量。辅助 pyte 报告的 48 个宽字符超宽同样不作为产品缺陷。

**结论：** 代表性画面可交维护者方向性核对，owner 视觉接受仍 **NOT_GRANTED**，18 屏最终设计符合性和整体 Goal 继续 **NO_GO / OPEN**。

---

# Round146 增量：最终候选 18 屏与多用户对象

r145d 的 18 个真实映射经最终 VT 网格检查：失败页停在“Change did not complete”及原因/旧端口/恢复动作，不再停在后续输入页；单用户页只保留 Selected 与 Primary（仍有轻微语义重复），行首箭头已去除；同 inbound 第二用户选中后同时出现 `Selected: r145-user2` 和 `2 ▸ r145-user2`，R 为可用状态。fresh 主矩阵的 `visual-user` 与 focused `r145-user2` 均确认为非 primary，删除预览显示真实对象、影响和默认取消，未确认删除。

40×24 首页、relay 与 ASCII 的导航、footer 和提示符保留；其余 15 屏没有全部完成 40 列验证，不能由 80 列主矩阵推断窄屏全部合格。18 屏自动锚点/字符宽度检查为 18/18，但 `home-healthy` 是中文，其余 17 屏是英文；独立 Agent 对契约 `zh` 的机械比对已通过显式 actualLanguage 字段澄清，不把英文实现屏称为中文截图。所有 PNG 仍由真实 PTY 经 VT 重建，不是设计样例或物理终端照片。

独立复核未发现缺帧、冒名或多用户指向错误，但未运行本机 pyte、未独立重算候选二进制 SHA，也未授予 owner 视觉签收。“失败已回滚”样例语义没有被占用端口预检失败证明。恢复页显示 10 files 和 pre-restore 路径，层级明确；恢复后的客户端超时属于数据面未闭环，不据成功标题宣称整体健康。整体 **NO_GO / OPEN**。

---

# Round145 增量：18 屏证据复核与标题/用户层级

独立只读 Agent 对照契约检查了 18 项映射、38 个矩阵帧和 relay 渲染。其最重要结论是证据问题而非新的业务缺陷：原 `result-error` 的最终 VT 网格停在后续端口输入页，失败标题只存在于原始流的前一帧；`home-healthy` 曾错误复用英文首页。主 Agent 已分别用真实 r145a 占用端口失败结果和 `home-zh` 中文帧修正映射，旧原始帧与 65/1 矩阵结果继续保留，没有重写历史。

`result-partial` 已从完整 PTY 重新 VT 渲染并绑定 r142a：标题“Configuration committed; business check incomplete”、8443→9443、配置/服务检查、客户端未验证原因及 D/2/0 动作完整。它是真实提交结果，不是 typed fixture，也不证明新端口客户端成功或自动回滚。`language` 的 `✓ Current` 被复核为清楚，不需要修改；标题与样例的差异继续记录。

标题修复后的真实 80×24/40×24 画面显示：顶级 `Idleleo / 分类`，子页“父分类 / 当前任务”，消除旧 `Menu › … › …` 的三级重复。中文维护、英文证书和法文更新组在 40 列均保留动作、footer 与提示符；法文长标题折成两行，仍不算所有语言/页面的最终密度签收。用户页的 `Selected + ▸ + Primary` 被独立复核列为低严重度冗余；最终单用户行箭头已移除，多用户显式选择保留箭头，Primary 保护文字保留。

[真实前后对照](evidence/round145-20261216/before-after-r145.png)来自两个候选的真实 PTY，节点状态不同（Reality/443 与 WS/10000），因此只用于标题和选择层级对照，不能用于声称业务状态完全相同的像素级 A/B。所有 PNG 均为 VT 网格重建，不是设计样例、物理终端照片或原生 RTL shaping 证明。

**未关闭：** 同一最终 SHA 的 18 屏、同 inbound 多用户选择、最终 SHA 非 primary 删除、全部 PNG/ANSI 色彩独立目检、六语全任务/尺寸、Windows/mobile/原生 RTL 和 owner 视觉签收。整体 **NO_GO / OPEN**。

---

# Round142 增量：对象中心文案密度打磨

真实六语 40×24 PTY 重拍显示：中文标题由两行降为一行，英文说明由三行降为两行；动作、计数和提示符均保留。法/俄/韩的 breadcrumb 或长计数行仍有合理折行，不能据此宣称所有语言已达到 SCREEN_SPEC 的紧凑度。PNG 与 VT 文本见 [Round142](evidence/round142-20261216/summary.json)。这只是局部改善，不是 18 屏最终复审或 owner 签收；整体 NO_GO/OPEN。

---

# Round137 增量：Fail2ban 对象选择与确认

真实 PTY 显示状态页只给计数和 `B Banned IPs / unban`，对象页才显示 `203.0.113.250 · nginx-badbots`，确认页明确 jail/IP 与“不加入信任列表”，结果页给出去重后的解封事实和剩余数量。信息层级符合“状态总览 → 对象选择 → 风险确认 → 真实结果”，且没有在总览泄露 IP。

差距：对象页和确认页正文仍偏长，100×32 下留白较多但层级清楚；40 列六语实际 PTY、超过 8 项的分页视觉和原生 RTL 尚未验证。状态提示已从“请用高级 CLI”改为 B 入口。owner 未签收，整体 NO_GO/OPEN。

---

# Round136 增量：结果层级修正与前后对照

真实前后图见 [before/after](evidence/round136-20261216/before-after.html)。旧版标题和 `✓ Configuration committed.` 同义重复；新版在未验证时以“配置已提交，业务验证未完成”为结论，下方分别显示配置校验、服务和客户端未验证。probe 成功时使用稳定“修改已完成”，客户端成功只保留一个检查行。六语 40×24 无滚动/缺键，但这不是 18 屏整体验收或 owner 签收。

---

# Round135 增量：gRPC 编辑页与结果页

真实 PTY 覆盖字段列表、输入页、非法值就地拒绝、dry-run 确认和 apply 结果。100×32 VT 重建图显示信息层级清楚：当前字段、变更值、影响、确认与返回均可见；非法值提示没有把输入发送到 core。结果页的“gRPC service name → team.grpc-v1”对象上下文明确，且“客户端连接未验证”警告没有被后续外部探测改写为页面当时已验证。

仍有明确的重复层级：结果页顶部 `Configuration committed` 与下方绿色勾选 `✓ Configuration committed.` 重复，`Xray + Nginx service is running` 与未验证客户端属于不同层级但视觉上相邻。本轮只记录，未为美化而修改共享结果组件；后续应去掉重复标题/勾选项并保留服务与客户端两种证据状态。该审查不是 owner 签收，也不是 18 屏整体通过。

---

# Round134 增量：日志轮转六语窄屏与部分失败

本轮只审查日志轮转任务的新增/变更画面，不是 18 屏整体复审。最终 r134b 共 24 个六语 × 40×24 真实 PTY 帧：enable/disable 确认与结果。VT 网格验证无超过 40 个终端单元格的行、无未解析 catalog key，所有帧保留原始字节、渲染文本与 PNG。额外的真实 partial-failure 英文 80×24 帧显示失败标题、部分状态警告、active timer 和首行错误；它不是成功页，也不表示自动回滚。

直接查看 PNG：英文信息层级为“页面标题 → 结果/影响 → timer 事实 → 返回/动作”，中文、法文、波斯语、俄文和韩文均使用各自 catalog 文案。首轮中文 PNG 方框来自渲染器字体回退不足，使用 Round133 CJK fallback 后可读；这不是产品语言缺字。波斯语图像是 VT/字体重建，不证明原生 RTL shaping 或阅读顺序。

仍可见的设计差距：40 列下英文/中文等长标题会换到第二行，法文/俄文 breadcrumb 前出现额外空行；确认正文较长，窄屏首屏几乎占满，但本轮 24 帧均保留确认项与提示符。上述问题登记为后续共享页头/密度打磨，不把“无超宽”提升为“完全符合 SCREEN_SPEC”。owner 未签收，18 屏与全部任务/尺寸仍未按 r134b 重拍，整体 **NO_GO / OPEN**。

---

# Round133 最终 18 屏与六语视觉复核

## 独立初审

独立设计 Agent 完整阅读 SCREEN_SPEC、18 份 Round133 初始文本并查看其可读取的 PNG，按契约顺序给出 **11 PASS / 6 PARTIAL / 1 FAIL**。通过：home-new、home-legacy、home-fault、home-relay、add-user、remove-preview、port-preview、result-cancel、language、home-en、home-ascii。PARTIAL：home-healthy、home-narrow、users、result-error、result-partial、maintenance；FAIL：result-ok。

最高置信问题为：①“修改成功”与“服务未确认”同时出现；②结果页缺少样例中的详情/诊断和完整返回；③users 先选对象还是直接按 S/C/U/R 不清晰；④`?/L` 与 `0` 返回在不同采集方式下不一致；⑤维护“更新”和端口预览长说明/主动作层级仍有差距。审查者明确：可交 owner 方向性 review，不可签收；未运行事务或测试，未授予 owner/Goal 接受。

## 主 Agent 核对与修复

- 结果标题改为只声明“端口已变更；客户端请求已验证”；只有拓扑要求的服务全部 known/active 才使用“端口、服务和客户端检查均通过”。direct 必须确认 Xray，托管 Nginx 必须确认 Xray+Nginx，N/A 或全未知不冒充健康。
- 结果详情 `2` 始终有真实内容：端口变化、事务状态以及 typed report/stderr；NO_CHANGE 也可进入。真实交互循环统一提供 `0 返回 · ? 帮助 · L 语言`。早期直接调用 renderer 的截图漏掉循环 footer/prompt，属于采集夹具边界，已改用 `menuShowPublicPortResult` 重拍。
- users 在未选择时提示“先选用户编号，再用 S/C/U/R”，选中后显示对象和同一下一步；保留 primary 保护。
- 维护父页仍是五个任务组，“更新”进入独立的状态/检查/应用/配置子页。主 Agent 不采纳“把三个动作重新塞回父页”的低置信建议，因为现有信息架构与 GOAL 的分层要求一致；父页顶部已说明检查与应用分离。该屏相对样例仍是 PARTIAL 差异，不宣称完全一致。
- 端口预览保留拓扑、冲突检查、事务恢复和 S 显示链接等安全信息；没有为缩短页面删除关键风险，因此与概念样例的密度差异继续记录。

## 定向复核与最后修正

同一独立 Agent 随后复核关键文本，给出 **15 PASS / 2 PARTIAL / 1 FAIL**：users、result-error、result-partial、home-healthy、port-preview 等 15 屏 PASS；ok 缺少 Unknown 服务旁的直接诊断、维护“更新”未明示检查为 PARTIAL；relay FAIL 是本轮重拍使用了被后续脚本覆盖的不完整元数据，画面退化为通用“状态不可用”，并未证实为产品回归。主 Agent 恢复先前已验证的完整 relay metadata/fragment 后，r133e 重拍重新显示角色、Nginx Unknown、端口/后端、用户不适用和 forwarding unverified。

`5d3393123` 为 ok 页在服务未确认时增加 `D 运行诊断`，维护父组改为“更新：状态 / 检查 / 确认后应用”，实际三个路由仍在子页；两条新断言先失败后通过，`internal/cli` 全包通过。r133e 最终全量门禁通过。owner 仍未签收，维护与端口预览相对概念样例的密度差异继续保留。

## 最终真实图像与边界

[18 屏 before/after](evidence/round133-20261216/before-after-18.html) 对照 Round122 与本轮公开帧（15 屏 r133d、3 屏 r133e，逐屏记录 SHA）；[六语导航/取消索引](evidence/round133-20261216/locale-matrix/index.html) 包含 252 帧，另有 108 个结果帧（107 r133d + 1 r133e）。所有 PNG 都由真实 PTY 字节经 VT100 模拟器重建，不是设计样例或物理终端照片。中文方框曾是证据渲染器首选字体缺字，已用 CJK 回退重新生成；波斯语采用可用字体渲染，但这不证明原生 RTL shaping、阅读顺序或真实终端表现。

结果 ok/error/partial 是 typed state 显示夹具；new/legacy/relay/users/remove 是受控状态或取消流程。owner 视觉接受仍为 **NOT_GRANTED**。最终结论：指定差距已收敛并有回归/截图证据，但 18 屏完全符合、六语全任务、ANSI/原生字形和 owner 签收仍不能宣称完成。整体 **NO_GO / OPEN**。

---

# 历史：Round130 增量视觉记录（2026-12-16）

新增 Reality 移除对象列表、精确键入确认与结果页。真实 40 列帧发现底部长 prompt 不会随摘要折行，英文/法文等存在超宽；已把完整后果留在正文、底部改为短 prompt，并加入六语 × 40/80/120 的高度与行宽回归。最终 zh/fr 40×24、en 80×24 帧已重建查看，未见超宽或提示丢失。早期溢出帧保留为 `pre-prompt-fix`，不作为通过证据。公开脱敏使用与真实 ID 等长的合成十六进制值，避免改变换行。

这只是该流程的局部复核，不是六语全状态、18 屏最终 SHA、ANSI 字形/RTL 或 owner 签收。整体 **NO_GO / OPEN**。

---

# 历史：Round129 增量视觉记录（2026-12-16）

本轮直接查看了轮转启用/禁用、gRPC 提交结果、Reality 自动添加结果和持锁修复预览的真实 PTY 重建 PNG。它们证明这些新增任务页在 80×24 英文终端中可读，**不是独立设计审查、六语验收或 owner 签收**。记录两项后续打磨：Reality 页通用“结果本身不证明连接”与同屏 `Client probe: ok` 同时出现，应明确通用提示与独立探测的层级；gRPC 页“Configuration committed”标题与绿色勾选句重复，可在下一轮结果页共享样式中收敛。

最新完整 18 屏基线仍为下方 Round122 / r122a；当前产品已到 `aa8aa7c90`，需要最终 SHA 重验。整体 **NO_GO / OPEN**。

---

# 历史：Round122 视觉与设计对照（2026-12-15）

[Round122 屏幕矩阵](design-screen-matrix-round122.json) 的 18/18 屏均绑定 **r122a / `8b3505c42`**，不再使用上一轮 14+4 的混合候选。每屏都有脱敏真实 PTY、VT 文本和 PNG；尺寸全部符合契约，未发现裸 catalog 键。独立 Agent 对照 SCREEN_SPEC 完整阅读 18 份 render 文本，结论为 **17 PASS / 1 PARTIAL / 0 FAIL**。唯一 PARTIAL 是 users 与 remove-preview 的公开脱敏把多个账户写成同一别名，造成“31 用户却全部同名”的假象；原始帧确认账户不同。改为稳定的一一对应别名后，限定复核 **CLOSED（仅证据可辨识性）**。

本轮还修复了独立静态/交互审查发现的四类问题：波斯语数字提示与 parser 不一致、非法确认直接取消、结果页空行退出、未知 Nginx 拓扑误按 direct；`B` 诊断备份快捷键与新增返回判断的冲突也在测试中发现并修复。波斯语 `۰` 的真实 PTY 返回已单独取证。

**仍不能称为完整视觉验收**：审查者只成功查看少数 PNG，多数图片受读取限制；未完成 ANSI 色彩、实际字形/shaping、光标、物理终端和 owner 目视签收。六语 × 全 18 屏、120 列/40 行、全结果状态仍未覆盖。前后对照可直接查看 [18 屏 Before/After 对照页](evidence/round122-20261215/before-after-18.html)，也可逐屏查看 [Round121](evidence/round121-20261215/rendered/) 与 [Round122](evidence/round122-20261215/rendered/) 的真实转录重建图；设计样例只用于对照，未混入实机证据。整体 **NO_GO / OPEN**。

---

# 历史：Round121 视觉与设计对照

[统一屏幕矩阵](design-screen-matrix-round121.json) 已覆盖 18/18 真实 PTY：14 屏 r121a、4 屏 r121b；每屏均有脱敏 transcript、VT 文本和 PNG。独立 Agent 完整阅读 18 份 render 文本，初审 **14 PASS / 4 PARTIAL / 0 FAIL**，四项修正后的限定复查均 **CLOSED**。它没有评价 ANSI 色彩、真实字形、光标或图片，因此不是完整视觉 PASS，更不是 owner 接受。

本轮关闭的具体文本差距：`None + ws` 改为仅显示 `ws`；relay 的用户分类去掉歧义 `[x]`；中文 Reality 端口建议不再留下“检查请求端口的”短孤行；维护首项恢复 `1  更新` 的双空格列。新增选中用户名称、状态页返回诊断组、40 列短标签和未知服务诊断建议。

仍 OPEN：全部 18 屏同一最终 SHA 重拍、六语 × 全状态/宽高、颜色/字形独立检查、中文其他孤行与英文窄屏末词、物理终端、RTL/Windows/手机以及 owner 目视签收。整体 **NO_GO / OPEN**。

---

# 历史：Round120 OPS 与日志局部复核

本轮只对运行/OPS 结果页做真实终端复核：80 列英文计数拆为“漂移/告警”和“最近失败/计划告警”两行，服务状态不再显示长 `sandbox-not-queried` token；40 列使用 `0 · ? · L`，N/P 保留在任务动作区且不重复 `(N)`。中文与英文 80 列、英文 40 列共 5 帧均由 r120c 真实 PTY 重建，完整 24 行内无超宽，连续返回 rc=0；日志跟随失败停止页的中英文切换另有一帧真实证据。

真实图片：[英文 OPS 80×24](evidence/round120-20261215/ops-en-after-L.png)、[中文 OPS 80×24](evidence/round120-20261215/ops-zh-before-L.png)、[英文 OPS 40×24](evidence/round120-20261215/ops-en-40-summary.png)、[40 列告警详情](evidence/round120-20261215/ops-en-40-warnings.png)。这些不是设计稿或物理终端照片，也未进行新的独立视觉 Agent 签收。

**未关闭**：18 屏并非同一最终 SHA；最新共享布局后未统一重拍；结果 shell、页界、信息密度、中文孤短行、六语全状态、RTL/原生终端和 owner 视觉接受仍 OPEN。本轮局部可读性改善不能改写为设计符合性终审 PASS。

---

# 历史：Round115 独立审计与本轮修正

## Round115 独立审计与本轮修正

独立只读审计完整阅读 Round114 的 18 份真实 render 文本，认为首页、安装/旧版、故障/relay、端口预览及成功/部分结果的信息层级已基本脱离原始 CLI；主要差距转为对象动作、术语一致性、结果导航和窄屏证据。该判定是审查者对指定文本的分项评价，不是 owner 签收。

本轮已针对可复现问题修改：ASCII 下切换语言后所有嵌套页强制英文且不写语言偏好；用户结果主页不再显示裸 `COMMITTED`，机器状态移入执行详情并提供 `2`；add/remove 节点复用 `Reality · 端口` 而非内部 tag；维护父项只显示“更新”，状态/检查/应用保留在子页。真实 PTY 与最终候选绑定见 `report-round115-20261214.md`。

仍未关闭：users 未选对象时 S/C/U/R 的反馈、统一所有结果 shell 的 `?/L` 与返回契约、中文孤短行、全部结果 40×24、六语 × 18 屏、原生 RTL/物理终端和 owner 视觉接受。因此不能把本轮局部改善写成 18 屏终审通过。

---

# 历史：Round114 18 屏统一重拍与六语矩阵

Round114 的 18 屏均为真实 Go PTY：17 屏绑定 r113h，users 绑定 r114b；结构/PNG 尺寸 18/18。独立初审 **15 PASS / 3 PARTIAL / 0 FAIL**，40 列渲染错误与 users 对象指向两项经限定复查 CLOSED。六语五类任务矩阵最终 180/180（175 原始通过 + 5 个 r114b 替代重拍），但不是六语 × 全部 18 屏或全结果状态。

真实截图联系表：[Round114 index](evidence/round114-20261214/index.html)；前后对照：[首页](evidence/round114-20261214/before-after-home.png)、[用户页](evidence/round114-20261214/before-after-users.png)。PNG 由脱敏 PTY 经终端网格重建，不是设计稿或物理终端照片。owner acceptance 仍为 NOT_GRANTED。

---

# 历史：Round113 聚焦真实画面与交互修正

## Round113 聚焦真实画面与交互修正

新增 `evidence/round113-20261214/rendered/`：真实三用户列表、维护页、证书/运行分组、语言选择、端口预览/敏感链接/返回/取消、31 用户翻页和重复邮箱失败主/详情。13 个有效/历史尝试帧均有明确候选与来源记录；结构检查 13/13 通过，但 `users-selected-page1` 是误在单用户 root 的 harness 尝试，不计作翻页通过。

本轮不是 18 屏统一终审。三用户页比 Round112 的 31 用户页更接近 SCREEN_SPEC 的对象列表示例，但仍保留“先输入编号”的提示和常显弱化动作；端口链接页改为独立停留页，失败页增加稳定原因与诊断/详情动作。独立代码复审发现的动作错绑已修复并有逐键测试，不能仅凭 PNG 判断按键行为。

**结论：局部信息层级和操作闭环改善，owner 视觉接受、最终单 SHA 18 屏、六语全状态/尺寸与原生终端验证仍 OPEN，整体 NO_GO。**

---

## 历史：Round112 18 屏真实重拍与独立复核

当前主矩阵为 [Round112 屏幕矩阵](design-screen-matrix-round112.json)，真实帧位于 `evidence/round112-20261214/sanitized/`，重建图位于 `rendered/`。18/18 均有 PTY、无超宽、无裸词条且有提示符；这些不是 HTML 设计样例或物理终端照片。其余 15 屏绑定 r111f，users/maintenance 绑定 r112b，port-preview 绑定 r112c，不能表述为同一最终 SHA 的统一重拍。

独立初审对照 SCREEN_SPEC 阅读全部真实文本并抽查 PNG，结论 **15 PASS / 3 PARTIAL / 0 FAIL**。三项差距及修正：users 的 S/C/U/R 改为常显但未选对象时弱化并要求先选编号；port-preview 以“安全层 + 传输”替代单独 `raw`，且 none/ws 不显示无意义的 `None`；maintenance 首项明确“状态 / 检查 / 确认后应用”。独立限定复查确认三项屏显 CLOSED，但未复核对应按键执行或更新执行，也未批准其他屏幕、六语、整体 Goal 或 owner acceptance。

**结论：18/18 采集与局部视觉问题关闭不等于设计终审通过；最终单 SHA 重拍、六语全状态/尺寸、真实客户端与原生终端验证、owner 目视接受仍 OPEN。整体 NO_GO / OPEN。**

---

## 历史：Round107 18 屏结构复核与前后变化

当前真实产品证据为 [Round107 屏幕矩阵](design-screen-matrix-round107.json) 和 [截图目录](evidence/round107-20261214/rendered/)。这些 PNG 均由脱敏后的真实 PTY 字节经终端网格重建，不是 HTML 设计样例，也不是物理终端照片。17 屏来自 r107b，`result-error` 来自 r107c；逐屏 SHA 与候选绑定在 `capture-records.json`。

- **Before/After 实图**：[首页](evidence/round107-20261214/before-after/before-after-home-healthy.png)、[用户列表](evidence/round107-20261214/before-after/before-after-users.png)、[删除预览](evidence/round107-20261214/before-after/before-after-remove-preview.png)、[错误结果](evidence/round107-20261214/before-after/before-after-result-error.png)。左侧为历史 r81e PTY 重建，右侧为本轮 r107 真实 PTY 重建；拼接图只加版本标题，不冒充同一时刻或物理终端照片。
- **Before 证据纠错**：Round105 曾提供 14 张旧 r81e 画面并误标为 r104c；该候选绑定已失效。更早的 Round81e 可作为旧设计基线，但不能把“文本相同”当作最新代码或设计通过。
- **After**：首页服务状态合并为设计中的双状态行，协议/端口与用户/证书保持紧凑摘要；40 列页脚保留语言项；relay 改为端口/后端摘要和一条适用性说明；用户列表去掉重复已选行；删除预览拆成四条具体后果；维护父项使用短标签。
- **独立判定（r107b）**：18 份 VT 全部读取，9 张 PNG 可见、9 张被图片服务拦截。8 屏为 PASS/PASS，9 屏为 PASS/NOT_VIEWED，`result-error` 为 PARTIAL/PASS，无 FAIL。这里的 PASS 只指该轮文本/已查看图像的结构复核，不是完整交互、六语或 owner 签收。
- **r107c 收敛**：错误页的长阶段解释移入“执行详情”，首屏缩短下一步并再次完成真实 REJECT/回滚。最终帧尚未取得独立复审 PASS，不能沿用或提前升级为 PASS。
- **仍存差距**：标题版本未按参考右端对齐；120 列内容宽度策略、六语长文案/RTL、40 行和矮屏、结果页完整操作、relay 禁用项实际拒绝等仍需按各自范围验证。9 张 NOT_VIEWED 不猜评。

结论：**18/18 采集齐全，但设计符合性终审和 owner acceptance 均未完成；整体 NO_GO / OPEN。**

---

## 历史：Round103 分享/QR 结果页局部复核

- r103e 独立视觉 QA 对信息层级、状态、返回操作和凭据提醒为 PASS，对 40 列数字/单位断行及 ASCII 撇号为 PARTIAL。r103h 已缩短尺寸文案并使用 ASCII apostrophe，重拍 40×24 可见完整 `63×40（列×行）`；尚未重新取得独立视觉 PASS，也不是 owner 签收。
- 真实证据：[40×24 QR 降级](evidence/round103-20261214/rendered/r103h-qr-zh-40x24.png)、[80×24 QR 降级](evidence/round103-20261214/rendered/r103h-qr-zh-80x24.png)、[ASCII 降级](evidence/round103-20261214/rendered/r103h-qr-en-ascii-80x40.png)、[80×50 公开占位图](evidence/round103-20261214/rendered/r103h-qr-zh-80x50-redacted.png)。最后一张的矩阵占位是证据脱敏，不是产品界面；真实矩阵经 zbar 解码一致，但为避免公开测试凭据不保留可解码 QR。
- 长 URI 不再被程序插入硬换行；终端自动折行高度计入分页。该结论仅限分享页和本次 227 字符 Reality 测试 URI，不代表所有长链接、六语或极端高度均完成视觉验收。

---

# 历史视觉入口（Round100）

## Round100 六语首页独立复核

- 18 组真实 PTY 技术检查通过；独立视觉 QA 对 zh/en/fr/fa/ru/ko 均为 **PARTIAL**，不是 PASS，也不是 owner 签收。详见 [审查记录](evidence/round100-20261214/reviews/home-visual-review.json)。
- 主要差距：版本紧随标题而非参考右对齐；80/120 内容宽度相同；英文 40 列页脚两行；法语长标签和波斯语字形/RTL 仍需直接目视。ASCII 已在 Round102 补采，不再是 NOT_VIEWED；物理非 UTF-8 终端仍未实测。
- 标题右对齐实验因真实 TTY/尺寸探测路径不一致、未产生可见效果而撤销，未提交；不能宣称该差距已修复。
- 补充真实只读屏：[维护与更新](evidence/round100-20261214/rendered/maintenance-zh-80.png)、[语言选择](evidence/round100-20261214/rendered/language-zh-80.png)，均为 r99b 真实 PTY；尚未做独立视觉判定。

---

# 历史视觉入口（Round99）

## Round99 首页密度前后对照

- 改造前：[r81e 中文健康首页](evidence/round81-20261213/screens-final-r81e/home-healthy.png)在 r34 把协议、端口、用户、证书拆成四行事实。
- 改造后：[r99a 中文 80×24](evidence/round99-20261214/rendered/home-zh-80.png) 与 [40×24](evidence/round99-20261214/rendered/home-zh-40.png) 使用三行状态摘要；协议/端口、用户/证书在可容纳时同行。
- 判定：较旧版更接近 SCREEN_SPEC 的紧凑双列事实区，但标题版本位置、固定列对齐、留白仍未完全一致。该判定是主 Agent 对真实文本/PNG 的局部复核，不是独立 QA 或 owner 签收。
- 六语只完成真实首页模型的 40/80 宽度与 24 行高度测试，未拍六语真实 PTY；18 屏仍停留在 r81e 统一矩阵，不能写成最新 SHA 全量通过。

---

# 历史视觉入口（Round98）

## Round98 新增真实结果画面

以下均为 `r98b/r98c` 真实 Go 二进制的 PTY 字节重建，不是设计样例：

- 流量采样：[中文 80×24](evidence/round98-20261214/rendered/traffic-zh-80-result.png)、[英文](evidence/round98-20261214/rendered/traffic-en-80-result.png)、[法文 40×24](evidence/round98-20261214/rendered/traffic-fr-40-result.png)、[波斯文](evidence/round98-20261214/rendered/traffic-fa-80-result.png)、[俄文](evidence/round98-20261214/rendered/traffic-ru-80-result.png)、[韩文](evidence/round98-20261214/rendered/traffic-ko-80-result.png)。
- 失败与测速：[r34 统计未配置](evidence/round98-20261214/rendered/traffic-r34-failure-zh-80-result.png)、[Cloudflare 主机测速成功](evidence/round98-20261214/rendered/speedtest-success-zh-80-result.png)、[英文取消确认](evidence/round98-20261214/rendered/speedtest-cancel-en-80.png)。
- 改进前后：旧流量页直接输出原始 watch 数据并追加通用暂停；新页有任务面包屑、采样口径、入站分组、累计/速率分层和单一返回。法文 40 列原先把 `;` 单独放到行首，本轮共享换行器将结束标点与前词保留，重拍图确认消失。
- 局限：页面仍采用现有卡片/留白语言，未由独立视觉 QA 或 owner 对这两张新页作设计签收；波斯文等图像不证明原生 bidi shaping。本轮没有重拍最新 SHA 的 18 屏。

---

# 历史视觉入口（Round97）

## 18 屏主矩阵

当前统一设计证据是 [Round81e 18 屏矩阵](design-screen-matrix-round81.json)与 [截图目录](evidence/round81-20261213/screens-final-r81e/)：18/18 有真实 PTY 转录、VT 文本和重建 PNG，18/18 提示符检查通过；独立视觉 QA 为 17 PASS，`add-user` 因静态重建图未绘制硬件光标记为 FAIL_VISIBLE_HARDWARE_CURSOR_NOT_RENDERED，原始 PTY 已确认 `输入用户名称 ›`。**所有 ownerAcceptance 均为 NOT_GRANTED，不能写成 18/18 签收。** 其中 home-new/home-legacy/home-relay 使用明确标注的只读 fixture，result-partial/error 等真实事务范围见矩阵字段。

Round82–94 主要改善状态页、对象选择、结果建议、路径输入和证据真实性，并未重新统一拍摄最终 SHA 的 18 屏。Round95–97 新增页面如下：

- TCP 六语真实“不支持能力”预览：[中文 80×24](evidence/round95-20261213/rendered/plan-zh-80x24.png)、[英文 40×24](evidence/round95-20261213/rendered/plan-en-40x24.png)、[法语](evidence/round95-20261213/rendered/plan-fr-80x24.png)、[波斯语](evidence/round95-20261213/rendered/plan-fa-80x24.png)、[俄语](evidence/round95-20261213/rendered/plan-ru-80x24.png)、[韩语](evidence/round95-20261213/rendered/plan-ko-80x24.png)。
- TCP 真实 Apply/Rollback 结果：[应用](evidence/round95-20261213/rendered-real-mutation/apply.png)、[回滚](evidence/round95-20261213/rendered-real-mutation/rollback.png)；英语任务入口，非首页连续导航。
- Fail2ban 组件结果（明确 fixture，不是真实安装/卸载）：[中文安装](evidence/round96-20261214/rendered-fixture/install-zh-80.png)、[中文卸载](evidence/round96-20261214/rendered-fixture/uninstall-zh-80.png)、[法语 40 列](evidence/round96-20261214/rendered-fixture/uninstall-fr-40.png)。
- Xray 卸载真实沙箱 core 结果：[中文](evidence/round97-20261214/rendered/uninstall-zh-80.png)、[法语 40 列](evidence/round97-20261214/rendered/uninstall-fr-40.png)、[英文](evidence/round97-20261214/rendered/uninstall-en-80.png)。注意：英文文件名 `uninstall-en-80` 是采集器命名错误，内容实际执行了确认卸载，不能作为取消截图引用。

## 与 SCREEN_SPEC 的差距（当前仍未关闭）

1. 最新产品 SHA 没有重新统一拍摄 18 屏；r81e 的视觉结论不能自动覆盖 Round82–98 的所有共享布局变化。
2. Round98 已修复独立结束标点词被推到续行行首的问题，并有法语 40 列回归；中文句号单独换行、法语长标题/长标签断词等其他窄屏排版仍未全面审计。
3. 部分结果页信息仍偏长，尤其卸载影响与恢复警告；虽已支持分页，但首屏信息密度和主动作层级仍需 owner 目视确认。
4. 六语证据不均衡：TCP 有六语只读预览，卸载有六语测试但只有 zh/fr/en PTY；原生 RTL shaping、Windows、手机 SSH 未实测。
5. 上述 PNG 均由真实 PTY 字节经终端网格重建，不是设计样例，也不是物理终端照片；fixture 图片已与真实业务图片分目录。

**结论：READY_FOR_OWNER_VISUAL_REVIEW 的证据仍不完整，整体 NO_GO / OPEN。** 只有用户明确接受当前实际界面并满足其余菜单/六语门禁后，才能改为菜单验收 GO。

---

# 历史视觉入口（2026-12-11，Round30）

最新实际截图、before/after、18 屏限定判定和独立 QA 修复闭环见 [Round30 报告](report-round30-20261211.md)、[Round30 视觉 QA](visual-qa-round30.md) 与 [Round30 屏幕矩阵](design-screen-matrix-round30.json)。这些截图来自真实 PTY/服务，不是 HTML 设计稿；当前结论是特定视觉与窄屏差距已关闭，**不是 18/18 无条件签收，也不是整体 Goal GO**。

以下为 2026-12-02 历史候选记录。

---

# 真实 PTY 视觉复核与参考图对照

> 本文为 2026-12-02 历史候选记录。最新 d036074 候选、18 屏独立 QA 与负责人签收以[2026-12-07 复核](visual-review-d036074-20261207.md)为准；负责人已接受当前界面，RTL 原生显示仍为 PARTIAL。

候选：`01a7553e0bb30178370987be2f8fb5a3af0ffaa0eb4080f1c34f662cd296e27a`  
设计依据：`../codex-terminal-productization-20261129/source-contracts/SCREEN_SPEC.md`、`screens.json`、`../codex-terminal-productization-20261129/design-reference-layered/REFERENCE_INDEX.md`  
独立 QA：NO_GO。复审只针对本候选真实 PTY transcript 和由其重建的截图，不以设计图冒充运行画面。

## 本轮修复后表现

| 参考图/屏幕 | 当前候选证据 | 已对齐 | 仍有差距 |
|---|---|---|---|
| `01_home_layered.png` / 健康首页 | `evidence/screenshots/terminal-final-20261202-confirmed/home-zh-80x24.png` | 短标题、真实运行状态、局部中性灰状态区、健康状态绿点、七类短导航、独立快捷键与输入区；窄屏也有首页实测。 | 状态摘要缺少参考图内部的协议/端口、用户/证书分组；菜单编号和输入栏层级弱；主内容留白较大。QA 判 NO_GO。 |
| `03_users_language_layered.png` / 用户列表 | `users-zh-80x24.png` | 显示真实用户数和选中对象；UUID/分享 URI 隐藏；A/S/U/R 操作清楚。 | 用户项仍是简单横条，缺少独立卡片和有事实来源的启用/暂停 chip；本轮矩阵不是全 18 屏覆盖。QA 判 NO_GO。 |
| 添加/变更确认 | `backup-confirm-before-create-en-80x24.png`；用户变更确认见 `pty-closeout02-rerun/user-preview-en-80x24.screen.log` | 风险说明、默认取消、明确继续/取消，写操作确认门禁保留。 | 本轮缺少添加用户完整实际菜单工作流的逐屏证据。 |
| 备份结果 | `backup-created-en-80x24.png` | 成功状态块、文件数/字节、归档路径、SHA-256 和唯一返回操作；现经本地化 JSON 结构呈现。 | 归档路径/hash仍是技术细节；下一步只提示可在菜单验证，没有直接的一键验证操作；结果页的信息编组仍可进一步接近参考。 |
| `04_port_result_layered.png` / 端口错误结果 | `port-error-en-80x24.png` | 错误状态、当前仍有效旧端口、下一步建议、单一返回；不再显示退出码或重复返回。 | 没有直接的“重试/打开诊断”动作，错误后可操作路径仍弱于参考。 |
| 回滚结果 | `users-remove-rollback-en-80x24.png`；原始日志 `pty-closeout02-rerun/users-remove-fault-en-80x24.screen.log` | 清楚显示 `ROLLED_BACK`、目标和下一步，真实配置字节恢复并经客户端验证。 | 其他部分成功/待恢复状态未完整覆盖。 |
| 旧候选备份结果（改前） | `backup-old-candidate-raw-result-en-80x24.png` | 用作对比：直接显示原始 `archive=... sha256=... files=...` 输出。 | 该图属于旧候选 `8dcd44be…`，不得用来描述当前候选。 |

## PTY 截图说明

目录 `evidence/screenshots/terminal-final-20261202-confirmed/` 中 PNG 是完整 PTY transcript 的终端网格重建，终端列行尺寸与文件名一致。它们能用于审查 ANSI 分区与换行，但不是物理终端拍照；CJK 和 RTL 字体 shaping 不能由此证明。底层 transcript 先对 UUID、测试邮箱和分享 URI 脱敏，报告注明此证据处理。

## 独立 QA 结论

QA 已确认备份默认取消/结构化结果、端口失败页和事务回滚状态在 `01a7553e…` 候选上符合相应局部交互要求；并撤回把旧候选改前图误当作当前备份缺陷的意见。整体仍为 NO_GO：当前首页及用户页层级未达到选定参考，18 屏逐屏覆盖未完成，RTL 真实显示、物理终端与产品负责人签收均缺失。QA 逐项复审交接记录见 `agent-handoffs.md`。

## 80×24 首页分组复核

[改前画面](evidence/screenshots/terminal-final-20261202-confirmed/home-zh-80x24.png) 与 [改后画面](evidence/screenshots/homegroup-zh-80x24.png) 均来自真实 Docker 内的中文 80×24 PTY。改后候选的容器内二进制 SHA-256 为 `5c5cdb07776375452fbb5cce2b19a3f553ba1cd350cfd6bbc131b4ed3f155b31`。[改后转录](evidence/business/terminal-final-20261202-homegroup/home-targeted/home-independent-zh-80x24.pty.log) 显示服务健康与连接账户摘要分区，七类导航、快捷键与输入提示均在首屏。两次采样的用户数来自各自容器的实时状态。新版采用上下分区，和参考图的并排编组仍有差距。PNG 中个别中文标点呈方框，真实终端显示须另行核对。本项为主 Agent 目视核对，最新候选仍待独立复审。

兼容终端补测使用候选 `5c5cdb07…`。英文 ASCII 40×24 首屏保留七类导航与输入提示，转录只含 ASCII 字节且没有 ANSI 转义。[PTY 重建图](evidence/screenshots/homegroup-ascii-en-40x24.png)

UUID 预览矩阵的旧采集器使用 `rstrip("\n")`，丢掉了最后的空输入，因此 36 份 `user-preview` 捕获不能计作确认页覆盖。补测采集器只移除一个分隔换行。候选 `5c5cdb07…` 的英文 80×24 补测到达默认取消确认，未输入肯定值。[补测转录](evidence/business/terminal-final-20261202-homegroup/home-targeted/uuid-preview-en-80x24.pty.log)。

修正采集器后已在同一候选上补采六语 × 40/80/120 列 × 24/40 行，共 36 份 UUID 预览 PTY。逐份核对本地化确认标题及默认取消提示，36/36 均到达目标页。序列停在确认输入，没有提交变更。

[英文 80×24 UUID 确认页](evidence/screenshots/homegroup-uuid-confirm-en-80x24.png)显示脱敏目标、入站、重启影响及默认取消，操作栏与输入提示均在首屏。

[首次使用中文 80×24](evidence/screenshots/first-run-zh-80x24.png) 在全新 Docker 根目录采集，显示未安装、四个入口和独立快捷键与输入栏。I/R 安装交互仍待实现与验证。

独立 QA 复审 `5c5cdb07…`。首页分区改善，但参考图是同卡横向分栏，当前仍为上下两块，菜单键与输入面板层级偏弱。ASCII 40×24 首屏兼容通过。UUID 确认页的目标、重启影响和默认取消均可见，仍暴露普通用户不必理解的入站标识及协议串。确认页采集停在输入，不能计作添加用户或取消结果的画面。整体仍为 NO_GO。后续 `ff3851f4` 的 NO_COLOR 六语专项验证独立记账。

候选 `8169579f…` 在真实双入站 Xray Docker 环境已补采英文 80×24 UUID 确认页。目标为脱敏账户，入站行仅保留名称与端口，重启影响、默认取消和确认输入仍可见。采集在确认输入处停止。[改后画面](evidence/screenshots/confirmation-simple-en-80x24.png)。

同一候选另行补采六语 × 40/80/120 列 × 24/40 行确认页，36/36 转录通过逐份检查。实际页保留本地化目标、入站名称与端口、操作影响及默认取消，旧协议串未出现。该验证覆盖确认内容，视觉与 RTL 仍按独立验收判断。

## Round158（2026-12-18）：无新增截图，仅终端行为证据

本轮不产生新的屏幕截图，也不改变任何设计判定。新增的是 80×24 真实 PTY 转录（添加/删除用户的输入页、确认页、高级 UUID 页、对象选择页，zh/en × SIGINT/Ctrl-C/EOF/`0`，40 例）与非 TTY 的默认人类输出（36 例，六语 doctor/service/update/stats/logs）。

- 明确区分：PTY 原始字节是**终端行为证据**，不是设计目标图，也不是物理终端照片；`service`/`update` 的人类文本为未本地化常量/机器契约，已在报告中标注，不能算六语视觉完成。
- 观察到的可见行为（可复核 raw 日志）：取消帧只在输入/确认页出现，用户列表页 `0` 为返回；高级 UUID 页 `0` 返回确认页。上述形态未被当作视觉缺陷，也未用于关闭 UX01/UX12。
- 18 屏 owner 终审、原生波斯语 shaping/阅读顺序、Windows Terminal/手机 SSH/物理终端仍为未实测；Round147 的 360 显示组合在 `df8db2579..HEAD` 改动 `menu.go`/`catalog.json` 后未重拍（见 D2 文档 impact map），不得沿用为当前 SHA 的视觉证据。
