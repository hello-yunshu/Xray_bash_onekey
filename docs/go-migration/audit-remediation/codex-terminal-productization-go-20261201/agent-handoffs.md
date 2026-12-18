# Round147 主 Agent 与独立审查记录

| 参与者 | 实际范围 | 结果与边界 |
|---|---|---|
| 六语关键页面只读复核 Agent | 复核 remove-preview、add-user、cancel、home/language/users 及 ok/partial/rolled-back 的语义；独立于结构校验，未授权修改产品或批准 Goal | 已启动；最终结论只按实际返回记录。启动、文件定位或结构 0 bad 均不写成独立语义 PASS。 |
| 主 Agent | 252 个真实 PTY 导航、108 个 opt-in typed 结果页、最终帧/VT 辨析、真实恢复失败注入与 10 文件 SHA 比对、回滚后客户端探测、r147a 全量门禁、15 张代表性重建图、脱敏/索引/报告 | 产品 SHA 未变，仍为 `6a683bd7…be9c4`；全量 Go/race/catalog/build、56 i18n、17 ledger、101 color、语法检查通过。真实恢复为 ROLLED_BACK 且 10/10 old SHA 一致、客户端 HTTP 200；未证明中断恢复、全拓扑或 owner 视觉。整体 NO_GO/OPEN。 |

---

# Round146 主 Agent 与独立审查记录

| 参与者 | 实际范围 | 结果与边界 |
|---|---|---|
| 第二轮 18 屏独立复核 Agent | 只读 round146 主矩阵、focused multi-user/relay/partial 与 canonical-grid-check；未改文件、未运行本机 pyte | 确认失败页停在结果、两个删除目标为非 primary、多用户第二人明确、未见缺帧/冒名；指出“失败已回滚”未证、单用户 Selected/Primary 仍轻微重复，并把契约 zh 与英文实现帧的差异标为证据疑问。主 Agent 已增加 actualLanguage 字段澄清；未视为 owner 签收。 |
| 恢复/BBR 只读搜索 Agent | 定位 backup/tcp 代码与历史证据 | 仅返回宽泛文件线索，未形成可执行调用链；主 Agent 直接阅读 backup.go、menu_tcp_actions.go、tcp.go 与 tcpcfg.go 后才执行，不把搜索摘要当验证。 |
| 主 Agent | r145d 全新矩阵、首次授权失败甄别、38 帧脱敏/VT、多用户/非 primary/relay/partial、真实菜单恢复、恢复后客户端探测、BBR 只读 plan、CI 失败日志与报告 | 65/1 旧断言失败；18 映射结构检查通过但非视觉签收。恢复 10 文件/SHA/用户/pre-backup/services 已证，两次 client probe 超时且 origin 直连成功，数据面未证；BBR 因 default_qdisc 缺失在 plan 阻止，未写宿主机 sysctl。整体 NO_GO/OPEN。 |

---

# Round145 主 Agent 与独立审查记录

| 参与者 | 实际范围 | 结果与边界 |
|---|---|---|
| 独立 18 屏证据复核 Agent | 只读契约、18 项符合性映射、38 个 matrix 帧和 relay 渲染；未改文件、未运行产品或本机 pyte | 指出 result-error 最终网格为后续输入页（高/证据）、partial 当时未归档及 healthy/home-en 共用英文帧（中/证据）、单用户三重选择提示冗余（低/产品）；认为 language 当前标记清楚。未批准整体 Goal 或 owner 签收。 |
| 主 Agent | 真实 systemd 矩阵、partial/error 补证、标题层级、用户标记最小修复、六语断言、r145a–d 门禁、PTY/VT/PNG、脱敏、覆盖账本和报告 | 产品提交 `df8db2579`；r145d SHA `6a683bd7…be9c4` 全量门禁通过。修正 healthy 映射并归档真实 error/partial；未宣称同 SHA 18/18、干净第三次矩阵、自动回滚或客户端成功。CI 与最终 owner 结论以另行快照/签收为准。 |

---

# Round137 主 Agent 与独立审查记录

| 参与者 | 实际范围 | 结果与边界 |
|---|---|---|
| 主 Agent | Fail2ban 对象解析、B 入口/编号分页/确认/结果校验、六语 catalog 与语义测试、真实受管 Nginx jail 和 TEST-NET 注入、PTY、r137b/c 门禁与证据 | 产品提交 `2a9d262fe`；真实解封与 live-list 清空已证。自查修正 zh/ko 参数顺序和旧 CLI 提示；r137c SHA `df099886…fb2a3`。独立审查返回前已提交主 Agent 自查版本，若有新问题另行修复，不宣称审查通过或 Goal 完成。 |
| 独立审查 Agent | 只读审查解析边界、分页/返回、零值、IPv6、报告一致性、六语和测试 | 已启动；结论以实际返回为准，未修改文件或批准 Goal。 |

---

# Round136 主 Agent 与独立审查记录

| 参与者 | 实际范围 | 结果与边界 |
|---|---|---|
| Round136 结果页独立审查 Agent | 只读审查结果标题、probe 分支、六语 key/hash、测试和 SCREEN_SPEC 分层 | 初次指出 clientOKTitle 与下方 client-ok 行重复（MINOR）；主 Agent 改为稳定 completed 标题、保留唯一 client 检查行，并补六语/窄屏回归。审查未运行测试，未批准 Goal。 |
| 主 Agent | r136a/b、真实 gRPC v2 客户端、备份创建与同一归档校验、前后对照、证据脱敏和报告 | 产品提交 `a75d798cf`，测试补强 `06c319953`；r136b SHA `e3d46fe1…f8fb0`。采集器等待词失误已保留，不宣称全程干净退出；未执行恢复，整体 NO_GO/OPEN。 |

---

# Round135 主 Agent 记录（2026-12-16）

| 参与者 | 实际范围 | 结果与边界 |
|---|---|---|
| 主 Agent | 创建 r135 一次性 systemd TLS 克隆、修复日志属主等克隆环境、WS→gRPC dry-run/apply、真实菜单 serviceName、真实 Xray 客户端新旧链接差分、Nginx logrotate/reopen、r55 只读对照、证据脱敏与报告 | 未改产品代码，沿用 `71a0a2b20`/r134b。默认探测 1 次通过；旧链接 2 次失败、新链接 2 次 HTTP 200/589；Nginx 轮转后再次通过。两次状态文件初始化失败均保留，第三次成功。r55 未变。未做公共 CA/DNS、多 inbound/relay/balance、移动客户端或故障回滚；整体 NO_GO/OPEN。 |

---

# Round134 主 Agent 与子 Agent 记录（更新至 2026-12-16）

| 参与者 | 实际范围 | 结果与边界 |
|---|---|---|
| Round134 独立代码审查 Agent | 只读审查 timer 三态、enable/disable 失败语义、菜单展示、六语 key/hash 与测试 seam；未修改文件、未运行 Go 测试 | 初审 **无 MAJOR、3 MINOR**：enable 后续失败丢部分报告；disable 确认页预设 timer enabled；文本输出缺 unknown。主 Agent 修 core/CLI/菜单/catalog 并补 RED→GREEN 后，同一 Agent 限定复核：**三项静态 CLOSED，无新的可证实 MAJOR/MINOR**。未运行测试或真实 systemd，未批准整体 Goal。 |
| gRPC/Nginx 只读搜索 Agent | 调查 serviceName 编辑后 Nginx fragment 重建条件、测试和可复用证据；未写文件、未连接远端 | 只返回宽泛文件/行号线索，没有形成可核验调用链结论，**不作为通过或缺陷证据**。主 Agent 随后直接读到 `xraycfg.buildNginx` 的 `/<serviceName>`、`deploy.Edit` 的快照/`nginx -t`/Finalize 路径；真实 gRPC+Nginx/TLS 数据面仍待执行。 |
| 主 Agent | 当前/远端基线核对、timer 三态与 partial 修复、六语 catalog、r134a/b 全量门禁、真实 systemd/logrotate、故障注入、PTY/VT、脱敏与证据、提交推送、CI 分类和中文报告 | 产品提交 `71a0a2b20`；r134b SHA `8423e4f2…1ca52`，catalog 1,503。真实 6 个到期代次、rotate 3 和归档保留已证；自然周与 Nginx postrotate 未证。24 个六语 40×24 帧通过行宽/缺键检查；采集中的导航、raw 覆盖和 CJK 字体问题均保留并纠正。可见 CI 7/8，Docker Hub 403 导致 Test Install 未进入仓库脚本。整体 NO_GO/OPEN，未合并 main、打 tag、发布或操作生产 VPS。 |

---

# Round133 主 Agent 与子 Agent 记录（更新至 2026-12-16）

| 参与者 | 实际范围 | 结果与边界 |
|---|---|---|
| 18 屏独立设计审查 Agent | 只读 SCREEN_SPEC、18 份初始 render 文本及可读取 PNG；未改文件、未运行事务 | **11 PASS / 6 PARTIAL / 1 FAIL**；指出成功标题/服务未确认、结果动作、用户对象上下文、footer 和维护/端口密度。明确可方向性 review、不可签收；未批准 Goal。 |
| 六语只读搜索 Agent | 被要求查找硬编码英文、catalog/Actions 与矩阵缺口 | 只返回宽泛文件线索，其中“translate_go 未支持增量”等未被证实；**不作为有效审计结论或通过证据**。六语结论以实际 catalog、测试和 PTY 为准。 |
| 独立代码审查 Agent（general-purpose） | 阅读 `25e78d6a1` 实际 diff、路由/服务快照/catalog 调用链；未修改文件、未运行 Go 测试 | **无 MAJOR，3 MINOR**：无 JSON 详情箭头重复、NO_CHANGE 详情缺状态、测试未真实按 2。主 Agent 补 RED→GREEN 和 `2→details→0` 流程，提交 `94cd08544`；审查者未批准整体 Goal。 |
| 定向设计复核 Agent | 复核 Round133 关键主页/结果文本与本轮修复 | **15 PASS / 2 PARTIAL / 1 FAIL**；users/error/partial/healthy/port 通过。ok 缺直接诊断、维护更新范围不清为 PARTIAL；relay FAIL 追溯到夹具元数据被覆盖。主 Agent 修夹具并完成两项产品修正后 r133e 门禁通过；审查者未授予 owner 签收。 |
| 主 Agent | 契约核对、18 屏与六语 PTY、布局模型、结果/服务/用户修复、catalog、真实客户端、r133b/c/d/e 门禁、脱敏、证据与报告 | 产品提交 `25e78d6a1`、`94cd08544`、`5d3393123`；最终 r133e SHA `79451249…80d2`，全量门禁通过，最终 CI 以最新快照为准。采集过程出现文件名覆盖、测试 import、并发进程、NUL 日志、字体缺字和脱敏遗漏，均保留为过程问题并以唯一命名/清理/重拍/扫描纠正，未把失败尝试计入通过数。另有一次 `git add` 使用上级目录，误将 2,311 个历史未跟踪文件纳入 `6281a18f7`；`e4cf75f03` 将这些路径移出版本库索引并保留本地文件，`3c2d7defa` 恢复 Round80 快照基线，最终净差异无新增非 Round133 文件，也未覆盖会话前的本地修改。整体 NO_GO/OPEN。 |

---

# 历史：Round124–132 主 Agent 与子 Agent 记录

| 参与者 | 实际范围 | 结果与边界 |
|---|---|---|
| Round132 独立审查 Agent | 只读审查私钥轮换菜单；随后限定复核空格短语与冗余字段两项 MINOR | 初审无 MAJOR、2 MINOR：TrimSpace 接受带空格短语、未用报告字段与不携带凭据注释冲突。修复后两项 **CLOSED（静态复核）**；审查者未运行测试、未修改文件、未批准 Goal。 |
| Round132 主 Agent | 轮换菜单、六语 confirmation、真实 PTY 成功轮换/新链接 probe、旧配置恢复与旧 URI 200/64、脱敏、r132a/r132b 门禁和证据 | 产品提交 `27594e84a` + 修复 `1e59f09a4`；catalog 1,500。显式备份恢复不等于产品自动回滚；未做故障注入自动回滚、Reality+Nginx/balance 或全六语真实 PTY。 |

---

# 历史：Round124–131 主 Agent 与子 Agent 记录

| 参与者 | 实际范围 | 结果与边界 |
|---|---|---|
| Round130/131 独立代码审查 Agent | 只读审查 Reality 移除 diff；随后限定复核诊断脱敏与 EOF/结果测试 | 初审 **MAJOR 1 + MINOR 1**：probe/rollback 可能回显 share URI，remove/EOF 覆盖不足。主 Agent 修复后，同一 Agent 限定复核两项 **CLOSED（静态 diff）**；未执行测试、未修改文件、未批准整体 Goal。 |
| Round131 主 Agent | 统一 Reality 详情脱敏、补 URI/UUID/sid/pbk 泄漏回归、remove 三态与 EOF 测试、r131a 门禁、ENOSPC 后仅清理旧候选并重试 build | 产品提交 `e842de230`；test/vet/race/catalog 通过，build 重试成功并保留失败日志。新 HEAD CI 需另行快照，整体 NO_GO/OPEN。 |

---

# 历史：Round124–130 主 Agent 与子 Agent 记录

| 参与者 | 实际范围 | 结果与边界 |
|---|---|---|
| Round130 只读代码审查 Agent | 审查 Reality 选中移除、typed confirmation、取消/索引、探测文案和测试 diff | 结论以实际返回为准；未授权修改共享文件或批准整体 Goal。主 Agent 另加最终 fail-closed 索引 guard 并重跑定向/全量门禁。 |
| Round130 主 Agent | 菜单对象选择、精确确认、唯一 ID 警告、探测结果文案、六语高度/行宽回归、真实 PTY 删除与恢复、证据脱敏 | catalog 1,489；r130b 全量通过，r130c 为最终 guard 候选。真实删除仅限临时第二 ID；唯一 ID 未实际删除，私钥轮换仍 CLI-only。未改 r34/r55，未合并 main、打 tag、发布或操作生产 VPS。 |

---

# 历史：Round124–129 主 Agent 与子 Agent 记录

| 参与者 | 实际范围 | 结果与边界 |
|---|---|---|
| Round124–128 主 Agent | 更新源、日志清理、服务 reload/logs、日志轮转、gRPC 字段与诊断、陈旧锁、Reality shortId 列表/预览；共享菜单、六语 catalog、测试、门禁、真实 PTY、事务恢复和 CI | 产品提交 `bc586ede8`、`d34cb5ab2`、`cecd86c9f`、`9ccde6d5f`、`5516244fd`、`73a49f6f1`、`b7143f2bb`、`aa8aa7c90`；证据/报告提交 `60f908afa`、`6b7ea26bb`。各候选通过当时全量门禁；`6b7ea26bb` 8/8 可见 CI。历史 NOT_PROVEN 保留在各轮账本。 |
| Round129 只读证据审计 Agent | 被要求只读核对 Round125/128 账本、报告、tasks/visual/handoffs 与 Round122 屏幕矩阵的 supersession 缺口 | 已启动；最终可用结论以本轮实际收到的返回为准，未把启动或文件定位写成独立 PASS。主 Agent 自行核验原始 JSON、PTY、配置 SHA 与远端 CI。 |
| Round129 主 Agent | 轮转真实启用/禁用；gRPC 菜单 apply + 真实客户端探测 + WS 恢复；Reality 自动添加/探测/移除/原 SHA 恢复；真实 flock 持锁拒绝；脱敏、VT/PNG、哈希、覆盖账本和中文报告 | 无产品代码改动，沿用 r128a。14 帧英文 80×24；未做 Nginx gRPC、timer-active、选中移除/私钥轮换菜单、六语全矩阵或最终 18 屏重验。Reality 采集器后续导航超时，清单由原始帧重建；gRPC doctor 总体 rc=1；均如实记录。未改 r34/r55，未合并 main、打 tag、发布或操作生产 VPS。 |

---

# Round122 子 Agent 与主 Agent 记录（2026-12-15）

| 参与者 | 实际范围 | 结果与边界 |
|---|---|---|
| 数字输入只读搜索 Agent | 检查六语数字提示与 parser，定位波斯语 `۰` 及 inbound/user/port 等提示 | 发现多处本土数字提示与 ASCII parser 不一致；另报告 certificate 提示误报，人工复核该条实际已是 ASCII `1/0`，未据此修改。 |
| 18 屏静态设计审查 Agent | 阅读 SCREEN_SPEC、18 份 Round121 render 与当前源码 | 提出确认页非法输入退出、结果页空行返回、未知 Nginx 误判 direct、用户名 `0` 取消四项；主 Agent 逐条用源码/契约证实并修复。审查未运行动态测试。 |
| 输入安全独立 diff Agent | 只读审查本轮未提交交互 diff 与调用链 | 发现“校验接受波斯数字但原始值继续传入 core，下游仍 Atoi”的真实断裂；主 Agent 补 balance/install/relay 规范化和 argv 回归。其余未报高置信问题。 |
| 六语帧独立审查 Agent | 阅读 r122a 48 帧脱敏转录 | 高置信问题 NONE；明确未由转录证明波斯语按键、未验证原生 RTL/bidi、脱敏同一性当时受限。波斯语按键由主 Agent 另行真实 PTY 证据补齐。 |
| 18 屏独立设计 QA Agent | 对照 SCREEN_SPEC 阅读 18 份 r122 render，抽查 PNG/源码 | 初审 17 PASS / 1 PARTIAL / 0 FAIL；PARTIAL 为脱敏碰撞导致 users/remove-preview 看似重名。稳定别名后同一 Agent 对证据可辨识性限定 CLOSED；未授予 owner 视觉或整体 Goal。 |
| 主 Agent | 共享输入/确认/结果/拓扑、catalog、回归、r122a 构建与全量门禁、真实 PTY、事务、脱敏渲染、账本与 CI | 产品提交 `8b3505c42`；18/18 同候选、48/48 任务帧；Reality 成功/回滚与 partial 真实执行。部分采集脚本出现路径/引号/旧默认 SHA 元数据问题，均保留事实并核对实际 preflight/帧时间；未把这些 harness 事故记成产品失败或业务通过。 |

---

# 历史：Round121 子 Agent 与主 Agent 记录

| 参与者 | 实际范围 | 结果与边界 |
|---|---|---|
| 独立 18 屏设计 QA Agent | 只读完整阅读 GOAL/SCREEN_SPEC/screens.json 与 Round121 全部 18 份 render 文本，抽查历史图和源码 | 初审 **14 PASS / 4 PARTIAL / 0 FAIL**；四项为 None TLS、`[x]`、中文孤行、维护编号间距。仅文本审阅，未评价 ANSI/字形，不批准 owner/Goal。 |
| 同一 Agent 限定复查 | 只复查 r121b 重拍的 home-fault/home-relay/result-error/maintenance | 四项均 **CLOSED**；不代表其他 14 屏、六语、图片或整体验收。 |
| 主 Agent | 共享菜单/折行/协议显示、测试、r121a/b 构建、真实 PTY 与用户/端口事务、脱敏、渲染、矩阵与 CI | 产品提交 `37861c9f1`、`340d91953`；18/18 真实采集，配置与故障规则恢复。旧 COMMITTED 等待条件和 none/ws 恢复断言两次 harness 问题均如实记录，未伪装成产品失败或通过。 |

---

# Round120 子 Agent 与主 Agent 记录（2026-12-15）

| 参与者 | 实际范围 | 结果与边界 |
|---|---|---|
| 独立结果导航 QA Agent | 只读审计所有结果/分页/详情循环的可见快捷键、语言重建、N/P、EOF | 报告 5 项：日志停止页 `?/L` 死键、端口详情语言不重建、证书详情返回旧语言、医生 N/P 疑似冲突、端口大写 D 只接受精确大写。主 Agent 修复前三项与大小写；医生项经真实 18 检查 × 六语 × 40/80/120 列 × 24/40 行页面模型证明每个语义页只需一个物理页，未改通用分发。审查者本机无 Go，结论为静态路径审计。 |
| 独立六语 QA Agent | 只读盘点 doctor、备份、端口、OPS、组件预检的稳定英文来源 | 报告 5 项：doctor 重启风险、备份锁、Bash ownership、OPS 裸 token、预检成功句。主 Agent 均精确映射；未知动态输出不翻译。审查者未运行 Go/PTY。 |
| 独立 Round120 diff 复审 Agent | 只读审查 14 个产品/测试文件及调用链 | 初轮指出 3 项：非 JSON stderr 详情丢失、备份锁与 ownership 的真实 `operation_failed` 包装不命中。主 Agent 补六语包装与 plain-stderr 回归后，同一 Agent 对三项均判 **CLOSED**，新引入问题 NONE；未独立复跑 Go，不批准整体 Goal。 |
| 主 Agent | 共享 `menu.go`/flow 调用、端口/证书/日志/OPS、catalog、测试、r120a–c 构建、真实 PTY、证据与 CI | 产品提交 `00931593c`；r120c 全量门禁通过。真实 OPS 80/40 列 PTY rc=0；临时 root 元数据 SHA 不变。未执行续期/备份/端口写入，未合并 main、打 tag、发布或操作生产 VPS。 |

---

# Round114–115 子 Agent 记录补遗

| 参与者 | 实际范围 | 结果与边界 |
|---|---|---|
| Round114 独立 18 屏初审 Agent | 对照 SCREEN_SPEC、screens.json、18 份真实 render 与抽查 PNG | 15 PASS / 3 PARTIAL / 0 FAIL；未批准整体设计或 Goal。 |
| Round114 限定复查 Agent | 40 列渲染尺寸与 users 对象指向两项 | 两项 **CLOSED**，仅限指定证据，不代表其他屏幕/六语/业务验收。 |
| Round114 六语矩阵 Agent | 五类页面 × 六语 × 尺寸的真实 PTY 与结构验证 | 180/180（175 原始通过 + 5 个 40×40 users 替代重拍）；不是全 18 屏或全结果状态。 |
| Round115 四项限定视觉复核 | ASCII、用户结果、节点友好名、维护父项等指定修正 | 四项 **CLOSED**，仅限复核范围；owner 未签收。 |

---

# Round116–119 主 Agent 与证据记录

- **Round116**：主 Agent 复用现有 `clientprobe` 和真实分享 URI 完成 Reality 公共 HTTP 200/64 字节、Nginx TLS/WS 200/64 字节及 QR zbar 一致性；回环 origin 超时和自签过期证书边界保留。未将客户端探测等同于全拓扑或手机 App 验收。
- **Round117**：主 Agent 修复未选用户 S/C/U/R 的持续提示，补六语 × 四动作和 18 组 40×24 结果分页模型，真实中文 PTY 未发送删除写入。
- **Round118**：主 Agent 精确映射两条组件预检稳定说明，catalog 1,402；未知诊断仍保留首行。没有真实签名 manifest 更新 E2E。
- **Round119**：主 Agent 统一只读/端口结果导航页脚并重建运行状态语言；r119b 全量门禁通过，`efeec0661` 8/8 CI。真实状态页目标已保存，但采集器退出超时，`cleanExit` 未证明，未记作干净退出。

---

# Round115 子 Agent 与主 Agent 记录（2026-12-14）

| 参与者 | 实际范围 | 结果与边界 |
|---|---|---|
| Round115 只读设计审计 Agent | 对照 SCREEN_SPEC、screens.json 与 Round114 全部 18 份 render 文本，必要时查看 `menu*.go` | 判定首页/安装/旧版/故障/relay/端口预览与结果主结构基本成立；指出 ASCII 切语后非英文、用户结果裸事务状态、对象动作歧义、结果 shell 不统一、内部 inbound tag、中文孤短行、维护父项过长和结果 40×24 证据缺口。ASCII 与内部 tag 结论来自静态路径，非动态复现；不构成 owner 验收或 Goal 批准。 |
| Round115 只读六语审计 Agent | 追踪 doctor、备份/恢复、组件预检、端口原因和探测详情的动态英文来源 | 证实 doctor 无入站漏登记、3 条原因未映射、恢复预览重复英文、沙箱恢复/回滚警告直出、组件预检说明直出等路径。主 Agent 本轮只修复前五项确定消息；组件和端口整句映射留待后续。审查者未运行 Go 测试或真实 PTY，静态结论未全部视为动态通过。 |
| 主 Agent | Nginx `/proc` 线程 children 竞态的 RED/GREEN 修复、r115a–f 门禁、六语映射、ASCII/用户结果/节点名/维护父项修复、真实 doctor PTY、证据与 CI | `3c05547d9`、`440bbeb1b`、`8701de07b`；最终候选与 CI 以 Round115 报告为准。未合并 main、打 tag、发布或操作生产 VPS。 |

---

# Round114 子 Agent 与主 Agent 记录（2026-12-14）

| 参与者 | 实际范围 | 结果与边界 |
|---|---|---|
| 独立 18 屏视觉初审 Agent | 只读对照 SCREEN_SPEC、18 份真实 render 文本并抽查 PNG | 初审 **15 PASS / 3 PARTIAL / 0 FAIL**。三项为 users 对象指向、home-narrow/home-ascii 的 40 列证据尺寸；未批准整体设计或 Goal。 |
| 独立限定复查 Agent | 复查 40 列渲染尺寸和 users 选择提示两项修正 | 两项均 **CLOSED**，仅限指定证据/屏显范围；未复核全部按键、六语、业务或 owner acceptance。 |
| 独立六语矩阵 Agent | 五类页面 × 六语 × 40/80/120 列 × 24/40 行的真实 PTY 采集与结构验证 | 采集 180/180；首轮 175 PASS / 5 FAIL，r114b 重拍 5 个 users 40×40 失败帧后 180/180（含明确 supersession）。未覆盖其他 13 屏或全结果状态。 |
| 主 Agent | 共享菜单/catalog、r114a/b 修复、18 屏与六语证据整合、脱敏、哈希、账本与 CI | 产品提交 `65235b127`；17 屏 r113h + users r114b。`a75eef7ec` 8/8 CI；`d45025996` parity 的 Nginx 代际测试失败，后续 Round115 定位并修复线程 children 枚举竞态。 |

---

# Round113 子 Agent 与主 Agent 记录（2026-12-14）

| 参与者 | 实际范围 | 结果与边界 |
|---|---|---|
| 独立 18 屏视觉/差距 Agent | 只读对照 SCREEN_SPEC、18 份真实文本与相关实现 | 提出预览链接一闪而过、选中后 N/P 被拉回、用户失败原因/后续不足、证书 `L` 冲突、Reality 重试优先级。前两项和 IA/优先级经证实；未做动态复现，不批准 Goal。 |
| 独立六语/任务 Agent | 只读路由、catalog、维护失败与 doctor/备份/更新错误流 | 证实维护失败固定为“备份无法创建”和 7 条中文韩文污染；其余动态 doctor、备份警告、更新原因列为后续 OPEN，未在本轮全部修复。其本地扫描受历史空格副本影响，以干净 CI 为准。 |
| 三用户夹具 Agent | 仅在 r34 容器 `/tmp/r113-three-root` 用真实 Go 用户事务添加两个合成用户 | 两次 COMMITTED，最终 3 用户及 metadata SHA 一致；r34 真实配置和 Xray PID 未变。未驱动交互、未删用户，root 保留供主 Agent 截图。 |
| 独立代码复审 Agent | 只读审查 Round113 产品 diff 与测试 | 首轮 2 MAJOR + 2 MINOR：`1` 显示 retry 却执行 doctor、多行根因丢失、泄漏断言恒假、链接页语言未回传。四项最终均经限定复核 CLOSED（第四项语言重建在 `628c33aaf` 后确认）；未批准整体 Goal。 |
| 主 Agent | 共享 menu/menu_port/IA/catalog、测试、r113a–f 构建、真实 PTY、证据更正、门禁、提交与推送 | 提交 `3a26dd6aa`、`26f79e1c0`、`628c33aaf`；r113f 全量 test/vet/race/catalog/build 通过。真实写入限于隔离 root，未合并 main、打 tag、发布或操作生产 VPS。 |

---

# Round112 子 Agent 与主 Agent 记录（2026-12-14）

| 参与者 | 实际范围 | 结果与边界 |
|---|---|---|
| 独立 18 屏视觉 Agent | 只读对照 SCREEN_SPEC、18 份真实 render 文本并抽查 PNG | 初审 15 PASS / 3 PARTIAL / 0 FAIL。三项为 users 动作可发现性、port-preview 对象/传输命名、maintenance 更新组文案；未修改文件，未批准整体设计或 Goal。 |
| 独立限定复查 Agent | 只读复查三项修正后的 users/maintenance/port-preview 屏显 | 三项均 CLOSED，仅限所要求的屏显范围；未复核按键执行、更新执行、其他页面、六语或真实业务，不构成 owner acceptance。 |
| 主 Agent | 共享 `menu.go`/`menu_port.go`/`menu_maintenance.go`、xraycfg 最小修复、catalog、测试、r112a–c 构建、真实 PTY/事务、恢复、脱敏、门禁、提交与账本 | 产品提交 `ba7ebcae8`，证据提交 `dd591c3f9`；r112c 全量 test/vet、CLI/deploy/xraycfg race、1,380 catalog 与构建通过，产品和证据 SHA 的可见 CI 均成功。真实用户写入限于隔离 root，端口写入限于一次性容器；r34/r55 未做持久业务变更。未合并 main、打 tag、发布或操作生产 VPS。 |

---

# Round111 子 Agent 与主 Agent 记录（2026-12-14）

| 参与者 | 实际范围 | 结果与边界 |
|---|---|---|
| 独立菜单差距 Agent #1 | 只读对照 SCREEN_SPEC、Round107/110 文本和当前源码 | 提出新增后断环、备份结果断环、分享主机格式、relay 后端摘要、长用户名五项。主 Agent 证实并修复前三项及长名称；relay 项核实为单后端受管模型，未按假想多后端修改。审查者未运行动态复现，不批准 Goal。 |
| 独立闭环差异 Agent #2 | 只读审查本轮 menu/result/backup diff | 未发现 `1` 与 N/P/?/L/0 冲突或备份路径错传；指出后续页长名称可能超高、DNS 单标签 63 字符上限。两项均先补失败测试再修复。审查者未运行测试。 |
| 独立修复复核 Agent #3 | 已请求只读复核逐页装箱、DNS 标签和单 prompt 修复；主 Agent 未收到返回结论 | 记为 `REVIEW_RESULT_NOT_RECEIVED`，不得写成 CLOSED。两项边界已有失败→通过测试，双提示有真实 PTY 回归；这不等于独立审查签字。即使限定范围 CLOSED，也不代表视觉、六语全状态或 Goal 通过。 |
| 主 Agent | 共享 menu/flow/maintenance/catalog、测试、r111a–f 构建、资源恢复、六语 PTY、隔离新增/备份、脱敏、门禁、提交和账本 | 产品提交 `eef73adba`；r111f 全量门禁和 8/8 远端 CI。所有真实写入限于一次性 root，未改 r34 用户或端口，未合并 main、打 tag、发布或操作生产 VPS。 |

---

# 历史：Round109 子 Agent 与主 Agent 记录（2026-12-14）

| 参与者 | 实际范围 | 结果与边界 |
|---|---|---|
| 受控更新 Agent | 只读源码后在一次性容器生成 Ed25519 测试清单、loopback HTTP、CLI/PTY 更新与回滚；未改源码/提交 | 最终复核 15/15 PASS，无产品 bug；容器和 HTTP 已清理、临时私钥删除。早期屏幕被覆盖、资产为版本字符串补丁/`/bin/true`、未验证 Xray 数据面；采集事故和限制保留。 |
| 独立设计复核 Agent | 只读对照 SCREEN_SPEC、Round107 文本和当前路由 | 提出 6 项。主 Agent 证实并修复端口取消/非法输入与 30 用户分页；通用结果 N/P、分享主机推导、首页双列仍 OPEN。其余为源码/文本判断，不是所有画面的动态复现或 owner 签收。 |
| 原始输出搜索 Agent | 只读搜索可能直接输出 CLI 报告的位置 | 返回的是未追踪调用链的猜测；人工追踪 status/ops/doctor/stats/logs/update 等已有结构化页面，未据此改代码，也不记为独立审查通过。 |
| 端口代码审查 Agent | 只读审查 `e667879d7..5662c1bfd` 产品 diff | 无 MAJOR；3 MINOR：双提示符、取消页语言重建、测试可能进入 apply。均在 `69e2f86eb` 修正并通过完整 CLI 测试。审查者未运行测试、未批准 Goal。 |
| 主 Agent | 共享菜单/输入/端口/用户代码、测试、候选构建、六语 PTY、故障注入与恢复、证据导出/脱敏、提交与账本 | 产品提交 `e6710c1f4`、`5662c1bfd`、`ec6e159ff`、`69e2f86eb`；r109f 全量门禁通过。发现并排除自己造成的 r107a 旧候选误绑定，未将其伪写成 r109a。未合并 main、打 tag、发布或操作生产 VPS。 |

---

# 历史：Round105–107 子 Agent 与主 Agent 记录（2026-12-14）

| 参与者 | 实际范围 | 结果与边界 |
|---|---|---|
| Round105 独立视觉 Agent | 只读对照 SCREEN_SPEC 复核 14 屏 VT/PNG | 指出首页状态层级、relay、用户操作、删除预览、维护标签和 40 列页脚差距；7 张 PNG 可看、7 张 NOT_VIEWED。其评审对象后来被证实实际是旧 r81e，因此差距用于设计线索，不作为 r104c/r107b 运行证明。 |
| Round107 独立代码审查 Agent | 只读审查六个产品文件 diff | 无 MAJOR；MINOR 为六语页脚回归覆盖不足，已补六语 × Unicode/ASCII。审查者估计 fr/ru 超宽与实际 displayColumns 不符，最终测试通过。NIT 注释已更新；root 文案策略未扩大修改。未运行 Go 测试，不批准整体 Goal。 |
| Round107 独立视觉 Agent | 只读复核 18 屏 VT/PNG | 18 文本均读、9 PNG 可见、9 被图片服务拦截；8 屏 PASS/PASS，9 屏 PASS/NOT_VIEWED，result-error PARTIAL/PASS。主 Agent 随后将长阶段说明移入详情并缩短下一步，r107c 真实重拍，但尚未取得复审 PASS，更不是 owner 签收。 |
| 主 Agent | PTY 身份审计、r106a 端口事务、r107b/c 共享菜单/catalog/测试、真实用户与端口 E2E、恢复、脱敏、门禁、提交与账本 | 产品提交 `a69c9a5b8` 与 `21d790129`；最终 HEAD 8/8 CI。18/18 证据齐全但明确不是视觉/Goal 通过。没有 Agent 自行修改共享文件、批准差异、降低门禁、合并 main、发布或操作生产 VPS。 |

详见 `evidence/round107-20261214/agent-work-record.json`。

---

# 历史：Round104 子 Agent 与主 Agent 记录（2026-12-14）

| 参与者 | 实际范围 | 结果与边界 |
|---|---|---|
| Round104 证书清理审查 Agent | 只读审查计划绑定、默认取消、结果真实性、reason 分类、分页与测试 | 首轮 REQUEST_CHANGES：长预览无分页、空/错 apply JSON 假成功、reason 顺序和安全测试不足；修复后复核关闭，最后 Removed 计数与 context 取消两项也 CLOSED，限定范围无新阻断。未独立复跑 Go/PTY，不批准整体 Goal。详见 `evidence/round104-20261214/reviews/agent-review.json`。 |
| 主 Agent | `menu_cert_cleanup.go`、`menu.go`、六语 catalog、测试、r104a–c 构建、真实 PTY、脱敏和账本 | r104c 全量 test/vet/race/catalog/build 通过；真实取消/删除和 30 项长计划 5 页 PTY 已取证。第一次 fixture 沙箱标记失败与采集器超时如实保留，未把失败写成成功。没有改变 core 删除/事务规则，没有降低门禁。 |

---

# 历史记录：Round103

| 参与者 | 实际范围 | 结果与边界 |
|---|---|---|
| Round103 分享代码审查 Agent | 只读审查主菜单路由、用户绑定、控制字符、QR 与分页 | 首轮发现主菜单绕过、用户绑定、中间测试描述及长 URI 高度/硬换行风险；最终限定复核 PASS，五项 CLOSED、无新报告问题。未复跑 Go 测试或 PTY，不批准整体 Goal。完整过程见 `evidence/round103-20261214/review.json`。 |
| Round103 视觉 QA Agent | 只读查看四张脱敏 PTY 重建 PNG | 总评 PARTIAL：层级/状态/操作/提醒 PASS；指出数字单位断行和 ASCII 撇号。主 Agent 在 r103h 修复并重拍，但未取得复审 PASS，更不是 owner 签收。 |
| 主 Agent | 共享 `menu.go`/`menu_share.go`/`menu_terminal.go`、catalog、测试、r103c–h 构建、真实 PTY、zbar、脱敏与账本 | r103h 全量 test/vet/race/catalog/build 通过；四组 QR/ASCII PTY rc=0，zbar URI 完全一致。中途关于“标题滚出”的未经证实判断已更正，CRLF 损坏的脱敏图已重做。没有 Agent 自行降低门禁、合并 main、发布或操作生产 VPS。 |

---

# 历史记录：Round94–100

| Round100 首页视觉 QA Agent | 只读对照 SCREEN_SPEC 与 18 组真实首页 VT/PNG | 六语均 PARTIAL；指出标题未右对齐、120 列无宽度利用差异、40 列页脚/长标签、RTL 未目视、ASCII NOT_VIEWED。未修改文件，未替 owner 签收。 |
| 主 Agent | 六语 PTY 矩阵、验证、补充维护/语言帧、标题对齐实验与回退 | 18/18 技术检查通过；标题右对齐实验在真实 PTY 未生效，已完整撤销且未提交。没有把 PARTIAL 改写为 PASS，没有宣称 Goal 完成。 |

---

# 历史记录：Round94–99

| Round99 首页审查 Agent | 只读审查首页短标签、配对 fallback 与六语测试 | 发现 MINOR：六语用例手工拼装服务行、未断言实际高度。主 Agent 抽出 `menuHomeInstalledPage`，改为直接测量真实首页模型并断言 24 行高度；`342cb7767` 全量门禁通过。审查者未批准整体 Goal 或视觉。 |
| 主 Agent | 首页 helper、真实 r34 PTY、六语宽度/高度测试、门禁与账本 | `f38a113fe` 初次提交，`342cb7767` 测试/重构修正；无并行 Agent 写共享文件。Rill CI 失败单独记录，未擅自判为无关或重标成功。 |

---

# 历史记录：Round94–98

| Round98 流量/测速审查 Agent #1 | 只读审查取消、坏报告、脱敏、速率与结果页 | 发现测速 seam 返回值不一致（MAJOR 编译）、流量非零退出仍可能显示计数（MAJOR）、正文切语不重建（MINOR）。主 Agent 全部修复并补回归。 |
| Round98 复核 Agent #2 | 只读复核最终 traffic/speedtest、分页与测试缺口 | 结论 NONE（无新 MAJOR/MINOR），仅限静态指定范围；未运行测试，未批准整体 Goal、视觉或其他路由。记录于 `evidence/round98-20261214/reviews/agent-review.json`。 |
| 主 Agent | 共享 `menu_traffic.go`、终端换行、catalog、测试、真实构建与 PTY/Docker/Xray/Cloudflare 验证、账本与推送 | 产品提交 `3cac98709`；六语流量 PTY、r34 失败页、真实 Xray 沙箱与菜单测速均由主 Agent 执行。没有 Agent 自行修改共享文件、降低门禁、合并 main、发布或操作生产 VPS。 |

---

# 历史记录：Round94–97

| 参与者 | 实际范围 | 结果、提交与边界 |
|---|---|---|
| Round94 独立只读审查 | `16254ea3e` 删除不可达 `change-port`、用户/服务路径输入与回归测试 | verdict NONE：未发现误删可达功能；动态 PTY 未由审查者执行。工作区含空格的未跟踪 `menu 2.go/menu 3.go` 不参与 Go 构建，未认定为该提交缺陷。 |
| Round94 账本 Agent | 仅更新 Round94 evidence-index、coverage、CI、agent-review、SHA256SUMS | 主 Agent 复核 7 项校验和与 JSON 后提交 `13313f8ed`；未改产品代码、未宣称 Goal 完成。 |
| Round95 TCP 审查 Agent #1 | 只读审查 TCP plan/apply/rollback 产品页与 core | MAJOR：日志写入后的 permission 错误被误显示为普通预检权限问题。主 Agent 增加 `RecoveryUnverified`、菜单优先恢复文案及测试。 |
| Round95 TCP 审查 Agent #2 | 复核恢复标记与回滚路径 | MAJOR：文件已恢复但 runtime/日志清理失败后，重试被误判为第三方 drift。主 Agent 允许精确 original-hash 的幂等恢复，并补两类重试与 drift 拒绝测试。 |
| Round95 TCP 审查 Agent #3 | 聚焦复核重试修复 | CLOSED（仅该 scoped diff）；未运行测试或批准整体 Goal。 |
| Round96 Fail2ban 审查 Agent | 安装/卸载 typed report、force、路径/IP/raw 泄漏 | 无 MAJOR，5 个 MINOR：卸载坏报告仍成功、冲突 jail 计数失真、force 保留计数、重启文案、warning/raw 脱敏。主 Agent 全部修复并复核 CLOSED；另修 sshd 未写入仍给 TrustHint。 |
| Round97 卸载审查 Agent #1/#2 | 卸载预检、取消、dispatch、报告真实性、warning 脱敏 | 发现部分删除失败仍绿色成功、IP 泄漏、context.Background；后续又发现 purge 同类静默错误及文本 CLI 隐藏 warnings。主 Agent 逐项修复。最终未取得全 CLOSED 签字，`evidence/round97-20261214/reviews/agent-review.json` 明确保留此限制。 |
| 主 Agent | 路由/共享接口、catalog、core 最小修复、全量构建与测试、真实 PTY/Docker/OPS 证据、正式账本与推送 | Round94 `16254ea3e`、Round95 `50999a44e`+`082f6794c`、Round96 `5ec05fa3b`+`686c10f9a`、Round97 `fef5de325`+`1b5ed87f5`；账本分别见各轮报告。没有 Agent 自行合并 main、打 tag、发布、操作生产 VPS 或降低门禁。 |

并行边界：上述 Agent 均为只读审查或限定账本写入，没有多个 Agent 同时重写 `menu.go`/catalog；主 Agent 负责全部共享文件集成和最终结论。局部审查 CLOSED 不等于 `MENU_PRODUCT_QUALIFICATION`、`I18N_QUALIFICATION` 或 Goal 整体通过。

---

# Round30 子 Agent 记录（2026-12-11）

| Agent | 实际范围 | 结果与边界 |
|---|---|---|
| 只读设计差距审查 | 对照 SCREEN_SPEC、当前菜单代码和 Round29 relay/partial 证据 | 确认强制背景、relay 下一步、partial 重复和首页重量为具体问题；未修改文件、未运行写操作。 |
| 独立 Round30 视觉 QA | 只读审查当前 diff、真实 PNG、36 份用户/风险 render 与原始 PTY | 确认去背景/留白方向；发现 40 列法/俄用户页标题滚失 P1、partial 建议被过度删除 P2。未自行修复或宣布通过。 |
| 主 Agent | 共享 menu.go/catalog 集成、真实构建、PTY/Docker/Xray/Nginx/HTTP/TLS 验证、提交与证据 | 采纳并修复 P1/P2；最终 36/36 语义、18/18 标题、relay 8/8；负责 NO_GO 结论。本轮没有多个 Agent 并发写共享文件，也没有 Agent 自行批准差异或发布。 |

此前 Round28 的 A–E 分工与提交边界另见 [agent-handoffs-round28.md](agent-handoffs-round28.md)。以下为更早历史记录。

---

# 历史子 Agent 工作记录

子 Agent 只提供被指派范围的审计/复审，未修改共享源文件、验收契约或正式账本；没有 Agent 自行批准整体差异、推送或宣称任务完成。主 Agent 负责集成、最终测试、证据与 NO_GO 结论。

| Agent | 范围 | 结论/用途 |
|---|---|---|
| `independent_qa_s0` | 较早阶段独立视觉/交互审查 | NO_GO；当时指出首页重复标题、结果页层级和语言/页面证据不足。该旧候选结论用于追踪，不冒充当前候选复审。 |
| `ui_route_audit` | 菜单路由只读盘点 | 定位首次安装 I/R 只是说明页、组件更新菜单入口缺失、测速/流量观察不足、旧版迁移执行缺失、常用传输/域名编辑入口缺失、证书续期仅 dry-run 等残项；仍未整体关闭。 |
| `i18n_audit` | Go 人类可见消息与 Actions 翻译链审计 | 报告 411 GAP 不能直接等同 411 条漏译，也不能批量豁免；指出 Guard/防火墙/证书/doctor/备份等高优先级候选路径和 scanner 误报/机器消息需要分型。本轮 scanner 仍 411 GAP，未关闭。 |
| `independent_qa_final` | 最新 SHA `01a7553e0bb30178370987be2f8fb5a3af0ffaa0eb4080f1c34f662cd296e27a` 的只读视觉/交互复审 | NO_GO。确认备份确认默认取消、结构化备份结果和端口错误结果页局部通过；确认 `ROLLED_BACK` 真实结果。指出首页/用户层级差距、18 屏逐屏覆盖缺口、RTL/物理终端与产品负责人签收缺失。QA 曾误看相邻旧目录/改前图，已更正路径并撤回将旧备份裸输出判为当前缺陷的意见。 |

## 主 Agent 集成轨迹

- 对已修复的 redactor、systemd 健康门禁、首页标题和事务结果状态做针对性复核；不以历史测试输出替代最新候选测试。
- 当前候选的真实 Docker closeout 与六语多尺寸 PTY 矩阵均绑定相同构建 SHA；首次菜单备份改造候选绕过默认取消确认，立即作废并修复；最终候选才作为有效验收证据。
- 独立 QA 只给建议，整体 NO_GO 是主 Agent 根据唯一 GOAL/SCREEN_SPEC/screens.json 的逐项未满足项做出的判定。

## 第七轮追加审计工作（2026-12-07）

| Agent | 范围 | 结论/用途 |
|---|---|---|
| `bash_restore_audit` | 冻结 Bash 恢复函数与活动服务冲突 | 只读确认覆盖恢复在活动 Xray 上会因 `Text file busy` 失败，且对已经覆盖的早期文件没有完整事务回滚；未修改冻结 Bash、未把停服务试验作为修复。 |
| `bash_update_audit` | 冻结 Bash 更新版本比较及安全复测边界 | 只读确认在线清单低于安装版本时 `xray_update` 在停止/下载前拒绝降级；正向 apply 必须等真实较新版本或可验证的受控签名通道，不应伪造版本。 |
| `ownership_path_audit`（复审） | D2-07 Go ownership handoff 最小实现方案 | 确认无安全的已支持 handoff；明确需要共享更新锁、独立可恢复 journal、受限秘密归档、cron 写者核对和 `native` 原子切换前置条件。`auto_update.sh` / `ssl_update.sh` 仍无已验收 Go 等价任务，故本轮不应只删配置或放松 Guard。只提供审计与方案，没有写代码。 |

主 Agent 独立修正 Bash 菜单 PTY 捕获器的提示同步和真实启动顺序，最终在 `.223` 隔离 Docker 复验拒绝降级及真实 Reality 数据面；详细失败/修复轨迹在 `evidence/business/bash-update-menu-20261207/attempts/chronology.md`。D2-07 仍为未通过，D2-13 仍 PARTIAL；没有 worker 自行签收或更改门槛。

## 第十一轮追加审计工作（2026-12-07）

| Agent | 范围 | 结论/用途 |
|---|---|---|
| `contract_status_audit` | 当前验收契约状态与开放项只读复核 | 复核现有记录后未发现可将 D2-07/08/13 或整体 Goal 判为已通过的新依据；沿用 fail-closed ownership、活动服务恢复缺陷和正向更新证据缺口。只读核对，没有改产品、账本或审批差异。 |
| `ownership_handoff_recheck` | D2-07 与 D2-14 依赖关系只读复审 | 确认 bridge 已有 shared update lock、journal/rollback，但仍保留 `auto_update.sh` / `ssl_update.sh`；Go 没有完整 Xray/Nginx 更新等价执行器，且同根证书材料交接未建立。结论是保持 Guard fail-closed；要关闭需实现并验证 writer handoff，之后才可做 Bash→Go 同根证书清理和客户端数据面测试。只读审查，没有修改源码或批准差异。 |

主 Agent 在 `.223` 新建隔离 Docker/systemd/Pebble 环境，对 Go Phase G 与冻结 Bash 证书菜单做真实运行，并自行维护生命周期日志、PTY/截图和 SHA-256 索引；本轮仅增补证据和结论文档，没有修改产品源码。独立 ownership 复审没有提供可以绕过既有 Guard 的依据。

## 第十二轮追加审计与验证工作（2026-12-07）

| Agent | 范围 | 结论/用途 |
|---|---|---|
| `go_runtime_update_audit` | Go Xray/Nginx 组件更新与 Bash cron 接管可行性只读审查 | 确认 `componentupdate` 有大小/SHA、降级拒绝、备份、健康检查和回滚，但没有签名 manifest 验证或共享锁；scheduler `auto-update` 只更新 Go 管理器，Bash Xray/Nginx cron 仍保留。主 Agent 因此保持 ownership Guard fail-closed，并补上组件手动替换共享锁；完整签名通道/定时 writer handoff 仍开放。Agent 未编辑或运行更新。 |

主 Agent 修改 `internal/componentupdate.Apply` 获取共享 `UpdateLock`，新增锁占用零写入检查；在 `.223` pinned Go 1.27.4 构建真实二进制，使用 systemd、Xray 与真实 Reality 客户端完成 24/0 Phase E/F 回归，以及 `go test -race` / `go vet`。首次运行仅断言文案不匹配，原始日志保留，修正 harness 后在新容器复跑 24/0。该安全加固不关闭 D2-07；当前组件 manifest 仍没有签名验证，调度器完整 handoff 未完成。

## 第十七轮追加独立审阅与同根复验（2026-12-07）

| Agent | 范围 | 结论/用途 |
|---|---|---|
| `bash_update_audit` | D2-13 冻结 Bash 更新菜单和安全正向 apply 边界 | 确认冻结 Bash 只能实证拒绝 `26.10.31` 对已安装 `26.11.9` 的降级；正向应用必须有真实高版本，不得伪造上游/版本。Go manager 自更新不等于 Xray 核心更新。只读，未运行 Docker。 |
| `go_runtime_update_audit` | D2-07 手动签名组件通道到 Bash 更新 cron 的 handoff | 确认仍缺双组件 feed、持锁 Apply 接口、保留 Bash 每日节奏/重试策略、明确无人值守许可和事务化移除 cron；建议未具备正式制品及签名发布路径前保留 Bash cron。只读，无产品修改。 |
| `cert_parity_path` | Bash SSL cron 到 Go scheduler 的证书 writer handoff | 确认 Bridge 保留 `ssl_update.sh`，Activate 不提供 cert domain/account/webroot 配置；共享锁只串行化、不等于单 writer handoff。只读，无 Docker/产品修改。 |
| `cert_same_root_e2e` | 同一个 Bash-owned TLS root 的 Go 状态和 cleanup 菜单复验 | 用当前授权分支源码重建候选，在一次性 `.223` Docker/systemd 内运行 Bash status→Go Bridge→Go status/cleanup dry-run；R01–R04 失败保留，R05 完整通过，证书/cron 哈希不变，TLS 与 Xray client 通过。只修改隔离 PTY runner，不改产品/正式账本；未删除证书或移除 cron。证据：[same-root round17](evidence/business/bash-go-cert-same-root-round17-20261207/README.md)。 |

## 第十九轮追加独立审阅（2026-12-07）

| Agent | 范围 | 结论/用途 |
|---|---|---|
| `round19_qa` | held-lock 改动、Go-owned 证书孤儿清理证据、Round19 报告/账本/索引的只读审阅 | 未发现阻止本轮提交的缺陷；确认本轮主张受限于 API prework 与本地 Pebble/Go-owned disposable root。指出调用方需保证 `ApplyWithLock` 执行期间不并发 `Release`；已在 API 注释写明。该 Agent 未编辑文件、未运行 Docker、未 stage/commit/push。 |


## 第十三轮 CI 回归修复（2026-12-07）

主 Agent 对推送提交 `0854b88f02807d27d44ffadb7c76b8977f048e99` 的全部 workflow 逐 SHA 读取；release qualification 的 F13 失败日志显示被拒 manifest 令 sandbox 根目录多出锁文件。未修改契约/断言门槛，而是先复现并将加锁延后到只读 manifest/asset 预检后，同时在锁内复读版本。F13 再测发现 JSON action 字段回归，又修复并以 Nginx 完整容器环境复跑 58/0。之后 pinned Go race/vet 和真实 Docker Phase E/F 24/0 均通过。失败、修复前失败尝试与最终原始产物已独立索引；本轮没有代理审批或改写历史通过记录。
# Round138–139 子 Agent 与主 Agent 工作记录

## 主 Agent

- 确认本地/远端开发分支起点均为 `46e06d93a`，未合并 main、未打 tag、未发布、未操作生产 VPS。
- 完成共享接口、提交拆分、远端 Go 1.27.4 构建、全量门禁、真实 PTY/Docker/Fail2ban/Xray 验证、证据脱敏与最终验收结论。
- Round138 提交 `a340e1061`（Fail2ban 可见行分页）与 `13085c018`（阻断开关）；Round139 提交 `3040818af`（国家/自定义对象管理与空策略保护）。
- 所有整体结论保持 **NO_GO / OPEN**；没有授权子 Agent 批准整体差异或降低门禁。

## 独立只读复核 Agent cd371ed4

- 范围：Round138 未提交分页与开关 diff。
- 结论：未发现可证实的 MAJOR/MINOR；指出 Z/末页/矮终端、private-ip/BT、E/A→apply→刷新测试覆盖不足。
- 处置：主 Agent 补齐三策略映射、apply/refresh 调用序列和真实 dispatch 落盘测试。该复核不等于 Goal 批准。

## Goal 缺口审计 Agent 31a1beb0

- 只读核对 GOAL、SCREEN_SPEC、覆盖账本与报告，列出对象编辑、恢复结果、设置页、18 屏视觉和六语动态错误优先级。
- 本轮采纳“阻断国家/自定义对象编辑”作为下一可编码切片；其他项仍 OPEN，未宣称已由该 Agent 全部修复。

## Round139 独立审查 Agent 219f5687

- 初次结论：1 MAJOR（空自定义列表可启用，后续 apply 无有效对象）+ 1 MINOR（重命名后三个按钮 LabelKey 未登记）。
- 修复：空列表启用守卫、六语提示、按钮键统一、标签/输入六语测试。
- 复核：MINOR CLOSED；指出启用列表删光末项后仍保持 enabled。主 Agent 核对 `internal/deploy/block_test.go` 后保留 core“清空不自动改 enabled”契约，新增末项删除提示和完全空有效策略 apply 预检；没有擅自改变 core 兼容语义。
- 最终仅覆盖该切片的静态复核，不是整体验收。

## 证据归档 Agent arun_6b2270908

- 被分配 Round138 证据目录归档；主 Agent 在其尚未落盘后直接完成必要归档，未把未返回结果计为完成证据。
- Round138/139 最终文件、摘要和 SHA256SUMS 由主 Agent 核对生成。

## 采集脚本与无效尝试

- 等待英文提示、错误的返回层级、把局部错误只放在清屏帧、误按数字顺序判断 Fail2ban 列表，均导致采集脚本失败；修正后才计入最终通过。
- Round139 初次真实 PTY 还发现三个实际按钮仍引用旧 LabelKey，这是产品问题，已在 `3040818af` 前修复并重新构建验证。
- 中间候选和失败日志不冒充最终通过；最终二进制 SHA 与提交同源关系记录在各轮 summary。

## Round158 云端 Agent（2026-12-18）

- 基线：`git fetch` 核对分支 `work/go-hardening-parity-20261119`，HEAD `0fbd8e4d`（父 `688946093`）；`git fetch --deepen=200` 取得 201 个提交，用于 real `git diff` 影响分析（`8c36c7794..HEAD` 产品零差异、`df8db2579..HEAD` 5 文件、`688946093..HEAD` 仅上传物）。
- 构建：`go build -o /tmp/idleleo ./cmd/idleleo`（go1.27.4），SHA-256 `00795aa6…d379`；Xray-core v26.11.9 官方 zip 校验 `.dgst` 后解压，SHA-256 `e87bce58…f66d`。
- 执行：`bash evidence/round158-20261218/harness/run_matrix.sh /tmp/idleleo <xray>`，在 `unshare -rm` + tmpfs `/var/log` 下运行；夹具由产品 `xray install --container --no-service` 与 `xray user add` 生成。
- 结果：P1-A 用户信号 40/40 PASS、P2 非交互 36/36 PASS、P3 五类命令六语 36/36 PASS；0 FAIL、0 SKIP，全部 `changedPaths=[]`（P1-A）。
- 失败与修正：首版 remove-user 确认页 marker 误用 `menu.confirm.removeUser`（该行对删除流程不渲染），改为 `menu.userChange.removeApply` 后重跑通过；非交互 `--json` 用例最初误要求 `no_tty` 提示，改为断言 JSON 纯度与空 stderr 后通过。两次修正均只改 harness，未改产品。
- 未完成：真实 systemd 服务控制、`service`/`update` 本地化、`stats` 真实计数、端口完整客户端成功页、可信正向签名更新、迁移/secondary、公共 ACME、BBR、中断恢复、Round147 360 重拍、外部终端与 owner 视觉签收。
- 边界：未改门禁/CI/产品代码，未合并 main、未打 tag、未发布、未接触生产 VPS；整体仍 NO_GO / OPEN。
