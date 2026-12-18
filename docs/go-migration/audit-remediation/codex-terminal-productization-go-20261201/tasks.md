# 当前状态（2026-12-18，Round158）

Round158 只补沙箱可执行项，完整报告 [report-cloud-round158-20261218.md](report-cloud-round158-20261218.md)。产品代码未修改；HEAD `0fbd8e4d`，被测二进制 `00795aa6…d379`。新增真实执行 112 例（40 PTY 用户信号 + 36 非交互 + 36 五类命令六语），0 FAIL、0 SKIP。下方历史表格与结论不重签。

| 契约项 | Round158 判定 | 本轮证据与边界 |
|---|---|---|
| UX01 首页与层级 | PARTIAL（沿用） | 本轮未拍首页；无回退证据，沿用 Round133 18 屏与六语×6 尺寸记录。 |
| UX02 页面/返回/结果留存 | PARTIAL（沿用） | 本轮取消流验证"结果/取消帧留在独立状态、显式返回"，未逐个任务重验。 |
| UX03 安装/旧版/故障/relay | PARTIAL（沿用） | 仅用产品 install 造夹具（mode=none transport=ws），未新增故障/relay/legacy 场景。 |
| UX04 常用任务可达性 | PARTIAL（沿用） | 本轮实走 `2→a`、`2→编号→r`、`1→4`、`6→3→1/3` 等真实路由。 |
| UX05 普通用户输入 | PARTIAL（沿用） | add-user 默认自动 UUID、高级 UUID 页可见；未覆盖全部高级流程参数清理。 |
| UX06 取消/EOF/Ctrl-C | **PARTIAL（证据扩展）** | add-user 输入/确认/高级 UUID 页与 remove-user 选择/确认页，zh/en × 4 信号 40/40 PASS，rc 130/0 精确、无 `COMMITTED`、`changedPaths=[]`。事务执行中/中断回滚仍 NOT_RUN。 |
| UX07 公开端口与数据面 | PARTIAL（沿用 Round157b） | 端口取消零写入与提交结果页已有；完整客户端握手成功页 NOT_RUN（无直连出网）。 |
| UX08 更新状态/检查/应用 | PARTIAL（沿用） | `update status` 六语稳定 key=value；`update preflight` 坏签名拒绝 13/13；可信正向更新 OPEN。 |
| UX09 TTY/非交互/信号 | **PARTIAL（证据扩展）** | `/dev/null`、pipe、redirect、`doctor --json`（含 open-stdin 不等待）、`stats --json`，六语 × 六形态 36/36 PASS；同时确认输入/确认阶段信号（见 UX06）。真实 systemd 服务路径仍 NOT_RUN。 |
| UX10 结果/错误/敏感数据 | PARTIAL（沿用） | 本轮 `logs show` 原始透传、缺失日志本地化错误；未新增事务失败/回滚证据。 |
| UX11 六语与 Actions | **PARTIAL（证据扩展）** | doctor / service / update / stats / logs 六语 36/36 PASS；`service`（英文常量）与 `update`（机器契约）确认为未本地化，记为缺口；在线 Actions 仍未运行。 |
| UX12 布局/降级/外部终端 | PARTIAL（沿用） | 本轮固定 80×24 或无 TTY；原生 RTL、Windows/手机/物理终端未实测。 |
| UX13 独立产品验收 | PARTIAL（沿用） | D2 七类分类表与 Git impact map 已交付（D2 整体仍 OPEN）；owner 视觉签收未获得。 |
| D2-07 / D2-13 | OPEN | 计划任务更新接管、可信正向组件更新仍无生产签名私钥。 |
| 整体 Goal | **NO_GO / OPEN** | `RELEASE_AUTHORIZED=NO`；未合并 main、未打 tag、未发布。 |

---

# 当前状态（2026-12-18，Round156）

Round149–156 的云端增量见 [report.md 顶部索引](report.md)。要点：P0-A 门禁已修复并多次全绿；P0-B 六语 TLS+WS 首页已在 TCG 模拟 systemd 主机实拍（`EMULATED_SYSTEMD_HOST`，非真实 VPS/owner 验收）；P1-B 用户/端口/备份恢复沙箱真实往返、证书状态与日志读取、拒绝路径、证书所有权预览均有证据；P1-A 端口/备份阶段信号与 P1-C 写操作成功页、健康节点动态输出仍 NOT_RUN；34 OPS 未重签；整体仍 **NO_GO / OPEN，RELEASE_AUTHORIZED=NO**。

# 当前状态（2026-12-17，Round147）

本轮没有改变 UX01–13 的整体验收结论，只补两项具体证据：

- **UX11 / UX12（六语与终端显示）：PARTIAL / EVIDENCE_EXPANDED。** 六语 × 6 尺寸 × 7 个真实 PTY 导航页面共 252 组，以及六语 × 6 尺寸 × ok/partial/rolled-back 共 108 个 typed 结果页，最终清屏帧结构检查 0 bad；添加/删除未确认，配置 SHA 不变。结果夹具不是事务证据，结构检查不是语义、原生 RTL、物理终端或 owner 视觉签收。全业务×六语×尺寸仍不要求重复部署，但关键确认的独立语义复核与剩余真实任务动态消息仍未由本轮关闭。
- **UX10（真实结果与恢复状态）：EVIDENCE_EXPANDED。** 真实恢复失败返回 rc=1，journal 为 ROLLED_BACK，10/10 目标与恢复前 SHA-256 一致，服务恢复 active，真实客户端 HTTP 200。仅证明本次 Xray restart 失败注入；中断/断电恢复、其他错误与全部拓扑仍 OPEN。

r147a 全量 Go test/vet、CLI/deploy/xraycfg race、catalog 1,562、idleleo/idleleo-recover build 通过；i18n Python 56 项与 ledger 17 项通过。产品仍为 `df8db2579` / `6a683bd7…be9c4`，本轮新增 opt-in 审计测试与证据。D2-07、D2-13、迁移/secondary、正向签名更新、公共 ACME、BBR 真实写入、完整拓扑/旧会话、在线 Actions、D2/OPS、owner 视觉与整体 Goal 继续 **OPEN / NO_GO**。UX01–13 的逐项历史状态和证据边界以下方既有审计及 `menu-coverage-round147.json` 为准，本轮不重签任何历史 PASS 或 OPS14/27。

---

# 历史状态（Round137）

Fail2ban 状态页新增 `B` 封禁对象列表与解封：严格校验 jail/IP 列表、编号/分页、默认 No，复用既有 core 并复查 live list。真实一次性 Nginx jail 中注入 TEST-NET IP 后，r137b 菜单解封成功且独立 status 确认清空；r137c 更新 B 提示并重拍 0 封禁/空列表，全量门禁通过，catalog 1,515，产品提交 `2a9d262fe`，SHA `df099886…fb2a3`。未覆盖 SSH/真实攻击/其他 jail/真实分页/六语 PTY。整体 **NO_GO / OPEN**。

---

# 历史状态（Round136）

配置编辑结果页已去除重复 committed/client 结论：partial 使用“配置已提交，业务验证未完成”，probe 成功使用稳定“修改已完成”，配置/服务/客户端检查行各自独立。六语语义与 40×24 布局回归通过；r136b 全量门禁通过，catalog 1,504。真实 r136a gRPC v2 客户端 200/589，真实备份创建 10 files 并校验同一归档 10 entries；未执行恢复。整体仍 **NO_GO / OPEN**。

---

# 当前状态（2026-12-16，Round135）

在 `71a0a2b20` / r134b 上完成单 primary 节点的 gRPC+Nginx/TLS 真实验证：WS→gRPC 重建 location/upstream，真实菜单拒绝非法 serviceName 并应用 `team.grpc-v1`，metadata SHA 匹配；旧链接两次失败、新链接两次 HTTP 200/589，Nginx 日志轮转/reopen 后再次通过。真实 Nginx access 段生成 `.1.gz`、新文件 0640 属主正确。r55 未改变。此结论不覆盖公共 CA/DNS、多 inbound、relay/balance、其他传输、移动客户端或故障回滚。

仍待办：自然周 logrotate 等待与更多部署权限形态；最终 SHA 的 18 屏/六语全任务矩阵和 owner 视觉；结果页重复标题打磨；secondary/迁移/旧会话、Windows/原生 RTL、在线 Actions、公共 ACME、D2/OPS。整体 **NO_GO / OPEN**。

---

# 历史状态（Round134）

logrotate 具体缺口已推进：真实 systemd timer active/enabled、回拨状态后的真实到期 service、copytruncate、6 个成功代次、Xray access 段 rotate 3/压缩、disable 后 3 个归档保留均已验证；自然周等待和真实 Nginx postrotate/ReadWritePaths 仍未单独证明。产品提交 `71a0a2b20`，r134b 全量 test/vet/race/catalog 1,503/build 通过，SHA `8423e4f2…1ca52`。独立审查的 3 项 MINOR 已静态复核 CLOSED：partial 失败报告、disable 确认语义、文本 unknown；真实故障注入也验证 rc=1 时 JSON/菜单保留部分事实。24 个六语 40×24 轮转 PTY 帧通过 VT 行宽/缺键检查，但不是全任务矩阵或 owner 视觉接受。

`71a0a2b20` 可见 CI 7 success / 1 failure：Test Install 在拉取 `debian:13-slim` 时遇 Docker Hub auth 403，测试脚本未执行，release-gate 传递失败；未重跑或改门禁。整体 **NO_GO / OPEN**，Goal 保持 active。

仍待办：gRPC + Nginx/TLS 数据面；最终 SHA 的 18 屏与六语全任务/结果/尺寸矩阵、颜色/字形/原生 RTL/物理终端和 owner 签收；故障注入下 core 自动回滚与 old-link probe；公共 ACME、Windows/mobile、secondary/迁移/旧会话、在线 Actions、OPS/D2。

---

# 历史状态（Round132）

Reality 私钥轮换已接入菜单：真实 dry-run、固定短语确认、错误短语/0/EOF 不 apply、旧 URI 隐藏、成功/失败/回滚探测分层。真实一次性节点轮换和新链接探测成功，随后显式恢复原配置且旧 URI 客户端请求 200/64；这不等于产品可撤销正常轮换。catalog 1,500，r132a 全量门禁通过（build ENOSPC 后重试成功）。

仍待办：故障注入下 core 自动回滚与 old-link probe；logrotate.timer/到期轮转；gRPC + Nginx/TLS；gRPC 结果页去重；最终 SHA 的 18 屏重验、六语全任务/结果/尺寸矩阵、颜色/字形/原生 RTL/物理终端和 owner 签收；公共 ACME、Windows/mobile、secondary/迁移/旧会话、OPS/D2。整体 **NO_GO / OPEN**，Goal 保持 active。

---

# 历史状态（Round131）

Round130 独立审查发现的 Reality 诊断 share URI 泄漏已修复：所有 probe/rollback/failure/stderr 统一脱敏，auto/remove 泄漏回归、remove 三态和 EOF 不 apply 测试通过；限定复核 MAJOR/MINOR CLOSED（静态）。r131a test/vet/race/catalog 通过，build 在 ENOSPC 清理旧候选后重试成功，产品提交 `e842de230`。新 HEAD CI 以最终快照为准，整体仍 **NO_GO / OPEN**。

Round130 功能状态：

Reality 选中 shortId 移除已进入菜单：编号选择、dry-run、精确键入确认、唯一 ID 额外警告、真实 core 删除与客户端探测均已完成；临时第二 ID 已清理，原配置 SHA 恢复。成功探测与仅 committed 的文案已分开，确认页通过六语 × 40/80/120 列高度/行宽模型检查，zh/fr 40 列与 en 80 列真实 PTY 已归档。catalog 1,489。

仍待办：Reality 私钥轮换菜单（typed phrase、旧链接警告与回滚探测）；logrotate.timer/到期轮转；gRPC + Nginx/TLS；gRPC 结果页去重；最终 SHA 的 18 屏重验、六语全任务/结果/尺寸矩阵、颜色/字形/原生 RTL/物理终端和 owner 签收；公共 ACME、Windows/mobile、secondary/迁移/旧会话、OPS/D2。整体 **NO_GO / OPEN**，Goal 保持 active。最终门禁和提交 SHA 以 Round131 报告/账本为准。

---

# 历史状态（Round129，2026-12-16）

产品代码仍为 `aa8aa7c90`，本轮只用 r128a 补真实事务证据，未改 Go/catalog。日志轮转真实启用/禁用成功但 timer 未触碰；gRPC 菜单成功 apply 且独立真实客户端请求 HTTP 200/64，Nginx 重建未验证；Reality shortId 菜单实际追加并通过 core 新链接探测，新增 ID 随后清理且原配置 SHA 恢复；活进程持有 flock 时 `--fix-lock` 被拒绝，菜单不显示 stale-lock 删除入口。新增 14 帧英文 80×24 PTY，详见 [Round129 覆盖账本](menu-coverage-round129.json)。

仍待办：Reality 选中移除与私钥轮换菜单流程；logrotate.timer/到期轮转；gRPC + Nginx/TLS 重建与数据面；最终 SHA 的 18 屏重验、六语全任务/结果/尺寸矩阵、两处新发现的结果页文案分层/去重、颜色/字形/原生 RTL/物理终端和 owner 签收；公共 ACME、Windows/mobile、secondary/迁移/旧会话、OPS/D2。整体 **NO_GO / OPEN**，Goal 保持 active。

最近一次完整 18 屏基线仍是 Round122 / r122a / `8b3505c42`，见下节；它不是 `aa8aa7c90` 的最终视觉验收。

---

# 历史状态（Round122，2026-12-15）

18/18 契约屏已统一到 r122a / `8b3505c42`，真实 PTY、脱敏转录、VT 文本和 PNG 齐全；独立文本审查 17 PASS / 1 PARTIAL，用户别名碰撞修正后限定 CLOSED。48/48 六语任务帧采集成功，波斯语 `۰` 返回经真实输入验证。数字归一化、非法确认重试、结果页空行保留、`B` 键冲突和未知 Nginx 拓扑阻断均有回归测试；catalog 1,413。r122a 全量门禁通过，`8b3505c42` 与最终证据 HEAD `3c7f17ea3` 均为 8/8 可见 CI 成功。补充零写入取消矩阵为 9/12，ru-80 与 ko 两档未完成，不计入全矩阵通过。

未完成：owner 视觉接受与完整颜色/字形终审、六语 × 全部 18 屏/全结果/120 列与 40 行、原生 RTL/Windows/手机、剩余动态消息与全路径 PTY、公共 ACME/Nginx 变更回滚、全拓扑/客户端/多 inbound、secondary/迁移恢复/旧会话、在线 Actions、D2/OPS。整体 **NO_GO / OPEN**。详见 [屏幕矩阵](design-screen-matrix-round122.json) 与 [Round122 覆盖账本](menu-coverage-round122.json)。

---

# 历史状态（Round121）

18/18 契约屏已有真实 PTY、VT 文本和 PNG：14 屏 r121a/`37861c9f1` + 4 屏 r121b/`340d91953`。独立文本初审 14 PASS / 4 PARTIAL / 0 FAIL，四项限定复查 CLOSED；不是六语、图片/字形或 owner 签收。真实用户增删/取消、Reality 成功/拒绝回滚和 none/ws partial 已在一次性容器完成并恢复配置。r121a/b 全量门禁通过，catalog 1,411；`37861c9f1` 8/8 CI，`340d91953` CI 以本轮快照为准。

未完成：同一最终 SHA 的 18 屏重拍、六语 × 全状态/尺寸、ANSI/字形独立终审、owner 视觉、剩余动态消息与新路径全 PTY、签名更新、公共 ACME/Nginx 变更、全拓扑/客户端、secondary/迁移/旧会话、原生 RTL/Windows/手机、在线 Actions、D2/OPS。整体 **NO_GO / OPEN**。详见 [屏幕矩阵](design-screen-matrix-round121.json) 与 [Round121 覆盖账本](menu-coverage-round121.json)。

---

# 历史状态（Round120）

产品提交 `00931593c`，r120c 全量 Go test/vet、CLI/deploy/xraycfg race、1,407 catalog 与构建通过，SHA-256 `c2bf1df2…60e50c`。端口 D/d、端口/证书详情切语返回、日志停止页 `?/L`、OPS 稳定告警与六语原因映射已修复；独立复审三项问题 CLOSED。真实 OPS 80/40 列 PTY 干净退出，临时 root 元数据 SHA 不变。Round119 `efeec0661` 有 8/8 CI；`00931593c` 8/8 可见 CI 成功。

未完成：所有结果循环统一导航与新路径实拍、六语 × 18 屏/全状态、最终单 SHA 重拍、中文折行与 owner 视觉、剩余动态消息、真实签名更新、全拓扑/迁移/恢复/旧会话、公共 ACME/Nginx 变更回滚、原生 RTL/Windows/手机、在线 Actions、D2/OPS。整体 **NO_GO / OPEN**。详见 [Round120 报告](report.md) 与 [覆盖账本](menu-coverage-round120.json)。

---

# 历史状态（Round115）

最终产品提交 `8701de07b`，r115f 全量 Go test/vet、CLI/deploy/xraycfg race、1,400 catalog 与构建通过；8/8 可见 CI 成功。Nginx 线程 children 枚举、ASCII 会话语言、用户结果详情、友好节点名和维护父项已修复；10 个真实 PTY 画面通过结构校验，4 项限定视觉复查 CLOSED。

未完成：users 未选对象反馈、统一结果 shell、中文孤短行和导航/密度、六语 × 18 屏/全结果状态/结果 40×24、组件与端口等动态消息全量六语、真实客户端/Nginx TLS/多 inbound、secondary/全拓扑/恢复/旧会话、原生 RTL/Windows/手机、在线 Actions、D2/OPS 和 owner 视觉接受。整体 **NO_GO / OPEN**。详见 [Round115 报告](report-round115-20261214.md)。

---

# 历史状态（Round114）

产品提交 `65235b127`，18 个契约屏真实采集（17 r113h + users r114b），六语五类页面矩阵 180/180（含 5 个明确替代重拍），catalog 1,395。`a75eef7ec` 8/8 CI；`d45025996` parity 的 Nginx worker 测试失败由 Round115 修复。owner 接受与 Goal 仍未通过。详见 [Round114 报告](report-round114-20261214.md)。

---

# 历史状态（Round113）

最终产品提交 `caea579b3`，r113h 全量 Go 门禁、race、1,394 catalog 与构建通过。真实 PTY 关闭端口链接停留、用户 N/P 清选、重复邮箱具体原因与诊断入口、4/5 的 `L` 键冲突；独立复审的端口 `1` 动作错绑和多行根因丢失已修复。维护失败不再误称备份创建失败，中文目录 7 条韩文污染已清理。Round112 users 来源与哈希错误已更正，并补拍真实三用户页面。

未完成：最终单 SHA 18 屏与 owner 视觉接受、六语全屏/全状态/全尺寸、真实事务回滚、Nginx/TLS partial、客户端/扫码/数据面、多 inbound 分享、secondary/全拓扑/恢复矩阵/旧会话、原生 RTL/Windows/手机、在线 Actions、动态 doctor/备份/更新全量六语、D2/OPS。整体 **NO_GO / OPEN**。详见 [Round113 报告](report-round113-20261214.md)。

---

# 历史状态（Round112）

产品提交 `ba7ebcae8`，证据提交 `dd591c3f9` 的 8 条可见 CI 全部成功。18 个契约屏均有真实 PTY、脱敏转录和终端网格重建图；独立初审 15 PASS / 3 PARTIAL / 0 FAIL，用户动作常显、端口传输命名和维护更新组三项修正经限定复查 CLOSED（仅屏显范围），owner 接受仍未取得。非 loopback 既有监听的端口-only 编辑授权已保留，显式暴露新监听仍需确认；有 RED/GREEN、全量门禁和真实 ws 菜单变更证据。

未完成：同一最终产品 SHA 的 18 屏统一重拍、六语 × 全部契约屏与全状态/宽高矩阵、真实客户端导入/扫码/数据面、Nginx/TLS partial 与多 inbound 分享、secondary/全拓扑/迁移/备份恢复/旧会话时序、原生 RTL/Windows/手机、在线 Actions 翻译、D2/OPS 等。整体 **NO_GO / OPEN**。详见 [Round112 报告](report-round112-20261214.md) 与 [覆盖账本](menu-coverage-round112.json)。

---

# 历史状态（Round109）

最终产品提交 `69e2f86eb`。六语故障结果 12 组 40/80 + 6 组 120×40、添加用户取消 12 组已完成真实 PTY；端口诊断导航、非法值局部重试、可停留取消和 30 用户分页已修复并有真实/隔离配置证据。受控更新 CLI/菜单检查、应用、取消、幂等、降级拒绝及健康失败回滚 15/15 通过。全量 Go 门禁、race、1,377 catalog、r109f 构建通过。

未完成：六语成功/partial/所有任务 × 40/80/120 × 24/40 全矩阵、最终 r109f 帧重拍与独立视觉/owner 签收、通用结果页分页、分享主机推导、首页双列、真实 30 账户和多 inbound、secondary、全拓扑、旧会话、原生 RTL/Windows/手机、在线 Actions、D2/OPS。整体 **NO_GO / OPEN**。详见 [Round109 报告](report-round109-20261214.md)。

---

# 历史状态（Round107 + r108a）

六语健康首页 18 组及添加名称/删除预览/端口预览 36 组已完成真实 PTY 宽度、高度和无溢出检查；r108a 修复法文 40 列端口预览超长后，12 组端口预览全部重拍通过，catalog 1,377。完整结果页六语矩阵、owner 视觉、secondary、全拓扑、旧会话、原生终端、在线翻译、D2/OPS 仍 OPEN。

18/18 契约屏已真实采集并生成 PNG/VT（17 帧 r107b + r107c 错误页）；首页、窄屏页脚、relay、用户选择、删除预览和维护标签已按独立视觉差距做结构修正。真实用户增删、端口成功/故障回滚/恢复及 none/ws partial 完成，r34 配置精确恢复。完整 Go 门禁、1,377 catalog 和 56 项 i18n 测试通过。

Round105 的 r104c 绑定已证实失效：PTY 实际执行旧 r81e，其 14 帧不再作为最新候选证据。18/18 采集不等于设计验收；独立视觉复核/owner 接受、六语全矩阵、secondary、全拓扑、旧会话、原生终端、在线翻译、D2/OPS 继续 OPEN。整体 **NO_GO / OPEN**。详见 [Round107 报告](report-round107-20261214.md)。

---

## Round100 历史状态

六语 × 40/80/120 首页真实 PTY 18/18 干净退出，宽度/高度/裸词条检查通过，r34 配置未变。这补齐了首页的多语言、多列宽真实证据，但不覆盖其他 14 个设计屏、40 行高度、异常首页变体或 owner 视觉验收。

整体 **NO_GO / OPEN**。详见 [Round100 报告](report-round100-20261214.md)。

---

## Round99 历史状态

首页协议/端口和用户/证书在可容纳时合并为两行，r34 中文 80/40 真实 PTY 与六语 40/80 页面模型宽度/高度检查通过，配置未变。最终 `342cb7767`，r99b 全量 Go 门禁、race 和 1,347 catalog 通过；独立审查指出的测试拼装/高度缺口已通过真实 `menuHomeInstalledPage` 修复。

未完成：最新 SHA 的 18 屏统一重拍、六语真实首页 PTY、owner 视觉签收、其他原始报告、secondary、全拓扑、旧会话、原生终端、在线翻译、D2-07/D2-13 与 OPS。`f38a113fe` 的 Rill 旧 Bash 兼容性 5 秒超时未证明与首页改动无关，最终 SHA `342cb7767` 8/8 CI 成功，Rill 未在最终运行复现；首次超时仍保留。整体 **NO_GO / OPEN**。详见 [Round99 报告](report-round99-20261214.md)。

---

## Round98 历史状态

流量采样和主机测速已复用现有 Go stats/speedtest core，完成结果层级、失败校验、脱敏、分页返回和默认取消；累计计数与区间速率分开，counter reset 不再显示旧速率，测速明确不代表 Xray 客户端吞吐。六语流量真实 PTY 全部干净退出，真实 Xray 沙箱、r34 失败页和 Cloudflare 菜单测速均有证据；未修改 r34/r55 统计配置，未验证客户端数据面。

全量 Go 门禁、race 和 1,347 catalog 通过；`3cac98709` 的最终 CI 以 `ci-product-head.json` 为准。第二轮静态审查 NONE 仅限指定范围。其他原始报告、测速六语真实 PTY、18 屏 owner、secondary、全拓扑、旧会话、原生终端、在线翻译、D2-07/D2-13 与 OPS 继续 OPEN。整体 **NO_GO / OPEN**。详见 [Round98 报告](report-round98-20261214.md)。

---

## Round97 历史状态

Xray 卸载结果页已接入共享 core，显示实际移除/服务/配置状态；清理警告不再静默，未知主机细节不进入菜单。六语取消与真实沙箱卸载测试通过，三组真实 core PTY 通过；未对真实节点卸载，也未验证真实 systemd/Nginx 故障、purge 或重装恢复。

全量 Go 门禁、race 和 1,342 catalog 通过；`fef5de325` CI 8/8，最终 `1b5ed87f5` 以快照为准。独立审查的最终全 CLOSED 未取得，已保留真实记录。其他报告、完整六语 PTY、18 屏 owner、secondary、全拓扑、旧会话、原生终端、在线翻译、D2-07/D2-13 与 OPS 继续 OPEN。整体 **NO_GO / OPEN**。详见 [Round97 报告](report-round97-20261214.md)。

---

## Round96 历史状态

Fail2ban 安装/卸载结果已类型化并隐藏路径/raw，core 修正冲突 jail、TrustHint 和强制卸载保留计数；独立审查 5 个 MINOR 全部关闭。卸载路由已真实注册到 `3 → F → 6` 并补齐六语标签，真实 r34 到达确认页后取消，零删除。全量 Go 门禁、race 和 1,330 catalog 通过，最终 CI 以 Round96 快照为准。

未执行真实 Fail2ban 安装/卸载或故障注入；完整六语真实变更、其他报告、18 屏 owner、secondary、全拓扑、旧会话、原生终端、在线翻译、D2-07/D2-13 与 OPS 继续 OPEN。整体 **NO_GO / OPEN**。详见 [Round96 报告](report-round96-20261214.md)。

---

## Round95 历史状态

TCP 预览、直接应用、回滚和结果页已产品化并复用现有事务 core；阻断条件不再能进入确认执行，恢复/权限/drift/noop 状态分开表达，长结果支持 40 列分页。恢复后重试的两个 MAJOR 已修复并复核关闭。最终全量 Go 门禁和 1,318 catalog 通过，`082f6794c` CI 7/7 PR + push Privacy Guard 成功。

真实英文菜单任务 PTY 与临时 Azure VM 均完成 BBR/fq 应用和回滚，`.223` 基线已恢复。六语只读预览、组件结果页、core 故障注入和 OPS-18 证据分别归档；未做完整首页连续写入、六语真实写入、真实 pending/drift 故障菜单注入或 Xray 数据面收益验证。

其他报告、18 屏 owner、完整六语/尺寸矩阵、secondary、全拓扑、旧会话、原生 RTL/Windows/手机、在线翻译、D2-07/D2-13 与 OPS 继续 OPEN。整体 **NO_GO / OPEN**。详见 [Round95 报告](report-round95-20261213.md)。

---

## Round94 历史状态

常用菜单不再保留 validator/service 自由输入：用户变更自动使用受管路径，服务只选 Xray/Nginx；未注册的旧 `change-port` 死路由及提示已删除。全量 Go 门禁通过，真实添加确认页无底层参数且零写入。取消后的干净退出未由本轮采集器证明，已如实标注。

真实用户变更/分享、备份对象选择、完整六语矩阵、18 屏 owner、secondary、全拓扑、旧会话、原生 RTL/Windows/手机、在线翻译、D2-07/D2-13 与 OPS 继续 OPEN。整体 **NO_GO / OPEN**。详见 [Round94 报告](report-round94-20261213.md)。

---

## Round93 历史状态

端口失败建议已按 failurePoint、回滚/恢复和 reserved/busy/ownership 分流；`r93c` 全仓 Go 门禁、1,292 catalog、137 源扫描及六语七组组件 PTY 通过，独立审查问题关闭。未做新的真实端口故障注入/数据面验证，真实 reserved/busy+recovery 组合仍未动态复现。

用户动作目标/刷新的动态覆盖、完整六语矩阵、其他报告、18 屏 owner、secondary、全拓扑、旧会话、原生 RTL/Windows/手机、在线翻译、D2-07/D2-13 与 OPS 继续 OPEN。整体 **NO_GO / OPEN**。详见 [Round93 报告](report-round93-20261213.md)。

---

## Round92 历史状态

用户页已收敛为“编号选择 → 显示该用户动作”，修复大写 S/C/U/R 静默无效；非交互选择状态与 primary 显示一致。最终 `r92c` 通过全仓 Go 门禁、1,284 catalog、137 源扫描和真实/隔离多用户 PTY，`f38c850bc` CI 7/7 + push Privacy Guard 成功。未执行真实分享/UUID/删除变更，真实节点配置未被测试修改。

选中后各动作目标与刷新缩短、完整六语/尺寸矩阵、端口失败原因化建议、其他报告、18 屏 owner、secondary、全拓扑、旧会话、原生 RTL/Windows/手机、在线翻译、D2-07/D2-13 与 OPS 继续 OPEN。整体 **NO_GO / OPEN**。详见 [Round92 报告](report-round92-20261213.md)。

---

## Round91 历史状态

Guard 只读状态已完成结构化、六语真实 PTY 和独立审查闭环；core 不再把读取失败当 N/A，也不用元数据填补未核实的 decoy 域名。最终 `r91f` 通过全仓 Go test/vet、CLI race、1,283 catalog 和 137 源扫描，七组真实流程 rc=0。真实节点仅覆盖 N/A，active/drift/decoy 仍为 fixture；未执行策略变更。

用户列表的对象操作 IA、端口失败原因化建议、其他报告页、真实 iptables/TCP 写入、Rill active/stale、block drift、完整六语/宽高矩阵、18 屏 owner、secondary、全拓扑、旧会话、原生 RTL/Windows/手机、在线翻译、D2-07/D2-13 与 OPS 继续 OPEN。整体 **NO_GO / OPEN**。详见 [Round91 报告](report-round91-20261213.md)。

---

## Round90 历史状态

`3 → F → 4` Fail2ban 状态已完成真实路由注册、结构化计数/详情、只读重查和脱敏失败页；核心不再跳过单个 jail 失败或接受不完整计数。最终 `r90d` 通过全仓 Go test/vet、CLI race、1,267 catalog、137 源消息扫描及 zh/en/fr/fa/ru/ko 七组真实 PTY，`b6312dd97` CI 7/7 + push Privacy Guard 成功，独立审查发现的问题全部复核关闭。

未执行真实安装/卸载/封禁/解封，活跃 jail 与部分失败仍只有 fixture；Guard 等其他结果页、真实 iptables/TCP 写入、Rill active/stale、block drift、完整六语/宽高矩阵、18 屏 owner、secondary、全拓扑、旧会话、原生 RTL/Windows/手机、在线翻译、D2-07/D2-13 与 OPS 继续 OPEN。整体 **NO_GO / OPEN**。详见 [Round90 报告](report-round90-20261213.md)。

---

## Round89 历史状态

Round85–89 已结构化迁移审计、防火墙、TCP、Rill 与 block 状态页；只读查询不再套用变更成功结果，敏感路径、SHA、原始条目和诊断不进入普通正文。最终 `r89a` 通过全仓 Go test/vet、CLI race、1,259 catalog、137 源消息扫描及 zh/en 三组真实 PTY。真实节点 block 未配置/未应用，apply/off、drift 修复和数据面未测。

Fail2ban/guard 等其他结果页、真实 iptables/TCP 写入、Rill active/stale、完整六语/宽高矩阵、18 屏 owner、secondary、全拓扑、旧会话、原生 RTL/Windows/手机、在线翻译、D2-07/D2-13 与 OPS 继续 OPEN。整体 **NO_GO / OPEN**。详见 [Round89 报告](report-round89-20261213.md)。

---

## Round84 历史状态

`6 → 4 → 2` 目录与权限修复已接入结构化 dry-run 预览、本地化分类、二次确认执行、结果/诊断入口；复用现有 repair core 和写入门禁。取消零写入、确认恢复受管目录模式由真实 core 沙箱测试证明。最终 `r84b` 通过全仓 Go test/vet/race、1,187 catalog、134 源消息扫描及 zh/en 三组真实 PTY；产品提交 `31dd8c63c` 的 7/7 PR CI 成功。真实节点只 dry-run，未宣称完成实际修复。

其他报告页、六语真实 PTY 全矩阵、18 屏 owner 签收、secondary 安全加入、全拓扑、原生 RTL/Windows/手机、旧会话、在线翻译、D2-07/D2-13 与 OPS 继续 OPEN。整体 **NO_GO / OPEN**。详见 [Round84 报告](report-round84-20261213.md)。

---

## Round83 历史状态

本轮把 `1 → 1` 节点查看从原始 `authority`/`inbound[...]` 行改为结构化概览，`1 → 3` 与概览 `2` 显示监听对象、配置保留段和顶层段名；复用 status/config inspect 与首页只读快照，不暴露路径、SHA 或凭据。Reality 中文/英文 80×24、TLS+WS+Nginx 中文 40×24 和直接配置详情真实 PTY 通过；全仓 test/vet、CLI race、**1,170** catalog、133 源消息扫描通过，最终产品提交 `de8ba550b`，该 SHA 的 7 个 PR 检查全部成功。

本轮未关闭六语真实 PTY 全矩阵、其他报告页、18 屏 owner 接受、secondary 安全加入、全拓扑、原生 RTL/Windows/手机、旧会话、在线翻译、D2-07/D2-13 与 OPS。整体 **NO_GO / OPEN**。详见 [Round83 报告](report-round83-20261213.md)。

---

## Round82 历史状态

`5 → D → 1` 运行状态已改为结构化页，复用 `status --json`，支持警告/告警详情、R 重查和诊断入口；三组真实 PTY 与全量 Go 门禁通过。Round82 最新 SHA `63288412c` 的 Test Install 等可见检查成功。

---

## Round81 历史状态

首页 `2` 已直达用户对象工作区，删除预览补齐上下文和默认取消，端口/分页结果重复 prompt 与嵌套等待已修复。r81e 18/18 真实帧和提示符检查已齐，独立视觉 17 PASS / 1 项静态硬件光标证据限制，但最终 owner 接受仍 OPEN。

---

## Round80 历史状态

安装结果页已补齐并统一退出码/原因/警告/下一步，取消后停留，balance 面包屑和两条稳定警告完成六语化；安装、用户、网络、端口结果接入 `N/P` 分页。六语真实全新 primary 安装矩阵、最终法语 40 列翻页、全仓 test/vet/race、1,148 catalog、131 源消息扫描和三个产品 SHA 各 8/8 CI 通过。单 primary 容器经公共 HTTP origin 取得 `REAL_CLIENT_PASS`（HTTP 200/589 字节），未改安全规则。

用户/网络/端口分页仍需各自真实 PTY 代表证据；带初始 backend 安装、secondary 身份同步、18 屏最终视觉/owner、原生 RTL/Windows/手机、全拓扑、旧会话、在线翻译、D2-07/D2-13 和 OPS 继续 OPEN。整体 **NO_GO / OPEN**。

---

## Round79 历史状态

primary 向导已在一次性容器完成真实菜单安装：双服务 active/enabled、metadata 匹配、drift 为空、18443/9443 监听和受管 upstream 通过。真实客户端 HTTP 探测因回环 origin 超时 FAIL，未改安全规则；安装结果帧因采集器提前断开缺失。Round80 已补取结果帧并用公共 HTTP origin 关闭该单 primary 数据面失败边界，但 Round79 原始失败记录保留。

---

## Round78 历史状态

reality-balance primary 首次安装向导已接入 `I→3`，端口/SNI/可选初始后端经现有安装事务执行，UUID/Reality 密钥/shortId 不再要求普通用户填写。参数、取消、全仓 test/vet/cli race、1,137 catalog 和真实 PTY 预览/取消通过。**实际全新 primary 安装成功与 secondary 安全加入仍 OPEN**，不能把向导存在当成部署 E2E 完成。整体 **NO_GO / OPEN**。

---

## Round77 历史状态

网络任务结果页已按“任务面包屑—结论—退出码—原因—下一步—返回”重构，六语测试与真实 zh 80×24、zh 40×24、en 80×24 PTY 通过；catalog **1,132**，全仓 Go test/vet/cli race 通过，最终修复提交 `3857edf02`；r77c 在 r55 真实添加/删除 ws 测试后端并精确恢复原 fragment 与 Xray 配置。这只是单类结果页改善，18 屏最终视觉/owner、其他任务页、首次 balance 部署向导、在线翻译、完整矩阵、原生 RTL/Windows/手机、全拓扑、旧会话、D2-07/D2-13 和 OPS 仍开放。整体 **NO_GO / OPEN**。

---

## Round76 历史状态

Round76 修复 Round75 PTY 证据分类，`aa9ba72ca` 8/8 CI success；随后将 12 类稳定 balance 错误六语化，catalog **1,125**。初版 `8566f0645` 8/8 可见运行成功；独立审查发现数字主机 int/`%s` 和 `%q` 转义缺口，`97fa1913f` 已修复并补回归，r76b 全仓 test/vet/cli race、catalog、131 源用户消息扫描及真实六语 PTY 通过，`97fa1913f` 8/8 可见 CI 运行 success。配置/服务未变；未知诊断保留，CLI/JSON/事务未改。

首次 reality-balance 部署向导仍 OPEN：两端 UUID/Reality 密钥/shortId 等身份同步尚无安全加入协议，不把简单角色选择冒充完整向导。其他任务结果页与长文案、最终视觉/owner、Windows 原生、全拓扑、在线翻译、其他动态消息、旧会话、D2-07/D2-13 和 OPS 仍开放。整体 **NO_GO / OPEN**。

---

## Round75 历史状态

balance no-probe/reload-skipped 两条固定警告已在展示层六语化，未知诊断原样保留；`83d4872bf` 8/8 CI success。真实添加结果 PTY 采集未进入添加流程，只保留 harness 失败记录，不计为产品通过。

---

## Round74 历史状态

六语 × 80/40 配置编辑非法重试/取消 12/12 且零写入，SNI no-change 真实通过；balance 编辑页已隐藏不支持的传输和路径，真实 secondary 仅显示 SNI。`7f7d39eef` 全仓 test/vet、关键包 race、1,111 catalog 通过。

---

## Round73 历史状态

Windows OpenSSH/ConPTY→WSL 四组首页采集完成，但原生 Windows amd64 构建被既有 Unix-only 锁和 stat 代码阻断，不能宣称 Windows 原生验收。`48a28068e` 8/8 CI 成功。视觉独立目视为 7 PASS / 9 PARTIAL / 2 NOT_VIEWED，owner 未接受；在线翻译生成受 protected-ref 限制。整体 **NO_GO / OPEN**。

---

## Round72 历史状态

reality-balance 双容器正式安装、真实 Reality 客户端轮询、secondary 故障/恢复、SNI/明文隔离和菜单删除/重加已通过；Nginx same-build 修复缺陷及事务恢复已修复，最终提交 `ab5620bdb`，候选 SHA-256 `c6880d26…d8d4`。视觉独立目视为 7 PASS / 4 PARTIAL / 7 NOT_VIEWED，owner 未接受。首次 balance 部署向导、原生 RTL、Windows/手机、全拓扑、在线翻译、旧会话时序、D2-07/D2-13 和 OPS 仍开放；整体 **NO_GO / OPEN**。

---

## Round70 历史状态

波斯语证据渲染图已修复并获仅限图像的 CLOSED；原生 RTL 未验收。TLS/WS 额外 loopback 后端“可加不可删”已修复并完成真实菜单增删、全仓 test/vet/race 和原 fragment 恢复。reality-balance 两后端 E2E、8 图独立目视、owner 接受及全拓扑等仍开放；整体 **NO_GO / OPEN**。

---

## Round69 历史状态

[Round69 报告](report-round69-20261212.md)是当前增量。独立视觉 Round68 的 5 个 PARTIAL 中，relay/users/add-user/maintenance/result-ok 已在 r69 targeted 复核关闭；remove-preview 因图片服务拦截未独立目视。波斯语证据图失败归因于渲染器缺少 shaping，原生 RTL 仍未实测。**18/18 已全部统一为 r69 原始 PTY 新拍**；整体独立终审和 owner 接受未完成。`f8eb96449` 的 8 个可见 CI、全仓 test/vet/race 和 1,111 条 catalog 校验通过。

| 契约项 | 当前判定 | 真实证据与未覆盖边界 |
|---|---|---|
| UX01 首页与层级 | PARTIAL | Round133 已完成 18 屏公开证据（15 屏 r133d、3 屏 r133e）及六语×6 尺寸首页 36 帧；故障/relay/new/legacy 来源区分，120×40 有补充帧。最终设计复核与 owner 接受仍未完成。 |
| UX02 页面/返回/结果留存 | PARTIAL | 独立结果态、显式返回、NO_COLOR 清屏与前后对照通过；并非所有任务都完成结构化结果与下一步。 |
| UX03 安装/旧版/故障/relay | PARTIAL | 真实健康、故障、relay 安装/编辑已有证据；home-new 仅为空根发现，legacy 为只读夹具，证书临期/事务残留等完整场景未闭合，relay 探针 verdict 不回写首页。 |
| UX04 常用任务可达性 | PARTIAL | 七类导航及用户、端口、备份、证书、服务、更新等入口存在；完整最终 SHA 任务矩阵、迁移激活、正向更新、balance 等仍有缺口。 |
| UX05 普通用户输入 | PARTIAL | 自动 UUID、真实对象列表、端口预览和托管路径识别已落地；全部高级/维护流程的底层参数清理与失败恢复未逐一项验完。 |
| UX06 取消/EOF/Ctrl-C | PARTIAL | 多流程默认取消、类型化输入及零写入回归通过；Round68 闲置首页 EOF rc0、SIGINT rc130 均有界退出且无新增残留。每一输入/确认/事务阶段的真实 PTY 信号与写入快照矩阵未完成；harness 杀宿主进程曾留下闲置容器进程。 |
| UX07 公开端口与数据面 | PARTIAL（代表拓扑 PASS） | direct Reality 成功/失败回滚、none/ws partial、单一 Nginx/TLS 有真实客户端证据；其他传输/DNS/域名/公共 CA/全拓扑及旧会话断开未关闭。 |
| UX08 更新状态/检查/应用 | PARTIAL | 三个入口已区分且不会未授权自动 apply；受控真实 manifest、可信正向更新和 Bash/Go 对照仍属 D2-13 OPEN。 |
| UX09 TTY/非交互/信号 | PARTIAL | Round68 无 TTY、/dev/null、单独 --json、管道均 rc2 且不等待，stdout 无 ESC；闲置 EOF/SIGINT 有界退出。stdout/stderr redirect、所有具体 JSON 命令及输入/事务阶段信号仍未全覆盖。 |
| UX10 结果/错误/敏感数据 | PARTIAL | Round133 修正“客户端成功但服务未确认”的标题和拓扑判定，详情 2 始终有端口/状态/报告，NO_CHANGE 可进入；108 个 typed 结果帧验证真实循环和返回。Round134 又为 logrotate 增加 timer 三态与 partial 失败事实，真实注入验证 rc=1 时 JSON/菜单不丢已观测状态；这不证明自动回滚。其他任务动态报告、真实失败/回滚/待恢复仍需逐项覆盖。 |
| UX11 六语与 Actions | PARTIAL | catalog 1,503；Round133 完成 252 个导航/取消与 108 个结果 PTY 帧、144 个布局模型；Round134 新增 24 个六语 40×24 轮转确认/结果帧并通过 VT 行宽/缺键检查。在线 Actions 增量生成/第二次无变化、全部任务/尺寸和剩余动态错误/人类消息未完成。 |
| UX12 布局/降级/外部终端 | PARTIAL | 六语 × 40/80/120 × 24/40 均有真实 PTY 导航与结果帧，ASCII/NO_COLOR 已覆盖；原生 RTL shaping/阅读顺序、Windows/ConPTY、真实手机 SSH 和物理终端未实测。字体回退只用于证据图，不证明真实终端字体。 |
| UX13 独立产品验收 | PARTIAL | Round133 独立设计初审 11 PASS/6 PARTIAL/1 FAIL；Round134 logrotate 代码审查 3 MINOR 已修并限定复核 CLOSED，未运行测试/未批准 Goal。定向设计复核见 visual-review。owner 最新接受、完整 D2/OPS 和整体 Goal 未完成。 |
| D2-07 / D2-13 | OPEN | 计划任务更新接管、可信正向组件更新及 Bash/Go 对照没有被本轮关闭。 |
| 34 OPS / 已批准差异 | 历史状态保留 | 本轮未重签 32 DUAL + OPS-14/27 两项 APPROVED_DIFF，也未降低门禁。 |
| 整体 Goal | **NO_GO / OPEN** | 未合并 main、未打 tag、未发布、未操作生产 VPS；`RELEASE_AUTHORIZED=NO`。 |

---

## Round65 历史状态（2026-12-12）

长标题 40 列换行已修复，18/18 add/remove/UUID 六语宽度测试与全仓 test/vet/race 通过。Round59–65 的证据、CI、独立复核和未关闭项均已登记。

---

## Round64 状态（2026-12-12）

Round64 在 none/ws 一次性容器完成真实菜单备份创建、归档验证、标记用户新增、恢复 dry-run 和实际恢复；`restored=2`，pre-restore 归档独立保留。标记用户消失、配置哈希精确恢复、Xray active。该成功路径只适用于当前单节点，失败/回滚、其他拓扑、GeoData、跨版本和 Bash/Go 对照仍开放。

`b15852c27` 七项主 workflow 与 Privacy 全绿，`35221fde1` 8 项可见 CI 全绿；Round63 矩阵 18/18 ID 文件存在，但最终统一 SHA 与 owner 签收未完成。整体继续 **NO_GO / OPEN**。

---

## Round63 状态（2026-12-12）

Round63 对旧会话断开取得新的 PARTIAL 时序：删除后约 39.2 秒（相对 COMMITTED）长请求以 curl 18 异常结束；旧 UUID 新连接再次为 curl 52 / HTTP 000 / 0 bytes。因删除前持续增长和内核 FIN/RST 未被证明，立即强断仍开放，产品文案继续保留“断开时刻尚未验证”。

NO_COLOR 安全探针已从“禁止所有 ESC”精确调整为“允许清屏/归位，禁止颜色及未支持控制”，颜色回归 101/0，F23 六语 NO_COLOR 菜单/帮助断言通过；完整 release/CI 以最新提交为准。整体仍 **NO_GO / OPEN**。

---

## Round62 状态（2026-12-12）

Round59/60 将六语主屏、维护、语言和用户增删流程扩展到真实 PTY 矩阵；Round60 的 24 个 UUID/删除结果屏覆盖六语 × 80/40，全部真实增删并恢复配置。Round61 将用户结果首行改为“已提交；验证未完成”的警示语义，避免把 COMMITTED 误读为业务成功，并补 ASCII/NO_COLOR/40 行代表场景及真实 ok/error/partial 迁移。

Round61 的 NO_COLOR 证据暴露旧页追加残留；Round62 已将颜色与屏幕控制解耦，NO_COLOR 保留清屏但无 SGR，TERM=dumb/ASCII 保持零 ESC。4 个代表结果流完成前后对照并通过。当前产品提交 `b3f71a502`，候选 `c9c96f22…bea4c`，catalog 1110；全仓 test/vet/race 通过。详见 Round59–62 报告。

**整体仍 NO_GO / OPEN**：这些是指定代表组合，不是完整六语 × 尺寸/模式矩阵或统一最终 SHA 的 18 屏签收。原生 RTL、Windows/手机、owner 视觉接受、旧会话强断、Nginx/TLS、relay/balance/DNS/其他传输、更新/备份恢复/迁移、在线翻译、D2-07/D2-13、正式 OPS 未关闭。

---

## Round57 状态（2026-12-12）

Round57 将 18 个契约 ID 全部绑定到实际存在的真实证据，并用 r56b 重拍首页、窄屏、英文、ASCII、new/legacy/fault/relay、维护、语言和取消；ASCII 字节检查通过。绑定矩阵为 `design-screen-matrix-round57.json`，报告为 `report-round57-20261212.md`。这不是统一最终 SHA 的 18/18 签收：r50d/r54/r56b/c988c838 来源逐项标注，独立终审与 owner 接受仍开放。

`a525eed22` 七项 PR workflow 全部 success。整体仍 **NO_GO / OPEN**：其余五语主屏、ASCII/RTL/其他高度、旧会话断开、relay/balance/DNS/其他传输、更新/备份恢复/迁移、在线翻译、Windows/手机、D2-07/D2-13、正式 OPS 未关闭。

---

## Round56 状态（2026-12-12）

Round54 关闭高级 UUID 重入状态矛盾和删除结果指引问题；Round55 取得真实 Nginx/TLS `443→8443`、Xray 固定 `127.0.0.1:10000` 的双端口证据及真实 WS/TLS 客户端验证；Round56 修复新版 Xray TLS 探针的 `allowInsecure` 兼容问题，改为受管证书 pin，并经真实 `18443` TLS inbound 与 `10000` WS 回归取得 `REAL_CLIENT_PASS`。

当前产品提交 `a525eed22`，最新 TLS 候选 `afce7dd5…da7d`，catalog 1110。`b62d4b117` 七项 PR workflow 全绿；`a525eed22` 待 CI 对账。**整体 NO_GO / OPEN**：18 屏最终 SHA 重拍/独立设计/owner 签收、ASCII/RTL/其他高度、旧会话断开、relay/balance/DNS/其他传输、更新/备份恢复/迁移、在线翻译、Windows/手机、D2-07/D2-13、正式 OPS 未关闭。详见 Round54–56 报告。

---

## Round53 状态（2026-12-12）

Round46 完成端口结果页 40 列紧凑布局；Round47 补首页、语言、维护、取消、legacy/relay；Round48 取得六语 120×24 `result-partial`；Round49 取得六语 80×24 `result-error` 及 en/zh/fr 40×24；Round50 增加添加用户高级指定 UUID、多用户选择与删除证据；Round51 取得 direct Reality `result-ok` 六语 80/40 列共 24 份真实结果及新端口独立客户端通过；Round52 将 `result-error` 扩展到六语 × 40/80/120 列；Round53 将 `result-partial` 扩展到同矩阵，18/18 可见语义检查通过。

当前产品提交 `5b099625f`，候选 `2396cc89…a9c2`，catalog 1107。Round50 的全仓 Go test、vet、CLI race、定向测试和 i18n 校验实际通过；独立只读代码复核无必须修复项。`5b099625f` 的七条 PR workflow 全部 success，见 `evidence/round51-20261212/ci-runs.json`。**整体 NO_GO / OPEN**：三类结果页的 ASCII/其他高度/RTL、Nginx/TLS 双端口及全拓扑、18 屏最终设计/owner 签收、旧用户会话断开、在线翻译、Windows/手机、D2-07/D2-13、正式 OPS 未关闭。详见 [Round50 报告](report-round50-20261212.md)、[Round51 报告](report-round51-20261212.md)、[Round52 报告](report-round52-20261212.md)、[Round53 报告](report-round53-20261212.md)与 `menu-coverage-round50.json`。

---

## Round44 状态（2026-12-12）

Round38/39 完成 stats 与 ops 结构化结果页；Round40 完成真实用户添加/删除取消、端口预览/取消及 443→8443 成功迁移；Round41 修复新端口占用预检并取得六语提交前错误页；Round42 实际删除 `r40-preview` 并复验保留主用户数据面；Round43 取得真实 `reality-handshake` 失败、旧链接验证恢复的中英文 80×24 `result-error`；Round44 在独立 `none/ws` 容器取得中英文 80×24 `result-partial`。当时产品提交 `c8caf6d02`、候选 `ef1cb9e6…`、catalog 1099；历史范围不替代当前候选复验。

---

## Round37 状态（2026-12-12）

日志快照/follow 已改为独立菜单任务：最新 200 条、N/P 分页、R 刷新、六语反馈、明确停止与 5 分钟上限；增加 ANSI/凭据脱敏和大文件取消检查。详见 [Round37 报告](report-round37-20261212.md)。

---

## Round36 状态（2026-12-11）

服务状态、启动/停止/重启已改为统一菜单任务：受管对象选择、影响说明、默认取消、真实执行后状态复查和失败/未验证/成功结果。`8c524beef` / `d38bf7c1…` 的真实 PTY 覆盖 Xray 状态、取消和重启后 active；1059 catalog、定向 test/vet/race、128 源扫描通过。未主动验证停止 outage，日志/流量/ops 旧输出未改。详见 [Round36 报告](report-round36-20261211.md)。

---

## Round35 状态（2026-12-11）

Round35 完成备份确认标题与取消停留、安装端口等输入页上下文和局部重试，扩展 doctor 固定消息至 1042 catalog；新增 D→3 真实客户端/转发探测（URL、可选 marker、持久结果、再次探测），并区分通过/已尝试未通过/未运行。修复客户端日志泄密、预检与 relay 拨号误标及 stderr 并发 race。默认 finalrule 阻止回环/私网 origin；一次性测试最小放行后真实 HTTP 200/31 字节/marker 通过，配置逐字节恢复。最终产品提交 `fecb70a2b`，候选 `1538cb8c…`，15 份 PTY/PNG、11 组可见语义检查、独立复审与门禁日志已保留。**不是 18 屏或完整业务验收**：最终候选全仓 CI 以 Actions 为准，Nginx/TLS/relay/DNS/更新/恢复全拓扑、其余动态消息、在线翻译、外部终端、D2-07/D2-13、正式 OPS 和 owner 视觉签收仍开放。整体 **NO_GO / OPEN**。详见 [Round35 报告](report-round35-20261211.md)。

---

## Round34 状态（2026-12-11）

Round34 将窄屏首页收敛为三行事实，去除用户页重复选中/主用户说明，主用户 R 改为可停留阻止页；doctor 全部检查改为失败优先分页索引、单项完整详情和限制帮助。965 catalog、全仓 test/vet/race、56 项 Python i18n、127 源扫描、93 颜色测试通过；`e5d3eeefa` 候选 `f4fee8fa…` 完成 45 份真实 PTY 与 VT100 图片，七项 workflow、real-root 和 Privacy Guard success。详见 [Round34 报告](report-round34-20261211.md)与 [Round33 报告](report-round33-20261211.md)。

---

## Round32 状态（2026-12-11）

Round32 将首页 D、诊断组和端口结果页 D 接入结构化诊断结果页，并修复多行 detail 丢失与详情返回重跑。其空根目录证据已由 Round33 真实服务和 Round34 索引化详情继续补充。详见 [Round32 报告](report-round32-20261211.md)。

---

## Round31 状态（2026-12-11）

Round31 完成 doctor 参数错误六语化、4 条稳定 UsageError 精确翻译、bridge 错误摘要接入、`localized-usage` 扫描校验和 doctor 人类报告首批稳定文案，并补拍 8 个真实节点屏幕；`aa943a223` 七项 workflow success。CLI 层本地化尚未改变菜单原始输出，该缺口由 Round32 修复。详见 [Round31 报告](report-round31-20261211.md)。

---

## Round30 状态（2026-12-11）

Round30 主报告为 [report-round30-20261211.md](report-round30-20261211.md)，逐屏证据为 [design-screen-matrix-round30.json](design-screen-matrix-round30.json)，菜单覆盖为 [menu-coverage-round30.json](menu-coverage-round30.json)。最终产品提交 `62649fb18`，候选 `74404987…`。本轮去除强制终端底色和装饰横线、统一两列留白，补拍真实 Xray active/inactive、relay 与 TLS partial，并修复独立 QA 发现的 40 列法/俄用户页标题滚失：最终六语用户/删除语义 36/36，40 列用户标题 18/18。relay 真实安装及 HTTP 转发 8/8，partial 明确客户端未验证。整体仍 **NO_GO / OPEN**，D2-07、D2-13、高级人类报告本地化、在线翻译、Windows Terminal/RTL/手机和负责人最新视觉签收未关闭。

以下为 Round28 历史摘要：

## Round28 状态（2026-12-10）

Round28 主报告为 [report-round28-20261210.md](report-round28-20261210.md)，任务映射为 [menu-coverage-round28.json](menu-coverage-round28.json)，18 屏证据为 [design-screen-matrix-round28.json](design-screen-matrix-round28.json)，视觉差距为 [visual-review-round28.md](visual-review-round28.md) 与[独立 QA 记录](visual-qa-round28-independent.md)。最终产品提交为 `bdaaad207`，候选 `c06af69f…` 的构建与静态/单元/集成门禁通过；完整真实节点矩阵 354 项检查/0 失败、326 份 PTY，最终合并目标页语义 288/288（72 个确认场景由最终候选重拍）。`55c7e7635` 的 CI 曾全绿，但其真实删除预览先暴露主用户确认前阻断缺口（由 `602ec568f` 修复），随后法/俄窄屏确认又暴露标题丢失（由 `bdaaad207` 修复），说明 CI 全绿不能替代逐屏对象语义验收。

| 项 | 当前判定 | 说明 |
|---|---|---|
| UX01/02/09/12 展示与终端 | PARTIAL | 统一行式组件、分组、折叠、取消和尺寸测试有真实证据；最终全尺寸视觉/高度/Windows Terminal/RTL/手机未完全关闭。 |
| UX03/04/05 状态、任务与对象 | PARTIAL | 常用任务覆盖显著扩大，唯一用户自动选择、QR、备份选择、防火墙默认值等已接入；部分高级任务仍为 CORE_ONLY/UNIT_VERIFIED，relay/安装/迁移未在最终候选全部重跑。 |
| UX06 取消/EOF/Ctrl-C | PARTIAL | 多个流程有类型化取消、零写入与回归；不能据此宣称每一输入/确认/事务中断阶段均已实测。 |
| UX07 公开端口 | PASS（代表拓扑） | 最终候选真实 443→8443、配置/服务及独立客户端复验；失败页区分“回滚请求未验证”。其他 TLS/Nginx/relay 拓扑和失败回滚不扩大为全通过。 |
| UX08 更新入口 | PARTIAL | 状态/检查/应用路由分离且核心存在；真实受控 manifest 与正向更新仍按 D2-13 保留。 |
| UX10 结果与下一步 | PARTIAL | 安装、端口、备份、用户、调度有结构化结果；历史命令原始输出及部分结果后续动作仍待产品化。 |
| UX11 六语与 Actions | PARTIAL | 849 catalog、56 项离线测试、126 源扫描通过；149 UsageError 仅摘要+原文，高级人类报告未全部 typed/localized，在线翻译未运行。 |
| UX13 独立验收 | PARTIAL | 独立代码/视觉 QA 已执行并推动修复；最终候选 18 屏独立复核与 owner 最新目视签收未关闭。 |
| D2-07 / D2-13 | OPEN / BLOCKED | 保留 Round27 结论，不因调度器安装/移除或 CI 成功而关闭。 |
| D2-14 证书 handoff | PASS（Round26 范围） | 仅适用于 Round26 的同根 Bash-owned→Go HTTP-01 证据，不在本轮重签或扩大。 |
| 34 OPS / 已批准差异 | 历史状态保留 | 本轮未重签 32 DUAL + OPS-14/27 两项 APPROVED_DIFF，也未降低门禁。 |
| 整体 Goal | **NO_GO / OPEN** | 阶段交付已推送授权分支；未合并 main、tag、Release 或操作生产 VPS，`RELEASE_AUTHORIZED=NO`。 |

以下为 Round27 及更早历史账本，保留原判定，不与上表的当前候选 PASS 数相加。

---

# 历史状态（2026-12-09，Round27）

Round26 已在一次性 Ubuntu Docker/Xray/Nginx/Pebble 环境完成 Bash `acme.sh` 账户到 Go 的同根 writer handoff，并经 Go 执行真实 HTTP-01 续期及客户端/TLS复验；D2-14 从 PARTIAL 更新为 PASS。Round26 报告的一处二进制 SHA 录入错误已在 Round27 对照原始运行日志更正，索引与 SHA256SUMS 已重新计算。Round27 又修复 Go CLI catalog 对新增证书 writer inventory 输出的漏归类，当前提交的 CI 已通过。字体要求保持为所有语言使用宿主终端默认字体和系统已有 fallback；产品不指定、捆绑或要求安装语言字体。详情见 [Round26证书 handoff](evidence/business/cert-writer-handoff-round26-20261209/report-round26-20261209.md)、[Round27最终复核](report-round27-final-reconciliation-20261209.md)与[Round27证据索引](evidence-index-round27-final-reconciliation.json)（校验清单：`SHA256SUMS-round27-final-reconciliation`）。

产品候选二进制 SHA-256：`ff6db2da464f17b906f998176e147d68f9086bd85c6315ca1aadd7c0349f8665`；产品修复提交 `f6194f21c150570fd2022329ed50fed4d3b277f9`。开发分支 `work/go-hardening-parity-20261119` 起始 HEAD 为 `6c1654c3b961d4239f0fb9e96114ddba015d6f0b`。此前代码/探针 HEAD `7aae962528215f4246ede0535489d7420345467a` 与报告 HEAD `9436f83cfe4b34e47edfcb2c5f913e3ff5415152` 的7个 workflow 均全部成功；后续状态见[Round24视觉与环境报告](report-round24-visual-20261209.md)。

| 项 | 当前判定 | 说明 |
|---|---|---|
| Round22 独立视觉复核 | PASS | 当前候选主矩阵 66/0，补拍窄屏中文、relay 与端口变更 partial-result 后，独立 QA 对18个 contract ID 判定18 PASS / 0 PARTIAL。TLS-mode 实际原因是缺少 client probe verdict，不冒称参考例中的 timeout。 |
| D2-14 证书/Bridge | PASS（Round26） | 同一 Bash-owned root 真实账户导入、writer handoff、Go HTTP-01 续期、serial/fingerprint 变化、TLS 与 Xray/Nginx 客户端请求均见 Round26 证据；hostile non-cooperating root 的路径 unlink 竞态不作绝对保证。 |
| D2-07 定时更新 handoff | BLOCKED / OPEN | 主契约 §70 禁止未经用户授权自动更新，本轮未授权改变默认；scheduler 尚未接管 Xray/Nginx 签名组件更新，opt-in、频率/重试语义、失败告警与可回滚 cron handoff 均未实现和实测。 |
| D2-13 正向组件更新 | PARTIAL / BLOCKED | 有签名更新通道、拒绝降级和同版本复装证据；缺少高于夹具且可信签名的上游组件制品，以及 Bash/Go 同任务 apply 的正向更新对照与真实客户端复验。 |
| Ubuntu `.223` 根盘 | 已清理重复旧检出 | 只移除2.1 GB可重建、证据重复的旧 baseline；从95%降至93%，约7.0 GB可用。其他任务/活动容器数据保留。 |
| 完整 Goal | NO_GO / OPEN | D2-07、D2-13 仍未关闭；在线翻译密钥/受保护 Actions 上下文、原生 bidi、Windows/PuTTY 与移动端 SSH 受外部环境限制。18 屏矩阵及 D2-14 的 PASS 不代表整体 Goal 通过。 |

Round22 的证书运行与 Round23 的推送/CI 对账详见[Round23交付报告](report-round23-delivery-20261209.md)；最新候选视觉补拍、独立复核与 Ubuntu 清理见[Round24报告](report-round24-visual-20261209.md)。D2-14 证书 writer handoff 已由 Round26 关闭；D2-07 组件调度 handoff 仍未关闭。

## 2026-12-07 D2 clean-sequence update

## 2026-12-07 第十九轮增量（当前最新）

D2-14 新增 Go-owned 隔离 root 的 Pebble HTTP-01 签发与菜单孤儿证书实际删除，服务和客户端仍正常；这不证明 Bash-owned 同根 renewal writer handoff，故仍 **PARTIAL**。D2-07 增加内部 held-lock 复用接口及目标包测试，但未接入 scheduler/cron；完整 `go test ./...` 因 `.223` 磁盘满未完成，仍 **BLOCKED / OPEN**。见[第十九轮报告](report-round19-20261207.md)、[第十九轮账本](acceptance-ledger-round19-20261207.md)、[第十九轮证据索引](evidence-index-round19-20261207.json)。D2-13 与外部平台/密钥、终端能力项仍未关闭；完整 Goal **NO_GO / OPEN**。

## 2026-12-07 第十八轮增量（历史记录）

D2-14 在同一真实 Bash-owned root 上补齐 Go Bridge activation、普通证书状态页与 cleanup dry-run；迁移前后 TLS 和 Xray-over-WebSocket 客户端均通过，证书与 cron 哈希不变。清理计划 remove 0 / keep 4，未证明实际孤儿证书删除或 renewal handoff，因此仍 **PARTIAL**。报告、账本及证据索引见[第十八轮报告](report-round18-20261207.md)、[第十八轮账本](acceptance-ledger-round18-20261207.md)、[evidence index](evidence-index-round18-20261207.json)。D2-07、D2-13 及外部平台/密钥项仍未完成；完整 Goal **NO_GO / OPEN**。

## 2026-12-07 第十七轮裁定（历史记录）

D2-08 备份恢复对照已依据冻结 Bash v3.3.6 的真实活跃服务恢复失败、迁移后 Go 菜单完成六文件事务恢复并通过 Reality 客户端，以及当前分支 Bash 修复的独立实测，复核为**比较项 PASS**。两级证据 SHA256SUMS 均已复核。该状态仍有效；Round17 时 D2-14 缺少的同根状态/cleanup preview 证据已由 Round18 补入。裁定细节见[第十七轮报告](report-round17-20261207.md)和[第十七轮完整账本](acceptance-ledger-round17-20261207.md)。完整 Goal 仍 **NO_GO / OPEN**。

## 2026-12-07 第十六轮增量（历史记录）

Go Xray/Nginx 手动组件更新新增独立 URL 通道和 fail-closed Ed25519 manifest 验证。Go 1.27.4 build hash `c3ee3259da81a4a309e6d7ac7ecf709c91db3e286e42e7d882acdbc534820aaf`；组件/签名/CLI 关键包 race tests、vet、646 条目六语校验均通过；真实 F13 **60/0**；真实 Xray 26.11.9 sandbox 更新健康检查和篡改 manifest 零写入拒绝通过。详见[第十六轮报告](report-round16-20261207.md)、[第十六轮完整账本](acceptance-ledger-round16-20261207.md)、[签名组件通道证据](evidence/business/go-component-signed-channel-20261207/README.md)。 产品与证据 commit `1d77766e00ef5a97c2c5acae1e19b4f7c929a7e9` 的 push Privacy Guard run `47795182793` 已成功；没有声称其他 workflow 通过。

这不接管 Xray/Nginx 或证书 Bash cron，不证明线上组件签名发布链、正向上游升级、Bash-owned 同根 handoff，也不解除端口 Guard。D2-07 仍 BLOCKED；D2-08/13/14 仍 PARTIAL；在线翻译凭据、原生 bidi 与 Windows/手机终端覆盖仍 OPEN/BLOCKED。完整 Goal **NO_GO / OPEN**。

负责人已明确回复“接受当前界面”，对 d036074b 实际终端 UI 的视觉签收现已关闭；18 屏独立审查仍为 17 PASS / 1 PARTIAL（原生 bidi 布局）。

`.223` 一次性 Docker/Xray 环境中的 clean-sequence 对照已补实 Go 迁移、Go 用户增删、Go 备份验证恢复、Go 服务/日志与更新检查；Bash 用户增删、端口往返、备份恢复也有对应实测。本轮又对冻结 Bash 菜单与当前 Go Phase G 补跑真实 HTTP-01 证书续期、CA 失败保留、Xray/TLS 客户端数据面；证书同任务对照由 OPEN 更新为 PARTIAL。Go 端口核心因旧 Bash `install_config.json` 所有权 Guard 拒写，试图仅推导端口开启菜单的代码已撤回。迁移后 Go 普通证书菜单/清理对照、Bash/Go update apply 仍未闭合。

第十二轮共享锁曾在 F13 首次 CI 暴露拒绝路径写入；第十三轮已修正加锁时序和报告字段，最终 F13 58/0、目标 race/vet 通过，并在 `.223` 真实 Docker/systemd/Xray/Reality 容器重跑 Phase E/F 24/0。D2-07 的 Bash-owned 端口变更和完整 Bash cron handoff 仍未关闭。当前分支 Bash 活跃服务备份恢复的定向补测已经通过；固定历史 Bash 对照仍 PARTIAL，见第十四轮报告。

历史报告和验收账本见第十四轮、第十五轮链接。最新的本轮增量请以上方第十六轮报告、账本和 signed-channel 证据为准。整体 **NO_GO / OPEN**，不合并、不发布、不触碰生产 VPS。

# 本轮验收账本（更新至 2026-12-07，第十六轮补充）

> 当前状态以本文顶部第十六轮增量、[第十六轮报告](report-round16-20261207.md)和[第十六轮完整账本](acceptance-ledger-round16-20261207.md)为准；下方旧表保留历史快照。

## 2026-12-07 当前状态

| 项 | 当前判定 | 证据与范围 |
|---|---|---|
| 当前候选 | `d036074b1c8bb1cbc500ef106c32b3848cf7a140` | `idleleo` SHA-256 `d0aa6bfd86c76c155644b7c43e6dffe7891abc78325c02e3c7a57b5d80ad58a7`；配套 `idleleo-recover` SHA-256 `f3f2480ace8e936f6c7a8f378a50e469efdbf89c55152e5177df066995843449`。 |
| 18 屏视觉审查 | 17 PASS / 1 PARTIAL | 独立 QA 在 18 个 contract ID 上逐项对照；`home-relay` 为有影响分析的 c074 证据复用，其余最新画面来自 d036 实际 PTY。RTL 真终端仍 PARTIAL。详见 [d036074 视觉复核](visual-review-d036074-20261207.md)。 |
| 负责人视觉签收 | PASS | 负责人于 2026-12-07 明确回复“接受当前界面”。该签收只覆盖当前候选视觉，不替代功能、任务对照或外部终端验收。 |
| Bash/Go 同任务对照（GOAL §D2） | OPEN / PARTIAL | 本轮实际对照 Bash v3.3.6 与 Go d036 的添加用户、Bash 删除用户、Go 预迁移备份及迁移准备/漂移拒绝；Go 删除用户受测试顺序引发的摘要漂移阻止。端口、服务/日志、更新、备份恢复仍缺 Bash 与 Go 成对任务证据。完整记录见 [Bash/Go 对照证据](evidence/business/bash-go-task-comparison-20261207/README.md)。 |
| 迁移验证 | FAIL_CLOSED，未激活 | 恢复入口缺失先被拒绝；补齐哈希匹配配套件后成功准备。准备后配置被另一入口改动，验证拒绝激活；恢复也拒绝删除准备后变更的管理器元数据。该交错操作是本次一次性容器的测试状态，不冒充产品迁移通过。Xray 最终仍 active、配置校验退出码 0。 |
| 整体 Goal | OPEN / NO_GO | 18 屏签收已完成，但 §D2 对照、迁移干净顺序复验、Actions 在线翻译、原生 RTL/Windows/移动端覆盖等仍未全部完成。 |

2026-12-07 的菜单任务逐条输入、PTTY 转录、客户端指标及边界状态见上述对照包。新旧账本不合并 PASS 计数；本轮没有修改产品代码或验收门槛。

状态含义：PASS=有本轮候选的直接证据；PARTIAL=局部通过但范围不足；OPEN=未完成；FAIL=本轮有效验收失败。未将子任务局部通过合并成整体通过。

| 契约项 | 状态 | 当前证据 / 未完成项 |
|---|---|---|
| 开始前确认仓库、分支、远程和状态 | PASS | 分支 `work/go-hardening-parity-20261119`；本地起始 HEAD 与 fetch 后 `origin` 均为 `d2151fa4…`；`git status -sb` 保留已有修改/未跟踪文件。 |
| Go 唯一业务核心、复用事务与回滚 | PASS | 菜单备份结果通过现有 `backup create --json`；事务及服务操作使用现有 CLI/core；Docker 故障注入验证配置精确回滚和客户端恢复。 |
| 首页/终端分层视觉 | PARTIAL | 中性局部状态卡、短导航、独立快捷/输入行、标题去重；QA 指出状态摘要内部编组、菜单编号/输入层级仍弱于参考图。 |
| 用户列表与对象选择/凭据安全 | PARTIAL | 本轮真实 PTY 显示对象列表、用户数和隐藏凭据提示；不显示 UUID/分享链接；仍缺参考图式卡片与可信启用/暂停状态展示。 |
| 添加/删除用户操作、安全预览和结果反馈 | PARTIAL | 本轮实际客户端 UUID 变更、跨 inbound 隔离、旧凭据拒绝、其他用户保持工作、故障回滚均通过；18 屏中添加确认、删除预览、成功/失败/取消状态没有全部逐屏独立验收。 |
| 备份确认默认取消及结构化成功结果 | PASS | 确认页真实 PTY；Go 测试验证默认取消不写文件；真实 PTY 成功页包含状态、文件数/字节、归档路径、SHA-256 与唯一返回；Docker 真实备份验证/恢复后配置字节和客户端通过。 |
| 对外端口预览/取消/应用/错误结果 | PARTIAL | Docker 验证取消无写入、Nginx 监听新端口、后端端口不变、旧端口关闭、故障后状态和客户端；菜单失败页退出码/重复返回已修复。18 屏中完整预览/错误分支及诊断/重试操作尚未完整验收。 |
| 健康/错误/取消/部分成功等结果语义 | PARTIAL | 真实回滚结果显示 `ROLLED_BACK`；取消、成功和失败页有部分真实捕获；`result-partial` 等契约页无足够证据。 |
| `screens.json` 18 屏逐屏映射 | OPEN | `menu-coverage.json` 列出全部 18 个 ID 和当前逐屏证据；7 个 PTY 场景矩阵不能替代全 18 屏真实运行验收。 |
| 六语产品覆盖 | PARTIAL | Catalog 355 条六语校验通过，Python i18n 单测 44 项通过；当前 7 个界面场景 × 六语 × 六尺寸；用户消息扫描器仍报告 411 GAP，未批量忽略。 |
| Actions 自动翻译体系复用 | PARTIAL | 仍使用仓库现有 `i18n/tools/translate_go.py`、catalog manifest 与现有 workflow；本轮本地校验通过，但未以本次改动触发并证明完整 GitHub Actions 翻译发布流程。 |
| Guard/服务安全、回滚及隐私 | PARTIAL | 修复 `MainPID` 被输出脱敏器误删造成的误判；systemd restart 健康门禁有真实 Docker 回归；测试证据中的临时 UUID/测试邮箱已在入库前脱敏。完整安全/隐私门禁集未在本轮全部重跑。 |
| Go build / full tests / vet / race | PASS | 最新代码 Docker Go 1.27.4：`go test ./... -count=1`、`go vet ./...`、关键包 `go test -race` 均成功，详见 evidence logs。 |
| 真实 Docker、Xray、Nginx、客户端数据面 | PASS | 最新候选 86/0；Xray 26.11.9、systemd、Nginx、Reality/SOCKS 数据面真实验证；细节见业务日志和 summary。 |
| 真实 PTY/尺寸矩阵 | PARTIAL | 261 捕获；六语×40/80/120×24/40 的 7 场景矩阵共生成 252 份。旧采集器的 UUID 预览 36 份未到确认页。首页候选已修正并补测 36/36，18 屏逐屏及物理终端验证仍开放。 |
| RTL 与物理终端字体/顺序 | OPEN | 没有物理终端或可证明 shaping/双向顺序的真实终端证据；不能用渲染图代替。 |
| 产品负责人视觉签收 | OPEN | 本轮只有独立 QA 只读结论 NO_GO；无产品负责人签收。 |
| 独立 QA | PASS（独立审查已执行） | 对最新 SHA `01a7553e…` 复审；确认三项局部修复，整体建议 NO_GO，见 `visual-review.md` / `agent-handoffs.md`。 |
| 公开发布/生产环境操作边界 | PASS | 本轮没有合并主线、tag、正式发布或操作生产 VPS。 |
| 当前开发分支提交/推送 | PASS | 远程开发分支已收到 `461ffdd2`，包含 `7486f7c9` 菜单改动与 `ff3851f4` 终端兼容修复。该提交的 CI 验收仍在运行。 |

## 无效尝试记录

候选 `6e7ae1c8…` 的临时诊断运行发现备份流程绕过默认取消确认，后续输入因此错位；该候选和不完整的 249 PTY 目录不被计为通过。修复确认门禁、加上默认拒绝零写入测试后，以 `01a7553e…` 重跑全量 Go 检查和 Docker closeout，结果 86/0、261 captures。记录见 `evidence/invalidated-backup-confirmation-attempt-20261202.md`。

首次安装接口复核：代理节点直接调用需要受信 Xray 文件及完整配置输入的 Go 部署入口，当前菜单未实现受信制品选择。中转已有独立 Go 部署入口，接受上游 host:port 和监听端口，仍缺菜单输入、默认取消预览及运行验证。两者均不能以首次使用页可见作为安装通过。


## 第十五轮增量（2026-12-07）

Go-owned Xray-only 一次性 Docker/systemd/Xray/Pebble 实际证书流程 **52 PASS / 0 FAIL**：HTTP-01 签发与续期、菜单状态页、默认 No 零写入、确认后只清理孤儿 pair、活动 pair 和真实 Reality 客户端均保持正常。修复证书扫描器把不存在且无受管 Nginx 的可选 Nginx 配置树误判为不完整；managed Nginx 存在但配置缺失仍 fail-closed。目标 Go 回归 6/0。该补测不等价于 Bash-owned root handoff 后 Go 菜单同根验收；D2-14 仍 PARTIAL，完整 Goal NO_GO。详见[第十五轮报告](report-round15-20261207.md)、[验收账本](acceptance-ledger-round15-20261207.md)及[证据包](evidence/business/go-cert-menu-cleanup-fix-20261207/README.md)。
