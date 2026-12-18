# UX01–UX13 执行账本

主契约：2026-11-29 `GOAL.md`、`design/SCREEN_SPEC.md`、`design/screens.json`。状态只记本轮有证据的结论，不继承参考图中的示例数据。

| ID | 范围 | 本轮状态 | 证据 / 未完成项 |
|---|---|---|---|
| UX01 | 首页与层级 | 部分通过 | 36 份真实首页 PTY；局部卡片和紧凑摘要已改善。最新 QA 确认120列 divider 已限制为80显示列；整体状态块/底栏与设计参考仍有差距，未完成视觉签收。 |
| UX02 | 页面、返回与结果留存 | 部分通过 | 用户增删现在保留 `COMMITTED`/失败状态与目标，并等待显式 `0` 返回。最新候选另有 GeoData 状态→Components→维护→首页真实按键 PTY 返回链；仍缺其他任务完整结果/下一步与路由状态。 |
| UX03 | 安装/旧版/故障/relay 情境 | 未通过 | 只验证安装态 Node + Xray active；未安装、legacy、fault、relay、证书临期、事务残留缺新候选真实 PTY 页面/fixture。 |
| UX04 | 常用任务可达性 | 部分通过 | 当前七类主导航保留；真实用户与公有入口端口任务可达。安装、迁移激活、relay、服务动作、UUID 轮换等适用任务仍有缺口或无可安全采用的向导契约。 |
| UX05 | 普通用户输入 | 部分通过 | 新增用户自动 UUID，不再收集 UUID/validator 路径；删除按真实用户选择并显示目标、入站和影响。Email label 仍为自由输入；其他维护/恢复仍可能要求底层参数。 |
| UX06 | 取消、EOF、Ctrl-C 和零写入 | 部分通过 | Go 负例与上下文取消修复有定向测试；危险确认默认取消。尚未在最终候选每一输入步骤逐一做实时 Docker PTY 取消/EOF/Ctrl-C 写入快照矩阵。 |
| UX07 | 公有端口与业务数据面 | 未通过 | 修复 `noChanges + changed[public-port]` 语义；真实预览显示 8443→9443、默认取消且不泄露 URI。尚未跑公网入口、旧端口、新端口、Nginx/Xray、客户端请求和失败回滚全链路。 |
| UX08 | 更新状态/检查/应用 | 部分通过 | 菜单入口改为 `update check`，文案说明不会自动安装。没有受控真实 manifest 的候选/失败/无更新页面矩阵，apply 流程不完备。 |
| UX09 | TTY、非交互与信号 | 部分通过 | ioctl 窗口尺寸识别；`/dev/null`、JSON 无命令、取消/EOF 与 reader 相关 Go 测试。新候选已经有彩色/无色/TERM=dumb/ASCII PTY；pipe/redirect/idle SIGINT 的最终二进制完整运行矩阵仍需单独归档。 |
| UX10 | 结果、错误和敏感数据 | 部分通过 | 用户事务结果明确显示事务状态、目标和显式返回；端口 `COMMITTED` 明确表示未验证客户端连通性且不显示 URI。完整校验细节、可执行下一步、失败/部分/待恢复专页仍未证实。 |
| UX11 | 六语与 Actions | 部分通过 | 198 条 catalog、33 项 Python i18n tests、workflow 安全检查、六语首页 PTY。人类结果/诊断完整消息覆盖和 issue-driven 增量生成的真实受控 Actions 证据未全。 |
| UX12 | 终端布局与降级 | 部分通过 | 6×3×2 首页宽高 PTY、`NO_COLOR`、`TERM=dumb`、ASCII 40 列；仅有 ANSI/光标解析的屏幕重建。RTL shaping、Windows、手机 SSH 未测；色彩使用 ANSI 256 色区域背景。 |
| UX13 | 独立菜单产品验收 | 未通过 | 独立审计对 148f1239 确认导航返回链通过，但总体仍判 NO_GO；PNG 与 PTY 有偏差、只跑 80×24，18 屏多项缺失。即使视觉局部差异关闭，缺少屏幕/任务证据仍不能 GO。 |

## 屏幕 ID 状态

参见 `menu-coverage.json` 的 18 条唯一屏幕契约记录。当前已有真实状态或相近路径的 PTY 证据：`home-healthy`、`home-narrow`、`home-en`、`home-ascii`、`users`（部分）、`add-user`（确认/提交部分）、`remove-preview`（选择/确认部分）、`port-preview`（预览/取消部分）、`maintenance`（菜单页）。未覆盖或未形成指定完整 UI 的 IDs：`home-new`、`home-legacy`、`home-fault`、`home-relay`、`result-ok` 完整页、`result-error`、`result-partial`、`result-cancel` 专页、`language`。

## Bash 比较和旧证据复用

本轮真实 Docker E2E 仅用 Go 产品二进制；此前冻结 Bash v3.3.6 是参考版本，但没有足够的新证据支持逐任务、同环境的人类可用性对照，所以不声称 Go 已证明优于 Bash。本轮复用历史 OPS 安全证据前未重写其分类；Phase 02 重新以真实 Docker/Xray/Nginx/systemd 验证。Phase 04 的已知失败保持打开。


## 最新候选 59d98ee4（2026-11-30）

- [x] 独立复现用户列表重复 `0` 返回提示，添加回归断言，修复并实际 PTY 验证单一 `0 Back` 和输入返回。
- [x] 最终源码 `go test ./...`、`go vet ./...`、`go test -race ./internal/cli`。
- [x] 相同 Go 二进制 SHA 完成真实 Docker Phase02：42 passed / 0 failed（真实 Xray、Nginx HTTPS/2、systemd、Reality 客户端）。
- [x] 37 项首页矩阵 transcript 的 SHA 与 59d 候选匹配；15 张 PTY 重建图与证据索引归档。
- [x] 独立路线 QA 已复核返回修复，并确认缺口仍在。
- [ ] 18 屏产品验收：当前 12 PARTIAL、6 NOT_RUN、0 PASS；保留 NO_GO。
- [ ] 修正并采集 `home-ascii` 40×24；当前只有 80×24。
- [ ] 补足情境首页、完整结果页、菜单任务路由/用户同页操作及六语交互验收。
- [ ] 端口变更应用后的真实客户端数据面与失败回滚证据。
- [ ] TRAE 宝独立正式审查：请求 `XRAY-VISUAL-QA-59D98EE4-20261130` 已接单；须等答复首行/内容匹配该标记，不能把接单状态记作结果。
- [ ] Phase04 fixture/断言契约不一致（复跑 42/1；维持 Go fail-closed 产品语义，不将测试失败伪装为通过）。
- [ ] 完成剩余符合契约的工作、在开发分支提交并推送；不得合并主线/tag/release/VPS。

## 2026-11-30 TRAE 宝反馈后的状态

- 已取得并按完整唯一标记 `XRAY-VISUAL-QA-59D98EE4-20261130` 记录针对 59d 精确二进制的正式 QA 答复；结论 NO_GO。
- 已重跑精确二进制 Docker Phase02，42 passed / 0 failed；同一 hold 容器捕获 ASCII en 40×24 PTY，无 ANSI 控制序列。
- 已修正 18 屏账本对成功结果页的过度乐观分类，并标明矩阵中 36 条记录缺少容器内 hash 绑定；当前覆盖 11 PARTIAL / 7 NOT_RUN / 0 FULL。
- 未完成：四类状态首页、结构化成功/错误/部分结果页、同屏用户操作栏、完整端口/数据面成功与回滚、六语交互和持久切换证明、Phase04 fixture/断言预期冲突（42/1，待处理）、最终提交后二进制重建及完整产物绑定。总体验收 **NO_GO**。

## 2026-11-30 终端收口轮（候选 52b8badd）

- [x] 未安装首页增加 I/R/M/D 主行动（I/R 明确阻断并指向受控 CLI），保留 1–7 导航；真实 PTY 见 `evidence/pty/candidate-20261130-52b8badd/`。
- [x] 中转首页显示角色/端口/不适用说明，分类 2 标（不适用）并拒绝进入。
- [x] 服务异常建议：已知 Xray failed/inactive 才显示建议 + D；单测覆盖，未采故障服务 PTY。
- [x] 用户页同屏对象列表 + A/S/R 任务栏、单一 0 返回、编号选择与 S 显式连接信息；U 仍未实现。
- [x] 结果页区分“已提交”与“客户端未验证”，取消页说明“未执行变更”；未用新二进制重采结果 PTY。
- [x] 语言页六语本族名 + 单一 ✓ 当前；持久化重启切换未验证。
- [x] 新增 25 条六语词条（catalog 252），manifest 同步。
- [x] go vet / go test ./... / go test -race ./internal/cli / Python i18n 40 项全部通过；候选 SHA `52b8badd…`；日志 `evidence/business/terminal-final-20261130/`。
- [ ] 18 屏：13 PARTIAL / 5 NOT_RUN / 0 FULL；仍 NO_GO。
- [ ] 待办：home-legacy 旧版 fixture、home-fault 真实故障 PTY、result-ok/error/partial 端到端、用户 U、语言持久化与六语矩阵、端口应用后数据面/回滚、Phase04 fixture 预期冲突、最终提交后重建与 CI 绑定。

## 2026-11-30 整合轮（候选 47a39782）

- [x] 旧版首页：无 metadata 且 legacy 审计可读时进入只读发现页（M/B/D），不自动接管；真实 Bash 3.3.6 PTY 已采。
- [x] 用户 U：A/S/U/R 任务栏，U 复用新 UUID 默认值、预览与默认取消；0 取消零写入；真实 PTY 已采（UUID 脱敏）。
- [x] `ChangeUserUUIDWithService`：交互菜单经受信 systemd 适配器重载，不信任调用方命令路径。
- [x] 公有端口直连拓扑同时修改 inbound 端口，避免 metadata 与监听不一致；Nginx 拓扑保持分离。
- [x] go.mod 直接依赖 x/sys；Phase04 runner 预期调整。
- [x] 整合态 build/vet/go test/Python i18n 全通过；候选 SHA `47a39782…`。
- [x] 18 屏：14 PARTIAL / 4 NOT_RUN / 0 FULL。
- [ ] 待办：home-fault 真实故障 PTY、result-ok/error/partial 端到端、多入站与真实 S/R 数据面、端口变更后客户端数据面与回滚、语言持久化与六语矩阵、Phase04 独立业务复跑、最终提交后重建与 CI 绑定。整体仍 NO_GO。

## 2026-11-30 云端验证缺陷修复（候选 9dbb1040）

- [x] ASCII `Wrap` 分支沿用 `ASCIIText`，首页状态卡不再出现 `○`；ASCII 首页/维护页/语言页（en）无非 ASCII 残留。
- [x] 动作徽标预留 2 列，超宽时折行标签；fr 首页 40 列不再 41。
- [x] 快捷键页脚先扣 4 列卡片 padding；zh 首页 40 列不再 41。
- [x] ru 维护页长标签 40 列折行；该页逐行 ≤40。
- [x] 六语 40 列首页 + en/zh 80 + ru 120 逐行量宽全部 ≤ 上限；en 80 字节与上一轮一致。
- [x] 新增回归测试；build/vet/`go test ./...` 全通过。
- [ ] 仍按上文待办保留；18 屏与整体 NO_GO 不变。

## 2026-11-30 Docker 真实屏幕覆盖轮（候选 b23410e0）

- [x] 真实容器（ubuntu:24.04 + systemd + Xray 26.11.9 + nginx 1.24.0）内运行候选；三轮启动均校验容器内 `/bin/idleleo` SHA 与主机一致。
- [x] 修复 `backup create/restore` 在容器真实 root 上漏传 `--container`（exit 2）的缺陷；修复后可生成真实归档。
- [x] round1 37/0：六语 40/80 已安装首页、真实 failed 服务首页、端口应用/旧端口拒绝/失败回滚的 Reality 数据面、用户增删数据面、ko 持久化。
- [x] round2 60/0：未安装/legacy/relay（真实 nginx）首页 zh+en；维护全部结果页（真实签名更新检查/应用/取消/up-to-date、GeoData、真实备份创建、恢复预览取消、repair、bridge、卸载取消/卸载/重装、证书、doctor、服务/日志/统计/rill）；菜单用户 A/S/U/R 与真实数据面；端口应用与失败回滚。
- [x] round3 8/0：failed 首页 zh/en、语言页 en/zh、ASCII 40×24 无 ANSI/非 ASCII。
- [x] round4 7/0：relay 元数据 + 真实 nginx active，zh/en 显示运行中与不适用。
- [x] 68 段真实 PTY 会话 + 112 项检查通过；manifest 记录驱动与日志哈希，URI/UUID 已脱敏。
- [x] gofmt 干净；`go vet ./...`、`go test -count=1 ./...` 在 golang:1.27.4-bookworm 内通过。
- [x] 18 屏更新为 18 PARTIAL / 0 NOT_RUN / 0 FULL；仍 NO_GO。
- [ ] 保留：relay 未跑转发；legacy 为文件 fixture；仅 arm64；RTL/Windows/手机 SSH/独立 VM/公网 ACME 未测；独立视觉签收与 Phase04 fixture 冲突未关闭。

## 2026-11-30 数据面与冲突收口轮（候选 b23410e0）

- [x] Relay 真实 TCP 转发：双容器（真实 Reality 后端 8443 + 产品 managed nginx relay 9443），真实 Reality 客户端经 relay 取回 example.com；后端 6/0，成功 12/0。
- [x] Relay 失败数据面：后端 Xray 停止但容器/DNS 在时真实客户端失败、浅层 doctor/首页仍 healthy、deep client-probe 报 relay-probe fail（5/0）；后端容器停止时 nginx -t/服务/客户端均失败（5/0）。
- [x] Legacy 改为活体 Bash 安装：仓库真实 `install.sh` M1 Reality 安装，再由 Go bridge audit→prepare→validate→activate，迁移后服务 active 且真实客户端通过（23/0）。
- [x] Phase04 冲突关闭：用精确候选 b23410e0 重跑当前 runner 为 44/0；确认旧 42/1 是旧 runner 期望 `degraded` 与产品 fail-closed `failed+certDomain` 契约冲突，更正 runner 期望一侧，未放宽断言、未改产品行为。
- [x] 账本与 manifest 更新：76 段 PTY、163 项终端检查（112+28+23）、Phase04 44/0；relay/legacy 的 PARTIAL 原因改写为“已补数据面，仍缺独立视觉签收/设备矩阵”。
- [ ] NOT EVALUATED（不冒充通过）：amd64、RTL/字体、Windows/PuTTY、手机 SSH、独立 VM/生产 VPS、公网 ACME、物理截图；复测步骤见 `menu-coverage.json` 的 `notEvaluated`。

## 2026-12-01 TRAE 后续复核与 closeout 03（候选 8d698d48）

- [x] 对 TRAE 最新菜单提交及遗留 closeout 02 失败项做独立复核；保留原始失败，不把 runner 断言直接判作产品缺陷。
- [x] 修复 Reality 公网端口提交前缺少新端口客户端验证的问题；失败时沿现有事务回滚，并从旧链接取旧端口验证回滚。新增 deploy 回归测试通过。
- [x] Docker：用户 UUID 新旧客户端、多 inbound、stale/same-name 拒绝、取消零写入、GeoData 实际刷新、备份 create/verify/restore、Nginx-front public-port 成功/失败/取消、故障注入服务恢复与客户端验证。
- [x] 按精确文件名纠正 users 矩阵计数；7 个屏幕均为六语 × 40/80/120 列 × 24/40 行 36/36 PTY 还原。
- [x] 全 Go build/vet/test、deploy/cli/i18n race、i18n 40 项 Python 与 321 catalog check 通过；日志绑定候选 SHA `8d698d48…`。
- [x] Backup restore 后恢复凭证经真实 Reality/SOCKS 对固定公网 IP 的 HTTP 数据面通过；配置字节、后加用户移除、服务 active 和 Xray config test 均已复核。
- [ ] example.com/容器 fake-DNS 请求仍被 fake-IP finalrule 阻断；域名解析/DoH 路径未通过，不放宽 Guard/finalrule。失败与通过日志均保留。
- [ ] UX01–13 仍未获独立 QA/产品负责人视觉签收；当前三张 PTY 还原截图显示分区已建立但状态块边界、结果层级和垂直留白仍弱于参考图。
- [ ] `result-partial`、恢复必需页、所有输入步骤 EOF/Ctrl-C/取消矩阵未关闭；add-user 邮箱必填体验需产品审定。
- [ ] amd64、RTL shaping、Windows/PuTTY、手机 SSH、独立 VM/生产 VPS、公网 ACME 与物理截图仍未实测。


## 2026-12-01 终端收口 02（本地未推送，二进制 91ca221d）

- [x] 首页数据层补齐证书/事务/relay 事实，并区分未知/未检测/不适用；relay 转发未验证。
- [x] 首页 40/80 分层渲染，证书临期/缺失与事务残留各给一条建议和入口。
- [x] 菜单补安全策略、防火墙应用/回滚、TCP 预览/应用/回滚、Fail2ban 安装、证书续期检查/签发、服务启动/停止/重启、日志跟随、GeoData 刷新、备份验证入口。
- [x] 46 条六语词条 + manifest；gofmt/build/vet/全量 test/race 通过。
- [x] 9 段真实 PTY transcript + PNG（首页分层、证书 due、relay 未验证、legacy、未安装、ASCII）。
- [ ] U 真实凭据变更、端口前置拓扑预览/应用/回滚、GeoData 真实刷新、真实备份验证/恢复、六语全矩阵、独立视觉签收。
- [ ] 18 屏未重评，仍 PARTIAL/NO_GO。

- [x] 本轮修复与证据提交 `9e9dc50a` 已推送当前开发分支；未合并主线、未打 tag、未发布、未操作生产 VPS。
- [ ] 总体仍 NO_GO：域名 fake-DNS/DoH 失败路径、视觉产品差距与剩余运行矩阵按报告继续关闭。


## 2026-12-01 局部状态配色轮（候选 c2796d97）

- [x] 成功/警告/失败与中性状态使用不同局部背景，快捷栏/输入栏保持独立；无全屏背景。
- [x] gofmt/build/vet/全量 Go test、CLI/i18n race、三项定向 renderer regressions 通过；真实 systemd/Xray 容器重新捕获首页/用户页 PTY。
- [x] 备份恢复后候选客户端经 Reality/SOCKS 请求固定公网 IP 返回 HTTP；真实配置字节一致、对象移除、服务状态/配置检查通过。
- [x] 独立 QA follow-up 确认状态区对比改善、无文字/状态回归；仍 NO_GO。
- [ ] 首页/用户菜单的面板层级、结果卡与下一步、18 屏契约、所有输入阶段 EOF/Ctrl-C 矩阵、owner 视觉签收及未测平台仍未完成。

- [x] 候选 c2796d97 的状态卡本地配色改进以 `3159eb19` 推送开发分支；不提升总体门禁。
