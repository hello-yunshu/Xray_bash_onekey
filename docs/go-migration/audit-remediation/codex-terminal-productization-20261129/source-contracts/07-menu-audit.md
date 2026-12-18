# Xray Go 第七轮独立审计：菜单、国际化与产品交互

基线：`05293fdf27f861117dc5a31e15826954664386ee`；冻结产品 `74765d7a35841bfaebd8ad95e61960bb95640aaa`；分支 `work/go-hardening-parity-20261119`。依据本地实际读取的 `Codex_Xray_Goal_六语国际化与现代终端菜单_20261128.md`，重点 A1/A2/B1/B2/C/D2 及最终 DoD。与上轮相隔 79 commits，候选至 HEAD 6 commits，compare 返回 149 文件无 internal/cmd/install.sh/go.mod 产品修改。

## 结论

NO_GO / RELEASE_AUTHORIZED=NO。正式 OPS 32 DUAL + 2 APPROVED_DIFF（14/27），0 FAIL/BLOCKED/NOT_RUN，远端最新 8 workflow success；该结论仅表示 OPS 账本闭合。原任务书的菜单视觉、交互可达性、实际人类输出六语完整性、终端边界和实际业务结果未达标。保留既有安全核心和经授权差异，不将已批准差异重新打开。本轮不修改仓库。

## 证据与边界

GitHub 源码：`internal/cli/menu.go`（1004 行）、`cli.go`、`cmd/idleleo/main.go`、`internal/app/app.go`、`internal/cli/update.go`、`xray.go`、`stats.go`、`xraylogs.go`、`menu_test.go`、`internal/i18n/catalog.json` / `i18n.go`、`.github/workflows/go-i18n.yml`、`i18n/tools/translate_go.py`。审计报告目录 `docs/go-migration/audit-remediation/codex-i18n-menu-20261128/` 下 report.md、coverage.md、evidence-index.json。直接读取真实 PTY 原始证据：E080 `evidence/menu-share-pty-20261129/zh.txt`，E068 `evidence/menu-uninstall-pty-20261129/zh-cancel.txt`，E059 `evidence/menu-language-and-certs-width-pty-matrix.json`。这些为开发端不同阶段真实转录，不是本轮独立完整二进制截图；最终源码与其结构一致，某些菜单项已新增。独立运行隔离 Go 源码片段探针（probe.go/probe.log）：字符设备判定、空白压平、可选 UUID 取消分支、信号阻塞；不是完整 idleleo 测试。当前 DNS 阻止 GitHub clone；Docker/Xray/Expect 不可用。未实测用户具体终端、真实 RTL shaping、完整 Docker/SSH/业务。未完整读取超大 ledger 的每个记录，使用正式 acceptance OPS 与开发报告，CI API 实查最新八 workflow 成功。

## 主要问题（以 Goal 要求为准）

| ID | 严重度 | 发现 / 源码 | 修复边界 |
|---|---|---|---|
| UX01 | P1 产品验收 | menu.go:553–641 首页标题+两行状态+78横线+七条全粗体描述；普通页面无留白/组/层次，`writeWrapped` 用 strings.Fields 压平对齐与缩进 | 统一极小行式渲染器；信息分组、短标题、状态和可操作建议；宽屏对齐，窄屏单列；不采用全屏 TUI 或常驻进程 |
| UX02 | P1 | menu.go:85–206 每次循环无条件重复整页；结果原样打印后马上刷菜单；? 输出整个 help | 区分页面、结果、详细诊断；明确返回/下一步，现代模式允许可靠的局部/整页按操作重绘，基础模式追加有边界；禁止持续清屏和自动刷新 |
| UX03 | P1 | menu.go:581–615 仅 installed/service/role/transport/泛化 drift/alert；未安装显示七类普通管理，安装仍要求 CLI；旧版识别、异常、relay/证书/事务无情境入口；app.Status 错误返回仍可能 Installed=true，alerts 在错误路径被首页丢弃；relay 无 runtime SHA 时 MatchesMetadata 默认 false，首页可能提示 drift | 结构化状态/适用性，未知不伪造，relay 区别处理；稳定编号+独立建议区；安装/迁移使用已有入口；状态可按需查询且有界 |
| UX04 | P1 | menu.go:30–83 32 个二级 action，仅 7 个系统/配置写入入口（另语言）；缺新安装/迁移激活、公开端口/传输、UUID、Guard set、服务 start/stop/restart、续期、更新检查/应用、watch/follow、GeoData；coverage.md 承认 | 常用任务2–3层直达，复杂高级 CLI 提供真实可复制命令及前置条件，不将帮助代替操作；按任务分类不追求每个 flag |
| UX05 | P1 | menu.go:420–489,709–781 普通用户被要求输入 Xray 校验器路径和 systemd 管理器路径；删除用户手输邮箱，默认 inbound、缺用户可选列表及上下文；非法输入直接返回整页 | 自动识别可信已安装二进制及服务适配器，参数留高级 CLI；选择实际对象、当前值、局部重试、风险摘要、默认取消；绝不绕过权限/事务 |
| UX06 | P1 | menu.go:709–747 可选 UUID 输入0，read 返回 false 后 if 结束但继续收集 validator 与确认，可能提交；独立片段探针到达 dispatch 条件 | Cancel/EOF/invalid 与 empty/default 类型化区分；任一步取消终止整个事务，零写入；全二进制负例 |
| UX07 | P1 | menu.go:420–489 选择任一 Xray inbound index 调 `change set-inbound-port`；app.go:184–210 仅改 Xray config 和服务，不是外部 Nginx/public port 全链路变更。E050/051 只认证后内部 HTTP rc28，不能认定真实业务连接 | 明确对外端口 vs 内部端口；按拓扑使用已有正确公开端口事务；必要时拒绝未知拓扑；真实 TLS/Reality/relay 适用业务连接及分享 URI、旧端口、回滚，不改防护以通过 |
| UX08 | P1 | menuActions 6/1 文案检查更新实际 update status；update.go 区分 release.Status 与 release.Check；选项说明与实际行为不一致 | 状态 vs 检查更新（手动）明确，调用正确已存在的入口，不自动 apply |
| UX09 | P1 | cmd/idleleo/main.go isTTY 仅检查 ModeCharDevice，独立探针 /dev/null=true；signal.NotifyContext + Scanner.Scan 阻塞，片段 PTY SIGINT 后500ms仍阻塞；cli.go:113 cmd为空时仅按 TTY 决策，--json 单独调用也可进入菜单 | 真实 TTY ioctl/已有轻依赖；非交互拒绝；信号与输入可中断，所有阶段 Ctrl-C/EOF 有界、事务完成/恢复状态准确；无 raw mode/残留颜色 |
| UX10 | P1 | menu.go:505 普通 dispatch 只在非零追加退出码，无统一成功/失败/回滚/下一步；share 输出整段 URI/YAML，普通 status/update/stats/logs 英文机器式文本；cert cleanup 仅列删除项+保留数量，不展示保护理由 | 人类结果页从真实 typed report/JSON 构建摘要，细节主动展开；原 CLI/JSON 不变；不可捏造回滚或业务健康；清理理由可查；终端输出控制字符清理 |
| UX11 | P1 | catalog 173键，142 menu.*，全部 owner-accepted；词库覆盖不等于人类输出全覆盖。stats.go 26 fmt / 2 i18n；xraylogs.go 9 /0；update.go 仍英语；i18n.Complete 仅检目录内 keys，T 未知回 key；help 变成命令列表但声称 See each command for full flags，cli.go:121 任意子命令 --help 只打印同一全局 help | 保留接受译文的策略；人类消息覆盖清单与明确机器/第三方 allowlist、按任务上下文帮助，保留原 CLI 契约；安全语义/格式/命令 token 必须仍验证 |
| UX12 | P2 | menu.go:856–1004 自制列宽、strings.Fields、直接 Fprintf footer/prompt、窄屏仍 Unicode ›/─；NO_COLOR/TERM=dumb 仅禁 ANSI，不等于 ASCII/非UTF8；40/80/120宽度测试未涵盖高度、真实 SSH/Windows/RTL | 分开文本样式与宽度，保留缩进和字节，可靠窄屏、终端能力探测，ASCII降级、明确语言回退，真实 PTY+可取得终端截图 |
| UX13 | P1 验收 | E059 18/18 空 root 宽度/词条/rc=0，E080 等以 fixture 和配置验证为主；不是健康实际服务、端口完整L4、真实操作体验。menu_test.go 主要 Contains、宽度、回归断言；缺视觉/任务成功/取消全流程 | 独立菜单产品 gate，当前冻结二进制真实安装/健康/异常/relay/旧版/证书/事务场景；必须实际任务成功、用户可理解、输入与结果；保留现有测试，不用字符串存在代替产品验收 |

## 多语言与 Actions

保留已完成 JSON embed、六语配置、Go fmt 参数、静态校验、现有 provider 复用、离线 PR 校验、可信 manual artifact。173 个 owner-accepted 按用户接受策略不是母语审校；不要求重新取得母语签字。E088 的生成候选曾错误翻译 CLI token、波斯语 skipped，未整体采用是正确行为；E096 生成物与现有目录相同，说明 workflow 可跑但不能单独证明新增/变更词条真实增量维护成功。当前 `go-i18n.yml` 为手动生成 artifact，PR 校验只读；未来接入可审查的增量 PR/当前开发分支落地，绝不自动合并 main；实测一条新增和一条改动的受控生成、token 与格式、原文/上下文哈希、失败不覆盖、第二次无变更。无需新增翻译平台或运行时依赖。

## 下一轮明确目标（不是再重构业务）

先冻结现有 Go 核心。菜单设计以 80x24 和 40x24 实际终端为基础，健康首页首屏显示关键状态+七类短标签+底部快捷键，最多一条高优先级建议；正常状态不堆叠 debug/hash/schema/完整配置、每项冗长解释。详情和高级放二/三级。保持原七类编号，未安装/旧版/故障用明确主要操作与适用性，不错误变更编号；中转不显示不适用 Xray 用户管理。操作任务以对象选择、默认值、局部校验、变更预览、默认取消、结果/下一步为基本流程。普通用户不填写内部可执行文件路径。只读/敏感数据显示按需，默认摘要。可使用标准库及已有依赖；不做完整框架重写、daemon 或全屏刷新。

交付最小验收：1) 真实现代/纯文本首页和结果页，在 40/80/120 列×六语；高度 24/40 等，支持无色/非UTF8降级；2) 未安装、旧版、健康、异常、relay、证书临期、事务残留，关键状态和建议真实；3) 覆盖适用常用路径、逐步取消、EOF、Ctrl-C、错误输入局部重试，无意写入为0；4) 端口/用户/证书/服务/更新/备份/迁移等在真实隔离容器确认业务结果，特别当前端口 E050/051 尚无完整数据路径；5) 六语人类输出覆盖、同 JSON/rc/配置、Actions 安全增量；6) 对比历史固定 Bash 同任务，不把包装 Go 当独立对照；7) 保留 32+2 OPS 分类和已有可信安全证据，受影响项才重跑，重新冻结并核对 CI。用户视觉签收不能由 CI 自行代替。未解决则 NO_GO，不增加发布范围。
