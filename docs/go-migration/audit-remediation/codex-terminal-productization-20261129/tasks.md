# UX01–UX13 执行账本

主契约：2026-11-29 `GOAL.md`、`design/SCREEN_SPEC.md`、`design/screens.json`。状态只记本轮有证据的结论，不继承参考图中的示例数据。

| ID | 范围 | 本轮状态 | 证据 / 未完成项 |
|---|---|---|---|
| UX01 | 首页与层级 | 部分通过 | 36 份真实首页 PTY；局部卡片和紧凑摘要已改善。最新 QA 确认120列 divider 已限制为80显示列；整体状态块/底栏与设计参考仍有差距，未完成视觉签收。 |
| UX02 | 页面、返回与结果留存 | 部分通过 | 用户增删现在保留 `COMMITTED`/失败状态与目标，并等待显式 `0` 返回；真实 PTY 证据为 `user-add-confirm-en-80x24.pty.log` 和 `user-remove-confirm-en-80x24.pty.log`。其他任务仍为追加式输出，缺完整结果/下一步与路由状态。 |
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
| UX13 | 独立菜单产品验收 | 未通过 | Independent QA 整体仍判 NO_GO；最新 divider 单点复核通过，其他视觉和屏幕缺口仍开放。即使视觉局部差异关闭，缺少屏幕/任务证据仍不能 GO。 |

## 屏幕 ID 状态

参见 `menu-coverage.json` 的 18 条唯一屏幕契约记录。当前已有真实状态或相近路径的 PTY 证据：`home-healthy`、`home-narrow`、`home-en`、`home-ascii`、`users`（部分）、`add-user`（确认/提交部分）、`remove-preview`（选择/确认部分）、`port-preview`（预览/取消部分）、`maintenance`（菜单页）。未覆盖或未形成指定完整 UI 的 IDs：`home-new`、`home-legacy`、`home-fault`、`home-relay`、`result-ok` 完整页、`result-error`、`result-partial`、`result-cancel` 专页、`language`。

## Bash 比较和旧证据复用

本轮真实 Docker E2E 仅用 Go 产品二进制；此前冻结 Bash v3.3.6 是参考版本，但没有足够的新证据支持逐任务、同环境的人类可用性对照，所以不声称 Go 已证明优于 Bash。本轮复用历史 OPS 安全证据前未重写其分类；Phase 02 重新以真实 Docker/Xray/Nginx/systemd 验证。Phase 04 的已知失败保持打开。
