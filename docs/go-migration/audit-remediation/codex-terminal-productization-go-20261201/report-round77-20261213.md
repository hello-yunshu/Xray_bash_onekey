# Round77：网络任务结果页信息架构修正

日期：2026-12-13。初版结果页提交 `15f9149e2`，真实增删后的确认/成功文案修复 `3857edf02`。最终候选 `/tmp/idleleo-r77c` SHA-256 `40dfc56bffee3bec99c90622f26e2ee0a0849753e85a0c579fc1dcd102025e16`。

**结论：网络任务结果页已从“泛化标题 + 长失败句 + 详细信息”改为“任务面包屑 → 结论 → 退出码事实 → 原因 → 下一步 → 返回”。80×24、40×24 和英文真实 PTY 通过；r77c 在 TLS/WS + Nginx 容器完成真实菜单添加/删除并恢复原配置。全仓 Go 门禁与 1,132 条 catalog 通过。整体 Goal 仍 NO_GO / OPEN。**

## 改了什么

对照 `SCREEN_SPEC.md` 的结果页要求和 `screens.json` 的 result-error/result-partial 结构，原网络结果页存在：

- 标题只有“网络与安全结果”，不知道刚执行的是哪个任务；
- 首行“操作失败，退出码 1”把机器细节当作主结论；
- “详细信息：操作无法开始：…”形成失败/详情/前置失败三层语义叠加；
- 没有明确的下一步，只有返回；
- 页面自己的 Footer/Prompt 与 `menuPauseAfterOutput` 可能重复输出返回行和提示符。

本轮只修改 `menuNetworkShowResult` / `menuNetworkTaskError` 的展示与等待方式，不改业务 core、命令参数、JSON、退出码、事务或回滚：

1. 标题保留“网络与安全结果”，面包屑使用 `selected.key` 显示具体任务。
2. 首行使用“× 操作未完成。”，不声称已回滚或已恢复。
3. 退出码降为独立的次级事实行。
4. 原因使用“原因：”标签；预检路径去掉重复的“操作无法开始”外壳，保留底层原因和参数。
5. 按 balance-add / balance-remove / 其他任务显示安全的下一步，不自动重试、不假装诊断已完成。
6. 返回行和提示符只由结果页渲染一次，随后 `menuWaitForUserResultReturn` 等待明确返回。
7. 新增/调整六语词条，最终 catalog 为 **1,132**；新词条均为 unreviewed。
8. 真实增删发现中文/波斯文/韩文删除确认的两个 `%s` 位置语义相反，且成功页仍复用“重试”提示。`3857edf02` 将确认统一改为显式 `%[1]s/%[2]s`，修正语序，并为成功结果提供独立的“核对服务与连接状态”下一步；六语参数绑定和成功页回归通过。

## 验证

- 六语结果页测试检查任务名、失败结论、退出码、格式化原因、下一步、返回和无未解析 key。
- 40 列测试直接调用真实 `menuNetworkShowResult`，注入 40×24 终端尺寸，检查无超宽行、下一步/退出码仍在、返回和提示不重复。
- 预检整链测试确认 `menuNetworkTaskError` 使用同一本地化映射，且不再嵌套前置失败句。
- `go test ./... -count=1`、`go vet ./...`、`go test -race ./internal/cli -count=1`、`translate_go.py --check`（1,132）在 r77c 全部通过。
- 真实 r77b/r77c 在 r49 普通 Reality 节点完成：
  - 中文删除路径 80×24；
  - 中文添加路径 40×24；
  - 英文删除路径 80×24。
- 三场都在 reality-primary 预检阶段拒绝，未进入后端写入；脚本确认下一步、退出码、单个返回行和单个提示符。
- 截图由真实 PTY 字节经 pyte/VT100 重建，不是设计稿。
- r77c 在 r55 TLS/WS + Nginx 节点经真实菜单添加 `127.0.0.2:10001`，结果 `backends=2 changed=true`；再选择该后端并确认删除，结果 `backends=1 changed=true`。最终测试 fragment 不存在，原 `127.0.0.1.wsServers` SHA-256 `055d51a0…2c14`、Xray 配置 SHA-256 `38211bee…a95b` 均与操作前一致，Xray/Nginx active。该地址没有真实第二后端监听，因此不声称新后端承载了客户端流量；数据面轮询仍以 Round72 为证据。

## 边界

这只改善网络任务的一类结果页，不等于 18 屏整体设计终审通过。首页、用户、安装、备份、更新、doctor 等页面仍需逐屏对照；真实六语 × 多尺寸 × NO_COLOR/ASCII 矩阵、原生 RTL、Windows/手机、owner 接受未关闭。首次 reality-balance 部署向导、其他动态消息、在线 Actions、全拓扑、旧会话、D2-07/D2-13 和 OPS 继续 OPEN。

## 证据

- [全量 Go 门禁](evidence/round77-20261213/go-all-r77b.log)
- [真实 PTY 摘要](evidence/round77-20261213/pty-run-r77b.log)
- [中文 80×24 结果页](evidence/round77-20261213/pty/rendered/zh-remove-last-80x24.png)
- [中文 40×24 结果页](evidence/round77-20261213/pty/rendered/zh-add-reserved-40x24.png)
- [英文 80×24 结果页](evidence/round77-20261213/pty/rendered/en-remove-last-80x24.png)

未合并 main、未打 tag、未发布、未操作生产 VPS。
