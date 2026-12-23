# 07 — 终端 UX 与国际化（Agent G）

| ID | 级别 | 标题 | 状态 |
|---|---|---|---|
| G-01 | P2 | 法语（fr）在统计/Rill/RillML/安装流程存在成块未翻译英文正文 | new |
| G-02 | P3 | `idleleo language --help` 无专用帮助，回落顶层帮助；show/set 用法不可发现 | new |
| G-03 | P3 | ASCII 降级只覆盖菜单流程，帮助/CLI 正文未做字符降级 | new |
| G-04 | P3 | 非 root 在真实根运行只读 `status`：权限不可读与“未安装”被合并为同一提示 | new |
| G-05 | P3 | 未安装菜单上未知按键回退到“不适用”而非“无效选择”，输入错误语义被误读 | new |
| G-06 | P3 | 观察项（非缺陷）：英文 stderr 契约保留；六语言结构性检查结论 | accepted |

## 已验证

- 六档终端尺寸（40×24 至 160×50）换行/溢出；NO_COLOR、TERM=dumb、ASCII、非 TTY、非法 locale 行为一致。6 尺寸 PTY 矩阵与 86 组日志见 `work/G_UX/evidence/`。
- 六语言结构检查：0 缺失、0 空译、0 占位符分歧、0 token 丢失、0 RTL 控制符、0 key 泄露。
- 危险确认页仅 `1` 确认，空/0/q/b/back 取消；菜单每帧刷新日数据/安装状态。

## 本轮修复

- G-01：补齐法语 22 条未翻译正文（统计/Rill/RillML/安装方式/风险/监听/证书提示）；`translate_go.py --check` 通过（1684 messages），`go test ./internal/i18n ./internal/cli` 通过。
- G-02..G-05 保留为 P3 易用性改进，不阻断 RC。

## 边界

确认页（uninstall/backup/create/update apply）在 fixture 沙箱被 marker 门禁拦截，未逐帧 PTY 到达，已按 `menu.go:3966-3985` 源码核对默认否语义。
