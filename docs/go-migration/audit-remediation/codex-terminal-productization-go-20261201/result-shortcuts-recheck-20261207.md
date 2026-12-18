# 端口结果页帮助与语言快捷键实机复验 · 2026-12-07

## 判定

`d036074b1c8bb1cbc500ef106c32b3848cf7a140` 构建的 Go 候选在真实 PTY 中通过结果页 `?` 帮助、`L` 语言切换与返回检查。旧账本中“结果页快捷键无效”的 OPEN 绑定的是更早的冻结候选；不能套用到本次候选。未改产品代码：当前实现已经使用 `menuShortcutRows` 展示 `0`、`?`、`L`，并对 `?` 提供端口结果上下文帮助。

## 真实运行与证据边界

- Ubuntu `192.168.3.223` 的干净 detached worktree 在提交 `d036074b1c8bb1cbc500ef106c32b3848cf7a140` 上构建。候选 `idleleo` SHA-256 为 `d0aa6bfd86c76c155644b7c43e6dffe7891abc78325c02e3c7a57b5d80ad58a7`，`idleleo-recover` 为 `60a5accf141405bd88169270277238693f27c040bb72900f4b5efe4e1faf0739`。
- 在一次性 privileged Docker 容器内装载真实 Xray 二进制和 Nginx，走真实菜单将公开入口从 443 改为 8443。状态页分别显示配置提交、配置校验、Xray active 与“客户端连接未验证”；没有把 TLS 握手替代为完整客户端代理转发验证。
- `?` 打开 `Help / Change public entry port`，显示当前不完整业务结果的下一步建议；按 `0` 回到原结果。
- `L` 打开语言选择器，选择中文后返回中文结果页；语言由 `--lang en` 启动参数固定为临时会话选择，因此不写入持久语言偏好。实际对比 Xray 与 Nginx 配置文件 SHA-256，导航前后完全相同。
- 服务检查输出 `xray=active`、`nginx=active`；对 8443 的 SNI 与主机名验证 TLS 握手为 `Verify return code: 0 (ok)`。这些证明服务/TLS 状态，不代表代理客户端端到端已验证。
- 取证脚本第一次运行时两个快捷键均未触发 `Invalid choice`，帮助与返回已收帧。后续两次因探针等待词与实际英文/中文文案不匹配而超时；修正探针定位词后完整复跑成功。失败是取证断言问题，保留完整的最终复验脚本和最后一次通过运行日志，不将早期超时记为产品回归失败。

## 文件

真实画面由 PTY ANSI 字节流经 VT 模拟器重建，80×24：

- [英文端口结果页](evidence/business/terminal-result-shortcuts-20261207/result-partial-en.png)
- [端口结果上下文帮助页](evidence/business/terminal-result-shortcuts-20261207/result-partial-help.png)
- [切换后的中文结果页](evidence/business/terminal-result-shortcuts-20261207/result-partial-zh.png)
- 同目录含压缩脱敏 PTY 日志、渲染文本、真实运行 shell 脚本、候选哈希、服务/监听/TLS 输出、配置无写入摘要，以及 Ubuntu Go、race 与 i18n 检查日志。文件清单与 SHA-256 见 `evidence-index.json`、`SHA256SUMS`。

## 验收影响

| 项目 | 状态 | 说明 |
| --- | --- | --- |
| 最新候选结果页 `?` | PASS | 打开端口变更上下文帮助，建议与 partial verdict 一致，`0` 可返回原页。 |
| 最新候选结果页 `L` | PASS | 打开六语选择器；切换中文后结果页完整重绘。 |
| 导航写配置 | PASS | Xray 与 Nginx 配置文件 SHA-256 前后完全一致；本次使用显式语言参数，语言仅作用于会话。 |
| 服务与 TLS | PASS（有限范围） | Xray/Nginx active、8443 TLS 主机名验证成功；不声称客户端代理端到端验证。 |
| Goal 全项签收 | OPEN | 负责人视觉签收、当前候选完整 18 屏逐屏独立复审、外部翻译服务凭据、Windows/移动端覆盖仍需分别处理。 |
