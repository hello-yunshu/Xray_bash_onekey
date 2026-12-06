# 常用任务帮助定向验收 · 2026-12-06

主契约要求当前页面帮助。第四阶段的真实转录显示，用户、添加用户和证书状态中按帮助键原先会展示整套 CLI 用法。
gate_coverage_check 独立定位了问题，task_help_context 实现页面级帮助，主 Agent 在 Ubuntu 集成并复验。

产品 `7d7cc35e90aa8b776a98b7addc0b251221e004ec`。在 Ubuntu Go 1.27.4 的固定容器构建，
`idleleo` SHA-256 为 `733db1abe4d7ed3e72c97398c7fc697b7448de4a652fecc784a8313bc9dded75`，
`idleleo-recover` 为 `60a5accf141405bd88169270277238693f27c040bb72900f4b5efe4e1faf0739`，
CLI 包测试通过。

| 真实 PTY 路径 | 结果 |
| --- | --- |
| `2 → 1 → ? → 0` | 用户列表帮助说明对象选择和可用动作，回到列表 |
| `2 → 2 → ? → 0 → 0` | 添加用户提示安全命名和默认自动 UUID，回到输入后取消 |
| `4 → 1 → ? → 0` | 证书状态帮助说明续期检查，回到状态页 |

上述帮助路径均未显示全局 CLI 用法，配置 SHA-256 无变化。采集中的失败尝试是脚本标题锚点不同、首次只进入用户分类页而未进入实际用户列表，正式证据用实际路由复跑。
配置编辑、迁移的上下文帮助已修改，仍需真实走查。共享结果页导航、配置编辑回滚表述仍在后续审计范围。

[用户列表](evidence/business/terminal-context-help-20261206/context-users-help.png) ·
[添加用户](evidence/business/terminal-context-help-20261206/context-add-user-help.png) ·
[证书状态](evidence/business/terminal-context-help-20261206/context-certificate-help.png) ·
[证据索引](evidence/business/terminal-context-help-20261206/SHA256SUMS)
