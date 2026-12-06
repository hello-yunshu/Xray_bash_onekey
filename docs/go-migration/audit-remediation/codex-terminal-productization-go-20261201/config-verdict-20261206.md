# 配置编辑结果复验 · 2026-12-06

config_result_verdict 子 Agent 修复了误把含有 “rollback” 的错误字符串当作回滚成功的问题。
失败页显示实际原因和可展开诊断，旧链路探针单独呈现，证据不足时不会断言恢复完成。
只有核心显式返回成功的客户端探针，结果页才会标为客户端通过。详情返回时按会话语言重绘。

候选 `bcb64ad0a`，`idleleo` SHA-256
`5cfc7dd6b2f347a7f1f276c3da8303bfeb2da35054aebde29e8d0f0cc150de94`。
Ubuntu Go 1.27.4 的 CLI 和 i18n 测试通过，新增测试覆盖“恢复失败但旧链路探针成功”的组合。
此组合由测试构造，未在真实运行中注入恢复故障。

真实 Docker/PTY 中通过菜单修改 Reality SNI，配置字节发生变化，Xray 为 active。
此类编辑不会自动运行客户端探针，因此首次等待成功标记的采集尝试没有通过。
改为验证正确的“客户端未验证”状态后，在详情切换为中文并返回，结果页主体和操作栏重绘，配置哈希不变。
原始输出仍有英文的分享警告，作为独立呈现缺口保留。

[英文结果](evidence/business/terminal-config-verdict-20261206/config-edit-unverified-en.png) ·
[切换后的中文结果](evidence/business/terminal-config-verdict-20261206/config-edit-unverified-zh.png) ·
[证据索引](evidence/business/terminal-config-verdict-20261206/SHA256SUMS)

## 结果页分享警告复测

产品提交 `1f267d4e764763d9497b7481a224cb4059a06a8a`，`idleleo` SHA-256
`1c87024981cd757926613912eadd39a6d3511e9a1a7fb89060ea285e3bfc742e`。
结果页用六语提示引导查看警告，完整诊断保留在主动打开的执行详情中。对确认之前的预览警告不作隐藏。
Ubuntu 实测再次修改 Reality SNI，经详情打开警告并切换语言，中文结果页只呈现本地化的提示，
配置哈希在导航过程中一致，Xray 为 active。第一次使用最终候选的采集等待结果超时，重新启动干净容器后完整通过。

上一交付提交的 [Go CLI catalog](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47613645594)
因客户端成功词条的源文哈希过期而失败，另七条 CI 记录通过。用仓库生成器重算源文哈希后，
Ubuntu 完整词库检查 639 条、i18n 工具测试 44 项、Go vet、Go 全量测试及 CLI race 均通过。
最初的本地门禁重跑漏带工作流文件，补入原文件后通过。

[修复前中文页](evidence/business/terminal-config-verdict-20261206/config-edit-unverified-zh.png) ·
[修复后中文页](evidence/business/terminal-config-warning-20261206/config-edit-warning-summary-zh.png) ·
[原始诊断详情](evidence/business/terminal-config-warning-20261206/config-edit-warning-details-en.png) ·
[证据索引](evidence/business/terminal-config-warning-20261206/SHA256SUMS)

## 确认前的分享提醒

候选 `12926495a7d69dd7d025bcb762c6a206128fc9a6`，
`idleleo` SHA-256 `9822a79d012391c3229466fa9ed6579bb55121e61a61fc348ffb16c637ddda89`。
预览按当前语言提醒管理员核对客户端实际接入地址，保留 SNI 与接入地址不同的安全语义。
CLI dry-run 的 JSON 与前一候选逐字节相同。对其他核心警告仍展示其原始安全内容。

Ubuntu 容器中以中英文分别进行真实 SNI 编辑预览，看到本地化警告后按默认取消，
两次的配置 SHA-256 均与起始值一致。Go 完整词库 640 条检查、CLI、deploy 和 i18n 包测试通过。
上一交付提交的 Go CLI catalog 已重新变绿；新提交 CI 以实际远端记录为准。

[中文预览](evidence/business/terminal-config-preview-20261206/config-preview-zh.png) ·
[复验脚本](evidence/business/terminal-config-preview-20261206/recheck.sh) ·
[证据索引](evidence/business/terminal-config-preview-20261206/SHA256SUMS)
