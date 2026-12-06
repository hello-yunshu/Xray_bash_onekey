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
