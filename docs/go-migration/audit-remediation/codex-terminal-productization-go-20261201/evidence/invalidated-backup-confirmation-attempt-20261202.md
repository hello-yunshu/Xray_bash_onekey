# 作废运行记录：备份默认取消确认回归

- 候选 SHA-256：`6e7ae1c8978ae56e351a18fcc72d776ca516a2940ea577f9a421be2bb4157925`
- 状态：**无效，不是验收候选，不计入任何 PASS 统计**。
- 检出方式：在真实 Docker/systemd/Xray/Nginx closeout 的 PTY 捕获阶段审查 `backup-ok` 交互时，发现新包装直接 dispatch 备份创建，绕过既有 `menu.confirm.backup` 默认取消确认。归档已被过早创建，旧 PTY 输入序列随后出现 `Invalid choice`；脱敏转录见 `invalidated-attempts/backup-confirmation-regression-pty.txt`。
- 同次不完整运行中，重启后立即检查双 listener 曾有一次时序失败；之后两个独立真实客户端都连通。由于候选有安全回归，整次运行被废弃，不能用后续客户端通过抵消该失败。
- 处置：停止将该候选作为验收证据；先恢复默认取消确认，再增加 Go 回归测试，验证用户选择 0 不创建备份目录/归档；重新执行全量 Go 检查和真实 Docker closeout。
- 修复后有效候选：`01a7553e0bb30178370987be2f8fb5a3af0ffaa0eb4080f1c34f662cd296e27a`。其 backup PTY 明确出现 `Default is cancel`，输入 `1` 后才创建；最终 Docker closeout 86/0、261 captures，见 `business/terminal-final-20261202-confirmed/logs/closeout02-summary.json`。

