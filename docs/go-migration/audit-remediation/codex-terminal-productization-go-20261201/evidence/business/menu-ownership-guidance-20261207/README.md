# Go 端口所有权拒写指引复验 · 2026-12-07

## 目的与范围

修复 Go 端口变更被遗留 Bash 所有权保护拒绝时，结果页错误建议“换其他端口重试”的问题。现行保护未放宽：结果改为说明 Bash 仍拥有安装、应先完成 Go 管理权接管；该拒写结果不再提供重试快捷键，只保留诊断与返回。

本证据只验证失败结果页的真实菜单行为和拒写后文件完整性。测试在 `.223` 上由 Go 1.27.4 容器从本次工作源码快照构建验证二进制，再以 `idleleo-e2e:24.04`、`--network none`、Docker PTY 80×24 运行。隔离夹具放入 Bash `install_config.json` 所有权标记和 Go 端口菜单所需的只读状态；验证二进制会触发实际 Go Guard。该 UI 夹具不运行 Xray 服务，也不替代端口迁移、客户端连通或数据面验收。

## 实测结论

- 新结果文案和 Guard 拒绝原因同时可见。
- 结果页不再出现“选择其他端口重试”，也不显示重试快捷键；保留诊断和返回。
- Bash 所有权标记、Xray 配置、Go metadata 的 SHA-256 在操作前后相同。
- Go 1.27.4 下 `go test -count=1 ./internal/cli ./internal/i18n` 通过；六语目录检查通过（646 条）。
- 本轮验证二进制 `idleleo` SHA-256：`29c0fffa842ad6600602db9aaeedc834ffb5ce19ebd161ffe6b64df1b6f89410`。

## 证据文件

- `ownership-guard.pty.log.gz`：压缩保存的原始 PTY 转录（解压后为逐字节采集数据）。
- `ownership-guard.screen.txt`：去 ANSI 后的可读 PTY 屏幕。
- `run.json`：验证二进制哈希、容器隔离、退出码、断言与变更前后文件摘要。
- `go-regression.log`：CLI/i18n 未缓存 Go 回归。
- `build.log`：构建、二进制摘要与版本输出。
- `i18n-check.log`：离线六语目录格式与键集合检查。
- `SHA256SUMS`：本目录文件完整性清单。

## 验收边界

这是一个产品反馈缺陷的修复证据。Go 端口操作本身仍因 Bash 所有权状态无法安全提交，D2-07 继续为 BLOCKED / 未通过；需要单独完成 Bash 元数据、遗留 cron 与 Go 任务调度的事务性交接，并进行真实 Xray 客户端回归。没有宣称整体 Goal 完成。
