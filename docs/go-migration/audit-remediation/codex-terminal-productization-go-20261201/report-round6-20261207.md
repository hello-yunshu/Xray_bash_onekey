# Xray Go 终端产品化验收报告（第六轮增量）· 2026-12-07

## 结论

**本轮修复并验证了一项端口拒写结果页的误导性指引；完整 Goal 仍为 NO_GO / OPEN。** 不再建议用户通过更换端口绕过 Bash 所有权保护；Guard 保持拒写，Go 端口任务仍 BLOCKED / 未通过。用户此前对 d036074 界面的签收状态保留。

## 变更与证据

- 在 Go 端口结果页识别已确认的 `managed by the Bash installer` 拒绝原因，显示六语“先完成 Go 管理权接管”的指引；移除该特定错误下必然失败的重试快捷键，只留诊断与返回。
- 真实运行环境：Ubuntu `.223` 上 Go 1.27.4 Docker 构建；本轮验证二进制 `idleleo` SHA-256 为 `29c0fffa842ad6600602db9aaeedc834ffb5ce19ebd161ffe6b64df1b6f89410`。使用 `idleleo-e2e:24.04`、`--network none`、Docker PTY 80×24 实际走“节点→修改对外端口→8443→拒绝结果”。退出码 0；原始 PTY 和可读屏幕归档于[证据目录](evidence/business/menu-ownership-guidance-20261207/README.md)。
- Bash 所有权标记、Xray 配置和 Go metadata 的操作前后 SHA-256 逐一相同；没有发生写入。此夹具用于结果页/Guard 复验，不运行 Xray，不作为端口连通或迁移验收。
- `go test -count=1 ./internal/cli ./internal/i18n` 均通过；离线六语目录与 Go 格式校验通过，共 646 条。完整日志、验证二进制摘要和 SHA256SUMS 均随证据归档。
- 授权开发分支提交：`edc263d4bdd40799cfea44ec098cb35b79abc14a`。没有合并主线、打 tag、发布或操作生产 VPS。本提交 GitHub PR checks 复核为 30 SUCCESS / 2 SKIPPED / 0 FAIL；push Privacy Guard run `47696557800` success。

## 整体验收未关闭项

沿用[第五轮完整账本](acceptance-ledger-round5-20261207.md)，本轮不重标其中状态：D2-04/05/06/08 仍缺客户端数据面，D2-05 缺删除凭据负向探测，D2-07 仍缺 Bash 遗留文件/cron 到 Go 的安全事务性交接，D2-11 Bash 服务/日志动作对照、D2-13 安全 Bash 更新检查对照、D2-14 TLS 证书同任务比较仍 OPEN。六语 Actions 在线翻译、原生 bidi 终端、Windows/移动终端的环境/资格项也未关闭。总体仍是 **NO_GO / OPEN**。

所有权交接不能通过删除 Guard、伪造 `Provenance=native` 或只同步 `install.port` 完成。需要覆盖旧自动更新与证书任务、cron/锁、metadata 原子切换、失败/崩溃恢复，再用全新隔离 Docker 进行实测。
