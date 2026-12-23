# 09 — 可靠性与安全（Agent F）

| ID | 级别 | 标题 | 状态 |
|---|---|---|---|
| F-01 | P2 | legacybridge 迁移事务故障注入钩子未隔离到沙箱根，真实主机可被触发中途崩溃 | new |
| F-02 | P3 | 部分子进程仍继承完整父进程环境变量（acme.sh 回落、acme reload、DNS 钩子） | residual |
| F-03 | P3 | host.Run 错误输出脱敏面偏窄，非私钥形态的凭据可能进入错误/诊断日志 | residual |
| F-04 | P3 | deploy.writeFileAtomic 临时文件固定名、无 O_EXCL、未强制 mode、无目录 fsync | residual |
| F-05 | P3 | metadata.json 以 0644 落盘（信息性：不含 UUID/私钥/shortId，建议统一权限分层） | residual |
| F-06 | P3 | 部分下载客户端/子进程缺重定向防护、超时或看门狗 | residual |
| F-07 | P3 | xraycfg / deploy 两包测试失败系环境预占端口所致，非产品缺陷（观察项） | observation |

## 本轮加固

- F-01：新增 `guardFaultInjection`，真实根下拒绝 `--fault`，避免故障注入污染生产状态。
- F-04：`writeFileAtomic` 改为随机临时名 + `Chmod` + `Sync` + 目录 `fsync`，避免固定 `.tmp` 互踩。
- 校验：`go vet ./cmd/... ./internal/...` 无告警；18 个安全相关包测试通过（F 报告）。
- 风险边界：F-02 子进程继承环境、F-03 `host.Run` 脱敏偏窄、F-05 metadata 0644、F-06 下载/子进程看门狗未全面覆盖，列为 P2/P3 后续项。
