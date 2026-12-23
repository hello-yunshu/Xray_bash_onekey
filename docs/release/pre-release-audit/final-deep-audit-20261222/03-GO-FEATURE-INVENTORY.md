# 03 — Go 候选功能盘点（Agent B 独立审计）

- 清单：`work/B_GO/go-inventory.json`，共 **183 条**（B-001…B-183），18 个入口/能力域。
- 结构：168 个非测试 Go 文件 / 68,978 行；161 个测试文件 / 44,916 行；30 个业务包；108 条命令白名单；11 个菜单组；4 个调度作业；22 类持久化条目。
- 工具链：Go 1.27.4，`CGO_ENABLED=0`，vendor 离线构建。

## 入口

| 入口 | 路径 | 作用 |
|---|---|---|
| `idleleo` | `cmd/idleleo` | 主 CLI 管理器，退出码驱动结果 |
| `idleleo-recover` | `cmd/idleleo-recover` | 安装于 `/opt/idleleo/recovery`，收敛中断事务 |
| `parity-adapter` | `cmd/parity-adapter` | 仅 L0 差分夹具使用，不是管理入口 |

## B 侧重点风险（由源码确认）

- `schedule install-legacy` 白名单无分发路径（不可达 B-061；本轮已从 CLI 白名单移除）。
- Nginx layer2 与调度自动更新 tested version 来源问题（B-R2 仍为 P2 未修；手动路径已修）。
- Rill 仍执行外部 bash 安装器，Go 侧只编排验签/解包。
- 历史 B 报告称“auto-update 仅自更新管理器”与 `internal/schedule/schedule.go:580-680` 不符：实际也更新 Xray/Nginx；本最终审计按源码更正，不沿用该错误结论。
- Rill/备份/调度边界的单元与静态证据见 `work/B_GO/evidence/`。
