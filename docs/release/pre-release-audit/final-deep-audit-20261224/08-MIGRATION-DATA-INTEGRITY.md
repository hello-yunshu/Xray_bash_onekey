# 08 — 迁移、备份恢复与数据完整性审计

最终代码提交：`313acefcb0185f76bd0e526ae0e6a58bfc68b266`（含 `eb23483a6` 的 C-315/恢复收口）。证据目录：`closure-evidence/`。

## 1. 备份与恢复（隔离根实测）

| 步骤 | 结果 | 证据 |
|---|---|---|
| `backup create` / `verify` 完好包 / 拒绝篡改包 | 历史隔离根实测通过 | `work/agents/def/evidence/` |
| 无 `--yes` 拒绝恢复；`--dry-run` | 单测与 CLI 契约保持 | `internal/backup` / `internal/cli` |
| 恢复清理面（DEF-E-003） | **已修复**：恢复时按托管配置树（`etc/idleleo/{conf,v1,schedule,scripts,alerts,acme}`、`usr/local/nginx/conf`、systemd drop-in 目录）裁剪归档外残留并保存回滚快照；不再局限于 8 个固定文件 | `313acefcb`；`internal/backup/p1_regression_test.go:TestRestorePrunesStaleManagedTreeFilesAndRollsBack`；全量 `go test ./...` 通过 |
| 安全边界 | 清单逐文件 SHA256/size/mode；拒绝符号链接/设备/路径逃逸；4 GiB 上限；私钥/身份/元数据/config.json 强制 0600 | 源码 + 单测 |

## 2. Bash → Go 迁移与 C-315

- `internal/legacybridge` 单测覆盖损坏 metadata、端口冲突、Reality key 缺失、重复迁移、未完成 journal、激活后漂移、第三方 crontab 保留。
- **C-315 已修复**：Go 安装/升级/编辑版本变化时同步已存在的 Bash `etc/idleleo/conf/install_config.json` 的 `shell_version`，保留其余字段与权限；`metadata.Install` 的 EngineVersion/Port/Target 快照保留；写入失败纳入事务回滚；Bash→Go→Bash 往返字段保留。
  - 回归：`TestSyncLegacyShellVersion`、`TestInstallSyncsLegacyShellVersion`、`TestInstallRollsBackWhenLegacyShellSyncFails`、`TestShellVersionBashGoBashRoundTrip`，日志 `closure-evidence/30-unverified-and-fixes.log`。
- **DEF-E-001（P1，外部环境门禁）**：当前容器无 systemd PID 1，未在真实 Bash v3.3.7 存量主机完成“备份→迁移→回滚→幂等重跑”全链路；已做隔离根/单测与字段往返，但不等同真实主机。阻塞证据见 `closure-evidence/real-systemd-blocker.log`，最小人工操作见 `13-REMAINING-LIMITATIONS.md`。

## 3. 结论

数据完整性代码层：C-315 与 DEF-E-003 已修复并回归；真实存量主机端到端迁移仍为外部环境 UNVERIFIED，未伪装通过。