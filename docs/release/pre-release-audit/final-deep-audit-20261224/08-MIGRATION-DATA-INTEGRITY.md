# 08 — 迁移、备份恢复与数据完整性审计

候选提交（CANDIDATE_COMMIT，F）：`c1f76783f817581d439bc4c2b35e58788dcba9c2`（source tree `b475048561a31d546684a72f1c54b2319dec5c45`）；证据提交（EVIDENCE_COMMIT，E）：包含本文档与全部最终证据的提交（分支 `fix/final-deep-audit-20261224-measured-rework` 的 HEAD，`git rev-parse HEAD`；E 只改文档、脚本修复与证据）；产品行为修复提交 `427025bc9de928e8dbfc4969c16a9bad9cd06367`、`3047db05d73320edc38f1852d74ed1f41563ead3`（历史链）。F 的最终证据目录：`closure-evidence/measured-rework-20261224/`（F 绑定）、`closure-evidence/real-systemd-223-c1f7678/`、`closure-evidence/gate02-vm87-c1f7678/`、`closure-evidence/arm64-qemu-87-c1f7678/`（arm64 PARTIAL）；旧 `-3047` 目录仅作历史基线保留，不计入 F 的实测。

## 1. 备份与恢复

| 步骤 | 结果 | 证据 |
|---|---|---|
| `backup create` / `verify` 完好包 / 拒绝篡改包 | 历史候选 3047 的 `.87` KVM VM 实测（未在 F 重跑）：`backup create` rc=0，`backup verify` rc=0；恢复后 xray active | `closure-evidence/gate02-vm87-3047/backup-create.json`、`backup-verify.json`、`summary.txt` |
| 无 `--yes` 拒绝恢复；`--dry-run` | 单测与 CLI 契约保持 | `internal/backup` / `internal/cli`；全量 `go test ./...` 通过 |
| 恢复清理面（DEF-E-003） | 恢复时按托管配置树裁剪归档外残留并保存回滚快照 | `313acefcb`（历史修复保留）；`TestRestorePrunesStaleManagedTreeFilesAndRollsBack` |
| 安全边界 | 清单逐文件 SHA256/size/mode；拒绝符号链接/设备/路径逃逸；4 GiB 上限；私钥/身份/元数据/config.json 强制 0600；Xray `conf/xray/config.json` 保留归档 group-read 位（最高 0640，group/world write 仍拒绝） | `3e95f7a67`（历史修复保留）；`TestRestoreFileModeNeverWidensSensitiveFiles`、`TestRestorePreservesXrayConfigGroupRead` |
| 恢复既有托管符号链接（本轮产品修复） | `backup restore --archive ... --yes` 在目标已有 `/usr/local/share/xray -> /etc/idleleo/share/xray` 符号链接时不再误拒末级链接；新增 `securePathAllowLeafSymlink`（仅末级允许链接，父路径仍严禁符号链接），并新增回归测试 `TestRestoreReplacesExistingManagedShareSymlink` | 提交 `3047db05d`；`internal/backup/secure.go`、`transaction.go`、`p1_regression_test.go`；GATE-02 新 VM 中未删除链接即 restore rc=0 |
| 恢复后服务拉起 | 替换 systemd unit 后先 `systemctl daemon-reload`（非零退出即失败），再重启 `xray`/`nginx`；恢复后 xray active（3047 运行，未在 F 重跑） | `closure-evidence/gate02-vm87-3047/post-restore.json`、`summary.txt` |
| 真实 Bash v3.3.7 存量迁移（GATE-02） | **F 上实测通过（2026-12-26，`.87` WSL2 内 KVM 独立 Ubuntu 24.04 x86_64 VM，`captured_at=2026-12-26T07:05:14Z`）**：takeover1、backup create、backup verify、backup restore、rollback-to-bash、takeover2 六步全 rc=0；F amd64 二进制 SHA256 `0e6b3755f6d3db155d7e7184af1e407847f10bde34dcbfe1a8dff5a5c722a96c`（sourceCommit `c1f76783f`） | `closure-evidence/gate02-vm87-c1f7678/summary.txt`、六步 JSON、`env.txt`、`STATUS.md`；`bash_installer_sha256=9341cd58e5656fe6a16f73e6ab2caafff1771c9b78d3ee43047f585c09c6cc22` |

> 环境说明：`.223` 根盘仅余约 773MB，无法容纳独立 cloud image VM；GATE-02 在具备 KVM 的 `.87` WSL2 内独立 QEMU/KVM Ubuntu 24.04 VM 执行（等价隔离环境）。`.223` 本机完成真实 systemd F01–F28、L0、real-root（见 `closure-evidence/real-systemd-223-3047/`）。

## 2. Bash → Go 迁移与 C-315

- `internal/legacybridge` 单测覆盖损坏 metadata、端口冲突、Reality key 缺失、重复迁移、未完成 journal、激活后漂移、第三方 crontab 保留。
- **C-315 已修复并实测**：Go 安装/升级/编辑版本变化时同步已存在的 Bash `etc/idleleo/conf/install_config.json` 的 `shell_version`，保留其余字段与权限；`metadata.Install` 快照保留；写入失败纳入事务回滚；Bash→Go→Bash 往返字段保留。最终 GATE-02 实测回滚后 `shell_version=3.3.7`、二次迁移后同步为 `0.3.0-rc.3-measured-rework-20261225`。
  - 回归：`TestSyncLegacyShellVersion`、`TestInstallSyncsLegacyShellVersion`、`TestInstallRollsBackWhenLegacyShellSyncFails`、`TestShellVersionBashGoBashRoundTrip`；本轮 `tests/C-315.log` 通过。

## 3. 结论

数据完整性代码层：C-315、DEF-E-003、备份恢复权限/daemon-reload、既有托管符号链接恢复缺陷均已修复并回归；真实 Bash v3.3.7 存量主机端到端迁移在历史候选 3047 的二进制上实测通过（GATE-02，`.87` 独立 KVM VM）；**该 GATE-02 证据未在 CANDIDATE_COMMIT F 上重跑，属于未完成项**；未使用生产服务器或生产凭据。
