# 08 — 迁移、备份恢复与数据完整性审计
> **实测覆盖返工说明（2026-12-25）**：本文件保存的原 `.87` VM 存量迁移/恢复证据绑定原收口基线 `3e95f7a67a6103c7ee4b046829c9a5a9ce7a9c31`（二进制 `5022185f5aef746f589f1a6e2ebf52d95b9144cf53de94b32eeded913f9199f3`），仅作历史基线证据保留，**不计入当前 RELEASE_COMMIT `bd2338c3991da9352d66ae2fb541aaecfac71c34`（产品行为修复提交 `427025bc9de928e8dbfc4969c16a9bad9cd06367`）的实测覆盖**。当前云主机无 `.87/.223`、QEMU/KVM 或相关凭据，未在最终产品提交上重跑真实迁移；最小人工事项见 `13-REMAINING-LIMITATIONS.md`。备份恢复安全边界由最终提交上的 `tests/` 定向测试日志补充验证。


最终代码提交：`3e95f7a67a6103c7ee4b046829c9a5a9ce7a9c31`（备份恢复权限/daemon-reload 修复），测试提交 `4af02b77136`；前序 `313acefcb` 含 C-315/恢复清理面收口。证据目录：`closure-evidence/`、`closure-evidence/gate02-vm87/`。

## 1. 备份与恢复（隔离根实测）

| 步骤 | 结果 | 证据 |
|---|---|---|
| `backup create` / `verify` 完好包 / 拒绝篡改包 | 历史隔离根实测通过 | `work/agents/def/evidence/` |
| 无 `--yes` 拒绝恢复；`--dry-run` | 单测与 CLI 契约保持 | `internal/backup` / `internal/cli` |
| 恢复清理面（DEF-E-003） | **已修复**：恢复时按托管配置树（`etc/idleleo/{conf,v1,schedule,scripts,alerts,acme}`、`usr/local/nginx/conf`、systemd drop-in 目录）裁剪归档外残留并保存回滚快照；不再局限于 8 个固定文件 | `313acefcb`；`internal/backup/p1_regression_test.go:TestRestorePrunesStaleManagedTreeFilesAndRollsBack`；全量 `go test ./...` 通过 |
| 安全边界 | 清单逐文件 SHA256/size/mode；拒绝符号链接/设备/路径逃逸；4 GiB 上限；私钥/身份/元数据/config.json 强制 0600；Xray `conf/xray/config.json` 保留归档 group-read 位（最高 0640，group/world write 仍拒绝），避免 `User=xray` 服务恢复后 permission denied | `3e95f7a67`；`TestRestoreFileModeNeverWidensSensitiveFiles`、`TestRestorePreservesXrayConfigGroupRead`；`go test ./internal/backup ./internal/cli` 通过 |
| 恢复后服务拉起 | 替换 systemd unit 后先 `systemctl daemon-reload`（非零退出即失败），再重启 `xray`/`nginx`；恢复后 xray active | `3e95f7a67`；真实 VM 证据 `closure-evidence/gate02-vm87/` |
| 真实 Bash v3.3.7 存量迁移（GATE-02） | **已关闭（2026-12-24，.87 WSL2 内 QEMU/KVM 独立 Ubuntu 24.04.5 x86_64 VM）**：Bash v3.3.7 安装 → 快照 → Go `--keep-config` 迁移（UUID `f76cd161-0732-5adc-9d85-303d38d71ddc` 保持，`install_config.shell_version` 3.3.7→`0.3.0-rc.3-closure`，`metadata.Install` 快照完整）→ `backup create`/`verify` → `backup restore`（修复后 0640 root:xray，xray active）→ 回滚到迁移前 Bash 快照（User=root、config 0600、UUID/端口 443、shell_version=3.3.7、xray active）→ 二次 Go 迁移幂等重跑（RC=0，xray active 监听 :443，UUID 不变，shell_version 同步） | `closure-evidence/gate02-vm87/summary.txt`、`takeover1.json`、`takeover2.json`、`backup-create.json`、`backup-verify.json`、`bash-before/`；二进制 `5022185f5aef746f589f1a6e2ebf52d95b9144cf53de94b32eeded913f9199f3`（sourceCommit `3e95f7a67`） |

## 2. Bash → Go 迁移与 C-315

- `internal/legacybridge` 单测覆盖损坏 metadata、端口冲突、Reality key 缺失、重复迁移、未完成 journal、激活后漂移、第三方 crontab 保留。
- **C-315 已修复**：Go 安装/升级/编辑版本变化时同步已存在的 Bash `etc/idleleo/conf/install_config.json` 的 `shell_version`，保留其余字段与权限；`metadata.Install` 的 EngineVersion/Port/Target 快照保留；写入失败纳入事务回滚；Bash→Go→Bash 往返字段保留。
  - 回归：`TestSyncLegacyShellVersion`、`TestInstallSyncsLegacyShellVersion`、`TestInstallRollsBackWhenLegacyShellSyncFails`、`TestShellVersionBashGoBashRoundTrip`，日志 `closure-evidence/30-unverified-and-fixes.log`。
- **DEF-E-001（P1）已关闭（2026-12-24）**：在 `.87` WSL2 主机内新建 QEMU/KVM 独立 Ubuntu 24.04.5 x86_64 VM（非 `.223`；`.223` 根盘仅余约 773MB 无法容纳 cloud image VM，`.87` 为等价隔离环境），完成真实 Bash v3.3.7 安装、“备份→迁移→回滚（迁移前完整快照）→幂等重跑”全链路，验证 UUID/端口 443/配置/服务连续与 C-315 字段兼容（该 reality profile 不含 TLS 证书文件；ACME 证书签发/续签/失败回滚由 GATE-03 Pebble 证据覆盖）。过程中发现并修复真实缺陷：`backup restore` 曾把 0640 的 Xray 配置强制写成 0600 且未 daemon-reload，导致 `User=xray` 启动失败；修复见 `3e95f7a67` 与 08 §1。

## 3. 结论

数据完整性代码层：C-315、DEF-E-003、备份恢复权限/daemon-reload 缺陷均已修复并回归；真实 Bash v3.3.7 存量主机端到端迁移已在独立 VM 实测通过（GATE-02 关闭）；未使用生产服务器或生产凭据。