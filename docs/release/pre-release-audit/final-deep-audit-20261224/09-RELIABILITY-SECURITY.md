# 09 — 可靠性与安全工程审计

候选提交（CANDIDATE_COMMIT，F）：`c1f76783f817581d439bc4c2b35e58788dcba9c2`（source tree `b475048561a31d546684a72f1c54b2319dec5c45`）；证据提交（EVIDENCE_COMMIT，E）：包含本文档与全部最终证据的提交（分支 `fix/final-deep-audit-20261224-measured-rework` 的 HEAD，`git rev-parse HEAD`；E 只改文档与证据）；产品行为修复提交：`427025bc9de928e8dbfc4969c16a9bad9cd06367`、`3047db05d73320edc38f1852d74ed1f41563ead3`。最终证据目录：`closure-evidence/measured-rework-20261224/`（F 绑定：297 探针、155 定向测试、`gates/`）；F 的真机证据为 `closure-evidence/real-systemd-223-c1f7678/`、`closure-evidence/gate02-vm87-c1f7678/`、`closure-evidence/arm64-qemu-87-c1f7678/`（arm64 PARTIAL）；旧 `-3047` 目录仅作历史基线。

## 1. 重点遗留项收口

| 项 | 本轮结果 | 证据 / 限制 |
|---|---|---|
| **C-315** Shell 版本配置同步 | 已修复为 EQUIVALENT：Go 版本变化同步已有 Bash `install_config.json.shell_version`，保留其他字段与 metadata 快照，事务失败回滚 | `427025bc9`；`internal/store/legacyconfig_test.go`、`internal/deploy/c315_shellversion_test.go`、`internal/legacybridge/shellversion_roundtrip_test.go`；GATE-02 `.87` VM 实测 |
| **N-01/N-03/N-17** Nginx 片段管理 | 已关闭：配置菜单内可列/建/改/删片段；引导式 upstream 支持 host/port/weight；菜单接入 balance/serverNames；防火墙 IPv4/IPv6 追加幂等、失败回滚片段 | `427025bc9`；`menu_nginx_files_test.go`、`nginxupstream_test.go`、`ensure_port_test.go` |
| **F20** Fail2ban 安装 | 已补齐不弱于 Bash：真实 root 主机默认调用 apt-get/dnf/yum/apk 安装 fail2ban，`--no-install-package` 可关闭；沙箱不调用系统包管理器 | `internal/deploy/fail2ban_package_test.go`；`.223` 真实 systemd F01–F28 验收通过（`closure-evidence/real-systemd-223-3047/`） |
| **F25** TCP/BBR 优化 | 本地、显式 `--confirm`、事务式 sysctl/BBR，保留失败回滚；不下载执行远端 tcp.sh。80/80 夹具通过 | `tests/C-053.log`（CANDIDATE_COMMIT `c1f76783f817581d439bc4c2b35e58788dcba9c2`）；该差异已按 C-053 Decision Ref `USER-APPROVED-20261224` 获批为设计差异 |
| **SEC-01** 外部 Nginx 验签 | 2026-12-25T18:43:45Z 对当前最新 tag `v2026.12.22.7918` 的 `release-manifest.json`、`SHA256SUMS` 及两个架构 tar.gz 重验：Ed25519 验签通过；20 次下载资产 SHA256 与 manifest/SHA256SUMS 全部一致（arm `710cd35e…2e2fd`、x86 `37215760…fd2c1`、manifest `881ab520…7f8a9`） | `closure-evidence/measured-rework-20261224/sec01-live/verify.log`、`release-manifest.json`、`SHA256SUMS`（绑定 `candidate_commit=c1f76783f817581d439bc4c2b35e58788dcba9c2` / `source_tree_hash=b475048561a31d546684a72f1c54b2319dec5c45`；下载的 19MB 归档验后删除，可由日志 URL/哈希复现） |
| **DEF-E-003** 备份恢复清理面 | 已修复：恢复按托管配置树裁剪归档外残留并保存回滚快照 | `313acefcb`（历史修复保留）；`TestRestorePrunesStaleManagedTreeFilesAndRollsBack`；`gate02-vm87-3047/backup-restore.json` |
| **DEF-E-003 补充（托管符号链接）** | 本轮 `3047db05d` 修复：恢复时允许替换既有托管末级符号链接 `/usr/local/share/xray -> /etc/idleleo/share/xray`，父路径仍拒绝符号链接；GATE-02 未删除链接即恢复成功 | `internal/backup/secure.go`、`transaction.go`、`p1_regression_test.go:TestRestoreReplacesExistingManagedShareSymlink`；`tests/` 与 `.87` VM 证据 |
| **DEF-F-003** 无 ldflags 版本回退 | 已修复：新增 `internal/buildinfo`，无注入时从构建信息解析，否则回退 `dev`；不伪装固定版本 | `internal/buildinfo/buildinfo.go`、`cli.CurrentVersion()`；F27 29/29 通过 |
| **N02 / W03 / G08** | 代码层修复保持：Nginx 三层回滚、按组件失败记录、分享落盘告警；最终全量回归通过 | `go test ./...`；`.223` 真实 systemd 故障注入通过 |

## 2. 权限、敏感信息与执行边界

- 运行配置、备份归档、分享文件 0600；事务 journal 0640；恢复强制 0600；外部命令固定 PATH、无 shell、超时与输出脱敏保持。
- Nginx 片段写路径/名称校验、`nginx -t` 与 reload 失败回滚保持；新增 upstream 过程中的防火墙失败会回滚新片段。
- ACME：本地 Pebble 测试 CA 覆盖 HTTP-01/DNS-01/EAB 配置校验、DNS provider hook、RFC2136 TSIG、EAB 注册、证书替换与 reload 失败恢复（`closure-evidence/measured-rework-20261224/` 中对应 ACME 行的最终提交探针日志）；未使用生产 CA 凭据或真实生产服务器。
- 真实环境证据（均在 F 上重跑）：`.223` F01–F28 28/28、L0 83/83 MATCH、real-root 8/8 PASS（`closure-evidence/real-systemd-223-c1f7678/STATUS.md`）；`.87` GATE-02 六步全 rc=0（`closure-evidence/gate02-vm87-c1f7678/STATUS.md`）；arm64 QEMU F 验收为 PARTIAL（真实 root restore 在纯 TCG 下 30s service apply 超时，见 `closure-evidence/arm64-qemu-87-c1f7678/STATUS.md`）。
- 未发现 P0/P1 产品缺陷；矩阵中 P0–P3 未解决计数均为 0。

## 3. 外部验证边界

- **DEF-F-001**：当前线上 manifest 验签与哈希链有效；未来持续签名依赖外部发布流水线，建议作为发布前门禁并在外部仓库增加监控，而非由本仓保管私钥。
- **公网 ACME**：未使用生产 CA 凭据或真实公网测试域名；由本地 Pebble 测试 CA 覆盖协议与回滚路径。
- **arm64**：在 F 上重跑 QEMU 部分验收（`closure-evidence/arm64-qemu-87-c1f7678/STATUS.md`）：`--version/--help`、未安装 root status rc=3、真实 root create/verify/dry-run、隔离 sandbox restore、recover 无 journal rc=2 通过；真实 root `backup restore --yes` 因纯 TCG 下 `systemctl daemon-reload` 52.7–79.8s 导致 F 固定 30s service apply 超时（rc=1 回滚）→ **PARTIAL**，不计入 447/447。
- 其他剩余边界见 `13-REMAINING-LIMITATIONS.md`。
