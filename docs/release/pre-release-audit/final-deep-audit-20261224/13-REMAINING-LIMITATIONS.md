# 13 剩余限制与真实外部边界

- 最终分支：`fix/final-deep-audit-20261224-measured-rework`；唯一最终候选提交（RELEASE_COMMIT）：`3047db05d73320edc38f1852d74ed1f41563ead3`；产品行为修复提交：`427025bc9de928e8dbfc4969c16a9bad9cd06367`、`3047db05d73320edc38f1852d74ed1f41563ead3`。
- 矩阵统计：452 行、5 NOT_APPLICABLE、447 适用项；`EQUIVALENT 381`、`BETTER 17`、`INTENTIONAL_DIFFERENCE 49`；`Evidence Level` 实测 447、未验证 5（仅 NOT_APPLICABLE 说明行）、静态推断 0；适用项实测覆盖率 447/447=100.0%，`recompute_stats.py` MATCHES；未解决 P0–P3 均为 0；授权差异 `authorizedIntentional=49`。
- 本轮实测范围：297 条探针 + 155 条精准定向测试均在 RELEASE_COMMIT 干净树/隔离环境运行（297/297 PASS、155/155 PASS、0 SKIP、0 unfiltered）；使用临时 `--root`、用户+挂载/网络命名空间、真实 `/usr/sbin/nginx`（隔离 fixture）、本地 Pebble 测试 CA、本地 HTTP/gh/git mock。未使用生产 CA 凭据、生产签名私钥或付费云资源。
- 已完成真实环境验证（均绑定 `3047db05d` 最终 amd64 制品 `2bfb6ad8...` 或最终 arm64 制品）：

  1. **`.223` 真实 Ubuntu 26.04.1 LTS / systemd 259**：F01–F28 `PASS=28 FAIL=0 BLOCKED=0`、L0 `83/83 MATCH`、real-root `PASS (8 passed, 0 failed)`；证据 `closure-evidence/real-systemd-223-3047/`。
  2. **`.87` 独立 GATE-02 VM**：因 `.223` 根盘仅余约 773MB 无法容纳 cloud image VM，在 `.87` WSL2 内 QEMU/KVM 独立 Ubuntu 24.04 x86_64 VM 完成 Bash v3.3.7 存量迁移全链路：Bash 快照 → Go `--keep-config` 迁移 → `backup create` → `backup verify` → `backup restore`（不删既有托管符号链接，rc=0）→ Bash 回滚 → 二次迁移幂等重跑，全部 rc=0；证据 `closure-evidence/gate02-vm87-3047/`（`summary.txt`、`env.txt`、各步骤 JSON/TXT）。
  3. **arm64 QEMU 真实功能验收**：`.87` WSL2 内 QEMU 8.2.2 `qemu-system-aarch64 -machine virt -accel tcg,thread=multi -cpu max`（纯 TCG 系统模拟）启动 Ubuntu 24.04.5 LTS aarch64 / Linux 6.8.0-155-generic guest，实际运行最终 `idleleo-linux-arm64`（SHA `6934cdac...`）与 `idleleo-recover-linux-arm64`（SHA `9ca33737...`）：`--version`（rc=0，版本 `0.3.0-rc.3-measured-rework-20261225（Go）`）、`--help`（rc=0）、未安装根 `status --json`（rc=3 预期）、真实 root `backup create/verify/dry-run`（rc=0，含既有托管 `/usr/local/share/xray` 符号链接）、隔离 disposable root 完整 `backup restore --yes --no-pre-backup`（rc=0，恢复原数据、清理 stale 文件、保留托管符号链接）、`idleleo-recover` 无 journal 拒绝诊断（rc=2）。证据 `closure-evidence/arm64-qemu-87-3047/`（`serial.log`、`arm64-acceptance-guest.log`、`summary.md`、`env.txt`、`cmd.txt`、脚本与归档）。
     - 边界：纯 TCG 极慢，首次真实 root `backup restore --yes` 在 systemd 尚处早期启动时 `service apply failed: command timed out after 30s` 并回滚，未计为通过；最终 arm64 验收在隔离 root 实测完整 restore，真实 root 验证为 `create/verify/dry-run`。真实 root restore + systemd reload 已由 `.87` x86 KVM GATE-02 覆盖。arm64 验收未做网络、Xray 进程运行或性能对比。
  4. **SEC-01 外部 Nginx 验签**：2026-12-25T14:19:45Z 重新拉取最新 `v2026.12.22.7918`，Ed25519 验签与两个架构资产/清单 SHA256 全量通过（`closure-evidence/measured-rework-20261224/sec01-live/verify.log` 绑定 `3047db05d`）；未来每次发版的持续签名/定时复核仍属外部流水线职责。
  5. **GitHub GATE-05**：分支推送后触发 GitHub Actions；workflow 运行 URL、commit SHA 与最终状态以 PR #254 及最终交付报告为准。

- 其他限制：未连接真实生产服务器、未使用真实 ACME 公网 CA 凭据或生产签名私钥；公网 ACME 续签由本地 Pebble 测试 CA 覆盖协议与回滚路径。性能仅完成最终制品 Go `--version` 启动基线（20 次中位 46.85 ms，共享宿主负载），Bash/Go 端到端安装/配置/状态/内存对照未执行（见 `10-PERFORMANCE.md`）。
- 历史章节中旧提交/旧分支数字仅作历史记录，以本文件及 `05-FEATURE-PARITY-STATS.json` 为准。
