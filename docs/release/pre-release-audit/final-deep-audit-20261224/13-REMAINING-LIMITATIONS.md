# 13 剩余限制与真实外部阻塞

- 最终分支：`fix/final-deep-audit-20261224-measured-rework`；唯一最终候选提交（RELEASE_COMMIT）：`bd2338c3991da9352d66ae2fb541aaecfac71c34`；产品行为修复提交：`427025bc9de928e8dbfc4969c16a9bad9cd06367`。
- 矩阵统计：452 行、5 NOT_APPLICABLE、447 适用项；`EQUIVALENT 381`、`BETTER 17`、`INTENTIONAL_DIFFERENCE 49`；`Evidence Level` 实测 447、未验证 5（仅 NOT_APPLICABLE 说明行）、静态推断 0；适用项实测覆盖率 447/447=100.0%，`recompute_stats.py` MATCHES；未解决 P0–P3 均为 0。
- 本轮实测范围与边界：297 条探针 + 155 条精准定向测试均在 RELEASE_COMMIT `bd2338c3991da9352d66ae2fb541aaecfac71c34` 干净树/当前云主机隔离环境运行（155/155 PASS、0 SKIP、0 unfiltered）；使用临时 `--root`、用户+挂载/网络命名空间、真实 `/usr/sbin/nginx`（隔离 fixture）、本地 Pebble 测试 CA、本地 HTTP/gh/git mock、假 systemctl/apt-get/logrotate/iftop（仅用于隔离路径）。未使用生产 CA 凭据、生产签名私钥或付费云资源。
- **真实外部阻塞（本轮未能执行，不伪称通过）**：
  1. `.223` 真实 Ubuntu/Debian systemd 环境：本云主机无到 `.223` 的 SSH/主机访问（无 `~/.ssh`；SSH 探测连接超时，原始错误见 `gates/external-blockers.log`）；需用户在 `.223` 上部署最终 `idleleo` 二进制并执行 F01–F28、L0 83/83、real-root change acceptance，保存 `run.json` 与日志。最小人工事项：提供可访问的 `.223` 环境或上传二进制并执行仓库内 inventory 脚本。
  2. `.87` QEMU/KVM 独立 Ubuntu VM：当前环境无 `qemu-system-*`、`virsh`、`docker`、`systemd-nspawn`、`podman`，无 `.87` SSH 访问（连接超时，见 `gates/external-blockers.log`）；需在具备 KVM 的 `.87` 上执行 Bash v3.3.7 安装→备份→Go 迁移→回滚→幂等重跑并绑定 `427025bc9` 二进制。
  3. arm64 完整验收：当前环境无 QEMU arm64 用户态/系统模拟器；已构建 `idleleo-linux-arm64` 与 `idleleo-recover-linux-arm64`（manifest 中 SHA256），但未运行真实 arm64 功能验收。
  4. 远端 GitHub CI：无 GitHub 推送凭据/授权（`gh auth status` rc=1，见 `gates/external-blockers.log`），`origin` 为本地镜像；未创建/更新 PR、未触发 workflow；需有凭据的用户推送 `fix/final-deep-audit-20261224-measured-rework` 并查看 go-i18n/privacy/real-root/parity/Test Install/recompute 等 workflow。
  5. SEC-01 外部 Nginx release 持续签名：本轮已于 2026-12-25T07:38:31Z 在 `closure-evidence/measured-rework-20261224/sec01-live/` 重新拉取当前最新 `v2026.12.22.7918`（绑定 `bd2338c3991da9352d66ae2fb541aaecfac71c34`），完成 Ed25519 验签、manifest 与两个架构资产 SHA256 全量校验；未来每次发版的持续签名/定时复核仍属于外部流水线职责，建议保留发布门禁并在 CI 中定时执行同等验证。
- 其他未执行项：真实生产服务器连接、真实 ACME 公网签发（仅使用 Pebble 本地 CA）、生产签名私钥均禁止或不可用；已按边界保留为人工确认事项。
- 历史章节中旧提交/旧分支数字仅作历史记录，以本文件及 `05-FEATURE-PARITY-STATS.json` 为准。
