# 状态：arm64 QEMU 验收（目录名保留历史标签 `-3047`）

- 本目录归档的是候选提交 `3047db05d73320edc38f1852d74ed1f41563ead3`（历史候选）的
  arm64 制品（`idleleo-linux-arm64` `6934cdac…`、`idleleo-recover-linux-arm64`
  `9ca33737…`）在 `.87` QEMU TCG aarch64 Ubuntu 24.04.5 guest 上的验收结果：仅
  `--version/--help`、未安装根 status、真实 root `backup create/verify/dry-run`、
  隔离 disposable root 的完整 `backup restore --yes`、recover 负路径；真实 root
  `backup restore --yes` 在纯 TCG 早期启动因 30s service apply 超时回滚，**未通过**。
- **未在最终候选 F（`c1f76783f817581d439bc4c2b35e58788dcba9c2`）上重跑，且真实
  root restore 仍未通过 → 本项为 PARTIAL（部分验收），不计入 100% 通过口径。**
  阻断原因：本轮执行环境（云主机）无法切换到 Mac 客户端（`manage_environment switch`
  返回 `SANDBOX_UNAVAILABLE`），无法通过其 ssh 配置访问 `.87` 与 QEMU。
- 本轮仅完成归档自洽性修复：`env.txt` 的 `serial_log_sha256` 按归档中的 `serial.log`
  重算为 `141d088b…`；`SHA256SUMS` 与 `EVIDENCE-MANIFEST.json` 由
  `closure-evidence/measured-rework-20261224/regenerate_evidence_checksums.py`
  生成并 `sha256sum -c` 0 FAILED。
- 结论：该门禁**不能计为 F 上的实测证据**，属于未完成项。
