# 状态：`.87` GATE-02 迁移门禁（目录名保留历史标签 `-3047`）

- 本目录归档的是候选提交 `3047db05d73320edc38f1852d74ed1f41563ead3`（历史候选）在
  `.87` WSL2 内 QEMU/KVM 独立 Ubuntu 24.04 x86_64 VM 上的 GATE-02 全链路结果
  （六步 rc=0；二进制 SHA256 `2bfb6ad8…`）。
- **未在最终候选 F（`c1f76783f817581d439bc4c2b35e58788dcba9c2`）上重跑。**
  阻断原因：本轮执行环境（云主机）无法切换到 Mac 客户端（`manage_environment switch`
  返回 `SANDBOX_UNAVAILABLE`），无法通过其 ssh 配置访问 `.87`。
- 本轮仅完成归档自洽性修复：`SHA256SUMS` 与 `EVIDENCE-MANIFEST.json` 由
  `closure-evidence/measured-rework-20261224/regenerate_evidence_checksums.py`
  按当前归档内容重新生成并 `sha256sum -c` 0 FAILED（此前 `bash-install.log` 因
  ANSI 清理导致哈希失配）。
- 结论：该门禁**不能计为 F 上的实测证据**，属于未完成项。
