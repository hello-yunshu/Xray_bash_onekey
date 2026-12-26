# 状态：`.223` 真实 systemd 门禁（目录名保留历史标签 `-3047`）

- 本目录归档的是候选提交 `3047db05d73320edc38f1852d74ed1f41563ead3`（历史候选）在
  `.223`（Ubuntu 26.04.1 LTS / systemd 259）上的实跑结果：F01–F28 28/28 PASS、
  L0 83/83 MATCH、real-root 8/8 PASS；二进制 SHA256 `2bfb6ad8…`。
- **未在最终候选 F（`c1f76783f817581d439bc4c2b35e58788dcba9c2`）上重跑。**
  阻断原因：本轮执行环境（云主机）无法切换到 Mac 客户端（`manage_environment switch`
  返回 `SANDBOX_UNAVAILABLE`），因此无法通过其 ssh 配置访问 `.223`；云主机本身无
  root/systemd，且与 `.223` 网络不通。
- 本轮仅完成归档自洽性修复：`inventory/` 中的符号链接已改为真实普通文件副本或列入
  `inventory/EXCLUSIONS.md`；`inventory/checksums.sha256`、`SHA256SUMS` 与
  `EVIDENCE-MANIFEST.json` 由 `closure-evidence/measured-rework-20261224/regenerate_evidence_checksums.py`
  重新生成并 `sha256sum -c` 0 FAILED。哈希修复不改变本目录证据的运行提交（仍为 3047）。
- 结论：该门禁**不能计为 F 上的实测证据**，属于未完成项。
