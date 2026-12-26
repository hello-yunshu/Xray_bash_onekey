# 状态：`.87` GATE-02 迁移门禁（候选 F 实测，完成）

- 候选提交 F：`c1f76783f817581d439bc4c2b35e58788dcba9c2`（tree `b475048561a31d546684a72f1c54b2319dec5c45`）。
- 环境：`.87` WSL2 内 QEMU/KVM 独立 Ubuntu 24.04.5 x86_64 VM（`vm-info.txt`）。
- 制品：F 的 amd64 制品 `idleleo-linux-amd64`，SHA256
  `0e6b3755f6d3db155d7e7184af1e407847f10bde34dcbfe1a8dff5a5c722a96c`（与 F `final-build/SHA256SUMS` 一致）。
- 结果：六步全部 rc=0 —— Bash v3.3.7 基线快照 → Go `--keep-config` takeover1 →
  `backup create` → `backup verify` → `backup restore`（不删除既有托管符号链接）→
  Bash 回滚 → 二次 Go takeover2（幂等）；见 `summary.txt` 与各 `*.rc` / `*.json`。
- 证据清单由 `regenerate_evidence_checksums.py` 生成并 `sha256sum -c` 0 FAILED。
  本目录即 F 的实测证据，不是历史 3047 运行。
- 清洗记录：`bash-install.log` 含 apt 输出 ANSI 颜色/进度控制序列，已按相同 ANSI 规则清洗为纯文本后重新生成清单；六步结果与 rc 不变。
