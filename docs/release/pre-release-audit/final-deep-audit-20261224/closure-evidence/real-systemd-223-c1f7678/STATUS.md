# 状态：`.223` 真实 systemd 门禁（候选 F 实测，完成）

- 候选提交 F：`c1f76783f817581d439bc4c2b35e58788dcba9c2`（tree `b475048561a31d546684a72f1c54b2319dec5c45`）。
- 环境：`.223` Ubuntu 26.04.1 LTS / systemd 259 / x86_64；使用 F 源码在该机用 go1.27.4 重新构建的 amd64 制品
  （`idleleo-linux-amd64` SHA256 `0e6b3755f6d3db155d7e7184af1e407847f10bde34dcbfe1a8dff5a5c722a96c`，
  与 F `final-build/SHA256SUMS` 完全一致）。
- 结果：F01–F28 `PASS=28 FAIL=0 BLOCKED=0`（`inventory/`，`inventory-final.log`）；
  L0 `83/83 MATCH`（`l0/`，`l0.log`，`SOURCE_BUILT_NATIVE_GO_L0`，`productCommit=c1f76783f…`）；
  real-root `PASS (8 passed, 0 failed)`（`realroot.log`、`realroot-result.json`，exit 0）。
- 证据清单由 `regenerate_evidence_checksums.py` 生成并 `sha256sum -c` 0 FAILED；
  符号链接处理见 `inventory/EXCLUSIONS.md`。本目录即 F 的实测证据，不是历史 3047 运行。
- 清洗记录：`inventory/F23/commands.log` 与 `stdout.txt` 的 PTY 交互输出含原始 `ESC[2J ESC[H` 终端控制序列；已按 `run_measured_probes.py` 相同的 ANSI 清洗规则去除控制序列（正文、判定与 rc 不变），再生成清单。
