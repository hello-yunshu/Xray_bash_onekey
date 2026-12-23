# 06 — 回归与复测汇总（第六轮最终）

- 最终代码候选：`2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea`；干净 worktree：`p2p3-r8`；二进制 SHA256：`b1c50a9e4080e3720f9335788e40001942c2fb7fa5494b1773109f8aac860888`
- 验证时序：先对 `b3b8788a2` 跑全量门禁，再提交 `2a161ed4d` 的 F14 文案修正，随后重新构建最终二进制并在同一干净候选上重跑以下全部门禁。

## 全量门禁结果（最终候选）

| 门禁 | 命令/范围 | 结果 | 证据 |
|---|---|---|---|
| 格式 | `gofmt -l internal cmd` | 无输出（通过） | VM 实跑 |
| 静态检查 | `go vet ./cmd/... ./internal/...` | 通过 | VM 实跑 |
| i18n 用户消息 | `python3 i18n/tools/check_go_user_messages.py` | 通过（183 product Go sources，0 findings） | VM 实跑；allowlist stale 条目已于 `b3b8788a2` 删除 |
| Go 全量测试 | 干净隔离命名空间（root + 空 `/etc/idleleo` + 过滤 xray 账户），`go test ./internal/... ./cmd/... -count=1 -v` | **33 包 ok / 0 FAIL**，rc=0 | `test-output-full-clean.log`、`test-output.log` |
| Native L0 | `run_parity.py --require-live --native-go-dir p2p3-r8 --require-package .../internal/service --adapter-require-package .../internal/compat --require-native-l0` | **LIVE_PINNED_CLEAN 83/83 MATCH**；SOURCE_BUILT_NATIVE_GO_L0；release_certified=False | `VM7/l0.log`、`VM7/l0/functional_parity.json`（productCommit=`2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea`，adapter sha256=`1ca61188a1926a08fa45e8f5efc64acd423035cdb8b6b28463332996c433bf08`） |
| F01–F28 | `run_gate_inventory.py --go-bin /tmp/gates-r8-idleleo --product-commit 2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea --bash-repo /tmp/bashpin --out VM7/f-inventory` | **F01–F28 全部 PASS；PASS=28 FAIL=0 BLOCKED=0** | `VM7/f.log`、`VM7/f-inventory/summary.json` 与各 F 目录日志 |

## 回归要点

- F11（systemd restart 后 journal 计数）在清理 VM 历史 journal（`journalctl --rotate && journalctl --vacuum-time=1s`）后通过；原因是旧 journal 中历史 F11 marker 超过 500 行窗口导致计数漂移，属测试环境日志窗口问题，非产品缺陷。
- F01 使用显式 `IDLELEO_XRAY_BIN=/opt/xray/xray`，避免 fixture 先解析 `/usr/local/bin/xray` 后 cleanup 将其删除导致 `stat` 失败；F21 使用 `IDLELEO_GEO_DIR=/opt/idleleo-geodata`。
- F14 原始夹具要求自动更新 degradation 文本包含 `retained`；最终文案为“components without a configured channel have their installed version retained and report degraded”，同时不声称旧 cron 保留，满足原夹具且符合 C-035 真实实现。
- F01–F28 既有夹具期望未修改：`git diff --stat c3b24bdb8 HEAD -- tests/go-parity/parity/features` 输出为空；`b111ce6b6^` 对比亦为 0。
- 其余边界（真实公网 ACME/入站、物理 arm64/VPS、多发行版、真实公网数据面）仍见 `13-REMAINING-LIMITATIONS.md`，不以本机 VM 单测/隔离命名空间结果冒充真实公网实测。
