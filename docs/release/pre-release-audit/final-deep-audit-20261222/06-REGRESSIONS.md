# 06 — 回归与复测汇总（第八轮审计退回修正）

- 本轮产品候选：`4be66828eced67b47cfac8ca1037d09e042b9f95`；二进制：`/tmp/gates-r9-idleleo`，SHA256 `2cb4efa8e41f4b4c3613541e0f137a246fcc534b4a86c92913372432541ac1ad`
- 验证时序：先完成代码等价实现并提交产品候选，随后在干净隔离环境重跑全量 Go 测试、gofmt/vet/i18n、Native L0 与 F01–F28；最后更新矩阵/统计/逐行索引并用 `recompute_stats.py --verify` 校验。旧候选 `2a161ed4d` 的 `VM7/` 历史记录已在发布前清理中移除，本轮最终证据在 `VM8/`。

## 全量门禁结果（本轮产品候选）

| 门禁 | 命令/范围 | 结果 | 证据 |
|---|---|---|---|
| 格式 | `gofmt -l internal cmd` | 无输出（通过） | VM 实跑 |
| 静态检查 | `go vet ./cmd/... ./internal/...` | 通过 | VM 实跑 |
| i18n 用户消息 | `python3 i18n/tools/check_go_user_messages.py` | 通过（186 product Go sources，0 findings） | VM 实跑；allowlist 新增 11 条均经分类核对 |
| i18n catalog | `python3 i18n/tools/translate_go.py --check` | 通过（1707 messages） | VM 实跑 |
| Go 全量测试 | rootless user+net+mount 命名空间（过滤 xray 账户、空 `/etc/idleleo`、dummy 192.0.2.10），`go test ./internal/... ./cmd/... -count=1 -v` | **33 包 ok / 0 FAIL**，rc=0（日志 4321 行） | `test-output-full-clean.log`、`test-output.log` |
| Native L0 | `run_parity.py --require-live --native-go-dir <clean P> --native-package ./cmd/parity-adapter --require-package github.com/hello-yunshu/Xray_bash_onekey/internal/compat --adapter-require-package .../internal/compat --require-native-l0` | **LIVE_PINNED_CLEAN: 83/83 MATCH; SOURCE_BUILT_NATIVE_GO_L0; release_certified=False** | `VM8/l0.log`、`VM8/l0/functional_parity.json`（`productCommit=4be66828eced67b47cfac8ca1037d09e042b9f95`，adapter sha `78a0751305770ef91b95e8c7499bd4940b6075e0fdac28d11f9348dd04f2e91b`） |
| F01–F28 | `run_gate_inventory.py --go-bin /tmp/gates-r9-idleleo --bash-repo /tmp/bashpin --product-commit 4be66828eced67b47cfac8ca1037d09e042b9f95 --out VM8/f-inventory` | **PASS=28 FAIL=0 BLOCKED=0** | `VM8/f.log`、`VM8/f-inventory/summary.json`（manager sha `2cb4efa8...`，euid=0，Bash oracle `380175139...`） |
| 矩阵统计 | `python3 recompute_stats.py --verify` | **MATCHES**；406 行，FE 322 / FB 16 / ID 68 / PARTIAL 0，`open_total=0`（P0–P3 均为 0） | `stats.json`、`05-FEATURE-PARITY-STATS.json`；C-256/C-315 于 2026-12-24 经用户批准为 ID |
| 锚点/引用核对 | `python3 work/P2P3-final/verify_refs.py` | anchors=124、anchor_refs=124、targets=120、distinct_tests=172、source_paths=137、errors=0 | `work/P2P3-final/verify_refs.py` |

## 回归要点

- 本轮新增行为回归：C-158（`rill verify-static` 静态校验与 F22 `verify`→`verify-live` 转发保持）、C-288（`net public` 公网回显分类）、C-274（`xray target-probe` TLS/HTTP2/redirect 探测）均有单测与 CLI 测试；在 F22 中确认 `rill verify` 仍按原夹具转发 `verify-live`，未修改夹具。
- F 运行环境：必须显式传 `IDLELEO_XRAY_BIN=/opt/xray/xray` 与 `IDLELEO_GEO_DIR=/opt/idleleo-geodata`；否则 F01 清理会删除被优先选中的 `/usr/local/bin/xray` 并导致自身失败，F21 也会因缺少 GeoData 目录而 BLOCKED。这是夹具/环境路径问题，不是产品回归。
- F01–F28 既有夹具期望未修改：`git diff --stat c3b24bdb8 HEAD -- tests/go-parity/parity/features` 为空。
- 此前已验证的 114 个通过项未整体回退；C-035/C-088/C-097/C-125/C-126/C-146/C-155 等既有整改仍保留，详见 `12-FIXES-AND-RETEST.md`。
- 残留边界见 `13-REMAINING-LIMITATIONS.md`；不得以本机 VM 单测/隔离命名空间结果冒充真实公网实测。
