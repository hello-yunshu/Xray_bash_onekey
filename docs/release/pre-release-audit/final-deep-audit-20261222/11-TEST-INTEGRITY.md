# 11 — 测试与证据真实性（第八轮审计退回修正）

- 产品候选：`4be66828eced67b47cfac8ca1037d09e042b9f95`；二进制 SHA256：`2cb4efa8e41f4b4c3613541e0f137a246fcc534b4a86c92913372432541ac1ad`；L0 adapter SHA256：`78a0751305770ef91b95e8c7499bd4940b6075e0fdac28d11f9348dd04f2e91b`
- 当前审计分支在候选之后仅有 docs-only 变更；代码树相对候选无差异（`git diff 4be66828eced67b47cfac8ca1037d09e042b9f95..HEAD -- internal cmd tests docker i18n go.mod go.sum` 为空）。

## 红线与完整性核查

| 项目 | 结论 | 证据 |
|---|---|---|
| F01–F28 夹具期望未修改 | 通过 | `git diff --stat c3b24bdb8 HEAD -- tests/go-parity/parity/features` 为空；本轮未修改任何 F 夹具文件或断言 |
| 模板/占位证据 | 无 | 120 个目标行在 `VERIFICATION.md` 均有独立 `### C-xxx` 索引（状态、代码位置、测试名/命令、断言要点、真实复测结果、修复提交、证据路径）；`C-274/C-295/C-296/C-380` 恢复行也补齐锚点 |
| i18n 门禁 | 通过 | `check_go_user_messages.py` 186 product Go sources / 0 findings；`translate_go.py --check` 1707 messages；`i18n/go/user_messages.json` 新增 11 条均属 machine/internal-error 分类 |
| 证据绑定候选 | 通过 | `VM8/l0/functional_parity.json`：`productCommit=4be66828eced67b47cfac8ca1037d09e042b9f95`、`goBinSha256=78a0751305770ef91b95e8c7499bd4940b6075e0fdac28d11f9348dd04f2e91b`、83/83 MATCH；`VM8/f-inventory/summary.json`：`productCommit=4be66828eced67b47cfac8ca1037d09e042b9f95`、`manager.sha256=2cb4efa8e41f4b4c3613541e0f137a246fcc534b4a86c92913372432541ac1ad`、PASS=28 |
| 旧证据隔离 | 通过 | `VM7/` 保留为上一轮旧候选历史证据，不用于本轮最终绑定；本轮引用均为 `VM8/` 与新的 `test-output-full-clean.log` |
| 矩阵统计可重算 | 通过 | `recompute_stats.py --verify` → `MATCHES`；406 行，FE 322 / FB 16 / ID 68 / PARTIAL 0，`open_total=0`（P0–P3 均为 0） |
| 10 项返工状态真实 | 通过 | 8 项等价/更优实现为 FE/FB；C-256、C-315 于 2026-12-24 经用户明确批准按 Go 现有设计作为 `INTENTIONAL_DIFFERENCE`，矩阵结果与统计已同步，批准依据见 `docs/release/pre-release-audit/15-P2-P3-FINAL-DISPOSITIONS.md`；不改代码、不发布 |
| 关闭行未解决措辞 | 通过 | 排除 ID/PARTIAL 行后，对 `Go默认行为/差异`/`用户影响`/`复测结果` 扫描“未发现/未见/未确认/无等价/外部 bundle 承担/无对应入口/待确认”等，0 命中 |
| 锚点与引用真实性 | 通过 | `verify_refs.py`：124 个定义锚点、124 处引用、120 个目标行全部自锚定；172 个引用测试名均在 `test-output-full-clean.log` 出现；137 个源码/证据路径均存在；10 个返工修复提交均存在且触及对应源码/测试路径；C-034 证据路径已改为真实 `docs/release/pre-release-audit/15-P2-P3-FINAL-DISPOSITIONS.md` |
| 清理隔离 | 通过 | 全量 Go 测试在 rootless 命名空间、空 `/etc/idleleo`、过滤 xray 的 passwd/group 下运行，结束后环境恢复；不依赖真实主机配置 |
| 不修改环境/主分支 | 通过 | 未改 main、未打 tag/Release、未 force-push、未使用生产私钥 |

## 最终验证摘要

- `gofmt` 无输出；`go vet` 通过；i18n 两项通过。
- 全量 Go 测试：33 包 `ok`，0 `FAIL`，rc=0，日志 `work/P2P3-final/test-output-full-clean.log`（4321 行，同步为 `test-output.log`）。
- L0：`LIVE_PINNED_CLEAN: 83/83 MATCH; SOURCE_BUILT_NATIVE_GO_L0; release_certified=False`。
- F 门禁：`PASS=28 FAIL=0 BLOCKED=0`（F01–F28）。
- 独立复核：见 `work/P2P3-final/REVIEW.md`（第八轮独立复核结果以该文件最终记录为准）。
