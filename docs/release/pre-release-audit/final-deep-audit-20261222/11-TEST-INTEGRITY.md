# 11 — 测试与证据真实性（最终）

- 最终代码候选：`2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea`；二进制 SHA256：`b1c50a9e4080e3720f9335788e40001942c2fb7fa5494b1773109f8aac860888`；L0 adapter SHA256：`1ca61188a1926a08fa45e8f5efc64acd423035cdb8b6b28463332996c433bf08`
- 当前审计分支已冻结代码提交与验证证据；矩阵/文档在后续文档提交落盘，代码树与候选一致（`git diff 2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea..HEAD -- internal cmd tests docker i18n go.mod go.sum` 为空）。

## 红线与完整性核查

| 项目 | 结论 | 证据 |
|---|---|---|
| F01–F28 夹具期望未修改 | 通过 | `git diff --stat c3b24bdb8 HEAD -- tests/go-parity/parity/features` 为空；`71784ec3e` 仅恢复原夹具，后续提交未触碰 features |
| 模板/占位证据 | 无 | 上轮 `e9310bf52` 的 120 行统一 FULL_EQUIVALENT 与模板证据被废弃；最终矩阵逐行重新给出源码位置、测试名、断言与提交 |
| `check_go_user_messages.py` | 通过 | 183 product Go sources / 0 findings；`b3b8788a2` 删除 nginxtls stale allowlist 条目 `mode=%s version=%s file=%s\n` |
| 证据绑定候选 | 通过 | `functional_parity.json` 的 `productCommit=2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea`、`goBinSha256=1ca61188a1926a08fa45e8f5efc64acd423035cdb8b6b28463332996c433bf08`；`f-inventory/summary.json` 的 `productCommit=2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea`、`goBinSha256=b1c50a9e4080e3720f9335788e40001942c2fb7fa5494b1773109f8aac860888` |
| 矩阵统计可重算 | 通过 | `recompute_stats.py --verify` → `MATCHES`；406 行，FE 315 / FB 15 / ID 76，open_total=0 |
| 关闭行未解决措辞 | 通过 | 全表扫描关闭行（Go默认行为/差异、用户影响、复测结果）无“未发现/部分/无等价/外部 bundle 承担/待确认/未见/无对应入口/未确认”等验收禁用措辞 |
| 引用测试名真实性 | 通过 | 矩阵引用的全部 `Test*` 函数均存在于仓库 `internal/**` 或 `tests/**`（自动核对 0 missing） |
| 清理隔离 | 通过 | 全量 Go 测试在 root + 临时 `/etc/idleleo` + 过滤 xray 的 passwd/group bind mount 下运行，结束后卸载恢复；不依赖真实主机配置 |
| 不修改环境/主分支 | 通过 | 未改 main、未打 tag/Release、未 force-push、未使用生产私钥 |

## 最终验证摘要

- `gofmt` 无输出；`go vet` 通过；i18n 通过。
- 全量 Go 测试：33 包 `ok`，0 `FAIL`，日志 `work/P2P3-final/test-output-full-clean.log`（同步为 `test-output.log`）。
- L0：`LIVE_PINNED_CLEAN: 83/83 MATCH; SOURCE_BUILT_NATIVE_GO_L0; release_certified=False`。
- F 门禁：`PASS=28 FAIL=0 BLOCKED=0`（F01–F28）。
- 独立复核：见 `work/P2P3-final/REVIEW.md` 与本文件后续记录。
