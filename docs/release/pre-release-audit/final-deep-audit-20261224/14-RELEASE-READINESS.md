# 14 发布就绪与最终裁决

## 1. 结论

**本地/隔离收口候选：Conditional GO（禁止发布，不执行任何发布动作）。**

- 分支：`fix/final-deep-audit-20261224-measured-rework`（基于 `5f24f2356`），最终产品代码提交：`427025bc9de928e8dbfc4969c16a9bad9cd06367`；相对共同基线 `2e3ea25b0` 新增提交为 `427025bc9`（前序 `eb23164f5`、`1113bdb4b`、`5f24f2356` 保持）。
- 矩阵：452 行 / 447 适用项；`EQUIVALENT 381`、`BETTER 17`、`INTENTIONAL_DIFFERENCE 49`、`NOT_APPLICABLE 5`；`PARTIAL/PENDING/UNVERIFIED` 均 0；P0–P3 未解决 0。
- 覆盖率：`Evidence Level` 实测 447 / 未验证 5（仅 NOT_APPLICABLE 说明行）/ 静态推断 0；适用项实测覆盖率 447/447=100.0%；`python3 recompute_stats.py` 输出 **MATCHES 05-FEATURE-PARITY-STATS.json**。
- 证据：`closure-evidence/measured-rework-20261224/`（`measurement-results.json` `PASS=297 FAIL=0`；`tests/` 155 个定向重跑日志已于 2026-12-25 在最终产品提交上全部重放并通过；`environment.txt` 记录 `product_commit=427025bc9` 与统一二进制 SHA256：idleleo `00c421539a44fcf6cc41554d4777276882d4a06f3a9d9a579177b665f2735a05`、recover `113efc99f995e88a177c513ae91c2e224d537e4cc8d587b66edcfa8ed2ee22ca`、candidate `e06dcf9dca8c4064727f61c87181ba8952a555e7d7dee06e22560381d5d468ca`、parity-adapter `425fb15dd6bb216315066956426380a281510f5955c2928ba4b168849d17e5e1`；`gates/` 门禁日志）。
- 最终制品：`work/final-build-rework-20261224/`（小型 manifest/SHA256SUMS/build.log 已归档到 `closure-evidence/measured-rework-20261224/final-build/`，二进制留在 work/ 不提交仓库），`manifest.json`：`sourceCommit=427025bc9de928e8dbfc4969c16a9bad9cd06367`、`version=0.3.0-rc.3-measured-rework-20261224`、`goVersion=go1.27.4`；SHA256SUMS 与 manifest 一致：
  - `idleleo-linux-amd64` `3b621490a28331f6cfb1c265584be050f657f9f53e3e06b77b7214397796be80`
  - `idleleo-linux-arm64` `638215313c0a86dc28bf31ea6c2c3453416dfb829d16d9ba5e7d3bfff64ca135`
  - `idleleo-recover-linux-amd64` `26304d22cf947a428245222d36d6095d1f032c383296d4efa36081a68fd4bc33`
  - `idleleo-recover-linux-arm64` `e3f2469f1bb101d56f7da0566556e450db60c27530277ccf2f57573e05ea7a91`
- 本地门禁：`closure-evidence/measured-rework-20261224/gates/` 下 `gofmt.log`、`go-vet.log`、`go-test-all.log`、`i18n.log`、`evidence-hygiene.log`、`recompute-stats.log`、`git-diff-check.log`；结果以这些最终日志为准。产品修复保留并复测 `eb23164f5`（C-037/C-388）、C-315、N-01/N-03/N-17、F20、F25、备份恢复、无 ldflags 版本等；本轮实现 C-107 与 N-14（`427025bc9`）。
- 外部资源验证：SEC-01 已重新拉取最新外部 Nginx `v2026.12.22.7918`，Ed25519 验签与两个架构资产/清单 SHA256 全部通过，日志 `closure-evidence/measured-rework-20261224/sec01-live/verify.log`；未来持续签名校验仍属外部流水线职责。
- 真实环境阻塞：`.223` systemd F01–F28/real-root、`.87` QEMU/KVM 迁移、QEMU arm64 完整验收、远端 GitHub CI；本云主机无主机访问、QEMU/容器工具或 GitHub 凭据，未执行；`closure-evidence/real-systemd-223-final/`、`closure-evidence/gate02-vm87/` 与 `closure-evidence/sec01-live/` 下的旧 `3e95f7a67` 证据仅作历史基线保留，不计入最终产品提交实测；最小人工事项详见 `13-REMAINING-LIMITATIONS.md`。

## 2. 发布动作声明

未执行任何发布动作：**无 tag（含预发布）、无 Release、无 PR 合并、无默认安装渠道切换、未替换 Bash v3.3.7 默认入口**。未改写 Git 历史、未触碰旧审计目录 `01..19` 与 `final-deep-audit-20261222/`、未创建 `.bak/.orig` 备份文件。
