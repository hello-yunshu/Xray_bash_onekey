# 14 发布就绪与最终裁决

## 1. 结论

**局部完成 + 明确阻塞：本地证据已重绑 RELEASE_COMMIT 并通过本地门禁；真实外部环境门禁未执行，禁止发布，不执行任何发布动作，不宣称可发布。**

- 分支：`fix/final-deep-audit-20261224-measured-rework`；唯一最终候选提交（RELEASE_COMMIT）：`bd2338c3991da9352d66ae2fb541aaecfac71c34`；产品行为修复提交：`427025bc9de928e8dbfc4969c16a9bad9cd06367`（保留前序 `eb23164f5`、`1113bdb4b`、`5f24f2356`）。
- 矩阵：452 行 / 447 适用项；`EQUIVALENT 381`、`BETTER 17`、`INTENTIONAL_DIFFERENCE 49`、`NOT_APPLICABLE 5`；`PARTIAL/PENDING/UNVERIFIED` 均 0；P0–P3 未解决 0。
- 覆盖率：`Evidence Level` 实测 447 / 未验证 5（仅 NOT_APPLICABLE 说明行）/ 静态推断 0；适用项实测覆盖率 447/447=100.0%；`python3 recompute_stats.py` 输出 **MATCHES 05-FEATURE-PARITY-STATS.json**。
- 证据：`closure-evidence/measured-rework-20261224/`（`measurement-results.json`/`full-run.log` `PASS=297 FAIL=0`；`tests/` 155 条精准定向重放日志与 `tests_summary.json` 155/155 PASS、0 SKIP、0 unfiltered，均在 RELEASE_COMMIT 干净树运行；`environment.txt` 记录 `release_commit=bd2338c3991da9352d66ae2fb541aaecfac71c34` 与统一构建二进制 SHA256：idleleo `f447a3018fe81182b4c5b742ed3204e0edebe4b0acc7c4056973b0b4d8b3a90f`、recover `db700ad82ba906330c457f383b101d5edaefbb1bfa86622cd0ee9bfa2abccd03`、candidate `e06dcf9dca8c4064727f61c87181ba8952a555e7d7dee06e22560381d5d468ca`、parity-adapter `425fb15dd6bb216315066956426380a281510f5955c2928ba4b168849d17e5e1`、pebble `6556c7756e8222eade4ec83db7e28c85f780ad5556b068b5182643125ea4060c`；`gates/` 门禁日志含独立 archive i18n 与外部阻塞原始错误）。
- 最终制品：`work/final-build-rework-20261225/`（manifest/SHA256SUMS/build.log 已归档到 `closure-evidence/measured-rework-20261224/final-build/`，二进制留在 work/ 不提交仓库），`manifest.json`：`sourceCommit=bd2338c3991da9352d66ae2fb541aaecfac71c34`、`version=0.3.0-rc.3-measured-rework-20261225`、`goVersion=go1.27.4`；SHA256SUMS 与 manifest 一致：
  - `idleleo-linux-amd64` `de536d3934304a6a1870e3e18668738fdb6836b6379594fc2b51bd30ccc5dffa`
  - `idleleo-linux-arm64` `453b1fc8f515013680077432525fa79b1298dab5ef8f111fc423509d7b478224`
  - `idleleo-recover-linux-amd64` `d7203f5b3b4170a5a4fc8f647aa762e805cd411ff7bb9280798c0a221046d2ac`
  - `idleleo-recover-linux-arm64` `9ca337379228c63e0b7afec300324c3dfabc8a4d354a3eb3fc1efa62d7a3cb61`
- 本地门禁：`closure-evidence/measured-rework-20261224/gates/` 下 `gofmt.log`、`go-vet.log`、`go-test-all.log`、`targeted-regressions.log`、`i18n-check-messages.log`、`i18n-translate-check.log`、`i18n-unittest.log`、`i18n-archive-standalone.log`、`evidence-hygiene.log`、`recompute-stats.log`、`recompute-write.log`、`git-diff-check.log`、`git-status-snapshot.log`、`external-blockers.log`；结果以这些最终日志为准。产品行为修复保留并复测 `427025bc9` 的 C-107/N-14 与 `eb23164f5`（C-037/C-388）、C-315、N-01/N-03/N-17、F20、F25、备份恢复、无 ldflags 版本等；35 条原无 `-run` 定向测试行与 C-053 改为全锚定精确过滤并在 RELEASE_COMMIT 上 155/155 PASS。
- 外部资源验证：SEC-01 已于 2026-12-25T07:38:31Z 重新拉取最新外部 Nginx `v2026.12.22.7918`（绑定 RELEASE_COMMIT），Ed25519 验签与两个架构资产/清单 SHA256 全部通过，日志 `closure-evidence/measured-rework-20261224/sec01-live/verify.log`；未来持续签名校验仍属外部流水线职责。
- 真实环境阻塞：`.223` systemd F01–F28/real-root、`.87` QEMU/KVM 迁移、QEMU arm64 完整验收、远端 GitHub CI；本云主机无主机访问、QEMU/容器工具或 GitHub 凭据，未执行（原始检查错误见 `gates/external-blockers.log`）；`closure-evidence/real-systemd-223-final/`、`closure-evidence/gate02-vm87/` 下的旧 `3e95f7a67` 证据仅作历史基线保留，不计入 RELEASE_COMMIT `bd2338c3991da9352d66ae2fb541aaecfac71c34` 实测；最小人工事项详见 `13-REMAINING-LIMITATIONS.md`。

## 2. 发布动作声明

未执行任何发布动作：**无 tag（含预发布）、无 Release、无 PR 合并、无默认安装渠道切换、未替换 Bash v3.3.7 默认入口**。未改写 Git 历史、未触碰旧审计目录 `01..19` 与 `final-deep-audit-20261222/`、未创建 `.bak/.orig` 备份文件。
