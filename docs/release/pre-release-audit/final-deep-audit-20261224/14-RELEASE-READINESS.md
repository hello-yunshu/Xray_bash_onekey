# 14 发布就绪与最终裁决

## 1. 结论

**本地及真实环境证据已绑定最终候选提交并通过；GATE-05 GitHub CI 结果见 PR #254 与最终报告。不执行任何发布动作，不宣称可发布。**

- 分支：`fix/final-deep-audit-20261224-measured-rework`；唯一最终候选提交（RELEASE_COMMIT）：`3047db05d73320edc38f1852d74ed1f41563ead3`；产品行为修复提交：`427025bc9de928e8dbfc4969c16a9bad9cd06367`、`3047db05d73320edc38f1852d74ed1f41563ead3`（相对共同基线 `2e3ea25b0` 保留前序修复）。
- 矩阵：452 行 / 447 适用项；`EQUIVALENT 381`、`BETTER 17`、`INTENTIONAL_DIFFERENCE 49`、`NOT_APPLICABLE 5`；`PARTIAL/PENDING/UNVERIFIED` 均 0；P0–P3 未解决 0；`authorizedIntentional=49`（N11×1、R11×33、USER-APPROVED×15）。
- 覆盖率：`Evidence Level` 实测 447 / 未验证 5（仅 NOT_APPLICABLE 说明行）/ 静态推断 0；适用项实测覆盖率 447/447=100.0%；`python3 recompute_stats.py` 输出 **MATCHES 05-FEATURE-PARITY-STATS.json**。
- 证据：`closure-evidence/measured-rework-20261224/`（`measurement-results.json`/`full-run.log` `PASS=297 FAIL=0`；`tests/` 155 条精准定向日志与 `tests_summary.json` 155/155 PASS、0 SKIP、0 unfiltered；`environment.txt` 记录 `release_commit=3047db05d73320edc38f1852d74ed1f41563ead3` 与探针构建二进制 SHA256：idleleo `261f378dc82a4eb40a57ce5d31a7f0da3cb68ee332f5ac2c16292e4f76841167`、recover `db700ad82ba906330c457f383b101d5edaefbb1bfa86622cd0ee9bfa2abccd03`、candidate `a9ff144b3b5e4e1f82b36578282517d17090cb377a298c875a77d5640824ef5f`、parity-adapter `425fb15dd6bb216315066956426380a281510f5955c2928ba4b168849d17e5e1`、pebble `6556c7756e8222eade4ec83db7e28c85f780ad5556b068b5182643125ea4060c`；`gates/` 门禁日志与 `sec01-live/verify.log`）。
- 最终制品：`work/final-build-rework-20261225/`（manifest/SHA256SUMS/build.log 已归档到 `closure-evidence/measured-rework-20261224/final-build/`，二进制留在 work/ 不提交仓库），`manifest.json`：`sourceCommit=3047db05d73320edc38f1852d74ed1f41563ead3`、`version=0.3.0-rc.3-measured-rework-20261225`、`goVersion=go1.27.4`；SHA256：
  - `idleleo-linux-amd64` `2bfb6ad8cce4c6861a1acab2e49b03fc9388d9948cd420fa1429940c5b3aaef0`
  - `idleleo-linux-arm64` `6934cdac4f3e3075197fdee2deec950b2648743a3a973f25aaaec42e9588bf37`
  - `idleleo-recover-linux-amd64` `d7203f5b3b4170a5a4fc8f647aa762e805cd411ff7bb9280798c0a221046d2ac`
  - `idleleo-recover-linux-arm64` `9ca337379228c63e0b7afec300324c3dfabc8a4d354a3eb3fc1efa62d7a3cb61`
- 本地门禁：`closure-evidence/measured-rework-20261224/gates/` 下 `gofmt.log`、`go-vet.log`、`go-test-all.log`、`i18n-check-messages.log`、`i18n-translate-check.log`、`i18n-unittest.log`、`i18n-archive-standalone.log`、`evidence-hygiene.log`、`recompute-stats.log`、`git-diff-check.log`、`git-status-snapshot.log` 均 rc=0；产品行为修复保留并复测 C-107/N-14、C-315、N-01/N-03/N-17、F20、F25、备份恢复（含 `3047db05d` 托管符号链接修复）、无 ldflags 版本等；155/155 定向测试 PASS。
- 真实环境：`.223` 真实 systemd F01–F28 `PASS=28 FAIL=0 BLOCKED=0`、L0 `83/83 MATCH`、real-root `PASS (8 passed, 0 failed)`（`closure-evidence/real-systemd-223-3047/`）；`.87` 独立 KVM VM GATE-02 六步全 rc=0（`closure-evidence/gate02-vm87-3047/`）；`.87` QEMU TCG arm64 Ubuntu 24.04.5 真实二进制功能验收通过（`closure-evidence/arm64-qemu-87-3047/`，含 `serial.log` 与 guest 日志；真实 root restore 的 TCG 30s service apply 超时边界见 `summary.md`）。
- 外部资源验证：SEC-01 已于 2026-12-25T14:19:45Z 重新拉取最新外部 Nginx `v2026.12.22.7918`（绑定 RELEASE_COMMIT），Ed25519 验签与两个架构资产/清单 SHA256 全部通过，日志 `closure-evidence/measured-rework-20261224/sec01-live/verify.log`；未来持续签名校验仍属外部流水线职责。
- GATE-05：分支推送与 GitHub Actions 结果由最终交付报告记录；PR #254 保持 OPEN，未合并。

## 2. 发布动作声明

未执行任何发布动作：**无 tag（含预发布）、无 Release、无 PR 合并、无默认安装渠道切换、未替换 Bash v3.3.7 默认入口**。未改写 Git 历史、未触碰旧审计目录 `01..19` 与 `final-deep-audit-20261222/`、未创建 `.bak/.orig` 备份文件。
