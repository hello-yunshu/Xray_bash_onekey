# 14 — 最终发布就绪裁决（书面建议，不执行任何发布动作）

- 审计标识：`final-deep-audit-20261224`；仓库 `hello-yunshu/Xray_bash_onekey`。
- 稳定基准 A：Bash `v3.3.7` `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc`（仍为默认入口，未切换）。
- 原审计基线：`8f51de4c4db07b43271857e3ae39bb8fe1b139db`；原审计分支 `audit/final-deep-audit-20261224` 保持 `3211c03fb` 未动。
- **历史收口分支**：`fix/final-deep-audit-20261224-closure`（基线提交 `2e3ea25b06b31ebabfdb1c2085c4eb25b99c7df2`）；**本轮实测覆盖率分支**：`fix/final-deep-audit-20261224-measured-coverage`，**产品修复提交**：`eb23164f517fd66fce5608b12921635e68c9b76a`（在 `2e3ea25b0` 之上唯一新增提交，修复 `xray cert status` 缺失 schedule 文件处理并补测试）；证据/文档随本分支提交。历史收口产品代码提交 `3e95f7a67a6103c7ee4b046829c9a5a9ce7a9c31`（备份恢复权限/daemon-reload 修复）与测试提交 `4af02b77136` 保持有效。相对 `8f51de4c4` 新增提交链：`eb23483a6` → `313acefcb` → `3bcb859e9`/`00fee20b4`/`e77d9abf8`/`1934fd0d5` → `3e95f7a67` → `4af02b771` → 证据提交。
- **GATE-05**：已获用户明确授权推送分支并创建 **PR #254**（`https://github.com/hello-yunshu/Xray_bash_onekey/pull/254`，OPEN，**未合并**）。`ecfc5f5c4` 上全部关键 workflow 通过：Test Install `51568804001`（security-regression 101/101、release-gate pass）、production parity `51568804005`、real-root change acceptance `51568804008`、parity stage `51568803994`、preview qualification `51568803997`、Go CLI catalog（go-i18n）`51568804044`、Privacy Guard `51568804095`；`recompute_stats.py` 本地 `MATCHES`。最终文档提交由 PR #254 checks 重新绑定，最终结论以 PR checks 及最终回复为准。
- 统计真源：`05-FEATURE-PARITY-STATS.json`，`recompute_stats.py` 输出 `MATCHES`。

## 1. 最终裁决

1. **原公开 rc.3 / 冻结 main：不建议直接作为最终候选**（不含本轮 C-315、Nginx 片段菜单、F20/F25、备份恢复缺陷、真实迁移发现的问题与测试隔离修复）。
2. **本地/PR 收口候选（实测覆盖率补齐分支 `eb23164f5`，历史收口 `3e95f7a67` + `4af02b771`）：Conditional RC GO（不执行发布）。**
   - 矩阵：452 行 / 447 适用项，`EQUIVALENT 381`、`BETTER 17`、`INTENTIONAL_DIFFERENCE 49`（34 项原有 N11/R11 + 14 项本轮用户批准 `C-169/C-256/C-257/C-316–C-326` + 用户确认的 `F25/ISSUE-02` 对应 `C-053`）；`PARTIAL 0`、`DESIGN_DIFFERENCE_PENDING 0`、`UNVERIFIED 0`、`MISSING/BROKEN/REGRESSION 0`，P0–P3 未解决 0。
   - 实测覆盖率 447/447 = 100.0%（矩阵 452 行中 5 行 NOT_APPLICABLE，均记为实测行为）；静态推断 0；原 297 条静态推断已全量在隔离环境实际运行并留痕 `closure-evidence/measured-coverage-20261224/`，全部绑定 `eb23164f5`，`PASS=297 FAIL=0`。
   - 本地格式、vet、全量 Go 测试、定向回归、i18n、隐私、统计、F25/F27、PTY、双架构构建均通过。
   - 真实 root/systemd 验收已在最终代码提交重跑（.223 Ubuntu 26.04.1，真实 systemd PID 1）：F01–F28 `28/28 PASS`、L0 `83/83 MATCH`、Go real-root change acceptance `8/8 PASS`；制品 `5022185f…`，证据 `closure-evidence/real-systemd-223-final/`。
   - 真实 Bash v3.3.7 存量迁移已关闭（.87 WSL2 内 QEMU/KVM 独立 Ubuntu 24.04.5 x86_64 VM）：备份→迁移→回滚→幂等重跑通过，并能复现修复前 restore 失败、修复后通过；证据 `closure-evidence/gate02-vm87/`。
   - 隔离 ACME（Pebble）51 PASS/0 FAIL，证据 `closure-evidence/acme-local-pebble/`。
   - GATE-05：PR #254 在 `ecfc5f5c4` 上全部关键 workflow success（最终文档提交由 PR checks 重新绑定）。
3. **PRODUCTION GO：NO-GO。** 原因：arm64 仅完成 QEMU TCG 原生二进制冒烟（`--version`、`zh/en --help`、`recover -h`），完整 F01–F28/安装/迁移未在 arm64 运行（纯 TCG 进一步执行超时无响应）；GATE-04 未来签名依赖外部发布流水线持续执行；按政策也不允许 Go 正式 tag/Release 或替换 Bash v3.3.7 默认入口。
4. **替换默认安装入口（Bash → Go）：不可以。** Bash `v3.3.7` 继续作为默认入口，未切换渠道。
5. **本轮未执行任何发布动作**：无 tag（含预发布）、无 Release、无 PR 合并、无默认渠道切换、未连接真实生产服务器、未使用生产 CA 凭据或生产签名私钥、未使用付费云资源。PR #254 仅为用户授权的 OPEN 状态收口 PR。

## 2. 转为可发布 RC 前的剩余条件

1. ~~真实 root/systemd 验收~~ **已完成并在最终提交重跑**（.223，`real-systemd-223-final/`）。
2. ~~真实 Bash v3.3.7 存量迁移（GATE-02）~~ **已完成**（.87 QEMU/KVM 独立 VM，`gate02-vm87/`）。环境偏差：`.223` 根盘仅余约 773MB 无法建 VM，故 VM 建在 `.87`。
3. ~~隔离 ACME 验收（GATE-03）~~ **已完成**（.223 本机 Docker Pebble）。
4. ~~GATE-05~~ **已完成并通过**：PR #254 在 `ecfc5f5c4` 上 Test Install、production parity、real-root change acceptance、parity stage、preview qualification、Go CLI catalog（go-i18n）、Privacy Guard 全部 success（`recompute_stats.py` 本地 `MATCHES`）；最终文档提交由 PR checks 重新绑定；不得合并 PR。
5. **arm64 完整运行验收**：已在 `.87` 的 QEMU TCG aarch64 上完成原生二进制冒烟（`--version`、`zh/en --help`、`recover -h`，最终制品 SHA256 一致，`closure-evidence/arm64-qemu-87/`）；仍需在 arm64 实机或 KVM 加速环境完成完整 F01–F28/安装/迁移验收，不能宣称完整 arm64 功能通过。
6. **GATE-04**：发布前重新拉取外部 Nginx 最新 release manifest 与 SHA256SUMS 并验证 Ed25519 签名/哈希；已确认当前线上 `v2026.12.22.7918` 验签与哈希一致（`closure-evidence/sec01-live/verify.log`），未来持续有效签名属于外部发布流水线职责，建议发布前门禁重跑或外部监控。
7. `F25/ISSUE-02` 已由用户 2026-12-24 明确确认，不再是阻塞。

## 3. 统计（与矩阵一致）

| 指标 | 数量 |
|---|---:|
| 矩阵总行数 | 452 |
| NOT_APPLICABLE | 5 |
| 统计分母（适用项） | 447 |
| BETTER | 17 |
| EQUIVALENT | 381 |
| INTENTIONAL_DIFFERENCE | 49 |
| PARTIAL / PENDING / UNVERIFIED | 0 / 0 / 0 |
| 实测行 / 实测通过行 | 452 / 452（其中 5 行 NOT_APPLICABLE） |
| 行为实测覆盖率（适用项） | 100.0%（447 / 447） |
| 未验证比例 | 0.0% |
| Bash 等价或更优比例 | 100.0% |
| P0/P1/P2/P3 未解决 | 0 / 0 / 0 / 0 |
| `recompute_stats.py` | MATCHES |

## 4. 最终制品（本地构建，未发布）

- 目录：`work/final-build-closure/`；manifest `sourceCommit=3e95f7a67a6103c7ee4b046829c9a5a9ce7a9c31`，`version=0.3.0-rc.3-closure`，`goVersion=go1.27.4`。
- `idleleo-linux-amd64`：16,978,080 B，SHA256 `5022185f5aef746f589f1a6e2ebf52d95b9144cf53de94b32eeded913f9199f3`
- `idleleo-linux-arm64`：15,401,120 B，SHA256 `0a4e05fe0360e357afac53f28918642b4caa9346343ef60aa8857c7544f98bfa`（QEMU TCG 原生二进制冒烟通过；完整功能验收未完成）
- `idleleo-recover-linux-amd64`：6,082,720 B，SHA256 `d9820838a1b327192a6af14bd0f1bc421d58a35c10e4f5a5d0b27a19f918350e`
- `idleleo-recover-linux-arm64`：5,767,328 B，SHA256 `5274d7837e10865ce9c7a5d8255f5511462f0a6109215dec3a38f2d53686f6ee`

## 5. 证据索引

- 矩阵与统计：`04-FEATURE-PARITY-MATRIX.csv/.json`、`05-FEATURE-PARITY-STATS.json`、`recompute_stats.py`。
- 关键日志：`closure-evidence/`（`30-unverified-and-fixes.log`、`go-test-all.log`、`go-vet.log`、`gofmt.log`、`i18n-*.log`、`privacy-guard.log`、`F25.log`、`F27.log`、`final-build.log`、`pty-matrix.json`、`pty-screens.json`、`recompute-stats.log`、`git-diff-check.log`）。
- 外部门禁：`closure-evidence/real-systemd-223-final/`（最终提交）、`real-systemd-223/`（前序留痕）、`gate02-vm87/`、`arm64-qemu-87/`、`acme-local-pebble/`、`sec01-live/`。
- 限制与人工步骤：`13-REMAINING-LIMITATIONS.md`。

## 6. 实测覆盖率补齐（2026-12-24，新分支）

- 分支 `fix/final-deep-audit-20261224-measured-coverage`，相对 `2e3ea25b0` 新增提交：产品修复 `eb23164f517fd66fce5608b12921635e68c9b76a`（修复 `xray cert status` 在托管目录存在但 `etc/idleleo/schedule/jobs.json` 缺失时的错误行为，并新增 `TestCertStatusSucceedsWhenManagedConfDirExistsButScheduleMissing`）、审计实测与文档 `1113bdb4b1e29fd10679e4513b5e67fc924aa1d8`，以及其后固化最新探针脚本、日志与门禁证据的收尾提交（本提交）。
- 297 条原静态推断全部实测：全量探针 `python3 run_measured_probes.py` 输出 `PASS=297 FAIL=0`，日志位于 `closure-evidence/measured-coverage-20261224/<ID>.log`，`measurement-results.json` 与 `environment.txt` 同目录；每条日志 `product_commit=eb23164f517fd66fce5608b12921635e68c9b76a`。
- 原静态行分类：EQUIVALENT 230、INTENTIONAL_DIFFERENCE 48、BETTER 14、NOT_APPLICABLE 5；未新增任何已批准差异。矩阵统计更新后 `recompute_stats.py` 输出 `MATCHES 05-FEATURE-PARITY-STATS.json`（`matrixRows=452`、`notApplicable=5`、`verifiedRows=447`、`behaviorVerifiedCoveragePct=100.0`、`pendingDecision=0`、P0–P3=0）。
- 本分支本地门禁日志位于 `closure-evidence/measured-coverage-20261224/gates/`：`gofmt`、`go vet`、`go test ./... -count=1`、i18n 三项、证据卫生、统计重算、`git diff --check` 均通过（以实际日志为准）。
- **边界**：本分支尚未推送、未创建新 PR；历史 PR #254 仍为 OPEN 未合并，其历史 CI 结论绑定旧提交，不冒充新提交的远端 CI。未打 tag、未创建 Release、未合并 PR、未切默认入口、未触碰旧审计目录或生产环境。
- **C-253 措辞**：实测证明系统 `net dns` 双栈解析与生成配置含 DoH 上游，不把系统 resolver 写成 DoH resolver；详见 `13-REMAINING-LIMITATIONS.md`。
