# 14 — 最终发布就绪裁决（书面建议，不执行任何发布动作）

- 审计标识：`final-deep-audit-20261224`；仓库 `hello-yunshu/Xray_bash_onekey`。
- 稳定基准 A：Bash `v3.3.7` `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc`（仍为默认入口）。
- 被审计开发基准 B：`origin/main` `2a446f6dd750ad51943a55d31895597069a59afc`；公开 RC `go-v0.3.0-rc.3` `71b81185de159c36d7e4590a651b58a7a5d169ec`。
- 原审计基线：`8f51de4c4db07b43271857e3ae39bb8fe1b139db`；审计文档旧提交 `3211c03fb`。
- **最终收口分支**：`fix/final-deep-audit-20261224-closure`；**最终产品代码提交**：`313acefcb0185f76bd0e526ae0e6a58bfc68b266`；相对 `8f51de4c4` 新增产品提交 `eb23483a6`、`313acefcb`，以及测试/证据提交 `3bcb859e9`、`00fee20b4` 和本证据提交（未推送/未 PR/未 tag/未 Release/未切渠道）。
- 统计真源：`05-FEATURE-PARITY-STATS.json`，由 `recompute_stats.py` 重算输出 `MATCHES`。

## 1. 最终裁决

1. **原公开 rc.3 / 冻结 main：不建议直接作为已验证最终候选**（不含本轮 C-315、Nginx 片段菜单、F20/F25 与测试隔离修复）。
2. **本地收口候选 `313acefcb`：Conditional RC GO（条件式 RC GO，不执行发布）。**
   - 产品矩阵已收敛：452 行 / 447 适用项，`EQUIVALENT 382`、`BETTER 17`、`INTENTIONAL_DIFFERENCE 48`（34 原有 N11/R11 + 14 项本轮用户批准）；`PARTIAL 0`、`DESIGN_DIFFERENCE_PENDING 0`、`UNVERIFIED 0`、`MISSING/BROKEN/REGRESSION 0`，P0–P3 未解决 0。
   - 实测覆盖率 154/447 = 34.5%；其余 EQUIVALENT 为静态推断，未冒充实测。
   - 本地格式、vet、全量 Go 测试、i18n、隐私、统计、F25/F27、PTY、构建均已在最终代码提交上通过。
   - 真实 root/systemd 验收已关闭：.223 Ubuntu 26.04.1（真实 systemd PID 1）上 F01–F28 `28/28 PASS`（含当前 20 个 P0；历史 P0 17/17 不计）、L0 `83/83 MATCH`、Go real-root change acceptance `8/8 PASS`；制品 `idleleo` SHA256 `68f805a6e8a96db565b09e91eac882a0714cdbd049f485973d7ff6379a4576c3`，证据 `closure-evidence/real-systemd-223/`。
   - 仍需满足 §2 外部/环境条件后，才可由有权限者决定下一预发布；不得覆盖旧资产。
3. **PRODUCTION GO：NO-GO。** 真实 root/systemd 全量验收已完成（.223，x86_64）；真实 Bash v3.3.7 存量迁移、最终提交绑定的远端 CI 尚未完成（隔离 ACME 已在本机 Pebble 通过）；arm64 仅有交叉编译制品；`F25` 安全语义差异待用户裁决；按政策也不允许 Go 正式 tag/Release。
4. **替换默认安装入口（Bash → Go）：不可以。** Bash `v3.3.7` 继续作为默认入口，未切换渠道。
5. **本轮未执行任何发布动作**：无 tag（含预发布）、无 Release、无 PR 创建/合并、无默认渠道切换、无生产服务器连接、未使用生产 CA 凭据或签名私钥。

## 2. 转为可发布 RC 前的最小条件

1. ~~真实 root/systemd VM 验收~~ **已完成（2026-12-24，.223 Ubuntu 26.04.1 x86_64）**：F01–F28 28/28、L0 83/83、Go real-root change acceptance 8/8，产品代码 `313acefcb`、制品 SHA256 `68f805a6…`，证据 `closure-evidence/real-systemd-223/`。剩余：arm64 实机或 QEMU 运行验证。
2. 在隔离 Bash v3.3.7 存量主机完成备份→迁移→回滚→幂等重跑，覆盖配置/证书/UUID/端口/服务连续与 C-315 字段。
3. ~~隔离 ACME 验收~~ **已完成（2026-12-24，.223 本机 Pebble 测试 CA）**：EAB 必需/拒绝、HTTP-01、DNS-01 wildcard、续签 skip/force、失败保留旧证书对，51 项断言 0 失败；证据 `closure-evidence/acme-local-pebble/`，未使用生产凭据/生产服务器。
4. 用户明确授权后推送分支、创建 PR（不合并），等待 go-i18n、privacy-guard、real-root change acceptance、production parity、preview qualification、parity stage、Test Install、recompute stats 等关键 workflow 成功并绑定最终 commit。
5. 用户对 `F25`（不执行未固定远端 tcp.sh）作出书面裁决；发布前重新执行外部 Nginx manifest 验签与 SHA256SUMS 核对。

## 3. 统计（与矩阵一致）

| 指标 | 数量 |
|---|---:|
| 矩阵总行数 | 452 |
| NOT_APPLICABLE | 5 |
| 统计分母（适用项） | 447 |
| BETTER | 17 |
| EQUIVALENT | 382 |
| INTENTIONAL_DIFFERENCE | 48 |
| PARTIAL / PENDING / UNVERIFIED | 0 / 0 / 0 |
| 实测行 / 实测通过行 | 154 / 154 |
| 行为实测覆盖率 | 34.5% |
| 未验证比例 | 0.0% |
| Bash 等价或更优比例 | 100.0% |
| P0/P1/P2/P3 未解决 | 0 / 0 / 0 / 0 |
| `recompute_stats.py` | MATCHES |

## 4. 最终制品（本地构建，未发布）

- 目录：`work/final-build-closure/`；manifest `sourceCommit=313acefcb0185f76bd0e526ae0e6a58bfc68b266`，`version=0.3.0-rc.3-closure`，`goVersion=go1.27.4`。
- `idleleo-linux-amd64`：16,973,984 B，SHA256 `68f805a6e8a96db565b09e91eac882a0714cdbd049f485973d7ff6379a4576c3`
- `idleleo-linux-arm64`：15,401,120 B，SHA256 `bcb8c2e95bebb687d5d7f0c708c31f07b1340fbea3b3af66ea4e3f36f4292807`（交叉编译，未实机运行）
- `idleleo-recover-linux-amd64`：6,082,720 B，SHA256 `d9820838a1b327192a6af14bd0f1bc421d58a35c10e4f5a5d0b27a19f918350e`
- `idleleo-recover-linux-arm64`：5,767,328 B，SHA256 `5274d7837e10865ce9c7a5d8255f5511462f0a6109215dec3a38f2d53686f6ee`

## 5. 证据索引

- 矩阵与统计：`04-FEATURE-PARITY-MATRIX.csv/.json`、`05-FEATURE-PARITY-STATS.json`、`recompute_stats.py`。
- 本轮日志：`closure-evidence/`（`30-unverified-and-fixes.log`、`go-test-all.log`、`i18n-*.log`、`privacy-guard.log`、`F25.log`、`F27.log`、`final-build.log`、`pty-matrix.json`、`pty-screens.json`、`sec01-live/`、`real-systemd-223/`（env、inventory、L0、realroot）、`acme-local-pebble/`、`real-systemd-blocker.log`（旧云主机阻塞记录）、`perf-startup.log`）。
- 限制与人工步骤：`13-REMAINING-LIMITATIONS.md`。