# P2/P3 全量收口 — 状态（2026-12-24 用户批准后）

## 收口结论

- **状态：本地可验证门禁通过，矩阵 `open_total=0`；C-256、C-315 已于 2026-12-24 经用户批准按 Go 现有设计作为 `INTENTIONAL_DIFFERENCE`；不改代码、不发布**
- 本轮产品候选（代码未再变更）：`4be66828eced67b47cfac8ca1037d09e042b9f95`
- 最终二进制 SHA256：`2cb4efa8e41f4b4c3613541e0f137a246fcc534b4a86c92913372432541ac1ad`（`/tmp/gates-r9-idleleo`）
- 矩阵：406 行；FULL_EQUIVALENT **322** / FULL_BETTER **16** / INTENTIONAL_DIFFERENCE **68** / PARTIAL **0**；open_total=0（P0–P3 均为 0）
- 120 项目标行：FE 117 + FB 1（C-304）+ 已批准 ID 2（C-256、C-315，2026-12-24 用户批准）；open=0
- 基线既有 66 项 `INTENTIONAL_DIFFERENCE` 保留原有批准状态；2026-12-24 新增用户批准 2 项（C-256、C-315），当前合计 68 项
- 批准记录：`docs/release/pre-release-audit/15-P2-P3-FINAL-DISPOSITIONS.md`（2026-12-24 用户批准补充、批准依据及 §3 第 3 项）
- F01–F28：**28/28 PASS**（原夹具未修改；`VM8/f.log`、`VM8/f-inventory/summary.json`）
- Native L0：**83/83 MATCH**（`VM8/l0.log`、`VM8/l0/functional_parity.json`，productCommit=`4be66828e...`）
- Go 全量：**33 包 ok / 0 FAIL**（`test-output-full-clean.log`，4321 行）
- gofmt/vet 通过；i18n：186 sources / 0 findings、1707 messages 通过
- 证据锚点：`VERIFICATION.md` 124 个 `### C-xxx`（120 目标 + 4 恢复行）；`verify_refs.py` errors=0

## 关键提交

| 提交 | 内容 |
|---|---|
| `d18f3daaa` | 常规提交恢复 `c3b24bdb8` 矩阵基线（无 force-push） |
| `4e4057fd285b4ef9a655ea805c1cdfcc52ac64a1` | 第八轮返工起点（旧审计 HEAD） |
| **`4be66828eced67b47cfac8ca1037d09e042b9f95`** | **本轮产品候选**：C-158/C-274/C-288 等价实现与测试/i18n 更新（未再改动） |
| **`63b1137e22f779b27ee56a9df1b7d42dac453705`** | 返工 docs-only 内容提交：矩阵 10 行处置、124 锚点/120 逐行索引、01/05/06/11–14/STATUS/REVIEW/binary 更新与 VM8 证据 |
| `98c56e8b0a11ab47bab3d9c0cfd991a61ebb12e6` | docs-only 绑定提交（更新 `docs_commit` 哈希） |
| 后续 2026-12-24 批准同步提交 | C-256、C-315 经用户批准改为 `INTENTIONAL_DIFFERENCE`；同步 `15-P2-P3-FINAL-DISPOSITIONS.md`、矩阵/统计/镜像与 01/05/06/11–14/STATUS/REVIEW/binary；不改代码、不发布 |

## 最终产物

- 矩阵与统计：`parity-matrix.csv`、`04-FEATURE-PARITY-MATRIX.csv/.json`、`stats.json`、`05-FEATURE-PARITY-STATS.json`、`05-FEATURE-PARITY-MATRIX.md`
- 验证与证据：`work/P2P3-final/VERIFICATION.md`、`REVIEW.md`、`binary.txt`、`verify_refs.py`、`test-output.log`、`test-output-full-clean.log`、`VM8/`（`l0.log`、`l0/`、`f.log`、`f-inventory/`）
- 历史证据：`work/P2P3-final/VM7/`（旧候选 `2a161ed4d...`，仅作背景）
- 审计文档：`01-BASELINE.md`、`06-REGRESSIONS.md`、`11-TEST-INTEGRITY.md`、`12-FIXES-AND-RETEST.md`、`13-REMAINING-LIMITATIONS.md`、`14-RELEASE-READINESS.md`、`../15-P2-P3-FINAL-DISPOSITIONS.md`

## 状态边界

- 已批准设计差异：C-256（Go 签名二进制 manifest 发布 vs Bash shell 发布包）、C-315（Go metadata 安装快照 vs Bash `shell_version` 同步）；均记录于 `15-P2-P3-FINAL-DISPOSITIONS.md`；无待用户批准开放项。
- 本轮只做批准记录同步与 docs-only 常规 push；不打 tag、不创建 Release、不合并 main、不改远程桥接清单、不使用生产私钥。
- 正式稳定版仍 **NO-GO**（需另行完成真实公网/多环境发布认证与人工批准）；Go 通道仅允许 RC 预发布，Bash v3.3.7 默认入口。
