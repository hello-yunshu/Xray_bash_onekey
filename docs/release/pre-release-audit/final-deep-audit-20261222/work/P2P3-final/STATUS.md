# P2/P3 全量收口 — 第八轮审计退回修正状态

## 收口结论

- **状态：本地可验证门禁通过；尚待 2 项用户批准（C-256、C-315），不得宣称全部目标项关闭**
- 本轮产品候选：`4be66828eced67b47cfac8ca1037d09e042b9f95`
- 最终二进制 SHA256：`2cb4efa8e41f4b4c3613541e0f137a246fcc534b4a86c92913372432541ac1ad`（`/tmp/gates-r9-idleleo`）
- 矩阵：406 行；FULL_EQUIVALENT **322** / FULL_BETTER **16** / INTENTIONAL_DIFFERENCE **66** / PARTIAL **2**；open_total=2（P3=2；P0/P1/P2=0）
- 120 项目标行：118 项已关闭（FE 117 + FB 1 C-304）；**2 项待用户批准保持开放**（C-256、C-315）
- 基线既有 66 项 `INTENTIONAL_DIFFERENCE` 保持原有批准状态；本轮新增用户批准项：0
- F01–F28：**28/28 PASS**（原夹具未修改；`VM8/f.log`、`VM8/f-inventory/summary.json`）
- Native L0：**83/83 MATCH**（`VM8/l0.log`、`VM8/l0/functional_parity.json`，productCommit=`4be66828e...`）
- Go 全量：**33 包 ok / 0 FAIL**（`test-output-full-clean.log`，4321 行）
- gofmt/vet 通过；i18n：186 sources / 0 findings、1707 messages 通过
- 证据锚点：`VERIFICATION.md` 124 个 `### C-xxx`（120 目标 + 4 恢复行）；`verify_refs.py` errors=0

## 关键提交

| 提交 | 内容 |
|---|---|
| `d18f3daaa` | 常规提交恢复 `c3b24bdb8` 矩阵基线（无 force-push） |
| `2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea` | 上一轮旧候选（历史记录；`VM7/` 旧证据保留但不作为本轮最终证据） |
| `4e4057fd285b4ef9a655ea805c1cdfcc52ac64a1` | 第八轮返工起点（旧审计 HEAD） |
| **`4be66828eced67b47cfac8ca1037d09e042b9f95`** | **本轮产品候选**：C-158/C-274/C-288 等价实现（rill verify-static、xray target-probe、net public）与测试/i18n 更新 |
| **`63b1137e22f779b27ee56a9df1b7d42dac453705`** | **本轮 docs-only 内容提交**：矩阵 10 行处置、124 锚点/120 逐行索引、01/05/06/11–14/STATUS/REVIEW/binary 更新与 VM8 证据；随后绑定提交更新 `docs_commit` 哈希，常规 push 审计分支（不改 main、不打 tag/Release） |

## 最终产物

- 矩阵与统计：`parity-matrix.csv`、`04-FEATURE-PARITY-MATRIX.csv/.json`、`stats.json`、`05-FEATURE-PARITY-STATS.json`、`05-FEATURE-PARITY-MATRIX.md`
- 验证与证据：`work/P2P3-final/VERIFICATION.md`、`REVIEW.md`、`binary.txt`、`verify_refs.py`、`test-output.log`、`test-output-full-clean.log`、`VM8/`（`l0.log`、`l0/`、`f.log`、`f-inventory/`）
- 历史证据：`work/P2P3-final/VM7/`（旧候选 `2a161ed4d...`，仅作背景）
- 审计文档：`01-BASELINE.md`、`06-REGRESSIONS.md`、`11-TEST-INTEGRITY.md`、`12-FIXES-AND-RETEST.md`、`13-REMAINING-LIMITATIONS.md`、`14-RELEASE-READINESS.md`

## 状态边界

- 待用户批准设计差异：C-256（Go 签名二进制 manifest 发布 vs Bash shell 发布包）、C-315（Go metadata 安装快照 vs Bash `shell_version` 同步）；未批准前保持 `PARTIAL` 开放。
- 本轮只对审计分支做本地修正与常规 push；不打 tag、不创建 Release、不合并 main、不改远程桥接清单、不使用生产私钥。
- 正式稳定版仍 **NO-GO**（需另行批准上述差异、完成真实公网/多环境发布认证与人工批准）；Go 通道仅允许 RC 预发布，Bash v3.3.7 默认入口。
