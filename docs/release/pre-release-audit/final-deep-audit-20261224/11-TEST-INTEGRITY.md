# 11 — 历史测试与 CI 真实性审计

## 1. 核心结论

**历史门禁不能直接作为最终候选通过证据。** 仓库内 VM8 证据（F01–F28 28/28、L0 83/83、P0 17/17 等）绑定提交 `4be66828eced67b47cfac8ca1037d09e042b9f95`（2026-12-23，`linux/arm64`），不是 rc.3 `71b81185`，更不是本轮修复 HEAD `8f51de4c4`；其后有 13 个提交，涉及 `container.go`、`flags.go`、`deploy.go`、`nginxcap.go` 及 F01/F21/F22/F24 夹具。该缺口定级 **P1（关键测试不可信/证据未绑定）**，必须在最终候选重跑并绑定 commit + 二进制 SHA256。

## 2. 本轮逐项反向复核

| 项 | 复核结果 | 判定 |
|---|---|---|
| F01–F28 台账 28/28 | `feature_contracts.json` 28 条、集合一致；26 `VERIFIED_GO_PARITY`、2 `APPROVED_SAFE_DIVERGENCE`（F20/F25）。但 run.json 仅 `{rc, seconds}`，不绑定 HEAD；F20/F25 历史批准不属本轮 §0 | 台账结构通过；执行证据 **UNVERIFIED**；F20/F25 待裁决 |
| P0 17/17、L0 83/83、双机中转 6/6 | 属历史脚本/夹具计数，本轮未在无 root/无第二节点环境重跑 | **UNVERIFIED** |
| VM8 真实 root 证据 | 绑定旧 `4be66828`；不含本轮 3 个修复 | **UNVERIFIED（P1 门禁）** |
| 测试夹具真实性 | F25 仍用模拟内核/sysctl；gap 扫描可能把记录缺失计 PASS；F02 有基线比较但依赖夹具 | 部分不可信，需在真实宿主复核 |
| 测试密闭性 | `internal/xraycfg` 6 项、`internal/deploy` 13 项在共享 VM 因宿主 8080/10080 被占失败；其余 31 个 Go 包通过 | 测试设计缺陷 P2，非产品回归 |
| i18n 门禁 | 冻结 main `container.go:108` 未分类（已 `ab4b9d7e3`）；G08 修复初版引入 3 处 `warning:`（已 `8f51de4c4`）；最终 HEAD 通过 186 源/1707 消息 | 已关闭；门禁只在 PR/手动触发，**push main 不触发** |
| `go-i18n.yml` | verify 含 unittest/用户消息/translate/`go test ./internal/i18n ./internal/cli` | 结构真实；建议增加 push main 覆盖 |
| privacy-guard | `check_evidence_hygiene.py --mask .` 实测 0 findings / 11269 files | 通过 |
| `recompute_stats.py` | 新脚本重算矩阵输出 **MATCHES**，452 唯一 ID，枚举/授权校验通过 | 通过 |
| 关键 Actions（远端页面） | #253/main `2a446f6`：real-root change acceptance、production parity、preview qualification、parity stage gate、Privacy Guard、Test Install 均 SUCCESS；Publish Go bridge assets、Sync Rill Canonical SUCCESS | 只能证明该远端提交；**不覆盖本地 `ab4b9d7e3/f93a185ec/8f51de4c4`** |
| 本地凭据/网络 | 无 GitHub 写凭据，REST 匿名配额 0；不能推审计分支或触发新 CI | 最终候选 CI 复跑需人工/后续授权 |

## 3. 本轮实际跑过并留痕的门禁

- `gofmt -l cmd internal`：空。
- `go vet ./...`：rc=0。
- `python3 i18n/tools/check_go_user_messages.py`：通过，186 个产品 Go 源。
- `python3 -m unittest i18n.tests.test_go_public_messages_inventory`：通过。
- `python3 i18n/tools/translate_go.py --check`：1707 messages validated。
- `go test ./internal/cli ./internal/schedule ./internal/componentupdate -count=1`：通过（日志 `work/evidence/final-gates-8f51.log`）。
- `go test ./internal/cli ./internal/schedule`、定向 `internal/xraycfg`/backup 等见 `work/evidence/`；`xraycfg` 全包受宿主端口占用影响，未记为产品失败。
- 最终二进制：`work/final-build/manifest.json` 绑定 `sourceCommit=8f51de4c4db07b43271857e3ae39bb8fe1b139db`、go1.27.4、amd64/arm64 交叉编译；冒烟 `xray generate` 实测 rc=0、配置 0600。

## 4. 结论

i18n 与统计门禁已恢复绿色；但真实 root/存量迁移/公网 ACME/arm64 执行与历史 28/28 证据重绑未完成，pytest/go test 全量在共享 VM 受宿主端口影响。**最终候选尚未拥有完整、绑定 SHA 的验收证据集，这是 RC 结论必须写成“条件式”的主要 P1 原因。**