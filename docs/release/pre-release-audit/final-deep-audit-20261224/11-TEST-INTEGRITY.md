# 11 — 历史测试与 CI 真实性审计

最终代码提交：`313acefcb0185f76bd0e526ae0e6a58bfc68b266`（本地分支 `fix/final-deep-audit-20261224-closure`）。证据目录：`closure-evidence/`。

## 1. 夹具与门禁真实性修复

| 问题 | 处理 | 结果 |
|---|---|---|
| `internal/xraycfg`、`internal/deploy` 依赖宿主 8080/10080 | xraycfg 加 `stubCanBind`；deploy 加 `editPortAvailable` seam + `tempEditPort(t)` 临时端口；nginxcap/probe 用临时端口 | `go test ./... -count=1` 全部通过，可重复 |
| F25 模拟内核/sysctl 夹具可能缺记录仍 PASS | `fixture_support.py` 零断言时 `bad("no assertions recorded")`；F25 校验 `proc/sys` 模拟文件为普通文件且非 symlink、`baseline-absence.json` 记录完整 | `closure-evidence/F25.log`：80 passed / 0 failed |
| gap 扫描把记录缺失计 PASS | `run_gate_inventory.py` 在 rc=0 但 `_passed_count` 缺失/<=0 时判 FAIL，并给出 missing evidence | 代码已修复；本轮未重跑完整 preview gate |
| 无 ldflags 版本固定回退 | `internal/buildinfo` + `cli.CurrentVersion()`，测试/夹具用 `dev` | F27 用未注入版本二进制 29/29 通过（`closure-evidence/F27.log`） |

## 2. 本轮实际运行并留痕的门禁

- `gofmt -l cmd internal`：空（`closure-evidence/gofmt.log`）。
- `go vet ./...`：通过（`closure-evidence/go-vet.log`）。
- `go test ./... -count=1`：全部包通过（`closure-evidence/go-test-all.log`）。
- 定向回归（原 30 项 UNVERIFIED、C-315、Nginx 菜单/上游/防火墙、F20、备份恢复）：通过（`closure-evidence/30-unverified-and-fixes.log`）。
- i18n：`check_go_user_messages.py` 190 源通过；`translate_go.py --check` 1722 消息通过；Python 回归 58 tests OK（`closure-evidence/i18n-*.log`）。
- 隐私/证据卫生：`check_evidence_hygiene.py --mask .` 0 findings / 11395 files（`closure-evidence/privacy-guard.log`）。
- 统计：`recompute_stats.py` 输出 `MATCHES`（`closure-evidence/recompute-stats.log`）。
- PTY：6 语言 × 6 宽度 36 例 + 2 降级例 + 已安装态 24 例，均 0 溢出/0 替换符/0 泄漏 key（`closure-evidence/pty-matrix.json`、`pty-screens.json`）。
- 制品：`work/final-build-closure/manifest.json`，`sourceCommit=313acefcb`；`SHA256SUMS` 与二进制哈希见 `05`/`10`/最终回复。
- `git diff --check`：通过（`closure-evidence/git-diff-check.log`）。

## 3. 仍未完成的 CI / 环境门禁

- **真实 root/systemd**：当前容器 PID 1 非 systemd，`systemctl is-system-running` 不可用；F01–F28、P0 17/17、L0 83/83、Go real-root change acceptance 未在当前最终提交重跑。证据 `closure-evidence/real-systemd-blocker.log`。arm64 本轮仅有交叉编译制品，无实机/QEMU 运行。
- **最终提交绑定 CI**：未推送、未创建 PR（无用户明确推送授权/无 GitHub 写凭据），故 go-i18n、privacy-guard、real-root change acceptance、production parity、preview qualification、parity stage、Test Install、recompute stats 等 workflow 未在远端绑定 `313acefcb` 运行；历史 SUCCESS 属于旧提交，不计为最终证据。
- **历史 preview 全量重跑**：本轮只重跑 F25/F27 关键夹具和 Go 全量测试，未重跑完整 preview gate；不把旧证据冒充最终提交证据。

## 4. 结论

本地可执行门禁（格式、静态检查、全量 Go 测试、i18n、隐私、统计、关键夹具、构建、PTY）已在最终代码提交上通过；真实 systemd、完整 preview 与远端 CI 仍需在有权限/有 systemd 的环境完成，属于明确外部阻塞。