# 11 — 历史测试与 CI 真实性审计

最终代码提交：`3e95f7a67a6103c7ee4b046829c9a5a9ce7a9c31`（备份恢复修复），测试提交 `4af02b77136`；分支 `fix/final-deep-audit-20261224-closure`（已推送 PR #254，未合并）。证据目录：`closure-evidence/`。

## 1. 夹具与门禁真实性修复

| 问题 | 处理 | 结果 |
|---|---|---|
| `internal/xraycfg`、`internal/deploy` 依赖宿主 8080/10080 | xraycfg 加 `stubCanBind`；deploy 加 `editPortAvailable` seam + `tempEditPort(t)` 临时端口；nginxcap/probe 用临时端口 | `go test ./... -count=1` 全部通过，可重复 |
| F25 模拟内核/sysctl 夹具可能缺记录仍 PASS | `fixture_support.py` 零断言时 `bad("no assertions recorded")`；F25 校验 `proc/sys` 模拟文件为普通文件且非 symlink、`baseline-absence.json` 记录完整 | `closure-evidence/F25.log`：80 passed / 0 failed |
| gap 扫描把记录缺失计 PASS | `run_gate_inventory.py` 在 rc=0 但 `_passed_count` 缺失/<=0 时判 FAIL，并给出 missing evidence | 已在 .223 全量 gate 重跑中使用；F01–F28 全部有非零断言记录并通过 |
| 无 ldflags 版本固定回退 | `internal/buildinfo` + `cli.CurrentVersion()`；F27 夹具改为从 `--version` 自动识别 candidate semver（支持 `IDLELEO_EXPECT_VERSION` 覆盖）；F14 downgrade 夹具使用 `0.0.0-0`，低于 dev snapshot `0.0.0-YYYYMMDDHHMMSS-<sha>` 与 `0.3.0-rc.3-closure` | F27 在源码/带版本制品下均通过（`closure-evidence/F27.log`、`closure-evidence/real-systemd-223/inventory/F27/`）；F14 修复见 `4af02b77136` |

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

## 2.1 真实 root/systemd 验收（.223 Ubuntu，最终代码提交重跑）

- 主机与制品：Ubuntu 26.04.1 LTS、内核 7.0.0-48-generic x86_64、PID 1=`systemd`、`systemctl is-system-running=running`；`/work/bin/idleleo` SHA256 `5022185f5aef746f589f1a6e2ebf52d95b9144cf53de94b32eeded913f9199f3`（产品源码提交 `3e95f7a67`）；Xray v26.11.9 SHA256 `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`。见 `closure-evidence/real-systemd-223-final/env.txt`（旧 `real-systemd-223/` 为 `313acefcb` 历史留痕）。
- F01–F28：`PASS=28 FAIL=0 BLOCKED=0`，每个 `run.json` 的 `productCommit` 为 `3e95f7a67a6103c7ee4b046829c9a5a9ce7a9c31`、`goBinSha256` 为 `5022185f…`；F14 使用 `0.0.0-0` downgrade 夹具，F27 自动识别 candidate 版本；F21 在 `IDLELEO_GEO_DIR=/tmp/xray-gate/geo` 下重跑通过。日志 `closure-evidence/real-systemd-223-final/inventory-final.log`，逐项断言与 `run.json` 在 `inventory/`（已剔除冗余二进制副本）。
- L0：`LIVE_PINNED_CLEAN: 83/83 MATCH; SOURCE_BUILT_NATIVE_GO_L0; release_certified=False`，从最终源码归档构建 native adapter，Bash oracle 固定 `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc`；证据 `real-systemd-223-final/l0/functional_parity.json`、`l0.log`。
- Go real-root change acceptance：`PASS (8 passed, 0 failed)`，用最终二进制重跑真实 systemd 安装、端口变更、用户增删、`--fault` 拒绝、校验失败回滚、重启失败回滚、SIGKILL 后 `change recover`；证据 `real-systemd-223-final/realroot-result.json`（脚本日志保存在 VM `/tmp/xray-final/evstage/realroot-final.log`，因属实时 env 未全量入仓）。
- 隔离 ACME（GATE-03）：`BIN=/work/bin/idleleo bash tests/go-parity/acme/run_pebble_local.sh <out>` 在 .223 对本机 Docker Pebble 运行，`result=PASS passed=51 failed=0`，覆盖 EAB 必需/拒绝、HTTP-01、DNS-01 wildcard、续签 skip/force、续签失败保留旧证书对；证据 `closure-evidence/acme-local-pebble/`。
- arm64：QEMU aarch64 TCG 原生二进制冒烟通过（`--version`、`zh/en --help`、`recover -h`，最终制品 SHA256 核对一致，证据 `closure-evidence/arm64-qemu-87/`）；完整 F01–F28/安装/迁移未在 arm64 运行，纯 TCG 下进一步沙箱执行超时无响应，不宣称完整 arm64 功能通过。

## 3. 最终 CI 与环境门禁状态

- **最终提交绑定 CI（GATE-05）**：用户已授权推送 `fix/final-deep-audit-20261224-closure` 并创建 PR #254（OPEN，未合并）。在 `ecfc5f5c4` 上关键 workflow 全部通过：Test Install `51568804001`（含 release-gate、security-regression 101/101、Install/True Fresh/Minimal Bootstrap/Stats Readout/rill-qualification）、Go production parity release qualification `51568804005`、Go real-root change acceptance `51568804008`、Go parity stage gate `51568803994`、Go preview qualification `51568803997`、Go CLI catalog（go-i18n）`51568804044`、Privacy Guard `51568804095`；`recompute_stats.py` 为本地门禁 `MATCHES`（仓库无单独远端 workflow）。最终文档提交由 PR #254 checks 重新绑定，最终结论以 PR checks 及最终回复为准。
- **arm64**：已在 `.87` WSL2 的 QEMU `virt` aarch64（TCG `-cpu max`，Ubuntu 24.04.5 cloud image）独立 VM 上完成原生二进制冒烟（`--version`、`zh/en --help`、`recover -h`），最终制品 SHA256 一致；完整 F01–F28/安装/迁移未在 arm64 运行（纯 TCG 下进一步执行超时无响应），不把冒烟写成完整功能通过。证据 `closure-evidence/arm64-qemu-87/`。

## 4. 结论

本地可执行门禁（格式、静态检查、全量 Go 测试、i18n、隐私、统计、构建、PTY）已在产品代码提交上通过；真实 systemd 的 F01–F28、L0、real-root change acceptance 已在 .223 通过并留痕；真实 Bash v3.3.7 存量迁移已在 `.87` 独立 VM 通过并留痕（`closure-evidence/gate02-vm87/`）；远端最终提交 CI 以 PR #254 最终 commit checks 为准（`ecfc5f5c4` 已全部通过，见上）；arm64 QEMU TCG 完成原生二进制冒烟（`arm64-qemu-87/`），完整 arm64 功能验收仍未完成。
## 5. 实测覆盖率补齐（2026-12-24，分支 `fix/final-deep-audit-20261224-measured-coverage`）

- 本轮新增探针脚本 `closure-evidence/measured-coverage-20261224/run_measured_probes.py`（约 3000 行，覆盖全部 297 个原静态矩阵 ID），在隔离 Linux amd64 临时 root/命名空间中运行产品 Go 二进制（`idleleo`、`idleleo-candidate`、`parity-adapter`、`idleleo-recover`）、Bash oracle 与真实脚本流程；全量命令 `python3 run_measured_probes.py` 生成 297 个 `<ID>.log` 与 `measurement-results.json`，结果 `PASS=297 FAIL=0`，每条日志 `product_commit=eb23164f517fd66fce5608b12921635e68c9b76a`。
- 探针对每条断言记录命令、退出码、stdout/stderr、环境与断言明细；断言明细与捕获输出统一经 `sanitize()` 去除 ANSI、私钥、token、主机用户名路径及非文档 IP，修复了首轮 `C-319/C-320/C-323` 断言明细遗漏仓库绝对路径的问题并全量重跑。
- 边界如实记录：部分测试使用隔离 fake/shim（systemctl、logrotate、iptables-save 转调真实 iptables、Pebble 本地 ACME 测试 CA、本地 HTTPS 公网 IP fixture、独立用户/挂载/网络命名空间）；单元测试仅作补充，不计为 297 条实测的替代；不暴露生产端口/真实系统配置/生产凭据。
- 新分支本地门禁日志统一位于 `closure-evidence/measured-coverage-20261224/gates/`：`gofmt -l cmd internal`（空）、`go vet ./...`（rc=0）、`go test ./... -count=1`（rc=0；因云主机仅有非环回链路本地 IPv4，测试在隔离网络命名空间添加 RFC5737 测试地址 `198.51.100.1/24` 后执行，未改产品代码）、`check_go_user_messages.py`、`translate_go.py --check`、`unittest discover -s i18n/tests`、`check_evidence_hygiene.py --mask .`、`recompute_stats.py`（`MATCHES`）、`git diff --check`（通过）。
- 统计真源已更新：`05-FEATURE-PARITY-STATS.json` 中 `evidenceLevel={"实测":452}`、`verifiedRows=447`、`behaviorVerifiedCoveragePct=100.0`、`unverifiedPct=0.0`。历史章节中的 155/447 与旧提交绑定留作历史口径，不代表本分支最终状态。
