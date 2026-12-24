# 11 — 历史测试与 CI 真实性审计

最终代码提交：`313acefcb0185f76bd0e526ae0e6a58bfc68b266`（本地分支 `fix/final-deep-audit-20261224-closure`）。证据目录：`closure-evidence/`。

## 1. 夹具与门禁真实性修复

| 问题 | 处理 | 结果 |
|---|---|---|
| `internal/xraycfg`、`internal/deploy` 依赖宿主 8080/10080 | xraycfg 加 `stubCanBind`；deploy 加 `editPortAvailable` seam + `tempEditPort(t)` 临时端口；nginxcap/probe 用临时端口 | `go test ./... -count=1` 全部通过，可重复 |
| F25 模拟内核/sysctl 夹具可能缺记录仍 PASS | `fixture_support.py` 零断言时 `bad("no assertions recorded")`；F25 校验 `proc/sys` 模拟文件为普通文件且非 symlink、`baseline-absence.json` 记录完整 | `closure-evidence/F25.log`：80 passed / 0 failed |
| gap 扫描把记录缺失计 PASS | `run_gate_inventory.py` 在 rc=0 但 `_passed_count` 缺失/<=0 时判 FAIL，并给出 missing evidence | 已在 .223 全量 gate 重跑中使用；F01–F28 全部有非零断言记录并通过 |
| 无 ldflags 版本固定回退 | `internal/buildinfo` + `cli.CurrentVersion()`；F27 夹具支持 `IDLELEO_EXPECT_VERSION`（默认仍为 `dev`）以同时覆盖源码构建和带版本制品 | F27 在源码 `dev` 与发布版 `0.3.0-rc.3-closure` 下均通过（`closure-evidence/F27.log`、`closure-evidence/real-systemd-223/inventory/F27/`） |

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

## 2.1 真实 root/systemd 验收（.223 Ubuntu，已完成）

- 主机与制品：Ubuntu 26.04.1 LTS、内核 7.0.0-48-generic x86_64、PID 1=`systemd`、`systemctl is-system-running=running`；`/work/bin/idleleo` SHA256 `68f805a6e8a96db565b09e91eac882a0714cdbd049f485973d7ff6379a4576c3`（产品源码提交 `313acefcb`）；Xray v26.11.9 SHA256 `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`。见 `closure-evidence/real-systemd-223/env.txt`。
- F01–F28：`PASS=28 FAIL=0 BLOCKED=0`，含 geoip/geosite 与真实 nginx 1.28.3、fail2ban 1.1.0、qrencode；当前合约 P0 为 20 项（旧 17/17 为历史口径），全部包含在 28/28 中。日志 `closure-evidence/real-systemd-223/inventory-final.log`，逐项断言与 `run.json` 在 `inventory/`。
- L0：`LIVE_PINNED_CLEAN: 83/83 MATCH; SOURCE_BUILT_NATIVE_GO_L0; release_certified=False`，Bash oracle 固定 `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc`，日志 `l0.log`、`l0/functional_parity.json`。
- Go real-root change acceptance：`PASS (8 passed, 0 failed)`，覆盖真实 systemd 安装、端口变更、用户增删、`--fault` 拒绝、校验失败回滚、重启失败回滚、SIGKILL 后 `change recover`；适配真实主机 `mode=host` 与非容器跳过 `--container` 门禁的改动已回写并提交为 `00fee20b4`。证据 `realroot-result.json`、`realroot-final.log`。
- 隔离 ACME（GATE-03）：`BIN=/work/bin/idleleo bash tests/go-parity/acme/run_pebble_local.sh <out>` 在 .223 对本机 Docker Pebble 运行，`result=PASS passed=51 failed=0`，覆盖 EAB 必需/拒绝、HTTP-01、DNS-01 wildcard、续签 skip/force、续签失败保留旧证书对；证据 `closure-evidence/acme-local-pebble/`。
- arm64 仍仅有交叉编译制品，无实机/QEMU 运行。

## 3. 仍未完成的 CI / 环境门禁

- **完整 preview gate / 最终提交绑定 CI**：未推送、未创建 PR（无用户明确推送授权/无 GitHub 写凭据），故关键 workflow 未在远端绑定当前提交运行；历史 SUCCESS 属于旧提交，不计为最终证据。
- **最终提交绑定 CI**：未推送、未创建 PR（无用户明确推送授权/无 GitHub 写凭据），故 go-i18n、privacy-guard、real-root change acceptance、production parity、preview qualification、parity stage、Test Install、recompute stats 等 workflow 未在远端绑定 `313acefcb` 运行；历史 SUCCESS 属于旧提交，不计为最终证据。

## 4. 结论

本地可执行门禁（格式、静态检查、全量 Go 测试、i18n、隐私、统计、构建、PTY）已在产品代码提交上通过；真实 systemd 的 F01–F28、L0、real-root change acceptance 已在 .223 通过并留痕；远端最终提交 CI、真实存量迁移仍需外部条件。