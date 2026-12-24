# 12 — 修复记录与回归证据

最终分支：`fix/final-deep-audit-20261224-closure`；最终代码提交：`3e95f7a67a6103c7ee4b046829c9a5a9ce7a9c31`，测试提交 `4af02b77136`。相对审计基线 `8f51de4c4` 新增提交包括 `eb23483a6`、`313acefcb`、`3bcb859e9`、`00fee20b4`、`e77d9abf8`、`1934fd0d5`、`3e95f7a67`、`4af02b771` 及证据提交；原始分支 `audit/final-deep-audit-20261224` 保持不动。已按用户授权推送分支并创建 PR #254（OPEN，未合并）；未打 tag/Release、未切默认渠道。

## 1. 本轮代码修复

### `eb23483a65f0cab272ce3861db6e9ea0a010003f` — 审计遗留修复
- **C-315 / DEF-F-003**：新增 `internal/buildinfo`；`cli.CurrentVersion()` 与 ldflags 注入；`store.SyncLegacyShellVersion` 只更新已存在 Bash `install_config.json.shell_version`，保留其余字段/权限，拒绝 symlink，原子写并纳入 install/edit 事务回滚；`metadata.Install` 快照保留。
- **N-01/N-03/N-17**：配置菜单加入 Nginx 片段管理页；引导式 upstream 支持 host/port/weight；`AddUpstreamFragment` 生成合法 server 块并复用 `nginx -t`/reload 回滚；`netcfg.EnsurePort` 对 IPv4/IPv6 追加幂等且失败回滚片段；balance/serverNames 接入菜单；新增 15 个 i18n key 与六语言 catalog。
- **测试隔离**：xraycfg/deploy/nginxcap/probe 改用临时端口或可注入 listener，清除对宿主 8080/10080 的依赖。
- **F20**：Fail2ban 安装支持真实 root 自动包管理器安装与 `--no-install-package` 可选关闭；沙箱不调用包管理器。
- **F25 / 夹具真实性**：F25 模拟 `proc/sys` 必须普通文件；零断言/缺记录不再 PASS；`run_gate_inventory.py` 将缺 `_passed_count` 判 FAIL。
- **补测**：新增 target/端口回归测试，覆盖 C-052、C-281、C-367-A-111/A-127；新增 C-315、Nginx、防火墙、Fail2ban 包安装、备份事务测试。

### `313acefcb0185f76bd0e526ae0e6a58bfc68b266` — 备份恢复清理面收口
- **DEF-E-003**：恢复时对托管配置树（`etc/idleleo/{conf,v1,schedule,scripts,alerts,acme}`、`usr/local/nginx/conf`、systemd drop-in）裁剪归档外残留，并保存回滚快照；新增 `TestRestorePrunesStaleManagedTreeFilesAndRollsBack`。

### `3e95f7a67a6103c7ee4b046829c9a5a9ce7a9c31` — 真实存量迁移发现的备份恢复缺陷修复
- **Xray 配置权限**：真实 Bash v3.3.7 → Go 迁移后在 `.87` QEMU VM 执行 `backup restore`，恢复 `/etc/idleleo/conf/xray/config.json` 被强制成 `0600 root:xray`，`User=xray` 的 `xray.service` 启动报 permission denied（exit 23）。修复：`restoreFileMode` 对该文件保留归档 group-read 位（最高 0640，仍拒绝 group/world write 与 world read），其他敏感文件维持 0600；`permissionFloor` 单独 cap 到 0640；回归 `TestRestoreFileModeNeverWidensSensitiveFiles`、`TestRestorePreservesXrayConfigGroupRead`。
- **daemon-reload**：恢复替换 unit 后先执行 `systemctl daemon-reload`（非零退出即失败），再 restart xray/nginx；真实 VM 复测 `backup restore` RC=0、xray active。

### `4af02b77136` — CI 暴露的 F14 downgrade 夹具修复
- dev/snapshot 版本 `0.0.0-YYYYMMDDHHMMSS-<sha>` 在 semver 上高于 `0.0.0`，导致 production parity 的 downgrade 用例被当作升级（rc=0，期望 rc=4）；夹具改为 `0.0.0-0`，对 dev snapshot 与 `0.3.0-rc.3-closure` 均为严格更低版本。

### `ecfc5f5c4` — 证据文件控制字符清理
- Test Install 的 security-regression（ANSI 扫描）发现新增捕获证据含原始 ESC 控制字节（F23 stdout/commands、gate02 bash-before 的 `xray_info.inf`）；将其替换为可见 `<ESC>` 文本，不改产品代码。复跑 `.github/test/test_color_output.py` 101 passed / 0 failed，Test Install `51568804001` 全绿。

## 2. 最终验证摘要

| 门禁 | 结果 | 日志 |
|---|---|---|
| `gofmt -l cmd internal` | 空 | `closure-evidence/gofmt.log` |
| `go vet ./...` | 通过 | `closure-evidence/go-vet.log` |
| `go test ./... -count=1` | 全部包通过 | `closure-evidence/go-test-all.log` |
| 定向回归（30 项/C-315/Nginx/F20/备份） | 通过 | `closure-evidence/30-unverified-and-fixes.log` |
| i18n（用户消息/translate/Python） | 190 源；1722 消息；58 tests OK | `closure-evidence/i18n-*.log` |
| 隐私/证据卫生 | 0 findings / 12798 files | `closure-evidence/privacy-guard.log` |
| F25 / F27 | 80/80；29/29 | `closure-evidence/F25.log`、`F27.log` |
| PTY 6 语言矩阵/已安装态 | 38 + 24 例，均 0 溢出/泄漏 | `closure-evidence/pty-*.json` |
| 统计重算 | `MATCHES` | `closure-evidence/recompute-stats.log` |
| 构建 | Go 1.27.4 双架构成功，`sourceCommit=3e95f7a67` | `closure-evidence/final-build.log` |

## 3. 未执行项

真实 systemd VM 验收已完成（.223：F01–F28 28/28、L0 83/83、real-root acceptance 8/8，最终提交证据见 `closure-evidence/real-systemd-223-final/`）；隔离 ACME（HTTP-01/DNS-01/EAB 签发、续签与失败回滚）已在 .223 Pebble 上 51/0 通过（`closure-evidence/acme-local-pebble/`）；真实 Bash v3.3.7 存量迁移已在 `.87` QEMU/KVM 独立 Ubuntu 24.04 VM 通过（`closure-evidence/gate02-vm87/`），发现并修复 `3e95f7a67`。远端 CI 已推送 PR #254，`ecfc5f5c4` 上关键 workflow 全部 success（最终文档提交由 PR checks 重新绑定）；arm64 在 `.87` QEMU TCG 上完成原生二进制冒烟（`closure-evidence/arm64-qemu-87/`），完整功能验收未完成。详见 `13-REMAINING-LIMITATIONS.md`。