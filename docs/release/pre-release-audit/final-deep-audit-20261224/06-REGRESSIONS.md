# 06 — 退化、缺失与部分实现

统计口径见 `05-FEATURE-PARITY-STATS.json`。本文件记录负向结果、已修复项与仍需外部环境验证的门禁，不把未运行写成通过。

## 1. 产品缺陷（历史已修复，本轮回归通过）

| ID | 严重度 | 缺陷 | 修复 / 回归 |
|---|---|---|---|
| ABCH-W03 | P2 | 已配置通道的更新清单获取失败被覆盖为 `degraded` 并误报“未配置” | `ab4b9d7e3`；`internal/schedule` 两用例；本轮 `go test ./...` 通过 |
| ABCH-G08 | P2 | `xray user add/remove/uuid/email` 分享信息落盘失败被静默丢弃 | `f93a185ec` + `8f51de4c4`；`TestUserAddReportsShareInfoWriteFailure`；本轮全量测试通过 |
| ABCH-H-02 | P2 | 未分类警告字面量与 supervisor 机器标记导致 `go-i18n` 红灯 | `ab4b9d7e3` + `8f51de4c4`；本轮 `check_go_user_messages.py` 通过（190 源 / 1722 消息） |

## 2. 部分实现 / 待裁决（0 项产品缺口）

- **PARTIAL 0**：`N-01`、`N-03`、`N-17` 已关闭——配置菜单内可列出/创建/编辑/删除 Nginx 片段；引导式 upstream 支持 host/port/weight；菜单可进入 balance 与 serverNames；防火墙 IPv4/IPv6 追加幂等，失败回滚新片段。
- **DESIGN_DIFFERENCE_PENDING 0**：`C-315` 已改为 `EQUIVALENT`（Shell 版本配置同步）；14 项本轮用户批准差异与用户追加确认的 `F25`/`ISSUE-02`（`C-053`）已记 `INTENTIONAL_DIFFERENCE`（`USER-APPROVED-20261224`），未自行新增其他批准项。
- **UNVERIFIED 0**：原 30 项在当前代码提交 `eb23483a6` 上逐项实测并更新矩阵，证据集中在 `closure-evidence/30-unverified-and-fixes.log` 与各测试文件。

## 3. 安全语义差异（已获用户确认）

- `F25` / `ISSUE-02`：Go 不下载并执行未固定远端 `tcp.sh`，改为本地、显式 `--confirm`、事务式 sysctl/BBR 配置并保留失败回滚；`F25_test.py` 80/80 通过。用户 2026-12-24 明确确认接受该安全语义差异；矩阵 `C-053` 记 `INTENTIONAL_DIFFERENCE`（`USER-APPROVED-20261224`），为 14 项之外唯一新增的已批准差异。
- `F20`：Fail2ban 安装已补齐：真实 root 主机默认尝试系统包管理器安装（apt-get/dnf/yum/apk），可用 `--no-install-package` 关闭；沙箱/非 root 不调用包管理器。本轮 `fail2ban_package_test.go` 与相关菜单/规则测试通过，不再弱于 Bash 正常安装能力。

## 4. 外部/环境门禁（非产品回归）

真实 root/systemd 门禁已在局域网 Ubuntu 26.04.1 主机（.223，systemd PID 1，隔离测试目录）完成：F01–F28 28/28 PASS、L0 83/83 MATCH、Go real-root change acceptance 8/8 PASS，证据见 `closure-evidence/real-systemd-223/`（当前矩阵 P0 实为 20 项，全部包含在 28/28 中；历史 P0 17/17 为旧口径）。隔离 ACME 续签/失败回滚也已在 .223 本机 Pebble 完成（51/0 PASS，见 `closure-evidence/acme-local-pebble/`）。真实 Bash v3.3.7 存量迁移已在 `.87` WSL2 内 QEMU/KVM 独立 Ubuntu 24.04 VM 完成并关闭 GATE-02（`closure-evidence/gate02-vm87/`）；过程中发现并修复备份恢复 Xray 配置权限/daemon-reload 缺陷（`3e95f7a67`）。最终提交绑定的远端 CI 已获授权推送 PR #254，状态以最终 commit 的 checks 为准；arm64/QEMU 状态见 `13-REMAINING-LIMITATIONS.md`。
## 5. 实测覆盖率补齐回归记录（2026-12-24，分支 `fix/final-deep-audit-20261224-measured-coverage`）

- 本轮发现并修复产品缺陷 `C-037`/`C-388`：`xray cert status` 在 `etc/idleleo` 存在但 `etc/idleleo/schedule/jobs.json` 缺失时，把 `host.Paths.Join` 的 nil err 当作文件存在并继续 `os.ReadFile` 导致失败；修复提交 `eb23164f517fd66fce5608b12921635e68c9b76a`，新增 `TestCertStatusSucceedsWhenManagedConfDirExistsButScheduleMissing`，实测日志 `closure-evidence/measured-coverage-20261224/C-037.log`、`C-388.log`。
- 297 条原静态推断全量实测 `PASS=297 FAIL=0`，未发现未关闭回归；矩阵结果仍为 `EQUIVALENT 381`、`BETTER 17`、`INTENTIONAL_DIFFERENCE 49`、`NOT_APPLICABLE 5`，`PARTIAL/DESIGN_DIFFERENCE_PENDING/UNVERIFIED` 均为 0。
- 原 `UNVERIFIED 0` 历史记录（`closure-evidence/30-unverified-and-fixes.log`）保留；本轮新增 297 条证据位于 `closure-evidence/measured-coverage-20261224/`，全部绑定 `eb23164f5`。
- 隔离探针对外部系统工具使用临时 root、用户/挂载/网络命名空间及本地 fixture/shim（systemctl、logrotate、iptables-save、Pebble 测试 CA、公网 IP echo fixture），不修改宿主机真实配置、不连接生产服务器；真实 systemd/VM/Pebble 历史门禁记录保持不变。
