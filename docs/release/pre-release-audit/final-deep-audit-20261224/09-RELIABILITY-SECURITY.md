# 09 — 可靠性与安全工程审计

唯一最终候选提交（RELEASE_COMMIT）：`bd2338c3991da9352d66ae2fb541aaecfac71c34`；产品行为修复提交：`427025bc9de928e8dbfc4969c16a9bad9cd06367`。最终证据目录：`closure-evidence/measured-rework-20261224/`（下表列出的原 `eb23483a6`/`313acefcb` 为原收口历史修复提交，已在 RELEASE_COMMIT 中保留；最终回归逐条绑定见 `tests/`、297 个探针日志与 `gates/`）。

## 1. 重点遗留项收口

| 项 | 本轮结果 | 证据 / 限制 |
|---|---|---|
| **C-315** Shell 版本配置同步 | 已修复为 EQUIVALENT：Go 版本变化同步已有 Bash `install_config.json.shell_version`，保留其他字段与 metadata 快照，事务失败回滚 | `427025bc9`；`internal/store/legacyconfig_test.go`、`internal/deploy/c315_shellversion_test.go`、`internal/legacybridge/shellversion_roundtrip_test.go` |
| **N-01/N-03/N-17** Nginx 片段管理 | 已关闭：配置菜单内可列/建/改/删片段；引导式 upstream 支持 host/port/weight；菜单接入 balance/serverNames；防火墙 IPv4/IPv6 追加幂等、失败回滚片段 | `427025bc9`；`menu_nginx_files_test.go`、`nginxupstream_test.go`、`ensure_port_test.go` |
| **F20** Fail2ban 安装 | 已补齐不弱于 Bash：真实 root 主机默认调用 apt-get/dnf/yum/apk 安装 fail2ban，`--no-install-package` 可关闭；沙箱不调用系统包管理器 | `internal/deploy/fail2ban_package_test.go`；全量测试通过 |
| **F25** TCP/BBR 优化 | 本地、显式 `--confirm`、事务式 sysctl/BBR，保留失败回滚；不下载执行远端 tcp.sh。80/80 夹具通过 | `tests/C-053.log`（RELEASE_COMMIT `bd2338c399`）；该差异已按 C-053 Decision Ref `USER-APPROVED-20261224` 获批为设计差异 |
| **SEC-01** 外部 Nginx 验签 | 2026-12-25T07:38:31Z 重新拉取当前最新 tag `v2026.12.22.7918` 的 `release-manifest.json`、`SHA256SUMS` 及两个架构 tar.gz：Ed25519 验签通过；下载资产与 manifest 在 `SHA256SUMS` 中全部一致（arm `710cd35e…2e2fd`、x86 `37215760…fd2c1`、manifest `881ab520…7f8a9`） | `closure-evidence/measured-rework-20261224/sec01-live/verify.log`、`release-manifest.json`、`SHA256SUMS`（绑定 `release_commit=bd2338c3991da9352d66ae2fb541aaecfac71c34`；下载的 19MB 归档验后删除，可由日志 URL/哈希复现） |
| **DEF-E-003** 备份恢复清理面 | 已修复：恢复按托管配置树裁剪归档外残留并保存回滚快照 | `bd2338c39`（RELEASE_COMMIT）；`TestRestorePrunesStaleManagedTreeFilesAndRollsBack`（`tests/` 定向日志） |
| **DEF-F-003** 无 ldflags 版本回退 | 已修复：新增 `internal/buildinfo`，无注入时从构建信息解析，否则回退 `dev`；不伪装固定版本 | `internal/buildinfo/buildinfo.go`、`cli.CurrentVersion()`；F27 29/29 通过 |
| **N02 / W03 / G08** | 代码层修复保持：Nginx 三层回滚、按组件失败记录、分享落盘告警；本轮全量回归通过 | `go test ./...`；真实 systemd 故障注入仍属外部门禁 |

## 2. 权限、敏感信息与执行边界

- 运行配置、备份归档、分享文件 0600；事务 journal 0640；恢复强制 0600；外部命令固定 PATH、无 shell、超时与输出脱敏保持。
- Nginx 片段写路径/名称校验、`nginx -t` 与 reload 失败回滚保持；新增 upstream 过程中的防火墙失败会回滚新片段。
- ACME：本地 Pebble 测试 CA 覆盖 HTTP-01/DNS-01/EAB 配置校验、DNS provider hook、RFC2136 TSIG、EAB 注册、证书替换与 reload 失败恢复（`closure-evidence/measured-rework-20261224/` 中对应 ACME 行的最终提交探针日志）；未使用生产 CA 凭据或真实生产服务器。
- 未发现 P0/P1 产品缺陷；矩阵中 P0–P3 未解决计数均为 0。

## 3. 外部验证边界

- **DEF-F-001**：当前线上 manifest 验签与哈希链有效；未来持续签名依赖外部发布流水线，建议作为发布前门禁并在外部仓库增加监控，而非由本仓保管私钥。
- **DEF-D-001/DEF-E-001/DEF-D-002**：真实 systemd 全量验收、真实存量迁移、公网 ACME 续签均受当前容器环境（无 systemd PID 1、无公网测试域名/CA 凭据）阻塞，见 `13-REMAINING-LIMITATIONS.md`。