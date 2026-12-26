# 03 — Go 新实现能力与入口审计（Baseline C）

- 被审计候选：`go-v0.3.0-rc.3` = `71b81185de159c36d7e4590a651b58a7a5d169ec`；冻结开发基线 `origin/main` = `2a446f6dd750ad51943a55d31895597069a59afc`。两者差异仅 7 个文档/版本/构建脚本文件（27+/16−），Go 产品逻辑等价。
- 本轮本地修复分支最终 HEAD：`8f51de4c4db07b43271857e3ae39bb8fe1b139db`（包含 `ab4b9d7e3`、`f93a185ec`、`8f51de4c4`）。分支未推送、未合并、未打 tag。
- 源码入口：`cmd/idleleo/main.go` → `internal/cli`；`--help` 分组展示；`internal/cli/flags.go` 约 200+ 命令路径的未知参数白名单（未知 flag 返回 rc=2）。只读探测在隔离根与最终构建二进制上复跑，无假成功。

## 1. 实际能力对应

- **配置/协议**：`xray generate|install|edit|recover`、`change set-inbound-port`；Reality / Reality+Nginx / TLS / none，raw/ws/grpc/xhttp/ws+xhttp；UUIDv4/v5（`uuid5` 与 Python `uuid.uuid5(UUID(int=0), seed)` 实测一致）。
- **证书/ACME**：`xray cert issue|renew|revoke`；HTTP-01、DNS-01（exec 钩子与 RFC2136/TSIG）、EAB；自定义未标记证书 fail-closed 保护（非 `--takeover` 拒绝覆盖）。
- **用户/分享**：`xray user list|add|remove|uuid|email`、`xray share`；本轮补齐 user 变更后分享信息落盘失败不再静默（`f93a185ec` + `8f51de4c4`）。
- **Nginx/中转/系统**：`xray nginx-files`、`xray guard`、`xray relay`、`xray block`、`fail2ban`、`service`、`tcp`、`logs`、`backup`、`update`、`schedule`、`rill *`。
- **Nginx 片段 CLI**：提供 `list/write/add-server-name/add-upstream/remove`，原子写 + `nginx -t` + reload 回滚；但主菜单树无入口，且不生成 Bash 的交互式 host/port/weight 输入与附加 iptables 步骤（N-01/N-03/N-17，PARTIAL，待裁决）。
- **自动更新失败记录**：`internal/schedule/failures.go` 按组件/版本/清单身份持久化、抑制、清除并在 status/JSON/CLI 展示；主流程 `ab4b9d7e` 修正配置了通道但 manifest 失败被误写 `degraded` 的缺陷。
- **版本字符串**：未注入 ldflags 的源码构建显示回退 `0.2.0-phase04`；发布脚本 `packaging/build-go-release.sh` 注入 `-X .../internal/cli.Version=$VERSION`，本轮最终本地验证二进制显示 `0.3.0-rc.3-audit.20261224（Go）`。属 P3 体验问题，不影响发布制品。

## 2. 新实现独有行为（13 行，BETTER）

旧清单的 `G-06`、`G-15` 经源码核对并非 Go 独有（Bash 已有对应），已移除；保留 13 个真正 Go-only 行为，例如结构化机器可读输出、内嵌只读诊断/自检、原生容器 supervisor 状态机、可验证签名/事务模型扩展等。逐条见 `04-FEATURE-PARITY-MATRIX.csv` 中 `Go Only=Yes` 行。

## 3. 实现边界

Go 当前具备独立运行（不依赖 Bash 脚本执行核心配置/证书/更新/菜单），但真实 root/systemd、真实公网 ACME、物理 arm64 与真实存量迁移仍为外部验证缺口，详见 `13-REMAINING-LIMITATIONS.md`。