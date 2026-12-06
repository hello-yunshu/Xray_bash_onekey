# D2-08 Bash 停服恢复补充实测 · 2026-12-07

**判定：PARTIAL，未关闭。** 该实测证明冻结 Bash 的真实备份恢复菜单在 Xray 已停服的条件下可以完整恢复、重启服务并恢复客户端数据面；它不修复也不抹去之前 Xray 运行时覆盖二进制触发的 `Text file busy`。本证据不授权将停服作为未声明的自动前置条件。

## 环境和冻结对象

- Ubuntu Docker 验收机：`192.168.3.223`；一次性 `idleleo-e2e:24.04` 容器；systemd 实际运行。
- Bash 源码：冻结提交 `0fa7052e51b9bd7e6ffb46bc86befb006034da3c`，`install.sh` SHA-256 `a8e4d850da40295303785d17bc3ee629574932b56aef9ae3905baf4e6797358c`。
- Xray：真实 Xray 26.11.9；SHA-256 `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368f6f662f9f6a66d`。
- 操作经真实 PTY 菜单执行：备份 `7→1`，服务停止 `4→1→3`，恢复最新备份 `7→2→确认`，再启动 `4→1→2`。PTY 捕获器按新输出提示同步，并对 UUID/URI 脱敏。

## 权威运行 r6 结果

- `runner.log` 末行为 `runner_exit=0`；四个 PTY 会话均正常退出。
- 真实菜单停服后 `systemctl is-active xray` 为 `inactive`，443 listener 消失。
- 菜单恢复输出 `恢复成功`；备份前后 `install_config.json` 的 SHA-256 相同，Xray 二进制 SHA-256 相同；严格 diff 均为空（`logs/config-restore.diff`、`logs/xray-restore.diff`）。
- 恢复后的 Xray 配置 `run -test` 为 `Configuration OK`。再通过真实 Bash 服务菜单启动，服务 `active`，443 listener 恢复。
- 真实 Reality 客户端经本机 SOCKS 访问外网，curl exit 0，HTTP 301，167 bytes。见 `logs/client-probe.txt` 与 `logs/client.log`。
- PTY 完整记录以 gzip 无损压缩保存：`pty/backup-create.pty.log.gz`、`pty/service-stop.pty.log.gz`、`pty/backup-restore-stopped.pty.log.gz`、`pty/service-start-after-restore.pty.log.gz`；同目录 `*.screen.log.gz` 记录便于终端复原。日志/摘要和重放脚本由 `SHA256SUMS` 覆盖。

## 保留的原失败与边界

上一轮活动 Xray 上恢复时，Bash 的 `cp` 覆盖被执行中的 Xray 拒绝，报 `Text file busy`；该路径导致恢复不完整。r6 是显式先经菜单停止服务后的条件化复测，不能称为修复原失败，也没有更改冻结 Bash、Go Guard 或验收口径。因此 D2-08 继续 PARTIAL，仍需对活动服务覆盖行为做产品级安全修复或依据契约确认一个安全且受支持的停服恢复流程，并完成同任务复验。

夹具无效尝试见 `attempts/chronology.md`。所有一次性容器及远端临时目录已移除；只提交脱敏终端记录、状态摘要和日志，不保留含私钥的备份或配置。
