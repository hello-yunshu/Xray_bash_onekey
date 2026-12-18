# Bash 更新菜单拒绝降级 · 2026-12-07

**结论：D2-13 仍 PARTIAL / 未通过。** 本记录补上冻结 Bash 3.3.6 的真实更新菜单负向路径，证明在线 Xray 版本低于当前安装版本时，菜单会拒绝降级；它不证明 Bash 成功检查新版本、执行升级、取消更新后的业务状态，也不构成完整 Bash/Go 同任务验收。

## 环境与来源

- 冻结 Bash 源码：`0fa7052e51b9bd7e6ffb46bc86befb006034da3c`；`install.sh` SHA-256 `a8e4d850da40295303785d17bc3ee629574932b56aef9ae3905baf4e6797358c`。
- Ubuntu `192.168.3.223` 上一次性容器 `idleleo-e2e:24.04`，镜像 ID `sha256:671198e1d3a2bf12e1123b582d1ae621b12221bc879b3326c9b752b572ccaa4a`，systemd 正常运行。Xray 26.11.9 SHA-256 `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`。
- 真实在线元数据显示 Bash 3.3.6 / Xray 26.11.9，在线清单为 Xray 26.10.31；菜单操作为主菜单 `5` → 更新向导 `2`。PTY 捕获器等待新产生的提示后才输入，并只选择拒绝降级路径和退出。
- 参考 [runner.log](runner.log)、[read-version.log](logs/read-version.log)、[PTY 原始转录](pty/bash-xray-update-downgrade-guard.pty.log.gz)、[屏幕转录](pty/bash-xray-update-downgrade-guard.screen.log.gz) 与 [decision JSON](pty/bash-xray-update-downgrade-guard.json)。转录在保存前对 UUID 和分享 URI 执行脱敏。

## 观察到的结果

- 菜单显示“已安装版本高于在线清单，不执行降级”；实际版本 `26.11.9`，在线版本 `26.10.31`。
- 更新操作前后跟踪的 Bash 脚本、Xray 二进制、安装元数据、运行配置、systemd 单元和 cron 摘要一致；[hash diff](logs/hashes.diff) 为空，SHA 清单分别见 `hashes-before.txt` / `hashes-after.txt`。
- Xray 保持 `active`，更新前后配置测试均通过；真实 Reality 客户端经 SOCKS 请求返回 HTTP 301、167 字节（[探测 JSON](logs/client-probe.json) 与 [客户端日志](logs/client.log)）。完整运行通过严格哈希差异断言后才退出 0。
- 更新应用没有执行，也没有伪造在线新版本或绕过降级保护。D2-13 仍未通过，原因是当前实际在线版本低于运行版本，无法安全验证正向升级；Bash/Go 对照也尚未覆盖同版本的更新 apply。
- `install_config.json` 的脱敏前后摘要单独记录在 `install-config-sha256-before.txt` / `install-config-sha256-after.txt`，两者一致；没有将包含密钥的配置内容写入或提交。

## 夹具修正与失败记录

- 最初两次输入序列未同步真实菜单提示，另有一次提示匹配误读累计 PTY 缓冲区；这些运行均为无效夹具尝试，不计入结果，见 [`attempts/`](attempts/)。
- 后续找到测试入口漏调真实 Bash 启动流程中的 `harden_config_permissions_if_needed`，造成脚本重启时合法地补齐 Reality 元数据默认字段。该次也排除。最终夹具按实际启动顺序初始化，并在同一真实 PTY 会话内取前后摘要。
- 最终权威运行使用独立容器 `idleleo-bash-update-menu-r9`，严格 `diff` 断言为空、Xray 客户端探测成功，随后删除容器。最终 PTY 捕获器仅落盘配置 SHA-256，不保存配置快照；所有远端临时容器和测试目录均已清理。

## 可重放入口

`run_update_menu_inside.sh` 与 `pty_capture_update.py` 是证据采集脚本；重新运行需要 `.223` 上的冻结 Bash 源码目录、一次性 Ubuntu systemd 镜像及测试用 Xray 客户端。日志、转录、脚本和索引哈希见本目录 `SHA256SUMS`。
