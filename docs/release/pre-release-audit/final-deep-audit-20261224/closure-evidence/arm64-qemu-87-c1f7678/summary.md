# arm64 QEMU 真实功能验收（F `c1f76783f`，最终结论 PARTIAL）

- 执行环境：`.87` WSL2 内 QEMU 8.2.2 系统模拟 `qemu-system-aarch64 -machine virt -accel tcg,thread=multi -cpu max -smp 6 -m 3072`（纯 TCG，非用户态 qemu-user）；guest 为 Ubuntu 24.04.5 LTS arm64、Linux 6.8.0-155-generic aarch64、systemd 255。
- 被测二进制（guest 内 SHA256 与 F manifest 一致）：`idleleo-linux-arm64` = `7773450f238bfe832f94307b92cae35224e715e3b3508e9f3b0b833fce5ed60c`；`idleleo-recover-linux-arm64` = `7bceb93fee538553c601941878ef9ccc8999c219bd40c70f3631f381f980fd9b`。
- 验收方式：通过离线注入 root 盘的 systemd oneshot 服务在真实 aarch64 guest 内执行 `/usr/local/sbin/arm64-acceptance.sh`；脚本直接运行 arm64 二进制，输出写入 guest `/root/arm64-acceptance.log` 并进入串口 `serial.log`。最终运行 START `2026-12-26T08:13:20Z`，END `2026-12-26T08:21:05Z`。
- 环境调整（仅 disposable guest）：单分区原始磁盘缺少 `LABEL=BOOT`/`LABEL=UEFI` 分区，移除 `/etc/fstab` 对应两行；在 guest 镜像屏蔽 36 个慢速/可选 systemd 单元（含 dpkg-db-backup、apt-daily、unattended-upgrades、fwupd、e2scrub_reap、grub-common、setvtrgb、plymouth、logrotate、systemd-logind、sysstat、cron、snapd、udev-settle 等）；未使用网络。

## 结果

| 项目 | 结果 |
|---|---|
| `idleleo --version` | rc=0，输出 `idleleo 0.3.0-rc.3-measured-rework-20261226（Go）` |
| `idleleo --help` | rc=0 |
| 未安装根 `status --json` | rc=3，“未安装：缺少管理器 metadata；只读命令不会创建文件”（预期拒绝） |
| 真实 root `backup create`（含既有 `/usr/local/share/xray -> /etc/idleleo/share/xray` 托管链接） | rc=0，1154 bytes / 3 files，`archiveSha256=21ca4626…c60c2` |
| 真实 root `backup verify` | rc=0 |
| 真实 root `backup restore --dry-run` | rc=0；`etc/idleleo/v1/data.json` 为 `replace`，既有托管 share symlink 为 `unchanged` |
| 真实 root `backup restore --yes --no-pre-backup` | **rc=1（PARTIAL 未通过）**：先完成 staging/restored 列表输出，随后 `操作失败：service apply failed: command timed out after 30s`；事务回滚，`real_restored_data={"data":"changed"}`，托管链接保持 `yes` |
| 隔离 disposable sandbox `backup create` / `verify` | rc=0 / rc=0 |
| 隔离 sandbox `backup restore --yes --no-pre-backup`（恢复前篡改 data + 新增 stale 文件） | rc=0；`sandbox_data=sandbox-original`、`sandbox_stale_pruned=yes`、`sandbox_share_link=/etc/idleleo/share/xray`、`sandbox_share_link_ok=yes` |
| `idleleo-recover -root /tmp/arm64-sandbox -json`（无 bridge journal） | rc=2，输出 `cannot recover: no bridge journal at .../journal.json: file does not exist`（预期诊断） |

## PARTIAL 边界与根因

- 真实 root restore 的失败点固定在 `service apply`：F 的产品超时为 30s，而该纯 TCG guest 中 `systemctl daemon-reload` 探针三次运行分别耗时 **79.8s / 60.3s / 52.7s**（第三次见 `serial.log` 的 `probe_daemon_reload_rc=0 elapsed_ms=52739`），且 `systemd is-system-running` 在整个验收窗口始终为 `starting`。屏蔽 36 个慢服务与移除缺失分区 fstab 后，探针仍为 52.7s，因此纯 TCG 模拟的 aarch64 systemd 速度不足是环境限制，不是 F 的事务/托管链接逻辑失败。
- 因真实 root restore 未通过，arm64 本项按任务书 C 记为 **PARTIAL**，不把 arm64 计入 447/447 通过计数；已覆盖的 9 项（version/help/status、真实 root create/verify/dry-run、隔离 sandbox restore、recover 负路径及 staging/回滚）通过，未覆盖真实 root restore 的 service apply 成功路径（同路径在 `.87` x86 KVM 独立 VM 的 F 六步 GATE-02 中 rc=0，见 `closure-evidence/gate02-vm87-c1f7678/`）。
