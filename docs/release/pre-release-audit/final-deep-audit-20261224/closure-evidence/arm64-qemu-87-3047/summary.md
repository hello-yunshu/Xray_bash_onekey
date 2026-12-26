# arm64 QEMU 真实功能验收（最终提交 `3047db05d`）

- 执行环境：`.87` WSL2 内 QEMU 8.2.2 系统模拟 `qemu-system-aarch64 -machine virt -accel tcg,thread=multi -cpu max`（纯 TCG，非用户态 qemu-user）；guest 为 Ubuntu 24.04.5 LTS arm64、Linux 6.8.0-155-generic aarch64、systemd 255。
- 被测二进制（guest 内 SHA256 与 `final-build/manifest.json` 一致）：`idleleo-arm64-3047` = `6934cdac…8bf37`；`idleleo-recover-arm64-3047` = `9ca33737…cb61`。
- 验收方式：通过离线注入 root 盘的 systemd oneshot 服务在真实 aarch64 guest 内执行 `/usr/local/sbin/arm64-acceptance.sh`；脚本从 `/usr/local/bin` 直接运行 arm64 二进制，输出同时写入 `/root/arm64-acceptance.log` 并由 systemd console 进入串口日志。启动需在串口紧急模式提示处发送一次 Ctrl-D 继续（与旧 arm64 QEMU 环境一致）；为 TCG 可运行性屏蔽了 cloud-init/motd-news/snapd 等慢服务，未使用网络。

## 通过项（第二次最终运行，日志见 `serial.log` 与 `arm64-acceptance-guest.log`）

| 项目 | 结果 |
|---|---|
| `idleleo --version` | rc=0，输出 `idleleo 0.3.0-rc.3-measured-rework-20261225（Go）` |
| `idleleo --help` | rc=0 |
| 未安装根 `status --json` | rc=3，输出“未安装：缺少管理器 metadata；只读命令不会创建文件”（预期未安装拒绝） |
| 真实 root `backup create --out /tmp/arm64-backup.tar.gz --json`（含已有 `/usr/local/share/xray -> /etc/idleleo/share/xray` 托管链接） | rc=0，生成归档 1153 bytes / 3 files |
| 真实 root `backup verify --archive ... --json` | rc=0，返回完整 managedResources/entries/skipped |
| 真实 root `backup restore --dry-run --json` | rc=0，`etc/idleleo/v1/data.json` 为 `replace`，既有托管 share symlink 为 `unchanged`（证明本轮 `3047db05d` 允许既有托管链接） |
| 隔离 disposable sandbox（带 `.idleleo-phase01-sandbox`）`backup create` / `verify` | rc=0 / rc=0 |
| 隔离 sandbox `backup restore --yes --no-pre-backup --json`（归档含预存托管 share symlink，恢复前篡改 data 并新增 stale 文件） | rc=0；`sandbox_data=sandbox-original`；`sandbox_stale_pruned=yes`；`sandbox_share_link=/etc/idleleo/share/xray`；`sandbox_share_link_ok=yes` |
| `idleleo-recover -root /tmp/arm64-sandbox -json`（无 bridge journal） | rc=2，输出 `cannot recover: no bridge journal at .../journal.json: file does not exist`（预期拒绝诊断） |

## 边界说明

- 第一次自动运行中，真实 root 的 `backup restore --yes --no-pre-backup` 在 systemd 尚处早期启动时进入 service apply 阶段后报 `service apply failed: command timed out after 30s`（纯 TCG 下 `systemctl` 过慢），事务回滚，数据保持 `changed`；未将其计为通过。最终运行把真实 root 验证限定为 `create/verify/dry-run`，并在隔离 root 实测完整 `restore`（rc=0）。x86 KVM 的 `.87` GATE-02 已覆盖真实 root restore + systemd reload（`closure-evidence/gate02-vm87-3047/`）。
- 本验收不使用网络，未做系统安装、Xray 进程运行或性能对比；属于 aarch64 真实二进制的核心 CLI/备份恢复/recover 负路径功能验收。
