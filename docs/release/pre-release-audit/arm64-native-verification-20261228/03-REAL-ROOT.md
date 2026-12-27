# 03 真实 root 变更检查与备份/恢复专项（原生 arm64）

## 1. real-root 变更检查

在 `xray-arm64-a` 的真实根 `/`（systemd 正常管理 xray，非 tmpdir sandbox）上执行：

```bash
python3 /work/repo/tests/go-parity/parity/realroot_change_checks.py
```

结果：**`REALROOT RESULT: PASS (8 passed, 0 failed)`**（rc=0），结果 JSON 与日志见 `evidence/vm-a/realroot/realroot-result.json`、`realroot.log`。8 项全部 PASS：

1. install 写入真实 metadata 并拉起 systemd unit（PID 22895）。
2. 端口变更提交、刷新 metadata 并重启服务（port 18444）。
3. `user add` 提交、更新 metadata 并重启服务。
4. `user remove` 提交、更新 metadata 并重启服务。
5. `--fault` 在真实 root 被拒绝且零写入（rc=2，sandbox-only）。
6. `xray -test` 失败保留旧配置并收敛（journal `REJECTED`，`recover=none`）。
7. 服务重启失败回滚并收敛（journal `ROLLED_BACK`，`recover=none`）。
8. 事务中途 `SIGKILL` 经 `change recover` 回滚成功（`recover=rolled-back`）。

## 2. 真实 root 备份/校验/恢复

在同一个 Go 管理的真实根上用 arm64 制品执行（归档保存在 `/work/evidence/backup-arm64.tar.gz`，含真实测试私钥材料，**未入库**）：

| 步骤 | 命令 | 结果 |
|---|---|---|
| 创建 | `idleleo backup create --out /work/evidence/backup-arm64.tar.gz` | rc=0；8 个文件；归档 12,742,344 B；SHA256 `3eac7249a7a39e5ebdb727c602da6aee58689a72f430e1089f3aa360598a8f7d`；`sensitive=true` |
| 校验 | `idleleo backup verify --archive /work/evidence/backup-arm64.tar.gz` | rc=0；8 entries，`createdAt=2026-12-27T18:14:09Z` |
| 恢复 | `idleleo backup restore --archive ... --yes --no-pre-backup` | rc=0；恢复 8 个文件；`xray=active` |

恢复的文件：`etc/idleleo/conf/xray/config.json`、`etc/idleleo/info/xray_info.inf`、`etc/idleleo/info/xray_info_clash.yaml`、`etc/idleleo/v1/identity.json`、`etc/idleleo/v1/metadata.json`、`etc/systemd/system/xray.service`、`etc/systemd/system/xray.service.d/10-test-no-start-limit.conf`、`usr/local/bin/xray`。

### daemon-reload 耗时

恢复前后各执行 3 次 `systemctl daemon-reload` 计时（`evidence/vm-a/realroot/backup-restore-run.log`）：

| 探针 | 耗时 |
|---|---:|
| 恢复前 | 48 ms / 47 ms / 47 ms |
| 恢复后 | 48 ms / 46 ms / 46 ms |

旧 QEMU TCG 失败的根因是同一操作耗时 52.7–79.8 s，触发备份恢复中固定 30 s 的 service apply 超时（`internal/cli/backup.go:192`）。原生 arm64 上为 46–48 ms，未触发超时；`restore` 总耗时 610 ms（另行在 VM-b GATE-02 中的计时）。该 30 s 硬编码超时仍是低配/慢宿主上的隐患，本轮未修改产品代码，建议后续评估按环境放宽或可配置。

> 备注：第一次 `backup create` 因输出归档已存在返回 rc=1（产品安全行为：拒绝覆盖既有归档），删除旧归档后重跑并保留干净日志（`backup-restore-run.log` 记录 create rc=0）。`backup-*.json` 中的 `archive` 字段为 VM 内路径；归档二进制因含私钥未提交。

## 3. 与 GATE-02 F2 的对照

本专项能通过，是因为 VM-a 是 **Go 自己安装管理**的主机：`xray.service` 以 `xray` 用户运行，配置为 `root:xray 0640`，`xray` 组存在，`backup restore` 的归一化归属仍可被 unit 读取。

GATE-02 的 F2 发生在 **Bash v3.3.7 存量主机**：unit 是 `User=nobody`、配置为 `nobody:nogroup 0600`，且主机没有 `xray` 组；`backup restore` 把配置落成 `root:root 0600` 后 xray 无法读取而失败（详见 `05-GATE-02.md`）。两者对照说明 F2 是恢复逻辑对“非 Go 托管 unit 运行用户”的适配缺陷，而不是 arm64 或 VM-a 恢复事务本身失败。