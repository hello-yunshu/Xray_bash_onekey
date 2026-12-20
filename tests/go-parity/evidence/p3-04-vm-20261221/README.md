# P3-04 独立 VM 闭环证据（2026-12-21，RC 制品 `1c05b26a8`）

在独立 QEMU 虚拟机（独立内核 + systemd）上对已签名的 RC 构建 `idleleo 0.2.0-phase04`
执行 P3-04 要求的完整序列：**安装 → 热加/热删 → repair → 重启 → doctor `--client-probe` → 备份/恢复**。
所有步骤 rc=0（repair 前 doctor 负向 rc=1），验证了容器内无法覆盖的真实 systemd 重启与持久化行为。

> 性质：虚拟化环境（QEMU TCG），不是真实 VPS/云主机；仅单台 VM；未做掉电（硬断电）与接管/迁移测试。

## 环境

- 宿主：测试 Ubuntu 主机（私网地址省略），`qemu-system-x86_64 10.2.1`；嵌套 KVM 下客户机卡在引导，
  故使用 `-accel tcg,thread=multi -machine q35 -cpu max -m 1536 -smp 2`（TCG 模拟）。
- 客户机：Debian GNU/Linux 13 (trixie)，内核 `6.12.122+deb13-cloud-amd64`，systemd 257.13，2 vCPU，1469 MiB，`virt=qemu`。
- 产品：`idleleo 0.2.0-phase04`（`dist/rc-1c05b26a8/idleleo-linux-amd64`，已生产签名清单）
  与 `Xray 26.11.9 (676eaf6)`；均放入 `/usr/local/bin/`。
- 镜像/seed：Debian 13 genericcloud qcow2 + cloud-init NoCloud ISO（用户 `qa`，仅密钥 SSH，NOPASSWD sudo）。
- 原件见 `00-environment-after.txt`、`05-boot-before.txt`、`05-after-reboot.txt`；哈希见 `checksums.sha256`。

## 结果

| 步骤 | 命令（root） | 结果 | 证据 |
|---|---|---|---|
| 1 安装 Reality | `idleleo xray install --binary /usr/local/bin/xray --mode reality --domain www.cloudflare.com --target www.cloudflare.com --port 443 --json` | rc=0；xray active/enabled；config 640 root:xray | `01-install.*` |
| 2 热加用户 | `idleleo xray user add --sandbox / --validator /usr/local/bin/xray --managed-systemd --email p3vm-alice --json` | rc=0，COMMITTED；配置新增 `p3vm-alice`，服务 active | `02-hot-add.*` |
| 3 热删用户 | `idleleo xray user remove --sandbox / --validator /usr/local/bin/xray --managed-systemd --email p3vm-alice --json` | rc=0，COMMITTED；SHA 还原为 `8b98624f…`，仅剩主用户，服务 active | `03-hot-remove.*` |
| 4 repair 权限回归 | 先破坏权限（config 0600 root:root、conf 0750 root:root）→ `idleleo doctor --json` → `idleleo repair --json` | doctor rc=1（`service-access` fail）→ repair rc=0 `healthy=true`（10 actions）→ config 640 root:xray、conf 750 root:xray、doctor rc=0、服务 active | `04-repair-*` |
| 5 重启 | `systemctl reboot` | boot_id `2ff4611d…` → `36d8e4d8…`；uptime 1 min；systemd running；xray active/enabled；config 权限与用户保持 | `05-boot-before.txt`、`05-after-reboot.txt` |
| 6 真实客户端探针 | `idleleo doctor --deep --client-probe --probe-url http://1.2.3.4:18080/fast --probe-expect p3vm-ok --json` | rc=0；`evidenceLevel=REAL_CLIENT_PASS`；`client-probe` ok / HTTP 200，8 bytes | `06-doctor-probe.*` |
| 7 备份/恢复 | `backup create --json` → `backup verify --archive … --json` → 加 `p3vm-dave` → `backup restore --archive … --json` | create/verify rc=0（归档 1486 B，sha256 `fd3b8c6b…`）；恢复后 `p3vm-dave` 消失、配置 SHA 回到 `8b98624f…`、权限 640 root:xray、服务 active | `07-*` |
| 8 恢复后探针 | 同步骤 6 | rc=0；`REAL_CLIENT_PASS` | `08-doctor-after-restore.*` |

补充事实：真实宿主写入在 `/var/log/idleleo/system-writes.log` 留痕（`mode=host`，敏感参数 `<redacted>`）。
热加/热删期间配置 SHA 为 `8b98624f… → 41e9f6d4… → 8b98624f…`。

## 边界与未覆盖

- **不是真实 VPS/公网**：QEMU TCG 虚拟机，单内核单机；不能替代生产云主机验收。
- **未覆盖掉电恢复**：仅执行了 `systemctl reboot` 优雅重启；T03 的真实断电/mid-apply 仍只有单测与容器证据。
- **未覆盖接管/迁移**：T12 的旧安装接管到独立 VM 未在本轮执行。
- **本地源站**：`http://1.2.3.4:18080` 绑定在 VM 回环别名上（public-looking，绕过 freedom 对私网的黑洞），
  仅用于 `--client-probe` 回源校验；Reality `dest` 为 `www.cloudflare.com:443`。
- 备份归档含私钥，**未入库**；只保留归档 SHA-256、大小与 JSON 输出。
- 本目录不含私钥/口令；公网 IP 仅 `1.2.3.4`（回环测试别名，已在卫生允许清单），
  已通过 `check_evidence_hygiene.py`。
