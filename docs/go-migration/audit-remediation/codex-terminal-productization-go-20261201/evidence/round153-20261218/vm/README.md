# Round153：用户态 QEMU/TCG 实机模拟（成功启动）

- 日期：2026-12-18
- 环境：无 KVM、无 `CAP_SYS_ADMIN`、宿主 PID 1 非 systemd 的沙箱
- 结论：**TCG 全模拟启动 Debian 13 成功，PID 1 = systemd，Xray 真实安装并 active/enabled，监听 *:443**
- 分类：`EMULATED_SYSTEMD_HOST`（模拟主机），**不是真实 VPS、不是真实客户端数据面、不是 owner 验收**
- 总体状态：**NO_GO / OPEN，RELEASE_AUTHORIZED=NO**

## 1. 启动链与校验

| 项 | 值 |
|---|---|
| QEMU | `qemu-system-x86_64 10.0.13`（apt 经代理安装，`qemu-system-x86`） |
| 镜像 | `debian-13-genericcloud-amd64.qcow2`，341,835,776 字节 |
| 镜像 SHA512 | 实测 = 官方 `SHA512SUMS` 的 `95353a3b…a2e42`，**match=YES**（`image-verify.txt`） |
| 种子 | NoCloud `seed.iso`（pycdlib 生成，用户 `qa`，仅密钥登录，NOPASSWD sudo） |
| 启动 | `-accel tcg,thread=multi -cpu max -m 2048 -smp 2`，SSH 就绪 **40s**（`boot-summary.txt`） |
| 虚拟机事实 | PID1 `systemd`、`system_state=running`、`virt=qemu`、Debian 13、kernel 6.12、2 vCPU/2 GiB、130 units |

## 2. 实机项实测结果

| 项 | 结果 | 证据 |
|---|---|---|
| Xray 真实安装（Reality+raw） | 首次缺 `--domain` 被拒（rc=2），补 `--domain` 后 **COMMITTED**，unit `active/enabled`，`*:443` 由 xray 监听 | `install-reality.log` |
| 健康节点状态 | `installed: true`、`tls: Reality`、`service: xray=active nginx=inactive enabled=enabled source=systemctl`、`matchesMetadata: true` | `capture/cli-*-status.txt`、`cli-json-status.json` |
| doctor | 六语均 `pass=8 warn=2 fail=0 skipped=2`，`evidence-level: FILE_AND_SERVICE` | `capture/cli-*-doctor.txt` |
| service status | 六语均显示真实 systemctl 状态（xray active/enabled，nginx not-found） | `capture/cli-*-service.txt` |
| 用户添加（真实事务） | `--sandbox / --service <wrapper> --validator xray` → **COMMITTED**，rc=0 | `real-mutations.log` |
| 端口 443→8443→443 | 两次均 **COMMITTED**；首次错误用 `--service xray` 触发真实失败 → `ROLLED_BACK`、`serviceExit=2`、监听保持 443（真实回滚证据） | `real-mutations.log` |
| 备份创建/校验/恢复 | 真实 root 上 create rc=0、verify rc=0、**restore rc=0**，恢复后 systemd 重启，xray 仍 active、监听 443 | `backup-restore.log` |
| 证书状态（真实节点本地自签） | `state=renewal-due keyPresent=true remainingDays=1`（2 天自签证书） | `tls-attempt.log` |

### 关键边界

- 节点为 **自签证书 / Reality**，无公共 CA、无真实域名解析、无客户端 VLESS 会话，`--client-probe` 未运行。
- `--service` 使用真实 `systemctl restart xray` 包装器；这不是 fake systemctl。
- TLS+WS 切换未完成：对已装 Reality 节点再次 `xray install --mode tls --transport ws` 返回 rc=0 但报告仍为 `mode=reality`（疑似既有安装模式切换被忽略或需先卸载），**P0-B TLS+WS 首页仍未实拍**。
- 六语 PTY 首页本轮的 `script`/`ssh -tt` 组合仍被判"未检测到 TTY"，捕获失败，已删除无效文件并记 NOT_RUN；六语 CLI 输出有效。

## 3. 精确解除/后续条件

| 缺口 | 条件 |
|---|---|
| P0-B TLS+WS 六语首页 | 在一次性 VM 内先 `xray uninstall`（或克隆新 VM）再以 `--mode tls --transport ws --cert --cert-key` 安装；或提供真实 TLS 节点 |
| 真实客户端数据面 | VM 内运行合法客户端 + 公网/端口转发；本轮无 |
| 公共 ACME / BBR / 中断恢复 / secondary | 仍需域名+CA、宿主 sysctl 授权、故障注入与第二台节点 |
| 原生终端/owner 视觉 | 仍需真实设备与 owner 明示接受 |

## 复现（主机侧）

```bash
sudo apt-get install -y --no-install-recommends qemu-system-x86 qemu-utils
curl -L -o debian.qcow2 https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2
echo "95353a3ba8480eb3560ccbb6cff82738d9d0fb066cc30fff9ce8d6978468f8cb82d5b935b8f150d3f481f33dba62be6b2236e7a79111e33569762269867a2e42  debian.qcow2" | sha512sum -c -
qemu-system-x86_64 -accel tcg,thread=multi -cpu max -m 2048 -smp 2 \
  -drive file=debian.qcow2,if=virtio,format=qcow2 \
  -drive file=seed.iso,media=cdrom,format=raw \
  -netdev user,id=n0,hostfwd=tcp:127.0.0.1:2222-:22 -device virtio-net-pci,netdev=n0 -nographic -no-reboot
ssh -i id_ed25519 -p 2222 qa@127.0.0.1 'ps -p 1 -o comm=; systemctl is-system-running; systemd-detect-virt'
```
