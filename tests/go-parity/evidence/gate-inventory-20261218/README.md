# 门禁执行证据（2026-12-18）

本目录是 `docs/release/gate-inventory.md` 的原始证据，全部为本机真实运行产物，
没有手工改写的结论行。

## 绑定关系

| 项 | 值 |
|---|---|
| 产品代码 | `2f25ba36133ef709cb9e045eaa1a1670fc756a44`（源码构建，非预编译投放） |
| idleleo 二进制 | `5a02bff17ff07e76e6fdfc1c1cb35d670b2c7d2bd3d0da92c6f9c03c60fcfebf` |
| Bash oracle | `3b2a5045fec4535e189a0b25ca27dc534945bab5` |
| install.sh | `a8e4d850da40295303785d17bc3ee629574932b56aef9ae3905baf4e6797358c` |
| 执行环境 | QEMU Debian 13 (trixie)，systemd 257，root，4 vCPU，xray 26.11.9 |

2f25ba361 之后到 HEAD 的改动只有 `internal/release/signature.go` 的注释、docs、dist 与
`run_gate_inventory.py` 的 F17 分类，无产品逻辑变化。

## 目录

| 目录 | 内容 |
|---|---|
| `vm-2f25ba3/` | 28 项全量结果：`summary.json/md`、每项 `rc.txt`/`stdout.txt`/`stderr.txt`/`run.json` 与顶层原始日志 |
| `f01-diagnosis/` | F01 三轮复现（基线、目标改本机、4 vCPU）的摘要与原始日志 |
| `host-f20/` | F20 在宿主 root 下的复跑（107 passed / 1 failed，同因 sshd jail） |
| `host-a-nonroot/` | 非 root 宿主上 A 类复跑，仅作环境差异记录 |
| `l0/` | L0 功能对等 83 例结果（`LIVE_PINNED_CLEAN`） |
| `two-node-relay/` | 两台 QEMU 的 relay 拓扑：源站→中转→中断→恢复→reload |
| `tcp-bbr/` | `tcp apply`→VM 重启→`tcp rollback`，以及 cubic/bbr 回环吞吐对照 |

## 校验和

```console
$ cd vm-2f25ba3 && sha256sum -c checksums.sha256
```

`checksums.sha256` 是相对路径、只覆盖本仓库实际收录的文件。
VM 上完整工作目录（约 67 MB，含每个夹具的沙箱根）的清单另存为
`checksums.vm-full.sha256`，那份清单里的工作目录**没有**入库，仅为可追溯性保留。

## 明确未覆盖

- 公网 CA、DNS-01、EAB、真实公网链路（见 inventory 第 4、5 节）。
- 真实 docker 镜像（本沙箱无 docker daemon）。
- 干净 fail2ban 环境（无 sshd）下的 F20 断言。
- owner 18 屏签收与 OPS 重签。
