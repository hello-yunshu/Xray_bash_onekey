# 01 环境、制品与执行边界

## 1. 宿主机与 VM

| 项目 | 值 |
|---|---|
| 宿主机 | macOS 27.3（Build 26C62），Apple M5，arm64，10 核，32 GiB 内存；OrbStack 2.3.2（commit ca8ac8b…） |
| 虚拟化 | OrbStack 原生 Linux VM（VM 内 `uname -r` 为 `7.3.7-orbstack`，`systemd-detect-virt=lxc`）；不是旧审计的 QEMU TCG 软件模拟 |
| VM 系统 | 全部 Ubuntu 24.04.5 LTS（noble），systemd 255（255.4-1ubuntu8.19），aarch64 |
| `xray-arm64-a` | cgroup 限额 4 vCPU（`400000/100000`）、6 GiB 内存、64 GiB 盘；跑F01–F28/L0、real-root、备份恢复、防火墙/fail2ban、真实 Xray 安装与客户端探测 |
| `xray-arm64-b` | 4 vCPU、4 GiB、40 GiB；全新安装 Bash v3.3.7 后跑性能采样与 GATE-02（重建前两次尝试仅作发现记录，见 `05-GATE-02.md`） |
| `xray-arm64-c` | 2 vCPU、2 GiB、30 GiB；全新环境跑 Go `xray install` 计时与 Go `status --json` 采样 |
| 资源口径 | OrbStack 共享宿主内核，因此 VM 内 `nproc`/`free` 显示宿主 10 核/16 GiB（宿主 32 GiB 的一半可见），实际约束以上表 cgroup 为准 |

旧 `audit-vm` 保持原状未使用。环境信息原文见 `evidence/vm-b/env-b.txt`、`evidence/vm-c/env-c.txt` 及下文已知信息。

## 2. 源码与制品

- 源码：`main` = `0d3bb445af87f0230f3c0193e17982c3cb6d6572`（干净 checkout，`git status --porcelain` 0 行；工作树在构建后仍干净，`vm-a/release/repo_clean_after_build.txt` 为空）。
- 旧版基线：`v3.3.7` = `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc`，`install.sh` 大小 769,337 B，SHA256 `9341cd58e5656fe6a16f73e6ab2caafff1771c9b78d3ee43047f585c09c6cc22`。
- 构建命令（VM-a，仓库外输出目录）：`VERSION=0.3.0-rc.3+arm64-audit.20261228 packaging/build-go-release.sh /opt/audit/out/release`；`release_build.log` 记录 `go=go1.27.4`、双架构哈希；arm64 连续两次构建哈希一致（可复现）。
- 工具链与依赖固定：
  - Go 1.27.4 `linux-arm64` 官方包 SHA256 `3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92`（仅 go.dev include=all JSON 提供该校验值）。
  - 测试用 Xray 26.11.9 arm64 zip SHA256 `64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be`，解压后 `/opt/xray/xray` SHA256 `c2d1e66a130556d32089adcf38202fcb6f9027e41fb456cc2cda9a5fabdc093a`（`vm-a/release` 之外）。
  - GeoData release `202612262203`，存放 `/opt/audit/geo`（`geoip.dat`、`geosite.dat`）。
- 构建产物（`vm-a/release/manifest.json`、`SHA256SUMS`）：

| 制品 | 大小（B） | SHA256 |
|---|---:|---|
| `idleleo-linux-arm64` | 15,597,728 | `e6fcec62938df3a1599ac61214c4adfe196749b04cbb53cfca88447b32bdde1d` |
| `idleleo-recover-linux-arm64` | 5,767,328 | `872c93b38089401e1bfe0484fa1399ce97082bc6541cf56cf0ae756736badabe` |
| `idleleo-linux-amd64` | 17,191,072 | `703ba988c9a921552c46b484ccae489ee3f6fe41a4da2d0b773cc4abafc27a8f` |
| `idleleo-recover-linux-amd64` | 6,082,720 | `f97dfbc2584bfcc3e9f4e34faac7ae0393666e815a6c5e9f402d0c0c118e521e` |

> 说明：`release_build.log` 显示 `bridge-manifests: SKIPPED (set BRIDGE_BASE_URL to the immutable release asset origin)`，即本轮未验证不可变发布源上的 bridge 清单，与历史审计口径一致（`release_certified=False`）。制品二进制不入库。

## 3. 执行边界与路径约定

- 所有门禁均放在世界可读的 `/opt/audit`（VM-a）或 `/opt/audit-b`（VM-b）下执行，避免管理员 home（权限 0700）影响 non-root 探针。
- 首次 VM-a 在管理员 home 目录下跑门禁时 F15/F22/F25 因 non-root 探针读不到该目录文件报 `permission denied`（7 条 FAIL，集中在 F15/F22/F25 的 non-root 探针）；判定为路径权限问题而非产品失败，删除该 VM 并重建全新 `xray-arm64-a`、改用 `/opt/audit` 重跑得到 0 FAIL 的证据（`02-F01-F28-L0.md`）。首次尝试原始日志保留在工作机临时目录，未入库。
- 未改任何测试断言、探针或产品代码；未使用生产服务器、生产证书或签名私钥；GATE-02 在独立 `xray-arm64-b` 上用公开 Bash v3.3.7 安装脚本与临时 Reality 参数执行，测试产生的归档与私钥不入库。

## 4. 复跑脚本

`evidence/scripts/` 收录本轮实际使用的三个脚本：

- `setup_vm_a.sh`：VM-a 下载固定版本 Go/Xray/GeoData 并建 `/opt/audit/{repo,legacy,geo,out}`（含 curl 重试与断点续传）。
- `gate02_run_v2.sh`：GATE-02 最终版（复现 F1、切语言、takeover1、backup create/verify/restore、metadata export + deactivate、记录服务健康、算子修复、takeover2）。
- `perf_sample.py`：VM-b 上 Go vs Bash 只读命令基准（20 次，含 RSS 采样）。VM-c 的 `perf_status.py` 与结果在 `vm-c/`。