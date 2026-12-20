# RC 最终轮证据索引（2026-12-20）

产品提交：`1c05b26a831fc9781aadf2a791ef3b5522304c37`
分支：`work/go-hardening-parity-20261119`（草稿 PR #201；未合并 main、未打 tag、未发 Release）
VM 验收二进制：`/srv/gate/bin/idleleo-final`，SHA-256
`88c683fb3a427bddf0d1ca955028d18f592ffdaa4a01f39dc1c47630e92cb62c`
（同提交干净克隆构建，`go version -m` 显示 `vcs.revision=1c05b26a8…`、`vcs.modified=false`）
制品：`dist/rc-1c05b26a8/`（已生产私钥签名，2026-12-21；manifest SHA-256 `ea4ea78d…`）
Bash oracle：固定提交 `3b2a5045fec4535e189a0b25ca27dc534945bab5`（`install.sh` SHA-256
`a8e4d850da40295303785d17bc3ee629574932b56aef9ae3905baf4e6797358c`）；Bash 冻结在 `v3.3.6`。

## 目录与结果

| 目录/文件 | 内容 | 结论 |
|---|---|---|
| `gate/` | 28 项门禁干净顺序单次运行（VM Debian 13 + systemd 257；分支仓库测试 + 固定 Bash oracle） | **28 PASS / 0 FAIL / 0 BLOCKED**（`gate/summary.json`） |
| `l0/` | L0 功能对等（宿主，`run_parity.py --require-live --require-native-l0`） | **83/83 MATCH** |
| `regression/` | `static.log`（gofmt/vet/mod verify）、`go-test.log`、`go-test-race.log`、`build-go-release.log` | 全部 `rc=0` |
| `optimization/startup-memory.json` | i18n 延迟加载优化前后基准（启动/最大 RSS/并行 16×4、32×8） | 见 `docs/release/RC_AUDIT_OPTIMIZATION.md` §3 |
| `p1-02-ubuntu2404/` | Ubuntu 24.04.5 + 真实 systemd 容器：`xray install`（Reality）→ `--keep-config` 升级（含重复）→ `uninstall --purge` → 二次卸载；`run.log`、JSON、`os-release.txt`、脱敏的 `config-install.json` | **30/0 PASS** |
| `p1-04-arm64/` | `qemu-aarch64-static` 用户态**模拟**执行最终 arm64 主程序/recover（version/help/rill status/cert status/stats 路径/backup/recover help）；`arm64-run.log`、`artifacts.sha256`、`file.txt` | **PASS（模拟，非 arm64 实机）** |
| `p1-15-docker-image/` | QEMU VM 内 Docker 真实构建 `docker/Dockerfile` 产品镜像（ID `bf8cf480…`）：entrypoint `start` → `container up` → install（Reality、`--no-service`）→ 端口/进程 → 重复 up → `--keep-config` 升级 → `docker restart` 自启 → `uninstall --purge` 停服关端口 → `container down`（幂等） | **39/0 PASS** |
| `p1-16-pebble/` | QEMU VM 内 Docker 运行 Pebble + challtestsrv（要求 EAB）：EAB 缺失/错误拒绝；HTTP-01 与 DNS-01 通配符签发/续期跳过/强制续期/hook 失败保留旧证书对；链/SAN/权限校验；`summary.json`、`run.log`、容器日志 | **51/0 PASS**（`ACME_LOCAL_PEBBLE`，非公网 CA） |
| `p1-11-signing/` | 临时测试密钥流程与**生产私钥签名**（2026-12-21，单密钥 Ed25519，公钥指纹 `de1375e3…`）：制品校验、manifest 一致性、未签名/生产锚点拒绝测试签名、size/sha/version 三类篡改拒绝、OpenSSL 直接验签、`internal/release` 单测；生产锚点 preflight `rc=0`；`manifest.signed.production.json`、`production-signing.log`、`production-pub.pem`（仅公钥与日志） | **PASS**（传签名流程 + 生产签名均完成） |
| `relay-two-node/` | 两台 QEMU VM + 宿主 SSH 转发：origin 本地读、受管 relay 安装、真实 HTTP 200、后端中断可见、恢复、reload 后监听不丢 | **6/6，`failedSteps=0`** |
| `netem/` | VM2 loopback `tc netem`：50ms 延迟、20% 丢包、短超时、断连与恢复、qdisc 清理 | **10 passed / 0 failed** |
| `tcp-bbr/` | VM2：缺 `tcp_bbr` 模块拒绝 → `modprobe` → `tcp apply bbr-fq --confirm` → 冷重启持久化 → `tcp rollback`（当前值与 sysctl 文件清理） | PASS（apply/reboot/rollback 全链路） |
| `phase03/final-vm-218-passed.log` | Bash → Go 迁移 E2E（VM1 真实 systemd/nginx/xray/crontab） | **218 passed, 0 failed, rc=0** |

## 环境与命令摘要

- **宿主**：Debian 13（trixie），无 systemd、无 sshd、无 `CAP_SYS_ADMIN`（因此无法在宿主运行
  Docker daemon）。用于静态/竞态/L0/临时签名；Go 1.27.4 + gcc。
- **VM1**：QEMU TCG Debian 13，systemd 257，root，xray 26.10.31，nginx 1.26.3，fail2ban 1.1.0。
  特此说明：宿主无法运行 Docker，Docker daemon 安装并运行在 VM1 内；
  受宿主沙箱网络限制，镜像拉取经可达镜像源（`docker.m.daocloud.io` 后重打 tag），
  Xray 固定版本安装器（上游 ref `e741a4f…`）无条件传 `-x "$PROXY"` 会禁用代理，构建时使用
  临时 `Dockerfile.local` 仅在安装命令追加 `-p http://10.0.2.2:18080`；仓库
  `docker/Dockerfile` 未改，其余构建层与最终镜像一致。
- **VM2（node-a）**：QEMU TCG Debian 13，systemd，root；relay origin、netem、BBR。
- **Ubuntu 24.04 镜像**：从可达镜像源拉取 `ubuntu:24.04`（24.04.5）并安装 systemd 等运行
  依赖构建的测试镜像 `idleleo-ubuntu2404-sd:test`；`run_ubuntu2404_cycle.sh` 运行于
  `docker run --privileged --cgroupns=host --network host`。

主要命令（均真实执行）：

```bash
# 28 项门禁（VM1；固定 Bash oracle 单独 checkout，分支仓库提供测试与产品资产）
python3 /srv/gate/repo/tests/go-parity/parity/scripts/run_gate_inventory.py \
  --go-bin /srv/gate/bin/idleleo-final \
  --product-commit 1c05b26a831fc9781aadf2a791ef3b5522304c37 \
  --bash-repo /tmp/pinned-bash --out /tmp/final-gate-clean

# L0（宿主，干净克隆）
python3 tests/go-parity/parity/scripts/run_parity.py \
  --bash-repo /tmp/bashpin-host --require-live \
  --native-go-dir /tmp/clean-src --native-package ./cmd/parity-adapter \
  --require-package github.com/hello-yunshu/Xray_bash_onekey/internal/compat \
  --require-native-l0 --evidence /tmp/l0-out

# P1-02（VM1；final 二进制挂载进 Ubuntu 24.04 systemd 容器）
docker exec -e EVID=/work/evidence -e BIN=/opt/idleleo/bin/idleleo \
  -e XRAY=/opt/xray/xray p1-ubuntu-final bash /work/run.sh

# P1-15（VM1；最终代码重建镜像后）
IMAGE=idleleo-product:p1 bash /tmp/run_docker_product_cycle.sh /tmp/p1-docker-ev

# P1-16（VM1；Pebble + challtestsrv，final 二进制）
BIN=/srv/gate/bin/idleleo-final bash /tmp/pebble-evid/run_pebble_local.sh /tmp/pebble-evid/evidence4

# P1-04（宿主，qemu-aarch64-static 模拟）
qemu-aarch64-static dist/rc-1c05b26a8/idleleo-linux-arm64 --version

# 双机 relay（宿主 SSH 隧道 + 两 VM）
SSH_A="ssh ... -p 2223 qa@127.0.0.1" SSH_B="ssh ... -p 2222 qa@127.0.0.1" \
  IDLELEO_B=/srv/gate/bin/idleleo-final RELAY_TARGET=10.0.2.2:19001 \
  RELAY_URL=http://127.0.0.1:18443 NODE_PROXY=http://10.0.2.2:18080 \
  bash tests/go-parity/parity/scripts/run_two_node_relay.sh

# netem（VM2）
TC=/usr/sbin/tc bash /tmp/run_netem_impairment.sh /tmp/netem-out

# Phase 03（VM1，真实 systemd）
sudo bash /tmp/run_phase03_final.sh   # -> phase03/final-vm-218-passed.log
```

## 证据卫生

- 全部证据仅含文本/JSON/日志/公开证书与公钥；不含 PEM 私钥、生产私钥或临时签名私钥。
- `p1-02-ubuntu2404/config-install.json` 的 `privateKey` 已替换为 `<redacted-test-key>`。
- `p1-16-pebble/pebble-config.json` 中固定测试 EAB HMAC 已替换为 `<pebble-test-eab-hmac>`；
  该值是脚本内的公开本地 Pebble 测试常量，不是生产密钥。
- 门禁证据移除了各夹具的临时 work 目录（含临时私钥/大二进制），保留结果文件、日志与 JSON；
  完整 VM 侧清单由每次运行的 `summary.json` 与各目录文件给出。
- 指纹清单：`checksums.sha256`（本目录下全部文件，排除自身）。
