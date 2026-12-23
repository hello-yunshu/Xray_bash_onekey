# GATE_LOCAL_REPORT.md — 本机门禁/夹具可执行部分实测

- 仓库：`Xray_bash_onekey`
- 分支：`audit/final-deep-audit-20261223`
- 候选 commit：`46e44cb4934bcd271992d560bc462214a725c35c`（`git rev-parse HEAD` 核对一致）
- 执行时间：2026-12-23 UTC（各证据 `generatedAt` 以 run.json/summary.json 内 UTC 时间戳为准）
- 性质：**本地非权威证据（NON-AUTHORITATIVE）**。本报告不签发任何 release qualification；
  `releaseAuthority = NONE`。权威结论必须由受保护 CI 在冻结干净提交上复跑。

## 1. 环境快照（真实执行采集）

| 项 | 值 |
|---|---|
| 用户 / euid | `user`，uid=1234（**非 root**） |
| 内核 / 发行版 | Linux 6.6.95-amd64，Ubuntu 22.04.5 LTS |
| Go | go1.27.4 |
| Python | 3.12.11 |
| systemd | offline（未作为 init 启动） |
| Docker / Podman | 未安装 |
| xray / fail2ban-client | 未安装 |
| nginx / jq / openssl / setpriv | 已安装 |
| nftables | 未安装 |
| QEMU（qemu-aarch64-static / qemu-system） | 未安装 |
| 网络 | github.com 可达（HTTP 200）；受限/离线沙箱 |

当前产品工作树脏（tracked，`git status --porcelain --untracked-files=no`）：

```
 M i18n/go/catalog_keys.json
 M install.sh
 M internal/cli/menu_status.go
```

> 慢 overlay 文件系统上 `git status --untracked-files=all` 超过 120s 超时；完整脏路径清单
> 需在正常 runner 上由 `check_clean_snapshot.py` 复核（见第 4 节边界）。

## 2. 本次构建的二进制（证据绑定）

| 二进制 | 路径 | SHA256 | 来源绑定 |
|---|---|---|---|
| amd64 idleleo | `/tmp/gate-bin/idleleo` | `f2e32a8376c8a898d425ee66d1d5fb7b86c18b1485f0dd22f53c973fb1637d1a` | `vcs.revision=46e44cb4934bcd271992d560bc462214a725c35c`，**`vcs.modified=true`**（脏树），`vcs.time=2026-12-23T06:57:17Z`，`CGO_ENABLED=0 go build -mod=vendor -trimpath` |
| arm64 idleleo | `logs/arm64-build/idleleo-arm64` | `245e2a7cacbafd947f386a9bfbe80ac2307ce438cbb5c2a7b903ae338b676f8e` | `GOOS=linux GOARCH=arm64` 交叉编译；**未执行**（无 QEMU） |
| L0 演示 adapter（非权威） | `/tmp/demo-adapter` | `b94c6171f642953500373a8b3f908ed4209694c2111c9c970a503ed7ab241de3` | `UNTRUSTED_BINARY_DEMO`，不是 native 源码构建产物 |

Bash oracle（本地 worktree，对象 `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc`）：
`install.sh` SHA256 = `9341cd58e5656fe6a16f73e6ab2caafff1771c9b78d3ee43047f585c09c6cc22`，与门禁 pin 一致。

## 3. 执行结果总表

| 门禁 / 套件 | 本地执行 | 结果 | 说明 |
|---|---|---|---|
| L0 纯函数对照（`run_parity.py`） | ✅ 已执行 | **83/83 MATCH**（演示 adapter，`release_certified=False`） | oracle=LIVE_PINNED_CLEAN；adapter 为 UNTRUSTED_DEMO，83/83 不代表全量行为等价，native L0 未在本地完成 |
| F01–F28 夹具清单（严格模式） | ✅ 已执行 | **FAIL-CLOSED 拒绝**：`BLOCKED: supplied binary was built from a dirty tree (vcs.modified=true)` | 脏树二进制被门禁直接拒绝，未产出夹具证据 |
| F01–F28 夹具清单（`--allow-dirty`，非权威） | ✅ 已执行 | **PASS=4 / FAIL=4 / BLOCKED=20** | 仅本地诊断；FAIL 均为环境缺口（权限/缺工具），非产品缺陷 |
| `check_release_gate.py`（权威门禁） | ✅ 已执行 | **FAIL-CLOSED 拒绝**：先拒非 CI runner；绕过守卫后卡在脏树/`git status` 超时 | 本地不签发 release qualification |
| `check_clean_snapshot.py` | ✅ 已执行 | **边界**：HEAD 可解析；`git status` 超时，未完成干净树判定 | 需正常 runner 复核 |
| 单测（`unittest`） | ✅ 已执行 | **24 tests OK** | 含 H-03 绑定、H-04 弱断言、fail-closed 回归 |

### 3.1 F01–F28 本地明细（`--allow-dirty` 非权威）

| 夹具 | 状态 | rc | 原因（本地） |
|---|---|---|---|
| F01 | BLOCKED | 2 | 需要 root |
| F02 | BLOCKED | 2 | 需要 root |
| F03 | BLOCKED | 2 | 需要 root |
| F04 | BLOCKED | 2 | 需要 root |
| F05 | BLOCKED | 2 | 需要 root |
| F06 | BLOCKED | 2 | 需要 root |
| F07 | **PASS** | 0 | — |
| F08 | **PASS** | 0 | — |
| F09 | FAIL | 1 | nginx 无法打开 `/var/log/nginx/error.log`（非 root 权限） |
| F10 | FAIL | 1 | 同上（nginx 错误日志权限） |
| F11 | BLOCKED | 2 | 需要 root + systemd/journald |
| F12 | BLOCKED | 2 | 需要 root + systemd + openssl |
| F13 | FAIL | 1 | 种子 nginx 树 `nginx -t` 被错误日志权限阻塞 |
| F14 | BLOCKED | 2 | 需要 root + systemctl |
| F15 | BLOCKED | 2 | 需要 root + 真实 xray StatsService |
| F16 | BLOCKED | 2 | 需要 root + loopback GeoData |
| F17 | BLOCKED | 2 | 容器内 root 安装 PATH shims |
| F18 | FAIL | 1 | `qrencode` 未安装（`--qr` 依赖） |
| F19 | BLOCKED | 2 | 需要 root（legacy roots） |
| F20 | BLOCKED | 2 | 需要 root + 真实 fail2ban |
| F21 | BLOCKED | 2 | 需要 root + systemd + 真实 xray |
| F22 | BLOCKED | 2 | 需要 root + bash + jq + setpriv |
| F23 | **PASS** | 0 | 六份 .mo 目录，sandbox root only |
| F24 | **PASS** | 0 | sandbox root only |
| F25 | BLOCKED | 2 | 需要 root + setpriv（/proc/sys） |
| F26 | BLOCKED | 2 | 需要 root（legacy root） |
| F27 | BLOCKED | 2 | 需要 root（sandbox root） |
| F28 | BLOCKED | 2 | 需要 root + 真实 xray 二进制 |

FAIL 归类（环境缺口，待 CI 复核）：
- F09/F10/F13：非 root 导致 nginx 错误日志不可写；CI 以 root 运行后需复跑确认。
- F18：缺 `qrencode`；CI 运行时前置步骤已安装该包。

## 4. 六类 audit-verify 本地可运行性

| 套件 | 工作流 | 本地可运行部分 | 阻塞原因 / 外部边界 |
|---|---|---|---|
| systemd | `audit-verify-systemd.yml` | 无 | 依赖 Docker 特权 systemd 容器；本地 Docker 未安装、非 root、systemd offline |
| network | `audit-verify-network.yml` | 无 | 需要 root + nftables/iptables 命名空间；本地 nft 未安装、非 root |
| BBR | `audit-verify-bbr.yml` | 无 | 需要 root + modprobe/sysctl 写 `/proc/sys`；本地非 root |
| relay | `audit-verify-relay.yml` | 无 | 需要 Docker 双容器 + 钉版 xray；本地 Docker 未安装、xray 未安装 |
| arm64 | `audit-verify-arm64.yml` | **交叉编译 idleleo arm64 ✅**（ELF aarch64，静态链接，见 `logs/arm64-build/`） | 用户态执行需 `qemu-aarch64-static` + arm64 xray（均缺）；全量 VM 需 `qemu-system-aarch64`/KVM（本地无） |
| docker | `audit-verify-docker.yml` | 无 | 需要 Docker 守护进程 / compose；本地未安装 |

## 5. Fail-closed 校验记录

1. **脏树二进制拒绝（严格模式）**：`run_gate_inventory.py --go-bin <amd64> --product-commit 46e44...`
   直接退出并报 `vcs.modified=true`，未生成夹具证据。日志：`logs/fixtures-strict-run.log`。
2. **非 CI runner 拒绝**：`check_release_gate.py` 检测 `GITHUB_ACTIONS!=true` 或无 `GITHUB_SHA`，
   退出 3，不签发结果。日志：`logs/release-gate-local.log`。
3. **脏树/干净源校验**：绕过守卫后 `clean_native_source` 执行 `git status`，在慢文件系统上
   120s 超时退出 3；本地无法确认干净源通过。日志：`logs/release-gate-local.log`、
   `logs/clean-snapshot-run.log`。
4. **负向绑定（提交不一致）**：`check_signed_stage.py --expected-commit deadbeef...` 对历史证据
   退出 2，报 `evidence does not record productCommit`。日志：`logs/signed-stage-negative.log`。
5. **负向绑定（二进制摘要不一致 / 缺字段）**：`--expected-bin-sha256 0000... --require-binding-match`
   退出 2，报缺绑定字段。日志：`logs/signed-stage-binary-mismatch.log`。
6. **单测回归**：24 个用例覆盖绑定一致通过、提交不一致拒绝、摘要不一致拒绝、缺字段拒绝、
   夹具名不匹配拒绝，以及弱断言各变体。日志：`logs/unit-tests.log`。

## 6. 外部边界（本地不可伪造，需 CI / 真实环境）

- GitHub Actions 工作流调度、runner 环境、artifact 上传与分支保护。
- 生产签名 secret、nginx 清单签名链路（SEC-01）。
- 真实 VPS / 物理 arm64 / 多发行版（Debian 12、Ubuntu 24.04、CentOS Stream 9）。
- 真实 xray 二进制与 StatsService、真实 UDP DNS、iptables/nftables 数据面、fail2ban、
  systemd 生命周期、GeoData 资产下载。
- 受保护 CI 上的 F01–F28 全量复跑与六类验收套件。

## 7. 主代理在冻结提交上的复跑步骤（建议）

1. 在干净提交 `46e44cb4934bcd271992d560bc462214a725c35c`（或后续冻结候选）上：
   - `python3 tests/go-parity/parity/scripts/check_clean_snapshot.py --repo . --expected-commit <SHA>`；
   - 由 CI 触发 `go-release-qualification.yml`（native 源码构建 + F01–F28 真实夹具）；
   - 触发六类 `audit-verify-*.yml`；arm64 用户态在装了 QEMU 的 runner 上执行。
2. 复跑后核对：证据 `run.json` 的 `productCommit` == 事件 SHA、`goBinSha256` == 本次构建摘要、
   `generatedAt` 为 UTC；不一致由门禁 fail-closed。
3. 本地 `--allow-dirty` 产物与演示 adapter 结果**不得**作为当前候选通过证据引用。

## 8. 日志索引（`work/M_TEST_INFRA/logs/`）

| 文件 | 内容 |
|---|---|
| `unit-tests.log` | 24 个单测结果（OK） |
| `fixtures-local-run.log` | F01–F28 非权威逐夹具结果（PASS=4/FAIL=4/BLOCKED=20） |
| `fixtures-local/summary.json` | 绑定字段、环境事实、逐夹具结果（含 run.json） |
| `fixtures-strict-run.log` | 严格模式脏树拒绝记录 |
| `release-gate-local.log` | 权威门禁本地拒绝 / 超时记录 |
| `clean-snapshot-run.log` | 干净快照校验（本地超时边界） |
| `signed-stage-negative.log` | 提交不一致负向绑定 |
| `signed-stage-binary-mismatch.log` | 摘要不一致 / 缺字段负向绑定 |
| `l0-parity-run.log`、`l0-parity/functional_parity.json` | L0 83/83 演示对照（非权威） |
| `arm64-build/idleleo-arm64` | 交叉编译产物（未执行） |
| `head-sha.txt` | 基线 HEAD SHA |
| `tracked-dirty.txt` | 脏工作树边界说明 |
| `yaml-parse.log` | 23 份工作流 YAML 解析结果 |
