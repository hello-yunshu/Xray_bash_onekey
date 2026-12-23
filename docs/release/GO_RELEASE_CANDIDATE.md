# Go 管理器 Release Candidate 说明（第二轮收尾）

> **⚠️ 历史快照（2026-12-21，产品提交 `1c05b26a8`，版本 `0.2.0-phase04` / Bash `v3.3.6`）**：
> 本文件仅作为审计证据保留，不代表当前发布状态。当前基线以
> `docs/release/pre-release-audit/final-deep-audit-20261222/` 与本分支 HEAD
> （Bash `v3.3.7`、Go `0.3.0-rc.2` 后修复轮）为准。

> 更新：2026-12-21（门禁复核：生产签名完成、CI 转绿、PR #201 转正合并；产品提交 `1c05b26a8`）。
> 2026-12-20 第二轮收尾的记录与上一轮 `e4067146c` 的 RC 文档/证据保留在原处，历史说明见 git 历史。
> 2026-12-21 补充：P2 外部专项 EXT-01..06 已按维护者授权以虚拟环境等价验证（非真实公网）；Rill 真实 v1.0.1 资产已在沙箱根完成安装/校验/升级，证据 `tests/go-parity/evidence/ext-virtual-20261221/`。

| 项目 | 值 |
|---|---|
| 候选提交（构建时 HEAD，`sourceCommit`） | `1c05b26a831fc9781aadf2a791ef3b5522304c37` |
| 分支 | `work/go-hardening-parity-20261119`（PR #201，2026-12-21 转正并合并入 main） |
| 版本字符串 | `0.2.0-phase04`（`idleleo --version`） |
| 制品目录 | [`dist/rc-1c05b26a8/`](../../dist/rc-1c05b26a8/) |
| 证据目录 | [`tests/go-parity/evidence/rc-final-20261220/`](../../tests/go-parity/evidence/rc-final-20261220/)；补充 [`ext-virtual-20261221/`](../../tests/go-parity/evidence/ext-virtual-20261221/) |
| VM 验收二进制（源码同提交构建，带 VCS 戳） | `/srv/gate/bin/idleleo-final`，SHA-256 `88c683fb3a427bddf0d1ca955028d18f592ffdaa4a01f39dc1c47630e92cb62c`（`vcs.modified=false`） |
| 构建工具链 | Go `go1.27.4`，`linux/amd64`，`CGO_ENABLED=0`（本地工具链路径不写入文档） |

> `git diff --stat 1c05b26a831fc9781aadf2a791ef3b5522304c37..HEAD -- internal cmd packaging scripts install.sh`
> 复核：本轮后续只提交文档、证据与制品，应无产品/Bash 代码改动。
> Bash 冻结在 `v3.3.6`：`install.sh`、`scripts/` 的 Bash 逻辑与 `shell_version` 未改。

## 1. 构建与校验

构建命令（真实执行，日志 `tests/go-parity/evidence/rc-final-20261220/regression/build-go-release.log`）：

```bash
cd /workspace/Xray_bash_onekey-9sfgjjt4
GO=/path/to/go1.27.4/bin/go \
  bash packaging/build-go-release.sh dist/rc-1c05b26a8
```

校验（宿主）：

```bash
cd dist/rc-1c05b26a8
sha256sum -c SHA256SUMS
./idleleo-linux-amd64 --version   # idleleo 0.2.0-phase04 (Go)
```

- 4 个制品：`idleleo-linux-amd64`、`idleleo-linux-arm64`、`idleleo-recover-linux-amd64`、
  `idleleo-recover-linux-arm64`；SHA-256 与 size 记录在 `manifest.json` 与 `SHA256SUMS`。
- `manifest.json` 一致：`sourceCommit=1c05b26a831fc9781aadf2a791ef3b5522304c37`、
  `version=0.2.0-phase04`、`channel=go`；**已用生产单密钥 Ed25519 签名**（`signature` 字段存在，
  `ed25519:` 前缀；生产公钥指纹 `de1375e3089313fab6f4cf9ee6eebd43ad9b0811a50746f3c21e0c3d6199c524`，
  与 `internal/release/signature.go` 及 `install.sh` 元数据锚点一致）；签名后 manifest SHA-256
  `ea4ea78d91bdabe8a91f45cb1b8f7076d30ddd7ee774cd0395d0f270885a02cc`，生产锚点 preflight `rc=0`。
- 逐字段校验、临时测试密钥流程与生产签名证据见
  `tests/go-parity/evidence/rc-final-20261220/p1-11-signing/manifest-consistency.txt`、
  `signing.log`、`manifest.signed.production.json`、`production-signing.log`、`production-pub.pem`
  （仅公钥与日志，不含私钥）。
- 说明：`packaging/build-go-release.sh` 使用 `-buildvcs=false` 生成发布制品；独立的 VM
  验收二进制以同提交干净克隆 + `-trimpath -s -w`（默认 buildvcs）构建，`go version -m`
  显示 `vcs.revision=1c05b26a8…`、`vcs.modified=false`，用于门禁来源核验。

## 2. 本轮验收摘要（绑定产品提交 `1c05b26a8`）

| 项目 | 结果 | 证据（`rc-final-20261220/…`） |
|---|---|---|
| 原始 28 项功能门禁（QEMU Debian 13 + systemd；固定 Bash oracle `3b2a5045…`） | **PASS 28 / FAIL 0 / BLOCKED 0** | `gate/summary.md`、`gate/summary.json` |
| P0 功能正确性 | **17/17 PASS** | `gate/`、`p1-*`、`regression/` |
| L0 功能对等 | **83/83 MATCH**，`LIVE_PINNED_CLEAN`，`SOURCE_BUILT_NATIVE_GO_L0` | `l0/functional_parity.json` |
| `gofmt` / `go vet` / `go mod verify` | 全部通过 | `regression/static.log` |
| `go test -count=1 ./...` / `go test -race -count=1 ./...` | 全部 `rc=0` | `regression/go-test.log`、`go-test-race.log` |
| 交叉编译 amd64 + arm64（含 recover） | 4 个制品，架构/摘要一致 | `regression/build-go-release.log`、`p1-11-signing/` |
| P1-02 Ubuntu 24.04 容器（真实 systemd）安装→升级→卸载 | **30/0 PASS** | `p1-02-ubuntu2404/` |
| P1-04 arm64 运行（`qemu-aarch64-static` **模拟**，非硬件） | PASS（明确标注模拟） | `p1-04-arm64/` |
| P1-15 真实 Docker 产品镜像构建/运行全链路 | **39/0 PASS** | `p1-15-docker-image/` |
| P1-16 Pebble ACME（EAB 必需、HTTP-01、DNS-01 通配符、续期、失败路径） | **51/0 PASS** | `p1-16-pebble/` |
| 双机 relay（6 步） | **6/6，`failedSteps=0`** | `relay-two-node/` |
| netem 网络异常 | **10/10 PASS** | `netem/` |
| TCP/BBR 事务（缺模块拒绝 → apply → 冷重启持久化 → rollback） | 全部符合预期 | `tcp-bbr/` |
| Bash → Go 迁移 E2E（Phase 03，VM 复跑） | **218 passed, 0 failed, rc=0** | `phase03/final-vm-218-passed.log` |
| 临时测试密钥签名 / 篡改拒绝 / 未签名拒绝 / 生产锚点拒绝 | 全部符合预期 | `p1-11-signing/` |
| 生产私钥签名 `dist/rc-1c05b26a8/manifest.json` | **PASS**：生产锚点 preflight `rc=0`；篡改 `rc=1`；指纹 `de1375e3…` | `p1-11-signing/manifest.signed.production.json`、`production-signing.log` |
| i18n 延迟加载优化（启动/内存/并发） | 机器命令启动 −62%~−71%、RSS −37%~−38%、并行 2.18×~3.62× | `optimization/startup-memory.json` |
| CI（push + PR #201，2026-12-21 复核） | **PASS**：PR #201 检查 31 pass / 2 按设计 skipping；Go 相关 8 个工作流全部 success；main `Sync Rill Canonical` success | PR #201、`KNOWN_LIMITATIONS.md` §10 |
| P2 外部专项 EXT-01..06（虚拟环境等价，非真实公网） | **6/6 PASS**：Pebble 51/0、虚拟外网 10/0（Reality/线路/profile/防火墙/iperf3/BBR 对照） | `ext-virtual-20261221/` |
| Rill 真实 v1.0.1 资产（沙箱根） | 安装/官方校验/升级/篡改与缺 pin 拒绝 PASS；沙箱 uninstall rc=8 | `ext-virtual-20261221/rill-real/` |
| P3-04 独立 VM 闭环（安装→热加删→repair→重启→client-probe→备份/恢复） | **PASS**（QEMU VM Debian 13 + systemd 257，虚拟环境） | `p3-04-vm-20261221/` |
| 多版本 Xray 矩阵（arm64，v26.11.9/v26.10.31/v26.10.21） | **PASS**：三版 config 解析 + 部署 + 真实客户端请求 | `tests/e2e-diff/evidence/versions-20261221/` |

本轮补齐能力（原 NI-01..04）：**DNS-01、EAB、Rill 管理命令、`stats --reset`** 均已实现并
通过 Go 单测/F12/F15/F22/P1-16 覆盖，详见 [RC_ACCEPTANCE.md](RC_ACCEPTANCE.md) 第 5 节。
全量审计新发现与优化证据见 [RC_AUDIT_OPTIMIZATION.md](RC_AUDIT_OPTIMIZATION.md)。

## 3. 门禁完成状态与发布前仍需人工执行的最小操作

已完成（2026-12-21）：

1. 已由持钥人用生产单密钥按 [signing-handoff.md](signing-handoff.md) 第 2 节签署 `dist/rc-1c05b26a8/manifest.json`，
   并通过生产锚点 preflight（P1-11；证据 `p1-11-signing/manifest.signed.production.json`、
   `production-signing.log`）。
2. PR #201 已转正并通过受保护 CI 检查（31 pass / 2 按设计 skipping），合并入 `main`；
   `main` 的 `Sync Rill Canonical` 已恢复 success。
3. P2 外部专项已按授权以虚拟环境等价验证（EXT-01..06 6/6，非真实公网）；Rill 真实 v1.0.1 资产已在沙箱根完成安装/校验/升级（`ext-virtual-20261221/`）。

未执行（按决定不发 Go 正式版）：

4. 未打 tag、未发 Release、未执行 `publish-go-bridge.yml`、未上传桥接资产、未切换默认渠道；
   Bash 仍冻结在 `v3.3.6` 为默认安装/更新渠道。
5. 如后续决定正式发布：由维护者确认 tag/Release 命名空间后执行 `publish-go-bridge.yml`；
   需要时在真实 arm64 设备复核 P1-04；公网专项 EXT-01..06 已完成虚拟环境等价验证，真实公网复核按需执行。

当前状态：**可作为 RC 交付、正式发布前置门禁已满足，但 Go 正式版未发布，不替代 Bash v3.3.6 稳定版。**
