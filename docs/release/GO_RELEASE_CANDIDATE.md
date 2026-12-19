# Go 管理器 Release Candidate 说明（第二轮收尾）

> 更新：2026-12-20（第二轮收尾，产品提交 `1c05b26a8`）。上一轮 `e4067146c` 的 RC 文档与
> 证据保留在 `tests/go-parity/evidence/rc-20261220/`，历史说明见 git 历史。

| 项目 | 值 |
|---|---|
| 候选提交（构建时 HEAD，`sourceCommit`） | `1c05b26a831fc9781aadf2a791ef3b5522304c37` |
| 分支 | `work/go-hardening-parity-20261119`（草稿 PR #201，不合并 main） |
| 版本字符串 | `0.2.0-phase04`（`idleleo --version`） |
| 制品目录 | [`dist/rc-1c05b26a8/`](../../dist/rc-1c05b26a8/) |
| 证据目录 | [`tests/go-parity/evidence/rc-final-20261220/`](../../tests/go-parity/evidence/rc-final-20261220/) |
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
  `version=0.2.0-phase04`、无 `signature` 字段（未签名 RC，不得按正式版发布）。
- 逐字段校验与临时测试密钥验签/篡改拒绝见
  `tests/go-parity/evidence/rc-final-20261220/p1-11-signing/manifest-consistency.txt`、
  `signing.log`（生产锚点拒绝测试签名；临时密钥不在生产信任链）。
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
| i18n 延迟加载优化（启动/内存/并发） | 机器命令启动 −62%~−71%、RSS −37%~−38%、并行 2.18×~3.62× | `optimization/startup-memory.json` |
| CI（push + 草稿 PR #201） | **BLOCKED**：9 个工作流已触发但持续 pending/queued 无 runner 接单（>3 分钟）；不伪造通过；本地同口径全部通过 | PR #201、`KNOWN_LIMITATIONS.md` §10 |

本轮补齐能力（原 NI-01..04）：**DNS-01、EAB、Rill 管理命令、`stats --reset`** 均已实现并
通过 Go 单测/F12/F15/F22/P1-16 覆盖，详见 [RC_ACCEPTANCE.md](RC_ACCEPTANCE.md) 第 5 节。
全量审计新发现与优化证据见 [RC_AUDIT_OPTIMIZATION.md](RC_AUDIT_OPTIMIZATION.md)。

## 3. 发布前仍需人工执行的最小操作

1. 持生产私钥按 [signing-handoff.md](signing-handoff.md) 签署本轮 `dist/rc-1c05b26a8/manifest.json`
   并通过生产锚点 preflight（P1-11 人工门禁；本轮只用临时密钥验证流程）。
2. 审阅并合并 PR #201（或按团队流程交付）；合并后由受保护 CI 的
   `check_release_gate.py` 给出发布资格，并恢复 main 的 `Sync Rill Canonical`。
3. 维护者确认 tag/Release 命名空间，再执行 `publish-go-bridge.yml` / Go Release 流程。
4. 需要时在真实 arm64 设备复核 P1-04，并完成公网专项 EXT-01..06。

在以上完成前：**可作为 RC 交付，不可正式发布，不替代 Bash v3.3.6 稳定版。**
