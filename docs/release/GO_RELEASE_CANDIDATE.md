# Go 发布候选（RC）— 2026-12-20

> 状态：**RC 候选，未发布、未打 tag、未合并 main、未切换默认安装渠道**。
> 本文件描述当前候选提交与证据；旧的 `a1e0085` Phase 04 候选记录已由本文件取代。

## 1. 候选身份

| 项 | 值 |
|---|---|
| 分支 | `work/go-hardening-parity-20261119` |
| 产品提交（构建时 HEAD，`sourceCommit`） | `e4067146c68209cdecdb0e1487bb92daa69c7261` |
| 版本 | `0.2.0-phase04`（`internal/cli.Version`，构建时 `-ldflags -X ...cli.Version=0.2.0-phase04`） |
| 通道 | `channel=go`，`schemaVersion=1` |
| 构建 Go | 本地工具链 `go1.27.4 linux/amd64`（`GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0`） |
| 构建脚本 | [`packaging/build-go-release.sh`](../../packaging/build-go-release.sh)（`-trimpath -buildvcs=false -ldflags "-s -w -X ...cli.Version=$VERSION"`） |
| 制品目录 | [`dist/rc-e4067146c/`](../../dist/rc-e4067146c/) |
| 证据目录 | [`tests/go-parity/evidence/rc-20261220/`](../../tests/go-parity/evidence/rc-20261220/) |

> 构建之后的提交只包含测试夹具、证据与发布文档；它们不改变 `internal/`、`cmd/` 或
> `packaging/` 的产品代码，因此制品的 `sourceCommit` 与当前产品代码一致。可用
> `git diff --stat e4067146c..HEAD -- internal cmd packaging` 复核（应仅有测试夹具与文档）。

## 2. 双架构产物与校验

构建命令（真实执行，日志 `tests/go-parity/evidence/rc-20261220/regression/build-go-release.log`）：

```bash
GO=/home/trae/.cache/go-mod/golang.org/toolchain@v0.0.1-go1.27.4.linux-amd64/bin/go \
  VERSION=0.2.0-phase04 \
  bash packaging/build-go-release.sh dist/rc-e4067146c
```

| 架构 | 资产 | SHA-256 | Size (bytes) |
|---|---|---|---|
| linux/amd64 | `idleleo-linux-amd64` | `a89cf2e6d0d8f2d2415f625d1948b1bcd19014ad8afb63022c253bf35e9fc5a9` | 14766240 |
| linux/arm64 | `idleleo-linux-arm64` | `b74dc9ef390149c6f10224c1d2d5d7a007ac32a7360b7943b18f6695a91b776f` | 13435040 |
| linux/amd64 | `idleleo-recover-linux-amd64` | `01086ba51bdcc035cb835aec7c5fa93d12ac0b04f7fbdb34bb9049192fc70e36` | 6058144 |
| linux/arm64 | `idleleo-recover-linux-arm64` | `db63ee7405610a95f045f0c739cafa53bd9f3ddef741a23da98c157a38ecffb7` | 5701792 |
| — | `manifest.json` | `d84523f368019629346c5ea4674ca4439ab70ee81c597b5cefae235fb767d7ca` | 525 |
| — | `SHA256SUMS` | `01eb9c90251943dd47d8f04fdaba933b508857332f8df9700fa9d9cbeb69145c` | 360 |

```console
$ (cd dist/rc-e4067146c && sha256sum -c SHA256SUMS)
idleleo-linux-amd64: OK
idleleo-linux-arm64: OK
idleleo-recover-linux-amd64: OK
idleleo-recover-linux-arm64: OK
$ dist/rc-e4067146c/idleleo-linux-amd64 version
idleleo 0.2.0-phase04（Go）
```

`manifest.json` 与制品逐字段一致：`sourceCommit=e4067146c68209cdecdb0e1487bb92daa69c7261`、
`version=0.2.0-phase04`、`goVersion=go1.27.4`、两个平台 `sha256`/`size` 与上表相同
（校验输出见 `tests/go-parity/evidence/rc-20261220/signing/manifest-consistency.txt`）。

注意：

- 本目录的 `manifest.json` **没有 `signature` 字段**，是待生产私钥签名的交付物。
  对它运行 `scripts/preflight_manifest_signature.sh` 会按设计失败（`rc=1`）。
- `packaging/build-go-release.sh` 在未设置 `BRIDGE_BASE_URL` 时显式跳过 bridge 清单
  （`bridge-manifests: SKIPPED`），不会产出“不可用但看起来已发布”的清单。
- `-buildvcs=false` 使发布二进制不嵌入 VCS 戳；`sourceCommit` 由构建脚本取构建时 HEAD
  写入 manifest。门禁验收使用的 VM 二进制另行以 `go build`（带 VCS 戳）构建，
  `go version -m` 可核对 `vcs.revision=e4067146c...`、`vcs.modified=false`（SHA-256
  `d67757c5a964d533f8ddcbe55526f950e4a1c8b676fb93fc3543e9753fb39038`）。

## 3. 当前提交的验收结果

| 检查 | 结果 | 证据 |
|---|---|---|
| 功能门禁 F01–F28（真实 QEMU Debian 13 + systemd） | **PASS 28 / FAIL 0 / BLOCKED 0** | `rc-20261220/gate/summary.md`、`summary.json` |
| F01 Reality 连续三轮稳定性 | 3/3 轮 `33 passed, 0 failed`（另含全量门禁 1 轮） | `rc-20261220/f01-stability/r1..r3/` |
| F20 fail2ban 有 sshd（VM，systemd） / 无 sshd（宿主） | 110/0 / 111/0 | `rc-20261220/gate/F20/`、`rc-20261220/f20-host/` |
| L0 功能对等（固定 Bash oracle `3b2a5045…`） | **83/83 MATCH**，`LIVE_PINNED_CLEAN`，`SOURCE_BUILT_NATIVE_GO_L0` | `rc-20261220/l0/functional_parity.json` |
| `go test -count=1 ./...` | `rc=0` | `rc-20261220/regression/go-test.log` |
| `go test -race -count=1 ./...` | `rc=0`（29 个包 ok） | `rc-20261220/regression/go-test-race.log` |
| `gofmt -l cmd internal tests` | 空 | `rc-20261220/regression/gofmt.txt` |
| `go vet ./...` / `go mod verify` | `rc=0` / `all modules verified` | `rc-20261220/regression/` |
| 交叉编译 amd64 + arm64（含 recover） | 4 个制品生成，`file` 架构正确 | `rc-20261220/regression/build-go-release.log` |
| 临时测试密钥签名 / 篡改拒绝 / 未签名拒绝 | 全部符合预期（临时公钥指纹不在生产信任链） | `rc-20261220/signing/signing.log` |
| Bash → Go 迁移 E2E（Phase 03，VM 复跑） | 见 [MIGRATION_E2E_RESULTS.md](MIGRATION_E2E_RESULTS.md) | `tests/go-parity/evidence/rc-20261220/phase03/` |
| 双机中转 / TCP-BBR 事务 | 见 [RC_ACCEPTANCE.md](RC_ACCEPTANCE.md) | `rc-20261220/relay-two-node/`、`rc-20261220/tcp-bbr/` |

门禁判据未改动：`tests/go-parity/parity/scripts/check_release_gate.py` 与
`tests/go-parity/parity/cases/feature_contracts.json` 在本轮无修改；`feature_contracts.json`
仍为 26 `VERIFIED_GO_PARITY` + 2 `APPROVED_SAFE_DIVERGENCE`（F20、F25）。
`run_gate_inventory.py` 只产出证据，发布授权仍由受保护 CI 的 `check_release_gate.py` 决定。

## 4. 签名状态（未使用生产私钥）

- `internal/release/signature.go` 与 `install.sh` 的生产锚点未变：
  公钥 `MCowBQYDK2VwAyEABcpZ36XVT/SC6eNK5boYnnHsck5W7NOLa2NSJLXgusg=`，
  SHA-256/DER 指纹 `de1375e3089313fab6f4cf9ee6eebd43ad9b0811a50746f3c21e0c3d6199c524`。
- 本轮仅在 `/tmp` 生成一次性测试密钥，完成：签名通过 test-anchor preflight（`rc=0`）；
  同一签名在生产锚点下被拒绝（`rc=1`）；`size`/`sha256`/`version` 篡改全部被拒绝；
  未签名 manifest 被 preflight 拒绝（`rc=1`）；`internal/release.VerifyManifest`
  给出相同结论。测试私钥未进入仓库、证据目录或任何信任链。
- 生产签名仍是正式发布前的**独立人工门禁**，命令与交接见 [signing-handoff.md](signing-handoff.md)。

## 5. 结论口径

| 问题 | 结论 |
|---|---|
| 是否可作为 **RC 交付** | **是**：P0/P1 自主项全部完成，28/28 门禁通过，制品与当前产品代码一致；外部专项见 [RC_ACCEPTANCE.md](RC_ACCEPTANCE.md) 并明确延期 |
| 是否可**正式发布** | **否**：尚未由用户用生产私钥签名 manifest，未在受保护 CI 从 `main` 走发布通道，也未打 tag/发 Release |
| 是否可替代现有 **Bash 稳定版** | **否**：Bash `v3.3.6` 仍是默认安装渠道；Go 通道仍需显式配置，仓库未切换默认入口 |
| 仍需人工执行的最小操作集 | ① 用生产私钥签 `dist/rc-e4067146c/manifest.json`（字段 `signature`）并通过 preflight；② 合并/交付分支并走 `publish-go-bridge.yml` 的受保护发布；③ 如需正式 RC 标签，由维护者确认 tag/Release 命名空间；④ 公网专项验证（见 RC_ACCEPTANCE 的 P2） |

## 6. 已解决的历史阻断

| 历史问题 | 现状 |
|---|---|
| F01 Reality 握手在隔离 VM 中超时/重置 | 根因是旧夹具默认连接公网 `example.com:443`；已改为本地 TLS 1.3 target + 本地 CA + 本地 HTTP origin 的自包含夹具，并加入 3 个负向控制。详见 [gate-inventory.md](gate-inventory.md) 第 9 节与 `rc-20261220/f01-root-cause/`、`rc-20261220/f01-stability/` |
| F20 fail2ban 依赖“无 sshd 环境” | 夹具按真实环境分支（存在/不存在 sshd、journal 可读性、包内 `[sshd]` 复用），Go 增加 journald 可读性检查与包定义复用；单测覆盖 9 类场景，VM 与宿主双环境均通过。详见 [gate-inventory.md](gate-inventory.md) 第 9 节 |
| `Sync Rill Canonical` 自 2026-12-19 失败 | `#198` 改动 install.sh 后 `repository_files/rill_integration/HOST_CONTRACT.json` 的 release surface 摘要过期；已用 `scripts/generate_rill_host_contract.py` 重算并通过 `verify_rill_host_contract.py`（随本分支交付；需合入 `main` 后该计划任务才会转绿） |
| 旧候选文档记录的 28 PENDING / 缺执行器 | 当前账本 26 VERIFIED + 2 APPROVED，28 个 `features/Fxx_test.py` 均存在并在 VM 上 28/28 PASS |
