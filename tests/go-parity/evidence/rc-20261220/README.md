# RC 收尾证据（2026-12-20）

本目录是 `docs/release/RC_ACCEPTANCE.md` 与 `docs/release/GO_RELEASE_CANDIDATE.md` 的原始证据，
全部由本轮真实执行产生；没有手工改写结论行，也没有伪造日志/截图/签名。

## 绑定关系

| 项 | 值 |
|---|---|
| 分支 | `work/go-hardening-parity-20261119` |
| 产品提交（`sourceCommit`） | `e4067146c68209cdecdb0e1487bb92daa69c7261` |
| VM 验收二进制 | `/srv/gate/bin/idleleo`，SHA-256 `d67757c5a964d533f8ddcbe55526f950e4a1c8b676fb93fc3543e9753fb39038`（`vcs.revision=e4067146c…`、`vcs.modified=false`） |
| RC 发布制品 | `dist/rc-e4067146c/`（4 个二进制 + `SHA256SUMS` + 未签名 `manifest.json`） |
| Bash oracle | `3b2a5045fec4535e189a0b25ca27dc534945bab5` / `install.sh a8e4d850…358c` |
| 主环境 | QEMU TCG Debian 13 (trixie)，systemd 257，root，4 vCPU，xray 26.10.31，nginx 1.26.3，fail2ban 1.1.0 |
| 第二环境 | Debian 13 宿主（无 systemd、无 sshd、fail2ban 1.1.0），用于无 sshd 分支与静态/竞态检查 |

> 提交 `e4067146c` 之后的提交只包含测试夹具、证据与 `docs/`/`CHANGELOG.md`，不改变
> `internal/`、`cmd/`、`packaging/` 的产品代码。

## 目录

| 路径 | 内容 |
|---|---|
| `gate/` | 28 项门禁全量顺序运行（`summary.md/json`、每项 `rc.txt/stdout.txt/stderr.txt/run.json` 与关键 JSON/日志）；`checksums.sha256` 覆盖入库文件，`checksums.vm-full.sha256` 为 VM 工作目录完整清单（未入库的沙箱根/大二进制） |
| `f01-root-cause/` | 旧 F01 夹具失败复现（`curl (28) Operation timed out after 15002ms`） |
| `f01-stability/r1..r3/` | 修复后连续三轮 F01：每轮 `33 passed, 0 failed`，含 `handshake-evidence.json`、`negative-controls.json`、`config-redacted.json`（私钥脱敏）、`client.log`、`target-tls.log`、`origin-http.log` |
| `f20-host/` | F20 在无 sshd/无 systemd 宿主的真实集成运行（`111 passed, 0 failed`） |
| `f20-vm-stability/` | F20 在有 sshd + systemd VM 上连续三次 `--only F20`（`110 passed, 0 failed` ×3） |
| `l0/` | L0 功能对等 83/83（`LIVE_PINNED_CLEAN`、`SOURCE_BUILT_NATIVE_GO_L0`、`release_certified=false`） |
| `phase03/` | Phase 03 Bash→Go 迁移 E2E 在 VM 的复跑：`final-vm-218-passed.log`（`218 passed, 0 failed, rc=0`）+ 两轮夹具过期失败日志（`vm-run1-stale-fixture-8fails.log`、`vm-run2-relay-only-1fail.log`）及脚本/日志校验和 |
| `relay-two-node/` | 双机中转：origin（node-a VM）→ 受管 nginx stream 中转（node-b VM）→ 中断/恢复/reload（`summary.json`、`operator.log`、`checksums.sha256`） |
| `tcp-bbr/` | VM 内 `tcp apply bbr-fq` → 冷重启 → 持久化检查 → `tcp rollback` 原始输出 |
| `netem/` | 受控 loopback 网络异常（`tc netem` 延迟/丢包/超时/断连 + 清理恢复） |
| `regression/` | `go version`、`gofmt`、`go vet`、`go test`、`go test -race`、`go mod verify`、发布交叉编译日志、F20/签名单测日志 |
| `signing/` | 临时测试密钥的签名/验签/篡改拒绝/未签名拒绝日志、测试公钥（**无测试私钥、无生产私钥**）、测试签名副本 |

## 校验

```console
$ cd tests/go-parity/evidence/rc-20261220 && sha256sum -c checksums.sha256
$ cd tests/go-parity/evidence/rc-20261220/gate && sha256sum -c checksums.sha256
$ cd tests/go-parity/evidence/rc-20261220/relay-two-node && sha256sum -c checksums.sha256
$ cd tests/go-parity/evidence/rc-20261220/tcp-bbr && sha256sum -c checksums.sha256
$ cd tests/go-parity/evidence/rc-20261220/netem && sha256sum -c checksums.sha256
$ (cd dist/rc-e4067146c && sha256sum -c SHA256SUMS)
```

未入库的 VM 沙箱工作目录（例如 `gate/bin/idleleo`、`F14/release-work/` 中的 20MB 二进制副本，
全量约 68MB）只保留在 `gate/checksums.vm-full.sha256` 清单中；本目录只收录可审阅的文本/JSON/日志。
导入前已扫描：本目录不包含 PEM 私钥（F01 `config-redacted.json` 的 `privateKey` 为
`<redacted-test-key>`）；`signing/test-pub.pem` 为一次性测试公钥，不是生产信任锚点。

## 明确未覆盖（不冒充）

- 真实公网 CA 签发/续签、运营商网络、云厂商公网防火墙、跨地域性能、公网 BBR 收益、
  公网 Reality 连通性（P2 `DEFERRED`，见 `docs/release/RC_ACCEPTANCE.md`）。
- 真实 docker 镜像运行（本沙箱无 docker daemon）；arm64 真机执行（仅交叉编译）。
- 生产私钥签名（人工门禁，见 `docs/release/signing-handoff.md`）。
- DNS-01、EAB（产品未实现，`NOT_IMPLEMENTED`）。
