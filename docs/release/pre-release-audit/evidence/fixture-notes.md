# 夹具与本地验证证据说明

> 环境：Debian 13 (trixie) x86_64 容器，uid=1000 + 无密码 sudo；**无 Docker/podman、无 nginx、无 qrencode、无 systemd（offline）**；临时下载 Xray-core v26.11.9 linux/amd64 到 `/tmp/xraybin/xray` 仅用于 `xray -test` 与配置验收，不入仓。
> 所有结果区分：真实运行（沙箱 root/临时目录/真实 xray binary）、夹具运行（root）、静态对照、环境不支持（不代表产品失败或通过）。

## 1. 本轮修复后重跑并全部通过的夹具（最终二进制 `1760e37b…`，代码提交 `17453135c`）

命令模板（root）：

```
IDLELEO_PREVIEW_EVIDENCE=<dir> python3 -I tests/go-parity/parity/features/Fxx_test.py \
  --go-bin /tmp/idleleo-fix --bash-repo /workspace/audit-wt/bash-main --xray-bin /tmp/xraybin/xray
```

| 夹具 | 结果 | 说明 | 原始输出 |
|---|---|---|---|
| F02（TLS 传输/配置） | **183 passed / 0 failed, rc=0** | 本轮更新：新增 `ws+xhttp` inbounds/Nginx/`xray -test` 真实断言；`--port` 填 publicPort；`--public-port` 优先；`--cert` 成对拒绝；保留原有对比 | `fixture-F02.out` |
| F03（监听/端口/传输） | **160 passed / 0 failed, rc=0** | 本轮更新：非法监听地址拒绝 rc=2、零写入；不再标 gap | `fixture-F03.out` |
| F07（Reality shortId/用户） | **94 passed / 0 failed, rc=0** | 本轮更新：自动 shortId 16 hex 对齐 Bash；显式/非法校验不变 | `fixture-F07.out` |

## 2. 选定夹具的本地复跑（修复前代码 + 最终二进制前身；root 环境）

来源：`fixture-selected-summary.txt` 与 `/tmp/audit-ev/sel/`（本轮较早运行，记录了环境限制；不把环境失败当产品通过或失败）。

| 夹具 | 本地结果 | 判定 |
|---|---|---|
| F06（用户/写失败事务） | 122 passed / 0 failed, rc=0 | 本地通过；但夹具自身仍把 UUIDv5 标为 `not-implemented`（见 11） |
| F16（GeoData） | 94 passed / 0 failed, rc=0 | 本地通过；夹具自认旧迁移/预校验/元数据缺口 |
| F19（备份恢复） | 136 passed / 0 failed, rc=0 | 本地通过；夹具自认范围/边界缺口（见 11） |
| F27（只读/幂等/CLI） | 29 passed / 0 failed, rc=0 | 本地通过；历史证据/断言强度需复核（见 11） |
| F17（网络/防火墙） | 113 passed / 0 failed, rc=0 | 真实 netfilter 未验证；为模拟/夹具结果 |
| F25（TCP BBR 计划/回滚） | 78 passed / 0 failed, rc=0 | 夹具通过；真实内核 sysctl 未验证（UNVERIFIED） |
| F22（Rill 假 manager） | 64 passed / 10 failed, rc=1 | 10 个失败含“Bash 空 root 生成默认配置/installed=true”对照等；为本机缺少真实 Rill/宿主状态导致的环境差异，未把其当通过 |
| F04（真实 nginx 校验） | 51 passed 后 `UNSUPPORTED_ENVIRONMENT`（rc=2） | 明确缺 nginx，不计通过 |
| F21（流量拦截） | 60 秒超时 rc=124，无有效结果 | 环境/夹具挂起，未验证（不是通过） |
| F01（Reality 端到端/握手） | 本轮未完成：宿主无 systemd/服务环境，历史 runner 曾超时 | UNVERIFIED（见 13；历史 F01 证据非本 head） |
| F20（fail2ban） | 本轮未运行成功：无 bookworm 容器/systemd；历史证据存在测试真实性问题（见 11） | UNVERIFIED |

## 3. 沙箱场景（真实 Go 二进制 + 真实 Xray `-test`，root，隔离 `--root`）

- 完整命令/退出码/stdout/stderr 记录：`scenario.txt`；结构化结果：`scenario.json`。
- 覆盖：版本/帮助、旧 Bash flags 探针（`legacy-flags.txt`）、多子命令 help（`help-probe.txt`）、`xray install --mode reality --transport ws+xhttp --no-service`、`xray -test`、逐 inbound `share`、用户 list/add/dup/remove、guard show/decoy 拒绝、非法监听/缺 cert 对零写入、`backup create/verify/篡改 verify/restore --dry-run`、`stats`、重装 adopt transport 保持、`logs clean -- --yes` 拒绝。
- 结果摘要：
  - 安装 rc=0，配置 0600，`xray -test` rc=0；inbounds = raw(reality,8443,0.0.0.0)、ws(none,10000)、xhttp(none,11000)；metadata.transport=`ws+xhttp`；新配置无 stats/api。
  - share：inbound 0 = reality:8443；1 = ws:10000 security=none；2 = xhttp:11000 security=none。
  - 重装 adopt：`preservedConfig=true`，metadata.transport 保持 `ws+xhttp`，inbounds 不变。
  - 用户：list/add/remove rc=0；重复 email rc=2（`email already exists at index 1`）。
  - 拒绝路径：非法 listen rc=2 零写入；仅 `--cert` rc=2 零写入；`logs clean -- --yes` rc=2 仍要求 `--yes`。
  - 备份：create rc=0、verify rc=0、篡改 verify rc=1（`archive content does not match its manifest`）、restore `--dry-run` rc=0；范围仅 2 个文件（当空 acme/schedule 时）。
  - stats：rc=3，`统计不可用：未配置 stats/api.listen`（全新安装使能的缺失，P1）。

## 4. 本轮新增 Go 单测（完整输出 `fix-tests.txt`；全套 `go-test.txt`、`go-vet.txt`）

- `internal/xraycfg`: `TestGenerateWSXHTTPTLS`, `TestGenerateWSXHTTPNoneAndReality`, `TestGenerateRejectsInvalidListenAddress`, `TestNewShortIDMatchesBashShape`, `TestGenerateRequiresCertAndKeyTogether`, `TestApplyShareMetadataDefaults*`, `TestTransportFromNetworksRecognizesWSXHTTP`, `TestEditShortID*` 等。
- `internal/deploy`: `TestClassifyConfigRecognizesBashTransportCombinations`。
- `internal/backup`: `TestCreateIncludesACMEAccountAndScheduleState`, `TestMoveRestoreFileFallsBackAcrossFilesystems`。
- `internal/cli`: `TestDoubleDashStopsFlagScanning`。
- `internal/legacybridge`: 既有 `TestRewriteCrontabRemovesCertWriterOnlyAfterHandoff`（路径修正后仍通过）。
- 全套 `go test ./...` 退出 0；`go vet ./...` 退出 0；`gofmt -l cmd internal tests` 无输出。
