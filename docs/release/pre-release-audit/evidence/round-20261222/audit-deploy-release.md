# D+I 审计报告：安装部署协议 / 发布运维（round-20261222）

- 审计员：D+I（安装部署协议 + 发布运维）
- 仓库：`hello-yunshu/Xray_bash_onekey`，本地 HEAD `a9e8564672281daeae9c7b4467f25023c836e59c`（main）
- 标签：`v3.3.7`（Bash 稳定线）、`go-v0.3.0-rc.1`（Go 预发布）
- 审计时间：2026-12-22（UTC+8）
- 环境：2 vCPU / 4 GB，无 root、无 Docker/systemd/nginx/xray/qrencode；Go 1.27.4，vendor 离线构建（`GOFLAGS=-buildvcs=false -mod=vendor GOPROXY=off`）。未做真实公网部署、未打 tag、未推远端。

## 0. 结论摘要

- 发布信任链完整：RC `manifest.json` 用仓库内嵌 Ed25519 锚点公钥**验签通过**；`SHA256SUMS` 中两个 idleleo 二进制 digest 与 manifest 一致；`v3.3.7` 发布清单与本地 `install.sh` / `xray_stats.sh` / Rill bundle hash 全部一致；Rill pin 的 canonical commit/digest/bundle 与 v3.3.7 manifest 一致。
- 通道隔离到位：Bash 自更新读 `xray_shell_versions.json`；Go 桥接清单 `asset-linux-<arch>.json`，manifest `channel=go`；Bash `-u`/菜单/cron 不探测 Go，仅 `--internal-bridge-offer` 显式入口；降级被拒绝。
- 发布门禁（F01–F28）本地账本 26 条 `VERIFIED_GO_PARITY` + 2 条 `APPROVED_SAFE_DIVERGENCE`，无 PENDING；门禁脚本强制 CI runner、源码 SHA 与 `GITHUB_SHA` 一致、特性测试文件齐备。
- 主要遗留：① reality-nginx 附加入站的分享链接表示不完整（D-01）；② recover 二进制未纳入签名 manifest（I-01）；③ 部分配置/编辑测试未隔离端口探针，脏环境下误败（D-02）；④ Go 安装链路缺系统依赖预检测（D-03）；⑤ xray systemd unit 未声明网络就绪依赖（D-04）。
- 未验证项见 §6，未编造远程结果。

## 1. 审计范围与方法

### 1.1 覆盖代码面

| 面 | 路径 | 方法 |
|---|---|---|
| CLI 入口 | `cmd/idleleo/main.go`、`internal/cli/{xray,flags,legacy,bridge,menu_install,update}.go` | 静态阅读 + 本地构建运行 `--help` / 配置生成 / 分享 / 校验分支 |
| 部署编排 | `internal/deploy/deploy.go` | 静态阅读（preflight、写入门禁、端口探测、unit 渲染、失败清理） |
| 协议配置 | `internal/xraycfg/{xraycfg,share,relay}.go`、`internal/compat/compat.go` | 静态阅读 + 本地生成 Reality/TLS/ONLY/ws/grpc/xhttp/中转 |
| Nginx / ACME / 网络 | `internal/nginx/`、`internal/acme/`、`internal/netcfg/` | 静态阅读 + 相关单测 |
| 容器 / 服务 / 计划任务 | `internal/container/runtime.go`、`internal/service/service.go`、`internal/schedule/schedule.go` | 静态阅读 + 单测 |
| 发布制品 | `install.sh`、`packaging/`、`scripts/`、`.github/workflows/`、`docker/`、`docker-compose.yml`、`systemd/`、`assets/`、`repository_files/rill_integration/` | 静态阅读 + 远程清单/签名核对 |

### 1.2 验证等级图例

| 等级 | 含义 |
|---|---|
| 静态 | 仅阅读源码/配置得出，未在本机执行对应路径 |
| 本地实测 | 在隔离临时目录/用户态 fixture 下实际运行 CLI 或测试得出 |
| 仅交叉编译 | 仅完成编译/静态检查，未运行行为路径 |
| 未验证 | 受环境/网络限制未能核对，如实标注 |

### 1.3 本地实测命令留痕

- 构建：`GOFLAGS="-buildvcs=false -mod=vendor" GOPROXY=off go build -trimpath -ldflags "-s -w" -o /tmp/di-audit/idleleo ./cmd/idleleo`
- 证据文件（同目录）：
  - `di-local-cli-session.txt`：`version`、`xray install --help`、Reality/TLS/ONLY/ws/grpc/xhttp/中转生成、附加入站分享、特殊字符与 IPv6 分享、端口/XTLS 校验分支
  - `di-local-vet-test.txt`：`go vet` 与 release/container/service/nginx/schedule 单测
  - `di-local-xraycfg-deploy-test.txt`：xraycfg/deploy 受宿主端口占用影响的用例与归因
  - `di-rc-manifest.json` / `di-rc-SHA256SUMS` / `di-v3.3.7-release-manifest.json`：远程发布制品副本
  - `di-rc-signature-verify.txt`：RC manifest 签名验签结果
  - `di-digest-crosscheck.txt`：manifest ↔ sums ↔ 本地文件 ↔ Rill pin 交叉核对
  - `di-remote-ls-remote.txt`：远程 heads/tags 快照
  - `di-remote-pr-release-snapshot.txt`：PR 抽样状态与两侧发布资产清单
  - `di-local-hash-consistency.txt`：本地 hash、pin、git 关系（注：首版临时目录被清理，该文件由远程副本与本地复算重写）

## 2. 远程快照（git ls-remote + Release 页面）

### 2.1 引用（`di-remote-ls-remote.txt`，2026-12-21 19:30 UTC）

| 引用 | SHA | 备注 |
|---|---|---|
| `refs/heads/main` | `a9e8564672281daeae9c7b4467f25023c836e59c` | 与本地 HEAD 一致 |
| `refs/heads/audit/pre-release-20261220` | `5fd4c74b469e71549fbe4f8ca12bfca4bf185a10` | 审计分支 |
| `refs/tags/go-v0.3.0-rc.1` | `82ecb1ac73f4cfe14785c8237a0519aaf6db6cb7` | **轻量标签**（`git cat-file -t` = `commit`），指向 #240；本地 HEAD 仅多 1 个 docs 提交 #241 |
| `refs/tags/v3.3.7` | `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc` | Bash 稳定线 |
| `refs/tags/archive/20261221-*` | 5 个 | 历史归档标签 |

### 2.2 发布资产（`di-remote-pr-release-snapshot.txt`）

**go-v0.3.0-rc.1**（页面标记 Pre-release）：

```
bridge-asset-linux-amd64.json
bridge-asset-linux-arm64.json
idleleo-linux-amd64
idleleo-linux-arm64
idleleo-recover-linux-amd64
idleleo-recover-linux-arm64
manifest.json
SHA256SUMS
```

**v3.3.7**（页面标记 Latest）：

```
install.sh
release-manifest.json
rill-xray-agent-install-aarch64-linux-musl
rill-xray-agent-install-arm-linux-musleabihf
rill-xray-agent-install-x86_64-linux-musl
rill-xray-agent-xray-bundle.tar.gz
SHA256SUMS
xray_stats.sh
```

### 2.3 PR 状态抽样

GitHub API 匿名配额为 0（`rate_limit` remaining=0），改用 Release/PR 页面 HTML 的 `data-status` 字段核对：

| PR | 页面状态 | 标题 |
|---|---|---|
| #198 | `pullMerged` | Go hardening parity + release-gate evidence + Ed25519 single-key alignment |
| #202 | `pullMerged` | chore(rill): sync canonical 1.0.1 (e41f6fc) and refresh host contract |
| #237 | `pullMerged` | fix(audit): close R12/Rill/W01/C23/C24/GO01 gaps and RC audit evidence |
| #238 | `pullMerged` | fix(ci): pass checked-CI identity to RC release gate under sudo |
| #239 | `pullMerged` | fix(ci): provision real RC gate dependencies and rootless fixture traversal |
| #240 | `pullMerged` | fix(ci): supply pinned real Loyalsoldier GeoData and accessible Bash baseline to RC gate |
| #241 | `pullMerged` | docs(audit): record successful RC pre-release, cleanup and final dispositions |

未抓取：#199–#201、#203–#236（见 §6）。

## 3. 安装部署 / 协议配置发现（D 组）

### D-01 [P2] reality-nginx 附加入站的分享链接表示不完整

- **位置**：`internal/xraycfg/xraycfg.go`（`buildShareURI`，约 1011–1148 行）；`internal/cli/xray.go`（`xrayShare`）
- **证据**：本地生成 `reality-nginx + ws`（`di-local-cli-session.txt`）：
  - 入站 0：raw / Reality，监听 `127.0.0.1:9443`
  - 入站 1：ws，监听 `127.0.0.1:10001`
  - 默认主链为 `type=raw`，不含 ws `path`/`host`；`share --inbound 1` 在未显式给 `--public-security` 时拒绝出链（回退提示 `--public-security`）。
- **影响**：用户若直接拿主链连接，Reality raw 会打到 Nginx 前置；附加 ws/grpc/xhttp 链路没有被链接覆盖。需显式参数才能拿到正确附加入站链，普通用户容易配错。
- **建议**：对多入站配置按入站逐条输出链接；reality-nginx 场景默认按前置安全模型补全 `public-security` 提示；主链上标注“附加传输参数见 N 号入站”。
- **验证等级**：本地实测。

### D-02 [P3] 部分配置生成/编辑测试未隔离端口探针，脏环境下误败

- **位置**：`internal/xraycfg/p1_regression_test.go`、`internal/xraycfg/xraycfg_test.go`、`internal/deploy/edit_test.go`、`internal/deploy/probe_test.go`
- **证据**：`di-local-xraycfg-deploy-test.txt`：
  - xraycfg 5 例失败：`TestGenerateRandomDefaultPaths`（10080）、`TestGenerateWSXHTTP`（10000）、`TestGenerateMultiTransportTLSRoutesEachInbound`（10080）、`TestGenerateTLSMatchesBashFront`（10080）、`TestGenerateTLSReportsBackendPort`（10080）
  - deploy 8 例失败：`TestEditConfigWritesCandidateAndBackup`、`TestEditMigratesLegacyConfigFreedomRule`、`TestEditClassifiesAPIFirstConfig`、`TestEditPlanMatchesDryRunAndApply`、`TestEditConfigSelfCheckFailureWritesNothing`、`TestEditConfigRestartFailureRollsBack`、`TestEditConfigDryRunWritesNothing`、`TestEditPortDoesNotProbeOrigin`（均为 0.0.0.0:8080）
  - 失败原因均为宿主端口被占用（`ss -tlnp`：10000 由 mcp_vm_server 监听、10080 与 8080 由 caddy 监听）；同仓库其它套件通过 `stubCanBind(…, true)` 注入探针（见 `internal/xraycfg/add_transport_generate_test.go` 等），上述用例未注入。
- **影响**：共享/脏环境出现测试噪声；CI 干净 runner 可过，但套件可移植性弱，排障容易被误判为回归。
- **建议**：失败用例统一注入 `canBindTCP` 探针，避免依赖宿主 loopback 空闲。
- **验证等级**：本地实测（失败归因经静态核对）。

### D-03 [P3] Go 安装链路缺少系统依赖预检测 / 自动补齐

- **位置**：`internal/deploy/deploy.go`（`Preflight`，约 92–140 行）、`internal/cli/menu_install.go`；对照 `README.md:38`
- **证据**：Go 部署 preflight 仅做写权限/容器确认/端口/服务检查；未发现对 `curl`、`jq`、`openssl`、`qrencode`、`nmap` 等的声明性检测。Go 管理器二进制本身静态链接（`CGO_ENABLED=0`），外部调用仅限 `systemctl`/`journalctl`/`nginx`/`xray`；二维码功能才依赖 `qrencode`。README:38 表述为“安装过程会自动补齐依赖”，Go 路径未见等价补齐动作。
- **影响**：缺依赖时在执行阶段才失败，报错位置不直观；与 Bash 安装体验存在落差。
- **建议**：preflight 增加可选二进制声明性检查（nginx/xray 路径；qrencode 仅二维码需要），缺失时明确提示如何补齐；或在文档中区分 Bash 安装与 Go 管理器的依赖面。
- **验证等级**：静态。

### D-04 [P3] xray systemd unit 未声明网络就绪依赖

- **位置**：`internal/deploy/deploy.go:1467–1474`（`unitContent`）
- **证据**：xray unit 仅 `After=network.target nss-lookup.target`，未声明 `Wants=network-online.target` / `After=network-online.target`。对照：Nginx unit 含 `syslog.target network.target remote-fs.target nss-lookup.target`（`internal/nginx/install.go:731–755`）；schedule unit 使用 `After=network-online.target Wants=network-online.target`（`internal/schedule/schedule.go:342–351`）。
- **影响**：慢启动/网卡未就绪场景下 xray 可能在网络就绪前启动；Reality/TLS 回源受影响概率低，但时序一致性弱于 Nginx/schedule 单元。
- **建议**：xray unit 对齐为 `After=network-online.target` + `Wants=network-online.target`。
- **验证等级**：静态。

### D-05 [P4 观察] 分享链接 URL 编码 / IPv6 / 特殊字符 / 中文核验通过

- **位置**：`internal/compat/compat.go`（`VLESSURLQuote`、`FormatURIAuthorityHost`、`YAMLQuoteScalar`）；`internal/xraycfg/share.go`、`xraycfg.go`
- **证据**：`di-local-cli-session.txt`：
  - 路径 `"/a b中文&=?"` 编码为 `/a%20b%E4%B8%AD%E6%96%87%26%3D%3F`（空格、中文 UTF-8、`&`、`=`、`?` 均正确百分号编码）；
  - IPv6 `2001:db8::1` 在 authority 部分正确加方括号 `[2001:db8::1]:10443`，参数内冒号按百分号编码 `%3A`；Clash YAML 解码后 `server: '2001:db8::1'`、`servername: '2001:db8::1'`、路径还原为中文；
  - 非默认端口 10443 正确出现在链接 authority。
- **说明**：`VLESSURLQuote` 先 `url.QueryEscape` 再把 `+` 还原为 `%20`、`%2F` 还原为 `/`，与 Bash 基线行为对齐（`compat.go` 注释明确镜像 Bash 语义）。未发现编码缺陷。
- **验证等级**：本地实测。

### D-06 [P4 观察] ACME 能力面（http-01 / dns-01 / EAB / 通配符 / 续签 / 回滚）

- **位置**：`internal/acme/acme.go:66–85,238–270`；`internal/acme/dns.go:22–145`；`internal/acme/lego.go`
- **证据**：
  - 挑战类型：http-01（webroot）、dns-01；DNS provider 为 `exec`（外部 hook）与 `rfc2136`（TSIG key/secret/algorithm）；
  - EAB：`EABKid` / `EABHMAC`，`validateEAB` 校验；通配符前导标签在 DNS-01 记录名中剥离（RFC 8555 §8.4）；
  - 续签：`Renew` 按 `RenewBefore` 窗口判断；用户管理证书标记外部续签，`--takeover` 才接管；
  - 失败回滚：证书安装后 reload 失败会恢复旧证书对；legacy 账户可导入并保留导入产物清理。
- **说明**：仓库未内置 Cloudflare 等 DNS provider 直连；核对 `install.sh` 亦无对应内置 provider 名，Go 侧以 exec hook / rfc2136 提供等价能力，未见功能落差。
- **验证等级**：静态；`internal/nginx`、`internal/schedule` 单测通过（`di-local-vet-test.txt`）。

### D-07 [P4 观察] 防火墙 IPv4/IPv6 双栈与 fail-closed

- **位置**：`internal/netcfg/firewall.go:20–71,135–217`
- **证据**：模式 `ipv4` / `ipv6` / `dual` / `auto` / `manual`；`FamiliesForMode` 对 dual/auto 解析 iptables+ip6tables；缺少 ip6tables 时事务 fail-closed，不静默降级单栈；`Revert` 清除全部已管理端口并保留家庭集合，不持久化未请求的家族。
- **验证等级**：静态。

## 4. 发布 / 运维发现（I 组）

### I-01 [P2] recover 二进制未纳入签名 manifest

- **位置**：`packaging/build-go-release.sh:33–53,60–81`；`internal/release/release.go`（manifest 装配）；远程 RC 制品
- **证据**：`di-digest-crosscheck.txt`：
  - 签名 `manifest.json` 的 assets 仅 `linux-amd64` / `linux-arm64` 两个 idleleo；
  - `idleleo-recover-linux-amd64`、`idleleo-recover-linux-arm64` 只出现在未独立签名的 `SHA256SUMS`；
  - manifest 内两个 idleleo digest 与 sums 一致（True）。
- **影响**：恢复引导链路缺少与主程序同等的可信校验；若分发/校验只认签名 manifest，recover 完整性只能依赖未签名 sums，存在供应链核验盲区。
- **建议**：将 recover 资产 digest 写入签名 manifest（统一资产表），或为 recover 单独提供签名文件并在安装链路校验。
- **验证等级**：本地实测（manifest 签名已验；recover 二进制未下载比对 sha256）。

### I-02 [P3] 发布架构矩阵仅 linux/amd64、linux/arm64

- **位置**：`packaging/build-go-release.sh:33–40,60–81`；`internal/release/release.go:444–466`（`verifyELF`）；`.github/workflows/audit-verify-arm64.yml`
- **证据**：构建循环仅 `amd64 arm64`；`verifyELF` 架构映射 `amd64→62`、`arm64→183`，其它 GOARCH 直接拒绝；README 未声明 386/armv7/riscv 等架构（与实现一致，无夸大）。arm64 在审计工作流中以 QEMU 用户态/全虚机验证，非物理真机（工作流注释明确说明）。
- **影响**：非 amd64/arm64 环境无法使用 Go 管理器；ARM 验证为仿真环境结论。
- **建议**：若未来扩架构，同步 README 支持矩阵与 `verifyELF` 映射；ARM 真机验证建议在路线中记录。
- **验证等级**：静态 + 远程资产核对。

### I-03 [P4 观察] Bash / Go 发布通道隔离

- **位置**：`install.sh:14041–14044,14073–14092`；`internal/release/release.go`（channel 校验、降级拒绝）；`internal/legacybridge/`
- **证据**：
  - Bash 普通 `-u`/菜单/auto_update/cron 路径不探测、不提示、不下载任何 Go 相关内容；唯一入口为显式 `--internal-bridge-offer`（`install.sh:14041–14044,14073–14077`）；
  - Go 桥接清单固定生产源 `https://raw.githubusercontent.com/hello-yunshu/Xray_bash_onekey_api/main/bridge/asset-linux-<arch>.json`，仅容器 E2E 可覆盖；
  - release 加载的 manifest `channel` 必须为 `go`；版本回退被拒绝（`refused-downgrade`）；legacybridge 拒绝 native→legacy 降级，避免用旧 payload 覆盖可工作的 Go 安装。
- **验证等级**：静态。

### I-04 [P4 观察] 发布门禁与签名 fail-closed

- **位置**：`tests/go-parity/parity/scripts/check_release_gate.py:34–50`；`.github/workflows/publish-go-bridge.yml:102–140,155–184`；`internal/release/signature.go:25–32,131`
- **证据**：
  - 门禁要求 F01–F28 全部为 `VERIFIED_GO_PARITY` 或 `APPROVED_SAFE_DIVERGENCE`，且每个特性测试文件存在；JSON 状态本身不授予通过；
  - 必须在 CI runner 上运行（`GITHUB_ACTIONS=true` + `GITHUB_SHA`），检出 Go 源码 SHA 必须等于事件 SHA；
  - 本地账本统计：26 条 `VERIFIED_GO_PARITY` + 2 条 `APPROVED_SAFE_DIVERGENCE`，无 PENDING；
  - 签名步骤：密钥缺失、既非 PEM 也非 base64-PEM、非 Ed25519 均拒绝发布；RC 桥接清单不覆盖 stable 清单。
- **验证等级**：本地实测（门禁脚本静态核对 + 账本统计）。

### I-05 [P4 观察] 升级 / 回滚 / 下载校验

- **位置**：`internal/release/release.go:531–628`（`ApplyWithOptions`）、`390–416`（`download`）、`419–435`（`verifyAssetDigest`）、`444–466`（`verifyELF`）
- **证据**：
  - 降级拒绝（`refused-downgrade`，除 `--allow-major` 转义外）；同版本同 digest 幂等返回 `up-to-date`；
  - 下载后校验 size、`ContentLength`、sha256、ELF 64 位小端与 CPU 架构；
  - 安装前备份旧二进制到 `<install>.previous`，健康检查失败回滚；更新锁避免并发升级。
- **验证等级**：静态 + `internal/release` 单测通过（`di-local-vet-test.txt`）。

### I-06 [P4 观察] 制品一致性：v3.3.7 ↔ 本地 ↔ Rill pin

- **位置**：`install.sh`、`scripts/xray_stats.sh`、`assets/rill-xray-agent-xray-bundle.tar.gz`、`repository_files/rill_integration/RILL_CANONICAL_PIN.json`
- **证据**：`di-digest-crosscheck.txt`：

| 项 | v3.3.7 manifest | 本地文件 | 匹配 |
|---|---|---|---|
| install.sh | `9341cd58e5656fe6…` | `9341cd58e5656fe6…` | True |
| xray_stats.sh | `c38baf649ae8291e…` | `c38baf649ae8291e…` | True |
| bundle.tar.gz | `c1122311d3880686…` | `c1122311d3880686…` | True |
| canonicalCommit | `e848ed00bb669e27749…` | pin 一致 | True |
| canonicalDigest | `cef02ddd8a1740229…` | pin 一致 | True |

- **验证等级**：本地实测 + 远程核对。

### I-07 [P3] 发布产物不含源码归档；SHA256SUMS 未独立签名

- **位置**：RC / v3.3.7 资产清单（`di-remote-pr-release-snapshot.txt`）；`packaging/build-go-release.sh:52–53`
- **证据**：RC 资产无源码 `.tar.gz`；签名对象为 `manifest.json`，`SHA256SUMS` 与 manifest digest 一致（`di-digest-crosscheck.txt`），但 sums 本身未被独立签名。
- **影响**：第三方复现需按 commit clone；sums 完整性依附 manifest 签名链，单独分发 sums 时缺少独立可信锚点。
- **建议**：在发布说明中记录该取舍；如合规需要，补源码归档与 sums 独立签名（或把 sums 纳入签名 manifest）。
- **验证等级**：静态 + 远程核对。

### I-08 [P4 观察] Docker / docker-compose 行为

- **位置**：`docker/Dockerfile`、`docker/docker-entrypoint.sh`、`docker/fake-systemctl`、`docker-compose.yml`
- **证据**：
  - 多阶段构建：`golang:1.27.4` 编译静态二进制，`debian:bookworm-20261218-slim` 运行；Xray/Nginx 版本来自 API JSON，Nginx release 附带 manifest sha256 清单；
  - 容器内 `install.sh` 与 `/opt/idleleo/bin/idleleo` 共存，entrypoint `CMD idleleo`；`fake-systemctl` 提供容器内服务语义；
  - compose `network_mode: host`，cap 仅 `NET_ADMIN`；未设 `NET_BIND_SERVICE`（host 网络下非必需）。
- **限制**：本机无 Docker，未实际构建/启动容器，Dockerfile 语法与运行行为仅静态核对。
- **验证等级**：静态。

### I-09 [P3] 版本默认串接：手工调用打包脚本可能落旧默认版本

- **位置**：`packaging/build-go-release.sh:24`（`VERSION=${VERSION:-0.2.0-phase04}`）；`.github/workflows/publish-go-bridge.yml:145`（`VERSION: ${{ inputs.version }}`）
- **证据**：CI 由 workflow input 注入版本，RC manifest `version=0.3.0-rc.1`、`sourceCommit=82ecb1ac7…`、`goVersion=go1.27.4`，串接正确；但脚本默认值仍是开发期 `0.2.0-phase04`，手工调用且未传 `VERSION` 会打出旧版本串。本地未注入 ldflags 构建时 `idleleo version` 亦显示该默认串（`di-local-cli-session.txt`）。
- **建议**：默认串改为 `0.0.0-dev` 或在缺 `VERSION` 时直接报错；发布版本由 CI input 强制提供。
- **验证等级**：静态。

## 5. 通过项汇总（核对无缺陷）

| # | 检查点 | 证据 | 等级 |
|---|---|---|---|
| 1 | RC manifest Ed25519 签名对内嵌锚点验签通过 | `di-rc-signature-verify.txt` | 本地实测 |
| 2 | manifest ↔ SHA256SUMS digest 一致（两个 idleleo） | `di-digest-crosscheck.txt` | 本地实测 |
| 3 | v3.3.7 本地文件 / Rill pin 与发布清单一致 | `di-digest-crosscheck.txt` | 本地实测 + 远程 |
| 4 | 发布门禁 F01–F28 无 PENDING，CI runner 与 SHA 一致约束 | `check_release_gate.py:34–50`；账本统计 | 静态 + 本地实测 |
| 5 | 升级拒绝降级、幂等、备份回滚、ELF/摘要校验 | `release.go:531–628` | 静态 + 单测 |
| 6 | Bash/Go 通道隔离，旧 Bash 用户不被自动切 Go | `install.sh:14041–14077` | 静态 |
| 7 | 分享链接编码（空格/中文/`&`/`=`/`?`、IPv6 方括号、非默认端口） | `di-local-cli-session.txt` | 本地实测 |
| 8 | 防火墙双栈 fail-closed，规则可回滚 | `firewall.go:20–71,182–217` | 静态 |
| 9 | ACME http-01/dns-01/EAB/通配符/续签窗口/失败回滚 | `acme.go`、`dns.go` | 静态 |
| 10 | `go vet` 干净；release/container/nginx/schedule 单测通过 | `di-local-vet-test.txt` | 本地实测 |

## 6. 未验证 / 限制项

1. **PR 状态未全覆盖**：#199–#201、#203–#236 未抓取（匿名 API 配额 0，页面抽样仅覆盖 §2.3 的 7 个）；其合并状态以合并后提交历史为准，本报告不给出合并结论。
2. **RC 二进制未下载比对**：RC release 的 `idleleo-*` / `idleleo-recover-*` 二进制未拉取到本地做 sha256 复核；只核对了 manifest 与 sums 文本一致性。
3. **Docker/systemd 真机行为未测**：本机无 Docker、无 systemd PID1；`audit-verify-docker.yml`、`audit-verify-systemd.yml`、`audit-verify-arm64.yml` 的运行结果未在本地复现，亦未拉取 Actions 运行记录核对。
4. **真实端到端链路未跑**：无公网 IP、无真实域名 A/AAAA、无 xray/nginx 可执行；安装/证书/前置/回源链路仅完成配置生成与静态核对。
5. **二维码与 Clash 完整导出**：本机无 `qrencode`，二维码路径未实测；Clash YAML 仅核对了 IPv6/中文路径解码片段，完整 clash 配置未逐项比对。
6. **Rill helper 二进制**：仓库内不打包三架构 helper；其 digest 以 `RILL_CANONICAL_PIN.json` 为准，本报告核对了 pin 与 v3.3.7 manifest 的一致性，未对 helper 产物本身做哈希复核。

## 7. 证据文件清单（同目录）

| 文件 | 内容 |
|---|---|
| `di-remote-ls-remote.txt` | 远程 heads/tags SHA 快照 |
| `di-remote-pr-release-snapshot.txt` | PR 抽样状态 + 两侧发布资产清单 |
| `di-rc-manifest.json` | RC `manifest.json` 副本（含 Ed25519 签名） |
| `di-rc-SHA256SUMS` | RC `SHA256SUMS` 副本 |
| `di-v3.3.7-release-manifest.json` | v3.3.7 `release-manifest.json` 副本 |
| `di-rc-signature-verify.txt` | RC manifest 对内嵌锚点验签结果 |
| `di-digest-crosscheck.txt` | manifest/sums/本地文件/Rill pin 交叉核对输出 |
| `di-local-cli-session.txt` | 本地 CLI 生成/分享/校验会话留痕 |
| `di-local-vet-test.txt` | `go vet` 与通过的单测记录 |
| `di-local-xraycfg-deploy-test.txt` | 受宿主端口占用影响的用例与归因 |
| `di-local-hash-consistency.txt` | 本地 hash、pin、git 关系复算记录 |
