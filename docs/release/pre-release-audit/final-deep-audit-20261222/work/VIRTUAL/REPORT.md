# 虚拟/仿真验证报告 — final-deep-audit-20261222

- 仓库：`Xray_bash_onekey`
- 审计分支：`audit/final-deep-audit-20261223`
- 候选提交：`46e44cb4934bcd271992d560bc462214a725c35c`（分支 `audit/final-deep-audit-20261223`；后续有其他 agent 并发改动工作树，本报告只对本批证据负责）
- 执行日期：2026-12-23（UTC+8）
- 二进制绑定：`bin/idleleo` 由该提交本地构建（SHA256 见 `evidence/02-bin-hashes.txt`）；`bin/xray` 为官方 26.12.22  release；`bin/nginx-1.26.1` 为 nginx.org 官方 deb 解压，未安装到宿主。
- 产物目录：`docs/release/pre-release-audit-20261222/work/VIRTUAL/`
- 范围约束：**未修改产品源码**；只写 `work/VIRTUAL/` 与 `/var/tmp/veaudit/` 临时沙箱；既有 01–19 / evidence / `recompute_stats.py` 未覆盖。

> 口径：下文「实际执行通过」= 在本机真实拉起进程、真实网络握手/HTTP 往返、真实校验命令返回通过；「环境边界」= 受沙箱权限/网络/缺包/版本限制，未跑通或仅做离线仿真，**不得解读为已验证**。

---

## 1. 结论摘要（高信号）

### 1.1 实际跑通的场景

| # | 场景 | 结果 | 证据 |
|---|---|---|---|
| 1 | 隔离 user+netns 内临时监听（13456），curl 回连 HTTP 200，宿主 `ss` 不可见 | 通过 | `evidence/00-env-probe.txt` |
| 2 | `idleleo` 生成 Reality+WS 服务端配置（双 inbound），独立 `xray run -test` → `Configuration OK`，退出码 0 | 通过 | `evidence/03-install-reality-ws.json`、`04-e2e-run.txt` |
| 3 | **端到端真实中继**：WS 客户端 socks 13460、Reality 客户端 socks 13462，两路经服务端回连本地目标站点，curl 均 HTTP 200 并取回标记 `VIRTUAL-E2E-MARKER-20261223`；两份客户端日志均 `Xray 26.12.22 started` | 通过 | `evidence/04-e2e-run.txt`、`sandboxes/run-e2e/` |
| 4 | gRPC、XHTTP 两套配置生成（installer `validatorExit=0`），服务端/客户端 `xray -test` 均 exit 0 | 通过（配置层） | `evidence/05-install-grpc.json`、`05-install-xhttp.json`、`05-xray-test-grpc.txt`、`05-xray-test-xhttp.txt` |
| 5 | 系统 nginx 1.18.0：静态站点配置 `nginx -t` 成功，启动后 curl 200 取回 `VIRTUAL-NGINX-MARKER` | 通过 | `evidence/06-nginx-http-test.txt`、`sandboxes/nginx-static/body-http.txt` |
| 6 | nginx stream（动态模块 `ngx_stream_module.so`）中继 13464→127.0.0.1:13461，`nginx -t` 成功，curl 200 取回标记 | 通过 | `evidence/06-nginx-stream-test.txt`、`sandboxes/nginx-static/body-stream.txt` |
| 7 | 离线 Go 单测：`internal/acme` ok、`internal/service` ok、`internal/nginx` ok、`internal/release` ok；`internal/deploy` 在隔离 netns 内 ok（16.081s） | 通过 | `evidence/07-acme-go-test.txt`、`07-unit-go-test.txt`、`07-deploy-go-test-netns.txt`、`08-release-go-test.txt` |
| 8 | systemd 离线 `enable --root` / `disable --root` 仿真：enable 建 `multi-user.target.wants/xray.service` 符号链接，disable 移除 | 通过（离线仿真） | `evidence/09-systemd-sim.txt` |
| 9 | dist 制品包验签：`rc-1c05b26a8` 产品 preflight 判定 **ed25519 签名有效**；三组包 `SHA256SUMS` 与二进制逐一核对全部 OK | 通过（离线） | `evidence/08-preflight-manifest.txt`、`08-sha256sums.txt` |
| 10 | **gRPC / XHTTP 端到端真实中继**：隔离 netns 内起两个服务端 + 目标站点 + 两个客户端 socks（grpc 13465、xhttp 13466），两路 curl 均 HTTP 200 并取回标记 `VIRTUAL-E2E-MARKER-20261223`，客户端日志 `Xray 26.12.22 started` | 通过 | `evidence/05b-e2e-transports.txt`、`sandboxes/run-e2e-t/` |
| 11 | nginx 1.26.1（官方 deb 解压，编译含 `http_v3_module`/stream 静态）：`http3 on;` 配置 `nginx -t` 解析通过；stream 静态中继 13464→13461，curl 200 取回标记 | 通过（配置解析 + stream 中继）；HTTP/3 仅解析，未做真实 QUIC 握手 | `evidence/06b-http3-new-parse.txt`、`06b-stream-new-test.txt`、`06b-bin-hashes.txt` |
| 12 | `xray uninstall` 沙箱实测：默认保留——config.json 保留、binary/unit/metadata 移除、`configPreserved=true`；`--purge`——config/blocker/nginx dir/log dir/backup 全部移除、`configPreserved=false` | 通过（沙箱内） | `evidence/10-uninstall-keep.json`、`10-uninstall-purge.json`、`10-install-*.json` |
| 13 | `deps check` 只读列出缺失项（bc, dbus, qrencode，rc=1）；`deps install` 闸门：沙箱根拒绝 rc=2、未标记沙箱拒绝 rc=2、宿主根非 root 拒绝 rc=6、未知子命令 rc=2、unshare root 缺 `--yes` 拒绝 rc=2；未执行真实包安装 | 通过（闸门观察） | `evidence/10-deps-check.txt`、`10-deps-install-gates.txt` |

### 1.2 环境边界 / 未跑通项（不得当作已验证）

- **真实公网 ACME 签发 / 续期未跑通**：沙箱无公网可解析域名、无公网入站端口，HTTP-01 / TLS-ALPN 无法真实求解；Pebble 无预编译二进制；本沙箱未做源码构建。
- **HTTP/3（QUIC）真实握手未验证**：1.26.1 二进制编译含 `http_v3_module` 且配置可解析，但本机 curl 7.81 无 h3/nghttp3 客户端，未发起真实 QUIC/UDP 回连；仅完成模块存在性与配置解析。
- **qrencode 真实渲染未跑成**：本机与镜像均取不到可用 qrencode/静态二进制；产品 `share --qr` 复现受控错误（rc=1，缺二进制提示），不带 `--qr` 的分享 URI 与 clash YAML 渲染正常。
- **nginx 版本边界**：stock 1.18.0 拒绝 `http3` 指令（`unknown directive "http3"`，rc=1）；其 stream 依赖动态模块；非 root 无法写宿主 `/run/nginx.pid` 与 `/var/log/nginx/error.log`（出现 permission alert，不影响配置测试结论）。
- **PID1 不是 systemd**：`systemd-nspawn` 未安装（`systemd-container` 包缺失）；unprivileged userns 内启动 user-mode systemd 失败（`mount /proc: Operation not permitted`）；systemd 行为仅做了离线 `enable/disable --root` 仿真，未验证真实 unit 启停、重启策略、asset 环境变量注入在真实 systemd 下的表现。
- **宿主端口占用**：8080/10080/10000 等被宿主进程占用；`deploy` 单测必须在隔离 netns 内运行，宿主直跑的 8 个失败全部是端口占用（非产品缺陷）。
- **deps install 未触达真实包管理器**：只观察到沙箱/非 root/确认/白名单之前的闸门；未执行 `apt-get install`，包名白名单正则（`safePackageName`）只在源码路径上核对，未在本沙箱执行到。

### 1.3 对最终发布裁决的影响（初步）

- 已具备：配置生成正确性、Reality/WS/gRPC/XHTTP 真实通信、nginx http/stream 真实配置与中继、uninstall 保留/清除两种路径、deps 闸门、离线单测、manifest 签名校验、制品摘要完整性。
- 仍属 NO-GO 缺口（按既有审计口径）：真实公网 ACME 签发/续期、真实 root/systemd 服务启停与故障重启、HTTP/3 QUIC 真实握手、arm64/VPS 真实数据面；外部 Nginx 制品仓库 manifest 缺签名前，Go 管理器在线 TLS 安装按 fail-closed 拒绝。本批沙箱结果**不改变**上述 stable 正式版 NO-GO 结论。

---

## 2. 环境探测

证据：`evidence/00-env-probe.txt`、`00-unshare-urn.err`、`00-unshare-urm.err`。

| 项目 | 实测结果 |
|---|---|
| 内核 | `6.6.95.bck.4-rc6-amd64`（Debian 6.6 系列） |
| 发行版 | Ubuntu 22.04.5 LTS |
| 当前身份 | `uid=1234(user)`，非 root；`CapEff=0`，无 `CAP_NET_ADMIN` / `CAP_SYS_ADMIN` |
| 用户命名空间 | `unshare -Urn` OK；`unshare -Urm` OK；`/proc/self/uid_map` 0→0 65536 映射 |
| loopback / 防火墙 | lo 默认 UP；`iptables v1.8.7` legacy 可用；`nft` 未安装；cgroup2 只读挂载 |
| PID1 | `dumb-init`（**不是 systemd**）；`systemctl` / `systemd-run` 249，系统离线 |
| 关键工具 | go 1.27.4、git 2.34.1、curl 7.81.0、openssl 3.0.2、jq 1.6、python3.12.11 |
| 缺失工具 | docker、socat、qrencode 未安装 |
| 宿主已占用端口 | 8080(caddy)、10080、10000、8118(gost)、9222、5900、6080、18080/81、8081、8091、8079、10900/01、443、80；本批场景统一选 13456–13466 避让 |

### 2.1 隔离 netns 内临时监听（环境自证）

- 复现命令：
  ```bash
  unshare -Urn bash -c 'ip link set lo up && cd /tmp && python3 -m http.server 13456 & sleep 1; curl -s -o /dev/null -w "http=%{http_code}\n" http://127.0.0.1:13456/'
  ```
- 结果：HTTP 200；宿主 `ss -tlnp` 不可见该端口。
- 隔离 mountns 内可用 `mount -t tmpfs tmpfs /var/log && mkdir -p /var/log/xray`，规避沙箱缺日志目录导致 xray `-test` 退出 23（环境边界，非产品缺陷）。

### 2.2 测试端口占用的处理

- `internal/deploy` 既有 Go 测试硬编码 8080，宿主被占用时失败；解决方式是把整个测试进程放进隔离 netns（lo 先 up）再跑：
  ```bash
  unshare -Urn bash -c 'ip link set lo up; cd <repo> && GOCACHE=/var/tmp/veaudit/gocache go test -mod=vendor -count=1 ./internal/deploy/...'
  ```
- 未修改产品源码、未改测试端口；端口选择由沙箱隔离边界解决。

---

## 3. 二进制获取与完整性

证据：`evidence/02-bin-hashes.txt`。

| 二进制 | 版本 / 来源 | 大小 | SHA256 | 状态 |
|---|---|---|---|---|
| `bin/xray` | Xray 26.12.22 (`cb0b20e`, go1.27.5 linux/amd64)，静态链接 ELF stripped；release `https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-linux-64.zip`（+ `.dgst`） | 36,720,764 | `1c5640ac2686869b34620ced0677c46482279bd371fb290dc4bade4a5fec7fcd` | 已校验 |
| xray zip 归档 | 同上 release | 17,103,934 | `70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e`（与 `.dgst` 的 `SHA2-256` 一致） | 已校验 |
| `bin/geoip.dat` | 同 release 附带 | 2,244,979 | `0e5380f9386523be10408024796895cf020c723f5983beb16776ea6db697ed6a` | 已校验 |
| `bin/geosite.dat` | 同 release 附带 | 7,756,628 | `4abb2103fb786456108124e82271ea99ca6f9dd109937f33e7181da614f295ba` | 已校验 |
| `bin/idleleo` | 本地从提交 `46e44cb4…` 构建：`go build -mod=vendor -buildvcs=false`（GOCACHE 放 `/var/tmp/veaudit/gocache`）；版本串 `idleleo 0.2.0-phase04（Go）`；动态链接 ELF | 23,008,262 | `563917ea6639c5e83c7dd888cb7f55a2e46158878752ce81fa6a74e827cc80e2` | 本地构建 |
| `nginx`（stock） | 系统 `/usr/sbin/nginx` 1.18.0 (Ubuntu)，OpenSSL 3.0.2；编译含 http_v2，无 v3/quic，stream 为动态模块 | — | — | 已记录版本/模块边界 |
| `bin/nginx-1.26.1` | nginx.org 官方 jammy deb 解压（**未安装到宿主**）；编译含 `http_v2_module`、`http_v3_module`、stream 静态；动态链接无缺失库 | 1,644,112 | `96afb894a1f6dd175103631aa149aeaf4dd4b40ab6bdb44b507e275dfec7d8f2`（deb `f0fd1c6de955f56d3b372f0eb4dbd813214b39aa9841866ee93c06e6b2502015`） | 已校验 |

### 3.1 获取过程中的网络事实（如实记录）

- github.com 直连 200；api.github.com 403；archive.ubuntu.com 403；deb.debian.org 200；nginx.org 200；mirrors.aliyun.com 301；USTC alpine 索引为 HTML 拦截页；GOPROXY=goproxy.cn。
- qrencode：apt 列表为空；alpine 镜像 APKINDEX 不可达；vendor 树无纯 Go QR 库；产品 `share --qr` 复现为受控错误（见 4.9）。
- nginx 1.26.1：来自 `https://nginx.org/packages/ubuntu/pool/nginx/n/nginx/nginx_1.26.1-2~jammy_amd64.deb`，仅解压到临时目录与 `bin/`，未写入宿主包管理。
- Pebble：官方 GitHub release 无预编译 linux_amd64 二进制；vendor 树不含 lego 测试依赖；本沙箱未做源码构建。
- 仓库内未发现 xray 二进制的自动下载逻辑；`idleleo xray install --binary <path>` 由调用方提供 xray 路径。

---

## 4. 实际执行通过场景（逐项）

### 4.1 idleleo 生成 Reality+WS 配置，xray -test 通过

- 脚本：`scripts/03-install-reality-ws.sh`
- 沙箱：`sandboxes/sr-reality-ws/`（标记文件 `.idleleo-phase01-sandbox`，内容 `I_ACCEPT_DISPOSABLE_SANDBOX`）
- 安装命令（隔离 mountns 内）：
  ```bash
  "$IDLELEO" --root "$ROOT" --lang en --json xray install \
    --binary "$XRAY" --mode reality --transport ws \
    --server-names "www.example.com" --domain "www.example.com" \
    --port 13457 --no-service --allow-non-loopback
  ```
- 结果：installer `validatorExit=0`；生成双 inbound——`VLESS-Reality-in` 13457（network=raw, security=reality, flow=xtls-rprx-vision）、`VLESS-ws-in` 10001（network=ws, security=none）。配置 sha256 / UUID / 路径以 `03-install-reality-ws.json` 为准（每次安装 UUID 与密钥重新生成，配置哈希随之变化，不复用旧值）。
- 独立校验：`xray run -test` → `Configuration OK.`，退出码 0（`04-e2e-run.txt` 第 1 段）。

### 4.2 端到端真实中继：WS + Reality

- 脚本：`scripts/04-e2e-xray.sh`；沙箱：`sandboxes/run-e2e/`。
- 拓扑（隔离 netns 内）：
  - 目标站点：python http.server 13461，页面标记 `VIRTUAL-E2E-MARKER-20261223`；
  - 服务端：xray 监听 Reality/raw 13457、WS 10001；
  - 客户端 A：WS 出站 → socks 13460；客户端 B：Reality 出站 → socks 13462。
- 结果：
  - `ws-http=200`，取回 `VIRTUAL-E2E-MARKER-20261223`（`body-ws.txt`）；
  - `reality-http=200`，取回同一标记（`body-reality.txt`）；
  - 两份客户端日志均出现 `core: Xray 26.12.22 started`。
- 取证备注（供后续排查参考，非产品缺陷）：
  - Xray 26.12 的 VLESS 出站已由 `vnext` 数组迁移为 **flat settings**（`address/port/id/flow/encryption` 直接置于 `settings` 下）；旧式 `vnext` 报 `vnext has been removed`，旧式 `users` 数组报 `invalid UUID`。
  - Reality 客户端 publicKey 由服务端私钥经 `xray x25519 -i <priv>` 推导，输出行 `Password (PublicKey): <pbk>`，用 `sed -n 's/^Password (PublicKey): //p'` 提取。

### 4.3 gRPC / XHTTP 配置生成与 xray -test

- 脚本：`scripts/05-install-transports.sh`
- `sr-grpc`：Reality/raw 13458 + `VLESS-gRPC-in` 10001（grpc，`serviceName=951019ab2e9435e` 类随机值）；installer `validatorExit=0`；`xray -test` → `Configuration OK`（`05-install-grpc.json`、`05-xray-test-grpc.txt`）。
- `sr-xhttp`：Reality/raw 13459 + `VLESS-xhttp-in` 11000（xhttp，`path=/<随机值>`，`mode=auto`）；installer `validatorExit=0`；`xray -test` → `Configuration OK`（`05-install-xhttp.json`、`05-xray-test-xhttp.txt`）。

### 4.3b gRPC / XHTTP 端到端真实中继

- 脚本：`scripts/05b-e2e-transports.sh`；沙箱：`sandboxes/run-e2e-t/`。
- 拓扑（隔离 mountns 内）：
  - 目标站点：python http.server 13461，标记 `VIRTUAL-E2E-MARKER-20261223`；
  - 服务端：`sr-grpc`（grpc 10001）、`sr-xhttp`（xhttp 11000）各起一个 xray；
  - 客户端：grpc 出站 → socks 13465（`grpcSettings.serviceName`）；xhttp 出站 → socks 13466（`xhttpSettings.path`、`mode=auto`）。
- 结果：服务端/客户端 `xray -test` 全部 exit 0；`grpc-http=200`、`xhttp-http=200`，两份 body 均为标记值；两份客户端日志均 `core: Xray 26.12.22 started`（`05b-e2e-transports.txt`、`body-grpc.txt`、`body-xhttp.txt`）。
- 取证备注：客户端 VLESS 出站沿用 4.2 的 flat settings；grpc 出站带 `multiMode: true`；xhttp 出站 `mode: "auto"`。两路走的是各 inbound 自身（security=none）的 grpc/xhttp 通道，未叠加 Reality 外层。

### 4.4 nginx 静态站点（http）

- 脚本：`scripts/06-nginx.sh`；沙箱：`sandboxes/nginx-static/`。
- 配置：`http.conf`，listen 13463；pid / error_log / access_log / tmp 全部重定向到沙箱。
- 结果：`nginx -t` → `syntax is ok` / `test is successful`；启动后 curl 13463 返回 200，body `VIRTUAL-NGINX-MARKER`（`06-nginx-http-test.txt`、`body-http.txt`）。
- 模块清单：`http_v2_module`、http_ssl、stub_status、realip、auth_request、dav、slice 已编译进；`06-nginx-modules.txt`。

### 4.5 nginx stream 动态模块中继

- 配置：`stream.conf`，顶部 `load_module /usr/lib/nginx/modules/ngx_stream_module.so;`，stream 块 listen 13464 → `proxy_pass 127.0.0.1:13461`。
- 结果：`nginx -t` 成功；curl 13464 经中继取回 `VIRTUAL-NGINX-MARKER`（`06-nginx-stream-test.txt`、`body-stream.txt`）。
- 边界：stock 1.18.0 未编译 QUIC/HTTP3；stream 能力依赖动态模块；非 root 下宿主 `/var/log/nginx/error.log` 不可写，`nginx -t` 早期出现 permission alert（沙箱边界，不影响配置合法性结论）。

### 4.5b nginx 1.26.1：HTTP/3 配置解析 + stream 静态中继

- 脚本：`scripts/06b-nginx-quic.sh`；沙箱：`sandboxes/nginx-quic/`；二进制：`bin/nginx-1.26.1`（自签证书仅本地配置解析用，非 ACME 产物）。
- stock 1.18 对照：`http3 on;` 配置 `nginx -t` 拒绝，`unknown directive "http3"`，exit=1（`06b-http3-stock-reject.txt`）。
- 1.26.1：`listen 13470 ssl; http3 on;` + 自签证书，`nginx -t` 解析通过（`06b-http3-new-parse.txt`，exit=0）；stream 块静态编译（无 `load_module`），13464→127.0.0.1:13461 中继 `nginx -t` 成功、curl 200 取回 `VIRTUAL-NGINX-MARKER`（`06b-stream-new-test.txt`、`body-stream-new.txt`）。
- 边界：本机 curl 7.81 无 HTTP/3 客户端（无 nghttp3/QUIC），未发起真实 QUIC/UDP 握手；1.26.1 未在本沙箱以监听状态长期运行，仅完成配置解析与 TCP stream 中继验证。

### 4.6 离线 Go 单测

| 包 | 命令（隔离 netns 内，GOCACHE=`/var/tmp/veaudit/gocache`） | 结果 | 证据 |
|---|---|---|---|
| `internal/acme` | `go test -mod=vendor -count=1 ./internal/acme/...` | ok 1.690s | `07-acme-go-test.txt` |
| `internal/service` | 同上 | ok 0.014s | `07-unit-go-test.txt` |
| `internal/nginx` | 同上 | ok 6.219s | `07-unit-go-test.txt` |
| `internal/deploy` | 隔离 netns 内跑 | ok 16.081s | `07-deploy-go-test-netns.txt` |
| `internal/release` | 同上 | ok 0.355s | `08-release-go-test.txt` |

- 宿主直跑 `internal/deploy` 的 8 个失败全部为 `port 8080 is already in use on 0.0.0.0`（`07-unit-go-test.txt`），属环境端口边界，已在 netns 内复跑通过。
- 覆盖范围说明：acme 单测覆盖账号密钥 PEM 解析、DNS challenge、ownership marker、legacy 账号迁移；**不覆盖**完整签发/续期流程。

### 4.7 systemd 离线 enable/disable 仿真

- 证据：`evidence/09-systemd-sim.txt`。
- 操作：`systemctl enable --root <沙箱根> xray.service` → 创建 `etc/systemd/system/multi-user.target.wants/xray.service → /etc/systemd/system/xray.service` 符号链接；`systemctl disable --root` → 移除该链接。
- 生成的 unit 文件要点（`sandboxes/sr-grpc/etc/systemd/system/xray.service`）：
  - `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE`、`NoNewPrivileges=true`；
  - `ExecStart=<沙箱绝对路径>/usr/local/bin/xray run -config <沙箱绝对路径>/config.json`；
  - `Restart=on-failure`、`RestartPreventExitStatus=23`、`LimitNPROC=10000`、`LimitNOFILE=1000000`、`WantedBy=multi-user.target`。
- 边界：PID1 为 `dumb-init`，systemctl 状态 offline；未验证真实 unit 启停、重启触发、cgroup 限制在真实 systemd 下的表现。
- 待观察点：本批 `--no-service` 安装渲染的 unit **未见** `Environment=XRAY_LOCATION_ASSET=`；代码路径 `ensureAssetEnv`（`internal/deploy/block.go`）以 drop-in `etc/systemd/system/xray.service.d/50-xray-geodata.conf` 注入 geodata 路径，该 drop-in 由服务态安装流程创建。本沙箱未覆盖服务态全流程，建议在真实 root/systemd 安装下复核 geodata 环境变量是否落到 unit/drop-in。

### 4.8 dist 制品包验签与摘要核对

- 脚本：`scripts/08-manifest-verify.sh`；证据：`08-preflight-manifest.txt`、`08-sha256sums.txt`。
- 信任锚来自产品 `internal/release/signature.go`（preflight 脚本从该文件提取 PEM，避免发布方漂移）。
- 包清单与结果：

| 制品包 | manifest 签名 | 摘要核对 | 备注 |
|---|---|---|---|
| `dist/rc-1c05b26a8/` | `ed25519:67I9…Dw==`，preflight **有效**（rc=0） | 4 个二进制 SHA256SUMS 全部 OK | 已签名 RC；`sourceCommit=1c05b26a831fc9781aadf2a791ef3b5522304c37` |
| `dist/rc-e4067146c/` | **无 signature**，preflight fail-closed（rc=1） | 4 个二进制 SHA256SUMS 全部 OK | 未签名产物；在线更新路径应拒绝；manifest 仅列 2 个主二进制，recover 二进制仅由 SHA256SUMS 覆盖 |
| `dist/signing-handoff-2f25ba3/` | 无 `manifest.json`（`manifest.unsigned.json` + `SIGNING.md`） | 2 个二进制 SHA256SUMS 全部 OK | 按设计的签名交接包，**不是**已签名发布物 |

- 取证备注：本批初版独立 Go 验签器在 canonicalization 与 base64 解码上存在实现偏差（曾报 FAILED / prefix missing）；最终以产品自带 preflight（openssl 解 64 字节签名 + 内嵌锚校验）为准。该偏差属验证脚本问题，**不构成产品签名缺陷**；原始异常输出保留在 `evidence/08-manifest-verify.txt` 供追溯。

### 4.9 uninstall：默认保留 与 --purge 沙箱实测

- 脚本：`scripts/10-uninstall-deps.sh`；沙箱：`sandboxes/sr-uninstall-keep/`、`sr-uninstall-purge/`。
- 流程：先在标记沙箱内用 `xray install` 生成完整产物，再在隔离 mountns 内执行 `xray uninstall`（默认）与 `xray uninstall --purge`，`--json` 出报告。
- 默认保留（`10-uninstall-keep.json`）：
  - `removed`：`etc/systemd/system/xray.service`、`usr/local/bin/xray`、`etc/idleleo/v1/metadata.json`；
  - `configPreserved=true`；`config.json` 保留、`var/log/xray` 保留。
- `--purge`（`10-uninstall-purge.json`）：
  - `removed`：上述 unit/binary/metadata 外加 `etc/idleleo/conf/xray/config.json`、`traffic_blocker.json`、`etc/idleleo/conf/nginx`、`var/log/xray`、`etc/idleleo/backup`；
  - `configPreserved=false`；配置与日志目录均已移除。
- 边界：两沙箱均为 `--no-service`、无真实 nginx 前端；`serviceStopped=false`、`serviceDisabled=false` 符合沙箱预期；真实系统停服/禁用、事务回滚与 Rill 阶段提交未在本沙箱闭环。

### 4.10 deps check / deps install 闸门

- 脚本：`scripts/10-uninstall-deps.sh`；证据：`10-deps-check.txt`、`10-deps-install-gates.txt`。
- `deps check`（只读）：列出缺失 `bc, dbus, qrencode`，rc=1（`0` 表示全部存在）。
- `deps install` 观察到的闸门（均未执行真实包管理器）：

| 场景 | 观察结果 | rc |
|---|---|---|
| 标记沙箱根 + `--yes`，非 root | `deps install manages packages on the real host; it cannot run against a sandbox root` | 2 |
| 未标记沙箱根 + `--yes` | 同上（沙箱根拒绝优先于 euid 检查） | 2 |
| 宿主根 + 非 root，`--yes` | `root is required to install packages` | 6 |
| 未知子命令 `deps frobnicate` | usage 提示 `idleleo deps check \| install [--yes] [--container]` | 2 |
| unshare root + 临时 `/var/log`，缺 `--yes` | `pass --yes to acknowledge package installation` | 2 |

- 边界：包名白名单正则 `safePackageName`、family 检测与 `apt-get -y install` 执行路径位于 root/确认闸门之后，本沙箱未触达；未改动宿主任何包。

### 4.11 qrencode 渲染与 systemd PID1 边界复现

- 脚本：`scripts/11-boundary-qr-systemd.sh`；证据：`11-qr-systemd-boundary.txt`。
- qrencode：`command -v qrencode` 缺失；vendor 无纯 Go QR 库；`xray share --path <conf> --host 127.0.0.1 --qr` 返回受控错误 `qrencode is not installed; --qr needs it …`，rc=1；去掉 `--qr` 后分享 URI 与 clash YAML 正常渲染（rc=0）。
- systemd：PID1=`dumb-init`，`systemd-detect-virt=container-other`；`systemd-nspawn` ABSENT、`systemd-container` 包未安装；`unshare -Ur --fork --pid --mount-proc /usr/lib/systemd/systemd --user` 失败于 `mount /proc: Operation not permitted`（rc=1）。真实 systemd PID1 无法在本沙箱获得，保留 4.7 的离线 `enable/disable --root` 仿真。

---

## 5. 环境边界明细（未跑通 / 仅离线仿真）

### 5.1 ACME 真实签发 / 续期 —— 未跑通

- 产品 ACME 走 lego v5 库内实现（`internal/acme/`），无外部 acme.sh / certbot 调用；CLI 必须显式 `--directory` 才联系 CA。
- 可达性：LE staging `https://acme-staging-v02.api.letsencrypt.org/directory` 与 production `https://acme-v02.api.letsencrypt.org/directory` 均 HTTP 200（`09-acme-qrencode-boundary.txt`）。
- 阻断点：沙箱无公网域名、无公网入站端口；HTTP-01 / TLS-ALPN challenge 无法真实求解；Pebble 无预编译二进制，未源码构建。
- 结论：证书签发、下载、安装、续期全流程在本沙箱**未验证**；Go 单测只覆盖密钥/标记/迁移等离线部分。

### 5.2 gRPC / XHTTP 中继 —— 已在沙箱内打通

- 见 4.3b：两路均完成 socks 出站真实回连并取回标记。剩余边界：两路均未叠加 Reality 外层（走各 inbound 自身 security=none）；未在真实跨网/VPS 条件下验证流控与多并发。

### 5.3 qrencode —— 真实渲染未完成

- 本机与可访问镜像均未取得 qrencode 二进制；产品 `share --qr` 复现为受控错误（`terminalQR`，`internal/cli/xray.go`），分享 URI / clash YAML 渲染正常；终端 QR 矩阵未实际输出。

### 5.4 nginx 版本与权限边界

- stock 1.18 拒绝 `http3` 指令；1.26.1 仅完成 v3 配置解析，无 h3 客户端做真实 QUIC 握手；非 root 不能写宿主 pid/日志；`nginx -t` 的 permission alert 为沙箱边界。

### 5.5 systemd —— 仅离线仿真

- PID1 非 systemd；nspawn 缺失、userns 内 user-mode systemd 起不来；未验证真实启停、`Restart=on-failure` 触发、`RestartPreventExitStatus=23`、资源限制与 geodata 环境变量注入。

### 5.6 宿主端口占用

- 8080/10080/10000 等被占用；deploy 测试须进隔离 netns；未改动测试端口或产品源码。

### 5.7 其他限制（沿用既有审计口径）

- 真实公网入站 ACME、外部 Nginx 仓库签名、物理 arm64 / VPS、多发行版、真实数据面：本沙箱均未覆盖。

---

## 6. 对最终发布裁决的影响

### 6.1 本批已支撑的判断

- 配置生成链路（Reality / WS / gRPC / XHTTP）在真实 xray 26.12.22 下可解析、可加载；Reality、WS、gRPC、XHTTP 均完成真实端到端中继。
- nginx http 静态站点与 stream 中继在 stock 1.18.0 与 1.26.1 下配置合法、可转发；1.26.1 的 v3 配置可解析。
- uninstall 保留/清除两条路径、deps 权限/确认闸门在沙箱内按预期工作；离线单测覆盖 acme / service / nginx / deploy / release；制品摘要完整，已签名 RC 的 ed25519 校验通过。

### 6.2 维持 NO-GO 的缺口（不在本沙箱内闭环）

1. 真实公网 ACME 签发 / 续期（HTTP-01 / TLS-ALPN）。
2. 真实 root + systemd 服务启停、故障重启、unit 环境变量与资源限制落地。
3. HTTP/3（QUIC）真实握手与回连验证。
4. arm64 / VPS / 多发行版 / 真实数据面与外部 Nginx 制品仓库签名。
5. `rc-e4067146c` 这类未签名包在在线更新路径上必须 fail-closed；补齐签名前不得作为可更新产物发布。

> 本报告为虚拟/仿真环境证据，不替代真实部署验收；stable 正式版发布仍以既有审计矩阵与真机验证为准。

---

## 7. 附录

### 7.1 脚本清单（`scripts/`，均可复现）

| 脚本 | 作用 |
|---|---|
| `00-probe-env.sh` | 环境探测：内核/命名空间/CAP/工具版本/端口占用 |
| `03-install-reality-ws.sh` | 隔离沙箱生成 Reality+WS 配置并 xray -test |
| `04-e2e-xray.sh` | WS + Reality 端到端中继（含 flat VLESS 配置、pbk 提取） |
| `05-install-transports.sh` | gRPC / XHTTP 安装 + xray -test |
| `05b-e2e-transports.sh` | gRPC / XHTTP 端到端中继（客户端 socks 回连测试站） |
| `06-nginx.sh` | nginx http 站点 + stream 动态模块中继（stock 1.18） |
| `06b-nginx-quic.sh` | stock 1.18 vs nginx 1.26.1：http3 解析对照 + 新版 stream 中继 |
| `08-manifest-verify.sh` | dist 包产品 preflight 验签 + SHA256SUMS 核对 |
| `09-boundary-probe.sh` | ACME / qrencode 可达性与边界记录 |
| `10-uninstall-deps.sh` | 沙箱 uninstall 保留/清除 + deps check/install 闸门 |
| `11-boundary-qr-systemd.sh` | qrencode 受控错误复现 + nspawn/user-mode systemd 边界 |

### 7.2 证据索引（`evidence/`）

| 文件 | 内容 |
|---|---|
| `00-env-probe.txt`、`00-unshare-urn.err`、`00-unshare-urm.err` | 环境探测与命名空间启动 stderr |
| `02-bin-hashes.txt` | 二进制 / 归档版本、来源、SHA256 |
| `03-install-reality-ws.json` | Reality+WS 安装报告（validatorExit / 配置哈希 / UUID） |
| `04-e2e-run.txt` | xray -test、服务端/客户端启动、两路 200 回连 |
| `05-install-grpc.json`、`05-install-xhttp.json`、`05-install-grpc.err`、`05-install-xhttp.err` | gRPC / XHTTP 安装报告与 stderr |
| `05-xray-test-grpc.txt`、`05-xray-test-xhttp.txt` | 两路独立 `xray -test` 输出 |
| `06-nginx-modules.txt`、`06-nginx-http-test.txt`、`06-nginx-stream-test.txt` | nginx 版本/模块清单与两路配置测试 |
| `07-acme-go-test.txt`、`07-unit-go-test.txt`、`07-deploy-go-test-netns.txt` | 离线 Go 单测（宿主与隔离 netns 对照） |
| `08-release-go-test.txt` | release 包单测 |
| `08-manifest-verify.txt` | 初版独立验签器异常输出（脚本实现偏差，保留追溯） |
| `08-preflight-manifest.txt` | 产品 preflight 验签结果（权威） |
| `08-sha256sums.txt` | 三组制品包摘要核对 |
| `09-systemd-sim.txt` | systemd 离线 enable/disable 仿真 |
| `09-acme-qrencode-boundary.txt` | ACME CA 可达性、Pebble/qrencode 边界 |
| `05b-e2e-transports.txt` | gRPC / XHTTP 两路 200 回连与客户端日志 |
| `06b-nginx-quic-modules.txt`、`06b-bin-hashes.txt` | 1.26.1 版本/编译参数、二进制与 deb SHA256 |
| `06b-http3-stock-reject.txt`、`06b-http3-new-parse.txt` | 1.18 拒绝 http3 / 1.26.1 解析通过 |
| `06b-stream-new-test.txt` | 1.26.1 stream 静态中继测试 |
| `10-install-keep.json`、`10-install-purge.json`、`10-install-*.err` | uninstall 前的安装产物报告 |
| `10-uninstall-keep.json`、`10-uninstall-purge.json`、`10-uninstall-*.err` | 两种 uninstall 报告（removed / configPreserved） |
| `10-deps-check.txt`、`10-deps-install-gates.txt` | deps 只读清单与 install 闸门 rc/输出 |
| `11-qr-systemd-boundary.txt` | qrencode 受控错误、nspawn/系统 PID1 探测 |

### 7.3 沙箱与临时目录

- `sandboxes/sr-reality-ws/`、`sr-grpc/`、`sr-xhttp/`：idleleo 安装产物（配置、unit、identity、geodata 副本）。
- `sandboxes/run-e2e/`：WS/Reality 端到端服务端/客户端日志与取回 body。
- `sandboxes/run-e2e-t/`：gRPC/XHTTP 端到端服务端/客户端日志与取回 body。
- `sandboxes/nginx-static/`：stock 1.18 nginx http/stream 配置、日志、取回 body。
- `sandboxes/nginx-quic/`：1.26.1 自签证书、http3/stream 配置、日志与取回 body。
- `sandboxes/sr-uninstall-keep/`、`sr-uninstall-purge/`：uninstall 两种路径前后的沙箱状态。
- 临时 scratch：`/var/tmp/veaudit/`（`gocache/`、`verify/`、`nginx126/`、`apk/`、`xray-bin/`、`sd-root/`、归档 zip）；不在仓库内，跨调用保留。

### 7.4 复现命令速查

```bash
# 环境探测
bash docs/release/pre-release-audit-20261222/work/VIRTUAL/scripts/00-probe-env.sh

# Reality+WS 安装 + 端到端（隔离 netns/mountns 内）
bash docs/release/pre-release-audit-20261222/work/VIRTUAL/scripts/03-install-reality-ws.sh
bash docs/release/pre-release-audit-20261222/work/VIRTUAL/scripts/04-e2e-xray.sh

# gRPC / XHTTP 配置校验
bash docs/release/pre-release-audit-20261222/work/VIRTUAL/scripts/05-install-transports.sh

# gRPC / XHTTP 端到端中继
bash docs/release/pre-release-audit-20261222/work/VIRTUAL/scripts/05b-e2e-transports.sh

# nginx http + stream（stock 1.18）
bash docs/release/pre-release-audit-20261222/work/VIRTUAL/scripts/06-nginx.sh

# nginx 1.18 vs 1.26.1（http3 对照 + 新版 stream）
bash docs/release/pre-release-audit-20261222/work/VIRTUAL/scripts/06b-nginx-quic.sh

# 制品包验签 + 摘要
bash docs/release/pre-release-audit-20261222/work/VIRTUAL/scripts/08-manifest-verify.sh

# ACME / qrencode 边界记录
bash docs/release/pre-release-audit-20261222/work/VIRTUAL/scripts/09-boundary-probe.sh

# uninstall 保留/清除 + deps 闸门
bash docs/release/pre-release-audit-20261222/work/VIRTUAL/scripts/10-uninstall-deps.sh

# qrencode / nspawn / systemd PID1 边界
bash docs/release/pre-release-audit-20261222/work/VIRTUAL/scripts/11-boundary-qr-systemd.sh
```


---

## 第三轮最终候选复跑注记（6b0a2e977b880a5ed75d5d0bab37ca2d9b2d2d62）

- 已用最终候选二进制 `50326796a67adc13454106a7aec67485c818da49524c1373a3e778512f11386d` 复跑 `05b-e2e-transports.sh`（gRPC/XHTTP 均 HTTP 200）、`10-uninstall-deps.sh`（默认/purge 与 deps 闸门通过）、`06b-nginx-quic.sh`（新版 nginx 配置解析/stream 中继通过；旧版 1.18 拒绝 http3）。
- 早期场景报告中的 idleleo 二进制哈希对应上一提交 46e44cb，最终提交只新增 G-04 状态权限区分与 deploy Nginx 能力接线；关键虚拟场景已用最终二进制复跑，见 `evidence/05b-e2e-transports.txt`、`evidence/10-*.txt`、`evidence/06b-*.txt`、`evidence/round3-final-binary-sha.txt`。
