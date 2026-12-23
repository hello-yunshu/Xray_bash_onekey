# D-02 / D-03：Nginx 能力探测接入部署生成路径 — 修复记录

- 仓库：`Xray_bash_onekey`
- 分支：`audit/final-deep-audit-20261223`
- 候选 HEAD：`46e44cb4934bcd271992d560bc462214a725c35c`（46e44cb4934b）
- 日期：2026-12-23
- 范围：`internal/xraycfg/nginxcap.go`、`internal/xraycfg/xraycfg.go`、`internal/deploy/nginxcap.go`（新增）、`internal/deploy/deploy.go`、`internal/deploy/relay.go`，以及对应 `internal/deploy`、`internal/xraycfg` 回归测试。
- 约束：**未提交、未推远端、未打 tag、未发 Release、未改 main**；未触碰 `internal/store`、`internal/app`、`internal/cli` 及其他文件；未改 i18n catalog。所有测试均在隔离 netns 内真实执行，日志见 `evidence/`。

---

## 一、问题与状态

### D-02（P2）TLS 站点输出 stock 1.18 不支持的 QUIC 监听与 `http2 on;` —— 已修复（GO）

- **现象**：`internal/xraycfg` 生成的 TLS 站点固定输出 `listen <port> ssl reuseport;` + `http2 on;` + 两条 `listen <port> quic reuseport;`。本机 stock nginx 1.18.0 报 `invalid parameter "quic"`；去掉 quic 行后，`http2 on;` 报 `unknown directive "http2"`（该指令自 1.25.1，1.18 仅支持 `listen ... http2`）。
- **修复行为**：渲染前探测前端 Nginx 能力，按能力画像生成监听/HTTP2 指令：
  - **旧版 / 探测失败（保守画像，全 false）**：`listen <port> ssl http2 reuseport;`（IPv4 + IPv6），**不**输出独立 `http2 on;`，**不**输出任何 QUIC 行。
  - **新版（`HTTP2Directive=true`）**：`listen <port> ssl reuseport;`（IPv4 + IPv6）+ `http2 on;`；仅当 `HTTP3=true` 才追加两条 QUIC 监听。
  - **新版但无 HTTP/3**：保留 `http2 on;`，不输出 QUIC 行。

### D-03（P2）Reality-Nginx / Balance / Relay 输出 stock 1.18 未加载的 `stream{}` 块 —— 已修复（GO）

- **现象**：Reality+Nginx、Balance 主节点、Relay 配置输出顶层 `stream { ... }`；本机 `nginx -V` 无 `--with-stream`，`nginx -t` 报 `unknown directive "stream"`。
- **修复行为**：
  - 部署安装路径在渲染前探测能力；**仅当探针确认 stream 模块缺失（`Probed=true && StreamModule=false`）时明确报错并中止**，不写出会被 `nginx -t` 拒绝的 `stream{}` 片段。
  - 探测结论不可判定（`Probed=false`）时不在安装期硬拒，交由安装后既有的 `nginx -t` 校验兜底（避免把“探针没读出版本”误判成“确认无模块”，误伤既有可用前端）。
  - Relay 路径在写片段前做同一道确认；确认缺模块时拒绝，且不落地 `relay-stream.conf`。
  - Reality+Nginx / Balance 主节点在确认具备 stream 模块后才输出 `stream{}` 块。

---

## 二、根因

`internal/xraycfg/nginxcap.go` 已有 `DetectNginxCapabilities(ctx)`（seam `nginxProbeRunner`，解析 `nginx -v/-V`，识别 `HTTP2Directive`/`HTTP3`/`StreamModule`）与 `RenderFrontListen`，但 **`internal/deploy` 渲染 Nginx 站点与 `stream{}` 块时从未消费这份画像**：站点模板按现代前端写死 `http2 on;` 与 QUIC 监听，stream 块无条件生成。stock 1.18 上这些指令/模块不存在，配置在 `nginx -t` 阶段即被拒。

---

## 三、改动文件（源码）

### 1. `internal/xraycfg/nginxcap.go`

- `NginxCapabilities` 新增 `Probed bool`：表示探针是否读到可识别的版本/构建参数。`Probed=false` 即结论不可判定，不代表确认旧版。
- 新增 `DetectNginxCapabilitiesAt(ctx, bin string)`：支持探测指定二进制；`bin` 为空时回退 PATH。原 `DetectNginxCapabilities(ctx)` 改为委托该函数，签名与既有调用方保持兼容。
- 探针读不到版本文本（`major==0` 且输出为空）时 `Probed=false`，且不声明任何能力；读到真实版本后按 `-v/-V` 解析 `HTTP2Directive`（≥1.25.1）、`HTTP3`（`--with-http_v3_module` 或 `quic`）、`StreamModule`（`--with-stream`）。

### 2. `internal/xraycfg/xraycfg.go`

- `Spec` 新增 `FrontNginx NginxCapabilities`：随生成入参传入能力画像；零值即保守旧版画像。
- `Generate` 把 `spec.FrontNginx` 传给站点渲染；`buildNginx` 签名改为 `buildNginx(spec, cap, defs, serverName)`。
- 站点监听行按画像分三支渲染（见 D-02 行为表）：旧版 `ssl http2`、现代 `http2 on;`、现代无 HTTP/3 去掉 QUIC。
- 说明：Reality+Nginx / Balance 主节点的 `stream{}` 块是否落地，由 deploy 安装入口的确认闸门决定（见下）；共享渲染器 `Generate`/`EditRuntime` 不内置硬拒，以免误伤对既有前端的编辑/重渲染路径。

### 3. `internal/deploy/nginxcap.go`（新增）

- 包级 seam `nginxCapDetector = func(ctx, bin) xraycfg.NginxCapabilities`，生产委托 `xraycfg.DetectNginxCapabilitiesAt`；测试可替换为固定画像，无需 PATH 上有真实 nginx。
- `detectFrontNginx(ctx, bin)`：对指定二进制（外部 `--nginx-bin`）或 PATH 做一次能力探测。
- `needsStreamFront(mode, role)`：判定该模式是否携带顶层 `stream{}` 前端（`reality-nginx`，或 `reality-balance` 主节点）。

### 4. `internal/deploy/deploy.go`

- `Install` 在渲染前调用 `detectFrontNginx(ctx, spec.NginxBin)`，把画像作为 `FrontNginx` 传入 `xraycfg.Generate`。
- 新增安装期闸门：`needsStreamFront(...) && frontCaps.Probed && !frontCaps.StreamModule` 时返回明确错误（`nginx stream module is not available on this build; <mode> requires the stream module`），不生成会被拒的前端配置。
- 不引入循环依赖：deploy 单向调用 xraycfg；能力探测 seam 留在 deploy 包内注入。

### 5. `internal/deploy/relay.go`

- `InstallRelay` 在写 relay 片段前探测能力；`frontCaps.Probed && !frontCaps.StreamModule` 时拒绝，错误为 `nginx stream module is not available on this build; a relay requires the stream module`，并保证不落地 `relay-stream.conf`。
- Relay 片段生成器 `xraycfg.RelayConf` 本身保持无状态、无条件渲染（编辑/CLI 重渲染既有前端时仍可用）；确认闸门在 deploy 安装路径。

---

## 四、测试命令与结果

测试在隔离用户/网络命名空间内执行（`unshare -Urn`，先 `ip link set lo up`），`GOCACHE=/var/tmp/veaudit/gocache`、`GOPROXY=off`、`-mod=vendor`。完整日志：

- `evidence/xraycfg-test.log`
- `evidence/deploy-test.log`
- `evidence/cli-test.log`
- `evidence/host-nginx-probe.txt`（本机 nginx 版本/模块探测）

### 4.1 命令

```bash
unshare -Urn bash -c 'ip link set lo up; GOCACHE=/var/tmp/veaudit/gocache GOPROXY=off \
  go test -mod=vendor ./internal/xraycfg/... -count=1 -v'

unshare -Urn bash -c 'ip link set lo up; GOCACHE=/var/tmp/veaudit/gocache GOPROXY=off \
  go test -mod=vendor ./internal/deploy/... -count=1 -v'

unshare -Urn bash -c 'ip link set lo up; GOCACHE=/var/tmp/veaudit/gocache GOPROXY=off \
  go test -mod=vendor ./internal/cli/... -count=1 -v'
```

### 4.2 结果

| 包 | 结果 | 说明 |
| --- | --- | --- |
| `internal/xraycfg` | **PASS**（`ok ... 0.105s`） | 含新增 `TestDetectNginxCapabilitiesInconclusiveProbeIsUnknown`；旧版/新版/无 HTTP3 渲染断言通过。 |
| `internal/deploy` | **PASS**（`ok ... 15.298s`） | 8 个新增 D-02/D-03 回归用例全部 PASS（见 4.3）。 |
| `internal/cli` | 1 个环境性失败（见 5.3） | 与本次改动无关；退出 netns 后该用例 PASS。 |

### 4.3 新增回归用例（`internal/deploy/nginxcap_d02_d03_test.go`）

| 用例 | 覆盖点 |
| --- | --- |
| `TestD02LegacyTLSFrontOmitsHttp2DirectiveAndQuic` | 旧版/零画像：站点不含 `http2 on;`、不含 `quic`，使用 `listen 443 ssl http2 reuseport;`；证书/代理指令仍在。 |
| `TestD02ModernTLSFrontRendersHttp2AndQuic` | 新版全能力：`listen 443 ssl reuseport;`、`[::]:443`、`http2 on;`、两条 `quic` 监听齐备。 |
| `TestD02ModernWithoutHTTP3OmitsQuic` | 新版无 HTTP/3：保留 `http2 on;`，不输出 QUIC 行。 |
| `TestD03StreamFrontRefusedWithoutStreamModule` | reality-nginx 与 balance 主节点：探针确认缺模块时安装被拒，错误含 `stream module`。 |
| `TestD03StreamFrontRendersWhenModuleAvailable` | 两种前端确认具备模块后输出 `stream {` 块。 |
| `TestD03RelayInstallRefusedWithoutStreamModule` | Relay 确认缺模块时拒绝，且不写 `relay-stream.conf`。 |
| `TestD02LegacySitePassesRealNginxT` | 用真实 `/usr/sbin/nginx`（本机 stock 1.18.0）对旧版渲染站点跑 `nginx -t`，**通过**（wrapper 把 pid/error_log/access_log/各 temp_path 重定向到临时目录；测试内生成临时 ECDSA 自签证书，非部署凭据）。 |

### 4.4 真实 nginx -t 旁证（手工，已记入 evidence）

- 本机：`/usr/sbin/nginx` = `nginx/1.18.0 (Ubuntu)`；`-V` 无 `--with-stream`、无 `--with-http_v3_module`/`quic`（`evidence/host-nginx-probe.txt`）。
- 手工对照：同一 wrapper 内放现代指令（`http2 on;` + `listen ... quic`），stock 1.18 直接 `invalid parameter "quic"` 拒绝；旧版 `listen ... ssl http2;` 站点 `nginx -t` 通过。印证保守画像确实规避了 1.18 拒收点。

---

## 五、未消费 / 边界 / 失败项

### 5.1 托管 nginx 制品二进制未单独探测

- 安装期探针只探测 `--nginx-bin`（外部前端）或 PATH 上的 `nginx`；**托管制品安装后自身的二进制路径尚未纳入探测**。托管制品的模块清单（是否随附 stream .so / HTTP3）本环境未取到，安装后 `nginx -t` 校验是兜底。后续可在 `resolveManagedNginx` 解析出制品二进制后，用同一 `DetectNginxCapabilitiesAt` 补一次画像。
- 当前对托管安装采用保守默认：探测不可判定时不强拒，交由 `nginx -t` 把关。

### 5.2 编辑 / CLI 重渲染路径未复跑 stream 闸门

- `EditRuntime` 与 CLI 对既有前端的编辑/重渲染不重新确认 stream 模块（该前端在首次安装时已通过 `nginx -t` 校验）。`xraycfg.RelayConf` 片段生成器保持无条件渲染；确认闸门只在 deploy 安装（`Install` / `InstallRelay`）路径。
- 若后续出现“在缺 stream 模块的前端上做 reality 编辑”的场景，需要在编辑入口补同一道确认。

### 5.3 已知环境性测试失败（非本次引入）

- `internal/cli`：`TestInstallRiskWarningsCleanSpecStaysEmpty` 在隔离 netns 内失败——netns 只有环回地址，`--allow-non-loopback` 探测不到非环回 IPv4，产生一条本地 IP 告警；**退出 netns 在宿主网络下该用例 PASS**。属环境端口/地址隔离，不计入产品缺陷。
- 全量 `go build ./...` 另有一处**既有**失败：`work/L_SEC_RELEASE/nginx-manifest-verify/signature.head.go` 与 `signature.go` 重复声明（审计脚手架生成物），与本次改动无关；`./internal/...`、`./cmd/...` 编译干净。

### 5.4 未覆盖项

- 无真实 xray 引擎：候选配置的引擎级 schema、VLESS/WS/gRPC/XHTTP/Reality/TLS 实际通信与代理转发未验证；本次“通过”仅限渲染断言、结构与 `nginx -t` 层面。
- 未在真实托管 nginx 制品、arm64/VPS、多发行版上复核 stream/HTTP3 兼容性；stock 1.18 的行为已用本机真实 binary 验证。
- 未新增 i18n 文案；复用既有英文错误表述。

---

## 六、GO / NO-GO 差距小结

- **D-02**：渲染已按能力画像分流；旧版/失败回退 legacy，新版保留 `http2 on;` 与按需 QUIC。回归 + 真实 `nginx -t` 通过。**GO。**
- **D-03**：安装期对“确认缺 stream 模块”的前端明确拒绝并落地安全；Reality/Balance/Relay 仅在具备模块时输出 `stream{}` 块。回归通过。**GO。**
- **遗留差距**：托管制品二进制画像探测、编辑入口 stream 确认、真实引擎/多目标兼容性复核，见第五节；均不阻塞本次 D-02/D-03 收口。
