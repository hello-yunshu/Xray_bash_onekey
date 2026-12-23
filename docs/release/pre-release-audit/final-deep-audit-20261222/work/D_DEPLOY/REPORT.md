# D_DEPLOY 审计报告 — 安装部署与协议链路（Agent D）

- 审计角色：独立审计，仅覆盖安装/部署/协议/分享表示/异常回滚链路；不修改产品代码与其他目录。
- 仓库 HEAD：`50a277cbb4a10ba5f1359d65e9439b02073cfa6a`
- 候选二进制：`/tmp/idleleo-audit-d`（sha256 `3cce1780c9a567ec0b246cfe1ce12a891747f55ce6a7176b7e4b5088552615d7`）
- 构建约束：`GOFLAGS=-mod=vendor GOPROXY=off GOMAXPROCS=1 CGO_ENABLED=0 go build -trimpath -buildvcs=false`
- 审计时间：2026-12-23（Asia/Shanghai）
- 配套数据：`findings.json`（结构化缺陷）、`evidence/`（原始输出与生成产物）

## 1. 结论摘要

- 24 个 mode×transport 组合**全部生成成功**（exit 0），JSON 可解析；入站协议均为 VLESS，网络/安全/监听/端口、UUID 一致性、Reality 字段、路由 inboundTag 与入站匹配，以及逐入站分享 URI / Clash 表示在结构校验中**全部通过**。
- 在本机 **stock nginx 1.18.0** 上做 `nginx -t` 包装校验：12 个带前端的组合被拒——TLS 站点命中不支持的 `quic` 监听参数与 `http2 on;` 指令；Reality-Nginx / Balance / Relay 命中未加载的 `stream{}` 块。**注意**：产品捆绑定制 nginx 可能内置这些能力；本环境仅 stock 1.18，捆绑 nginx 的实际模块清单未取到，相关影响需在目标 nginx 上复核（见 D-02、D-03）。
- 缺陷统计：**P0 = 0，P1 = 0，P2 = 3，P3 = 4**。无阻断级问题；主要是输入校验缺口与 nginx 版本兼容性边界。
- **未以“进程/监听存在”冒充通信成功**：本环境无真实 xray 二进制，引擎级解析与实际通信、转发、UDP 行为均标记为未验证（见第 6 节）。

## 2. 审计环境与方法

| 项 | 值 / 说明 |
|---|---|
| 系统 | Linux/amd64，uid 1234（非 root） |
| Go | go1.27.4 linux/amd64；vendor 离线、GOPROXY=off、GOMAXPROCS=1 |
| nginx | Ubuntu stock nginx/1.18.0；`-V` 无 stream/quic/http3 配置项 |
| 沙箱 | 一次性 `--root` 目录，写入前需 `.idleleo-phase01-sandbox` 标记；未触碰宿主 `/etc`、systemd 与服务 |
| 校验手段 | ① 二进制 CLI 生成/分享/安装/卸载/拒绝路径；② JSON 与结构字段比对；③ URI/Clash 解析；④ `nginx -t` 包装（复刻 deploy.verifyNginx 的目录与 include 结构）；⑤ 静态源码审查；⑥ 相关包 Go 测试 |
| 未做 | 真实公网 ACME 签发、真实 xray 引擎通信、捆绑 nginx 制品在线安装（离线沙箱不可达） |

证据复现脚本：`evidence/run_matrix.py`（组合矩阵 + nginx -t）、`evidence/run_negative.py`（非法输入矩阵）。

## 3. 组合矩阵核对表

列含义：**生成**=CLI exit 0；**JSON/结构**=入站协议/网络/安全/监听/端口/UUID/Reality/路由校验；**分享/Clash**=逐入站 VLESS URI 解析与 Clash 表示；**实际通信**=真实 xray 引擎通信（本环境未验证）；**nginx -t**=stock 1.18 包装校验。

| 组合 | 模式 | 传输 | 生成 | JSON/结构 | 分享/Clash | 实际通信 | nginx -t（1.18） | 证据 |
|---|---|---|---|---|---|---|---|---|
| R-raw | reality | raw | ✓ | ✓ | ✓ | 未验证（无真实 xray） | — 无 nginx 产物 | evidence/matrix/R-raw/ |
| R-ws | reality | ws | ✓ | ✓ | ✓ | 未验证（无真实 xray） | — 无 nginx 产物 | evidence/matrix/R-ws/ |
| R-grpc | reality | grpc | ✓ | ✓ | ✓ | 未验证（无真实 xray） | — 无 nginx 产物 | evidence/matrix/R-grpc/ |
| R-xhttp | reality | xhttp | ✓ | ✓ | ✓ | 未验证（无真实 xray） | — 无 nginx 产物 | evidence/matrix/R-xhttp/ |
| R-ws-xhttp | reality | ws+xhttp | ✓ | ✓ | ✓ | 未验证（无真实 xray） | — 无 nginx 产物 | evidence/matrix/R-ws-xhttp/ |
| R-ws-grpc-xhttp | reality | ws+grpc+xhttp | ✓ | ✓ | ✓ | 未验证（无真实 xray） | — 无 nginx 产物 | evidence/matrix/R-ws-grpc-xhttp/ |
| RN-raw | reality-nginx | raw | ✓ | ✓ | ✓ | 未验证（无真实 xray） | ✗ 1.18 未加载 stream 模块（unknown directive "stream"） | evidence/matrix/RN-raw/ |
| RN-ws | reality-nginx | ws | ✓ | ✓ | ✓ | 未验证（无真实 xray） | ✗ 1.18 未加载 stream 模块（unknown directive "stream"） | evidence/matrix/RN-ws/ |
| RN-grpc | reality-nginx | grpc | ✓ | ✓ | ✓ | 未验证（无真实 xray） | ✗ 1.18 未加载 stream 模块（unknown directive "stream"） | evidence/matrix/RN-grpc/ |
| RN-xhttp | reality-nginx | xhttp | ✓ | ✓ | ✓ | 未验证（无真实 xray） | ✗ 1.18 未加载 stream 模块（unknown directive "stream"） | evidence/matrix/RN-xhttp/ |
| RN-ws-xhttp | reality-nginx | ws+xhttp | ✓ | ✓ | ✓ | 未验证（无真实 xray） | ✗ 1.18 未加载 stream 模块（unknown directive "stream"） | evidence/matrix/RN-ws-xhttp/ |
| RN-ws-grpc-xhttp | reality-nginx | ws+grpc+xhttp | ✓ | ✓ | ✓ | 未验证（无真实 xray） | ✗ 1.18 未加载 stream 模块（unknown directive "stream"） | evidence/matrix/RN-ws-grpc-xhttp/ |
| RB-primary | reality-balance | raw | ✓ | ✓ | ✓ | 未验证（无真实 xray） | ✗ 1.18 未加载 stream 模块（unknown directive "stream"） | evidence/matrix/RB-primary/ |
| RB-secondary | reality-balance | raw | ✓ | ✓ | ✓ | 未验证（无真实 xray） | — 无 nginx 产物 | evidence/matrix/RB-secondary/ |
| T-ws | tls | ws | ✓ | ✓ | ✓ | 未验证（无真实 xray） | ✗ 1.18 不支持 quic 监听参数（另见 http2 on 指令） | evidence/matrix/T-ws/ |
| T-grpc | tls | grpc | ✓ | ✓ | ✓ | 未验证（无真实 xray） | ✗ 1.18 不支持 quic 监听参数（另见 http2 on 指令） | evidence/matrix/T-grpc/ |
| T-xhttp | tls | xhttp | ✓ | ✓ | ✓ | 未验证（无真实 xray） | ✗ 1.18 不支持 quic 监听参数（另见 http2 on 指令） | evidence/matrix/T-xhttp/ |
| T-ws-xhttp | tls | ws+xhttp | ✓ | ✓ | ✓ | 未验证（无真实 xray） | ✗ 1.18 不支持 quic 监听参数（另见 http2 on 指令） | evidence/matrix/T-ws-xhttp/ |
| T-ws-grpc-xhttp | tls | ws+grpc+xhttp | ✓ | ✓ | ✓ | 未验证（无真实 xray） | ✗ 1.18 不支持 quic 监听参数（另见 http2 on 指令） | evidence/matrix/T-ws-grpc-xhttp/ |
| N-ws | none | ws | ✓ | ✓ | ✓ | 未验证（无真实 xray） | — 无 nginx 产物 | evidence/matrix/N-ws/ |
| N-grpc | none | grpc | ✓ | ✓ | ✓ | 未验证（无真实 xray） | — 无 nginx 产物 | evidence/matrix/N-grpc/ |
| N-xhttp | none | xhttp | ✓ | ✓ | ✓ | 未验证（无真实 xray） | — 无 nginx 产物 | evidence/matrix/N-xhttp/ |
| N-ws-xhttp | none | ws+xhttp | ✓ | ✓ | ✓ | 未验证（无真实 xray） | — 无 nginx 产物 | evidence/matrix/N-ws-xhttp/ |
| N-ws-grpc-xhttp | none | ws+grpc+xhttp | ✓ | ✓ | ✓ | 未验证（无真实 xray） | — 无 nginx 产物 | evidence/matrix/N-ws-grpc-xhttp/ |

说明：
- `R-*` 为纯 Reality（无 nginx 前端）；`RN-*` 为 Reality-Nginx 前端；`RB-*` 为 Reality-Balance 主/备；`T-*` 为 TLS 前端（环回后端）；`N-*` 为 None（环回后端）。
- `RB-secondary` 只生成后端配置，无独立 nginx 站点；`N-*` 不生成 nginx 产物。
- 多传输组合（`ws+xhttp`、`ws+grpc+xhttp`）的额外入站链接通过 `xray share --inbound <i>` 渲染；主分享链接对应首个入站。

## 4. 非法输入 / 异常路径矩阵

| 用例 | 结果 | 退出码 | 诊断（摘） |
|---|---|---|---|
| N01_bad_mode | 拒绝 ✓ | exit 2 | unsupported mode "bogus" |
| N02_bad_transport | 拒绝 ✓ | exit 2 | unsupported transport "zzz" for mode reality |
| N03_tls_raw | 拒绝 ✓ | exit 2 | unsupported transport "raw" for mode tls |
| N04_port_high | 拒绝 ✓ | exit 2 | 端口必须在 1 到 65535 之间 |
| N05_port_nonnum | 拒绝 ✓ | exit 2 | --port 必须是整数 |
| N06_tls_no_domain | 拒绝 ✓ | exit 2 | tls mode requires --domain |
| N07_reality_no_sni | 拒绝 ✓ | exit 2 | reality mode requires --server-name or --domain |
| N08_none_public_no_ack | 拒绝 ✓ | exit 2 | non-loopback listen "0.0.0.0" requires explicit confirmation |
| N09_reality_reserved_port | 拒绝 ✓ | exit 2 | port 9443 is reserved for Reality internals (9403, 9404, 9443, 9444) |
| N10_bad_uuid | 拒绝 ✓ | exit 2 | uuid is not a valid RFC4122 value |
| N11_balance_secondary_grpc | 拒绝 ✓ | exit 2 | reality-balance does not support transport "grpc" |
| N12_dup_extra | 拒绝 ✓ | exit 2 | unsupported transport "ws+ws" for mode reality |
| N13_redirect_eq_port | 接受（见 D-06） | exit 0 | redirect-port 与服务端口 10001 重复，未告警 |
| N14_reality_bad_target_port | 接受（见 D-01） | exit 0 | target=example.com:abc 被写入 realitySettings.target |
| N15_xhttp_no_host | 接受（见 D-05） | exit 0 | xhttp 缺 host，分享链接 host=127.0.0.1 |
| N16_port_zero | 接受（见 D-04） | exit 0 | --port 0 静默回退默认 10086 |
| N17_bad_short_id | 拒绝 ✓ | exit 2 | shortId must be 1-16 hex characters with even length (or empty) |

已确认的拒绝路径（exit 2，诊断明确）：非法 mode/transport、TLS 配 raw、端口越界/非数字、TLS 缺域名、Reality 缺 SNI、非环回监听未确认、Reality 保留端口、非法 UUID、Balance 不支持传输、重复额外传输、非法 short-id。

接受但需关注的输入（对应缺陷 D-01/D-04/D-05/D-06）：非数字 Reality 目标端口、显式端口 0、xhttp 缺 host、none 模式 redirect-port 与服务端口重复。

## 5. 缺陷清单

| 编号 | 级别 | 标题 | 位置 | 证据 |
|---|---|---|---|---|
| D-01 | P2 | Reality 伪装目标 host:port 的端口未做数值/范围校验，非法端口被写入运行配置 | `internal/xraycfg/xraycfg.go:517-530` | evidence/negative/N14_reality_bad_target_port.txt |
| D-02 | P2 | 生成的 TLS 站点配置包含 stock nginx 1.18 不支持的 QUIC 监听参数与 `http2 on;` 指令 | `internal/xraycfg/xraycfg.go:1206-1211` | evidence/nginx/T-ws-nginx-t.txt, evidence/nginx/T-grpc-nginx-t.txt, evidence/nginx/T-xhttp-nginx-t.txt, evidence/nginx/boundary-1.18.txt |
| D-03 | P2 | reality-nginx / reality-balance / relay 输出 `stream{}` 块；host stock 1.18 未加载 stream 模块，nginx -t 拒绝 | `internal/xraycfg/xraycfg.go:1390-1459; internal/deploy/relay.go:56-66` | evidence/nginx/RN-raw-nginx-t.txt, evidence/nginx/RN-ws-grpc-xhttp-nginx-t.txt, evidence/nginx/RB-primary-nginx-t.txt, evidence/nginx/boundary-1.18.txt |
| D-04 | P3 | `--port 0` 被静默当作默认端口（10086），未作为非法输入拒绝 | `internal/cli/xray.go:1220-1227; internal/xraycfg/xraycfg.go:687-690` | evidence/negative/N16_port_zero.txt |
| D-05 | P3 | none/xhttp 入站未提供 host 时，分享链接 host 回退为监听地址（127.0.0.1），xhttpSettings 无显式 Host | `internal/xraycfg/share.go:228-236` | evidence/negative/N15_xhttp_no_host.txt |
| D-06 | P3 | none 模式下 redirect-port 与服务端口相同未做冲突检查（冲突校验仅覆盖 TLS 前端） | `internal/xraycfg/xraycfg.go:326` | evidence/negative/N13_redirect_eq_port.txt |
| D-07 | P3 | 纯 Reality 多传输 extras（ws/grpc/xhttp）监听 0.0.0.0 且 security=none，明文链路暴露在 Reality/TLS 前端之外（需与 Bash 核对确认是否预期伪装） | `internal/xraycfg/xraycfg.go:339-345` | evidence/matrix/R-ws-grpc-xhttp/config.json, evidence/matrix/RN-ws-grpc-xhttp/config.json |

### 5.1 D-01（P2）Reality 目标端口未做数值/范围校验
- **现象**：`--target example.com:abc` 被接受并写入 `realitySettings.target`；`net.SplitHostPort` 只拆串，`RelayIsValidHost` 只查主机名，端口 `abc` 未校验。
- **影响**：坏配置直接交给 xray，运行期才在连接/启动时报错；部署可被一个笔误打断。
- **建议修复**：拆分后对端口 `strconv.Atoi` 并校验 1..65535，非法即拒绝并给出明确错误（`internal/xraycfg/xraycfg.go:517-530`）。

### 5.2 D-02（P2）TLS 站点配置使用 1.18 不支持的 QUIC / `http2 on;`
- **现象**：生成站点含 `listen <port> quic reuseport;`（×2）与 `http2 on;`。stock 1.18 报 `invalid parameter "quic"`；隔离测试移除 quic 行后，`http2 on;` 报 `unknown directive "http2"`（该指令自 1.25.1，1.18 仅支持 `listen ... http2`）。
- **边界**：捆绑定制 nginx（日期版本号制品）可能内置 HTTP/3 与新指令；本环境未取到该制品清单。若部署落到存量 1.18 前端，`nginx -t` 失败、前端无法启动。
- **建议修复**：安装阶段探测 nginx 版本与模块能力，按能力生成兼容监听/HTTP2 指令；`verifyNginx` 失败信息点出具体不兼容指令；文档明确必须使用捆绑定制 nginx。

### 5.3 D-03（P2）`stream{}` 块在 stock 1.18 未加载 stream 模块
- **现象**：Reality-Nginx / Balance / Relay 配置输出 `stream { ... }`；本机 nginx -V 无 `--with-stream`，`streamModule` 探测不命中，`nginx -t` 报 `unknown directive "stream"`。
- **边界**：同 D-02，捆绑 nginx 是否随附 stream .so 未在本环境验证。
- **建议修复**：制品清单固化 stream 模块；前端校验先 `load_module` 再 `-t`；缺模块时给出可操作提示。

### 5.4 D-04（P3）显式 `--port 0` 静默回退默认端口
- **现象**：`--port 0` 不报错，最终端口回退默认 10086；`PortAvailable` 对 `port<=0` 直接视为空闲。
- **建议修复**：区分“未设置”与“显式 0”，显式 0 按非法端口拒绝。

### 5.5 D-05（P3）none/xhttp 缺 host 时链接回退环回地址
- **现象**：未提供 host 的 xhttp 入站，分享链接 `host=127.0.0.1`，`xhttpSettings` 无显式 Host。
- **建议修复**：公开 xhttp 入口要求显式 host，或在回退环回时输出 warning，避免把环回地址写进对外链接。

### 5.6 D-06（P3）none 模式 redirect-port 与服务端口重复未校验
- **现象**：仅 TLS 前端在 `xraycfg.go:326` 做 redirect/服务端口冲突拒绝；none 模式无对应检查。
- **建议修复**：补充 redirect-port 与各入站端口的重复检查，明确 none 模式该端口语义。

### 5.7 D-07（P3）纯 Reality 多传输 extras 明文公开监听（待与 Bash 核对）
- **现象**：Reality 模式下 ws/grpc/xhttp 额外入站监听 `0.0.0.0` 且 `security=none`，明文链路在 Reality/TLS 前端之外。
- **建议修复**：与 Bash 配置逐项比对 extras 监听地址与 security；若 Bash 同样公开则记录为既定行为，否则收紧为环回后端。

## 6. 正向验证结果（已在沙箱实际执行）

1. **生成矩阵**：24/24 组合 exit 0；候选 JSON 可解析；入站 `protocol=vless`；网络 ∈ raw/ws/grpc/xhttp；安全 ∈ reality/none；端口 1..65535、监听地址合法；客户端 UUID 与节点身份一致；Reality 目标/SNI/公钥/shortIds 齐备；路由 `inboundTag` 与入站标签一致。
2. **分享表示**：逐入站 VLESS URI 可解析；Reality 带 `pbk/sni/sid`，WS 带 `path/host`，gRPC 带 `serviceName`，xhttp 带 `path/host`；Clash 代理为 `type: vless`，网络/Reality 选项对应；xhttp 主入站按设计 Clash 留空并给警告。
3. **安装（一次性沙箱，桩二进制）**：目录布局、文件权限（配置/身份 600、二进制 755、unit 644）、systemd unit（`NoNewPrivileges`、`CapabilityBoundingSet`/`AmbientCapabilities`=CAP_NET_ADMIN CAP_NET_BIND_SERVICE、`Restart=on-failure`、`RestartPreventExitStatus=23`、`LimitNPROC=10000`、`LimitNOFILE=1000000`）、metadata/identity/info 一致；`validatorExit` 被记录。unit 原文见 `evidence/install/xray.service.txt`，权限与账户说明见 `evidence/install/unit-permissions.txt`。
   - 桩仅模拟 `version` 与 `-test` 接口并做 JSON 结构检查；**不代表真实 xray 引擎校验通过**。
4. **重装幂等**：二次 `--keep-config` 安装保留原 UUID 与配置字节（两次 `configSha256` 一致，UUID 一致；见 `evidence/install/reinst-1.json`、`reinst-2.json`，`preservedConfig=true`）。identity 侧车由 `LoadIdentity` 在已有目录上复用（`deploy.go:474-485, 716-735`）；本次报告 `idc` 字段为本次安装派生值，未对侧车文件做逐字节比对，故“身份保留”仅按代码路径确认，未做字节级证据。
5. **卸载/清理**：默认卸载移除 unit/二进制/metadata，保留配置、info、identity；`--purge` 额外移除配置、nginx 目录、日志、备份目录。
6. **失败回滚**：桩 `-test` 拒绝候选时，安装事务回滚，未留下二进制/unit/配置；错误信息明确“已回滚到先前状态”，journal 标记回滚。
7. **ACME 静态校验**：EAB 成对/空白/base64url 解码；exec hook 绝对路径/常规文件/可执行/不可被组或他人写/属主；RFC2136 nameserver/TSIG 成对/base64/算法；传播超时与轮询间隔合法性。`internal/acme` 包测试通过（cached）。

## 7. 未验证边界与限制

- **无真实 xray**：候选配置的引擎级 schema 解析、VLESS/WS/gRPC/XHTTP/Reality/TLS 实际通信、代理转发、UDP 与 NAT 行为**未验证**；本报告所有“通过”仅限 JSON/结构/URI/静态与 nginx -t 层面。
- **ACME 真实签发**：HTTP-01 webroot 质询、DNS-01 exec/RFC2136 TSIG 传播、EAB 注册、自动续期与清理在离线沙箱未执行；CLI 对非 root root 拒绝。相关校验逻辑已静态审查，包测试通过。
- **Relay 安装**：依赖托管 nginx 制品（在线或 `IDLELEO_NGINX_CACHE`）；离线沙箱未完成制品下载/安装/verify，stream 片段生成器仅静态审查。
- **nginx 版本边界**：本机为 stock 1.18.0；捆绑定制 nginx 的模块清单与指令兼容性未取到，D-02/D-03 实际影响需在目标 nginx 复核。
- **环境性测试失败**：`internal/xraycfg`、`internal/deploy` 部分测试因本机 8080（caddy）/10080 端口被占用而绑定失败，属环境端口冲突，未计入产品缺陷；失败点均在 listen 绑定而非断言。

## 8. 证据目录索引

- `evidence/matrix/`：24 组合的 `config.json`、`generated.json`、`nginx.conf`、`frags/`；`matrix-summary.json` 为聚合结果。
- `evidence/nginx/`：各组合 `nginx -t` 原始输出；`boundary-1.18.txt` 为 stream/quic/http2 指令隔离验证。
- `evidence/negative/`：17 个非法/异常输入用例的 argv、退出码、stdout/stderr；`negative-summary.json`。
- `evidence/install/`：安装成功（`install-unit.json` + `xray.service.txt` + `unit-permissions.txt`）、重装、默认卸载、purge 卸载、拒绝回滚的报告原始输出。
- `evidence/acme/`：ACME 审查备注（静态结论见第 6 节第 7 项）。
- `evidence/run_matrix.py`、`evidence/run_negative.py`：可复现脚本。
- `evidence/env.md`：审计环境（HEAD、Go/nginx 版本、二进制 sha256、构建参数、nginx 模块探测）。
