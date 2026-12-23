# 12 — 本轮修复与回归

> 说明：所有产品修复已提交到审计分支 `audit/final-deep-audit-20261223`，候选提交 **`3d047cffe6cf`**；未打 tag、未推送、未改 main。独立 C 矩阵是修复前 HEAD 的基线快照；因此其统计仍保留原 open/P1 数量，修复明细以本文件与新增回归为准。

## 已修复（附验证）

| 编号 | 问题 | 修改 | 验证 |
|---|---|---|---|
| D-01 | Reality target 端口非法被接受 | `internal/xraycfg/xraycfg.go` 校验 host:port 1..65535 | `final_audit_regression_test.go`，包测试通过 |
| D-04 | 显式端口 0/越界静默 | `internal/cli/xray.go` 拒绝 0/越界端口 | cli 回归通过 |
| E-01 | 迁移丢失 host/balanceRole | `legacybridge` metadata 保留 Host/BalanceRole/RedirectPort | legacybridge 回归通过 |
| E-02 | PREPARED/VALIDATED 可被覆盖 | `Prepare` 拒绝重入 | legacybridge 回归通过 |
| E-03 | 激活失败残留 Go 二进制/metadata | 回滚清理 staging；Deactivate 保留归档 | legacybridge 全包通过 |
| E-04 | 跨架构恢复静默通过 | 默认拒绝，提供 `--allow-cross-arch` | backup/cli 回归通过 |
| F-01 | legacybridge `--fault` 未守卫真实根 | `guardFaultInjection` | legacybridge 回归通过 |
| F-04 | 原子写固定 `.tmp` | 随机临时名 + Sync + 目录 fsync | deploy 回归通过 |
| G-01 | 法语 22 条未翻译 | `i18n/catalog.json` 补译 | `translate_go.py --check` 1684 条；i18n/cli 测试通过 |
| I-01 | bridge 发布允许 stable/beta | workflow 仅 rc、fail-closed 校验 `*-rc.*`、强制 `--prerelease`，移除 API 清单发布 | YAML 校验 |
| H-05（部分） | 发布工作流 legacy pin 旧 v3.3.6 | `publish-go-bridge.yml` pin 改为 v3.3.7 SHA；L0 oracle 仍冻结旧版，未关闭 | 文件核对 |
| OWN-01 | 公网/分享 host 回退内网 | `nginx.PublicAddress` + `deploy.InstallSpec.ShareHost`，自动探测失败回退 warning | `localip_test.go` + deploy 回归；实测 ip.me 出口 |
| OWN-02 | 手动 Nginx 更新缺 tested version | `componentupdate` 查询 tested 版本并传入 Spec，支持显式 flag | cli 回归通过 |
| B-061 | 不可达 `schedule install-legacy` | 从白名单移除 | cli 回归/帮助核对 |

## 最终回归

- `gofmt`：全部修改 Go 文件已格式化。
- `go vet ./cmd/... ./internal/...`：通过（见 `evidence/local-regression-20261223.txt`）。
- `go test`：最终在候选提交上实跑核心 5 包 `internal/nginx ./internal/backup ./internal/legacybridge ./internal/i18n ./internal/cli`，全部 `ok`（rc=0）；`internal/deploy`、`internal/xraycfg` 的新增回归此前定向运行通过，但本机 8080/10080/10000 被宿主占用，完整全量包测试未在最终提交上重跑。不得把该结果表述为“全量测试全绿”。
- `gofmt -l`：修改 Go 文件无输出；YAML 解析通过；矩阵重算 `406 行 / open 132 / A 434/434`。
- `python3 scripts/translate_go.py --check`：通过（1684 messages）。
- 发布工作流 YAML：解析通过；`publish-go-bridge.yml` 仅 rc 通道。


---

# 第二轮（2026-12-23）剩余项收口 — 候选提交 `46e44cb4934bcd271992d560bc462214a725c35c`

- K 核心：B-R2 调度/手动 Nginx tested 版本来源；`deps check/install`（显式 `--yes`、root/沙箱门禁、白名单包名）；顶层 `uninstall` 路由；`service enable/disable`；伪装站点 TLS1.3/X25519/HTTP2 探测；D-05/D-06；xraycfg Nginx 能力探测/兼容指令（D-02/D-03 渲染侧）；E-05/06/07；Rill 边界；G-02/03/05；隐藏命令/缺参默认视图。
- L 安全/发布：F-02/03/05/06；Dockerfile 注入 ldflags+打入 recover；Dockerfile Nginx manifest Ed25519 验签；bridge-asset 独立签名及 fail-closed 校验；acme.sh 安装器 SHA256 注入；logrotate 覆盖 idleleo 日志；旧快照/README 基线口径修正。
- M 测试基础设施：run.json/ledger 绑定 commit+SHA256+UTC，signed-stage 强制绑定；弱断言扫描器接入 release gate；L0/工作流 pin 对齐 v3.3.7；scope 文案 83；audit-verify 增加当前审计分支；证据上传 warn→error；clean snapshot 检查脚本。
- 虚拟环境（work/VIRTUAL）：unshare 隔离 netns 内真实 xray 26.12.22 启动 Reality+WS 并端到端中继 HTTP 200（标记 VIRTUAL-E2E-MARKER-20261223）；gRPC/XHTTP 配置 `xray -test` 通过；真实 nginx 1.18 http/stream 配置 `-t`/中继通过；deploy 测试在隔离 netns 全包 ok；systemd enable/disable 离线 `--root` 仿真通过；制品 Ed25519 验签与 SHA256SUMS 核对通过。

最终回归（候选提交）：`gofmt` clean；`go build ./cmd/idleleo` rc=0；`i18n` check 1695 messages；YAML 全部通过；Python 24 tests OK；隔离 netns `go test ./internal/... ./cmd/...` 除 `internal/cli` 的 `TestInstallRiskWarningsCleanSpecStaysEmpty` 因 netns 无 IPv4 告警外全部 ok，宿主复跑该用例 ok（见 `evidence/final-round2-go-test-netns.txt`）。


---

# 第三轮（2026-12-23）本机边界收口 — 最终候选 `6b0a2e977b880a5ed75d5d0bab37ca2d9b2d2d62`

- **G-04**：`StatusReport` 新增 `metadataUnreadable` / `metadataError`；`app.Status` 在权限错误时保留区分并返回 KindPermission（exit 6）；`status --json` 输出区分字段；菜单状态显示权限错误而非“未安装”。新增 `internal/app/g04_permission_test.go`、`internal/cli/g04_status_permission_test.go`。
- **D-02/D-03**：`internal/deploy` 真正接入 Nginx 能力探测与兼容渲染：旧版/探测失败用 `listen ... ssl http2 reuseport` 无 QUIC；新版 `http2 on;`、有 HTTP/3 才输出 QUIC；探针确认缺 stream 模块时 reality-nginx/balance/relay 明确拒绝不落被 `nginx -t` 拒绝的配置；新增 8 个 deploy 用例及 xraycfg 相关用例。真实 nginx 1.18 `nginx -t` 旧版站点通过。
- **虚拟证据（绑定最终二进制 SHA256 `50326796a67adc13454106a7aec67485c818da49524c1373a3e778512f11386d`）**：`05b` gRPC/XHTTP 客户端真实中继 HTTP 200；`06b` nginx 1.26.1 配置解析通过、旧版 1.18 拒绝 http3；`10` unshare root 下默认保留/`--purge` 卸载与 deps check/install 闸门实测通过；`11` qrencode 与真实 systemd 为边界（缺 qrencode、PID1=dumb-init、nspawn/pid namespace systemd 不可用）。
- **门禁本地实测（M）**：24 Python tests OK；L0 83/83 MATCH（adapter 非 native 可信构建，release_certified=false）；F01–F28 严格模式因脏树 fail-closed 拒绝，`--allow-dirty` 诊断 PASS=4/FAIL=4(环境)/BLOCKED=20；check_release_gate 非 CI 退出 3；arm64 交叉编译成功未执行。
- **最终本地回归**：隔离 netns 全量 `go test ./internal/... ./cmd/...` 除 `TestInstallRiskWarningsCleanSpecStaysEmpty`（netns 无 IPv4 告警）外全部 ok，宿主 `./internal/app ./internal/cli` 全包通过；`go vet` rc=0；race 见 `evidence/round3-race-netns.txt`；i18n 1695、YAML 全过。

---

# 第四轮（2026-12-23）虚拟环境收口 — 最终候选 `58a6b01fbedf5c6622a74038adde600e22f9c57c`

工作位置：Mac 工作树 + OrbStack `audit-vm`（Ubuntu noble arm64，真实 systemd PID1、nginx 1.24、xray 26.11.9、qrencode、go1.27.4）；本地 Docker（OrbStack，nginx:mainline / aioquic）。所有提交仍只在审计分支，未改 main、未推送、未打 tag。

## 代码修复

- **i18n 门禁恢复（第四轮首先发现“假通过”）**：第三轮总结称 1695 条通过，但在干净 `6b0a2e977` 上 `translate_go.py --check` 与 `check_go_user_messages.py` 实际失败——云主机仓库 `i18n/go/catalog_keys.json` 的修改未提交。已在 `7433f3cc` 补齐 manifest 11 个键、新增 4 个目录键（`cli.deps.installedVia`、`cli.usage.faultSandboxOnly`、`cli.usage.deactivateArchiveExists`、`cli.usage.identityArchiveFailed`，六语言译文 + sourceHash，catalog 1699 键）、`usage_i18n.go` 规则、`deps.go` 改用 `i18n.T`、`user_messages.json` 增补 21+3 条并排序。干净树上 `1699 messages`、171 个产品 Go 源通过。
- **D-02/D-03 运行期闭环**：`internal/deploy` 新增 `FrontNginxCapabilities`（托管二进制优先，其次 PATH）、`NeedsStreamFront`、安装成功后按真实托管二进制重探，缺 stream 时拒绝 reality-nginx/balance/relay 且不落 site；`xraycfg.RetargetTLSFrontListen` 按重探结果重写 front listen 指令；`edit` 路径与 `xray generate` 增加 stream 闸门并注入 `FrontNginx`；`internal/deploy/nginxcap_runtime_test.go` 4 个回归用例。
- **未探测 profile 语义修正（F02 暴露）**：`NginxCapabilities` 零值/未探测由“保守 legacy”改为 Bash 对等默认现代形态（`listen ... ssl reuseport;` + `http2 on;` + `listen ... quic reuseport;`）；仅 `Probed=true` 且探测到旧版时降级 legacy；新增 `effectiveFront()` 与 `TestD02UnprobedTLSFrontKeepsModernParityDefault`，更新 legacy 测试显式传 `Probed: true`。托管 Nginx 装后按真实二进制重探/retarget 仍生效。
- **新发现依赖缺陷（`58a6b01fbedf5c6622a74038adde600e22f9c57c`）**：`depsRequired` 探测 `dbus` 二进制，但 Debian/Ubuntu/Fedora 的 `dbus` 包安装的是 `dbus-daemon`，导致 apt 安装成功后 `deps check` 永远报缺 `dbus`。改为探测 `dbus-daemon` 并新增 `TestDepsCheckLooksForDbusDaemonBinary`。

## 虚拟/本机验证（绑定最终二进制 SHA256 `89cf76c0f3f8f8717318c725ebd5d4bd9ae368a98af80470b342de32a762f234`）

- `gofmt` clean；`go vet ./cmd/... ./internal/...` 通过；`translate_go.py --check` 1699 messages；`check_go_user_messages.py` 171 sources 通过。
- 真实 root + netns `go test ./internal/xraycfg ./internal/deploy ./internal/cli`：`xraycfg` ok；`deploy` 仅 `TestCleanLogsRefusesRealRootWithoutAck`（真实 root 语义）失败；`cli` 仅 `TestDoctorHealthySandbox`/`TestInteractiveMenuExitsOnEOF`/`TestInstallRiskWarningsCleanSpecStaysEmpty` 失败（宿主/无 IPv4 环境性，见 `work/VM4/root-tests2.log`）。Mac 宿主 `internal/xraycfg`、`internal/cli -run TestDeps` 通过。
- L0：`LIVE_PINNED_CLEAN: 83/83 MATCH; SOURCE_BUILT_NATIVE_GO_L0; release_certified=False`，rc=0（`work/VM4/l0.log`、`work/VM4/l0/`）。
- F01–F28（干净 checkout `58a6b01fbedf5c6622a74038adde600e22f9c57c`，`work/VM4/f.log`、`work/VM4/f-inventory/`）：**PASS=26 FAIL=2 BLOCKED=0**。
  - F01 Reality 安装与真实客户端握手、F02 TLS/Nginx 生成（现代默认）等 26 项通过。
  - F21 FAIL 仅 1 条子检查：`S1 install validator passed without warnings`——VM 可访问外网，分享地址公网 IP 探测 `https://ip.im` 返回 HTTP 403 触发 `share host` 告警；其余 S1/S2 全部通过（含真实 systemd 下 xray active/enabled）。
  - F22 FAIL 仅 Bash 基线对比：`bash install.sh --rill-agent-status` rc=127，`scripts/rill_xray_agent_manager.sh` 需要预编译 zig 管理器 `/opt/rill-xray-agent/bin/rill-xray-agent-manage`，VM 无该二进制、仓库无 zig 源、镜像亦无，属环境边界；Go 侧 64 项断言通过。
- qrencode 真实渲染：`idleleo --root / xray share --path /etc/idleleo/conf/xray/config.json --host example.com --public-security none --qr` rc=0，输出 41 行终端二维码（`work/VM4/qr.out`）。
- 真实 systemd PID1：F01/F21 在 audit-vm（PID1=systemd）上 `systemctl` 启停/enable/disable，F21 安装后 `serviceActive=active/serviceEnabled=enabled`。
- `deps install` 真实 apt：root 下 `deps install --yes --json` 通过 apt-get 安装 `dbus, lsof`；修复 `dbus-daemon` 后 `deps check --json` 输出“所有必需依赖均已安装” rc=0。
- Nginx HTTP/3 真实握手：用最终候选生成的现代 TLS site（`listen 443 ssl reuseport; listen 443 quic reuseport; http2 on;`）加载进 `nginx:mainline`（1.31.11，`--with-http_v3_module --with-stream`）`nginx -t` 通过；容器 UDP/TCP 443 监听；aioquic 客户端真实 QUIC/HTTP3 GET 返回 `HTTP/3 status: 302`（`location /` 403 被 `error_page https://hey.run/helloworld` 改写为 302）。证据见 `work/VM4/QUIC/`。
- Docker：`docker build --target gobuild` 在 `golang:1.27.4` 中 vendor 构建通过；完整运行时镜像构建在 `debian:bookworm` apt 源多次超时重试后被 280s 超时取消（外部镜像源网络边界，未完成）。
- 矩阵回写：C-295 修复提交更新为 `58a6b01fbedf5c6622a74038adde600e22f9c57c`，复测记录补 apt 实测与 `dbus-daemon` 修复；`recompute_stats.py --verify` → **MATCHES**（406 行，FULL_EQUIVALENT 205 / FULL_BETTER 15 / INTENTIONAL_DIFFERENCE 66 / PARTIAL 118 / MISSING 1 / UNVERIFIED 1，开放 120：P0=0、P1=0、P2=52、P3=68，A 434/434）。


---

# 第五轮 P2/P3 返工记录（2026-12-23，审计分支）

- 基线恢复提交：`d18f3daaa5cd673a2c7e14300142fbe4d1debdf8`（常规提交，从 `c3b24bdb8` 恢复 `04`/`parity-matrix`/`05`/`stats`；未 force-push）
- i18n 修复提交：`6cb17db55`、`3a1ee9834`（补齐新诊断 allowlist、8 条 usage catalog 六语言条目与 `usageMessageKeys`）
- **最终候选（product_commit）：`c68165865837b17f4a6e9bed92b0299d0f9eb5d2`**
- 候选二进制（Linux arm64，`go build -trimpath -o /tmp/idleleo-p2p3-r5 ./cmd/idleleo`，`go version -m` mod 版本含 `c68165865837`）SHA256：`11a9fb4ca8d0728bc24f2ab27f590b882600af08aedc4c4e025a86510f539755`
- 本轮关闭 **66 / 120** 项（均有独立源码位置、测试名、命令与断言并在 Linux audit-vm 实跑 PASS）；**54 项仍开放**（P2=26、P3=28：PARTIAL 52 / MISSING 1 / UNVERIFIED 1），未宣称全部完成。
- 最终结论：**未完成 / NO-GO**（未满足 120 项全部关闭、独立审核 120 PASS、干净候选 L0 与 F01–F28 重跑）；Bash v3.3.7 仍为默认入口，未改 main、未打 tag、未发 Release。


## 第五轮 P2/P3 逐项复核（候选 `c68165865837b17f4a6e9bed92b0299d0f9eb5d2`）

- 66 项关闭：详见 `work/P2P3-final/VERIFICATION.md` 的逐项源码/测试/断言表（每项独立文案，无模板化）。
- 54 项保留开放；未修改任何 F01–F28 夹具期望，未 skip。
- 定向测试（audit-vm Linux arm64）：logging/host/geodata/netcfg/tcpcfg/schedule/xraycfg/rill/reinstall 全包通过；deploy system 用例与 cli stats/block/log/menu 用例通过；输出见 `work/P2P3-final/test-output.log`。
- 二进制 SHA256 `11a9fb4ca8d0728bc24f2ab27f590b882600af08aedc4c4e025a86510f539755`。
