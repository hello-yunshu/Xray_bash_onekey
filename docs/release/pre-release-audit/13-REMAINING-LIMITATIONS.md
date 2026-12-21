# 13 — 剩余限制与未验证项（Remaining Limitations）

> 原则：本环境（Linux x86_64 容器，uid=1000 + sudo，**无 gcc/clang、无 Docker/podman、无 nginx、无 qrencode、systemd offline（容器无 PID1 systemd）**，无公网 CA/真实 VPS/arm64 实机/生产签名私钥）无法验证的专项**逐项列此**并标 UNVERIFIED，不伪造通过、不计入矩阵通过数。
> 条目前标注：`公开/生产专项`、`宿主能力`、`环境工具`、`未修复功能`。解除条件给出复测方法。
> 本轮对应提交：`41db2b30b`（`audit/pre-release-20261220`）；候选二进制 `/tmp/idleleo-p1` SHA256 `728d2f2ecb45b6f51354baf34f594978158bc4abb73006a7465bd6cf9cd17673`。
>
> **2026-12-20 未验证项补齐轮**：本地 sandbox 仍无 systemd/Docker/特权网络，但新增本地隔离根实测（30 行）与 GitHub Actions ubuntu-24.04 runner 真实虚拟机验证（6 类 run）。原 50 项 UNVERIFIED 中 43 项实测通过/部分通过，剩余 7 项（T02/W02/W08/W09/W13/W14/W16）仍 UNVERIFIED，见 §10。代码提交 `4d0ec907`；候选二进制 `/tmp/idleleo-p2` SHA256 `1f2792dc095212613ab14e7ec43191d57d787fc0d10b2fa290cd414c9f7cd6dd`。

## 1. 宿主/服务集成类（本机无法真实运行）

| 编号 | 项目 | 受限原因 | 当前状态/影响 | 解除条件（复测方法） |
|---|---|---|---|---|
| L-01 | 真实 systemd 服务（xray/nginx/fail2ban/timer）安装、启动、重启持久化、失败回滚 | 本地 sandbox 无 PID1 systemd | **本轮已由 CI systemd 矩阵实测**（run 50645574809，debian-12/ubuntu-24.04/centos-stream-9）：安装、enabled/active、ExecStartPre nginx -t、日志轮转/强制 rotate、schedule timer、权限归属、restart 与容器重启后恢复；本地 sandbox 仍无法直接运行 systemd | 在带 systemd 的 Debian 13/Ubuntu 24.04 VM 运行真实安装/重启/故障注入，保存 `systemctl`/journal 证据 |
| L-02 | 真实 Nginx 编译产物/安装/`nginx -t`/reload/stream SNI/decoy/权限分层 | 本地 sandbox 无 systemd；本轮已用真实 nginx 1.26.3/1.24 离线 cache 与 CI systemd/relay 实测 | 原 P1 I01/I04/I05/I06/N01/N05 已在 985e3b12 原生实测通过；本轮 CI 补验 systemd 下 nginx -t/reload/权限/stream relay；N06（PR #229 自定义 --redirect-port）、N12/N13/M11（PR #226 nginx-files）已有实现但虚拟 nginx 生命周期证据待补；N07/N08 仍待虚拟 nginx 验证 | 提供真实 nginx（或离线缓存），运行 `nginx -t`、reload、stream 握手与 SNI Guard 负例，验证权限 `root:idleleo-nginx` |
| L-03 | 真实 fail2ban jail/filter/服务/封禁解封 | 本地 sandbox 无 fail2ban/systemd | **本轮已由 CI network fail2ban job 实测**（run 50645574799）：4 个 nginx jail/filter 安装、fail2ban-client -t、增量策略、netns 客户端自动封禁与解封、trust 增删、status/uninstall；S04/S07/S08/S11 仍为未实现/产品取舍（§8） | 在 Debian VM 安装 fail2ban 1.1.x，触发 sshd/nginx 日志封禁→解封→trust，检查 jail/filter 生效 |
| L-04 | 真实 netfilter/iptables/ip6tables 基线同步与托管端口回滚 | 本地 sandbox 无 CAP_NET_ADMIN/真实内核规则 | **本轮已由 CI firewall job 实测**（run 50645574799）：nft drop 真实阻断与清理、apply/reconcile/status/dual/ipv4 切换/revert 基线一致；S13/S14 仍受真实完整 GeoData 限制 | 在隔离 VM 以 root 实际 apply/rollback，用 `iptables-save`/`ip6tables-save` diff 断言 |
| L-05 | 真实 TCP BBR+fq 内核参数、重启持久化、回滚 | 本地容器内核共享，不能修改宿主 sysctl | **本轮已由 CI bbr job 在 runner 真实内核实测**（run 50645574823）：apply bbr+fq、无 --confirm 拒绝、sysctl -p 持久化重放、rollback 恢复 cubic/fq_codel 与幂等 | 隔离 VM 应用 `tcp apply --confirm`、重启、`sysctl net.ipv4.tcp_congestion_control` 验证、rollback |
| L-06 | Docker 镜像构建与运行（多架构产品镜像/entrypoint/卷/重启自启） | 本地 sandbox 无 docker | **本轮已由 CI docker job 实测**（run 50645574793）：真实 build、镜像布局/版本/符号链接/状态卷、entrypoint idleleo/start/exec、container up/down/status 幂等与门禁、watchdog 重启、SIGTERM 清理、compose up healthy 与 down -v；修复了 /usr/local/share/xray 目录符号链接并补齐 Go 状态卷 | 在 Docker 主机/VM 构建 `docker/Dockerfile`、运行 `container up/down/status`、升级保留配置、重启自启与卸载幂等 |
| L-07 | 真实 Rill/RillML 运行时（bundle/systemd/agent/两阶段卸载/健康检查） | 无真实 Rill bundle/kit/runtime；仅假 helper/manager 单测 | **仍 UNVERIFIED**：W08/W09/W13/W14/W16 仍无法执行真实 runtime/bundle/systemd 钩子；W10/W11/W12/W15 仅单测（§10.3） | 使用真实 canonical bundle 在 VM 安装/升级/降级/observe-only/卸载/故障注入并核对 journal/pin/健康状态 |
| L-08 | 真实 Bash 存量→Go bridge 迁移端到端（acme.sh/cron/Nginx/Rill 安装态） | 无 systemd/nginx/acme.sh/Bash 真实安装；历史 Phase 03 证据绑定旧 head | GO08/R12/F19 单测通过（identity sidecar 导入、legacy metadata、cron 保留策略），真实迁移 UNVERIFIED | 在隔离 VM 用 Bash 真实安装后执行 `bridge audit/prepare/activate`，校验配置/用户/证书/ACME/cron/Rill 连续性，执行 deactivate/recover 故障注入 |

## 2. 网络/公网/证书类（生产专项）

| 编号 | 项目 | 受限原因 | 当前状态/影响 | 解除条件 |
|---|---|---|---|---|
| L-09 | 真实公共 CA HTTP-01/DNS-01/EAB 签发、续期、失败保留旧证书、Hook、TSIG/RFC2136、EAB（ZeroSSL/私有 CA） | 无公网域名/CA 账号/隔离 VPS；GitHub runner 也无法接收公网 80/443 挑战 | **T02 仍 UNVERIFIED**；T07/T12/T14 证书状态/清理/调度任务已本地与 CI 实测，但真实公网 CA 签发/续期仍受 T02 阻断（§10.3）；未伪造签发结果 | 在隔离 VPS + 可解析域名运行真实 Let's Encrypt 测试/生产与 DNS-01 exec/RFC2136；Pebble 固定镜像版本重跑 |
| L-10 | CI 工作流 artifact 内容与 `check_preview_gate.py --only` 实际入参、断言强度核验 | 本环境无 GitHub Actions artifact 下载权限；仅 `git ls-remote` 可达 | qualification/preview 绿灯只证明工作流通过，不能证明业务门禁；见 11 §1–§2 | 下载当前 head 的 GitHub Actions artifacts，核对命令行参数（禁止 `--only`）、夹具清单与 `baseline-compare`，纳入 release gate 强校验 |
| L-11 | 公网节点真实 `xray -test` 之外的数据面通信（Reality/ws/gRPC/xHTTP/ws+xhttp/TLS 客户端握手、SNI Guard、CDN/中转、双机 relay、netem 弱网） | 无真实公网客户端/双机公网/物理 arm64 | I09 本地 nginx stream 转发与 CI 双容器主备切换/异常节点/重启恢复已实测；真实公网客户端 VLESS/Reality 握手、CDN、netem 弱网与物理 arm64 数据面仍 UNVERIFIED；arm64 full-vm 为 TCG 整机模拟（§10.3） | 双 VM/公网两节点：真实 Xray 客户端握手、HTTP 目标命中次数、负向 SNI/shortId 拒绝、netem 延迟/丢包恢复、relay 6 步 |
| L-12 | 公开 Release 签名、生产 Ed25519 私钥/密钥轮换、正式 tag/Release 资产、校验和/qualification 资产发布 | 硬边界禁止使用生产私钥/发 Release/打 tag/合并 main；仓库无生产签名资产 | **W02 仍 UNVERIFIED**：W04/C18/N02/W06 仅在测试信任锚（IDLELEO_RELEASE_PUBKEY_FILE）下验证验签/更新/回滚与生产锚拒签；生产签名发布通道未验证（§10.3） | 由持钥人按 signing-handoff 离线签名+preflight；通过受保护 CI 在合并后产出发布资格；发布后校验资产命名/SHA256/manifest/签名 |

## 3. 多架构/构建/工具链类

| 编号 | 项目 | 受限原因 | 当前状态/影响 | 解除条件 |
|---|---|---|---|---|
| L-13 | arm64/多架构真实运行 | 本机 x86_64，无 arm64 实机 | **本轮 CI 已做 QEMU 模拟验证**（run 50645574802）：qemu-aarch64-static 用户态运行 CLI/配置生成/xray -test；qemu-system-aarch64 TCG + Debian 12 arm64 cloud image 整机模拟安装 systemd 服务并完成真实 HTTP 探针。**属整机模拟，不是 arm64 实机**；未验证硬件性能/物理设备数据面 | 交叉构建后在 arm64 VM/实机运行 version/help/install/generate/backup 等并保存完整日志与 checksum |
| L-14 | Go 工具链基线差异：`go.mod`/CI 要求 Go 1.27.4，团队画像写 Go 1.23 | 环境实际 Go 1.27.4；本轮未改 `go.mod`（锁定版本边界） | 构建/测试均在 1.27.4 通过（更新后 CI 同样 1.27.4），但与团队画像不一致，需基线负责人确认（P3） | 负责人确认升级画像至 1.27.4 或评估回退兼容性（需按锁文件/CI 规则） |
| L-15 | 性能子进程/系统调用剖析、Bash 配置生成/用户/分享/备份性能对比 | `strace`/`/usr/bin/time`/`perf` 未安装；Bash 非破坏性入口不可得 | 10 中已标 N/A：无 fork/exec 计数、无 Bash 配置生成/规模对比；Go 启动/菜单/生成/规模/回滚已实测 | 安装 perf/strace 后在同等隔离环境采集系统调用/子进程与 Bash 对应路径 |
| L-31 | `go test -race ./...` 未执行 | 默认 `CGO_ENABLED=0` 报 `go: -race requires cgo`；`CGO_ENABLED=1` 报 `cgo: C compiler "gcc" not found`；`gcc`/`clang` 均不存在，apt 镜像不可达 | **UNVERIFIED（阻断）**；不计为通过；证据 `evidence/race-blocker.txt`；非 race 全量测试 `go test -count=1 ./...` 通过 | 在含 gcc/clang 的环境执行 `CGO_ENABLED=1 go test -race -count=1 ./...` 并保存日志 |

## 4. UX/i18n/可访问性未覆盖

| 编号 | 项目 | 受限原因 | 当前状态 | 解除条件 |
|---|---|---|---|---|
| L-16 | 视觉像素级布局/颜色对比度/真实 RTL 浏览器或终端重排 | 无桌面/截图对比环境；PTY 只做字符宽度与文本完整性 | 216 例宽度/格式/替换符通过（`evidence/ux-full.json`），RTL 内容完整但 bidi 视觉未验证 | 在真实终端（含 RTL 双向设置、屏幕阅读器/色彩对比检测）人工复核并截图存档 |
| L-17 | 6 语言母语语义/术语质量审校 | 自动审计仅能检查缺失/空值/占位符/key 泄露/sourceHash/格式参数 | 1639 条×6=9834 单元 0 缺失/0 空/0 格式错误/0 未解析 key；母语质量未审 | 各语言母语审校（可抽样）并记录术语表 |

## 5. 本轮已关闭的 P1 缺口（保留记录，不属剩余限制）

以下原 P1 缺口在 `41db2b30b` 已修复并有回归测试/夹具证据（详见 `04/05/06/12`）：

- **证书所有权与保护**（T01/T08/T11/C13）：`.managed-by-idleleo`/`.user-managed`、保留自定义证书自动标记、Issue/Renew/auto-update 拒绝覆盖。
- **备份/恢复**（G12/G13/M17）：范围覆盖 Nginx 树、二进制、systemd、root crontab、scripts、`.acme.sh`、白名单 symlink；restore `--yes`、权限下限、白名单校验、事务回滚。
- **UUIDv5 与迁移一致性**（U05/U07/C19/M10）：默认/自定义映射、RFC4122 v5、identity sidecar、config edit/menu 入口、多用户拒绝。
- **Reality 每用户映射**（U02/U03/U11/U12）：16hex shortId、spiderX、增删联动、share 绑定。
- **stats 启停与修复**（G05/G06/M15）：enable/disable/repair-listen/reset 与菜单。
- **Rill/RillML/两阶段卸载/pin 合约**（M18/W10/W11/W12/W15）：canonical pin + bundle/helper SHA 校验、环境隔离、两阶段 intent/observe-only、RillML 子流程、菜单。
- **自动更新/旧 CLI/向导/随机路径**（W03/C10/M14/C02–C05/M03–M07/I07/I13/C14/T03）。

## 6. 仍未关闭项与外部依赖

| 编号 | 项目 | 状态 | 阻断原因 / 解除条件 |
|---|---|---|---|
| L-18 | R10 仓库契约产物（上游 #200/#202） | **PARTIAL（P1 未关闭）** | 已同步 PR #202 head `9837611f` 的 canonical 1.0.1（`e41f6fc`）bundle/pin/helper/installer/HOST_CONTRACT，`verify_rill_host_contract.py` PASS；但 PR #200（RillML 1.10，pin `c70f86bc`）与 #202 修改同一 bundle/pin/install.sh/workflow 且内容冲突，两 PR 均未合并；硬边界禁止合并 PR/改 main，需维护者决定合并顺序并同步最终 pin 后复测。证据 `evidence/rill-contract.txt`、`evidence/baseline.json`。 |
| L-19 | I01/I04/I05/I06/N01/N05 真实 Nginx/数据面 | **UNVERIFIED（6 个 P1）** | 见 L-02/L-11；无 nginx/公网/双机环境，不能计通过。 |
| L-20 | 真实 systemd/fail2ban/netfilter/BBR/Docker/Rill 运行时/公网 ACME/arm64/Bash 真迁移 | **UNVERIFIED** | 见 L-01、L-03–L-13；需对应 VM/容器/公网/实机环境。 |
| L-21 | `go test -race ./...` | **UNVERIFIED** | 无 gcc/clang，CGO 不可启用；见 L-31 与 `evidence/race-blocker.txt`。 |
| L-22 | P2/P3 残余（decoy 伪装站 N08、GeoData 旧迁移 G01/G02/G04、fail2ban 模块/自定义规则、流量拦截预设、bridge audit、Docker 实际运行、文档/历史证据绑定旧提交等） | 未修复 P2 97 项 / P3 9 项 | 按 `04/06/09/11` 逐项处理；不属本轮 45 个 P1 范围。 |

## 7. 未验证项对裁决的影响

- 历史版本限制见 §1–§4；本轮已解除的验证缺口见 §10。仍 UNVERIFIED 的 T02/W02/W08/W09/W13/W14/W16 与 §10.3 限制**不计入通过**。
- L-18（R10）保持 PARTIAL/P1 未关闭；原 6 个 P1 已在 985e3b12 原生实测通过（§9），因此当前矩阵 **P1 未解决仅 1 项（R10 PARTIAL）**，与 `05-FEATURE-PARITY-STATS.json` 一致；`14-RELEASE-READINESS.md` 维持 **NO-GO**（或维护者书面接受剩余限制后方可 GO WITH CONDITIONS）。


## 8. P2 未关闭项分类（2026-12-20，`6b40e41d` 后）

> P2 未关闭 80 项（p2Open 公式 83 项另含 GO05/GO06/GO07 三个 FULL_BETTER Go 增强但修复提交列为 `-`，不算差异缺口）。以下均**未标为已修复**，按不能安全本地修复的原因分类：

1. **原环境受限 50 项的本轮结果**（详见 §10）：其中 43 项已通过本地隔离根与 GitHub Actions 真实实测（41 FULL_EQUIVALENT；C08/C23 仍 PARTIAL），不再列 UNVERIFIED；**仍 UNVERIFIED 7 项**：`T02`（公网 ACME/域名/CA 挑战）、`W02`（生产签名通道/密钥/发布资产）、`W08 W09 W13 W14 W16`（真实 Rill runtime/bundle/kit/systemd 资产缺失）。
2. **需真实 Nginx 验证（6 项）**：`N06`（自定义 80 重定向）、`N07`（SNI Guard decoy 策略；`xray guard set --policy decoy` 代码/单测已有生成逻辑，但安装期策略与真实 nginx reload/stream 未验证）、`N08`（decoy 伪装站自签证书/index 生成逻辑已存在，真实 nginx 未验证）、`N12`/`N13`/`M11`（通用 upstream/serverNames 多文件管理 + 可选放行）。按用户规则保持未修复/未验证，解除需 L-02。
3. **需真实 fail2ban/systemd 或产品取舍（5 项）**：`C15`（旧参数映射与 jail enable/disable 已存在，自定义规则缺）、`S04`（依赖包安装属系统包管理取舍）、`S07`/`S08`（模块启停菜单化/语义取舍）、`S11`（自定义 jail/filter 规则未实现）。解除需 L-03 + 产品确认。
4. **依赖真实完整 GeoData/fixture 数据（2 项）**：`S13`（四类规则中清理缺陷已随 S15 修复；完整规则集需真实 geosite.dat 验证）、`S14`（Go 接受任意 2 位 ISO 国家代码；F21 固定夹具 geosite 仅含 cn，其他预设需真实完整 geosite.dat + xray -test）。不计已修复。
5. **外部依赖/产品取舍（4 项）**：`M12`/`M16`/`C22`/`G10`（iftop 端口实时流量；iftop 未安装且属外部工具取舍；统计采样已存在）。
6. **范围/兼容/产品取舍（13 项）**：`P04`（逐 inbound 追加模式，与当前重生成策略取舍）、`P11`（模式切换复用旧 email/UUID 语义）、`U09`/`T05`（域名探测/多校验）、`T06`（公网 IP 自动检测需公网探测）、`P09`（联动修改扩展）、`C24`（隐藏参数名兼容）、`I12`（Reality 前置/均衡引导决策）、`G08`（xHTTP Clash 渲染需 Clash 内核能力取舍）、`G14`（Rill 两阶段卸载 intent 与完整卸载编排）、`W01`（默认自更新通道信任/URL 取舍）、`R07`（签名 Go Release 资产属发布边界）、`R12`（持久化 schema 与真实 Bash 迁移字段，需真迁移环境）。


## 9. P1 复验后的状态（`985e3b12`）

- 6 个原 UNVERIFIED P1（I01/I04/I05/I06/N01/N05）已用**原生宿主真 nginx 1.26.3 + 真 xray 26.11.9**验证通过（sandbox root，无 systemd 服务）；详见 `12-FIXES-AND-RETEST.md` P1 复验轮与 `evidence/p1-native-nginx-verification.log`。仍**未执行**用户要求的 QEMU/KVM 虚机矩阵：
  - 阻断：本会话无 `/dev/kvm`、无 qemu-system-x86_64/qemu-system-aarch64/qemu-img/cloud-localds/genisoimage/docker/systemd-nspawn/dnsmasq/pebble、无 Debian/Ubuntu/CentOS Stream/arm64 云镜像，systemd NOT_RUNNING_OFFLINE；原始探测见 `evidence/p1-virtual-env-blocked.txt`，复现脚本 `scripts/verify_p1_virtual_env.sh`（probe 返回 rc=3 BLOCKED）。
  - 因此下列仍为 UNVERIFIED（不计通过）：Debian/Ubuntu/CentOS Stream guest 内 systemd 服务管理与 nginx reload、Docker-in-guest、arm64 QEMU 数据面、Pebble 本地 ACME、dnsmasq、双虚机/网络命名空间中转、guest 内 fail2ban/netfilter/BBR。
- P1 未关闭仅剩 **R10**（PARTIAL：上游 PR #202/#200 资产 pin 顺序，产品/上游取舍）。
- 原 L-02（nginx 真实部署）降级为“已原生验证 6 项配置/数据面路径；guest/systemd 与跨发行版矩阵仍未验证”；L-01/L-03 等 systemd/fail2ban guest 限制不变。

## 10. 未验证项补齐轮（2026-12-20，本地隔离根 + GitHub Actions）

### 10.1 结果摘要

- 原 50 项 UNVERIFIED：**43 项完成真实实测**（41 FULL_EQUIVALENT + 2 PARTIAL：`C08` 无独立文件管理器/多名称 fragment 清理限制、`C23` 旧参数卸载已实测但 `-u` 自更新依赖生产签名通道）；**7 项仍 UNVERIFIED**（见 §10.3）。
- 统计由 `recompute_stats.py` 从 `04-FEATURE-PARITY-MATRIX.csv` 重算并校验 `MATCHES 05-FEATURE-PARITY-STATS.json`：total 183，FULL_EQUIVALENT 128，FULL_BETTER 13，PARTIAL 31，MISSING 4，UNVERIFIED 7，verifiedRows 141（77.0%），unverifiedPct 3.8%。
- 本地隔离根实测：`scripts/verify_unverified_local.sh` 使用离线 managed-Nginx cache（含真实 stream 模块）与真实 Xray v26.11.9，在隔离 root 运行 32 个 PASS（30 个矩阵行 + 2 个 SETUP），0 FAIL；日志 `evidence/local-unverified-verification.log`。修复并回归验证了 3 个产品缺陷：legacy `--purge/--uninstall` 翻译污染子命令参数、`schedule install` flags 白名单（`cert-out/cert-key-out/acme-production`）、`install.sh` 向 `schedule install` 传绝对路径被拒。
- CI 修复与验证：6 个 `audit-verify-*.yml` 工作流（push `audit/pre-release-20261220` + `workflow_dispatch`），每个 job 真实断言、失败非零退出、上传 artifact；镜像固定版本/digest（debian:bookworm-20261218-slim、ubuntu:noble-20261214、centos digest `b33c0202...`、`quay.io/centos/centos@sha256:b33c02027732769fe042ef2c4b9ae7ba3f60bd9c04cc4bc0bae4ab99b25c9da9`）。Dockerfile 同步修复 `/usr/local/share/xray` 目录符号链接并把托管状态目录加入镜像 VOLUME 与 compose 卷。
- 候选二进制 `/tmp/idleleo-p2` SHA256 `1f2792dc095212613ab14e7ec43191d57d787fc0d10b2fa290cd414c9f7cd6dd`；定向单测 `go test ./internal/cli ./internal/nginx ./internal/deploy ./internal/schedule ./internal/acme` 通过（`evidence/audit-go-test.txt`）。

### 10.2 GitHub Actions 真实 run 结论

| 验证类别 | Workflow | Run ID / URL | Commit | 结论 | 覆盖 |
|---|---|---|---|---|---|
| systemd 矩阵（debian-12 / ubuntu-24.04 / centos-stream-9，systemd PID1 + --privileged + cgroup 挂载） | audit-verify-systemd.yml | 50645574809 https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/50645574809 | 4d0ec907 | success（3/3 jobs） | N03、T13、G11、T09、T14、W17 |
| fail2ban / nftables（真实 netns 封禁与规则清理） | audit-verify-network.yml | 50645574799 https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/50645574799 | 4d0ec907 | success（firewall+fail2ban） | S01 S02 S03 S05 S06 S09 S10 S12 |
| BBR（真实内核 sysctl 开关/持久化/回滚） | audit-verify-bbr.yml | 50645574823 https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/50645574823 | 4d0ec907 | success | S16 |
| 双机中转（双 systemd 容器组网、主备切换、异常节点、重启恢复） | audit-verify-relay.yml | 50645574829 https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/50645574829 | 4d0ec907 | success | I09 W06 |
| arm64（QEMU 用户态 + qemu-system-aarch64 TCG Debian 12 cloud image 整机模拟） | audit-verify-arm64.yml | 50645574802 https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/50645574802 | 4d0ec907 | success（user+full-vm） | arm64 二进制/配置生成/systemd 服务/HTTP 探针（模拟环境，非实机） |
| Docker（真实 build/entrypoint 生命周期/compose up-down） | audit-verify-docker.yml | 50645574793 https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/50645574793 | 4d0ec907 | success | R01 R02 R03 |

> 各 job 的具体断言、镜像 pin、artifact 内容、失败迭代记录（缺失 python3/curl-minimal/libxcrypt、distro nginx 单元冲突与 pid 路径、SIGPIPE/pipefail、Debian cloud 镜像文件名、ipxe-qemu、fail2ban 时间戳、Docker 卷/符号链接/CAP_NET_ADMIN、relay doctor 参数等）见 `evidence/ci-audit-verify-runs.txt`。上述失败均先修复验证脚本/环境适配并重跑至绿，未将失败或未跑项标为通过。

### 10.3 仍无法验证的项与原因（不计通过）

| 编号 | 项目 | 为什么当前环境无法完成 | 解除条件 |
|---|---|---|---|
| T02 | 原生 ACME 公网签发/续期（lego） | 需要可公网解析的域名 + 公网 CA 的 HTTP-01/DNS-01 挑战（或 CA 账号）；本地 sandbox 与 GitHub runner 均无公网域名入站/CA 凭据；未伪造签发 | 隔离 VPS + 真实域名运行 Let's Encrypt/公共 CA 或固定版本 Pebble（含 DNS-01/EAB），保存证书链与续期日志 |
| W02 | 生产签名发布通道（release manifest Ed25519 信任锚/签名密钥/真实发布资产） | 仓库无生产签名私钥/信任锚与真实签名 release 资产；硬边界禁止使用生产密钥/发 Release；本地用测试公钥（IDLELEO_RELEASE_PUBKEY_FILE）验证了验签、更新/回滚与生产锚拒签（W04/C18/N02/W06），不能替代生产通道 | 由持钥人按 signing-handoff 产出真实签名 manifest/资产并在受保护 CI 验证 |
| W08/W09/W13/W14/W16 | Rill 工作模式/校验诊断/路由自治/原生 systemd 资产/主机生命周期钩子 | 缺真实 Rill runtime、canonical bundle、native helper/kit 与可安装 systemd 资产；仅假 manager/单元测试，CI runner 也无 Rill release 资产 | 提供真实 canonical Rill bundle/kit 后在 VM 安装并验证 mode/verify/diagnose/route/timeline/systemd 单元/bridge 钩子 |
| 限制说明 | arm64 full-vm、C08、C23、T14、测试信任锚 | arm64 full-vm 为 x86 runner 上的 TCG 整机模拟（非物理 arm64，慢且限用例）；C08 无独立文件管理器；C23 `-u` 自更新依赖 W02；T14 真实 CA 续期依赖 T02；W04/C18/N02/W06 仅测试锚 | 分别需物理 arm64、补文件管理器、生产签名通道、T02 公网 CA 等 |

仍生效的其它限制：L-31（`go test -race` 无 gcc/clang，`evidence/race-blocker.txt`）、L-10（预览门禁 artifact 断言）、L-11 中的真实公网 Reality/VLESS 客户端握手与弱网、L-12 生产发布签名、L-15 性能剖析、L-16/L-17 UX/i18n 人工审校、L-18 R10 上游 PR 合并顺序。其余 §8 未实现/产品取舍项未在本轮改变。


## 11. 2026-12-21 收尾轮：P2/P3 与 7 项 UNVERIFIED 最终定性

- 逐项去向表见 `15-P2-P3-FINAL-DISPOSITIONS.md`：P2 未解决 `p2Open=82` 中，**已关闭（验证通过）51 项**（原环境受限 43 项 + W02/W08/W09/W13/W14/W16 6 项 + GO05/06/07 3 项 Go 独有 + P11 本轮修复）、**需条件 11 项**、**不做（用户确认）20 项**（含原待决策 G14/W01）、**发布边界 R07**：用户确认不发 Go 正式版、可发 RC 版；P3 9 项：已关闭 4（GO04/GO09/GO10/GO12）、需条件 3（GO01/GO02/GO03）、不做 2（N11/R11）。
- R10 已关闭：main@5889e603 并入 #200/#202 后 pin（schemaVersion 2，bundle sha256 `c1122311…a9`）/bundle/PROVENANCE（rillMl 1.10.0、canonicalCommit `e848ed00…`）/`verify_rill_host_contract.py` PASS 一致，p1Open 0。
- 7 项 UNVERIFIED 定性（证据 `evidence/round-20261221-t02-w02-rill.txt`）：
  - T02：**仿真环境**（Pebble 自编译+自签 CA+Docker DNS）签发/强制续期/默认窗口续期/跳过续期通过；CLI 无 revoke、clear 未测、非真实公网 CA → 转 PARTIAL（需条件：真实域名+公网 CA）。
  - W02：**仿真环境**单 Ed25519 临时密钥签名→apply→篡改拒签→坏二进制回滚→降级拒绝闭环通过（密钥指纹 SPKI SHA256 `59221067…97bf`，不入库已清理）；代码路径 FULL_EQUIVALENT，生产密钥长期托管仍需用户决策。
  - W08/W09/W13/W14/W16：**虚拟环境**（arm64 Ubuntu24.04 systemd 容器）+ **真实 Rill canonical 1.10.0 bundle/native zig 资产**（native `implementation.json` buildCommit `193f26a4`、10 个二进制、7 个 systemd 单元）安装、mode 切换、verify/diagnose/timeline、route-stage/auto/fuse-ack（boundedAuto 未释放按契约 exit 64）、升级保留模式、两阶段卸载/重装全部通过 → FULL_EQUIVALENT。
- 真实 Nginx/GeoData/iftop（虚拟容器内真实二进制，证据 `evidence/round-20261221-nginx-geodata.txt`）：nginx 1.30.9 下 TLS ws 与 reality-nginx 安装 `nginxVerified=True`；decoy 需托管 `/usr/local/nginx` prefix 未通过（需条件）；真实 Loyalsoldier GeoData + xray 26.11.9：17 条规则 dry-run 成功，`geosite:ru` 等非 cn 标签在当前真实 `geosite.dat` 不存在被 xray -test 拒绝，Bash `traffic_blocker.sh` 同样使用 `geosite:<cc>`（同源限制，非回归）；`geoip:ru/ir/cn` 与 `geosite:cn/category-ads-all` 通过；iftop 可安装但 Go 无集成（不做）。
- P11 已关闭（分支修复 68cb216ad）：`--rewrite-config` 模式切换复用旧 email/UUID 与 ws/grpc/xhttp path/serviceName，显式参数优先；回归 `TestRewriteConfigReusesIdentityFromExistingRuntime` 通过，矩阵更新为 FULL_EQUIVALENT。
- `go test -race -count=1 ./...` 已在容器 `golang:1.27.4-bookworm`（gcc 12.2.0）补齐通过（exit 0，无 DATA RACE），见 `evidence/round-20261221-p11-race.txt`；此前 `race-blocker.txt` 仅代表本机无 C 工具链。
- 用户最终决策（2026-12-21）：**真实公网/必须依赖真实环境的外部项不再补测**（豁免记录于 14）；生产签名已内嵌公钥并配置 GitHub 签名 secrets，长期托管方式不再作为阻塞；G14/W01 接受不做；**不发 Go 正式版，但可发 RC 版**。
- 仍存在的能力缺口/条件：RC 不追求项为真实公网 ACME 与 DNS-01/EAB（T02/T05/T06）、真实公网数据面、真实 Bash 存量迁移环境（R12）、decoy 托管 Nginx 全产物（N07）、真实 GeoData 下非 cn geosite 标签（S13/S14，与 Bash 同源限制）等；仿真/虚拟环境结论均已在 15 与证据文件中标注。
