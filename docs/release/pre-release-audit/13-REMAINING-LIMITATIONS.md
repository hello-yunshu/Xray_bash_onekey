# 13 — 剩余限制与未验证项（Remaining Limitations）

> 原则：本环境（Debian 13 容器，uid=1000 + sudo，**无 Docker/podman、无 nginx、无 qrencode、无 systemd（offline）**，无公网 CA/真实 VPS/arm64 实机/生产签名私钥）无法验证的专项**逐项列此**并标 UNVERIFIED，不伪造通过、不计入矩阵通过数。
> 条目前标注：`公开/生产专项`、`宿主能力`、`环境工具`、`未修复功能`。解除条件给出复测方法。

## 1. 宿主/服务集成类（本机无法真实运行）

| 编号 | 项目 | 受限原因 | 当前状态/影响 | 解除条件（复测方法） |
|---|---|---|---|---|
| L-01 | 真实 systemd 服务（xray/nginx/fail2ban/timer）安装、启动、重启持久化、失败回滚 | 本机 systemd offline（容器无 PID1 systemd） | G15/S12/T09/W07/W08/W09/W17/I01/I04/I05/I07/I09/N01–N03/N05 等 UNVERIFIED；沙箱 `--no-service` 仅验证文件/配置 | 在带 systemd 的 Debian 13/Ubuntu 24.04 VM 运行真实安装/重启/故障注入并用 `systemctl`/journal 证据 |
| L-02 | 真实 Nginx 编译产物/安装/`nginx -t`/reload/stream SNI/decoy/权限分层 | 无 nginx 二进制与预编译包缓存；无网络下载 | N01–N03/N05/N08/N12/N13/I01/I04/I05/I07/I09、F04 本地 `UNSUPPORTED_ENVIRONMENT`；N08 decoy MISSING；N05 历史 F01 非当前 head | 提供真实 nginx（或离线缓存），运行 `nginx -t`、reload、stream 握手与 SNI Guard 负例，验证权限 `root:idleleo-nginx` |
| L-03 | 真实 fail2ban jail/filter/服务/封禁解封 | 无 fail2ban 包与 systemd；F20 需真实容器 | S04–S12/S15/S16(部分) UNVERIFIED；模块启停/自定义规则缺失（P2）；F20 历史有 `check(True)` 弱断言 | 在 Debian VM 安装 fail2ban 1.1.x，触发 sshd/nginx 日志封禁→解封→trust，检查 jail/filter 生效 |
| L-04 | 真实 netfilter/iptables/ip6tables 基线同步与托管端口回滚 | 容器无 `CAP_NET_ADMIN`/真实内核规则（未验证；工作流称容器但本地不可复现） | S01–S03、U08/S13 部分 UNVERIFIED | 在隔离 VM 以 root 实际 apply/rollback，用 `iptables-save`/`ip6tables-save` diff 断言 |
| L-05 | 真实 TCP BBR+fq 内核参数、重启持久化、回滚 | 容器内核共享，不能修改宿主 sysctl | S16/GO06/F25 夹具通过但真实内核 UNVERIFIED | 隔离 VM 应用 `tcp apply --confirm`、重启、`sysctl net.ipv4.tcp_congestion_control` 验证、rollback |
| L-06 | Docker 镜像构建与运行（多架构产品镜像/entrypoint/卷/重启自启） | 本机无 Docker/podman | R01–R03、GO12 容器实际运行 UNVERIFIED；本轮仅静态补卷（Dockerfile/Compose 哈希见 final-hashes） | 在 Docker 主机/VM 构建 `docker/Dockerfile`、运行 `container up/down/status`、升级保留配置、重启自启与卸载幂等，并验证新卷持久化 |
| L-07 | 真实 Rill/RillML 运行时（bundle/systemd/agent/两阶段卸载/健康检查） | 无真实 Rill bundle/manager/systemd；F22 用假 manager | W07–W14/W16、GO07(部分) UNVERIFIED；RillML 规范缺失（P1）；pin/trust 组合与 `Installed()` 语义、卸载两阶段协议未修（P1） | 使用真实 canonical bundle（同步 #202/#200）在 VM 安装/升级/降级/observe-only/卸载/故障注入并核对 journal/pin/健康状态 |
| L-08 | 真实 Bash 存量→Go bridge 迁移端到端（acme.sh/cron/Nginx/Rill 安装态） | 本机无 systemd/nginx/acme.sh/Bash 真实安装；历史 Phase 03 证据绑定旧 head | GO08/R12/F19 合成/单测通过但真实迁移 UNVERIFIED；ACME 账号路径已修但未实测账号连续性 | 在隔离 VM 用 v3.3.6/main Bash 真实安装后执行 `bridge audit/prepare/activate`，校验配置/用户/证书/ACME/cron/Rill 连续性，执行 deactivate/recover 故障注入 |

## 2. 网络/公网/证书类（生产专项）

| 编号 | 项目 | 受限原因 | 当前状态/影响 | 解除条件 |
|---|---|---|---|---|
| L-09 | 真实公共 CA HTTP-01/DNS-01/EAB 签发、续期、失败保留旧证书、Hook、TSIG/RFC2136、EAB（ZeroSSL/私有 CA） | 无公网域名/CA 账号/隔离 VPS；容器无公网入站 80/443 | T02/T07–T10/T14/GO01–GO03 UNVERIFIED；仅有进程内 ACME 单测与历史 Pebble（非当前 head，`pebble:latest` 未固定） | 在隔离 VPS + 可解析域名运行真实 Let's Encrypt 测试/生产与 DNS-01 exec/RFC2136，验证订单/链/续期/回滚与 TSIG/EAB 脱敏；Pebble 固定镜像版本重跑 |
| L-10 | CI 工作流 artifact 内容与 `check_preview_gate.py --only` 实际入参、断言强度核验 | 本环境无 GitHub 网络/artifact 下载权限；无法确认 #201 head 的 8 个成功运行是否实际执行全部夹具、是否传入 `--only` 子集、qualification artifact 的具体断言 | qualification/preview 绿灯只证明工作流通过，不能证明业务门禁；见 11 §1–§2 | 下载当前 head 的 GitHub Actions artifacts，核对每个 workflow 的命令行参数（禁止 `--only`）、夹具清单与 `baseline-compare` 缺口，并纳入 release gate 强校验 |
| L-11 | 公网节点真实 `xray -test` 之外的数据面通信（Reality/ws/gRPC/xHTTP/ws+xhttp/TLS 客户端握手、SNI Guard、CDN/中转、双机 relay、netem 弱网） | 无真实客户端/公网/VM 双机；历史 F01 日志缺失且非当前 head | I01/I04/I05/I09/N05/F01/relay UNVERIFIED；本轮仅 `xray -test` 语法/字段验证与本地生成验证 | 双 VM/公网两节点：真实 Xray 客户端握手、HTTP 目标命中次数、负向 SNI/shortId 拒绝、netem 延迟/丢包恢复、relay 6 步 |
| L-12 | 公开 Release 签名、生产 Ed25519 私钥/密钥轮换、正式 tag/Release 资产、校验和/qualification 资产发布 | 硬边界禁止使用生产私钥/发 Release/打 tag/合并 main；Go Release 尚无资产 | W01/W02/GO05/R07/P1-11 类签名/发布 UNVERIFIED；历史 RC 产物未签名且绑定旧提交 | 由持钥人按 signing-handoff 离线签名+preflight；通过受保护 CI 在合并后产出发布资格；发布后校验资产命名/SHA256/manifest/签名 |

## 3. 多架构/构建/工具链类

| 编号 | 项目 | 受限原因 | 当前状态/影响 | 解除条件 |
|---|---|---|---|---|
| L-13 | arm64/多架构真实运行 | 本机 x86_64，无 arm64 实机/QEMU 模拟本轮也未重跑（历史 `p1-04-arm64` 缺 `arm64-run.log` 且为 QEMU 模拟） | P1-04 类 UNVERIFIED；不能宣称 arm64 通过 | 交叉构建后在 arm64 VM/实机运行 version/help/install/generate/backup 等并保存完整日志与 checksum |
| L-14 | Go 工具链基线差异：`go.mod`/CI 要求 Go 1.27.4，团队画像写 Go 1.23 | 环境实际 Go 1.27.4；本轮未改 `go.mod`（锁定版本边界） | 构建/测试均在 1.27.4 通过，但与团队画像不一致，需基线负责人确认（P3/O-17） | 负责人确认升级画像至 1.27.4 或评估回退兼容性（需按锁文件/CI 规则） |
| L-15 | 性能子进程/系统调用剖析、Bash 配置生成/用户/分享/备份性能对比 | `strace`/`/usr/bin/time`/`perf` 未安装；Bash 非破坏性入口不可得 | 10 中已标 N/A：无 fork/exec 计数、无 Bash 配置生成/规模对比；Go 启动/菜单/生成/规模/回滚已实测 | 安装 perf/strace 后在同等隔离环境采集系统调用/子进程与 Bash 对应路径（需完整 Bash 状态与清理） |

## 4. UX/i18n/可访问性未覆盖

| 编号 | 项目 | 受限原因 | 当前状态 | 解除条件 |
|---|---|---|---|---|
| L-16 | 视觉像素级布局/颜色对比度/真实 RTL 浏览器或终端重排 | 无桌面/截图对比环境；PTY 只做字符宽度与文本完整性 | 216 例宽度/格式/替换符通过，RTL 内容完整但 bidi 视觉未验证 | 在真实终端（含 RTL 双向设置、屏幕阅读器/色彩对比检测）人工复核并截图存档 |
| L-17 | 6 语言母语语义/术语质量审校 | 自动审计仅能检查缺失/空值/占位符/key 泄露；无法判断翻译质量 | 翻译 100% 覆盖、技术术语未误译抽样通过；母语质量未审 | 各语言母语审校（可抽样）并记录术语表 |

## 5. 未修复功能缺口（与 06/09 一致，不属环境限制但未关闭）

| 编号 | 项目 | 影响 | 解除条件 |
|---|---|---|---|
| L-18 | UUIDv5 映射串/派生 UUID（U05/U07） | Bash 默认安装语义缺失，迁移/重置不等价（P1） | 实现 `install_config` 映射串生成/持久化/派生 UUID 及重置规则 + 单测/夹具真实断言 |
| L-19 | Reality 每用户独立 shortId/spiderX 与 `.reality_clients` 联动（U02/U03/U11/U12） | 多用户 Reality 语义不等价，删除残留（P1） | 增删用户时生成/绑定/清理每用户 shortId/spiderX 并维护映射，测试覆盖 |
| L-20 | 自定义证书 `.user-managed` 自动标记与续期保护（T01/T08/T11/C13） | 可能覆盖用户证书（P1 数据风险） | 安装/接管自定义证书时写标记，renew/schedule 拒绝覆盖并单测/夹具验证 |
| L-21 | stats/api 自动配置与启用/禁用命令/菜单（G05/G06） | 新装统计不可用（P1） | 生成默认 loopback stats/api 或提供 `xray stats enable/disable`，`stats` 实测可读 |
| L-22 | Rill 菜单入口与 RillML 全生命周期（M18/W12）及 Rill pin/trust/两阶段卸载（W10/W11/W15） | 功能缺失与供应链/恢复风险（P1） | 补齐菜单/命令与 canonical pin 同步（#200/#202）、统一 pin/trust 组合验证、intent/observe-only/host 校验协议 |
| L-23 | 备份范围全覆盖 + restore `--yes`/权限下限（G12/G13） | 异地恢复不完整、误恢复风险（P1 REGRESSION） | 纳入 Nginx 树/二进制/systemd/root crontab/scripts 或明确分层方案；实现确认与 0600/0640 权限下限 |
| L-24 | 默认随机路径（I13）、首启安装向导 5 方案/TLS 自动证书（M03–M07/I07） | 隐私/指纹与易用性差异（P1） | 对齐 Bash 随机路径与向导分支/证书流程，补齐菜单路由测试 |
| L-25 | 旧 Bash CLI flags 兼容映射与完整 `--help` 参数表（C01–C06/C23/R11） | 迁移可用性/可发现性（P1/P2） | 增加旧 flags 映射或明确迁移提示；各子命令输出参数/默认值/安全条件 |
| L-26 | 自动更新覆盖 Xray/Nginx/脚本（W03/C10） | 无人值守更新退化（P1 REGRESSION） | 调度器统一调用组件更新并保留回滚/签名验证 |
| L-27 | decoy 伪装站生成（N08）、GeoData 旧迁移/版本校验（G01/G02/G04）、fail2ban 模块/自定义规则、流量拦截预设/卸载残留（S07/S08/S11/S14/S15）、bridge audit fragments 误判（O-13） | P2 能力/清理差异 | 按 06/09 清单逐项实现并补夹具断言 |

## 6. 外部仓库/未合并更新与发布流程待办

| 编号 | 项目 | 状态 | 解除条件 |
|---|---|---|---|
| L-28 | PR #200（Bash 3.3.7 + RillML 1.10）、PR #202（canonical 1.0.1 / `e41f6fc`）未合并；Go 候选 `RILL_CANONICAL_PIN.json`/`HOST_CONTRACT.json`/bundle 落后；main `Sync Rill Canonical` 持续 failure | 集成风险（R10/P1） | 维护者决定合并顺序（#202/#200）并同步 Go 候选 pin/bundle/HOST_CONTRACT 后重跑 Rill/桥接验证 |
| L-29 | PR #201 仍为 draft/open；未合并 main、未发布 | 流程边界（硬边界要求） | 审计/修复结论由维护者评审后按受保护 PR 流程合并、签名发布；本轮不越权 |
| L-30 | 历史验收文档/证据与当前 head 不一致（65 文件缺失、旧 commit/binary、P1-02/P1-12 矛盾、Pebble `:latest`、F20 `check(True)`） | 见 11 | 按 11 §4 重建当前 head 证据、补全 checksums、修复门禁断言与文档一致性 |

## 7. 未验证项对裁决的影响

- 上述 L-01–L-17（环境/公网/宿主/工具）标 UNVERIFIED，**不计入通过**；解除前不能声明对应功能已验收。
- L-18–L-27 为已确认的未修复功能/安全缺口（多数 P1），L-28–L-30 为集成/流程/证据问题；与 `06-REGRESSIONS.md`、`09-RELIABILITY-SECURITY.md`、`11-TEST-INTEGRITY.md` 共同构成 `14-RELEASE-READINESS.md` 的 NO-GO 依据。
