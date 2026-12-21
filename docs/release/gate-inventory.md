# 发布门禁清点与可执行证据台账（2026-12-18）

> 对象：`tests/go-parity/parity/scripts/check_release_gate.py` 的 28 项功能门禁，
> 以及历史上被记为“22 个功能缺执行器”的缺口项。
>
> **门禁判据一个字未改**：`git diff 163865b26..HEAD -- tests/go-parity/parity/scripts/check_release_gate.py
> tests/go-parity/parity/cases/feature_contracts.json` 为空。本文件只记录“执行到哪一步、证据在哪、还缺什么”。
>
> 证据目录：`tests/go-parity/evidence/gate-inventory-20261218/`
> 产品代码：`2f25ba361`（VM 内源码构建的二进制 `5a02bff1…`）。之后到 HEAD 的差异只有
> `internal/release/signature.go` 注释、docs、dist 与 `run_gate_inventory.py` 的 F17 分类，
> 无产品逻辑改动（已用 `git diff --stat 2f25ba361..HEAD` 核对）。

> **2026-12-20 RC 复验更新**：上一轮产品提交 `e4067146c` 上 28 项全部 **PASS（28 / FAIL 0 /
> BLOCKED 0）**，证据 `tests/go-parity/evidence/rc-20261220/gate/`。
>
> **2026-12-20 第二轮收尾（最终）**：产品提交 `1c05b26a831fc9781aadf2a791ef3b5522304c37`
> 上 28 项再次干净顺序单次重跑 **PASS（28 / FAIL 0 / BLOCKED 0）**，证据
> `tests/go-parity/evidence/rc-final-20261220/gate/`（`summary.json`：
> `productCommit=1c05b26a8…`、VM 二进制 `88c683fb…`、`vcs.modified=false`、固定 Bash oracle
> `3b2a5045…`）。下文第 0–8 节保留 2026-12-18 的历史清点与原始失败记录（26 PASS / 2 FAIL）；
> F01/F20 的根因、修复与连续复验证据见第 9 节。新旧验收口径的统一矩阵与 P1/P2 专项见
> [RC_ACCEPTANCE.md](RC_ACCEPTANCE.md) 与 [RC_AUDIT_OPTIMIZATION.md](RC_AUDIT_OPTIMIZATION.md)。

### 第二轮追加专项（与 28 项门禁独立补充）

| 专项 | 结果 | 证据（`rc-final-20261220/`） |
|---|---|---|
| P1-02 Ubuntu 24.04（真实 systemd 容器）安装→升级→卸载 | 30/0 PASS | `p1-02-ubuntu2404/` |
| P1-04 arm64（`qemu-aarch64-static` 模拟，非实机） | PASS（标注模拟） | `p1-04-arm64/` |
| P1-15 真实 Docker 产品镜像构建/运行 | 39/0 PASS | `p1-15-docker-image/` |
| P1-16 Pebble ACME（EAB/HTTP-01/DNS-01 通配符/续期/失败） | 51/0 PASS | `p1-16-pebble/` |
| P1-11 临时测试密钥签名/篡改拒绝 + 生产私钥签名（2026-12-21 完成） | PASS | `p1-11-signing/`、`production-signing.log` |
| L0 / relay / netem / BBR / Phase 03 | 83/83；6/6；10/10；apply/reboot/rollback；218/0 | `l0/`、`relay-two-node/`、`netem/`、`tcp-bbr/`、`phase03/` |
| 优化前后对比 | 机器命令启动 −62%~−71%、RSS −37%~−38%、并行 2.18×~3.62× | `optimization/startup-memory.json` |

## 0. 结论

| 指标 | 数量 |
|---|---|
| A（纯本地可执行） | 8 |
| B（需 CI / 容器 / VM） | 20 |
| C（真实外部资源，本轮只登记不伪造） | 0 项门禁（见第 4 节：只剩“真实公网”与发布签收） |
| **PASS** | **26** |
| **FAIL** | **2**（F01 Reality 握手、F20 fail2ban 环境假设） |
| **BLOCKED** | **0** |

28 项全部有可重跑的 fixture 执行器，全部在本机 QEMU Debian 13 + systemd 上真跑过，
结果见第 2 节与 `vm-2f25ba3/summary.json`。**没有任何一项以“跳过/环境不可用”记过门。**

## 1. 判据未改动的自证

```console
$ git diff --stat 163865b26..HEAD -- tests/go-parity/parity/scripts/check_release_gate.py \
    tests/go-parity/parity/cases/feature_contracts.json
（无输出）

$ python3 tests/go-parity/parity/scripts/check_release_gate.py \
    --bash-repo /tmp/bashpin --native-go-dir . \
    --require-package github.com/hello-yunshu/Xray_bash_onekey/internal/compat
RELEASE BLOCKED: only a checked CI runner may issue a release qualification result
rc=3
```

说明两件事：

1. 台账里已经没有 `PENDING`（26 `VERIFIED_GO_PARITY` + 2 `APPROVED_SAFE_DIVERGENCE`），
   28 个 `features/Fxx_test.py` 也全部存在。历史报告里的“28 PENDING + 22 缺执行器”
   描述的是旧树；在当前树上，同一判据已经越过那两道检查，只剩“必须由受保护 CI 出结论”。
2. rc=3 是**判据本身的设计**（只允许 CI runner 判定），不是本轮的放行结论。
   本地能做的部分（28 项 fixture、L0、双机 relay、TCP/BBR）已全部跑完并留证。

## 2. 28 项逐条清点

类别定义（与执行器内的 `CLASS` 表一致）：

- **A**：纯本地可执行——单测/集成/构造沙箱根/二进制自检/配置生成/事务回滚，
  只需普通进程与可写临时目录。
- **B**：需要 root、systemd、真实引擎二进制或容器/VM 才能得到真实结论。
- **C**：需要真实外部资源（生产 VPS、公网 CA、外部签收）。本轮 C 类不落在 28 项里，
  见第 4 节。

证据形态统一为 `Fxx/{rc.txt,stdout.txt,stderr.txt,run.json}`，另有各项的原始 JSON/日志
（如 `F01/client.log`、`F12/*acme*`、`F20/observed.json`），目录见
`vm-2f25ba3/`，校验和 `vm-2f25ba3/checksums.sha256`（相对路径，`sha256sum -c` 可执行；
VM 内完整清单另存为 `checksums.vm-full.sha256`）。

| ID | 功能 | 类 | 所需环境 | 期望证据形态 | 当前状态 | 备注 |
|---|---|---|---|---|---|---|
| F01 | Reality 安装与真实握手 | B | root + systemd + xray + curl + 回环出网 | fixture rc/stdout/stderr + `client.log`、`share.json`、`commands.log` | **FAIL** | 握手失败、原因未定位：19 passed / 4 failed，3 次握手均 `curl (56) Connection reset`，末项 `Reality data path works end to end` 失败；同机手工客户端可访问源站（200），说明不是数据面不通。原始日志见 `vm-2f25ba3/F01/`、诊断见 `f01-diagnosis/` |
| F02 | TLS ws/gRPC/xHTTP + 组合安装 | B | root + jq + 真 xray `-test` | 同上 + 生成配置与 `-test` 输出 | PASS | 10.6s |
| F03 | 无 TLS 后端回环监听 | B | root + jq + 真 xray `-test` | 同上 | PASS | 16.2s |
| F04 | Reality 主/次级负载均衡 | B | root + 真 xray `-test` + `nginx -t` | 同上 + nginx 配置 | PASS | 17.0s |
| F05 | 独立中转与字节转发 | B | root + 含 stream 模块的 nginx | 同上 + 中转配置 | PASS | 2.2s；双机拓扑另见 `two-node-relay/` |
| F06 | 用户增删与 UUIDv5 | B | root（标记沙箱根） | 同上 + 用户投影 | PASS | 7.3s |
| F07 | Reality shortId / spiderX 绑定 | A | 沙箱根 | 同上 | PASS | 5.3s |
| F08 | 端口/target/serverNames/SNI Guard 修改 | A | 沙箱根 + 记录 argv 的 stub xray | 同上 + argv 记录 | PASS | 6.6s |
| F09 | Nginx upstream 文件管理 | A | 沙箱根 + `nginx -t` | 同上 + upstream 文件 | PASS | 10.8s |
| F10 | TLS 版本修改 | A | 沙箱根 + `nginx -t` | 同上 | PASS | 6.1s |
| F11 | systemd 状态启停日志 | B | root + systemd + journald | 同上 + journal 片段 | PASS | 16.9s |
| F12 | 证书签发/续期/清理 | B | root + systemd helper + openssl + 进程内 ACME v2 CA | 同上 + ACME 订单/证书/指纹 | PASS | 39.3s；**公网 CA、DNS-01、EAB 未覆盖**，见第 5 节 |
| F13 | Shell/Go 的 Xray/Nginx 更新 | A | 沙箱根 + 回环 HTTP manifest | 同上 + 下载/校验日志 | PASS | 10.2s |
| F14 | 自动更新与 cron | B | root + systemctl + openssl + 回环 release origin | 同上 + 签名 manifest 验证 | PASS | 15.8s |
| F15 | 统计查询/watch/reset 与退出码 | B | root + jq + setpriv + 真 xray StatsService | 同上 | PASS | 31.4s |
| F16 | GeoData 原生热更新与旧任务 | B | root + setpriv + 回环 GeoData origin | 同上 | PASS | 6.6s |
| F17 | IPv4/IPv6 与 A/AAAA 及防火墙 | B | root + 真实 UDP DNS + iptables shim | 同上 | PASS | 33.2s；分类在 `86e5c6a20` 由 A 修为 B（VM 归档 summary 仍显示旧的 A，属标签差异） |
| F18 | 分享链接/二维码/Clash | A | 沙箱根 | 同上 + share/clash 输出 | PASS | 6.1s |
| F19 | 备份/恢复/重配置保留 | B | root（多套 legacy 根） | 同上 + 归档清单 | PASS | 6.1s |
| F20 | Fail2ban 管理与越界清理 | B | root + 真实 `/etc/fail2ban` + `fail2ban-client`，且**不得存在 sshd unit/journal** | 同上 + `observed.json` | **FAIL** | 99 passed / 9 failed：**环境自带 sshd 与断言冲突**。管理器按设计写出 `sshd.local`、状态多出 `sshd` jail，而断言要求“无 SSH unit 时跳过”；host 复跑 107 passed / 1 failed，同一原因。产品行为本身正确，是环境假设不满足 |
| F21 | 流量阻断和自定义路由 | B | root + systemd + 真 xray | 同上 | PASS | 46.8s |
| F22 | Rill 观察/授权/诊断/卸载 | B | root + bash + jq + setpriv | 同上 | PASS | 6.9s |
| F23 | 多语言 TTY 与窄屏 | A | 沙箱根（六套 .mo） | 同上 | PASS | 16.6s |
| F24 | Docker 入口与服务 | A | 沙箱根 | 同上 + 入口契约输出 | PASS | 4.6s；**无 docker daemon 环境，未跑真实镜像** |
| F25 | TCP 优化与测速（可选去留） | B | root + setpriv（沙箱 `/proc/sys`） | 同上 | PASS | 7.0s；另见 `tcp-bbr/` 的真实 apply→冷启动→rollback |
| F26 | 废弃 XTLS ONLY 识别 | B | root（legacy 根） | 同上 | PASS | 1.5s |
| F27 | 旧 CLI flag 兼容与退出码 | B | root（沙箱根） | 同上 | PASS | 3.2s |
| F28 | 运行态与分享信息离线显示 | B | root + 真 xray 二进制 | 同上 | PASS | 1.7s |

聚合：`vm-2f25ba3/summary.md`（`PASS=26 FAIL=2 BLOCKED=0`）。

## 3. 历史“22 个缺执行器”对账

基线（`KNOWN_LIMITATIONS.md` 第 7 节记录的旧状态）只有 6 个执行器：
F01、F05、F11、F26、F27、F28。缺的 22 个与当前状态：

| 缺口项 | 现在 | 证据 |
|---|---|---|
| F02 F03 F04 | 已实现并通过 | `vm-2f25ba3/F02..F04/` |
| F06 F07 F08 F09 F10 | 已实现并通过 | `vm-2f25ba3/F06..F10/` |
| F12 F13 F14 F15 F16 F17 | 已实现并通过 | `vm-2f25ba3/F12..F17/` |
| F18 F19 | 已实现并通过 | `vm-2f25ba3/F18..F19/` |
| F20 | 已实现，**环境性 FAIL** | `vm-2f25ba3/F20/`、`host-f20/` |
| F21 F22 | 已实现并通过 | `vm-2f25ba3/F21..F22/` |
| F23 F24 | 已实现并通过 | `vm-2f25ba3/F23..F24/` |
| F25 | 已实现并通过 | `vm-2f25ba3/F25/`、`tcp-bbr/` |

即：22 个缺口执行器全部落地（`features/Fxx_test.py` 均有内容，非 `exit(0)` 空壳；
最小 6.3 KB、最大 46.7 KB），没有一项靠改台账状态过关。

## 4. C 类：只剩“真实公网”与发布签收

| 项 | 缺什么 | 由谁提供 | 拿到后怎么执行 |
|---|---|---|---|
| 公网 CA 真实签发/续签（F12 的公网部分） | 可解析域名 + 可达 ACME 目录 | 用户/运维 | 在隔离 VPS 上 `idleleo xray cert issue --domain …`，保存订单/证书/`openssl s_client` 链与到期时间 |
| 公网 DNS-01 / EAB | 支持 TXT 的权威 DNS、CA 的 EAB 凭据 | 用户/运维 | 现产品仅有 HTTP-01+webroot；DNS-01/EAB 属未实现能力，不是环境缺口 |
| 真实 VPS / 云镜像 / 公网内核与防火墙 | 一台可重装的隔离主机 | 用户/运维 | 按 `docs/release/MIGRATION_E2E_RESULTS.md` 的矩阵重跑同一 E2E，记录 commit/时间戳/原始日志 |
| 公网链路吞吐（BBR 绝对值） | 两端公网主机 + 真实 RTT/丢包 | 用户/运维 | `iperf3` 双向 + `tc qdisc` 对照，cubic/bbr 各 3 轮 |
| owner 18 屏签收 | 人工逐屏确认 | owner | 按验收清单逐屏签字，附截图与 commit |
| OPS 重签（release manifest 候选项刷新） | 受保护流水线 + 已配置的 CI secret | 运维/OPS | 28 项全绿后由 `publish-go-bridge.yml` 重新生成并签名，仓库只留模板 |
| 生产 Ed25519 私钥签名 | 私钥在本机 | **已于 2026-12-21 完成** | 见 `docs/release/signing-handoff.md`：制品清单、逐条签名命令、只凭公钥的验签命令；未签名包 `dist/signing-handoff-2f25ba3/` 仅作历史留档 |

签名不再算本侧阻断项：缺的是“用户执行”这一步，不是环境或代码。

## 5. 模拟环境等价性（逐条写清差在哪）

| 门禁项 | 用什么替代 | 与真实环境的差别 | 仍然不覆盖的结论 |
|---|---|---|---|
| F01/F11/F12/F14/F15/F16/F19/F21/F22/F25/F27/F28 | QEMU Debian 13 (trixie) + systemd 257，root，4 vCPU，xray 26.11.9、nginx、fail2ban、openssl、setpriv | TCG 模拟 CPU 明显慢于物理机；网络是 slirp NAT；没有云厂商镜像/内核参数 | 真实公网延迟与丢包下的 Reality 握手、宿主重启后的自启、特定发行版内核差异 |
| F05（中转） | 两台 QEMU：node-a 源站 + node-b 受管 nginx stream 中转，宿主回环转发把两者接通 | 两个独立内核、真实 TCP、真实字节；但共享宿主 CPU/网卡，不是真实交换网络 | 跨机房时延、ISP 过滤、中转侧真实证书 |
| F12（ACME） | fixture 内的进程内 ACME v2 CA（HTTP-01，回环 webroot） | 不是 Pebble 容器；不是公网 CA；无 DNS-01、无 EAB | 公网 CA 的速率限制/策略、DNS-01 传播、EAB 绑定 |
| F25 / BBR | QEMU 内同机 cubic↔bbr 对比 + `tcp apply`→重启→`tcp rollback` | 回环链路不构成瓶颈：cubic 107.7/107.8 MB/s vs bbr 104.7/105.8 MB/s，差异 <3%，**不可当作 BBR 增益结论**；但 sysctl 生效、`/etc/sysctl.d/90-idleleo-tcp.conf` 冷启动持久化、回滚复原都是真实的 | 公网 RTT/丢包下的吞吐增益、多流竞争、qdisc 在真实网卡上的行为 |
| F24（Docker） | 沙箱根 + 入口契约断言 | 本沙箱无 docker daemon，未构建/运行真实镜像 | 镜像体积、entrypoint 在真实容器内的 PID1 行为、卷权限 |
| F20（fail2ban） | 真实 `/etc/fail2ban` + `fail2ban-client`（VM 与宿主各一次） | 两个环境都带 `sshd` unit/journal，而断言要求“无 SSH unit”的干净环境 | 干净容器内的 4-jail 断言；本环境无法提供（无 docker） |

BBR 原始日志：`tcp-bbr/throughput-loopback.log`、`tcp-bbr/apply.log`、
`tcp-bbr/after-reboot.log`、`tcp-bbr/rollback.log`。

## 6. 重跑入口（每项都可重跑）

```console
# 28 项全量（在目标机以 root 执行；产物写 JSON + 原始日志 + 相对路径校验和）
python3 tests/go-parity/parity/scripts/run_gate_inventory.py \
  --go-bin dist/signing-handoff-2f25ba3/idleleo-linux-amd64 \
  --product-commit 2f25ba361 \
  --bash-repo /tmp/bashpin \
  --out /tmp/gates/run-$(date +%Y%m%d-%H%M)

# 单项
python3 tests/go-parity/parity/scripts/run_gate_inventory.py \
  --go-bin … --product-commit 2f25ba361 --bash-repo /tmp/bashpin \
  --only F01,F20 --out /tmp/gates/only

# L0 功能对等（固定 Bash oracle + 源码构建 Go）
python3 tests/go-parity/parity/scripts/run_parity.py --bash-repo /tmp/bashpin \
  --require-live --native-go-dir . --native-package ./cmd/parity-adapter \
  --require-package github.com/hello-yunshu/Xray_bash_onekey/internal/compat \
  --require-native-l0 --evidence /tmp/gates/l0

# 双机 relay（需两台可达 SSH 的主机）
SSH_A=… SSH_B=… IDLELEO_B=… RELAY_TARGET=… RELAY_URL=… OUT=/tmp/gates/relay \
  tests/go-parity/parity/scripts/run_two_node_relay.sh

# 发布门禁（只在受保护 CI 内可出结论）
python3 tests/go-parity/parity/scripts/check_release_gate.py \
  --bash-repo … --native-go-dir … \
  --require-package github.com/hello-yunshu/Xray_bash_onekey/internal/service \
  --adapter-require-package github.com/hello-yunshu/Xray_bash_onekey/internal/compat
```

执行器语义：退出码 `0` 全 PASS、`1` 有 FAIL、`4` 有 BLOCKED 且无 FAIL；
`BLOCKED` 永远不算通过。

## 7. L0 与产品级补充证据

| 证据 | 结果 | 位置 |
|---|---|---|
| L0 功能对等（83 例，固定 oracle `3b2a5045…` / `install.sh a8e4d850…`） | 83/83 PASS，`LIVE_PINNED_CLEAN`，`native_l0_only=true` | `l0/functional_parity.json`（`4ef05bb36`）与 `l0-head/functional_parity.json`（HEAD `83f0b25b2`，同样 83/83） |
| 双机 relay（origin→转发→中断→恢复→reload） | 6 步全 PASS，`failedSteps=0` | `two-node-relay/summary.json`、`operator.log` |
| `tcp apply --profile bbr-fq --confirm` | changed=true，`fq`+`bbr` 生效 | `tcp-bbr/apply.log` |
| 冷启动持久化（VM 重启） | 重启后仍 `bbr`/`fq`，受管文件 `90-idleleo-tcp.conf` 存在 | `tcp-bbr/after-reboot.log` |
| `tcp rollback` | 恢复 `cubic`/`fq_codel`，受管文件删除 | `tcp-bbr/rollback.log` |
| 非 root 宿主 A 类复跑 | F07/F08/F18 PASS；F09/F10/F13/F23/F24 因宿主 nginx 布局与权限失败 | `host-a-nonroot/summary.md`（仅作差异记录，结论以 VM 为准） |

## 8. 剩余阻断的最小集合

1. **F01**：Reality 握手在 QEMU/slirp 下三次均 `Connection reset`。同一 VM 内手工装客户端访问
   `http://example.com/`（`/etc/hosts` 指向本机源站）可拿到 200，说明数据面本身通；
   fixture 驱动的握手仍失败，尚未定位。需要的证据形态：能复现问题的最小 Reality 客户端日志 +
   服务端 `xray -test`/journal 片段（`f01-diagnosis/` 已保留三轮原始摘要）。这一项在真实公网
   环境下也必须重跑。
2. **F20**：断言要求“无 sshd unit/journal”的干净 fail2ban 环境；当前 VM 与宿主都自带 sshd。
   需要的环境形态：不含 sshd 的容器镜像（本沙箱无 docker daemon）。产品行为本身正确
   （有 SSH 时写 `sshd.local`），是环境假设不满足。

这两项之外，28 项中 26 项 PASS、0 BLOCKED；L0 83/83、双机 relay 6/6、TCP/BBR 事务链全通。
签名与外部资源按第 4 节交给用户/运维执行，不属于本侧可自动化部分。

## 9. 2026-12-20 RC 最终复验（F01 / F20 闭环）

### 9.1 绑定与环境

| 项 | 值 |
|---|---|
| 分支 | `work/go-hardening-parity-20261119` |
| 产品提交 | `e4067146c68209cdecdb0e1487bb92daa69c7261` |
| VM 验收二进制 | `/srv/gate/bin/idleleo`，SHA-256 `d67757c5a964d533f8ddcbe55526f950e4a1c8b676fb93fc3543e9753fb39038`（`vcs.modified=false`） |
| Bash oracle | `3b2a5045fec4535e189a0b25ca27dc534945bab5` / `install.sh a8e4d850…358c` |
| 执行环境 | QEMU Debian 13 (trixie)，systemd 257，root，4 vCPU，xray 26.10.31，nginx 1.26.3，fail2ban 1.1.0 |
| 证据 | `tests/go-parity/evidence/rc-20261220/gate/`（`summary.md/json`、逐项原始输出；全量清单 `checksums.vm-full.sha256`） |

**结果：`PASS=28 FAIL=0 BLOCKED=0`**。各门禁退出码均为 `0`，没有 `BLOCKED`、没有跳过。
判据仍未被修改：本轮对 `tests/go-parity/parity/scripts/check_release_gate.py` 与
`tests/go-parity/parity/cases/feature_contracts.json` 无改动（26 `VERIFIED_GO_PARITY` +
2 `APPROVED_SAFE_DIVERGENCE`）。`run_gate_inventory.py` 只产出证据，不授予发布权限。

### 9.2 F01 Reality 根因、修复与证据

**根因（测试框架/隔离环境假设，而非产品数据面缺陷）**

- 旧夹具 `xray install --mode reality --domain example.com` 未传 `--target`，生成的目标
  回落为 `example.com:443`。隔离 VM 没有公网出口，Reality 服务端向目标握手的连接在
  DNS/TCP/TLS 阶段超时（`curl --socks5-hostname` 三次均在 15s 后超时；历史版本报
  Connection reset/超时），因此不是 Go 配置生成或 Xray 数据面故障。
- 复现证据：`tests/go-parity/evidence/rc-20261220/f01-root-cause/`（旧夹具运行日志：
  `curl (28) Operation timed out after 15002ms`，`fixture-result.json` 19 passed / 4 failed）。
- 同一 VM 内手工客户端访问本地 HTTP 源站返回 200 只能证明本地 HTTP 可达，不能证明
  Reality 目标可用，故旧结论“数据面本身通”是误判。

**修复（自包含、无公网依赖的端到端）**

`tests/go-parity/parity/features/F01_test.py` 改为自带本地环境：

1. 在 `/tmp/f01-pki-*` 生成临时 CA + 服务器证书（SAN `example.com`、`127.0.0.1`），
   CA 仅临时安装到系统信任并在退出时恢复；
2. 启动本地 TLS 1.3 目标 `127.0.0.1:18443`（记录 SNI 与握手结果）和本地 HTTP 源站
   `127.0.0.1:18080`（记录命中路径与次数）；
3. 安装命令显式指定 `--target 127.0.0.1:18443 --port 8443`，仍执行真实 `idleleo xray
   install --mode reality --container --json`、真实 systemd 启动与 `xray -test`；
4. 客户端使用真实 Xray SOCKS5（`127.0.0.1:10808`）访问唯一探针路径
   `/f01-probe-<token>`，断言：HTTP 200 且响应体正确；HTTP 源站日志**恰好命中 1 次**
   且路径为探针路径；服务端 access log 出现 `127.0.0.1:18080`；TLS 目标日志出现
   `tls handshake ok` 且 SNI=`example.com`；客户端日志包含入站记录——证明流量确实经过
   被测 Reality 服务与目标，而不是直接访问源站；
5. 负向控制（`negative-controls.json`）：错误 publicKey、错误 shortId、错误 serverName
   都必须被拒绝（`curl rc=56 / status=000`），且源站命中数为 0。

**稳定性证据**

- 全量门禁中的 F01：`33 passed, 0 failed, 48.58s`（`rc-20261220/gate/F01/`）；
- 修复后连续三轮：`f01-stability/r1` 33/0/48.01s、`r2` 33/0/43.24s、`r3` 33/0/44.99s；
- 每轮均保存 `handshake-evidence.json`、`negative-controls.json`、`config-redacted.json`
  （私钥已脱敏）、`client.log`、`target-tls.log`、`origin-http.log`。

**范围声明**：以上是隔离 QEMU VM + 本地 CA/目标/源站的真实 Xray 端到端握手，不是公网
Reality 连通性验证；公网专项登记为 P2 `DEFERRED`（见 RC_ACCEPTANCE.md）。

### 9.3 F20 fail2ban 根因、修复与双环境覆盖

旧门禁有两个独立问题：

1. **环境假设**：旧夹具断言“环境必须无 sshd unit/journal”，但 VM 与宿主都自带 sshd，
   且 Debian 13 的 `/etc/fail2ban/jail.d/defaults-debian.conf` 已启用 `[sshd]`。
2. **测试竞态**：Bash 基线直接调用真实 `systemctl restart fail2ban` 并写
   `Restart=on-failure` drop-in；随后夹具对 `/etc/fail2ban` 执行 `rmtree+copytree`，与
   systemd 启动/自动重启冲突（日志出现 `Found no accessible config files`）。Go 重启后
   夹具在 daemon 尚未监听时调用 `fail2ban-client -x start`，把第二份配置流强制发给
   已运行的 server，触发 `DuplicateJailException('sshd')` 并留下 0 个 jail。

**修复内容**

- 产品代码 [`internal/deploy/fail2ban.go`](../../internal/deploy/fail2ban.go)：
  - 与 Bash 对齐：sshd jail 需要“存在 active ssh/sshd unit **且** journald 可读”，新增
    `sshJournalReadable` 检查（systemd 不可读 SSH 日志时跳过并给出原因）；
  - 若包内 `jail.d` 已有 `[sshd]`（Debian `defaults-debian.conf`），复用包定义并返回
    `sshd jail already defined in …; reusing the package definition`，不重复写
    `sshd.local`。
- 单测 [`internal/deploy/fail2ban_env_test.go`](../../internal/deploy/fail2ban_env_test.go)
  （9 类确定性场景，见 9.4）。
- 夹具 [`tests/go-parity/parity/features/F20_test.py`](../../tests/go-parity/parity/features/F20_test.py)：
  - 按真实环境计算 `sshdEnvironment` 并分支断言，不再要求用户提供无 sshd 服务器；
  - Bash 基线只桩掉写操作型 `systemctl`（`daemon-reload/enable/restart`），
    `is-active/is-enabled` 仍真实执行；
  - 快照/恢复前先停止并等待 `fail2ban-server` 退出；去掉会污染运行态的重启；
  - S3 改为有界轮询 `fail2ban-client ping`，必要时 `systemctl start fail2ban` 或普通
    `fail2ban-client start`，永不使用 `-x start` 强制重放配置；
  - 原有断言（5 个 jail、ban/unban、trust IPv4/IPv6、jail 开关、卸载保留外部配置、
    幂等）全部保留，并新增“daemon 就绪”证据；Bash/Go 对比中 `sshd.local` 的分支差异
    记为 `approved-difference`（Bash 写重复 `[sshd]`，Go 复用包定义）。

**实测证据**

| 环境 | 结果 | 证据 |
|---|---|---|
| VM：`ssh` unit active、journal 可读、`defaults-debian.conf` 含 `[sshd]` | **110 passed / 0 failed**（75.4s） | `rc-20261220/gate/F20/`（`observed.json.sshdEnvironment`：`activeUnit=ssh, journalReadable=true, packageDefinition=…defaults-debian.conf, goWritesSSHDJail=false`） |
| 宿主：无 sshd、无 systemd（PID1 非 systemd）、fail2ban 1.1.0 | **111 passed / 0 failed**（10.2s） | `rc-20261220/f20-host/`（`activeUnit=""`, `sshdJailExpected=false`, `goWritesSSHDJail=false`） |
| VM 连续稳定性 | 修复后 3 次连续 `--only F20` 均 0 failed（`f20-v2` 74.44s / `r2` 75.51s / `r3` 75.3s）；最终版夹具再经全量门禁 75.41s | `rc-20261220/f20-vm-stability/{f20-v2,f20-r2,f20-r3}/`、`rc-20261220/gate/F20/` |

**新旧判据对应（未削弱）**

| 旧判据（2026-12-18） | 现行判据（2026-12-20） |
|---|---|
| 要求环境无 sshd 才 PASS（VM 因自带 sshd 必 FAIL） | 按真实环境分支：有 sshd+journal→期望 Go 写 sshd.local（或复用包 `[sshd]`）；无 sshd→跳过并带原因。所有分支都必须 rc=0 且无失败断言 |
| 5 个 jail 必须出现在 status 中 | 保留；按环境期望 `JAILS (+ sshd)`（有 sshd 或包定义 `[sshd]` 时） |
| Bash/Go 文件逐字节一致 | 保留 8 个文件逐字节比较；`sshd.local` 在“有 sshd + 包 `[sshd]`”环境记 `approved-difference` 并给出原因；其他文件仍必须一致 |
| sandbox/foreign 文件保护、卸载只删 manifest 文件 | 保留；新增 `TestFail2banForeignSSHDJailIsNotClobbered`、`TestFail2banUninstallPreservesOperatorConfigWithSSHD` |

### 9.4 F20 环境独立单测矩阵（无 sshd/无 systemd 依赖）

命令：`go test -count=1 ./internal/deploy -run Fail2ban -v`
（完整输出 `tests/go-parity/evidence/rc-20261220/regression/fail2ban-unit.log`，全部 PASS）

| 场景 | 覆盖测试 |
|---|---|
| 存在 sshd 服务（`sshd` 或 `ssh` unit active + journal 可读）写出 sshd jail | `TestFail2banSSHMatrix` 子用例 1、2 |
| 不存在 sshd 服务（即使有 SSH 日志文件）跳过 sshd jail | `TestFail2banSSHMatrix` 子用例 3 |
| 存在 SSH 日志但服务未运行 / journal 不可读 | `TestFail2banSSHMatrix` 子用例 3、4（`sshJournalReadable=false`） |
| 不存在 SSH 日志 / journal 不可读 | `TestFail2banSSHMatrix` 子用例 4 |
| fail2ban 未安装 | `TestFail2banNotInstalledState`（`Installed=false`，提示安装命令） |
| fail2ban 已安装但未运行 | `TestFail2banInstalledButNotRunning`（报错并保留可审计 warning） |
| 重复执行配置幂等 | `TestFail2banRepeatInstallIsIdempotent`（树摘要与 manifest 不变、不重复条目） |
| 配置异常安全恢复 | `TestFail2banInstalledButNotRunning`（restart 失败时显式 warning、文件已落盘可诊断） |
| 卸载保留非本工具用户配置 | `TestFail2banUninstallPreservesOperatorConfigWithSSHD`、`TestFail2banForeignSSHDJailIsNotClobbered` |
| 包内 `[sshd]` 复用（Debian 13 fail2ban 1.1） | `TestFail2banReusesPackageSSHDJail` |
| sandbox 根不触碰 systemd/journal | `TestFail2banSandboxRootSkipsSystemdJournal` |

以上为**单元/接缝测试**（不依赖真实 sshd、systemd、宿主服务）；VM/宿主的 F20 夹具是
**真实系统集成测试**，两类证据分别保存、互不冒充。整个过程没有卸载、禁用或修改宿主 SSH。

### 9.5 28 项门禁结果映射（历史 → 当前）

历史 2026-12-18：F01/F20 `FAIL`，其余 26 项 `PASS`，`BLOCKED=0`（原始输出保留在
`tests/go-parity/evidence/gate-inventory-20261218/`）。当前 2026-12-20：
F01–F28 **全部 PASS**，`FAIL=0`、`BLOCKED=0`。逐项对应与 RC 口径统计见
[RC_ACCEPTANCE.md](RC_ACCEPTANCE.md)。
