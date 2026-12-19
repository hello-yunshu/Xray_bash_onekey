# Go 管理器 RC 验收体系与门禁矩阵（2026-12-20）

本文件统一记录本轮 RC 收尾的三级验收口径（P0 / P1 / P2）、旧 28 项门禁映射、外部专项
延期清单与两类统计口径。所有结果绑定同一产品提交：

- 分支：`work/go-hardening-parity-20261119`
- 产品提交：`e4067146c68209cdecdb0e1487bb92daa69c7261`
- VM 验收二进制：`/srv/gate/bin/idleleo`，SHA-256
  `d67757c5a964d533f8ddcbe55526f950e4a1c8b676fb93fc3543e9753fb39038`（`vcs.modified=false`）
- RC 发布制品：`dist/rc-e4067146c/`
- 证据根：`tests/go-parity/evidence/rc-20261220/`（下表的 `evidence/` 均相对该目录）
- 主环境：QEMU Debian 13 (trixie) + systemd 257 + root + xray 26.10.31 + nginx 1.26.3 +
  fail2ban 1.1.0；第二环境：Debian 13 宿主（无 systemd / 无 sshd）

状态只用：`PASS`、`FAIL`、`BLOCKED`、`DEFERRED`、`NOT_IMPLEMENTED`。
`BLOCKED` / `DEFERRED` / `NOT_IMPLEMENTED` 一律**不计入通过数量**，也不代表产品已验证。

## 1. 旧 28 项门禁结果及映射（保留历史，不覆盖）

- 历史 2026-12-18（`tests/go-parity/evidence/gate-inventory-20261218/`）：PASS 26 / FAIL 2
  （F01、F20）/ BLOCKED 0；原始输出与判据未删改。
- 当前 2026-12-20（`evidence/gate/`）：**PASS 28 / FAIL 0 / BLOCKED 0**。
- 判据未改：`tests/go-parity/parity/scripts/check_release_gate.py` 与
  `tests/go-parity/parity/cases/feature_contracts.json` 本轮无改动；账本为
  26 `VERIFIED_GO_PARITY` + 2 `APPROVED_SAFE_DIVERGENCE`（F20、F25）。

| 旧 ID | 功能 | 历史 2026-12-18 | 当前 `e4067146c` | 新门禁映射 | 当前证据 |
|---|---|---|---|---|---|
| F01 | Reality 安装与真实握手 | FAIL | **PASS** | P0-03（+P0-01） | `gate/F01/`、`f01-stability/r1..r3/`、`f01-root-cause/` |
| F02 | TLS ws/gRPC/xHTTP | PASS | PASS | P0-02 | `gate/F02/` |
| F03 | 无 TLS 后端回环 | PASS | PASS | P0-02 | `gate/F03/` |
| F04 | Reality 主/次级负载均衡 | PASS | PASS | P0-02 | `gate/F04/` |
| F05 | 独立中转与字节转发 | PASS | PASS | P0-03 | `gate/F05/`、`relay-two-node/` |
| F06 | 用户增删与 UUIDv5 | PASS | PASS | P0-04 | `gate/F06/` |
| F07 | shortId / spiderX 绑定 | PASS | PASS | P0-04 | `gate/F07/` |
| F08 | 端口/target/SNI Guard 修改 | PASS | PASS | P0-04 | `gate/F08/` |
| F09 | Nginx upstream 文件管理 | PASS | PASS | P0-02 | `gate/F09/` |
| F10 | TLS 版本修改 | PASS | PASS | P0-02 | `gate/F10/` |
| F11 | systemd 状态启停日志 | PASS | PASS | P0-06 | `gate/F11/` |
| F12 | 证书签发/续期/清理 | PASS | PASS | P0-05 | `gate/F12/` |
| F13 | Shell/Go 的 Xray/Nginx 更新 | PASS | PASS | P0-01 | `gate/F13/` |
| F14 | 自动更新与 cron | PASS | PASS | P0-06 | `gate/F14/` |
| F15 | 统计查询/watch/reset 与退出码 | PASS | PASS | P0-12 | `gate/F15/` |
| F16 | GeoData 热更新与旧任务 | PASS | PASS | P0-12 | `gate/F16/` |
| F17 | IPv4/IPv6、DNS 与防火墙 | PASS | PASS | P0-12 | `gate/F17/` |
| F18 | 分享链接/二维码/Clash | PASS | PASS | P0-04 | `gate/F18/` |
| F19 | 备份/恢复/重配置保留 | PASS | PASS | P0-07 | `gate/F19/` |
| F20 | Fail2ban 管理与越界清理 | FAIL | **PASS** | P0-15 | `gate/F20/`、`f20-host/`、`f20-vm-stability/`、`regression/fail2ban-unit.log` |
| F21 | 流量阻断和自定义路由 | PASS | PASS | P0-08 | `gate/F21/` |
| F22 | Rill 观察/授权/诊断/卸载 | PASS | PASS | P0-12 | `gate/F22/` |
| F23 | 多语言 TTY 与窄屏 | PASS | PASS | P0-13 | `gate/F23/` |
| F24 | Docker 入口与服务 | PASS | PASS | P0-06 | `gate/F24/` |
| F25 | TCP 优化与测速 | PASS | PASS | P0-08 | `gate/F25/`、`tcp-bbr/` |
| F26 | 废弃 XTLS ONLY 识别 | PASS | PASS | P0-09 | `gate/F26/` |
| F27 | 旧 CLI flag 兼容与退出码 | PASS | PASS | P0-01 | `gate/F27/` |
| F28 | 运行态与分享信息离线显示 | PASS | PASS | P0-13 | `gate/F28/` |

F01/F20 的根因、修复、负向控制与双环境/连续稳定性证据见
[gate-inventory.md](gate-inventory.md) 第 9 节。

## 2. P0 功能正确性（RC 必须通过）

| 编号 | 验收目标 | 执行命令 / 入口 | 环境 | 成功判据 | 证据（`evidence/…`） | 提交 | 结果 |
|---|---|---|---|---|---|---|---|
| P0-01 | 安装、更新、卸载闭环 | `run_gate_inventory.py` F01/F02/F03/F13/F14/F27；`packaging/build-go-release.sh` | QEMU Debian 13 + systemd | 安装/更新/卸载均 rc=0；更新失败保留旧二进制；卸载二次幂等 | `gate/`、`regression/build-go-release.log` | `e4067146c` | **PASS** |
| P0-02 | 配置生成与语法检查 | F02/F03/F04/F08/F09/F10（真实 `xray -test`、`nginx -t`） | 同上 + 真实 xray/nginx | 生成配置通过真实语法检查；错误配置被拒绝且不落盘 | `gate/F02..F04/`、`gate/F08..F10/` | `e4067146c` | **PASS** |
| P0-03 | 核心协议端到端通信 | F01（本地 CA/TLS1.3 target/HTTP origin + SOCKS5）、F05 relay、F02/F03/F04/F26 | 隔离 VM，无公网 | Reality 握手 200 且原站恰好 1 次命中；负向控制全部拒绝且原站 0 命中；F01 连续 3 轮 + 全量 1 轮 `33/0` | `gate/F01/`、`f01-stability/r1..r3/`、`f01-root-cause/`、`gate/F02..F05/` | `e4067146c` | **PASS** |
| P0-04 | 用户管理（增删查/绑定/分享） | F06/F07/F08/F18 | 沙箱根 + 真 xray 配置校验 | 用户增删事务/重复拒绝；shortId 绑定；分享 URI/Clash 字段正确；无副作用 | `gate/F06..F08/`、`gate/F18/` | `e4067146c` | **PASS** |
| P0-05 | 证书管理 | F12（进程内 ACME v2 CA：签发/续期/跳过/清理/reload 回滚） | root + systemd helpers + openssl + 本地 ACME | 本地 CA 链校验通过；密钥 0600；续期窗口正确；reload 失败恢复旧证书对；负面用例拒绝 | `gate/F12/` | `e4067146c` | **PASS** |
| P0-06 | 服务管理 | F11/F14/F24/F20 服务启停；F21 service restart | QEMU systemd 257 | systemd status/start/stop/restart/logs 真实有效；journal 计数严格变化；容器入口契约正确 | `gate/F11/`、`gate/F14/`、`gate/F20/`、`gate/F21/`、`gate/F24/` | `e4067146c` | **PASS** |
| P0-07 | 备份与恢复 | F19 + `go test ./internal/backup/...` | root（多套 legacy 根） | 归档校验/SHA/路径白名单/恢复字节一致/恶意归档拒绝 | `gate/F19/`、`regression/go-test.log` | `e4067146c` | **PASS** |
| P0-08 | 失败回滚 | F25 `tcp rollback`、F12 reload 回滚、F19/F21/F22、Phase 03 故障注入、回滚单测 | QEMU Debian 13 | 任一步失败恢复原配置/服务；`TestKeepConfigMigrationRollsBackOnServiceFailure` 等通过 | `gate/F12/`、`gate/F19/`、`gate/F21/`、`gate/F22/`、`gate/F25/`、`phase03/`、`regression/go-test.log` | `e4067146c` | **PASS** |
| P0-09 | Bash 存量迁移 | Phase 03 E2E（VM 复跑：`218 passed, 0 failed, rc=0`）+ `go test ./internal/legacybridge/...` + F19/F22/F26 | QEMU Debian 13 + systemd；固定 Bash oracle `3b2a5045…` | 审计/准备/校验/激活/COMMITTED/恢复/拒绝路径与 6 个故障注入点通过；runtime/用户/证书/自定义片段字节保留 | `phase03/final-vm-218-passed.log`、`phase03/checksums.sha256`、`gate/F19/`、`gate/F22/`、`gate/F26/` | `e4067146c` | **PASS** |
| P0-10 | 数据完整性 | L0 83/83 + F06/F07/F12/F19 + 证据/制品 SHA256 | 固定 Bash oracle `3b2a5045…` + VM | L0 `83/83 MATCH`；归档/恢复/配置字节一致；SHA256 清单全部 OK | `l0/`、`gate/F06/`、`gate/F07/`、`gate/F12/`、`gate/F19/`、`signing/manifest-consistency.txt` | `e4067146c` | **PASS** |
| P0-11 | 关键操作幂等 | F20 重复安装/二次卸载、F25 二次 apply、F27 二次 purge、F01 四轮、F06 重复用户拒绝 | QEMU Debian 13 | 二次执行不产生漂移/不重复写/一致拒绝 | `f20-vm-stability/`、`gate/F20/`、`gate/F25/`、`gate/F27/`、`f01-stability/` | `e4067146c` | **PASS** |
| P0-12 | 统计/GeoData/网络管理 | F15/F16/F17/F22 | root + 真 xray StatsService + UDP DNS + iptables shim | 只读统计/有界 watch；GeoData 校验与中断保留旧资产；DNS/防火墙命令生成与回滚；Rill 只读状态 | `gate/F15..F17/`、`gate/F22/` | `e4067146c` | **PASS** |
| P0-13 | 非交互 CLI、交互 PTY 与多语言 | F23（六语言 + 45 列 PTY 菜单）、F27/F28 + `go test ./internal/cli/...` | 沙箱根 + PTY + 六套 .mo | 各语言输出/标题/菜单一致；窄屏不溢出；非法 flag 返回 2；只读命令零写入 | `gate/F23/`、`gate/F27/`、`gate/F28/`、`regression/go-test.log` | `e4067146c` | **PASS** |
| P0-14 | 静态质量、单测与竞态 | `gofmt -l cmd internal tests`、`go vet ./...`、`go test -count=1 ./...`、`go test -race -count=1 ./...`、`go mod verify` | Debian 13 宿主 + Go 1.27.4 + gcc | 全部 rc=0；gofmt 空；29 个包 race 通过；模块校验通过 | `regression/` | `e4067146c` | **PASS** |
| P0-15 | fail2ban 环境独立验证 | F20 VM（有 sshd）+ F20 宿主（无 sshd）+ `go test ./internal/deploy -run Fail2ban -v` | QEMU systemd / 宿主无 systemd；fail2ban 1.1.0 | VM 110/0、宿主 111/0、VM 连续 3 次 0 failed；9 类单测场景通过 | `gate/F20/`、`f20-host/`、`f20-vm-stability/`、`regression/fail2ban-unit.log` | `e4067146c` | **PASS** |
| P0-16 | 网络异常（受控） | `run_netem_impairment.sh`（lo `tc netem` 延迟/丢包/超时/断连）+ 双机 relay 中断/恢复 | 隔离 QEMU，仅 `lo` 接口 | `netem`: 10 passed / 0 failed（50ms 延迟使 RTT 0.013s→0.172s；400ms 延迟下 `--max-time 0.15` rc=28；20% egress 丢包观测 ping 45% 丢包且 HTTP 5/5 经重传成功；断连 rc=7 后恢复 200；清理后 0% 丢包）；relay 6/6 `failedSteps=0` | `netem/`、`relay-two-node/` | `e4067146c` | **PASS** |

## 3. P1 发布质量（RC 需完成，部分外部/人工项单列）

| 编号 | 验收目标 | 执行命令 / 入口 | 环境 | 成功判据 | 证据（`evidence/…`） | 提交 | 结果 |
|---|---|---|---|---|---|---|---|
| P1-01 | 支持的 Linux 发行版（Debian 13） | VM 全量 28 项 + 宿主单测/race + 宿主 F20 | Debian 13 VM + Debian 13 宿主 | 全部通过（见 P0、F20 双环境） | `gate/`、`f20-host/`、`regression/` | `e4067146c` | **PASS** |
| P1-02 | Ubuntu 24.04 兼容性（本轮复核） | Phase 04/03 固定 digest 容器脚本 | 需 docker daemon | 本轮环境无 docker，未重新运行；历史容器 201/201 与 42/42 仅作参考 | 历史证据（非本轮） | `e4067146c` | **DEFERRED** |
| P1-03 | amd64、arm64 构建 | `packaging/build-go-release.sh dist/rc-e4067146c` + `file` + `sha256sum -c` | Go 1.27.4 linux/amd64，CGO=0 | 4 个制品生成、架构正确、校验和与 manifest 一致 | `regression/build-go-release.log`、`signing/` | `e4067146c` | **PASS** |
| P1-04 | arm64 运行执行 | 需 arm64 硬件或 qemu-user/云臂实例 | 无可用 arm64 运行环境 | 仅交叉编译完成；未执行 arm64 二进制 | `regression/build-go-release.log` | `e4067146c` | **DEFERRED** |
| P1-05 | CLI 与交互菜单一致性 | F23 PTY 菜单 + `go test ./internal/cli/...` + F27/F28 | PTY 45 列 | 菜单项均可路由；只读不写；CLI 与菜单共享同一入口与退出码 | `gate/F23/`、`gate/F27/`、`gate/F28/`、`regression/go-test.log` | `e4067146c` | **PASS** |
| P1-06 | 多语言及终端显示 | F23（zh/en/fr/fa/ru/ko） | 六套 .mo + 45 列 PTY | 六语言标题/输出/菜单正确，窄屏不溢出，非法语言回退规则符合契约 | `gate/F23/` | `e4067146c` | **PASS** |
| P1-07 | 异常恢复 | F25/F12/F19/F21/F22/F24 + Phase 03 故障注入 | 隔离 VM / 沙箱根 | 失败点恢复/拒绝路径无半写状态；journal 状态明确 | `gate/`、`phase03/`、`regression/go-test.log` | `e4067146c` | **PASS** |
| P1-08 | 权限与敏感数据保护 | 证据私钥扫描、F01 脱敏、F20 保留外部配置、root 写入门禁单测、Privacy Guard | 宿主 + VM | 证据无 PEM 私钥；临时签名私钥仅在 `/tmp`；外部配置不被删除；工作分支推送后 Privacy Guard 结果记录于最终报告 | `gate/F01/config-redacted.json`、`gate/F20/`、`signing/`、CI | `e4067146c` | **PASS** |
| P1-09 | 安装包完整性 | `sha256sum -c SHA256SUMS`、manifest 逐字段比对、`file` 架构检查 | 宿主 | 4 个二进制 SHA/size 一致；manifest 与制品一致；未签名 | `signing/manifest-consistency.txt`、`signing/bundle-sha256.txt` | `e4067146c` | **PASS** |
| P1-10 | 更新及签名验证机制 | F13/F14 + `go test ./internal/release/...` + 临时测试密钥 preflight/篡改/未签名 | 本地回环 origin + OpenSSL 3 + Go | 有效签名通过（测试锚点）；生产锚点拒绝测试签名；未签名/篡改全部拒绝 | `gate/F13/`、`gate/F14/`、`signing/signing.log`、`regression/release-signature-unit.log` | `e4067146c` | **PASS** |
| P1-11 | 生产私钥签名（正式发布人工门禁） | 按 `docs/release/signing-handoff.md` 第 2 节由持钥人执行 | 用户本机 | 生产锚点 preflight rc=0；当前未执行 | `signing-handoff.md` | `e4067146c` | **DEFERRED** |
| P1-12 | CI 稳定性 | `gh api .../actions/runs` 核对 main 与工作分支 | GitHub Actions | main 上 Test Install/Privacy Guard/Rill Xray Agent 成功；`Sync Rill Canonical` 仍 failure（HOST_CONTRACT 修复在本分支，需合并 main）；Go 专用工作流未在本分支触发 | 最终报告第 CI 节；`docs/release/KNOWN_LIMITATIONS.md` 第 10 节 | `e4067146c` | **BLOCKED** |
| P1-13 | 发布文档一致性 | 核对 `docs/release/`、README、CHANGELOG 与代码 | 仓库 | 版本/制品/门禁/渠道/限制描述与当前代码一致 | 本文件、`GO_RELEASE_CANDIDATE.md`、`KNOWN_LIMITATIONS.md`、`signing-handoff.md`、`gate-inventory.md`、`FEATURE_PARITY_RESULTS.md`、`BASH_GO_RELEASE_CHANNELS.md`、`MIGRATION_E2E_RESULTS.md`、`CHANGELOG.md`、`README.md` | `e4067146c` | **PASS** |
| P1-14 | RC 制品与当前代码一致 | 比对 `manifest.json.sourceCommit`、`git diff` 产品路径、二进制版本 | 仓库 | `sourceCommit=e4067146c`；`git diff e4067146c..HEAD -- internal cmd packaging` 无产品改动；`idleleo version` 为 `0.2.0-phase04` | `signing/manifest-consistency.txt`、`regression/build-go-release.log` | `e4067146c` | **PASS** |
| P1-15 | Docker 真实镜像运行 | `tests/go-parity/phase04` / F24 真实容器（若 docker 可用） | 需 docker daemon | 本机无 docker daemon；仅执行了 F24 入口契约与沙箱断言 | `gate/F24/` | `e4067146c` | **DEFERRED** |
| P1-16 | Pebble ACME 测试服务 | `tests/go-parity/acme/run_acme_container.sh` | 需 docker daemon | 本机无 docker；F12 已用进程内 ACME v2 CA 覆盖协议/续期/负面 | `gate/F12/` | `e4067146c` | **DEFERRED** |

## 4. P2 外部专项验证（允许延期，不计入通过）

| 编号 | 项目 | 验收目标 | 执行命令（拿到环境后） | 测试环境 | 成功判据 | 证据路径（待生成） | 提交 | 结果 |
|---|---|---|---|---|---|---|---|---|
| EXT-01 | 真实公网 CA 签发与续签 | 公网 CA 真实签发/续期 | `idleleo xray cert issue --domain <domain> --webroot <dir>` / `renew` | 隔离 VPS + 可解析域名 + 公网 ACME | 订单/证书链/续期成功且 reload 正常 | 待建 | `e4067146c` | **DEFERRED** |
| EXT-02 | 运营商网络兼容性 | 多运营商出口可用性 | 各运营商网络部署并拨测 | 真实多运营商线路 | 不同线路握手/访问成功 | 待建 | `e4067146c` | **DEFERRED** |
| EXT-03 | 云厂商公网防火墙行为 | 不同云安全组/防火墙行为 | 各云主机按同一脚本部署并验证端口 | 主流云厂商实例 | 端口放行/回程/规则无异常 | 待建 | `e4067146c` | **DEFERRED** |
| EXT-04 | 跨地域网络性能 | 跨地域吞吐/时延 | `iperf3` 双向 + 延迟/丢包记录 | 跨地域双端主机 | 数据可追溯、无异常中断 | 待建 | `e4067146c` | **DEFERRED** |
| EXT-05 | 实际公网 BBR 吞吐收益 | cubic vs bbr 公网对照 | 两端公网主机各跑 3 轮 `iperf3` + `tc qdisc` 对照 | 有瓶颈的公网链路 | 同链路同条件下对比 | 待建 | `e4067146c` | **DEFERRED** |
| EXT-06 | 真实公网 Reality 连通性 | 公网双端 Reality 握手 | 公网服务端 + 公网客户端 SOCKS5 访问源站 | 公网双端 | 200 且原站命中，负向拒绝 | 待建 | `e4067146c` | **DEFERRED** |

## 5. 未实现能力（`NOT_IMPLEMENTED`，不能按“缺测试环境”归类）

| 编号 | 能力 | 事实 | 解锁条件 |
|---|---|---|---|
| NI-01 | ACME DNS-01 | 产品仅实现 HTTP-01 + webroot；无 DNS-01 客户端与挑战流程 | 实现 DNS-01 并用本地权威 DNS/Pebble 验证 |
| NI-02 | ACME EAB | 无外部账户绑定（EAB）参数与 JWS 处理 | 实现 EAB 并以测试 CA 验证 |
| NI-03 | Rill 安装/诊断/授权/卸载 | 只有只读 `idleleo rill status`；其余管理命令未迁移 | 实现命令并验证幂等/回滚 |
| NI-04 | `stats --reset` | 计数变更参数被明确拒绝（只读查询/`--json`/有界 `--watch` 可用） | 与 Bash 契约确认后再实现 |

## 6. 无需公网资源的自动化验收体系（能力对照）

| 能力 | 本轮验收方法 | 结果 / 证据 |
|---|---|---|
| Reality | 隔离 VM 自包含本地 CA + TLS1.3 target + HTTP origin + 真实 Xray SOCKS5；3 个负向控制；连续 3 轮 | **PASS**：`gate/F01/`、`f01-stability/`（33/0 ×4） |
| TLS | 本地 CA 真实 TLS 1.3 握手（F01 target）+ 本地 CA 证书链验证（F12）+ 真实 `xray -test`（F02/F04） | **PASS**：`gate/F01/`、`gate/F12/`、`gate/F02/`、`gate/F04/` |
| ACME | F12 进程内 ACME v2 CA（HTTP-01、账户/订单/续期/负面）；Pebble 容器脚本保留但本机无 docker | **PASS（本地 ACME v2 CA）**；Pebble 容器运行 `DEFERRED`（P1-16） |
| 证书续签 | F12：本地签发→更新→部署→reload 及失败回滚；外部续约 DER 指纹契约 | **PASS**：`gate/F12/` |
| DNS | F17 真实 UDP DNS 查询与 A/AAAA/policy 生成 | **PASS**：`gate/F17/` |
| Nginx | F04/F05/F09/F10/F12/F14：真实 `nginx -t`、stream 中转、reload | **PASS**：`gate/F04/`、`gate/F05/`、`gate/F09/`、`gate/F10/`、`gate/F12/`、`relay-two-node/` |
| 防火墙 | F17 在隔离 VM 验证 ip4/ip6 规则命令生成、应用/回滚与状态（iptables shim，未真实改写 VM netfilter 以免切断测试 SSH） | **PASS（命令/回滚层）**；真实云防火墙为 EXT-03 `DEFERRED` |
| 中转节点 | 两台 QEMU 独立内核 + 受管 nginx stream + 宿主回环转发；转发/中断/恢复/reload | **PASS**：`relay-two-node/`（6/6，`failedSteps=0`） |
| BBR | VM 内 `tcp apply bbr-fq --confirm` → 冷重启验证持久化 → `tcp rollback` | **PASS**：`tcp-bbr/`（公网收益 EXT-05 `DEFERRED`） |
| 网络异常 | `run_netem_impairment.sh`：lo 上的延迟、20% 丢包、短超时、断连与清理（10/10 PASS）；relay 中断/恢复（6/6） | **PASS**：`netem/`、`relay-two-node/` |
| systemd | QEMU Debian 13 systemd 257：F11/F14/F20/F21 与 Phase 03 服务/定时器 | **PASS**：`gate/F11/`、`gate/F14/`、`gate/F20/`、`gate/F21/`、`phase03/` |
| Bash 迁移 | Phase 03 E2E 在 VM 复跑（真实 systemd/xray/nginx/crontab；固定 Bash oracle 3b2a5045）：`218 passed, 0 failed, rc=0`；前两轮夹具过期项定位与修正日志保留 | **PASS**：`phase03/final-vm-218-passed.log`（前两轮 `vm-run1…`/`vm-run2…`） |

## 7. 两类口径统计

### 7.1 RC 交付口径

| 类别 | 总数 | PASS | FAIL | BLOCKED | DEFERRED | NOT_IMPLEMENTED |
|---|---|---|---|---|---|---|
| 原始 28 项功能门禁（保留旧映射） | 28 | **28** | 0 | 0 | 0 | 0 |
| P0 功能正确性 | 16 | **16** | 0 | 0 | 0 | 0 |
| P1 发布质量 | 16 | **10** | 0 | 1（P1-12 CI main 同步待合并） | 5（P1-02/04/11/15/16） | 0 |
| P2 外部专项 | 6 | 0 | 0 | 0 | **6** | 0 |
| 未实现能力清单 | 4 | 0 | 0 | 0 | 0 | **4** |

> `BLOCKED` / `DEFERRED` / `NOT_IMPLEMENTED` 均未计入通过数。P1-12 的阻塞来自需把
> `HOST_CONTRACT.json` 修复合入 `main`（本轮按约束不直接合并 main）；P1-11 为人工生产签名门禁。

### 7.2 正式生产发布口径

正式发布在 RC 口径之外还需要：

1. 生产私钥签名 `manifest.json` 且生产锚点 preflight `rc=0`（P1-11，人工，**未完成**）；
2. 在受保护 CI runner 内由 `check_release_gate.py` 给出发布资格（本地运行按设计返回
   `RELEASE BLOCKED ... rc=3`，只允许 CI 判定；**未完成**）；
3. `main` 的 `Sync Rill Canonical` 恢复绿色（需合入本分支 HOST_CONTRACT 修复）；
4. 维护者决定 tag/Release 命名空间并执行 `publish-go-bridge.yml`（未执行）。

结论：**正式生产发布口径未满足**；RC 口径满足（见第 8 节）。

## 8. 结论与仍需人工执行的最小操作集合

| 问题 | 结论 |
|---|---|
| 是否可作为 RC 交付 | **是**（P0 16/16 PASS；28 项门禁 28/28 PASS；无 FAIL；BLOCKED/DEFERRED/NOT_IMPLEMENTED 已逐项登记，不计入通过） |
| 是否可正式发布 | **否**（生产私钥签名 + 受保护 CI 发布门禁 + main 同步修复合入均未完成） |
| 是否可替代现有 Bash 稳定版 | **否**（Bash v3.3.6 仍为默认渠道；Go RC 未发布、未切换默认入口） |
| 仍需人工执行的最小操作集 | ① 持生产私钥按 [signing-handoff.md](signing-handoff.md) 签名并通过生产 preflight；② 将本分支（含 HOST_CONTRACT 修复）经 PR 合入/交付并让受保护 CI 产出发布资格；③ 维护者确认 tag/Release/桥接发布；④ 需要时在 arm64/Ubuntu 容器/Docker 环境补跑 P1-02/04/15/16；⑤ 公网专项 EXT-01..06 |

剩余风险（均已登记、未伪造）：CI main 的 `Sync Rill Canonical` 在合入前仍红；arm64 仅交叉
编译未运行；真实 Docker 镜像、Pebble 容器、Ubuntu 24.04 本轮未重跑；公网 CA/DNS-01/EAB
与真实网络性能不属于本轮 RC 已验证范围。
