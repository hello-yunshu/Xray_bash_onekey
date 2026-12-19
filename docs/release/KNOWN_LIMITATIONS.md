# Go 管理器 RC — 已知限制、未实现能力与外部专项

> 更新：2026-12-20，对应产品提交 `e4067146c68209cdecdb0e1487bb92daa69c7261`
> （分支 `work/go-hardening-parity-20261119`）。
>
> 原则：做不到的写清楚“是什么、为什么、影响、解锁条件”，不把隔离 VM / 本地 CA /
> 模拟网络写成真实公网结果。统一门禁编号、证据路径与状态见
> [RC_ACCEPTANCE.md](RC_ACCEPTANCE.md)；[gate-inventory.md](gate-inventory.md)
> 保留 2026-12-18 的历史清点与 F01/F20 修复记录。

## 1. 本轮证据等级与环境边界

| 项 | 事实 |
|---|---|
| 主验收环境 | QEMU TCG 虚拟机：Debian 13 (trixie)、systemd 257、root、4 vCPU、xray 26.10.31、nginx 1.26.3、fail2ban 1.1.0 |
| 第二环境 | Debian 13 宿主（无 systemd、无 sshd、PID1=tini、fail2ban 1.1.0）用于 F20 无 sshd 分支与静态检查 |
| 历史容器证据 | Ubuntu 24.04 固定 digest 容器（Phase 03/04、旧 F01–F28 preview）；仅作为历史与 CI 对照，不冒充本轮 VM 结果 |
| 真实 VPS / 公网 | **未使用**；真实公网 CA、运营商网络、云厂商公网防火墙、跨地域性能、公网 BBR 收益、公网 Reality 连通性全部登记为 P2 `DEFERRED` |
| 虚拟化差异 | QEMU TCG 比物理机慢；网络是 slirp NAT 或宿主回环隧道；不代表真实网卡/云网络 |

## 2. 外部专项验证（P2，允许延期）

以下项目**没有**为了 RC 收尾而伪造，全部在 RC_ACCEPTANCE 中登记为 `DEFERRED`：

| 编号 | 项目 | 缺什么 | 解锁条件 |
|---|---|---|---|
| EXT-01 | 真实公网 CA 签发与续签 | 可解析域名 + 可达 ACME 目录 | 在隔离 VPS 上 `idleleo xray cert issue/renew`，保存订单、证书链与到期时间 |
| EXT-02 | 真实运营商网络兼容性 | 多运营商网络 | 不同运营商出口下复跑部署与连接测试 |
| EXT-03 | 不同云厂商公网防火墙行为 | 云厂商安全组/防火墙 | 在各云主机验证端口放行、NAT 与回程 |
| EXT-04 | 跨地域网络性能 | 跨地域双端主机 | `iperf3` 双向 + 真实 RTT/丢包记录 |
| EXT-05 | 实际公网 BBR 吞吐收益 | 两端公网主机 + 真实瓶颈链路 | cubic/bbr 各 3 轮对照，不能用回环结果代替 |
| EXT-06 | 真实公网 Reality 连通性 | 公网客户端/服务端 | 公网双端真实握手与 HTTP 回源；本地等价证据见 F01 |

**DNS-01、EAB 属于 `NOT_IMPLEMENTED`，不是“缺少测试环境”**：产品当前仅实现 ACME
HTTP-01 + webroot（`idleleo xray cert issue|renew`）。公网 CA、真实域名与 DNS-01/EAB
均未实现/未验收；`tests/go-parity/acme/` 的 Pebble 脚本保留，但本机无 docker daemon，
本轮未运行 Pebble 容器（F12 使用 fixture 内进程内 ACME v2 CA 完成签发/续期/负面测试）。

## 3. 自动更新与发布通道

- Go 自更新通道（`idleleo update status|check|apply|configure`）已实现，但**必须显式配置**
  manifest URL；未配置时每轮 job 记录 `degraded`，不会猜测地址。
- Go RC `0.2.0-phase04` **未发布**：未打 tag、未发 Release、未上传 bridge 清单、未切换默认
  安装渠道。Bash `v3.3.6` 仍是默认安装/更新渠道；`publish-shell-version.yml` 的 push 触发器
  已在 main 恢复（#199 只改工作流文件，未触发 Release、未打新 tag）。
- `publish-go-bridge.yml` 仍为 `workflow_dispatch`，且受 `check_release_gate.py` 约束；
  正式发布前还需生产私钥签名与受保护 CI 结论。
- 错误 SHA、截断下载、非 ELF、降级、磁盘满、健康检查失败都会保留旧二进制；恢复失败输出
  `RECOVERY_REQUIRED`（exit 10）。

## 4. 证书 / ACME

- 原生实现基于 **lego v5.6.0**（vendor，离线可构建），入口 `idleleo xray cert issue|renew`；
  HTTP-01/webroot、账户/订单、原子证书替换（temp+fsync+rename）、证书 0644 / 私钥 0600、
  webroot token 校验、reload 失败恢复旧证书对均已实现。
- F12 使用进程内 ACME v2 CA 验证签发、窗口内跳过、强制续期、reload 回滚与负面用例；
  这是本地 CA，不是 Pebble 容器，也不是公网 CA。
- **未实现**：DNS-01、EAB。**未验收**：真实公网 CA、真实域名、Bash 的
  `idleleo-nginx` 组/重启语义。保留的外部续约状态契约（DER 指纹变化才重启/重载、
  私钥 world-readable 拒绝、<30 天未变化记录 degraded）已在本地验证。

## 5. 未实现或部分实现的用户能力

| 能力 | 现状 | 影响 / 解锁条件 |
|---|---|---|
| Rill 管理 | 只有只读 `idleleo rill status`（installed/status/enabled/mode/observationAge/warning）；安装、诊断、授权、两阶段卸载命令未迁移 | 用户不能通过 Go 安装/授权/卸载 Rill；需实现并在隔离环境验证幂等/回滚 |
| `stats reset` / `--reset` | F15 明确拒绝计数变更参数（只读查询、`--json`、有界 `--watch` 已实现） | 需要重置计数时仍用 `xray api statsquery -reset`；如要开放需与 Bash 契约差分 |
| Docker 真实镜像 | `docker/` 产品资产（Dockerfile、entrypoint、fake-systemctl、DOCKER.md）已存在并通过 F24 入口契约测试；本机无 docker daemon，**未构建/运行真实镜像** | 镜像体积、entrypoint 在真实容器 PID1 行为、卷权限未在真实 docker 中验证 |
| arm64 运行验证 | amd64/arm64 主程序与 recover 均已交叉编译、SHA256 入清单；**arm64 未在 arm64 硬件/模拟器上执行** | 仅证明可构建与摘要一致；运行验证需 arm64 设备或 qemu-user/云臂实例 |
| 发行版覆盖 | 实测 Debian 13（VM + 宿主）；Ubuntu 24.04 为历史容器/CI 证据；RPM/SELinux、CentOS/Rocky/Alma、Alpine 未验证 | 不宣称支持；需对应发行版矩阵与 SELinux Enforcing 验证 |
| 公网 Gateway / 自定义 routing 编辑 | 迁移审计中保护自定义 routing/DNS/outbounds，未提供安全编辑命令 | 编辑需走 `idleleo xray config edit` 已支持的字段或人工维护；其余保持受保护 |
| 多用户/模式切换 | 支持字段见 CLI 契约；模式切换只复用主用户 UUID/email | 其他用户不自动迁移，属既有 Bash 契约 |

`backup create/verify/restore/recover`（F19）、`xray uninstall --purge`（F27）、
`xray block status/apply/off`（F21）、`xray cert issue|renew`（F12）、`fail2ban`（F20）、
`tcp`（F25）、`update xray|nginx`（F13/F14）、多语言六套文案（F23）均已迁移并由 28 项门禁覆盖。

## 6. 服务类 CLI、权限与审计边界

- `service status/start/stop/restart/reload/logs` 仅允许 `xray`、`nginx`、
  `idleleo-schedule.timer`；非法 unit 返回 exit 2。
- 容器内 root 写入需要 `--container` + `IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY`
  + 容器标记；真机 root 放行，但每次写入先追加到 `/var/log/idleleo/system-writes.log`
  （mode/uid/pid/argv，0600），审计不可写则拒绝。
- `xray share --inbound N` 使用字面下标；`xray api enable` 的 dokodemo-door inbound 位于
  index 0 时不传 `--inbound` 默认选首个 VLESS inbound；显式 `--inbound 0` 会报错并提示下标。
- 私有记忆/密钥边界：证据目录不包含 PEM 私钥；F01 `config-redacted.json` 已脱敏；
  私钥签名交接只存放公钥、命令与测试签名副本（测试私钥仅存在于本机 `/tmp` 并销毁）。

## 7. 网络与 BBR 测试的范围

- **BBR/TCP**：VM 内 `tcp apply --profile bbr-fq --confirm`（内核未加载 `tcp_bbr` 时按设计拒绝：
  exit 12，证据 `tcp-bbr/apply-without-bbr-module.refused.json`）→ 加载模块后 apply 成功 →
  冷重启（`systemctl reboot`）后仍为 `bbr/fq` 且受管文件 `/etc/sysctl.d/90-idleleo-tcp.conf`
  存在 → `tcp rollback` 恢复 `cubic/fq_codel` 并删除受管文件与 state。真实内核 sysctl
  持久化/回滚已覆盖。**未在公网瓶颈链路上测量吞吐收益**（公网收益为 EXT-05）；历史回环
  对照（2026-12-18，非本轮）差异 <3%，不可当作公网结论。
- **网络异常**：`tests/go-parity/parity/scripts/run_netem_impairment.sh` 在隔离 VM 的 `lo`
  上使用 `tc netem` 实测：50ms 延迟（RTT 0.013s→0.172s）、400ms 延迟下短超时 rc=28、
  20% egress 丢包（ping 观测 45% 丢包，HTTP 5/5 经重传成功）、断连 rc=7 后恢复 200、
  清理后 0% 丢包（10 passed / 0 failed，`tests/go-parity/evidence/rc-20261220/netem/`）；
  另有双机 relay 后端中断/恢复/reload、F13/F14/F12 下载截断、F01 负向/旧失败日志。
  真实公网延迟/丢包与 ISP 过滤仍是 P2。
- **双机中转**：两台 QEMU 独立内核 + 真实 TCP + 受管 nginx stream 中转 + 真实 HTTP 字节；
  共享宿主 CPU/回环转发，不是公网 WAN。

## 8. Xray 26.11 Freedom 默认（产品默认，不是降级）

- Xray 26.11 起对 VLESS 系 inbound 默认阻断私网/保留地址。管理器在写入运行时配置时给
  `freedom` outbound 补 `settings.finalRules=[{"action":"allow"}]`，恢复旧行为的局域网/回环可达。
- 生效范围：`xray install`（全新安装与 `--keep-config`/既有配置默认采用路径）与
  `xray config edit` 会重写运行时配置的编辑；`xray generate` 保持与 Bash 逐字节一致。
- `freedomAllowRule` 报告值：`added` / `present` / `absent` / `not-applicable` / `disabled`；
  迁移既有配置时输出 warning、`backupDir` 并保存原始字节到
  `<root>/etc/idleleo/backup/migrate-<UTC>/`，安装回滚时随迁移删除。
- 关闭方式：`xray install --no-freedom-allow-rule`、`xray config edit --no-freedom-allow-rule`。
- 证据：`TestKeepConfigUpgradeAddsFreedomAllowRule`、
  `TestKeepConfigMigrationRollsBackOnServiceFailure`、`TestEditMigratesLegacyConfigFreedomRule`、
  `TestKeepConfigNoFreedomAllowRuleOptsOut`、`TestEditKeepsAuxiliaryInboundOrder` 等。

## 9. 签名与信任根（单密钥策略）

- `install.sh` 的版本元数据锚点与 `internal/release/signature.go` 的 manifest 锚点共用同一把
  Ed25519 公钥；DER SHA-256 指纹
  `de1375e3089313fab6f4cf9ee6eebd43ad9b0811a50746f3c21e0c3d6199c524`。
- `IDLELEO_VERSIONS_ED25519_KEY` 与 `IDLELEO_RELEASE_ED25519_KEY` 必须保存同一把私钥；
  一次轮换必须同时更新两个 CI Secret。
- 单密钥泄露影响两条发布链；拆分双密钥需另行评估迁移。
- 本轮 RC 未用生产私钥签名；临时测试密钥验证结果见
  [signing-handoff.md](signing-handoff.md) 第 4 节，临时公钥不在生产信任链。
- `IDLELEO_RELEASE_PUBKEY_FILE` 只作测试/应急覆盖，生产默认使用内置锚点。

## 10. CI 与仓库工程卫生（2026-12-20 核对）

| 工作流 / 事项 | 当前事实 | 说明 |
|---|---|---|
| `main` `4b69b607c`：Test Install / Privacy Guard | success（2026-12-18） | 合并 #199 后的 main 推送运行 |
| `main`：Rill Xray Agent | `c0006395a` success；`4b69b607c` 无触发 | 路径过滤只对 install.sh/rill 相关文件触发 |
| `main`：`Sync Rill Canonical` | **failure**（2026-12-19 多轮，整点计划） | 根因：#198 改 `install.sh` 后 `HOST_CONTRACT.json` 的 release surface 摘要过期；本分支已用 `scripts/generate_rill_host_contract.py` 重算并 `verify_rill_host_contract.py` PASS，**需合入 main 后转绿** |
| Go preview / parity-stage / real-root / release-qualification / CLI catalog | push 只触发 `develop/go-native`；PR 触发；main 上无 push 运行 | 历史在 `codex/rill-1.10` 分支上有成功记录；本轮工作分支推送不会自动触发这些 Go 工作流（未开 PR），本地用 `run_gate_inventory.py` 与 `go test` 提供同口径证据 |
| `publish-shell-version.yml` | 已恢复 `push main`（paths: install.sh）+ `workflow_dispatch` | #199 合并不触发 Release；未打 tag/未发版 |
| `publish-go-bridge.yml` | 仅 `workflow_dispatch`，门禁未在发布 CI 放行 | 不手动触发、不伪造桥接资产 |
| `Ops-18` BBR 工作流 | 触发分支 `work/go-hardening-parity-20261119`、路径相关；本机无 docker | 本地 VM 已做同路径 apply/重启/rollback 证据 |
| 证据与忽略 | 新增 `tests/go-parity/evidence/rc-20261220/`（约数 MB，仅文本/JSON/日志，无私钥）；VM 沙箱工作目录（如 `bin/`、`F14/release-work/` 的 20MB 二进制）不入库，完整清单见 `checksums.vm-full.sha256` | `.gitignore` 已忽略 `__pycache__`、`tests/go-parity/.cache/`、preview 的每项根目录、证据私钥 `*.key`/`tls-key.pem`；本轮不删除任何历史证据或用户文件 |
| 其他 | `docs/plans/`、`.workbuddy/` 保持未跟踪；根目录临时文件不入库 | 证据目录与 dist 制品按既有模式提交 |

## 11. 历史清理与未决事项

- `main` 的 `Sync Rill Canonical` 需要合入本分支的 `HOST_CONTRACT.json` 修复后才能转绿；
  本轮不直接合并 `main`。
- `work/go-hardening-parity-20261119` 推送后仅触发全分支工作流（如 Privacy Guard）；
  Go 专用工作流需 PR 或 `develop/go-native` 分支，当前未创建 PR。
- 旧文档 `BASH_VERSION_3_3_5_ASSESSMENT.md`、`FEATURE_PARITY_RESULTS.md` 第 1 节起、
  `gate-inventory.md` 第 0–8 节为历史记录；当前口径以本文件、RC_ACCEPTANCE、
  GO_RELEASE_CANDIDATE 为准。
