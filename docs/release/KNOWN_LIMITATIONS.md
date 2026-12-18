# Phase 04 — 显式降级与已知限制

> 原则：做不到的写清楚“是什么、为什么、对产品意味着什么、解锁条件是什么”，
> 不把容器证据写成真实 VPS 证据。以下每一项都**没有**被本轮绕过或伪造。

## 1. 证据等级

| 项 | 事实 |
|---|---|
| 全部验收环境 | 固定 digest 容器（`CONTAINER_VERIFIED`） |
| 真实 VPS | **未使用、未修改** |
| 真实 ACME（公网 CA） | **不纳入本轮**（无公网域名/CA）；本地 CA（Pebble）已验证，见第 3 节 |
| 结论措辞 | 任何文档不得写“真实 VPS 已验证” |

**用户影响**：容器级结果可以证明代码路径与 systemd/HTTP/文件系统行为，但**不能**
证明特定发行版内核、云厂商镜像、真实 DNS/防火墙、宿主重启后的行为。

**解锁条件**：在隔离测试 VPS 上按 `04_验收发布与回退.md` 第 2 节矩阵重跑同一 E2E，
并保存命令、时间戳、commit 与原始日志。

## 2. 自动更新通道

| 项 | 内容 |
|---|---|
| 是什么 | Go 自更新通道已实现，但**必须显式配置** manifest URL 才会运行 |
| 为什么 | 本轮没有发布 Go Release，也没有官方 manifest URL；不猜测来源是安全要求 |
| 产品影响 | 未配置时 Go 管理器自身不会自动升级（每轮记录 `degraded`）；但迁移**不会删除**旧的 `auto_update.sh` cron，Xray/Nginx 的自动更新仍由旧脚本继续执行，直到 Go 有等价执行器后再交接。证书同理，`ssl_update.sh` cron 保留 |
| 解锁条件 | 28 项门禁全绿 + 受保护 CI 出包 + 正式发布 manifest + 固定 URL/SHA 校验 |

已实现的安全边界（不是降级）：错误 SHA、截断下载、非 ELF、降级、磁盘满、健康检查失败
都保留旧二进制；恢复失败输出 `RECOVERY_REQUIRED`（exit 10）。

## 3. 证书：ACME / 外部续约契约

| 项 | 内容 |
|---|---|
| 是什么 | 已实现基于 **lego v5.6.0 库模式**（vendor，离线可构建）的 ACME v2 客户端，入口 `idleleo xray cert issue\|renew`；账户、订单、JWS/nonce、HTTP-01、CSR、finalize、证书下载由 lego 承担，证书对原子替换（temp+fsync+rename）、证书 0644 / 私钥 0600、webroot token 校验与 reload 回滚仍在本仓库；本轮在 **Pebble 本地 CA** 上真实验证签发、窗口内跳过、强制续期。`--reload-command` 失败恢复整对旧证书且旧对仍通过链/SAN/私钥匹配校验。负面覆盖 webroot 失效、reload 失败、只读目标、CA 拒绝域名。另保留“外部续约后状态契约”：DER 指纹变化才 `restart xray` / `reload nginx`，未变化不重启，私钥 world-readable 拒绝 reload，<30 天未变化记录 `degraded` |
| 为什么 | 本轮没有真实域名与可达的公网 CA；不伪造证书，也不调用公网 CA |
| 产品影响 | **本地 CA 已验证签发/续期事务与负面用例，公网 CA 未验证**。DNS-01、EAB、真实域名，以及 Bash 的 `idleleo-nginx` 组/重启语义未验收。S7-4 起 `install.sh` 与 `ssl_update.sh` 默认走 `idleleo xray cert issue\|renew`（native），不再下载 `get.acme.sh`；`IDLELEO_ACME_LEGACY=1` 可回退一版，`/root/.acme.sh` 保留不删。旧 cron 仍是触发点，但调用的是 native 续签；公网 CA 上的真实续签仍是未验收项 |
| 解锁条件 | 真实域名 + 可达公网 CA 的隔离环境；补 DNS-01/EAB；把 `cert-renew` 接入 scheduler 并重跑正面/负面 E2E |

## 4. Rill 管理命令

| 项 | 内容 |
|---|---|
| 是什么 | 只有只读 `idleleo rill status`（installed / status / enabled / mode / observationAge / warning） |
| 为什么 | Rill 安装、诊断、授权、两阶段卸载涉及外部组件与权限模型，本轮未迁移 |
| 产品影响 | 用户**不能通过 Go 管理器安装/授权/卸载 Rill**；只能查看状态。已迁移的机器上旧 Bash 不在正常控制路径，因此这些操作暂时只能人工执行或依赖既有 Rill 资产 |
| 解锁条件 | 完成 F22 的安装/诊断/授权/卸载命令，并在容器内验证幂等与回滚 |

只读状态复用 legacybridge 的审计投影，不复制 Rill 内容、不写 Rill 状态。

## 5. 服务类 CLI 的范围

| 项 | 内容 |
|---|---|
| 是什么 | `service status/start/stop/restart/reload/logs` 仅允许 `xray`、`nginx`、`idleleo-schedule.timer` |
| 为什么 | 防止 Go 管理器越界操作宿主任意 unit；容器内真实 root 写入要求 `--container` + 环境变量 + 容器标记，真机 root 放行但写入前必须记录审计日志 |
| 产品影响 | 不能管理第三方服务；真机 root 可用，但每次系统写入会在 `/var/log/idleleo/system-writes.log` 留痕（`mode=host`），审计不可写时命令拒绝执行 |
| 解锁条件 | 明确的产品需求与权限模型；当前按最小权限原则保留 |

### 5.1 `xray share` 的 inbound 选择

`--inbound N` 按运行时配置 `inbounds` 数组下标选择。`xray api enable` 会把 `dokodemo-door` 管理 inbound
放在 index 0（api-first）。未传 `--inbound` 时默认选择首个 VLESS 代理 inbound；**显式 `--inbound 0`
保持字面索引 0**，如果 index 0 不是 VLESS，命令会报 `inbound 0 is not VLESS`，需要显式指定代理
inbound 的下标（例如 `--inbound 1`）。

## 6. 仍未迁移的功能（用户会失去的旧能力）

| 功能 | 影响 | 解锁条件 |
|---|---|---|
| Xray/Nginx 更新（F13） | 不能通过 Go 更新 Xray/Nginx；Go 自更新只更新自身 | 实现下载事务、SHA、降级拒绝、失败注入 |
| Fail2ban（F20） | 无 Go 实现；D1 安全差异（不得删第三方 jail）待落地 | 实现自有边界 + 第三方 jail 保留 |
| 自定义 routing/DNS/outbounds 编辑 | 只在迁移审计中保护，未提供编辑命令 | 安全编辑或明确拒绝方案 |
| Docker 产品交付（F24） | 本轮 Docker 只是测试环境 | 真实镜像、entrypoint、volumes、fake-systemctl |
| 多发行版 / RPM / SELinux | 只跑 Ubuntu 24.04 容器 | Debian 12/13、CentOS Stream 10、Rocky/Alma、SELinux Enforcing |
| 真实 amd64 硬件 | 只有 amd64 容器执行 | 真实 amd64 主机/云实例 |
| `stats reset`（F15） | 一次性查询、`--json` 与 `stats --watch` 已实现；重置计数仍需 `xray api statsquery -reset` | 实现 reset 并与 Bash 契约差分 |
| 六语言完整文案（F23） | fr/fa/ru/ko 回退英文 | 逐条与 Bash 文案差分 |
| Reality primary/secondary（F04） | 部分实现（容器级）：真实 Nginx + 双 Xray 后端 e2e 已过 | 双节点真实负载均衡与故障切换验收 |

`backup create/verify/restore/recover`（F19）、`xray uninstall --purge`（F27）与
路由层流量阻断 `xray block status/apply/off`（F21，含 ads/private-ip/bittorrent/
country/custom 开关、`xray -test` 校验、事务化重启与 `config edit` 保留）**已迁移**，
不再属于本节；备份归档的路径白名单、恶意归档拒绝、模式恢复与故障注入证据见
`docs/release/MIGRATION_E2E_RESULTS.md` 与对应轮次的审计证据目录。

## 7. 发布门禁相关限制

| 项 | 内容 |
|---|---|
| 是什么 | `check_release_gate.py` 返回 exit 2：28 pending、22 个功能缺少可执行测试 |
| 为什么 | 本轮只做实现与容器证据，未编写/伪造 28 个 L1–L3 执行器；改 JSON 状态被明确禁止。当前只有 F01/F05/F11/F26/F27/F28 有执行器 |
| 产品影响 | **不能发布、不能合并 `main`、不能打 tag**；Go 资产只是候选 |
| 解锁条件 | 28 个真实 feature test + 受保护 CI 绿色 + 独立 VM/systemd 等强制 job |

另：`go-release-qualification.yml` 已按真实布局修正（`--native-go-dir current`、
`--require-package github.com/hello-yunshu/Xray_bash_onekey/internal/service`）；
本地按同一参数实测门禁 `exit 2`（28 PENDING + 22 missing tests）。该工作流仍**零 run**：
`workflow_dispatch` 只对默认分支可见，它目前只存在于 `develop/go-native`。
`baseline_commit` 与 `PIN` 已随 2026-11-11 历史重写从 `0fa7052e…` 更新为 `3b2a5045…`
（v3.3.6 的 `install.sh` 字节未变），见 `docs/go/HISTORY_REWRITE_2026-11-11.md`。

phase01 C12 保持**已知 pin 不匹配**：pin 本身可解析，但当前 `install.sh` 因 S1 改动
与 v3.3.6 基线不同，C12.1 仍为 FAIL；这是预期状态，不要为了变绿去改基线。

## 8. Xray 26.11 Freedom 默认（产品默认，不是降级）

| 项 | 内容 |
|---|---|
| 是什么 | Xray 26.11 起对 VLESS 系 inbound 默认阻断私网/保留地址（0.0.0.0/8、10/8、127/8、169.254/16、172.16/12、192.168/16、::1、fc00::/7 等）。管理器在写入运行时配置时给 `freedom` outbound 补 `settings.finalRules=[{"action":"allow"}]`，恢复 26.10 及以前的“可访问局域网/回环目标”行为 |
| 为什么 | 不加这条规则，升级引擎后内网面板、局域网后端、回环健康检查会全部静默失败；这是升级阻断，不是可选项缺失 |
| 生效范围 | `xray install`（全新安装**和** `--keep-config`/既有配置默认采用路径）与 `xray config edit`（任何会重写运行时配置的编辑）都生效；`xray generate` 仍与 Bash 逐字节一致，规则只在写盘层加 |
| 透明度 | JSON 报告含 `freedomAllowRule`（`added`/`present`/`absent`/`not-applicable`/`disabled`；`absent` 表示旧配置仍无 `finalRules`，用于无变更编辑，不会把“未迁移”报成“已存在”）；迁移既有配置时额外输出 warning、`backupDir`，并把改写前的原始字节保存到 `<root>/etc/idleleo/backup/migrate-<UTC>/config.json` + `manifest.json`；若安装回滚，该备份目录会随迁移一起删除 |
| 关闭方式 | `xray install --no-freedom-allow-rule`、`xray config edit --no-freedom-allow-rule`：保持 26.11 的严格默认，管理器不写这条规则 |
| 事务与幂等 | 保留配置的迁移走 install 事务（journal 先落盘再写），服务启动失败会回滚到迁移前的精确字节；已有 `finalRules` 的配置再次安装/编辑返回 `present`，不重复追加、不产生新备份 |
| 证据 | 单元/回归：`TestKeepConfigUpgradeAddsFreedomAllowRule`、`TestKeepConfigMigrationRollsBackOnServiceFailure`、`TestEditMigratesLegacyConfigFreedomRule`、`TestKeepConfigNoFreedomAllowRuleOptsOut`、`TestEditKeepsAuxiliaryInboundOrder`；VM 数据面证据见 Round160 证据目录 |

## 9. CI 状态

| 项 | 内容 |
|---|---|
| Round160 当前状态 | 最终产品 HEAD `4932a32bc`：32 checks = 30 success / 2 skipped / 0 failure；逐提交归属以 [Round160 报告](../go-migration/audit-remediation/codex-terminal-productization-go-20261201/report-cloud-round160-20261218.md) 与 `evidence-index-round160-20261218.json` 为准 |
| 关键节点的真实归属 | `71297f458` 是 30 success / 1 skipped / 1 cancelled（`release-candidate-gate` cancelled），不是全绿；`2d759711b` 与 `868e98d9c` 没有 CI run；F08 红灯属于 `4c2e9425a` 与 `e565440a` |
| 旧红灯 run | `42048259341`，head `4752f77`（重写后为 `945bc76`），job `Stats Readout (ubuntu:24.04)`；根因是旧 readiness 在慢 runner 上过早判定 API 就绪，现由 47/0 容器复现覆盖 |
| 发布门禁 | `go-release-qualification.yml` 仍零 run（`workflow_dispatch` 只在默认分支可见）；28 项 PENDING 未闭环，不能发布、不能合并 `main`、不能打 tag |
| 未完成 | 未创建 PR；`publish-go-bridge.yml` 仍受 28 项 PENDING 门禁阻断 |
| `main` 与保护 | `main` 于 2026-11-11 强推到重写后的 `6f291fa`；ruleset `15353378` 的 `deletion` / `non_fast_forward` / `pull_request` / `required_status_checks` 四条规则保持不变 |
| 仍暴露的 pull ref | `--mirror` clone 里 `4851375` 仍含旧用户名，仅由 `refs/pull/114..116` 可达，需 GitHub Support 清理 |
| 影响 | 不能以“CI 已绿”为依据发布 |

## 10. 安全与运维边界

- 不修改真实 VPS；容器内真实 root 写入仍要求双确认，真机 root 放行但强制写审计日志。
- 不执行浮动远程脚本（D3）；不复刻 `rm -f jail.d/*.local`（D1）。
- 不默认禁用 SELinux / 改全局 limits（D2）。
- 旧 XTLS 只读识别并阻断（D4）。
- 不收集遥测；日志中不写入私钥。
- `--backup` 归档包含证书私钥与 `/root/.acme.sh` 的账户态（`account.conf`、`ca/`，含账户私钥）；归档写为 `0600`，必须按密钥文件保管，不要上传或外传。
- `.workbuddy/`、`docs/plans/` 保持未跟踪。

## 11. S6/S7：信任根、helper 校验与入口退役（2026-11-12）

| 项 | 现状 | 仍未解决 |
|---|---|---|
| 版本元数据签名（S6-3） | `install.sh` 在 `load_versions` 前用 Ed25519 验 `metadata_signature`；切点为 `versions_signature_required_from="3.6.0"`：低于切点允许无签名但告警，≥ 3.6.0 缺签名即 `exit 1`；依赖 OpenSSL 3（无 `-rawin` 时 fail-closed）。`publish-shell-version.yml` 在写完 JSON、上传前 fail-closed 签名，并带 preflight 复核 | **仓库 Secret 必须配置 `IDLELEO_VERSIONS_ED25519_KEY`（与 `install.sh` 内置公钥配对的私钥）**；Secret 缺失时 workflow 直接红、拒绝无签名发布，因此若不配置，到 3.6.0 仍会断。生产版本 JSON 由独立的 API 仓库生成，该仓库尚未调用 `scripts/sign_json_ed25519.sh` |
| helper 校验（S6-2） | `release-manifest.json` 的 `helperScripts` 提供每个 helper 的 sha256，`download_script_file` 第 4 参数强制校验；切点由独立的 `helper_sha_required_from="3.4.0"` 控制（不随版本签名切点后移而放宽），≥ 3.4.0 未声明校验值的 helper 直接拒绝；已存在的 helper 也会重算 sha256，不一致则重下、失败返回非 0 | manifest 本身由发布流水线生成，人工改 manifest 不做兜底；manifest 的“生成→签名”链路见 S7-5 |
| TCP 入口（S6-1/S7-2） | `bbr_boost_sh` 默认调用 `idleleo tcp status`（失败回落 `tcp plan`），`--apply` 走 `tcp apply --profile bbr-fq --confirm`；不再下载 `Linux-NetSpeed/master/tcp.sh` | `--legacy` 只能使用本机已存在的 `tcp.sh`，不再提供下载；内核/发行版覆盖仍以容器为准 |
| speedtest（S7-1/S7-3） | 新增 `idleleo speedtest`（默认 Cloudflare 测速端点，`--json` 输出），菜单 33 改为调用它；不再下载 `superspeed.sh` | 只测下行吞吐；没有多节点/上行/延迟分解 |
| acme.sh 退役（S7-4） | 签发、续签、状态展示、卸载清理、备份全部改为 native `idleleo xray cert issue\|renew`；`ssl_update.sh` cron 保留但调用 native；卸载只删 `acme.sh --cron` 行与 `*_ecc` 目录，**保留 `/root/.acme.sh`**；`IDLELEO_ACME_LEGACY=1` 可回退一版 | 公网 CA 上的真实签发/续签仍未验收；下一版删除 `/root/.acme.sh` 前需要一次真实域名迁移演练 |
| manifest 验签（S7-5） | `internal/release` 对 Go 发布通道的 manifest 做 Ed25519 验签，canonical 形式与 `jq -cS 'del(.signature)'` 逐字节一致；缺签名、坏前缀、截断、篡改全部 fail-closed；调用方 `Apply`/`fetchManifest` 已由篡改集成测试覆盖（只测 `VerifyManifest` 的短路不再成立）。`publish-go-bridge.yml` 在发布前 fail-closed 签名 `manifest.json`，签名缺失或前缀不是 `ed25519:` 时发布 job 失败 | 候选项刷新（重建签名 manifest 并落盘）仍要等 release gate 变绿、28 项退出 PENDING 后才能由受保护流水线产出；`IDLELEO_RELEASE_PUBKEY_FILE` 仅用于测试/运维覆盖 |
| 单密钥风险（2026-12-19 轮换） | 版本元数据锚点 `install.sh` 的 `shell_versions_pubkey_pem` 与 Go manifest 锚点 `internal/release/signature.go` 的 `releasePublicKeyPEM` 共用同一把 Ed25519 公钥（指纹 `de1375e3089313fab6f4cf9ee6eebd43ad9b0811a50746f3c21e0c3d6199c524`）；`IDLELEO_VERSIONS_ED25519_KEY` 与 `IDLELEO_RELEASE_ED25519_KEY` 必须保存同一把私钥 | 单密钥同时保护两条发布链，泄露影响面大于双密钥；**一次轮换必须同时更新两个 CI Secret**，否则另一条流水线会在签名或 preflight 阶段失败；后续如需拆分双密钥需另行评估迁移 |
| 发布分支策略（2026-12-19） | 正式发布按仓库发布自动化约定从 `main` 触发：`publish-shell-version.yml` 自动触发为 push `main`（`install.sh` 变更）或 `workflow_dispatch`，`publish-go-bridge.yml` 仅 `workflow_dispatch` | 轮换提交 `9e6220757` 目前仅在 `work/go-hardening-parity-20261119`；PR #182 的目标分支 `develop/go-native` 仍为旧锚点，`main` 尚未包含验签链。在该提交进入 `develop/go-native` / `main` 之前，不得从这些分支执行依赖新锚点的生产发布；发布前必须确认目标分支已包含该轮换提交且两个 CI Secret 已同步 |
| 插件化（S6-4） | 本轮明确不做 | 单独立项后再评估 |

- **单密钥策略（轮换提交 `9e6220`，2026-12-18）**：`install.sh` 的 versions 元数据锚点与
  `internal/release` 的 release manifest 锚点已指向同一把 Ed25519 公钥（SHA-256/DER 指纹
  `de1375e3089313fab6f4cf9ee6eebd43ad9b0811a50746f3c21e0c3d6199c524`）。代价是
  `IDLELEO_VERSIONS_ED25519_KEY` 与 `IDLELEO_RELEASE_ED25519_KEY` 必须同时轮换：只更新
  其中一个，另一条通道会因公钥不匹配而验签失败（fail-closed，不会放出未签名产物）。
  恢复“两把独立密钥”需要同时改两个锚点并重新签发，属于下一轮决策，本轮不拆。


补充：F12 仍为 `PENDING_GO_IMPLEMENTATION`。本环境没有真实公网域名、可达的公网 CA、DNS-01 与 EAB，无法签发可信证书；28 项账本一条未改，也没有为了“收尾”放宽 `check_release_gate.py` 的判据。
