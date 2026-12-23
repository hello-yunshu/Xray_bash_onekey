# Go 管理器 RC 验收体系与门禁矩阵（2026-12-20，第二轮收尾）

> **⚠️ 历史快照（2026-12-21，产品提交 `1c05b26a8`，版本 `0.2.0-phase04` / Bash `v3.3.6`）**：
> 本文件仅作为审计证据保留，不代表当前发布状态。当前基线以
> `docs/release/pre-release-audit/final-deep-audit-20261222/` 与本分支 HEAD
> （Bash `v3.3.7`、Go `0.3.0-rc.2` 后修复轮）为准。

本文件统一记录本轮 RC 收尾的三级验收口径（P0 / P1 / P2）、旧 28 项门禁映射、外部专项
延期清单与两类统计口径。所有结果绑定同一产品提交：

- 分支：`work/go-hardening-parity-20261119`（PR #201，2026-12-21 转正并合并入 main；未打 tag、未发 Release）
- 产品提交：`1c05b26a831fc9781aadf2a791ef3b5522304c37`（后续仅文档/证据/签名提交）
- VM 验收二进制：`/srv/gate/bin/idleleo-final`，SHA-256
  `88c683fb3a427bddf0d1ca955028d18f592ffdaa4a01f39dc1c47630e92cb62c`（`vcs.modified=false`）
- RC 发布制品：`dist/rc-1c05b26a8/`（生产私钥已签名，`manifest.json` SHA-256
  `ea4ea78d91bdabe8a91f45cb1b8f7076d30ddd7ee774cd0395d0f270885a02cc`；清单见 `SHA256SUMS` / `manifest.json`）
- 证据根：`tests/go-parity/evidence/rc-final-20261220/`（下表 `evidence/` 相对该目录）；2026-12-21 虚拟环境外部专项与 Rill 真实资产证据：`tests/go-parity/evidence/ext-virtual-20261221/`
- 上一轮证据（`e4067146c`）保留在 `tests/go-parity/evidence/rc-20261220/`，不覆盖
- 主环境：QEMU Debian 13 (trixie) + systemd 257 + root + xray 26.10.31 + nginx 1.26.3 +
  fail2ban 1.1.0；第二 VM：Debian 13（relay origin、netem、BBR 重启持久化）；宿主 Debian 13
  （无 systemd/无 sshd，静态/竞态/L0）；Docker daemon 运行在 QEMU VM 内（宿主无
  `CAP_SYS_ADMIN`，容器 `--network host`，TCG 模拟）

状态只用：`PASS`、`FAIL`、`BLOCKED`、`DEFERRED`、`NOT_IMPLEMENTED`。
`BLOCKED` / `DEFERRED` / `NOT_IMPLEMENTED` 一律**不计入通过数量**，也不代表产品已验证。

## 1. 旧 28 项门禁结果及映射（保留历史，不覆盖）

- 历史 2026-12-18（`tests/go-parity/evidence/gate-inventory-20261218/`）：PASS 26 / FAIL 2
  （F01、F20）/ BLOCKED 0。
- 上一轮 2026-12-20（`rc-20261220/gate/`，`e4067146c`）：PASS 28 / FAIL 0 / BLOCKED 0。
- 本轮 2026-12-20（`rc-final-20261220/gate/`，`1c05b26a8`）：**PASS 28 / FAIL 0 / BLOCKED 0**
  （干净顺序单次运行；日志 `gate/run.log`、`gate/summary.json` 记录
  `productCommit=1c05b26a8…`、`vcs.modified=false`、固定 Bash oracle
  `3b2a5045fec4535e189a0b25ca27dc534945bab5`）。
- 判据未改：`check_release_gate.py` 与 `feature_contracts.json` 本轮无改动；
  26 `VERIFIED_GO_PARITY` + 2 `APPROVED_SAFE_DIVERGENCE`（F20、F25）保持不变。

| 旧 ID | 功能 | 历史 2026-12-18 | 当前 `1c05b26a8` | 新门禁映射 | 当前证据 |
|---|---|---|---|---|---|
| F01 | Reality 安装与真实握手 | FAIL | **PASS** | P0-03 | `gate/F01/` |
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
| F12 | 证书签发/续期/清理（含 DNS-01/EAB dry-run 契约） | PASS | PASS | P0-05 | `gate/F12/`、`p1-16-pebble/` |
| F13 | Shell/Go 的 Xray/Nginx 更新 | PASS | PASS | P0-01 | `gate/F13/` |
| F14 | 自动更新与 cron | PASS | PASS | P0-06 | `gate/F14/` |
| F15 | 统计查询/watch/`--reset --yes` 与退出码 | PASS | PASS | P0-12 | `gate/F15/` |
| F16 | GeoData 热更新与旧任务 | PASS | PASS | P0-12 | `gate/F16/` |
| F17 | IPv4/IPv6、DNS 与防火墙 | PASS | PASS | P0-12 | `gate/F17/` |
| F18 | 分享链接/二维码/Clash | PASS | PASS | P0-04 | `gate/F18/` |
| F19 | 备份/恢复/重配置保留 | PASS | PASS | P0-07 | `gate/F19/` |
| F20 | Fail2ban 管理与越界清理 | FAIL | **PASS** | P0-15 | `gate/F20/`、`regression/fail2ban-unit.log` |
| F21 | 流量阻断和自定义路由 | PASS | PASS | P0-08 | `gate/F21/` |
| F22 | Rill 状态与管理命令 | PASS | PASS | P0-12 / P0-17 | `gate/F22/`、`regression/go-test.log` |
| F23 | 多语言 TTY 与窄屏 | PASS | PASS | P0-13 | `gate/F23/` |
| F24 | Docker 入口与服务 | PASS | PASS | P0-06 | `gate/F24/`、`p1-15-docker-image/` |
| F25 | TCP 优化与测速 | PASS | PASS | P0-08 | `gate/F25/`、`tcp-bbr/` |
| F26 | 废弃 XTLS ONLY 识别 | PASS | PASS | P0-09 | `gate/F26/` |
| F27 | 旧 CLI flag 兼容与退出码 | PASS | PASS | P0-01 | `gate/F27/` |
| F28 | 运行态与分享信息离线显示 | PASS | PASS | P0-13 | `gate/F28/` |

F01/F20 根因与历史记录见 [gate-inventory.md](gate-inventory.md) 第 9 节；本轮仅按当前提交
重跑确认。

## 2. P0 功能正确性（RC 必须通过）

| 编号 | 验收目标 | 执行命令 / 入口 | 环境 | 成功判据 | 证据（`evidence/…`） | 提交 | 结果 |
|---|---|---|---|---|---|---|---|
| P0-01 | 安装、更新、卸载闭环 | 28 门禁 F01/F02/F03/F13/F14/F27；`packaging/build-go-release.sh`；P1-02/P1-15 | VM systemd / Ubuntu 24.04 容器 / 产品镜像 | 安装/更新/卸载 rc=0；保留配置字节；二次卸载幂等 | `gate/`、`p1-02-ubuntu2404/`、`p1-15-docker-image/`、`regression/build-go-release.log` | `1c05b26a8` | **PASS** |
| P0-02 | 配置生成与语法检查 | F02/F03/F04/F08/F09/F10（真实 `xray -test`、`nginx -t`） | VM + 真 xray/nginx | 生成配置通过真实语法检查；错误配置被拒绝且不落盘 | `gate/F02..F04/`、`gate/F08..F10/` | `1c05b26a8` | **PASS** |
| P0-03 | 核心协议端到端通信 | F01（本地 CA/TLS1.3 target/HTTP origin + SOCKS5）、F05 relay、F02/F03/F04/F26 | 隔离 VM，无公网 | Reality 握手 200 且原站恰好 1 次命中；负向控制拒绝且原站 0 命中 | `gate/F01/`、`relay-two-node/` | `1c05b26a8` | **PASS** |
| P0-04 | 用户管理（增删查/绑定/分享） | F06/F07/F08/F18 | 沙箱根 + 真 xray 校验 | 用户增删事务/重复拒绝；shortId 绑定；分享 URI/Clash 字段正确 | `gate/F06..F08/`、`gate/F18/` | `1c05b26a8` | **PASS** |
| P0-05 | 证书管理（HTTP-01/DNS-01/EAB） | F12（进程内 ACME v2 CA、dry-run DNS-01/EAB、参数校验）；P1-16 Pebble（要求 EAB）；`go test ./internal/acme` | 本地 ACME / Pebble 容器；`openssl` | HTTP-01、DNS-01 通配符签发/续期/失败保留旧证书对；EAB 缺失/错误拒绝；密钥 0600、证书 0644 | `gate/F12/`、`p1-16-pebble/`（51/0）、`regression/go-test.log` | `1c05b26a8` | **PASS** |
| P0-06 | 服务管理 | F11/F14/F24/F20 服务启停；F21 service restart | VM systemd 257 / 产品镜像 entrypoint | systemd status/start/stop/restart/logs 有效；容器 entrypoint 启动 Go 容器模式服务 | `gate/F11/`、`gate/F14/`、`gate/F20/`、`gate/F21/`、`gate/F24/`、`p1-15-docker-image/` | `1c05b26a8` | **PASS** |
| P0-07 | 备份与恢复 | F19 + `go test ./internal/backup/...` | root（多套 legacy 根） | 归档校验/SHA/路径白名单/恢复字节一致/恶意归档拒绝 | `gate/F19/`、`regression/go-test.log` | `1c05b26a8` | **PASS** |
| P0-08 | 失败回滚 | F25 `tcp rollback`、F12 reload 回滚、F19/F21/F22、Phase 03 故障注入、P1-16 hook 失败 | VM / Pebble | 任一步失败恢复原配置/服务/旧证书对；无半写状态 | `gate/F12/`、`gate/F19/`、`gate/F21/`、`gate/F22/`、`gate/F25/`、`p1-16-pebble/`、`phase03/` | `1c05b26a8` | **PASS** |
| P0-09 | Bash 存量迁移 | Phase 03 E2E（VM 复跑：`218 passed, 0 failed, rc=0`）+ `go test ./internal/legacybridge/...` | VM Debian 13 + systemd；固定 Bash oracle `3b2a5045…` | 审计/准备/激活/COMMITTED/恢复/拒绝路径与故障注入通过；配置/用户/证书保留 | `phase03/final-vm-218-passed.log`、`gate/F19/`、`gate/F22/`、`gate/F26/` | `1c05b26a8` | **PASS** |
| P0-10 | 数据完整性 | L0 83/83 + F06/F07/F12/F19 + 制品/证据 SHA256 | 固定 Bash oracle + VM | L0 `83/83 MATCH`；归档/配置字节一致；SHA256 全部 OK | `l0/`、`gate/`、`p1-11-signing/manifest-consistency.txt` | `1c05b26a8` | **PASS** |
| P0-11 | 关键操作幂等 | F20 重复安装/二次卸载、F25 二次 apply、F27 二次 purge、F01 多轮、P1-15 重复 up/down/uninstall、F15 重复 reset | VM / 产品镜像 | 二次执行不产生漂移/不重复写/一致拒绝 | `gate/F20/`、`gate/F25/`、`gate/F27/`、`p1-15-docker-image/`、`gate/F15/` | `1c05b26a8` | **PASS** |
| P0-12 | 统计/GeoData/网络管理 | F15（含 `--reset --yes`）、F16、F17 | root + 真 xray StatsService + UDP DNS | 只读默认/有界 watch/确认后清零并复核；GeoData/DNS/防火墙生成与回滚 | `gate/F15..F17/` | `1c05b26a8` | **PASS** |
| P0-13 | 非交互 CLI、交互 PTY 与多语言 | F23（六语言 + 45 列 PTY 菜单）、F27/F28 + `go test ./internal/cli/...` | 沙箱根 + PTY + 六套 .mo | 各语言输出/标题/菜单一致；窄屏不溢出；非法 flag 返回 2；只读命令零写入 | `gate/F23/`、`gate/F27/`、`gate/F28/`、`regression/go-test.log` | `1c05b26a8` | **PASS** |
| P0-14 | 静态质量、单测与竞态 | `gofmt -l`、`go vet ./...`、`go test ./...`、`go test -race ./...`、`go mod verify` | 宿主 Debian 13 + Go 1.27.4 + gcc | 全部 rc=0；gofmt 空；race 通过；模块校验通过 | `regression/static.log`、`regression/go-test.log`、`regression/go-test-race.log` | `1c05b26a8` | **PASS** |
| P0-15 | fail2ban 环境独立验证 | F20（VM 有 sshd）+ 单测 9 类环境（含无 sshd/无日志/未安装/幂等/恢复/保留用户配置） | VM systemd / 宿主无 systemd；fail2ban 1.1.0 | F20 通过；`go test ./internal/deploy -run Fail2ban` 通过 | `gate/F20/`、`regression/go-test.log` | `1c05b26a8` | **PASS** |
| P0-16 | 网络异常与双机中转 | `run_netem_impairment.sh`（lo 延迟/丢包/超时/断连）；`run_two_node_relay.sh` 6 步；`tcp apply/reboot/rollback` | 隔离 VM 双机，仅 lo 接口 | netem 10/0；relay 6/6 `failedSteps=0`；BBR 应用/冷重启持久化/回滚 | `netem/`、`relay-two-node/`、`tcp-bbr/` | `1c05b26a8` | **PASS** |
| P0-17 | Rill 管理命令 | F22；`go test ./internal/rill ./internal/cli -run TestRill`；P1-15 不涉及 | 沙箱根 + 假原生 manager/bundle | verify/diagnose/timeline/mode/route-stage/auto/fuse-ack 参数转发；install pin/Release/摘要/helper 校验与升级；uninstall 确认/两阶段幂等；缺失/失败路径明确 | `gate/F22/`、`regression/go-test.log` | `1c05b26a8` | **PASS** |

## 3. P1 发布质量

| 编号 | 验收目标 | 执行命令 / 入口 | 环境 | 成功判据 | 证据（`evidence/…`） | 提交 | 结果 |
|---|---|---|---|---|---|---|---|
| P1-01 | 支持的 Linux 发行版（Debian 13） | VM 全量 28 项 + 宿主单测/race | Debian 13 VM + 宿主 | 全部通过 | `gate/`、`regression/` | `1c05b26a8` | **PASS** |
| P1-02 | Ubuntu 24.04 完整安装/升级/卸载 | `tests/go-parity/phase04/run_ubuntu2404_cycle.sh`（Ubuntu 24.04.5 + 真实 systemd 容器；final 二进制） | QEMU VM 内 Docker（`--network host`） | install/keep-config 升级（配置字节不变、重复升级稳定）/uninstall/purge/二次卸载幂等，30/0 | `p1-02-ubuntu2404/`（30/0） | `1c05b26a8` | **PASS** |
| P1-03 | amd64、arm64 构建 | `packaging/build-go-release.sh dist/rc-1c05b26a8` + `sha256sum -c` | Go 1.27.4 linux/amd64，CGO=0 | 4 个制品生成、架构正确、校验和与 manifest 一致 | `regression/build-go-release.log`、`p1-11-signing/` | `1c05b26a8` | **PASS** |
| P1-04 | arm64 运行执行（模拟） | `qemu-aarch64-static dist/rc-1c05b26a8/idleleo-linux-arm64 ...`（version/help/rill status/cert status/stats/backup/recover help） | **QEMU user-mode 模拟（非 arm64 硬件，不等同实机）** | 最终 arm64 制品可执行且关键命令 rc/输出正确；证据明确标注模拟 | `p1-04-arm64/arm64-run.log`、`artifacts.sha256` | `1c05b26a8` | **PASS（模拟）** |
| P1-05 | CLI 与交互菜单一致性 | F23 PTY 菜单 + `go test ./internal/cli/...` + F27/F28 | PTY 45 列 | 菜单项均可路由；只读不写；CLI 与菜单共享同一入口与退出码 | `gate/F23/`、`gate/F27/`、`gate/F28/`、`regression/go-test.log` | `1c05b26a8` | **PASS** |
| P1-06 | 多语言及终端显示 | F23（zh/en/fr/fa/ru/ko）+ i18n 静态检查 | 六套 .mo + 45 列 PTY + Go catalog | 六语言标题/输出/菜单正确；Go catalog 校验/格式/占位符/无禁字符通过 | `gate/F23/`、`regression/static.log` | `1c05b26a8` | **PASS** |
| P1-07 | 异常恢复 | F25/F12/F19/F21/F22/F24 + Phase 03 故障注入 + P1-15 镜像 | 隔离 VM / 沙箱 / 产品镜像 | 失败点恢复/拒绝路径无半写状态；进程停止后端口释放 | `gate/`、`phase03/`、`p1-15-docker-image/` | `1c05b26a8` | **PASS** |
| P1-08 | 权限与敏感数据保护 | 证据私钥扫描、F01 脱敏、F20 保留外部配置、root 写入门禁单测、EAB/TSIG 脱敏、Privacy Guard | 宿主 + VM + CI | 证据无 PEM 私钥；临时签名私钥只在 `/tmp`；未授权写入拒绝；Privacy Guard CI 结果见最终报告 | `gate/F01/`、`gate/F20/`、`p1-11-signing/`、CI | `1c05b26a8` | **PASS** |
| P1-09 | 安装包完整性 | `sha256sum -c SHA256SUMS`、manifest 逐字段比对、`file` 架构检查 | 宿主 | 4 个二进制 SHA/size 一致；manifest 与制品一致；未签名 | `p1-11-signing/manifest-consistency.txt`、`signing.log` | `1c05b26a8` | **PASS** |
| P1-10 | 更新及签名验证机制 | F13/F14 + `go test ./internal/release/...` + 临时测试密钥 preflight/篡改/未签名（size/sha/version 三类篡改 + OpenSSL 直接验签） | 本地回环 origin + OpenSSL 3 + Go | 测试锚点有效签名通过；生产锚点拒绝测试签名；未签名/篡改全部拒绝 | `gate/F13/`、`gate/F14/`、`p1-11-signing/signing.log`、`release-signature-unit.log` | `1c05b26a8` | **PASS** |
| P1-11 | 生产私钥签名（正式发布人工门禁） | 按 [signing-handoff.md](signing-handoff.md) 第 2 节由持钥人执行（单密钥 Ed25519） | 持钥人本机 | 生产锚点 preflight `rc=0`；未签名/篡改 `rc=1`；公钥指纹 `de1375e3…` 与 `signature.go` 锚点一致 | `p1-11-signing/manifest.signed.production.json`、`production-signing.log`、`production-pub.pem` | `1c05b26a8` | **PASS**（2026-12-21 生产私钥签名完成） |
| P1-12 | CI 稳定性 / 预合并验证 | 推送分支并通过 PR #201 触发 GitHub Actions（push + pull_request）；2026-12-21 复核 | GitHub Actions | PR #201 检查 31 pass / 2 skipping（`release-candidate-gate`、`generate-review-artifact` 按设计跳过）；Go preview、parity-stage、real-root、release-qualification、CLI catalog、Test Install、Privacy Guard 全部 success；`main` 的 `Sync Rill Canonical` 2026-12-21 04:16 success | PR #201 运行记录、`docs/release/KNOWN_LIMITATIONS.md` §10 | `7f8a847aa` | **PASS** |
| P1-13 | 发布文档一致性 | 核对 `docs/release/`、README、CHANGELOG 与代码 | 仓库 | 版本/制品/门禁/渠道/限制描述与当前代码一致 | 本文件、`GO_RELEASE_CANDIDATE.md`、`KNOWN_LIMITATIONS.md`、`signing-handoff.md`、`gate-inventory.md`、`RC_AUDIT_OPTIMIZATION.md`、`BASH_GO_RELEASE_CHANNELS.md`、`CHANGELOG.md`、`README.md` | `1c05b26a8` | **PASS** |
| P1-14 | RC 制品与当前代码一致 | `manifest.json.sourceCommit=1c05b26a8…`；`git diff` 产品路径；二进制 `--version` | 仓库 | 变更后仅文档/证据提交不触碰 `internal/`、`cmd/`、`packaging/`、`scripts/`、`install.sh`；制品版本 `0.2.0-phase04` | `p1-11-signing/manifest-consistency.txt`、`regression/build-go-release.log` | `1c05b26a8` | **PASS** |
| P1-15 | Docker 真实镜像构建/运行 | `tests/go-parity/phase04/run_docker_product_cycle.sh`（真实 `docker/Dockerfile` 构建，镜像 ID `bf8cf480…`；entrypoint start → install → container up → 升级 → 重启自启 → 停止 → 卸载 → container down） | QEMU VM 内 Docker（Debian 12 镜像） | 39/0：镜像路径/入口/安装/运行/端口/重复 up/升级保留配置/重启自启/卸载停服关端口/幂等 down | `p1-15-docker-image/`（39/0） | `1c05b26a8` | **PASS** |
| P1-16 | Pebble ACME（签发/续签/失败/EAB/DNS-01） | `tests/go-parity/acme/run_pebble_local.sh`（Pebble + challtestsrv 容器） | QEMU VM 内 Docker，`ACME_LOCAL_PEBBLE`（非公网 CA） | 51/0：EAB 缺失/错误拒绝；HTTP-01 与 DNS-01 通配符签发/续期跳过/强制续期/hook 失败保留旧证书对；链与 SAN 校验 | `p1-16-pebble/`（51/0、`summary.json`） | `1c05b26a8` | **PASS** |

## 4. P2 外部专项验证（2026-12-21 按授权以虚拟环境等价完成）

> 维护者 2026-12-21 授权：外部专项可用虚拟环境替代真实环境执行。本轮在带 sudo 的 Ubuntu 测试主机上，
> 用网络命名空间 + `veth` + `tc netem` + `iptables` + 本地 Pebble ACME + 真实 Xray 26.11.9 完成等价验证，
> 证据见 `tests/go-parity/evidence/ext-virtual-20261221/`（`ext01-pebble/` 51/0、`ext-virtual/` 10/0）。
> 下表 `PASS（虚拟环境等价）` **不是真实公网验收**：真实 VPS、运营商线路、云厂商安全组、公网瓶颈链路仍未使用。

| 编号 | 项目 | 验收目标 | 执行命令（拿到环境后） | 测试环境 | 成功判据 | 证据路径（待生成） | 提交 | 结果 |
|---|---|---|---|---|---|---|---|---|
| EXT-01 | 真实公网 CA 签发与续签（含公网 DNS-01/EAB） | 公网 CA 真实签发/续期 | `idleleo xray cert issue --domain <domain> --webroot <dir>` / DNS-01 `exec|rfc2136` / `renew` | 虚拟：Ubuntu + Pebble 本地 ACME（非公网 CA） | 订单/证书链/续期成功且 reload 正常 | `ext-virtual-20261221/ext01-pebble/`（51/0） | `1c05b26a8` | **PASS（虚拟环境等价：Pebble 本地 ACME；非公网 CA）** |
| EXT-02 | 运营商网络兼容性 | 多运营商出口可用性 | 各运营商网络部署并拨测 | 虚拟：3 组 `tc netem` 线路档案 | 不同线路握手/访问成功 | `ext-virtual-20261221/ext-virtual/`（三组档案均 200） | `1c05b26a8` | **PASS（虚拟环境等价：tc netem 三组线路）** |
| EXT-03 | 云厂商公网防火墙行为 | 不同云安全组/防火墙行为 | 各云主机按同一脚本部署并验证端口 | 虚拟：`iptables INPUT DROP tcp/8443` | 端口放行/回程/规则无异常 | `ext-virtual-20261221/ext-virtual/`（阻断 rc=28 → 恢复 200） | `1c05b26a8` | **PASS（虚拟环境等价：iptables 阻断/恢复）** |
| EXT-04 | 跨地域网络性能 | 跨地域吞吐/时延 | `iperf3` 双向 + 延迟/丢包记录 | 虚拟：双命名空间 + netem 25ms | 数据可追溯、无异常中断 | `ext-virtual-20261221/ext-virtual/`（iperf3 rc=0，RTT avg 25.242ms） | `1c05b26a8` | **PASS（虚拟环境等价：netem 跨站点 25ms）** |
| EXT-05 | 实际公网 BBR 吞吐收益 | cubic vs bbr 公网对照 | 两端公网主机各跑 3 轮 `iperf3` + `tc qdisc` 对照 | 虚拟：50mbit/30ms/1% 瓶颈 | 同链路同条件下对比 | `ext-virtual-20261221/ext-virtual/`（cubic 6.66 vs bbr 5.61 Mbps） | `1c05b26a8` | **PASS（虚拟环境等价，仅测量；未显示 BBR 增益）** |
| EXT-06 | 真实公网 Reality 连通性 | 公网双端 Reality 握手 | 公网服务端 + 公网客户端 SOCKS5 访问源站 | 虚拟：netns 双端 + 真实公网 TLS dest | 200 且原站命中，负向拒绝 | `ext-virtual-20261221/ext-virtual/`（200 token 命中；错 pubkey rc=56） | `1c05b26a8` | **PASS（虚拟环境等价）** |

> 虚拟环境边界：各命名空间共享同一内核，非真实网卡、云网络或运营商策略；Reality 的 dest
> （www.microsoft.com:443）经宿主 NAT 为真实公网 TLS，但源站是本地 HTTP；Pebble 非公网 CA；
> EXT-05 仅为虚拟瓶颈下的对照测量，不构成公网 BBR 收益结论。真实公网复核保留为后续可选动作。

## 5. 已补齐能力（原 NI-01..04 → 已实现）

| 编号 | 能力 | 实现与命令面 | 测试 / 门禁映射 | 证据 | 结果 |
|---|---|---|---|---|---|
| NI-01 | ACME DNS-01 | `xray cert issue|renew --challenge dns-01`；`--dns-provider exec`（`present|cleanup FQDN VALUE` 钩子）或 `rfc2136`（`--dns-nameserver/--dns-zone/--dns-tsig-*`）；通配符；`--dns-resolver/--dns-propagation-timeout/--dns-polling-interval/--dns-skip-propagation-check` | `internal/acme/dns_test.go`（校验、exec、RFC2136 TSIG 签名/错误密钥、摘要）；F12 dry-run；P1-16 Pebble 51/0 | `p1-16-pebble/`、`regression/go-test.log`、`gate/F12/` | **PASS**（真实公网 EXT-01 未验证，仅虚拟等价见 §4；无内置商业 SDK，已记录 KNOWN_LIMITATIONS） |
| NI-02 | ACME EAB | `--eab-kid/--eab-hmac` 或 `IDLELEO_ACME_EAB_*`；lego `RegisterWithExternalAccountBinding`；CA 要求 EAB 缺失时给出可操作提示；HMAC 不进入日志/审计/干跑输出 | `internal/acme/dns_test.go`（假 ACME 服务验证 JWS/EAB HMAC、错误拒绝、账户复用）；CLI 测试；P1-16 Pebble EAB 正向/缺失/错误 | `p1-16-pebble/`、`gate/F12/`、`regression/go-test.log` | **PASS**（真实公网 EXT-01 未验证，仅虚拟等价见 §4） |
| NI-03 | Rill 管理命令 | `rill status` 保持只读投影；新增 `verify/diagnose/timeline/mode/route-stage/auto status|confirm|revoke/fuse-ack`（转发原生 manager，写操作需 root/门禁）；`install`（pin 或 Release SHA256SUMS 校验 bundle/helper、原生 helper 解包、官方安装器、自动/显式升级、--yes）；`uninstall [--purge] --yes`（委派已安装两阶段卸载脚本） | `internal/rill/rill_test.go`、`internal/cli/rill_test.go`（转发/门禁/信任失败/helper 解包/Release 下载与篡改/升级/卸载确认/失败）；F22 扩展（9 条转发、6/非法参数/缺失/信任/卸载 no-op） | `gate/F22/`、`regression/go-test.log` | **PASS**（2026-12-21 在虚拟宿主沙箱根用真实 Rill v1.0.1 资产完成安装/官方校验/升级与篡改、缺 pin 拒绝，见 `ext-virtual-20261221/rill-real/`；沙箱内 `uninstall` 需真实 Xray 运行时故 rc=8 保留诊断数据，卸载逻辑由 F22 单测覆盖） |
| NI-04 | `stats --reset` | `stats --reset --yes [--pattern] [--json]`：先 `-reset=true` 再 `-reset=false` 复核；缺 `--yes` 退出 1 且零调用；`--watch` 互斥；`--yes` 无 `--reset` 退出 2；JSON 含 `reset:true` 与复核 `stat` | `internal/cli/stats_test.go`（确认/互斥/顺序/失败不二次查询/JSON/零副作用）；F15 扩展（真实 StatsService 清零、重复幂等、根树字节不变、Bash 契约映射） | `gate/F15/`（`reset-contract.json`）、`regression/go-test.log` | **PASS** |

## 6. 无需公网资源的自动化验收体系（能力对照）

| 能力 | 验收方法 | 结果 / 证据 |
|---|---|---|
| Reality | 隔离 VM 本地 CA + TLS1.3 target + HTTP origin + 真实 Xray SOCKS5；负向控制 | **PASS**：`gate/F01/` |
| TLS | 本地 CA 真实 TLS 1.3 握手 + 本地 CA 链验证 + 真实 `xray -test` | **PASS**：`gate/F01/`、`gate/F12/`、`gate/F02/`、`gate/F04/` |
| ACME | Pebble 容器（EAB 必需）+ challtestsrv DNS；HTTP-01、DNS-01 通配符、续期跳过/强制、失败保留旧证书对；F12 进程内 ACME v2 CA | **PASS**：`p1-16-pebble/`（51/0）、`gate/F12/` |
| 证书续签 | F12 本地签发→更新→部署→reload/失败回滚；Pebble 续期；外部续约 DER 指纹契约 | **PASS**：`gate/F12/`、`p1-16-pebble/` |
| DNS | F17 真实 UDP DNS 查询与策略生成；Pebble 使用本地 challtestsrv DNS（A/TXT）与自定义 resolver | **PASS**：`gate/F17/`、`p1-16-pebble/` |
| Nginx | F04/F05/F09/F10/F12/F14 真实 `nginx -t`/stream/reload；双机 relay | **PASS**：`gate/`、`relay-two-node/` |
| 防火墙 | F17 隔离 VM ip4/ip6 规则命令生成/应用/回滚（iptables shim，不改写真 netfilter） | **PASS（命令/回滚层）**；EXT-03 虚拟环境等价见 §4（非真实云防火墙） |
| 中转节点 | 两台 QEMU 独立内核 + 受管 nginx stream + 宿主 SSH 转发；转发/中断/恢复/reload 6 步 | **PASS**：`relay-two-node/`（6/6） |
| BBR | VM `tcp apply bbr-fq --confirm`（先验证缺模块拒绝）→ 冷重启持久化 → `tcp rollback` | **PASS**：`tcp-bbr/`（EXT-05 仅虚拟链路对照，见 §4） |
| 网络异常 | `run_netem_impairment.sh`：lo 延迟/20% 丢包/短超时/断连/清理；relay 中断恢复 | **PASS**：`netem/`（10/10）、`relay-two-node/` |
| systemd | QEMU Debian 13 systemd 257：F11/F14/F20/F21 + Phase 03；Ubuntu 24.04 容器真实 systemd | **PASS**：`gate/`、`phase03/`、`p1-02-ubuntu2404/` |
| Docker | VM 内真实构建 `docker/Dockerfile` 并运行产品镜像全链路 | **PASS**：`p1-15-docker-image/`（39/0） |
| Ubuntu 24.04 | Ubuntu 24.04.5 + systemd 容器安装/升级/卸载 | **PASS**：`p1-02-ubuntu2404/`（30/0） |
| arm64 | QEMU user-mode **模拟**执行最终 arm64 制品 | **PASS（模拟）**：`p1-04-arm64/` |
| 独立 VM 边界（P3-04） | QEMU 虚拟机（Debian 13 + systemd 257 + TCG）：安装 → 热加/热删 → repair → 重启 → doctor --client-probe → 备份/恢复 | **PASS（虚拟环境）**：`p3-04-vm-20261221/` |
| 多版本 Xray 兼容 | `run_xray_versions.sh`：3 个真实发行版（arm64）`xray -test` 配置解析 + 真实部署 + 客户端请求 | **PASS**：`tests/e2e-diff/evidence/versions-20261221/` |
| Bash 迁移 | Phase 03 E2E（VM 复跑，固定 Bash oracle `3b2a5045…`）：`218 passed, 0 failed, rc=0` | **PASS**：`phase03/final-vm-218-passed.log` |

## 7. 两类口径统计

### 7.1 RC 交付口径

| 类别 | 总数 | PASS | FAIL | BLOCKED | DEFERRED | NOT_IMPLEMENTED |
|---|---|---|---|---|---|---|
| 原始 28 项功能门禁（保留旧映射） | 28 | **28** | 0 | 0 | 0 | 0 |
| P0 功能正确性 | 17 | **17** | 0 | 0 | 0 | 0 |
| P1 发布质量 | 16 | **16** | 0 | 0 | 0 | 0 |
| P2 外部专项 | 6 | **6（虚拟环境等价）** | 0 | 0 | 0 | 0 |
| 原 NI-01..04 能力补齐 | 4 | **4** | 0 | 0 | 0 | 0 |

> `BLOCKED` / `DEFERRED` 均未计入通过数。2026-12-21 复核：P1-12 的 GitHub Actions
> 已真实完成（PR #201 检查 31 pass / 2 按设计 skipping），P1-11 已由持钥人用生产
> 单密钥完成签名并通过生产锚点 preflight；因此 P1 为 **16/16 PASS**。P2 外部专项
> 已按授权在虚拟环境等价验证 6/6（非真实公网，见 §4）。P1-04 明确标记为 QEMU 模拟，不等同 arm64 实机。

### 7.2 正式生产发布口径

正式发布在 RC 口径之外还需要：

1. 生产私钥签名 `manifest.json` 且生产锚点 preflight `rc=0`（P1-11，**已完成**，2026-12-21，单密钥 Ed25519，指纹 `de1375e3…`）；
2. 在受保护 CI runner 内由 `check_release_gate.py` 给出发布资格（**已满足**：PR #201 检查 31 pass / 2 按设计 skipping，Go 相关工作流全部 success）；
3. `main` 的 `Sync Rill Canonical` 恢复绿色（**已完成**：2026-12-21 04:16 schedule 运行 success）；
4. 维护者决定 tag/Release 命名空间并执行 `publish-go-bridge.yml`（**未执行**；按决定不发 Go 正式版）。

结论：**正式发布的前置门禁已满足**；`publish-go-bridge.yml` / tag / Release 按决定未执行，Go 正式版仍未发布。

## 8. 结论与仍需人工执行的最小操作集合

| 问题 | 结论 |
|---|---|
| 是否可作为 RC 交付 | **是**（28/28 门禁 PASS；P0 17/17；P1 16/16 PASS；无 FAIL / BLOCKED；P2 6/6 虚拟环境等价 PASS，非真实公网） |
| 是否满足正式发布前置门禁 | **是**（生产私钥签名 + 生产锚点 preflight `rc=0`；受保护 CI 发布资格已产出；main 同步修复已转绿） |
| 是否已发 Go 正式版 | **否（按决定不发布）**（未打 tag、未发 Release、未上传桥接资产、未切换默认渠道） |
| 是否可替代现有 Bash 稳定版 | **否**（Bash 冻结在 v3.3.6 为默认渠道；Go RC 未发布、未切换默认入口） |
| 仍需人工执行的最小操作集 | ① 如后续决定正式发布：维护者执行 `publish-go-bridge.yml` 产出版本/Release；② 需要时在 arm64 实机复核 P1-04；③ 需要时做公网专项 EXT-01..06 的真实公网复核（虚拟等价已完成） |

剩余风险（均已登记、未伪造）：真实公网 CA/运营商/云防火墙/跨地域性能未在真实公网验证（仅虚拟环境等价，见 §4）；arm64 仅 QEMU
用户态模拟；Docker/Pebble/Ubuntu 容器运行在 QEMU TCG 嵌套 Docker 中（非宿主硬件 Docker）；
镜像 `VOLUME` 目录在 purge 后保留（受管文件已删）；Rill 真实 v1.0.1 资产已在沙箱根完成安装/校验/升级，未做系统级部署且沙箱 uninstall 未完成；P3-04 独立 VM 仅覆盖优雅重启与单机备份/恢复，未覆盖硬断电与接管/迁移。
