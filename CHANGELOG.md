# CHANGELOG

## Go 0.3.0-rc.3 预发布（2026-12-23）

> 状态：已由受保护 `publish-go-bridge.yml`（run `51414260352`，`channel=rc`）完成生产签名并发布为 GitHub **Pre-release**，来源 `main` 合并提交 `71b81185de159c36d7e4590a651b58a7a5d169ec`。仅 RC 预发布；Bash `v3.3.7` 保持默认入口，未切换普通用户，正式稳定版仍为 NO-GO。

### 本轮收口

- 合并 PR #252：P2/P3 审计项收口、矩阵开放项 `open_total=0`、历史证据/构建产物深度清理（约 9.6 万文件，`tests/` 约 2.0G→26M）。
- 修复 CI 链：离线 Nginx 缓存清单 Ed25519 测试签名、systemd 检查持久化到 `/opt/audit`、Docker/systemctl 兼容契约、空配置容器监督启动与 `container up` fail-closed 保持、`supervise --container` 参数白名单。
- 修复部署与运行时：全新根目录遍历权限、Nginx TLS 前端重定位、F01/F21/F22 夹具兼容 Xray 26.12.22。
- 打包默认版本与镜像 `ARG VERSION` 更新为 `0.3.0-rc.3`。

## Go 0.3.0-rc.2 预发布与修复轮（2026-12-22）

> 状态：`go-v0.3.0-rc.2` 已于 2026-12-22 经受保护 `publish-go-bridge.yml`（`channel=rc`）生产签名并作为 GitHub **Pre-release** 发布（目标提交 `cf6d5b6e62cf9cc3fb3e10350a252c00fd257b35`）；不发布 stable、不替换 Bash `v3.3.7` 默认入口、不手工使用生产私钥签名。详见
> `docs/release/pre-release-audit/18-RC2-RELEASE-EVIDENCE-20261222.md` 与
> `docs/release/pre-release-audit/17-RC2-FIX-ROUND-20261222.md`。

### 修复

- **Nginx 制品清单验签（SEC-01）**：`release-manifest.json` 强制 Ed25519 签名；
  未签名/签名错误清单 fail-closed（需外部 Nginx 制品发布流水线补签）。
- **recover 纳入签名发布链（I-01）**：打包清单与 `internal/release` 校验
  `idleleo-recover-linux-{amd64,arm64}`。
- **供应链与脚本执行**：Xray 下载 HTTPS/环回限制与可选 `IDLELEO_XRAY_PIN_SHA256`；
  acme.sh 引导 HTTPS+`bash -n`+最小环境，安装器摘要可经 `IDLELEO_ACME_INSTALLER_SHA256` 固定（未设置时不做摘要比对）；ACME reload 去除 `sh -c`，
  按无 shell 的 `&&` argv 分段直执；Rill 无 pin 时验证 `SHA256SUMS.sig`，
  发布工作流生成并上传该签名；诊断脱敏扩展字段与 token 形态兜底。
- **可靠性与状态一致性**：identity/metadata 镜像写盘错误不再吞；变更回滚后重载旧配置；
  防火墙持久化失败 fail-closed 回滚；故障注入/公钥覆盖环境变量在生产二进制中隔离或拒绝；
  中转/多入站 share 输出全部 VLESS 入站链接与 Clash；迁移审计纳入自定义 dns/routing/outbounds、
  旧 geo 目录与 `.user-managed` 证书；恢复输出提示归档外文件不删除。
- **门禁与夹具**：F02/F20 去除无条件通过，gap/not-implemented 失败、divergent 需复核标记；
  门禁校验 P0=20、F20/F25 批准元数据、禁止 `check(True)`；`--only` 子集不算通过；
  打包默认版本改为 `0.3.0-rc.2`。


## Go 0.3.0-rc.1 预发布与独立复核（2026-12-22）

> 状态：`go-v0.3.0-rc.1` 已于 2026-12-21 作为 GitHub **Pre-release** 发布
> （目标提交 `82ecb1ac73f4cfe14785c8237a0519aaf6db6cb7`，Ed25519 签名清单与
> SHA256SUMS 已核对）；稳定默认渠道仍为 Bash `v3.3.7`，不自动切换到 Go。
> 本轮独立复核报告见 `docs/release/pre-release-audit/16-INDEPENDENT-REAUDIT-20261222.md`。

### 修复

- **Go 自更新版本比较**：按 SemVer 2.0 处理预发布标识（`0.3.0-rc.1 < 0.3.0-rc.2 < 0.3.0`），
  避免 RC 之间误判“已是最新”或将稳定版视为可升级到旧 RC。
- **`xray generate` 覆盖保护**：`--nginx-out` 与 `--fragments-out` 目标文件同样受
  `--force` 预检保护，并改为同目录临时文件 + fsync + rename 原子写入。
- **Nginx 配置注入面**：XHTTP/WS 路径拒绝 `; { } # $ " \` 与 `.`/`..` 段；TLS 证书/私钥
  路径要求为绝对、干净且不含 Nginx 元字符。
- **短 ID 移除提示**：已绑定用户被删除后不再误报“所有 shortId 均已保留”。
- **下载重定向策略**：自更新、Nginx、Xray、GeoData、Rill、ACME 引导下载统一拒绝
  HTTPS→HTTP 降级与携带内嵌凭据的重定向。
- **ACME DNS hook 校验**：要求绝对路径、非符号链接、非组/其他可写，属主为 root 或当前用户。
- **组件更新重启失败**：systemd 重启失败时回滚上一版本并返回失败，而非仅记录警告。
- **备份恢复权限**：恢复时不保留组/其他写位，私钥、身份、ACME 账户与 Xray 配置强制 `0600`。
- **子命令帮助**：TTY 下按终端宽度软换行，避免 40/60/80 列横向溢出。
- **i18n**：补齐 fa/ru/ko 安装路径、ONLY 警告、Rill/RillML 与统计确认等 65 条英文残留，
  并本地化权限不足与 service 仅限真实根目录的错误原因。


## 未发布 — Go 管理器 RC 第二轮收尾（2026-12-20）

> 状态：**RC 候选，已合并 main（PR #201，2026-12-21）、已用生产私钥完成签名（2026-12-21）；
> 未打 Go tag、未发 Go Release、未切换默认安装渠道**。
> 产品提交 `1c05b26a831fc9781aadf2a791ef3b5522304c37`（分支 `work/go-hardening-parity-20261119`，
> PR #201）。该轮记录时 Bash 基线为 `v3.3.6`；Bash `v3.3.7` 已于 2026-12-21 发布。
> 制品 `dist/rc-1c05b26a8/`；证据 `tests/go-parity/evidence/rc-final-20261220/`。

### 新增（仅 Go 管理器）

- **ACME DNS-01**：`idleleo xray cert issue|renew --challenge dns-01`，支持通配符域名；
  内置 `exec` 钩子（`present|cleanup FQDN VALUE`）与 `rfc2136` 动态更新（可选 TSIG、
  自动/SOA 发现 zone）；支持自定义 `--dns-resolver`、传播超时/轮询与
  `--dns-skip-propagation-check`。失败/成功均原子保留旧证书对。
- **ACME EAB**：`--eab-kid/--eab-hmac` 或 `IDLELEO_ACME_EAB_KID/HMAC`；lego
  `RegisterWithExternalAccountBinding`；CA 要求 EAB 而缺失时给出可操作提示；HMAC 不进入
  日志、审计参数或 dry-run 输出；EAB HMAC 校验对齐 lego（仅 base64url）。
- **Rill 管理命令**：`idleleo rill verify|diagnose|timeline|mode|route-stage|
  auto status|confirm|revoke|fuse-ack` 转发原生 manager；`install` 按 Canonical Pin 或
  不可变 Release SHA256SUMS 校验 bundle/helper、原生 helper 解包、官方安装器、自动/显式
  升级与 `--yes`；`uninstall [--purge] --yes` 委派已安装两阶段卸载脚本。写操作沿用 root
  与容器写入门禁。
- **`stats --reset`**：`idleleo stats --reset --yes [--pattern] [--json]`，先 `-reset=true`
  清零再 `-reset=false` 复核；缺 `--yes` 退出 1 且零查询；与 `--watch` 互斥；JSON 加
  `reset:true`。
- **P1 自动化夹具**：`tests/go-parity/acme/run_pebble_local.sh`（Pebble + challtestsrv，
  EAB/HTTP-01/DNS-01/续期/失败）、`tests/go-parity/phase04/run_ubuntu2404_cycle.sh`、
  `tests/go-parity/phase04/run_docker_product_cycle.sh`、
  `tests/go-parity/parity/scripts/bench_cli_startup.py`。

### 修复 / 优化

- **卸载停止容器运行时**：systemd-free 产品容器中 `xray uninstall` 先经
  `container.Down` 停止 Go 管理的 xray/nginx 并跳过 systemctl shim，避免配置删除后进程
  仍监听端口；`nginx.Uninstall` 直连模式传 `NoService`。
- **`xray cert status`**：缺失私钥不再误报 `keyPresent=true`（显式 `Lstat` 普通文件）。
- **Rill Release 下载**：增加 512 MiB 上限与部分文件清理。
- **i18n 延迟加载**：1.4 MB 目录不再在 `init` 解析；机器命令启动 −62%~−71%、最大 RSS
  −37%~−38%、并行 16/32 次分别提速 3.62×/2.18×（`optimization/startup-memory.json`）。
- **卸载卷语义**：Docker `VOLUME`（`/etc/idleleo/conf`、`/var/log/xray`）目录保留属预期，
  受管文件已移除；文档记录说明性警告。

### 验证

- 28 项功能门禁（产品提交 `1c05b26a8`，QEMU Debian 13 + systemd，固定 Bash oracle
  `3b2a5045…`）：**PASS 28 / FAIL 0 / BLOCKED 0**（`rc-final-20261220/gate/`）。
- P0 17/17 PASS；L0 **83/83**；`gofmt`/`go vet`/`go test`/`go test -race`/`go mod verify`
  全部通过；amd64+arm64 交叉编译 4 制品。
- P1-02 Ubuntu 24.04（真实 systemd 容器）30/0；P1-04 arm64 **QEMU 模拟**（非实机）PASS；
  P1-15 真实 Docker 产品镜像 39/0；P1-16 Pebble ACME 51/0；P1-11 临时测试密钥流程 PASS
  （生产私钥人工签名仍 DEFERRED）。
- 双机 relay 6/6、netem 10/10、TCP/BBR apply→重启持久化→rollback、Phase 03 218/0。
- CI（push + 草稿 PR #201）：9 个相关工作流已触发但持续 pending/queued、无 runner 接单，
  P1-12 记为 **BLOCKED**；本地同口径全部通过，不伪造 CI 结果；未合并 main、未触发 Release/tag。

## 未发布 — Go 管理器 RC 收尾（2026-12-20）

> 状态：**RC 候选，未合并 main、未打 tag、未发 Release、未用生产私钥签名、未切换默认安装渠道**。
> 产品提交 `e4067146c68209cdecdb0e1487bb92daa69c7261`（分支 `work/go-hardening-parity-20261119`）。

### 修复

- **F01 Reality 端到端验收根因修复（测试框架假设，非产品数据面）**：旧夹具未指定
  `--target`，默认连接公网 `example.com:443`，隔离 VM 无公网出口导致握手超时/重置。
  夹具改为自包含本地环境：临时 CA + 本地 TLS 1.3 target（`127.0.0.1:18443`，SNI 记录）+
  本地 HTTP origin（`127.0.0.1:18080`，命中计数），真实 Xray SOCKS5 客户端访问唯一探针
  路径，断言 HTTP 200、origin 恰好命中 1 次、access log 与 TLS 握手日志；增加错误
  publicKey / shortId / serverName 三个负向控制（均被拒绝且 origin 命中 0）。修复后
  连续三轮 33/0（另有全量门禁一轮 33/0），无公网依赖。
- **F20 fail2ban 环境依赖与竞态修复**：
  - Go 管理器 [`internal/deploy/fail2ban.go`](internal/deploy/fail2ban.go) 补齐 journald
    可读性检查（与 Bash 对齐），并在包内 `jail.d` 已定义 `[sshd]`（Debian 13
    `defaults-debian.conf`）时复用包定义而非重写 `sshd.local`；
  - 新增确定性单测 [`internal/deploy/fail2ban_env_test.go`](internal/deploy/fail2ban_env_test.go)
    覆盖 sshd/ssh 分支、无 active unit、journal 不可读、未安装、已安装未运行、重复安装幂等、
    包 `[sshd]` 复用、外部 jail 不被覆盖、卸载保留用户配置等 9 类场景；
  - 夹具按真实环境分支断言，Bash 基线桩掉写操作型 `systemctl`，快照/恢复前停止并等待
    `fail2ban-server` 退出，S3 改为有界轮询 `ping` 并避免 `fail2ban-client -x start`
    对运行中 server 重放配置（原会导致 `DuplicateJailException('sshd')`）。VM（有 sshd +
    systemd）110/0，宿主（无 sshd/无 systemd）111/0，修复后三轮 VM 连续 0 failed。
- **F23/F24 夹具去除对宿主安装态的顺序依赖**：F23 为 PTY 菜单自备安装态沙箱根，F24 在
  隔离空根断言 `rc=3` 且零写入。
- **Rill canonical 同步**：用 `scripts/generate_rill_host_contract.py` 重新生成
  [`repository_files/rill_integration/HOST_CONTRACT.json`](repository_files/rill_integration/HOST_CONTRACT.json)
  （修复 `#198` 改动 `install.sh` 后 main 上 `Sync Rill Canonical` 的 release surface
  摘要过期；`verify_rill_host_contract.py` PASS，待合入 main 后该计划任务转绿）。
- **Phase 03 迁移 E2E 脚本适配当前严格契约**：只读 `bridge audit/status` 不再传
  `--container`；TLS 私钥按服务策略设置属组/模式（relay 无 xray unit 时为 0600）；
  GeoData 夹具补齐 `.sha256sum`；容器专属写确认门禁仅在容器标记存在时断言；已接管后
  Bash `-u` 的拒绝语义按现行安装器断言；快照基线贴近各步骤。

### 验证

- 门禁 F01–F28（QEMU Debian 13 + systemd）：**PASS 28 / FAIL 0 / BLOCKED 0**（证据
  `tests/go-parity/evidence/rc-20261220/gate/`；历史 2026-12-18 为 26/2/0，原始证据保留）。
- L0 功能对等 **83/83 MATCH**；`go test -count=1 ./...` 与 `go test -race -count=1 ./...`
  均 `rc=0`；`gofmt -l cmd internal tests` 为空；`go vet ./...`、`go mod verify` 通过。
- 双机中转 6/6、TCP/BBR 事务（apply→冷重启持久化→rollback）、受控 loopback netem
  延迟/丢包/超时/断连、Phase 03 迁移 E2E（见 `docs/release/RC_ACCEPTANCE.md`）。
- 发布候选制品 `dist/rc-e4067146c/`：amd64/arm64 主二进制与 recover 二进制、`SHA256SUMS`、
  未签名 `manifest.json`；已用一次性测试密钥验证签名/拒绝篡改/拒绝未签名（测试密钥不在
  生产信任链，生产锚点未变），详见 `docs/release/signing-handoff.md`。

### 未发布说明

- 未直接合并 `main`；未推送 tag；未创建 Release；未修改 Bash 默认入口与 bridge 资产；
  生产签名与公网专项验证（公网 CA、运营商网络、云厂商防火墙、跨地域性能、公网 BBR 收益、
  公网 Reality 连通性）保持为外部/人工门禁；DNS-01/EAB 明确为未实现能力。
## 3.3.7 — 2026-12-19

- Rill Xray Agent 使用 RillML 1.10.0 的签名索引。原生安装程序覆盖 x86_64、aarch64 和 arm 三种 Linux musl 目标，宿主契约与辅助程序校验逻辑保持一致。

## 未发布 — Ed25519 发布验签密钥轮换（2026-12-19）

### 变更

- **轮换发布验签 Ed25519 密钥**（引入提交 `9e6220757b60ce7b642d1f4a50d6d364d02a26ae`，轮换时间 2026-12-19 00:17 CST / 2026-12-18T16:17Z）：
  - 新公钥（SPKI PEM，版本元数据与 Go manifest 共用）：`MCowBQYDK2VwAyEABcpZ36XVT/SC6eNK5boYnnHsck5W7NOLa2NSJLXgusg=`
  - 公钥 SHA-256 指纹（DER）：`de1375e3089313fab6f4cf9ee6eebd43ad9b0811a50746f3c21e0c3d6199c524`
  - 同步更新的 GitHub Actions secrets：`IDLELEO_RELEASE_ED25519_KEY`、`IDLELEO_VERSIONS_ED25519_KEY`（单密钥策略，两者必须为同一把私钥，一次轮换同时更新）
  - 影响锚点：`internal/release/signature.go` 的 `releasePublicKeyPEM`、`install.sh` 的 `shell_versions_pubkey_pem`

## 3.3.6 — 2026-11-07

### 修复

- **`-u` 不再装载 Go 迁移入口**：3.3.5 的 `-u` 分支仍保留旧的
  `bridge_manual_invocation="on"` 赋值。该代码路径当时已不可达，但后续合并
  可能意外恢复自动迁移提示。本版删除该赋值：`-u`、`auto_update`、菜单与 cron
  都不探测、不提示、不下载任何 Go 资产，唯一入口保持显式
  `--internal-bridge-offer`。
- **补全 3.3.5 未写入的 17 条翻译**：xHTTP 413 警告与休眠 bridge 文案在
  en/fr/ru/ko/fa/zh_CN 的 `.po` 中缺失，非中文界面会回落到中文。已补齐并重编
  `.mo`，`version` 时间戳同步更新。
- **翻译版 README 增加 Go 管理器状态说明**：明确当前版本不提供 Go 二进制、
  不启用迁移；唯一入口为 `--internal-bridge-offer`，仅供维护者验证。
- **新增回归门禁**：`test_bridge_offer_dormant.sh` 防止未来合并重新暴露自动
  迁移入口，`test_i18n_catalog.sh` 增加“新警告不得回落中文”的断言，均已接入
  CI。

### 说明

- Go 管理器仍为实验性。本版不发布 Go 二进制、不写入 bridge 清单，也不新增任何
  用户可见的迁移入口。

## 3.3.5 — 2026-11-07

> 状态：**待发布**。版本号、CHANGELOG 与测试断言已就绪；实际发布需与生产
> `bridge/asset.json`（P0-2）同批合并 `main`，本轮未合并、未打 tag、未发 Release。
> 影响面见 `docs/release/BASH_VERSION_3_3_5_ASSESSMENT.md`。

### 新增

- **Go 迁移入口（Bridge-aware Bash）**：手动 TTY `-u` 在版本检查后提示是否迁移；
  `auto_update`、`--yes`、非 TTY 一律不触发。入口只读
  `/etc/idleleo/bridge/asset.json`，缺文件/字段不完整时干净跳过（不下载、不改动）。
- **真机写入门禁**：容器内仍要求 `IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY`；
  真实 root 主机放行切换，但先在 `/var/log/idleleo/system-writes.log`（0600）写入
  可审计记录，写失败则拒绝。

### 修复

- **xHTTP 上行超过 1MB 返回 413（历史模板缺陷，非本版引入）**：`335f4d8c`
  起生成的 `/etc/idleleo/conf/nginx/00-xray.conf` 把 xhttp location 的
  `client_max_body_size 0;` 注释掉，Nginx 回落默认 `1m`，`stream-one`
  的大请求体（如 `git push`）失败；ws location 一直正常。模板已改为生效行，
  并去掉对 `grpc_pass` 无效的 `proxy_buffering` 假配置。已部署节点需要
  **重装**或手工放开该行；`-u` 不重建 Nginx 配置，更新成功后会打印提示。
- **保留的 auto_update cron 与全量重装不会静默回退迁移**：Bash 自更新与安装
  bootstrap 原先无条件把 `/usr/bin/idleleo` 重新指向 `/etc/idleleo/install.sh`；
  现在检测到 Go 入口或 journal `COMMITTED` 时只刷新 Bash 脚本、恢复 Go 入口，
  不会把已提交的迁移改回 Bash（Phase 03 回归覆盖）。
- **`-u --yes` 不再在“实际更新成功”后触发迁移入口**：此前该分支会重新执行
  刚下载脚本的 offer，`--yes` 在子进程里丢失；现在 `--yes`、`auto_update`
  与非 TTY 一样直接返回，Phase 03 回归覆盖了“真实升级成功 + TTY + `--yes`”。
- **迁移保留证书续期与自动更新 cron**：Go 尚无等价执行器的 `ssl_update.sh`、
  `auto_update.sh` 在切换后保留原 cron，只有已有 Go 执行器的 `geo_update.sh`、
  `xray_stats.sh` 被移除；`schedule status` 仍如实标记 `degraded`。
- **真实 root 迁移不再被容器标记硬阻断**：容器标记只用于区分执行环境，
  不再作为真机拒绝条件。

### 迁移说明

- 已发布 v3.3.4 资产保持不变（`install.sh` SHA-256 `0af8e8f2…`）；本条目对应新资产，
  由 `publish-shell-version.yml` 在合并 `main` 后自动发布。

## 未发布 — Go 管理器迁移（Phase 04 候选）

Phase 04 完成容器级验收与发布候选，但**发布门禁仍为红灯**；证据等级
`CONTAINER_VERIFIED`，不是“真实 VPS 已验证”，真实 ACME 不纳入本轮。

### 新增

- **Go 自更新通道**：`idleleo update status|check|apply|configure`。manifest
  `channel=go`、per-asset SHA256/size、ELF 校验、原子替换、健康检查、失败回滚；
  错误 SHA、截断下载、非 ELF、降级、磁盘满均保留旧二进制；恢复失败 exit 10。
- **证书外部续约契约**：DER 指纹基线，变化才 `restart xray` / `reload nginx`；
  未变不重启；world-readable 私钥拒绝 reload；到期/<30 天显式降级。
- **服务类 CLI**：`idleleo service status|start|stop|restart|reload|logs`，
  仅允许 `xray`、`nginx`、`idleleo-schedule.timer`。
- **只读查询**：`idleleo stats [--json]`（真实 `xray api statsquery`）、
  `idleleo rill status`（absent/active/stale，不写 Rill 状态）。
- **发布候选**：`packaging/build-go-release.sh` 生成 linux-amd64/arm64 +
  `SHA256SUMS` + `manifest.json`；`assets/go/` 记录候选身份。

### 验证

- 固定 digest Ubuntu 24.04 特权 systemd 容器：`42/42 PASS`，含真实 Xray 统计、
  systemd 重启计数、证书变化/未变化、更新失败注入。
- 双架构产物各自在对应平台容器执行 exit 0；manifest 真实 HTTP 下载校验
  `verified=true`。
- `go test ./...` / `go vet ./...` exit 0。

### 已知限制

- `check_release_gate.py` 实测 exit 2（28 pending + 28 个功能测试缺失）；未改 JSON
  状态、未伪造执行器。因此未合并 `main`、未打 tag、未发 Release。
- 自动更新需显式配置 manifest URL，否则用户失去自动更新（每轮记录 `degraded`）。
- ACME 签发/续期/清理、Rill 安装/授权/卸载、`backup/restore/purge`、
  Xray/Nginx 更新、Fail2ban、防火墙、多发行版/SELinux、真实 VPS 均未实现或未验证。
- 详见 `docs/release/KNOWN_LIMITATIONS.md` 与 `docs/go/PHASE_04_REPORT.md`。

## 未发布 — Go 管理器迁移（Phase 03 收尾）

实验性 Bash → Go 迁移路径补齐 Phase 03 缺口；证据等级为容器级
`CONTAINER_VERIFIED`，**不是“真实 VPS 已验证”**，真实 ACME 不纳入本轮。

### 新增

- **原生 Go 定时入口**：`idleleo schedule install|remove|run|status`，
  由 `idleleo-schedule.timer` 接管旧 cron 的 `auto_update.sh`、`ssl_update.sh`、
  `geo_update.sh`、`xray_stats.sh`。GeoData 刷新与统计采集为完整实现
  （原子替换、真实 Xray Stats API）；自动更新与证书续期为**显式降级**
  （无 Go release 通道 / 无 ACME），每轮写入 `schedule.log`，不再静默暂停。
- **Rill 契约**：审计、快照、候选预验收、激活与回滚均纳入 Rill 状态与文件哈希；
  观测漂移时 validate 以 exit 6 拒绝。
- **迁移审计增强**：`bridge audit --summary` 展示完整变更摘要；未知 Xray 顶层键与
  自定义 nginx 片段进入 `customItems`，未确认时 `prepare` 以 exit 6 拒绝
  （`--acknowledge-custom`）。
- **权限/软链修复**：runtime config world-writable → 0644；私钥 → 0640 且归属 xray 组；
  runtime 配置符号链接与越界 entry 软链 → `blocked`；修复随回滚恢复原 mode/group。
- **03-D 预验收**：validate 运行转换后 metadata 的候选 `status --json`，校验
  `installed` 与 `config.matchesMetadata`；relay 允许无 runtime 配置。
- **故障注入**：`prepare --fault disk-full`（ENOSPC → exit 13，零 journal/plan）、
  Bash 下载截断、Go GeoData 下载截断；`activate --fault after-schedule` 可在
  timer 安装与权限修复后中断并回滚。

### 修复

- `packaging/install.sh` manifest 解析括号错误（对 dict 调用 `.get` 后再 `json.load`）。
- relay 无 runtime 配置时 `status` 报错，导致 03-D 预验收无法通过。

### 迁移说明

- 迁移仅在 `idleleo --update` 的真实 TTY 手动路径提示；`--yes` 与自动更新不触发。
- 保留配置、证书/私钥、用户、用户自定义 cron 与 nginx 自定义片段。
- 回滚使用 `/opt/idleleo/recovery/idleleo-recover`；已 `COMMITTED` 后不隐式逆向迁移。
- 本轮未合并 `main`、未打 tag、未发 Release。

## 3.3.4 — 2026-11-05

菜单 i18n 的 locale 依赖修复，以及 GeoData 手动刷新前置确认。

### 修复

- **菜单不再依赖系统 locale**：主脚本直接读取 `.mo` 生成离线查表函数，
  所选语言 → 英文 → msgid 逐级回退；最小 Ubuntu/CentOS 只生成
  `C/C.utf8` 时，选英文也能得到英文菜单，不再退回中文。
- **语言前缀同步刷新**：切换语言后 `[信息]/[错误]/[警告]` 一起更新，
  不再出现英文菜单配中文前缀。
- **菜单语言显示修复**：中文默认不再显示空的“当前语言”，最小镜像也不会
  再因未生成的 locale 打印 `setlocale` 警告。
- **GeoData 手动刷新加确认**：默认 N，直接回车取消；文案说明会下载
  `geoip.dat` 与 `geosite.dat`、写入目录、Xray 运行中会重启以及大致耗时。
  取消返回 1，与 `--stats-reset` 一致；自动化可用
  `GEO_REFRESH_ASSUME_YES=1` 跳过确认。
- **真实终端宽度自适应**：统计表和主菜单改用 `/dev/tty` 的 `stty size`，
  不再在命令替换里依赖永远为假的 `[[ -t 1 ]]`；45/80/100/120 列真实 tmux
  下框线不再折断。
- **实时监控修复**：删除顶层误用的 `local`，`--watch` 的 stderr 为空；
  首次查询成功前不打印标题，API 不可达时 stdout 仍为 0 字节。
- **GeoData 迁移 fail-closed**：旧目录出现子目录/符号链接时不再“成功”迁移后
  删除；保留原目录、旧 cron 与失败标记。复制失败会清理本次写入的 `.dat`，
  同名不同内容的旧文件保留为备份。隐藏普通文件（`.foo`）与两个 `.dat` 一样
  纳入复制和备份比较，不再被备份清理静默删除。managed 状态不再重复打印
  “已切换”日志。
- **安装/更新路径统一迁移**：`set_xray_config_path` 不再自行 `mv` 覆盖，而是
  复用上面的同一个事务式迁移；单个 `.dat`、同名不同内容、隐藏文件和非普通
  条目都按同一策略处理。迁移失败时 `xray_install`/`xray_update` 中止，不再
  继续启动服务。
- **主菜单行宽与清屏**：内容行与节标题/分隔线都按显示宽度截断，Rill 检测
  长句按词换行；45/80/100/120 列真实终端下每一行（含 fr/ru 等长翻译的
  `├─` 标题行）都闭合在框线内，不再折行或越界。`NO_COLOR=1` 时
  `menu_clear`/`rxa_clear_screen` 不再调用 `clear`，菜单在真实 PTY 上 0 ESC。
- **`--stats` 只读契约**：旧 `status_config.json` 的清理移到 root 检查之后；
  非 root 运行 `--stats` 不再删除任何文件。
- **菜单与统计一致性**：缺语言目录时与统计 helper 一样回退英文；菜单预初始化的
  “未安装/信息/警告/错误”会随语言刷新；无 `api.listen` 时统计菜单明确提示。
- **systemd 沙箱边界**：`ProtectSystem=strict` 下支持多条 `ReadWritePaths`
  累加；真实 systemd + `User=nobody` 容器验证：没有资产写路径时 fail-closed，
  有 `/etc/idleleo/share/xray` 与日志写路径时迁移成功且服务保持 active。
- **其它修复**：`--reset` 提示补回 `Y`；`countdown` 在 `NO_COLOR`/`TERM=dumb`
  下 0 ESC；旧 `status_config.json` 在启动与 `--stats` 时清理；“只刷新单个
  `.dat`”的不可实现选项已移除；“其他选项”新增 GeoData 直达入口；修正英文
  翻译（`geo_update.sh`、`Active jail list` 等）；流量阻断表格按 UTF-8 单元
  宽度对齐。
- **恢复/卸载/清空证书加菜单确认**：这三项在备份恢复菜单里默认 N，
  确认前不会覆盖配置、卸载服务或删除证书。

## 3.3.3 — 2026-11-05

GeoData 自动迁移与统计界面改版。

### 改进

- **GeoData 全自动迁移**：启动钩子仍是唯一路径，不再让用户在菜单里选择
  “立即迁移 / 移除旧任务”。仅当检测到旧 `geo_update.sh` cron 或真实
  `/usr/local/share/xray` 目录时才执行。注意：**只有 3.3.3 及以后版本的自更新
  能在同一进程内完成迁移；真实 3.3.2 进程没有这段代码，升级后会在下一次启动
  或进入菜单时迁移。**
- **状态单一来源**：custom 配置不再被摘要误报为“原生自动刷新”，迁移失败态
  不再同时显示“已开启”。菜单只展示事实状态与手动补刷入口。
- **统计界面**：总览与入站明细分区、框线、右对齐数值、B/KB/MB/GB 自动换算；
  3.3.3 的自适应只在显式 `XRAY_STATS_WIDTH` 时有效，真实终端自动检测在 3.3.4
  修复。
- **实时监控**：固定标题、刷新间隔与退出提示，TTY 下清屏且退出恢复光标。
  3.3.3 顶层误用 `local`，非 TTY 的 stderr 也会被污染，3.3.4 修复。
- **统计多语言**：表格、空态、错误与确认接入现有 gettext 体系，六种语言同步；
  缺译时非中文环境回退英文。
- **语言选择修复（3.3.3 未生效）**：3.3.3 使用 `LANGUAGE` + `C.UTF-8`，
  在 Ubuntu 24.04 / CentOS Stream 10 的 glibc 下不会选择目录，实际仍退中文；
  3.3.4 改为直接读取 `.mo`。
- **统计菜单**：顶部显示当前开启状态与 `api.listen`，开/关确认明确会重启 Xray。

### 约束

- `--stats --json` 的 `schemaVersion: 1` 结构与退出码
  `0/1/2/3/4/5/130` 保持不变；失败态 stdout 仍为空。
- GeoData 迁移继续 fail-closed：配置测试失败、重启失败、布局失败均回滚并保留
  旧 cron；手写 cron、未运行服务不重启。

## 3.3.2 — 2026-11-04

流量统计读取与发布资产版本。

### 新增

- **统计读取**：新增 `--stats`、`--stats --json`、`--stats-reset`、
  `--stats-watch [秒]` 和“其他选项 → Xray 流量统计”子菜单；读取委托
  `/etc/idleleo/scripts/xray_stats.sh`（0600 root），主脚本不复制查询逻辑。
- **回环统计 API**：统计片段新增 `api.listen=127.0.0.1:10085`，不引入
  `HandlerService`/dokodemo-door；旧 v3.3.x 统计配置首次读取时确认补写，
  失败自动还原原配置。
- **第五 Release 资产**：发布 `xray_stats.sh`、`SHA256SUMS` 与
  `release-manifest.json` 的 `statsScriptSha256`；脚本缺失时按 SHA 校验下载，
  校验失败只影响读取，不影响统计开关。

### 验证与门禁

- 新增 `test_xray_stats_readout.sh`，覆盖查询、reset、watch、JSON、
  未开启/无监听/API 不可达/坏 JSON/非 root/校验失败等失败态，且断言
  所有失败态 stdout 为空、无假 0。
- 现有 16 项统计幂等测试保留；Debian 12、Ubuntu 24.04、CentOS Stream 10
  真实 Xray CI 矩阵均通过（16/16 + 25/25）。

## 3.3.1 — 2026-11-02

审计复核后的修复版本。

### 修复

- **非交互 `-u` 假成功**：`read` 失败、非 TTY、EOF 返回非零并明确提示“未升级”；
  `--yes` 只自动确认同一 minor，跨 minor 必须显式 `--allow-major`
  （非交互场景仍需同时给 `--yes`）。`-u auto_update` 的跨 minor 保护不变。
- **离线 `--purge` 残留**：不再依赖 `xray_installer_ref`/metadata，也不依赖二进制
  是否存在，直接 stop/disable（unit 存在时）、删除 Xray 二进制、`/usr/local/etc/xray`、
  配置目录和 systemd unit 并 `daemon-reload`；保留配置的选择不变。
- **中转卸载中断**：Nginx 目录/unit 已不存在时不再让 `uninstall_nginx --force`
  返回失败，relay purge 能继续删除 `/etc/idleleo`；清理后不再向已删除的日志
  文件写入（消除 `tee: No such file or directory` 假错误）。
- **备份权限与失败处理**：备份使用 0600，旧备份迁移；tar 非零时删除半成品并返回失败，
  不再报告“备份成功”。
- **日志泄密**：日志目录 0700、`install.log`/归档 0600；`basic_information`
  的 UUIDv5 映射字符串与 `mode_switch_reuse` 的完整 UUID 仅输出到终端/信息文件，
  不写 `install.log`；旧日志做权限迁移。CI 脱敏与诊断扫描同步覆盖
  `UUIDv5`/`映射字符串`/`idc`。
- **缺 Xray 修复**：二进制不存在时按安装/修复路径继续 `-x`，不再因无法备份而拒绝。
- **失败记录与 installer 身份**：记录增加 `schema:2`、`installer_ref`/`installer_sha`；
  同一 Xray 版本换 installer 会重试；无 schema 的旧格式 Xray/Nginx 记录各允许
  一次重试；schema:2 的空身份记录不会每天重复重试。
- **Shell 版本防护**：`auto_update.sh` 读取实际安装的 `shell_version` 数值比较；
  在线版本低于已安装版本时拒绝降级且不写 `install_config`；启动时修正
  config 与实际脚本版本不一致。
- **Purge 混合态与损坏元数据**：relay purge 一并清理残留的 `/usr/local/etc/xray`、
  `/usr/local/share/xray`、`/usr/local/bin/xray` 和 Xray unit；`install_config.json`
  损坏时只输出诊断警告，不再把已完成的文件清理报告为失败。
- **Release 重发与 API 基线**：Release 工作流在幂等重跑时也刷新 jsDelivr，
  并同步写入 `compatibility-baselines.json`；3.3.1 基线覆盖
  `direct`/`shell-first`/`reinstall`/`failure-recovery`/`restart-recovery`/`fallback`。
- **非 root `idleleo -s`**：在纯只读分发前明确提示需要 root（信息文件保持 0600），
  不再以原始 Permission denied 失败。

### 同版本重发说明

3.3.1 为同版本重发，安装器字节已更新但 `shell_version` 仍为 3.3.1。已安装旧 3.3.1 的
节点不会通过 `-u` 自动获得新安装器（同版本跳过）；`-x` 只更新 Xray 核心，不更新
Shell。请用重新安装/手动覆盖 `/etc/idleleo/install.sh` 的方式取得新包。

### 验证与门禁

- 新增定向测试：非交互确认与同/跨 minor 三档、离线卸载、备份权限/tar 半成品/
  低权限读取、`basic_information` 日志隐私、缺 Xray 修复（走生产备份函数）、
  失败记录 schema/空身份二次抑制、Shell 元数据回退、旧 `auto_update.sh` 路径。
- `relay-guards` 纳入 `release-gate` / `release-candidate-gate`；真实 purge
  （含二进制/unit 缺失的中断场景）、五模式全新安装矩阵、旧自动更新路径全部进入门禁。
- 文档补充两步升级、`--yes`、`--install-relay`、`--purge`、XTLS 迁移和
  自动更新不跨 minor 的说明；恢复被替换成中文的英文 README。

## 3.3.0 — 2026-11-02

首个把第四阶段优化完整交付的 Shell 版本。

### 新增

- **中转节点**：独立的 Nginx Stream 单目标 TCP 转发角色，不安装 Xray、不终止 TLS、
  不收集落地私钥；支持改目标、改监听端口、Nginx 更新与卸载。
- **GeoData 原生热更新**：普通节点由 Xray 进程按 `0 3 * * 1` 自行下载并热重载
  Loyalsoldier `geoip.dat` / `geosite.dat`，不再依赖外部 cron，也不重启 Xray。
- **自动更新可靠性**：失败记录改为 `{组件, 目标版本, 时间}`；同一坏目标不反复重试，
  元数据出现新目标会自动重试；旧 `.xray` / `.nginx` 永久标记不再阻断未来版本。
- **元数据源回退**：jsDelivr 失败或返回非法/缺字段 JSON 时回退 GitHub Raw，
  两个源都必须通过字段与版本格式校验；既有 Release/SHA/manifest 校验不变。
- **版本降级保护**：按数字段比较版本；元数据回退到更旧版本时拒绝自动降级，
  `install.sh` 与 `auto_update.sh` 同步生效。
- **REALITY 客户端下限**：模板显式写入 `minClientVer: 1.0.0`，存量配置在更新前补齐，
  不覆盖用户设置，配置测试失败时逐字节回滚。
- **证书故障恢复**：证书续签失败不再把原本运行的 Nginx 留在停止状态；
  Xray 日志目录与文件的权限收紧为 `750` / `640`。
- **无 TLS 后端默认回环**：新建 ws/gRPC/xHTTP ONLY 安装默认监听 `127.0.0.1`，
  需要公网可达时必须显式指定地址。

### 变更（不兼容）

- **移除 XTLS ONLY 模式**。旧安装不会被自动删除或迁移；重装/切换会被明确拒绝，
  需要用户主动重新部署。`xtls-rprx-vision`（Vision 流控）与 Reality 均保留。
- 纯中转节点为独立服务器角色，不支持与普通节点同机混装，也不支持多落地、UDP/QUIC、
  PROXY Protocol 或智能分流。

### 兼容性

- 支持从 **3.3.0 及更高版本** 直接升级到后续 3.3.x。
- **3.2.9 / 3.2.10 / 3.2.11** 不支持直接升级到 3.3.0：请先升级 Shell（`-u`）再更新 Xray，
  或使用重装路径（保留或重建配置）。资格门禁按此策略验证真实支持路径，不使用
  expected-incompatible 豁免把失败刷成通过。

### 验证

- 本地定向回归：自动更新失败记录 46 断言、REALITY 下限 12、降级守卫 29、
  Xray 更新事务 53；安装菜单 221、重装调用链 160、GeoData 93、中转 112。
- 容器整机：Reality 32/32、Reality+Nginx 51/51、ws/gRPC/xHTTP 33/33、TLS 31/31、
  中转 30/30；Linux（Debian 12）`test_xray_version_pipefail` 通过。
- 真实 VPS 上的证书续签恢复、中转→真实落地端到端、Reality/TLS 外网完整数据面、
  低内存峰值与 `ProtectSystem` 组合仍需实机验证。
- 发布：tag `v3.3.0`，`Release Xray` run `41409994118` 成功；正式 API 资格验证
  run `41414537541` 30/30 通过（矩阵包含 `relay`）。3.2.12 从未发布，
  因此「3.2.12 → 3.3.0 直更」无法构造，标记为 NOT_RUN。
