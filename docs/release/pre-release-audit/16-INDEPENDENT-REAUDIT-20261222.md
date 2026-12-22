# 16 — 独立发布前复核报告（2026-12-22）

> **2026-12-22 新 RC 修复轮补充**：用户授权发布新 RC（`0.3.0-rc.2`，不发布 stable、不替换 Bash v3.3.7 默认入口、不手工用生产私钥签名）并关闭可修复缺陷。已提交修复与真实 xray 证据见 `17-RC2-FIX-ROUND-20261222.md`；R11/N11 维持用户已批准的 `INTENTIONAL_DIFFERENCE`，不重开。正式版裁决仍为 NO-GO（等待 rc.2 CI 生产签名结果与真实 root 门禁）。


- 复核对象：`hello-yunshu/Xray_bash_onekey`
- 基线：`main = a9e8564672281daeae9c7b4467f25023c836e59c`；Go RC 标签 `go-v0.3.0-rc.1 = 82ecb1ac73f4cfe14785c8237a0519aaf6db6cb7`；Bash 稳定标签 `v3.3.7 = 380175139a0cae4bcad6f4ce4e0bd3b9006a87fc`
- 本地工作分支：`audit/pre-release-20261222`（未改 main、未合并 PR、未打 tag、未发 Release、未推远端）
- 修复提交：`cc7b9813ed6ed5da5c687c0af4e01d2bc820d245`（代码/README/CHANGELOG/本轮原始证据）；本报告与文档更新见后续 docs 提交（含 2026-12-22 R11/N11 最终确认记录）
- 用户决策：**2026-12-22 用户明确回复“按照你推荐的来就行”，确认 R11（环境变量行为开关）与 N11（SNI Guard 默认值回填）均维持“不做”，接受 Go 现有设计（参数/沙箱模型替代 Bash 外壳环境变量；不写 SNI Guard 隐藏默认值、按当前配置显式设置策略）；矩阵结果统一记为 `INTENTIONAL_DIFFERENCE`（用户批准的设计差异/已决事项）。**
- 原则：**不沿用上一轮“26/28 验收全绿、0 残余 P1/P2”的结论**；逐项重查源码、发布制品和本地可运行路径，无法真实运行的项明确标 UNVERIFIED。
- 环境：Linux 2 vCPU / 4 GB，Go 1.27.4，离线 vendor；无 root、Docker、systemd、nginx、xray、qrencode；GitHub 匿名 API 配额受限，发布页/资产用匿名 HTTP 实测。
- 原始独立报告与证据：`docs/release/pre-release-audit/evidence/round-20261222/`

## 0. 结论

**正式版（stable）：NO-GO。默认 Bash 安装入口：不替换（继续 Bash v3.3.7）。**

**RC 预发布：只能维持为 Pre-release 测试候选，不能提升为正式版，也不应据此重打新 RC。** 已发布的 `go-v0.3.0-rc.1` 制品本身签名/摘要可核验（见 §2.6），但：

1. 其全绿门禁证据绑定的是旧提交 `82ecb1ac7` / 旧二进制，不是本轮修复后的 `cc7b9813e`；本轮未获授权也不能运行 GitHub Actions 特权容器门禁。
2. 独立安全审计确认 1 项 P1：**Nginx 组件发布清单无 Ed25519 验签**（SEC-01），与自更新签名通道不一致，阻断正式版且应作为下一 RC 前必改项。
3. 矩阵口径被复核修正：不再宣称 `FULL_EQUIVALENT 167 / 168 of 171`，改为 **FULL_EQUIVALENT 162 / FULL_BETTER 13 / PARTIAL 5 / UNVERIFIED 1 / INTENTIONAL_DIFFERENCE 2**（R11/N11 经 2026-12-22 用户批准为设计差异），Bash 等价或更优 163/171（95.3%），全矩阵行为已验证 175/183（95.6%），p3Open 0（R11/N11 已决关闭）。
4. 另有 P2 级可靠性/迁移/一致性残余，以及“测试夹具过松、历史证据不绑定当前 HEAD、2 条安全差异缺批准记录”等流程阻断。

## 1. 独立复核方法

6 路只读独立审计（A+C Bash 对照、B Go 质量、D+I 部署/发布、E+H 迁移/测试真实性、F 安全/可靠性、G UX/i18n）并行开展；主代理负责交叉核实、代码修复、回归与最终裁决。

- Bash 侧以 `install.sh`（`shell_version=3.3.7`，17683 行、539 个函数）+ `scripts/` 19 个脚本为基线，逐项对照 183 行矩阵。
- 发布侧实测：下载 RC `manifest.json`、`SHA256SUMS` 与 4 个二进制；用仓库内嵌 Ed25519 锚点公钥验签；`sha256sum -c`；`--version` 冒烟；核对 `v3.3.7` 清单与本地/Bash/Rill pin 一致性；`git ls-remote` 与 Release 页快照。
- 本地动态验证：在隔离 user+mount+net namespace（`unshare -rmun`，映射 root、`ip link set lo up`、tmpfs `/tmp`）运行完整 Go 单测与 `-race`，规避宿主 8080/10000/10080 端口占用；用 PTY 探针重测终端帮助换行；用仓库 i18n 检测脚本复跑未译分类。
- 局限：无 Docker/systemd/真实 nginx/xray，未跑真实公网 ACME/数据面、物理 arm64、真实 VPS、真实 Bash 存量主机迁移；未运行 GitHub Actions。

## 2. 审计发现摘要（原始条目由各独立报告给出）

按报告条目计（跨报告重叠如 D-01≈L06、T03≈SEC-03 在统计中合并理解），本轮确认约 **70+ 项**真实缺陷/缺口，另有一批 UNVERIFIED 与 4 项矩阵结论问题；上一轮文档中“P2 已无未修复项、仅余 3 PARTIAL”的说法不成立。

### 2.1 F — 安全/可靠性（`audit-security.md`，24 项：P0 0 / P1 1 / P2 11 / P3 12）

- **SEC-01 [P1，未修] Nginx 发布清单缺少 Ed25519 验签**（`internal/nginx/artifact.go:230-258,288-307`）：与自更新/componentupdate 的签名通道不一致，供应链信任根断裂。属正式版阻断项，需统一签名 manifest 格式与验签锚点。
- **SEC-02 [P2，未修]** Xray 二进制仅校验上游 `.dgst` 摘要（`internal/xrayartifact/artifact.go:242-257,303-319`），无签名信任锚。
- **SEC-03 [P2，未修]** acme.sh 引导脚本下载后直接 `bash` 执行且继承完整父环境（`internal/cli/cert.go:478-520`）。
- **SEC-04 [P2，未修]** `--reload-command` 自由文本经 `sh -c` 执行（`internal/acme/acme.go:990-996`）。
- **SEC-11 [P2，未修]** Rill pin 可选、`SHA256SUMS` 未签名、制品与清单分次下载存在 TOCTOU（`internal/cli/rill.go:372-430`）。
- **SEC-12 [P2，未修]** 敏感信息脱敏正则覆盖缺口。
- **本轮已修 6 项 P2**：SEC-05 DNS hook 路径/属主/组可写校验；SEC-06 XHTTP/WS 路径拒绝 Nginx 元字符与 `.`/`..`；SEC-07 证书/密钥路径绝对、干净且无元字符；SEC-08 备份恢复不保留组/其他写位，敏感文件强制 `0600`；SEC-09 组件更新 systemd 重启失败回滚并返回失败；SEC-10 下载重定向拒绝 HTTPS→HTTP 降级与携带内嵌凭据的重定向。
- SEC-13..24（12 项 P3）未修，作为后续加固项记录：固定 `.tmp` 非 O_EXCL、锁目录 0755、容器 120ms 探测无 watchdog、reality 探针不回收、RillML `Stat` 非 `Lstat`、分享 URI 不校验 UUID、origin 接受内嵌凭据/内网、TLS 探针 `InsecureSkipVerify`、GeoData 无防降级、调度配置沿用宽权限、acme 账户迁移无整步回滚、依赖盘点。
- 正向抽查：未发现硬编码私钥、后门、远程 shell 注入。

### 2.2 B — Go 实现与质量（`audit-go-quality.md`，14 项中确认 13 项：P2 6 / P3 7；GO-B-13 为误报）

- **GO-B-01 [P2，未修]** identity 与 metadata 镜像写盘错误被吞（`internal/deploy/edit.go:1196-1206`），两份状态可静默分叉。
- **GO-B-02 [P2，未修]** `internal/change/change.go:239-255` 回滚只还原文件，未把旧配置重新应用到服务。
- **GO-B-03 [P2，未修]** 残留 Bash/`sh -c` 运行时依赖：Rill 安装、旧 acme.sh 回退、ACME reload（`internal/cli/rill.go:531,546`、`internal/cli/cert.go:516,525`、`acme.go:991`）。
- **GO-B-04 [P2，未修]** 故障注入钩子与 `IDLELEO_RESTORE_FAULT`、`IDLELEO_UPDATE_LOCK_HELD`、`--fault` 随产品二进制发布，未用构建标签隔离。
- **GO-B-05 [P2，未修]** `IDLELEO_RELEASE_PUBKEY_FILE` 可在运行时替换发布验签信任根（`internal/release/signature.go:130-138`）。
- **GO-B-10 [P2，未修]** 防火墙持久化失败仅 Warning（`internal/netcfg/firewall.go:271-276`），重启可能回退运行态规则。
- P3：产品路径 panic、best-effort 错误丢弃、子进程超时/脱敏、菜单 goroutine 泄漏、退化标签漂移、crypto/rand 失败错误归类、`status_config.json` 未读取等。
- 误报澄清：GO-B-13“测试依赖未 vendor”不成立，离线 `go test -mod=vendor` 本轮全部通过。
- 正向：菜单与 CLI 共用业务核心、锁与事务主路径设计合理。

### 2.3 G — UX / i18n（`audit-ux-i18n.md`，10 组：P0 0 / P1 1 / P2 3 / P3 6）

- **P1 [已修]** fa/ru/ko 及少量 zh/ko/ru 安装路径与确认对话框 **65 条散文仍为英文**；本轮补齐 24 个 catalog key（含 `menu.doctor.probe.urlPrompt`、`menu.install.artifact.source`、`cli.api.enabled` 的 inbound 等）。**共修改/补齐 65 条翻译**。
- **F1 [P2，已修]** 子命令帮助在 40/60/80 列横向溢出（`cli.go:170/196/211`）；改为 TTY 下软换行，非 TTY 保持原样。修复后 14 个窄终端/多语言 PTY 用例 **overflow=0**。
- **F2 [P2，部分已修]** 权限不足与服务 `ErrRealRootOnly` 英文透传；已本地化 `root required` 与新增 `cli.service.realRootOnly`（6 语言），其余错误透传未全量排查。
- **F3 [P2，未修]** fail2ban/iftop 缺包提示硬编码英文（`internal/cli/fail2ban.go:40`、`traffic.go:29`）。
- P3 未修：未知 flag 英文/流向 stdout、无效选项文案弱、测试引用不存在 key `menu.edit.result.clientOKTitle`、退出换行、长 token 截断。
- 正向：1683 条六语言零缺失/零空译文、占位符契约一致、无 bidi 控制符、主菜单 40–160 列无溢出、非 TTY/NO_COLOR/ASCII 降级符合设计。
- 未验证：已安装后的菜单交互、真实 RTL 终端、长域名折行、真实 root 交互。

### 2.4 A+C — Bash 功能考古与矩阵复核（`audit-bash-parity.md`）

矩阵结构仍为 183 行（171 项 Bash 覆盖 + 12 项 Go 独有），但发现：

- **15 项疑似遗漏/弱化能力**（P1 0 / P2 7 / P3 8）：
  - `L01 [P2]` 中转后端 TCP 测试：Go 仅 `doctor relay-probe` HTTP 回源探测，不是同一检查（菜单缺对等项）。
  - `L03 [P2]` 组件更新失败记录持久化与重试提示缺失。
  - `L04 [P2]` 回滚到“已验证版本 tested_version”层未实现，仅本地备份回滚。
  - `L06 [P2]` 多传输/双栈分享链接清单与 Clash YAML 落盘缺失，仅单 inbound。
  - `L11 [P2]` 卸载两问交互与单组件卸载入口差异。
  - 其余 P2/P3：集成契约自检 JSON（L02）、向导内联域名校验（L05，UNVERIFIED）、预装 Nginx 备份预检（L07）、端口/Reality 保留端口校验（L08）、存量多用户扫描（L09）、更新前可达性预检（L10）、桥接 offer 交互（L12）、辅助脚本更新检查（L13）、配置合并/版本回写（L14）、旧 GeoData 目录就地迁移入口（L15）。
- **8 项可疑矩阵结论**：T03 注记与代码矛盾；W03 注记过时（实际会更新 Xray/Nginx）但缺失败记录层；N02 三层回滚未验证且缺 tested_version；G08 覆盖被高估；I09 中转卸载残留 UNVERIFIED；G15 验证深度不足；R11 维持 PARTIAL 并补充 Go 环境变量差异清单；R07 维持 PARTIAL。
- 结论：**183 行矩阵未覆盖全部边缘用户能力**；中等以上差异集中在更新失败治理、回滚层级、分享导出完整性和卸载 UX。

### 2.5 E+H — 迁移/数据与测试真实性（`audit-migration-tests.md`）

- 迁移缺口：`M-02 [P1]` 自定义 `dns/routing/outbounds` 仅布尔标记、未入人工确认清单，Go 重生成配置有丢弃风险；`M-04 [P1]` 旧 geo 目录不随迁移搬移；`M-05 [P1，UNVERIFIED]` 外部自管证书迁移后识别/续期衔接未见显式清单；`M-06 [P2]` 非默认前缀需文档明示；`M-07 [P2]` 跨模式恢复只清理固定 8 个脚本占用文件，需在输出中提示归档外手工文件不删除。
- 主代理核实为**误报/非缺口**：`M-01`（Go 已有 `persistUserIdentity` 写 `identity.json` 且 `app.changeUser` 传 `spec.ShortID`）；`M-03`（Bash 同样仅在菜单操作时添加 stats/api，并非新装模板缺口）。
- 测试真实性：
  - 22 workflows 无 `continue-on-error`，未见吞异常/硬编码 PASS；
  - 但 `tests/go-parity/parity/features/F02_test.py:772`、`F20_test.py:353` 存在无条件 `check(True)`（F20 位于非容器分支）；F02 baseline-compare 的 divergent/gap/not-implemented 行不会使夹具失败；
  - 历史证据不绑定当前 HEAD：`f01f28` 绑旧二进制 `e9e4f359`/Bash `3b2a5045`；`rc-final-20261220` 绑提交 `1c05b26a8`/二进制 `88c683fb`；e2e-diff 未接入 CI；functional_parity.json 为 toy demo（`release_certified=false`）；
  - ledger 28 合约中 F20（P0）、F25（P1）的 `APPROVED_SAFE_DIVERGENCE` **缺批准人、接受损失与缓解记录**，历史批准不自动继承；
  - 当前 P0 实际计数为 20（不是旧 17），P1 8。

### 2.6 D+I — 部署发布与运维（`audit-deploy-release.md` + 11 份 `di-*`）

正向（本地实测）：

- RC `manifest.json` 用仓库内嵌 Ed25519 锚点公钥**验签 OK**；两个 `idleleo` digest 与 `SHA256SUMS` 一致；
- `v3.3.7` 的 `install.sh` / `xray_stats.sh` / Rill bundle hash 与本地全部一致；Rill pin 的 canonical commit/digest/bundle 与 v3.3.7 manifest 一致；
- 发布门禁 F01–F28：26 `VERIFIED_GO_PARITY` + 2 `APPROVED_SAFE_DIVERGENCE`，无 PENDING；门禁强制 CI runner、源码 SHA==GITHUB_SHA、特性测试齐备；
- Bash/Go 通道隔离：旧 Bash 用户 `-u`/菜单/cron 不探测 Go，仅 `--internal-bridge-offer` 显式入口；升级拒绝降级、幂等、备份回滚、ELF/摘要校验齐备；
- 远程快照：`main=a9e856467…`；`go-v0.3.0-rc.1→82ecb1ac7…`（轻量 tag，Pre-release）；`v3.3.7→380175139…`；PR 抽样 #198/#202/#237–#241 均 merged。

发现（9 项：P2 2 / P3 7）：

- **D-01 [P2，未修]** reality-nginx 附加入站的分享链接表示不完整：主链 type=raw 不含 ws path/host；附加入站需显式 `--public-security` 才出链（与 L06 重叠）。
- **I-01 [P2，未修]** `idleleo-recover` 二进制只在未独立签名的 `SHA256SUMS`，未纳入签名 manifest。
- **D-04 [P3，已修]** xray systemd unit 改为 `After=network-online.target nss-lookup.target` + `Wants=network-online.target`。
- **打包默认版本 [P3，已修]** `packaging/build-go-release.sh` 默认 `VERSION` 由 `0.2.0-phase04` 改为 `0.3.0-rc.1`（CLI 开发默认串未改，避免破坏固定该串的测试与 F27；CI 以 ldflags 注入版本）。
- 未修 P3：D-02（5 个 xraycfg + 8 个 deploy 测试未隔离端口探针，脏宿主 8080/10000/10080 占用会误败；隔离 netns 后全过）、D-03（Go 安装链路缺系统依赖预检测/补齐，与 README 表述有落差）、I-02（仅 amd64/arm64）、I-07（发布无源码归档）、I-09（sums 未独立签名）。
- 未验证：RC 二进制未下载后本地复算 sha256（只核了与 manifest/sums 一致性）；Docker/systemd 真机、真实公网端到端、二维码、Clash 完整导出未测；匿名 API 配额耗尽，仅抽样 PR 页面。

## 3. 本轮已修复清单（14 项，提交 `cc7b9813e`）

| # | 缺陷/问题 | 修复位置 | 验证 |
|---|---|---|---|
| 1 | RC 预发布版本比较把 `0.3.0-rc.1` 误判为不小于 `0.3.0` | `internal/release/release.go` SemVer 2.0 预发布比较 | `TestCompareVersionsOrdersPrereleasesAndStable` PASS |
| 2 | `xray generate` 非 `--force` 仍覆写已存在 `--nginx-out`/fragment 文件；非原子写 | `internal/cli/xray.go` 全目标预检 + 临时文件/fsync/rename | `TestXrayGenerateForceGuardsNginxAndFragmentOutputs` PASS |
| 3 | XHTTP/WS 路径可注入 Nginx 指令元字符 | `internal/xraycfg/{edit,xraycfg}.go` | `TestProxyPathsRejectNginxMetacharacters` PASS |
| 4 | 证书/私钥路径未校验即写 Nginx 配置 | 同上 `ValidateConfigFilePath` | `TestGenerateRejectsUnsafeCertPaths` PASS |
| 5 | 删除已绑定 shortId 用户误报“均已保留” | `internal/cli/xray.go` + `xraycfg/users.go` | 定向 CLI 测试 + 全量 |
| 6 | 子命令帮助 40/60/80 列溢出 | `internal/cli/cli.go` 软换行 | 14 组 PTY 用例 overflow=0（after-fix 证据） |
| 7 | `root required` / service 仅真实根目录英文透传 | `internal/cli/{cli,service}.go` + 6 语言 catalog | i18n/CLI 全测 PASS |
| 8 | 组件更新 systemd 重启失败只告警不回滚 | `internal/componentupdate/update.go` | 包单测 PASS |
| 9 | ACME DNS hook 相对路径/组可写未校验 | `internal/acme/dns.go` | `TestNewDNSProviderRejectsUnsafeHookPaths` PASS |
| 10 | 下载客户端允许 HTTPS→HTTP 降级/内嵌凭据重定向 | 新增 `internal/host/http.go` 并替换 8 处调用 | `TestCheckDownloadRedirectRejectsHTTPSDowngrade` PASS |
| 11 | 备份恢复沿用归档权限可放宽私钥 | `internal/backup/backup.go` | `TestRestoreFileModeNeverWidensSensitiveFiles` PASS |
| 12 | fa/ru/ko 等 65 条安装/确认散文英文 | `internal/i18n/catalog.json`、`i18n/go/catalog_keys.json` | 复跑检测：prose 残留 **0**（62 项均为名词/格式） |
| 13 | xray systemd unit 缺网络就绪依赖 | `internal/deploy/deploy.go` | deploy 全测 PASS |
| 14 | 打包脚本默认版本串过时 | `packaging/build-go-release.sh` | `bash -n` OK |

同步更新：`README.md`（0.3.0-rc.1 Pre-release 状态与证据路径）、`CHANGELOG.md`（新增未发布修复小节）。

## 4. 残余阻断与处置建议

**正式版阻断（必须修/必须补证后才能 stable）**

1. **SEC-01**：Nginx 清单接入签名与强制验签；I-01 recover 纳入签名 manifest；I-09/SEC-11 清单/校验链统一。
2. **重新跑真实 root 门禁**：在 `cc7b9813e`（或修复 SEC-01 后新提交）上以真实 Xray/Nginx/GeoData/Bash baseline 跑 F01–F28，并将结果绑定 commit/binary/Bash SHA；当前历史证据不绑定 HEAD。
3. **修夹具不严点**：删除 F02/F20 无条件 `check(True)`；让 gap/divergent 行在 F02 使夹具失败；为 F20/F25 的 `APPROVED_SAFE_DIVERGENCE` 补批准人、损失、缓解记录或改回不放行。
4. **治理发布面**：GO-B-04 故障注入钩子与 GO-B-05 `IDLELEO_RELEASE_PUBKEY_FILE` 用构建标签/仅测试构建隔离或移除，否则生产二进制可被环境变量替换信任根/触发故障恢复路径。
5. **补迁移缺口 M-02/M-04/M-05**：自定义 dns/routing/outbounds 进入迁移确认清单；旧 geo 目录迁移；外部自管证书迁移后识别/续期路径补证；文档写明 M-06/M-07。

**RC 预发布可记录但应先修的高优 P2**

- D-01/L06 分享链接完整性；GO-B-01 identity/metadata 分叉错误上报；GO-B-02 回滚后重新应用旧配置；GO-B-03 残留 Bash 依赖；GO-B-10 防火墙持久化失败升级处理；SEC-02/03/04/12；F3 诊断英文；T03/W03/N02/G08 对应功能缺口；L01/L03/L04/L11。

**保持不阻塞但需如实保留的项**

- 真实 systemd/Docker/公网 ACME/公网数据面/物理 arm64/真实 VPS/真实 Bash 存量迁移未测；R11/N11 已于 2026-12-22 经用户确认维持“不做”，作为已批准设计差异记为 `INTENTIONAL_DIFFERENCE`，不再待决；Nginx 真实卸载未演练（G15 仅静态+受限本地）；P3 加固项见各报告。

## 5. 矩阵与统计更新（2026-12-22）

| 指标 | 旧值（2026-12-21） | 复核初值（同日） | R11/N11 已决后最终值（2026-12-22） |
|---|---:|---:|---:|
| total | 183 | 183 | 183 |
| FULL_EQUIVALENT | 167 | 162 | **162** |
| FULL_BETTER | 13 | 13 | 13 |
| PARTIAL | 3 | 7 | **5** |
| UNVERIFIED | 0 | 1 | **1** |
| INTENTIONAL_DIFFERENCE | 0 | 0 | **2**（R11、N11） |
| goParityAchieved / 171 | 168 | 163 | **163（95.3%）** |
| behaviorVerified / 183 | 180 (98.4%) | 175 (95.6%) | **175（95.6%）** |
| bashEquivalenceOrBetterPct | 98.2% | 95.3% | **95.3%** |
| p3Open | 2 | 2 | **0** |
| fixed（修复提交非空计数） | 158 | 158 | **160**（含用户批准关闭 R11/N11） |

下调/改判：`T03 → PARTIAL`、`W03 → PARTIAL`、`N02 → PARTIAL`、`G08 → PARTIAL`、`I09 → UNVERIFIED`；`G15` 维持但补验证深度注记。用户批准后：`R11/N11` 由 `PARTIAL` 改为 `INTENTIONAL_DIFFERENCE`，`修复提交` 记为 `用户批准（2026-12-22）`，因此 PARTIAL 7→5、INTENTIONAL_DIFFERENCE 0→2、p3Open 2→0、fixed 158→160；因 INTENTIONAL_DIFFERENCE 不计入“等价或更优/行为已验证”，goParityAchieved 163 与 verifiedRows 175 保持不变（保守口径）。`05-FEATURE-PARITY-STATS.json` 已由 `recompute_stats.py` 重算并校验 `MATCHES`；`04-FEATURE-PARITY-MATRIX.{csv,json}` 与 `05-FEATURE-PARITY-MATRIX.md` 已同步。

## 6. 修复后验证命令与结果

```text
$ gofmt -l cmd internal
(empty)
$ go build ./cmd/... ./internal/...
rc=0 BUILD_OK
$ go vet ./cmd/... ./internal/...
rc=0 VET_OK
$ bash -n install.sh scripts/*.sh
rc=0 BASH_OK
$ unshare -rmun sh -c 'ip link set lo up; mount -t tmpfs tmpfs /tmp; export GOFLAGS="-buildvcs=false -mod=vendor" GOPROXY=off GOTOOLCHAIN=auto GOCACHE=/runtime/cache/go-build; go test -count=1 ./cmd/... ./internal/...'
RC=0；30 个包 ok（含 internal/cli 37.7s、internal/deploy 16.4s、internal/xraycfg 0.12s）
$ 同上 go test -race -count=1 ./cmd/... ./internal/...
RC=0；30 个包 ok；无 WARNING: DATA RACE
$ python3 audit_untranslated_classify.py（修复后重跑）
noun/format kept verbatim: 62
prose still English: 0
$ python3 audit_pty_help_narrow_after_fix.py
14 个用例 overflow 全部 0（40/60/80 列、zh/en/fr/fa/ru/ko）
$ 启动性能（修复后二进制，n=20）
--version median 61.36 ms / p95 64.13 ms
--lang zh --help median 60.30 ms / p95 62.09 ms
--lang en xray --help median 56.82 ms / p95 59.19 ms
```

证据文件：`evidence/round-20261222/postfix-go-test-full-netns.txt`、`postfix-go-test-race-netns.txt`、`postfix-gofmt-build-vet.txt`、`postfix-targeted-tests-verbose.txt`、`audit-ux-i18n-untranslated-classified-after-fix.json`、`audit-ux-pty-help-narrow-after-fix.json`、`perf-after-fix.txt`。

## 7. 任务书第十八节 15 问回答

1. **Bash 有多少项独立用户功能？** 矩阵口径 183 行 = 171 项 Bash 覆盖功能 + 12 项 Go 独有；独立考古另发现 15 项边缘/弱化能力未单列（其中 5 项 P2：L01/L03/L04/L06/L11）。
2. **Go 完整承接多少项？** 修正后 Bash 171 项中达到等价或更优 **163 项（95.3%）**；FULL_EQUIVALENT 162 + FULL_BETTER 1（Bash 口径）；另有 7 项 PARTIAL、1 项 UNVERIFIED。
3. **Go 明确优于 Bash 的地方？** 12 项 Go 独有（事务日志/更新锁/崩溃恢复 GO04、JSON 与统一退出码 GO09、诊断聚合 GO10、容器根目录/沙箱 GO12 等），另有签名验签更新链、DNS-01 exec 超时、RFC2136 TSIG、EAB 等 FULL_BETTER。
4. **Go 仍不如 Bash 的地方？** 更新失败持久记录/重试（L03）、tested_version 三层回滚（L04/N02）、中转后端 TCP 测试（L01）、多传输/双栈分享与 Clash YAML 落盘（L06/G08/D-01）、卸载两问交互/单组件入口（L11）、acme.sh 自动降级（T03）、Go 调度更新缺失败记录（W03）、残留 Bash/sh 依赖（GO-B-03）、辅助脚本更新/契约自检等边缘能力（L02/L13 等）。
5. **历史 28/28 验收遗漏了什么？** 只覆盖账本 28 个特性合约，未覆盖上述边缘能力、更新失败治理、完整分享导出、迁移自定义配置/geo 目录、测试夹具过松（无条件 check(True)）、历史证据绑定旧提交、2 条安全差异缺批准记录；真实门禁只在旧提交 `82ecb1ac7` 上全绿。
6. **是否存在之前错误判定通过的功能？** 是：T03、W03、N02、G08 被高估为 FULL_EQUIVALENT，I09 证据不足应 UNVERIFIED；以及“P2 全部关闭/P1/P2 零残余”的总账与独立复核不符。
7. **本次发现多少真实缺陷？** 独立报告条目去重后确认约 70+ 项（安全 24、Go 质量 13、UX/i18n 10 组、Bash 对照/矩阵约 12、迁移/测试真实性约 8、部署发布运维 9），另有 UNVERIFIED 与误报已剔除；最严重为 P1 SEC-01。
8. **已经修复多少？** 本轮代码/配置修复 **14 项**（提交 `cc7b9813e`），含 1 组 65 条翻译、SEC-05..10 六项安全 P2、帮助换行、权限错误本地化、组件重启回滚、SemVer、generate 覆盖保护、路径校验、shortId 提示、systemd 网络依赖、打包默认版本；其余按 §4 明确保留。
9. **是否仍有数据丢失或迁移风险？** 有：M-02 自定义 dns/routing/outbounds 未入确认清单，重生成可能丢失；M-04 旧 geo 目录不搬移；M-05 外部自管证书衔接未验证；GO-B-01 状态镜像分叉；GO-B-02 回滚未重载旧配置；备份恢复权限已修复但跨模式残留手工文件仅提示边界（M-07）。
10. **普通 Bash 用户切 Go 会否功能损失？** 会：见第 4 问（更新回滚层级、失败记录、分享完整性、卸载交互、acme 自动降级等）；核心安装/管理/证书/Rill/更新主路径基本承接，但当前不建议默认切换。
11. **Go 是否真正具备独立运行能力？** 主路径可独立运行（本地构建/全量测试/常规管理不依赖 Bash），但 Rill 安装、旧 acme.sh 回退、ACME reload 仍调用 bash/sh（GO-B-03），且 Docker/systemd/真实 VPS 未在本轮实测，因此“完全独立”不成立。
12. **是否可以发布 RC？** 可以继续把已签名 `go-v0.3.0-rc.1` 当作 **Pre-release 测试候选**；但不能把它提升或据此宣布下一 RC 就绪——修复后的 `cc7b9813e` 未重跑真实 root 门禁，且 SEC-01 等未关闭；本轮未发布任何新 tag/Release。
13. **是否可以正式发布？** **不可以（NO-GO）**：P1 SEC-01、GO-B-04/05 信任根/故障钩子、历史门禁不绑定当前 HEAD、夹具与批准记录问题、迁移缺口未关闭。
14. **是否可以替换默认 Bash 安装入口？** **不可以**；继续默认 Bash `v3.3.7`，Go 仅 GitHub Pre-release 试用手动入口。
15. **剩余必须人工处理的最小事项？** ①修 SEC-01/I-01 并接入 Nginx/recover 签名链；②隔离或移除故障注入与公钥覆盖环境变量（GO-B-04/05）；③在当前候选提交上重跑真实 root 特权门禁并绑定 commit/binary/Bash SHA；④修 F02/F20 夹具并补齐/撤回 2 条安全差异批准记录；⑤处置 M-02/M-04/M-05 迁移缺口及 D-01/GO-B-01/02 等高优 P2；⑥正式版是否批准仍需另行审批（**R11/N11 已于 2026-12-22 经用户确认维持不做并记为 `INTENTIONAL_DIFFERENCE`，已决关闭，不再属于待决事项**）。

## 8. 未验证与证据边界

- 本机无 root 写真实 `/etc`、无 Docker/systemd/nginx/xray/qrencode，未做真实 VPS 安装、真实公网 ACME、公网数据面、物理 arm64、真实 Bash 存量主机迁移。
- GitHub 匿名 API 配额为 0；PR 状态仅抽样页核验，未逐条查询 #199–#201、#203–#236。
- 未执行任何推远端、改 main、合并 PR、打 tag、发 Release、使用生产签名私钥动作。
- 独立报告原文与脚本/原始输出保留在 `evidence/round-20261222/`；本报告不替代真实门禁运行结果。