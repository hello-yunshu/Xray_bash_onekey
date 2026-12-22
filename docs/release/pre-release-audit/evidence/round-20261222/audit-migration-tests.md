# E+H 独立审计报告：迁移/数据完整性 + 测试真实性

- 审计角色：E+H（迁移/数据完整性 + 测试真实性）
- 审计日期：2026-12-22
- 仓库：`/home/user/Doubao/chats/38461418136978434/Xray_bash_onekey`
- 被测基线：HEAD `a9e8564672281daeae9c7b4467f25023c836e59c`（2026-12-22 02:21:47 +0800）
- `install.sh` sha256：`9341cd58e5656fe6a16f73e6ab2caafff1771c9b78d3ee43047f585c09c6cc22`
- 审计性质：只读审计 + 自有报告/证据；未修改产品代码、未修改其他文档。

> 结论口径：区分三类结果——**代码已实现且本地单测通过**、**代码已实现但本环境不可实测（环境受限 UNVERIFIED）**、**真实缺口**。下文每条结论均给出代码位置或证据文件；未实测项不记为“通过”。

---

## 0. 摘要

### 0.1 任务一（迁移/数据）总体结论

- 迁移状态机（`legacybridge`）、备份/恢复/事务（`backup`）、变更事务（`change`）、自更新签名与回滚（`release`）、身份侧车（`store`）在**隔离临时目录内的现有 Go 单测全部通过**（见 §2.3、证据 `go-test-six-packages.txt`、`bridge-key-tests.txt`）。
- 迁移过程**不重写**运行时 Xray 配置与证书文件；用户/UUID/密钥/端口/域名在迁移时点保持，依赖运行时配置字节不被改写，并由审计快照记录哈希与关键字段供复核/回滚。
- 已识别的真实缺口集中在：Go 侧新增用户时不维护逐用户 Reality 映射；运行时内自定义 `dns`/`routing`/`outbounds` 仅打布尔标记、未列入人工确认清单；Go 新装模板不生成 `stats`/`api`；旧 geo 目录不随迁移搬移。
- 真实 root / systemd 容器内安装、真实 Xray `-test`、真实握手、ACME 签发、内核 BBR 持久化、两节点 relay 端到端，**本环境不具备执行条件（无 Docker/systemd/nginx/xray）**，结论为 UNVERIFIED，不以历史证据替代。

### 0.2 任务二（测试真实性）总体结论

- 22 个 CI 工作流中**未发现 `continue-on-error`**；门禁步骤失败即退出；`if: always()` 仅用于证据收集/上传；门禁脚本无 `except Exception`/裸 `except`；PASS/FAIL 由退出码派生，未见硬编码 PASS 字符串。
- 发现两类降低真实性的写法：
  1. 两处无条件 `check(True)`（`F02_test.py:772`、`F20_test.py:353`）；
  2. 多个夹具把 `divergent`/`gap`/`not-implemented` 合约写入 JSON，但**不使夹具失败**，门禁只读退出码、不解析这些标签。
- 历史证据链与当前候选**不一致**：已提交历史证据无一绑定 HEAD `a9e856467`；`f01f28-20261119`、`rc-final-20261220`、`e2e-diff/ledger.json` 分别绑定旧提交/旧二进制 SHA；`functional_parity.json` 自述为早期 toy demo、`release_certified=false`。按任务书，这些旧证据**不得复用为本轮通过依据**。
- `F20`（P0）、`F25`（P1）的 `APPROVED_SAFE_DIVERGENCE` 在 ledger 中**无批准人、无接受损失与缓解记录**，按规则不自动继承，需本轮重新评审。

### 0.3 放行建议（基于本次可见证据）

- **不建议仅凭现有历史证据放行**：当前候选未在本环境跑通真实 root 门禁；历史 28/28、P0 计数与旧提交/旧二进制绑定，且夹具存在上述不严格之处。
- 放行前置条件见 §4.3。

---

## 1. 审计范围、方法与环境

### 1.1 任务一审查模块

| 包 | 审查内容 |
|---|---|
| `internal/legacybridge` | Bash→Go 迁移：审计/准备/校验/激活/回滚/崩溃恢复、证书与配置快照、入口与 cron 接管、旧布局识别、不支持配置拦截 |
| `internal/backup` | 备份清单、归档清单校验、符号链接白名单、恢复事务、前置快照、失败回滚、中断恢复 |
| `internal/change` | 配置变更事务：加锁、基线快照、暂存、校验、漂移检查、回滚、原子落盘、服务重启后回滚 |
| `internal/compat` | Bash 字段/行为兼容映射（7 个 L0 纯函数契约；Go 侧含辅助函数与操作分发器，L0 粗粒度） |
| `internal/store` | 元数据、身份侧车（IDC/UUIDv5 映射、逐用户 Reality 凭据）、导入旧 `install_config.json` |
| `internal/release` | 发布通道、清单校验、签名验签、资产摘要/尺寸/ELF/架构校验、健康检查、旧二进制回滚、降级拒绝 |

### 1.2 任务二审查对象

- 工作流：`.github/workflows/*.yml`（22 个）。
- 夹具与脚本：`tests/go-parity/parity/features/F01–F28_test.py`、`tests/go-parity/parity/scripts/*.py`、`tests/go-parity/parity/cases/feature_contracts.json`。
- 历史证据：`tests/go-parity/parity/evidence/`、`tests/go-parity/evidence/rc-final-20261220/`、`tests/e2e-diff/evidence/`、`docs/release/pre-release-audit/evidence/`。
- 并行目录 `tests/go-parity/parity/ci/` 与 `.github/workflows/` 内容一致（`diff -q` 无差异）。

### 1.3 环境与约束

- 工具链：`go1.27.4 linux/amd64`；`GOPROXY=off`、`GOFLAGS=-buildvcs=false -mod=vendor`、`GOTOOLCHAIN=local`。
- 无实际 root 权限；通过 `unshare -rmun`（user+mount+net 隔离，lo 可用）获得隔离环境；未使用 Docker/systemd/nginx/xray。
- 仓库约 99k 文件，Go 命令均加 `-buildvcs=false`；git 命令仅做路径限定。
- 未修改仓库产品代码；未新增外部探针到仓库（复用现有单测作为隔离验证手段）。

### 1.4 实测命令（原始输出见同目录证据）

| # | 命令 | 证据文件 |
|---|---|---|
| 1 | `go test -count=1 ./internal/legacybridge/ ./internal/backup/ ./internal/change/ ./internal/compat/ ./internal/store/ ./internal/release/` | `go-test-six-packages.txt` |
| 2 | `go test -count=1 -v -run '<10 个迁移关键用例>' ./internal/legacybridge/` | `bridge-key-tests.txt` |
| 3 | `go test -count=1 ./internal/legacybridge/ ./internal/backup/ ./internal/change/ ./internal/compat/ ./internal/store/ ./internal/release/ ./internal/xraycfg/ ./internal/deploy/ ./internal/cli/ ./internal/host/ ./internal/runtime/` | `go-test-data-packages.txt` |
| 4 | `unshare -rmun sh -c '… go test -count=1 ./internal/xraycfg/ ./internal/deploy/'` | `go-test-xraycfg-deploy-namespace.txt` |
| 5 | `go test -count=1 -v -run TestUUIDv5 ./internal/xraycfg/` | `uuidv5-test.txt` |
| 6 | 环境/基线/命令记录 | `audit-context.txt` |

---

## 2. 任务一：迁移/数据完整性审计

### 2.1 迁移 Bash→Go 的代码路径

**状态机**（`internal/legacybridge/bridge.go`）：

- `Prepare`（`bridge.go:144`）：先做 `AuditMigration` 纯只读扫描；命中 `Preparing/Activating/RollbackRequired/RecoveryRequired/Committed` 状态则拒绝重入（`bridge.go:201-202`）；通过后写快照、暂存 metadata、持久化身份侧车、更新 journal 到 `PREPARED`。
- `Validate`（`bridge.go:728`）：仅接受 `Prepared/Validated`；复核 metadata 可加载、Rill 状态未被外部改写。
- `Activate`（`bridge.go:986`）：要求 journal 为 `VALIDATED`；切换前复核候选二进制哈希、恢复二进制哈希、入口快照（`bridge.go:1011-1023`）；先落 `ACTIVATING` journal，再原子替换已安装二进制、备份旧脚本、原子切换入口符号链接；任一失败走 `failActivation` 回滚。
- `Recover`（`bridge.go:1264`）：按 journal 状态收敛——`Committed` 视为已完成、`RolledBack` 幂等、`Discovered` 无操作、`Preparing/Prepared/Validated` 回滚、`Activating/RollbackRequired/RecoveryRequired` 恢复入口/元数据/cron。

**迁移不触碰的对象**（grep 实测 `internal/legacybridge/*.go`，排除测试）：

- 运行时配置 `etc/idleleo/conf/xray/config.json`：仅在 `audit.go:330` 读取并记录 `RuntimeSHA256`，包内无任何对该路径的 `WriteFile`/原子写。
- 证书目录 `etc/idleleo/cert`：仅在 `audit.go:443` 读取指纹；激活时的 ACME 账户导入（`bridge.go:1080-1095`）处理的是账户密钥/状态文件，不替换证书文件。
- 入口/元数据/cron/计划任务：是迁移实际改写的对象（`bridge.go:278,368,437,441,445,451,455,459,467`）。

**备份/恢复/事务**（`internal/backup/backup.go`）：

- 纳入清单：托管目录 `etc/idleleo/{conf,cert,v1,info,alerts,acme,schedule,scripts}`、`usr/local/nginx`、systemd drop-in 目录、`root/.acme.sh`（`backup.go:45-59`）；纳入文件含 `usr/local/bin/xray`、`opt/idleleo/bin/idleleo`、xray/nginx/计划任务/告警单元、root crontab（`backup.go:63-74`）。geo 数据为可选纳入（`geodataDir`，`backup.go:96`）。
- 归档校验：条目必须与 manifest 完全一致（无多余、无缺失）；符号链接必须在白名单内（`backup.go:560-574`）；归档清单与条目类型/链接/权限/摘要逐项比对。
- 恢复：`Verify` → 加锁 → 检测中断记录（要求先 `backup recover`）→ 暂存 → 校验 → 前置快照 → 提交事务 → 应用（服务重启）→ 记录 `COMMITTED`；应用失败回滚整树（`backup.go:613-689` 起）。
- 跨模式恢复只删除固定脚本占用清单（`pruneCandidates`，`backup.go:85-94`：6 个 nginx 片段 + 2 个 xray 配置），不删除归档之外的其他文件。

**变更事务**（`internal/change/change.go`）：加锁 → 恢复上次中断的 `PREPARED` → 基线快照 → 暂存候选 → 校验 → 漂移检查 → 回滚快照 → 原子改名 → 服务应用 → 定稿；服务重启失败回滚旧配置。故障注入由现有单测覆盖（见 §2.3）。

**自更新完整性**（`internal/release/release.go`、`signature.go`）：

- 清单：schema/channel（必须为 `go`）/版本号/资产键（仅 `linux-amd64`、`linux-arm64`）/摘要 64 位小写十六进制/尺寸上限校验（`release.go:216-248`）。
- 签名：Ed25519 分离签名；缺签名、篡改、错误前缀、截断签名、畸形 JSON 均拒绝（`signature.go`；测试 `signature_test.go:80-132`）。
- 资产下载：硬尺寸上限、截断校验、空体拒绝、尺寸与摘要双重比对、ELF/架构校验（`release.go:389-466`）；资产 URL 必须留在清单可信源主机（`release.go:369-384`）。
- 回滚：健康检查失败或状态无法落盘时恢复旧二进制；旧二进制不存在则移除半成品；恢复失败显式进入 `RECOVERY_REQUIRED`（`release.go:637-661,671-685`）。降级被拒绝（`release.go:305-308,579-583`）。

### 2.2 保持性逐项结论

| # | 审查项 | 结论 | 依据 |
|---|---|---|---|
| 2.2.1 | 证书保持 | **迁移时点保持**；bridge 不写证书目录；审计记录证书指纹。缺口：外部自管证书（`.user-managed` 标记）在迁移后的 Go 运维路径下如何被识别/保留，未见显式清单；本轮无 root 实测，列 P1 待复核。 | `audit.go:442-448`；`backup.go:45-59` |
| 2.2.2 | 用户保持 | **迁移时点保持**；用户列表位于运行时配置，bridge 不重写；`UserCount` 从运行时配置 clients 计数（`audit.go:375-393`）。 | `audit.go:375-393` |
| 2.2.3 | UUID / UUIDv5 映射 | **已实现并通过 RFC4122 向量测试**（证据 `uuidv5-test.txt`）；身份侧车从旧 `install_config.json` 导入 `idc`/`reality_clients`（`store/identity.go:134-189`）。缺口：Go 侧新增/编辑用户时不写回逐用户 Reality 映射（`xraycfg/users.go:506-509` 注释明确），仅在 inbound 级维护 `shortIds`。 | `store/identity.go:134-189`；`xraycfg/users.go:506-509`；`uuidv5-test.txt` |
| 2.2.4 | 密钥保持 | **迁移时点保持**；Reality 私钥位于运行时配置，不被 bridge 改写；Reality 安装但缺私钥会被审计拦截（`audit.go:395-397`）。metadata/身份侧车不存私钥（`bridge.go:298-300` 注释；`identity.go:14-16`）。 | `audit.go:386-397` |
| 2.2.5 | 端口保持 | **迁移时点保持**；审计快照记录 `Port`；Reality 非 Nginx 前置安装会核对安装配置端口是否出现在 inbound 端口集合，冲突拦截（`audit.go:398-407`）。Nginx 前置场景不误判。 | `audit.go:398-407` |
| 2.2.6 | 域名 / SNI 保持 | **迁移时点保持**；快照记录 `Host`、`ServerNames`；SNI Guard 状态独立快照（`bridge.go:607`）。 | `bridge.go:551-607` |
| 2.2.7 | 自定义运行时配置（dns/routing/outbounds） | **部分缺口（P1）**：`dns`/`routing`/`outbounds` 仅置布尔标记（`audit.go:346-354`），**未**进入 `CustomItems` 人工确认清单；未知顶层 Xray 键、外部 nginx 片段才列入 `CustomItems`（`audit.go:366-374,453-461`）。迁移当下运行时配置不被改写，但若后续 Go 重新生成配置，自定义路由/出站存在被丢弃的风险。 | `audit.go:346-354,366-374,453-461` |
| 2.2.8 | stats / api 段 | **缺口（P1）**：Go 新装/配置生成模板未生成 `stats`/`api` 段（`internal/deploy`、`internal/xraycfg` 源码 grep 无 `StatsService`/`api` 段装配）；历史运行时配置里的该段随文件保留，但 Go 运维路径不维护。 | 代码静态 grep；对照 `xraycfg/edit_test.go:1140` 仅在夹具 fixture 中出现 |
| 2.2.9 | 旧布局 / 历史目录 | **部分缺口（P1）**：审计识别旧 geo cron 目录（`audit.go:320-322`，`geoDirRel = etc/idleleo/geo`），但 bridge 不搬移 geo 资产；旧 geo 路径与 Go 运行时目录（`etc/idleleo/share/xray`）的衔接未见迁移逻辑。 | `audit.go:314-322` |
| 2.2.10 | 非默认安装路径 | **对等限制（非回归）**：所有托管路径相对 root 硬编码；Bash 侧同样无自定义安装目录（`DESTDIR` 仅为测试沙箱前缀，`install.sh:1546-1548`）。两侧都不支持把整套安装放到非默认前缀；迁移说明需写明该限制。 | `host/paths.go`；`install.sh:1546-1548` |

### 2.3 本地实测记录（隔离临时目录 / 现有单测）

**六包单测**（证据 `go-test-six-packages.txt`）：

```
ok  	github.com/hello-yunshu/Xray_bash_onekey/internal/legacybridge	3.763s
ok  	github.com/hello-yunshu/Xray_bash_onekey/internal/backup	0.296s
ok  	github.com/hello-yunshu/Xray_bash_onekey/internal/change	0.047s
ok  	github.com/hello-yunshu/Xray_bash_onekey/internal/compat	0.005s
ok  	github.com/hello-yunshu/Xray_bash_onekey/internal/store	0.010s
ok  	github.com/hello-yunshu/Xray_bash_onekey/internal/release	0.242s
```

**迁移关键用例 verbose**（证据 `bridge-key-tests.txt`，10 项全部 PASS）：

| 用例 | 验证点 |
|---|---|
| `TestAuditRealityDirectConvertible` | Reality 直连安装可被正确分类为可转换 |
| `TestAuditXTLSBlocked` | XTLS 旧配置被拦截（负向） |
| `TestAuditAlreadyMigratedBlocked` | 已指向 Go 桥接的入口被拒绝再次迁移 |
| `TestPrepareLeavesRuntimeEntryCronUntouched` | Prepare 不改动运行时配置/入口/cron |
| `TestActivateSwitchesEntryAndCronOnly` | Activate 仅切换入口与 cron，其余保持 |
| `TestPrepareRefusesUnfinishedJournal` | 未完成 journal 拒绝重入（负向） |
| `TestRecoverActivatingRestoresEntryAndCron` | 激活阶段失败后 Recover 恢复入口/cron |
| `TestRecoverIdempotentRolledBack` | 已回滚状态 Recover 幂等 |
| `TestRecoverAfterMetadataCrashLeavesNoHalfMigration` | 元数据写入后崩溃，Recover 不留半成品迁移 |
| `TestImportMetadataPersistsLegacyIDCAndRealityClientsWithoutSecrets` | 导入旧 IDC/Reality 客户端且不落密钥 |

**UUIDv5 RFC4122 向量**（证据 `uuidv5-test.txt`）：

```
=== RUN   TestUUIDv5DefaultMatchesRFC4122Vector
--- PASS: TestUUIDv5DefaultMatchesRFC4122Vector (0.012s)
PASS
ok  	github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg	0.012s
```

**扩展包单测（共享主机）**（证据 `go-test-data-packages.txt`）：

- `internal/legacybridge`、`backup`、`change`、`compat`、`store`、`release`、`cli`、`host`、`runtime`：**PASS**。
- `internal/xraycfg`、`internal/deploy`：在共享主机因平台占用 `127.0.0.1:10000/10080`、`0.0.0.0:8080` 出现端口冲突失败；该失败为**环境端口占用**，非产品逻辑判定（详见 §3.5 与证据文件）。

**隔离网络命名空间复测**（证据 `go-test-xraycfg-deploy-namespace.txt`）：

- `internal/xraycfg`：**PASS**（`ok … 0.178s`），端口冲突在隔离 netns 内消除。
- `internal/deploy`：6 项未通过——5 项 SNI Guard 诱饵站点校验（`guard_test.go:142,415,449`：诱饵域名解析到 `127.0.0.1`，判定不属于本机；loopback-only 主机无法满足该自检），1 项受信 CA 源站探测（`probe_test.go:149`：`127.0.0.1:39929 connect: network is unreachable`）。此 6 项在本环境**无法复现通过**，记 UNVERIFIED，不判定为产品缺陷。

### 2.4 缺口清单（任务一）

| 编号 | 级别 | 缺口 | 代码位置 | 本地状态 | 未决/前置 |
|---|---|---|---|---|---|
| M-01 | P1 | Go 新增/编辑用户不维护逐用户 Reality 映射（shortIds/spiderX），仅 inbound 级 shortIds | `xraycfg/users.go:506-509` | 代码确认；导入路径有单测 | 需明确：逐用户 Reality 凭据是否为本期必须对等项；若必须，补写回与删除联动 |
| M-02 | P1 | 运行时自定义 `dns`/`routing`/`outbounds` 仅布尔标记，未列入人工确认清单；后续 Go 重生成配置存在丢弃风险 | `audit.go:346-354` | 代码确认 | 建议并入 `CustomItems` 并在 Prepare/Activate 输出显式复核项 |
| M-03 | P1 | Go 新装模板不生成 `stats`/`api` 段；迁移后流量统计/API 可用性未被 Go 运维路径维护 | `internal/deploy`、`internal/xraycfg` 静态 grep | 代码确认；本环境无 xray 实测 | 明确本期是否需要对等 stats/api；需要则补模板与夹具 |
| M-04 | P1 | 旧 geo 目录（`etc/idleleo/geo`）不随迁移搬移；新旧 geo 目录衔接未见逻辑 | `audit.go:314-322` | 代码确认 | 在有 xray 环境验证 geo 资产引用路径 |
| M-05 | P1 | 外部自管证书在迁移后 Go 路径下的识别/保留未见显式清单 | `audit.go:442-448`；对照历史审计 N07/N08/N11 | UNVERIFIED（无 root） | 需真实 root 环境复核证书指纹与续期衔接 |
| M-06 | P2 | 非默认安装前缀两侧均不支持；需在迁移/安装文档显式写明，避免用户自定义目录后迁移失败 | `host/paths.go`；`install.sh:1546-1548` | 代码确认 | 文档补齐即可 |
| M-07 | P2 | 跨模式恢复仅清理固定 8 个脚本占用文件；归档之外的用户手工文件不会被删除（对等 Bash 语义），但需在恢复输出中显式提示 | `backup.go:85-94` | 代码确认；单测通过 | 检查 CLI 恢复输出文案是否说明 |

### 2.5 失败不破坏原环境（代码核验）

- 写操作前先审计/快照/校验；`Activate` 切换前复核入口快照与候选/恢复二进制哈希（`bridge.go:1011-1023`）。
- 所有落盘走临时文件 + `fsync` + 原子改名（`bridge.go:371-398`；`release.go:827-854`；`store/identity.go:93-127`）。
- 运行时配置与证书在迁移全流程不被改写；失败回滚只恢复入口/元数据/cron/计划任务/旧二进制，不动用户数据。
- 崩溃后 `Recover` 按 journal 收敛；现有单测覆盖“元数据写入后崩溃不留半成品”（`bridge-key-tests.txt`）。
- 未验证项：真实 SIGKILL/断电场景在特权容器内的 journal 落盘与恢复行为，本环境无 systemd/Docker，未实测。

### 2.6 不支持配置的提示是否明确

- **拦截（block）**：XTLS（`legacy-xtls-removed`）、未知 TLS（`legacy-tls-unknown`）、入口符号链接逃逸、旧元数据缺失/损坏、运行时配置非法/符号链接、空用户、Reality 缺私钥、端口冲突、relay 配置缺失（`audit.go:227-309,333-397,405`）。
- **人工复核（CustomItems）**：未知顶层 Xray 键、外部 nginx 片段（`audit.go:370-373,457-459`）。
- **提示修复（fix）**：证书缺失、xray/nginx 单元缺失、权限过宽（`audit.go:446-447,644-647,596`）。
- 审计纯只读、不触网（`audit.go:173-176` 注释）；未发现静默跳过不支持配置的路径。

---

## 3. 任务二：测试真实性审计

### 3.1 工作流审查

| 检查项 | 结果 | 依据 |
|---|---|---|
| `continue-on-error` | **未发现** | 全量 grep `.github/workflows/*.yml` 无命中 |
| 门禁步骤条件跳过 | 未见；`if: always()` 仅出现在容器诊断、日志/产物上传步骤（如 `audit-verify-systemd.yml:142-151`） | 逐文件核对 |
| 退出码语义 | 门禁脚本以夹具/命令 `returncode` 判定 PASS/FAIL；`check_release_gate.py` 要求 fixture rc=0 且证据文件齐备 | `check_release_gate.py` |
| 异常吞没 | 门禁脚本无 `except Exception`/裸 `except`；夹具异常由 `run_fixture` 捕获并记 `bad("uncaught exception")`，退出码 1 | `fixture_support.py`；`grep` 结果 |
| 硬编码 PASS | 无；`"PASS"` 字符串仅在 `check_preview_gate.py:216`（rc==0 派生）与 `run_gate_inventory.py` 统计行出现 | 源码核对 |
| 另存门禁脚本 | `tests/go-parity/parity/ci/` 与 `.github/workflows/` 一致；`check_release_gate.py` 摘要被 preview 工作流固定（`26d284f…`，`sha256sum` 实测一致） | `diff -q`；`sha256sum` |

**工作流与夹具的实际绑定关系**：

- `go-release-qualification.yml`：构建 Go 二进制 → `verify_package.sh` 生产包依赖检查 → `check_release_gate.py` 执行 L0 + 28 夹具，比对退出码；`clean_native_source` 要求干净 Git 检出并返回 HEAD SHA（`run_parity.py:59-68`），`clean_pinned_bash` 固定 Bash 对象与文件字节（`run_parity.py:30-44`）。
- `go-preview-qualification.yml`：ledger 已签署时走 `check_signed_stage.py`——**只校验 ledger 证据文件存在、`run.json` rc=0、二进制可响应 `--help/--version`，不重跑 F01–F28**（`check_signed_stage.py`）。
- `go-parity-stage.yml`：`go test ./...` 全量 Go 单测 + a2 比较器自检。
- `go-realroot-container.yml`：`run_container_go_tests.sh`（受闸门控 Go 单测，跳过/未报 PASS 即失败）+ `run_realroot_container.sh`（特权 systemd 容器验收）；证据落在 runner 临时目录/产物，**未提交入仓**，本地不可复核。
- `audit-verify-*.yml` / `ops18-host-bbr.yml`：依赖 Docker/特权容器/真实主机；本环境无 Docker，未执行。

### 3.2 夹具真实性问题清单

#### 3.2.1 无条件 `check(True)`

| 位置 | 上下文 | 真实性影响 |
|---|---|---|
| `F02_test.py:772` | 夹具把 14 条合约对比写入 `baseline-compare.json`，末尾仅 `f.check(True, "S6 baseline-compare.json written")`。其中 `divergent-selection`、`divergent-naming`、`divergent-default-path`、`divergent-trailing-slash`、`divergent-flag-semantics`、`not-implemented`、多条 `gap` 行（`F02_test.py:723-765`）**不导致夹具失败**。 | “F02 verified”不等于这些合约已对齐；门禁只读 rc，不解析 `baseline-compare.json` 的状态行。 |
| `F20_test.py:353` | 非容器主机分支用 `f.check(True, "S7 real-root container gate is container-only; host writes are audited")` 替代真实根守卫断言；容器内走 `if in_container` 分支做真实断言（`F20_test.py:338-348`）。 | 本地/非容器环境该守卫未被实测；CI 容器内分支有效。 |

#### 3.2.2 标签不失败（gap / divergent / not-implemented）

涉及文件：`F02/F03/F04/F07/F08/F18/F19/F20/F21_test.py`。这些夹具把未对齐或未实现项写入结果 JSON 作为留痕，但**夹具退出码不因这些标签非零**；`check_release_gate.py` 也不解析标签。风险：历史矩阵可能把“留痕记录”读作“已验证通过”。

- 示例（`F02_test.py:748-764`）：`ws+xHTTP combination` 标 `not-implemented`；`Clash for xHTTP`、`TLS 真实证书 + 主机 Nginx` 标 `gap`。
- 对照：`F19_test.py`、`F21_test.py` 主体为字段级断言（元数据/运行时配置/服务状态/拒绝路径逐项 `check`），断言密度较高；其标签行同样不改变退出码。

#### 3.2.3 环境受限夹具（本地不可验证）

| 夹具 | 受限点 | 证据/位置 |
|---|---|---|
| F12 | DNS-01 通配 + EAB 仅做 dry-run/参数校验，且断言不泄露 EAB HMAC；真实 DNS-01 + EAB 签发推迟到 P1-16 Pebble 容器（`F12_test.py:533-552`） | 本环境无 Pebble/真实 DNS |
| F25 | 在隔离文件树模拟 `/proc/sys` 写入 BBR/fq；未验证真实内核 TCP 参数与重启持久化（`F25_test.py`；`sandbox proc` 读取/写入） | 本环境无特权内核 |
| F20 | fail2ban 真实 SSHD jail、主机写令牌行为依赖容器 | 本环境无 fail2ban/容器 |
| F01/F03/F05/F06/F11/F13–F17/F22/F26/F27/F28 | 真实 root、systemd、真实 Xray `-test`、真实客户端握手、Nginx 前置、Relay 流转发等 | 依赖特权容器；本地未执行 |

### 3.3 历史证据链审计（SHA / 提交绑定 / 复用）

#### 3.3.1 基线对照

| 证据来源 | 绑定的提交/二进制 | 生成时间 | 与当前候选 `a9e856467` 的关系 |
|---|---|---|---|
| `tests/go-parity/parity/evidence/f01f28-20261119/manifest.json` | 二进制 sha256 `e9e4f359…`；Bash 基线 `3b2a5045` | 2026-11-18 | 不一致；`run.json`/`rc.txt` 不记 Go 源码提交；`fixture-result.json` 记 `goBinSha256` 但无 commit |
| `tests/go-parity/evidence/rc-final-20261220/` | README/gate summary 绑定产品提交 `1c05b26a8`、二进制 `88c683fb…`；Bash oracle `3b2a5045` | 2026-12-20 | 不一致；本地复核 450 条校验和 **0 缺失、摘要 OK**（实测，见 §3.3.3），但与当前候选不对应 |
| `tests/e2e-diff/ledger.json` | `codeSha 74765d7a…`；32 DUAL_SIDE_VERIFIED / 2 APPROVED_DIFF | 矩阵冻结 2026-11-13 | 不一致；`ciIntegration: not in this round`，未接入 CI |
| `tests/go-parity/parity/evidence/functional_parity.json` | 基线 `4752f77c…`；标注 `BUNDLED_TOY_GO_DEMO`、`release_certified: false` | 早期 L0 演示 | 不代表生产；83/83 为 toy demo 口径 |
| 历史审计证据树 `docs/release/pre-release-audit/evidence/` | 多轮提交 `41db2b30b`、`be628ecb`、`985e3b12`、`1c05b26a8`、`74765d7a` 等 | 2026-12-20 前后 | 无一等于当前 HEAD；grep `a9e856467` 仅命中本轮其他审计产物 |

#### 3.3.2 证据与被测提交/二进制一致性判定

- **未发现**证据把当前 HEAD `a9e856467` 与某个被测二进制 SHA 绑定。
- `f01f28-20261119` 的 `run.json` 字段仅 `fixture/rc/seconds`，无提交、无二进制摘要；`fixture-result.json` 的 `goBinSha256` 对应二进制是否由当前源码构建，无法从证据证明。
- `rc-final-20261220` 绑定提交 `1c05b26a8`，与当前 HEAD 相差若干提交；其间 Go 源码与夹具均有改动，旧结果不能外推。
- 结论：**现有已提交历史证据均不能作为本轮候选通过的依据**；需在当前候选上重跑真实 root 门禁并记录提交 SHA、二进制 SHA、Bash 对象 SHA。

#### 3.3.3 本地实测：rc-final 校验和完整性

- 命令：`sha256sum -c checksums.sha256`（`tests/go-parity/evidence/rc-final-20261220/`）。
- 结果：450 条记录，**0 缺失**，摘要全部匹配（`grep -v ': OK'` 无输出，退出 0）。
- 备注：历史审计索引曾记载“缺 65 个文件”；本次以当前树实测为准——文件齐全且校验通过，但绑定提交仍为旧值，不改变 §3.3.2 结论。

#### 3.3.4 “28/28”“P0 17/17”口径核对

- 当前 ledger（`feature_contracts.json`）：28 条合约，**26 `VERIFIED_GO_PARITY` + 2 `APPROVED_SAFE_DIVERGENCE`**；优先级 **20 P0 + 8 P1**，无 P2。
- 历史“P0 17/17”对应更早的 17 个 P0 编号；当前为 20 个 P0（19 VERIFIED + 1 DIVERGENCE）。编号与计数随版本变动，**历史 17/17 不能套用到当前 20 个 P0**。
- 两条 `APPROVED_SAFE_DIVERGENCE`：`F20`（P0，fail2ban）、`F25`（P1，TCP 优化）。ledger 条目仅列证据路径与最小合约，**无批准人、无接受损失说明、无缓解措施记录**（`feature_contracts.json` F20/F25 条目）。按任务书“历史 APPROVED_SAFE_DIVERGENCE 不自动继承”，本轮必须重新评审：是否存在实际能力损失、损失是否被接受、有无补偿控制。

### 3.4 任务书第 11 节 15 问逐项结论

| 问 | 结论 | 依据/证据 |
|---|---|---|
| Q1 门禁是否把“退出码 0”当作通过，而未比对持久化副作用/输出内容？ | **部分是**。`check_release_gate.py` 以夹具 rc=0 为准；夹具内部做副作用比对，但 F02/F20 等存在不严格断言（§3.2）。门禁本身不独立解析副作用差异。 | `check_release_gate.py`；`F02_test.py:723-772`；`F20_test.py:338-353` |
| Q2 是否存在 `continue-on-error`、条件跳过、仅查字符串/退出码即判通过？ | **未发现** `continue-on-error`；条件跳过仅出现在证据上传；仅退出码判定存在于门禁脚本，夹具内有字段级比对（除 §3.2 项）。 | §3.1；`grep` 结果 |
| Q3 是否有硬编码 PASS、吞异常、把未实现项记为已实现？ | **两处** `check(True)`；无吞异常；未实现/差异项被留痕为 `not-implemented`/`gap`/`divergent`，但不导致失败——存在“留痕被读作通过”的风险。 | §3.2.1、§3.2.2 |
| Q4 历史证据是否与当前被测提交/二进制 SHA 绑定？ | **否**。历史证据绑定旧提交/旧二进制；当前 HEAD 无对应证据。 | §3.3.1、§3.3.2 |
| Q5 旧证据是否被复用为本轮通过依据？ | 代码与 ledger 中未见自动复用机制；但历史“28/28/P0”表述若被沿用，即构成不当复用。本轮审计不采信旧证据作为通过。 | §3.3；`feature_contracts.json` |
| Q6 声称的覆盖率（28/28、P0 17/17）是否实际只测子集？ | **计数口径需更正**：当前 28 合约 = 26 验证 + 2 批准差异；P0 为 20（非历史 17）。其中多个 P0 夹具依赖容器，本环境未执行；真实覆盖以当前候选上的真实 root 门禁结果为准。 | §3.3.4；§3.2.3 |
| Q7 负向输入（错误配置/越权/坏签名/漂移）是否真的被拒绝？ | **代码与单测层面有覆盖**：XTLS 拦截、未完成 journal 拒绝、篡改清单/缺签名/截断签名/错误前缀拒绝、取消下载回滚、状态写不回滚旧二进制；夹具 F26 为专门负向用例。真实 root 负向路径本环境未实测。 | §2.3；`release/release_test.go:97-191`；`signature_test.go:87-132`；`F26_test.py` |
| Q8 夹具是否在每次运行重建沙箱、不继承旧状态？ | **是**。F26/F27/F28 等 `build_root` 先 `shutil.rmtree` 再重建；F26 重复拒绝用例即基于重建根。 | `F26_test.py:60-73`；`F27_test.py` docstring |
| Q9 证据文件是否可追溯到具体夹具、输入、输出与退出码？ | **部分**。`run.json`/`rc.txt`/`stdout.txt`/`fixture-result.json` 可追溯夹具与退出码；但缺 Go 源码提交绑定；`fixture-result.json` 的二进制摘要未与清单/产物交叉核对。 | §3.3.1；`f01f28-20261119/F01/` |
| Q10 比较器是否只做字符串包含/正则匹配，忽略语义/副作用？ | L0 比较器为粗粒度契约（`internal/compat` 7 个纯函数契约：版本比较、版本系列差异、Relay 主机校验、xHTTP 路径、URI 主机、YAML 引号、VLESS URL 引号；另有 `RunOp` 分发）；夹具内比对字段值、文件摘要、服务状态；未见纯字符串包含即判通过的门禁。语义等价性在真实 root 夹具中部分覆盖，本环境未复核。 | `internal/compat/compat.go:20-176`；§3.1 |
| Q11 环境受限项是否被明确标记为未验证，而非冒充通过？ | **历史证据中存在混用**：部分夹具把受限能力写入“verified”口径；本轮审计将 §3.2.3 全部标 UNVERIFIED，不以历史证据替代。建议 ledger 增加 `environment_blocked` 状态，禁止计入 verified。 | §3.2.3；§3.3.4 |
| Q12 自更新/回滚在故障注入下是否恢复原环境？ | **单测通过**：状态写失败回滚旧二进制、取消下载保留旧二进制、篡改清单拒绝、降级拒绝；真实二进制替换+健康检查回滚在特权环境未实测。 | `release/release_test.go:97-237`；证据 `go-test-six-packages.txt` |
| Q13 迁移后用户/密钥/端口/域名是否与迁移前一致（可证明）？ | **迁移时点可证明**：运行时配置字节不被改写，审计快照记录哈希与字段；身份侧车导入 IDC/Reality 映射。跨迁移后的 Go 运维操作（新增用户、重生成配置）保持性存在 M-01/M-02/M-03 风险。 | §2.2；§2.4 |
| Q14 备份恢复是否覆盖关键配置/证书/用户数据，跨模式恢复不丢数据？ | **覆盖较全**：托管目录、证书、元数据、信息、告警、ACME、脚本、Nginx 树、单元、crontab、xray/idleleo 二进制；geo 可选。跨模式恢复只清理固定 8 个脚本占用文件；未覆盖：fail2ban jail.d/filters、Nginx 二进制、未纳入清单的外部文件。 | §2.1；`backup.go:45-94` |
| Q15 证据链是否完整绑定提交、二进制、Bash 对象与运行环境？ | **不完整**：缺当前候选提交绑定；历史证据绑定旧值；运行环境（OS/工具链/容器镜像）记录在 CI 产物而未入仓。本轮实测环境见 `audit-context.txt`。 | §3.3；`audit-context.txt` |

### 3.5 负向验证：思路与实测

#### 3.5.1 已实测的负向路径

- **XTLS 旧配置被拦截**（`TestAuditXTLSBlocked`，`bridge-key-tests.txt`）：构造 XTLS 运行时配置，审计 verdict 为 blocked，不写文件。
- **未完成 journal 拒绝重入**（`TestPrepareRefusesUnfinishedJournal`）：存在 `PREPARING` 等 journal 时 Prepare 返回错误。
- **F26 负向夹具**（`F26_test.py`，代码审查；本环境未执行）：
  - `bridge audit` → verdict `blocked`，发现码 `legacy-xtls-removed`，根目录树摘要前后一致（`F26_test.py:94-125`）；
  - `bridge prepare` → rc=3，提示 “migration blocked by audit”，不留 bridge 目录、不留 journal、不暂存候选、不写元数据/计划（`F26_test.py:132-152`）；
  - 第二次 prepare 仍 rc=3，仍无 journal（`F26_test.py:159-168`）。
- **发布通道负向单测**（`go-test-six-packages.txt`，`internal/release`）：篡改清单拒绝、缺签名拒绝、错误签名前缀拒绝、截断签名拒绝、畸形 JSON 拒绝；取消下载保留旧二进制；状态无法落盘回滚旧二进制；跨大版本降级拒绝。

#### 3.5.2 端口冲突失败的归因（避免误判为产品缺陷）

- 共享主机实测（`go-test-data-packages.txt`）：`xraycfg`/`deploy` 多项报 “port 10080/10000/8080 is already in use”。
- 宿主监听实测：`127.0.0.1:10000`（mcp_vm_server）、`127.0.0.1:10080`（平台监听）、`0.0.0.0:8080`（caddy）。
- 隔离 netns 复测（`go-test-xraycfg-deploy-namespace.txt`）：`xraycfg` 转为 PASS；`deploy` 剩余 6 项为 SNI 诱饵本机归属自检与 loopback 源站探测的环境限制，非端口占用。
- 归因：**环境占用/网络命名空间限制**；产品端口占用校验本身为负向保护，未在本环境被独立注入验证。

#### 3.5.3 建议补充的负向注入（本轮未执行）

1. 构造运行时配置缺 Reality 私钥 / 空用户 / 端口与 inbound 不一致，断言审计 blocked 且退出码稳定。
2. 构造候选二进制非 ELF、架构不符、清单摘要不符，断言 Activate/Apply 拒绝。
3. 在隔离 netns 内起本地 TLS 源站，验证受信 CA 探测通过、错误 SNI 拒绝（对应 `probe_test.go:149` 未通过项）。
4. 夹具层注入：把 F02 某条合约改为 Go/Bash 不一致，确认夹具退出码非零、门禁判 FAIL；当前夹具不因此失败，是 §3.2.2 的待修点。

---

## 4. 证据文件清单与未决事项

### 4.1 本轮审计产出（同目录）

| 文件 | 内容 |
|---|---|
| `audit-migration-tests.md` | 本报告 |
| `audit-context.txt` | 基线、环境、实测命令清单 |
| `go-test-six-packages.txt` | 六包单测原始输出（全部 ok） |
| `bridge-key-tests.txt` | 10 个迁移关键用例 verbose 原始输出（全部 PASS） |
| `go-test-data-packages.txt` | 扩展包单测输出（含共享主机端口冲突失败记录） |
| `go-test-xraycfg-deploy-namespace.txt` | 隔离 netns 内 xraycfg/deploy 复测输出 |
| `uuidv5-test.txt` | UUIDv5 RFC4122 向量测试输出（PASS） |

### 4.2 未修改项

- 未修改任何产品代码、夹具、工作流与既有文档；未向仓库新增外部探针；除上述报告与证据文件外无其他写入。
- 目录内其他审计角色的产物（`audit-bash-parity.md`、`audit-security-evidence.txt`、`audit_*.py`、`pty/`、`audit_probe/`、UX 结果 JSON 等）为并行任务产物，本轮未读取其结论、未改动。

### 4.3 放行前置条件建议

1. 在当前候选 `a9e856467`（或其后续候选）上于特权容器跑通 `go-release-qualification.yml` 真实 root 门禁；证据记录产品提交 SHA、二进制 SHA256、Bash 对象 SHA、运行环境。
2. 复核 F20/F25 的 `APPROVED_SAFE_DIVERGENCE`：补批准人、接受损失说明与缓解控制；不满足则回退为未验证。
3. 修复 §3.2 夹具不严格点：F02 差异行应能使夹具失败；F20 非容器分支不应以 `check(True)` 占位。
4. 关闭或显式记录任务一缺口 M-01～M-05；M-06 补文档。
5. 将 DNS-01/EAB、BBR 内核持久化、两节点 relay、真实 SSHD jail 列入环境受限清单，不计入 verified。

### 4.4 边界与未决

- 本环境无 Docker/systemd/nginx/xray，真实安装、握手、续期、服务恢复、Relay 端到端均未实测；相关结论以代码静态核验 + 现有单测为限。
- 历史证据的归档完整性已复核（rc-final 450 条摘要匹配），但其绑定提交为旧值，不构成当前候选通过证据。
- 报告未覆盖 RillML 代理安装/菜单/版本对等、i18n 目录、UX 渲染、性能基准（属其他审计角色范围）；如本轮需要并入，需另行取证。
