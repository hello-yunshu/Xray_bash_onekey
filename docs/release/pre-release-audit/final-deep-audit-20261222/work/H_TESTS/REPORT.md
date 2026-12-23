# H_TESTS — 测试真实性独立审计报告

- 审计角色：Agent H（测试/CI/历史验收证据真实性），独立复核
- 候选 HEAD：`50a277cbb4a10ba5f1359d65e9439b02073cfa6a`（分支 `audit/final-deep-audit-20261223`，2026-12-22 18:54 +0800，PR #251 合并后）
- 审计时间：2026-12-23
- 方法：只读审查工作流/门禁脚本/夹具/ledger/历史证据；在 `/tmp` 临时拷贝做负向注入；本地可运行的门禁/单测/构建尽量复跑；未修改任何产品代码、既有文档与既有证据。
- 配套结构化发现：`findings.json`（H-01 … H-10）；原始记录：`evidence/`。

## 0. 总体结论

1. **门禁框架本身是 fail-closed 的**：22 个工作流无 `continue-on-error`；主检查步骤 `set -euo pipefail`；release gate 强制 CI 环境与 HEAD SHA 一致、拒绝脏/随机 Bash 检出；负向注入 7 例门禁全部按设计失败。未发现“失败仍成功”“硬编码 PASS”“吞异常放行”。
2. **最主要风险是证据与当前 HEAD 脱钩（H-01/H-02/H-08）**：历史 28/28、L0 83/83、双机中转 6/6 等绑定旧提交 `1c05b26a8`/旧二进制 `88c683fb`；round-20261222 记录绑定 `a9e856467`、rc.2 `cf6d5b6e6`、rc.1 `82ecb1ac`，均不等于最终 `50a277cbb`；六类 audit-verify CI 绑定旧提交 `4d0ec907` 且工作流只触发旧分支。当前候选在干净 HEAD 上的完整门禁复跑证据缺失。
3. **本地工作树不干净（H-02）**：排除本轮 work 目录后仍有 10 个产品文件 + 1 个工作流文件未提交；release gate 的 `clean_native_source` 会拒绝脏检出，脏树构建不能作为认证产物。
4. **断言/证据校验存在强度缺口（H-03/H-04/H-05/H-09）**：ledger 证据 `run.json` 不绑定 commit/二进制/时间戳，signed-stage 信任证据内 rc 不重跑夹具；弱断言静态扫描仅匹配字面量 `check(True`；L0 oracle 固定旧 Bash v3.3.6；关键证据上传 `if-no-files-found: warn`。
5. **环境限制（H-10）**：本沙箱工具链冲突、缺 xray/qrencode/docker/systemd 宿主，未能独立重跑 Go 全量测试、真机夹具与六类 CI；这些项不得记为通过。

> 裁决建议：**NO-GO** 直至最终 HEAD 干净检出上复跑完整 release gate 与六类验收，并把证据绑定到 `50a277cbb`/源码构建二进制 SHA；历史证据仅作对照，不作放行依据。

---

## 1. 逐工作流审计表

| 工作流 | 触发条件 | 门禁/动作 | 失败闭环 | 观察与结论 |
|---|---|---|---|---|
| `go-parity-stage.yml` | push `develop/go-native`；`pull_request`；`workflow_dispatch` | 证据卫生 → 环境契约 → gofmt/vet/test/build → ledger 转移策略 → 禁逆向转移 → A2 变异自测 → 本地 L0 → stage smoke | 各步骤 `set -euo pipefail`；L0/stage gate 非 0 即失败 | 只读 stage 门禁，自述不宣称 L1-L3 业务对等。legacy 固定 pin `3b2a5045`（旧 Bash，见 H-05）。当前候选分支不在其 push 触发列表，PR 可触发。**未发现吞失败/关键词放行。** |
| `go-preview-qualification.yml` | `workflow_call`/`workflow_dispatch`/`pull_request`/push `develop/go-native` | 识别 ledger 阶段；pending 跑 preview gate，signed 跑 signed-stage smoke；上传证据 | tag/release 事件拒绝；gate digest 由工作流 env `RELEASE_GATE_SHA256` 锁定；运行前后复核 ledger digest | 当前 ledger 28 条全终态，走 signed-stage 分支。gate digest 与 pin `258dd515…` 一致（已复核）。证据上传 `if-no-files-found: warn`（H-09）。**框架可靠；signed-stage 不重跑夹具，见 H-03。** |
| `go-release-qualification.yml` | `workflow_call`/`workflow_dispatch`/`pull_request`/push 两个迁移分支 | 安装真实依赖（nginx/stream/xray/GeoData）→ 受保护 release gate：干净源码构建、native L0、28 夹具逐个执行 | 缺 pending/缺夹具/非 CI 环境/源码 SHA 不符/夹具任一非 0 → 退出 2 或 3；证据目录 `chmod` 失败仅 `|| true`（不影响门禁结论） | 门禁读取当前源码构建二进制，不接受不透明二进制；fixture 240s 超时。legacy pin `3b2a5045`（H-05）。注释自述预期 RED 直到 ledger 在真实系统签名——与当前 ledger 全终态的状态需在 CI 实证。**未发现失败仍成功。** |
| `go-realroot-container.yml` | push `develop/go-native`；`pull_request`；`workflow_dispatch` | 容器内 Go 测试 → 特权 systemd 容器跑 real-root 变更验收 | 主脚本 `set -euo pipefail`；systemd 未就绪退出 3；验收脚本 rc 透传（95-101） | 验收脚本断言磁盘字节、metadata sha256、真实服务重启（MainPID + /proc starttime），失败路径保持旧配置。**失败闭环真实；证据上传 warn（H-09）。** 本地无 docker 未复跑（H-10）。 |
| `publish-go-bridge.yml` | 仅 `workflow_dispatch`（不随 push/tag） | 版本正则校验 → 干净检出 legacy → 装真依赖（pin xray/GeoData 校验和）→ release gate → 构建桥接清单 → Ed25519 签名 → 锚点验签 → 创建不可变 Release →（非 rc）推送桥接清单 | 缺签名密钥退出 1；清单/SHA256SUMS 缺失退出 1；签名前缀/锚点校验失败退出 1；篡改验签拒绝 | 发布路径 fail-closed：gate 不过不构建；签名私钥不入证据。注意：**该工作流文件在当前脏树有未提交改动（H-02）**，本轮读到的是脏树版本，HEAD 版本需在干净检出复核。 |
| `go-i18n.yml` | `pull_request`（路径过滤）/`workflow_dispatch` | 单测 → `check_go_user_messages.py` → `translate_go.py --check` → go test i18n/cli；review 产物仅受保护分支生成 | 各命令非 0 即失败；review 工件 `if-no-files-found: error` | 本地复跑 `check_go_user_messages.py` rc=0、`translate_go.py --check` rc=0（1684 messages）。**通过；无吞异常。** |
| `privacy-guard.yml` | push 全分支 / `pull_request` / `workflow_dispatch` | `check_evidence_hygiene.py --mask .` 扫宿主身份信息（公网 IP/宿主家目录/用户名） | 发现即退出 1；无整文件豁免（allowlist 逐条值级） | 卫生门禁严格；**漏检 dangling symlink（H-06）**；公网 resolver 等在 allowlist 内（逐条带理由）。 |
| `audit-verify-systemd.yml` | 仅 push `audit/pre-release-20261220`；`workflow_dispatch` | 三发行版（debian-12/ubuntu-24.04/centos-stream-9）特权 systemd 容器；真实安装/启用/活跃、端口监听、属主权限、logrotate/schedule timer、重启后恢复 | 容器检查脚本非 0 即失败；矩阵 `fail-fast: false` 但单 job 失败即红 | 断言为真实系统行为（PID1、ExecStartPre `nginx -t`、真实日志轮转、重启后端口/单元状态）。**证据绑定旧提交 4d0ec907，当前 HEAD 不复跑（H-08）。** |
| `audit-verify-network.yml` | 仅 push `audit/pre-release-20261220`；`workflow_dispatch` | 防火墙：netns+veth 真实丢包/恢复；fail2ban：真实 ban/unban/信任清理 | 检查脚本非 0 失败；诊断 `set +e` 仅归档日志 | 真实拦截/解封断言，非关键词门禁。**旧分支旧提交证据（H-08）。** |
| `audit-verify-bbr.yml` | 仅 push `audit/pre-release-20261220`；`workflow_dispatch` | 真实内核 BBR/fq 应用、持久化、回滚 | 主检查脚本非 0；诊断步骤 `|| true` + `exit 0` 仅归档 | 末尾诊断 `exit 0` 不掩盖主步骤失败（主步骤已独立 `set -euo pipefail`）。**旧分支旧提交证据（H-08）。** |
| `audit-verify-relay.yml` | 仅 push `audit/pre-release-20261220`；`workflow_dispatch` | 双容器 origin/relay：转发、主备切换、异常节点 doctor 失败与恢复、整容器重启恢复 | `relay_checks.sh` 断言非 0 退出 1；诊断 `set +e` 归档 | 断言含 200 正文匹配、`nginxVerified:true`、healthy True/False、fail 状态、真实客户端通过证据、重启后活跃（见 `scripts/ci/relay_checks.sh`）。**旧分支旧提交证据（H-08）。** |
| `audit-verify-arm64.yml` | 仅 push `audit/pre-release-20261220`；`workflow_dispatch` | QEMU 用户态（aarch64-static）+ QEMU 整机（TCG Debian arm64）；真实服务与客户端探测 | xray 压缩包 sha256 校验；检查脚本非 0 失败 | 工作流自述整机为 TCG 模拟、非物理 arm64。**旧分支旧提交证据（H-08）；物理 arm64 未测（H-10）。** |
| `audit-verify-docker.yml` | 仅 push `audit/pre-release-20261220`；`workflow_dispatch` | 真实 build Dockerfile、entrypoint、容器生命周期、compose up-down | `docker_checks.sh` 非 0 失败；诊断 `set +e` 归档 | 真实构建/入口/compose 断言。**旧分支旧提交证据（H-08）。** |
| 其余工作流（`test-install`、`rill-xray-agent`、`sign-nginx-manifest`、`go-native-artifacts`、`sync-rill-canonical`、`i18n`、`translate_readme`、`publish-shell-version`、`ops18-host-bbr`、`cleanup`） | 见各文件 `on:` | 安装/签名/同步/发布辅助 | 全量 grep：**无 `continue-on-error`**；`|| true`/`set +e` 仅出现在诊断/清理/可选探测步骤 | 未发现主检查步骤吞失败；`publish-shell-version` 的 CDN 探测 `|| true` 不影响发布主链路。 |

### 工作流层面小结
- **未发现**：`continue-on-error`、硬编码 PASS、整文件跳过、失败步骤被后续 `exit 0` 掩盖、只查关键词不验行为的门禁（诊断步骤除外，且不影响主步骤结论）。
- **发现**：触发分支与候选脱节（H-08）；关键证据上传降级告警（H-09）；脏树含工作流改动（H-02）。

---

## 2. 逐历史验收证据表

| 历史结论 | 记录位置 | 绑定的提交/二进制/SHA | 实际验证了什么 | 与当前 HEAD 一致性 | 结论 |
|---|---|---|---|---|---|
| 28/28 功能验收（28 PASS / 0 FAIL / 0 BLOCKED） | `tests/go-parity/evidence/rc-final-20261220/gate/summary.json` | productCommit `1c05b26a831fc978…`；manager `/srv/gate/bin/idleleo-final` sha256 `88c683fb3…`（recipe: pre-built supplied）；Bash oracle `3b2a5045`（install.sh `a8e4d850`，v3.3.6） | VM Debian 13 + systemd 257，28 夹具干净顺序单次运行；results 计数 28 PASS | **不一致**：旧草稿 PR #201 快照，非 `50a277cbb`；后续 41 文件修复未被覆盖 | 旧证据，**不得作为当前候选通过依据**（H-01）。450 条校验和当前树复核 OK，未被篡改 |
| P0 17/17 | 旧轮次记录（`RC_ACCEPTANCE.md` 等，本轮未入仓） | 旧提交 `1c05b26a8`/旧二进制 `88c683fb` | 旧 P0 子集；当前 ledger P0=20（见 `audit-facts.json`） | **不一致**；17/17 是旧口径，不能对照当前 20 个 P0 | 旧口径，**不可沿用**（H-01） |
| L0 83/83 MATCH | `tests/go-parity/evidence/rc-final-20261220/l0/functional_parity.json` | baseline oracle `3b2a5045`；GO provenance `SOURCE_BUILT_NATIVE_GO_L0` | 83 条纯函数契约：rc/stdout/stderr 一致且 CWD/HOME/TMPDIR 无意外文件 | **不一致**：oracle 为旧 Bash v3.3.6，非交付默认 v3.3.7 `3801751`；83 条纯函数≠全量行为等价 | 覆盖有限，**不可外推**（H-05）；旧提交绑定（H-01） |
| 双机中转 6/6（failedSteps=0） | `tests/go-parity/evidence/rc-final-20261220/relay-two-node/summary.json` 等 | 旧提交 `1c05b26a8`/旧二进制 `88c683fb`；两台 QEMU VM + 宿主 SSH | 本机读、relay 安装、HTTP 200、后端中断可见、恢复、reload 监听不丢 | **不一致**：旧快照；当前 HEAD 未在多机/QEMU 环境复跑 | 旧证据，**当前候选 UNVERIFIED**（H-01/H-08/H-10） |
| F01 / F20 / F25 夹具 | `tests/go-parity/parity/evidence/f01f28-20261119/F01|F20|F25/` | fixture-result 记录 goBin `/work/bin/idleleo`、sha256 `e9e4f359…`、host `aarch64`（2026-11-19 旧二进制）；`run.json` 仅 fixture/rc/seconds | F01 真实本地 Reality 握手/代理；F20 fail2ban 配置对齐（systemctl 桩仅限 Bash 侧，探测命令保持真实）；F25 sysctl 事务/回滚，拒绝无 BBR 内核/符号链接/外管冲突 | **不一致**：旧二进制旧提交；signed-stage 信任证据 rc 不重跑夹具（H-03） | 夹具设计与负向覆盖属实；**证据未绑定当前 HEAD**（H-03） |
| DNS-01 / EAB（Pebble 仿真） | `tests/go-parity/evidence/rc-final-20261220/p1-16-pebble/`；`tests/go-parity/acme/run_pebble_local.sh` | 旧提交 `1c05b26a8`；本地 Pebble + challtestsrv（非公有 CA） | EAB 缺失/错误拒绝、有效 EAB 成功；HTTP-01 与 DNS-01 通配签发/续期/跳过/失败保留旧证书；链/SAN/权限校验 | **不一致**：仿真/嵌入 CA 环境，非公网权威 DNS/公网 ACME；当前 HEAD 未复跑 | 仿真证据如实标注；**公网 ACME 仍 UNVERIFIED**（H-10） |
| arm64（用户态 + 整机） | `p1-04-arm64/`；CI `audit-verify-arm64` 旧提交 `4d0ec907` | xray arm64 包 sha256 `64ed6858…`；QEMU 用户态 + TCG 整机 | 用户态跑 arm64 CLI 生成/校验配置；整机 Debian arm64 装 Xray 真实服务 + 客户端探测 | **不一致**：旧提交；整机为 TCG 模拟非物理 arm64；当前 HEAD 未复跑 | 模拟证据；**物理 arm64 未测**（H-08/H-10） |
| real-root gate（OrbStack VM） | `round-20261222/rc2-local/vm-realroot-gate.log`、`vm-realroot-gate-notes.txt`、`orbstack-realroot-result.json` | 源码 revision `cf6d5b6e6…`（v0.3.0-rc.2）；真实 Xray 26.11.9 sha `c2d1e66a…`；GeoData pin；legacy oracle `3b2a5045` | 真实 root + systemd VM 完整 gate：F01-F28 全 PASS，2538 PASS / 0 FAIL，rc=0；realroot 10 项变更/回滚/拒绝写入 | **不一致**：绑定 rc.2 `cf6d5b6e6`，非最终 `50a277cbb`；rc.2 后修复未被该 gate 覆盖 | 最近一次完整 gate 记录，但**早于最终 HEAD**（H-01）；本机 OrbStack VM 非物理 VPS/物理宿主（H-10） |
| rc.1 manifest 签名 | `round-20261222/di-rc-manifest.json`、`di-rc-SHA256SUMS`、`di-rc-signature-verify.txt` | sourceCommit `82ecb1ac73…`（rc.1）；版本 `0.3.0-rc.1`；ed25519 签名；锚点验签 OK | 四资产 sha256 + 分离签名；生产锚点 preflight 通过 | **不一致**：rc.1 清单，既不等于 rc.2 `cf6d5b6e6` 也不等于最终 HEAD；不能作为当前候选签名产物 | 历史签名记录；**当前候选签名产物未在本轮复核**（H-01/H-10） |

### 证据绑定性小结
- 历史证据分三层绑定：旧提交 `1c05b26a8`（rc-final）、`4d0ec907`（六类 CI）、`cf6d5b6e6`/`a9e856467`/`82ecb1ac`（round-20261222）；**均不等于最终 HEAD `50a277cbb`**。
- 证据文件本身在当前树未被篡改（rc-final 450 条校验和复核 OK）；问题是**时效/绑定**，不是伪造。
- ledger 证据 `run.json` 缺 commit/二进制/时间戳字段，signed-stage 不重跑夹具，存在旧二进制证据被复用而不被发现的缺口（H-03）。

---

## 3. 十五问结论

| # | 问题 | 结论 | 依据/发现 |
|---|---|---|---|
| Q1 | 是否存在 `continue-on-error` 吞掉失败？ | **否（已证实）** | 22 个工作流全量 grep 无 `continue-on-error`；主步骤 `set -euo pipefail`，非 0 即失败。诊断/清理步骤的 `set +e`/`\|\| true` 不影响主步骤结论 |
| Q2 | 是否有条件绕过/跳过，或环境限制伪装成通过？ | **未发现伪装通过；但有环境未测项** | 夹具缺前置条件走 `SystemExit(2)`（UNSUPPORTED_ENVIRONMENT），不计 PASS；本机 xray/docker/systemd 缺失项如实标 UNVERIFIED（H-10）。未发现把“跑不了”记成“通过” |
| Q3 | 门禁是否只查关键词/退出码而不验行为？ | **主门禁否；个别 smoke 偏弱** | release/preview/realroot/relay/network 门禁执行真实命令并校验输出/状态/磁盘字节/服务重启；signed-stage 仅 `--help/version` 探测（H-03），属 smoke 而非行为认证 |
| Q4 | 是否有硬编码 PASS / 空断言？ | **未发现硬编码 PASS；弱断言扫描有盲区** | 夹具无 `check(True`/`assert True`；PASS/FAIL 由退出码与 `check()` 计数派生。静态扫描仅匹配 `check(True` 字面量，恒真/空断言变体不检测（H-04） |
| Q5 | 负向失败能否真正触发门禁（注入是否被捕获）？ | **能（已实测）** | 负向注入 7 例：ledger 转 PENDING→2；删夹具→2；伪造 PASS 证据→3；gate digest 不符→2；ledger 非终态→2；run.json fixture 名不符→2；公网 IP 泄漏→1。明细 `evidence/neg-results.json` |
| Q6 | 子集/空集能否通过？ | **release 门禁否；preview 契约为 deliberate 子集** | release gate 要求 28 夹具齐全且全 0；`--only` 子集在 preview 直接拒绝（退出 3）。preview_contract 仅列 6 条（F01/F05/F11/F26/F27/F28），为设计内预览子集，不代表全量 |
| Q7 | 历史验收绑定的提交/二进制/SHA 是否与当前候选一致？ | **不一致（已证实）** | 见 §2 表：旧 `1c05b26a8`/`88c683fb`、`4d0ec907`、`cf6d5b6e6`/`a9e856467`/`82ecb1ac`，均非 `50a277cbb`（H-01/H-08） |
| Q8 | 证据是否只验证命令存在/输出关键词？ | **主门禁否；旧证据条目偏薄** | 真机/容器门禁校验正文、属主权限、服务状态、配置持久化；但 ledger 旧证据 `run.json` 仅 rc+seconds，缺二进制/提交绑定（H-03） |
| Q9 | 异常是否被吞（诊断 `set +e` 是否掩盖主失败）？ | **未发现掩盖** | 诊断步骤在主检查步骤之后独立归档；主步骤失败已使 job 非 0。门禁脚本捕获 `ValueError/OSError/TimeoutExpired` 后返回 2/3，不静默放行 |
| Q10 | 是否存在旧证据复用且未标注？ | **历史复用已在既有审计标注；本轮新证据仍脱钩** | `evidence/INDEX.md` 已声明旧轮次证据仅作对照；round-20261222 记录绑定中间提交，未覆盖最终 HEAD（H-01）。未发现把旧证据冒充新运行 |
| Q11 | release gate 对脏检出/旧 oracle 的拒绝是否真实有效？ | **有效（代码级 + 负向实测）** | `clean_native_source` 拒绝脏/非本机检出；`clean_pinned_bash` 校验固定 commit 与 install.sh 字节；非 CI 环境退出 3。本地无 CI 环境复跑 gate 即返回 3（fail-closed） |
| Q12 | preview/signed-stage digest 锁定与证据校验可否被绕过？ | **digest 锁定有效；证据校验偏弱** | preview 运行前后复核 ledger digest 与 gate pin，防运行中改写；gate digest 与工作流 pin 当前一致。signed-stage 信任证据 rc、不重跑夹具、不比对二进制摘要（H-03），证据侧可被旧二进制复用 |
| Q13 | fixture 断言强度：桩/mock、只读探测是否覆盖真实行为？ | **总体扎实；F20 桩范围受控** | 夹具建临时根、跑真实二进制、逐字段 JSON 断言、只读摘要校验；F20 systemctl 桩仅限 Bash 基线比较侧，is-active/is-enabled 保持真实；F25 拒绝无 BBR 内核/符号链接/外管冲突。盲区见 H-04 |
| Q14 | CI 触发分支与当前候选是否匹配？ | **不匹配（已证实）** | 六类 audit-verify 仅触发 `audit/pre-release-20261220`；release/preview/stage 触发迁移分支。当前 `audit/final-deep-audit-20261223`/main 推送不触发这些验收（H-08） |
| Q15 | 本地沙箱不能运行的限制有哪些？哪些结论不能外推？ | **见 H-10** | 工具链冲突、缺 xray/qrencode/docker/systemd 宿主；未能复核当前 HEAD 真机 F01-F28、systemd 矩阵、relay、arm64、Docker、BBR/防火墙/fail2ban、公网 ACME、生产签名。这些项**不得记为通过**，需 CI/真机补做 |

---

## 4. 缺陷分级

### 4.1 已证实缺陷（本地/代码可复核）
- **H-01（P1）** 历史验收证据绑定旧提交/旧二进制，未覆盖最终 HEAD。
- **H-02（P1）** 工作树 10 个产品文件 + 1 个工作流文件未提交，未被 HEAD 证据覆盖；脏检出会被 release gate 拒绝。
- **H-03（P2）** ledger 证据不绑定 commit/二进制/时间戳；signed-stage 信任证据 rc、不重跑夹具。
- **H-04（P2）** 夹具弱断言静态扫描仅匹配 `check(True`，恒真/空断言变体不检测。
- **H-05（P2）** L0 oracle 固定旧 Bash v3.3.6，与交付默认 v3.3.7 不一致；L0 仅 83 纯函数契约。
- **H-06（P3）** 入仓证据 8 个悬空符号链接；hygiene 不检测 dangling symlink。
- **H-07（P3）** `run_parity.py` scope_limit 文案过期（写 7，实际 83）。
- **H-08（P2）** 六类 audit-verify 工作流只触发旧分支，CI 全绿绑定旧提交 `4d0ec907`，当前 HEAD 不复跑。
- **H-09（P3）** 关键门禁证据上传 `if-no-files-found: warn`，证据缺失不使 job 失败。

### 4.2 可疑但未证实（需 CI/真机环境进一步核实）
- 当前脏树中 `internal/deploy/deploy.go`(+51/-10)、`internal/legacybridge/bridge.go`(+106/-4)、`internal/nginx/localip.go`(+67/0) 等改动的意图与完整性：本地未跑对应集成/真机用例，无法判定是否闭合。
- `publish-go-bridge.yml` 脏树版本与 HEAD 版本差异对发布门禁的影响：需在干净检出 diff 复核。
- 旧 rc-final 夹具在当前源码下是否仍全 PASS：本地无 xray/systemd 无法复跑，不能确认。

### 4.3 CI / 本地环境无法运行（限制，不作为缺陷记通过）
- **H-10（P2 限制）** Go 全量 `go test ./...`、真机 F01-F28、systemd 三发行版矩阵、双机中转、arm64 用户态/整机、Docker build/entrypoint/compose、BBR/防火墙/fail2ban、公网 ACME DNS-01/EAB、生产签名发布通道，本轮均未在当前 HEAD 上独立复核。
- 已本地验证：i18n 门禁两项、fail-closed 10 单测、gate 负向 7 例、离线 vendor 构建、i18n 包测试；rc-final 450 条校验和复核 OK。

---

## 5. 证据索引（`work/H_TESTS/evidence/`）

| 文件 | 内容 |
|---|---|
| `audit-facts.json` | HEAD/分支、gate digest 与工作流 pin 比对、ledger 状态分布、P0 计数、证据缺失/空文件清单（程序计算） |
| `neg-results.json` | 负向注入 7 例的期望/实际 rc、stdout/stderr、是否按设计失败 |
| `run_neg_tests.py` | 负向验证可复跑脚本（只读源仓库，临时拷贝 `/tmp/H_TESTS_neg`） |
| `dirty-tree-files.txt` / `dirty-tree-numstat.txt` | 相对 HEAD 未提交的产品/工作流文件清单与增删行数 |
| `local-verification.txt` | 本地已执行命令、结果、未能复核项与环境限制 |
