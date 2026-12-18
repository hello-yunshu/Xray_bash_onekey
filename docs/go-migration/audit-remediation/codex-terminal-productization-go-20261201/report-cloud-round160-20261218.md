# Round160：缺陷修复闭环（EMULATED_SYSTEMD_HOST）

- 日期：2026-12-18
- 产品代码：`4932a32bc`（N-1…N-5 收口）；`33f35ec33` 完成 N-6 的索引一致性；VM 复验树为 `868e98d9c`
  （本轮提交 `8e10f4a16`、`59a9ac2cc`、`78eb9d5b0`、`72c277c9b`、`4c2e9425a`、`2d759711b`、`868e98d9c`、`06cde6012`、`0c29a633f`、`2a9f2d0fc`、`4932a32bc`、`33f35ec33`）
- 主机：重建 QEMU TCG Debian 13，`pid1=systemd`；分类 `EMULATED_SYSTEMD_HOST`
- 总体状态：**NO_GO / OPEN，RELEASE_AUTHORIZED=NO**

## 0. 审计整改（B1/B2）

- **B1（功能阻断，已修）**：allow 规则此前只在全新生成路径写入，`--keep-config`/既有配置默认采用路径保持旧字节，
  「26.11 升级后私网被 blackhole」仍然存在。现在 `deploy.Install` 对**全新与保留配置**都做迁移，
  `deploy.EditConfig` 对任何重写运行时配置的编辑都做迁移；迁移前字节保存在
  `etc/idleleo/backup/migrate-<UTC>/`（`config.json` + `manifest.json`），沿用 install 事务，失败回滚到迁移前精确字节；
  已有 `finalRules` 幂等返回 `present`，不重复追加、不产生新备份；新增 `--no-freedom-allow-rule` 退出开关。
  文档与验收同步升级（`docs/release/KNOWN_LIMITATIONS.md` 第 8 节），不是“只对全新安装生效”的降级说法。
- **B2（证据阻断，已修）**：证据重新绑定最终树 `868e98d9c`，四个缺陷在干净工作树重建的候选
  （`sha256=fcd098526398…`）上重跑，原始日志/校验和见
  `evidence/round160-20261218/vm/final-868e98d9c/`；`9c302ca7a` 的日志仅保留为历史。
  同时修正索引中的 `productHead`、失效测试名、`152 sources`、`8e10f4a16` 的 2 failure + 1 cancelled、
  `vm/README.md` 的 7 个相对链接、顶层 `evidence-index.json` 的过期产品字段与
  `KNOWN_LIMITATIONS` 中已迁移的 backup/purge、`stats watch`。
- **非阻断（按序处理）**：辅助 inbound/规则改为按 live 顺序保留（api-first 可编辑）；`editBase` 按首个 VLESS
  判定 security、`--port` 落在主代理 inbound、share 默认选择首个 VLESS（VM 复验暴露的同类问题）；
  `adoptFrontPort` 在主配置缺失时回落 metadata `install.port`；allow 规则以文档 + JSON 状态 + 开关透明化；
  补 Install 接线、api/stats/policy 显式断言、watch JSON 零值三个测试；非核心 workflow `uses:` 固定到 SHA；
  删除历史 F19 fixture 假私钥。
- **第二轮审计（无阻断，7 项收口）**：
  1. `final-868e98d9c/checksums.sha256` 改为相对路径，47 个文件可原地 `sha256sum -c`；补齐此前未入库的
     `client.log`、`http.log`、`fix1-apifirst-test.log`、`fix1-legacy-test.log`、`fix3-norule-test.log`
     （含缺陷 3 的客户端/服务端原始日志）。
  2. CI 台账按真实归属重写：`bbebf51aa`/`18dbd19c4`/`1089175ec` 为 32 checks = 30 success / 2 skipped / 0 failure；
     `2d759711b` 无任何 CI run；F08 红灯记在 `4c2e9425a` 与 `e565440a`；`868e98d9c` 自身无 run。
  3. 无变更编辑遇到无 `finalRules` 的旧配置时返回 `freedomAllowRule=absent`（新增 `FreedomRuleAbsent` /
     `InspectFreedomAllowRule`），不再把“未迁移”报成“present”。
  4. 安装回滚删除 `backup/migrate-<UTC>/`：事务失败路径与崩溃恢复都按 journal 记录清理，清单不再描述已回滚的迁移。
  5. `deploy.EditConfig` 迁移现在输出与安装一致的 warning（含备份路径与 `--no-freedom-allow-rule` 退出说明）。
  6. `KNOWN_LIMITATIONS.md` 章节重新编号（不再有两个 `## 8`），第 6 节移除已迁移的 F21。
  7. 显式 `--inbound 0` 保持字面索引（api-first 下会报 `inbound 0 is not VLESS`）；只有未传 flag 的默认
     选择才解析首个 VLESS inbound，已在 `docs/release/KNOWN_LIMITATIONS.md` 第 5.1 节说明。
- **第三轮审计（N-1…N-6，非阻断，已收口）**：
  1. N-1：`71297f458` 自身 run 实为 30 success / 1 skipped / 1 cancelled（`release-candidate-gate`），
     台账补行并更正提交信息里“verified by its own run”的过强表述。
  2. N-2：迁移备份目录先写 journal 再创建；两个文件写失败都会清理半成品目录，关闭“备份已建、journal
     未落盘”与“备份内部写失败”两个残留窗口。
  3. N-3：`EditConfig` 迁移 warning 改用与安装相同的 `existing runtime config ... migrated` 前缀，
     单测断言配置路径、备份目录与 `--no-freedom-allow-rule`。
  4. N-4：`06cde6012`、`0c29a633f`、`4932a32bc` 的重建 sha 均有命令日志，见
     `evidence/round160-20261218/build/`。
  5. N-5：`KNOWN_LIMITATIONS.md` 第 9 节 CI 快照由 2026-11-11 更新为 Round160。
  6. N-6：`evidence-index.json` 的 `currentCI`、`currentEvidenceCI`、`evidenceHead`、`currentEvidenceHead`、
     `lastVerifiedCIHead` 统一指向 `4932a32bc`；该索引一致性在 docs-only 的 `33f35ec33` 完成。
  产品代码新增提交见第 2 节的最终 HEAD；候选二进制仍按同一 `-trimpath` 配方可重现。

## 1. 四个缺陷：根因与修复

| # | 现象 | 根因 | 修复 | 回归测试 |
|---|---|---|---|---|
| 1 | `xray api enable` 后 `config edit --public-port` → `unsupported inbound network combination [ws raw]` | transport 推导遍历全部 inbound，`dokodemo-door` 的无 `streamSettings` 被当作 raw；再生成还丢弃 api/stats/policy 与 api 路由规则 | `isVLESSInbound` 过滤 + `preserveAuxiliaryInbounds` 按 live 顺序回填 api/stats/policy 与规则；`editBase` 按首个 VLESS 判定 security；主代理 inbound 的端口/用户不再假设 index 0 | `TestEditPublicPortWithAPIInbound`、`TestEditKeepsAuxiliaryInboundOrder`、`TestEditClassifiesAPIFirstConfig`、`TestShareDefaultsToProxyInAPIFirstConfig` |
| 2 | `--keep-config` 重装把公网端口重置为 443、`metadata.install.port=443` | TLS `PublicPort` 未设置时固定回落 443；`--port` 只写 `Port` | 显式 `--port` 同时填充未指定的 public port；`--keep-config` 采纳现有前端端口，主配置缺失时回落 metadata `install.port`；`listenPort` 接受 `listen 8443;` | `TestSpecFromFlagsExplicitPortFillsPublicPort`、`TestAdoptFrontPorts`、`TestAdoptFrontPortFallsBackToMetadata` |
| 3 | 升级 26.11 后私网目标被 blackhole（含真实升级路径） | 运行配置无 `finalRules`；生成器必须与 Bash 逐字节一致（`stage-parity`），且旧实现只在 `!Preserved` 时补规则 | 写盘层迁移：`deploy.Install` 覆盖全新与保留配置，`deploy.EditConfig` 覆盖重写配置的编辑；迁移前字节落备份目录、走事务可回滚、已有规则幂等；`--no-freedom-allow-rule` 退出；`xray generate` 不变 | `TestFreedomAllowRuleIsAppliedAtInstallTime`、`TestEditPreservesFreedomSettings`、`TestKeepConfigUpgradeAddsFreedomAllowRule`、`TestKeepConfigMigrationRollsBackOnServiceFailure`、`TestKeepConfigNoFreedomAllowRuleOptsOut`、`TestEditMigratesLegacyConfigFreedomRule` |
| 4 | `stats` 零计数显示 `<nil>` | protobuf 零值省略 `value` → nil | `statsValue` → `0`（人读与 watch JSON） | `TestStatsZeroCounterPrintsZero`、`TestStatsWatchJSONReportsZeroCounters` |

门禁：`go build ./...`、`go vet ./...`、`go test ./...`、`bash .github/test/test_color_output.sh`（101/0）、
`check_evidence_hygiene.py`（0 findings）、`i18n/tools/check_go_user_messages.py`（152 sources）、
`compare_real_runtime.py` self-test + 真实证据（FAIL 0 / GAP 0）均通过。

## 2. VM 复验结论（最终树 `868e98d9c`）

候选二进制由干净工作树 `-trimpath` 重建：`sha256=fcd09852639836a9f408538f81971eccec0d9199d670c51d67bf73d6b80d88c1`；
VM 内 Xray `26.11.9 676eaf6`。原始日志与校验和：
[final-868e98d9c/](evidence/round160-20261218/vm/final-868e98d9c/)。

第三轮审计后的产品 HEAD 是 `4932a32bc`；用同一配方从干净工作树重建得到
`sha256=dc9e8c07849ccaf202f1c952380ca5f84da57465a76d6f3992aeb5b138a8fdfc`（`vcs.modified=false`；
命令日志见 [build/rebuild-4932a32bc.log](evidence/round160-20261218/build/rebuild-4932a32bc.log)）。
第四轮审计要求在最终产品树上补 VM 复跑。已在新建的 QEMU TCG Debian 13 VM 内用
`4932a32bc` 构建的 idleleo（`sha256=dc9e8c…`）重跑三项，原始命令/输出与 checksums 见
[vm/final-4932a32bc/README.md](evidence/round160-20261218/vm/final-4932a32bc/README.md)：

- 无变更编辑：`freedomAllowRule=absent`，配置 SHA `39e02a74…` 前后不变；
- 旧配置真实编辑：warning 含 `existing runtime config ... migrated`、备份路径
  `.../edit-20261218T143926` 与 `--no-freedom-allow-rule`，备份 `config.json` 与编辑前同 SHA；
- `--keep-config` + 注入 `systemctl restart` 失败：install rc=1，配置 SHA `39e02a74…` 回到迁移前，
  watchdog 记录 `migrate-20261218T143912` 出现后最终 `find` 为空。

VM 原始日志仍采集自 `868e98d9c` 的旧三项；本轮新增复跑绑定 `4932a32bc`，不再用旧日志冒充。

- 缺陷 1：reality 安装 → 删除 `finalRules`（模拟 26.10 节点）→ `api enable` → 把 api inbound/规则移到首位 →
  `config edit --port 18444` rc=0；顺序仍为 `[api, VLESS-Reality-in]`，api/stats/policy 与 api 规则原样保留，
  备份字节与编辑前 SHA 相同，服务 active，share URI 带 UUID。
- 缺陷 2：direct 模式 `--port 19001` 安装后，`--keep-config` 重装（无 `--port`）保持
  `metadata.install.port=19001` 与 inbound 端口 19001。
- 缺陷 3：真实 VLESS ws 客户端经节点访问 `10.0.2.15:19000`（RFC1918）：有 allow 规则时返回
  `private-target-ok`（curl rc=0）；删除规则重启后 rc=28（被 26.11 默认阻断）；keep-config 迁移后恢复 rc=0。
- **B1 升级路径**：无 `finalRules` 的旧配置上执行 `xray install --keep-config` rc=0，
  `freedomAllowRule=added`，备份目录保存升级前 SHA，服务 active，数据面恢复可达；第二次同样命令返回
  `present`、无新备份、配置 SHA 不变。
- 缺陷 4：`stats --watch --json` 中 `"value": 0` 出现 4 次、`null` 0 次，人读输出 `uplink=0 downlink=0`。

本轮 VM 使用 direct reality 与 direct ws 两种模式：离线沙箱无法下载受管 Nginx 资产，TLS 前端
（`adoptFrontPort` 的 Nginx 主配置分支）没有在 VM 内复跑，只由单元测试覆盖，按 **NOT_RUN** 记录；
失败回滚由 `TestKeepConfigMigrationRollsBackOnServiceFailure` 覆盖，本轮未在 VM 内再次注入服务故障。

## 3. 补充项（历史树 `9c302ca7a`，未在最终树重跑）

- **SIGKILL**：事务执行阶段 kill -9（rc=137），配置已写入、journal `PREPARED`；`change recover` → `rolled-back / converged=true`，端口回到 10000，服务 active。
- **ENOSPC**：4 KiB tmpfs 上 `backup create` rc=1 且无残留；正常备份 rc=0 且 verify rc=0。
- **BBR**：内核未列 bbr 时产品拒绝 apply；`modprobe tcp_bbr` 后 apply → bbr/fq、rollback → cubic/fq_codel；再 apply 后冷启动仍为 bbr/fq 且 xray/nginx active。

## 4. 仍 BLOCKED / NOT_RUN

- BLOCKED：正向签名更新（无生产 Ed25519 私钥）。
- NOT_RUN：secondary/relay 真实拓扑、公共 ACME/DNS-01/EAB、owner 18 屏视觉接受与 OPS 重签。
- NOT_RUN：受管 Nginx TLS 前端下的 keep-config 端口复验（离线无法获取资产）；只有单元测试覆盖。
- BBR 未覆盖：真实公网吞吐、无 bbr 模块的发行版、跨重启 pending 判定。

## 5. CI（真实）

| HEAD | 结果 | 判定 |
|---|---|---|
| `8e10f4a16` | **2 failure + 1 cancelled**（`verify` 等） | **FAIL**：Go user-message 扫描未分类新错误 |
| `59a9ac2cc` | 29 success / 1 failure（`stage-parity`）/ 2 skipped | **FAIL**：生成器新增 `finalRules` 与 Bash 基线不一致（6 个 GAP） |
| `78eb9d5b0` | 29 success / 1 failure（`native-core-release-qualification`）/ 2 skipped | **FAIL**：F21 断言干净安装 `warnings == []`，新增默认规则提示破坏了契约 |
| `72c277c9b` | 32 checks = **30 success / 2 skipped / 0 failure**（skipped：`release-candidate-gate`、`generate-review-artifact`） | **GREEN** |
| `4c2e9425a` | 33 checks = 30 success / **1 failure**（`native-core-release-qualification`）/ 2 skipped | **FAIL**：F08 断言 `changed=[port]`，实际 `[port, freedom-allow-rule]` |
| `2d759711b` | **没有任何 CI run**（check-runs `total_count=0`） | 无 CI 判定；代码由后续 `bbebf51aa` 的 run 覆盖 |
| `e565440a` | 32 checks = 29 success / **1 failure**（`native-core-release-qualification`）/ 2 skipped | **FAIL**：同一 F08 断言（`[port, freedom-allow-rule]`） |
| `868e98d9c` | **没有自己的 CI run**（`total_count=0`） | 由 `bbebf51aa` 的 run 覆盖（差异仅 docs） |
| `bbebf51aa` | 32 checks = **30 success / 2 skipped / 0 failure** | **GREEN** |
| `18dbd19c4` | 32 checks = **30 success / 2 skipped / 0 failure**（docs-only 记录提交） | **GREEN** |
| `1089175ec` | 32 checks = **30 success / 2 skipped / 0 failure**（docs-only 记录提交） | **GREEN** |
| `06cde6012` | 由 `71ad62c3b` 的 run 覆盖（后者仅新增 docs/evidence） | **GREEN**（中间产品 HEAD） |
| `71ad62c3b` | 32 checks = **30 success / 2 skipped / 0 failure**（skipped：`release-candidate-gate`、`generate-review-artifact`） | **GREEN** |
| `71297f458` | 32 checks = 30 success / 1 skipped / 1 cancelled（cancelled：`release-candidate-gate`） | **NOT GREEN**：提交信息“verified by its own run”表述过强，本行按实际 check-runs 更正 |
| `0c29a633f` | 32 checks = 30 success / 2 skipped / 0 failure | **GREEN**，但第 7 项语义被改回“显式 0 = 默认”，已由后续提交恢复 |
| `2a9f2d0fc` | 32 checks = 30 success / 2 skipped / 0 failure | **GREEN**（docs-only 记录提交，已被后续提交取代） |
| `4932a32bc` | 32 checks = 30 success / 2 skipped / 0 failure | **GREEN**（最终产品 HEAD；恢复字面 `--inbound 0`，N-1…N-5 收口） |
| `33f35ec33` | 32 checks = 30 success / 2 skipped / 0 failure | **GREEN**（docs-only 记录提交；N-6 索引一致性在此完成） |

三次失败都按原始日志修复，没有放宽门禁：补 `internal-error` 分类；把 allow 规则从生成器移到写盘层
（`stage-parity` 本地 0 FAIL / 0 GAP）；用文档 + JSON 状态 + 开关透明化默认规则，而不是靠删提示维持门禁。
F08 红灯的真实归属是 `4c2e9425a` 与 `e565440a`；`2d759711b` 与 `868e98d9c` 都没有 CI run，
不能写成“由某次 run 判定为失败/成功”。

## 6. 证据

- [vm/README.md](evidence/round160-20261218/vm/README.md)
- [final-868e98d9c](evidence/round160-20261218/vm/final-868e98d9c/)（最终树复验原始日志 + `checksums.sha256`；
  清单已改为相对路径，47 个文件可在该目录直接 `sha256sum -c`；`client.log`、`http.log`、
  `fix1-apifirst-test.log`、`fix1-legacy-test.log`、`fix3-norule-test.log` 已补入版本库）
- [fixes](evidence/round160-20261218/vm/fixes/)、[recovery](evidence/round160-20261218/vm/recovery/)、[bbr](evidence/round160-20261218/vm/bbr/)（历史树）
- [evidence-index-round160-20261218.json](evidence-index-round160-20261218.json)
