# 14 — 发布就绪裁决（Release Readiness）

## 0. 当前状态（2026-12-21 收尾与用户决策后，优先于下方历史轮次）

- 代码基线：main `dc71061b9`（审计修复已按 10 个主题 PR 合入：#209/#219/#211/#212/#213/#214/#215/#216/#217/#218），P11 复用修复 `68cb216ad` 随本分支 PR 合入（`--rewrite-config` 保留旧 email/UUID/path/serviceName，显式参数优先）。
- 矩阵统计（`recompute_stats.py` 输出 `MATCHES`）：total 183；FULL_EQUIVALENT 136 / FULL_BETTER 13 / PARTIAL 30 / MISSING 4 / UNVERIFIED 0；verifiedRows 149/183（81.4%）；p0Open 0、p1Open 0、p2Open 82、p3Open 9；fixed 69。
- P2/P3 去向见 `15-P2-P3-FINAL-DISPOSITIONS.md`：P2 已关闭 51、需条件 11（真实公网类已由用户豁免，不阻塞 RC）、不做 20（含用户确认的 G14/W01）、R07 发布面按用户决策执行；P3 已关闭 4、需条件 3、不做 2。
- 证据结论：R10 已关闭；W08/W09/W13/W14/W16 用真实 Rill 1.10.0 资产在虚拟 systemd 环境验证；W02 单密钥仿真闭环（密钥指纹 `59221067…97bf`，已清理）；T02 Pebble 仿真转 PARTIAL 并随公网测试豁免；真实 nginx/geodata 在虚拟容器内验证并如实标注限制；`go test -race -count=1 ./...` 在 Docker 容器通过（无 DATA RACE）。
- 生产签名：`internal/release/signature.go` 内嵌公钥 SPKI SHA256 `de1375e3089313fab6f4cf9ee6eebd43ad9b0811a50746f3c21e0c3d6199c524`，GitHub secrets 已存在 `IDLELEO_RELEASE_ED25519_KEY` / `IDLELEO_VERSIONS_ED25519_KEY`；长期托管方式用户确认不再作为阻塞。
- **发布裁决**：**Go 正式版仍不发布（NO-GO for stable，未宣布 GO）**；用户明确授权**可发 RC 预发布版**（以 `go-v<version>` 预发布 Release，带 `--prerelease`、`channel=rc`，不覆盖 API 仓库稳定桥接清单、不把 Go 设为默认入口，Bash v3.3.7 保持默认）。RC 发布尝试（2026-12-21）：已合入 `rc` 渠道支持（PR #221，`cf87a0190`）并触发 `publish-go-bridge.yml`（run `50782590612`，version `0.3.0-rc.1`，channel `rc`），在 Phase 04 release gate 被拦下：`native adapter does not import the declared production internal package`（workflow 要求 `internal/service`，`cmd/parity-adapter` 仅导入 `internal/compat`）；未创建 tag/Release。未绕过门禁，需维护者决定是否修正 workflow 的 `--require-package` 配置或补齐 adapter 依赖后重跑。正式 GO 仍需完成/确认：真实公网与真实宿主类豁免项的接受记录、生产签名 secrets 与内嵌公钥匹配性由首次 RC 签名流水线 fail-closed 校验、RC 反馈修复闭环。

> 裁决对象：本地审计/修复分支 `audit/pre-release-20261220`，基于快照 `56bb9c74`（main `4b69b607`）+ 本轮代码/测试修复提交 `41db2b30bc4d2f2f0adbb563d27540e0bcf18594`（`41db2b30b`）。未改 main、未合并 PR、未发 Release、未推正式 tag、未用生产签名私钥、未改真实生产服务器。
> 测试稳定性提交：`be628ecbd4e4018abefc20975df0982805bd90d6`（仅 `internal/legacybridge/bridge_test.go`，不改变非测试 Go 源码与二进制）。
> 证据复跑提交：`be628ecbd4e4018abefc20975df0982805bd90d6`（gofmt/vet/go test/F02/F03/F07/F06/UX/i18n 均在该提交树重跑；`-buildvcs=false` 二进制哈希与 HEAD 重建一致）。
> 最终候选二进制：`/tmp/idleleo-p1`，SHA256 `728d2f2ecb45b6f51354baf34f594978158bc4abb73006a7465bd6cf9cd17673`（由 `41db2b30b` 构建；见 `evidence/final-hashes.txt`）。
> 统计来源：`05-FEATURE-PARITY-STATS.json`（由 `04-FEATURE-PARITY-MATRIX.csv` 经 `recompute_stats.py` 自动解析，非手写）。

## 1. 最终裁决：**NO-GO（仍不可发布）**

**较上一轮的变化：** 45 个 P1 中 **38 项已修复关闭**，原 2 项 REGRESSION（G12/W03）关闭，P1 未解决从 **45 → 7**（6 项环境受限 UNVERIFIED + 1 项上游 PR 合并顺序 PARTIAL）；矩阵 FULL_EQUIVALENT 29→67、验证覆盖率 23.0%→43.7%。数据安全/迁移一致性/供应链/功能缺口类 P1 已全部修复并有回归测试与夹具证据（见 `12-FIXES-AND-RETEST.md`）。

**仍维持 NO-GO 的硬性理由：**
1. **P1 未解决 7 项**：6 项环境受限（I01/I04/I05/I06/N01/N05，真实 Nginx/Reality 前置/负载均衡/stream 数据面）在本环境无法真实验证，按规则标 UNVERIFIED、不计通过；1 项 R10 因上游 PR #200 与 #202 修改同一 Rill bundle/pin/install.sh 且内容冲突、两者均未合并（硬边界禁止合并 PR/改 main），仅完成 #202 canonical 1.0.1 与 HOST_CONTRACT 同步，保持 PARTIAL。按任务书标准，P1 未全部修复或未取得正式接受、关键环境验证缺失时不得宣布可发布。
2. **竞态检测未执行**：`go test -race ./...` 因本机无 gcc/clang、CGO 不可启用而为 UNVERIFIED（`evidence/race-blocker.txt`），未记为通过。
3. **真实宿主/公网验证缺口**（`13-REMAINING-LIMITATIONS.md` L-01–L-13、L-31）：systemd 服务生命周期、真实 nginx、fail2ban、netfilter、TCP BBR 内核、Docker 构建/运行、Rill 真运行时、真实 Bash→Go 迁移、公共 CA ACME、双机数据面、arm64 实机均 UNVERIFIED；本环境不具备条件，不伪造通过。
4. **上游集成风险**：PR #200（Bash 3.3.7 + RillML 1.10）与 PR #202（canonical 1.0.1）未合并；本分支已同步 #202 的 canonical 资产与 HOST_CONTRACT 并通过契约校验，但 #200 冲突未解决，合并顺序需维护者决定。
5. **P2/P3 残余**：P2 未解决 97 项、P3 9 项（如 decoy 伪装站 N08、GeoData 旧迁移、fail2ban 模块/自定义规则、流量拦截预设、Docker 实际运行、历史证据与门禁真实性问题等）。

**不存在 P0 阻断项**（未发现默认配置 RCE/默认明文密钥泄露/直接可利用注入）；但 7 个未解决 P1、race 未验证与宿主/公网 UNVERIFIED 已足以否决无条件发布。

## 2. 自动统计（矩阵计算，任务书要求的裁决口径）

| 指标（任务书） | 修复前 | 修复后 | 计算口径/来源 |
|---|---:|---:|---|
| Bash 独立提取功能总数 | 171 | 171 | `04` 中 `Go独有=否`；盘点覆盖率 171/171 = **100%** |
| 已找到 Go 对应实现 | 161 / 171（94.2%） | **166 / 171（97.1%）** | 非 `MISSING` 的 Bash 行（`bashImplemented`）；MISSING 5 项为 P2 |
| BETTER | 1（Bash 行；Go-only 另 12 项） | 1（Bash 行；Go-only 另 12 项） | Bash 行 `FULL_BETTER`=1；Go-only 12 单列 |
| EQUIVALENT | 29 | **67** | Bash 行 `FULL_EQUIVALENT` |
| REGRESSION | 2 | **0** | G12 备份范围、W03 自动更新均已修复关闭 |
| PARTIAL | 73 | **42** | Bash 行 `PARTIAL` |
| MISSING | 10 | **5** | 剩余 5 项均为 P2 |
| BROKEN | 0 | 0 | 未发现“已实现但完全损坏”行 |
| UNVERIFIED | 56 | 56 | 占全部 183 行 **30.6%**；P1 中 6 项环境受限 |
| INTENTIONAL_DIFFERENCE / NOT_APPLICABLE | 0 / 0 | 0 / 0 | 无豁免行 |
| Go 独有新增功能 | 12（GO01–GO12） | 12 | 单列计数，不混入 Bash 覆盖 |
| P0 未解决 | 0 | 0 | 严重级别 P0 且未修复 |
| **P1 未解决** | **45** | **7** | P1 且修复提交=`-`；PARTIAL 1（R10）、UNVERIFIED 6（I01/I04/I05/I06/N01/N05）、MISSING 0、REGRESSION 0 |
| P2 未解决 | 97 | 97 | P2 且修复提交=`-`（P2 总数 99，含 4 项部分修复） |
| P3 建议 | 9 | 9 | P3 且修复提交=`-` |
| Go 验证项（FULL_EQUIVALENT + FULL_BETTER） | 42 / 183（23.0%） | **80 / 183（43.7%）** | 严格通过口径（含 Go-only 12；公网/宿主未验证部分不外推） |
| 核心业务端到端验证比例（真实宿主/公网口径） | 0% | **0%** | 真实宿主/公网端到端仍未运行（13 L-01–L-17）；沙箱级端到端已执行不等同 |
| 完全关闭条目（修复提交列非空） | 9 | **47** | 原 9 项 + 本轮 38 项 P1 |
| 部分修复条目（仍非 FULL 且修复提交列为 -） | 10 | **5** | P2 4 项（M01/P04/R01/R03）+ P1 R10（复测结果注明 `41db2b30b`） |
| 复测覆盖条目（结果≠UNVERIFIED，含未修复确认项） | 127 | 127 | 结果枚举非 UNVERIFIED；不等于通过 |
| 矩阵总行数 | 183 | 183 | Bash 171 + Go-only 12 |

> 复算：`python3 recompute_stats.py` 读取 `04-FEATURE-PARITY-MATRIX.csv` 按 `结果/严重级别/修复提交/Go独有` 计数，输出 `MATCHES 05-FEATURE-PARITY-STATS.json`。证据索引见 `evidence/INDEX.md` 与 `evidence/CHECKSUMS.sha256`。

## 3. 阻断项与处置状态

| 阻断项 | 关联条目 | 本轮状态 | 发布前处置要求 |
|---|---|---|---|
| 自定义证书续期覆盖风险（缺 `.user-managed` 自动标记） | T01/T08/T11/C13 (P1) | **已修复关闭**（FULL_EQUIVALENT；自动标记 + Issue/Renew/auto-update 拒绝覆盖 + 回归测试） | 真实证书环境复测（13 L-09） |
| 身份/用户语义：UUIDv5、Reality 每用户 shortId/spiderX/sidecar | U02/U03/U05/U07/U11/U12/M10/C19 (P1) | **已修复关闭**（FULL_EQUIVALENT；F06 135/0、F07 95/0、identity sidecar） | 真实多用户客户端数据面验证（13 L-11） |
| stats 启停/修复 | G05/G06/M15 (P1) | **已修复关闭**（FULL_EQUIVALENT；CLI/菜单 + 事务 + 回归测试） | 真实 xray API 统计读取（13 L-11） |
| Rill/RillML/两阶段卸载/pin | M18/W10/W11/W12/W15 (P1) | **已修复关闭**（FULL_EQUIVALENT；pin/helper 校验、两阶段 intent、RillML 委托、菜单） | 真实 Rill 运行时/VM 验证（13 L-07） |
| 上游仓库契约产物 | R10 (P1) | **PARTIAL 未关闭**：已同步 #202 canonical 1.0.1 + HOST_CONTRACT；#200 RillML 1.10 冲突 | 维护者确定 #200/#202 合并顺序并同步最终 pin/bundle/契约后复测 |
| 备份/恢复安全与完整性 | G12/G13/M17 (P1) | **已修复关闭**（FULL_EQUIVALENT；范围/--yes/权限下限/白名单 symlink/回滚） | 真实系统/异地恢复演练（13 L-01/L-02） |
| 默认路径固定 | I13 (P1) | **已修复关闭**（FULL_EQUIVALENT；随机路径/serviceName + F02/F03） | 数据面握手验证（13 L-11） |
| 自动更新仅 Go 回归 | W03/C10/M14 (P1) | **已修复关闭**（FULL_EQUIVALENT；Go+Xray+Nginx 聚合 + 旧 cron 接管） | 真实 timer/systemd + 公网更新源验证 |
| 首启菜单/安装向导/TLS | M03–M07/I07/C14/T03 (P1) | **已修复关闭**（FULL_EQUIVALENT；5 方案/5 协议/TLS 自动证书/30 天调度/acme.sh 引导） | 真实 Nginx/公网 ACME 验证（13 L-02/L-09） |
| 旧 CLI flags/帮助 | C02–C05/C19 (P1) | **已修复关闭**（FULL_EQUIVALENT；legacy 映射单测） | 真实旧脚本迁移冒烟（13 L-08） |
| 真实宿主/服务/数据面验证缺口 | I01/I04/I05/I06/N01/N05 (P1) + 13 L-01–L-17 | **UNVERIFIED（6 个 P1 + 多 P2）** | 在 VM/容器/公网隔离环境执行 systemd/nginx/fail2ban/netfilter/BBR/Docker/Rill/Bash 迁移/公网 ACME/双机/arm64 并保存可复现证据 |
| `go test -race` | 13 L-31 | **UNVERIFIED**（无 gcc/CGO） | 含 C 编译器环境执行 `CGO_ENABLED=1 go test -race -count=1 ./...` |
| 证据与门禁真实性 | 11 §1–§4 | 本轮按当前提交 `41db2b30b` 重建 gofmt/vet/go test/夹具/UX/i18n/契约/race 阻断证据并更新 CHECKSUMS；历史门禁问题仍记录于 11 | 以最终候选 head 重建全量证据与 checksums；release gate 对 gap/not-implemented 与缺失文件 RED；固定 Pebble 版本；重跑 P1-02/P1-12/P1-15/P1-04 |

## 4. 允许带条件 GO 的最低条件（建议路径）

1. 7 个未解决 P1 的处置：6 个环境受限项须在具备 nginx/systemd/公网/双机环境完成真实复测并 PASS；R10 由维护者确定 #200/#202 合并顺序，同步最终 canonical pin/bundle/helper/HOST_CONTRACT 并重跑 Rill 安装/卸载/契约测试。如产品/安全负责人决定接受某项 UNVERIFIED，必须书面记录理由/缓解/到期；本审计不接受任何数据覆盖/供应链类 P1 的“带条件放行”。
2. 在含 gcc/clang 的环境执行 `go test -race -count=1 ./...` 并保存通过日志。
3. 在真实 VM/容器/公网环境完成 13 中 L-01–L-17 并保存当前候选 commit/二进制/oracle SHA 证据。
4. 以最终候选 head 重建发布证据（门禁 + L0 + 单元/竞态 + 静态质量），CHECKSUMS 无缺失，文档一致。
5. 以上全部满足且仅剩 P2/P3 时，可给出 **GO WITH CONDITIONS** 并列明残余条件/监控/回滚方案；否则维持 **NO-GO**。

## 5. 本轮已完成工作与验证摘要

- **P1 集中修复（本地提交 `41db2b30b`）**：38 个 P1 关闭（数据安全/备份恢复、UUIDv5/Reality 每用户映射、Rill pin/两阶段卸载/RillML、自动更新、stats、旧 CLI flags、首启/TLS 向导、随机路径、legacy acme.sh 回退）；同步 PR #202 canonical 1.0.1 资产与 HOST_CONTRACT。见 `12`。
- **回归测试**：新增/更新 32 个定向 P1 回归测试（`evidence/fix-tests.txt` 32 PASS/0 FAIL）；`go test -count=1 ./...` 全包通过；F02 173/0、F03 160/0、F07 95/0、F06 135/0；UX 216 例 0 溢出/0 替换符/0 格式残留；i18n 1639×6=9834 单元 0 缺失/0 格式错误/0 未解析 key，`translate_go.py --check` / `check_go_user_messages.py` / `i18n/tests` 56 项均通过；`recompute_stats.py` 断言一致。见 `evidence/`。
- **未验证如实记录**：`go test -race` 因无 gcc/CGO UNVERIFIED（`evidence/race-blocker.txt`）；I01/I04/I05/I06/N01/N05 及宿主/公网专项保持 UNVERIFIED（`13`）；R10 保持 PARTIAL（`evidence/rill-contract.txt`）。
- **测试真实性改进**：F06 夹具改为真实 UUIDv5/多用户拒绝断言；F02/F03/F07 断言随机路径/16hex/per-user sID；回归测试覆盖删除 shortId 联动、身份 sidecar、备份范围/权限/回滚、Rill pin/helper 篡改、两阶段卸载、自动更新 cron 接管、legacy acme 引导与自定义证书保护。
- **硬边界**：仅本地提交（`audit/pre-release-20261220`）；未合并 main、未推 tag、未发 Release、未用生产签名私钥、未改真实生产服务器、未改 upstream/vendor/third_party/lockfiles 与 CI 门禁规则。

## 6. 独立复审（历史记录）与本次更新

- 上一轮独立复审（角色 J，提交 `17453135c` 时点）结论为 **PASS WITH ISSUES / NO-GO**，报告保留在 `evidence/independent-review.md`（历史证据，绑定旧提交）。
- 本轮修复后尚无第二轮独立角色 J 复审；本节不声称已完成独立复审。建议维护者在合并前对 `41db2b30b` 与更新后的矩阵/证据执行独立复审。

## 7. 发布前清单（维护者）

- [ ] 在真实 VM/容器/公网环境完成 13 中 L-01–L-17，关闭 6 个 UNVERIFIED P1（I01/I04/I05/I06/N01/N05）。
- [ ] 确定 PR #200/#202 合并顺序并同步最终 Rill canonical 资源，关闭 R10。
- [ ] 在含 gcc/clang 环境执行 `CGO_ENABLED=1 go test -race -count=1 ./...` 并保存日志（L-31）。
- [ ] 处理 P2 97 / P3 9 残余项与 11 中历史门禁/证据问题，重建当前 head 全量证据与 CHECKSUMS。
- [ ] 维护者评审并合并本地审计分支（当前分支 `audit/pre-release-20261220`，提交 `41db2b30b`）由受保护流程产出未签名 RC；持钥人按 `docs/release/signing-handoff.md` 离线签名与 preflight（本轮未使用生产私钥）。
- [ ] 正式 tag/Release 仅在受保护 CI 与人工门禁通过后执行（本轮未打 tag/未发 Release/未合并 main）。


## P2 修复轮状态（2026-12-20，`6b40e41d`）

- P2 安全修复 14 项关闭（C01/C06/M02/M05/M19/C16/P10/T10/G01/G02/G04/G16/S15/M01），均有回归测试/夹具证据；详见 `12-FIXES-AND-RETEST.md` P2 章节与 `evidence/p2-fix-tests.txt`。
- P2 统计：p2Open `97 → 83`（实际差异未关闭 `94 → 80`；另 3 项 GO05/06/07 为 FULL_BETTER 但修复提交列为 `-`）；FULL_EQUIVALENT `67 → 81`，PARTIAL `42 → 29`，MISSING `5 → 4`；`recompute_stats.py` 断言一致。其余 80 项按原因分类见 `13 §8`，均未标修复。
- P1 仍 7 项未关闭（6 UNVERIFIED + R10 PARTIAL）；UNVERIFIED 56 项不计通过；整体裁决维持 **NO-GO**。
- 候选二进制：`/tmp/idleleo-p2` SHA256 `9d4e52e80e0dac4c7eaf986de645bdfc88efd06e35001a3c9f8efb94cb1e709e`；未合 main、未推 tag、未发 Release。


## P1 复验轮状态（2026-12-20，`985e3b12`）

- 6 个原 UNVERIFIED P1（I01/I04/I05/I06/N01/N05）原生宿主实测通过（真实 nginx 1.26.3 + 真 xray 26.11.9；非 VM/systemd），修复了 Debian stream 模块探测与 load_module 顺序两处真实缺陷；脚本 `scripts/verify_p1_nginx_native.sh` 全绿（`ALL P1 NATIVE NGINX CHECKS PASSED`）。
- 虚机矩阵（QEMU/KVM Debian/Ubuntu/CentOS + arm64 + Pebble/dnsmasq/Docker + 双虚机）**未完成/阻断**：本会话缺少 qemu/镜像/systemd/Docker，探测见 `evidence/p1-virtual-env-blocked.txt`；未将模拟或宿主实测冒充虚机/系统级验证。
- 统计：FULL_EQUIVALENT `87`、FULL_BETTER `13`、PARTIAL `29`、MISSING `4`、UNVERIFIED `50`（56→50）、验证通过行 `100/183`（54.6%）；P1 未关闭 `7 → 1`（仅 R10 PARTIAL）；p2Open `97 → 83`（实际差异 80，另 3 项为 FULL_BETTER Go 增强修复提交列为 `-`）；p3Open `9`；`recompute_stats.py` 断言一致。
- 最终候选二进制 `/tmp/idleleo-p2` SHA256 `5eeec6c179fbc043d4e5545e817b2e15e9fc047caf88bdb61eaa0cab7280cfba`（由最终 Go 源 `985e3b12` 构建）；整体裁决仍为 **NO-GO**（50 项 UNVERIFIED + 1 项 P1 R10 + 未完成虚机/系统级验证）。未合 main、未推 tag、未发 Release。


## 2026-12-21 收尾轮状态（PR #209–#218 堆叠 + 结论更新）

- **裁决仍维持 NO-GO**（本审计不提前宣布 GO，也不发布 Go 版）：P1 未解决 `0`（R10 已随 main@5889e603 并入 #200/#202 关闭），UNVERIFIED `0`（CSV 结果口径），但 P2 仍有 11 项需条件、4 项需用户决策、18 项不做，P3 有 3 项需条件、2 项不做；另有 `go test -race` 未执行（L-31）与真实公网/物理宿主条件缺口。
- 矩阵统计（`recompute_stats.py` → `MATCHES 05-FEATURE-PARITY-STATS.json`）：total 183；FULL_EQUIVALENT 135 / FULL_BETTER 13 / PARTIAL 31 / MISSING 4 / UNVERIFIED 0；verifiedRows 148（80.9%）；p1Open 0、p2Open 83、p3Open 9；fixed 68；unverifiedPct 0.0%。
- 拆分 PR（堆叠，需按序合并并改后续 base 为 main）：#209 legacy CLI flags → #210 UUIDv5/Reality → #211 调度与自更新 → #212 证书与 user-managed → #213 stats 启停 → #214 Rill 管理 → #215 菜单向导/中转 → #216 数据安全备份 → #217 Nginx 部署 → #218 审计验证工具/i18n/证据与文档；每个 PR 独立 gofmt/go vet/go test 与相关 parity 门禁。
- 本轮新增验证（仿真/虚拟环境均标注）：T02 Pebble 仿真；W02 单密钥签名发布闭环仿真；W08/W09/W13/W14/W16 真实 Rill 1.10.0 资产在 arm64 systemd 容器通过；真实 nginx 1.30.9 + 真实 xray 26.11.9 + 真实 GeoData 验证见 `evidence/round-20261221-*.txt`。
- 仍需用户决策：①是否正式发布 Go 版（当前禁止，Bash v3.3.7 仍为默认入口）；②生产签名私钥长期托管方式（当前单密钥策略）；③会改变功能范围的取舍项：P11（模式切换复用旧值）、G14（Rill 两阶段卸载/RillML 卸载范围）、W01（默认自更新通道信任/URL）、R07（签名 Go Release 资产准备）。
- 离 GO 最低条件：合并 PR 并保持全套门禁绿；在具备 gcc/clang 环境跑 `CGO_ENABLED=1 go test -race -count=1 ./...`；补真实公网 ACME/真实域名 T02、真实公网数据面与 R12 Bash 存量迁移验证、N07 托管 Nginx decoy 全产物验证；由用户决定上述 4 项并确定发布 Go 正式版；之后才能评估 GO WITH CONDITIONS。


## 2026-12-21 P2 继续实现批次（PR #226/#227/#229）

- 已提交待合入：Nginx 通用片段管理器（#226）、`--add-transport`（#227）、TLS 自定义重定向端口（#229）；证据 `evidence/round-20261221-p2-batch1-2.txt`，`recompute_stats.py` MATCHES。
- 已触发 RC `0.3.0-rc.1` run `50810587525`，在 Phase 04 release gate 因矩阵仍有 PARTIAL/PENDING 被 fail-closed 阻断，未生成 RC Release；这符合“不伪造通过”的边界。
- 仍未完成：fail2ban/iftop 菜单、I12 提示、P04 完整生成/share/apply 审计、T02 Pebble revoke/clear/takeover 重跑、S13/S14 虚拟容器 GeoData、R12、G14、W01、N07/N08 虚拟 nginx、C23/U09/P09/G08/C24、GO01–GO03；13/15 与最终清理同步中。
- 裁决仍为 **NO-GO**；未创建 Go 正式 tag/Release，Bash v3.3.7 仍为默认入口。
