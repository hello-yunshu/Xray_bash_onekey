# 14 — 发布就绪裁决（Release Readiness）

> 裁决对象：PR #201（draft/open）head `f4a9e73d11168db06bdf080adccdfbf833aaf720` + 本轮本地审计/修复分支 `audit/pre-release-20261220` 的代码/测试修复提交 `17453135c8331ce985564912f43a2d1f00a09e6b`（未改 main、未合并 PR、未发 Release、未推正式 tag、未用生产签名私钥、未改真实生产服务器）。
> 最终候选二进制：`/tmp/idleleo-fix` = `/tmp/idleleo-fix2`，SHA256 `1760e37bf97e695be38afc24cec1c6eef9d32fbcbf42df2c44f56d5e74943171`（由 `17453135c` 构建；见 `evidence/final-hashes.txt`）。
> 统计来源：`05-FEATURE-PARITY-STATS.json`（由 `04-FEATURE-PARITY-MATRIX.csv` 自动解析，非手写）。

## 1. 最终裁决：**NO-GO（不可发布）**

**理由（硬性门槛未满足）：**
1. 矩阵中 **45 个 P1 未解决**（修复提交为 `-`）：含 5 MISSING、2 REGRESSION、32 PARTIAL、6 UNVERIFIED；其中 6 项已有部分修复 `17453135c` 但未完全关闭（M07/M17/U11/T03/G12/G13），仍包含数据安全/迁移阻断项（自定义证书可被续期覆盖、UUIDv5/Reality 每用户 shortId 缺失、stats 新装不可用、RillML 缺失与 Rill 供应链/卸载协议缺口、备份范围不足/恢复无确认、默认路径固定、首启菜单能力缩减）。按任务书标准，P1 未全部修复或未取得正式接受，不得宣布可发布。
2. 关键宿主/公网验证缺口（`13-REMAINING-LIMITATIONS.md`）：真实 systemd、Nginx、fail2ban、netfilter、TCP BBR 内核、Docker 镜像构建/运行、Rill 真运行时、真实 Bash→Go 迁移、公网 ACME、双机/数据面握手、arm64 实机均 **UNVERIFIED**；本环境不具备条件，不伪造通过。
3. 测试真实性问题（`11-TEST-INTEGRITY.md`）：历史 28/28、P0 17/17 证据绑定旧提交 `1c05b26a8`/二进制 `88c683fb`/Bash oracle v3.3.6，与当前候选不一致；511 条历史 checksums 缺 65 个文件；release/preview gate 只判 fixture 退出码；F20 存在 `check(True)`；多份夹具自认 `not-implemented`/`gap` 却记录 `VERIFIED_GO_PARITY`；Pebble 使用 `:latest`；历史文档 P1-02/P1-12 自相矛盾。CI 绿（#201 head 8 个相关工作流 success）不代表业务验收通过。
4. 集成风险：PR #200（Bash 3.3.7/RillML 1.10）与 #202（canonical 1.0.1）未合并；main `Sync Rill Canonical` 持续 failure；Go 候选 Rill pin/HOST_CONTRACT/bundle 落后。合并顺序未定前不应发布 Go 候选。

**不存在 P0 阻断项**（未发现默认配置 RCE/默认明文密钥泄露/直接可利用注入）；但 P1 与未验证项已足以否决发布。

## 2. 自动统计（矩阵计算，任务书要求的裁决口径）

| 指标（任务书） | 数量 | 计算口径/来源 |
|---|---:|---|
| Bash 独立提取功能总数 | **171** | `04` 中 `Go独有=否`；Bash 功能盘点覆盖率 171/171 = **100%** |
| 已找到 Go 对应实现 | **161 / 171（94.2%）** | 非 `MISSING` 的 Bash 行（`bashImplemented`）；MISSING 10 项无对应实现 |
| BETTER | **1**（Bash 行；Go-only 另 12 项） | Bash 行 `FULL_BETTER`=1；等价或更优比例 30/171 = **17.5%** |
| EQUIVALENT | **29** | Bash 行 `FULL_EQUIVALENT` |
| REGRESSION | **2** | G12（备份范围）、W03（自动更新仅 Go） |
| PARTIAL | **73** | Bash 行 `PARTIAL` |
| MISSING | **10** | Bash 行 `MISSING` |
| BROKEN | **0** | 本轮未发现“已实现但完全损坏”行；未把 PARTIAL 记为 BROKEN |
| UNVERIFIED | **56** | 占全部 183 行 **30.6%**；未验证功能比例（Bash 行）56/171 = 32.7% |
| INTENTIONAL_DIFFERENCE | **0** | 本轮无用例以“有意差异”豁免 |
| NOT_APPLICABLE | **0** | 本轮无 N/A 行 |
| Go 独有新增功能 | **12**（GO01–GO12，全部 FULL_BETTER） | 单列计数，不混入 Bash 覆盖 |
| P0 未解决 | **0** | 严重级别 P0 且未修复 | 
| P1 未解决 | **45** | P1 且修复提交=`-`（全部 P1 均未完全关闭）；MISSING 5 / REGRESSION 2 / PARTIAL 32 / UNVERIFIED 6；其中 6 项已部分修复 |
| P2 未解决 | **97** | P2 且修复提交=`-`（P2 总数 99；GO08/GO11 完全关闭，另有部分修复项仍记未解决） |
| P3 建议 | **9** | P3 且修复提交=`-`（均为 Go 增强/基线建议） |
| Go 验证项（FULL_EQUIVALENT + FULL_BETTER） | **42 / 183（23.0%）** | 实际行为验证覆盖率（严格通过口径；含 Go-only 12；Go-only 中公网/宿主端到端未验证部分见 13，不外推生产验收） |
| 核心业务端到端验证比例（真实宿主/公网口径） | **0%** | 历史证据绑定旧提交；本轮真实宿主/公网端到端未运行（13 L-01–L-17）。沙箱级端到端（安装配置 + 真实 `xray -test`）已执行，不等同宿主/公网端到端 |
| 矩阵总行数 | 183 | Bash 171 + Go-only 12 |
| 完全关闭条目（修复提交列非空） | **9** | I03/I08/I10/I11/I14/P05/N04/GO08/GO11；结果均达 FULL_EQUIVALENT/FULL_BETTER |
| 部分修复条目（结果仍非 FULL） | **10** | M01/M07/M17/U11/P04/T03/G12/G13/R01/R03；修复提交列记 `-`，复测结果注明部分修复 `17453135c` |
| 复测覆盖条目（结果≠UNVERIFIED，含未修复确认项） | 127 | 结果枚举非 UNVERIFIED；不等于通过 |

> 复算：读取 `04-FEATURE-PARITY-MATRIX.csv` 用 `csv.DictReader` 按 `结果/严重级别/修复提交/Go独有` 计数，结果应与 `05-FEATURE-PARITY-STATS.json` 完全一致（无手写百分比；百分比由脚本四舍五入计算）。`BROKEN` 不在 8 个官方结果枚举内，固定按 0 计；`BETTER/EQUIVALENT/...` 表内均为 Bash 行口径，Go-only 12 项单列。证据索引见 `evidence/INDEX.md` 与 `evidence/CHECKSUMS.sha256`。

## 3. 阻断项（发布前必须处置）

| 阻断项 | 关联条目 | 处置要求 |
|---|---|---|
| 自定义证书续期覆盖风险（缺少 `.user-managed` 自动标记） | T01/T08/T11/C13 (P1) | 写入标记并使 renew/schedule 拒绝覆盖；真实证书回归 |
| 身份/用户语义缺失：UUIDv5、Reality 每用户 shortId/spiderX/`.reality_clients` | U05/U07/U02/U03/U11/U12 (P1) | 实现并有真实断言夹具（禁止标签化 gap） |
| 新装统计不可用（无 `.stats/.api` 与启用入口） | G05/G06 (P1) | 生成默认 loopback stats/api 或提供启用命令/菜单，实测读取 |
| Rill/RillML/菜单：RillML 缺失、菜单仅状态、pin/trust 组合不一致、`Installed()` 语义、两阶段卸载缺失 | M18/W10/W11/W12/W15/R10 (P1) | 同步 #202/#200 canonical 资源，补齐 RillML 与菜单，统一 pin/trust，实现 intent/observe-only/host 验证协议 |
| 备份/恢复安全与完整性：范围缺 Nginx/二进制/systemd/cron/scripts、restore 无 `--yes`、无权限下限 | G12(REGRESSION)/G13/M17 (P1) | 扩大备份范围或提供分层完整方案；restore 确认 + 权限加固 |
| 默认路径固定 `/ray/`、`/xhttp/` | I13 (P1) | 对齐 Bash 随机路径或提供等价随机化选项 |
| 自动更新退化仅 Go | W03(REGRESSION)/C10 (P1) | 调度器覆盖 Xray/Nginx/脚本并保留签名/回滚 |
| 首启菜单/安装向导能力缩减、TLS 无自动证书、硬编码 xHTTP | M03–M07/I07 (P1) | 对齐 Bash 方案分支/传输选择/TLS 证书流程并加 PTY 路由断言 |
| 旧 CLI flags 未映射 / 子命令帮助缺参数表 | C01–C06/C23/R11 (P1/P2) | 添加兼容映射或显著迁移提示；补齐子命令参数表 |
| 真实宿主/服务/公网验证缺口 | 13 L-01–L-17 | 在 VM/容器/公网隔离环境执行 systemd/nginx/fail2ban/netfilter/BBR/Docker/Rill/Bash 迁移/公网 ACME/双机/arm64 并保存可复现证据 |
| 证据与门禁真实性 | 11 §1–§4 | 以当前候选 head 重建全量证据与 checksums；release gate 对 `gap/not-implemented/divergent` 与缺失文件 RED；移除 `check(True)`；固定 Pebble 版本；更新矛盾文档；重跑 P1-02/P1-12/P1-15/P1-04 |
| B+ 未合并更新同步 | L-28/R10 | 维护者确定 #200/#202 合并顺序，Go 候选同步 Rill canonical pin/HOST_CONTRACT/bundle 并重跑 Rill/bridge |

## 4. 允许带条件 GO 的最低条件（建议路径）

1. 全部 P1 要么修复并复测，要么由产品/安全负责人书面接受（记录理由/缓解/到期）；本审计不接受任何数据覆盖/供应链类 P1 的“带条件放行”。
2. 上述真实宿主/公网专项在具备条件的环境完成，结果为 PASS 且证据绑定最终候选 commit/二进制/oracle SHA。
3. 重建当前 head 发布证据：28 项门禁 + L0 + 单元/竞态 + 静态质量，checksums 无缺失，文档一致；Pebble 固定镜像版本，Docker/arm64/systemd 日志完整。
4. 以上全部满足且仅剩 P2/P3 时，可给出 **GO WITH CONDITIONS** 并列明残余条件/监控/回滚方案；否则维持 **NO-GO**。

## 5. 本轮已完成工作与验证摘要

- **基准重建**：A=v3.3.6 (`fc0db5a9`)、B=main (`4b69b607c`)、B+ PR #200(`e9a8fc7a5`)/#202(`9837611f7`)、C=PR #201 head (`f4a9e73d1`)；重新查询 PR 状态（#198/#199 merged；#200/#201/#202 open；#201 draft，8 个相关工作流 于 2026-12-20T06:24:23Z success；main Sync Rill Canonical 连续 failure；最新 Release v3.3.6 无 Go 资产）。见 `01-BASELINE.md`。
- **独立功能考古**：171 项细粒度 Bash 功能（11 类）+ 12 项 Go-only；无合并简化；每项可追溯 Bash 源码位置。见 `02`/`03`/`04`。
- **独立代码/安全/测试审计**：`09`/`11` + `evidence/review-issues.md`；发现并记录 45 个未解决 P1（其中 6 项已部分修复）与全部未验证项。
- **集中修复（本地提交 `17453135c`）**：12 类真实缺陷（ws+xhttp、非法监听、证书成对校验、16-hex shortId、Reality 额外传输分享端口/security、重装 adopt transport、ACME 账号交接路径、备份纳入 acme/schedule、EXDEV 恢复+托管 Nginx 校验、裸 `--` 防绕过、40 列菜单换行、Docker 状态卷）。见 `12`。
- **复测**：`go test ./...` 通过（`evidence/go-test.txt`）、`go vet ./...` 通过、`gofmt` 干净、新增/定向单测 29 PASS（`fix-tests.txt`）；F02 183/0、F03 160/0、F07 94/0（`evidence/fixture-F02.out`、`evidence/fixture-F03.out`、`evidence/fixture-F07.out`）；沙箱场景全项符合预期（`scenario.json/.txt`）；UX 216 例 0 溢出/0 格式残留/0 替换符（`ux-full.json`）；i18n 1582×6 0 缺失/0 真占位符错误（`i18n-audit.json`）；性能基准原始数据（`perf.json`/`perf-summary.txt`，详见 10）。
- **测试真实性改进**：F02/F03/F07 去除标签化/弱断言，增加真实断言；新增 Go 回归单测；仍存在 11 所列门禁/证据问题需发布前处理。

## 6. 独立复审（角色 J）结论

- 独立复审员 J 只读复核了提交 `17453135c`、矩阵/统计、14 份交付文档与全部 evidence：结论 **PASS WITH ISSUES**，确认 **NO-GO 实质结论成立**；复审报告落盘于 `evidence/independent-review.md`。
- 复审提出并已修正的阻断项：B1 P1 未关闭分项口径错误（现统一为 P1 未解决 45，分项 32/5/6/2；修复提交列仅记完全关闭 9 项，另有 10 项部分修复）；B2 悬空证据引用（已生成 `evidence/pty-firstrun.txt` 并验证引用）；B3 13 缺 L-10（已补）；B4 工作流数量 8 vs 9（已统一为 8 个相关运行）；B5 独立复审文件缺失（已落盘）；B6 复测口径 129 混入 UNVERIFIED（已改 127）。
- 非阻断建议已吸收：05 表格格式与 FULL_BETTER 说明、12 定向测试措辞与 gofmt 证据、go-test 改为 `-count=1` 新鲜重跑、夹具输出加 provenance 头、补修复前探针对照、09 补充 DNS-01 exec/--root 信任面、13 补 CI artifact/--only 核对项、03 源文件计数、09 场景字段措辞。
- 复审后裁决不变：**NO-GO**（独立复审确认未关闭 P1 与未验证项足以否决发布）。

## 7. 发布前清单（维护者）

- [ ] 处理/接受全部 45 个未解决 P1（至少数据安全/供应链/迁移类必须先修；其中 6 项部分修复需补齐）。
- [ ] 在真实 VM/容器/公网环境完成 13 中 L-01–L-17 并保存当前 head 证据。
- [ ] 修复 11 中门禁/证据真实性问题，重建 checksums 并确认 0 缺失。
- [ ] 确定 PR #200/#202 合并顺序并同步 Rill canonical 资源到 Go 分支。
- [ ] 合并 PR #201（当前 draft）由受保护流程产出未签名 RC；由持钥人按 `docs/release/signing-handoff.md` 使用生产私钥离线签名与 preflight（本轮未使用生产私钥）。
- [ ] 正式 tag/Release 仅在受保护 CI 与人工门禁通过后由维护者执行（本轮未打 tag/未发 Release/未合并 main）。
