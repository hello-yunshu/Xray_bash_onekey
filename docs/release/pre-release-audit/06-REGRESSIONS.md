# 06 — 回归与功能缺口清单（Regressions）

> 定义：`REGRESSION` = Go 已有实现但覆盖/行为显著劣于 Bash；`MISSING` = Bash 功能未实现；`PARTIAL` = 实现不完整/存在用户可见差异；`UNVERIFIED` = 环境受限未验证。**PARTIAL/MISSING/UNVERIFIED 不计入通过。**
> `修复提交` 列仅记录“完全关闭（结果达到 FULL_EQUIVALENT/FULL_BETTER）”的条目；仍有残余缺口的条目修复提交记为 `-`，并在“复测结果”注明部分修复 `17453135c`。
> 数字由 `04-FEATURE-PARITY-MATRIX.csv` 自动计算（与 `05-FEATURE-PARITY-STATS.json` 一致）。证据位于 `docs/release/pre-release-audit/evidence/`。

## 1. 汇总

- P0 阻断回归：**0**（本轮未发现 P0 级回归/默认配置注入/RCE/明文密钥泄露）。
- **P1 未解决：45 项**（PARTIAL 32 / MISSING 5 / UNVERIFIED 6 / REGRESSION 2）；其中 6 项已有部分修复 `17453135c` 但未完全关闭（M07/M17/U11/T03/G12/G13），其余无修复提交。
- 严格枚举 REGRESSION：**2**（Bash 行：G12 备份范围、W03 自动更新仅 Go；G12 有部分修复但仍为 REGRESSION）。
- 本轮**完全关闭**矩阵条目：**9**（修复提交列非空；I03/I08/I10/I11/I14/P05/N04/GO08/GO11）；**部分修复**条目：**10**（仍保留 PARTIAL/REGRESSION/UNVERIFIED 结果）。修复类别共 12 类见 12。
- 总矩阵：183 行（Bash 171 + Go-only 12）；FULL_EQUIVALENT 29、FULL_BETTER 13（Bash 1 + Go-only 12）、PARTIAL 73、MISSING 10、REGRESSION 2、UNVERIFIED 56。

## 2. 高优先级回归/缺口（P1，未解决）

### 2.1 功能缺失（MISSING）

- **M18 Rill 菜单与未安装回退菜单**（MISSING/P1）：无 Rill 安装/模式/校验/诊断/时间线/卸载/RillML 菜单；影响：与 Bash 主菜单 9 相比核心管理入口在菜单中不可达；复测：未修复：Rill 菜单仅状态；无安装/管理/RillML 入口（MISSING/P1）；证据：evidence/ux-full.json / evidence/review-issues.md。
- **U05 UUIDv5 映射（安装时）**（MISSING/P1）：UUIDv5 映射串及派生 UUID 未实现；F06 夹具自身标注 not-implemented 却记 VERIFIED；影响：Bash 稳定功能缺失，Reality 隐蔽性参数不可用；复测：未修复：UUIDv5 映射串与派生 UUID 未实现（MISSING/P1）；证据：静态源码对照（本轮） / evidence/review-issues.md。
- **G05 Xray 流量统计开关**（MISSING/P1）：Go 无启用 stats/api/policy 的命令；新装配置 .stats/.api 均为空；影响：流量统计在全新 Go 安装上不可用；复测：未修复：无 stats 启用命令，新装配置 .stats/.api 为空（MISSING/P1）；证据：evidence/scenario.json。
- **G06 stats API api.listen 自动修复**（MISSING/P1）：无自动修复/开启入口；影响：统计功能不可发现/不可用；复测：未修复：stats 在全新 Go 安装上返回“未配置 stats/api.listen”，无自修复入口（MISSING/P1）；证据：evidence/scenario.json。
- **W12 RillML 管理子菜单**（MISSING/P1）：Bash 9->6 的 RillML 状态/安装/升级/重装/回滚未实现；影响：RillML 管理功能缺失；复测：未修复：RillML 状态/安装/升级/重装/回滚命令与菜单均缺失（MISSING/P1）；证据：静态源码对照（本轮） / evidence/review-issues.md。

### 2.2 回归（REGRESSION）

- **G12 备份托管文件**（REGRESSION/P1）（部分修复 17453135c，但仍 REGRESSION）：Go 备份含 conf/cert/acme/v1/info/alerts/schedule(+geo)；仍不含 Nginx 树、二进制、systemd 单元、root crontab、scripts；影响：完整系统备份/异地恢复能力低于 Bash，需另行备份 Nginx/unit/脚本；列入 P1 阻断；证据：evidence/scenario.json；evidence/fix-tests.txt。
- **W03 每日自动更新 cron**（REGRESSION/P1）（未修复）：Bash 自动更新脚本/Nginx/Xray；Go 自动任务仅更新 Go 自身，旧 cron 保留；影响：无人值守组件更新退化；证据：静态源码对照（本轮） / evidence/review-issues.md。

### 2.3 部分实现/差异（PARTIAL）

- **M03 安装向导二级菜单**（PARTIAL/P1）：仅 I(节点)/R(中转)/M(迁移)/D(检查)，安装类型仅 Reality/TLS+xHTTP/均衡主节点；影响：Bash 向导的 5 类安装方案在菜单中不可达，只能改用 CLI；复测：未修复：差异仍存在（本轮复审确认）；证据：evidence/pty-firstrun.txt。
- **M04 Reality 部署三级菜单 5 方案**（PARTIAL/P1）：CLI 全支持，菜单只暴露标准 Reality 一项；Reality+Nginx 等方案需 CLI；影响：普通菜单用户无法选择 Reality 前置/额外传输方案；复测：未修复：差异仍存在（本轮复审确认）；证据：evidence/pty-firstrun.txt。
- **M06 传输安装三级菜单**（PARTIAL/P1）：菜单 TLS 路径硬编码 xHTTP 且不自动签发证书；ONLY 模式无菜单入口；影响：菜单用户无法装 ws/grpc 组合或仅传输模式，TLS 还会因缺证书失败；复测：未修复：差异仍存在（本轮复审确认）；证据：静态源码对照（本轮）。
- **M07 传输协议四级菜单 5 组合**（PARTIAL/P1）：CLI 全 5 种（本轮补齐 ws+xhttp）；菜单仅 xHTTP；影响：菜单可选协议少于 Bash；复测：部分修复（17453135c）：菜单仍仅 3 类节点入口（PARTIAL）；CLI --transport ws+xhttp 已实现并经 F02 验证；证据：evidence/fixture-F02.out。
- **M10 连接配置变更三级菜单**（PARTIAL/P1）：有端口/传输/Guard/证书；无 UUIDv5 映射入口；影响：UUIDv5 用户无法在菜单操作；复测：未修复：差异仍存在（本轮复审确认）；证据：静态源码对照（本轮）。
- **M14 更新向导菜单**（PARTIAL/P1）：无“更新脚本”入口；自动更新仅 Go 自更新（见 W03）；影响：Xray/Nginx 自动更新退化；复测：未修复：差异仍存在（本轮复审确认）；证据：静态源码对照（本轮）。
- **M15 Xray 流量统计子菜单**（PARTIAL/P1）：只有查看/采样，无统计开关/重置/实时监控菜单；配置未含 stats 时不可用；影响：全新 Go 安装无法启用统计（见 G05）；复测：未修复：差异仍存在（本轮复审确认）；证据：evidence/scenario.txt。
- **M17 备份恢复与卸载菜单**（PARTIAL/P1）：菜单备份/恢复/卸载入口存在；本轮修复 -- --yes 绕过确认；backup restore 仍无 --yes；影响：见 G12/G13；复测：部分修复（17453135c）：flagValue/hasFlag 遇裸 -- 停止扫描（单测通过）；CLI 探针 logs clean -- --yes rc=2 仍要求 --yes；备份恢复仍缺 --yes 确认；证据：evidence/fix-tests.txt；evidence/scenario.json。
- **C02 -1/--install-tls**（PARTIAL/P1）：能力有独立新 CLI，旧 -1 参数未映射（rc=2 通用帮助）；影响：旧脚本/肌肉记忆不兼容；复测：未修复：差异仍存在（本轮复审确认）；证据：evidence/legacy-flags.txt。
- **C03 -2/--install-reality**（PARTIAL/P1）：旧 -2 未映射；影响：旧入口不兼容；复测：未修复：差异仍存在（本轮复审确认）；证据：evidence/legacy-flags.txt。
- **C04 -3/--install-none**（PARTIAL/P1）：旧 -3 未映射；影响：旧入口不兼容；复测：未修复：差异仍存在（本轮复审确认）；证据：evidence/legacy-flags.txt。
- **C05 --install-relay**（PARTIAL/P1）：旧 --install-relay 未映射；影响：旧入口不兼容；复测：未修复：差异仍存在（本轮复审确认）；证据：evidence/legacy-flags.txt。
- **C10 -au/--auto-update**（PARTIAL/P1）：自动更新任务仅更新 Go 二进制；旧 Xray/Nginx/脚本 cron 保留；影响：无人值守组件更新退化；复测：未修复：差异仍存在（本轮复审确认）；证据：静态源码对照（本轮）。
- **C13 -cu/--cert-update**（PARTIAL/P1）：续期能力存在；已有自定义证书未自动写 .user-managed，可能被覆盖；影响：用户自定义证书有覆盖风险；复测：未修复：已有自定义证书未自动写 .user-managed，续期可能覆盖（PARTIAL/P1）；证据：evidence/review-issues.md。
- **C14 -cau/--cert-auto-update**（PARTIAL/P1）：无 Bash 的“至少一个调度且 30 天内”强断言；影响：可能签了证书却没有有效续期任务；复测：未修复：差异仍存在（本轮复审确认）；证据：静态源码对照（本轮）。
- **C19 配置变更快捷参数**（PARTIAL/P1）：端口/target/TLS/UUID 可改；无 UUIDv5 映射串；旧参数未映射；影响：UUIDv5 缺失；复测：未修复：差异仍存在（本轮复审确认）；证据：静态源码对照（本轮）。
- **I07 transport_nginx_tls 方案**（PARTIAL/P1）：生成/验证逻辑存在；菜单 TLS 不自动签证书且恒用 xHTTP；影响：新主机菜单 TLS 流程会失败；复测：未修复：差异仍存在（本轮复审确认）；证据：evidence/review-issues.md。
- **I13 端口与路径默认规则**（PARTIAL/P1）：端口池/范围校验存在；默认路径为固定 /ray/ 与 /xhttp/，Bash 为随机路径；影响：固定路径降低隐蔽性，形成指纹差异；复测：未修复：差异仍存在（本轮复审确认）；证据：evidence/fixture-notes.md。
- **U02 添加用户**（PARTIAL/P1）：可添加并查重；Reality 用户不自动生成/绑定独立 shortId（Bash 每用户独立）；影响：多用户共用同一 sID，隔离性下降；复测：未修复：差异仍存在（本轮复审确认）；证据：evidence/fixture-notes.md。
- **U03 删除用户**（PARTIAL/P1）：可删除 client；不删除关联 Reality shortId（无法归属）；影响：残留 sID，吊销不完整；复测：未修复：差异仍存在（本轮复审确认）；证据：evidence/fixture-notes.md。
- **U07 UUID 重置**（PARTIAL/P1）：可生成新 UUID；不支持 UUIDv5 映射串重置；多用户限制语义不同；影响：UUIDv5 重置缺失；复测：未修复：差异仍存在（本轮复审确认）；证据：evidence/go-test.txt。
- **U11 Reality shortId（含每用户独立）**（PARTIAL/P1）：自动 shortId 由 8 hex 修复为 16 hex；仍无每用户 shortId 生成/.reality_clients 映射与删除联动；影响：隔离/吊销仍不完整；复测：部分修复（17453135c）：F07 94 pass：自动 shortId 16 hex 对齐 Bash；每用户自动 mint/删除联动仍缺失（PARTIAL/P1）；证据：evidence/fixture-F07.out；evidence/fix-tests.txt。
- **U12 Reality spiderX（含每用户独立）**（PARTIAL/P1）：仅分享链接 spiderX；无每用户随机 spx 及 .reality_clients 持久化；影响：Reality 用户伪装路径未按用户生成；复测：未修复：差异仍存在（本轮复审确认）；证据：evidence/fixture-notes.md。
- **T01 已有自定义证书保留/删除**（PARTIAL/P1）：可读取已有 cert/key；未自动写 .user-managed，后续续期可能覆盖用户证书；影响：自定义证书有被覆盖风险；复测：未修复：可读取自定义证书但未自动标记 .user-managed（PARTIAL/P1）；证据：evidence/review-issues.md。
- **T03 legacy acme.sh 回退**（PARTIAL/P1）：本轮修复 ACME 账号交接路径 (原 acme/acme/account.*)；仍无 Bash 式 acme.sh 自动下载回退；影响：导入后续期连续性修复；复测：部分修复（17453135c）：bridge 单测通过：ACME 账号交接路径改为 acme/account.{key,json}；无 acme.sh 自动下载回退（PARTIAL/P1）；证据：evidence/fix-tests.txt。
- **T08 手动续期证书**（PARTIAL/P1）：续期存在；用户证书保护依赖未被自动创建的 .user-managed 标记；影响：存在覆盖用户证书风险；复测：未修复：续期保护依赖未被生产流程创建的 .user-managed 标记（PARTIAL/P1）；证据：evidence/review-issues.md。
- **T11 证书所有权标记**（PARTIAL/P1）：仅定义与读取标记，生产流程不创建标记；影响：见 T01/T08；复测：未修复：仅读取所有权标记，生产流程不创建 .user-managed（PARTIAL/P1）；证据：evidence/review-issues.md。
- **G13 恢复托管文件**（PARTIAL/P1）：清单/路径白名单/事务回滚存在；本轮修复跨文件系统恢复与托管 Nginx 校验命令；仍无 --yes 确认、仅叠加恢复、无权限下限加固；影响：安全确认与完整覆盖不足；复测：部分修复（17453135c）：单测 TestMoveRestoreFile... 通过（EXDEV 回退+原子重命名）；场景篡改 verify rc=1、restore --dry-run rc=0；仍无 --yes/权限下限加固；证据：evidence/scenario.json；evidence/fix-tests.txt。
- **W10 Rill 安装/修复**（PARTIAL/P1）：本地 bundle/release 安装存在；不自动读取本地 canonical pin/kit；pin 组合信任不一致；无菜单入口；影响：安装便利性与信任校验不完整；复测：未修复：差异仍存在（本轮复审确认）；证据：evidence/review-issues.md。
- **W11 Rill 两阶段卸载**（PARTIAL/P1）：未实现 Bash 两阶段 intent/observe-only 冻结/宿主验证协议；影响：卸载中断后的诊断/恢复语义差异；复测：未修复：差异仍存在（本轮复审确认）；证据：evidence/review-issues.md。
- **W15 Rill 信任 pin/原生 helper 合约**（PARTIAL/P1）：release+pin 组合忽略 helper pin/--bundle-sha256；bundle+pin 可被 env 覆盖；canonical pin 落后 main #202/#200；影响：信任根组合与资源同步不一致；复测：未修复：差异仍存在（本轮复审确认）；证据：evidence/review-issues.md。
- **R10 仓库契约产物**（PARTIAL/P1）：Go 候选 pin cb84023a/HOST_CONTRACT 仍为旧版；main Sync Rill Canonical 失败待 #202；#200 RillML 1.10 未吸收；影响：合并顺序/分发一致性风险；复测：未修复：差异仍存在（本轮复审确认）；证据：evidence/baseline.json。

### 2.4 环境受限未验证但为 P1（UNVERIFIED）

- **I01 reality_nginx 方案**（UNVERIFIED/P1）：CLI 有完整生成逻辑；本地无 nginx 未跑真实部署；影响：真实前置部署未验证；证据：evidence/go-test.txt；解除条件见 13。
- **I04 reality_transport_nginx 方案**（UNVERIFIED/P1）：生成逻辑存在；无 nginx 环境未跑真实；影响：真实部署未验证；证据：静态源码对照（本轮）；解除条件见 13。
- **I05 reality_balance_primary 方案**（UNVERIFIED/P1）：CLI/生成/单测存在；无 nginx 未跑真实；影响：真实主节点未验证；证据：evidence/go-test.txt；解除条件见 13。
- **I06 reality_balance_secondary 方案**（UNVERIFIED/P1）：CLI 支持 secondary；未做真实部署；影响：次级部署未验证；证据：evidence/go-test.txt；解除条件见 13。
- **N01 安装自定义预编译 Nginx**（UNVERIFIED/P1）：有预编译 Nginx 下载/SHA/版本校验/缓存与安装逻辑；本地无 nginx/未跑真实下载；影响：真实安装未验证；证据：evidence/go-test.txt；解除条件见 13。
- **N05 Reality Nginx stream 模板**（UNVERIFIED/P1）：生成 stream map/上游逻辑存在且 F01 曾真实通信；本轮无 nginx 未复跑；影响：本地未复跑真实流量；证据：evidence/fixture-notes.md；解除条件见 13。

## 3. 重点回归主题说明

1. **用户/身份语义**：UUIDv5 缺失（U05/U07）、Reality 每用户 shortId/spiderX 与 `.reality_clients` 不维护（U02/U03/U11/U12，`internal/xraycfg/users.go:388-390`）。迁移后旧 UUID 仍可用，但新增/删除用户与 Bash 语义不等价；U11 已有部分修复（16-hex 自动 shortId）但每用户映射仍缺失。
2. **统计与运维可见性**：新装配置无 `.stats/.api` 且无启用命令/菜单（G05/G06，P1）；`idleleo stats` 在全新安装 rc=3“未配置 stats/api.listen”。
3. **Rill/RillML**：菜单仅状态（M18，`internal/cli/menu.go:393`），无 RillML 状态/安装/升级/重装/回滚（W12）；pin/trust 组合不一致（W15，`internal/cli/rill.go:356-472`）；`Installed()` 仅判断存在（`internal/rill/rill.go:80-81`）；uninstall 直接执行无两阶段 intent/observe-only/host 验证（W11）；Go 候选 pin/HOST_CONTRACT/bundle 落后 #202/#200（R10）。
4. **证书保护**：自定义证书不自动写 `.user-managed`（`internal/cli/cert.go:183,411`、`internal/cli/menu_maintenance_tasks.go:327`），续期/调度可能覆盖用户证书（T01/T08/T11/C13，P1 数据风险）。本轮修复 ACME 账号交接路径（T03 部分）与证书成对校验，但不解决覆盖风险。
5. **安装向导/TLS**：首启仅 I/R/M/D；节点类型仅 3 项，缺 Reality 5 方案、传输 ONLY/secondary、5 组合菜单；TLS 菜单硬编码 xHTTP 且不自动签发证书（M03–M07/I07，P1）；证据 `evidence/pty-firstrun.txt`。CLI 已支持 ws+xhttp（I03/I08/I10/I11 本轮关闭，但 M07 菜单仍缺）。
6. **备份/恢复**：本轮部分修复 acme/schedule 纳入、EXDEV 回退、托管 Nginx 校验路径与 `--` 绕过；但仍缺 Nginx 树/二进制/systemd/root crontab/scripts（G12 REGRESSION/P1 未完全解决），restore 无 `--yes`、仅叠加、无权限下限加固（G13/M17，P1）；详见 08。
7. **默认路径/自动更新**：默认路径固定 `/ray/`、`/xhttp/`（`internal/xraycfg/xraycfg.go:213,343,553,762`）与 Bash 随机路径差异（I13，P1）；自动更新调度仅更新 Go 二进制（W03/C10，REGRESSION/P1）。
8. **CLI 兼容/帮助**：旧 flags `-1/-2/-3/-uu/--backup/--restore` 未映射返回 rc=2（C02–C05/C23，P1）；多数子命令 `--help` 只输出总览无参数表（C01/R11，P1/P2）；证据 `evidence/legacy-flags.txt`、`evidence/help-probe.txt`。
9. **数据/迁移**：GeoData 旧迁移/版本元数据/安装预校验缺失（G02/G04，P2）；bridge audit 项目外 fragments 误判待验证（O-13）；真实 Bash 存量迁移未端到端（13 L-08）。
10. **系统集成未验证（不当作通过）**：真实 systemd/nginx/fail2ban/netfilter/BBR、Docker 镜像、公共 ACME、Rill 真运行时、arm64 实机（13 L-01–L-17）。

## 4. 本轮完全关闭的矩阵条目（修复提交 17453135c）

| 编号 | 功能 | 修复前问题/差异 | 修复提交 | 复测结果 |
|---|---|---|---|---|
| I03 | reality_transport 方案 | 本轮修复 ws+xhttp；生成 raw+ws(+xhttp) 通过 xray -test | 17453135c | 通过：F02/F03/F07 + xray -test；Reality+ws+xhttp 生成 raw+ws+xhttp |
| I08 | transport_only 方案 | 默认 127.0.0.1；非法监听本轮修复为拒绝；真实 Xray 测试通过 | 17453135c | 通过：非法 listen 被拒绝且零写入；127.0.0.1 默认；F03 160 pass |
| I10 | 传输组合 5 种 | 所有组合可生成（本轮补 ws+xhttp）；xray -test 通过 | 17453135c | 通过：F02 183 pass（含 ws+xhttp 真实 inbounds/Nginx/xray -test 断言） |
| I11 | Reality 额外传输 reality_add_more | Reality 额外传输分享链接按 inbound 使用自身端口与 security=none（本轮修复）；raw 主入站用公共端口 | 17453135c | 通过：share --inbound 0/1/2 = reality:8443 / ws:10000 none / xhttp:11000 none |
| I14 | 重装/保留配置/回滚 | 默认采用现有配置；本轮修复采用时 metadata.transport 退化为 raw；事务/回滚有单测 | 17453135c | 通过：重装 adopt 后 metadata.transport 保持 ws+xhttp；config 保留且 xray -test 通过 |
| P05 | 监听地址修改 | 非法地址（not-an-ip/域名/带 zone）拒绝且不写文件；F03 已更新 | 17453135c | 通过：not-an-ip/域名/带 zone 地址 rc=2 且不落盘；F03 160 pass |
| N04 | TLS Nginx 模板 | 模板已单测；本轮补证书对校验；真实证书+Nginx 部署未运行 | 17453135c | TLS 模板生成单测通过；生成阶段强制 --cert/--cert-key 成对（rc=2 零写入） |
| GO08 | Go bridge prepare/audit/activate/deactivate 与回滚 | Bash 无显式迁移事务；本轮修复 ACME 交接路径 | 17453135c | bridge 单测通过（ACME 交接路径修正）；真实 Bash→Go 迁移未端到端（UNVERIFIED 范围见 08） |
| GO11 | 备份清单 SHA256/篡改检测与恢复事务 | Bash manifest 但无 Go 式事务/回滚记录 | 17453135c | 单测通过：acme/schedule 纳入备份、EXDEV 恢复回退；场景 verify 篡改拒绝/恢复 dry-run 通过 |

### 4.1 部分修复条目（仍有残余缺口，修复提交列记 `-`）

| 编号 | 功能 | 结果/级别 | 复测结果 | 证据 |
|---|---|---|---|---|
| M01 | 主菜单（1-9/0） | PARTIAL/P2 | 部分修复（17453135c）：通过：UX 216 例（6 语言×6 尺寸×6 屏）0 溢出；en/fr/ru 40 列修复 | evidence/ux-full.json |
| M07 | 传输协议四级菜单 5 组合 | PARTIAL/P1 | 部分修复（17453135c）：菜单仍仅 3 类节点入口（PARTIAL）；CLI --transport ws+xhttp 已实现并经 F02 验证 | evidence/fixture-F02.out |
| M17 | 备份恢复与卸载菜单 | PARTIAL/P1 | 部分修复（17453135c）：flagValue/hasFlag 遇裸 -- 停止扫描（单测通过）；CLI 探针 logs clean -- --yes rc=2 仍要求 --yes；备份恢复仍缺 --yes 确认 | evidence/fix-tests.txt；evidence/scenario.json |
| U11 | Reality shortId（含每用户独立） | PARTIAL/P1 | 部分修复（17453135c）：F07 94 pass：自动 shortId 16 hex 对齐 Bash；每用户自动 mint/删除联动仍缺失（PARTIAL/P1） | evidence/fixture-F07.out；evidence/fix-tests.txt |
| P04 | 向现有配置添加传输 inbound | PARTIAL/P2 | 部分修复（17453135c）：传输切换支持 ws+xhttp；仍无逐 inbound 追加模式（PARTIAL） | evidence/fixture-F02.out |
| T03 | legacy acme.sh 回退 | PARTIAL/P1 | 部分修复（17453135c）：bridge 单测通过：ACME 账号交接路径改为 acme/account.{key,json}；无 acme.sh 自动下载回退（PARTIAL/P1） | evidence/fix-tests.txt |
| G12 | 备份托管文件 | REGRESSION/P1 | 部分修复（17453135c）：单测通过：备份包含 acme/schedule；场景 create files=2（空目录）并 verify rc=0；范围仍缺 Nginx/systemd/cron/scripts（REGRESSION/P1） | evidence/scenario.json；evidence/fix-tests.txt |
| G13 | 恢复托管文件 | PARTIAL/P1 | 部分修复（17453135c）：单测 TestMoveRestoreFile... 通过（EXDEV 回退+原子重命名）；场景篡改 verify rc=1、restore --dry-run rc=0；仍无 --yes/权限下限加固 | evidence/scenario.json；evidence/fix-tests.txt |
| R01 | Docker 镜像构建 | UNVERIFIED/P2 | 部分修复（17453135c）：仅静态检查：Dockerfile/Compose 已补 Go 状态卷；本机无 Docker 未构建（UNVERIFIED/P2） | evidence/final-hashes.txt |
| R03 | Docker Compose | UNVERIFIED/P2 | 部分修复（17453135c）：仅静态检查：Compose 已补状态卷；无 Docker 未运行（UNVERIFIED/P2） | evidence/final-hashes.txt |

## 5. P2/P3 与未验证项

- P2 共 99 项（其中 P2 未解决 97 项；R01/R03 Docker 卷静态部分修复但仍 UNVERIFIED，M01/P04 部分修复但结果仍 PARTIAL；其余见 04 矩阵）。
- P3 共 9 项（均为 Go 独有增强/基线建议，严重级别 P3，未升级为阻断；见 04/05）。
- 复现入口：`evidence/scenario.txt`（read-only 命令、安装、分享、用户、拒绝路径、备份、重装、`-- --yes`）、`evidence/fixture-F02.out`、`evidence/fixture-F03.out`、`evidence/fixture-F07.out`、`evidence/fix-tests.txt`、`evidence/ux-full.json`、`evidence/pty-firstrun.txt`、`evidence/perf.json`、`evidence/go-test.txt`。

## 6. 结论

- 本轮**没有 P0**；但 **45 个 P1 未解决**（32 PARTIAL、5 MISSING、6 UNVERIFIED、2 REGRESSION）与大量宿主/公网未验证项仍存在。
- 按任务书标准：P1 未全部修复/正式接受、关键环境验证缺失时**不得宣布可发布**；最终裁决见 `14-RELEASE-READINESS.md`（NO-GO）。
