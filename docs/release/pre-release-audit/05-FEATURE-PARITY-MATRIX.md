# 05 — 功能对照矩阵与自动统计

> 全部数字由脚本从 `04-FEATURE-PARITY-MATRIX.csv` 自动解析计算（生成脚本逻辑见本节末），**不存在手写统计**。
> 统计文件：`05-FEATURE-PARITY-STATS.json`；逐项数据：`04-FEATURE-PARITY-MATRIX.csv` / `.json`。

## 1. 总览

| 指标 | 数值 | 计算口径 |
|---|---:|---|
| 矩阵总行数 | 183 | Bash 基准 171 + Go 独有 12 |
| Bash 基准功能项（Go 对照行） | 171 | `Go独有=否` |
| Go 独有新增功能 | 12 | `Go独有=是`（GO01–GO12） |
| Go 验证项（FULL_EQUIVALENT + FULL_BETTER） | 42 | 结果列统计 |
| Bash 功能达到等价/更优 | 30 | `Go独有=否` 且结果 ∈ (FULL_EQUIVALENT / FULL_BETTER) |
| FULL_EQUIVALENT | 29 | 结果枚举 |
| FULL_BETTER | 13 | 结果枚举（含 12 Go-only 中通过增强项） |
| PARTIAL | 73 | 结果枚举 |
| MISSING | 10 | 结果枚举 |
| REGRESSION | 2 | 结果枚举（严格定义：Go 已有实现但覆盖/行为显著劣于 Bash） |
| UNVERIFIED | 56 | 结果枚举（环境/权限受限，见 13） |
| NOT_APPLICABLE | 0 | 结果枚举 |
| INTENTIONAL_DIFFERENCE | 0 | 结果枚举 |
| 完全关闭条目（修复提交列非空） | 9 | 修复提交列非空（结果均为 FULL_EQUIVALENT/FULL_BETTER） |
| 部分修复条目（仍 PARTIAL/REGRESSION/UNVERIFIED） | 10 | 修复提交列为 `-`，复测结果注明部分修复 17453135c |
| 复测覆盖条目（结果≠UNVERIFIED，含未修复确认项） | 127 | 结果枚举非 UNVERIFIED |
| 未验证条目（结果=UNVERIFIED） | 56 | 结果枚举 |
| P0 / P1 / P2 / P3 | 0 / 45 / 99 / 9 | 严重级别列 |
| **未解决 P1（修复提交=-）** | **45** | P1 且修复提交为空（全部 P1 未完全关闭；其中 6 项已部分修复 `17453135c` 并在复测结果注明）；其中 MISSING 5、REGRESSION 2、PARTIAL 32、UNVERIFIED 6 |

### 结果枚举与计数规则

- `FULL_EQUIVALENT`：Bash 行为在 Go 中完整等价并通过本轮实跑/夹具/单测验证。
- `FULL_BETTER`：Go 在覆盖 Bash 能力基础上明确增强且通过本地单测/沙箱验证；公网/宿主端到端未验证部分在 13 列明，不外推到生产验收。
- `PARTIAL`：能力存在但不完整或存在用户可见差异；不计入通过。
- `MISSING`：Bash 功能未实现/入口缺失；不计入通过。
- `REGRESSION`：Go 已有实现但覆盖范围/行为显著退步（本轮 G12 备份范围、W03 自动更新仅 Go）。
- `UNVERIFIED`：受宿主/网络/特权环境限制，未能在本环境验证；一律不计入通过（见 13）。
- `NOT_APPLICABLE` / `INTENTIONAL_DIFFERENCE`：本轮无此类行（若出现必须写明理由，不计入通过）。
- 严重级别：P0=发布阻断（本轮 0 项）；P1=必须修复或正式接受后方可发布；P2=重要差异/未验证；P3=改进/低风险；`-`=无差异或 Go 增强低风险。

### 按分类统计

| 分类 | 行数 | FULL_EQUIVALENT | FULL_BETTER | PARTIAL | MISSING | REGRESSION | UNVERIFIED | P1 未关闭 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 菜单与导航 | 20 | 4 | 0 | 15 | 1 | 0 | 0 | 9 |
| CLI 参数与入口 | 24 | 1 | 0 | 14 | 0 | 0 | 9 | 8 |
| 安装模式 | 14 | 6 | 0 | 3 | 0 | 0 | 5 | 6 |
| 用户管理 | 13 | 4 | 0 | 6 | 1 | 0 | 2 | 6 |
| 连接参数 | 11 | 6 | 0 | 4 | 0 | 0 | 1 | 0 |
| Nginx/SNI | 13 | 2 | 0 | 5 | 1 | 0 | 5 | 2 |
| 证书/ACME | 14 | 0 | 1 | 7 | 0 | 0 | 6 | 4 |
| 网络与安全 | 17 | 0 | 0 | 5 | 2 | 0 | 10 | 0 |
| 数据与备份 | 16 | 0 | 0 | 6 | 4 | 1 | 5 | 4 |
| 更新与 Rill | 17 | 1 | 0 | 4 | 1 | 1 | 10 | 5 |
| 平台与交付 | 12 | 5 | 0 | 4 | 0 | 0 | 3 | 1 |
| Go 新增能力 | 12 | 0 | 12 | 0 | 0 | 0 | 0 | 0 |

## 2. Go 独有新增功能（12 项，单列计数）

| 编号 | 功能 | Go 入口 | 结果 | 严重级别 | 说明 |
|---|---|---|---|---|---|
| GO01 | DNS-01 exec 钩子（--dns-hook/--dns-provider exec） | xray cert issue --challenge dns-01 --dns-provider exec | FULL_BETTER | P3 | Bash 无；本地单测覆盖，公共 CA 未验证 |
| GO02 | DNS-01 RFC2136 动态更新（TSIG/zone/resolver） | xray cert issue --challenge dns-01 --dns-provider rfc2136 ... | FULL_BETTER | P3 | Bash 无；本地单测覆盖，SOA 发现查询未签名（P3） |
| GO03 | ACME EAB（ZeroSSL/私有 CA） | xray cert issue --eab-kid/--eab-hmac | FULL_BETTER | P3 | Bash 无；单测覆盖 |
| GO04 | 事务日志/更新锁/崩溃恢复 | idleleo repair / recover / change journal | FULL_BETTER | P3 | Bash 无同等事务语义 |
| GO05 | Go 自更新签名通道（Ed25519 清单） | idleleo update status\|check\|apply\|configure | FULL_BETTER | P2 | 需显式配置 manifest URL |
| GO06 | 原生 TCP BBR+fq 计划/确认/回滚 | idleleo tcp status\|plan\|apply --confirm\|rollback | FULL_BETTER | P2 | 替代第三方 tcp.sh；真实内核未验证 |
| GO07 | 声明式调度器（systemd timer） | idleleo schedule install\|status\|run\|remove | FULL_BETTER | P2 | 替代 cron 脚本；auto-update 仅 Go（见 W03） |
| GO08 | Go bridge prepare/audit/activate/deactivate 与回滚 | idleleo bridge prepare\|audit\|activate\|deactivate\|status | FULL_BETTER | P2 | Bash 无显式迁移事务；本轮修复 ACME 交接路径 |
| GO09 | 机器可读 JSON 输出与统一退出码 | 各命令 --json | FULL_BETTER | P3 | Bash 仅个别 --json |
| GO10 | doctor / ops summary / status 诊断聚合 | idleleo doctor\|ops summary\|status | FULL_BETTER | P3 | Bash 无统一诊断聚合；真实 host 未全验证 |
| GO11 | 备份清单 SHA256/篡改检测与恢复事务 | idleleo backup create\|verify\|restore\|recover | FULL_BETTER | P2 | Bash manifest 但无 Go 式事务/回滚记录 |
| GO12 | 容器根目录/沙箱安全模式（--root marker/--container） | idleleo --root ... --container | FULL_BETTER | P3 | Bash 有 DESTDIR/_TEST_MODE 但无统一契约 |

## 3. 未解决 P1 清单（自动列出）

> P1 未解决（修复提交=-）不得计入“可发布”；其中部分条目已有部分修复（见复测结果）。最终裁决见 `14-RELEASE-READINESS.md`。

共 **45** 项：

| 编号 | 功能 | 结果 | 严重级别 | 差异/影响 | 证据 |
|---|---|---|---|---|---|
| M03 | 安装向导二级菜单 | PARTIAL | P1 | 仅 I(节点)/R(中转)/M(迁移)/D(检查)，安装类型仅 Reality/TLS+xHTTP/均衡主节点；Bash 向导的 5 类安装方案在菜单中不可达，只能改用 CLI | evidence/pty-firstrun.txt |
| M04 | Reality 部署三级菜单 5 方案 | PARTIAL | P1 | CLI 全支持，菜单只暴露标准 Reality 一项；Reality+Nginx 等方案需 CLI；普通菜单用户无法选择 Reality 前置/额外传输方案 | evidence/pty-firstrun.txt |
| M06 | 传输安装三级菜单 | PARTIAL | P1 | 菜单 TLS 路径硬编码 xHTTP 且不自动签发证书；ONLY 模式无菜单入口；菜单用户无法装 ws/grpc 组合或仅传输模式，TLS 还会因缺证书失败 | 静态源码对照（本轮） |
| M07 | 传输协议四级菜单 5 组合 | PARTIAL | P1 | CLI 全 5 种（本轮补齐 ws+xhttp）；菜单仅 xHTTP；菜单可选协议少于 Bash | evidence/fixture-F02.out |
| M10 | 连接配置变更三级菜单 | PARTIAL | P1 | 有端口/传输/Guard/证书；无 UUIDv5 映射入口；UUIDv5 用户无法在菜单操作 | 静态源码对照（本轮） |
| M14 | 更新向导菜单 | PARTIAL | P1 | 无“更新脚本”入口；自动更新仅 Go 自更新（见 W03）；Xray/Nginx 自动更新退化 | 静态源码对照（本轮） |
| M15 | Xray 流量统计子菜单 | PARTIAL | P1 | 只有查看/采样，无统计开关/重置/实时监控菜单；配置未含 stats 时不可用；全新 Go 安装无法启用统计（见 G05） | evidence/scenario.txt |
| M17 | 备份恢复与卸载菜单 | PARTIAL | P1 | 菜单备份/恢复/卸载入口存在；本轮修复 -- --yes 绕过确认；backup restore 仍无 --yes；见 G12/G13 | evidence/fix-tests.txt；evidence/scenario.json |
| M18 | Rill 菜单与未安装回退菜单 | MISSING | P1 | 无 Rill 安装/模式/校验/诊断/时间线/卸载/RillML 菜单；与 Bash 主菜单 9 相比核心管理入口在菜单中不可达 | evidence/ux-full.json / evidence/review-issues.md |
| C02 | -1/--install-tls | PARTIAL | P1 | 能力有独立新 CLI，旧 -1 参数未映射（rc=2 通用帮助）；旧脚本/肌肉记忆不兼容 | evidence/legacy-flags.txt |
| C03 | -2/--install-reality | PARTIAL | P1 | 旧 -2 未映射；旧入口不兼容 | evidence/legacy-flags.txt |
| C04 | -3/--install-none | PARTIAL | P1 | 旧 -3 未映射；旧入口不兼容 | evidence/legacy-flags.txt |
| C05 | --install-relay | PARTIAL | P1 | 旧 --install-relay 未映射；旧入口不兼容 | evidence/legacy-flags.txt |
| C10 | -au/--auto-update | PARTIAL | P1 | 自动更新任务仅更新 Go 二进制；旧 Xray/Nginx/脚本 cron 保留；无人值守组件更新退化 | 静态源码对照（本轮） |
| C13 | -cu/--cert-update | PARTIAL | P1 | 续期能力存在；已有自定义证书未自动写 .user-managed，可能被覆盖；用户自定义证书有覆盖风险 | evidence/review-issues.md |
| C14 | -cau/--cert-auto-update | PARTIAL | P1 | 无 Bash 的“至少一个调度且 30 天内”强断言；可能签了证书却没有有效续期任务 | 静态源码对照（本轮） |
| C19 | 配置变更快捷参数 | PARTIAL | P1 | 端口/target/TLS/UUID 可改；无 UUIDv5 映射串；旧参数未映射；UUIDv5 缺失 | 静态源码对照（本轮） |
| I01 | reality_nginx 方案 | UNVERIFIED | P1 | CLI 有完整生成逻辑；本地无 nginx 未跑真实部署；真实前置部署未验证 | evidence/go-test.txt |
| I04 | reality_transport_nginx 方案 | UNVERIFIED | P1 | 生成逻辑存在；无 nginx 环境未跑真实；真实部署未验证 | 静态源码对照（本轮） |
| I05 | reality_balance_primary 方案 | UNVERIFIED | P1 | CLI/生成/单测存在；无 nginx 未跑真实；真实主节点未验证 | evidence/go-test.txt |
| I06 | reality_balance_secondary 方案 | UNVERIFIED | P1 | CLI 支持 secondary；未做真实部署；次级部署未验证 | evidence/go-test.txt |
| I07 | transport_nginx_tls 方案 | PARTIAL | P1 | 生成/验证逻辑存在；菜单 TLS 不自动签证书且恒用 xHTTP；新主机菜单 TLS 流程会失败 | evidence/review-issues.md |
| I13 | 端口与路径默认规则 | PARTIAL | P1 | 端口池/范围校验存在；默认路径为固定 /ray/ 与 /xhttp/，Bash 为随机路径；固定路径降低隐蔽性，形成指纹差异 | evidence/fixture-notes.md |
| U02 | 添加用户 | PARTIAL | P1 | 可添加并查重；Reality 用户不自动生成/绑定独立 shortId（Bash 每用户独立）；多用户共用同一 sID，隔离性下降 | evidence/fixture-notes.md |
| U03 | 删除用户 | PARTIAL | P1 | 可删除 client；不删除关联 Reality shortId（无法归属）；残留 sID，吊销不完整 | evidence/fixture-notes.md |
| U05 | UUIDv5 映射（安装时） | MISSING | P1 | UUIDv5 映射串及派生 UUID 未实现；F06 夹具自身标注 not-implemented 却记 VERIFIED；Bash 稳定功能缺失，Reality 隐蔽性参数不可用 | 静态源码对照（本轮） / evidence/review-issues.md |
| U07 | UUID 重置 | PARTIAL | P1 | 可生成新 UUID；不支持 UUIDv5 映射串重置；多用户限制语义不同；UUIDv5 重置缺失 | evidence/go-test.txt |
| U11 | Reality shortId（含每用户独立） | PARTIAL | P1 | 自动 shortId 由 8 hex 修复为 16 hex；仍无每用户 shortId 生成/.reality_clients 映射与删除联动；隔离/吊销仍不完整 | evidence/fixture-F07.out；evidence/fix-tests.txt |
| U12 | Reality spiderX（含每用户独立） | PARTIAL | P1 | 仅分享链接 spiderX；无每用户随机 spx 及 .reality_clients 持久化；Reality 用户伪装路径未按用户生成 | evidence/fixture-notes.md |
| N01 | 安装自定义预编译 Nginx | UNVERIFIED | P1 | 有预编译 Nginx 下载/SHA/版本校验/缓存与安装逻辑；本地无 nginx/未跑真实下载；真实安装未验证 | evidence/go-test.txt |
| N05 | Reality Nginx stream 模板 | UNVERIFIED | P1 | 生成 stream map/上游逻辑存在且 F01 曾真实通信；本轮无 nginx 未复跑；本地未复跑真实流量 | evidence/fixture-notes.md |
| T01 | 已有自定义证书保留/删除 | PARTIAL | P1 | 可读取已有 cert/key；未自动写 .user-managed，后续续期可能覆盖用户证书；自定义证书有被覆盖风险 | evidence/review-issues.md |
| T03 | legacy acme.sh 回退 | PARTIAL | P1 | 本轮修复 ACME 账号交接路径 (原 acme/acme/account.*)；仍无 Bash 式 acme.sh 自动下载回退；导入后续期连续性修复 | evidence/fix-tests.txt |
| T08 | 手动续期证书 | PARTIAL | P1 | 续期存在；用户证书保护依赖未被自动创建的 .user-managed 标记；存在覆盖用户证书风险 | evidence/review-issues.md |
| T11 | 证书所有权标记 | PARTIAL | P1 | 仅定义与读取标记，生产流程不创建标记；见 T01/T08 | evidence/review-issues.md |
| G05 | Xray 流量统计开关 | MISSING | P1 | Go 无启用 stats/api/policy 的命令；新装配置 .stats/.api 均为空；流量统计在全新 Go 安装上不可用 | evidence/scenario.json |
| G06 | stats API api.listen 自动修复 | MISSING | P1 | 无自动修复/开启入口；统计功能不可发现/不可用 | evidence/scenario.json |
| G12 | 备份托管文件 | REGRESSION | P1 | Go 备份含 conf/cert/acme/v1/info/alerts/schedule(+geo)；仍不含 Nginx 树、二进制、systemd 单元、root crontab、scripts；完整系统备份/异地恢复能力低于 Bash，需另行备份 Nginx/unit/脚本；列入 P1 阻断 | evidence/scenario.json；evidence/fix-tests.txt |
| G13 | 恢复托管文件 | PARTIAL | P1 | 清单/路径白名单/事务回滚存在；本轮修复跨文件系统恢复与托管 Nginx 校验命令；仍无 --yes 确认、仅叠加恢复、无权限下限加固；安全确认与完整覆盖不足 | evidence/scenario.json；evidence/fix-tests.txt |
| W03 | 每日自动更新 cron | REGRESSION | P1 | Bash 自动更新脚本/Nginx/Xray；Go 自动任务仅更新 Go 自身，旧 cron 保留；无人值守组件更新退化 | 静态源码对照（本轮） / evidence/review-issues.md |
| W10 | Rill 安装/修复 | PARTIAL | P1 | 本地 bundle/release 安装存在；不自动读取本地 canonical pin/kit；pin 组合信任不一致；无菜单入口；安装便利性与信任校验不完整 | evidence/review-issues.md |
| W11 | Rill 两阶段卸载 | PARTIAL | P1 | 未实现 Bash 两阶段 intent/observe-only 冻结/宿主验证协议；卸载中断后的诊断/恢复语义差异 | evidence/review-issues.md |
| W12 | RillML 管理子菜单 | MISSING | P1 | Bash 9->6 的 RillML 状态/安装/升级/重装/回滚未实现；RillML 管理功能缺失 | 静态源码对照（本轮） / evidence/review-issues.md |
| W15 | Rill 信任 pin/原生 helper 合约 | PARTIAL | P1 | release+pin 组合忽略 helper pin/--bundle-sha256；bundle+pin 可被 env 覆盖；canonical pin 落后 main #202/#200；信任根组合与资源同步不一致 | evidence/review-issues.md |
| R10 | 仓库契约产物 | PARTIAL | P1 | Go 候选 pin cb84023a/HOST_CONTRACT 仍为旧版；main Sync Rill Canonical 失败待 #202；#200 RillML 1.10 未吸收；合并顺序/分发一致性风险 | evidence/baseline.json |

## 4. 本轮已修复并复测的条目（修复提交 17453135c）

| 编号 | 功能 | 结果 | 修复提交 | 复测结果 | 证据 |
|---|---|---|---|---|---|
| I03 | reality_transport 方案 | FULL_EQUIVALENT | 17453135c | 通过：F02/F03/F07 + xray -test；Reality+ws+xhttp 生成 raw+ws+xhttp | evidence/fixture-F02.out；evidence/scenario.json |
| I08 | transport_only 方案 | FULL_EQUIVALENT | 17453135c | 通过：非法 listen 被拒绝且零写入；127.0.0.1 默认；F03 160 pass | evidence/fixture-F03.out；evidence/scenario.json |
| I10 | 传输组合 5 种 | FULL_EQUIVALENT | 17453135c | 通过：F02 183 pass（含 ws+xhttp 真实 inbounds/Nginx/xray -test 断言） | evidence/fixture-F02.out |
| I11 | Reality 额外传输 reality_add_more | FULL_EQUIVALENT | 17453135c | 通过：share --inbound 0/1/2 = reality:8443 / ws:10000 none / xhttp:11000 none | evidence/scenario.json；evidence/fix-tests.txt |
| I14 | 重装/保留配置/回滚 | FULL_EQUIVALENT | 17453135c | 通过：重装 adopt 后 metadata.transport 保持 ws+xhttp；config 保留且 xray -test 通过 | evidence/scenario.json；evidence/fix-tests.txt |
| P05 | 监听地址修改 | FULL_EQUIVALENT | 17453135c | 通过：not-an-ip/域名/带 zone 地址 rc=2 且不落盘；F03 160 pass | evidence/fixture-F03.out；evidence/scenario.json |
| N04 | TLS Nginx 模板 | FULL_EQUIVALENT | 17453135c | TLS 模板生成单测通过；生成阶段强制 --cert/--cert-key 成对（rc=2 零写入） | evidence/scenario.json；evidence/fixture-F02.out |
| GO08 | Go bridge prepare/audit/activate/deactivate 与回滚 | FULL_BETTER | 17453135c | bridge 单测通过（ACME 交接路径修正）；真实 Bash→Go 迁移未端到端（UNVERIFIED 范围见 08） | evidence/fix-tests.txt；evidence/review-issues.md |
| GO11 | 备份清单 SHA256/篡改检测与恢复事务 | FULL_BETTER | 17453135c | 单测通过：acme/schedule 纳入备份、EXDEV 恢复回退；场景 verify 篡改拒绝/恢复 dry-run 通过 | evidence/fix-tests.txt；evidence/scenario.json |

## 5. 统计生成方式（可复算）

- 数据源：`04-FEATURE-PARITY-MATRIX.csv`（18 列；171 Bash + 12 Go-only = 183 行）。
- Python 使用 `csv.DictReader` 读取 CSV，按 `结果` / `严重级别` / `修复提交` / `Go独有` 分组计数并写入 `05-FEATURE-PARITY-STATS.json`；本文档中的每个数字均来自该 JSON。
- 原始 Bash 171 项清单与 Go 对照映射在生成脚本中 `assert`：无重复编号、Bash 171 项全覆盖、Go-only 12 项单列。
- 复算命令示例：`python3 - <<'PY'` 读取 CSV 再次 `Counter`；结果应与 `05-FEATURE-PARITY-STATS.json` 完全一致。
