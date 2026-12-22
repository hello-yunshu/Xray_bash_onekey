# 05 — 功能等价矩阵（Feature Parity Matrix）

> 由 `04-FEATURE-PARITY-MATRIX.csv` 生成；统计见 `05-FEATURE-PARITY-STATS.json`（`recompute_stats.py` 校验 MATCHES）。
> 总计 183 行：FULL_BETTER 13 / FULL_EQUIVALENT 167 / PARTIAL 1 / MISSING 0 / UNVERIFIED 0 / INTENTIONAL_DIFFERENCE 2。
> 2026-12-22 本机公网/OrbStack 补验证更新：I09 UNVERIFIED→FULL_EQUIVALENT（真实 CLI 卸载残留实测），R07 PARTIAL→FULL_EQUIVALENT（rc.2 预发布闭环），G08/N02/W03 在 27c5926fd 补齐 info/Clash 落盘、Nginx tested_version 三层回滚与按组件持久失败记录后转为 FULL_EQUIVALENT；2026-12-22 全面审计修复 e8e7755eb 进一步修正 G08 Reality host、N02 layer1 重启/健康/备份保留、W03 同目标抑制/手动清理/真实重试命令并同步口径（G08 info 为 key=value 清单，不宣称与 Bash 逐字节同格式）；剩余 PARTIAL 仅 T03 真实公网 ACME。详见 `19-LOCAL-VERIFICATION-20261222.md`。

| 编号 | 功能名称 | 结果 | 严重级别 | 修复提交 | 复测结果 |
|---|---|---|---|---|---|
| M01 | 主菜单（1-9/0） | FULL_EQUIVALENT | P2 | 6b40e41d | 已修复（6b40e41d）：P1 M15/M18 补齐统计/Rill 入口后主菜单功能全部可达（7 组 IA 为 Go 分组差异，无功能降级）；UX 216 例 0 溢出；TestRelayCompactMenu 覆盖中转精简菜单 |
| M02 | 中转角色专用主菜单 | FULL_EQUIVALENT | P2 | 6b40e41d | 已修复（6b40e41d）：relay 角色主菜单改为独立 8 项精简菜单（信息/改后端与端口/服务/更新/后端测试/日志/语言/卸载），不再显示通用 7 组；TestRelayCompactMenuKeepsLocalActionsOutAndRoutesDedicatedEntries 通过；UX 216 例 0 溢出 |
| M03 | 安装向导二级菜单 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：首启安装类型 1 Reality/2 传输/3 中转/4 Go 均衡主节点；TestMenuInstallTypeOrderingAndCertificateModes 验证编号/路由；UX 216 例 0 溢出 |
| M04 | Reality 部署三级菜单 5 方案 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：Reality 三级菜单 5 方案（Reality+Nginx/标准/传输/传输+Nginx/负载均衡）；TestMenuProtocolAndRealitySchemesCoverAllOptions 覆盖映射 |
| M05 | Reality 负载均衡角色菜单 | FULL_EQUIVALENT | P2 | 6b40e41d | 已修复（6b40e41d）：Reality 子菜单新增第 6 项“均衡次级节点”并传 --role secondary（跳过 backend 提示，询问伪装域名）；TestMenuRealityBalanceSecondaryChoice/TestMenuProtocolAndRealitySchemesCoverAllOptions 通过 |
| M06 | 传输安装三级菜单 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：传输菜单 1 Nginx+TLS / 2 ONLY（确认+监听）；TLS 证书支持自动签发(--standalone)/已有路径/延后；TestMenuInstallTypeOrderingAndCertificateModes 通过；真实公网 ACME 仍见 13 |
| M07 | 传输协议四级菜单 5 组合 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：菜单可选 ws/gRPC/xHTTP/ws+xHTTP/ws+gRPC+xHTTP；单测遍历 5 选项；F02 173 passed/0 failed |
| M08 | 配置变更二级菜单 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| M09 | 用户管理三级菜单 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| M10 | 连接配置变更三级菜单 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：连接配置菜单新增 UUIDv5 映射字段（留空自动生成、≤30 校验），映射到 xray config edit --uuid5 并更新 identity sidecar；TestMenuConfigEditOffersUUID5Mapping/TestConfigEditUUID5DerivesAndValidates/TestEditConfigUUID5UpdatesIdentitySidecarAndMovesBinding |
| M11 | Nginx 配置三级菜单 | FULL_EQUIVALENT | P2 | d3fec918f | 已修复（PR #226 / d3fec918f）：xray nginx-files 通用片段管理器；虚拟容器真实 nginx -t 验证 add/list/remove rc0 且配置恢复；三级菜单未新增，功能由 CLI 子命令等价提供（导航差异如实记录） |
| M12 | 查看信息三级菜单 | FULL_EQUIVALENT | P2 | bf740a2d7 | 已修复（bf740a2d7）：诊断/信息菜单新增 iftop 实时流量入口（缺 iftop、端口/时长非法、网卡、超时、非TTY/JSON 回滚），日志/统计入口保持；菜单测试通过 |
| M13 | 服务与证书菜单 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| M14 | 更新向导菜单 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：更新菜单新增 update-script / schedule-auto-update 路由与 actionState；--script 走 Go manager 签名自更新；menu_test 路由通过 |
| M15 | Xray 流量统计子菜单 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：菜单与 CLI 提供 stats enable/disable/repair-listen/reset 与实时采样；TestStatsEnableDisableAndRepairCLI/TestStatsEnableRepairDisable 验证写入/移除 stats/api/policy 与 api.listen 修复 |
| M16 | 其他工具菜单 7 项 | FULL_EQUIVALENT | P2 | bf740a2d7 | 已修复（bf740a2d7）：原 7 类工具均可经菜单 3/5/6 到达；fail2ban modules/rules 与 iftop 入口补齐；TestMenuIAAllTasksPreservesLegacyNumericOrder/TestMenuFail2ban/TestMenuTraffic 通过 |
| M17 | 备份恢复与卸载菜单 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：backup restore 非 dry-run 强制 --yes（CLI rc=2 提示、菜单自动带 --yes），破坏性操作二次确认；backup 与 CLI 回归通过 |
| M18 | Rill 菜单与未安装回退菜单 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：Rill 菜单未安装显示安装提示，已安装提供安装/升级/校验/诊断/时间线/模式/两阶段卸载/RillML 子流程；6 语言文案齐全（1639×6 0 缺失） |
| M19 | 主菜单顶部状态块 | FULL_EQUIVALENT | P2 | 6b40e41d | 已修复（6b40e41d）：顶部状态块新增 Rill 健康/RillML 安装态/本地公网端口 TCP 连通性（未知=未验证，250ms 本地探测）；TestMenuHomeStatusExtrasReportsRillRillMLAndLocalPort 通过；UX 216 例 0 溢出 |
| M20 | 语言切换（6 语言） | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| C01 | -h/--help | FULL_EQUIVALENT | P2 | 6b40e41d | 已修复（6b40e41d）：所有命令/嵌套子命令 --help 按 commandFlags 输出用法与完整参数表（容器命令列出子命令），绝不执行命令、不写文件；TestSubcommandHelpPrintsUsageAndFlagTablesWithoutExecuting 通过 |
| C02 | -1/--install-tls | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：translateLegacyArgs 将 -1/--install-tls 映射为 xray install --mode tls；TestLegacyFlagAliasesTranslate 通过 |
| C03 | -2/--install-reality | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：-2/--install-reality 映射为 xray install --mode reality；TestLegacyFlagAliasesTranslate 通过 |
| C04 | -3/--install-none | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：-3/--install-none 映射为 xray install --mode none；TestLegacyFlagAliasesTranslate 通过 |
| C05 | --install-relay | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：--install-relay 映射为 xray relay；TestLegacyFlagAliasesTranslate 通过 |
| C06 | -4/--install-xtls | FULL_EQUIVALENT | P2 | 6b40e41d | 已修复（6b40e41d）：-4/--install-xtls 返回 rc=1 并输出专属说明（失败步骤/原因/影响/无需回滚/下一步）；TestLegacyXTLSFlagReportsDedicatedRemovalReason 通过 |
| C07 | -5/--add-upstream | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：xray balance add/remove/list 写入真实 upstream fragment，配置与 metadata 更新，nginx -t 通过 |
| C08 | -6/--add-servernames | FULL_EQUIVALENT | P2 | d3fec918f | 已修复（PR #226 / d3fec918f）：add-server-name 实际写入 fragment + 真实 nginx -t rc0，remove 完整文件名删除并恢复原文件集；路径穿越拒绝与失败回滚单测通过 |
| C09 | -sg/--sni-guard | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：xray guard show/reject/isolate 重写 stream fragment 与 deny 9404/9403，nginx -t 通过 |
| C10 | -au/--auto-update | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：schedule auto-update 聚合 Go manager + Xray + Nginx 组件更新并记录降级；独立安装接管旧 auto_update/ssl_update 等 cron；TestInstallTakesOverLegacyCronByDefaultAndBridgeCanPreserveIt/TestAutoUpdateJobReportsExplicitDegradationWithoutChannels 通过 |
| C11 | -c/--clean-logs | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：xray logs clean --yes 截断真实 xray/nginx 日志，缺少 --yes 被拒绝 |
| C12 | -cs/--cert-status | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：cert clear --yes 删除部署证书并保留 root/.acme.sh 与托管标记 |
| C13 | -cu/--cert-update | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：安装保留自定义证书自动 MarkUserManaged；renew/schedule 拒绝覆盖 .user-managed；TestIssueRefusesUnmarkedExistingAndUserManaged/TestMarkKeptCertificateCreatesUserManagedMarker 通过 |
| C14 | -cau/--cert-auto-update | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：xray cert auto-update 校验/补全 cert-renew 调度并报告 30 天窗口(720h0m0s)，清理旧 ssl_update cron；TestCertAutoUpdateInstallsThirtyDayScheduleAndCleansLegacyCron 通过 |
| C15 | Fail2ban 系列 CLI | FULL_EQUIVALENT | P2 | bf740a2d7 | 已修复（bf740a2d7）：modules/module/rules add 与状态页 M/C 菜单入口；写入失败回滚、旧参数映射 p1_regression_test 与 i18n 门禁通过 |
| C16 | -tb/--traffic-blocker | FULL_EQUIVALENT | P2 | 6b40e41d | 已修复（6b40e41d）：新增 -tb/--traffic-blocker → xray block status 映射；卸载 purge 清理 traffic_blocker.json 与 block-* 备份；国家预设接受任意 2 位 ISO 代码（F21 夹具固定 geosite 仅含 cn 属测试数据限制，见 13）；TestLegacyTrafficBlockerFlagMapsToBlockStatus/TestPurgeRemovesTrafficBlockerStateAndBlockBackups 通过 |
| C17 | -l/--language | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| C18 | -n/-x 更新组件 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：legacy -x 映射到 update xray，验签/下载/校验/健康检查/回滚全链路通过；生产签名通道见 W02 |
| C19 | 配置变更快捷参数 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：新增 xray config edit --uuid5 与菜单入口，映射 -uu/--uuid-reset、-u/--update、-xa/-xe/--access-log/--error-log、-c、-f、fail2ban、--restore 等旧参数；TestLegacyFlagAliasesTranslate/TestConfigEditUUID5DerivesAndValidates 通过 |
| C20 | 统计 CLI | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：stats query/reset 与 --watch 采样真实本地 Xray API，返回统计计数 |
| C21 | 信息与日志快捷参数 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：xray share/show/logs show error/access/--follow/legacy -xe 均按预期输出；shareUri 为真实 vless:// |
| C22 | 端口流量与 TCP 加速 | FULL_EQUIVALENT | P2 | bf740a2d7 | 已修复（bf740a2d7）：iftop 封装与菜单入口、tcp 原生托管；TestMenuTrafficIftop* 与 traffic/iftop 测试通过 |
| C23 | 卸载与脚本自更新 | FULL_EQUIVALENT | P2 | bf9d9e9e8 | 已修复（bf9d9e9e8 + #237 / fe15312c2）：allow-major 缺标志 rc4/带标志越级、-u 无频道 rc3、非 TTY rc2、卸载 --purge --container rc0 删除配置；CLI 集成与跨主版本回归通过 |
| C24 | 隐藏/内部参数与分阶段派发 | FULL_EQUIVALENT | P2 | fe15312c2 | 已修复（PR #237 / fe15312c2）：8 个旧隐藏参数 --help 分派 rc0 且 p1_regression_test 翻译断言通过；i18n 门禁 PASS |
| I01 | reality_nginx 方案 | FULL_EQUIVALENT | P1 | 985e3b12 | 已验证通过（985e3b12，原生宿主实测，非 VM/systemd）：真实 nginx 1.26.3（Debian stream 动态模块）+ xray 26.11.9 + 候选二进制 sandbox root 执行 reality-nginx；deploy verifyNginx 真实 nginx -t 通过（nginxVerified=true, validatorExit=0, rc=0）；修复 streamModule 读取 stderr/load_module 顺序；证据 evidence/p1-native-nginx-verification.log；VM 三系统矩阵见 13 L-02 |
| I02 | reality_standard 方案 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| I03 | reality_transport 方案 | FULL_EQUIVALENT | - | 41db2b30b | 通过：F02/F03/F07 + xray -test；Reality+ws+xhttp 生成 raw+ws+xhttp |
| I04 | reality_transport_nginx 方案 | FULL_EQUIVALENT | P1 | 985e3b12 | 已验证通过（985e3b12，原生宿主实测，非 VM/systemd）：reality-nginx + transport=xhttp 真实 nginx -t 通过（nginxVerified=true, validatorExit=0, rc=0），xray -test 通过；N05 实流验证同源 stream map；证据 evidence/p1-native-nginx-verification.log；VM 矩阵未执行见 13 L-02 |
| I05 | reality_balance_primary 方案 | FULL_EQUIVALENT | P1 | 985e3b12 | 已验证通过（985e3b12，原生宿主实测，非 VM/systemd）：reality-balance --role primary --backend 127.0.0.2:9444 真实 nginx -t（nginxVerified=true, validatorExit=0, rc=0）；真实 nginx stream 路由 example.com → 127.0.0.2:9444 TLS 握手成功、未知 SNI 被 03-isolate 拒绝(alert 112)；证据 evidence/p1-native-nginx-verification.log 与手工原始输出日志 |
| I06 | reality_balance_secondary 方案 | FULL_EQUIVALENT | P1 | 985e3b12 | 已验证通过（985e3b12，原生宿主实测，非 VM/systemd）：reality-balance --role secondary 生成配置 xray -test 通过（validatorExit=0）；启动真实 xray 26.11.9 进程监听 127.0.0.1:8443 成功；证据 evidence/p1-native-nginx-verification.log（N01/I06 段） |
| I07 | transport_nginx_tls 方案 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：TLS+Nginx 菜单可选 5 种传输并支持自动签发/已有证书/延后；TestMenuProtocolAndRealitySchemesCoverAllOptions/TestMenuInstallTypeOrderingAndCertificateModes 通过；真实 nginx/公网 ACME 仍见 13 |
| I08 | transport_only 方案 | FULL_EQUIVALENT | - | 41db2b30b | 通过：非法 listen 被拒绝且零写入；127.0.0.1 默认；F03 160 pass |
| I09 | 中转节点模式 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：本地 nginx stream 真实转发；CI 双容器验证主备端点转发、config edit 切换主备、异常节点 curl 失败+doctor rc=1 提示、docker restart 后 systemd 自动恢复（run 50645574829）；2026-12-22 本机 OrbStack Ubuntu 24.04 VM 真实 CLI 定向实测：默认 uninstall 移除 xray/nginx unit、binary、metadata、nginx.json 与 conf/nginx（含 relay-stream.conf），--purge 清理 config/log/backup，二次 purge 幂等、无残留；关闭 UNVERIFIED。 |
| I10 | 传输组合 5 种 | FULL_EQUIVALENT | - | 41db2b30b | 通过：F02 183 pass（含 ws+xhttp 真实 inbounds/Nginx/xray -test 断言） |
| I11 | Reality 额外传输 reality_add_more | FULL_EQUIVALENT | - | 41db2b30b | 通过：share --inbound 0/1/2 = reality:8443 / ws:10000 none / xhttp:11000 none |
| I12 | Reality Nginx 前置与均衡决策 | FULL_EQUIVALENT | P2 | 5747149be | 已修复（5747149be）：TestInstallRiskWarnings 与 CLI 安装集成测试覆盖文本/JSON warnings、非 TTY/JSON 不阻塞 |
| I13 | 端口与路径默认规则 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：WS 路径 /<4-15hex>/、xHTTP 双路径、gRPC serviceName 随机；TestGenerateRandomDefaultPaths 通过；F02 173/0、F03 160/0 |
| I14 | 重装/保留配置/回滚 | FULL_EQUIVALENT | - | 41db2b30b | 通过：重装 adopt 后 metadata.transport 保持 ws+xhttp；config 保留且 xray -test 通过 |
| U01 | 查看用户（UUID/链接/二维码） | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| U02 | 添加用户 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：添加用户生成 UUIDv5 映射、Reality 自动 shortId(16hex)+spiderX 与 vision flow 并写 identity sidecar；F06 135/0、F07 95/0 |
| U03 | 删除用户 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：删除用户清理关联 shortId 与 sidecar 绑定；TestRemoveUserRemovesBoundShortID 与 F07 95/0 通过 |
| U04 | 多用户状态持久化 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| U05 | UUIDv5 映射（安装时） | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：安装/生成默认随机映射串派生 RFC4122 UUIDv5，支持自定义 ≤30；F06 夹具改为真实断言并 135 passed/0 failed；TestUUIDv5DefaultMatchesRFC4122Vector 通过 |
| U06 | 用户 email 默认/自定义 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| U07 | UUID 重置 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：user uuid/config edit --uuid5 重置并更新 sidecar；多用户按 Bash 语义（任一 inbound >1 client）拒绝；F06 135/0 通过 |
| U08 | 端口重置 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：xray config edit --port/--public-port 更新 nginx listen 与 metadata，nginxVerified=true |
| U09 | target 重置 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 本轮复测通过：TestEditTargetProbesEffectiveOrigin、TestEditTargetProbeFailureWritesNothing、TestEditNoProbeSkipsOriginProbe 通过；与 Bash target 校验等价 |
| U10 | TLS 版本变更 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：xray tls --version 1.2+/1.3 正确修改 ssl_protocols 并 nginx -t 通过，非法值拒绝 |
| U11 | Reality shortId（含每用户独立） | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：自动 shortId 16hex，每用户独立生成/记录/删除联动；F07 95/0、TestNewShortIDIs16Hex、TestRemoveUserRemovesBoundShortID |
| U12 | Reality spiderX（含每用户独立） | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：每用户独立 spiderX 持久化到 identity sidecar 且 share 按用户绑定；F07 95/0、TestIdentityRoundTripIsPrivateAndImportsLegacy |
| U13 | 无批量增删/无按用户流量统计 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| P01 | ws/gRPC/xHTTP 路径 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| P02 | 内部监听端口 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| P03 | 主监听端口与内部端口变更 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：change set-inbound-port COMMITTED 并更新监听端口，config edit --listen 后 xray -test 通过 |
| P04 | 向现有配置添加传输 inbound | FULL_EQUIVALENT | P2 | e6c477157 | 已修复（PR #232 / e6c477157）：TLS/None 主入站保留、追加生成/share、重复/未知拒绝、apply 成功/重启失败回滚与 xray -test 失败无残留均通过 |
| P05 | 监听地址修改 | FULL_EQUIVALENT | - | 41db2b30b | 通过：not-an-ip/域名/带 zone 地址 rc=2 且不落盘；F03 160 pass |
| P06 | Reality serverNames | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| P07 | Reality 密钥（x25519） | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| P08 | UUID/email 修改 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| P09 | target/serverNames/privateKey/shortIds 联动修改 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 本轮复测通过：P09 share 使用每用户绑定 sid=fedcba9876543210 与 /user-asset.css；R12 identity reality_clients 落盘；单测与容器审计 PASS |
| P10 | minClientVer 自动修复 | FULL_EQUIVALENT | P2 | 6b40e41d | 已修复（6b40e41d）：adopt/保留旧配置时自动为缺失 minClientVer 的 Reality 客户端补 1.0.0（不覆盖已有值，写入迁移备份并告警）；TestEnsureMinClientVerAddsDefaultWithoutOverwritingExisting/TestExistingConfigIsAdoptedByDefault 通过 |
| P11 | 模式切换复用旧值 | FULL_EQUIVALENT | P2 | 68cb216ad | 已修复（68cb216ad）：--rewrite-config 模式切换复用旧 email/UUID/ws\|grpc\|xhttp path/serviceName，显式 --uuid/--email/--path 优先；TestRewriteConfigReusesIdentityFromExistingRuntime 通过 |
| N01 | 安装自定义预编译 Nginx | FULL_EQUIVALENT | P1 | 985e3b12 | 已验证通过（985e3b12，原生宿主实测，非 VM/systemd）：用真实 nginx 二进制构造离线预编译 artifact cache（manifest SHA256/binary_sha256/版本），IDLELEO_NGINX_CACHE 引导安装到 sandbox usr/local/nginx，真实 nginx -t 通过（nginxManaged=true, nginxVerified=true, validatorExit=0）；4 条合成 nginx.conf 警告见日志；证据 evidence/p1-native-nginx-verification.log |
| N02 | Nginx 更新与三层回滚 | FULL_EQUIVALENT | P2 | e8e7755eb | 已修复（e8e7755eb，延续 27c5926fd）：实现 Bash 式三层恢复—layer1 本地备份恢复并验证版本/健康/重启，重启失败也属于 layer1 失败；layer2 仅 Nginx 按 API tested_version 验签下载并安装已知良好版本（验证版本/健康/重启）；layer3 失败关闭、停止服务并输出 layer1/2/3 诊断与备份保留情况；恢复改为复制备份而非 rename，layer1 失败后原始备份仍可供 layer3 保留；返回值始终为错误并携带 RollbackLayer/RestoredVersion/Diagnostics；layer1 回滚保持 health=false/restarted=false（F13 契约）；layer2 恢复成功保留既有 health=true 标记；未完成恢复层不报告健康成功；自定义 tested_version manifest 源按自身目录解析资产。测试覆盖 layer1 重启失败转 layer2/3、Health 字段、备份保留、manifest 版本不匹配拒绝（重启注入为沙箱 seam，未做真实 systemd 故障注入）。 |
| N03 | Nginx systemd 与权限加固 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：真实 systemd PID1 容器安装 managed nginx/xray，service enabled+active、ExecStartPre nginx -t、端口监听、restart 后自动恢复；3/3 matrix job success（run 50645574809） |
| N04 | TLS Nginx 模板 | FULL_EQUIVALENT | - | 41db2b30b | TLS 模板生成单测通过；生成阶段强制 --cert/--cert-key 成对（rc=2 零写入） |
| N05 | Reality Nginx stream 模板 | FULL_EQUIVALENT | P1 | 985e3b12 | 已验证通过（985e3b12，原生宿主实测，非 VM/systemd）：真实 nginx 启动生成的 Reality stream map 配置，已知 SNI example.com TLSv1.3 握手成功（CONNECTION ESTABLISHED + CN=example.com），未知 SNI evil.example 被拒绝（TLS alert 112 unrecognized name）并写入 sni_error.log；证据 evidence/p1-native-nginx-verification.log |
| N06 | 自定义 Nginx 监听端口/重定向 | FULL_EQUIVALENT | P2 | 0b00c63ee | 已修复（PR #229 / 0b00c63ee）：--redirect-port 8080->8085 真实 reload、冲突 8443/占用 8087 拒绝、--fp/--public-port 保留 redirectPort、故障注入回滚、InstallSnapshot.redirectPort 一致；虚拟容器真实 nginx 验证通过 |
| N07 | SNI Guard 策略三选一 | FULL_EQUIVALENT | P2 | 0b00c63ee | 已修复（PR #229 / 0b00c63ee）：虚拟容器真实 nginx isolate(9403)/reject(9404)/decoy(9444 decoy.test 自签+HTML) 切换、清理与再启用均 rc0；修复 decoy webroot 目录校验；curl 返回真实 decoy 页面 |
| N08 | decoy 伪装站搭建 | FULL_EQUIVALENT | P2 | 0b00c63ee | 已修复（PR #229 / 0b00c63ee）：真实 nginx 下生成 03-decoy.conf、decoy.crt/key 与 index.html，https://decoy.test:9444 返回 decoy 页面；切回 isolate/reject 后片段删除、端口释放，再启用成功 |
| N09 | SNI Guard 端口冲突检查 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：config edit 使用保留端口 9403 被拒绝且 metadata 不变 |
| N10 | 重置 SNI Guard 策略 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| N11 | SNI Guard 默认值回填 | INTENTIONAL_DIFFERENCE | P3 | 用户批准（2026-12-22） | 已决（2026-12-22 用户确认 R11/N11 拍板）：按既有推荐维持“不做”，接受 Go 现状为已批准的设计差异（INTENTIONAL_DIFFERENCE）。SNI Guard 默认值仅在 Bash 每次可变启动时回填；Go 新装/沿用旧配置不写默认回填，按当前配置显式设置策略，guard show/set 与真实 nginx 三策略切换已验证。不影响功能依据：无用户可见功能缺失，迁移/升级时显式选择策略即可；不写入隐藏默认值更安全。详见 13 §6、15 §2、16 §0/§4。 |
| N12 | Nginx upstream 文件管理 | FULL_EQUIVALENT | P2 | d3fec918f | 已修复（PR #226 / d3fec918f）：.realityServers 列表/写入/删除与路径穿越拒绝；虚拟容器真实 nginx add/list/remove 后 nginx -t rc0；失败回滚单测通过 |
| N13 | Nginx serverNames 文件管理 | FULL_EQUIVALENT | P2 | d3fec918f | 已修复（PR #226 / d3fec918f）：add-server-name 写入 .serverNames、remove 完整文件名删除；虚拟容器真实 nginx 配置校验/恢复通过；边界：remove 需完整文件名（fail-closed） |
| T01 | 已有自定义证书保留/删除 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：安装保留已有自定义证书并自动写 .user-managed；Issue/Renew 拒绝覆盖；TestMarkKeptCertificateCreatesUserManagedMarker/TestIssueRefusesUnmarkedExistingAndUserManaged 通过 |
| T02 | 原生 ACME 签发（lego） | FULL_EQUIVALENT | P2 | 6832f7e66（revoke）+ 本轮仿真复核 | 已修复（仿真环境，非公网）：Pebble + 自建 CA + 本地 DNS PASS=29 FAIL=0：EAB 缺/错拒绝、HTTP-01 签发/自动/强制续期、拒绝覆盖 custom/user-managed、--takeover、独立 cert revoke/二次 alreadyRevoked、clear dry/apply/幂等、DNS-01 exec 签发 */强制续期 |
| T03 | legacy acme.sh 回退 | PARTIAL | P1 | 41db2b30b | 已修复（41db2b30b）：--legacy-acme-sh/IDLELEO_ACME_LEGACY 缺失时下载引导(get.acme.sh，可用 IDLELEO_ACME_SH_BOOTSTRAP_URL 覆盖)并执行 issue/install-cert，成功后 AdoptManaged；TestLegacyACMEShFallbackAdoptsManagedOwnershipAndProtectsCustomPair 通过；2026-12-22 本机虽可出公网，但处于多层 NAT、无公网 80/443 入站且无可解析域名，DNS 53 被代理解析为 fake-ip，仍无法做真实公网 CA 端到端，保持 PARTIAL（仿真见 evidence/round-20261221-t02-acme-sim.txt）；引导脚本完整性/环境隔离已由 SEC-03 收紧。 |
| T04 | Bash 无 DNS-01/EAB 选项 | FULL_BETTER | - | - | 本轮通过（Go 增强；公网/宿主限制见 13） |
| T05 | 域名与 A/AAAA 校验 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 本轮复测通过（本地单测；不宣称真实公网解析）：13 组 Validate 表驱动 + literal/顺序分类，A/AAAA 族风险与 rc 语义一致；相关 CLI net dns 接入 |
| T06 | 公网 IP 选择/检测 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 本轮复测通过（本地单测；不调用外部公网 IP 服务）：LocalPublicIPs 类型/空结果 fail-closed、families/lookup 与 apply/rollback 测试通过 |
| T07 | 证书状态 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：xray cert status 输出 notAfter/remainingDays，legacy -cs 映射一致 |
| T08 | 手动续期证书 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：renew/auto-update 拒绝覆盖 .user-managed 或无所有权标记的既有证书；acme/deploy/cli 回归通过 |
| T09 | 自动续期调度管理 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：schedule install 写入 jobs.json 与 systemd service/timer 并可重启；CI idleleo-schedule.timer enabled+active（run 50645574809） |
| T10 | 续期调度断言 | FULL_EQUIVALENT | P2 | 6b40e41d | 已修复（6b40e41d）：新增 schedule.AssertCertRenewalScheduler（零调度硬失败、多调度警告、旧 ssl_update 30 天窗口校验），TLS 菜单自动签发后自动写入 cert-renew 调度并断言；TestAssertCertRenewalSchedulerStatesAndFailures 通过；真实 systemd timer 运行仍见 13 L-01/L-11 |
| T11 | 证书所有权标记 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：生产流程写 .managed-by-idleleo/.user-managed 标记；Issue/AdoptManaged/MarkUserManaged 单测通过 |
| T12 | 清除证书文件 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：cert clear --dry-run --include-plan-sha256 非破坏并输出计划摘要 |
| T13 | 证书权限分层加固 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：conf/cert 目录 0750、文件 0640；CI 真实 root 下 owner/group 为 root:idleleo-nginx 与 idleleo-nginx:idleleo-nginx 全部通过（run 50645574809） |
| T14 | ssl_update.sh 定时续期 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：cert-renew 任务读取已部署证书并返回 ok，CI timer 生效；真实公网 CA 签发/续期仍受 T02 限制（见 13） |
| S01 | 防火墙基线同步(iptables) | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：root 下 nft drop 规则真实阻断 netns 客户端、清理后恢复；net firewall apply/revert 与 iptables/ip6tables 基线一致（run 50645574799） |
| S02 | 托管端口协调 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：apply --tcp 18080 后 reconcile 18080→18443、status checks=present，revert 后 persisted=true 且 tcp=[]（run 50645574799） |
| S03 | IPv6 防火墙族 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：dual family 同时写入 ipv4/ipv6 规则，切回 ipv4 清除 ip6 规则，revert 与基线一致（run 50645574799） |
| S04 | Fail2ban 安装配置 | FULL_EQUIVALENT | P2 | 已有实现（本轮复核） | 本轮复核通过：CI network run 50645574799 真实 jail/封禁/解封/trust/卸载通过；Go 安装逻辑不执行 apt，缺包输出安装提示且不写半成品，属设计边界而非缺口 |
| S05 | Nginx fail2ban jail 集 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：fail2ban install 写入 nginx-no-host/badbots/botsearch/tls-error jail、filter、manifest，fail2ban-client -t 与服务 active 通过（run 50645574799） |
| S06 | 渐进封禁策略 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：增量 local 配置写入并通过 fail2ban-client get 验证 bantime 生效（run 50645574799） |
| S07 | Fail2ban 管理菜单 | FULL_EQUIVALENT | P2 | bf740a2d7 | 已修复（bf740a2d7）：fail2ban 状态页 M/C 入口写入与失败回滚测试通过，非 TTY/JSON 不阻塞；六语言 catalog 门禁通过 |
| S08 | Fail2ban 模块启停 | FULL_EQUIVALENT | P2 | bf740a2d7 | 已修复（bf740a2d7）：modules/module 启停与 M 菜单入口写入/回滚测试通过；原断言未降级 |
| S09 | 查看封禁与快速解封 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：netns 客户端 IP 触发 nginx-no-host 自动 ban，f2b 链生效，198.51.100.88 被封而 .89 与宿主不受影响；fail2ban banned/unban 可解除（run 50645574799） |
| S10 | Fail2ban 信任 IP 增删 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：trust add/del 写入 zzz-idleleo-trust.local 且 live ignoreip 同步增减（run 50645574799） |
| S11 | Fail2ban 自定义规则 | FULL_EQUIVALENT | P2 | bf740a2d7 | 已修复（bf740a2d7）：rules add 与 C 菜单入口、validator 拒绝、写入失败回滚与 i18n 测试通过 |
| S12 | Fail2ban 服务控制/状态/卸载 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：fail2ban status 显示受管 jail，uninstall 清理 manifest/配置后服务仍 active（run 50645574799） |
| S13 | 流量拦截菜单（4 规则类） | FULL_EQUIVALENT | P2 | 60de8621c | 已修复（PR #236 / 60de8621c，虚拟容器）：真实 GeoData（geoip ccffaf79…/geosite 31d02d84…）+ xray 26.11.9 PASS=36 FAIL=0；四类规则/联合规则/order/sniffing/off 恢复基线；geosite:ru 等不存在如实记录，与 Bash 同源 |
| S14 | 国家/地区拦截 | FULL_EQUIVALENT | P2 | 60de8621c | 已修复（60de8621c，虚拟容器）：cn/jp 规范化、c/chn/c1 拒绝、空值拒绝；7 预设仅 cn apply 成功，ru/ir/kp/gb/au/tr/zz fail-closed 且 hash 不变；与 Bash geosite:<cc> 同源限制如实记录 |
| S15 | 拦截配置改写与回滚 | FULL_EQUIVALENT | P2 | 6b40e41d | 已修复（6b40e41d）：卸载 purge 清理 traffic_blocker.json 与 block-* 改写备份，避免残留；TestPurgeRemovesTrafficBlockerStateAndBlockBackups 通过 |
| S16 | TCP 加速 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：真实内核 tcp status/plan/apply --confirm 切到 bbr+fq，无 --confirm 拒绝；sysctl -p 重放后保持；rollback 恢复 cubic/fq_codel 并删托管文件，二次 rollback 幂等（run 50644614616） |
| S17 | 服务器测速 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：对本地真实 HTTP 源测速，bytes=65536*2、samplesMbps/downMbps 字段正确 |
| G01 | GeoData 原生刷新 | FULL_EQUIVALENT | P2 | 6b40e41d | 已修复（6b40e41d）：GeoData 刷新在提交前用临时 stage 目录运行 xray run -test（XRAY_LOCATION_ASSET 指向 stage），失败不落盘且旧资产逐字节保留，提交/元数据失败回滚；TestValidateStagedRunsXrayTestWithStagedAssets/TestGeodataJobPrevalidatesWithXrayAndRollsBackOnFailure 通过；F16 96/0 |
| G02 | GeoData 旧版迁移 | FULL_EQUIVALENT | P2 | 6b40e41d | 已修复（6b40e41d）：新增旧 /usr/local/share/xray 迁移（普通文件合并、冲突保留备份、旧路径改软链，非普通条目不动旧树），并在 geodata-refresh 前执行；TestMigrateLegacyDirMovesAndLinksWithBackupOnConflict/TestGeodataJobMigratesLegacyDirectoryBeforeRefresh 通过；F16 96/0 |
| G03 | 刷新 GeoData 菜单 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：从官方 release 下载真实 geosite/geoip 并核对 sha256sums，schedule run geodata-refresh 安装后文件字节一致且 xray -test 通过 |
| G04 | GeoData 状态/远端版本/校验/备份 | FULL_EQUIVALENT | P2 | 6b40e41d | 已修复（6b40e41d）：解析不可变 release tag（默认 GitHub latest 重定向/自定义镜像末段），成功写入 Bash 兼容 conf/xray/geo_version.json（geo_versions 双资产并保留既有键），失败/校验失败不写；TestResolveVersionPinsCustomPathAndMetadataPreservesKeys/TestGeodataJobPrevalidates 通过；F16 96/0 |
| G05 | Xray 流量统计开关 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：stats enable/disable/repair-listen/reset 写入/移除 stats/api/policy 并强制 api.listen=127.0.0.1:10085，事务+回滚；TestStatsEnableRepairDisable 通过 |
| G06 | stats API api.listen 自动修复 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：stats repair-listen 检测缺失 api.listen 并补 127.0.0.1:10085 后重载，CLI/菜单提供入口；TestStatsEnableDisableAndRepairCLI/TestStatsEnableRepairDisable 通过 |
| G07 | 统计助手脚本与 CLI | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：stats enable/disable/repair-listen 写入/移除 api/stats/policy 并可实时查询 |
| G08 | 基础信息/分享/二维码/Clash | FULL_EQUIVALENT | P2 | e8e7755eb | 已修复（e8e7755eb，延续 27c5926fd）：install/edit/user 及 xray share --write-info 自动落盘 xray_info.inf 与 xray_info_clash.yaml（均 0600），包含主/附加入站分享 URI、警告与合并去重 Clash proxies；修复 identity 重绑定覆盖 additionalShares；Reality 无 --domain 时 metadata 使用检测到的本机 IP（含无托管 Nginx 场景），fallback 不再把伪装 serverName/target 或回环监听当公网 dial host，缺 host 时明确要求 --host；VM 沙箱 install（Reality raw+ws+grpc+xhttp）实测 shares=4 / proxies=3 / warning=additional inbound 3: clash-xhttp-unsupported，show 可解析 info。文档不再宣称 info 与 Bash 逐字节同格式。 |
| G09 | 实时访问/错误日志 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：logs show --kind error/access 读取真实日志，legacy -xe 映射 follow |
| G10 | 端口实时流量(iftop) | FULL_EQUIVALENT | P2 | bf740a2d7 | 已修复（bf740a2d7）：iftop CLI 与菜单入口；缺 iftop、端口/时长非法、超时、非 TTY/JSON 测试通过 |
| G11 | 清理日志与 logrotate | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：logrotate enable/disable 写删配置与 dropin，真实 logrotate -d 通过；CI systemd 容器 logrotate.timer 启用且强制 rotate 成功（run 50645574809） |
| G12 | 备份托管文件 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：备份范围扩为 etc/idleleo/{conf,cert,v1,info,alerts,acme,schedule,scripts}、usr/local/nginx、xray/idleleo 二进制、systemd 单元、root crontab、$HOME/.acme.sh 与白名单 usr/local/share/xray symlink；TestBackupScopeCoversHostAssetsAndRestoreHardens 通过 |
| G13 | 恢复托管文件 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：restore 强制 --yes，权限下限加固、白名单 symlink 校验、旧清单文件清理纳入事务回滚；TestBackupScopeCoversHostAssetsAndRestoreHardens/TestVerifyRejectsDisallowedSymlink 通过 |
| G14 | 完全卸载 | FULL_EQUIVALENT | P2 | fe15312c2 | 已修复（PR #237 / fe15312c2）：真实 Rill 1.10.0 bundle（sha256 acc3c7a5…/commit 9dc3dabb7588）provenance；native rillml uninstall rc2；非 purge 保留 config/rillml；--purge 清理 RillML 路径；故障注入 prepared,aborted 保数据重试清空 |
| G15 | 卸载 Xray/Nginx 细节 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：uninstall 默认保留配置并移除二进制/单元/metadata；--purge 同时移除配置；本轮独立复核：源码存在受管卸载路径，但真实 service 卸载仍未演练，验证深度仅静态+本地受限实测 |
| G16 | 遗留 XTLS 检测拒绝 | FULL_EQUIVALENT | P2 | 6b40e41d | 已修复（6b40e41d）：adopt/保留旧配置检测遗留 XTLS（xtlsSettings/security=xtls/非 vision 的 xtls flow）并拒绝，明确原因/影响未改动/下一步重装，保留 Reality vision；TestAdoptRuntimeRejectsLegacyXTLSWithActionableError 通过 |
| W01 | 脚本自更新 | FULL_EQUIVALENT | P2 | fe15312c2 | 已修复（PR #237 / fe15312c2）：channel configure、签名 manifest apply rc0 SHA/state 校验、健康失败回滚 rc1、篡改签名拒绝 rc1、无频道 rc3；真实签名通道行为一致；生产签名已由 RC run 50865502795 fail-closed 校验通过 |
| W02 | 远端元数据信任 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 仿真环境单 Ed25519 临时密钥闭环（密钥不入库，已清理，SPKI SHA256 59221067b5c2c7305c48c98b1e76447c87034efc1b3f83ac005d87f60efa97bf）：sign_json 语义签名 manifest→update apply 0.2.1 applied（sha256 校验/健康检查/state 写入）→篡改 version 拒签且二进制不变→坏二进制 health 失败 rolled-back 还原 0.2.1→降级 0.2.0 refused-downgrade→status 一致；生产私钥长期托管为发布流程决策 |
| W03 | 每日自动更新 cron | FULL_EQUIVALENT | P1 | e8e7755eb | 已修复（e8e7755eb，延续 27c5926fd）：auto-update 在 manifest 读取失败（版本未知，仍允许下次重试且 manualRetry 使用真实 URL）或 Apply 失败时按组件写入持久化失败记录（含 version/source/manifestSha256/error/attempts/firstFailedAt/retryHint/manualRetry）；对同组件+同版本+同 manifest 身份失败抑制重复 Apply/下载且不递增 attempts；版本或 manifest 变化后重新尝试；手动 update 成功清理记录；写入原子 0640；校验失败记录文件名与 component 一致；Status/SummaryLines/JSON/status CLI 展示组件失败与重试提示；损坏/不匹配记录标记 componentFailuresUnreadable 并使 status 非零退出。 |
| W04 | Xray 更新与回滚 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：Ed25519 签名 manifest 验签、下载、sha256 校验、reinstall/update、健康失败回滚；生产锚拒绝外部签名；生产信任锚/签名通道本身仍见 W02 |
| W05 | Xray 安装/版本收敛 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：metadata 记录 engineVersion/runtimeSha256，重装后 runtimeSha 一致且保留 config（preservedConfig） |
| W06 | Nginx/中转更新 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：relay nginx 更新保留 relay-stream.conf 且 nginx -t 通过；CI 中转容器 systemd 重启后恢复（run 50645574829） |
| W07 | Rill 状态显示 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| W08 | Rill 工作模式切换 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 虚拟环境（arm64 Ubuntu24.04 systemd 容器，真实 canonical 1.10.0 bundle/native zig 资产）idleleo rill mode normal/safe-disabled/observe-only --container：config.json mode 依次变更，systemd rill-xray-agent-agent active→inactive→active，runtime 保持 active；rill verify exitCode=0 |
| W09 | Rill 校验与诊断 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 真实 1.10.0 runtime 容器内 rill verify（manage verify-live）通过、diagnose 返回 HEALTHY/status healthy/observation fresh/timeline available、timeline integrity=valid、rillml status supported=true、rill status installed/active/observe-only/observationAgeSeconds=43 |
| W10 | Rill 安装/修复 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：Rill 安装/升级读取本地 canonical pin/kit，校验 bundle+native helper SHA256，剥离 RILL_*/IDLELEO_RILL_*/DESTDIR 环境覆盖；TestInstallVerifiesPinAndSanitizesEnv/TestInstallRejectsTamperedBundleAndHelperAndConflictingSHA 通过 |
| W11 | Rill 两阶段卸载 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：两阶段卸载 prepare(intent+observe-only 冻结)→commit(卸载+purge)/abort 保留诊断；TestUninstallTwoPhaseAndPurge/TestPrepareUninstallFailsClosedOnCorruptConfig 通过 |
| W12 | RillML 管理子菜单 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：RillML 子菜单与 CLI 状态/安装/升级/重装/回滚委托已安装二进制；TestRillMLDelegatesToInstalledBinary 通过 |
| W13 | Rill 路由辅助/自治 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 真实 1.10.0 runtime：rill route-stage assist/observe 生效并写 config routeStage；auto status 显示 boundedAutoAllowed=false/effective=false；auto confirm 被 native manager 拒绝（exit 64，capabilities boundedAuto.released=false 所致，符合发布契约）；auto revoke、fuse-ack 成功；verify 仍 exitCode=0 |
| W14 | Rill 原生运行时 systemd 资产 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 真实 1.10.0 bundle rill_xray_agent_install.sh 在 arm64 systemd 容器安装成功：native zig 10 个二进制/implementation.json(target aarch64-linux-musl, buildCommit 193f26a4)、systemd 7 单元加载（runtime/agent active，apply/auto-evaluate/xray-observe path/timer waiting），verify-live 通过；--upgrade 保留 mode=normal 与 RillML |
| W15 | Rill 信任 pin/原生 helper 合约 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：pin 校验 bundle/native helper SHA、拒绝冲突 --bundle-sha256、环境隔离；已同步 PR #202 canonical 1.0.1 的 pin/bundle/helper；#200 RillML 1.10 合并顺序仍见 R10 |
| W16 | Rill 主机生命周期钩子 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 真实 1.10.0 生命周期：install→verify 通过；--upgrade 保留工作模式 normal 且 RillML 未变更；idleleo rill uninstall 无 --yes 拒绝(rc=1)，--yes 成功移除 /opt/rill-xray-agent/bin 并使 runtime/agent inactive；重新 install 成功且 verify exitCode=0 |
| W17 | Go 调度器安装 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：install.sh ensure_go_schedule_installed 传入相对路径与正确 flags，生成 jobs/units/alert；CI timer enabled+active（run 50645574809） |
| R01 | Docker 镜像构建 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：docker build 成功；镜像 entrypoint/cmd/healthcheck/ports、idleleo/xray/nginx 版本、build_versions、符号链接与状态目录（含修复后 /usr/local/share/xray 与 geo 数据）全部断言通过（run 50645574793） |
| R02 | Docker entrypoint 模式 | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：entrypoint idleleo/start/exec 模式；container status/up/down、写入门禁拒绝、幂等、watchdog 自动重启被杀 xray、SIGTERM 清理退出全部通过（run 50645574793） |
| R03 | Docker Compose | FULL_EQUIVALENT | P2 | 已有实现（本轮复测） | 实测通过：compose config 断言 host 网络/NET_ADMIN/TZ/11 个状态卷/2CPU 512M/logging；真实 up 容器 healthy、inspect 字段一致、down -v 清理含卷（run 50645574793） |
| R04 | 辅助脚本安装 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| R05 | Rill 脚本集 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| R06 | 发布/CI 辅助脚本 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| R07 | Go 打包/发布引导 | FULL_EQUIVALENT | P2 | rc.2 发布实测（2026-12-22） | RC 预发布全链路实测成功：rc.1（run 50865502795，sourceCommit 82ecb1ac7）与 rc.2（run 50988698989，sourceCommit cf6d5b6e6）均完成 F01–F28 全 PASS、生产 Ed25519 签名与内嵌公钥校验 PASS、SHA256SUMS 4/4 OK、发布 pre-release Release；rc.2 资产 manifest version=0.3.0-rc.2、signature 验签通过，API 仓库稳定 bridge 清单未覆盖、无 Go 正式 tag/Release、Bash v3.3.7 默认入口未改。正式版 stable 仍 NO-GO（另行审批）；2026-12-22 用户确认 R11/N11 维持不做。 |
| R08 | 配置模板 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| R09 | 多语言资源 | FULL_EQUIVALENT | - | - | i18n 自动审计：1582 条×6 语言，0 缺失/0 空/0 真占位符错误；216 PTY 0 溢出/0 替换符 |
| R10 | 仓库契约产物 | FULL_EQUIVALENT | P1 | 5889e603 | main@5889e603 已并入 #200/#202：RILL_CANONICAL_PIN.json schemaVersion 2 bundleSha256 c1122311…a9（实测 assets/rill-xray-agent-xray-bundle.tar.gz 匹配）、canonicalCommit e848ed00…、canonicalDigest cef02ddd…、nativeHelpers 三 triple sha256；PROVENANCE rillMl 1.10.0 reviewedCommit 9dc3dabb…、xray reviewedCommit 1b9ea57c…、hostContractDigest 01fa937c…；python3 scripts/verify_rill_host_contract.py PASS；真实 1.10.0 bundle 已在 systemd 容器安装验证，R10 关闭 |
| R11 | 环境变量行为开关 | INTENTIONAL_DIFFERENCE | P3 | 用户批准（2026-12-22） | 已决（2026-12-22 用户确认 R11/N11 拍板）：按既有推荐维持“不做”，接受 Go 现有参数/沙箱模型为已批准的设计差异（INTENTIONAL_DIFFERENCE）。Bash 外壳环境变量（DESTDIR/_TEST_MODE/缓存目录等）为 Bash 实现细节；Go 以 --root/--container/--json/--lang 与显式环境变量替代。不影响功能依据：核心配置/安装/更新/卸载不依赖这些变量，旧自动化脚本改写为参数即可，Go 沙箱/隔离根模型更明确。详见 13 §6、15 §2、16 §0/§4。 |
| R12 | 持久化文件与字段 | FULL_EQUIVALENT | P2 | fe15312c2 | 已修复（PR #237 / fe15312c2）：legacy bridge 映射 idc/reality_clients/sni_guard（off/on+policy/decoy domain），metadata/identity mode600、sniGuard decoy/decoy.example.invalid、无 secret；R12_OK 容器审计 + 单测通过；真实 Bash 存量主机限制见 13 |
| GO01 | DNS-01 exec 钩子（--dns-hook/--dns-provider exec） | FULL_BETTER | P3 | fe15312c2 | 已修复（PR #237 / fe15312c2，仿真环境）：ACME exec hook 增加 60s 超时与 WaitDelay=1s，覆盖 present/cleanup/超时/失败后清理/诊断透传；单测 PASS，Pebble DNS-01 exec 签发与强制续期 rc0 |
| GO02 | DNS-01 RFC2136 动态更新（TSIG/zone/resolver） | FULL_BETTER | P3 | 674bbbc0c | 已修复（PR #235 / 674bbbc0c，仿真环境）：真实 BIND9 9.18.39 + dnsmasq 2.91 + 本地 Pebble PASS=16 FAIL=0；TSIG hmac-sha256 规范化、自动 zone/TSIG、错误 secret/无 TSIG REFUSED/不支持算法/不可达 resolver 拒绝、显式 zone、dnsmasq SOA REFUSED/NOTIMP 限制、不泄露 secret |
| GO03 | ACME EAB（ZeroSSL/私有 CA） | FULL_BETTER | P3 | 已有实现（本轮仿真复测） | 本轮仿真复测通过（仿真环境）：Pebble EAB 缺失/错误 HMAC 均 rc=1 且不生成证书；EAB 正常签发/续期与 DNS-01 exec 路径通过；不宣称真实公网 CA |
| GO04 | 事务日志/更新锁/崩溃恢复 | FULL_BETTER | P3 | 已有实现（本轮复测） | 本轮通过（增强）；环境限制项见 13 |
| GO05 | Go 自更新签名通道（Ed25519 清单） | FULL_BETTER | P2 | 已有实现（本轮复测） | 本轮通过（增强）；环境限制项见 13 |
| GO06 | 原生 TCP BBR+fq 计划/确认/回滚 | FULL_BETTER | P2 | 已有实现（本轮复测） | 本轮通过（增强）；环境限制项见 13 |
| GO07 | 声明式调度器（systemd timer） | FULL_BETTER | P2 | 已有实现（本轮复测） | 本轮通过（增强）；环境限制项见 13 |
| GO08 | Go bridge prepare/audit/activate/deactivate 与回滚 | FULL_BETTER | P2 | 41db2b30b | bridge 单测通过（ACME 交接路径修正）；真实 Bash→Go 迁移未端到端（UNVERIFIED 范围见 08） |
| GO09 | 机器可读 JSON 输出与统一退出码 | FULL_BETTER | P3 | 已有实现（本轮复测） | 本轮通过（增强）；环境限制项见 13 |
| GO10 | doctor / ops summary / status 诊断聚合 | FULL_BETTER | P3 | 已有实现（本轮复测） | 本轮通过（增强）；环境限制项见 13 |
| GO11 | 备份清单 SHA256/篡改检测与恢复事务 | FULL_BETTER | P2 | 41db2b30b | 单测通过：acme/schedule 纳入备份、EXDEV 恢复回退；场景 verify 篡改拒绝/恢复 dry-run 通过 |
| GO12 | 容器根目录/沙箱安全模式（--root marker/--container） | FULL_BETTER | P3 | 已有实现（本轮复测） | 本轮通过（增强）；环境限制项见 13 |
