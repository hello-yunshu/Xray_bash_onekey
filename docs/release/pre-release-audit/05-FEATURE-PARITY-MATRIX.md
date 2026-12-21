# 05 — 功能等价矩阵（Feature Parity Matrix）

> 由 `04-FEATURE-PARITY-MATRIX.csv` 生成；统计见 `05-FEATURE-PARITY-STATS.json`（`recompute_stats.py` 校验 MATCHES）。
> 总计 183 行：FULL_BETTER 13 / FULL_EQUIVALENT 136 / MISSING 1 / PARTIAL 33 / UNVERIFIED 0。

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
| M11 | Nginx 配置三级菜单 | PARTIAL | P2 | - | 部分实现（PR #226）：.serverNames 通用管理器已覆盖；菜单与虚拟 nginx 待补；本轮不宣布关闭 |
| M12 | 查看信息三级菜单 | PARTIAL | P2 | - | 部分实现（PR #225）：xray traffic iftop 封装与参数/超时测试通过；菜单入口待补；本轮不宣布关闭 |
| M13 | 服务与证书菜单 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| M14 | 更新向导菜单 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：更新菜单新增 update-script / schedule-auto-update 路由与 actionState；--script 走 Go manager 签名自更新；menu_test 路由通过 |
| M15 | Xray 流量统计子菜单 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：菜单与 CLI 提供 stats enable/disable/repair-listen/reset 与实时采样；TestStatsEnableDisableAndRepairCLI/TestStatsEnableRepairDisable 验证写入/移除 stats/api/policy 与 api.listen 修复 |
| M16 | 其他工具菜单 7 项 | PARTIAL | P2 | - | 部分实现（PR #225）：iftop 缺失/参数非法/时长测试通过；菜单入口待补；本轮不宣布关闭 |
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
| C07 | -5/--add-upstream | FULL_EQUIVALENT | P2 | - | 实测通过：xray balance add/remove/list 写入真实 upstream fragment，配置与 metadata 更新，nginx -t 通过 |
| C08 | -6/--add-servernames | PARTIAL | P2 | - | 部分实现（PR #226）：nginx-files 通用管理器 CLI + nginx -t 回滚单测通过；虚拟 nginx 验证待补；本轮不宣布关闭 |
| C09 | -sg/--sni-guard | FULL_EQUIVALENT | P2 | - | 实测通过：xray guard show/reject/isolate 重写 stream fragment 与 deny 9404/9403，nginx -t 通过 |
| C10 | -au/--auto-update | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：schedule auto-update 聚合 Go manager + Xray + Nginx 组件更新并记录降级；独立安装接管旧 auto_update/ssl_update 等 cron；TestInstallTakesOverLegacyCronByDefaultAndBridgeCanPreserveIt/TestAutoUpdateJobReportsExplicitDegradationWithoutChannels 通过 |
| C11 | -c/--clean-logs | FULL_EQUIVALENT | P2 | - | 实测通过：xray logs clean --yes 截断真实 xray/nginx 日志，缺少 --yes 被拒绝 |
| C12 | -cs/--cert-status | FULL_EQUIVALENT | P2 | - | 实测通过：cert clear --yes 删除部署证书并保留 root/.acme.sh 与托管标记 |
| C13 | -cu/--cert-update | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：安装保留自定义证书自动 MarkUserManaged；renew/schedule 拒绝覆盖 .user-managed；TestIssueRefusesUnmarkedExistingAndUserManaged/TestMarkKeptCertificateCreatesUserManagedMarker 通过 |
| C14 | -cau/--cert-auto-update | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：xray cert auto-update 校验/补全 cert-renew 调度并报告 30 天窗口(720h0m0s)，清理旧 ssl_update cron；TestCertAutoUpdateInstallsThirtyDayScheduleAndCleansLegacyCron 通过 |
| C15 | Fail2ban 系列 CLI | PARTIAL | P2 | - | 部分实现（PR #225）：模块列表/启停/自定义规则 CLI 已实现；旧参数/菜单审计待补；本轮不宣布关闭 |
| C16 | -tb/--traffic-blocker | FULL_EQUIVALENT | P2 | 6b40e41d | 已修复（6b40e41d）：新增 -tb/--traffic-blocker → xray block status 映射；卸载 purge 清理 traffic_blocker.json 与 block-* 备份；国家预设接受任意 2 位 ISO 代码（F21 夹具固定 geosite 仅含 cn 属测试数据限制，见 13）；TestLegacyTrafficBlockerFlagMapsToBlockStatus/TestPurgeRemovesTrafficBlockerStateAndBlockBackups 通过 |
| C17 | -l/--language | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| C18 | -n/-x 更新组件 | FULL_EQUIVALENT | P2 | - | 实测通过：legacy -x 映射到 update xray，验签/下载/校验/健康检查/回滚全链路通过；生产签名通道见 W02 |
| C19 | 配置变更快捷参数 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：新增 xray config edit --uuid5 与菜单入口，映射 -uu/--uuid-reset、-u/--update、-xa/-xe/--access-log/--error-log、-c、-f、fail2ban、--restore 等旧参数；TestLegacyFlagAliasesTranslate/TestConfigEditUUID5DerivesAndValidates 通过 |
| C20 | 统计 CLI | FULL_EQUIVALENT | P2 | - | 实测通过：stats query/reset 与 --watch 采样真实本地 Xray API，返回统计计数 |
| C21 | 信息与日志快捷参数 | FULL_EQUIVALENT | P2 | - | 实测通过：xray share/show/logs show error/access/--follow/legacy -xe 均按预期输出；shareUri 为真实 vless:// |
| C22 | 端口流量与 TCP 加速 | PARTIAL | P2 | - | 部分实现（PR #225）：iftop 封装 CLI 完成，待菜单与虚拟容器审计；本轮不宣布关闭 |
| C23 | 卸载与脚本自更新 | PARTIAL | P2 | - | 部分实现（PR #225）：--allow-major 已接线，非 TTY/退出码回归待补；本轮不宣布关闭 |
| C24 | 隐藏/内部参数与分阶段派发 | PARTIAL | P2 | - | 未修复：差异仍存在（本轮复审确认） |
| I01 | reality_nginx 方案 | FULL_EQUIVALENT | P1 | 985e3b12 | 已验证通过（985e3b12，原生宿主实测，非 VM/systemd）：真实 nginx 1.26.3（Debian stream 动态模块）+ xray 26.11.9 + 候选二进制 sandbox root 执行 reality-nginx；deploy verifyNginx 真实 nginx -t 通过（nginxVerified=true, validatorExit=0, rc=0）；修复 streamModule 读取 stderr/load_module 顺序；证据 evidence/p1-native-nginx-verification.log；VM 三系统矩阵见 13 L-02 |
| I02 | reality_standard 方案 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| I03 | reality_transport 方案 | FULL_EQUIVALENT | - | 41db2b30b | 通过：F02/F03/F07 + xray -test；Reality+ws+xhttp 生成 raw+ws+xhttp |
| I04 | reality_transport_nginx 方案 | FULL_EQUIVALENT | P1 | 985e3b12 | 已验证通过（985e3b12，原生宿主实测，非 VM/systemd）：reality-nginx + transport=xhttp 真实 nginx -t 通过（nginxVerified=true, validatorExit=0, rc=0），xray -test 通过；N05 实流验证同源 stream map；证据 evidence/p1-native-nginx-verification.log；VM 矩阵未执行见 13 L-02 |
| I05 | reality_balance_primary 方案 | FULL_EQUIVALENT | P1 | 985e3b12 | 已验证通过（985e3b12，原生宿主实测，非 VM/systemd）：reality-balance --role primary --backend 127.0.0.2:9444 真实 nginx -t（nginxVerified=true, validatorExit=0, rc=0）；真实 nginx stream 路由 example.com → 127.0.0.2:9444 TLS 握手成功、未知 SNI 被 03-isolate 拒绝(alert 112)；证据 evidence/p1-native-nginx-verification.log 与手工原始输出日志 |
| I06 | reality_balance_secondary 方案 | FULL_EQUIVALENT | P1 | 985e3b12 | 已验证通过（985e3b12，原生宿主实测，非 VM/systemd）：reality-balance --role secondary 生成配置 xray -test 通过（validatorExit=0）；启动真实 xray 26.11.9 进程监听 127.0.0.1:8443 成功；证据 evidence/p1-native-nginx-verification.log（N01/I06 段） |
| I07 | transport_nginx_tls 方案 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：TLS+Nginx 菜单可选 5 种传输并支持自动签发/已有证书/延后；TestMenuProtocolAndRealitySchemesCoverAllOptions/TestMenuInstallTypeOrderingAndCertificateModes 通过；真实 nginx/公网 ACME 仍见 13 |
| I08 | transport_only 方案 | FULL_EQUIVALENT | - | 41db2b30b | 通过：非法 listen 被拒绝且零写入；127.0.0.1 默认；F03 160 pass |
| I09 | 中转节点模式 | FULL_EQUIVALENT | P2 | - | 实测通过：本地 nginx stream 真实转发；CI 双容器验证主备端点转发、config edit 切换主备、异常节点 curl 失败+doctor rc=1 提示、docker restart 后 systemd 自动恢复（run 50645574829） |
| I10 | 传输组合 5 种 | FULL_EQUIVALENT | - | 41db2b30b | 通过：F02 183 pass（含 ws+xhttp 真实 inbounds/Nginx/xray -test 断言） |
| I11 | Reality 额外传输 reality_add_more | FULL_EQUIVALENT | - | 41db2b30b | 通过：share --inbound 0/1/2 = reality:8443 / ws:10000 none / xhttp:11000 none |
| I12 | Reality Nginx 前置与均衡决策 | PARTIAL | P2 | - | 未修复：差异仍存在（本轮复审确认） |
| I13 | 端口与路径默认规则 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：WS 路径 /<4-15hex>/、xHTTP 双路径、gRPC serviceName 随机；TestGenerateRandomDefaultPaths 通过；F02 173/0、F03 160/0 |
| I14 | 重装/保留配置/回滚 | FULL_EQUIVALENT | - | 41db2b30b | 通过：重装 adopt 后 metadata.transport 保持 ws+xhttp；config 保留且 xray -test 通过 |
| U01 | 查看用户（UUID/链接/二维码） | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| U02 | 添加用户 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：添加用户生成 UUIDv5 映射、Reality 自动 shortId(16hex)+spiderX 与 vision flow 并写 identity sidecar；F06 135/0、F07 95/0 |
| U03 | 删除用户 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：删除用户清理关联 shortId 与 sidecar 绑定；TestRemoveUserRemovesBoundShortID 与 F07 95/0 通过 |
| U04 | 多用户状态持久化 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| U05 | UUIDv5 映射（安装时） | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：安装/生成默认随机映射串派生 RFC4122 UUIDv5，支持自定义 ≤30；F06 夹具改为真实断言并 135 passed/0 failed；TestUUIDv5DefaultMatchesRFC4122Vector 通过 |
| U06 | 用户 email 默认/自定义 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| U07 | UUID 重置 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：user uuid/config edit --uuid5 重置并更新 sidecar；多用户按 Bash 语义（任一 inbound >1 client）拒绝；F06 135/0 通过 |
| U08 | 端口重置 | FULL_EQUIVALENT | P2 | - | 实测通过：xray config edit --port/--public-port 更新 nginx listen 与 metadata，nginxVerified=true |
| U09 | target 重置 | PARTIAL | P2 | - | 未修复：差异仍存在（本轮复审确认） |
| U10 | TLS 版本变更 | FULL_EQUIVALENT | P2 | - | 实测通过：xray tls --version 1.2+/1.3 正确修改 ssl_protocols 并 nginx -t 通过，非法值拒绝 |
| U11 | Reality shortId（含每用户独立） | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：自动 shortId 16hex，每用户独立生成/记录/删除联动；F07 95/0、TestNewShortIDIs16Hex、TestRemoveUserRemovesBoundShortID |
| U12 | Reality spiderX（含每用户独立） | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：每用户独立 spiderX 持久化到 identity sidecar 且 share 按用户绑定；F07 95/0、TestIdentityRoundTripIsPrivateAndImportsLegacy |
| U13 | 无批量增删/无按用户流量统计 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| P01 | ws/gRPC/xHTTP 路径 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| P02 | 内部监听端口 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| P03 | 主监听端口与内部端口变更 | FULL_EQUIVALENT | P2 | - | 实测通过：change set-inbound-port COMMITTED 并更新监听端口，config edit --listen 后 xray -test 通过 |
| P04 | 向现有配置添加传输 inbound | PARTIAL | P2 | - | 部分实现（PR #227）：config edit 新增 --add-transport（Reality 主入站保留并追加单传输）；TLS 追加与生成/share/apply 审计待补；本轮不宣布关闭 |
| P05 | 监听地址修改 | FULL_EQUIVALENT | - | 41db2b30b | 通过：not-an-ip/域名/带 zone 地址 rc=2 且不落盘；F03 160 pass |
| P06 | Reality serverNames | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| P07 | Reality 密钥（x25519） | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| P08 | UUID/email 修改 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| P09 | target/serverNames/privateKey/shortIds 联动修改 | PARTIAL | P2 | - | 未修复：差异仍存在（本轮复审确认） |
| P10 | minClientVer 自动修复 | FULL_EQUIVALENT | P2 | 6b40e41d | 已修复（6b40e41d）：adopt/保留旧配置时自动为缺失 minClientVer 的 Reality 客户端补 1.0.0（不覆盖已有值，写入迁移备份并告警）；TestEnsureMinClientVerAddsDefaultWithoutOverwritingExisting/TestExistingConfigIsAdoptedByDefault 通过 |
| P11 | 模式切换复用旧值 | FULL_EQUIVALENT | P2 | 68cb216ad | 已修复（68cb216ad）：--rewrite-config 模式切换复用旧 email/UUID/ws/grpc/xhttp path/serviceName，显式 --uuid/--email/--path 优先；TestRewriteConfigReusesIdentityFromExistingRuntime 通过 |
| N01 | 安装自定义预编译 Nginx | FULL_EQUIVALENT | P1 | 985e3b12 | 已验证通过（985e3b12，原生宿主实测，非 VM/systemd）：用真实 nginx 二进制构造离线预编译 artifact cache（manifest SHA256/binary_sha256/版本），IDLELEO_NGINX_CACHE 引导安装到 sandbox usr/local/nginx，真实 nginx -t 通过（nginxManaged=true, nginxVerified=true, validatorExit=0）；4 条合成 nginx.conf 警告见日志；证据 evidence/p1-native-nginx-verification.log |
| N02 | Nginx 更新与三层回滚 | FULL_EQUIVALENT | P2 | - | 实测通过：legacy -n 映射 update nginx，验签/下载、版本不匹配回滚且配置保留；生产签名通道见 W02 |
| N03 | Nginx systemd 与权限加固 | FULL_EQUIVALENT | P2 | - | 实测通过：真实 systemd PID1 容器安装 managed nginx/xray，service enabled+active、ExecStartPre nginx -t、端口监听、restart 后自动恢复；3/3 matrix job success（run 50645574809） |
| N04 | TLS Nginx 模板 | FULL_EQUIVALENT | - | 41db2b30b | TLS 模板生成单测通过；生成阶段强制 --cert/--cert-key 成对（rc=2 零写入） |
| N05 | Reality Nginx stream 模板 | FULL_EQUIVALENT | P1 | 985e3b12 | 已验证通过（985e3b12，原生宿主实测，非 VM/systemd）：真实 nginx 启动生成的 Reality stream map 配置，已知 SNI example.com TLSv1.3 握手成功（CONNECTION ESTABLISHED + CN=example.com），未知 SNI evil.example 被拒绝（TLS alert 112 unrecognized name）并写入 sni_error.log；证据 evidence/p1-native-nginx-verification.log |
| N06 | 自定义 Nginx 监听端口/重定向 | PARTIAL | P2 | - | 未修复：差异仍存在（本轮复审确认） |
| N07 | SNI Guard 策略三选一 | PARTIAL | P2 | - | 未修复：差异仍存在（本轮复审确认） |
| N08 | decoy 伪装站搭建 | MISSING | P2 | - | 未修复：功能缺失（本轮复审确认） |
| N09 | SNI Guard 端口冲突检查 | FULL_EQUIVALENT | P2 | - | 实测通过：config edit 使用保留端口 9403 被拒绝且 metadata 不变 |
| N10 | 重置 SNI Guard 策略 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| N11 | SNI Guard 默认值回填 | PARTIAL | P3 | - | 未修复：差异仍存在（本轮复审确认） |
| N12 | Nginx upstream 文件管理 | PARTIAL | P2 | - | 部分实现（PR #226）：.realityServers 列表/写入/删除/校验已覆盖；虚拟 nginx 待补；本轮不宣布关闭 |
| N13 | Nginx serverNames 文件管理 | PARTIAL | P2 | - | 部分实现（PR #226）：.wsServers/.grpcServers/.xhttpServers 通用管理器已覆盖；虚拟 nginx 待补；本轮不宣布关闭 |
| T01 | 已有自定义证书保留/删除 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：安装保留已有自定义证书并自动写 .user-managed；Issue/Renew 拒绝覆盖；TestMarkKeptCertificateCreatesUserManagedMarker/TestIssueRefusesUnmarkedExistingAndUserManaged 通过 |
| T02 | 原生 ACME 签发（lego） | PARTIAL | P2 | - | 部分实现（PR #225）：xray cert revoke 代码完成，Pebble 全闭环（含 revoke/clear/--takeover）待重跑，仿真；本轮不宣布关闭 |
| T03 | legacy acme.sh 回退 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：--legacy-acme-sh/IDLELEO_ACME_LEGACY 缺失时下载引导(get.acme.sh，可用 IDLELEO_ACME_SH_BOOTSTRAP_URL 覆盖)并执行 issue/install-cert，成功后 AdoptManaged；TestLegacyACMEShFallbackAdoptsManagedOwnershipAndProtectsCustomPair 通过；真实公网 CA 仍见 13 |
| T04 | Bash 无 DNS-01/EAB 选项 | FULL_BETTER | - | - | 本轮通过（Go 增强；公网/宿主限制见 13） |
| T05 | 域名与 A/AAAA 校验 | PARTIAL | P2 | - | 未修复：差异仍存在（本轮复审确认） |
| T06 | 公网 IP 选择/检测 | PARTIAL | P2 | - | 未修复：差异仍存在（本轮复审确认） |
| T07 | 证书状态 | FULL_EQUIVALENT | P2 | - | 实测通过：xray cert status 输出 notAfter/remainingDays，legacy -cs 映射一致 |
| T08 | 手动续期证书 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：renew/auto-update 拒绝覆盖 .user-managed 或无所有权标记的既有证书；acme/deploy/cli 回归通过 |
| T09 | 自动续期调度管理 | FULL_EQUIVALENT | P2 | - | 实测通过：schedule install 写入 jobs.json 与 systemd service/timer 并可重启；CI idleleo-schedule.timer enabled+active（run 50645574809） |
| T10 | 续期调度断言 | FULL_EQUIVALENT | P2 | 6b40e41d | 已修复（6b40e41d）：新增 schedule.AssertCertRenewalScheduler（零调度硬失败、多调度警告、旧 ssl_update 30 天窗口校验），TLS 菜单自动签发后自动写入 cert-renew 调度并断言；TestAssertCertRenewalSchedulerStatesAndFailures 通过；真实 systemd timer 运行仍见 13 L-01/L-11 |
| T11 | 证书所有权标记 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：生产流程写 .managed-by-idleleo/.user-managed 标记；Issue/AdoptManaged/MarkUserManaged 单测通过 |
| T12 | 清除证书文件 | FULL_EQUIVALENT | P2 | - | 实测通过：cert clear --dry-run --include-plan-sha256 非破坏并输出计划摘要 |
| T13 | 证书权限分层加固 | FULL_EQUIVALENT | P2 | - | 实测通过：conf/cert 目录 0750、文件 0640；CI 真实 root 下 owner/group 为 root:idleleo-nginx 与 idleleo-nginx:idleleo-nginx 全部通过（run 50645574809） |
| T14 | ssl_update.sh 定时续期 | FULL_EQUIVALENT | P2 | - | 实测通过：cert-renew 任务读取已部署证书并返回 ok，CI timer 生效；真实公网 CA 签发/续期仍受 T02 限制（见 13） |
| S01 | 防火墙基线同步(iptables) | FULL_EQUIVALENT | P2 | - | 实测通过：root 下 nft drop 规则真实阻断 netns 客户端、清理后恢复；net firewall apply/revert 与 iptables/ip6tables 基线一致（run 50645574799） |
| S02 | 托管端口协调 | FULL_EQUIVALENT | P2 | - | 实测通过：apply --tcp 18080 后 reconcile 18080→18443、status checks=present，revert 后 persisted=true 且 tcp=[]（run 50645574799） |
| S03 | IPv6 防火墙族 | FULL_EQUIVALENT | P2 | - | 实测通过：dual family 同时写入 ipv4/ipv6 规则，切回 ipv4 清除 ip6 规则，revert 与基线一致（run 50645574799） |
| S04 | Fail2ban 安装配置 | PARTIAL | P2 | - | 未修复：差异仍存在（本轮复审确认） |
| S05 | Nginx fail2ban jail 集 | FULL_EQUIVALENT | P2 | - | 实测通过：fail2ban install 写入 nginx-no-host/badbots/botsearch/tls-error jail、filter、manifest，fail2ban-client -t 与服务 active 通过（run 50645574799） |
| S06 | 渐进封禁策略 | FULL_EQUIVALENT | P2 | - | 实测通过：增量 local 配置写入并通过 fail2ban-client get 验证 bantime 生效（run 50645574799） |
| S07 | Fail2ban 管理菜单 | PARTIAL | P2 | - | 部分实现（PR #225）：fail2ban modules/module 启停 CLI + 回归测试通过；菜单入口与六语言提示待补；本轮不宣布关闭 |
| S08 | Fail2ban 模块启停 | PARTIAL | P2 | - | 部分实现（PR #225）：fail2ban rules add CLI + 校验/回滚测试通过；菜单入口待补；本轮不宣布关闭 |
| S09 | 查看封禁与快速解封 | FULL_EQUIVALENT | P2 | - | 实测通过：netns 客户端 IP 触发 nginx-no-host 自动 ban，f2b 链生效，198.51.100.88 被封而 .89 与宿主不受影响；fail2ban banned/unban 可解除（run 50645574799） |
| S10 | Fail2ban 信任 IP 增删 | FULL_EQUIVALENT | P2 | - | 实测通过：trust add/del 写入 zzz-idleleo-trust.local 且 live ignoreip 同步增减（run 50645574799） |
| S11 | Fail2ban 自定义规则 | PARTIAL | P2 | - | 部分实现（PR #225）：自定义规则写入与 validator 拒绝测试通过；菜单入口与 i18n 待补；本轮不宣布关闭 |
| S12 | Fail2ban 服务控制/状态/卸载 | FULL_EQUIVALENT | P2 | - | 实测通过：fail2ban status 显示受管 jail，uninstall 清理 manifest/配置后服务仍 active（run 50645574799） |
| S13 | 流量拦截菜单（4 规则类） | PARTIAL | P2 | - | 真实完整 GeoData（Loyalsoldier geoip.dat 16694876B/geosite.dat 11869720B）+ 真实 xray 26.11.9：ads/bittorrent/private-ip 三项与 17 条 owned 规则 dry-run 生成成功；block apply 因 geosite:ru 等标签在当前真实 geosite.dat 中不存在被 xray -test 拒绝（exit 23），与 Bash traffic_blocker.sh 的 geosite:<cc> 规则同源限制；geoip:ru/ir/cn 与 geosite:cn/category-ads-all xray -test 通过 |
| S14 | 国家/地区拦截 | PARTIAL | P2 | - | 真实完整 GeoData + xray 26.11.9：Go 接受 cn/ru/ir/kp/gb/au/tr 并写入 17 条规则（dry-run 成功）；geoip 预设 ru/ir 通过 xray -test，但当前真实 geosite.dat 仅 cn/category-ads-all 通过，geosite:ru/ir/kp/gb/au/tr 被 xray -test 拒绝（与 Bash 相同 geosite:<cc> 写法）；非 cn 国家拦截需自定义规则或上游数据支持 |
| S15 | 拦截配置改写与回滚 | FULL_EQUIVALENT | P2 | 6b40e41d | 已修复（6b40e41d）：卸载 purge 清理 traffic_blocker.json 与 block-* 改写备份，避免残留；TestPurgeRemovesTrafficBlockerStateAndBlockBackups 通过 |
| S16 | TCP 加速 | FULL_EQUIVALENT | P2 | - | 实测通过：真实内核 tcp status/plan/apply --confirm 切到 bbr+fq，无 --confirm 拒绝；sysctl -p 重放后保持；rollback 恢复 cubic/fq_codel 并删托管文件，二次 rollback 幂等（run 50644614616） |
| S17 | 服务器测速 | FULL_EQUIVALENT | P2 | - | 实测通过：对本地真实 HTTP 源测速，bytes=65536*2、samplesMbps/downMbps 字段正确 |
| G01 | GeoData 原生刷新 | FULL_EQUIVALENT | P2 | 6b40e41d | 已修复（6b40e41d）：GeoData 刷新在提交前用临时 stage 目录运行 xray run -test（XRAY_LOCATION_ASSET 指向 stage），失败不落盘且旧资产逐字节保留，提交/元数据失败回滚；TestValidateStagedRunsXrayTestWithStagedAssets/TestGeodataJobPrevalidatesWithXrayAndRollsBackOnFailure 通过；F16 96/0 |
| G02 | GeoData 旧版迁移 | FULL_EQUIVALENT | P2 | 6b40e41d | 已修复（6b40e41d）：新增旧 /usr/local/share/xray 迁移（普通文件合并、冲突保留备份、旧路径改软链，非普通条目不动旧树），并在 geodata-refresh 前执行；TestMigrateLegacyDirMovesAndLinksWithBackupOnConflict/TestGeodataJobMigratesLegacyDirectoryBeforeRefresh 通过；F16 96/0 |
| G03 | 刷新 GeoData 菜单 | FULL_EQUIVALENT | P2 | - | 实测通过：从官方 release 下载真实 geosite/geoip 并核对 sha256sums，schedule run geodata-refresh 安装后文件字节一致且 xray -test 通过 |
| G04 | GeoData 状态/远端版本/校验/备份 | FULL_EQUIVALENT | P2 | 6b40e41d | 已修复（6b40e41d）：解析不可变 release tag（默认 GitHub latest 重定向/自定义镜像末段），成功写入 Bash 兼容 conf/xray/geo_version.json（geo_versions 双资产并保留既有键），失败/校验失败不写；TestResolveVersionPinsCustomPathAndMetadataPreservesKeys/TestGeodataJobPrevalidates 通过；F16 96/0 |
| G05 | Xray 流量统计开关 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：stats enable/disable/repair-listen/reset 写入/移除 stats/api/policy 并强制 api.listen=127.0.0.1:10085，事务+回滚；TestStatsEnableRepairDisable 通过 |
| G06 | stats API api.listen 自动修复 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：stats repair-listen 检测缺失 api.listen 并补 127.0.0.1:10085 后重载，CLI/菜单提供入口；TestStatsEnableDisableAndRepairCLI/TestStatsEnableRepairDisable 通过 |
| G07 | 统计助手脚本与 CLI | FULL_EQUIVALENT | P2 | - | 实测通过：stats enable/disable/repair-listen 写入/移除 api/stats/policy 并可实时查询 |
| G08 | 基础信息/分享/二维码/Clash | PARTIAL | P2 | - | 未修复：差异仍存在（本轮复审确认） |
| G09 | 实时访问/错误日志 | FULL_EQUIVALENT | P2 | - | 实测通过：logs show --kind error/access 读取真实日志，legacy -xe 映射 follow |
| G10 | 端口实时流量(iftop) | PARTIAL | P2 | - | 部分实现（PR #225）：iftop 封装 CLI 完成，待环境依赖审计；本轮不宣布关闭 |
| G11 | 清理日志与 logrotate | FULL_EQUIVALENT | P2 | - | 实测通过：logrotate enable/disable 写删配置与 dropin，真实 logrotate -d 通过；CI systemd 容器 logrotate.timer 启用且强制 rotate 成功（run 50645574809） |
| G12 | 备份托管文件 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：备份范围扩为 etc/idleleo/{conf,cert,v1,info,alerts,acme,schedule,scripts}、usr/local/nginx、xray/idleleo 二进制、systemd 单元、root crontab、$HOME/.acme.sh 与白名单 usr/local/share/xray symlink；TestBackupScopeCoversHostAssetsAndRestoreHardens 通过 |
| G13 | 恢复托管文件 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：restore 强制 --yes，权限下限加固、白名单 symlink 校验、旧清单文件清理纳入事务回滚；TestBackupScopeCoversHostAssetsAndRestoreHardens/TestVerifyRejectsDisallowedSymlink 通过 |
| G14 | 完全卸载 | PARTIAL | P2 | - | 未修复：差异仍存在（本轮复审确认） |
| G15 | 卸载 Xray/Nginx 细节 | FULL_EQUIVALENT | P2 | - | 实测通过：uninstall 默认保留配置并移除二进制/单元/metadata；--purge 同时移除配置 |
| G16 | 遗留 XTLS 检测拒绝 | FULL_EQUIVALENT | P2 | 6b40e41d | 已修复（6b40e41d）：adopt/保留旧配置检测遗留 XTLS（xtlsSettings/security=xtls/非 vision 的 xtls flow）并拒绝，明确原因/影响未改动/下一步重装，保留 Reality vision；TestAdoptRuntimeRejectsLegacyXTLSWithActionableError 通过 |
| W01 | 脚本自更新 | PARTIAL | P2 | - | 未修复：差异仍存在（本轮复审确认） |
| W02 | 远端元数据信任 | FULL_EQUIVALENT | P2 | - | 仿真环境单 Ed25519 临时密钥闭环（密钥不入库，已清理，SPKI SHA256 59221067b5c2c7305c48c98b1e76447c87034efc1b3f83ac005d87f60efa97bf）：sign_json 语义签名 manifest→update apply 0.2.1 applied（sha256 校验/健康检查/state 写入）→篡改 version 拒签且二进制不变→坏二进制 health 失败 rolled-back 还原 0.2.1→降级 0.2.0 refused-downgrade→status 一致；生产私钥长期托管为发布流程决策 |
| W03 | 每日自动更新 cron | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：自动更新任务聚合 Go+Xray+Nginx，支持组件独立 manifest URL 与失败降级记录；旧 cron 默认接管、bridge 显式保留；schedule/componentupdate 回归通过 |
| W04 | Xray 更新与回滚 | FULL_EQUIVALENT | P2 | - | 实测通过：Ed25519 签名 manifest 验签、下载、sha256 校验、reinstall/update、健康失败回滚；生产锚拒绝外部签名；生产信任锚/签名通道本身仍见 W02 |
| W05 | Xray 安装/版本收敛 | FULL_EQUIVALENT | P2 | - | 实测通过：metadata 记录 engineVersion/runtimeSha256，重装后 runtimeSha 一致且保留 config（preservedConfig） |
| W06 | Nginx/中转更新 | FULL_EQUIVALENT | P2 | - | 实测通过：relay nginx 更新保留 relay-stream.conf 且 nginx -t 通过；CI 中转容器 systemd 重启后恢复（run 50645574829） |
| W07 | Rill 状态显示 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| W08 | Rill 工作模式切换 | FULL_EQUIVALENT | P2 | - | 虚拟环境（arm64 Ubuntu24.04 systemd 容器，真实 canonical 1.10.0 bundle/native zig 资产）idleleo rill mode normal/safe-disabled/observe-only --container：config.json mode 依次变更，systemd rill-xray-agent-agent active→inactive→active，runtime 保持 active；rill verify exitCode=0 |
| W09 | Rill 校验与诊断 | FULL_EQUIVALENT | P2 | - | 真实 1.10.0 runtime 容器内 rill verify（manage verify-live）通过、diagnose 返回 HEALTHY/status healthy/observation fresh/timeline available、timeline integrity=valid、rillml status supported=true、rill status installed/active/observe-only/observationAgeSeconds=43 |
| W10 | Rill 安装/修复 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：Rill 安装/升级读取本地 canonical pin/kit，校验 bundle+native helper SHA256，剥离 RILL_*/IDLELEO_RILL_*/DESTDIR 环境覆盖；TestInstallVerifiesPinAndSanitizesEnv/TestInstallRejectsTamperedBundleAndHelperAndConflictingSHA 通过 |
| W11 | Rill 两阶段卸载 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：两阶段卸载 prepare(intent+observe-only 冻结)→commit(卸载+purge)/abort 保留诊断；TestUninstallTwoPhaseAndPurge/TestPrepareUninstallFailsClosedOnCorruptConfig 通过 |
| W12 | RillML 管理子菜单 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：RillML 子菜单与 CLI 状态/安装/升级/重装/回滚委托已安装二进制；TestRillMLDelegatesToInstalledBinary 通过 |
| W13 | Rill 路由辅助/自治 | FULL_EQUIVALENT | P2 | - | 真实 1.10.0 runtime：rill route-stage assist/observe 生效并写 config routeStage；auto status 显示 boundedAutoAllowed=false/effective=false；auto confirm 被 native manager 拒绝（exit 64，capabilities boundedAuto.released=false 所致，符合发布契约）；auto revoke、fuse-ack 成功；verify 仍 exitCode=0 |
| W14 | Rill 原生运行时 systemd 资产 | FULL_EQUIVALENT | P2 | - | 真实 1.10.0 bundle rill_xray_agent_install.sh 在 arm64 systemd 容器安装成功：native zig 10 个二进制/implementation.json(target aarch64-linux-musl, buildCommit 193f26a4)、systemd 7 单元加载（runtime/agent active，apply/auto-evaluate/xray-observe path/timer waiting），verify-live 通过；--upgrade 保留 mode=normal 与 RillML |
| W15 | Rill 信任 pin/原生 helper 合约 | FULL_EQUIVALENT | P1 | 41db2b30b | 已修复（41db2b30b）：pin 校验 bundle/native helper SHA、拒绝冲突 --bundle-sha256、环境隔离；已同步 PR #202 canonical 1.0.1 的 pin/bundle/helper；#200 RillML 1.10 合并顺序仍见 R10 |
| W16 | Rill 主机生命周期钩子 | FULL_EQUIVALENT | P2 | - | 真实 1.10.0 生命周期：install→verify 通过；--upgrade 保留工作模式 normal 且 RillML 未变更；idleleo rill uninstall 无 --yes 拒绝(rc=1)，--yes 成功移除 /opt/rill-xray-agent/bin 并使 runtime/agent inactive；重新 install 成功且 verify exitCode=0 |
| W17 | Go 调度器安装 | FULL_EQUIVALENT | P2 | - | 实测通过：install.sh ensure_go_schedule_installed 传入相对路径与正确 flags，生成 jobs/units/alert；CI timer enabled+active（run 50645574809） |
| R01 | Docker 镜像构建 | FULL_EQUIVALENT | P2 | - | 实测通过：docker build 成功；镜像 entrypoint/cmd/healthcheck/ports、idleleo/xray/nginx 版本、build_versions、符号链接与状态目录（含修复后 /usr/local/share/xray 与 geo 数据）全部断言通过（run 50645574793） |
| R02 | Docker entrypoint 模式 | FULL_EQUIVALENT | P2 | - | 实测通过：entrypoint idleleo/start/exec 模式；container status/up/down、写入门禁拒绝、幂等、watchdog 自动重启被杀 xray、SIGTERM 清理退出全部通过（run 50645574793） |
| R03 | Docker Compose | FULL_EQUIVALENT | P2 | - | 实测通过：compose config 断言 host 网络/NET_ADMIN/TZ/11 个状态卷/2CPU 512M/logging；真实 up 容器 healthy、inspect 字段一致、down -v 清理含卷（run 50645574793） |
| R04 | 辅助脚本安装 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| R05 | Rill 脚本集 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| R06 | 发布/CI 辅助脚本 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| R07 | Go 打包/发布引导 | PARTIAL | P2 | - | 未修复：差异仍存在（本轮复审确认） |
| R08 | 配置模板 | FULL_EQUIVALENT | - | - | 本轮通过（与基线一致） |
| R09 | 多语言资源 | FULL_EQUIVALENT | - | - | i18n 自动审计：1582 条×6 语言，0 缺失/0 空/0 真占位符错误；216 PTY 0 溢出/0 替换符 |
| R10 | 仓库契约产物 | FULL_EQUIVALENT | P1 | 5889e603 | main@5889e603 已并入 #200/#202：RILL_CANONICAL_PIN.json schemaVersion 2 bundleSha256 c1122311…a9（实测 assets/rill-xray-agent-xray-bundle.tar.gz 匹配）、canonicalCommit e848ed00…、canonicalDigest cef02ddd…、nativeHelpers 三 triple sha256；PROVENANCE rillMl 1.10.0 reviewedCommit 9dc3dabb…、xray reviewedCommit 1b9ea57c…、hostContractDigest 01fa937c…；python3 scripts/verify_rill_host_contract.py PASS；真实 1.10.0 bundle 已在 systemd 容器安装验证，R10 关闭 |
| R11 | 环境变量行为开关 | PARTIAL | P3 | - | 未修复：差异仍存在（本轮复审确认） |
| R12 | 持久化文件与字段 | PARTIAL | P2 | - | 未修复：差异仍存在（本轮复审确认） |
| GO01 | DNS-01 exec 钩子（--dns-hook/--dns-provider exec） | FULL_BETTER | P3 | - | 本轮通过（增强）；环境限制项见 13 |
| GO02 | DNS-01 RFC2136 动态更新（TSIG/zone/resolver） | FULL_BETTER | P3 | - | 本轮通过（增强）；环境限制项见 13 |
| GO03 | ACME EAB（ZeroSSL/私有 CA） | FULL_BETTER | P3 | - | 本轮通过（增强）；环境限制项见 13 |
| GO04 | 事务日志/更新锁/崩溃恢复 | FULL_BETTER | P3 | - | 本轮通过（增强）；环境限制项见 13 |
| GO05 | Go 自更新签名通道（Ed25519 清单） | FULL_BETTER | P2 | - | 本轮通过（增强）；环境限制项见 13 |
| GO06 | 原生 TCP BBR+fq 计划/确认/回滚 | FULL_BETTER | P2 | - | 本轮通过（增强）；环境限制项见 13 |
| GO07 | 声明式调度器（systemd timer） | FULL_BETTER | P2 | - | 本轮通过（增强）；环境限制项见 13 |
| GO08 | Go bridge prepare/audit/activate/deactivate 与回滚 | FULL_BETTER | P2 | 41db2b30b | bridge 单测通过（ACME 交接路径修正）；真实 Bash→Go 迁移未端到端（UNVERIFIED 范围见 08） |
| GO09 | 机器可读 JSON 输出与统一退出码 | FULL_BETTER | P3 | - | 本轮通过（增强）；环境限制项见 13 |
| GO10 | doctor / ops summary / status 诊断聚合 | FULL_BETTER | P3 | - | 本轮通过（增强）；环境限制项见 13 |
| GO11 | 备份清单 SHA256/篡改检测与恢复事务 | FULL_BETTER | P2 | 41db2b30b | 单测通过：acme/schedule 纳入备份、EXDEV 恢复回退；场景 verify 篡改拒绝/恢复 dry-run 通过 |
| GO12 | 容器根目录/沙箱安全模式（--root marker/--container） | FULL_BETTER | P3 | - | 本轮通过（增强）；环境限制项见 13 |
