# 02 — Bash 功能清单（独立考古，171 项）

> 来源：由独立审计角色 A 直接从 `install.sh` 源码考古（先于/独立于 Go 对齐报告），基准 A=`v3.3.6` (fc0db5a9) 与 B=`main` (4b69b607)，并对未合并 PR #200/#202 标注边界。
> 审计负责人抽检了菜单/入口/源码定位与关键默认行为；**每一项均可在下表追溯到 Bash 源码函数与行号**。禁止合并简化为粗粒度条目。
> 机器可读原始清单（含 Go 对照）见 `04-FEATURE-PARITY-MATRIX.csv` / `.json`。

## 1. 方法与范围

- 主脚本：`install.sh`（基准 A 与 B 各 527 个函数；B 相对 A 新增/变更 35 个函数，含 `idleleo_go_*` 桥接、native ACME、native Rill payload、证书所有权等）。
- 提取维度：交互菜单、CLI 参数（含隐藏参数/环境变量）、安装模式、用户管理、参数变更、Nginx/SNI、证书、网络与安全、数据与备份、更新与 Rill、平台/交付（脚本/Docker/元数据/平台脚本）。
- 基线标注（原始考古标签，逐项保留）：`A+B` = 稳定版与 main 均有（同源）；`A+BR` / `A+BR/M` = 稳定版有、main 有修订/扩展（BR=main 修订，M=main 增补）；`B-only` = 仅 main 新增（不含 v3.3.6）；`B+BR` / `BR/M` = main 侧修订/扩展标记；未合并 PR #200/#202 相关内容另在 06/13 单列，不并入稳定版通过计数。详细差异以“Bash 源码位置”与 04/06 说明为准。
- 下表的“基线来源”列与矩阵 CSV 一致；分类数量由清单自动统计。

## 2. 分类统计

| 分类 | 条目数 |
|---|---:|
| 菜单与导航 | 20 |
| CLI 参数与入口 | 24 |
| 安装模式 | 14 |
| 用户管理 | 13 |
| 连接参数 | 11 |
| Nginx/SNI | 13 |
| 证书/ACME | 14 |
| 网络与安全 | 17 |
| 数据与备份 | 16 |
| 更新与 Rill | 17 |
| 平台与交付 | 12 |
| **合计** | **171** |

## 3.1 菜单与导航（20 项）

| 编号 | 功能名称 | Bash 入口/命令 | Bash 源码位置 | Bash 默认行为/参数/配置项 | 基线 |
|---|---|---|---|---|---|
| M01 | 主菜单（1-9/0） | 无参启动 install.sh | install.sh:menu:L17409 (v336 同源) | 9 项主菜单：安装向导/配置变更/查看信息/Xray-TLS/更新向导/其他选项/备份恢复/语言/Rill/0 退出；默认入口 | A+B |
| M02 | 中转角色专用主菜单 | node_role=relay 自动进入 | install.sh:menu:L17412,menu_relay_main:L12838 | 中转节点主菜单替换普通菜单：信息/改后端/改监听端口/服务/更新/后端测试/错误日志/语言/删除/退出 | A+B |
| M03 | 安装向导二级菜单 | 主菜单 1 | install.sh:menu_install:L17072 | 1 Reality / 2 ws-gRPC-xHTTP / 3 中转节点 | A+B |
| M04 | Reality 部署三级菜单 5 方案 | 主菜单 1->1 | install.sh:menu_install_reality:L16840 | Reality+Nginx / 标准 Reality / Reality+传输 / Reality+传输+Nginx / 负载均衡 | A+B |
| M05 | Reality 负载均衡角色菜单 | 1->1->5 | install.sh:menu_install_reality_balance_role:L16934 | 1 主节点带 Nginx / 2 次级仅 Reality 后端 | A+B |
| M06 | 传输安装三级菜单 | 1->2 | install.sh:menu_install_transport:L17010 | 1 Nginx+TLS 推荐 / 2 ONLY 无 Nginx/TLS（默认 127.0.0.1） | A+B |
| M07 | 传输协议四级菜单 5 组合 | 1->2->(1/2) | install.sh:menu_choose_transport:L16815;transport_choose:L3266 | 1 ws / 2 gRPC / 3 xHTTP / 4 ws+xHTTP / 5 ws+gRPC+xHTTP | A+B |
| M08 | 配置变更二级菜单 | 主菜单 2 | install.sh:menu_config:L17159 | 1 用户管理 / 2 连接配置变更 / 3 Nginx 配置 | A+B |
| M09 | 用户管理三级菜单 | 2->1 | install.sh:menu_user_management:L17097 | 1 查看用户 / 2 添加用户 / 3 删除用户 | A+B |
| M10 | 连接配置变更三级菜单 | 2->2 | install.sh:menu_connection_config:L17117 | 1 UUIDv5映射串 / 2 端口 / 3 target / 4 TLS 版本 / 5 SNI Guard | A+B |
| M11 | Nginx 配置三级菜单 | 2->3 | install.sh:menu_nginx_config:L17141 | 1 负载均衡 upstream 文件 / 2 serverNames 文件 | A+B |
| M12 | 查看信息三级菜单 | 主菜单 3 | install.sh:menu_information:L17179 | 1 安装信息(链接/二维码/Clash) / 2 实时访问日志 / 3 实时错误日志 / 4 端口实时流量(iftop) | A+B |
| M13 | 服务与证书菜单 | 主菜单 4 | install.sh:menu_service_and_certificate:L17243;menu_service_management:L17201;menu_certificate_management:L17223 | 1 服务(重启/启动/停止/状态) / 2 证书(状态/手动续期/自动续期) | A+B |
| M14 | 更新向导菜单 | 主菜单 5 | install.sh:menu_update:L17261 | 1 更新脚本 / 2 更新 Xray / 3 更新 Nginx / 4 配置自动更新 | A+B |
| M15 | Xray 流量统计子菜单 | 6->3 | install.sh:menu_xray_stats:L17283;xray_status_add:L11587 | 状态+1 开关统计/2 查看/3 重置/4 实时监控；检测 .stats 与 .api.listen | A+B |
| M16 | 其他工具菜单 7 项 | 主菜单 6 | install.sh:menu_tools:L17317 | 1 TCP 加速 / 2 Fail2ban / 3 Xray 统计 / 4 流量拦截 / 5 清日志 / 6 测速 / 7 刷新 GeoData | A+B |
| M17 | 备份恢复与卸载菜单 | 主菜单 7 | install.sh:menu_backup_and_uninstall:L17345 | 1 备份 / 2 恢复 / 3 清除证书 / 4 卸载；破坏性操作需二次确认 | A+B |
| M18 | Rill 菜单与未安装回退菜单 | 主菜单 9 / --rill-agent | install.sh:menu:L17440,rxa_menu:L1500; scripts/rill_xray_agent_manager.sh:rxa_menu:L747 | 未装时显示安装提示；已装进入 AI 判断引擎/RillML/模式/诊断/卸载完整管理菜单 | A+B |
| M19 | 主菜单顶部状态块 | 每次重绘 | install.sh:menu_main_header:L17367; manager rxa_refresh_summary:L474 | 模式/语言/版本状态/Xray-Nginx 运行/本地连通/Rill 健康/状态/运行时/路由/RillML | A+B |
| M20 | 语言切换（6 语言） | 主菜单 8 / -l | install.sh:menu_action:L16806,set_language:L14929,init_language:L2726 | zh_CN/en/fr/ru/fa/ko，持久化 UI 语言 | A+B |

## 3.2 CLI 参数与入口（24 项）

| 编号 | 功能名称 | Bash 入口/命令 | Bash 源码位置 | Bash 默认行为/参数/配置项 | 基线 |
|---|---|---|---|---|---|
| C01 | -h/--help | -h, --help | install.sh:show_help:L14638,early:L17567 | 不联网不要求 root，直接打印帮助并 exit 0 | A+B |
| C02 | -1/--install-tls | -1 --install-tls | install.sh:list:L14472 | 进入 Nginx+ws/gRPC/xHTTP+TLS 安装 | A+B |
| C03 | -2/--install-reality | -2 --install-reality | install.sh:list:L14477 | 进入 Reality 安装 | A+B |
| C04 | -3/--install-none | -3 --install-none | install.sh:list:L14482 | 进入无 Nginx/TLS 仅传输安装（警告确认） | A+B |
| C05 | --install-relay | --install-relay | install.sh:list:L14495 | 进入中转节点安装（无 Xray） | A+B |
| C06 | -4/--install-xtls | -4 --install-xtls | install.sh:list:L14503 | 历史 XTLS 入口：打印取消并返回 1（帮助中不列） | A+B |
| C07 | -5/--add-upstream | -5 --add-upstream | install.sh:list:L14508,nginx_upstream_server_set:L4811 | 编辑 ws/grpc/xhttp/reality 负载均衡 upstream 文件 | A+B |
| C08 | -6/--add-servernames | -6 --add-servernames | install.sh:list:L14511,nginx_servernames_server_set:L4854 | 编辑 Reality+Nginx 的 .serverNames 文件 | A+B |
| C09 | -sg/--sni-guard | -sg --sni-guard | install.sh:list:L14514,reset_sni_guard_policy:L6845 | 重新选择 SNI Guard 策略并重写 stream 配置 | A+B |
| C10 | -au/--auto-update | -au --auto-update | install.sh:list:L14517,auto_update:L7929 | 切换每日 01:00 auto_update.sh cron | A+B |
| C11 | -c/--clean-logs | -c --clean-logs | install.sh:list:L14520,clean_logs:L9836 | 截断日志并可配置 logrotate | A+B |
| C12 | -cs/--cert-status | -cs --cert-status | install.sh:list:L14523,check_cert_status:L9517 | 仅 TLS 模式显示证书状态/有效期（main 用 x509 日期） | A+BR |
| C13 | -cu/--cert-update | -cu --cert-update | install.sh:list:L14526,cert_update_manuel:L9577 | 手动续期证书并重启服务；拒绝覆盖 .user-managed | A+BR |
| C14 | -cau/--cert-auto-update | -cau --cert-auto-update | install.sh:list:L14529,acme_cron_update:L9385 | 检查/清理旧 ssl_update cron 并报告续期调度 | A+BR |
| C15 | Fail2ban 系列 CLI | -f/--set-fail2ban; --fail2ban-list;-unban;-trust-add;-trust-del | install.sh:list:L14532-14546,set_fail2ban:L9644,set_fail2ban_cli:L9708; scripts/fail2ban_manager.sh:mf_cli:L1199 | 安装/状态/解封/信任 IP 增删 | A+B |
| C16 | -tb/--traffic-blocker | -tb --traffic-blocker | install.sh:list:L14547,set_traffic_blocker:L9684 | 进入流量拦截规则菜单 | A+B |
| C17 | -l/--language | -l --language | install.sh:list:L14553,set_language:L14929 | 切换 UI 语言 | A+B |
| C18 | -n/-x 更新组件 | -n/--nginx-update;-x/--xray-update | install.sh:list:L14556,L14579,L14628;nginx_update:L7756,xray_update:L6263 | 更新 Nginx/Xray（含自动模式标志） | A+B |
| C19 | 配置变更快捷参数 | -p/--port-reset;-t/--target-reset;-tls/--tls;-uu/--uuid-reset | install.sh:list:L14560,L14608,L14614,L14617;reset_port:L10961,reset_target:L11152,tls_type:L10883,reset_UUID:L10942 | 端口/target/TLS 版本/UUID 重置 | A+B |
| C20 | 统计 CLI | --stats [--json]; --stats-reset [--yes]; --stats-watch [秒] | install.sh:list:L14567-14574,xray_stats_cli:L11671; scripts/xray_stats.sh:usage:L32 | 读取/重置/实时监控流量统计；exit 0-5,130 | A+B |
| C21 | 信息与日志快捷参数 | -s/--show;-xa/--xray-access;-xe/--xray-error; 隐藏 --access-log/--error-log | install.sh:list:L14602-14626;dispatch_pure_readonly_command:L17492 | 显示信息/链接或 tail 实时日志；-s 需 root | A+BR |
| C22 | 端口流量与 TCP 加速 | -pt/--port-traffic;-tcp/--tcp | install.sh:menu_action:L16690,bbr_boost_sh:L11750 | iftop 按端口监控；main 的 -tcp 委托 idleleo tcp | A+BR |
| C23 | 卸载与脚本自更新 | --purge/--uninstall;-u/--update [--yes] [--allow-major] | install.sh:list:L14576-14593;update_sh:L14069 | 卸载/自更新；跨 minor 需 --allow-major；非 TTY 需 --yes | A+B |
| C24 | 隐藏/内部参数与分阶段派发 | --backup/--restore/--service-*; --rill-agent-*; --internal-* | install.sh:17471-17549,17567-17683;dispatch_pure_readonly_command:L17492,dispatch_offline_root_mutation_command:L17514 | 只读/离线 root 变更/在线 root 变更三阶段；Go 元数据模式下拒绝 Bash 变更 | BR/M |

## 3.3 安装模式（14 项）

| 编号 | 功能名称 | Bash 入口/命令 | Bash 源码位置 | Bash 默认行为/参数/配置项 | 基线 |
|---|---|---|---|---|---|
| I01 | reality_nginx 方案 | 1->1->1 | install.sh:apply_install_profile:L3194 | Reality+Nginx 前置保护，无额外传输，无负载均衡 | A+B |
| I02 | reality_standard 方案 | 1->1->2 | install.sh:apply_install_profile:L3204 | 直连 Reality，无 Nginx | A+B |
| I03 | reality_transport 方案 | 1->1->3 | install.sh:apply_install_profile:L3212 | Reality + 可选 ws/gRPC/xHTTP，无 Nginx | A+B |
| I04 | reality_transport_nginx 方案 | 1->1->4 | install.sh:apply_install_profile:L3219 | Reality + 可选传输 + Nginx | A+B |
| I05 | reality_balance_primary 方案 | 1->1->5->1 | install.sh:apply_install_profile:L3226 | Nginx 前置 + Reality 主节点上游 | A+B |
| I06 | reality_balance_secondary 方案 | 1->1->5->2 | install.sh:apply_install_profile:L3235 | 仅 Reality 后端，供主节点反代 | A+B |
| I07 | transport_nginx_tls 方案 | 1->2->1 | install.sh:apply_install_profile:L3244 | Nginx+TLS + 所选传输（443） | A+B |
| I08 | transport_only 方案 | 1->2->2 / -3 | install.sh:apply_install_profile:L3251 | 无 Nginx/TLS 仅传输，默认监听 127.0.0.1 | A+B |
| I09 | 中转节点模式 | 1->3 / --install-relay | install.sh:install_nginx_relay:L12654,relay_wizard:L12401,menu_install_relay:L12909 | 仅 Nginx stream 单目标 TCP 转发；无 Xray；独立菜单/更新/卸载 | A+B |
| I10 | 传输组合 5 种 | 向导第四级 | install.sh:transport_choose:L3266,menu_choose_transport:L16815,transport_qr:L3449 | ws / gRPC / xHTTP / ws+xHTTP / ws+gRPC+xHTTP | A+B |
| I11 | Reality 额外传输 reality_add_more | Reality 安装提示 / reality_add_more=on | install.sh:xray_reality_add_more_choose:L3376,xray_reality_add_more:L8587 | 增加额外 loopback ws/gRPC/xHTTP inbound | A+B |
| I12 | Reality Nginx 前置与均衡决策 | Reality 安装提示 | install.sh:reality_nginx_add_fq:L6891 | 推荐前置 Nginx；负载均衡主节点强制 Nginx | A+B |
| I13 | 端口与路径默认规则 | 安装提示 | install.sh:port_set:L3160,ws_inbound_port_set:L3477,grpc_inbound_port_set:L3501,xhttp_inbound_port_set:L3526,ws_path_set:L4373,grpc_path_set:L4411,xhttp_path_set:L4449,validate_reality_reserved_ports:L3109 | 主端口 443；ws/grpc 10000-10999；xhttp 11000-11999；路径随机 4-15；Reality 保留端口 9403/9404/9444 | A+B |
| I14 | 重装/保留配置/回滚 | 已存在配置时重新安装 | install.sh:old_config_exist_check:L8621,old_config_input:L8786,reinstall_edit_menu:L8887; menu_action:L16567-16621 | 保留配置重装或模板重建；预先备份；失败回滚；拒绝 XTLS/relay 混用 | A+B |

## 3.4 用户管理（13 项）

| 编号 | 功能名称 | Bash 入口/命令 | Bash 源码位置 | Bash 默认行为/参数/配置项 | 基线 |
|---|---|---|---|---|---|
| U01 | 查看用户（UUID/链接/二维码） | 2->1->1 | install.sh:show_user:L11178,generate_vless_link:L10175 | 按 inbound 选择用户，显示 email/UUID/VLESS 链接/二维码 | A+B |
| U02 | 添加用户 | 2->1->2 | install.sh:add_user:L11295,menu_action:L16660 | 停服务/选 inbound/生成 email-UUID/追加 client/multi_user=yes/重启；查重 | A+B |
| U03 | 删除用户 | 2->1->3 | install.sh:remove_user:L11394,menu_action:L16666 | 列出编号 email，删除 client 及关联 Reality shortId；禁止删主用户 | A+B |
| U04 | 多用户状态持久化 | .multi_user | install.sh:xray_conf_add:L8465 | 以 Xray 配置为真源；install_config 记录 multi_user；模板重建清空 | A+B |
| U05 | UUIDv5 映射（安装时） | 安装提示 / menu 2->2->1 | install.sh:UUID_set:L4509,UUIDv5_tranc:L4876 | 默认随机映射串→UUIDv5；可选自定义 ≤30 字符 | A+B |
| U06 | 用户 email 默认/自定义 | 安装提示 | install.sh:email_set:L4487 | 默认随机@hey.run，可自定义 | A+B |
| U07 | UUID 重置 | -uu/--uuid-reset / 2->2->1 | install.sh:reset_UUID:L10942,modify_UUID:L5429 | 生成新映射串/UUID 并更新单用户配置；多用户时拒绝 | A+B |
| U08 | 端口重置 | -p/--port-reset / 2->2->2 | install.sh:reset_port:L10961 | 更新主端口/内部端口/防火墙/Nginx/Xray，带回滚 | A+B |
| U09 | target 重置 | -t/--target-reset / 2->2->3 | install.sh:reset_target:L11152,target_set:L4538 | Reality target/serverNames 修改，含域名探测与 .serverNames 重写 | A+B |
| U10 | TLS 版本变更 | -tls/--tls / 2->2->4 | install.sh:tls_type:L10883 | TLS 模式仅 TLSv1.3；Reality+Nginx 可选 1.3 或 1.2+；重启服务 | A+B |
| U11 | Reality shortId（含每用户独立） | 安装/添加用户 | install.sh:shortIds_set:L4722,generate_reality_short_id:L5502,modify_privateKey_shortIds:L5449 | 自定义 16hex 或 openssl rand -hex 8（16hex）；新增用户生成独立 shortId 并记录 .reality_clients | A+B |
| U12 | Reality spiderX（含每用户独立） | 安装/添加用户 | install.sh:spiderx_set:L5524,generate_spiderx:L5511 | 4 种随机路径模板；按用户记录 .reality_clients | A+B |
| U13 | 无批量增删/无按用户流量统计 | N/A | config/status_config.json; scripts/xray_stats.sh:run_once:L559 | Bash 亦不支持；统计为 inbound 级 | A+B |

## 3.5 连接参数（11 项）

| 编号 | 功能名称 | Bash 入口/命令 | Bash 源码位置 | Bash 默认行为/参数/配置项 | 基线 |
|---|---|---|---|---|---|
| P01 | ws/gRPC/xHTTP 路径 | 安装/修改 | install.sh:ws_path_set:L4373,grpc_path_set:L4411,xhttp_path_set:L4449,modify_path:L5397 | 规范化前导斜杠，更新 Xray 与 Nginx location | A+B |
| P02 | 内部监听端口 | 安装/reset_port | install.sh:ws_inbound_port_set:L3477,grpc_inbound_port_set:L3501,xhttp_inbound_port_set:L3526 | 范围约束并拒绝 Reality 保留端口/冲突 | A+B |
| P03 | 主监听端口与内部端口变更 | 2->2->2 | install.sh:modify_inbound_port:L4941,modify_listen_address:L4918 | 修改 Xray listen/port 与 Nginx 配置 | A+B |
| P04 | 向现有配置添加传输 inbound | xray_conf_add | install.sh:add_ws_inbound:L4994,add_grpc_inbound:L5020,add_xhttp_inbound:L5046 | 插入 inbound 并调整 routing inboundTags | A+B |
| P05 | 监听地址修改 | modify_listen_address | install.sh:modify_listen_address:L4918 | 影响 NONE/ONLY 的 loopback 默认等 | A+B |
| P06 | Reality serverNames | 安装/target 重置 | install.sh:serverNames_set:L4652 | 单合法主机名，写 .serverNames | A+B |
| P07 | Reality 密钥（x25519） | 安装/修改 | install.sh:keys_set:L4677,parse_reality_public_key | xray x25519 生成；私钥不打印，公钥展示 | A+B |
| P08 | UUID/email 修改 | 模式切换复用/用户操作 | install.sh:modify_UUID:L5429,modify_email_address:L5416 | UUID 修改限单用户 | A+B |
| P09 | target/serverNames/privateKey/shortIds 联动修改 | reality 重装/target 重置 | install.sh:modify_target_serverNames:L5442,modify_privateKey_shortIds:L5449 | 关联字段同步修改 | A+B |
| P10 | minClientVer 自动修复 | Xray 更新/重装 | install.sh:reality_min_client_ver_repair:L5463 | 缺失时补 1.0.0，不覆盖已有值；带 config test 回滚 | A+B |
| P11 | 模式切换复用旧值 | 重装/编辑提示 | install.sh:email_set:L4487,UUID_set:L4509,modify_path:L5397 | mode_switch_reuse 保留 email/UUID/端口/路径 | A+B |

## 3.6 Nginx/SNI（13 项）

| 编号 | 功能名称 | Bash 入口/命令 | Bash 源码位置 | Bash 默认行为/参数/配置项 | 基线 |
|---|---|---|---|---|---|
| N01 | 安装自定义预编译 Nginx | TLS/Reality+Nginx/中转安装自动 | install.sh:nginx_install:L7165 | x86/arm 预编译包 + release manifest SHA/版本/架构校验；支持 IDLELEO_NGINX_CACHE | A+BR |
| N02 | Nginx 更新与三层回滚 | 5->3 / -n | install.sh:nginx_update:L7756,activate_nginx_update:L7722,recover_failed_nginx_update:L7636,fallback_nginx_to_tested_version:L7570 | 本地备份→测试版本→停止诊断三层回滚；更新锁 | A+B |
| N03 | Nginx systemd 与权限加固 | 安装/更新 | install.sh:nginx_systemd:L10860 | /etc/systemd/system/nginx.service；nginx -t；root worker 组 idleleo-nginx | A+B |
| N04 | TLS Nginx 模板 | TLS 安装 | install.sh:nginx_ssl_conf_add:L8936,nginx_conf_add:L8962,nginx_servers_conf_add:L9219 | 80 ACME/301，443 ssl+quic，TLSv1.3/X25519/HSTS，ws/grpc/xhttp location | A+B |
| N05 | Reality Nginx stream 模板 | Reality+Nginx/均衡 | install.sh:nginx_reality_conf_add:L9072,nginx_reality_servers_add:L9194 | SNI preread map + deny upstream + 错误日志 | A+B |
| N06 | 自定义 Nginx 监听端口/重定向 | 模板写入后 | install.sh:modify_nginx_port:L5308 | 调整 listen 指令 | A+BR |
| N07 | SNI Guard 策略三选一 | 安装提示 / -sg / 2->2->5 | install.sh:sni_guard_policy_choose:L6628,write_isolate_site_config:L6675,write_decoy_site_config:L6695 | isolate(默认 9403)/decoy(9444)/reject(9404) | A+B |
| N08 | decoy 伪装站搭建 | 策略 2 | install.sh:decoy_site_setup:L6729,decoy_site_artifacts_ready:L6689 | 校验域名指向本站，自签 RSA2048 证书与 index.html；失败回退 isolate | A+B |
| N09 | SNI Guard 端口冲突检查 | 配置写入时 | install.sh:sni_guard_port_conflicts:L6719,validate_reality_reserved_ports:L3109 | 9403/9404/9444 与配置端口冲突拒绝 | A+B |
| N10 | 重置 SNI Guard 策略 | -sg/--sni-guard / 2->2->5 | install.sh:reset_sni_guard_policy:L6845 | 仅已装 Reality+Nginx；重写 stream 并重启 | A+B |
| N11 | SNI Guard 默认值回填 | 每次可变启动 | install.sh:ensure_reality_sni_guard_defaults:L6814 | 补 default 字段但保留已有值 | A+B |
| N12 | Nginx upstream 文件管理 | 2->3->1 / -5 | install.sh:nginx_upstream_server_set:L4811; scripts/file_manager.sh:fm_main_menu:L299,fm_create_server_file:L159,fm_delete_file:L267 | ws/grpc/xhttp/reality upstream 文件增删查、重启校验、可选 iptables | A+B |
| N13 | Nginx serverNames 文件管理 | 2->3->2 / -6 | install.sh:nginx_servernames_server_set:L4854; scripts/file_manager.sh:fm_create_servername_file:L137 | 校验 URL/hostname 并增删改 .serverNames，重启 Nginx | A+B |

## 3.7 证书/ACME（14 项）

| 编号 | 功能名称 | Bash 入口/命令 | Bash 源码位置 | Bash 默认行为/参数/配置项 | 基线 |
|---|---|---|---|---|---|
| T01 | 已有自定义证书保留/删除 | ./cert/xray.crt\|key + 重跑 | install.sh:ssl_judge_and_install:L10785 | 提供保留/删除选择；应用分层权限 | A+B |
| T02 | 原生 ACME 签发（lego） | idleleo xray cert issue | install.sh:acme:L8388,idleleo_native_acme_available:L348 | --domain/--webroot/--cert-out/--key-out/--production/--email/--cert-group/--takeover/--force/--reload-command | B-only |
| T03 | legacy acme.sh 回退 | 默认无 ELF idleleo 或 IDLELEO_ACME_LEGACY=1 | install.sh:ssl_install:L7967,acme:L8388,acme_legacy_enabled:L364 | 下载 acme.sh，HTTP-01 webroot 测试证书+生产证书，ec-256 | A+BR |
| T04 | Bash 无 DNS-01/EAB 选项 | N/A | Bash 仅 --webroot HTTP-01（ssl_update.sh/install.sh） | DNS-01/TSIG/EAB 均不在 Bash CLI | A+B |
| T05 | 域名与 A/AAAA 校验 | TLS 安装 | install.sh:domain_check:L7998,validate_domain_network_records:L6546,resolve_domain_ips:L6479 | 校验域名解析族；错误族高亮并可继续/重输/终止 | A+B |
| T06 | 公网 IP 选择/检测 | TLS/Reality 安装 | install.sh:ip_check:L8199,detect_public_network_capabilities:L2243,get_public_ip:L2173 | 自动 IPv4/IPv6/双栈或手动；写入 ip_version/network_mode 等 | A+B |
| T07 | 证书状态 | 4->2->1 / -cs | install.sh:check_cert_status:L9517 | 仅 TLS；main 用 openssl x509 起止日期，临期提示续期 | A+BR |
| T08 | 手动续期证书 | 4->2->2 / -cu | install.sh:cert_update_manuel:L9577 | 停 xray，原生/acme.sh 续期，重载，失败恢复；拒绝覆盖 .user-managed | B+BR |
| T09 | 自动续期调度管理 | 4->2->3 / -cau | install.sh:acme_cron_update:L9385 | 检测 acme.sh cron/ssl_update.sh cron/cron.d/acme.sh.timer/idleleo-schedule.timer；只在有其他调度时清理旧 cron | B+BR |
| T10 | 续期调度断言 | 签发后自动 | install.sh:cert_renewal_scheduler_entries:L9430,cert_renewal_window_ok:L9451,assert_cert_renewal_scheduler:L9483 | 至少一个调度；>1 警告；必须 30 天内续期；本次签发无调度则硬失败 | B-only |
| T11 | 证书所有权标记 | 自动 | install.sh:cert_has_manager_ownership:L9508,check_cert_status:L9517 | .managed-by-idleleo（原生）/legacy acme 状态；.user-managed 拒绝续期覆盖 | B-only |
| T12 | 清除证书文件 | 7->3 | install.sh:menu_action:L16796,delete_tls_key_and_crt:L11994 | 删除部署证书/域名状态；main 保留 $HOME/.acme.sh 账号状态 | A+BR |
| T13 | 证书权限分层加固 | 安装/续期 | install.sh:apply_nginx_layered_permissions:L5159,verify_nginx_layered_permissions:L5248 | 目录 750，密钥/证书 640，root:idleleo-nginx；reload 钩子强制 | A+B |
| T14 | ssl_update.sh 定时续期 | cron / 直接运行 | scripts/ssl_update.sh:ssl_update_main:L257,renew_and_install_cert:L176,acquire_locks:L74 | 文件锁 /run/lock/idleleo-update.lock + ssl_update_running 120m；原生路径不中断 Nginx | A+BR |

## 3.8 网络与安全（17 项）

| 编号 | 功能名称 | Bash 入口/命令 | Bash 源码位置 | Bash 默认行为/参数/配置项 | 基线 |
|---|---|---|---|---|---|
| S01 | 防火墙基线同步(iptables) | 安装/变更自动 | install.sh:firewall_set:L4281,baseline_sync:L3965,collect_new_managed_ports:L4113,apply_managed_firewall_transaction:L4251 | 基线规则同步+事务回滚；记录 managed_ports.json；IPv6 按需 | A+B |
| S02 | 托管端口协调 | 重装/模式切换 | install.sh:old_config_exist_check:L8654-8673,firewall_set:L4281 | 只关闭不再使用的旧托管端口 | A+B |
| S03 | IPv6 防火墙族 | 安装/更新 | install.sh:managed_fw_families_from_config:L3616,firewall_set:L4281 | 按配置/网络模式决定 ip6tables | A+B |
| S04 | Fail2ban 安装配置 | 6->2->1 | scripts/fail2ban_manager.sh:mf_install_fail2ban:L84,mf_ensure_sshd_config:L116,mf_configure_fail2ban:L128 | 安装 fail2ban，sshd jail maxretry=5/bantime=604800 | A+B |
| S05 | Nginx fail2ban jail 集 | Fail2ban 配置时 | scripts/fail2ban_manager.sh:mf_configure_fail2ban:L169-250,mf_create_nginx_no_host_filter:L253,mf_create_nginx_tls_error_filter:L264 | nginx-badbots/botsearch/no-host(sni_error)/tls-error 过滤器与 jail | A+B |
| S06 | 渐进封禁策略 | Fail2ban 安装/升级 | scripts/fail2ban_manager.sh:mf_ensure_restart_policy:L98,mf_ensure_incremental_ban:L319 | bantime.increment 策略 | A+B |
| S07 | Fail2ban 管理菜单 | 6->2->2 | scripts/fail2ban_manager.sh:mf_main_menu:L57,mf_manage_fail2ban:L714 | 模块/封禁列表/快速解封/信任 IP/自定义规则/自检/返回 | A+B |
| S08 | Fail2ban 模块启停 | 6->2->2->1 | scripts/fail2ban_manager.sh:mf_manage_modules:L974,mf_is_module_enabled:L301 | 列出并启停模块 | A+B |
| S09 | 查看封禁与快速解封 | 6->2->2->2/3; --fail2ban-unban | scripts/fail2ban_manager.sh:mf_view_banned_ips:L402,mf_quick_unban:L414,mf_validate_ip:L338 | 校验 IP/CIDR | A+B |
| S10 | Fail2ban 信任 IP 增删 | 6->2->2->4/5; --fail2ban-trust-add/-del | scripts/fail2ban_manager.sh:mf_add_trust_ip:L462,mf_remove_trust_ip:L505,mf_persist_ignoreip:L592 | 持久化 ignoreip | A+B |
| S11 | Fail2ban 自定义规则 | 6->2->2->6 | scripts/fail2ban_manager.sh:mf_add_custom_rule:L942 | 写 jail/filter 并校验 | A+B |
| S12 | Fail2ban 服务控制/状态/卸载 | Fail2ban 主菜单 | scripts/fail2ban_manager.sh:mf_service_and_config_check:L903,mf_start_enable_fail2ban:L1082,mf_uninstall_fail2ban:L1089,mf_display_fail2ban_status:L1121 | 启动/启用/卸载/配置检查/状态 | A+B |
| S13 | 流量拦截菜单（4 规则类） | 6->4 / -tb | install.sh:set_traffic_blocker:L9684; scripts/traffic_blocker.sh:tb_main_menu:L621,tb_manage_rules:L921 | country_block/bittorrent/private_ip/ads，立即应用 routing | A+B |
| S14 | 国家/地区拦截 | 拦截->国家 | scripts/traffic_blocker.sh:tb_country_menu:L312,tb_add_country:L211,tb_remove_country:L273,tb_preset_countries:L74 | 2 字母代码/预设 cn/ru/ir/kp/gb/au/tr/自定义；生成 geoip/geosite 规则 | A+B |
| S15 | 拦截配置改写与回滚 | 应用/重置 | scripts/traffic_blocker.sh:tb_update_xray_config:L1060,tb_apply_rules:L1146,tb_reset_rules:L1289 | 注入 routing 规则，保存/恢复 domainStrategy 与 sniffing；xray -test 回滚 | A+B |
| S16 | TCP 加速 | 6->1 / -tcp | install.sh:bbr_boost_sh:L11750 | main 委托 idleleo tcp status/plan/apply/rollback（BBR+fq 托管 sysctl）；legacy 需本地文件+typed legacy | A+BR/M |
| S17 | 服务器测速 | 6->6 | install.sh:menu_action:L16766-16778 | main 调 idleleo speedtest（原生）；v3.3.6 下载第三方脚本 | A+BR/M |

## 3.9 数据与备份（16 项）

| 编号 | 功能名称 | Bash 入口/命令 | Bash 源码位置 | Bash 默认行为/参数/配置项 | 基线 |
|---|---|---|---|---|---|
| G01 | GeoData 原生刷新 | 安装/重装/更新/6->7 | install.sh:geodata_native_enable:L5900,geodata_managed_json:L5713,geodata_cron:L5698,geodata_config_test:L5858 | 启用 .geodata + cron 0 3 * * 1；迁移到 /etc/idleleo/share/xray；config-test 回滚 | A+B |
| G02 | GeoData 旧版迁移 | 自动/--internal-geodata-migrate-legacy | install.sh:geodata_migrate_legacy:L6134,geodata_legacy_cron_lines:L5957 | 检测旧 geo_update.sh cron/真实旧目录并迁移；失败保留旧 cron | A+B |
| G03 | 刷新 GeoData 菜单 | 6->7 | install.sh:set_geodata_menu:L9719; scripts/traffic_blocker.sh:tb_geo_menu:L882,tb_update_all_geo:L906 | 状态/版本/手动刷新（GEO_REFRESH_ASSUME_YES 跳过确认） | A+B |
| G04 | GeoData 状态/远端版本/校验/备份 | Geo 菜单/状态 | scripts/traffic_blocker.sh:tb_is_geo_outdated:L529,tb_get_geo_remote_version:L342,tb_download_geo_file:L553 | 检测过期、下载校验、备份 | A+B |
| G05 | Xray 流量统计开关 | 6->3->1 | install.sh:xray_status_add:L11587,xray_stats_listen_ensure:L11526,xray_stats_cleanup_legacy_config:L11666 | 增加/移除 stats/api/policy；api.listen 127.0.0.1:10085；xray -test 回滚；重启 | A+B |
| G06 | stats API api.listen 自动修复 | --stats / 6->3 | install.sh:xray_stats_cli:L11671-11730,xray_stats_listen_ensure:L11526 | 缺失时提示添加并重启 | A+B |
| G07 | 统计助手脚本与 CLI | --stats/--stats-reset/--stats-watch; 6->3 | install.sh:xray_stats_script_ensure:L2093,xray_stats_cli:L11671; scripts/xray_stats.sh:usage:L32,render_report:L631 | 表格/JSON/重置确认/实时监控；仅 loopback API；exit 0-5,130 | A+B |
| G08 | 基础信息/分享/二维码/Clash | 3->1 / -s | install.sh:basic_information:L10672,install_link_image:L10367,generate_vless_link:L10175,generate_clash_config:L10262,show_information:L10777 | 写 info(0600)/打印链接/二维码/Clash YAML(0600) | A+BR |
| G09 | 实时访问/错误日志 | 3->2/3 / -xa/-xe | install.sh:show_access_log:L11496,show_error_log:L11500 | tail -f 日志 | A+B |
| G10 | 端口实时流量(iftop) | 3->4 / -pt | install.sh:monitor_traffic_with_iftop:L10634,install_iftop:L10619 | 自动装 iftop，过滤主端口 | A+B |
| G11 | 清理日志与 logrotate | 6->5 / -c | install.sh:clean_logs:L9836,setup_auto_clean_logs:L9732 | 截断日志并可配 logrotate（周轮转/3 份/压缩/copytruncate）+drop-in | A+BR/M |
| G12 | 备份托管文件 | 7->1 / --backup | install.sh:backup_directories:L15014 | tar.gz 0600 含 /etc/idleleo、/usr/local/nginx、xray 二进制、share 链接、systemd 单元、root crontab、$HOME/.acme.sh；SHA256 manifest | A+B |
| G13 | 恢复托管文件 | 7->2 / --restore | install.sh:restore_directories:L15363,restore_geodata_layout_selfheal:L15158 | 选最新备份，校验 tar/manifest/路径安全，overlay+清理旧清单文件，修权限，不启动服务 | A+B |
| G14 | 完全卸载 | --purge / 7->4 | install.sh:uninstall_all (menu_action 7->4); menu_action:L16796+ | Rill 两阶段卸载；停服务/删 cron/logrotate/链接/组件；询问保留配置/脚本 | A+BR |
| G15 | 卸载 Xray/Nginx 细节 | --purge / 7->4 | install.sh:uninstall_xray:L11790,uninstall_nginx:L11848 | 停用禁用单元、删除二进制/配置/单元/日志，清理版本字段 | A+B |
| G16 | 遗留 XTLS 检测拒绝 | 重装/更新 | install.sh:is_legacy_xtls_mode,old_config_exist_check:L8630 | 发现 XTLS 旧配置拒绝并提示卸载重装 | A+B |

## 3.10 更新与 Rill（17 项）

| 编号 | 功能名称 | Bash 入口/命令 | Bash 源码位置 | Bash 默认行为/参数/配置项 | 基线 |
|---|---|---|---|---|---|
| W01 | 脚本自更新 | 5->1 / -u/--update | install.sh:update_sh:L14069,_update_sh_impl, rxa_refresh_main_script:L13889 | 版本元数据/签名/系列差异守卫；--yes/--allow-major；候选校验；辅助脚本同步 | A+BR/M |
| W02 | 远端元数据信任 | 所有版本检查 | install.sh:versions_metadata_pubkey:L598,versions_metadata_trusted:L624,versions_signature_required_from:L407 | xray_shell_versions.json Ed25519 签名；嵌入公钥可轮换；>=3.6.0 强制 | B-only |
| W03 | 每日自动更新 cron | 5->4 / -au | install.sh:auto_update:L7929; scripts/auto_update.sh:check_update:L98,auto_update_main:L394-515 | 0 1 * * *；更新脚本/Nginx/Xray；拒绝降级；失败记录 | A+BR |
| W04 | Xray 更新与回滚 | 5->2 / -x | install.sh:xray_update:L6263,backup_xray_binary:L7477,health_check_xray_update:L7651 | 拒绝降级、修复 minClientVer、备份、xray -test、健康检查、三层回滚 | A+B |
| W05 | Xray 安装/版本收敛 | 安装/更新 | install.sh:xray_install:L6225,xray_privilege_escalation:L5633 | 收敛到固定版本；配置路径迁移 | A+B |
| W06 | Nginx/中转更新 | 5->3 / -n | install.sh:nginx_update:L7756,nginx_update_relay:L12933 | 更新+回滚；中转保留 stream 配置 | A+B |
| W07 | Rill 状态显示 | 9->1 / --rill-agent-status | scripts/rill_xray_agent_manager.sh:rxa_status_display:L526,rxa_status_json:L395 | 模式/运行时/路由辅助/RillML/置信度 | A+B |
| W08 | Rill 工作模式切换 | 9->2 / --rill-agent-safe-disable | scripts/rill_xray_agent_manager.sh:rxa_mode_menu:L677,rxa_apply_mode:L384 | normal/observe-only/safe-disable，需确认 | A+B |
| W09 | Rill 校验与诊断 | 9->3 / --rill-agent-verify/-diagnose | scripts/rill_xray_agent_manager.sh:rxa_verify_diag_menu:L701,rxa_verify:L515,rxa_diagnose:L519 | 合约校验/实时故障诊断 | A+B |
| W10 | Rill 安装/修复 | 9->4 / --rill-agent-install | install.sh:rxa_install_bootstrap:L1576; scripts/rill_xray_agent_install.sh:L14-28 | 测试风险确认；本地 payload 或 Release bundle；--upgrade；zig only | A+BR/M |
| W11 | Rill 两阶段卸载 | 9->5 / --rill-agent-uninstall | install.sh:rxa_uninstall_prepare:L1856,rxa_uninstall_finish:L1949; scripts/rill_xray_agent_uninstall.sh:rxa_uninstall_prepare:L71 | prepare 冻结 observe-only 写持久 intent，卸载包，验证 host，提交或中止 | A+B |
| W12 | RillML 管理子菜单 | 9->6 | scripts/rill_xray_agent_manager.sh:rxa_rillml_menu:L720,rxa_rillml:L101,rxa_rillml_status_display:L122 | 状态/安装/升级/重装/回滚（root-only IPC） | A+B |
| W13 | Rill 路由辅助/自治 | --rill-agent-route-stage/-auto-*/-fuse-ack/-timeline | manager rxa_root_policy:L209,rxa_apply_route_stage:L231,rxa_apply_auto_confirm:L235,rxa_dispatch:L783 | observe/assist/auto 权限转换，execution epoch 递增 | A+B |
| W14 | Rill 原生运行时 systemd 资产 | Rill payload/systemd/ | systemd/rill-xray-agent-*.service/.path/.timer; install.sh:rxa_observer_bin:L1718 | runtime/agent/apply/auto-evaluate/observer 单元；observer 用原生二进制 | A+BR/M |
| W15 | Rill 信任 pin/原生 helper 合约 | Rill 安装/更新 | install.sh:rxa_local_rill_kit:L1556,rxa_native_helper_pin:L13394,rxa_release_bundle_install:L13454; scripts/rill_xray_agent_bootstrap.sh | bundle+native helper SHA 必须匹配 pin/checksum；本地 kit 缺 bundle 失败关闭 | B-only |
| W16 | Rill 主机生命周期钩子 | 安装/更新/卸载时自动 | install.sh:rxa_reconfigure_enter:L1735,rxa_reconfigure_leave:L1744,rxa_host_healthy:L1765,rxa_host_post_verify:L1827 | 更新期间 AI 转 observe-only，健康后恢复；卸载后验证组件消失 | A+B |
| W17 | Go 调度器安装 | Go 入口存在时 | install.sh:ensure_go_schedule_installed:L14182 | 调用 idleleo schedule install --cert-domain ... 等；idempotent；失败提示手动命令 | B-only |

## 3.11 平台与交付（12 项）

| 编号 | 功能名称 | Bash 入口/命令 | Bash 源码位置 | Bash 默认行为/参数/配置项 | 基线 |
|---|---|---|---|---|---|
| R01 | Docker 镜像构建 | docker build | docker/Dockerfile:L1-140 | 多阶段 Go builder + debian slim，伪 systemctl，自定义 Nginx，端口 443/80，卷 conf/cert/info/logs/acme | A+BR/M |
| R02 | Docker entrypoint 模式 | docker run ... [idleleo\|start\|shell\|cmd] | docker/docker-entrypoint.sh:L1-170 | idleleo/start/shell/任意命令；cron/fail2ban 自动启动；30s watchdog；Go container 模式 | A+BR/M |
| R03 | Docker Compose | docker compose up | docker-compose.yml:L1-40 | host network/NET_ADMIN/TZ/卷/资源限制 2CPU 512M | A+B |
| R04 | 辅助脚本安装 | 按需下载校验至 /etc/idleleo/scripts | install.sh:ensure_sub_script:L4747,download_script_file:L1984; scripts/{auto_update,fail2ban_manager,file_manager,geo_update,ssl_update,traffic_blocker,xray_stats}.sh | 7 个脚本；main 用 release manifest SHA256 校验 | A+BR |
| R05 | Rill 脚本集 | Rill 菜单/生命周期 | scripts/rill_xray_agent_{manager,bootstrap,install,verify,uninstall}.sh | manager/bootstrap/install/verify/uninstall；main 移除 observe.py 改原生 observer | A+BR/M |
| R06 | 发布/CI 辅助脚本 | CI/外部工具 | scripts/release_automation.py,generate_rill_host_contract.py,verify_rill_host_contract.py; main-only native_payload_check.py, preflight_*_signature.sh, sign_json_ed25519.sh | 版本元数据签名/校验/契约生成/发布自动化 | A+BR/M |
| R07 | Go 打包/发布引导 | packaging/install.sh / build-go-release.sh | packaging/install.sh:L1-50, packaging/build-go-release.sh; assets/go/ | manifest JSON URL+SHA+ELF 检查；无浮动远程脚本；构建 Go release | A+BR/M |
| R08 | 配置模板 | 安装时 | config/vless_tls.json,vless_reality.json,status_config.json | 模板下载/写入 | A+B |
| R09 | 多语言资源 | UI/日志 | i18n/languages/*,i18n/po/*,i18n/go/ | 6 语言 gettext + main 新增 i18n/go + 术语表 | A+BR |
| R10 | 仓库契约产物 | Rill 集成校验 | repository_files/rill_integration/{HOST_CONTRACT.json,RILL_CANONICAL_PIN.json} | schemaVersion 2，bundle/helper SHA/pin | A+BR/M |
| R11 | 环境变量行为开关 | 环境变量 | install.sh:299-470; scripts/* | DESTDIR/_TEST_MODE/IDLELEO_*/RILL_*/XRAY_* 等（见 02 清单） | A+B/M |
| R12 | 持久化文件与字段 | 全部功能 | /etc/idleleo/{conf/install_config.json,conf/xray/config.json,conf/nginx/*,cert/*,info/*,scripts/*,release-managed.version,logs/*}; /usr/local/nginx; /usr/local/share/xray; $HOME/.acme.sh; systemd; crontab; logrotate; Rill /opt,/var/lib,/etc/rill-xray-agent | 键值与文件清单详见 02 | A+B/M |

## 4. 与稳定版 v3.3.6 的差异提示（不计入本轮稳定版通过）

- 未合并 PR #200（`codex/rill-1.10`, `e9a8fc7a5`）：Bash 3.3.7 + RillML 1.10；本轮矩阵只按 main/v3.3.6 的 171 项计数，RillML 1.10 细节在 06/13 单列。
- 未合并 PR #202（`chore/rill-canonical-1.0.1-20261220`, `9837611f7`）：修复 main `Sync Rill Canonical`；Go 候选的 `RILL_CANONICAL_PIN.json`/`HOST_CONFIG`/bundle 仍为 pre-#202，属集成风险（见 06/13）。
- `--backup` 等帮助行、`-tcp` 委托 idleleo、native ACME 路由等 B 专有变更在对应条目源码位置已注明；未把未发布能力写成稳定版既成事实。

## 5. 统计口径

- Bash 基准功能条目：171 项（不含 12 项 Go-only 独有新增）。
- 所有条目的 Go 对照结果、严重级别、修复与复测见 `04` / `05`。
