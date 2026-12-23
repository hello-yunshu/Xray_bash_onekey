# -*- coding: utf-8 -*-
"""A-154 … A-300 对等行（续 build_matrix.py）。"""
FULL = "FULL_EQUIVALENT"; BETTER = "FULL_BETTER"; PARTIAL = "PARTIAL"
MISSING = "MISSING"; INTENT = "INTENTIONAL_DIFFERENCE"; UNVER = "UNVERIFIED"
ROWS = []

def R(cat, name, b_entry, b_src, b_act, g_entry, g_src, g_diff, impact, verify,
      result, evidence, sev, fix, retest, baseline="A+B", go_only="否", aids=None, also=None):
    ROWS.append(dict(
        分类=cat, 功能名称=name, Bash入口命令=b_entry, Bash源码位置=b_src,
        Bash默认行为=b_act, Go入口命令=g_entry, Go源码位置=g_src, Go默认行为差异=g_diff,
        用户影响=impact, 验证方式=verify, 结果=result, 证据引用=evidence, 严重级别=sev,
        修复提交=fix, 复测结果=retest, 基线来源=baseline, Go独有=go_only,
        对应Bash清单=aids or [], also_appears_in=also or []))

# ============ UPDATE_ROLLBACK ============
R("UPDATE_ROLLBACK", "Xray 更新", "Xray 更新", "install.sh:xray_update@6263",
  "下载已测试版本 Xray，备份当前二进制，安装后健康检查，失败回退。",
  "update xray", "internal/cli/componentupdate.go; B-079",
  "组件升级交易与分层回滚。", "无感知退化。", "源码核对 B-079。",
  FULL, "B_GO B-079", "N/A", "—", "源码核对通过", aids=["A-154"])
R("UPDATE_ROLLBACK", "Nginx 更新（手动层2 缺口）", "Nginx 更新", "install.sh:nginx_update@7756",
  "下载内置 Nginx 构建，备份配置/二进制，健康检查后激活。",
  "update nginx", "internal/cli/componentupdate.go:21-27; B-080",
  "【OWN-02】手动 Spec 未传 TestedVersion，layer2 按已测试版本回退在手动路径被跳过。",
  "手动 Nginx 升级失败回退层级不足。", "源码核对 componentupdate.go Spec 构造。",
  PARTIAL, "OWNER-NOTES.md OWN-02; internal/cli/componentupdate.go:21-27", "P1", "—",
  "未复测：手动 layer2 进入路径待 CLI 回归测试", aids=["A-155"])
R("UPDATE_ROLLBACK", "自动更新", "自动更新", "install.sh:auto_update@7929",
  "定时/手动自动更新脚本与组件；失败记 update_failed.json；更新锁防并发。",
  "schedule auto-update", "internal/schedule/schedule.go:91,636; B-130",
  "【B-R2】layer2 目标用 nginx.FetchVersions(ctx, nginx.Options{}) 空选项，忽略渠道清单/版本 URL；仅 Go 二进制自更新，遗留 Xray/Nginx cron 保留。",
  "自定义渠道下 layer2 回退版本来源与渠道不一致；自动更新覆盖有限。", "源码核对 schedule.go:636。",
  PARTIAL, "B_GO B-130; OWNER-NOTES 线索 B-R2; internal/schedule/schedule.go:636", "P2", "—",
  "未复测：自定义渠道 layer2 来源待隔离环境验证", aids=["A-156"])
R("UPDATE_ROLLBACK", "Xray 二进制备份", "Xray 二进制备份", "install.sh:backup_xray_binary@7477",
  "更新前备份当前 Xray 二进制。",
  "组件升级 layer1 备份", "internal/componentupdate/update.go:532 起",
  "备份改为复制而非 rename；layer1 失败后备份仍供 layer3 保留。", "无感知退化。", "源码核对 update.go。",
  FULL, "B_GO REPORT.md §7.1; internal/componentupdate/update.go", "N/A", "—", "源码核对通过", aids=["A-157"])
R("UPDATE_ROLLBACK", "Xray 备份恢复", "Xray 备份恢复", "install.sh:restore_xray_binary_backup@7505",
  "从备份恢复 Xray 二进制。",
  "layer1 备份恢复", "internal/componentupdate/update.go",
  "本地备份恢复→版本校验→健康检查→重启。", "无感知退化。", "源码核对。",
  FULL, "B_GO REPORT.md §7.1", "N/A", "—", "源码核对通过", aids=["A-158"])
R("UPDATE_ROLLBACK", "Xray 回退已测试版本", "Xray 回退已测试版本", "install.sh:fallback_xray_to_tested_version@7540",
  "健康检查失败时回退到已测试版本。",
  "组件回滚 layer1/3", "internal/componentupdate/update.go:532 起",
  "Xray 回退以 layer1 备份恢复为主；layer2 已测试版本安装主要面向 Nginx。", "回退路径等价；layer2 适用范围与 Bash 口径需注意。", "源码核对 update.go 分层。",
  FULL, "B_GO REPORT.md §7.1; internal/componentupdate/update.go", "N/A", "—", "源码核对通过", aids=["A-159"])
R("UPDATE_ROLLBACK", "Nginx 备份恢复", "Nginx 备份恢复", "install.sh:restore_nginx_backup@7449",
  "从备份恢复 Nginx 配置/二进制。",
  "layer1 备份恢复", "internal/componentupdate/update.go",
  "备份复制保留符号链接/权限。", "无感知退化。", "源码核对。",
  FULL, "B_GO REPORT.md §7.1", "N/A", "—", "源码核对通过", aids=["A-160"])
R("UPDATE_ROLLBACK", "Nginx 回退已测试版本（手动层2 缺口）", "Nginx 回退已测试版本", "install.sh:fallback_nginx_to_tested_version@7570",
  "失败时回退 Nginx 到已测试版本。",
  "layer2 tested-version 安装", "internal/componentupdate/update.go:578-618; schedule.go:636",
  "【OWN-02】手动路径 TestedVersion 为空时 layer2 直接 skipped；调度路径 layer2 目标又取默认源（B-R2）。",
  "手动/自定义渠道下「按已知良好版本回退」不可靠。", "源码核对 update.go:578-618。",
  PARTIAL, "OWNER-NOTES.md OWN-02; internal/componentupdate/update.go:578-618", "P1", "—",
  "未复测：layer2 进入与版本来源待 CLI 级回归", aids=["A-161"])
R("UPDATE_ROLLBACK", "Nginx 更新回滚", "Nginx 更新回滚", "install.sh:rollback_nginx_update@7603",
  "回滚 Nginx 本次更新。",
  "layer1 回滚", "internal/componentupdate/update.go",
  "layer1 回滚保持 health=false/restarted=false；备份保留。", "无感知退化。", "源码核对。",
  FULL, "B_GO REPORT.md §7.1", "N/A", "—", "源码核对通过", aids=["A-162"])
R("UPDATE_ROLLBACK", "失败 Nginx 恢复", "失败 Nginx 恢复", "install.sh:recover_failed_nginx_update@7636",
  "从失败状态恢复 Nginx 服务。",
  "backup recover / recover", "internal/cli/backup.go:backupRecover; bridge.go:recoverCommand; B-111/B-057",
  "事务中断收敛；layer3 失败关闭停止故障服务并保留备份。", "无感知退化。", "源码核对。",
  FULL, "B_GO B-111/B-057", "N/A", "—", "源码核对通过", aids=["A-163"])
R("UPDATE_ROLLBACK", "Xray 更新健康检查", "Xray 更新健康检查", "install.sh:health_check_xray_update@7651",
  "更新后探测 Xray 本地连通/版本，判定成功或失败。",
  "组件健康检查", "internal/componentupdate/update.go",
  "健康检查纳入分层交易；失败转回滚层。", "无感知退化。", "源码核对。",
  FULL, "B_GO REPORT.md §7.1", "N/A", "—", "源码核对通过", aids=["A-164"])
R("UPDATE_ROLLBACK", "Nginx 更新健康检查", "Nginx 更新健康检查", "install.sh:health_check_nginx_update@7695",
  "更新后探测 Nginx 本地连通/配置，判定成功或失败。",
  "组件健康检查", "internal/componentupdate/update.go",
  "健康检查纳入分层交易。", "无感知退化。", "源码核对。",
  FULL, "B_GO REPORT.md §7.1", "N/A", "—", "源码核对通过", aids=["A-165"])
R("UPDATE_ROLLBACK", "Nginx 更新激活", "Nginx 更新激活", "install.sh:activate_nginx_update@7722",
  "健康检查通过后激活新 Nginx 版本。",
  "组件激活", "internal/componentupdate/update.go",
  "通过后激活；未通过走回滚层。", "无感知退化。", "源码核对。",
  FULL, "B_GO REPORT.md §7.1", "N/A", "—", "源码核对通过", aids=["A-166"])
R("UPDATE_ROLLBACK", "脚本更新健康检查", "脚本更新健康检查", "install.sh:health_check_shell_update@7732",
  "脚本更新后做完整性/版本校验。",
  "update check/preflight", "internal/cli/update.go; componentupdate.go:updatePreflightCommand",
  "更新前预检（不激活）与版本/摘要校验。", "无感知退化。", "源码核对 B-069。",
  FULL, "B_GO B-069", "N/A", "—", "源码核对通过", aids=["A-167"])
R("UPDATE_ROLLBACK", "脚本更新", "脚本更新", "install.sh:update_sh@14069; _update_sh_impl@13917",
  "拉取并替换安装脚本自身；含元数据/校验与版本同步。",
  "update apply", "internal/cli/update.go:updateCommand(apply); B-071",
  "Go 管理器二进制签名自更新交易。", "无感知退化。", "源码核对。",
  FULL, "B_GO B-071", "N/A", "—", "源码核对通过", aids=["A-168"])
R("UPDATE_ROLLBACK", "更新锁串行化", "更新锁", "install.sh:with_update_lock@553",
  "用 /run/lock/idleleo-update.lock 串行化更新，防并发。",
  "update/change 写锁", "internal/host/paths.go:109; B-153",
  "锁名与 Bash 一致；componentupdate.ApplyWithLock 持锁。", "无感知退化。", "源码核对 B-153。",
  FULL, "B_GO B-153", "N/A", "—", "源码核对通过", aids=["A-169"])

# ============ FIREWALL ============
R("FIREWALL", "防火墙规则设置", "防火墙规则设置", "install.sh:firewall_set@4281",
  "按端口/协议写入防火墙放行规则（IPv4/IPv6 分别管理）。",
  "net firewall apply", "internal/cli/net.go:netCommand(firewall apply); B-086",
  "托管防火墙规则事务应用。", "无感知退化。", "源码核对 B-086。",
  FULL, "B_GO B-086", "N/A", "—", "源码核对通过", aids=["A-170"])
R("FIREWALL", "托管防火墙对账", "托管防火墙对账", "install.sh:reconcile_managed_firewall@4148",
  "对账本机托管规则与期望基线，补齐/移除被管规则。",
  "net firewall status", "internal/cli/net.go:netCommand(firewall status); B-085",
  "托管规则状态对账。", "无感知退化。", "源码核对 B-085。",
  FULL, "B_GO B-085", "N/A", "—", "源码核对通过", aids=["A-171"])
R("FIREWALL", "防火墙事务应用/回滚", "防火墙事务应用", "install.sh:apply_managed_firewall_transaction@4251",
  "以事务方式批量应用托管防火墙规则，失败回滚。",
  "net firewall apply / revert", "internal/cli/net.go; B-086/087",
  "事务应用与回滚。", "无感知退化。", "源码核对 B-087。",
  FULL, "B_GO B-086/B-087", "N/A", "—", "源码核对通过", aids=["A-172"])
R("FIREWALL", "中转防火墙同步", "中转防火墙同步", "install.sh:relay_firewall_sync@12494",
  "为中转监听端口同步防火墙放行。",
  "xray relay 部署防火墙", "internal/cli/xray.go:xrayRelay; internal/netcfg",
  "中继前端端口放行随部署同步。", "无感知退化。", "源码核对。",
  FULL, "B_GO B-014", "N/A", "—", "源码核对通过", aids=["A-173"])

# ============ GEODATA ============
R("GEODATA", "原生 GeoData 启用", "原生 GeoData 启用", "install.sh:geodata_native_enable@5900",
  "启用原生 GeoData 布局（geoip.dat/geosite.dat 托管目录与定时更新）。",
  "geodata refresh", "internal/geodata/apply.go; B-173",
  "GeoIP/GeoSite 资产下载与应用。", "无感知退化。", "源码核对 B-173。",
  FULL, "B_GO B-173", "N/A", "—", "源码核对通过", aids=["A-174"])
R("GEODATA", "旧版 GeoData 迁移", "旧版 GeoData 迁移", "install.sh:geodata_migrate_legacy@6134",
  "把旧版引用迁移到原生布局；迁移失败 fail-closed，不静默保留旧引用。",
  "MigrateLegacyDir", "internal/geodata/apply.go:216-265",
  "foreign 树迁移；任一非规则项/失败即报错不静默保留。", "无感知退化。", "源码核对 apply.go。",
  FULL, "本轮源码核对 internal/geodata/apply.go:216", "N/A", "—", "源码核对通过", aids=["A-175"])
R("GEODATA", "旧 GeoData cron 禁用", "旧 GeoData cron 禁用", "install.sh:geodata_legacy_cron_disable@5993",
  "禁用遗留 GeoData 定时任务。",
  "bridge 投影 cron 移除 / geodata-refresh 作业", "internal/legacybridge/bridge.go:667; schedule.go:85",
  "迁移后遗留 cron 由桥接流程处理；Go 原生 geodata-refresh 作业替代旧 cron，独立禁用入口未单独暴露。",
  "旧 cron 禁用依赖迁移/调度流程。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/legacybridge/bridge.go:667, internal/schedule", "P2", "—", "未复测：遗留 cron 禁用待隔离环境验证", aids=["A-176"])
R("GEODATA", "GeoData 定时计划", "GeoData 定时计划", "install.sh:geodata_cron@5698",
  "GeoData 更新 cron：0 3 * * 1（每周一 03:00）。",
  "schedule geodata-refresh", "internal/schedule/schedule.go:85; B-132",
  "GeoData 刷新作业；间隔由 jobs.json 配置。", "无感知退化。", "源码核对 B-132。",
  FULL, "B_GO B-132", "N/A", "—", "源码核对通过", aids=["A-177"])
R("GEODATA", "GeoData 状态四分识别", "GeoData 状态识别", "install.sh:geodata_state",
  "识别当前 GeoData 为 absent / invalid / managed / custom。",
  "（未发现等价四分状态）", "internal/geodata/geodata.go",
  "Go 侧未见 absent/invalid/managed/custom 四分状态判定等价逻辑。",
  "GeoData 部署状态自检粒度弱于 Bash。", "源码核对 geodata 包无状态枚举。",
  PARTIAL, "本轮源码核对 internal/geodata", "P3", "—", "未复测：状态分类待隔离环境验证", aids=["A-178"])
R("GEODATA", "GeoData 托管清单", "GeoData 托管清单", "install.sh:geodata_managed_json",
  "生成托管 GeoData 清单（cron + geoip.dat/geosite.dat 资产 URL/文件名）。",
  "（未发现等价清单）", "internal/geodata",
  "Go 侧未见等价的托管 GeoData 清单产物。", "托管资产清单导出能力弱化。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/geodata", "P3", "—", "未复测：清单产物待隔离环境验证", aids=["A-179"])
R("GEODATA", "GeoData 目录根", "GeoData 目录根", "install.sh:geodata_asset_root",
  "解析 GeoData 资产存放根目录。",
  "share/xray/ 资产目录", "internal/host/paths.go:103; B-148",
  "XRAY_LOCATION_ASSET 目标目录。", "无感知退化。", "源码核对 B-148。",
  FULL, "B_GO B-148", "N/A", "—", "源码核对通过", aids=["A-180"])
R("GEODATA", "GeoData 更新脚本", "GeoData 更新脚本", "scripts/geo_update.sh:244",
  "拉取 Loyalsoldier v2ray-rules-dat 最新 geoip/geosite 并就位；支持 assume-yes 与缓存。",
  "geodata refresh 资产源", "internal/geodata/apply.go; B-173",
  "GeoIP/GeoSite 下载就位；源为 Loyalsoldier 规则数据。", "无感知退化。", "源码核对 B-173。",
  FULL, "B_GO B-173", "N/A", "—", "源码核对通过", aids=["A-181"])

# ============ FAIL2BAN ============
R("FAIL2BAN", "Fail2ban 进入", "Fail2ban 进入", "install.sh:set_fail2ban@9685",
  "确保子脚本就绪，检查更新后进入主菜单。",
  "fail2ban install", "internal/cli/fail2ban.go; B-032",
  "Fail2ban 集成安装；Go 不运行系统包管理器。", "无感知退化。", "源码核对 B-032。",
  FULL, "B_GO B-032", "N/A", "—", "源码核对通过", aids=["A-182"])
R("FAIL2BAN", "Fail2ban CLI 入口", "Fail2ban CLI 入口", "install.sh:set_fail2ban_cli@9696",
  "命令行转发到 mf_cli（list/unban/trust-add/trust-del）。",
  "fail2ban banned/unban/trust", "internal/cli/fail2ban.go; B-034/035/036/037",
  "CLI 转发到 Fail2ban 集成。", "无感知退化。", "源码核对。",
  FULL, "B_GO B-034/B-035/B-036/B-037", "N/A", "—", "源码核对通过", aids=["A-183"])
R("FAIL2BAN", "Fail2ban 主菜单（模块/自定义规则/自检）", "Fail2ban 主菜单", "scripts/fail2ban_manager.sh:mf_main_menu@1199",
  "安装/管理/卸载/状态；模块管理、自定义规则、增量封禁、ignoreip 持久化、IP/CIDR 校验、活动 jail、配置自检、regex 自检。",
  "fail2ban modules/module/rules; jail enable/disable", "internal/cli/fail2ban.go:218/230/260; B-038/039",
  "Go 暴露 modules/module/rules 与 jail 开关；自定义规则写入、增量封禁、配置/regex 自检、IP/CIDR 校验的完整等价未在源码中逐一确认。",
  "高级封禁管理与自检能力可能弱化。", "源码核对 fail2ban.go 动作表。",
  PARTIAL, "本轮源码核对 internal/cli/fail2ban.go:218-260", "P2", "—", "未复测：规则/自检等价待隔离环境验证", aids=["A-184"])
R("FAIL2BAN", "Fail2ban 封禁列表", "Fail2ban 封禁列表", "scripts/fail2ban_manager.sh:mf_cli@1199",
  "查看各 jail 当前封禁 IP 与活动 jail。",
  "fail2ban banned", "internal/cli/fail2ban.go; B-034",
  "封禁列表与活动 jail 查看。", "无感知退化。", "源码核对 B-034。",
  FULL, "B_GO B-034", "N/A", "—", "源码核对通过", aids=["A-185"])
R("FAIL2BAN", "Fail2ban 解封", "Fail2ban 解封", "scripts/fail2ban_manager.sh:mf_cli@1199",
  "按 jail+IP 解封。",
  "fail2ban unban", "internal/cli/fail2ban.go; B-035",
  "按 jail+IP 解封。", "无感知退化。", "源码核对 B-035。",
  FULL, "B_GO B-035", "N/A", "—", "源码核对通过", aids=["A-186"])
R("FAIL2BAN", "Fail2ban 信任列表", "Fail2ban 信任列表", "scripts/fail2ban_manager.sh:mf_cli@1199",
  "添加/移除可信 IP/CIDR（ignoreip 持久化）。",
  "fail2ban trust add|del", "internal/cli/fail2ban.go; B-036/037",
  "ignoreip 持久化增删。", "无感知退化。", "源码核对 B-036/037。",
  FULL, "B_GO B-036/B-037", "N/A", "—", "源码核对通过", aids=["A-187"])

# ============ TRAFFIC_BLOCKER ============
R("TRAFFIC_BLOCKER", "流量阻断进入", "流量阻断进入", "install.sh:set_traffic_blocker@9704",
  "检查 Xray 已安装，确保阻断子脚本就绪，检查更新后进入主菜单。",
  "xray block", "internal/cli/xrayblock.go; B-030",
  "B-030 partial：缺必填参数时打印 usage（exit 2），无默认视图。", "阻断入口易用性边界。", "源码核对 B-030。",
  PARTIAL, "B_GO B-030", "P2", "—", "未复测：阻断 apply 待隔离环境验证", aids=["A-188"])
R("TRAFFIC_BLOCKER", "阻断主菜单", "阻断主菜单", "scripts/traffic_blocker.sh:tb_main_menu@621",
  "规则状态/管理/刷新 GeoData/重置；国家/地区增删；Geo 版本、原生 cron、资产状态。",
  "xray block status/apply/off/ads/private-ip/bittorrent/country/custom", "internal/cli/xrayblock.go:22-60",
  "Go 提供多类阻断规则动作；Geo 版本/资产状态/原生 cron 盘点与重置等价未逐一确认。", "阻断状态盘点能力可能弱化。", "源码核对 xrayblock.go 动作表。",
  PARTIAL, "本轮源码核对 internal/cli/xrayblock.go:22-60", "P2", "—", "未复测：阻断规则状态待隔离环境验证", aids=["A-189"])
R("TRAFFIC_BLOCKER", "国家/地区阻断增删", "国家阻断增删", "scripts/traffic_blocker.sh",
  "按国家/地区代码添加或移除阻断规则。",
  "xray block country", "internal/cli/xrayblock.go:43",
  "country 规则动作存在；代码级增删细则与 Geo 刷新联动未在本轮实测。", "国家阻断能力部分可用。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli/xrayblock.go:43", "P2", "—", "未复测：国家规则增删待隔离环境验证", aids=["A-190"])
R("TRAFFIC_BLOCKER", "domain strategy / sniffing 保存恢复", "domain strategy / sniffing 保存恢复", "scripts/traffic_blocker.sh",
  "阻断前保存既有 domain strategy 与 sniffing，卸载/重置后恢复。",
  "（未发现等价保存/恢复）", "internal/cli/xrayblock.go:325-326",
  "Go 仅报告 ownedRules/domainStrategy/sniffingEnabled；未见阻断前保存、卸载/重置后恢复既有 strategy/sniffing 的等价逻辑。",
  "阻断回退可能改动既有路由嗅探配置。", "源码核对 xrayblock.go 无保存恢复。",
  PARTIAL, "本轮源码核对 internal/cli/xrayblock.go:325-326", "P3", "—", "未复测：strategy/sniffing 恢复待隔离环境验证", aids=["A-191"])

# ============ STATS ============
R("STATS", "stats 监听就绪确保", "stats 监听就绪", "install.sh:xray_stats_listen_ensure@11526",
  "确保 stats API 监听（127.0.0.1:10085）与配置就位。",
  "stats enable / repair-listen（隐藏）", "internal/cli/stats.go:32,341-373; B-179",
  "监听确保/修复为隐藏位置子命令，未入白名单。", "监听修复发现性不足。", "源码核对 stats.go。",
  PARTIAL, "B_GO B-179", "P2", "—", "未复测：stats 监听确保待隔离环境验证", aids=["A-192"])
R("STATS", "stats 入站状态注册", "stats 入站状态注册", "install.sh:xray_status_add@11587",
  "把入站流量统计写入 status/配置（uplink/downlink）。",
  "stats 采集 stats.json", "internal/schedule/schedule.go:52; stats.go",
  "采集最近成功运行的 statsquery 原始输出；入站 uplink/downlink 写回配置的等价未确认。", "状态注册粒度可能弱化。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli/stats.go, internal/schedule", "P3", "—", "未复测：入站状态写回待隔离环境验证", aids=["A-193"])
R("STATS", "旧 stats 配置清理", "旧 stats 配置清理", "install.sh:xray_stats_cleanup_legacy_config@11666",
  "清理遗留 stats 配置项，避免重复监听/旧字段。",
  "（未发现等价清理）", "internal/cli/stats.go",
  "Go 侧未见遗留 stats 配置项清理等价逻辑。", "旧配置残留风险。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli/stats.go", "P3", "—", "未复测：遗留配置清理待隔离环境验证", aids=["A-194"])
R("STATS", "stats CLI", "stats CLI", "install.sh:xray_stats_cli@11671",
  "--config/--server/--json/--reset/--yes/--watch/--version；退出码 0/1/2/3/4。",
  "stats [--watch --samples N]（reset/repair-listen 隐藏）", "internal/cli/stats.go; B-072/B-179",
  "查看/监控/JSON 输出具备；reset/repair-listen 隐藏；--config/--server/--yes/--version 词表未逐一对齐。", "脚本化 stats 操作参数部分缺失。", "源码核对 stats.go 词表。",
  PARTIAL, "B_GO B-072/B-179", "P2", "—", "未复测：stats CLI 参数待隔离环境验证", aids=["A-195"])

# ============ LINK_EXPORT ============
R("LINK_EXPORT", "配置信息提取", "配置信息提取", "install.sh:info_extraction@10600",
  "从配置/安装配置提取 host、ip_version、port、network、UUID、email、target、serverNames 等字段。",
  "shareinfo collect", "internal/cli/shareinfo.go:collectShareInfo",
  "分享信息收集与 identity 合并。", "无感知退化。", "源码核对 shareinfo.go。",
  FULL, "B_GO B-013/B-139", "N/A", "—", "源码核对通过", aids=["A-196"])
R("LINK_EXPORT", "VLESS 链接生成", "VLESS 链接生成", "install.sh:generate_vless_link@10175",
  "生成 VLESS 分享链接（端口/UUID/传输/路径/ServiceName/Reality 公钥/shortId 等）。",
  "xray share", "internal/cli/xray.go:xrayShare; shareinfo.go",
  "多入站逐条渲染；失败按入站上报。", "无感知退化。", "源码核对。",
  FULL, "B_GO B-013", "N/A", "—", "源码核对通过", aids=["A-197"])
R("LINK_EXPORT", "Clash 配置生成", "Clash 配置生成", "install.sh:generate_clash_config@10262",
  "生成 Clash 可用的代理配置。",
  "xray_info_clash.yaml 落盘", "internal/cli/shareinfo.go:234; B-140",
  "Clash 片段与 info 同写（0600）；合并去重。", "无感知退化。", "源码核对 B-140。",
  FULL, "B_GO B-140", "N/A", "—", "源码核对通过", aids=["A-198"])
R("LINK_EXPORT", "分享链接/图片安装", "分享链接/图片安装", "install.sh:install_link_image@10367",
  "渲染分享链接；Reality 确保公钥；区分 IPv4/IPv6 与双栈直连；Go 归属/中转场景跳过。",
  "xray share --write-info", "internal/cli/shareinfo.go; flags.go:84-90",
  "链接渲染与 info/Clash 落盘；归属/中转场景处理见分享主机行。", "无感知退化。", "源码核对。",
  FULL, "B_GO B-013/B-139/B-140", "N/A", "—", "源码核对通过", aids=["A-199"])
R("LINK_EXPORT", "链接图片选择", "链接图片选择", "install.sh:vless_link_image_choice@10570",
  "生成分享链接的入口选择。",
  "xray share", "internal/cli/xray.go",
  "分享入口。", "无感知退化。", "源码核对。",
  FULL, "B_GO B-013", "N/A", "—", "源码核对通过", aids=["A-200"])
R("LINK_EXPORT", "基础信息汇总", "基础信息", "install.sh:basic_information@10672",
  "汇总展示模式/端口/网络/账号等基础信息。",
  "show / status", "internal/cli/cli.go",
  "基础信息展示。", "无感知退化。", "源码核对。",
  FULL, "B_GO B-005/B-004", "N/A", "—", "源码核对通过", aids=["A-201"])
R("LINK_EXPORT", "完整信息展示", "完整信息展示", "install.sh:show_information@10777",
  "展示完整连接信息与链接。",
  "show / xray share", "internal/cli/cli.go; xray.go",
  "完整连接信息展示。", "无感知退化。", "源码核对。",
  FULL, "B_GO B-005/B-013", "N/A", "—", "源码核对通过", aids=["A-202"])
R("LINK_EXPORT", "iftop 安装确保", "iftop 安装", "install.sh:install_iftop@10619",
  "确保 iftop 已安装用于网速监测。",
  "xray traffic（缺 iftop 明确报错）", "internal/cli/traffic.go; B-174",
  "缺 iftop 明确报错；Go 管理器不代装系统包。", "无感知退化。", "源码核对 B-174。",
  FULL, "B_GO B-174", "N/A", "—", "源码核对通过", aids=["A-203"])
R("LINK_EXPORT", "iftop 网速监控", "iftop 网速监控", "install.sh:monitor_traffic_with_iftop@10634",
  "调用 iftop 实时监测链路/端口网速。",
  "xray traffic", "internal/cli/traffic.go; B-174",
  "实时流量视图。", "无感知退化。", "源码核对 B-174。",
  FULL, "B_GO B-174", "N/A", "—", "源码核对通过", aids=["A-204"])
R("LINK_EXPORT", "双栈直连链接", "双栈直连链接", "install.sh:install_link_image@10367",
  "Reality/None + dual 且含 IPv6 时生成双栈直连链接（dual_direct_ip）；区分 IPv4/IPv6 链接。",
  "shareinfo 双栈渲染", "internal/cli/shareinfo.go; internal/clientprobe",
  "Go 分享按入站渲染；双栈直连链接与 IPv6 地址选择的完整等价未在本轮端到端实测（历史 D-01/L06 关注点）。",
  "双栈场景分享主机可能缺失。", "源码核对 + 历史矩阵线索 D-01/L06。",
  PARTIAL, "历史矩阵线索 08-MIGRATION D-01/L06; internal/cli/shareinfo.go", "P2", "—", "未复测：双栈直连链接待双栈环境实测", aids=["A-205"])

# ============ BACKUP_RESTORE_REINSTALL ============
R("BACKUP_RESTORE_REINSTALL", "目录备份", "目录备份", "install.sh:backup_directories@15014",
  "备份配置/证书/二进制/GeoData 等到归档（含还原清单）。",
  "backup create", "internal/cli/backup.go:backupCreate; B-108",
  "tar.gz 归档含私钥，0600；默认 backup/manual-<UTC>.tar.gz。", "无感知退化。", "源码核对 B-108。",
  FULL, "B_GO B-108", "N/A", "—", "源码核对通过", aids=["A-206"])
R("BACKUP_RESTORE_REINSTALL", "目录恢复", "目录恢复", "install.sh:restore_directories@15363",
  "从归档恢复配置/证书；含 GeoData 布局自愈。",
  "backup restore", "internal/cli/backup.go:backupRestore; B-110",
  "事务保护下替换活文件。", "无感知退化。", "源码核对 B-110。",
  FULL, "B_GO B-110", "N/A", "—", "源码核对通过", aids=["A-207"])
R("BACKUP_RESTORE_REINSTALL", "重装备份创建", "重装备份创建", "install.sh:reinstall_backup_create@14677",
  "重装/大变更前创建专项备份目录。",
  "变更事务 journal + backup create", "internal/cli/backup.go; B-151",
  "事务记录 phase01；专项备份目录等价粒度未逐项对齐。", "变更前备份能力部分具备。", "源码核对 B-151。",
  PARTIAL, "B_GO B-151; REPORT.md §7.2", "P2", "—", "未复测：重装备份目录待隔离环境验证", aids=["A-208"])
R("BACKUP_RESTORE_REINSTALL", "重装备份恢复", "重装备份恢复", "install.sh:reinstall_backup_restore@14705",
  "重装失败时从专项备份恢复。",
  "backup restore / recover", "internal/cli/backup.go:backupRestore; B-110/B-111",
  "备份恢复与事务收敛。", "无感知退化。", "源码核对。",
  PARTIAL, "B_GO B-110/B-111", "P2", "—", "未复测：重装回退路径待隔离环境验证", aids=["A-209"])
R("BACKUP_RESTORE_REINSTALL", "重装部署校验", "重装部署校验", "install.sh:reinstall_deploy_validate@14735",
  "部署产物完整性/连通性校验后才收尾。",
  "组件健康检查 + bridge audit", "internal/componentupdate/update.go; legacybridge/audit.go",
  "健康检查/审计校验；重装专用部署校验等价未单独确认。", "收尾前校验粒度可能弱化。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/componentupdate, internal/legacybridge", "P2", "—", "未复测：重装部署校验待隔离环境验证", aids=["A-210"])
R("BACKUP_RESTORE_REINSTALL", "重装保留项校验", "重装保留项校验", "install.sh:reinstall_preserve_check@14763",
  "校验重装应保留的配置/证书/账号未被覆盖。",
  "identity/metadata 保留", "internal/xraycfg/identity.go; store/metadata.go",
  "Identity 绑定与 metadata 安装片段保留；重装保留项清单校验等价未单独确认。", "保留项完整性保障可能弱化。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/xraycfg/identity.go, internal/store", "P2", "—", "未复测：保留项校验待隔离环境验证", aids=["A-211"])
R("BACKUP_RESTORE_REINSTALL", "重装收尾", "重装收尾", "install.sh:reinstall_finalize@14790",
  "收尾：重载服务、清理临时项、同步元数据。",
  "change 收尾 / service restart", "internal/cli/change.go; service.go",
  "变更事务收尾；重装专用收尾流程等价未单独确认。", "收尾流程部分具备。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli/change.go", "P2", "—", "未复测：重装收尾待隔离环境验证", aids=["A-212"])
R("BACKUP_RESTORE_REINSTALL", "返回时回滚", "返回时回滚", "install.sh:reinstall_rollback_on_return@14815",
  "脚本返回/退出陷阱触发回滚（trap RETURN）。",
  "事务 journal + recover", "internal/cli/backup.go; legacybridge/bridge.go:recoverCommand; B-151/B-057",
  "Go 用有界事务 journal 记录 phase01 与中断收敛；RETURN trap 语义不直接对应。", "异常退出后的回滚保障模型不同。", "源码核对 B-151。",
  PARTIAL, "B_GO B-151/B-057; REPORT.md §7.2", "P2", "—", "未复测：中断回滚待故障注入环境验证", aids=["A-213"])
R("BACKUP_RESTORE_REINSTALL", "GeoData 布局自愈", "GeoData 布局自愈", "install.sh:reinstall_geodata_heal@14855",
  "重装后自愈 GeoData 布局/引用。",
  "geodata apply / MigrateLegacyDir", "internal/geodata/apply.go:216",
  "原生布局迁移与就位；自愈触发时机等价未单独确认。", "GeoData 自愈能力部分具备。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/geodata/apply.go", "P3", "—", "未复测：GeoData 自愈待隔离环境验证", aids=["A-214"])
R("BACKUP_RESTORE_REINSTALL", "重装编辑菜单", "重装编辑菜单", "install.sh:menu_reinstall_edit@17072",
  "重装前可编辑端口/账号/路径等配置。",
  "xray install / change", "internal/cli/menu.go; change.go",
  "安装/变更命令可调整配置；重装专用编辑向导未单独暴露。", "重装前置编辑入口弱化。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli/menu.go, change.go", "P2", "—", "未复测：重装编辑向导待 PTY 实测", aids=["A-215"])
R("BACKUP_RESTORE_REINSTALL", "旧配置存在检测", "旧配置存在检测", "install.sh:detect_existing_config@14885",
  "探测本机是否已有旧版配置/安装。",
  "bridge audit 探测", "internal/legacybridge/audit.go; B-049",
  "审计 verdict/角色/TLS/传输/用户数/运行时摘要。", "无感知退化。", "源码核对 B-049。",
  FULL, "B_GO B-049", "N/A", "—", "源码核对通过", aids=["A-216"])
R("BACKUP_RESTORE_REINSTALL", "旧配置输入", "旧配置输入", "install.sh:existing_config_input@14915",
  "读取/询问旧配置来源并导入。",
  "bridge prepare", "internal/cli/bridge.go:bridgeCommand(prepare); B-051",
  "快照与计划落盘；导入字段见 E-01 缺口（host/balanceRole 往返证据不足）。", "旧配置导入完整性部分具备。", "源码核对 B-051; E-01。",
  PARTIAL, "E_MIGRATION E-01 open; B_GO B-051", "P2", "—", "未复测：旧配置字段往返待夹具回归", aids=["A-217"])

# ============ UNINSTALL_CLEANUP ============
R("UNINSTALL_CLEANUP", "卸载 Xray", "卸载 Xray", "install.sh:uninstall_xray@11910",
  "停止/移除 Xray 服务、二进制、配置与 GeoData。",
  "xray uninstall", "internal/cli/xray.go:xrayUninstall; B-011",
  "Xray 卸载入口。", "无感知退化。", "源码核对 B-011。",
  FULL, "B_GO B-011", "N/A", "—", "源码核对通过", aids=["A-218"])
R("UNINSTALL_CLEANUP", "卸载 Nginx", "卸载 Nginx", "install.sh:uninstall_nginx@11930",
  "停止/移除 Nginx 服务、配置与证书。",
  "（无独立 Nginx 卸载命令）", "internal/cli/container/runtime.go",
  "Go 侧未见独立 Nginx 卸载命令；Nginx 随服务停止/容器 down 与清理流程间接移除。", "Nginx 专用卸载入口缺失。", "源码核对：cli 无 nginx uninstall 动作。",
  PARTIAL, "本轮源码核对 internal/cli, internal/container", "P2", "—", "未复测：Nginx 残留清理待隔离环境验证", aids=["A-219"])
R("UNINSTALL_CLEANUP", "全部卸载", "全部卸载", "install.sh:uninstall_all@11881",
  "确认后依次卸载 Xray/Nginx/证书/配置。",
  "xray uninstall + 清理流程", "internal/cli/xray.go; container/runtime.go",
  "无一键全量卸载；分步卸载与清理。", "全量卸载入口弱化。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli", "P2", "—", "未复测：全量卸载清理完整性待隔离环境验证", aids=["A-220"])
R("UNINSTALL_CLEANUP", "中转卸载", "中转卸载", "install.sh:uninstall_relay@12356",
  "移除中转 Stream 前端、防火墙规则与残留配置。",
  "xray relay 移除 / service stop", "internal/cli/xray.go; net.go",
  "中继配置移除入口等价未单独确认。", "中转卸载入口弱化。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli/xray.go, net.go", "P2", "—", "未复测：中转卸载残留待隔离环境验证", aids=["A-221"])
R("UNINSTALL_CLEANUP", "中转 Xray 残留清理", "中转 Xray 残留清理", "install.sh:relay_xray_residue_cleanup@12430",
  "清理中转场景误装的 Xray 残留。",
  "（未发现等价残留清理）", "internal/cli",
  "Go 侧未见等价的中转 Xray 残留清理逻辑。", "误装残留风险。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli", "P3", "—", "未复测：残留清理待隔离环境验证", aids=["A-222"])
R("UNINSTALL_CLEANUP", "日志清理", "日志清理", "install.sh:clean_logs@9836",
  "清理/截断访问与错误日志。",
  "xray logs clean", "internal/cli/xraylogs.go; B-026",
  "日志清理入口。", "无感知退化。", "源码核对 B-026。",
  FULL, "B_GO B-026", "N/A", "—", "源码核对通过", aids=["A-223"])
R("UNINSTALL_CLEANUP", "日志文件截断", "日志文件截断", "install.sh:truncate_log_file@9856",
  "按大小/数量截断日志文件。",
  "xray logs clean", "internal/cli/xraylogs.go; B-026",
  "日志清理/截断入口。", "无感知退化。", "源码核对。",
  FULL, "B_GO B-026", "N/A", "—", "源码核对通过", aids=["A-224"])
R("UNINSTALL_CLEANUP", "自动日志轮转设置", "自动日志轮转设置", "install.sh:setup_logrotate@9872",
  "写入 logrotate 配置/独立 drop-in，按周/大小轮转压缩。",
  "xray logs rotate", "internal/cli/xraylogs.go:logrotate; B-027",
  "Go 提供 logs rotate；logrotate weekly cron/systemd drop-in 自动落地的等价未确认。", "系统级日志轮转自动部署可能缺失。", "源码核对 B-027。",
  PARTIAL, "本轮源码核对 internal/cli/xraylogs.go; B_GO B-027", "P3", "—", "未复测：logrotate 自动部署待隔离环境验证", aids=["A-225"])

# ============ RILL_AGENT ============
R("RILL_AGENT", "集成自检", "集成自检", "install.sh:rxa_integration_self_check@1434",
  "校验 host contract、归属文件、必备能力与版本下限。",
  "doctor / rill verify（部分重叠）", "internal/cli/doctor.go; rill.go",
  "无一一对应集成自检入口；host contract/归属/能力下限核对未独立暴露。", "迁移后缺少一键自检。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli/doctor.go, rill.go", "P2", "—", "未复测：集成自检待 Rill 环境验证", aids=["A-226"])
R("RILL_AGENT", "安装引导", "安装引导", "install.sh:rxa_bootstrap@17681",
  "准备 Rill 安装目录（700）、环境与前置条件。",
  "rill install（编排）", "internal/cli/rill.go:rillInstall; B-104",
  "Go 编排验签/解包；目录/前置准备由外部安装器脚本落盘。", "引导阶段部分由外部脚本承担。", "源码核对 B-104/B-176。",
  PARTIAL, "B_GO B-104/B-176", "P2", "—", "未复测：安装引导待隔离环境验证", aids=["A-227"])
R("RILL_AGENT", "原生安装探测", "原生安装探测", "install.sh:rxa_native_installed_probe@772",
  "探测本机是否已装原生 Rill（路径/版本/契约）。",
  "rill status / verify", "internal/cli/rill.go; B-093/B-094",
  "外部 agent 状态/完整性探测。", "无感知退化。", "源码核对。",
  FULL, "B_GO B-093/B-094", "N/A", "—", "源码核对通过", aids=["A-228"])
R("RILL_AGENT", "重配置进入", "重配置进入", "install.sh:rxa_reconfigure_enter@17681",
  "进入重配置模式（暂停自动判断）。",
  "rill mode / route-stage", "internal/cli/rill.go; B-099/B-100",
  "模式与阶段编排；重配置专用进入流程等价未单独确认。", "重配置入口部分具备。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli/rill.go", "P2", "—", "未复测：重配置流程待 Rill 环境验证", aids=["A-229"])
R("RILL_AGENT", "重配置离开", "重配置离开", "install.sh:rxa_reconfigure_leave@17681",
  "退出重配置模式并恢复自动判断。",
  "rill mode normal", "internal/cli/rill.go; B-099",
  "模式恢复编排。", "重配置退出流程部分具备。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli/rill.go", "P2", "—", "未复测：重配置退出待 Rill 环境验证", aids=["A-230"])
R("RILL_AGENT", "宿主健康检查", "宿主健康检查", "install.sh:rxa_host_healthy@804",
  "检查宿主运行时/依赖/契约健康。",
  "rill status / verify", "internal/cli/rill.go; B-093/B-094",
  "外部 agent 状态与文件哈希校验。", "宿主健康判定部分由外部承担。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli/rill.go", "P2", "—", "未复测：宿主健康检查待 Rill 环境验证", aids=["A-231"])
R("RILL_AGENT", "宿主后置校验", "宿主后置校验", "install.sh:rxa_host_post_verify@820",
  "安装/变更后做宿主侧后置校验。",
  "rill verify", "internal/cli/rill.go:rillCommand(verify); B-094",
  "外部 agent static_check；宿主后置校验等价未单独确认。", "后置校验粒度可能弱化。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli/rill.go", "P2", "—", "未复测：后置校验待 Rill 环境验证", aids=["A-232"])
R("RILL_AGENT", "卸载准备", "卸载准备", "install.sh:rxa_uninstall_prepare@17681",
  "准备卸载：备份意图、标记阶段。",
  "rill uninstall（编排）", "internal/cli/rill.go:rillUninstall; B-105",
  "外部 uninstall.sh 阶段；Go 侧编排验签/解包。", "准备阶段部分由外部脚本承担。", "源码核对 B-105。",
  PARTIAL, "B_GO B-105", "P2", "—", "未复测：卸载准备待隔离环境验证", aids=["A-233"])
R("RILL_AGENT", "卸载提交", "卸载提交", "install.sh:rxa_uninstall_commit@17681",
  "提交卸载：移除服务文件与目录。",
  "rill uninstall", "internal/cli/rill.go:rillUninstall; B-105",
  "服务文件由包内脚本落盘/移除。", "提交阶段部分由外部脚本承担。", "源码核对 B-105。",
  PARTIAL, "B_GO B-105", "P2", "—", "未复测：卸载提交待隔离环境验证", aids=["A-234"])
R("RILL_AGENT", "卸载意图原子写", "卸载意图原子写", "install.sh:rxa_uninstall_intent_atomic_write@17681",
  "以临时文件+rename 原子写卸载意图标记。",
  "（未发现等价原子标记）", "internal/cli/rill.go",
  "Go 侧未见等价的卸载意图原子写文件。", "卸载中断一致性保障弱化。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli/rill.go", "P3", "—", "未复测：意图原子写待故障注入验证", aids=["A-235"])
R("RILL_AGENT", "卸载中止", "卸载中止", "install.sh:rxa_uninstall_abort@17681",
  "中止卸载并回滚已准备内容。",
  "（未发现等价中止）", "internal/cli/rill.go",
  "Go 侧未见等价的卸载中止/回滚路径。", "卸载中止能力缺失。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli/rill.go", "P3", "—", "未复测：卸载中止待故障注入验证", aids=["A-236"])
R("RILL_AGENT", "卸载完成", "卸载完成", "install.sh:rxa_uninstall_finish@17681",
  "卸载完成清理临时项并确认。",
  "rill uninstall", "internal/cli/rill.go:rillUninstall; B-105",
  "外部脚本收尾；Go 侧编排。", "收尾部分由外部承担。", "源码核对 B-105。",
  PARTIAL, "B_GO B-105", "P2", "—", "未复测：卸载完成待隔离环境验证", aids=["A-237"])
R("RILL_AGENT", "Release bundle 安装", "Release bundle 安装", "install.sh:rxa_install_canonical_pin_bundle@17681",
  "安装 release 钉住 bundle（canonical pin）与原生辅助。",
  "rill install / 外部管理二进制", "internal/cli/rill.go; B-155",
  "二进制名与版本从 release 清单派生；bundle 安装经外部管理二进制。", "bundle 安装部分由外部承担。", "源码核对 B-155。",
  PARTIAL, "B_GO B-155", "P2", "—", "未复测：bundle 安装待隔离环境验证", aids=["A-238"])
R("RILL_AGENT", "Rill 已安装探测", "Rill 已安装探测", "install.sh:rxa_installed_probe@852",
  "探测 Rill 是否已安装（版本/路径/校验）。",
  "rill status", "internal/cli/rill.go; B-093",
  "外部 agent 探测。", "无感知退化。", "源码核对。",
  FULL, "B_GO B-093", "N/A", "—", "源码核对通过", aids=["A-239"])
R("RILL_AGENT", "核心候选守卫", "核心候选守卫", "install.sh:rxa_core_candidate_guard@17681",
  "校验核心候选版本/摘要/契约下限。",
  "（外部 bundle 守卫）", "internal/cli/rill.go",
  "候选守卫在外部 bundle 内；Go 侧仅做版本/钉住校验，核心候选守卫等价未在 Go 内确认。", "候选完整性校验部分外部承担。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli/rill.go", "P3", "—", "未复测：候选守卫契约待夹具回归", aids=["A-240"])
R("RILL_AGENT", "候选守卫", "候选守卫", "install.sh:rxa_candidate_guard@17681",
  "校验候选二进制架构/摘要/权限。",
  "（外部 bundle 守卫）", "internal/cli/rill.go",
  "同上，守卫逻辑位于外部 bundle。", "候选校验部分外部承担。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli/rill.go", "P3", "—", "未复测：候选守卫待夹具回归", aids=["A-241"])
R("RILL_AGENT", "重载管理器", "重载管理器", "install.sh:rxa_reload_manager@17681",
  "重载/重启 Rill 管理器进程。",
  "rill status / mode 编排", "internal/cli/rill.go; B-099",
  "管理器进程重载由外部管理二进制承担；Go 编排部分等价未确认。", "管理器重载部分外部承担。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli/rill.go", "P3", "—", "未复测：管理器重载待 Rill 环境验证", aids=["A-242"])
R("RILL_AGENT", "同步发布辅助", "同步发布辅助", "install.sh:rxa_sync_release_helper@17681",
  "同步发布辅助文件（helper/contract）。",
  "（外部 bundle 同步）", "internal/cli/rill.go",
  "辅助文件同步由外部 bundle 承担；Go 侧未见等价同步逻辑。", "辅助文件同步部分外部承担。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli/rill.go", "P3", "—", "未复测：辅助同步待 Rill 环境验证", aids=["A-243"])
R("RILL_AGENT", "发布对账", "发布对账", "install.sh:rxa_reconcile_release@17681",
  "对账本机已装与发布钉住版本。",
  "（外部 bundle 对账）", "internal/cli/rill.go",
  "对账由外部 bundle 承担；Go 侧版本钉住校验部分等价。", "发布对账部分外部承担。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli/rill.go", "P3", "—", "未复测：发布对账待 Rill 环境验证", aids=["A-244"])
R("RILL_AGENT", "按需发布对账", "按需发布对账", "install.sh:rxa_reconcile_if_needed@17681",
  "仅在版本/契约偏离时触发对账。",
  "（外部 bundle 对账）", "internal/cli/rill.go",
  "同上。", "按需对账部分外部承担。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli/rill.go", "P3", "—", "未复测：按需对账待 Rill 环境验证", aids=["A-245"])
R("RILL_AGENT", "下载主候选", "下载主候选", "install.sh:rxa_download_main_candidate@17681",
  "下载主候选二进制/包。",
  "（外部 bundle 下载）", "internal/cli/rill.go",
  "下载由外部 bundle 承担；Go 侧 release 清单派生部分等价。", "候选下载部分外部承担。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli/rill.go", "P3", "—", "未复测：候选下载待隔离环境验证", aids=["A-246"])
R("RILL_AGENT", "替换主候选", "替换主候选", "install.sh:rxa_replace_main_candidate@17681",
  "原子替换主候选为新版本。",
  "（外部 bundle 替换）", "internal/cli/rill.go",
  "替换由外部 bundle 承担。", "候选替换部分外部承担。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli/rill.go", "P3", "—", "未复测：候选替换待隔离环境验证", aids=["A-247"])
R("RILL_AGENT", "候选失败记录", "候选失败记录", "install.sh:rxa_candidate_failure_log@17681",
  "记录候选下载/替换失败原因与版本。",
  "（外部 bundle 记录）", "internal/cli/rill.go",
  "失败记录由外部 bundle 承担；Go 侧组件失败记录见 G-06 独有能力。", "候选失败记录部分外部承担。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli/rill.go", "P3", "—", "未复测：失败记录待 Rill 环境验证", aids=["A-248"])
R("RILL_AGENT", "刷新主脚本", "刷新主脚本", "install.sh:rxa_refresh_main_script@17681",
  "刷新 Rill 主脚本/包装器。",
  "（外部 bundle 刷新）", "internal/cli/rill.go",
  "主脚本刷新由外部 bundle 承担；Go 二进制自更新不等价于此。", "主脚本刷新部分外部承担。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli/rill.go", "P3", "—", "未复测：主脚本刷新待 Rill 环境验证", aids=["A-249"])
R("RILL_AGENT", "管理器动作分发", "管理器动作分发", "install.sh:rxa_manager_dispatch@17681",
  "按动作名分发到 Rill 管理器命令。",
  "rill 命令组", "internal/cli/rill.go:rillCommand; B-093…105",
  "Go 命令组覆盖状态/校验/诊断/时间线/模式/阶段/自动确认/熔断/安装卸载。", "动作分发对等。", "源码核对。",
  FULL, "B_GO B-093…B-105", "N/A", "—", "源码核对通过", aids=["A-250"])
R("RILL_AGENT", "RillML 生命周期", "RillML 生命周期", "install.sh:rxa_rillml@17681",
  "RillML 安装/升级/重装/回滚。",
  "rill rillml", "internal/cli/rill.go:rillCommand(rillml); B-097",
  "RillML 命令由外部管理二进制处理；生命周期编排细节委托外部。", "RillML 生命周期部分外部承担。", "源码核对 B-097。",
  PARTIAL, "B_GO B-097", "P2", "—", "未复测：RillML 生命周期待 Rill 环境验证", aids=["A-251"])
R("RILL_AGENT", "Agent 安装脚本", "Agent 安装脚本", "scripts/rill_agent_install.sh",
  "安装器：验签、解包、落服务文件、写目录与环境。",
  "外部 verified bundle install.sh", "internal/cli/rill.go:rillInstall; B-104",
  "Go 先 bash -n 再 bash 验签包安装器；脚本内 --impl/--destdir/exit64/65 等语义未在 Go 内重新实现。", "安装脚本行为边界在外部 bundle。", "源码核对 B-104; B_REPORT §9.2/R4。",
  PARTIAL, "B_GO B-104; REPORT.md §9.2", "P2", "—", "未复测：安装脚本语义待隔离环境验证", aids=["A-252"])
R("RILL_AGENT", "Agent 卸载脚本", "Agent 卸载脚本", "scripts/rill_agent_uninstall.sh",
  "卸载器：停服务、删文件、清目录。",
  "外部 bundle uninstall.sh", "internal/cli/rill.go:rillUninstall; B-105",
  "服务文件由包内脚本移除；脚本行为边界在外部 bundle。", "卸载脚本边界在外部 bundle。", "源码核对 B-105。",
  PARTIAL, "B_GO B-105", "P2", "—", "未复测：卸载脚本待隔离环境验证", aids=["A-253"])
R("RILL_AGENT", "Agent 校验脚本", "Agent 校验脚本", "scripts/rill_agent_verify.sh",
  "校验安装完整性/契约/版本下限。",
  "外部 bundle verify.sh（rill verify）", "internal/cli/rill.go:rillCommand(verify); B-094",
  "校验由外部 static_check 承担；Go 侧转发。", "校验脚本边界在外部 bundle。", "源码核对 B-094。",
  PARTIAL, "B_GO B-094", "P2", "—", "未复测：校验脚本待夹具回归", aids=["A-254"])
R("RILL_AGENT", "Agent 引导脚本", "Agent 引导脚本", "scripts/rill_agent_bootstrap.sh",
  "首次引导：目录、权限、初始配置。",
  "外部 bundle bootstrap.sh", "internal/cli/rill.go",
  "引导由外部 bundle 承担；Go 侧编排。", "引导脚本边界在外部 bundle。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli/rill.go", "P3", "—", "未复测：引导脚本待隔离环境验证", aids=["A-255"])

# ============ GO_BRIDGE ============
R("GO_BRIDGE", "入口 Go 归属判断", "入口 Go 归属判断", "install.sh:bridge_is_go_managed@14255",
  "判断当前安装是否由 Go 管理器归属（metadata single source of truth）。",
  "legacybridge 状态读取", "internal/legacybridge/bridge.go; store/metadata.go",
  "Go 归属由 metadata + 安装片段判定。", "无感知退化。", "源码核对。",
  FULL, "B_GO B-049", "N/A", "—", "源码核对通过", aids=["A-256"])
R("GO_BRIDGE", "设回 Bash 入口", "设回 Bash 入口", "install.sh:bridge_set_bash_entry@14272",
  "把入口切回 Bash 脚本（bridge deactivate）。",
  "bridge deactivate", "internal/cli/bridge.go:bridgeCommand(deactivate); B-055",
  "桥接停用/回退入口。", "无感知退化。", "源码核对 B-055。",
  FULL, "B_GO B-055", "N/A", "—", "源码核对通过", aids=["A-257"])
R("GO_BRIDGE", "保留已提交入口", "保留已提交入口", "install.sh:bridge_keep_committed_entry@14289",
  "保留已提交的入口选择，不被覆盖。",
  "metadata 单源保护", "internal/store/metadata.go",
  "导入不覆盖已提交归属；单源事实保护。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/store/metadata.go", "N/A", "—", "源码核对通过", aids=["A-258"])
R("GO_BRIDGE", "桥接安装清单", "桥接安装清单", "install.sh:bridge_install_manifest@14306",
  "记录桥接安装产物清单（journal/manifest）。",
  "bridge prepare 清单", "internal/legacybridge/bridge.go:667; B-051",
  "prepare 快照与计划落盘。", "无感知退化。", "源码核对 B-051。",
  FULL, "B_GO B-051", "N/A", "—", "源码核对通过", aids=["A-259"])
R("GO_BRIDGE", "Go 计划安装确保", "Go 计划安装确保", "install.sh:bridge_ensure_go_schedule_installed@14323",
  "确保 Go 侧调度作业已安装。",
  "schedule install", "internal/cli/schedule.go:install; B-060",
  "调度作业安装/对账。", "无感知退化。", "源码核对 B-060。",
  FULL, "B_GO B-060", "N/A", "—", "源码核对通过", aids=["A-260"])
R("GO_BRIDGE", "桥接迁移提议", "桥接迁移提议", "install.sh:bridge_migration_offer@14211",
  "同意前零网络；输出迁移审计与容器接受标记。",
  "bridge audit / prepare", "internal/cli/bridge.go; B-049/B-051",
  "只读审计与快照计划。", "无感知退化。", "源码核对。",
  FULL, "B_GO B-049/B-051", "N/A", "—", "源码核对通过", aids=["A-261"])
R("GO_BRIDGE", "Go 离线变更策略", "Go 离线变更策略", "install.sh:bridge_go_offline_mutation_policy@14340",
  "Go 归属下离线/只读变更策略与写入闸门。",
  "RequireSystemWrite 闸门", "internal/host; cli.go",
  "非特权/离线变更经 --allow-system-writes 闸门控制。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/host, internal/cli", "N/A", "—", "源码核对通过", aids=["A-262"])
R("GO_BRIDGE", "Go 归属拒绝 Bash 变更", "Go 归属拒绝 Bash 变更", "install.sh:bridge_go_refuse_bash_mutation@14357",
  "Go 归属下拒绝 Bash 侧变更覆盖。",
  "metadata 单源 + 导入保护", "internal/store/metadata.go; legacybridge",
  "Go 侧导入永不覆盖已提交 metadata；归属保护。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/store/metadata.go", "N/A", "—", "源码核对通过", aids=["A-263"])

# ============ SECURITY_METADATA ============
R("SECURITY_METADATA", "安装器元数据校验", "安装器元数据校验", "install.sh:installer_metadata_validate@1580",
  "校验安装器/发布元数据签名与字段。",
  "release 签名校验", "internal/release/signature.go; B-188",
  "清单/签名/摘要校验链。", "无感知退化。", "源码核对 B-188。",
  FULL, "B_GO B-188", "N/A", "—", "源码核对通过", aids=["A-264"])
R("SECURITY_METADATA", "Xray 安装器 URL", "Xray 安装器 URL", "install.sh:xray_installer_url@1600",
  "Xray 官方 install-release.sh 下载地址。",
  "xrayartifact 归档渠道", "internal/xrayartifact/artifact.go; B-170",
  "Go 从发布清单拉 Xray 归档；官方 install-release.sh 仅 Docker 构建使用，宿主运行时不走官方安装器。",
  "安装来源模型不同；属架构选择，非缺陷。", "源码核对 B-170。",
  INTENT, "本轮源码核对 internal/xrayartifact, internal/container", "P3", "—", "已核对：来源渠道模型差异记录在案", aids=["A-265"])
R("SECURITY_METADATA", "版本元数据公钥", "版本元数据公钥", "install.sh:versions_pubkey@1620",
  "版本清单签名校验公钥（可由环境覆写）。",
  "IDLELEO_RELEASE_PUBKEY_FILE 环境", "internal/release/signature.go",
  "公钥文件可由环境变量覆写；默认内置公钥。", "无感知退化。", "源码核对环境查找。",
  FULL, "本轮源码核对 internal/release/signature.go", "N/A", "—", "源码核对通过", aids=["A-266"])
R("SECURITY_METADATA", "版本元数据信任判定", "版本元数据信任判定", "install.sh:versions_trust@1640",
  "判定版本清单是否受信（签名+摘要+渠道）。",
  "release 信任判定", "internal/release/signature.go",
  "签名/摘要/渠道信任链。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/release/signature.go", "N/A", "—", "源码核对通过", aids=["A-267"])
R("SECURITY_METADATA", "版本清单加载", "版本清单加载", "install.sh:versions_load@1660",
  "加载版本清单 JSON（jsDelivr/raw 回退）。",
  "nginx/xray FetchVersions", "internal/nginx/versions.go; internal/xrayartifact",
  "清单解析与版本解析。", "无感知退化。", "源码核对。",
  FULL, "B_GO B-171/B-170", "N/A", "—", "源码核对通过", aids=["A-268"])
R("SECURITY_METADATA", "脚本发布元数据加载", "脚本发布元数据加载", "install.sh:shell_release_metadata_load@1680",
  "加载脚本发布元数据（版本/清单/签名）。",
  "release manifest 加载", "internal/release/manifest.go",
  "Go 管理器发布清单/元数据；脚本发布元数据概念映射到管理器 manifest。", "元数据加载模型不同，能力部分具备。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/release", "P3", "—", "未复测：发布元数据字段映射待夹具回归", aids=["A-269"])
R("SECURITY_METADATA", "发布 SHA 契约要求", "发布 SHA 契约要求", "install.sh:release_sha_contract@1700",
  "发布产物必须带 SHA 摘要并校验。",
  "release 摘要校验", "internal/release/signature.go",
  "下载产物摘要校验链。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/release/signature.go", "N/A", "—", "源码核对通过", aids=["A-270"])
R("SECURITY_METADATA", "日志初始化", "日志初始化", "install.sh:log_init@1720",
  "初始化日志目录/句柄与轮转配置。",
  "schedule.log / alert 记录", "internal/schedule/state.go; cli",
  "Go 侧调度日志/告警记录；运行时通用日志初始化等价未完全确认。", "日志初始化部分具备。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/schedule", "P3", "—", "未复测：运行时日志初始化待隔离环境验证", aids=["A-271"])
R("SECURITY_METADATA", "运行时密钥权限加固", "运行时密钥权限加固", "install.sh:runtime_secret_perms_harden@1740",
  "私钥/身份/配置文件权限收紧到 600/700。",
  "info/cert 0600 写入", "internal/cli/shareinfo.go:234; host",
  "敏感产物 0600 写入。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/cli/shareinfo.go, internal/host", "N/A", "—", "源码核对通过", aids=["A-272"])
R("SECURITY_METADATA", "文件日志启用", "文件日志启用", "install.sh:file_logging_enable@1760",
  "开启文件日志（访问/错误/操作）。",
  "（部分）", "internal/schedule/state.go",
  "调度/告警落盘；运行时文件日志启用等价未完全确认。", "文件日志部分具备。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/schedule", "P3", "—", "未复测：文件日志待隔离环境验证", aids=["A-273"])
R("SECURITY_METADATA", "日志记录", "日志记录", "install.sh:log_record@1780",
  "记录操作/错误条目到日志。",
  "alert/state 记录", "internal/schedule/state.go",
  "失败记录与告警落盘；通用操作日志记录等价未完全确认。", "日志记录部分具备。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/schedule", "P3", "—", "未复测：操作日志待隔离环境验证", aids=["A-274"])
R("SECURITY_METADATA", "日志轮转", "日志轮转", "install.sh:log_rotate@1800",
  "按大小/数量轮转主日志。",
  "xray logs rotate", "internal/cli/xraylogs.go; B-027",
  "日志轮转入口。", "无感知退化。", "源码核对 B-027。",
  FULL, "B_GO B-027", "N/A", "—", "源码核对通过", aids=["A-275"])
R("SECURITY_METADATA", "归档轮转", "归档轮转", "install.sh:archive_rotate@1820",
  "轮转历史归档（保留份数/压缩）。",
  "（未发现等价归档轮转）", "internal/cli",
  "Go 侧未见归档保留份数/压缩轮转等价逻辑。", "归档老化策略弱化。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli", "P3", "—", "未复测：归档轮转待隔离环境验证", aids=["A-276"])
R("SECURITY_METADATA", "安全回显", "安全回显", "install.sh:secure_echo@1840",
  "避免敏感值回显到终端/日志。",
  "（部分）", "internal/cli",
  "诊断输出脱敏部分具备（见脱敏行）；命令回显安全等价未完全确认。", "敏感回显防护部分具备。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli", "P3", "—", "未复测：回显防护待故障/输出核对", aids=["A-277"])
R("SECURITY_METADATA", "诊断文本脱敏", "诊断文本脱敏", "install.sh:diagnostic_redact@1860",
  "对诊断/链接文本中的敏感字段脱敏。",
  "（部分）", "internal/cli",
  "Go 诊断脱敏面较窄（F-03 记录）；UUID/密钥/路径等脱敏覆盖未逐一确认。", "脱敏覆盖部分具备。", "源码核对 F_SECURITY F-03。",
  PARTIAL, "F_SECURITY F-03; B_REPORT §9.4", "P3", "—", "未复测：脱敏覆盖待文本回归", aids=["A-278"])
R("SECURITY_METADATA", "安全删除", "安全删除", "install.sh:safe_rm@1880",
  "安全删除敏感临时文件（覆盖/清空）。",
  "（未发现等价安全删除）", "internal/cli",
  "Go 侧用普通删除；未见等价的覆盖式安全删除。", "敏感临时文件删除强度弱化。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/cli", "P3", "—", "未复测：安全删除待隔离环境验证", aids=["A-279"])
R("SECURITY_METADATA", "敏感文件权限应用", "敏感文件权限应用", "install.sh:sensitive_file_perms@1900",
  "对证书/密钥/身份文件应用持久权限。",
  "host 权限固化", "internal/host; shareinfo.go",
  "敏感产物权限 0600 固化。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/host, internal/cli/shareinfo.go", "N/A", "—", "源码核对通过", aids=["A-280"])
R("SECURITY_METADATA", "Xray 服务用户", "Xray 服务用户", "install.sh:xray_service_user@1920",
  "以专用非 root 用户运行 Xray 服务。",
  "（未在单元中发现 User= 指令）", "internal/runtime/systemd_xray.go",
  "Go systemd 单元未见显式 User= 专用用户；服务用户隔离等价未确认。", "服务运行用户隔离可能弱化。", "源码核对 systemd_xray.go 无 User=。",
  PARTIAL, "本轮源码核对 internal/runtime/systemd_xray.go", "P3", "—", "未复测：服务用户隔离待真实主机验证", aids=["A-281"])
R("SECURITY_METADATA", "Xray 服务用户组", "Xray 服务用户组", "install.sh:xray_service_group@1940",
  "以专用用户组运行 Xray 服务。",
  "（未在单元中发现 Group= 指令）", "internal/runtime/systemd_xray.go",
  "单元未见显式 Group= 专用组。", "服务组隔离可能弱化。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/runtime/systemd_xray.go", "P3", "—", "未复测：服务组隔离待真实主机验证", aids=["A-282"])
R("SECURITY_METADATA", "配置目录权限", "配置目录权限", "install.sh:config_dir_perms@1960",
  "配置目录权限收紧到 700/750。",
  "host 目录权限", "internal/host/paths.go",
  "配置/证书/身份目录权限固化。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/host/paths.go", "N/A", "—", "源码核对通过", aids=["A-283"])
R("SECURITY_METADATA", "配置权限加固", "配置权限加固", "install.sh:config_perms_harden@1980",
  "递归加固配置文件权限。",
  "host 权限固化", "internal/host",
  "配置文件权限加固。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/host", "N/A", "—", "源码核对通过", aids=["A-284"])
R("SECURITY_METADATA", "Xray 提权", "Xray 提权", "install.sh:xray_privilege_escalation@2000",
  "最小必要 capability 授予（避免全盘 cap 提权）。",
  "（未发现等价 capability 授予）", "internal/runtime",
  "Go 单元未见等价 CapabilityBoundingSet/AmbientCapabilities 最小授权。", "最小提权模型缺失。", "源码核对 runtime 包无 capability 代码。",
  PARTIAL, "本轮源码核对 internal/runtime", "P3", "—", "未复测：capability 策略待真实主机验证", aids=["A-285"])
R("SECURITY_METADATA", "配置路径设置", "配置路径设置", "install.sh:config_path@2020",
  "解析/设置配置根目录与关键文件路径。",
  "host paths 常量", "internal/host/paths.go:35-113",
  "全部受管路径集中定义。", "无感知退化。", "源码核对 paths.go。",
  FULL, "本轮源码核对 internal/host/paths.go:35-113", "N/A", "—", "源码核对通过", aids=["A-286"])
R("SECURITY_METADATA", "多用户探测", "多用户探测", "install.sh:multi_user_detect@2040",
  "探测配置中客户端用户数量。",
  "xray user list", "internal/cli/xray.go; B-015",
  "用户列表探测。", "无感知退化。", "源码核对 B-015。",
  FULL, "B_GO B-015", "N/A", "—", "源码核对通过", aids=["A-287"])
R("SECURITY_METADATA", "Reality 客户端计数", "Reality 客户端计数", "install.sh:reality_client_count@2060",
  "统计 Reality 入站客户端数量。",
  "xray user list", "internal/cli/xray.go",
  "用户计数等价。", "无感知退化。", "源码核对。",
  FULL, "B_GO B-015", "N/A", "—", "源码核对通过", aids=["A-288"])
R("SECURITY_METADATA", "UUID 集合提取", "UUID 集合提取", "install.sh:uuid_set_extract@2080",
  "从配置提取全部客户端 UUID 集合。",
  "identity 读取", "internal/xraycfg/identity.go; B-141",
  "UUID/identity 绑定读取。", "无感知退化。", "源码核对 B-141。",
  FULL, "B_GO B-141", "N/A", "—", "源码核对通过", aids=["A-289"])
R("SECURITY_METADATA", "JSON 配置更新", "JSON 配置更新", "install.sh:json_config_update@2100",
  "安全地更新 Xray 配置 JSON 节点（保结构）。",
  "xraycfg edit runtime", "internal/xraycfg/edit.go",
  "运行时配置节点更新与校验。", "无感知退化。", "源码核对 edit.go。",
  FULL, "本轮源码核对 internal/xraycfg/edit.go", "N/A", "—", "源码核对通过", aids=["A-290"])

# ============ ENV_VAR (部分 1) ============
R("ENV_VAR", "环境变量 _TEST_MODE", "_TEST_MODE", "install.sh:_TEST_MODE@2120",
  "Bash 测试模式开关。",
  "（无等价环境变量）", "—",
  "Go 侧无 _TEST_MODE 对应；测试经 --root 沙箱与夹具。", "Bash 测试模式能力不迁移（R11 类）。", "源码核对：Go 无该 env。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：测试模式走沙箱/夹具", aids=["A-291"])
R("ENV_VAR", "环境变量 NO_COLOR", "NO_COLOR", "install.sh:NO_COLOR@2130",
  "标准 NO_COLOR 关闭彩色输出。",
  "（部分：--ascii/终端探测）", "internal/cli",
  "Go 支持 --ascii 与终端探测；NO_COLOR 标准环境未显式识别。", "脚本化关色能力部分缺失。", "源码核对 env 查找表无 NO_COLOR。",
  PARTIAL, "本轮源码核对 internal/cli env 查找", "P3", "—", "未复测：NO_COLOR 识别待输出核对", aids=["A-292"])
R("ENV_VAR", "环境变量 ACME_DIRECTORY", "IDLELEO_ACME_DIRECTORY", "install.sh:IDLELEO_ACME_DIRECTORY@2140",
  "覆写 ACME 目录（ staging/生产）。",
  "IDLELEO_ACME_DIRECTORY", "internal/acme/acme.go",
  "Go 显式识别并覆写 ACME 目录。", "无感知退化。", "源码核对 env 查找。",
  FULL, "本轮源码核对 internal/acme/acme.go", "N/A", "—", "源码核对通过", aids=["A-293"])
R("ENV_VAR", "环境变量 ACME_LEGACY", "IDLELEO_ACME_LEGACY", "install.sh:IDLELEO_ACME_LEGACY@2150",
  "强制使用 legacy acme.sh 路径。",
  "IDLELEO_ACME_LEGACY", "internal/acme; B-181",
  "Go 显式识别；legacy 为 opt-in 委托。", "无感知退化。", "源码核对 B-181。",
  FULL, "B_GO B-181", "N/A", "—", "源码核对通过", aids=["A-294"])
R("ENV_VAR", "环境变量 ALERT_WEBHOOK", "IDLELEO_ALERT_WEBHOOK", "install.sh:IDLELEO_ALERT_WEBHOOK@2160",
  "覆写告警 Webhook URL。",
  "jobs.json 告警 Webhook 配置", "internal/schedule/alert.go",
  "Go 告警 Webhook 走作业配置；环境覆写未识别。", "Webhook 环境覆写能力缺失。", "源码核对 env 查找无该变量。",
  PARTIAL, "本轮源码核对 internal/schedule/alert.go", "P3", "—", "未复测：Webhook 配置待调度环境验证", aids=["A-295"])
R("ENV_VAR", "环境变量 ALLOW_SYSTEM_WRITES", "IDLELEO_ALLOW_SYSTEM_WRITES", "install.sh:IDLELEO_ALLOW_SYSTEM_WRITES@2170",
  "允许系统级写入闸门。",
  "IDLELEO_ALLOW_SYSTEM_WRITES", "internal/host",
  "Go 显式识别并控制写入闸门。", "无感知退化。", "源码核对 env 查找。",
  FULL, "本轮源码核对 internal/host", "N/A", "—", "源码核对通过", aids=["A-296"])
R("ENV_VAR", "环境变量 APT_CACHE", "IDLELEO_APT_CACHE", "install.sh:IDLELEO_APT_CACHE@2180",
  "APT 缓存目录覆写。",
  "（无等价）", "—",
  "Go 管理器不运行系统包管理器，无 APT 缓存概念。", "不适用（R11 类）。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：不适用", aids=["A-297"])
R("ENV_VAR", "环境变量 BRIDGE_JOURNAL", "IDLELEO_BRIDGE_JOURNAL", "install.sh:IDLELEO_BRIDGE_JOURNAL@2190",
  "桥接 journal 路径覆写。",
  "（无等价）", "—",
  "Go 事务 journal 路径由 host paths 定义，不接受该 env 覆写。", "路径覆写能力不迁移（R11 类）。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：journal 路径内置", aids=["A-298"])
R("ENV_VAR", "环境变量 BRIDGE_MANIFEST", "IDLELEO_BRIDGE_MANIFEST", "install.sh:IDLELEO_BRIDGE_MANIFEST@2200",
  "桥接 manifest 路径覆写。",
  "（无等价）", "—",
  "同上，manifest 路径内置。", "路径覆写不迁移。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：manifest 路径内置", aids=["A-299"])
R("ENV_VAR", "环境变量 BRIDGE_MANIFEST_URL", "IDLELEO_BRIDGE_MANIFEST_URL", "install.sh:IDLELEO_BRIDGE_MANIFEST_URL@2210",
  "桥接 manifest 远程 URL 覆写。",
  "（无等价）", "—",
  "Go 无远程 manifest URL env。", "远程清单覆写不迁移。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：无远程 manifest env", aids=["A-300"])
