#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Agent C 对等矩阵生成器（本轮独立成果）。
读取 A_BASH/bash-inventory.json（434）与 B_GO/go-inventory.json（183），
按用户能力分组建立对等矩阵，输出 parity-matrix.csv 与 coverage.json。
仅在本目录写入；不修改产品代码或其他目录。
"""
import csv
import json
import os
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
A_INV = os.path.join(ROOT, "A_BASH", "bash-inventory.json")
B_INV = os.path.join(ROOT, "B_GO", "go-inventory.json")

# 结果枚举
FULL = "FULL_EQUIVALENT"
BETTER = "FULL_BETTER"
PARTIAL = "PARTIAL"
MISSING = "MISSING"
INTENT = "INTENTIONAL_DIFFERENCE"
UNVER = "UNVERIFIED"

# 每条: (分类, 功能名称, Bash入口, Bash源码, Bash行为, Go入口, Go源码, Go差异,
#        用户影响, 验证方式, 结果, 证据引用, 严重级别, 修复提交, 复测, 基线来源, Go独有, [A ID], [also])
ROWS = []

def R(cat, name, b_entry, b_src, b_act, g_entry, g_src, g_diff, impact, verify,
      result, evidence, sev, fix, retest, baseline="A+B", go_only="否", aids=None, also=None):
    ROWS.append(dict(
        分类=cat, 功能名称=name, Bash入口命令=b_entry, Bash源码位置=b_src,
        Bash默认行为=b_act, Go入口命令=g_entry, Go源码位置=g_src, Go默认行为差异=g_diff,
        用户影响=impact, 验证方式=verify, 结果=result, 证据引用=evidence, 严重级别=sev,
        修复提交=fix, 复测结果=retest, 基线来源=baseline, Go独有=go_only,
        对应Bash清单=aids or [], also_appears_in=also or []))

# ============ CLI_READONLY ============
R("CLI_READONLY", "命令行帮助 (-h/--help)", "-h/--help", "install.sh:show_help@14638",
  "打印命令行帮助与全部快捷参数；依赖安装前最早派发，免 root。",
  "idleleo --help / help", "cmd/idleleo/main.go:17; internal/cli/cli.go:usage",
  "全局 --help/--version 解析后派发 cli.Run；帮助表覆盖 108 条白名单路径。",
  "无感知退化。", "源码核对 + B_GO evidence/01-help.txt 帮助输出。",
  FULL, "B_GO/go-inventory.json B-001; evidence/01-help.txt", "N/A", "—",
  "源码/只读探测核对通过", aids=["A-001"])
R("CLI_READONLY", "配置摘要与分享信息展示 (-s/--show)", "-s/--show", "install.sh:dispatch_pure_readonly_command@17492",
  "展示配置摘要、生成分享链接并显示连接信息。",
  "idleleo show / status", "internal/cli/cli.go:dispatch/show,status",
  "show 收集分享信息；status 输出状态报告（含组件失败记录）。",
  "无感知退化。", "源码核对 + B_GO evidence/03-readonly-probe.txt。",
  FULL, "B_GO B-004/B-005; evidence/03-readonly-probe.txt", "N/A", "—",
  "源码/只读探测核对通过", aids=["A-002"])
R("CLI_READONLY", "Xray 访问/错误日志查看", "--access-log/-xa; --error-log/-xe",
  "install.sh:show_access_log; show_error_log",
  "查看/跟随 Xray 访问日志与错误日志。",
  "idleleo xray logs show", "internal/cli/xraylogs.go:xrayLogs(show)",
  "B-025 标注 partial：缺少必填位置/值 flag 时直接打印 usage（exit 2），无默认跟随视图。",
  "用户需显式传日志路径/参数；无默认视图，易用性边界。", "源码核对 B-025 状态 partial。",
  PARTIAL, "B_GO B-025; REPORT.md §9.2", "P2", "—",
  "未复测：本轮仅静态/只读核对；默认视图缺失待真实日志环境验证", aids=["A-003", "A-004", "A-057", "A-058"])
R("CLI_READONLY", "流量统计查看与实时监控", "--stats; --stats-watch",
  "install.sh:xray_stats_cli@11671",
  "确保 stats 监听就绪后打印上下行流量；watch 子命令持续刷新。",
  "idleleo stats [--watch --samples N]", "internal/cli/stats.go:statsCommand; B-179",
  "stats 主路径实现；enable/disable/repair-listen/reset 为隐藏位置子命令（B-179 partial），未列入白名单，顶层帮助不枚举。",
  "统计重置/监听修复需走隐藏位置参数，发现性不足。", "源码核对 stats.go:30-36 隐藏分支。",
  PARTIAL, "B_GO B-072/B-179; REPORT.md §2.2", "P2", "—",
  "未复测：隐藏子命令可达性待 PTY/CLI 实测", aids=["A-005", "A-006"])
R("CLI_READONLY", "Rill Agent 状态查询", "--rill-agent-status",
  "install.sh:rxa_dispatch@manager",
  "查询判断引擎/Agent 状态（JSON）。",
  "idleleo rill status", "internal/cli/rill.go:rillCommand(status)",
  "经外部管理二进制查询状态；二进制缺失时 exit 6。",
  "无感知退化；外部 agent 不可用时明确报错。", "源码核对 + B_GO evidence/06-readonly-probe-2.txt。",
  FULL, "B_GO B-093; evidence/06-readonly-probe-2.txt", "N/A", "—",
  "源码/只读探测核对通过", aids=["A-007"])
R("CLI_READONLY", "Rill Agent 诊断", "--rill-agent-diagnose",
  "install.sh:rxa_dispatch@manager",
  "对 Rill Agent 做诊断。",
  "idleleo rill diagnose", "internal/cli/rill.go:rillCommand(diagnose)",
  "转发外部管理二进制 diagnose。", "无感知退化。", "源码核对 B-095。",
  FULL, "B_GO B-095", "N/A", "—", "源码核对通过", aids=["A-008"])
R("CLI_READONLY", "Rill Agent 运行时间线", "--rill-agent-timeline",
  "install.sh:rxa_dispatch@manager",
  "读取 Rill Agent 运行时间线。",
  "idleleo rill timeline", "internal/cli/rill.go:rillCommand(timeline)",
  "转发外部管理二进制 timeline。", "无感知退化。", "源码核对 B-096。",
  FULL, "B_GO B-096", "N/A", "—", "源码核对通过", aids=["A-009"])
R("CLI_READONLY", "Rill 自动确认/自动模式状态", "--rill-agent-auto-status",
  "install.sh:rxa_dispatch@manager",
  "查看自动确认/自动模式当前状态。",
  "idleleo rill auto status", "internal/cli/rill.go:rillCommand(auto status)",
  "转发外部管理二进制 auto status。", "无感知退化。", "源码核对 B-101。",
  FULL, "B_GO B-101", "N/A", "—", "源码核对通过", aids=["A-010"])
R("CLI_READONLY", "Bash↔Rill 集成面自检", "--rill-integration-self-check",
  "install.sh:rxa_integration_self_check@1434",
  "校验 host contract、归属文件、必备能力与版本下限。",
  "idleleo doctor / rill verify（部分重叠）", "internal/cli/doctor.go; internal/cli/rill.go:rillCommand(verify)",
  "无一一对应的集成自检入口；doctor 做通用诊断，rill verify 校验外部 agent 文件/哈希，host contract/归属/能力下限核对未在 Go 侧独立暴露。",
  "迁移/集成后缺少一键自检；需人工对照 contract。", "源码核对：Go 侧无 self-check 等价命令。",
  PARTIAL, "本轮源码核对 internal/cli/doctor.go,rill.go", "P2", "—",
  "未复测：集成自检路径待真实 Rill 环境验证", aids=["A-011"])

# ============ CLI_OFFLINE_MUTATION ============
R("CLI_OFFLINE_MUTATION", "全量卸载 (--purge/--uninstall)", "--purge/--uninstall",
  "install.sh:uninstall_all@11881",
  "先确认后依次卸载 Xray、Nginx、证书与配置并 reload systemd。",
  "idleleo xray uninstall", "internal/cli/xray.go:xrayUninstall",
  "提供 xray 卸载入口；无单独的「全量卸载（含 Nginx/证书/配置）」一键入口，Nginx 卸载需经容器/服务路径。",
  "卸载场景需分步操作；全量清理入口弱化。", "源码核对 xray.go 卸载分支。",
  PARTIAL, "B_GO B-011; REPORT.md §2", "P2", "—",
  "未复测：卸载清理完整性待隔离环境验证", aids=["A-012"])
R("CLI_OFFLINE_MUTATION", "启动 Xray 服务", "--service-start",
  "install.sh:service_start@9342",
  "启动 Xray（必要时拉起相关服务）。",
  "idleleo service start", "internal/cli/service.go:serviceCommand(start)",
  "受管服务启动；systemd 或容器直连 PID 模式。", "无感知退化。", "源码核对 B-074。",
  FULL, "B_GO B-074", "N/A", "—", "源码核对通过", aids=["A-013"])
R("CLI_OFFLINE_MUTATION", "停止 Xray 服务", "--service-stop",
  "install.sh:service_stop@9368",
  "停止 Xray 及相关服务。",
  "idleleo service stop", "internal/cli/service.go:serviceCommand(stop)",
  "受管服务停止。", "无感知退化。", "源码核对 B-075。",
  FULL, "B_GO B-075", "N/A", "—", "源码核对通过", aids=["A-014"])
R("CLI_OFFLINE_MUTATION", "重启 Xray 服务", "--service-restart",
  "install.sh:service_restart@9315",
  "重启 Xray 服务并重载配置。",
  "idleleo service restart", "internal/cli/service.go:serviceCommand(restart)",
  "受管服务重启并校验 active。", "无感知退化。", "源码核对 B-076。",
  FULL, "B_GO B-076", "N/A", "—", "源码核对通过", aids=["A-015"])
R("CLI_OFFLINE_MUTATION", "流量统计计数器重置", "--stats-reset",
  "install.sh:xray_stats_cli@11671",
  "重置流量统计计数器（reset 子命令）。",
  "idleleo stats reset（隐藏位置子命令）", "internal/cli/stats.go:30-36",
  "reset 位于 statsCommand 内部，未列入 commandFlags 白名单，顶层帮助不枚举。",
  "重置需记忆隐藏参数；发现性不足。", "源码核对 stats.go 隐藏分支。",
  PARTIAL, "B_GO B-179; REPORT.md §2.2", "P2", "—",
  "未复测：隐藏 reset 可达性待实测", aids=["A-016"])
R("CLI_OFFLINE_MUTATION", "目录备份", "--backup",
  "install.sh:backup_directories@15014",
  "备份配置/证书/二进制/GeoData 等到归档（含还原清单）。",
  "idleleo backup create", "internal/cli/backup.go:backupCreate",
  "tar.gz 归档含私钥，默认 etc/idleleo/backup/manual-<UTC>.tar.gz。", "无感知退化。", "源码核对 B-108。",
  FULL, "B_GO B-108; REPORT.md §7.2", "N/A", "—", "源码核对通过", aids=["A-017"])
R("CLI_OFFLINE_MUTATION", "目录恢复", "--restore",
  "install.sh:restore_directories@15363",
  "从归档恢复配置/证书；含 GeoData 布局自愈。",
  "idleleo backup restore", "internal/cli/backup.go:backupRestore",
  "事务保护下替换活文件。", "无感知退化。", "源码核对 B-110。",
  FULL, "B_GO B-110", "N/A", "—", "源码核对通过", aids=["A-018"])
R("CLI_OFFLINE_MUTATION", "Rill Agent 管理菜单", "--rill-agent",
  "install.sh:rxa_menu@747",
  "进入 Rill Agent 管理菜单（安装/模式/校验/卸载/诊断/时间线/自动确认等）。",
  "idleleo rill <status|verify|diagnose|timeline|rillml|fuse-ack|mode|route-stage|auto|install|uninstall>",
  "internal/cli/rill.go:rillCommand",
  "rill 命令组覆盖 Bash 菜单项；编排经外部管理二进制。", "无感知退化。", "源码核对 B-093…105。",
  FULL, "B_GO B-093…B-105", "N/A", "—", "源码核对通过", aids=["A-019"])
R("CLI_OFFLINE_MUTATION", "Rill 安全停用模式", "--rill-agent-safe-disable",
  "install.sh:rxa_dispatch@manager",
  "切换 Agent 模式到 safe-disabled（不删除判断引擎）。",
  "idleleo rill mode", "internal/cli/rill.go:rillCommand(mode)",
  "三模式 normal/observe-only/safe-disabled 编排。", "无感知退化。", "源码核对 B-099。",
  FULL, "B_GO B-099", "N/A", "—", "源码核对通过", aids=["A-020"])
R("CLI_OFFLINE_MUTATION", "Rill Agent 完整性校验", "--rill-agent-verify",
  "install.sh:rxa_dispatch@manager",
  "校验 Rill Agent 安装完整性。",
  "idleleo rill verify", "internal/cli/rill.go:rillCommand(verify)",
  "转发外部管理二进制 static_check。", "无感知退化。", "源码核对 B-094。",
  FULL, "B_GO B-094", "N/A", "—", "源码核对通过", aids=["A-021"])
R("CLI_OFFLINE_MUTATION", "Rill 路由阶段指定", "--rill-agent-route-stage",
  "install.sh:rxa_dispatch@manager",
  "显式指定/更新 Rill 路由阶段。",
  "idleleo rill route-stage", "internal/cli/rill.go:rillCommand(route-stage)",
  "转发外部管理二进制 route-stage。", "无感知退化。", "源码核对 B-100。",
  FULL, "B_GO B-100", "N/A", "—", "源码核对通过", aids=["A-022"])
R("CLI_OFFLINE_MUTATION", "Rill 自动确认开启", "--rill-agent-auto-confirm",
  "install.sh:rxa_dispatch@manager",
  "开启自动确认。",
  "idleleo rill auto confirm", "internal/cli/rill.go:rillCommand(auto confirm)",
  "转发外部管理二进制 auto confirm。", "无感知退化。", "源码核对 B-102。",
  FULL, "B_GO B-102", "N/A", "—", "源码核对通过", aids=["A-023"])
R("CLI_OFFLINE_MUTATION", "Rill 自动确认撤销", "--rill-agent-auto-revoke",
  "install.sh:rxa_dispatch@manager",
  "撤销自动确认。",
  "idleleo rill auto revoke", "internal/cli/rill.go:rillCommand(auto revoke)",
  "转发外部管理二进制 auto revoke。", "无感知退化。", "源码核对 B-103。",
  FULL, "B_GO B-103", "N/A", "—", "源码核对通过", aids=["A-024"])
R("CLI_OFFLINE_MUTATION", "Rill 熔断确认", "--rill-agent-fuse-ack",
  "install.sh:rxa_dispatch@manager",
  "确认熔断/保险丝状态。",
  "idleleo rill fuse-ack", "internal/cli/rill.go:rillCommand(fuse-ack)",
  "转发外部管理二进制 fuse-ack。", "无感知退化。", "源码核对 B-098。",
  FULL, "B_GO B-098", "N/A", "—", "源码核对通过", aids=["A-025"])
R("CLI_OFFLINE_MUTATION", "Rill Agent 卸载", "--rill-agent-uninstall",
  "install.sh:rxa_dispatch@manager",
  "走 prepare/verify/mark/commit 流程卸载 Agent。",
  "idleleo rill uninstall", "internal/cli/rill.go:rillUninstall",
  "调用包内 uninstall.sh（外部 agent shell 阶段）；Go 侧仅编排验签/解包。",
  "卸载服务文件由外部脚本落盘，外部脚本缺陷会传导到本机服务层。", "源码核对 B-105; B_REPORT §9.6。",
  PARTIAL, "B_GO B-105; REPORT.md §9.6/R4", "P2", "—",
  "未复测：卸载清理与残留待隔离环境验证", aids=["A-026"])
R("CLI_OFFLINE_MUTATION", "旧版 GeoData 迁移 (内部命令)", "--internal-geodata-migrate-legacy",
  "install.sh:geodata_migrate_legacy@6134",
  "迁移旧引用到原生布局；旧 cron 关闭；迁移失败 fail-closed。",
  "geodata MigrateLegacyDir", "internal/geodata/apply.go:216-265",
  "迁移 foreign /usr/local/share/xray 树到原生布局；任一非规则项/失败即报错不静默保留旧引用。",
  "无感知退化。", "源码核对 apply.go MigrateLegacyDir fail-closed 分支。",
  FULL, "本轮源码核对 internal/geodata/apply.go:216", "N/A", "—",
  "源码核对通过", aids=["A-027"])

# ============ CLI_ONLINE ============
R("CLI_ONLINE", "TLS+Nginx 安装 (-1)", "-1/--install-tls", "install.sh:install_xray_ws_tls@13014",
  "TLS+Nginx 部署（ws/grpc/xhttp 及组合），依赖→域名/端口/账号/路径→部署→证书。",
  "idleleo xray install --mode tls", "internal/xraycfg/xraycfg.go:27; B-159",
  "tls 模式受管 Nginx 前端；传输 ws/grpc/xhttp/组合由生成器与分享渲染支持。",
  "无感知退化。", "源码核对 B-159/B-162…167。",
  FULL, "B_GO B-159; REPORT.md §5.1", "N/A", "—", "源码核对通过", aids=["A-028"])
R("CLI_ONLINE", "Reality 安装 (-2)", "-2/--install-reality", "install.sh:install_xray_reality@13131",
  "Reality 安装（标准/Nginx 前置/传输组合/主备负载均衡），采集 target、serverNames、shortIds、spiderx。",
  "idleleo xray install --mode reality|reality-nginx|reality-balance",
  "internal/xraycfg/xraycfg.go:27; B-156/157/158",
  "三种 Reality 模式 + 主备角色；密钥/shortId/spiderX 由生成器处理。",
  "无感知退化。", "源码核对 B-156…158。",
  FULL, "B_GO B-156/B-157/B-158", "N/A", "—", "源码核对通过", aids=["A-029"])
R("CLI_ONLINE", "ONLY 无加密安装 (-3)", "-3/--install-none", "install.sh:install_xray_ws_only@13212",
  "ONLY（无 TLS/无 Nginx）传输安装；默认回环监听；需 Y/N 确认。",
  "idleleo xray install --mode none", "internal/xraycfg/xraycfg.go:27; B-160",
  "none 明文公网端口；非回环监听需显式确认（AllowNonLoopback）。", "无感知退化。", "源码核对 B-160。",
  FULL, "B_GO B-160", "N/A", "—", "源码核对通过", aids=["A-030"])
R("CLI_ONLINE", "Nginx Stream 中转安装", "--install-relay", "install.sh:install_nginx_relay@12654",
  "Stream TCP 透传安装；不在本机装 Xray，不终止 TLS/REALITY；防火墙同步、后端连通测试、卸载与残留清理。",
  "idleleo xray relay", "internal/cli/xray.go:xrayRelay; B-014",
  "渲染 relay-stream.conf 前端；后端 target host:port 校验；不在本机终止 TLS/REALITY。", "无感知退化。", "源码核对 xrayRelay。",
  FULL, "B_GO B-014; REPORT.md §7.3", "N/A", "—", "源码核对通过", aids=["A-031"])
R("CLI_ONLINE", "旧版 XTLS 入口（已取消）", "-4/--install-xtls", "install.sh:list@14470",
  "旧版 XTLS 模式已取消；调用即报错并提示改用 relay/reality，退出。",
  "（无对应入口）", "—",
  "Go 未保留该已废弃兼容入口。", "Bash 自身也已拒绝；不构成用户能力损失。", "源码核对 install.sh 取消分支。",
  INTENT, "本轮源码核对 install.sh:list@14470", "P3", "—",
  "已核对：废弃入口不再暴露", aids=["A-032"])
R("CLI_ONLINE", "追加 Nginx upstream 后端", "-5/--add-upstream", "install.sh:nginx_upstream_server_set@4811",
  "在 Nginx upstream 中追加后端服务器（负载均衡上游）。",
  "idleleo xray balance add", "internal/cli/balance.go:xrayBalance(add)",
  "负载均衡上游后端增删；列表为 partial（缺参打印 usage，B-016）。", "无感知退化。", "源码核对 B-016/B-017。",
  PARTIAL, "B_GO B-016/B-017", "P2", "—", "列表默认视图待实测", aids=["A-033"])
R("CLI_ONLINE", "追加 Reality serverNames", "-6/--add-servernames", "install.sh:nginx_servernames_server_set@4854",
  "追加 serverNames（Reality 域名集合）。",
  "idleleo xray config edit --server-names", "internal/cli/xrayedit.go; B-024",
  "配置编辑更新 serverNames 集合；reality-balance 限恰好一个 server-name。", "无感知退化。", "源码核对 B-024。",
  FULL, "B_GO B-024", "N/A", "—", "源码核对通过", aids=["A-034"])
R("CLI_ONLINE", "SNI 防护策略选择", "-sg/--sni-guard", "install.sh:reset_sni_guard_policy@6845",
  "选择隔离(isolate,默认)/诱饵站点(decoy)/拒绝(reject)；decoy 产物未就绪回退 isolate；端口冲突报错。",
  "idleleo xray guard show|set", "internal/cli/guard.go:xrayGuard; B-020/021",
  "未知 SNI 策略在线切换/查看；decoy 域记录于 metadata SNIGuard。",
  "策略切换能力对等；默认值回填差异见 N11 行（已批准 INTENTIONAL_DIFFERENCE）。", "源码核对 B-020/021。",
  FULL, "B_GO B-020/B-021; evidence/round-20261221-n06-guard.txt", "N/A", "—",
  "源码核对通过", aids=["A-035"], also=["C-034"])
R("CLI_ONLINE", "【N11 已批准】SNI Guard 默认值回填", "Bash 每次可变启动回填默认字段",
  "install.sh:ensure_reality_sni_guard_defaults@6814",
  "补 default 字段但保留已有值。",
  "（不做）", "internal/xraycfg/edit.go",
  "新装/沿用旧配置不写 Bash 式默认回填；按当前配置显式设置策略。2026-12-22 用户确认维持不做。",
  "迁移/升级时需显式选择策略；Go 不写隐藏默认值，更可预测。", "批准记录见 15-P2-P3-FINAL-DISPOSITIONS.md N11。",
  INTENT, "docs/.../15-P2-P3-FINAL-DISPOSITIONS.md N11; 2026-12-22 用户裁决", "P3", "—",
  "已核对：与批准记录一致，不重开为缺陷", aids=[])
R("CLI_ONLINE", "自动更新（脚本/组件）", "-au/--auto-update", "install.sh:auto_update@7929",
  "定时/手动自动更新脚本与组件；失败记 update_failed.json；更新锁防并发。",
  "schedule auto-update 作业", "internal/schedule/schedule.go:91; B-130",
  "显式降级：仅经 Go 发布渠道自更新管理器二进制；遗留 Xray/Nginx 自动更新 cron 在 Go 等价落地前保留。另见 B-R2：layer2 目标取默认源。",
  "运维需注意 Go 调度尚未接管 Xray/Nginx 自动更新；旧 cron 保留。", "源码核对 schedule.go:91; B_REPORT §4.1/R3。",
  PARTIAL, "B_GO B-130; REPORT.md §4.1/R3", "P2", "—",
  "未复测：自动更新端到端未在本轮执行", aids=["A-036"])
R("CLI_ONLINE", "清理访问/错误日志", "-c/--clean-logs", "install.sh:clean_logs@9836",
  "清理/截断访问与错误日志。",
  "idleleo xray logs clean", "internal/cli/xraylogs.go:xrayLogs(clean)",
  "日志清理入口。", "无感知退化。", "源码核对 B-026。",
  FULL, "B_GO B-026", "N/A", "—", "源码核对通过", aids=["A-037"])
R("CLI_ONLINE", "证书状态检查", "-cs/--cert-status", "install.sh:check_cert_status@9517",
  "检查签发/到期/归属管理标记/legacy acme 识别。",
  "idleleo xray cert status", "internal/cli/cert.go:xrayCertStatus",
  "证书状态读取。", "无感知退化。", "源码核对 B-023。",
  FULL, "B_GO B-023", "N/A", "—", "源码核对通过", aids=["A-038"])
R("CLI_ONLINE", "手动续签证书", "-cu/--cert-update", "install.sh:cert_update_manuel@9577",
  "手动触发证书续签/更新。",
  "idleleo xray cert renew", "internal/cli/cert.go:xrayCert(renew)",
  "原生 ACME 续签；legacy acme.sh 为 opt-in 委托。", "无感知退化。", "源码核对 B-048。",
  FULL, "B_GO B-048", "N/A", "—", "源码核对通过", aids=["A-039"])
R("CLI_ONLINE", "证书自动续签计划", "-cau/--cert-auto-update", "install.sh:acme_cron_update@9385",
  "配置/更新证书自动续签（cron 条目或 systemd timer）。",
  "idleleo xray cert auto-update / schedule cert-renew", "internal/cli/cert.go:xrayCertAutoUpdate; B-047/B-131",
  "原生 ACME 续期路径；缺域名/窗口时跳过并告警。", "无感知退化。", "源码核对 B-047/B-131。",
  FULL, "B_GO B-047/B-131", "N/A", "—", "源码核对通过", aids=["A-040"])
R("CLI_ONLINE", "Fail2ban 进入/主菜单", "-f/--set-fail2ban", "install.sh:set_fail2ban@9685",
  "确保子脚本就绪并进入主菜单（安装/管理/卸载/状态）。",
  "idleleo fail2ban install / status", "internal/cli/fail2ban.go:fail2banCommand",
  "Fail2ban 集成安装/状态；Go 管理器不运行系统包管理器。", "无感知退化。", "源码核对 B-032/031。",
  FULL, "B_GO B-031/B-032", "N/A", "—", "源码核对通过", aids=["A-041"])
R("CLI_ONLINE", "Fail2ban 状态/封禁列表", "--fail2ban-list", "install.sh:set_fail2ban_cli@9696",
  "命令行查看状态与活动 jail/封禁 IP。",
  "idleleo fail2ban banned / status", "internal/cli/fail2ban.go:fail2banCommand(banned/status)",
  "封禁列表与活动 jail 查看。", "无感知退化。", "源码核对 B-034/031。",
  FULL, "B_GO B-034", "N/A", "—", "源码核对通过", aids=["A-042"])
R("CLI_ONLINE", "Fail2ban 解封", "--fail2ban-unban", "install.sh:set_fail2ban_cli@9696",
  "按 jail 与 IP 快速解封。",
  "idleleo fail2ban unban", "internal/cli/fail2ban.go:fail2banCommand(unban)",
  "按 jail+IP 解封。", "无感知退化。", "源码核对 B-035。",
  FULL, "B_GO B-035", "N/A", "—", "源码核对通过", aids=["A-043"])
R("CLI_ONLINE", "Fail2ban 信任添加", "--fail2ban-trust-add", "install.sh:set_fail2ban_cli@9696",
  "添加可信 IP/CIDR 到 ignoreip 持久化。",
  "idleleo fail2ban trust add", "internal/cli/fail2ban.go:fail2banCommand(trust add)",
  "ignoreip 持久化增删。", "无感知退化。", "源码核对 B-036。",
  FULL, "B_GO B-036", "N/A", "—", "源码核对通过", aids=["A-044"])
R("CLI_ONLINE", "Fail2ban 信任移除", "--fail2ban-trust-del", "install.sh:set_fail2ban_cli@9696",
  "移除可信 IP/CIDR。",
  "idleleo fail2ban trust del", "internal/cli/fail2ban.go:fail2banCommand(trust del)",
  "ignoreip 持久化移除。", "无感知退化。", "源码核对 B-037。",
  FULL, "B_GO B-037", "N/A", "—", "源码核对通过", aids=["A-045"])
R("CLI_ONLINE", "流量阻断进入/主菜单", "-tb/--traffic-blocker", "install.sh:set_traffic_blocker@9704",
  "确保阻断子脚本就绪并进入主菜单（规则状态/管理/刷新 GeoData/重置）。",
  "idleleo xray block", "internal/cli/xrayblock.go:xrayBlock; B-030",
  "B-030 partial：缺少必填位置/值 flag 时打印 usage（exit 2），无默认视图。",
  "阻断规则需显式传参；默认视图缺失。", "源码核对 B-030 状态 partial。",
  PARTIAL, "B_GO B-030; REPORT.md §9.2", "P2", "—",
  "未复测：阻断规则 apply/off 待隔离环境验证", aids=["A-046"])
R("CLI_ONLINE", "界面语言切换", "-l/--language", "install.sh:set_language@14929",
  "切换界面语言并即时生效，写入语言配置。",
  "idleleo language / --lang", "internal/cli/language.go:17; B-152",
  "语言偏好落 language.conf；zh 删除该文件；支持 zh/en/fr/fa/ru/ko。", "无感知退化。", "源码核对 B-152。",
  FULL, "B_GO B-152; REPORT.md §2.3", "N/A", "—", "源码核对通过", aids=["A-047"])
R("CLI_ONLINE", "Nginx 更新（含分层回滚）", "-n/--nginx-update", "install.sh:nginx_update@7756",
  "更新 Nginx 到已测试版本；备份、健康检查、激活与失败回滚。",
  "idleleo update nginx", "internal/cli/componentupdate.go:21-27; B-080",
  "【OWN-02】手动路径构造 Spec 未设置 TestedVersion/TestedManifestSource，亦无对应 flag；TestedVersion 为空时 layer2 直接 skipped，手工更新健康/重启失败只走 layer1→layer3。另【B-R2】调度自动更新 layer2 目标取默认源（见自动更新行）。",
  "手动 Nginx 更新失败时缺少「按已测试版本回退」这一层；健康/重启失败仅备份恢复→停止。",
  "本轮源码核对 componentupdate.go:21-27 Spec 字段；schedule.go:636 FetchVersions Options{}。",
  PARTIAL, "OWNER-NOTES.md OWN-02; 本轮源码核对 internal/cli/componentupdate.go:21-27, internal/componentupdate/update.go:578-618", "P1", "—",
  "未复测：手动 layer2 进入路径待 CLI 级回归测试覆盖", aids=["A-048"])
R("CLI_ONLINE", "主端口重置", "-p/--port-reset", "install.sh:reset_port@10961",
  "重新选择可用端口并更新配置。",
  "idleleo change set-inbound-port", "internal/cli/cli.go:changeCommand; B-007",
  "沙箱内改端口；真实 root 必须带 --service。", "无感知退化。", "源码核对 B-007。",
  FULL, "B_GO B-007", "N/A", "—", "源码核对通过", aids=["A-049"])
R("CLI_ONLINE", "iftop 端口/链路网速监测", "-pt/--port-traffic", "install.sh:monitor_traffic_with_iftop@10634",
  "调用 iftop 实时监测链路/端口网速。",
  "idleleo xray traffic", "internal/cli/traffic.go:xrayTraffic; B-174",
  "经 iftop 二进制实时查看；缺 iftop 明确报错。", "无感知退化。", "源码核对 B-174。",
  FULL, "B_GO B-174", "N/A", "—", "源码核对通过", aids=["A-050"])
R("CLI_ONLINE", "安装脚本自身更新", "-u/--update", "install.sh:update_sh@14069",
  "拉取替换安装脚本自身；含元数据/校验与版本同步；支持 --yes/-y、--allow-major。",
  "idleleo update apply [--script]", "internal/cli/update.go:updateCommand(apply); B-071",
  "Go 管理器二进制自更新交易；--script 保留遗留「更新脚本」入口语义，走同一签名自更新交易。",
  "自更新能力对等；跨大版本/确认开关语义未逐条对齐。", "源码核对 B-071。",
  FULL, "B_GO B-071; REPORT.md §7.1", "N/A", "—", "源码核对通过", aids=["A-051"])
R("CLI_ONLINE", "Go 桥接迁移提议", "--internal-bridge-offer", "install.sh:bridge_migration_offer@14211",
  "同意前零网络；输出迁移审计日志与容器接受标记。",
  "idleleo bridge audit / prepare", "internal/cli/bridge.go:bridgeCommand; B-049/051",
  "只读审计 verdict/角色/TLS/传输/用户数/运行时摘要；prepare 快照与计划落盘。", "无感知退化。", "源码核对 B-049/051。",
  FULL, "B_GO B-049/B-051", "N/A", "—", "源码核对通过", aids=["A-052"])
R("CLI_ONLINE", "Reality 目标域名重置", "-t/--target-reset", "install.sh:reset_target@11152",
  "重新设置 Reality target。",
  "idleleo xray config edit --target", "internal/cli/xrayedit.go; B-024",
  "配置编辑更新 target；host:port 端口 1-65535 校验（本轮实测非法端口 exit 2）。", "无感知退化。", "源码核对 + 本轮 /tmp/idleleo-c-parity 实测。",
  FULL, "本轮实测 /tmp/idleleo-c-parity xray generate --target example.com:abc → exit 2; internal/xraycfg/xraycfg.go:517-530", "N/A", "—",
  "源码/实测核对通过", aids=["A-053"])
R("CLI_ONLINE", "BBR 拥塞控制/TCP 优化", "-tcp/--tcp", "install.sh:bbr_boost_sh@11750",
  "BBR 拥塞控制与队列调度（内核参数）设置。",
  "idleleo tcp plan / apply", "internal/tcpcfg/tcpcfg.go:4; backend.go:26; B-089/090",
  "项目-owned TCP sysctl 剖面：BBR + fq qdisc 单文件；不重写 /etc/sysctl.conf、不 replay sysctl --system。",
  "无感知退化。", "源码核对 tcpcfg 包。",
  FULL, "本轮源码核对 internal/tcpcfg/tcpcfg.go,backend.go", "N/A", "—", "源码核对通过", aids=["A-054"])
R("CLI_ONLINE", "TLS 版本选择", "-tls/--tls", "install.sh:tls_type@10883",
  "TLSv1.3 only（默认安全）或 TLSv1.2+（兼容）；h3 仅允许 TLSv1.3。",
  "idleleo xray tls", "internal/cli/nginxtls.go:xrayTLS; B-019",
  "B-019 partial：缺少必填位置/值 flag 时打印 usage（exit 2），无默认选择视图。",
  "TLS 版本选择需显式传参；易用性边界。", "源码核对 B-019 状态 partial。",
  PARTIAL, "B_GO B-019; REPORT.md §9.2", "P2", "—",
  "未复测：TLS 版本生效待真实证书环境验证", aids=["A-055"])
R("CLI_ONLINE", "客户端 UUID 重置", "-uu/--uuid-reset", "install.sh:reset_UUID@10942",
  "重新生成客户端 UUID 并更新配置。",
  "idleleo xray user uuid", "internal/cli/xray.go:xrayUser(uuid); B-044",
  "UUID 重置/生成入口。", "无感知退化。", "源码核对 B-044。",
  FULL, "B_GO B-044", "N/A", "—", "源码核对通过", aids=["A-056"])
R("CLI_ONLINE", "Xray 核心更新", "-x/--xray-update", "install.sh:xray_update@6263",
  "更新 Xray 核心到已测试版本；$2=auto_update 联动自动更新模式。",
  "idleleo update xray", "internal/cli/componentupdate.go:componentUpdateCommand(xray); B-079",
  "组件升级交易：清单校验→下载→备份→激活→健康检查→分层回滚。", "无感知退化。", "源码核对 B-079。",
  FULL, "B_GO B-079; REPORT.md §7.1", "N/A", "—", "源码核对通过", aids=["A-059"])
R("CLI_ONLINE", "Rill AI 判断引擎安装/修复", "--rill-agent-install", "install.sh:rxa_dispatch@17681",
  "按 release bundle 安装/修复（非保证必达）。",
  "idleleo rill install", "internal/cli/rill.go:rillInstall; B-104",
  "先 bash -n 再 bash <验签包安装器>；服务文件由包内脚本落盘。", "外部 agent 脚本边界同卸载行。", "源码核对 B-104; B_REPORT §9.2。",
  PARTIAL, "B_GO B-104; REPORT.md §9.2/R4", "P2", "—",
  "未复测：Rill 安装端到端未在本轮执行", aids=["A-060"])
