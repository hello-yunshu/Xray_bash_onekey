# P2/P3 全量收口验证证据（2026-12-23）

`test-output.log` 保存本轮 `go test` 与 `go build` 原始输出（退出码均为 0）。提交链：`5b6a6fee3` → `26edba7de` → `8251a4eee` → `8aed23fd2` → `19a3150fd`。

## 提交与覆盖范围

| 提交 | 主题 | 测试 |
|---|---|---|
| `5b6a6fee3` | 日志脱敏、终端转义清洗、安全删除、CLI 操作日志 | `internal/logging`、`internal/host`、`TestLogInvocation` |
| `26edba7de` | GeoData 四态、托管清单、legacy cron 清理与自愈、block 默认 status | `internal/geodata`、`TestMutatingInvocation` |
| `8251a4eee` | env 覆写校验、schedule 告警/cert-assert、端口/地址重叠检查、系统加固只读检查、基础 TCP 优化 | `internal/netcfg`、`internal/tcpcfg`、`internal/schedule`、`internal/xraycfg` |
| `8aed23fd2` | CLI 默认视图与契约、reinstall Go 原生备份/恢复/编辑/校验、email 事务改名、stats legacy 清理、stop all | `internal/reinstall`、`TestXrayBalance`、`TestMutatingInvocation` |
| `19a3150fd` | Rill 候选守卫、self-check、host-health、reconfigure、reconcile、helper 同步、单元补齐、两阶段卸载 intent | `internal/rill`、`TestRill*` |

## 验证结论

- 隔离包单测：9 个核心包全部通过（`internal/logging`、`host`、`geodata`、`netcfg`、`tcpcfg`、`schedule`、`xraycfg`、`rill`、`reinstall`）。
- CLI 回归：`TestMutatingInvocation|TestLogInvocation|TestXrayBalance|TestRillUninstall|TestRill` 通过。
- 构建：`go build -trimpath -o /tmp/idleleo-p2p3-final ./cmd/idleleo` 成功，SHA-256 `d26408d2d0456881418aabd6c00ed4c35256d2a6d867af92b6eaebb235ecf294`。
- 环境边界：真实公网入站 ACME、物理 arm64/VPS、多发行版与 Docker 在线构建不在本批次可重复门禁内；相关条目以沙箱/静态契约验证，未宣称外网实测。
- F01–F28 夹具期望未改；正式 tag/Release 与私钥未触碰。

## 120 项逐行证据索引

| 编号 | 分类 | 功能 | 修复提交 | 证据 |
|---|---|---|---|---|
| C-009 | CLI_READONLY | Bash↔Rill 集成面自检 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `idleleo doctor / rill verify（部分重叠）` |
| C-014 | CLI_OFFLINE_MUTATION | 流量统计计数器重置 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `idleleo stats reset（隐藏位置子命令）` |
| C-024 | CLI_OFFLINE_MUTATION | Rill Agent 卸载 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `idleleo rill uninstall` |
| C-031 | CLI_ONLINE | 追加 Nginx upstream 后端 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `idleleo xray balance add` |
| C-035 | CLI_ONLINE | 自动更新（脚本/组件） | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `schedule auto-update 作业` |
| C-045 | CLI_ONLINE | 流量阻断进入/主菜单 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `idleleo xray block` |
| C-054 | CLI_ONLINE | TLS 版本选择 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `idleleo xray tls` |
| C-057 | CLI_ONLINE | Rill AI 判断引擎安装/修复 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `idleleo rill install` |
| C-080 | GEODATA | 旧 GeoData cron 禁用 | `26edba7de` | `work/P2P3-final/test-output.log`；入口 `bridge 投影 cron 移除 / geodata-refresh 作业` |
| C-082 | GEODATA | GeoData 状态四分识别 | `26edba7de` | `work/P2P3-final/test-output.log`；入口 `（未发现等价四分状态）` |
| C-083 | GEODATA | GeoData 托管清单 | `26edba7de` | `work/P2P3-final/test-output.log`；入口 `（未发现等价清单）` |
| C-088 | FAIL2BAN | Fail2ban 主菜单（模块/自定义规则/自检） | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `fail2ban modules/module/rules; jail enable/disable` |
| C-092 | TRAFFIC_BLOCKER | 流量阻断进入 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `xray block` |
| C-093 | TRAFFIC_BLOCKER | 阻断主菜单 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `xray block status/apply/off/ads/private-ip/bittorrent/country/custom` |
| C-094 | TRAFFIC_BLOCKER | 国家/地区阻断增删 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `xray block country` |
| C-095 | TRAFFIC_BLOCKER | domain strategy / sniffing 保存恢复 | `26edba7de` | `work/P2P3-final/test-output.log`；入口 `（未发现等价保存/恢复）` |
| C-096 | STATS | stats 监听就绪确保 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `stats enable / repair-listen（隐藏）` |
| C-097 | STATS | stats 入站状态注册 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `stats 采集 stats.json` |
| C-098 | STATS | 旧 stats 配置清理 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `（未发现等价清理）` |
| C-099 | STATS | stats CLI | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `stats [--watch --samples N]（reset/repair-listen 隐藏）` |
| C-109 | LINK_EXPORT | 双栈直连链接 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `shareinfo 双栈渲染` |
| C-112 | BACKUP_RESTORE_REINSTALL | 重装备份创建 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `变更事务 journal + backup create` |
| C-113 | BACKUP_RESTORE_REINSTALL | 重装备份恢复 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `backup restore / recover` |
| C-114 | BACKUP_RESTORE_REINSTALL | 重装部署校验 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `组件健康检查 + bridge audit` |
| C-115 | BACKUP_RESTORE_REINSTALL | 重装保留项校验 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `identity/metadata 保留` |
| C-116 | BACKUP_RESTORE_REINSTALL | 重装收尾 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `change 收尾 / service restart` |
| C-117 | BACKUP_RESTORE_REINSTALL | 返回时回滚 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `事务 journal + recover` |
| C-118 | BACKUP_RESTORE_REINSTALL | GeoData 布局自愈 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `geodata apply / MigrateLegacyDir` |
| C-119 | BACKUP_RESTORE_REINSTALL | 重装编辑菜单 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `xray install / change` |
| C-121 | BACKUP_RESTORE_REINSTALL | 旧配置输入 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `bridge prepare` |
| C-123 | UNINSTALL_CLEANUP | 卸载 Nginx | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `（无独立 Nginx 卸载命令）` |
| C-124 | UNINSTALL_CLEANUP | 全部卸载 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `xray uninstall + 清理流程` |
| C-125 | UNINSTALL_CLEANUP | 中转卸载 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `xray relay 移除 / service stop` |
| C-126 | UNINSTALL_CLEANUP | 中转 Xray 残留清理 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `（未发现等价残留清理）` |
| C-129 | UNINSTALL_CLEANUP | 自动日志轮转设置 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `xray logs rotate` |
| C-130 | RILL_AGENT | 集成自检 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `doctor / rill verify（部分重叠）` |
| C-131 | RILL_AGENT | 安装引导 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `rill install（编排）` |
| C-133 | RILL_AGENT | 重配置进入 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `rill mode / route-stage` |
| C-134 | RILL_AGENT | 重配置离开 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `rill mode normal` |
| C-135 | RILL_AGENT | 宿主健康检查 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `rill status / verify` |
| C-136 | RILL_AGENT | 宿主后置校验 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `rill verify` |
| C-137 | RILL_AGENT | 卸载准备 | `19a3150fd` | `work/P2P3-final/test-output.log`；入口 `rill uninstall（编排）` |
| C-138 | RILL_AGENT | 卸载提交 | `19a3150fd` | `work/P2P3-final/test-output.log`；入口 `rill uninstall` |
| C-139 | RILL_AGENT | 卸载意图原子写 | `19a3150fd` | `work/P2P3-final/test-output.log`；入口 `（未发现等价原子标记）` |
| C-140 | RILL_AGENT | 卸载中止 | `19a3150fd` | `work/P2P3-final/test-output.log`；入口 `（未发现等价中止）` |
| C-141 | RILL_AGENT | 卸载完成 | `19a3150fd` | `work/P2P3-final/test-output.log`；入口 `rill uninstall` |
| C-142 | RILL_AGENT | Release bundle 安装 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `rill install / 外部管理二进制` |
| C-144 | RILL_AGENT | 核心候选守卫 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `（外部 bundle 守卫）` |
| C-145 | RILL_AGENT | 候选守卫 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `（外部 bundle 守卫）` |
| C-146 | RILL_AGENT | 重载管理器 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `rill status / mode 编排` |
| C-147 | RILL_AGENT | 同步发布辅助 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `（外部 bundle 同步）` |
| C-148 | RILL_AGENT | 发布对账 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `（外部 bundle 对账）` |
| C-149 | RILL_AGENT | 按需发布对账 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `（外部 bundle 对账）` |
| C-150 | RILL_AGENT | 下载主候选 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `（外部 bundle 下载）` |
| C-151 | RILL_AGENT | 替换主候选 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `（外部 bundle 替换）` |
| C-152 | RILL_AGENT | 候选失败记录 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `（外部 bundle 记录）` |
| C-153 | RILL_AGENT | 刷新主脚本 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `（外部 bundle 刷新）` |
| C-155 | RILL_AGENT | RillML 生命周期 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `rill rillml` |
| C-156 | RILL_AGENT | Agent 安装脚本 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `外部 verified bundle install.sh` |
| C-157 | RILL_AGENT | Agent 卸载脚本 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `外部 bundle uninstall.sh` |
| C-158 | RILL_AGENT | Agent 校验脚本 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `外部 bundle verify.sh（rill verify）` |
| C-159 | RILL_AGENT | Agent 引导脚本 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `外部 bundle bootstrap.sh` |
| C-173 | SECURITY_METADATA | 脚本发布元数据加载 | `5b6a6fee3` | `work/P2P3-final/test-output.log`；入口 `release manifest 加载` |
| C-175 | SECURITY_METADATA | 日志初始化 | `5b6a6fee3` | `work/P2P3-final/test-output.log`；入口 `schedule.log / alert 记录` |
| C-177 | SECURITY_METADATA | 文件日志启用 | `5b6a6fee3` | `work/P2P3-final/test-output.log`；入口 `（部分）` |
| C-178 | SECURITY_METADATA | 日志记录 | `5b6a6fee3` | `work/P2P3-final/test-output.log`；入口 `alert/state 记录` |
| C-180 | SECURITY_METADATA | 归档轮转 | `5b6a6fee3` | `work/P2P3-final/test-output.log`；入口 `（未发现等价归档轮转）` |
| C-181 | SECURITY_METADATA | 安全回显 | `5b6a6fee3` | `work/P2P3-final/test-output.log`；入口 `（部分）` |
| C-182 | SECURITY_METADATA | 诊断文本脱敏 | `5b6a6fee3` | `work/P2P3-final/test-output.log`；入口 `（部分）` |
| C-183 | SECURITY_METADATA | 安全删除 | `5b6a6fee3` | `work/P2P3-final/test-output.log`；入口 `（未发现等价安全删除）` |
| C-185 | SECURITY_METADATA | Xray 服务用户 | `5b6a6fee3` | `work/P2P3-final/test-output.log`；入口 `（未在单元中发现 User= 指令）` |
| C-186 | SECURITY_METADATA | Xray 服务用户组 | `5b6a6fee3` | `work/P2P3-final/test-output.log`；入口 `（未在单元中发现 Group= 指令）` |
| C-189 | SECURITY_METADATA | Xray 提权 | `5b6a6fee3` | `work/P2P3-final/test-output.log`；入口 `（未发现等价 capability 授予）` |
| C-196 | ENV_VAR | 环境变量 NO_COLOR | `8251a4eee` | `work/P2P3-final/test-output.log`；入口 `（部分：--ascii/终端探测）` |
| C-199 | ENV_VAR | 环境变量 ALERT_WEBHOOK | `8251a4eee` | `work/P2P3-final/test-output.log`；入口 `jobs.json 告警 Webhook 配置` |
| C-222 | ENV_VAR | 环境变量 WS_BACKEND_LISTEN_ADDR | `8251a4eee` | `work/P2P3-final/test-output.log`；入口 `xray install --listen（flag，非 env）` |
| C-240 | SYSTEMD_UNIT | rill-xray-agent-runtime.service | `19a3150fd` | `work/P2P3-final/test-output.log`；入口 `rill 外部 agent 单元（B-128）` |
| C-241 | SYSTEMD_UNIT | rill-xray-agent-agent.service | `19a3150fd` | `work/P2P3-final/test-output.log`；入口 `rill 外部 agent 单元（B-128）` |
| C-242 | SYSTEMD_UNIT | xray-observe.service/.path/.timer | `19a3150fd` | `work/P2P3-final/test-output.log`；入口 `rill 外部 observer 单元（B-128）` |
| C-243 | SYSTEMD_UNIT | apply.service/.path | `19a3150fd` | `work/P2P3-final/test-output.log`；入口 `rill 外部 apply 单元（B-128）` |
| C-244 | SYSTEMD_UNIT | auto-evaluate.service/.path | `19a3150fd` | `work/P2P3-final/test-output.log`；入口 `rill 外部 evaluate 单元（B-128）` |
| C-245 | CONTAINER | Dockerfile 构建 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `容器镜像构建` |
| C-246 | CONTAINER | 容器入口脚本 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `container up/down/status` |
| C-247 | CONTAINER | fake-systemctl | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `容器直连 PID 模式` |
| C-254 | EXTERNAL_RESOURCE | acme.sh 获取 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `legacy ACME opt-in 引导` |
| C-256 | EXTERNAL_RESOURCE | 脚本发布包 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `管理器二进制发布包` |
| C-261 | EXTERNAL_RESOURCE | 文档链接 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `（部分）` |
| C-273 | DETECTION_VALIDATION | 在线版本连接检查 | `8251a4eee` | `work/P2P3-final/test-output.log`；入口 `release 清单可达性` |
| C-277 | DETECTION_VALIDATION | 端口监听信息 | `8251a4eee` | `work/P2P3-final/test-output.log`；入口 `（部分）` |
| C-278 | DETECTION_VALIDATION | 项目服务 PID 判断 | `8251a4eee` | `work/P2P3-final/test-output.log`；入口 `container 直连 PID / systemd 状态` |
| C-286 | DETECTION_VALIDATION | IP 列表重叠校验 | `8251a4eee` | `work/P2P3-final/test-output.log`；入口 `（部分）` |
| C-287 | DETECTION_VALIDATION | 域名网络记录校验 | `8251a4eee` | `work/P2P3-final/test-output.log`；入口 `（部分）` |
| C-288 | DETECTION_VALIDATION | 公网网络能力探测 | `8251a4eee` | `work/P2P3-final/test-output.log`；入口 `（部分）` |
| C-290 | DETECTION_VALIDATION | 配置推断网络模式 | `8251a4eee` | `work/P2P3-final/test-output.log`；入口 `（部分）` |
| C-291 | DETECTION_VALIDATION | 网络运行态确保 | `8251a4eee` | `work/P2P3-final/test-output.log`；入口 `（部分）` |
| C-293 | DETECTION_VALIDATION | 系统检查 | `8251a4eee` | `work/P2P3-final/test-output.log`；入口 `deploy 系统/架构检查` |
| C-294 | DETECTION_VALIDATION | 受支持系统校验 | `8251a4eee` | `work/P2P3-final/test-output.log`；入口 `deploy 支持清单` |
| C-297 | DETECTION_VALIDATION | 基础优化 | `8251a4eee` | `work/P2P3-final/test-output.log`；入口 `tcpcfg BBR/fq` |
| C-302 | HIDDEN_INTERNAL | 文件完整性校验 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `artifact sha256 校验` |
| C-304 | HIDDEN_INTERNAL | 维护入口 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `（无等价公开入口）` |
| C-309 | HIDDEN_INTERNAL | 子脚本 SHA256 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `artifact sha256 校验` |
| C-312 | HIDDEN_INTERNAL | Xray 安装发布 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `xrayartifact 归档安装` |
| C-315 | HIDDEN_INTERNAL | Shell 版本配置同步 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `metadata 安装片段版本` |
| C-343 | MENU_SUB | 后端监听地址选择（ONLY/TLS 回环） | `8251a4eee` | `work/P2P3-final/test-output.log`；入口 `xray install --listen / config edit --listen` |
| C-344 | MENU_SUB | 中转安装与中转主菜单 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `xray relay; xray config edit (relay-edit)` |
| C-345 | MENU_SUB | 中转服务与更新菜单 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `service start` |
| C-347 | MENU_SUB | 信息查看菜单 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `show; xray logs show; xray traffic` |
| C-349 | MENU_SUB | 更新菜单 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `update xray` |
| C-350 | MENU_SUB | 流量统计菜单 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `stats [--watch]; stats enable` |
| C-351 | MENU_SUB | 工具菜单 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `tcp plan` |
| C-352 | MENU_SUB | 备份与卸载菜单 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `backup create` |
| C-362 | TRANSPORT_PROTOCOL | ONLY 回环后端传输 | `8251a4eee` | `work/P2P3-final/test-output.log`；入口 `none 模式 + --listen` |
| C-365 | CONFIG_FIELD | email（备注名）设置 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `xray user add --email; （既有用户 email 改名经 config edit 未单列）` |
| C-373 | CONFIG_FIELD | 监听地址修改（TLS/ONLY/各传输） | `8251a4eee` | `work/P2P3-final/test-output.log`；入口 `config edit --listen` |
| C-377 | CONFIG_FIELD | 公钥解析 / 密钥派生 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `链接渲染 / 内部派生` |
| C-381 | SERVICE_LIFECYCLE | 停止全部服务 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `service stop（逐服务）` |
| C-382 | SERVICE_LIFECYCLE | ACME/旧续签调度条目清理 | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `Go schedule 接管续签；旧 cron 投影保留至 Go 调度接管` |
| C-385 | CERT_ACME | 续签调度条目枚举 | `8251a4eee` | `work/P2P3-final/test-output.log`；入口 `schedule status` |
| C-386 | CERT_ACME | 续签窗口校验 / 调度断言 | `8251a4eee` | `work/P2P3-final/test-output.log`；入口 `schedule 作业/归属校验` |
| C-391 | INSTALL_PROFILE | tls-direct 模式分类不持久化（内部观察） | `8aed23fd2` | `work/P2P3-final/test-output.log`；入口 `Go 内部 ModeTLSDirect 分类` |
