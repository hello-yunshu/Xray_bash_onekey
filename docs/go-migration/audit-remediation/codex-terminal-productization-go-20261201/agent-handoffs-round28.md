# Round28 子 Agent 工作记录

本轮主 Agent 负责契约、共享 `menu.go`/`menu_flow.go`/catalog、路由集成、最终验证与提交；worker 不自行批准差异、不发布、不合并主线。

| Agent | 实际工作 | 产出/结论 | 主 Agent 处理 |
|---|---|---|---|
| 菜单覆盖只读审计 | 按 GOAL §B 逐项核对真实路由与 core | 发现 QR、balance 增删、block、调度、backup recover、relay 编辑等缺口；指出防火墙空端口 apply 风险 | 按真实 CLI 接线；未把全局 help 或 CLI 存在算作菜单可达 |
| 更新调度只读审计 | 核实 D2-07/D2-13 与自动更新授权 | 默认不应擅自自动 apply；组件调度、可信正向制品仍缺 | 只接现有完整 timer 安装/移除与状态，不开启组件自动更新；保留 NO_GO |
| UX/i18n 独立复核 | 复核当前源码、旧 18/18 与用户最新不满 | 旧视觉 PASS 不覆盖常用任务和六语人类输出；扫描清单漏 8 个文件；doctor/service/stats 仍英文 | 扩大扫描至全部产品源；任务页改造；高级输出缺口如实保留 |
| 网络任务实现 | `menu_network_tasks.go/.test.go` | Guard、防火墙、Fail2ban、balance、block 的参数/确认/typed result；默认端口保留与取消测试 | 修正/审查参数、接入稳定路由 ID；真实容器只做安全取消，未冒称 iptables 写入通过 |
| 维护任务实现 | `menu_maintenance_tasks.go/.test.go` | 归档选择、证书预填/CA、recover、完整 schedule install/remove | 修复直接路径大小写、root 解析、恢复结果字段、CA 读取错误；接入路由与六语 |
| i18n 扫描修复 | `check_go_user_messages.py` 与测试 | Git 全量源发现、未跟踪/ignore 文件覆盖、精确 allowlist；14 项回归 | 增加 internal-error/format-only 分型与防滥用测试；最终 126 源通过，保留 149 条原文诊断语义说明 |
| 翻译候选生成 | `/tmp/xray-round28-new-messages.json` | 网络/维护消息六语候选，无真实 provider 调用 | 统一合并、补 relay/IA/状态键、Go fmt 校验；全部为待复核候选 |
| 独立视觉 QA | 查看首轮 27 张真实 PNG/render；随后只读对照 18 个 design ID 与 Round28 最佳帧 | 首轮 PARTIAL；复审对既有帧给出 7 CURRENT_PASS / 4 CURRENT_PARTIAL / 7 NOT_RECHECKED，并指出多用户未选时操作语义、语言持久化说明、首页/调度降噪及结果下一步问题 | B/L 冲突、空态、唯一用户、调度状态、取消提示已修；根据复审补“先选择用户”、弱化未选对象操作及语言持久化说明；其余视觉建议未包装成已关闭 |
| 独立代码审查 | 审查集成 diff 与 `git grep` 闭环 | 无 P0；relay 索引越界、L 冲突、旧数字死函数、CA 忽略错误等 P1 | 全部修复；稳定路由 ID、主循环回归、CA fail-closed；未要求 worker 批准整体 Goal |
| Windows PTY 专项 | Windows OpenSSH/控制台与临时脚本 | 英文 80×24、中文 40×24、网络页真实 ANSI；原生 ConPTY P/Invoke 123/87 未修复 | 只认定 Windows OpenSSH/控制台链路；不冒充 WT 桌面或原生 ConPTY 签收；临时公钥由主 Agent 清理 |

## 主 Agent 验证记录

- Ubuntu Docker Go 1.27.4：全仓 `go test ./...`、`go vet ./...`、build 通过。
- `internal/cli` 全量测试多次通过；最终新增 IA 主循环回归通过。
- 最终 `602ec568f`：Python i18n 56 项通过；catalog 850 条通过；全量消息扫描 126 源通过；全仓 Go 测试、vet、关键包 race 与两二进制构建通过，七项 CI 全绿。
- 真实 PTY 复核发现主用户可在新用户页进入删除确认；核心原有 index-0 拒绝未被绕过，但菜单反馈过晚。`602ec568f` 已增加确认前保护说明、弱化 R 与零写入/非主用户预览回归，最终矩阵单独覆盖。
- 真实 systemd 容器：安装、客户端、用户、QR、备份创建/验证、端口迁移、GeoData、timer install/remove。
- 54 个六语 PTY 场景还原、0 裸键/0 fmt 异常/0 简化宽度溢出。

## 未由 worker 完成 / 不得推定

- 没有 worker 或主 Agent 批准整体 Goal、合并 main、打 tag、发布或操作生产 VPS。
- D2-07、D2-13、在线真实翻译、Windows Terminal/RTL/手机、完整 18 屏最终候选复核仍未关闭。
- 各 worker 的局部测试通过不等于整仓、真实业务或视觉验收通过。
