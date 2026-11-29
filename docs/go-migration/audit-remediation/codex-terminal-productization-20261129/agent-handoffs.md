# Agent 分工与交接

本轮使用 Codex 原生 subagents；所有最终改动由主 Agent 审阅并集成至当前开发分支。没有子 Agent 推送、合并、改动正式账本或修改验收标准。

| Agent | 职责 | 交付 / 验证 | 状态 |
|---|---|---|---|
| `terminal_renderer` | 终端行式渲染、真实 TTY、宽高/ASCII/无色、局部背景组件 | `internal/cli/menu_terminal.go`、对应测试和主菜单视觉实现；初版 PTY 40/80/120 与维护取消。 | 已交还；主 Agent 后续按 QA 反馈继续修订 |
| `daily_routes_audit` | 只读核对菜单任务路径、核心命令和安全契约 | 列出安装/relay/迁移/UUID/Guard 等缺口与不可安全猜测补齐项；未修改产品文件。 | 已交付，只读 |
| `visual_qa` | 独立 E QA，按最新五图与 18-screen 契约检查真实 PTY、PNG | 三轮均判 NO_GO。第三轮确认了局部背景/摘要/无色兼容改善，同时指出7个 screen ID 无真实页、用户操作条和结果页不完整、端口结果/维护状态仍缺，并报告旧 candidate SHA 与 120 列 PTY 日志过期。 | 已交付只读 QA；发现项已同步到账本并安排重采 |

主 Agent 另修复公有端口 dry-run 变更分类、用户结果目标格式化，更新真实 PTY capture 工具，运行 Go/i18n/Phase02 检查并生成审计账本。共享工作目录用于集成，不把 agent 各自 PASS 相加代替整体验收。

执行边界：没有 worker 改动 OPS 账本或 PR 结论；没有主线合并、tag、release 或生产环境操作。

## 第三轮独立 QA 摘要

- 审查输入：最新版局部分层背景五图、`SCREEN_SPEC.md`、18-screen IDs、SHA `e5bc3f680c2f2180f9ea7d7f8ce6043d087542eecff5f0a3766375ce9d7e095b` 的 PTY 原文与回放图。
- 实际证据核对：联系表 `evidence/pty/candidate/representative-contact-sheet.png` SHA `d136f0eb55ebc408e04b3fbc6e6054474a11ecfd0de2287ff98c7cf0eb602ee2`；最新用户新增和移除结果屏真实出现 `COMMITTED`、目标和 `0 Return to Users`。
- 主要视觉缺口：首页输入栏没有独立底色，窄屏快捷栏拆行；用户列表缺 A/S/U/R 区，端口预览为竖排且无执行/回滚结果，维护页没有状态摘要卡。
- 强制屏幕缺口：`home-new`、`home-legacy`、`home-fault`、`home-relay`、`result-error`、`result-partial`、`language` 没有实际页面证据；用户结果仍不展示校验步骤/下一步。总体 **NO_GO**。
- 新鲜度与修复验证：旧 `home-en-120x24.pty.log` 的分割线长度与最新源码不符、mtime 更早。QA 据此定位 `len(divider)` 误把 UTF-8 字节数当显示列。主 Agent 改用 `displayColumns(divider)` 并增加 40/80/120 列测试，全量 Go tests、vet、CLI race、双构建、Docker Phase02 42/42 及完整 PTY 矩阵重新通过；最新 QA 独立确认 120 列 PTY 分隔线宽度为80，并核对联系表 SHA。最终候选/联系表哈希见 `visual-review.md`、`menu-coverage.json`。
