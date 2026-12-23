# 07 — 终端体验与国际化审计

被测：Go rc.3 `71b81185d` + 本地修复 HEAD `8f51de4c4`；Bash `v3.3.7`。原始证据：`work/agents/gi/evidence/`、`work/evidence/final-gates-8f51.log`。

## 1. 菜单/入口与终端实测

| 项目 | 结果 | 等级 |
|---|---|---|
| Bash 顶层菜单 vs Go 根菜单 | Bash 10 项；Go 7 类（查看信息/用户/网络与安全/证书/运行诊断/维护/设置）；未安装首屏 I/R/M/D，安装态会变化 | 静态推断 + 首屏实测 |
| 真实 PTY zh 80×24 首屏 | 正常渲染，无替换符、无未解析 key（`pty-home-zh-80x24.txt`） | 实测（局部） |
| 无命令非 TTY | rc=2，输出本地化 no_tty 提示 + 帮助，不挂起、无假成功 | 实测 |
| 高频任务步数 | 查看/用户/防护/TCP/证书/服务/日志/诊断/备份/更新/语言约 2–4 步；更新/备份多一层维护子菜单 | 静态推断 |
| 全量 PTY 矩阵（6 语言 × 40/60/100/120/160 列、已安装态、fa RTL、ru/ko 宽度、降级 TERM/LANG、长域名） | **未完成，UNVERIFIED**；不继承旧轮 40 列修复结论 | 未验证 |
| 关键 mutating 路径错误提示（失败原因/回滚/下一步） | 未逐路径实跑 | 未验证 |

## 2. 国际化门禁与目录

| 指标 | 实测值 | 证据 |
|---|---:|---|
| catalog 消息数 | 1707（6 语言：zh/en/fr/fa/ru/ko） | `i18n-stats.json` |
| 缺失 / 空翻译 / en≠source | 0 / 0 / 0 | 同上 |
| `translate_go.py --check` | 1707 messages validated，rc=0 | `gates/translate_check.log` |
| i18n 单测 | 57 tests OK | `gates/i18n-unittest.log` |
| 用户消息扫描 | 186 个产品 Go 源，1707 消息；最终 HEAD 通过 | `work/evidence/final-gates-8f51.log` |
| 参考值偏差 | 启动词参考 164 源 / 1683 消息，实测 186 / 1707；版本已演进，以实际门禁为准 | 复算确认 |
| 翻译审校状态 | owner-accepted 394、reviewed 24、unreviewed 1289；本轮不做母语人工审校 | `i18n-stats.json` |

## 3. 本轮发现与处置

- **G-01（原 P2，已关闭）**：冻结 main `container.go:108` 的 supervisor 机器标记未分类；`ab4b9d7e3` 加精确白名单并新增真实仓库回归测试。随后 G08 修复初次引入 3 处 `warning: ` 字面量，`8f51de4c4` 去除并以 `share-info:` 机器前缀直接输出；最终 HEAD `check_go_user_messages.py` rc=0。
- **G-05（P2，开放为限制）**：全量 PTY 矩阵未完成，已如实列为 UNVERIFIED，不伪造覆盖。
- **G-02/G-03/G-04/G-06 等（P3/提示）**：菜单架构差、旧参数迁移提示、目录统计偏差说明；不影响发布硬门禁。
- **CI 触发范围**：`go-i18n.yml` 只在 `pull_request` 与 `workflow_dispatch` 触发，**push main 不触发**；因此直接向 main 推修复可能绕过 i18n 门禁，建议后续加 push 保护或在最终 PR/候选上强制复跑。

## 4. 结论

- 已安装态与全语言全宽度终端体验尚未完成实测，不能声称 UX 全面等价。
- 已完成范围内未发现阻断级 UX 缺陷；剩余为已披露 UNVERIFIED 与 P2/P3 体验差异。