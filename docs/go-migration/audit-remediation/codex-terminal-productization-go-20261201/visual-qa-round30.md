# Round30 独立视觉 QA 与修复闭环

## 独立审查结论

只读子 Agent 对照 `SCREEN_SPEC.md`、`screens.json`、当前 diff、真实 PNG 和六语 render 复核，确认：

- 强制 `48;5` 背景已去除，统一缩进、留白和分区符合“尊重终端主题、降低视觉噪声”的方向。
- relay、result-partial 可在有新帧的前提下升级限定状态；users/remove-preview 可按紧凑上下文复核。
- 不能据此宣布整体 GO，也不能把其余 15 屏全部升级为最新候选直证。

它发现两项需要主 Agent 处理：

1. **P1 窄屏用户页标题滚失**：统一两列 gutter 后，法/俄 40 列用户页的长动作标签多次折行；原始 PTY 达到约 30/27 行，标题被后续输出推出可见区域，溢出提示不能替代危险/对象页的首屏可用性。
2. **P2 partial 下一步被过度删减**：删除重复泛化建议时，也删掉了“先检查运行服务和数据面”的明确指引；虽然有 D/2 动作，仍应保留一句具体恢复方向。

## 主 Agent 复现与修复

直接读取真实 pyte 可见屏幕，确认法语首行已是上一页残留，俄语标题消失；英语虽保留标题但接近一屏。因此没有把 QA 结论当作纯风格意见。

修复提交 `62649fb18`：

- 低于 32 行的用户页使用五个六语短动作；完整长标签只在 >=32 行显示，`?` 帮助保留隐藏凭据和主用户限制说明。
- 新增 `TestUsersPageCompactHeightKeepsTitleAndActionsVisible`，对六语 40×24 页面断言不超过 24 行，并检查标题、节点、对象和动作。
- 恢复 partial 的 `menu.port.result.partialNext`，同时保留“不重复 committed 总状态”的修改。

## 修复后证据

- 最终候选 `74404987…`：六语 × 40/80/120 列，用户节点与非主用户删除风险 **36/36 PASS**。
- 额外对 18 个 40×24 用户页检查可见屏第一行：**18/18 标题正确，0 溢出提示**。
- `internal/cli` 全量通过；857 条 catalog、56 项 Python i18n、126 源扫描通过。
- 真实 relay 首页显示 Xray N/A 和 D 诊断；真实 TLS partial 显示未验证客户端、探测原因、服务/数据面建议和 D/2。

## 仍不能宣称的内容

- 这不是新的负责人或独立 QA 对全部 18 屏的无条件签收。
- 未完成多终端主题对比、原生 RTL shaping、Windows Terminal 桌面、手机 SSH。
- home-new/legacy、add-user、port-preview、result-ok/error/cancel、maintenance、language、home-ascii 等仍主要沿用 Round28 证据，不能改标为最终 SHA 直证。
- 真实删除成功、高级 UUID 流程、所有拓扑和所有结果页并未因本轮布局修复而全部重测。

整体视觉结论：**SPECIFIC_GAPS_CLOSED / OVERALL_NOT_18_OF_18_SIGNOFF**。
