# 局部分层背景视觉参考索引

来源压缩包：`Idleleo_终端视觉参考图_局部分层背景_5张.zip`
SHA-256：`0707e44839a6dfb496af749fe046a448b15c9882b4ae9048360969f6db822736`
说明：用户选定的正式视觉方向，取代第一批参考图的视觉方向；它们是设计参考图，不是产品运行截图，也没有增加或放宽 `GOAL.md`、`SCREEN_SPEC.md`、`screens.json` 中的验收口径。

| 图片 | 对应内容 | SHA-256 |
|---|---|---|
| `idleleo_refined_png/01_home_layered.png` | 健康首页、首次安装首页；干净标题、状态卡片、简洁菜单、快捷键与输入栏分层 | `8e395cec42e139bf611eb55ad2672e22f829386a4b7d5958817118cb8bd2713c` |
| `idleleo_refined_png/02_terminal_relay_layered.png` | 正常/兼容终端、中转状态；兼容降级提示与角色状态区域 | `73ad1a1ce32befae8bd2b967db09cd5c8b84069d007b0c0984352774795fa726` |
| `idleleo_refined_png/03_users_language_layered.png` | 用户列表、添加确认、语言选择 | `753f827be36a128b38faff34b1a7a03b32df636d251190d5cdeefee25fcf7d61` |
| `idleleo_refined_png/04_port_result_layered.png` | 对外端口变更预览与结果；变化、影响、确认/取消和执行结果分层 | `aa635da78716cff31b527e212a27bfcf33ef9a1f674f1259850a6cbdd3c3eee9` |
| `idleleo_refined_png/05_maintenance_cancel_layered.png` | 维护菜单、更新检查、取消反馈 | `bc9cfc11068c8e009a66d7d350e20e394a1f591b631cb161b863c0ecfadc64d4` |

## 主视觉约束

- 标题区保持克制，标题、状态、菜单、快捷操作、输入提示分别组织。
- 状态与结果可用浅色局部背景形成卡片；主体不使用整屏同色背景块。
- 分隔线清楚但轻；菜单项短而可扫描，长说明放在确认/详情/结果区。
- 快捷键栏和输入栏有独立的视觉边界；确认页明确显示影响与默认取消操作。
- 真实状态来自运行数据；示例名称、端口、状态、版本和用户数量不得写入生产默认数据。
- 彩色终端实现层级；`NO_COLOR`、`TERM=dumb`、ASCII、窄终端有清晰且不误导的降级表现。

## 对照契约

该组图片按设计意图覆盖任务包中的 18 个屏幕状态，具体屏幕 ID 与交互语义以 `../source-contracts/SCREEN_SPEC.md` 和 `../source-contracts/screens.json` 为准。最终视觉验收必须基于最新候选二进制的真实 PTY 截图/回放；此索引本身不代表实现通过。
