# 18 屏视觉审查入口 · 2026-12-06

每张图来自真实运行的 PTY 还原，候选列记录该帧的来源提交。旧候选用于保留过程证据；
当前候选仍需对受影响流程进行复核。五张设计图单独链接，供对照区块层次、状态、操作栏与输入栏。
本页用于目视审查，最终签收仍未进行。逐图校验值见[证据索引](screen-evidence-index-20261206.json)。

## 首页和状态

[参考图 01](../codex-terminal-productization-20261129/design-reference-layered/idleleo_refined_png/01_home_layered.png) · [参考图 02](../codex-terminal-productization-20261129/design-reference-layered/idleleo_refined_png/02_terminal_relay_layered.png)

| 契约 ID | 实际界面 | 来源提交 |
| --- | --- | --- |
| `home-healthy` | [查看](evidence/business/terminal-round4-20261205/screens/home-zh-80x24.png) | `516489b63` |
| `home-narrow` | [查看](evidence/business/terminal-round4-20261205/screens/home-zh-40x24.png) | `516489b63` |
| `home-new` | [查看](evidence/business/terminal-round4-20261205/screens/home-new-zh-80x24.png) | `516489b63` |
| `home-legacy` | [查看](evidence/business/terminal-final-20261205/home-legacy.png) | `3acfc6206` |
| `home-fault` | [查看](evidence/business/terminal-round4-20261205/screens/home-fault-zh-80x24.png) | `516489b63` |
| `home-relay` | [查看](evidence/business/terminal-final-20261205/home-relay.png) | `3acfc6206` |
| `home-en` | [查看](evidence/business/terminal-round4-20261205/screens/home-en-80x24.png) | `516489b63` |
| `home-ascii` | [查看](evidence/business/terminal-round4-20261205/screens/home-ascii-40x24.png) | `516489b63` |

## 用户与语言

[参考图 03](../codex-terminal-productization-20261129/design-reference-layered/idleleo_refined_png/03_users_language_layered.png)

| 契约 ID | 实际界面 | 来源提交 |
| --- | --- | --- |
| `users` | [查看](evidence/business/terminal-screen-corrections-20261206/users-objects-en-80x24.png) | `ca262a906` |
| `add-user` | [查看](evidence/business/terminal-round4-20261205/screens/add-user-input-en-80x24.png) | `516489b63` |
| `remove-preview` | [查看](evidence/business/terminal-round4-20261205/screens/remove-preview-en-80x24.png) | `516489b63` |
| `language` | [查看](evidence/business/terminal-round4-20261205/screens/language-zh-80x24.png) | `516489b63` |

## 端口与结果

[参考图 04](../codex-terminal-productization-20261129/design-reference-layered/idleleo_refined_png/04_port_result_layered.png)

| 契约 ID | 实际界面 | 来源提交 |
| --- | --- | --- |
| `port-preview` | [查看](evidence/business/terminal-round4-20261205/screens/port-preview-en-80x24.png) | `516489b63` |
| `result-ok` | [查看](evidence/business/terminal-port-localization-20261206/port-success-en-80x24.png) | `8fc765d4f` |
| `result-error` | [查看](evidence/business/terminal-port-localization-20261206/port-rejected-zh-40x24.png) | `8fc765d4f` |
| `result-partial` | [查看](evidence/business/terminal-port-localization-20261206/result-partial-en.png) | `8fc765d4f` |

## 维护与取消

[参考图 05](../codex-terminal-productization-20261129/design-reference-layered/idleleo_refined_png/05_maintenance_cancel_layered.png)

| 契约 ID | 实际界面 | 来源提交 |
| --- | --- | --- |
| `maintenance` | [查看](evidence/business/terminal-round4-20261205/screens/maintenance-zh-80x24.png) | `516489b63` |
| `result-cancel` | [查看](evidence/business/terminal-screen-corrections-20261206/result-cancel-en-80x24.png) | `ca262a906` |

## 本轮核验

- 旧版索引将 `users` 指向用户分类页。新版实测进入列表，显示两名实际夹具用户及操作键。截图对邮箱掩码，保留占用列宽。[中文窄屏](evidence/business/terminal-screen-corrections-20261206/users-objects-zh-40x24.png)
- 旧取消页仍显示链接和确认选项，且出现两处输入提示。新版只显示结果、可用导航和一处提示，取消前后配置哈希相同。[修改前](evidence/business/terminal-round4-20261205/screens/result-cancel-en-80x24.png) · [修改后](evidence/business/terminal-screen-corrections-20261206/result-cancel-en-80x24.png)
- 独立 QA 指出首页卡片、操作区的宽度和对齐仍可改善，健康色可集中在状态标记上。维护页当前证据包含导航，缺同一候选中手动检查后的实际结果对照。取消页两句状态信息仍可精简。

产品候选 `ca262a9060d3e0c49cd02fe9f40981502b2ecaaf`。Ubuntu Go 1.27.4 的 CLI 包测试通过。
本轮截图为最后可见帧的重放，包含必要掩码，未入库包含按需连接信息的此前帧。
[本轮证据校验和](evidence/business/terminal-screen-corrections-20261206/SHA256SUMS)

## 维护菜单实际检查更新

候选 `ca262a906`。在无外网的一次性容器内生成临时测试签名，使用仓库签名工具签出受控发布清单，
通过回环 HTTP 提供该候选二进制作为测试资产。中英文真实菜单均从「维护与更新 → 更新 → 检查更新」
进入结果，显示已验证签名与文件摘要，未安装任何内容。前后候选、通道与 Xray 配置三个哈希一致。
初次采集误等带箭头的提示，实际结果只显示提示文字；修正采集后完整通过。该提示格式仍是视觉差异。

[中文结果](evidence/business/terminal-update-check-20261206/updates-check-zh-80x24.png) ·
[英文结果](evidence/business/terminal-update-check-20261206/updates-check-en-80x24.png) ·
[证据索引](evidence/business/terminal-update-check-20261206/SHA256SUMS)

上一证据提交的 [Test Install](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47614501454)
因取证脚本含一个 ANSI 字面量而失败。将断言改为实拍操作文字匹配，原颜色门禁复跑 79 通过、0 失败，
生产输出风险 0，门禁规则未修改。
