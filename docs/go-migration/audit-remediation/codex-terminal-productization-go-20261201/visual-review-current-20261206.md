# 18 屏视觉审查入口 · 2026-12-06（历史汇总）

> **2026-12-07 最新候选复核：**完整逐屏对照已更新到 [`visual-review-d036074-20261207.md`](visual-review-d036074-20261207.md)。其使用 d036074 真实 18 屏候选证据（其中 home-relay 按 sourceHash-only 影响分析复用 c074 画面），并单独标注 RTL PARTIAL 与负责人签收 OPEN。下文保留原始各阶段审查历史，不再作为当前候选的最终映射表。

每张图来自真实运行的 PTY 还原，候选列记录该帧的来源提交。旧候选用于保留过程证据；
当前候选仍需对受影响流程进行复核。五张设计图单独链接，供对照区块层次、状态、操作栏与输入栏。
本页用于目视审查，最终签收仍未进行。逐图校验值见[证据索引](screen-evidence-index-20261206.json)。

## 首页和状态

[参考图 01](../codex-terminal-productization-20261129/design-reference-layered/idleleo_refined_png/01_home_layered.png) · [参考图 02](../codex-terminal-productization-20261129/design-reference-layered/idleleo_refined_png/02_terminal_relay_layered.png)

| 契约 ID | 实际界面 | 来源提交 |
| --- | --- | --- |
| `home-healthy` | [查看](evidence/business/terminal-home-rtl-labels-20261206/home-zh-80x24.png) | `9de02036d` |
| `home-narrow` | [查看](evidence/business/terminal-home-rtl-labels-20261206/home-zh-40x24.png) | `9de02036d` |
| `home-new` | [查看](evidence/business/terminal-round4-20261205/screens/home-new-zh-80x24.png) | `516489b63` |
| `home-legacy` | [查看](evidence/business/terminal-final-20261205/home-legacy.png) | `3acfc6206` |
| `home-fault` | [查看](evidence/business/terminal-home-rtl-labels-20261206/home-fault-zh-80x24.png) | `9de02036d` |
| `home-relay` | [查看](evidence/business/terminal-final-20261205/home-relay.png) | `3acfc6206` |
| `home-en` | [查看](evidence/business/terminal-home-rtl-labels-20261206/home-en-80x24.png) | `9de02036d` |
| `home-ascii` | [查看](evidence/business/terminal-home-rtl-labels-20261206/home-ascii-40x24.png) | `9de02036d` |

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

## 首页状态面板

当期产品提交 `ffbe17e5aae4a969d5fa3f93828f37e4b5b52a5a` 将安装状态、服务状态、连接参数与用户/证书摘要合成一个等宽状态区。
服务健康色只作用于状态行，协议和端口使用中性色。七类导航、原状态来源及故障建议路径保留。
在有真实 Xray 的 Ubuntu 容器捕获六语 × 三尺寸，并采集 ASCII、NO_COLOR 与真实停止 Xray 的故障页。
21 份实际 PTY 回放均可见七类入口和提示。波斯语按字节确认标签完整，格位检查忽略格式字符，
此方法仅检查逻辑布局。实际 RTL 重排仍参考独立 mlterm 证据。截图使用支持亮色前景的调色映射。
CLI 包测试通过。

[改前](evidence/business/terminal-round4-20261205/screens/home-zh-80x24.png) ·
[改后](evidence/business/terminal-home-panel-20261206/home-zh-80x24.png) ·
[窄屏](evidence/business/terminal-home-panel-20261206/home-zh-40x24.png) ·
[真实故障](evidence/business/terminal-home-panel-20261206/home-fault-zh-80x24.png) ·
[校验和](evidence/business/terminal-home-panel-20261206/SHA256SUMS)

### 波斯语面板实拍补验

候选 `9de02036dbad2aeab16c4cd63fd92769185ec151`。给协议值加本地化标签，波斯语的 Xray/Nginx 项采用自然的「服务」标签，
让双向终端在这些行采用与面板其余各行一致的阅读方向。未加入方向控制字符。
Ubuntu 的原生 mlterm 90×30 和 40×24 实拍均显示连续、右对齐的状态面板。
标题和分割线仍靠左，40×24 页脚的 L 语言行仍与上行分居两侧，不能据此判定全部 RTL 版面通过。
六语 18 帧、NO_COLOR、ASCII 与真实故障页共 21 条 PTY 回放均再次核验。
CLI 和 i18n 包测试通过，完整词库检查通过（641 条）。

[改前原生波斯语终端](evidence/business/terminal-home-freeze-20261206/home-fa.png) ·
[改后 90×30](evidence/business/terminal-home-rtl-labels-20261206/home-fa-90x30.png) ·
[改后 40×24](evidence/business/terminal-home-rtl-labels-20261206/home-fa-40x24.png) ·
[证据校验和](evidence/business/terminal-home-rtl-labels-20261206/SHA256SUMS)

### 波斯语窄屏快捷栏

产品 `5702361e5c6afe117432448f2feb1a418551b490`。波斯语快捷提示以本地化词组起首，各按键保持 0、? 和 L，未加入方向控制字符。
原生 mlterm 40×24 实拍中，换行后的 L 也与上一条快捷栏右边对齐，90×30 对照可读。
独立 40×24 PTY 实测 L 打开语言页、切英文并返回首页、0 退出，配置 SHA-256 一致。
CLI 包测试通过。标题和分隔线仍为终端的左对齐效果，视觉签收保持开放。

[窄屏改前](evidence/business/terminal-home-rtl-labels-20261206/home-fa-40x24.png) ·
[窄屏改后](evidence/business/terminal-rtl-shortcuts-20261206/home-fa-40x24.png) ·
[90×30](evidence/business/terminal-rtl-shortcuts-20261206/home-fa-90x30.png) ·
[证据校验和](evidence/business/terminal-rtl-shortcuts-20261206/SHA256SUMS)

### relay 与端口结果定向复核

产品提交 `c07430190b3cfe1ea39d738ffa3fde1d880bc123` 的新界面证据和原始 PTY 见[索引](evidence/business/terminal-menu-polish-20261206/evidence-index.json)。独立 QA 对照参考图审查了四处受影响界面；更新目录摘要的 `4aa4539` 不改变这些屏幕文案或布局。

| 页面 | 实际终端还原 | QA 观察 |
| --- | --- | --- |
| relay 首页 80×24 | [PNG](evidence/business/terminal-menu-polish-20261206/screens/home-relay.png) · [PTY 文本](evidence/business/terminal-menu-polish-20261206/screens/home-relay.render.txt) | 状态符号突出；去掉重复端口和不适用说明；导航及底部操作区保留。 |
| relay 首页 40×24 | [PNG](evidence/business/terminal-menu-polish-20261206/screens/home-relay-40x24.png) · [PTY 文本](evidence/business/terminal-menu-polish-20261206/screens/home-relay-40x24.render.txt) | 窄屏内容保留且折行可读。 |
| relay 安装结果 | [PNG](evidence/business/terminal-menu-polish-20261206/screens/install-relay.png) · [PTY 文本](evidence/business/terminal-menu-polish-20261206/screens/install-relay.render.txt) | 版本信息中性显示；真实未验证警告仍保持醒目。 |
| 端口失败结果 | [PNG](evidence/business/terminal-menu-polish-20261206/screens/result-error-en-80x24.png) · [PTY 文本](evidence/business/terminal-menu-polish-20261206/screens/result-error-en-80x24.render.txt) | 预检拒绝后提示改用其他公共端口；此帧不是运行时回滚证据。 |

QA 的局部审查为 PASS，并注明原因、下一步与按钮仍有少量重复。本轮不据此扩大为完整 18 屏或负责人签收通过。
