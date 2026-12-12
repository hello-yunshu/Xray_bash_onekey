# Round47：首页、语言、维护与取消的最终候选真实证据

日期：2026-12-12。候选 `c988c838…`（Round46 源码，提交 `7709a08d3` 的代码树）。

**整体仍 NO_GO / OPEN。** 本轮补齐 home-healthy/home-narrow/home-en/home-ascii/language 的最新真实帧，以及 home-new/home-fault/maintenance/result-cancel。独立只读复核将前五屏判为 PASS；这不是产品 owner 最终签收，也不代表其余 18 屏或全拓扑通过。home-legacy、home-relay 仍缺真实专项环境证据。

## 真实画面

- [home-healthy 中文 80×24](evidence/round47-20261212/screenshots/home-healthy-zh-80x24.png)：Xray active、Nginx N/A、Reality+raw、8443、1 用户、证书 N/A。
- [home-narrow 中文 40×24](evidence/round47-20261212/screenshots/home-narrow-zh-40x24.png)：相同事实压缩为三行，七类编号保留。
- [home-en 80×24](evidence/round47-20261212/screenshots/home-en-en-80x24.png) 与 [home-ascii 40×24](evidence/round47-20261212/screenshots/home-ascii-en-40x24.png)：英文路由一致；ASCII 使用 `[OK]` 等无 ANSI 标记。
- [home-new 80×24](evidence/round47-20261212/screenshots/home-new-zh-80x24.png)：空沙箱 root，提供 I/R/M/D，不要求用户先记 CLI。
- [home-fault 80×24](evidence/round47-20261212/screenshots/home-fault-zh-80x24.png)：独立 none/ws 容器停止 Xray，显示一个诊断建议并保留七类导航；采集后已启动并恢复 active。
- [maintenance 80×24](evidence/round47-20261212/screenshots/maintenance-zh-80x24.png)：更新、组件/GeoData、备份恢复、迁移修复、卸载；明确检查与应用分离、更新源未配置。
- [result-cancel 80×24](evidence/round47-20261212/screenshots/result-cancel-zh-80x24.png)：端口预览输入 0，显示“已取消，未执行更改”；取消前后配置 SHA-256 均为 `69d185efd2a97cd31acb0808e6b98d8476b94a3df52a628922ec972eda646fa1`，`18104` 未监听。

## 语言行为已分两种模式验证

- 显式 `--lang`：页面提示“仅本次会话使用；未写入系统设置”；选择 English 后只在本会话生效，重开语言页显示 `English ✓ Current`，随后可切回中文。
- 未显式 `--lang`：提示“设置可写时，新选择会保存为默认语言”；选择 English 后真实显示 `Language preference saved`，重开页面为 English 当前项。验证后已执行恢复，`language show` 最终为 `zh`。

因此独立复核提出的“仅本次会话”语义风险在本批显式 `--lang` 帧中不成立；持久化分支也另行取证，未修改产品文案。

## 独立复核

复核代理对 healthy、narrow、en、ascii、language 给出 **PASS**；随后对 home-new、home-fault、maintenance、result-cancel 及两个语言持久化帧也给出 **PASS**。未发现已证实的溢出、乱码、未解析 key、编号缺失或 ASCII ANSI；真实 Nginx/证书 N/A、None/ws 和端口差异被视为合理状态差异。该结论只覆盖上述画面和所给文本/PTY，不替代 owner 视觉接受。

## 采集过程中保留的无效帧

早期语言切换后在结果等待页继续发送 `L/1`，产生 `language-current-en` 与 `language-restored-zh` 的无效操作转录；这些帧后来已用 `0 → L` 正确路径重拍。目录若仍含历史同名/追加转录，以最终渲染与上述有效帧为准，不把无效输入当作产品缺陷或验收通过依据。

## 未关闭

home-legacy 需真实旧版 Bash 安装/可检测元数据；home-relay 需真实 relay 角色与适用性状态。users/add-user/remove-preview/port-preview/result-ok 已有多轮真实证据，但仍需绑定最终候选逐屏差异复核。六语 × 尺寸、原生 RTL、Windows/手机、全拓扑和 owner 签收继续开放。
