# Round57：18 屏真实证据重新绑定与核心主屏补拍

日期：2026-12-12。主屏候选 `r56b`，SHA-256 `afce7dd5d1fee7cb98665165d4f858f16f5c71bbce08e9642a4350b370fdda7d`。

**整体仍 NO_GO / OPEN。** 本轮把 18 个 contract ID 全部绑定到实际存在的真实 PTY/重建截图，并为首页、窄屏、英文、ASCII、new/legacy/fault/relay、维护、语言和取消补拍 `r56b`。这不是 18/18 最终设计签收：各屏候选、拓扑和证据范围逐项列在 `design-screen-matrix-round57.json`，最终统一 HEAD、独立终审和 owner 接受仍未完成。

## 新补拍的 12 个核心画面

- `home-healthy`：真实 Reality 节点、Xray active、80×24 中文；
- `home-narrow`：同一节点 40×24；
- `home-en`：英文 80×24；
- `home-ascii`：40×24 ASCII，原始脱敏转录断言 **0 ESC、0 非 ASCII 字节**；
- `home-new`：空 root 的真实首次发现页，不冒充完整安装；
- `home-legacy`：`shell_version` 只读夹具，不证明真实旧服务或迁移；
- `home-fault`：独立副本中真实停止 Xray 后的首页，随后启动并恢复 active/8443；
- `home-relay`：role/stream 只读夹具，不证明真实 relay 转发；
- `maintenance`：真实维护分类页，不替代更新/备份恢复 E2E；
- `language`：语言页及显式 `--lang zh` 下切换 English 的会话分支；`language show` 仍为 zh，持久化分支沿用 Round47；
- `result-cancel`：端口 `18447` 预览输入 `0`，显示未执行更改，配置 SHA-256 保持 `49cb9b46…6d64d`。

所有新渲染文本未发现未解析 `menu.*` key。原始/脱敏 PTY、VT100 文本和 PNG 位于 `evidence/round57-20261212/`。

## 18 屏绑定口径

- `users/add-user/remove-preview` 使用 Round50 的 `r50d` 真实多用户、高级 UUID 和删除预览；Round54 的 `r54` 另补“已暂存 UUID”和删除专属结果指引。
- `port-preview` 使用 Round55 的 `r54` 真实 Nginx/TLS 双端口预览；direct 六语预览见 Round51。
- `result-ok` 使用 Round51 `r50d` direct Reality；`result-error` 使用 Round52 六语三宽度，其中 zh/en/fr 40 列来自 Round49 `c988c838…`，其余为 `r50d`；`result-partial` 使用 Round53 `r50d` none/ws。
- 每一项均在矩阵中记录候选与限制，不把不同二进制合并成“最终 SHA 全部重拍”。

## CI

`a525eed22` 的七条 PR workflow 全部 success，原始列表为 `evidence/round56-20261212/ci-runs.json`。这只说明该提交自动门禁通过，不替代本轮设计/交互、六语、真实拓扑和 owner 验收。

## 仍未关闭

1. 18 屏最终独立设计复核与 owner 视觉接受；必要时按最终 HEAD 统一重拍。
2. 首页/用户/添加/删除/维护/语言的其余五语和尺寸，三类结果页的 ASCII/NO_COLOR、其他高度与原生 RTL。
3. 旧删除用户的活跃会话断开时序、真实 relay/balance、DNS/域名、其他传输、更新、备份恢复和迁移全拓扑。
4. 剩余动态消息、在线 Actions 翻译、Windows/手机、D2-07/D2-13 和正式 OPS。

本轮没有合并 main、打 tag、发布或操作生产 VPS。
