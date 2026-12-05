# 端口结果页定向验收 · 2026-12-06

候选 `42e1203c65671539f74b9dadfff5bf6a6d6f6b6a`，`idleleo` SHA-256
`67130a6592444d7dd21785800655b5445dc0e369e6ab4fe43b0ff112e23498d2`，
`idleleo-recover` SHA-256
`60a5accf141405bd88169270277238693f27c040bb72900f4b5efe4e1faf0739`。
在授权 Ubuntu 容器以固定 Go 1.27.4 镜像构建，使用 `-mod=vendor -trimpath -buildvcs=false`。
CLI 包测试、gofmt 与 Go 文案检查均通过。

主契约要求当前页帮助和语言切换，视觉规范允许调整非数字快捷键。既有候选在端口结果页拒绝两键。
本轮仅为公开端口结果接入快捷键，按真实结果列出可用后续操作；返回或换语言不重新执行事务。
明确进入恢复状态且旧端口未验证时，提示先检查服务和数据面。

真实 TLS/WS 菜单由 443 切至 8443。新端口 TLS 握手验证通过，Xray/Nginx 均 active。
页面仍明确区分配置提交和代理业务探测。实测 `?` 显示任务帮助并回到原结果，
`L` 从英文切为中文，正文和操作栏一起重绘。进详情、返回原结果和回到中文节点菜单均实跑。
导航前后两套配置树 SHA-256 一致。第一次脚本将返回锚点写成“修改对外端口”，
正式运行使用实际译文“修改对外入口端口”。失败提示首轮修改误伤既有预检失败输出，
收窄到明确回滚或恢复且未验证的状态后，原 CLI 测试通过。

[修改前](evidence/business/terminal-round4-independent-20261206/result-partial.png) ·
[修改后](evidence/business/terminal-port-result-20261206/result-partial-en.png) ·
[任务帮助](evidence/business/terminal-port-result-20261206/port-result-context-help-en.png) ·
[切换中文](evidence/business/terminal-port-result-20261206/port-result-language-zh.png) ·
[证据校验和](evidence/business/terminal-port-result-20261206/SHA256SUMS)

实施由 result_navigation 子 Agent 完成，result_evidence_audit 子 Agent 独立对照契约与旧候选转录，
主 Agent 集成、收窄失败提示、构建并执行独立 PTY 验证。此轮证据只覆盖端口未验证结果的新增导航。
其余结果页、端口成功和失败变体、窄屏与六语影响面须继续按契约复核。
