# Round22 候选独立视觉复核（2026-12-09）

## 结论

独立 QA 对 Round22 候选 `ff6db2da464f17b906f998176e147d68f9086bd85c6315ca1aadd7c0349f8665` 的实际 PTY 转录、系统默认字体还原 PNG、18 个 `screens.json` contract ID 与 5 张局部分层背景参考逐项复核。新增实际端口变更结果帧后，结果为 **18 PASS / 0 PARTIAL / 0 FAIL**。独立审查只读，不修改产品代码或验收门槛。

逐屏文件映射见[Round22 PTY 矩阵证据](evidence/pty/candidate-ff6db2d-20261209/README.md)。画面均由本候选真实 PTY 字节还原；设计图未作为运行证据。

## 视觉发现

- 实际页面用暗色基础背景、局部状态块、细分割线，以及独立 footer/prompt 层表达信息分区，整体轻于厚重全屏卡片式界面；层级和阅读顺序接近参考图。
- 健康/错误/未验证颜色分层可辨，状态值来自真实服务、配置与探测；主要菜单短而单列，80×24与40×24没有截断或重叠。120列仍保持单列并限宽，终端内可读。
- 主要可再优化处是状态块边界比参考图弱、宽屏不分栏；不影响当前屏幕的阅读或操作。该差异作为产品质量观察记录，不据此改验收标准。
- CJK/韩文使用 Ubuntu 宿主系统默认 `monospace` 及正常字形匹配；本轮没有安装 CJK 或其他专用字体，也没有 Go 产品字体依赖。Renderer 中的通用 fallback 属于截图工具。
- relay 页实帧显示 Nginx active、监听 `18443`、上游 `127.0.0.1:19443` 和用户管理不适用。截图时菜单状态为“转发未验证”；捕获之后的独立真实 HTTP 请求才得到后端内容，日志验证 200。这是捕获时间点与随后探测的先后顺序，不能把后续外部探测伪装成截图当时的菜单状态。

## 未关闭项

`result-partial` 由新增的 `supplemental/result-partial/result-partial-en.png` 真实帧关闭。PTY 明确走“Nodes and sharing / Change public entry port”，执行 443→8443 并进入提交后的部分结果页；配置校验通过、Xray/Nginx active、TLS 握手验证成功，但没有客户端 probe verdict。画面因此说明客户端连接未验证及原因是 probe verdict 缺失。参考图以“客户端请求超时”为示例，当前真实 TLS-mode 路由没有声称发生超时；这项原因差异已保留，未把 TLS 握手说成客户端业务验证。

复核图片时曾怀疑 `home-legacy` 标题被截断；放大后确认 PNG 和 `.render.txt` 一致，属于缩略图观感，不是缺陷。新增的 `result-partial` PNG 与 PTY 还原一致，背景像素对照记录 `captures=1 failures=0`。

## QA 工作记录

复核者：独立只读 QA Agent `matrix18_visual_qa`。先核对 Round22 summary 的候选 SHA、66/0 主矩阵和38帧，再交叉比对同名 PTY/PNG，并逐项对照参考图。邮箱在 QA 查看用户页之前已脱敏为 `<user>`；没有引用原值。补拍的窄屏中文帧和 relay 帧复查后分别由 PARTIAL/FAIL 更新为 PASS；新增真实端口变更 partial-result 帧与服务/TLS状态证据复核后，18 个 contract ID 均为 PASS。此结论仅代表屏幕覆盖，不代表完整 Goal 已完成。
