# Round30：终端视觉降噪、窄屏可用性与真实状态补证

日期：2026-12-11
分支：`work/go-hardening-parity-20261119`
基线：`cd401ddbf8f970fc44d652c2040838578c56b49b`
最终产品提交：`62649fb18bf4c3c1122de3853707c8a4e76436f6`
最终候选 `idleleo`：`7440498762ab55a28009d625fb28ab564f9876f9e7b0fa35225e95a1ed4fb2a7`
结论：**ROUND30_STAGE_DELIVERED / GOAL_NO_GO_OPEN**

## 1. 本轮实际解决的问题

Round29 已补齐用户节点上下文、低高度删除风险和 relay/partial 的真实状态，但独立 QA 与真实画面仍显示：状态卡片使用强制底色，首页/结果页横线和色块过重，relay 的下一步不明确，partial 信息重复；40 列法语/俄语用户页甚至会因长操作说明占多行而把标题滚出屏幕。

本轮没有增加业务模块，也没有另写管理核心，只修改展示层、用户页紧凑策略、结果页信息顺序和证据分类：

- 删除所有菜单 `48;5;...` 背景色。成功/警告/错误只保留前景色、字重和状态文字，终端主题不再被界面强制覆盖。
- 标题、状态、操作、页脚和输入统一两列左边距；分组由长横线改为留白，不再把每行补成色块。
- relay 首页明确显示 `Xray：不适用`，保留禁用的 `2 用户管理（不适用）`，并提供实际可执行的 `D 运行诊断`。
- 端口 partial 页只在标题表达一次“配置已提交、业务未验证”，正文保留配置校验、Xray 状态、客户端未验证和探测原因；提供 `D 运行诊断`、`2 执行详情`，并保留“先检查服务与数据面”的明确建议。
- 低于 32 行的用户页改用五个六语短动作：添加/分享/二维码/UUID/移除；完整说明保留在 `?` 帮助。低高度主列表不再重复“凭据已隐藏”，该说明移至帮助。主用户不可删除的限制仍显示。
- 新增五个紧凑词条，catalog 从 852 增至 **857**，六语齐全；未声称母语审校。

## 2. 真实截图（不是设计样例）

以下均为真实 Linux ELF 在一次性 Docker/systemd 环境中的 PTY 字节经 pyte 还原，再由默认终端字体生成的 PNG；不是 `design-preview.html`，也不是 Windows Terminal 桌面照片。

### 首页与状态

- [真实 Xray active 英文 80×24](evidence/round30-20261211/screenshots/home-healthy-en-80x24.png)：Xray active、Nginx N/A、Reality/raw、443、1 用户。
- [真实 Xray active 中文 40×24](evidence/round30-20261211/screenshots/home-healthy-zh-40x24.png)：紧凑标题、真实状态与七类导航。
- [真实 Xray inactive 故障页](evidence/round30-20261211/screenshots/home-fault-en-80x24.png)：停止 Xray 后拍摄，含诊断建议；随后已恢复 active。
- [真实 relay 中文 80×24](evidence/round30-20261211/screenshots/home-relay-80x24.png)：Nginx active、Xray N/A、18443→19443、诊断入口、用户管理禁用。
- [真实 relay 英文 40×24](evidence/round30-20261211/screenshots/home-relay-en-40x24.png)：窄屏状态与页脚。

### 用户与结果

- [用户页英文 80×24](evidence/round30-20261211/screenshots/users-en-80x24.png)：节点、端口、真实用户数、当前对象和主用户保护。该图为中间候选 `7253bbb5`，完整高度策略在最终候选中不变。
- [用户页中文 40×24](evidence/round30-20261211/screenshots/users-zh-40x24.png)：中间候选；最终候选的六语窄屏标题直证见 `rendered/users-node-*-40x24.render.txt`。
- [非主用户删除预览英文 80×24](evidence/round30-20261211/screenshots/remove-en-80x24.png)：完整风险、默认取消。
- [删除预览中文 40×24](evidence/round30-20261211/screenshots/remove-zh-40x24.png)：目标、节点、其他用户/shared short ID、会话/重启影响和默认 No 同屏。
- [真实 TLS 端口变更 partial 结果](evidence/round30-20261211/screenshots/result-partial-en-80x24.png)：443→8443、配置校验和服务状态真实，客户端未验证，不冒充成功。

对应纯文本、原始 PTY、服务状态和 SHA256SUMS 位于 `evidence/round30-20261211/`。测试账户均为一次性 fixture；UUID、分享 URI、邮箱已脱敏，partial 中的回环文件名/地址替换为 `<loopback>`。

## 3. Before / After

| 维度 | Before（Round29 实际画面） | After（Round30） |
|---|---|---|
| 状态色 | 绿色、黄色、红色整块 `48;5` 背景，灰底卡片和页脚形成多个色块 | 终端默认背景，仅状态文字/标记着色；NO_COLOR 与纯文本仍保留全部语义 |
| 分区 | 长横线横跨内容区，状态行被补成等宽面板 | 统一两列缩进，以空白分组，无装饰长横线 |
| relay | 只有“转发未验证”，诊断路由存在但首页不可见；Xray 适用性不完整 | Xray N/A 与 `D 运行诊断` 明确可见，保留禁用的用户分类 |
| partial | committed、配置校验、探测原因和泛化建议重复堆叠 | 标题只表达一次总状态；校验/服务/客户端事实分行，诊断与详情为下一步 |
| 40 列用户页 | 法/俄长动作标签多次折行，标题被滚出；英文也接近一屏 | 六语短动作 + 帮助承载完整说明；18/18 个 40 列用户页首行标题可见，无滚动提示 |

这不是只改颜色或分割线：信息层级、窄屏操作密度、适用性说明、结果下一步和真实对象上下文均有变化。

## 4. 真实验证

### 构建与门禁

- Ubuntu `.223`，Docker `golang:1.27.4-bookworm`，vendor。
- 中间候选 `7253bbb5…`：全仓 `go test ./...`、`go vet ./...`、关键包 race、两二进制 build、56 项 Python i18n、852 条 catalog、126 源扫描均通过。
- 最终候选 `74404987…`：`internal/cli` 全量通过；新增六语紧凑布局回归通过；857 条 catalog、56 项 Python i18n、126 源扫描通过；全仓 test/vet/race 的最终复跑日志以 `evidence/round30-20261211/gates/` 为准。
- `test_color_output.py`：**90 passed / 0 failed**。修复了 Round28 补充扫描日志与 PTY redaction driver 的证据分类，没有把它们从扫描中删除，也没有豁免生产源码。

### 真实服务与 PTY

- Reality 一次性容器：菜单安装成功，Xray active、443 监听；拍摄 active 首页；停止 Xray 拍 inactive 故障页，随后恢复 active。没有把该次首页拍摄扩大声称为完整客户端矩阵。
- TLS/Xray/Nginx：真实执行 443→8443 端口变更，Xray/Nginx active，TLS `Verify return code: 0 (ok)`；结果明确是业务未验证。最终候选的复测记录在 `partial/`。
- relay：菜单安装真实完成，Nginx active、Xray inactive、18443 监听；HTTP 客户端经 relay 取得后端内容；检查 **8/8 PASS**。新首页在清理前补拍。
- 六语用户节点/删除风险：最终候选 **36/36** 可见屏语义 PASS（六语 × 40/80/120 列），另加 **18/18** 个 40 列用户页标题检查。fixture-backed，不执行删除事务。
- 六语首页：中间候选 18 帧无裸 `menu.*` 键、格式异常或标题缺失；最终提交未再改首页渲染。

## 5. 独立 QA 与子 Agent 记录

- 独立设计 QA（只读）确认：强制背景已去除、统一缩进和留白符合降噪方向；同时发现 40 列法/俄用户页标题滚失，以及 partial 建议被过度删除。
- 主 Agent 复现并采纳两项问题：新增紧凑动作和高度回归，恢复服务/数据面建议。最终 36/36 与 18/18 是修复后新证据，不是对旧结论的口头覆盖。
- 早期只读差距审查指出强制背景、relay 下一步和 partial 重复，已由本轮代码与真实 relay/partial 证据关闭。
- 本轮未并行让多个 Agent 写共享 `menu.go`/catalog；独立 Agent 只做只读审查。主 Agent 负责集成、测试、提交和证据。此前 A–E 工作包记录保留在 `agent-handoffs-round28.md`，不虚构本轮并行提交。

## 6. 18 屏与整体 Goal 仍不能宣布通过

`design-screen-matrix-round28.json` 保留 Round28 历史判定；Round30 的逐屏更新见 `design-screen-matrix-round30.json`。本轮只升级有新直证的条目，不把“局部 PASS”相加为 18/18：

- relay、result-partial 已有当前候选真实状态直证。
- users、remove-preview 的节点上下文、完整风险和 40 列标题问题已有关闭证据；高级 UUID 独立操作、真实删除成功仍不因此自动关闭。
- home-healthy、home-fault、home-narrow、home-en 有真实服务/尺寸画面，但最新负责人目视签收仍未取得。
- add-user、result-ok/error/cancel、port-preview、maintenance、language、home-new/legacy/ascii 主要沿用前几轮有效证据，不能全部改标为最终二进制直证。

仍未关闭：

1. **D2-07** 定时 Xray/Nginx 组件更新 handoff、失败/重试和可回滚 cron 切换。
2. **D2-13** 可信且确实更新的上游 Xray/Nginx 制品、正式签名 manifest 和 Bash/Go 正向升级对照。
3. 149 个核心 UsageError 仍只是本地化摘要+原文；doctor/service/stats/ops 等历史人类报告未全部 typed/localized。
4. 真实在线 Actions 翻译未执行；离线 56 项通过不证明真实服务链路。
5. Windows Terminal 桌面/ConPTY、原生 RTL shaping、手机 SSH、多主题对比未完整实测。
6. 公网 ACME、生产 VPS、正式 OPS 重签、主线合并、tag、Release 均未在本轮执行。

**因此整体 Goal 仍是 NO_GO / OPEN。** 本轮可交付的是“视觉与窄屏可用性显著改善、特定差距已用真实证据关闭”的阶段结果，不是菜单产品化整体验收完成。

## 7. 证据与 CI 边界

- `evidence/round30-20261211/candidate.json`：HEAD、候选 SHA、工具链、验证范围和中间候选关系。
- `evidence/round30-20261211/gates/`：最终命令日志与 rc；`SHA256SUMS`。
- `pty/`、`rendered/`、`screenshots/`：真实 PTY 原始日志、可见屏幕文本和 PNG。
- `real-home/`、`relay/`、`partial/`：真实服务状态、客户端/HTTP/TLS 与安装证据。
- `menu-coverage-round30.json`：常用任务路由及本轮证据级别；没有把 CORE_ONLY 改成已实测。
- `62649fb18` 的七项 GitHub Actions 最终均为 success：Go preview、Go CLI catalog、Privacy Guard、Go real-root、Go parity stage、Go production qualification、Test Install。`84a68c111` 的 Test Install 曾因证据日志分类失败，已在 `62649fb18` 修复。CI 全绿仍不替代视觉、六语高级输出和整体 Goal 验收。
