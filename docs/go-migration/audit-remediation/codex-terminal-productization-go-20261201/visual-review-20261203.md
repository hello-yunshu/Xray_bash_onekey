# 视觉与交互复核 · 2026-12-03

性质说明：**这是开发侧只读复核，不是独立 QA，也不是负责人视觉签收**。独立 QA 与签收仍待安排。

对照基准：`design-reference-layered/idleleo_refined_png/01_home_layered.png`（健康首页 / 首次安装）与其余四张参考图；
契约：`SCREEN_SPEC.md`、`screens.json`。

候选 `68f06cdd…`（提交 `367474fe`，干净检出）与基线 `840dadca…`（`b6d7a61e` 干净构建）在同一镜像、同一 Xray、同一容器规格下各自真实运行后截图对比。

## 1. 首页：状态与连接摘要

**改前**（`before/home-healthy-before-120x40.render.txt`，120×40）

```
Idleleo · Xray Manager  0.2.0-phase04

  ● Status: Installed
  ● Xray: active
  Nginx: Not applicable

────────────────────────────
  Reality + raw  ·  Public entry port: 443
  Users: 1  ·  Certificate: not applicable
```

服务状态与连接摘要纵向堆叠，分节横线固定 28 列，在 120 列终端上明显短于内容块。

**改后**（`screens-text/home-healthy-120x40.render.txt`，120×40）

```
  ● Status: Installed

────────────────────────────────────────────────────────────────
  ● Xray: active        │ Reality + raw  ·  Public entry port: 443
  Nginx: Not applicable │ Users: 1  ·  Certificate: not applicable
```

- 服务状态与连接摘要并排，两根竖线落在同一列（实测均为第 24 列），符合参考图“左侧状态 / 右侧摘要”的分层意图。
- 分节横线改为按内容宽度绘制，不再出现 28 列短横线悬在宽卡片下方。
- 40×24 保持紧凑堆叠（`screens-text/home-healthy-40x24.render.txt`），未强行分栏。
- ASCII 降级把 `│` 映射为 `|`（`screens-text/home-ascii-80x24.render.txt`），未回退成英文以外的错误字符。

仍与参考图有差距：

- 参考图的状态卡是“Xray / Nginx + 连接摘要”同属一个面板，本轮是“状态行独立卡 + 分隔线 + 双列卡”，多了一条分隔线和一行空白。
- 参考图菜单项带方形数字徽标，本轮是裸数字加文字。
- 参考图标题区是“>_ Idleleo”加副标题两行，本轮是一行 `Idleleo · Xray Manager  0.2.0-phase04`。
- 参考图输入栏有独立底色块，本轮只有提示符。

这些是**未对齐项**，不应算作已满足设计参考。

## 2. 用户列表

参考图要求强化对象区、选择态和操作条。本轮实拍：

- 列表区显示真实用户数与“凭据与连接信息已隐藏”，凭据默认不出现；
- 选中后出现 `▸` 标记与 `Selected: …` 摘要（`screens-text/users-selected-80x24.render.txt`）；
- 操作条 `A / S / U / R` 独立分组。

未对齐：仍是普通行条，没有参考图的用户卡片与状态标识。

## 3. 确认页

`add-user`、`remove-preview`、`port-preview` 三个确认页均为“目标 → 影响 → 继续 → 取消”，默认取消并明示“Default is cancel. Choose 1 to continue.”；目标与端口来自真实运行时数据。与参考图 `04_port_result_layered.png` 的“变化 / 影响 / 确认取消”分层一致。

## 4. 结果页

| 状态 | 改前 | 改后 |
|---|---|---|
| 失败 | `result-error-before-80x24.render.txt`：只说明“什么都没提交”，不说明原因 | `screens-text/result-error-80x24.render.txt`：`port 9443 is reserved for Reality internals (9403, 9404, 9443, 9444)` |
| 成功 | 历史结论（未在本轮重拍改前） | `screens-text/result-ok-80x24.render.txt`：`Public port: 443 → 8443`，配置已提交、客户端未验证分开陈述 |
| 取消 | – | `screens-text/result-cancel-80x24.render.txt` 及六语变体：明确“未写入任何更改” |

未对齐：失败页只有“返回节点管理”，没有参考图意义上的独立重试动作。

## 5. 中转首页（home-relay）

本轮新增的真实采集（`screens-text/home-relay.render.txt`，80×24）：

```
Idleleo / Relay node  0.2.0-phase04

  ● Nginx: active
  Listen: 0.0.0.0:18443
  Relay target: 127.0.0.1:19443
  Forwarding: unverified (needs a real client check)
  Relay · public port 18443
  Local Xray and user management are not applicable.
```

- 角色决定内容：只报 Nginx 状态、监听、中转目标与转发验证状态，不出现本机 Xray 与用户数。
- 用户项标为 `Users (Not applicable)`，编号保留但明示不可执行，符合契约“稳定编号保留，禁用项目不能执行”。
- 业务结论明确写成 `unverified`，不冒充健康；与结果页“配置成功 / 业务未验证分开”的规则一致。
- 40×24 下自动折行仍不超 40 列（`home-relay-40x24.render.txt`），中文版同步（`home-relay-zh.render.txt`）。

未对齐：中转首页仍无参考图意义上的连接摘要分栏（内容量不足以分两列），本轮按单列呈现。

## 6. 六语与降级

- 六语首页：`screens-text/home-{zh,fr,fa,ru,ko}-80x24.render.txt`（en 另有 `home-en-80x24`）。
- 六语取消/结果文案：`screens-text/result-cancel-{en,zh,fr,fa,ru,ko}-80x24.render.txt`。
- 波斯语渲染只证明码点、列宽与不超宽，**不证明 RTL 视觉顺序**：终端为 80×24 `xterm-256color`，未配置 bidi shaping。此项标记为未测。
- `NO_COLOR` 与 ASCII 各有独立证据（`home-nocolor-80x24`、`home-ascii-80x24`）。

## 6. 复核结论

| 项 | 结论 |
|---|---|
| 宽屏状态/摘要并排 | 已对齐参考意图，实拍可证 |
| 窄屏紧凑 | 保持，未回归 |
| 确认页默认取消与影响陈述 | 已对齐 |
| 结果页诊断 | 已对齐（失败页能说明真实原因） |
| 中转首页角色适用性 | 已对齐（转发标未验证、用户项标不适用） |
| 用户列表对象区/选择态 | 部分对齐，卡片化未做 |
| 标题/徽标/输入栏分层 | 未对齐 |
| 六语与降级 | 页面文案已对齐；RTL 未测 |
| 独立 QA 与负责人签收 | 未进行 |

因此视觉维度仍不能判为通过，只能判为“本轮修复项已用真实截图证实，其余差距仍在”。

## 独立复审发现

独立 QA 对照 SCREEN_SPEC 与采集映射，发现四处覆盖差距。添加用户的映射指向确认页，尚缺简化输入页。成功结果缺少在同一结果画面明确展示已验证的新端口连接。失败结果实际是预检拒绝，尚缺绑定该候选的已恢复或待恢复画面。ASCII 契约要求 40×24，该批覆盖行目前只指向 80×24。业务未验证结果的状态语义成立，诊断与详情动作仍需核对。该次复审维持 NO_GO。
