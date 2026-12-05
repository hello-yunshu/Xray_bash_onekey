# 视觉复核 · 第二轮（Go 菜单接管与开发）· 2026-12-03

复核对象：候选 `3c6e02260510264d06cc3de69bd0e869114c337adbaf73d33d192753b001a8f7`，源码提交 `3e45358f4530143769224897a56184275bdef7e4`。
证据目录：`evidence/business/terminal-round2-20261203/phase-h/`（原始 PTY 字节流、pyte 文本、PNG、逐单元格背景校验）。

## 1. 复核方法

每屏都是独立进程、独立 PTY、独立进程退出，屏幕上出现的数据全部来自当时容器里的真实 root（已安装的节点、真实的 systemd 状态、真实的旧版夹具）。PNG 不是"截图工具截图"，而是把同一份原始字节流重新喂给 VT100 模拟器（pyte）后按单元格绘制的，因此行数、列数、颜色和背景都可被机器复核：

- `png-backgrounds.json` 逐屏列出模拟器算出的单元格背景集合与 PNG 像素中实际出现的背景集合，并要求每个单元格的背景色都能在像素里找到（缺一即失败）。
- 本轮 37 次采集、37 张 PNG 全部 `failures: 0`。

## 2. 逐项结论

### 2.1 布局

| 尺寸 | 结果 |
|---|---|
| 40×24 | 七个分类、状态卡、页脚全部完整，无截断、无换行错位 |
| 40×40 | 多出的行不会破坏卡片与页脚，底部留白 |
| 80×24 | 基准屏，18 屏均按此尺寸采集 |
| 80×40 | 竖屏加高后布局仍锚定顶部，无拉伸 |
| 120×24 | 不溢出，内容仍为单列 |
| 120×40 | 最宽最高组合干净，右侧与下方留白 |

**发现（不算缺陷，记账）**：宽屏（120 列）并不利用额外横向空间做分栏，内容宽度与 80 列一致。上一轮已记录“内部信息分组与参考图仍有差距”，本轮未改，仍属待打磨项。

### 2.2 颜色与禁用色

- 彩色模式：`home-healthy` 一屏内出现 4 种单元格背景，`result-ok` 出现 6 种，其中包含 ANSI 256 色 `#005f00`（成功底色）。说明实现确实在画 ANSI 背景，而不是只在文字上着色。
- `NO_COLOR=1`：整屏只剩 1 种背景（`#1b1f27`），颜色被真正关闭，不是"关了一半"。
- `ASCII=1`：整屏 1 种背景，边框换成 `-----` 与 `[OK]` 之类的文本标记，无制表符号。

### 2.3 结果页语义

- **成功页**（`result-ok`）：`Public port: 443 → 8443` / `Configuration committed; client connection not verified.` / `✓ Xray service is running` / `Update the client connection information.`。产品页自己承认"客户端未复验"，而验收脚本在页外独立证明客户端在新端口上真的通了流量——两者不矛盾，属于诚实表述。
- **失败页**（`result-error`）：端口被真实监听占用，Xray 启动失败后事务回滚，页面写 `Change did not complete ... previous configuration restored` / `Nothing was committed; the previous port remains in effect.`，并给出 `1 Choose another port` / `2 Execution details` / `0 Return`。这是"失败 + 回滚 + 恢复路径"三件事同屏。
- **预检拒绝页**（`result-error-reserved`）：`port 9443 is reserved for Reality internals`，在确认页之前就被拦下，同样落到结果页，不会静默返回命令行。
- **取消页**（`result-cancel`）：显式取消，不是"什么都没发生"。

### 2.4 已知瑕疵（记 OPEN，未在本轮修复）

1. **证书状态把原始 CLI 输出直接打在菜单框下面**（`cert-status-80x24`）：先渲染六项证书动作与页脚，然后 `xray cert status` 的 `Certificate: missing; private key present: no` / `Automatic renewal: scheduler no; ...` 原样追加，下面又出现一次 `0 Back` 页脚。信息是真的，排版不像一个页面。原因是该入口仍复用 CLI 子命令输出（`menuActions["4"][0].cmd = "xray cert status"`），没有走 `menuPage` 渲染。修复要改 Go，本轮冻结候选后不再改代码。
2. **宽屏不做分栏**（见 2.1）。
3. **Ping 之外没有任何触屏/鼠标以外的适配**：与契约无关，仅记录。

### 2.5 波斯语（RTL）

- 产品输出的波斯语字符串是完整的：`home-fa` 里七个分类分别为「گره / کاربران / شبکه و امنیت / گواهی‌ها / اجرا و عیب‌یابی / نگهداری و به‌روزرسانی / تنظیمات」，`result-cancel-fa` 的标题与选项同样完整。目录侧校验：549 条消息在 6 种语言全部非空（`phase-h` 同目录 `i18n/gap-classification.json`）。
- **限制**：PTY 终端不做 Unicode 双向重排。字节按逻辑顺序写入，单元格从左到右填充，所以操作员在 80×24 `xterm-256color` 上看到的是"倒序且不连写"的波斯语。这不是渲染器 bug，也不是产品文案错误，而是终端本身的能力边界；本轮不声称已解决。
- 为了让复核人能读懂同一份内容，额外生成两张**明确标注**的参考图：`fa-rtl-reference-home.png`、`fa-rtl-reference-result.png`，用 libraqm 做 bidi + 阿拉伯文连写，标题栏写明"参考渲染，原始 PTY 屏另存"。原始屏与参考图并列保存，避免被误当成"实际终端效果"。
- 渲染器侧修掉一个会误导复核的问题：pyte 遇到零宽连接符（U+200C）会停止填充该行，导致 `به‌روزرسانی` 被画成 `به`，看起来像产品截断了文案。原始字节流证明程序发的是完整字符串，因此渲染器在喂模拟器前剔除零宽字符（真实终端里它本来就不占列），原始 `.pty.log` 保持不变。

## 3. 结论

18 屏、响应式 5 组、ASCII/NO_COLOR 3 组、六语首页与六语结果页各 5 组，全部有原始字节流 + 文本 + PNG + 背景像素校验，`phase-h/summary.json` 为 48 通过 / 0 失败。视觉面可以签收；2.4 的两项属于排版打磨，不阻塞功能验收，已在台账里记为 OPEN。
