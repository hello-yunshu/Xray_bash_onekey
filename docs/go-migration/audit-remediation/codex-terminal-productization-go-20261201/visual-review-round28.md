# Round28 视觉与交互复核

## 结论

**PARTIAL / 不得写成 18 屏整体 PASS。** 本轮针对用户重申的“信息繁杂、常用任务不可达、普通用户填底层参数”做了结构性改造，并取得真实 PTY 证据。最终合并矩阵达到 288/288 目标页语义通过，且修复了主用户删除确认与法/俄 40×24 标题丢失；但语义覆盖不等于逐屏设计签收，六语全部结果页、relay/partial 最终候选、Windows Terminal 桌面和原生 RTL 仍未全部关闭。

## 实际 before / after

Before 使用 Round22/27 真实画面与本轮首轮候选：

- 网络页平铺 12 项，运行页 13 项，证书页 6 项；用户要先理解内部命令分类。
- 备份恢复要求手输归档路径；证书签发要求手输 webroot；防火墙 apply 未收集端口。
- 用户页未选对象时 S/C/U/R 缺少明确引导；调度状态直接输出 `installed=false`、`releaseChannel=false` 和英文 degraded 长句。
- 首页 direct 模式省略 Nginx，无法区分“未托管、停止或未知”。

After（真实 PTY，不是设计稿）：

- 网络页变为 G/F/T/B/A 五个任务组，每组只保留短标签和一行用途；证书、运行页同样分组。
- 备份选择器列出真实归档、大小、时间，支持编号与 A 高级路径；空态不再要求选择不存在的编号。
- 防火墙默认保留当前 TCP/UDP；证书预填域名与托管路径；relay 编辑显示当前后端/端口。
- 唯一用户自动选中，新增 C 二维码；多用户仍须明确选择。
- 首页显示 `Nginx: Not applicable`，调度页显示“未安装/已安装、timer、间隔、jobs”和不自动更新组件的边界。
- 旧数字直达与 0 返回保留；`B` 和 `L` 快捷键冲突经独立 QA 发现后修复。

## 与 SCREEN_SPEC 的逐项关系

| 设计要求 | 本轮判断 | 证据/差距 |
|---|---|---|
| 七类稳定编号、短导航 | PASS | 六语首页；40/80/120 列，0 宽度溢出 |
| 80×24 健康首页一屏 | PASS（当前真实状态） | home-en/zh；状态为 Xray active、Nginx N/A、端口 8443、2 用户 |
| 40×24 紧凑首页 | PASS（文本/布局） | home-zh-40-24；标题保留 Idleleo/Xray/version，页脚换行 |
| 未安装/旧版/故障/relay 首页 | PARTIAL | 复用历史真实证据；本轮未重拍全部状态，relay 编辑仅 fixture |
| 用户对象列表、默认隐藏凭据 | PASS | users 真实配置；邮箱在入库证据中替换为 `<primary-user>` |
| 添加用户简化输入/取消 | PASS | add-user、add-user-cancel；配置哈希不变 |
| 删除预览/默认 No | PARTIAL | 既有真实证据与测试；本轮未重新执行删除 |
| 端口预览/成功/失败/部分结果 | PASS（成功路径） | 443→8443 真实结果与独立客户端；失败/partial 沿用旧证据，未在最终候选重拍 |
| 维护更新任务组织 | PASS | maintenance 五组；备份/恢复新增对象选择与事务恢复入口 |
| 六语选择与文本 | PARTIAL | 54 个真实场景无裸键；高级 CLI 仍有英文原文，波斯语 bidi 未认证 |
| 结果页摘要/详情/下一步 | PARTIAL | 端口、备份、网络有结构化结果；部分旧命令仍追加原始输出 |
| NO_COLOR/ASCII | PASS（已有场景） | home-ascii/nocolor；本轮未重跑全部尺寸 |
| Windows/RTL/手机 | NOT VERIFIED | Windows OpenSSH/ConPTY 字节为部分证据；WT 桌面、原生 RTL、手机未实测 |

## 最终候选逐屏复核中新发现

在 `55c7e7635` 候选的真实 40 列删除预览中，选中唯一主用户后 R 键仍进入确认页；核心 `xraycfg.RemoveUser` 原本就拒绝删除 index 0，因此这不是可删除主用户的安全漏洞，而是菜单让普通用户走到最后才看到底层拒绝的交互缺陷。

修复提交 `602ec568f9bd2a33847d44ea4fff5f55f43f6862`：用户页对 `Primary` 对象直接显示“主用户不可删除；分享、二维码和 UUID 仍可用”，R 弱化并在确认前阻断；非主用户仍进入正常删除预览。新增回归覆盖主用户零写入、无确认，以及第二用户正常预览。最终矩阵把“非主用户删除预览”和“主用户保护”分成两类场景，避免混算。

这一发现也说明旧候选的 18/18 不能直接转移到本轮 IA：字符串存在或页面能打开，并不等于对象级操作语义正确。首页配色、调度器术语降噪、预览文字墙和备份结果后续动作仍作为产品质量观察保留，不因该缺陷关闭而消失。

随后 `bdaaad207` 又修复了真实矩阵暴露的第二个问题：法语/俄语 40×24 删除确认因通用说明过长而丢失标题与目标。低高度页面保留目标、入站、删除影响和默认 No，省略两段通用说明；全高度页面仍显示完整风险文本。最终候选重拍 72 个确认场景，合并校验 288/288，法/俄/中 40×24 PNG 经主 Agent 目视确认上下文完整。该关闭仅限删除确认的可用性，不代表整体视觉 GO。

## 最终证据位置

- `evidence/round28-20261210/final-bdaaad207/README.md`：候选、来源、范围和隐私说明。
- `matrix-validation.json`：288 条逐项结果及证据来源。
- `screenshots/`：精选真实 PNG；`matrix-602ec568f/` 与 `confirmations/`：完整脱敏日志和还原文本压缩包。
- 旧 `ff6db2d` 的 relay/result-partial 若仍被引用，只能标为历史复用，不能记为 `c06af69f` 直证。

## 截图索引

- `evidence/round28-20261210/final-bdaaad207/screenshots/home-healthy-80x24.png`：真实英文健康首页；中文首页见早期 `evidence/round28-20261210/screenshots/home-zh-80x24.png`。
- `home-responsive-40x24.png`：真实 40 列首页；早期中文 40 列图另存于上一目录。
- `network-groups-r28-80x24.png`、`users-selected-r28-80x24.png`：Round28 IA 任务页，来自 `84e43525` 中间候选。
- `result-ok-80x24.png`：443→8443 成功与客户端验证；`result-error-80x24.png`：真实失败且回滚未验证状态。
- `home-new-80x24.png`、`home-legacy-80x24.png`、`home-fault-80x24.png`：最终完整矩阵的新装、旧版和故障状态。
- `matrix-remove-preview-{zh,fr,ru}-40x24.png`：最终候选低高度删除确认；`matrix-primary-protected-zh-40x24.png`：主用户保护。
- 早期 `evidence/round28-20261210/screenshots/` 另保留备份校验和调度状态图；完整六语尺寸帧的还原文本在压缩包内。

所有 PNG 由真实 PTY 字节经 pyte/默认字体还原；它们不是 HTML 设计样例，也不是 Windows Terminal 桌面照片。测试账户、UUID、URI、公钥、IP 和本机路径在交付证据中脱敏。
