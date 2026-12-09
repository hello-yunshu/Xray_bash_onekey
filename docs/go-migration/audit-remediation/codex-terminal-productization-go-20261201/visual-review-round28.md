# Round28 视觉与交互复核

## 结论

**PARTIAL / 不得写成 18 屏整体 PASS。** 本轮针对用户重申的“信息繁杂、常用任务不可达、普通用户填底层参数”做了结构性改造，并取得真实 PTY 证据；但最终候选尚未重新完成 18 个 design ID 的逐屏独立审查、六语全部结果页和 Windows Terminal 桌面签收。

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

## 截图索引

- `screenshots/home-zh-80x24.png`：真实中文首页。
- `screenshots/home-zh-40x24.png`：真实 40 列首页。
- `screenshots/network-groups.png`：网络任务组。
- `screenshots/users.png`：用户对象与 A/S/C/U/R。
- `screenshots/backup-verified.png`：真实归档校验结果。
- `screenshots/port-result-r28.png`：443→8443 成功与客户端验证。
- `screenshots/schedule-status-fixed2.png`：本地化调度状态。
- 六语矩阵位于 `../i18n/`（若打包时仅保留精选图，则完整 PNG 清单由 evidence index 指向 Ubuntu 运行目录的脱敏归档）。

所有 PNG 由真实 PTY 字节经 pyte/默认字体还原；它们不是 HTML 设计样例，也不是 Windows Terminal 桌面照片。测试账户、UUID、URI、公钥、IP 和本机路径在交付证据中脱敏。
