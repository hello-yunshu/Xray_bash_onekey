# 07 — UX / i18n / 可访问性审计

> 证据：`evidence/ux-full.json`（最终二进制 216 例 PTY 矩阵 + 特殊终端）、`evidence/pty-firstrun.txt`（首启/节点菜单实拍）、`evidence/prefix-probes.txt`（修复前后 40 列对照）、`evidence/i18n-audit.json`（`internal/i18n/catalog.json` 1582 条×6 语言）、`evidence/help-probe.txt`、`evidence/legacy-flags.txt`、`evidence/scenario.txt`、`evidence/fix-tests.txt`。
> 方法：PTY fork + `TIOCSWINSZ` 设置尺寸；捕获去 ANSI 后按 Unicode East Asian Width 计算显示宽度（CJK/全角=2，组合字符=0）；每例等待首帧稳定后结束。

## 1. PTY 菜单矩阵（6 语言 × 6 尺寸 × 6 屏 = 216 例，最终二进制）

- 尺寸：40×24、60×24、80×24、100×30、120×40、160×50。
- 语言：zh、en、fr、fa（RTL）、ru（西里尔）、ko（韩文）。
- 屏：主菜单、节点（输入 `1`）、网络（`3`）、运行（`5`）、维护（`6`）、设置（`7`）。

| 指标 | 结果 |
|---|---:|
| 用例总数 | 216 |
| 空渲染（未输出菜单） | 0 |
| 溢出（任意行显示宽度 > 终端列数） | **0** |
| 替换符 `U+FFFD` | 0 |
| 未翻译/原始 key/格式残留（`%!`、`{{`、`a.b.c` 样式） | 0 |
| 最大行宽（40 列下，按语言） | zh 36 / en 34 / fr 36 / fa 37 / ru 35 / ko 34（均 < 40） |
| 最大行宽（80 列下） | zh 52 / en 75 / fr 71 / fa 77 / ru 76 / ko 76 |
| 最大行宽（160 列下） | zh 73 / en 84 / fr 112 / fa 88 / ru 86 / ko 76（均 < 160） |

### 修复前/后对照

- 修复前（`evidence/prefix-probes.txt`，`/tmp/idleleo-pre`）：40 列节点菜单 en 1 行溢出（最大 45）、fr 3 行（最大 62）、ru 2 行（最大 46），原因 `renderCategoryData` 仅对 action 行自动换行，warning/muted 行未设 `Wrap`。
- 修复：`internal/cli/menu.go` 对 ambiguous(main tone warning) 与 unavailable(menuToneMuted) 行加 `Wrap: true`（提交 `17453135c`）。
- 修复后：全量 216 例 0 溢出；40 列探针 en/fr/ru 最大宽 36/37/36（0 溢出）；no_color（`TERM=dumb`, `NO_COLOR=1`）与 ascii fallback（`TERM=linux`, `LANG=C`）主菜单各 15 行、最大宽 66、0 溢出、0 替换符。
- 说明：PTY 捕获对比度/颜色语义未做像素级视觉断言；RTL 仅做宽度/字符完整性检查，未验证 bidi 重排视觉效果（见 13）。

## 2. i18n 目录审计（`internal/i18n/catalog.json`）

| 检查项 | 结果 |
|---|---|
| 消息条数 | 1582 |
| 语言 | zh / en / fr / fa / ru / ko |
| 缺失翻译 | 0 |
| 空翻译 | 0 |
| 原始 key 泄露（`a.b.c` 形态） | 0 |
| 非等价格式动词/占位符错配 | 0 |
| 显式参数索引等价（`%[n]s` vs 顺序 `%s`，`menu.node.inboundLine` 等） | 17 处等价，人工核对通过 |
| 说明性占位 `<command>` 的翻译/省略（`help`/`cli.help.rill`） | 9 处等价，非格式化占位符 |
| 与源文相同的非英文条目 | zh 8 / fr 17 / fa 11 / ru 15 / ko 14，抽样均为技术术语/标识（`nginx`、`xray`、`version`、`sha256`、箭头/分隔符等） |

- 技术术语保留：TSIG/EAB/DNS-01/Reality/Xray/Nginx/ACME 未误译（翻译保留原文；`f4a9e73d1` 已修 cert help 中 TSIG flags）。
- 结论：翻译覆盖与格式正确性通过静态目录审计；翻译“语义质量/母语审校”不在本轮自动化能力内（见 13）。

## 3. 信息架构、可达性与操作安全

| 项 | 发现 | 级别 | 证据/影响 |
|---|---|---|---|
| 首启向导 | 首启仅 `I`(安装)/`R`/`M`/`D`；进入安装后节点类型仅 3 项（Reality、TLS+xHTTP、Reality balance primary），缺 Bash 的 Reality 5 方案、ONLY/secondary、传输 5 组合、SNI Guard/decoy/证书自动签发引导 | P1 | 与 M03–M07/I07 一致；普通用户无法仅靠菜单达到 Bash 功能对等 |
| Rill 菜单 | 菜单仅展示 Rill 状态（`runMenuRillStatusTask`），无安装/升级/诊断/卸载入口；RillML 完全缺失 | P1 | M18/W12；Bash 菜单 9 是完整管理入口 |
| 统计入口 | 菜单有统计采样动作，但新装配置 `.stats/.api` 为空，`idleleo stats` 返回 rc=3“未配置 stats/api.listen” | P1 | G05/G06；功能不可发现/不可用，且无自修复入口 |
| TLS 向导 | TLS 菜单固定使用 xHTTP，不自动签发/选择已有证书；需 CLI 手动指定 | P1 | I07/C13/T01；与 Bash 安装向导差距 |
| 破坏性确认 | 本轮修复裸 `--` 后 flag 不再被解析（`logs clean -- --yes` rc=2 仍要求 `--yes`）；但 `backup restore` 无 `--yes` 确认，且菜单/CLI 确认风格不一致 | P1/P2 | `evidence/scenario.json` review-issues O-08/M17；误恢复风险 |
| 子命令帮助 | `xray generate`/`backup`/`xray user`/`xray install` 的 `--help` 只输出 725B 顶层总览，无参数/默认值/安全条件表；`xray cert`/`rill`/`stats`/`update` 仅简短用法 | P1/P2 | C01/R11；`evidence/help-probe.txt` |
| 旧 Bash 参数 | `-1/-2/-3/-uu/--backup/--restore` 全部 rc=2 通用帮助，无迁移映射提示 | P1/P2 | C02–C05/C23；`evidence/legacy-flags.txt` |
| 菜单 40 列换行 | 本轮已修 warning/muted 溢出 | 已修复 | 216 例全 0 溢出 |
| 中转角色菜单 | 无 Bash 独立精简中转菜单，操作需在多级菜单查找 | P2 | M02 |

## 4. 可访问性/国际化结论

- 通过项：6 语言渲染完整、无截断/溢出/ANSI 残留/替换符；CJK/西里尔/韩文宽度处理正确；RTL 文本内容完整；no_color/ascii fallback 可用；翻译目录 100% 无缺失、无占位符错误；技术术语保留。
- 未完全通过项：交互菜单可达性/安装向导能力（P1，阻断）、破坏性确认一致性（P1/P2）、帮助自说明（P1/P2）、旧参数迁移提示（P1/P2）；视觉像素级检查与 bidi 重排未验证（环境无桌面/截图对比，见 13）。
- 本轮 UX 改进：40 列菜单溢出修复（en/fr/ru 节点屏），已用 216 例矩阵回归验证。

## 8. 本轮 P1 修复后复测更新（提交 `41db2b30b`，二进制 `/tmp/idleleo-p1`）

- PTY UX 矩阵用 `41db2b30b` 二进制重跑：**216 例，0 溢出 / 0 替换符 / 0 格式残留；特殊终端 0 溢出**（`evidence/ux-full.json` 已更新；脚本为 6 语言×6 尺寸×6 屏 PTY 检查，宽度计算忽略 Unicode Mn/Me/Cf）。
- i18n catalog 从 1582 条增长到 **1639 条 × 6 语言 = 9834 单元**：新增 stats/Rill/RillML/更新/安装向导/UUIDv5/错误提示等 key，全部 6 语言补齐；审计结果 **0 缺失 / 0 空值 / 0 格式错误 / 0 sourceHash 错误 / 0 未解析 key**（`evidence/i18n-audit.json`、`evidence/i18n-gates.txt`）。
- 仓库自带的 i18n 门禁全部通过：`python3 i18n/tools/translate_go.py --check`（1639 messages validated）、`python3 i18n/tools/check_go_user_messages.py`（157 product Go sources passed）、`LC_ALL=C python3 -m unittest discover -s i18n/tests -q`（56 tests OK）。
- 说明：`07` 前 7 节为上一轮（1582 条 / `17453135c`）历史记录；本轮数字以本节与 `evidence/i18n-audit.json`、`evidence/ux-full.json` 为准。


## P2 轮补充（`6b40e41d`）

- 216 例 PTY 矩阵复测 0 溢出/0 替换符/0 格式残留；新增中转精简菜单 8 项、状态块 Rill/RillML/本地连通性行、全部子命令 `--help` 参数表与 XTLS 专属错误说明均通过 6 语言检查。
- i18n catalog 1655 条×6=9930 单元：missing/empty/formatErrors/sourceHashErrors/unresolvedSourceKeys 全 0；`translate_go.py --check`、`check_go_user_messages.py`（158 sources）、`i18n/tests` 56 项通过。证据 `evidence/i18n-audit.json`、`evidence/i18n-gates.txt`、`evidence/ux-full.json`。
