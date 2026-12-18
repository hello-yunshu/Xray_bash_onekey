# 18 屏语义核对（第二轮冻结候选）

- 候选：`idleleo` = `3c6e02260510264d06cc3de69bd0e869114c337adbaf73d33d192753b001a8f7`
- 源码：`3e45358f4530143769224897a56184275bdef7e4`（交付 HEAD `673546ca9c9222d9f854bc2f9e18b01f533a6688`）
- 采集：`phase_h_inside.sh` → `pty_capture.py`（PTY）→ `pty_render.py`（pyte + per-cell 字形拼贴）→ `png_cell_check.py`（逐格背景色像素校验）
- 证据根：`…/terminal-round2-20261203/phase-h/pty/`，每个屏四个文件：`<name>.pty.log`（原始字节流）、`.screen.log`（同流带时间戳副本）、`.render.txt`（pyte 还原文本）、`.png`（渲染图）
- 像素校验：`phase-h/png-backgrounds.json` → `captures=37, failures=0`

## 0. 先纠正三处名不副实

评审最容易被文件名骗，所以先把三处错位写清楚（本轮已同步修正 `menu-coverage-round2-20261203.json`）：

| 文件 | 名字暗示 | 实际内容 | 判定 |
| --- | --- | --- | --- |
| `add-user-80x24` | 输入页 | **确认页**：`Add a user… / Target: visual-user / Inbound: VLESS-Reality-in · 443 / Confirm action ›` | 名字错位，内容正确 |
| `add-user-confirm-80x24` | 确认页 | **结果页**：`Change committed / Transaction state: COMMITTED / ✓ Configuration committed. / ! Client connection was not verified. / Next: return and verify…` | 名字错位，内容正确 |
| `result-ok-80x24` | 客户端已验证 | 页面明确写 `Configuration committed; client connection not verified.` | 页面诚实；"已复验"只存在于验收日志 |

即：**输入页（键 `2`→`2`→ 输入 `visual-user`）没有被单独截屏**，PTY 在同一次运行里走完了输入步骤但收帧停在确认页。这是证据缺口，不是产品缺口——已在 `menu-coverage` 的 `gaps` 字段标注。

## 1. 18 屏逐屏表

终端参数除注明外均为 `--lang en --cols 80 --rows 24 --root / --settle N`；按键串为喂给 PTY 的字节（`\n` 即回车）。

| # | ID | 触发（按键） | settle | 还原文本关键行 | 判定 | 已知缺口 |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | home-healthy | `0` | 3 | `● Xray: active │ Reality + raw · Public entry port: 8443` / `Users: 2` | PASS | 无 |
| 2 | home-fault | 真实 `systemctl stop xray` 后 `0` | 4 | `Xray: inactive` + `Suggestion: check why Xray failed to start` + `D Run diagnostics` | PASS | 状态点 `●` 在故障态消失（健康态有），仅靠文字与颜色区分 |
| 3 | home-legacy | 写入 Bash 版 `/usr/bin/idleleo` + `install_config.json` 后 `0` | 6 | 识别旧版安装，给出接管入口 | PASS | 无 |
| 4 | home-new | 真实 `xray uninstall` 后 `0` | 4 | 未安装首页 | PASS | 无 |
| 5 | users | `2`→`1` | 6 | `Users: 1` / `1  <email> · Primary` / `A S U R` 快捷键行 | PASS | 列表按契约隐藏凭据与链接（正确） |
| 6 | users-selected | `2`→`1`→`1` | 6 | 同上 + `Selected: <email>` + `▸` 选中标记 | PASS | 无 |
| 7 | add-user | `2`→`2`→`visual-user` | 8 | 确认页：目标/入站/影响/默认取消 | PASS | 见 §0，非输入页 |
| 8 | add-user-confirm | `2`→`2`→`visual-user`→`1` | 12 | `COMMITTED` + `✓` 配置已提交 + `!` 客户端未验证 + 下一步 | PASS | 与端口结果页措辞不同源（见缺陷 P3） |
| 9 | remove-preview | `2`→`1`→`1`→`r` | 8 | 目标、入站、`Other users and shared short IDs stay unchanged`、默认取消 | PASS | 无 |
| 10 | port-preview | `1`→`4`→`8443` | 10 | `Direct topology: the Xray listener moves from 443 to 8443 (raw)` + 默认取消 | **GAP** | 无旧/新连接 URI；直连拓扑把旧/新端口降级为散文（缺陷 P1/P2） |
| 11 | result-ok | `1`→`4`→`8443`→`1` | 40 | `Public port: 443 → 8443` / `Configuration committed; client connection not verified.` / `✓ Xray service is running` / `Update the client connection information.` | PASS（语义） | 页面本身不验证客户端（缺陷 P4 措辞） |
| 12 | result-error | `1`→`4`→`7000`→`1`（7000 被占用） | 30 | `Change did not complete: … xray exited after the edit (state failed); previous configuration restored` / `Nothing was committed; the previous port remains in effect.` | PASS | 无 |
| 13 | result-error-reserved | `1`→`4`→`9443` | 15 | `port 9443 is reserved for Reality internals (9403, 9404, 9443, 9444)` | PASS | 同页族，确认前即拒绝 |
| 14 | result-cancel | `6`→`5`→`0` | 8 | `Cancelled; no changes were made.` / `No changes were written.` | PASS（语义） | 无标题、页脚与其余结果页不一致（缺陷 P3） |
| 15 | maintenance | `6` | 4 | `Menu › Maintenance and updates` + 5 个分组 | PASS | 无 |
| 16 | language | `7`→`1` | 4 | 六语列表 + `English ✓ Current` | PASS | 无 |
| 17 | cert-status | `4`→`1` | 6 | `Certificate: missing; private key present: no` / `Automatic renewal: scheduler no; …` | PASS（语义） | 状态文本无页面框架、页脚重复（缺陷 P2） |
| 18 | cert-renew-confirm | `4`→`6` | 6 | `Certificate renewal` + `No managed certificate was found; renewal has nothing to replace.` + 确认 | PASS | 确认选项标签过长换行，`0 Cancel` 缩进随之错位（缺陷 P5） |

## 2. 逐条回答评审的五个追问

**(1) add-user 是否是输入页？** 不是。`add-user-80x24` 是确认页。输入页存在于同一次运行的 `2`→`2`→`visual-user` 序列中，但收帧点在确认提示符，所以没有输入页截图。要补这一帧，把 `--settle` 降不下来——`pty_capture.py` 在 `--inputs` 耗尽后按 `--settle` 秒收帧；输入 `visual-user` 后不加回车即可停在输入行。

**(2) result-ok 是否展示实际验证到的客户端结果？** 不展示，而且它说的是相反的话：`Configuration committed; client connection not verified.` 这与契约 GOAL.md 的要求一致（"不要只因 COMMITTED 或 rc0 声称客户端可用"）。真正的客户端复验在验收侧：同一次运行里 `client_for` 用分享链接起 SOCKS 客户端，`probe` 打新端口 10809 → `http=301 bytes=167`，日志行 `PASS the client carries traffic on the new port (result-ok client-verified)`。所以结论是：**页面诚实、验收独立、两者不可互相替代**。

**(3) result-error 是否真的验证了回滚？** 是。`phase-h-run.log` 里三行连续证据：`PASS the refused change kept the previous port`（配置端口仍 443）、`probe: port=10808 http=301 bytes=167`、`PASS the refused change kept the node serving`。页面文案 `previous configuration restored` 与 `Nothing was committed` 均有上述实测支撑，不是仅凭 exit code。

**(4) result-partial 是否清楚说明客户端未验证 + 下一步？** **没有独立的 result-partial 页**。产品里不存在第五种结果状态：`menuShowPublicPortResult` 只区分 committed / rolled back / failed / unverified / no-change。"部分成功"的语义落在加用户结果页上——即 `✓ Configuration committed.` 与 `! Client connection was not verified.` 同时出现，并给出 `Next: return and verify the change from the target task.`。这一屏满足"说清未验证 + 下一步"；但端口结果页给了另一句 `Update the client connection information.`，两者应统一（缺陷 P4）。

**(5) home-ascii 是否 40×24？** 是。`home-ascii-40x24.png` = 384×504 px（40×24 格，`--font-size 16`，cell 9×21），还原文本最大显示宽 28 列，未溢出 40 列。形态：边框 `-`、状态 `[OK]`、分隔 `·`→`-`、提示符 `›`→`>`，状态卡在 40 列下折叠为单列堆叠。这是真实 ASCII 降级，不是把彩色图去色。

## 3. 120 列的结论（评审追问的"是否有两栏"）

- 语言 en；尺寸 `120×24`（`home-responsive-120x24`）与 `120×40`（`home-responsive-120x40`）；场景健康首页；候选 `3c6e0226…`。
- 实测：分隔线 65 列（上一轮同场景 64 列），正文最大显示宽 67 列，菜单为**单列**；`120×40` 与 `80×40` 的内容逐行一致，只是左右留白不同。
- **存在两栏的唯一位置是状态卡**：`● Xray: active  │ Reality + raw · Public entry port: 8443` / `Nginx: Not applicable │ Users: 2 · Certificate: not applicable`。
- 上一轮"并排分组"的证据（`terminal-final-20261203/screens-text/home-healthy-120x40.render.txt`）与本轮结构完全相同，并排的同样是这张状态卡，菜单也是单列。因此：**两轮都没有正文两栏**，此前把状态卡当"并排布局"是读图口径问题；本轮列 OPEN 的判断成立。
- 契约侧：`SCREEN_SPEC.md` 对 120 列只要求"适度限宽"，没有两栏要求。以 67/120 列的占用看，限宽已实现。
