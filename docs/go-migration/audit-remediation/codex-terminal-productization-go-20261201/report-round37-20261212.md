# Round37 中文验收记录：日志任务结构化与取消/脱敏加固

日期：2026-12-12。分支：`work/go-hardening-parity-20261119`。

**总体判定：GOAL_NO_GO / OPEN。** 本轮只关闭日志快照与 follow 交互的一组局部差距，不代表 18 屏、六语产品、完整业务拓扑或最终视觉验收完成。

## 1. 实际交付

产品提交：`8dcd71e8fb6fe015b4a002fea5c008a9698a91e3`。

测试分类修复提交：`de27cfc836c4221a721006093080e04ab5fde705`（只修改 ANSI 安全扫描分类及自测，不改变产品二进制）。

精确候选：从 `8dcd71e8f` 的干净 Git 归档构建，`golang:1.27.4-bookworm`，Linux/amd64，`CGO_ENABLED=0`，`-buildvcs=false -trimpath`。

SHA-256：`b77acba2ead4475b25e071249e5e5f7427a326878d94aee5dadbeadf33aee9af`。

- `5 → L → 2` 进入日志快照，先选择访问/错误日志，不再直接倾倒原始输出。
- 快照复用 `deploy.ShowLog` 读取受管文件，最多加载最新 200 条；菜单不复制文件读取、路径校验或日志清理逻辑。
- 提供记录范围、加载状态、`N/P` 显示分页、`R` 重新读取、`0` 返回、`?` 帮助和 `L` 语言切换。
- 文件不存在、空文件、读取失败分别显示；读取失败保留经脱敏的首要原因。
- `5 → L → 3` 进入 follow，启动前说明停止方式；输入 `0`、EOF、上下文取消或 5 分钟上限可结束，结束后显示停止/失败状态并等待明确返回。
- 菜单显示层过滤 ANSI/OSC/C1 控制序列、双向控制字符，并扩展 Authorization、Cookie、API key、UUID、分享参数等脱敏；CLI 原始输出契约不变。
- 新增 14 个六语词条，catalog 从 1059 增至 **1073**。

## 2. 真实 PTY 截图（不是设计样例）

运行环境：`.223` 上一次性 `idleleo-r34-visual` Docker/systemd 容器，Xray active，真实 `/var/log/xray/access.log` 与 `error.log`。原始 transcript 先做**等长**敏感值掩码，再由 pyte/VT100 和 CJK 可用字体重建；等长掩码保持原终端换行几何。

### 访问日志 · 中文 · 80×24

![访问日志快照](evidence/round37-20261212/screenshots/logs-access-zh-80x24.png)

可见：日志类型与 200 条上限、当前记录范围、真实日志行、下一页/重读、完整返回/帮助/语言栏和提示符。email、客户端与内部端点已用等长 `X` 掩码。

### 错误日志 · English · 40×24

![错误日志窄屏](evidence/round37-20261212/screenshots/logs-error-en-40x24.png)

可见：窄屏摘要折行、记录范围、真实错误行、翻页/重读、返回与语言操作。

### follow 已停止 · English · 80×24

![停止跟随](evidence/round37-20261212/screenshots/logs-follow-stopped-en-80x24.png)

可见：明确“已停止，未执行服务操作或日志清理”，并等待返回。实时输出帧另存 `logs-follow-live-en-80x24.png`。

原始/还原文本：[pty](evidence/round37-20261212/pty/)、[rendered](evidence/round37-20261212/rendered/)、[PNG](evidence/round37-20261212/screenshots/)。

## 3. 改造前后对照与设计差距

| 项 | Round36 及以前 | Round37 | 仍未达到 |
|---|---|---|---|
| 入口 | 选日志类型后直接输出文件原文 | 独立任务页，说明对象、范围与操作 | 类型选择页仍较朴素，缺少返回位置的更强上下文 |
| 长日志 | 全部原始输出后任意键暂停 | 最新 200 条、按显示高度分页、N/P/R | 记录按宽度硬切，尚无单词边界与续行标记；不支持搜索/过滤 |
| 异常 | 原始英文错误或 rc | 缺失/空/失败三种状态与本地化下一步 | 真实权限故障、超大记录故障未在容器注入 |
| follow | 原始无限跟随，停止语义不清 | 明确提示、0/EOF/超时停止、停止结果 | 实时阶段仍是原始流，不是带固定状态栏的查看器；未做轮转/高吞吐 soak |
| 安全 | 外部值统一控制字符过滤 | 增加终端序列与凭据脱敏，核心读取支持取消 | 不能声称覆盖所有可能的秘密格式；只对菜单展示层生效 |
| 六语 | 日志提示有翻译，结果原文混杂 | 14 个新词条六语，页面测试覆盖六语 | 未拍全部六语×宽高；在线 Actions 翻译未运行 |

因此，本轮不能声称“18 屏设计符合性通过”或“owner 视觉验收通过”。日志页的信息层级和结果反馈有实质改善，但续行可读性与最终密度仍需下一轮视觉收敛。

## 4. 代码、测试与独立复核

产品文件：

- `internal/cli/menu_logs.go`：日志选择、快照、分页、follow 状态机。
- `internal/cli/menu_logs_test.go`：成功/缺失/空/失败、六语、主菜单路由、长行/UTF-8、分页完整性、follow 停止/失败、输出边界。
- `internal/deploy/logs.go`：保留唯一读取核心，增加取消检查和 1 MiB 单行上限。
- `internal/host/exec.go`：扩展诊断脱敏。
- `internal/i18n/catalog.json`、`i18n/go/catalog_keys.json`：1073 条 catalog。
- `.github/test/test_color_output.py`：仅将 `menuLogTerminalSequence` 一行归类为 `input-sanitizer`，并保留普通 Go ANSI 输出的失败反例。

实际执行：

- `go test -count=1 ./...`：**PASS rc=0**，见 `gates/go-test-all.log`。
- `go test -race -count=1 ./internal/cli ./internal/host`：**PASS**；`deploy` 在前一轮完整 race 运行中亦通过。
- `go vet ./internal/host ./internal/deploy ./internal/cli`：**PASS**。
- `translate_go.py --check`：**1073 messages PASS**。
- `check_go_user_messages.py`：**129 product Go sources PASS**。
- `test_color_output.py`：本地 **99 passed, 0 failed**。
- 精确候选真实 PTY：6 个 transcript 全部采集成功。

独立 worker：

1. `f3e935aa…` 只读调查 stats/ops，确认二者已有可复用 JSON/typed report；其结论较概括，主 Agent 另行读取源码核实。
2. `7bd25eec…` 首轮发现大文件扫描取消 P1、pending 无限增长 P2、超时竞态和认证脱敏不足。
3. `e581c4fc…` 复审确认取消、pending、输出锁和超时问题关闭，但发现 Basic/JSON/Cookie 脱敏绕过及空白长行；随后修复并补测试。
4. 主 Agent 修复一次 follow 输出自锁和一次真实输出竞争，最终 race 通过；没有允许 worker 自行批准差异或宣称整体完成。

## 5. CI 与失败保留

`8dcd71e8f`：可见 6 个主 workflow 中 5 个 success；`Test Install` 的 `security-regression` 为 **96 passed, 1 failed**，原因是 ANSI 扫描把用于剥离控制序列的 `menuLogTerminalSequence` 正则误判为生产输出风险；`release-gate` 随之失败。原始失败摘要保留在 `ci-runs-8dcd71e8f.json`、`test-install-failure.log`。

`de27cfc83`：分类器修复后重新触发 CI；最终状态以 `ci-runs.json` 与 GitHub 为准，不把旧 SHA 的成功或失败倒填。

## 6. 未关闭事项

- `stats`、`ops`、`rill` 等仍是原始输出/暂停流程。
- 18 屏最终逐屏独立审查、before/after 全量对照和负责人视觉接受未完成。
- 剩余动态错误/报告六语、真实在线 Actions 翻译、Windows/ConPTY、RTL  shaping、移动 SSH 未完成。
- Nginx/TLS、relay、DNS/域名、端口、更新、备份恢复、迁移、完整用户流程的最终候选全拓扑复验未完成。
- D2-07、D2-13、正式 OPS 34 类对账和发布授权仍保持原状态。
- 未合并 main、未打 tag、未发布、未操作生产 VPS；只推送授权开发分支。
