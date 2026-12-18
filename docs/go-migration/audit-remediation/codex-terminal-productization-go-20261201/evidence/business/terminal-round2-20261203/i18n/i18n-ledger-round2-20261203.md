# i18n 对账（411 条 GAP 的逐行口径）

对象：`check-user-messages.log`（411 行，`internal/i18n` 检查器原始输出）、`internal/i18n/catalog.json`（549 条消息、六语）、候选 `3c6e0226…`。

## 1. 411 是什么

```
411 = 408 有行号的规则投诉（GAP: file:line: …）
    +   3 无行号的动态键投诉（GAP: internal/cli/menu.go: i18n.T uses unknown inventory/catalog key 'menu.category.' 等）
```

408 条规则行全部落桶，四类相加等于 408：

| 桶 | 条数 | 含义 |
| --- | --- | --- |
| `machine-key-value` | 263 | `key=value` 机器输出（脚本/日志消费），契约要求 CLI 机器面保持不变 |
| `real-gap` | 83 | 真正面向人的英文句子，没有 catalog 键 |
| `format-only-template` | 33 | 纯格式模板（`"%s: %v\n"`），可见文本来自 `i18n.T` |
| `usage-error` | 29 | 参数/用法错误文本 |

旧汇总里"四类相加 404"的差额来自旧分类器的漏计，本轮不再引用旧汇总：**411 行每一行都在 `i18n/i18n-gap-ledger.csv` 里带 `idx/file/line/bucket/sink/rule/literal`，可直接逐行核对**。

## 2. 菜单显示 vs stderr 回显（本次新增的区分）

光有"桶"不够——同样一句英文，经 `opts.Out` 打出来就是菜单正文，经 `fail()` 打到 `opts.Err` 就只是终端里的错误回声。所以逐行回连 Go 源码判定写入端（`sink`）：

| sink | 条数 | 判定依据 |
| --- | --- | --- |
| `stdout` | 320 | 字面量所在语句写 `opts.Out` / `fmt.Fprintf(out, …)`（`io.Writer` 形参由调用方传 `opts.Out`） |
| `error-value` | 56 | 字面量是 `UsageError{Msg:…}` / `store.Error{Msg:…}` / `fmt.Errorf(…)`，经 `fail()`（`internal/cli/cli.go:420`）打到 `opts.Err` |
| `stderr` | 35 | 字面量所在语句直接写 `opts.Err` / `os.Stderr` |

按桶 × 端交叉：

| 桶 \ sink | stdout | stderr | error-value | 合计 |
| --- | --- | --- | --- | --- |
| machine-key-value | 258 | 5 | 0 | 263 |
| real-gap | 27 | 24 | 32 | 83 |
| format-only-template | 31 | 2 | 0 | 33 |
| usage-error | 1 | 4 | 24 | 29 |
| dynamic-key-false-positive | 3 | 0 | 0 | 3 |
| **合计** | **320** | **35** | **56** | **411** |

结论：**83 条真实缺口里，27 条会由产品自己打到 stdout、24 条打到 stderr、32 条是错误值文本**。菜单页本身（`internal/cli/menu.go` 的 `menuPage` 渲染路径）没有任何一条 real-gap——83 条全部落在 CLI 子命令文件（`xray.go 17`、`stats.go 12`、`fail2ban.go 9`、`xrayblock.go 9`、`cert.go 8`…），这些正是契约允许保持英文的高级 CLI 面。

## 3. 549 条 × 六语全非空，不等于运行时全覆盖

必须把两件事分开：

- **能证明的**：549 条消息在 en/zh/fr/fa/ru/ko 六语都非空（`catalogIncomplete: 0`），并且 18 个运行时拼接键（`menu.category.{1..7}`、4 个 `menu.group.*`、4 个 `menu.upstream.*`、3 个 `menu.policy.*`）逐条存在于六语（`dynamicKeysMissing: 0`）。这说明"已经进 catalog 的文案是完整的"。
- **不能证明的**：549 条非空**不等于**所有人类可见英文都走了 `i18n.T`。反证就是那 83 条 real-gap——它们不在 catalog 里，却也出现在终端上。正确说法是：**catalog 完整 + 411 行账分离出未进 catalog 的部分 + 屏幕层抽查无英文残留** 三者合起来才算运行时覆盖结论。

屏幕层抽查（本轮实拍）：`home-{zh,fr,fa,ru,ko}-80x24` 与 `result-cancel-{zh,fr,fa,ru,ko}-80x24` 用英文关键词表（`Users:` `Certificate:` `Settings` `Choose an action` `Exit` `Help` …）扫描，除 `home-fr` 命中 `Maintenance et mises à jour`（法语本就写作 Maintenance，非残留）外**零命中**。命中的全部是 `--lang en` 的对照屏（`home-healthy` / `home-ascii-*` / `home-responsive-*` / `home-legacy` / `home-new`），属预期。

## 4. 翻译 Actions 的真实阻断

- 本分支的 `go-i18n.yml` 5 次运行（47149191934 / 47149700466 / 47151809341 / 47152895208 / 47155069679）**全部只执行 `python i18n/tools/translate_go.py --check`**，没有一次真实生成。
- 真实生成路径需要 `LIBRETRANSLATE_URL`、`LIBRETRANSLATE_API_KEY`（`go-i18n.yml:102-104`，`translate_readme.yml:97-99`）。`gh secret list` 现有：`AI_API_KEY`、`IDLELEO_RELEASE_ED25519_KEY`、`IDLELEO_VERSIONS_ED25519_KEY`、`RELEASE_AUTOMATION_TOKEN`——**没有这两个 libretranslate 凭据**。
- 因此：离线校验绿、真实增量翻译未发生。此处只记录缺哪两个凭据名，不涉及任何密钥值。

## 5. 产物

| 文件 | 内容 |
| --- | --- |
| `i18n/i18n-gap-ledger.csv` | 411 行 × 9 列（`idx,file,line,bucket,sink,sinkDetail,rule,literal,reason`） |
| `i18n/i18n-gap-ledger-summary.json` | 桶/端交叉表、`menuFacingRealGaps=27`、`stderrRealGaps=24`、`realGapByFile` |
| `i18n/gap-classification.json` | catalog 完整性、18 个动态键、检查器 3 条前缀投诉 |
| `gap_ledger.py` / `gap_classify.py` | 可重跑的分类器（`--log/--repo/--out`） |
