# P1-C：六语动态消息与在线 Actions 离线验证（Round149 云端）

- 日期：2026-12-17
- 产品源码：`3834a40bd`（HEAD `7eff6b32` 仅文档）
- 整体状态：**NO_GO / OPEN；RELEASE_AUTHORIZED=NO；在线 Actions 未执行**

## 已执行（离线，真实命令与 rc）

在 Go 1.27.4 与 CI 等价的 `LC_ALL=C LANG=C` 环境下：

| 命令 | 结果 | rc | 日志 |
|---|---|---|---|
| `python3 -m unittest discover -s i18n/tests -p 'test_*.py'` | `Ran 56 tests` → `OK` | 0 | `gates/i18n-python.log` |
| `python3 i18n/tools/check_go_user_messages.py` | `Go user-message source scan passed (151 product Go sources)` | 0 | `gates/i18n-python.log` |
| `python3 i18n/tools/translate_go.py --check` | `Go catalog validated: 1564 messages` | 0 | `gates/i18n-python.log` |

这证明：既有 catalog 六语完整、消息接入静态检查通过、格式合同校验通过；**不等于**所有动态人类消息都已逐条人工复核，也不等于在线增量翻译已运行。

## 环境差异记录（未改测试）

默认中文 locale 下同一套测试出现 1 个失败：
`test_non_git_tree_fails_closed_instead_of_using_legacy_sources` 依赖 git 英文 stderr（`fatal: not a git repository`）匹配正则 `git worktree|git repository`；中文 git 输出使该断言不匹配。
- 默认 locale 证据：`gates/i18n-unittest-default-locale-verbose.log`（56 tests，1 failure）。
- CI 使用英文 locale，3834a40bd 的 **Go CLI catalog** workflow 实际为 `Ran 56 tests` → `OK`（证据：`ci/head-3834a40bd-go-cli-catalog.sanitized.log`）。
- 本轮没有修改测试或放宽断言；`LC_ALL=C` 复跑全部通过。
- 另有一次尝试因 `go` 未在 PATH 前置 Go 1.27.4、工具链下载锁阻塞而停在 `test_cli_incremental…`；该失败属于环境配置，已保留为 `gates/i18n-unittest-C-verbose-blocked-no-go-path.log`，不计入产品结论。

## 在线 Actions：BLOCKED_NO_CREDENTIALS

当前环境未提供 `AI_API_KEY`、`LIBRETRANSLATE_URL`、`LIBRETRANSLATE_API_KEY` 或 `TRANSLATION_PROVIDER_CHAIN`。因此以下项目 **NOT_RUN**：

1. 真实新增/修改两类增量生成；
2. 缓存复用与人工 override 优先；
3. 失败不覆盖、第二次运行无变化；
4. 翻译 PR 不自动合并、受保护 ref 限制。

`go-i18n.yml` 的 `generate-review-artifact` 只在 `workflow_dispatch` 且 `github.ref_protected == true` 时执行，云端无权用 fake provider 冒充真实 Actions 结果。

## 未覆盖边界

- 全部 doctor/service/update/stats/logs/backup/restore 动态人类输出的逐条六语语义复核：**NOT_RUN**（需要可运行的一次性节点捕获真实状态文本）。
- 语言切换会话生效、重开持久化、`--lang` 不持久化、历史 `language.conf` 迁移：已有历史证据，但未在当前 SHA 重跑；**OPEN**。
- 原生波斯语 shaping/bidi、Windows Terminal/手机 SSH：**NOT_TESTED**。
