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

## 当前 SHA 语言偏好真实进程矩阵（新增）

- 源码：`0fa413d5dfba50c0a2d29d6a60c4af55ce67fecc`；`3834a40bd..0fa413d5d` 的 `cmd/`、`internal/`、`go.mod`、`go.sum` 无 diff。
- 新构建候选：`/tmp/idleleo-r149-lang`，SHA-256 `1265007a3bfc423d825ceb253d51167f07e74f5d40011d1edd07ccdcfc7f7ce9`，Go 1.27.4 linux/amd64；Go build metadata 的 module version 为 `v0.0.0-20261217101050-0fa413d5dfba`。
- 环境：80×24、`TERM=xterm-256color`、无 `NO_COLOR`，每例新建带 sandbox marker 的合成 root；不启动 Xray/Nginx/systemd，不执行业务事务或客户端数据面。

`language_preference_matrix.py` 通过真实 CLI 进程和真实 PTY 执行 **14 个用例 / 17 个 PTY 会话，14/14 PASS**：

| 范围 | 实测结果 |
| --- | --- |
| 会话内切换 + 重开持久化 | 中文首页 `L→2` 后显示英文 saved/Back/首页；新进程仍为英文；`language.conf` 精确为 `en_US.UTF-8` 两行、mode 0644 |
| `--lang` 临时覆盖 | 已存英文，`--lang fr` 进入法文，再选韩文；当次会话变韩文并显示 temporary；配置文件哈希不变，重开仍英文 |
| 历史 `language.conf` 读取 | en/fr/fa/ru/ko 五种合法文件均由新进程读取并显示对应首页；无文件时默认中文；文件均无变化 |
| 异常偏好 | LANG/LC_MESSAGES 不匹配、不支持 locale、未知键、重复键、带 shell 数据共 5 例均回退中文；原文件不变，未创建 `should-not-run` |
| 恢复默认中文 | 英文配置下交互选择中文后 `language.conf` 删除；当次及重开均中文 |

每个会话记录 argv、rc、输入/可见 marker、完整 root 文件 SHA/mode/uid/gid 前后快照及原始 PTY 日志 SHA。除明确的 `etc/idleleo/language.conf` 新增/修改/删除外，所有用例其他文件变化为 0。证据：`language-preference/language-preference-matrix.json`、`language-preference/pty/*.log`、运行日志 `../gates/p1c-language-preference.log`。这些是**语言偏好与 UI 行为证据**，不是实机业务事务证据。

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
- 语言切换会话生效、重开持久化、`--lang` 不持久化、历史 `language.conf` 读取、异常偏好：已由上述当前 SHA 合成沙箱真实进程矩阵覆盖；未把这组结果显示为真实节点业务事务证据。
- 原生波斯语 shaping/bidi、Windows Terminal/手机 SSH：**NOT_TESTED**。
