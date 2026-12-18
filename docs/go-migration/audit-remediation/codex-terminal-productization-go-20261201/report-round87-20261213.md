# Round87：TCP 状态改为运行值、托管归属与恢复状态摘要

日期：2026-12-13。

最终产品提交 `d7d1b729dcf6037f463a6776f07b0d1feb2117fd`，候选 `idleleo-r87a` SHA-256 `4f773439f569b053a557bc79023fc41124443fed4a763e62db2da7d4b1c97c7d`。catalog **1,234** 条，干净 detached worktree 中 **136** 个产品 Go 源消息扫描通过。

**结论：`3 → T → 1` 已从原始 `supported/goos/kernel`、托管路径/SHA、sysctl 和 state 文本，改为结构化状态页。复用 `tcpcfg.Manager.Status`，明确运行值、文件不存在/已托管/非 Idleleo 所有、无事务/待恢复/历史记录及冲突警告计数。全仓 Go 门禁和三组真实 PTY 通过；未执行 BBR/TCP 应用或回滚，整体 Goal 仍 NO_GO / OPEN。**

## 页面与安全边界

- 仅显示两个已知键：`tcp_congestion_control` 与 `default_qdisc`；值经字符和长度边界检查，异常显示未知。
- 非 Linux 明确不支持，不伪造成可管理或健康。
- 托管文件区分不存在、Idleleo 所有、存在但非 Idleleo 所有；不显示路径、UID/GID、SHA 或文件内容。
- `State.Pending=true` 显示待恢复并提示先检查回滚；非 pending 仅称“历史事务记录”，明确不是新的健康验证。
- 冲突和状态警告只显示数量；详情提供有界可用算法与事务 profile，不展开来源文件、内核错误或原始诊断。
- `2` 详情、`R` 重查、`D` 诊断、`0` 返回；读取失败显示安全不可用页。
- `tcp plan/apply/rollback` 及确认、sandbox、事务与回滚机制未改。状态页本身没有 sysctl 或服务写入。

## 真实证据

`r87a` 通过 gofmt、全量 `go test ./... -count=1`、`go vet ./...`、`CGO_ENABLED=1 go test -race ./internal/cli -count=1` 和 `translate_go.py --check`。

真实 PTY 覆盖 Reality 中文 80×24、TLS+WS+Nginx 中文 40×24、Reality 英文 80×24；均完成摘要、详情、返回、`r` 重查和逐级退出，`rc=0`。

两个节点实际均为 congestion `cubic`、qdisc `Unknown`、无 Idleleo 托管文件和事务记录、0 conflicts / 2 warnings。页面如实显示未知 qdisc 与警告，没有因 BBR 功能存在而宣称 BBR 已启用，也没有把 0 conflicts 等同于完全健康。

六语格式化、pending/历史、非托管文件、不支持平台、恶意 sysctl/profile、算法边界、导航与读取失败由单元测试覆盖。fr/fa/ru/ko 真实 PTY、非 Linux 实机和完整警告分类未验证。

## 独立审查与 CI

独立 general-purpose 只读审查报告 **NONE**：未见可证实 BLOCKER/MAJOR，确认只读、值过滤、路径/SHA/原始诊断不展示、历史记录语义和六语占位符无明显问题。审查未运行测试，也未实测真实内核。

`d7d1b729d` 的 CI 以 `ci-product-head.json` 最终快照为准。前一 Round86 证据 SHA `d2e9c7703` 已取得 7/7 PR + push Privacy Guard 成功；`b4a8b6377` 的 production qualification 与 Test Install 被后续推送取消，保留取消历史，不冒充成功。

本轮未关闭 TCP 应用/回滚、BBR 真实数据面、Rill 及其他原始报告、完整六语矩阵、18 屏 owner、secondary、全拓扑、旧会话、原生 RTL/Windows/手机、在线翻译、D2-07/D2-13 与 OPS。未合并 main、未 tag、未发布、未操作生产 VPS。
