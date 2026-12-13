# Round82：运行状态从原始命令输出改为结构化页面

日期：2026-12-13。

产品提交：`2b3c791eb24a4f7e6d74314bfecf0dbbd435568f`。候选 `idleleo-r82a` SHA-256：`b997a8cec308246fa2ac4facdd7d903614fc6872e4e3a58d00f81c9303320426`。catalog **1,158** 条。证据脱敏提交：`2aa7c5964`。

**结论：`5 → D → 1` 的“查看运行状态”已不再把 `status` 原始输出直接塞进终端，而是复用现有 `status --json` 和 `app.Status`，显示角色、服务、配置一致性、drift、警告与计划任务告警，并支持重新检查、详情和诊断入口。三组真实 PTY 通过。该关闭仅限这一常用路由，不代表运行诊断/维护全部分区、六语真实 PTY 或整体 Goal 已验收。整体仍 NO_GO / OPEN。**

## 1. 实际变化

- 新增轻量展示适配器 `internal/cli/menu_status.go`；业务状态仍由现有 `app.Status` 和 CLI `status` 产生，没有另写一套探测或配置解析逻辑。
- 首页 `5` 进入“运行与诊断”，再进入 `D 诊断与测速`，`1` 为“查看运行状态”。
- 摘要显示：引擎/角色/TLS/传输、Xray/Nginx/开机启用、配置是否匹配受管 metadata、drift/警告/计划任务告警数量。
- `2` 打开完整 drift、未知警告、计划任务告警和读取错误详情；长内容使用现有分页结果组件。
- `R` 重新获取只读状态，`D` 进入既有 doctor，`0` 返回。
- `custom-dns-present`、`custom-routing-present`、`metadata-has-no-runtime-sha` 和 `runtime-config-sha-mismatch` 接入六语稳定文案；未知诊断仍保留并脱敏。
- 有效 JSON 即使伴随告警读取错误或非零退出码也尽量展示；无法解析或 schema 不符时明确报告无效数据，不伪装成健康状态。
- 没有修改 `status` CLI、JSON schema、退出码、配置、服务、事务或安全规则。

## 2. 验证

在 `.223` 的 Go 1.27.4 容器执行并通过：

- `gofmt -l cmd internal` 无输出；
- `go test ./... -count=1`；
- `go vet ./...`；
- `CGO_ENABLED=1 go test -race ./internal/cli -count=1`；
- `translate_go.py --check`：1,158 messages；
- `2b3c791eb` 干净 detached worktree 的用户消息扫描：**132 product Go sources** 通过。

真实 PTY：

1. `idleleo-r34-visual` Reality，中文 80×24：摘要、详情、R 重新检查；
2. `idleleo-r55-nginx` TLS+WS+Nginx，中文 40×24：摘要和详情，长文案合理折行，操作与 prompt 可见；
3. `idleleo-r34-visual` Reality，英文 80×24：摘要和详情。

VT 重建未出现原始 JSON、配置哈希或重复 prompt。两节点配置和服务未被修改。证据位于 `evidence/round82-20261213/`。

## 3. CI 与证据卫生

`2b3c791eb` 的 CLI catalog、Test Install、real-root、preview、production qualification 成功；parity 与 Privacy Guard 因 Round81 已提交 JSON 中的 `/home/ubuntu` 采集路径失败。该问题不是状态页代码缺陷。

已将 4 个 Round81 元数据文件中的宿主路径替换为 `<sanitized-host-path>`，重算 SHA256SUMS，并在 `2aa7c5964` 推送。`git ls-files` 全量扫描当时为 0 个 `/home/ubuntu` 或 `/Users/yunshu` 命中；新 HEAD 的 CI 以最终读取为准。没有修改 hygiene 规则或添加豁免。

## 4. 未关闭

- 状态页只有六语单元测试和 zh/en 三组真实 PTY；fr/fa/ru/ko 真实终端、更多高度和告警注入仍需补证据。
- `rill status`、部分网络/证书/更新/备份/维护报告仍可能直接输出或缺少统一分页，不能宣称所有常用任务已结构化。
- 18 屏 owner 视觉接受、secondary 安全加入、全拓扑、旧会话、原生 RTL/Windows/手机、在线翻译、D2-07/D2-13 和 OPS 继续 OPEN。

未合并 main、未打 tag、未发布、未操作生产 VPS。
