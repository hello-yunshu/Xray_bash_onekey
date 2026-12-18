# Round90：Fail2ban 状态独立成页，阻止部分 Jail 计数冒充完整结果

日期：2026-12-13。

最终产品提交 `b6312dd97f7cb8b2ddfe5e92af6fde00ad49c12d`（功能提交 `f7c034157`），候选 `idleleo-r90d` SHA-256 `e2287b6c5cbebec53e0888c1a2f0401fbbffcbbbd511d152c535335b17f85da7`。catalog **1,267** 条，干净 detached worktree 中 **137** 个产品 Go 源消息扫描通过；该最终产品 SHA 的 **7/7 PR 检查及 push Privacy Guard 全部 success**。

**结论：`3 → F → 4` 的 Fail2ban 状态不再套用“操作成功”的变更结果页。页面区分未安装、可用计数和不可用报告，显示 jail 数、当前/累计封禁总数及逐 jail 详情，不展示 banned IP、raw 文本或宿主路径。全仓 Go 门禁、六语七组真实 PTY 和独立审查复核通过。未执行安装、卸载、封禁或解封，未验证有活跃 jail/真实封禁的主机，整体 Goal 仍 NO_GO / OPEN。**

## 本轮实际修复

- 为菜单注册补齐 `mode=fail2ban-status`。初次真实 PTY 发现仅实现任务函数而未注册模式时仍走通用 `installed=true` 输出；随后把重查测试改为从真实 `menuActionByCmd` 注册项进入 `runMenuNetworkTask`，防止同类漏接线。
- 成功页不再声称“操作成功”，而是明确“查询成功不代表安装或 jail 变更成功”。`2` 查看逐 jail 计数，`R` 只读重查，`D` 进入既有诊断，`0` 返回。
- 严格校验 JSON：`installed`、`jails` 数组、每个对象的合法名称、两个非负整数计数及求和溢出。缺字段、错类型、负数、小数、非法名称均显示“状态不可用”，不再静默变成 0。
- 核心 `Fail2banBanned` 不再 `continue` 跳过单个 jail 查询失败。缺少 Jail list、重复 jail、任一运行时查询失败、计数缺失/负数/非数字/尾随文本均返回错误，避免部分列表被当成完整总数。
- 状态命令非零退出使用专用失败页：只显示本地化失败结论、不可用说明、退出码、下一步及 R/D，不展开原始 stderr、JSON `raw`、IP 或路径。高级 CLI/JSON 的既有错误契约不变。
- 新增 8 条 `menu.network.fail2ban.status.*` 六语词条；`i18n/go/user_messages.json` 只对新增 `fmt.Errorf` 因果错误作 internal-error 分类，不把它们标记为已本地化的直接终端输出。

## 验证证据

`r90d` 通过 gofmt、全量 `go test ./... -count=1`、`go vet ./...`、`CGO_ENABLED=1 go test -race ./internal/cli -count=1` 和 `translate_go.py --check`（1,267）。新增测试覆盖六语计数、详情、敏感字段不泄漏、未安装、11 类异常报告、失败页原始诊断隐藏与 R 重查；deploy 测试覆盖部分 jail 失败、缺失/重复列表、缺失/负数/非数字/后缀/额外文本计数。

真实 PTY 使用最新二进制，经 `docker exec -it`、24 行终端、输入同步和退出码检查：

| 节点 | 语言/尺寸 | 摘要/详情/返回/R | 结果 |
|---|---|---|---|
| Reality `idleleo-r34-visual` | zh 80×24 | 全部执行，rc=0 | PASS |
| TLS+WS+Nginx `idleleo-r55-nginx` | zh 40×24 | 全部执行，rc=0 | PASS |
| Reality `idleleo-r34-visual` | en/fr/fa/ru/ko 80×24 | 每语言全部执行，rc=0 | PASS |

两个真实节点均有 `fail2ban-client`，顶层状态为 0 个 jail、空 Jail list，因此本轮验证的是“已安装、0 jail”的真实只读状态，不是有封禁对象的详情。每语言保留 summary/details/recheck 原始脱敏 transcript；summary/details 共 **14 张实际 ANSI 终端渲染 PNG** 及对应文本。波斯语经 renderer 显示阿拉伯字形；这不是原生终端 bidi/shaping 或 RTL 验收。

独立 general-purpose 只读审查最初给出 CHANGES_REQUESTED：异常 jails 未 fail-closed、部分 jail 失败被省略、失败页可能展开原始诊断。修复并补测后，第 1、3 项及路由注册复核 CLOSED；第 2 项主体关闭，残留 `fmt.Sscanf` 接受数字后缀的 MINOR。改为完整字段 `strconv.Atoi` 并补 `2junk`、`2 extra` 用例后，终审该 MINOR **CLOSED**。审查员未运行测试、未执行真实 PTY，也未批准整体 Goal。

## 失败与精确 supersession

- `r90a` 全量门禁通过，但首次真实 PTY 暴露菜单漏注册 mode；该候选不作为产品验收。
- `r90b` 修复注册后三组 zh/en PTY 通过；独立审查随后发现计数完整性与失败页问题，故继续由 `r90c`、`r90d` 取代。
- `r90c` 通过全量门禁及三组 zh/en PTY；严格解析终审发现数字后缀 MINOR，最终由 `r90d` 取代。
- 扩展六语采集时，远端脚本仍固定 `r90a`，一度再次出现通用输出。核对容器内 `r90c/r90d` 哈希及脚本后确认是采集器候选路径未更新；修正为 `r90d` 后七组全部通过。未把该次 harness 失败记为产品回归，也未沿用旧帧。
- 首个干净 worktree 消息扫描把 `errors.New` 文案加入 allowlist，产生 stale entry；删除该多余条目后，`b6312dd97` 的 137 源扫描通过。`f7c034157` 的 catalog CI 失败由后续提交精确 supersede，不篡改历史。

## 未关闭边界

未执行真实 Fail2ban 安装/卸载、jail 写入、封禁/解封或数据面验证；有活跃 jail、封禁 IP、单 jail 运行时故障和缺失计数的展示目前由 fixture/单元测试覆盖。fr/fa/ru/ko 仅本状态页有真实 PTY，不代表全菜单六语矩阵完成。40 列仅有中文代表帧，120 列、40 行、NO_COLOR、ASCII、原生 RTL 和真实手机/Windows Terminal 未在本轮重测。

Guard 状态、证书/日志/service/stats/ops/speedtest 等其他报告，安装/卸载结果页，真实 iptables/TCP 写入、Rill active/stale、block configured/applied/drift，18 屏 owner 签收、secondary、全拓扑、旧会话、在线翻译、D2-07/D2-13 与 OPS 继续 OPEN。整体 **NO_GO / OPEN**。
