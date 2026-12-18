# Round83：节点查看从原始配置行改为对象概览

日期：2026-12-13。

最终产品提交：`de8ba550bf61632b197767841cb242e811a6f44f`（初版 `6d32caf42`，独立审查修复见 `de8ba550b`）。最终候选 `idleleo-r83e` SHA-256：`d9792fcf3dfdabb1653ebc850038bd20e3a342b93ab475a6f6435437a9e573ed`。catalog **1,170** 条。

**结论：`1 → 1` 已从直接输出 `authority`、`inbound[...]` 原始行，改为结构化节点概览；`1 → 3` 与概览 `2` 进入监听对象和配置保留详情。真实 Reality 与 TLS+WS+Nginx 容器 PTY、40×24 布局、六语单元测试和全仓 Go 门禁通过。该关闭只限节点查看/配置检查，不代表所有报告页、18 屏 owner 签收或整体 Goal 完成。整体仍为 NO_GO / OPEN。**

## 1. 对照样例解决的问题

SCREEN_SPEC 要求“页面不是命令原始输出的容器”，并要求状态、连接事实、对象列表和下一步形成层级。本轮针对同一入口做了真实前后对照：

- 改造前：`1 → 1` 输出 `authority: ...` 与 `inbound[0]: protocol=... port=...`，随后只有通用返回暂停；没有节点级摘要、配置一致性、用户/对外端口或保留段信息。
- 改造后：首屏依次呈现节点形态与服务、配置一致性、对外入口端口、真实用户数、入站对象数，以及唯一的详情动作和返回键。
- 详情页：逐个显示入站协议、端口、传输、安全层、监听地址和标签，再显示 DNS、路由、outbounds 与顶层配置段。
- 内部监听端口与对外入口端口分开标注，避免把 Nginx 拓扑的 `127.0.0.1:10000` 误读为客户端连接端口。
- Nginx 状态遵循 ownership metadata：Reality 节点未受管 Nginx 显示“不适用”；受管 Nginx 若停止仍显示真实停止状态。合并服务行不再因 Xray 正常而整行染绿。
- 路径、SHA-256、配置字节数、UUID、私钥、shortId 和分享 URI 不进入普通页面。顶层段只显示名称，不显示自定义段的值。

新旧截图均来自真实 PTY 字节的 VT 重建，不是设计样例或 HTML 模拟。旧版对照使用 Round82 二进制 `idleleo-r82a`，其产品提交为 `2b3c791eb`。

## 2. 实现与安全边界

- 新增展示适配器 `internal/cli/menu_node.go`，复用既有 `status --json`、`config inspect --json` 和 `readMenuDailyData` 的端口/用户/Nginx 归属快照。
- 未新增 Xray 配置解析器、用户管理器、服务管理器或第二套业务状态逻辑；未修改任何安装、用户、端口、证书、备份、事务或回滚代码。
- CLI 的 `show`、`config inspect`、JSON schema、退出码及脚本输出保持不变。
- 已安装非中转节点在 metadata drift 时仍可只读查看，并明确提示修改与分享继续受阻；`xray share` 和其他写操作的既有禁用/校验没有放宽。
- 无效 JSON、schema 不匹配、未安装报告或配置路径无法安全还原时，显示明确错误状态，不展开含宿主绝对路径的底层 stderr；`R` 重新读取，`D` 进入既有 doctor。EOF、`0` 和详情返回均回到正确层级。
- `config inspect` 复用 `status.Config.Path`，将其还原为当前 root 内的相对路径，确保非默认 `runtimeConfigPath` 检查同一文件；无法安全相对化时 fail-closed，不读取任意宿主路径。
- 新增 12 个 `menu.node.*` 六语词条，继续使用现有内嵌 catalog、source hash、格式检查和 Actions 翻译体系。

## 3. 实际验证

在受控构建机的 Go 1.27.4 容器中，对包含独立审查修复的最终源码执行并通过：

- `gofmt -l cmd internal` 无输出；
- `go test ./... -count=1`；
- `go vet ./...`；
- `CGO_ENABLED=1 go test -race ./internal/cli -count=1`；
- `translate_go.py --check`：**1,170 messages**；
- 干净 detached worktree 的用户消息扫描：**133 product Go sources** 通过。
- 最终 SHA `de8ba550b`：CLI catalog、Privacy Guard、preview、real-root、Test Install、production parity qualification、parity stage **7/7 PR 检查 success**；同 SHA 的 push Privacy Guard 也成功。详见 `evidence/round83-20261213/ci-head-snapshot.json`。CI 成功不替代视觉、六语真实终端或整体 Goal 验收。

真实二进制 `idleleo-r83e` 复制进两个容器并核对 SHA 后，通过 `docker exec` PTY 操作：

1. `idleleo-r34-visual`，Reality，中文 80×24：概览、详情、`0` 返回概览、再返回分组；
2. `idleleo-r55-nginx`，TLS+WS+Nginx，中文 40×24：同样流程，长译文合理折行，prompt 与动作可见；
3. `idleleo-r34-visual`，Reality，英文 80×24：同样流程；
4. 同一 Reality 容器英文 80×24：直接 `1 → 3` 进入配置详情并返回。

采集器对当前清屏帧断言标题、配置一致、监听端口和详情标题，并禁止原始 JSON、`inbound[`、配置路径与 `sha256:`。最终 VT 文本复核未发现滚动溢出、截断、重复 prompt 或未替换的 `menu.*` 键。两节点 Xray/Nginx 未重启，配置未修改。

单元测试另外覆盖六语格式化、敏感字段排除、混合服务色调、Nginx 归属、drift 只读边界、无效报告重试，以及 8 个入站对象在波斯语 40 列下的分页和逐页高度。多入站分页是夹具测试，不冒充真实多入站容器证据。

## 4. 证据索引

- 最终真实 PTY：`evidence/round83-20261213/pty/`；
- 脱敏 PTY：`evidence/round83-20261213/sanitized/`；
- 真实终端重建 PNG 与文本：`evidence/round83-20261213/rendered/`；
- 改造前真实输出及对照图：`evidence/round83-20261213/before-rendered/`；
- 全量门禁与采集日志：`evidence/round83-20261213/gates/`；
- 菜单逐项覆盖与未证明范围：`menu-coverage-round83.json`。

## 5. 子 Agent 工作记录

- 只读缺口审计：检查通用 dispatch 与 SCREEN_SPEC，确认 `show`/`config inspect` 共用 `local-xray-config` 模式，必须按精确命令区分。其“所有只读命令统一结构化”的建议未被扩大执行，本轮只关闭明确的节点查看缺口。
- 独立代码审查：发现两项需修复问题——非默认 `runtimeConfigPath` 未传给 inspect，以及错误卡可能展示含绝对路径的底层 stderr。主 Agent 已分别补上“status 路径安全相对化后复用”和“菜单不展示原始 stderr、提供 R/D 下一步”，并新增非默认路径真实 CLI 与敏感诊断不显示回归。审查还确认 `0/R/2/EOF`、drift 下分享/修改门禁和写路由未见阻断。该审查是静态只读检查，未运行测试或替主 Agent 签收。
- 主 Agent 负责共享路由、数据结构、词条、集成、构建、真实 PTY、证据与最终验收。

## 6. 仍未关闭

- 只有 zh/en 三组真实节点 PTY 与英文直接详情；fr/fa/ru/ko 尚无本轮真实终端画面，不能把六语单元测试写成六语 PTY 签收。
- `rill status` 以及部分网络、证书、更新、备份、维护报告仍可能直接输出或缺少统一分页。
- 18 屏最终独立视觉/owner 签收、secondary 安全加入、全拓扑、真实公共域名与证书轮换、旧会话断开时序、原生 RTL、Windows 原生、真实手机 SSH 继续 OPEN。
- D2-07、D2-13、正式 OPS 重签和整体 Goal 验收仍未完成。

未合并 main、未打 tag、未发布、未操作生产 VPS；只推送授权开发分支。
