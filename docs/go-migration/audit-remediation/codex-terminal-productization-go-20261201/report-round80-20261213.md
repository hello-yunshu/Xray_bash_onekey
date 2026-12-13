# Round80：安装结果、窄屏分页与真实客户端复核

日期：2026-12-13。

产品提交：`ca0051ed5`（结果结构、取消、面包屑、六语警告与分页）、`073ae16d9`（结果页脚只显示实际支持的键）、`02d038d47`（40 列短页码）、`7fe4bcf34`（去除共享分页的重复滚动提示）、`0458f447f`（去除端口结果分页的重复滚动提示）。主候选 `idleleo-r80f` SHA-256：`ec927d47bb50f05c9f46728a63677ea2f72c7b208ca8640f2f23055e9ddfabf7`；端口最终候选 `idleleo-r80h` SHA-256：`18fc31d7101c52202be6b7d977b2162f42640acbe06ac9d05fb61dfc7d03d8da`。catalog **1,148** 条。

**结论：本轮安装结果页与窄屏交互有实质改善，真实单 primary Reality 客户端 HTTP 探测通过；但它们只关闭本报告列出的具体缺口，不关闭 18 屏最终设计签收、secondary 安全加入、全拓扑、原生终端和 OPS 验收。整体 Goal 仍 NO_GO / OPEN。**

## 1. 本轮产品变化

- 安装结果统一为“任务 / 安装结果 → 结论 → 退出码 → 模式/服务/配置 → Nginx 与警告 → 下一步 → 显式返回”。
- 失败页显示真实退出码、原因和下一步；只有核心明确报告回滚失败或需要恢复时，才显示“仍需恢复”，不再笼统声称不会留下半成品。
- 确认取消后保留任务标题、主备向导上下文、取消结论和返回键，直到用户显式返回，不再一闪而过。
- Reality balance 的 SNI 与初始 secondary 输入页使用“Reality 负载均衡主节点”面包屑，不再误标为普通 Reality。
- Nginx 语法验证、旧配置 adopt 两条稳定警告接入六语；未知诊断仍原样保留。服务 active/enabled 状态使用已有六语状态词。
- 安装、用户变更、网络任务和端口结果接入按实际页面高度计算的 `N/P` 分页。长标题、固定后续动作、页脚和 prompt 都参与高度测量；不截断配置哈希或诊断行。
- 网络结果页脚只显示该循环实际处理的 `0/N/P`；用户结果页继续支持 `?/L`，并在语言切换后重建页面。
- 40 列页码使用短标签，六语均通过显示宽度断言。

没有修改 CLI/JSON 契约、安装参数、Xray/Nginx 配置生成、事务、回滚、安全路由或客户端探测规则。Go 仍是唯一业务核心。

## 2. 真实验证

### 构建、测试与 CI

在 `.223` 的 Go 1.27.4 容器实际执行：

- `gofmt -l cmd internal` 无输出；
- `go test ./... -count=1` 通过；
- `go vet ./...` 通过；
- `CGO_ENABLED=1 go test -race ./internal/cli -count=1` 通过；
- `translate_go.py --check`：1,148 messages；
- 干净 detached worktree 的 `check_go_user_messages.py`：131 个产品 Go 源文件通过；
- `ca0051ed5`、`073ae16d9`、`02d038d47` 各核对到 8/8 可见 CI 成功，详见 `ci-runs.json`。

一次全仓测试曾因宿主可用空间 888 MiB 触发既有 `TestRunHealthySandbox` 的 1 GiB 阈值而失败。清理本轮可重建镜像/二进制并恢复至约 2.8 GiB 后，同一测试和全仓门禁通过；没有修改阈值或删除测试。

### 真实 PTY 与安装

- `ca0051ed5`：六种语言各执行一次全新 reality-balance primary 菜单安装，覆盖 zh/en/ru 80×24、fr/fa/ko 40×24；六次退出码 0，结果无未解析 catalog key，无 `adopted unchanged`。
- `073ae16d9`：中文 80 列取消/成功、法语 40 列两页、波斯语 40 列真实安装。
- `02d038d47`：法语 40 列重新真实安装并验证 `N/P`；VT100 最终视口中页码为 `1/2`、`2/2`，没有词语被窄屏硬拆。
- 每次重装之间通过正式 `xray uninstall` 并删除一次性测试配置，防止把旧配置 adopt 误算成全新 primary 生成。

最终 `status --json`：`installed=true`、`tls=Reality`、`transport=raw`、Xray/Nginx `active`、metadata `matchesMetadata=true`、`drift=[]`。配置 SHA-256：`3bc1e8ca6c43e848b013c35ceaa2fd403cbefd1db55ffa2120bc34619c8e32e6`。保留 `custom-dns-present`、`custom-routing-present` 两条警告，没有隐藏。

### 真实客户端数据面

在最终容器执行，未修改 `finalrule`：

```text
doctor --client-probe --probe-url http://example.com/ \
  --probe-expect "Example Domain" --json
```

结果：`client-probe=ok`、`evidence=REAL_CLIENT_PASS`，真实客户端经受管 Reality 监听地址到达 HTTP origin，`HTTP/1.1 200 OK, 589 body bytes`。

此前 HTTPS `https://example.com/` 被探测器在启动前拒绝，因为当前实现只接受 HTTP probe origin；该次为 `NOT_STARTED`，没有计为数据面失败或通过。Round79 的回环 origin 超时仍保留为历史失败证据，不改写。

**数据面范围：单个一次性容器、无额外 secondary 的 Reality balance primary、受控网络中的公共 HTTP origin。不是公网 DNS/CA、双机 secondary、所有传输或全部拓扑的验收。**

## 3. 补充实证：初始 backend 与其他结果分页

在 `7fe4bcf34` / 候选 `idleleo-r80g`（SHA-256 `5a4f66b1d1344e7d3e4f6c71ac37c03ca33fb5bb34f19938933f497331506879`）上追加：

- **带初始 secondary 地址的真实菜单安装**：输入 `192.0.2.10:19443`（文档保留地址，不是可用节点），安装退出码 0，Xray/Nginx active、metadata 匹配、drift 为空。upstream 从本地 1 项变为 2 项，新增地址端口 19443、weight 50；`probed=false`。这证明参数传递、安装事务和 fragment 写入，不证明 secondary 身份兼容、活性或数据面。
- **网络结果真实分页**：40×12 短终端，保留端口导致的真实失败结果分为 3 页，结论/退出码、原因、下一步分别可达，`N/P` 往返通过。
- **用户结果真实分页**：40×12 下添加临时用户 `r80pager`，结果分为 3 页，COMMITTED、目标、配置已提交、客户端未验证和下一步完整可达。随后通过受管 `xray user remove --managed-systemd` 成功删除，邮箱列表恢复为仅原主用户；删除事务 COMMITTED。
- **端口结果真实分页**：40×12 下输入 Reality 内部保留端口 9443，真实失败结果分为 5 页，固定“重新选择/诊断/返回”始终可见，原因、当前入口、未提交和重试指引完整。`idleleo-r80h`（SHA-256 `18fc31d7101c52202be6b7d977b2162f42640acbe06ac9d05fb61dfc7d03d8da`）去除该页重复滚动提示后复测通过。

这些是 **40×12 短终端**证据，不是 40×24 主设计矩阵，也不证明所有维护/日志页面均已分页。

## 4. 仍未关闭

1. 带初始 backend 地址的安装和 upstream 写入已验证，但使用的是不可达文档地址；真实兼容 secondary 安装、身份同步/安全加入与数据面仍 OPEN，不能要求用户复制私钥。
2. 18 屏最终统一 SHA 的独立视觉终审和 owner 接受未完成；本轮新增安装结果/分页证据不等于 18/18 签收。
3. 原生 RTL 终端、Windows 原生 amd64、真实手机 SSH 未实测。波斯语 PNG 由 VT/字体回退渲染，不证明原生 bidi 阅读顺序。
4. 其他维护/日志/高级报告仍有原始输出或未分页页面；不能宣称所有菜单结果均已产品化。
5. 旧会话强断时序、全拓扑、DNS/域名、公共 CA、证书轮换、迁移/更新/多拓扑恢复、D2-07/D2-13 和正式 OPS 重签继续 OPEN。

未合并 main、未打 tag、未发布、未操作生产 VPS。
