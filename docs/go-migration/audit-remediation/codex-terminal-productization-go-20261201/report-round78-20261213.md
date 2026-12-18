# Round78：reality-balance primary 安装向导第一步

日期：2026-12-13。产品提交 `01d57b26f`。最终预览二进制 `/tmp/idleleo-r78b` SHA-256 `a521df672de4f549b399a25093db48c335caf9d1ba4b803850c7b032b62b3330`。

**结论：首次安装菜单已增加 Reality 负载均衡 primary 类型。普通用户只需端口、伪装 SNI 和可选初始 secondary `host:port`，不再需要填写 UUID、Reality 私钥或 shortId；这些身份由现有 core 自动生成。参数/取消测试、全仓 Go 门禁和真实 PTY 预览取消通过。实际全新 primary 安装成功及 secondary 自动加入仍未关闭，整体 Goal 仍 NO_GO / OPEN。**

## 已实现

入口：未安装首页 `I → 3`。

流程复用既有 `menuInstallProxy`、环境检查、可信 runtime 解析、默认取消确认、`xray install` dispatch 和结果页，没有新写安装器：

1. 对外端口，默认 443，保留本地校验；
2. Reality 伪装 SNI，默认 `www.microsoft.com`；
3. 可选初始 secondary Reality 后端 `host:port`，允许留空稍后添加；
4. 预览目标、端口、SNI、后端和自动身份说明；
5. 显式 `1` 确认后才调用：

```text
xray install --mode reality-balance --transport raw --port ... --domain ... --role primary [--backend ...] --binary ... --container
```

没有添加 `--uuid`、`--private-key`、`--short-id` 等用户输入。CLI/JSON、core 事务、锁、服务检查与回滚契约未改。

向导明确说明：secondary 仍需要兼容的连接身份，本流程不会自动让它加入。因此它关闭的是“primary 首次部署需要理解底层身份参数”的一部分，不是完整双节点安全加入协议。

## 验证边界

- 完整 `menuInstallProxy` 测试截获 dispatch，核对 mode/role/port/SNI/backend，且断言不含 UUID/私钥/shortId 参数；取消于后端输入时 artifact 解析和 dispatch 均为 0。
- 另加未解析 `menu.install.*` key 断言。真实 PTY 初次发现后端页面包屑直接显示 catalog key，已在 r78b 修复并复测。
- `gofmt`、`go test ./... -count=1`、`go vet ./...`、`go test -race ./internal/cli`、`translate_go.py --check` 通过；catalog **1,137**。
- 干净 worktree 中 `check_go_user_messages.py` 对 131 个产品 Go 源通过。
- 真实 r78b 在一次性容器、空临时 root 完成 `I → 3 → 8443 → SNI → 10.0.0.12:10444 → 预览 → 0 取消`。未确认安装，因此没有执行真实事务。
- 该容器缺少完整 Nginx 可执行文件/全新站点布局；没有从现有 r55 复制旧证书和站点来冒充“全新安装”。**本轮没有完成真实 primary 安装成功或数据面验证**。Round72 的正式 CLI 双节点安装和数据面证据仍保留，但不能扩大为本菜单向导已端到端验收。
- 全量测试首次遇到 `.223` 可用空间低于 doctor 1 GiB 健康沙箱阈值，`TestRunHealthySandbox` 失败；未修改阈值。释放少量可重建镜像后定向及全量复测通过，失败日志和最终日志应分别保留。

## 后续必须完成

1. 在含完整受管 Nginx 的一次性全新环境实际走完 primary 菜单安装，核对生成的身份、服务、配置、metadata 和回滚边界。
2. secondary 的兼容身份生成/传递/加入仍需独立安全设计；不能要求用户手工复制私钥，也不能在证据中泄露密钥。
3. 六语安装流程 PTY、40 列和失败/取消矩阵。
4. 其余 18 屏视觉终审、其他动态消息、在线翻译、全拓扑、Windows/原生 RTL/手机、旧会话、D2-07/D2-13 和 OPS 继续 OPEN。

未合并 main、未打 tag、未发布、未操作生产 VPS。
