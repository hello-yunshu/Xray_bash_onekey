# 终端首页与取消反馈收尾（2026-12-06）

## 结论

本轮针对审计与独立视觉复核中确认的首页信息密度、健康状态着色和输入取消上下文缺陷完成定向修复。固定 Go 1.27.4 构建、全量 Go 检查、真实 Docker/Xray PTY 与配置零写入核验均通过。独立只读 QA 通过本轮英文 80×24 首页和添加用户取消页。

这只是可复核的定向收尾，**不代表整个产品化 Goal 已获得最终签收**。双服务/中转/故障拓扑的本轮实拍、视觉负责人签收、既有快捷键契约争议及外部环境项仍按当前台账保持开放。

## 修改范围

- 首页健康节点只突出绿色健康符号，协议、端口、用户数、证书摘要保留中性正文；已安装状态不再重复占用首页；不适用服务不显示为故障或额外行。
- Xray 与 Nginx 均健康时可在适合的宽度并列显示；存在异常时保留逐服务行，警告与对应服务关联。40 列窄屏沿用自动换行。
- 输入阶段 EOF/`0` 取消现在保留输入页标题与面包屑，只给出一条“未作更改”的结果提示。配置编辑取消增加返回停留，使操作者能读完反馈。
- 一般取消结果移除重复的“未作更改”段落；新增测试覆盖上下文与单条结果提示。

变更仅涉及 `internal/cli/menu.go`、`menu_terminal.go`、`menu_flow.go`、`menu_config_edit.go` 和对应 CLI 测试。没有增加业务管理逻辑、没有修改事务实现或验收门槛。

## 真实验证

Ubuntu `192.168.3.223` 上以固定镜像 `golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5` 构建候选，SHA-256 为 `1819ef654c5f50c4cf3b49f3ab27c70db661e859518c0563d22c329f4f7ca2ed`。证据和日志在 [证据目录](evidence/business/terminal-home-refinement-20261206/)；Go 检查日志：

- `gofmt -d` 无差异；`go vet -mod=vendor ./...` 通过；`go test -mod=vendor ./...` 全包通过。
- `go test -mod=vendor -race ./internal/cli ./internal/deploy` 通过。
- `CGO_ENABLED=0 go build -mod=vendor -trimpath -buildvcs=false` 成功；六语用户文案源码扫描通过。
- 实际运行一次性 Docker 容器，`systemctl is-active xray` 为 `active`。从真实菜单进入用户管理及添加用户输入页，再用 `0` 取消；同一容器内 `/etc/idleleo/conf/xray/config.json` 前后 SHA-256 均为 `ea7d30314db57a74a8dc227b8ff91cf9b18f79de5d9e2184a4b74daaaa1ddfae`。容器随后销毁。

完整 Go 日志、候选摘要、真实 PTY 字节流、脱敏转录和配置前后摘要均已收录。证据索引覆盖所有文件；脱敏复扫为 0 命中；`SHA256SUMS` 用于逐项校验。PTY 用户标识在证据中已替换。

## 截图与设计符合性

以下截图由本轮真实 PTY 字节流通过 VT 屏幕重建生成，不是设计参考图。ANSI 渲染保留了 256 色面板和健康标记颜色。独立只读 QA 对 r8 原始最终 PTY 帧进行复核；QA 的通过范围和缺口见 [qa-review.md](evidence/business/terminal-home-refinement-20261206/qa-review.md)。

| 页面 | 真实运行画面 | 审查结果 |
| --- | --- | --- |
| 英文首页 80×24 | [home-en-80x24-r8.png](evidence/business/terminal-home-refinement-20261206/screens/home-en-80x24-r8.png) | 三行状态卡、分隔线、七项导航、快捷栏和输入提示均可见；Xray 健康绿只用于标记，状态正文为中性；不适用 Nginx 不占行。 |
| 添加用户取消 80×24 | [add-user-cancel-en-80x24-r8.png](evidence/business/terminal-home-refinement-20261206/screens/add-user-cancel-en-80x24-r8.png) | 显示 `Users / Add a user…` 上下文、一条取消结果和单一返回提示；没有确认动作残留。 |
| 用户对象列表 80×24 | [users-objects-en-80x24-r8.png](evidence/business/terminal-home-refinement-20261206/screens/users-objects-en-80x24-r8.png) | 状态说明、实际对象、分隔线及操作区分层；账户标识已脱敏。 |

对照 `SCREEN_SPEC.md` 与 18 屏矩阵：本轮改善了首页摘要优先级、服务适用性、状态与正文的颜色关系，以及输入取消结果页的任务上下文。本轮候选还录制了 40 列中文首页 PTY 帧；短终端将协议摘要换行属于合理适配。QA 记录的剩余差异包括：本轮未实拍中文窄屏图、双服务健康/异常、中转首页；底部输入栏比状态卡短；宽屏用户与证书合并摘要时文字可能保留而告警色降为中性。这些未覆盖项没有被本轮证据冒充通过。

## 影响分析与保留项

修复触及首页展示和输入取消渲染/停留，不触及 Xray 配置生成、证书生命周期、端口事务、Nginx 反代、更新器或客户端连接数据路径。因此复用了 [Round 4 实际运行验收](acceptance-ledger-round4-20261205.md) 中不受影响的 Docker/Xray/Nginx/客户端及六语证据，没有机械重跑真实 ACME 或端口重启矩阵。

仍未关闭：负责人最终视觉签收；双服务/中转/故障页面新实拍；结果页 `?` / `L` 快捷键行为与通用导航契约的裁定；在线 Actions 翻译所需外部凭据；Windows/手机终端；无 bidi 的波斯语终端限制。它们继续遵循既有台账状态，本报告不自行批准差异。

## CI 与失败记录

代码/证据提交 `9babc10b94fcb90947920b29fa3e6fc360c66914` 的第一次 GitHub Actions 中，Privacy Guard（push `47656153560`、PR `47656170930`）与 Go parity stage gate（`47656170936`）因 `source-files.sha256` 暴露了 Ubuntu 构建主机路径而失败；production parity 和 Test Install 因新提交到达而取消。没有删减或绕过门禁。路径已替换为匿名占位符，原失败日志保留在 GitHub 运行记录中。

修正提交 `aff24da3ba3f71aeeff47ca5eed1ecf6423f5b37` 的 8 条 Actions 全部成功：Privacy Guard push `47656325355`、Privacy Guard PR `47656340941`、Go CLI catalog `47656340841`、Go preview qualification `47656340878`、Go parity stage gate `47656340883`、Go real-root change acceptance `47656340965`、Go production parity release qualification `47656340862`、Test Install `47656340976`。本报告记录的是这次通过结果；任何后续文档提交触发的新运行仍需另行核验。

最终交付 HEAD `46dd4a34511a805a3207d509657a80ac23e1cd1f` 上也完成了 8/8。push Privacy Guard `47656850343`、PR Privacy Guard `47656865350`、Go CLI catalog `47656865366`、preview qualification `47656865487`、parity stage gate `47656865380`、real-root `47656865449`、production parity `47656865433` 均首次成功。Test Install `47656865403` 首次运行因 runner 系统树新增 `/var/lib/xfsprogs/xfs_scrub_all_media.stamp` 失败；仅重跑失败的 `security-regression` job 后第 2 次通过（其余安装矩阵首跑成功）。第一次失败保留；未更改或跳过检测。该路径是系统工具 stamp 文件，变化发生在 CI runner 的根文件系统而非仓库。

后续最新文档提交 `8d6268634b6427c438219c81449b22f81ea9b63b` 又遇到相同快照问题，但这次 runner 后台新增的是 `/var/lib/logrotate/status`。这说明全局根目录快照会把 runner 守护进程的文件创建误归因到被测 Bash 入口。为保留完整差分且不扩大忽略名单，`.github/workflows/test-install.yml` 已改为在一次性 `ubuntu:24.04`、`--network none` Docker 根文件系统内运行原封不动的 S1 测试；它仍跟踪容器里的完整 `/etc`、`/var`、`/tmp`、`/usr/local`，仍保留网络/包/服务命令拦截和返回点检查。相同测试先在 `.223` 隔离容器实跑通过，随后在 `b3e0e94e6a0ebfc696e6e3ec4315576e19c2231a` 的 Test Install `47658416039` 中通过。该提交的 8 条 workflow 全部成功：Privacy Guard push `47658401803` / PR `47658416041`、Go CLI catalog `47658416001`、preview qualification `47658416033`、parity stage gate `47658416040`、real-root change acceptance `47658415873`、production parity release qualification `47658416032`、Test Install `47658416039`。简短隔离复跑记录见 `public-evidence/s1-isolated-container-repro.log`；之前的失败运行仍保留在 GitHub。

## 复核入口

```bash
cd docs/go-migration/audit-remediation/codex-terminal-productization-go-20261201/evidence/business/terminal-home-refinement-20261206
sha256sum -c SHA256SUMS
```

候选 SHA-256 与详细文件索引见目录内 `public-evidence/candidate.sha256`、`evidence-index.json` 和 `SHA256SUMS`。
