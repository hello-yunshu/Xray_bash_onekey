# Round74：六语编辑取消矩阵、SNI 无变更与 balance 字段适用性

日期：2026-12-12。产品提交 `7f7d39eef317de58be27de1f6a8bb47c01eb15c5`；运行候选 r74 SHA-256 `00e59fb51aa29352a3121500077a626f38469a138d361aab9eba957cd38e0251`（真实 secondary 菜单验证）。

**结论：12 个六语×宽度编辑流程与零写入检查通过；真实 secondary 的不支持传输字段已隐藏；全仓 Go/i18n 门禁通过。整体 Goal 仍 NO_GO / OPEN。**

## 一、六语真实 PTY

在 `idleleo-r34-visual` 的真实 Reality/raw、Xray active 环境，对 zh/en/fr/fa/ru/ko 分别采集 80×24 和 40×24：

1. `1 → 5` 打开“编辑传输与域名”；
2. 选择传输，输入 `r74-invalid-transport`；
3. 菜单就地显示对应语言的允许值提示并重试；
4. 输入 `0` 取消，显示“已取消；未执行更改”。

每个会话前后均记录 config、metadata 的 SHA-256 与 Xray active；12/12 状态摘要不变。机器复核覆盖本地化字段、传输提示、非法值反馈、取消文案和状态不变。pyte 最终网格检查 12/12，进一步按 CJK 显示列宽核算均未超过 40 或 80 列。

边界：这不是六语所有页面×尺寸/高度矩阵，也不证明原生波斯语 bidi；PTY 字节和 VT 网格不能替代真实终端视觉验收。

## 二、SNI 当前值 dry-run

在 `idleleo-r49-error-matrix` 输入现有 `www.microsoft.com`，真实 dry-run 返回“无变更：请求的值已生效”。前后配置 SHA-256 均为 `49cb9b46…6d64d`，Xray active、metadata 匹配、drift=[]。没有把该 no-change 测试冒充 SNI 实际轮换或客户端数据面验证。

## 三、balance 编辑适用性修复

代码核查发现 `menuConfigEditFields` 不区分普通节点与 reality-balance，导致 primary/secondary 也显示传输编辑；但核心只允许 raw，用户填 ws/grpc/xhttp 后只能在 dry-run 阶段被拒绝。

本轮在只读 `menuDailyData` 中传递已验证 metadata 的 `BalanceRole`：

- primary/secondary 仅显示“伪装域名（SNI）”；
- 不显示 transport、WS path、XHTTP path；
- 普通 Reality/TLS 的现有字段保持不变；
- 旧安装或 metadata 未给出角色时不猜测，保留原行为；
- 未新增翻译词条、CLI 参数、JSON schema 或第二套业务逻辑。

真实一次性 secondary 安装后，菜单显示 `传输：raw`，可编辑项只有 `1 伪装域名（SNI）`；取消后配置 SHA `de3c8cac…4cc1` 不变，Xray active。单元测试覆盖 primary/secondary 过滤、普通 Reality 保留字段及 metadata→daily data 传递。

## 四、用户消息扫描澄清

在只包含已跟踪文件的临时 detached worktree（HEAD `9f3f9db8a`）运行完整扫描：

```text
Go user-message source scan passed (131 product Go sources)
```

此前本地 105 findings 来自未跟踪的 `* 2.go/* 3.go` 重复副本被扫描器按设计纳入，不是干净 HEAD 的产品回归。该静态通过只覆盖扫描器能识别的直接输出/UsageError，**不证明所有动态 doctor/service/stats/ops 文本均已六语化**。

## 五、门禁与证据

- `gofmt -l cmd internal`：无输出。
- `go test ./... -count=1`：通过。
- `go vet ./...`：通过。
- `go test -race ./internal/cli ./internal/deploy ./internal/nginx -count=1`：通过。
- `translate_go.py --check`：catalog **1,111** 条通过（Go fmt validator 在同一 Go 容器运行）。
- 隐私扫描：78 个文件 0 findings。
- 原始 PTY 61 个、最终屏幕文本 12 份、状态摘要、语义/网格检查和安装报告均在 `evidence/round74-20261212/`。

## 六、CI 失败与后续修正

- `7f7d39eef` 的 7 项可见 CI 成功，`Go parity stage gate` 失败于 `TestShowLogSnapshotCancellationStopsLargeRead` 的 1 秒超时，而非菜单字段断言。
- 原测试直接向 `writeLastLogLines` 传裸 pipe reader，且取消与 Scanner  read-ahead/EOF 存在竞态。修复后使用与生产一致的 `contextLogReader`，并在底层 Read 返回后优先报告 context cancellation；测试用可观测的阻塞 reader 在确定位置取消并释放。该用例连续 100 次通过，deploy 包通过。
- 全量复测又发现 Round72 新增的 `TestXrayValidationFailureRestoresPreRepairNginxMainAndUnit` 未注入 artifact resolver，可能访问 GitHub manifest。已补确定性 resolver，该用例 5 次及 deploy 全量通过，不再依赖网络。
- `2c0a98fcc`（Round74 证据提交）8/8 可见 CI success。日志取消与 hermetic resolver 修正合并为 `b05faef2f`；该提交的全仓 test/vet、deploy/cli race 通过，最终 CI 以新 HEAD 为准。

未合并 main、未打 tag、未发布、未操作生产 VPS。
