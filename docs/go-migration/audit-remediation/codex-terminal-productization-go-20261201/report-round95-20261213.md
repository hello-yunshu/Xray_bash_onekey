# Round95：TCP 预览、确认、执行与恢复结果产品化

日期：2026-12-13。

产品提交：`50999a44e2072acc3799b24ef6185bb1f1aac567`，窄屏修复 `082f6794c85b845ee0077c1677fc2fd065070c5b`。最终候选 `idleleo-r95final` / `r95f` SHA-256 `ce03115cfc126bde2f45e8c41807f0d1fd7fab0acffbf651ff7dc13c235ee5a8`。catalog **1,318** 条。

**工作包结论：TCP 预览/应用/回滚已从原始命令输出改为统一的结构化页面；复用 `tcpcfg.Manager.Plan/Apply/Rollback`，没有另写业务管理逻辑。真实临时 Linux 主机和菜单任务 PTY 均完成 Apply→Rollback。整体 Goal 仍 NO_GO / OPEN。**

## 产品变化

- `3 → T → 2` 预览 BBR + fq 的两项受管内核值、当前值/目标值、是否无需变更和阻断原因；不显示 `FileContent`、宿主路径、哈希或原始诊断。
- `3 → T → 3` 先重新生成计划。非 Linux、无 BBR、配置冲突、第三方文件或 `refuse` 时只显示阻断页，不显示确认、不调用 Apply。核心锁内仍重复检查 pending、文件哈希、第三方 drift 和内核能力。
- `3 → T → 4` 明确说明只按日志恢复，第三方 drift 拒绝；默认取消。取消和 EOF 不调用写入。
- 结果区分已应用、无需变更、未报告变更、已回滚、无日志可回滚、外部 drift、权限、不支持和恢复未验证。长结果在 40×24 下分页，不重复堆叠下一步。
- 新增 `Result.RecoveryUnverified`：只有事务进入文件/运行时变更或恢复阶段，且未成功完成/清理时才置位。预检 drift、权限、不支持、成功 Apply、成功 Rollback 和已验证清理的失败回滚不会误报。
- 修复独立审查发现的恢复重试 MAJOR：文件已恢复但运行时失败，或日志删除失败后，再次 Rollback 能识别“当前文件等于日志中的原始字节”并继续；其他哈希仍按第三方 drift 拒绝。运行时已恢复的键保持幂等。
- 高级 CLI 的 JSON 增加可选 `recoveryUnverified` 字段；文本输出和既有命令参数不变。

## 验证证据

1. 最终工作树 `gofmt`、全量 `go test ./... -count=1`、`go vet ./...`、`CGO_ENABLED=1 go test -race ./internal/cli ./internal/tcpcfg`、catalog check 全部通过；见 `gates/full-gates-final.log`。
2. 新增菜单测试覆盖预览脱敏、阻断、直接 Apply 阻断、R 重新读取、取消零写入、确认执行、drift、权限/恢复、六语 40×24 确认页和恢复结果分页。core 测试覆盖成功、幂等、预检失败、部分回滚、恢复失败以及两类重试和第三方改动拒绝。
3. 独立审查首轮指出日志后权限错误被误显示为普通权限问题，已修复；复核又指出恢复后重试被误判 drift，已修复并最终 **CLOSED**。记录见 `reviews/agent-review.json`。
4. 真实 `.223` r34：`3 → T → 2` 六语 80×24 及 zh/en 40×24 均到达真实“能力不支持”页；没有执行写入。真实 Xray 配置 SHA-256 保持 `49cb9b46abd07d630ab1b527ea9928d4e2ab92e51b28bfc1bf2c9fc956e6d64d`，TCP 托管文件和日志不存在。采集器未干净退出，因此 `cleanExit=false`，只把清屏后的目标帧作为证据。
5. 真实 `.223` 一次性容器 + 宿主网络命名空间：菜单任务入口、真实 `tcpcfg.Manager` 和 PTY 完成 Apply 与 Rollback，两个进程 rc=0。实际值 `fq_codel/cubic → fq/bbr → fq_codel/cubic`，托管文件和日志最终消失，临时容器已删除。入口是临时测试二进制直接调用 TCP 任务，不是“首页→网络→TCP→写入”的完整连续导航；未据此声称 Xray 客户端吞吐或数据面改善。
6. GitHub OPS-18 run `49131122839` 在临时 Azure Linux VM 上独立完成真实 CLI/core Bash-wrapper 与 Go Apply/Rollback：内核 `7.0.0-1020-azure`，`fq/bbr` 应用成功，回到 `fq_codel/cubic`，托管文件删除。见 `gates/ops18/summary.json`。它不是生产 VPS，也不是菜单 PTY 数据面证据。
7. 组件夹具另行保存在 `sanitized-fixture/` 与 `rendered-fixture/`，覆盖六语成功结果、40 列确认、drift 和恢复未验证；`summary.json` 明确 `fixture=true`。不得将这些帧称为真实故障注入或真实内核结果。

## 已知限制与未关闭

- 中文 40 列真实不支持页存在句号被单独换行的标点避头尾 MINOR；本轮未改全局换行器。
- 六语真实写入 PTY 未逐语执行；真实写入只使用英语。波斯语等成功/恢复页来自组件夹具与排版测试。
- 未验证真实 pending journal、第三方 drift、运行时恢复失败、日志删除失败的完整菜单故障注入；这些由 core 单元测试和组件菜单夹具覆盖。
- 没有进行 TCP 调优后的 Xray/Reality/Nginx 客户端吞吐、延迟或长连接对比。
- 其他原始报告/结果页、18 屏 owner 签收、完整六语全矩阵、secondary、全拓扑、旧会话强断、原生 RTL/Windows/mobile、在线翻译、D2-07/D2-13 和正式 OPS 重签继续 OPEN。

最终提交 CI：`082f6794c` 的 7/7 pull_request 检查和 push Privacy Guard 全部 success，见 `ci-product-head.json`。这只是当前产品 SHA 的 CI 证据，不是 Goal 完成判定。
