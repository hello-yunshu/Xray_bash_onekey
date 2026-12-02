# 本轮验收账本（2026-12-02）

状态含义：PASS=有本轮候选的直接证据；PARTIAL=局部通过但范围不足；OPEN=未完成；FAIL=本轮有效验收失败。未将子任务局部通过合并成整体通过。

| 契约项 | 状态 | 当前证据 / 未完成项 |
|---|---|---|
| 开始前确认仓库、分支、远程和状态 | PASS | 分支 `work/go-hardening-parity-20261119`；本地起始 HEAD 与 fetch 后 `origin` 均为 `d2151fa4…`；`git status -sb` 保留已有修改/未跟踪文件。 |
| Go 唯一业务核心、复用事务与回滚 | PASS | 菜单备份结果通过现有 `backup create --json`；事务及服务操作使用现有 CLI/core；Docker 故障注入验证配置精确回滚和客户端恢复。 |
| 首页/终端分层视觉 | PARTIAL | 中性局部状态卡、短导航、独立快捷/输入行、标题去重；QA 指出状态摘要内部编组、菜单编号/输入层级仍弱于参考图。 |
| 用户列表与对象选择/凭据安全 | PARTIAL | 本轮真实 PTY 显示对象列表、用户数和隐藏凭据提示；不显示 UUID/分享链接；仍缺参考图式卡片与可信启用/暂停状态展示。 |
| 添加/删除用户操作、安全预览和结果反馈 | PARTIAL | 本轮实际客户端 UUID 变更、跨 inbound 隔离、旧凭据拒绝、其他用户保持工作、故障回滚均通过；18 屏中添加确认、删除预览、成功/失败/取消状态没有全部逐屏独立验收。 |
| 备份确认默认取消及结构化成功结果 | PASS | 确认页真实 PTY；Go 测试验证默认取消不写文件；真实 PTY 成功页包含状态、文件数/字节、归档路径、SHA-256 与唯一返回；Docker 真实备份验证/恢复后配置字节和客户端通过。 |
| 对外端口预览/取消/应用/错误结果 | PARTIAL | Docker 验证取消无写入、Nginx 监听新端口、后端端口不变、旧端口关闭、故障后状态和客户端；菜单失败页退出码/重复返回已修复。18 屏中完整预览/错误分支及诊断/重试操作尚未完整验收。 |
| 健康/错误/取消/部分成功等结果语义 | PARTIAL | 真实回滚结果显示 `ROLLED_BACK`；取消、成功和失败页有部分真实捕获；`result-partial` 等契约页无足够证据。 |
| `screens.json` 18 屏逐屏映射 | OPEN | `menu-coverage.json` 列出全部 18 个 ID 和当前逐屏证据；7 个 PTY 场景矩阵不能替代全 18 屏真实运行验收。 |
| 六语产品覆盖 | PARTIAL | Catalog 355 条六语校验通过，Python i18n 单测 44 项通过；当前 7 个界面场景 × 六语 × 六尺寸；用户消息扫描器仍报告 411 GAP，未批量忽略。 |
| Actions 自动翻译体系复用 | PARTIAL | 仍使用仓库现有 `i18n/tools/translate_go.py`、catalog manifest 与现有 workflow；本轮本地校验通过，但未以本次改动触发并证明完整 GitHub Actions 翻译发布流程。 |
| Guard/服务安全、回滚及隐私 | PARTIAL | 修复 `MainPID` 被输出脱敏器误删造成的误判；systemd restart 健康门禁有真实 Docker 回归；测试证据中的临时 UUID/测试邮箱已在入库前脱敏。完整安全/隐私门禁集未在本轮全部重跑。 |
| Go build / full tests / vet / race | PASS | 最新代码 Docker Go 1.27.4：`go test ./... -count=1`、`go vet ./...`、关键包 `go test -race` 均成功，详见 evidence logs。 |
| 真实 Docker、Xray、Nginx、客户端数据面 | PASS | 最新候选 86/0；Xray 26.11.9、systemd、Nginx、Reality/SOCKS 数据面真实验证；细节见业务日志和 summary。 |
| 真实 PTY/尺寸矩阵 | PARTIAL | 261 捕获；六语×40/80/120×24/40 的 7 场景矩阵 252/252。不是 18 屏全覆盖，也非物理终端照片。 |
| RTL 与物理终端字体/顺序 | OPEN | 没有物理终端或可证明 shaping/双向顺序的真实终端证据；不能用渲染图代替。 |
| 产品负责人视觉签收 | OPEN | 本轮只有独立 QA 只读结论 NO_GO；无产品负责人签收。 |
| 独立 QA | PASS（独立审查已执行） | 对最新 SHA `01a7553e…` 复审；确认三项局部修复，整体建议 NO_GO，见 `visual-review.md` / `agent-handoffs.md`。 |
| 公开发布/生产环境操作边界 | PASS | 本轮没有合并主线、tag、正式发布或操作生产 VPS。 |
| 当前开发分支提交/推送 | OPEN | 待当前轮文件/证据审阅后 commit/push，并回填远程核验 SHA。 |

## 无效尝试记录

候选 `6e7ae1c8…` 的临时诊断运行发现备份流程绕过默认取消确认，后续输入因此错位；该候选和不完整的 249 PTY 目录不被计为通过。修复确认门禁、加上默认拒绝零写入测试后，以 `01a7553e…` 重跑全量 Go 检查和 Docker closeout，结果 86/0、261 captures。记录见 `evidence/invalidated-backup-confirmation-attempt-20261202.md`。
