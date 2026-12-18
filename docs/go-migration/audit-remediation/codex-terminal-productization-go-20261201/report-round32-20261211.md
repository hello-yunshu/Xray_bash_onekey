# Round32：诊断结果页产品化与下一步闭环

日期：2026-12-11
分支：`work/go-hardening-parity-20261119`
基线：`b84cd76dc0e01087aab255a4a4553433b2a5cfb9`
结论：**ROUND32_DOCTOR_RESULT_UX_INCREMENT / GOAL_NO_GO_OPEN**

## 本轮解决的真实问题

Round31 只把 `doctor` CLI 的部分英文消息翻译为中文等文本。沿真实菜单调用链核对后发现：首页 `D`、运行分组的“健康检查”和端口异常结果页的 `D` 仍直接执行通用命令分发，把 `[PASS]/[WARN]`、逐条建议、限制说明和 `summary: pass=…` 原始报告塞进暂停页。**CLI 翻译不等于菜单结果页已经产品化。**

本轮新增 `internal/cli/menu_doctor.go`，复用既有 `doctor --json` 与 `internal/doctor` 检查器，在菜单展示层完成重组；没有新增第二套诊断或业务核心。

### 信息层级与操作

- 摘要页依次展示：总体状态、通过/警告/失败/未知/未运行计数、需处理项、唯一下一步和后续操作。
- 80 列最多展示三条需处理项；40 列/24 行压缩为最高优先级一项，隐藏长面包屑和低价值“更多项”行，保留标题、总体状态、操作和返回。
- “全部检查”保留每个检查区域、状态文字、本地化结论、技术 detail、Cause、建议与 evidence level；长页面明确提示溢出，不伪装成单屏完整报告。
- “重新检查”重新调用同一真实只读报告；“返回”保持原菜单/端口结果页上下文。
- 备份警告出现时提供 `B 创建备份`，复用既有默认取消确认和事务式备份流程；取消零写入有回归。诊断本身不执行修复、重启、服务控制或配置写入。
- 修复/服务类问题给出既有菜单路径；没有把“预览修复”伪装成可直接执行的修复按钮。
- 状态始终有文字，不仅依赖颜色或符号；JSON schema、英文原始 Message/Cause/Detail、CLI 文本和退出码不变。
- 独立代码审查发现“首行 detail 丢失末尾致命错误”和“详情返回后误重跑”，均已修复：完整保留清理后的多行 detail；详情返回复用同一报告，只有主动重跑才刷新。对应回归验证加载次数为初次 1、详情返回仍 1、主动重跑后 2。

### 入口覆盖

1. 普通首页 `D`。
2. legacy 首页 `D`。
3. 运行与诊断分组中的 `doctor`。
4. 端口失败/partial 结果页的 `D`，返回后仍回到原结果页。

开发中首次 PTY 实测发现只接通了 legacy 首页，普通首页仍走旧输出；随后补齐并新增 `menu()` 主循环回归，防止再次漏接。该失败中间帧没有作为通过证据。

## 六语与布局

- catalog 从 894 增至 **948** 条；新增文本均为 `unreviewed`，不代表母语签收。
- 18 个当前检查区域、5 种状态、4 类 evidence level、总体结论和操作均有六语条目。
- 40×24 六语摘要逐语核验通过：标题、总体失败、首个问题、查看全部、重新检查、返回均保留。
- 真实 PTY 覆盖 zh/en/fr/fa/ru/ko 40×24 摘要，以及中文 80×24 摘要/全部检查；PTY 文本和由 VT100 重建的 PNG 不是终端照片，也不是设计 HTML 冒充截图。
- 波斯语证据只证明当前 PTY 模拟器中的字符单元与文本保留，**不等于原生 RTL 塑形、Windows Terminal 或手机 SSH 已验收**。

## 真实验证

产品提交为 `386aa3a3dadea5f379d445daf8a85ee598c2ea51`，最终候选 `idleleo` SHA-256 为 `589aba61d3496d9cc995e1389aa0dc602f3dbe4f120c8252f9343270beebe15d`。完整门禁、PTY、CI run ID 与校验和见 [Round32 证据索引](evidence/round32-20261211/evidence-index.json)及 [run.json](evidence/round32-20261211/run.json)。

已实际执行并通过的中间/聚焦验证：

- `go test ./internal/cli ./internal/i18n -count=1`：PASS。
- `TestMenuDoctor*`、首页 `D` 主循环、六语紧凑布局、真实临时 root 报告、全部检查 detail/Cause、备份取消零写入：PASS。
- `python3 -m unittest discover -s i18n/tests -p 'test_*.py'`：56/56 PASS。
- `translate_go.py --check`：948 messages PASS（最终目录）。
- `check_go_user_messages.py`：127 个产品 Go 源 PASS。
- 颜色门禁：92/0 PASS。新增失败原因是 Round31 已提交的 `color-output.log` 未分类，已作为明确的扫描器测试证据加入白名单，没有改变产品颜色行为。
- 最终源码树的全仓 `go test -count=1 ./...`、`go vet ./...`、关键包 race 均为 rc=0；随后产品提交 `386aa3a3d` 未再改变任何产品文件。日志在 `evidence/round32-20261211/gates/`。审查前 SHA `911a34cd…` 及 `pre-review-*` 帧仅保留为中间尝试，不作为最终候选。
- `386aa3a3d` 的七个 workflow 全部 **success**，另有 Privacy Guard push 成功记录；详见 [ci-runs.json](evidence/round32-20261211/ci-runs.json)。这不是发布许可或 Goal 验收。

## 证据边界与未关闭项

- PTY 使用一次性空 root，真实 `doctor` 返回失败/跳过；它证明缺布局场景的菜单展示与导航，**不证明健康 Xray、有效证书、Nginx、relay 或真实客户端探测状态下的页面**。
- 本轮没有执行真实备份创建，只验证从诊断进入既有确认并取消后零写入；成功备份及恢复沿用既有证据，不在本轮重签。
- doctor 的动态 connectivity/probe/relay 消息、原始 Cause/detail，以及 service/stats/ops 报告仍未全部逐语翻译。
- 本轮没有重拍 result-ok/error、home-new/legacy/ascii、非主用户删除确认等全部 18 屏，也没有取得负责人对最终 SHA 的独立视觉签收。
- D2-07、D2-13、在线 Actions 翻译、Windows Terminal/ConPTY、原生 RTL、手机 SSH、完整 18 屏独立签收仍未关闭。

**CI 全绿不等于菜单设计、交互和六语 Goal 已完成。整体继续 NO_GO / OPEN。**
