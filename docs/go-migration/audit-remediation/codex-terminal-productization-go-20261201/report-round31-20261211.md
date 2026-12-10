# Round31：高级诊断消息与屏幕直证增量

日期：2026-12-11
分支：`work/go-hardening-parity-20261119`
基线：`b8ff3d484`
产品提交：`83dbb422d`
证据提交：`4c56b7014`
结论：**ROUND31_INCREMENTAL / GOAL_NO_GO_OPEN**

## 本轮完成

1. `doctor --client-probe` 缺少 `--probe-url` 的参数错误改为六语 catalog 输出，保留两个 flag 和示例 URL；新增六语回归。
2. 四条稳定核心 UsageError 在 CLI 边界实现六语精确翻译：端口范围、入站索引越界、入站配置不是对象、运行时配置不是对象。核心错误文本、JSON、退出码不变。
3. `bridgeFail` 接入同一本地化边界：迁移错误现在有六语“操作被拒绝”摘要，并保留英文原因与原退出码。此前该路径直接 `be.Error()`，完全绕过 `fail` 的本地化。
4. 用户消息扫描器新增 `localized-usage` 校验：这类条目必须声明有效 `catalogKey`，不能仅靠豁免文字声称已翻译。catalog 增至 **862** 条。
5. 在一次性真实 Reality 节点补拍 home、users、add-user、primary-protected、port-preview、maintenance、language、result-cancel 八个当前候选场景。Xray 安装并保持 active，443 监听存在；port 停在确认页，add-user 停在取消结果，没有执行端口变更或确认添加。

## 真实验证

- `go test ./... -count=1`：PASS rc=0。
- `go vet ./...`：PASS rc=0。
- `go test -race ./internal/cli ./internal/change ./internal/legacybridge ./internal/i18n`：PASS rc=0。
- `internal/cli` 全量：PASS。
- Python i18n：56/56 PASS；catalog：862 messages；126 个产品 Go 源扫描 PASS。
- ANSI 颜色测试：91/0；Round30 新增扫描日志已按测试证据分类。
- 新增屏幕的可见文本无裸 `menu.*` 键和 fmt 异常。

## 证据边界

- 本轮取消捕获没有单独采集“添加前/取消前”配置哈希，因此不把该次截图单独作为零写入证明；零写入仍引用 Round28 的配置哈希与回归。
- 新节点只有主用户，未重拍非主用户删除确认；该状态使用 Round30 双用户 fixture 的最终候选证据。
- 本轮没有重跑 result-ok/error、home-new/legacy/ascii 等全部屏幕，也没有取得负责人对 18 屏的最终签收。
- 只有上述 4 条 UsageError 是精确逐语翻译；其余核心/bridge 错误仍是“六语摘要 + 英文原文诊断”。**不能声称 149 条已全部逐句翻译。**
- doctor 的检查项、建议和 summary 正文仍主要来自 internal/doctor 的英文 typed report；本轮只本地化了参数错误。`ops.Text` 和 stats 的 `name=value/sample=` 属于脚本可读格式，没有为“本地化数量”擅自改变。

## 仍未关闭

D2-07 定时组件更新 handoff、D2-13 可信正向组件更新、doctor/service/stats/ops 完整 typed-report 本地化、在线 Actions 翻译、Windows Terminal/原生 RTL/手机 SSH、全部 18 屏最终独立签收和负责人最新视觉确认。整体 Goal 继续 **NO_GO / OPEN**。
