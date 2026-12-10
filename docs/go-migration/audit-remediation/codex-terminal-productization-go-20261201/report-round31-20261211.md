# Round31：高级诊断消息与屏幕直证增量

日期：2026-12-11
分支：`work/go-hardening-parity-20261119`
基线：`b8ff3d484`
产品提交：`83dbb422d`、`aa943a223`
证据提交：`4c56b7014`，doctor 增量证据随本轮报告提交
结论：**ROUND31_INCREMENTAL / GOAL_NO_GO_OPEN**

## 本轮完成

1. `doctor --client-probe` 缺少 `--probe-url` 的参数错误改为六语 catalog 输出，保留两个 flag 和示例 URL；新增六语回归。
2. 四条稳定核心 UsageError 在 CLI 边界实现六语精确翻译：端口范围、入站索引越界、入站配置不是对象、运行时配置不是对象。核心错误文本、JSON、退出码不变。
3. `bridgeFail` 接入同一本地化边界：迁移错误现在有六语“操作被拒绝”摘要，并保留英文原因与原退出码。此前该路径直接 `be.Error()`，完全绕过 `fail` 的本地化。
4. 用户消息扫描器新增 `localized-usage` 校验：这类条目必须声明有效 `catalogKey`，不能仅靠豁免文字声称已翻译。
5. 在一次性真实 Reality 节点补拍 home、users、add-user、primary-protected、port-preview、maintenance、language、result-cancel 八个当前候选场景。Xray 安装并保持 active，443 监听存在；port 停在确认页，add-user 停在取消结果，没有执行端口变更或确认添加。
6. `aa943a223` 将 doctor 人类报告的 **21 个高频稳定检查消息、4 类默认建议、5 条 evidence limitation** 接入六语展示层，并增加“限制说明”和本地化建议行标题。catalog 增至 **894** 条，新增翻译均为 `unreviewed`，不冒充母语签收。
7. doctor 翻译以“检查 ID + 英文原文”或稳定原文为映射键，只作用于人类 CLI。`Detail`、外部命令/诊断、动态 connectivity/probe/relay 文本、未知消息、`summary`、`evidence-level` 和状态标签保持原样；未命中映射不会按前缀猜测翻译。`--json` 的英文 `Message`、`Suggestion`、`Limitations`、schema 与退出码不变。

## 真实验证

- `aa943a223` 候选在 `golang:1.27.4 linux/amd64` 中执行 `go test -buildvcs=false -p=2 ./...`：PASS rc=0。
- `go vet -buildvcs=false ./...`：PASS rc=0。
- `go test -race ./internal/cli ./internal/change ./internal/legacybridge ./internal/i18n`：PASS rc=0。
- `internal/cli` 全量及 doctor 聚焦回归：PASS；六语映射、未知原文回退、detail/命令保留和中文 `--json` 英文契约均有测试。
- Python i18n：56/56 PASS；catalog：**894 messages**；126 个产品 Go 源扫描 PASS。
- ANSI 颜色测试：91/0；Round30 新增扫描日志已按测试证据分类。
- 新增屏幕的可见文本无裸 `menu.*` 键和 fmt 异常。
- 新候选 `idleleo` SHA-256：`a68810897aa3124ee1ad01bcfdacb70d02cb4f936a26a019baf420e3c4ae9057`；`idleleo-recover`：`cdc0a1f0e22ce01c19c05f443775342b607d36477dacff82b5212b44ef370950`。
- 真实新二进制在一次性空根目录以 zh/en/fr/fa/ru/ko 执行 `doctor`，六次均按预期 rc=1；翻译文本、英文 detail 和机器统计实际可见。中文 `doctor --json` rc=1，解析为 12 个检查、5 条限制，首条消息仍为 `managed layout is missing`。原始日志和退出码见 [doctor-i18n/run.json](evidence/round31-20261211/doctor-i18n/run.json)。
- 上述 doctor 运行只证明空根目录/缺布局场景；没有冒充 Xray active、证书有效、Nginx 或真实客户端探测通过。
- 产品提交 `aa943a22380a490268a8196af84ba4e6159a20cc` 的七个 workflow 全部 **success**（另有 Privacy Guard push 运行也 success）；Test Install 内 `release-candidate-gate` 按既有条件 skipped。运行 ID 与结论见 [ci-runs.json](evidence/round31-20261211/ci-runs.json)。这不是发布或 Goal 验收通过。

## 证据边界

- 本轮取消捕获没有单独采集“添加前/取消前”配置哈希，因此不把该次截图单独作为零写入证明；零写入仍引用 Round28 的配置哈希与回归。
- 新节点只有主用户，未重拍非主用户删除确认；该状态使用 Round30 双用户 fixture 的最终候选证据。
- 本轮没有重跑 result-ok/error、home-new/legacy/ascii 等全部屏幕，也没有取得负责人对 18 屏的最终签收。
- 只有此前 4 条 UsageError 是精确逐语翻译；其余核心/bridge 错误仍是“六语摘要 + 英文原文诊断”。**不能声称 149 条已全部逐句翻译。**
- doctor 内部盘点有 75 个 `Message` 字面量、72 个唯一模板；本轮只精确覆盖其中 21 个高频稳定检查消息，加上 4 类默认建议和全部 5 条固定限制。其余检查消息、动态原因和 detail 仍为英文，`summary`/`evidence-level` 保持机器稳定格式。**不能声称 doctor typed report 已全部本地化。**
- `ops.Text` 和 stats 的 `name=value/sample=` 属于脚本可读格式，没有为“本地化数量”擅自改变。
- 本轮 8 张菜单截图仍由屏幕候选 `74404987…` 产生，不是上述 doctor 新 SHA `a6881089…` 的截图；新 SHA 仅由 Go/i18n 门禁和真实 doctor CLI 运行绑定。不能把这两个 SHA 混写为同一候选。

## 仍未关闭

D2-07 定时组件更新 handoff、D2-13 可信正向组件更新、doctor/service/stats/ops 完整 typed-report 本地化、在线 Actions 翻译、Windows Terminal/原生 RTL/手机 SSH、全部 18 屏最终独立签收和负责人最新视觉确认。整体 Goal 继续 **NO_GO / OPEN**。
