# 当前候选验收对账 · 2026-12-06

> 本页保留 `ffbe17e5a` 的独立冻结结果。后续候选 `9de02036d` 的波斯语状态面板已实拍复验，见[最新逐屏对照](visual-review-current-20261206.md)。

产品源码 `ffbe17e5aae4a969d5fa3f93828f37e4b5b52a5a`。授权 Ubuntu 上用 `git archive`
导出精确提交，固定 Go 1.27.4 镜像 SHA-256
`6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5`，
以 `CGO_ENABLED=0 go build -mod=vendor -trimpath -buildvcs=false` 独立构建。
`idleleo` 与实跑候选逐字节相同。恢复二进制与上一候选的记录哈希相同。
Go vet、Go 全量测试和 CLI race 均通过。[哈希](evidence/business/terminal-home-freeze-20261206/candidate.sha256) · [测试日志](evidence/business/terminal-home-freeze-20261206/go-suite.log)

## 资格判断

| 门禁 | 现状 | 证据与边界 |
| --- | --- | --- |
| 菜单产品资格 | OPEN | 18 个 ID 有真实画面来源。首页、对象列表、取消和更新检查已补最新受影响路径。交互、视觉差异和最终签收继续跟踪。 |
| 六语资格 | OPEN | 首页六语 18 个尺寸/语言组合，另有 ASCII、NO_COLOR 和真实故障证据。词库检查 640 条通过。在线增量 Actions 仍缺已授权服务配置和触发条件。 |
| 业务与安全 | 按影响复用 + 定向实测 | 从 `ca262a906` 到 `ffbe17e5a` 唯一非文档变化是首页呈现，未改写 Go 执行入口、事务、配置 schema 或安全规则。上轮端口、配置编辑、取消及签名更新的运行证据按各自源码提交保留。 |
| 终端兼容 | PARTIAL | 最新候选已在实际 mlterm 重采中英对照中的英文和波斯语。Windows 与移动端仍缺实测证据。 |
| 最终视觉签收 | OPEN | 18 帧汇总保留来源 SHA，参考图与产品画面各有链接。 |
| 正式发布 | 未授权 | 当前分支与 PR 保持开发、审查状态。 |

[18 屏审查入口](visual-review-current-20261206.md) · [第四阶段原始验收账本](acceptance-ledger-round4-20261205.md)

## 最新 RTL 实拍

在既有隔离测试容器中为冻结二进制另起 Xvfb 显示服务，使用 mlterm 90×30、同一真实安装状态，
拍摄 [波斯语](evidence/business/terminal-home-freeze-20261206/home-fa.png) 与
[英文](evidence/business/terminal-home-freeze-20261206/home-en.png) 首页。
两图均显示真实安装、服务、协议、端口与导航。英文面板连续。波斯语中纯 RTL 与以
Xray/Nginx/Reality 起始的混排行分别贴向右左两侧，卡片断开，分隔线和页脚也没有形成统一对齐。
这属于版面缺口，不能由逻辑 PTY 的列宽通过替代。保留本次原始真实终端截图。

## 远端门禁观察

`8ff16d6cb` 的 CLI catalog、preview、real-root change acceptance、production parity qualification
和两条 Privacy Guard 运行已成功。记录时 [Go parity stage gate](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47618969729)
与 [Test Install](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47618969717) 仍在运行，
不得按已通过统计。后续证据提交的 CI 另按对应 SHA 核对。

## 当前冻结候选 · 5702361e5

`5702361e5` 的精确提交导出重新构建，主产物 SHA-256 为
`92a0cd4360a01086a9a250348c8b8648cfe83653ab87e90e58713ff8f61c7835`，与实跑版本逐字节相同。
恢复工具哈希仍为 `60a5accf141405bd88169270277238693f27c040bb72900f4b5efe4e1faf0739`。
Ubuntu Go 1.27.4 的全量测试、vet、CLI race、641 条词库和 44 项离线翻译工具测试均通过。

使用冻结候选，在实际运行 Xray 的一次性容器中完成六语 × 40×24、80×24、120×40 × 五个导航点，
得到 90 个真实画面。五个导航点为健康首页、语言选择、用户对象列表、公开端口预览、默认取消结果。
画面后的七类导航和输入、语言列表、真实对象、旧/新公开端口、取消结果均实际核对。
法语窄屏首轮采集的断言未处理折行；按去除样式并合并空白的文本匹配复跑后通过。
逐格验证保留可见标签和数值。波斯语逻辑列检查忽略 Unicode 格式字符，原生显示证据另附。
取消前后配置字节一致；脱敏使用等长邮箱掩码，无运行时凭据入库。

[冻结与复验证据](evidence/business/terminal-570-nav-20261206/SHA256SUMS) ·
[90 帧核验](evidence/business/terminal-570-nav-20261206/frame-check.txt) ·
[法语窄屏取消结果](evidence/business/terminal-570-nav-20261206/port-cancel-fr-40x24.png)

正式历史 OPS 账本在本轮未被改写：34 项仍为 32 项双侧实证加 OPS-14/27 两项原审批差异。
该历史结论绑定其旧版候选，当前按影响分析复用。新版冻结变更集中在终端标签、布局、导航与相应词条；
不能用旧账本代替新菜单视觉或语言实测。

`75baa9da5` 的 8 条 CI 记录中 7 条通过。
[Test Install](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47619681543)
因仓库内的旧颜色门禁原始日志含 4 处反例文本而失败。原始日志改为 gzip 保存并重算校验和，
门禁规则保持。以暂存后的完整证据树重跑颜色门禁，结果 79 通过、0 失败、生产输出风险 0。新证据提交应以其自身的 CI 结果判定。

当前仍需最终目视签收，在线翻译与 Windows／移动端覆盖仍缺实测入口。此次 90 帧范围仅含五个
导航点，不替代完整业务操作、全部呈现路径或真实终端 RTL 审查。
