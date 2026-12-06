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
