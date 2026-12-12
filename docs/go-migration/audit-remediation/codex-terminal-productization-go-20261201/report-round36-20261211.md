# Round36：服务操作结果页与真实状态复查

日期：2026-12-11

分支：`work/go-hardening-parity-20261119`

产品提交：`8c524beef`

候选 SHA-256：`d38bf7c14ad46907fc48bc0a700cf6d2f62ffb52fd3ad8318017aa81ae7b5ad0`

结论：**ROUND36_SERVICE_LIFECYCLE_UX_INCREMENT / GOAL_NO_GO_OPEN**

## 修前问题

运行诊断 → 服务管理中的状态、启动、停止和重启仍走通用命令适配：

- `service status` 直接打印 `xray.service active=active enabled=enabled`，没有统一标题、卡片、状态适用性和返回层级。
- 启停确认只有一句“现在重启服务？”，没有明确所选对象和影响。
- 执行后只打印 `systemctl ... exit=0 output=...`，没有重新读取服务真实状态；命令返回 0 容易被误读为业务已恢复。
- `service-status` 只有 route ID、没有 mode，第一轮新页面只检查 mode，PTY 实测发现它仍落入旧输出。

## 修后行为

新增 [menu_services.go](../../internal/cli/menu_services.go) 作为菜单适配层，不修改 `internal/service` 的 CLI、JSON、unit 白名单或 systemctl 执行逻辑。

- 状态页通过 `service status --json` 显示 Xray、Nginx、计划任务 timer 的 active/enabled；`not-found` 显示为“未安装”，未知/查询失败不会显示健康色。
- 启动/停止/重启先选择 Xray/Nginx，再显示对象、具体影响和默认取消；只有明确输入 `1` 才执行。
- 执行后再次读取 `service status --json`：
  - start/restart 必须确认 `active` 或 `running`；
  - stop 必须确认 `inactive`；
  - 命令失败显示失败；命令结束但状态不符或无法读取时显示“未验证”，绝不显示完全成功。
- 取消进入保留任务标题的“已取消，未执行更改”页面，等待明确返回。
- 主循环使用 `menuRouteID` 同时覆盖 ID/mode，并新增完整主菜单回归，防止状态页再次退回原始 CLI 输出。
- 新增 19 个服务/状态 catalog key，总数 **1059**；六语结果文案与格式参数有测试。

## 真实 PTY 验证

环境为 `.223` 的一次性 `idleleo-r34-visual` Docker/systemd 容器，Xray `26.11.9` active；未操作生产 VPS。

1. [服务状态](evidence/round36-20261211/screenshots/service-status-zh.png)：Xray 运行中/已设为开机启用，Nginx 与 timer 已停止/未安装。
2. [取消重启](evidence/round36-20261211/screenshots/service-restart-cancelled-zh.png)：`5 → S → 4 → 1(Xray) → 0` 后显示“已取消，未执行更改”，无服务动作。
3. [真实重启成功](evidence/round36-20261211/screenshots/service-restart-passed-zh.png)：确认后执行真实 systemctl restart，复查 Xray active/enabled，显示“已完成，并确认达到预期状态”。独立 `systemctl is-active xray` 也返回 active。

原始 ANSI transcript、VT100 文本和 PNG 各 3 份；关键可见文本断言通过，evidence hygiene 初次扫描 7 文件 0 问题。

## 测试与 CI

- `go test ./internal/cli ./internal/service`：通过。
- `go vet ./internal/cli ./internal/service`：通过。
- `go test -race -count=1 ./internal/cli ./internal/service`：通过。
- 全仓 `go test -count=1 ./...`：在最后一条仅测试文件的主菜单回归加入前通过；该回归随后单独通过。精确提交 `8c524beef` 的全仓结果以 GitHub Actions 为准。
- catalog 1059 条校验通过；128 个产品 Go 源扫描通过。
- `8c524beef` 的 8 条可见 workflow 全部 success（parity、catalog、real-root、Test Install、preview、production parity release qualification、两条 Privacy Guard），详见 `ci-runs.json`。

## 未关闭边界

- 本轮没有主动制造 Xray/Nginx 停止 outage；stop 的状态判定由矩阵测试覆盖，未宣称做了真实停止业务验证。
- 日志查看/跟随、stats、ops、rill 等仍有旧原始输出和任意键暂停路径，不能因服务页改造而标为完成。
- 没有完成全部 18 屏最终独立签收、owner 视觉接受、六语全尺寸矩阵或在线 Actions 翻译。
- 没有在最终候选重跑 Nginx/TLS、relay、DNS、端口、更新、备份恢复、迁移等完整业务拓扑。
- D2-07、D2-13、正式 OPS 重签和发布边界不变。

**整体仍为 NO_GO / OPEN。**
