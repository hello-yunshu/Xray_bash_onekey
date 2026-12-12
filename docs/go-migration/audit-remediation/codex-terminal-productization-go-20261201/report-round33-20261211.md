# Round33：真实服务诊断、端口失败恢复入口与未知结果

日期：2026-12-11
分支：`work/go-hardening-parity-20261119`
产品提交：`cd955b6bec8c1ccbcd76643d7d8315e2a84cb3f4`
结论：**ROUND33_REAL_SERVICE_AND_RECOVERY_UX_INCREMENT / GOAL_NO_GO_OPEN**

## 实际执行

在一次性 `idleleo-r33-doctor` 容器（`idleleo-e2e:24.04`、systemd、privileged/cgroupns）完成真实 Reality 安装、443 监听和 Xray active。随后通过真实菜单停止/恢复 Xray，并执行公开端口变更与冲突端口负例。容器和临时 HTTP 服务已删除，未操作生产 VPS。

- 健康安装态诊断：`pass=8 · warn=2 · fail=0 · unknown=0 · skipped=2`，首项为“没有可用备份”，提供 `B 创建备份`。
- 停止 Xray 后：`pass=7 · warn=2 · fail=1 · unknown=0 · skipped=2`，首项为 Xray unit 未运行；随后恢复 active。
- 443→8443 真实变更：配置校验、Xray 运行和新端口客户端检查通过；成功/部分结果按实际 probe 展示，不无依据显示 `D`。
- 18443 冲突：事务未完成，页面显示 `× Change did not complete`、`! Rollback requested but not verified`、`! Recovery is pending verification`；配置哈希前后一致，Xray 保持 active。
- 实测缺陷：`ROLLED_BACK` 且 `rollbackOK=false` 时，旧页面只给“重新选择端口”，没有诊断入口。
- 修复后真实 PTY：结果页显示 `D Run diagnostics`，并完成 `D → 全部检查 → 返回摘要 → 返回结果页`。最后一次返回结果帧未被采集器捕获，但组合任务循环回归证明原结果会重绘且不会重跑事务。

## 代码与测试

`internal/cli/menu_port.go` 将所有未验证恢复状态纳入 `D`，不再诱导立即重试；新增聚焦回归与共享任务循环测试。独立复审另发现零退出但 JSON/状态为 `UNKNOWN` 或空时，默认分支仍声称“原端口有效”且无诊断。`cd955b6be` 进一步修复为“事务结果未知，先核实当前端口与服务”，提供六语文案和 `D`，不给重试。

最终提交前干净差异的全仓 `go test -count=1 ./...`、`go vet ./...`、关键包 race、56 项 Python i18n、950 条 catalog、127 源扫描、93 项颜色检查均 rc=0。`cd955b6be` 的七个主 workflow、real-root acceptance 与 Privacy Guard 均 success。

## 证据边界

- 本目录原有 `candidate.sha256` 内容是 Round32 的 `589aba61…`，**不是** Round33 修复候选的可靠身份。交接摘要提到 `6d2b8a9d…`，但当前远端构建产物和命令日志未能重新证明该哈希，故不将它写成已核验 SHA。
- Round33 真实 active/stopped、8443 和冲突 PTY 来自提交前中间候选；`cd955b6be` 的 UNKNOWN 分支由单元/任务循环测试及 CI 覆盖，未在同一真实冲突容器中重拍。
- 本轮未重新执行真实 Nginx 或完整 Reality 客户端数据面；8443 客户端结论沿用当次核心 probe 记录，不扩大为所有拓扑。
- 证据只支持上述具体场景，不支持 18 屏最终签收、D2-07/D2-13、在线 Actions 翻译或外部终端验收。

原始脱敏 PTY、渲染文本、状态和门禁见 `evidence/round33-20261211/`。整体 Goal 继续 **NO_GO / OPEN**。
