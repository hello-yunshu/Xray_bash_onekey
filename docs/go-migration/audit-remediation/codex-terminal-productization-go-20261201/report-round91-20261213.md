# Round91：Guard 状态结构化，并修复“未知被写成不适用/已同步”

日期：2026-12-13。

功能提交 `4c29b8aa7ba30cec2de000bdb6ee8cd8a71055f2`，视觉密度修正 `3a6c892eb4d51935beebe567a881d664242490ce`。最终候选 `idleleo-r91f` SHA-256 `083d7af5be9437b690d9dfb5523515bd4b083a23cf795a3880fc5a8f28cce3a1`，catalog **1,283** 条，137 个产品 Go 源消息扫描通过；最终产品 SHA 的 **7/7 PR 检查及 push Privacy Guard 全部 success**。

**结论：`3 → G → 1` 已从原始 `applicable/status/policy/evidence/warning` 行改为结构化只读页，支持 `2/R/D/0`，并覆盖六语七组真实 PTY。独立审查发现的前置读取、decoy 域名来源和元数据同步问题已在 Go core 修复并复核关闭。真实两节点均为 not-applicable；未执行 Guard 策略变更。整体 Goal 仍 NO_GO / OPEN。**

## 状态与交互

- 明确区分 `not-applicable`、`active`、`configured`、`runtime-unverified`、`drift`、`inconsistent`；未知状态和读取错误显示不可用，不渲染健康色。
- 主摘要只保留状态结论；非 N/A 或有警告时显示启用状态、策略和警告数。N/A 的启用/策略/证据计数移入详情，避免“不适用但停用/未知/警告0”堆叠。
- 详情显示适用性、受管前置、元数据同步、deny 端口、经完整 DNS label 校验的 decoy 域名和证据/警告数量；不显示 evidence 路径、warning 原文或部署域名以外的对象数据。
- 菜单标题改为“查看 Guard 状态”，动作缩短为“查看详情 / Details”；原命令 `xray guard show`、数字路由和高级 CLI 不变。

## Core 真实性修复

- 受管 Nginx stream 目录/配置只有确实不存在，或内容没有 `$ssl_preread_server_name` 时才为 N/A；路径解析的非 ENOENT 错误、已有配置不可读、含 preread 但无可识别 deny upstream 均为 `inconsistent`。
- decoy fragment 必须恰好有一个可识别 `server_name`，且通过既有 DNS 域名校验。缺失、多个、不可读或非法均 `inconsistent`，不再取第一个匹配后继续。
- 不再用元数据回填未核实的部署域名。非 decoy 策略清空历史 decoy 域名；decoy 要求元数据域名非空且与实际部署完全一致，否则 `drift`、`MetadataSynced=false`。
- 新增 unreadable front、missing/multiple/invalid server_name、非 decoy 陈旧域名、decoy 空元数据域名及菜单 DNS 格式回归。既有 isolate/reject/glob include/metadata drift 测试继续通过。

## 验证与独立审查

`r91f` 通过 gofmt、全量 `go test ./... -count=1`、`go vet ./...`、`CGO_ENABLED=1 go test -race ./internal/cli -count=1`、`translate_go.py --check`。干净 detached worktree 的 137 源扫描通过。

真实 PTY 使用 `r91f` 和容器内实际 SHA，覆盖 Reality 中文 80×24、TLS+WS+Nginx 中文 40×24，以及 Reality en/fr/fa/ru/ko 80×24；每组均完成摘要、详情、返回、`r` 重查并 rc=0。归档 21 份脱敏 transcript、14 张实际 ANSI 渲染 PNG 与文本。两节点真实 core 均报告 `applicable=false/status=not-applicable`、0 warning/evidence；active、drift、inconsistent 和 decoy 分支由 fixture/单元测试覆盖，不冒充真实部署。

独立 general-purpose 审查最初无 BLOCKER，但提出两个 MAJOR：读取失败误报 N/A、decoy 元数据回填混淆来源，以及域名校验/测试缺口。第一轮修复后又发现多个 `server_name` 只校验首个、非 decoy 陈旧域名和空元数据比较问题。最终逐项复核：前/后两轮 MAJOR 与 MINOR 均 **CLOSED**，限定范围无新增 BLOCKER/MAJOR。审查为静态只读，未运行测试或 PTY，未批准整体 Goal。

## 视觉复核与未处理项

独立视觉 agent 查看真实 R81/R91 图后，认为本页 N/A 状态堆叠和长动作可改进；本轮已收敛摘要并缩短动作。其提出的另外两个产品问题未在本轮关闭：用户列表同时展示 S/C/U/R 与编号选择，对象操作不够直观；端口失败页的建议未充分区分探测阶段和原因。`result-partial.png` 对该 agent 为 NOT_VIEWED，不记为视觉通过。

采集脚本多次因本地副本未同步而固定在旧候选 `r91a`，导致截图短暂保留旧版式；通过核对脚本 `BIN`、容器二进制 SHA 和实际标题发现，最终全部以 `r91f` 重拍。失败的采集和旧帧没有作为最终候选证据。

真实 active/drift/decoy Guard、40 列以外的完整尺寸矩阵、原生 RTL、Guard 变更 E2E、其他报告页、18 屏 owner、secondary、全拓扑、旧会话、在线翻译、D2-07/D2-13 与 OPS 继续 OPEN。整体 **NO_GO / OPEN**。
