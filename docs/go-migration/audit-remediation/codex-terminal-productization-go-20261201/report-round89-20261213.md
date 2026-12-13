# Round89：阻断状态与“操作成功”结果分离，增加 drift 与安全详情

日期：2026-12-13。

最终产品提交 `761025762dd6baa49a2d47c431b2aede6decba2f`，候选 `idleleo-r89a` SHA-256 `1598cd3a4379f27294740f3cb4172611bb2e96ce4c33b028e06850ecb3a6d006`。catalog **1,259** 条，干净 detached worktree 中 **137** 个产品 Go 源消息扫描通过。

**结论：`3 → G → 3` 的阻断状态不再套用“操作成功”的变更结果页。页面区分未配置、已配置/已应用/无 drift、需要注意三种主状态，并显示策略开关、自有规则、自定义条目和警告计数；详情显示有界国家/地区、域名策略、sniffing 与 geo 状态。全仓 Go 门禁与三组真实 PTY 通过。未执行 apply/off，也未验证真实阻断数据面，整体 Goal 仍 NO_GO / OPEN。**

## 关键修正

- 查询成功不再等于阻断已生效：只有 `configured=true && applied=true && drift=false` 才显示正向状态和成功色。
- `drift=true` 或“已配置但未应用”进入警示状态；未配置只描述 Idleleo 策略，不声称其他防火墙或工具放行全部流量。
- 自定义域名/IP 只显示条目数量，不显示具体域名、IP 或路径；国家代码经过长度/数量限制，domainStrategy 使用枚举字符边界。
- geosite/geoip 只显示存在、缺失或过期，不显示路径、mtime、SHA；原始 warnings 仅显示数量。
- 若 `block status` 返回 0 但缺少布尔 `configured` 字段，页面显示“状态不可用”，不会因 map 零值误报未配置。
- `2` 详情、`R` 只读重查、`D` 诊断、`0` 返回。apply/off 的确认、事务和结果页不变。

## 验证与真实状态

`r89a` 通过 gofmt、全量 `go test ./... -count=1`、`go vet ./...`、`CGO_ENABLED=1 go test -race ./internal/cli -count=1` 和 `translate_go.py --check`。

真实 PTY 覆盖 Reality 中文 80×24、TLS+WS+Nginx 中文 40×24、Reality 英文 80×24，均完成摘要、详情、返回、`r` 重查和 `rc=0` 退出。两个节点实际均未配置/未应用阻断、drift=false、自有规则与自定义项为 0，并有 2 条警告。页面没有把 `drift=false` 解释为完全健康，也没有隐藏警告数量。

六语格式、状态语义、敏感条目不泄漏、无效 JSON fail-closed 和只读重查由测试覆盖。真实 configured/applied、drift 修复、geo 更新、apply/off 和阻断数据面仍未验证。

独立 general-purpose 只读审查报告 **NONE**：确认 status 保持只读、apply/off 未串线、无效报告 fail-closed、未见自定义条目/path/SHA 泄漏及导航/格式重大问题。审查未运行测试，也未执行真实 apply/off E2E。

## 环境与迭代

开发机到跳板的 SSH 曾多次中断；恢复后继续。一次全量门禁在 gofmt 阶段静默失败，直接列出格式问题后发现是测试文件最后一次编辑未格式化，修正后全量通过。此前 0 字节日志和会话提前结束没有被当作测试成功。

Round88 产品 `6629c8a67` 与汇总证据 `53f1a321b` 均取得 7/7 PR + push Privacy Guard 成功。Round89 自身 CI 以 `ci-product-head.json` 最终快照为准。

Fail2ban 只读状态的“操作成功”语义、guard 状态、其他网络/证书/备份报告、完整六语矩阵、18 屏 owner、secondary、全拓扑、旧会话、原生终端、在线翻译与 OPS 继续 OPEN。
