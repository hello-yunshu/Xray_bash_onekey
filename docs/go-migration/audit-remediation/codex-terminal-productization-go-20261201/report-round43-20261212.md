# Round43：真实端口探针失败、已验证回滚与 result-error 修正

日期：2026-12-12。分支：`work/go-hardening-parity-20261119`。

**整体仍 NO_GO / OPEN。** 本轮在一次性容器中通过精确的 loopback 故障注入，真实执行 `8443 → 18444` 端口变更；新链接客户端探针失败后，既有事务恢复旧配置并重启 Xray，旧链接回滚探针成功。最终结果页具备失败原因、已验证恢复、当前端口和后续操作，中英文 80×24 可作为契约 `result-error` 的核心真实证据；其余语言、尺寸、owner 视觉接受和 18 屏整体验收仍未完成。

## 故障与恢复证据

- 最终候选 SHA-256：`ef1cb9e67bd06df0f37335541a918f659e187985f5ef4f0710e7639c4095989c`。
- 从 `ff58c0016` 加本轮两个菜单文件的干净归档（含 vendor）重建，与实测二进制**逐字节一致**。
- 容器 `idleleo-r34-visual`，direct Reality/raw，原端口 `8443`，配置基线 `49cb9b46abd07d630ab1b527ea9928d4e2ab92e51b28bfc1bf2c9fc956e6d64d`。
- 故障规则仅为 OUTPUT 链上目的 `127.0.0.1:18444` 的 TCP REJECT；执行前已用 `/dev/tcp` 验证连接拒绝，未对 `8443` 或其他端口注入故障。
- 菜单路径 `1 → 4 → 18444 → 1`。新配置通过既有预检并进入真实 apply；`failurePoint=reality-handshake`。
- 详情明确 `realityProbe: failed`，随后 `realityRollbackProbe: ok: old link still completes a vless+reality handshake+request`。
- 结束后配置 SHA-256 逐字节恢复为上述基线，Xray active，重新监听 `*:8443`；iptables OUTPUT 规则已删除，仅保留原有 ACCEPT 策略。
- 独立 `doctor --client-probe` 再次通过：经 `127.0.0.1:8443`，HTTP/1.1 200、589 bytes、REAL_CLIENT_PASS；完整报告 9 OK / 2 WARN / 0 FAIL / 2 SKIP，WARN 仍为 stale lock 与 GeoData。

## 结果页文案修正

首次真实回滚帧暴露两个产品问题：

1. `ROLLED_BACK` 后仍显示 “Nothing was committed / 未提交变更”，与“曾写入、后恢复”的事务历史不符。现在已回滚状态不再显示该句；提交前占用拒绝页仍保留“未提交”。
2. 结果页只有恢复证明，没有失败原因。现在对已有真实探针结果的回滚页显示固定六语原因“客户端探测失败”，底层网络错误仅在详情展示。

新增回归 `TestPublicPortVerifiedRollbackDoesNotClaimNothingWasCommitted` 同时检查：不得出现“未提交”、必须有“已验证恢复”和失败原因。最终 `go test ./...`、`go test -race ./internal/cli`、`go vet ./...` 均通过。

## 最终真实截图

- [中文 80×24：失败原因 + 已验证恢复](evidence/round43-20261212/screenshots/port-rollback-result-zh-80x24.png)
- [英文 80×24](evidence/round43-20261212/screenshots/port-rollback-result-en-80x24.png)
- [英文 80×40 与执行详情](evidence/round43-20261212/screenshots/port-rollback-details-en-80x40.png)
- [英文 80×24 确认前预览](evidence/round43-20261212/screenshots/port-rollback-preview-en-80x24.png)

PNG 是真实 PTY 的终端单元格渲染，不是设计稿或物理显示器照片。原始/脱敏 PTY、渲染文本和 SHA256SUMS 均保留。

## 采集过程说明

- 早期候选 `35b67b76…` 的回滚帧只用于定位文案问题，最终证据已由 `ef1cb9e6…` 重拍。
- 中文第一次 80×24 采集误用英文 `Confirm ›` 等待条件，在确认前超时，未执行变更；修正为中文“确认 ›”后成功。该失败是 harness 同步问题，不是产品故障。
- 两次真实故障注入后均删除规则并核对配置；没有把强制故障说成自然发生的公网事故。

## 不能据此关闭的事项

1. `result-error` 目前只取得中英文 80×24；法/波斯/俄/韩、40 列、120 列、ASCII/RTL 和最终 owner 视觉接受仍开放。
2. `result-partial`（端口配置已提交但业务未验证）仍未取得；本轮失败进入回滚，不属于 partial。不得通过 `--no-probe` 或手工修改状态伪造。
3. 只验证 direct Reality；Nginx/TLS、relay/balance、DNS/域名、其他传输、备份恢复仍需最终候选全拓扑复验。
4. 首页 new/legacy/fault/relay、维护更新、完整六语矩阵、在线翻译与 18 屏整体签收仍未完成。
