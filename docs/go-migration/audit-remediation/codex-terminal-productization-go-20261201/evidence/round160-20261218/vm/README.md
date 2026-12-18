# Round160：四个 Round159 缺陷修复 + 中断恢复 + BBR

- 日期：2026-12-18
- 主机：重建的 QEMU TCG Debian 13（`EMULATED_SYSTEMD_HOST`，`pid1=systemd`），Xray + Nginx 真实 systemd unit
- 分类：模拟主机上的真实服务；**不是真实 VPS、无公共 CA、非 owner 验收**
- 总体状态：**NO_GO / OPEN，RELEASE_AUTHORIZED=NO**

## 1. 产品修复（每条含回归测试）

| # | 缺陷 | 根因 | 修复 | 回归测试 |
|---|---|---|---|---|
| 1 | `xray api enable` 后 `config edit --public-port` 失败 | 编辑器的 transport 推导遍历所有 inbound，api 的 `dokodemo-door`（无 `streamSettings`）被当成 raw；且再生成会丢弃 api/stats/policy 与 api 路由规则 | `isVLESSInbound` 过滤 + `preserveAuxiliaryInbounds` 回填 api/stats/policy 与 api 路由规则 | `TestEditPublicPortWithAPIInbound`、`TestEditAddsFreedomAllowRuleToLegacyConfig` |
| 2 | `--keep-config` 重装把公网端口重置为 443 | TLS 的 `PublicPort` 未设置时生成器固定回落 443；`--port` 只写 `Port`，与前端端口无关 | `--port` 显式时同时填充未指定的 public port；`--keep-config` 采纳现有 Nginx 前端端口（`adoptFrontPort`）；`listenPort` 接受 `listen 8443;` | `TestSpecFromFlagsExplicitPortFillsPublicPort`、`TestAdoptFrontPorts` |
| 3 | Freedom 默认阻断私网目标 | 运行配置没有 `finalRules`，Xray 26.11 对 VLESS 入站默认阻断私网/保留地址；生成器需与 Bash 保持逐字节一致 | `EnsureFreedomAllowRule` 在安装写入时补 allow 规则，编辑保留既有 settings，`xray generate` 不变 | `TestFreedomAllowRuleIsAppliedAtInstallTime`、`TestEditPreservesFreedomSettings` |
| 4 | `stats` 零计数打印 `<nil>` | Xray 对零值省略 protobuf `value`，落成 nil interface | `statsValue` 归一为 `0`（人读与 watch JSON） | `TestStatsZeroCounterPrintsZero` |

本地：`go build ./...`、`go test ./internal/...` 全通过；`i18n/tools/check_go_user_messages.py` 通过（新错误已分类）。

## 2. VM 内逐条复验

见 `vm/fixes/`：

- [edit-with-api-inbound.txt](vm/fixes/edit-with-api-inbound.txt)：修复前先后复现 `unsupported inbound network combination [ws raw]`、`refusing to rewrite "outbounds[0].settings"/"policy"`（rc=1）；修复后 `--public-port 8443` dry-run 与 apply 均 rc=0，Nginx 监听 8443，`status` = `tls TLS / ws / drift []`，配置保留 api inbound 与 `policy`，并带上 `finalRules allow`。
- [keep-config-port.txt](vm/fixes/keep-config-port.txt)：`--keep-config` 无 `--port` 时端口与配置 SHA 都不变（8443 / `16b3dc2d…`）；`--port 9443` → metadata 9443 且监听 9443；再 `--port 8443` 还原。
- [freedom-finalrules-dataplane.txt](vm/fixes/freedom-finalrules-dataplane.txt)：真实 VLESS 客户端（`pinnedPeerCertSha256`）经 8443 访问 `10.0.2.2:19000` 成功，服务端 access log `[VLESS-ws-in -> direct] email: me@hey.run`。
- [stats-zero.txt](vm/fixes/stats-zero.txt)：`uplink=0`/`downlink=0`，api 计数 548/447，rc=0。

候选二进制：VM 实测 `7e232a6381d2d9ddf040…`（工作树构建），提交后重建 `ca5aafa40ddb4013b155…`；差异仅 `vcs.modified`。

## 3. 中断恢复

- [sigkill-recover.txt](vm/recovery/sigkill-recover.txt)：`change set-inbound-port` 在服务重启阶段被 `kill -9`（rc=137），配置已写入 10443、journal 为 `PREPARED`；`change recover` 输出 `action=rolled-back converged=true`，端口回到 10000，服务保持 active。
- [enospc-backup.txt](vm/recovery/enospc-backup.txt)：4 KiB tmpfs 上 `backup create` rc=1（`no space left on device`），临时归档被清理、无残留；随后正常路径 rc=0（6415 B / 10 文件）且 `backup verify` rc=0。

## 4. BBR（能覆盖多少做多少）

见 [apply-rollback-persistence.txt](vm/bbr/apply-rollback-persistence.txt)：

- 初始内核未列 bbr，产品**拒绝** apply 并说明不替换内核（诚实失败）。
- `modprobe tcp_bbr` 后可用；apply → `bbr` + `fq`，写出 `/etc/sysctl.d/90-idleleo-tcp.conf` 与 `state.json`；rollback → `cubic` + `fq_codel` 且删除受管文件。
- 再次 apply 后**冷启动**（poweroff + 新 QEMU 进程）：`bbr`/`fq` 保持，模块自动加载，xray/nginx active。未写 `/etc/modules-load.d` 条目。
- 未覆盖：真实公网吞吐对比、内核模块不存在的发行版、`tcp status` 的 pending 状态跨重启判定。

## 5. 边界

- 仍 BLOCKED：正向签名更新（无生产私钥）；secondary/relay、公共 ACME/DNS、owner 视觉签收与 OPS 重签按资源缺失保持 NOT_RUN。
- 未合并 main、未打 tag/Release、未接触生产 VPS 与 rill-xray-agent、未改其他仓库。
