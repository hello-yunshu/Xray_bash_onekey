# Round160：四个 Round159 缺陷修复 + 中断恢复 + BBR

- 日期：2026-12-18
- 主机：重建的 QEMU TCG Debian 13（`EMULATED_SYSTEMD_HOST`，`pid1=systemd`），Xray + Nginx 真实 systemd unit
- 分类：模拟主机上的真实服务；**不是真实 VPS、无公共 CA、非 owner 验收**
- 总体状态：**NO_GO / OPEN，RELEASE_AUTHORIZED=NO**

## 1. 产品修复（每条含回归测试）

| # | 缺陷 | 根因 | 修复 | 回归测试 |
|---|---|---|---|---|
| 1 | `xray api enable` 后 `config edit --public-port` 失败 | 编辑器的 transport 推导遍历所有 inbound，api 的 `dokodemo-door`（无 `streamSettings`）被当成 raw；且再生成会丢弃 api/stats/policy 与 api 路由规则 | `isVLESSInbound` 过滤 + `preserveAuxiliaryInbounds` 按 live 顺序回填 api/stats/policy 与 api 路由规则；`editBase` 按首个 VLESS 判定 security；`--port` 允许落在主代理 inbound；share 默认选择首个 VLESS | `TestEditPublicPortWithAPIInbound`、`TestEditKeepsAuxiliaryInboundOrder`、`TestEditClassifiesAPIFirstConfig`、`TestShareDefaultsToProxyInAPIFirstConfig` |
| 2 | `--keep-config` 重装把公网端口重置为 443 | TLS 的 `PublicPort` 未设置时生成器固定回落 443；`--port` 只写 `Port`，与前端端口无关 | `--port` 显式时同时填充未指定的 public port；`--keep-config` 采纳现有 Nginx 前端端口（`adoptFrontPort`，主配置缺失时回落 metadata `install.port`）；`listenPort` 接受 `listen 8443;` | `TestSpecFromFlagsExplicitPortFillsPublicPort`、`TestAdoptFrontPorts`、`TestAdoptFrontPortFallsBackToMetadata` |
| 3 | Freedom 默认阻断私网目标 | 运行配置没有 `finalRules`，Xray 26.11 对 VLESS 入站默认阻断私网/保留地址；生成器需与 Bash 保持逐字节一致 | 写盘层补 allow 规则：`deploy.Install` 对全新**与** `--keep-config`/既有配置默认采用路径都迁移，`deploy.EditConfig` 对任何重写运行时配置的编辑都迁移；迁移前字节保存到 `etc/idleleo/backup/migrate-<UTC>/`，走 install 事务可回滚，已有规则幂等返回 `present`；`--no-freedom-allow-rule` 可退出；`xray generate` 不变 | `TestFreedomAllowRuleIsAppliedAtInstallTime`、`TestEditPreservesFreedomSettings`、`TestKeepConfigUpgradeAddsFreedomAllowRule`、`TestKeepConfigMigrationRollsBackOnServiceFailure`、`TestKeepConfigNoFreedomAllowRuleOptsOut`、`TestEditMigratesLegacyConfigFreedomRule` |
| 4 | `stats` 零计数打印 `<nil>` | Xray 对零值省略 protobuf `value`，落成 nil interface | `statsValue` 归一为 `0`（人读与 watch JSON） | `TestStatsZeroCounterPrintsZero`、`TestStatsWatchJSONReportsZeroCounters` |

本地：`go build ./...`、`go test ./...` 全通过；`i18n/tools/check_go_user_messages.py` 通过（152 个产品 Go 源、新错误已分类）。

## 2. VM 内逐条复验（最终提交 `868e98d9c`）

本节旧证据（`9c302ca7a` 构建）保留为历史记录，但**不再作为本次验收依据**。审计要求证据绑定最终代码，因此在最终 HEAD
`868e98d9c` 的干净工作树上重建候选二进制（`sha256=fcd09852639836a9f408538f81971eccec0d9199d670c51d67bf73d6b80d88c1`，
`-trimpath`，`vcs.modified=false`），重新跑完四缺陷，原始输出在
[final-868e98d9c/](final-868e98d9c/)（含 `checksums.sha256`、`environment.txt`）。
该目录共 48 个文件；`checksums.sha256` 使用相对路径列出 47 个文件（不含清单自身），
在目录内可直接执行 `sha256sum -c checksums.sha256`。

第三轮审计收口后的产品 HEAD 是 `4932a32bc`，同一配方重建为
`sha256=dc9e8c07849ccaf202f1c952380ca5f84da57465a76d6f3992aeb5b138a8fdfc`（`vcs.modified=false`，
日志见 [build/rebuild-4932a32bc.log](../build/rebuild-4932a32bc.log)）；
其语义改动（`absent`、回滚清理迁移备份、编辑迁移 warning、显式 `--inbound 0` 字面索引）由单元测试覆盖，
**未在本 VM 内重跑**，因此本节 VM 结果仍只绑定 `868e98d9c`。

| 缺陷 | 最终树结果 | 原始日志 |
|---|---|---|
| 1 编辑 api-first 旧配置 | reality 安装 → 去除 `finalRules`（模拟 26.10）→ `api enable` → 把 api inbound/规则移到首位 → `config edit --port 18444`：rc=0，`freedomAllowRule=added`，inbound 顺序仍为 `api,VLESS-Reality-in`，api/stats/policy 与 api 路由规则原样保留，`backupDir` 内为迁移前精确字节（SHA 相同），服务 active，share URI 带 UUID | `fix1-*.json`、`fix1-*.rc`、`fix1-*.sha`、`fix1-share.json`、`fix1-apifirst-test.log`、`fix1-legacy-test.log` |
| 2 `--keep-config` 端口保持 | `--mode none --port 19001` 安装后，`--keep-config` 重装（无 `--port`）：metadata `install.port` 与 inbound 端口均为 19001，配置 SHA 只在迁移前后按预期变化 | `keepconfig-*.json`、`keepconfig-*.sha`、`keepconfig-*-metadata.json` |
| 3 私网目标数据面 | ws 节点 + 真实 VLESS 客户端（`10.0.2.15:19000`，RFC1918 地址）：有 allow 规则时 `private-target-ok`（curl rc=0）；删除规则并重启后 `curl rc=28`（被 26.11 默认阻断）；`--keep-config` 迁移后再次 rc=0 | `fix3-positive.txt`、`fix3-negative.txt`、`keepconfig-positive.txt`、`fix3-norule-test.log`、`client.log`、`http.log` |
| 4 stats 零值 | `stats --watch --json --samples 2`：JSON 中 `"value": 0` 出现 4 次、`null` 0 次，rc=0；人读输出 `uplink=0 downlink=0` | `fix4-watch.json`、`fix4-watch.rc`、`fix4-human.txt` |

B1 升级路径：VM 内把配置还原为无 `finalRules` 的旧形态（并同步 metadata SHA），再执行
`xray install --keep-config`：rc=0，`freedomAllowRule=added`，`backupDir` 内字节与升级前 SHA 相同，
配置写入后服务 active，私网目标恢复可达；第二次同样命令返回 `present`、无新备份、配置 SHA 不变（幂等）。
失败回滚由 `TestKeepConfigMigrationRollsBackOnServiceFailure` 覆盖（VM 内未再注入服务故障）。

历史证据（构建 `9c302ca7a`，仅历史参考）：

- [edit-with-api-inbound.txt](fixes/edit-with-api-inbound.txt)：修复前先后复现 `unsupported inbound network combination [ws raw]`、`refusing to rewrite "outbounds[0].settings"/"policy"`（rc=1）；修复后 `--public-port 8443` dry-run 与 apply 均 rc=0，Nginx 监听 8443，`status` = `tls TLS / ws / drift []`，配置保留 api inbound 与 `policy`，并带上 `finalRules allow`。
- [keep-config-port.txt](fixes/keep-config-port.txt)：`--keep-config` 无 `--port` 时端口与配置 SHA 都不变（8443 / `16b3dc2d…`）；`--port 9443` → metadata 9443 且监听 9443；再 `--port 8443` 还原。
- [freedom-finalrules-dataplane.txt](fixes/freedom-finalrules-dataplane.txt)：真实 VLESS 客户端（`pinnedPeerCertSha256`）经 8443 访问 `10.0.2.2:19000` 成功，服务端 access log `[VLESS-ws-in -> direct] email: me@hey.run`。
- [stats-zero.txt](fixes/stats-zero.txt)：`uplink=0`/`downlink=0`，api 计数 548/447，rc=0。

最终树的复验使用 direct reality 与 direct ws 两种模式：本沙箱离线，受管 Nginx 资产无法下载，
因此 TLS 前端（`adoptFrontPort` 的 Nginx 主配置路径）没有再次在 VM 内复跑，只由
`TestAdoptFrontPortFallsBackToMetadata` / `TestAdoptFrontPorts` 覆盖；这属于**未验证项**，不当作通过。

## 3. 中断恢复

- [sigkill-recover.txt](recovery/sigkill-recover.txt)：`change set-inbound-port` 在服务重启阶段被 `kill -9`（rc=137），配置已写入 10443、journal 为 `PREPARED`；`change recover` 输出 `action=rolled-back converged=true`，端口回到 10000，服务保持 active。
- [enospc-backup.txt](recovery/enospc-backup.txt)：4 KiB tmpfs 上 `backup create` rc=1（`no space left on device`），临时归档被清理、无残留；随后正常路径 rc=0（6415 B / 10 文件）且 `backup verify` rc=0。

## 4. BBR（能覆盖多少做多少）

见 [apply-rollback-persistence.txt](bbr/apply-rollback-persistence.txt)：

- 初始内核未列 bbr，产品**拒绝** apply 并说明不替换内核（诚实失败）。
- `modprobe tcp_bbr` 后可用；apply → `bbr` + `fq`，写出 `/etc/sysctl.d/90-idleleo-tcp.conf` 与 `state.json`；rollback → `cubic` + `fq_codel` 且删除受管文件。
- 再次 apply 后**冷启动**（poweroff + 新 QEMU 进程）：`bbr`/`fq` 保持，模块自动加载，xray/nginx active。未写 `/etc/modules-load.d` 条目。
- 未覆盖：真实公网吞吐对比、内核模块不存在的发行版、`tcp status` 的 pending 状态跨重启判定。

## 5. 边界

- 仍 BLOCKED：正向签名更新（无生产私钥）；secondary/relay、公共 ACME/DNS、owner 视觉签收与 OPS 重签按资源缺失保持 NOT_RUN。
- 未合并 main、未打 tag/Release、未接触生产 VPS 与 rill-xray-agent、未改其他仓库。
