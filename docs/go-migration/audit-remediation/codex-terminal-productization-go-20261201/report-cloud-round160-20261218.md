# Round160：缺陷修复闭环（EMULATED_SYSTEMD_HOST）

- 日期：2026-12-18
- 产品代码：`9c302ca7a`（本轮四次提交：`8e10f4a16`、`4410a55ab`、`9c302ca7a` 及证据提交）
- 主机：重建 QEMU TCG Debian 13，`pid1=systemd`；分类 `EMULATED_SYSTEMD_HOST`
- 总体状态：**NO_GO / OPEN，RELEASE_AUTHORIZED=NO**

## 1. 四个缺陷：根因与修复

| # | 现象 | 根因 | 修复 | 回归测试 |
|---|---|---|---|---|
| 1 | `xray api enable` 后 `config edit --public-port` → `unsupported inbound network combination [ws raw]` | transport 推导遍历全部 inbound，`dokodemo-door` 的无 `streamSettings` 被当作 raw；再生成还丢弃 api/stats/policy 与 api 路由规则 | `isVLESSInbound` 过滤 + `preserveAuxiliaryInbounds` 回填 | `TestEditPublicPortWithAPIInbound`、`TestEditAddsFreedomAllowRuleToLegacyConfig` |
| 2 | `--keep-config` 重装把公网端口重置为 443、`metadata.install.port=443`（即使 `--port 8443`） | TLS `PublicPort` 未设置时固定回落 443；`--port` 只写 `Port` | 显式 `--port` 同时填充未指定的 public port；`--keep-config` 采纳现有前端端口；`listenPort` 接受 `listen 8443;` | `TestSpecFromFlagsExplicitPortFillsPublicPort`、`TestAdoptFrontPorts` |
| 3 | 升级 26.11 后私网目标被 blackhole | 运行配置无 `finalRules`；生成器本身必须与 Bash 保持逐字节一致（`stage-parity`） | 新增 `EnsureFreedomAllowRule`，在**安装写入**运行配置时补 `finalRules: [{"action":"allow"}]`；编辑保留既有 settings，生成器不变 | `TestFreedomAllowRuleIsAppliedAtInstallTime`、`TestEditPreservesFreedomSettings` |
| 4 | `stats` 零计数显示 `<nil>` | protobuf 零值省略 `value` → nil | `statsValue` → `0` | `TestStatsZeroCounterPrintsZero` |

门禁：`go build ./...`、`go test ./internal/...`、`bash .github/test/test_color_output.sh`（101/0）、`check_evidence_hygiene.py --mask .`（0 findings）、`i18n/tools/check_go_user_messages.py`（151 sources）均通过。

## 2. VM 复验结论

- 缺陷 1：修复前两次复现原错误与 `refusing to rewrite "outbounds[0].settings"/"policy"`；修复后 dry-run/apply rc=0，Nginx 8443，`tls=TLS transport=ws drift=[]`，api inbound 与 policy 保留。
- 缺陷 2：无 `--port` 时端口与配置 SHA 均不变；`--port 9443` 生效并回写 metadata；还原 8443 成功。
- 缺陷 3：安装/编辑写入的运行配置带 allow 规则；`xray generate` 保持不变（`stage-parity` 本地 0 FAIL / 0 GAP）。产品默认配置下真实客户端访问 `10.0.2.2:19000` 成功，access log 记录 VLESS 会话。
- 缺陷 4：真实 API 上 `uplink=0`、`downlink=0`。

## 3. 补充项

- **SIGKILL**：事务执行阶段 kill -9（rc=137），配置已写入、journal `PREPARED`；`change recover` → `rolled-back / converged=true`，端口回到 10000，服务 active。
- **ENOSPC**：4 KiB tmpfs 上 `backup create` rc=1 且无残留；正常备份 rc=0 且 verify rc=0。
- **BBR**：内核未列 bbr 时产品拒绝 apply；`modprobe tcp_bbr` 后 apply → bbr/fq、rollback → cubic/fq_codel；再 apply 后冷启动仍为 bbr/fq 且 xray/nginx active。

## 4. 仍 BLOCKED / NOT_RUN

- BLOCKED：正向签名更新（无生产 Ed25519 私钥）。
- NOT_RUN：secondary/relay 真实拓扑、公共 ACME/DNS-01/EAB、owner 18 屏视觉接受与 OPS 重签。
- BBR 未覆盖：真实公网吞吐、无 bbr 模块的发行版、跨重启 pending 判定。

## 5. CI（真实）

| HEAD | 结果 | 判定 |
|---|---|---|
| `8e10f4a16`（修复提交） | 32 checks = 10 success / 1 failure（`verify`）/ 1 skipped / 20 进行中（读取时） | **FAIL**：`verify` 的 Go user-message 扫描要求新错误分类 |
| `4410a55ab`（补分类） | 待读 | — |
| `9c302ca7a`（编辑兼容修复） | 待读 | — |

修复方式：`i18n/go/user_messages.json` 为 `runtime config has no vless inbound` 增加 `internal-error` 分类，本地扫描通过。

## 6. 证据

- [vm/README.md](evidence/round160-20261218/vm/README.md)
- [fixes](evidence/round160-20261218/vm/fixes/)、[recovery](evidence/round160-20261218/vm/recovery/)、[bbr](evidence/round160-20261218/vm/bbr/)
- [evidence-index-round160-20261218.json](evidence-index-round160-20261218.json)
