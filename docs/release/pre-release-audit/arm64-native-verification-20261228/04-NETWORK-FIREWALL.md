# 04 网络/防火墙、用户态断言与真实 Xray 安装探测（原生 arm64）

## 1. 防火墙检查

```bash
scripts/ci/firewall_checks.sh /opt/audit/out/release/idleleo-linux-arm64
```

- 结果：rc=0，日志末行 `FIREWALL_CHECKS_OK`（`evidence/vm-a/gates/firewall.log`）。
- 覆盖：托管规则的 dry-run/应用/持久化/回滚，`PASS managed rules removed`、`PASS managed state cleared`、`PASS managed firewall revert restored baseline ruleset`。
- 说明：该脚本是 F17 的真实 firewall 行为探针；VM-a 为一次性验收机，检查后恢复基线规则并清理托管状态（日志中 `rolledBack=false, dryRun=false, persisted=true` 为脚本内部最后一步的预期状态）。

## 2. fail2ban 检查

`scripts/ci/fail2ban_checks.sh` 最终结果：**rc=0，`ALL_FAIL2BAN_CHECKS_PASSED`**（`evidence/vm-a/gates/fail2ban.log`），包含 `PASS fail2ban.service active after uninstall` 等断言。

前两次失败均为前序 F 门禁留下的环境残渣，不是产品失败，过程留档以保透明：

| 尝试 | 失败现象 | 处理 | 日志 |
|---|---|---|---|
| 第 1 次 | `/etc/fail2ban/jail.d/user-custom.local`（F 门禁夹具残留）导致配置校验失败 | 删除夹具残留 | `fail2ban-attempt1-residue.log` |
| 第 2 次 | `/usr/local/sbin/{iptables,ip6tables,iptables-save,ip6tables-save}` 是 F17 留下的 1062 B 假脚本，遮蔽真实 iptables，且 nginx 占用 80 端口致 `python http.server` 失败 | 删除假脚本、`systemctl stop/disable nginx` 后重跑 | `fail2ban-attempt2-port80.log` |
| 第 3 次 | — | — | `fail2ban.log`（最终通过） |

## 3. 用户态断言（arm64 原生等价 `arm64_user_checks.sh`）

在 VM-a 上以真实 arm64 制品执行等价断言，日志 `evidence/vm-a/logs/user_mode_checks.log`，末行 `NATIVE_ARM64_USER_EQUIV_OK`：

- `generate reality` 生成含 `vless+realitySettings` 的配置，权限 mode=600；
- 用测试 Xray 26.11.9（linux/arm64）执行 `xray -test`：`Configuration OK.`；
- 生成 `vless://` 分享 URI；
- `reality-nginx fragments` PASS、`relay fragment` PASS；
- 未知参数返回 rc=2，stderr `unknown flag: --bogus-flag`。

## 4. 真实 Xray 安装与客户端探测

在清理旧安装状态后，在真实根 `/` 执行：

```bash
/opt/audit/out/release/idleleo-linux-arm64 --root / --json --lang en xray install \
  --mode reality --domain example.com --port 8443 --listen 127.0.0.1 --binary /opt/xray/xray
```

结果（`evidence/vm-a/logs/xray-install.json`，stderr 为空）：

- rc=0；`mode=reality`、`transport=raw`、`tls=Reality`；
- `validatorExit=0`、`serviceActive=active`、`serviceEnabled=enabled`；
- 配置 `/etc/idleleo/conf/xray/config.json`，`configSha256=50af8e6a61fde5407e6df6b7f467b72640e453ec6eec311c27c9439234b6e69f`；
- 8443 端口监听（安装后由 systemd 拉起真实 Xray 26.11.9 arm64 进程）。

随后启动本地源站（`python3 -m http.server 18080 --directory /tmp/av-origin`，响应 marker `arm64-origin-ok`），执行：

```bash
idleleo --root / --json --lang en doctor --client-probe \
  --probe-url http://127.0.0.1:18080/marker --probe-expect arm64-origin-ok
```

结果（`evidence/vm-a/logs/doctor-client-probe.json`、`origin-http.log`）：

- rc=0，`healthy=true`，`evidenceLevel=REAL_CLIENT_PASS`；
- 汇总 `ok=9, warn=2, fail=0, skip=2, unknown=0`；
- `client-probe` 项：`a real client reached the origin through 127.0.0.1:8443`，`HTTP/1.0 200 OK, 16 body bytes`；
- 2 个 warn 为环境性提示：`backup`（无备份）与 `geodata`（Geo 资产缺失，安装时未指定 geo 目录）；2 个 skip 为 `certificate`（无托管证书）与 `nginx`（未启用托管 nginx）。均非失败。

> 限制：该探测证明真实 Xray 进程可启动、校验通过并通过 Reality 入站转发了一次真实 HTTP 请求；不证明外部公网可达性或完整 TLS 用户会话，公网/云安全组因素不在本机验收范围。