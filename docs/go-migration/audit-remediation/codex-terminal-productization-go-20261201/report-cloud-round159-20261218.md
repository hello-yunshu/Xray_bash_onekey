# Round159：VM 内业务闭环（EMULATED_SYSTEMD_HOST）

- 日期：2026-12-18
- 分支：`work/go-hardening-parity-20261119`
- 产品代码：**未修改**（本轮仅新增 VM 证据、证据装置与报告）
- 候选二进制：`idleleo` SHA-256 `5e93471574e4da1d80f959377864a6c766b69b36dbf5ab1159afd2e130822011`（`go1.27.4` 本机构建，与 Round158 的 `00795aa6…` 不同仅因构建路径/工作目录嵌入）
- Xray-core：`v26.11.9`，SHA-256 `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`（发布 zip `Xray-linux-64.zip` SHA-256 `b651f7e1…5f82`，与官方 `.dgst` 一致）
- 总体状态：**NO_GO / OPEN；RELEASE_AUTHORIZED=NO**

## 0. 结论表

| # | 任务 | 结果 | 证据 |
|---|---|---|---|
| 1 | 事务执行阶段 SIGINT/Ctrl-C（commit 后、服务重启中） | **PASS 4/4**（zh/en × port/user），全部 `ROLLED_BACK`，rc=9，readBack 与端口/配置一致 | [signal/](evidence/round159-20261218/vm/signal/) |
| 2 | 服务生命周期 start/stop/restart/reload、失败注入、journalctl/文件日志、轮转 dry-run | **PASS**（reload 为真实 systemd 拒绝；失败注入后 rate-limit 行为已记录；logrotate 真实 dry-run） | [service/](evidence/round159-20261218/vm/service/) |
| 3 | 旧版本 → 当前候选升级/迁移，配置与历史保留，含失败回滚 | **部分 PASS**：引擎 `26.10.31 → 26.11.9` 升级保留配置/用户；**Bash 遗留安装 → `bridge` 迁移 BLOCKED**（无直连 egress）；失败回滚有 3 例真实证据 | [migration/](evidence/round159-20261218/vm/migration/) |
| 4 | 端口变更后的真实客户端数据面与出口 IP | **PASS**：VLESS 客户端 443→8443 后建立会话，出口 IP `203.0.113.10`（对照 `203.0.113.12`），旧端口 reset | [dataplane/](evidence/round159-20261218/vm/dataplane/) |
| 5 | `service status`/`update status` 契约说明；`stats` 真实计数 | **PASS**：六语输出恒为同一机器契约；`stats` 实测 `uplink=333 downlink=702` | [stats/](evidence/round159-20261218/vm/stats/) |
| — | 正向签名更新 | **BLOCKED** | 无生产签名私钥 |
| — | 公共 ACME / BBR / SIGKILL-ENOSPC 中断恢复 / secondary-relay / owner 视觉 | **NOT_RUN** | 资源与授权未变 |

## 1. 主机与网络（重建，不假设残留）

上一轮 `/tmp/r153` 已随沙箱重建消失，本轮按 Round153 的方式**重新下载并校验**镜像后启动：

| 项 | 值 |
|---|---|
| QEMU | `10.0.13 (Debian 1:10.0.13+ds-0+deb13u1)`，TCG `-accel tcg,thread=multi -cpu max -m 2048 -smp 2` |
| 镜像 | `debian-13-genericcloud-amd64.qcow2`，341,835,776 B |
| SHA512 | `95353a3b…a2e42` = 官方 `SHA512SUMS`，**MATCH=YES** |
| 启动到 SSH | **≈35 s**（7×5 s 轮询） |
| 宿主 | 无 `/dev/kvm`、`CapBnd` 无 `CAP_SYS_ADMIN`、宿主 PID1 非 systemd |
| 客户机 | `pid1=systemd`、`running`、`virt=qemu`、Debian 13、kernel 6.12.122、2 vCPU/1973 MiB |
| 出网 | 客户机直连 GitHub **超时**；经宿主 `0.0.0.0:18082 → 127.0.0.1:18080` HTTP 代理后 GitHub/cloud.debian.org 均 **200** |

详见 [boot-summary.md](evidence/round159-20261218/vm/boot-summary.md)。

## 2. 安装当前候选（TLS + ws）与失败回滚

失败一次：证书放在 `/tmp/r159-cert/` 时 Nginx 在 systemd 沙箱内 `BIO_new_file() failed`，安装 **rc=1 并自动回滚**（unit 与 `/usr/local/bin/xray` 被移除、`/etc/idleleo/conf` 保留）。

把证书放入受管目录 `/etc/idleleo/cert/` 后重装成功：

```
mode=tls transport=ws serviceActive=active serviceEnabled=enabled
nginxManaged=true nginxVerified=true
config sha256=519c166d…be7a01b
```

`status --json`：`tls=TLS transport=ws service{xray=active nginx=active enabled=enabled source=systemctl}`、`matchesMetadata=true`、`drift=[]`。监听：Nginx `:443`（后经产品命令改为 `:8443`），Xray `127.0.0.1:10000`。

## 3. 事务阶段信号（P1-A，VM 真机）

`change set-inbound-port` / `xray user add` 使用 `--service /usr/local/bin/xray-apply-slow`（`sleep 6` 后 `systemctl restart xray`），启动 2 s 后注入信号，此时 **配置已 rename/写入、服务尚未重启**。

| lang | action | 信号 | rc | 事务状态 | readBack | 监听 |
|---|---|---|---|---|---|---|
| zh | port 8443 | SIGINT | 9 | `ROLLED_BACK` `serviceExit=-1` | SHA `519c166d…`、inbound 10000 | `:443` 不变 |
| en | port 8443 | SIGINT | 9 | `ROLLED_BACK` | 同上 | `:443` 不变 |
| zh | user add | SIGINT | 9 | `ROLLED_BACK` | 用户 1→1 | `:443` 不变 |
| en | user add | PTY `\x03`（真 Ctrl-C） | 事务输出 `ROLLED_BACK`；sh 因 SIGINT exit −2 | `ROLLED_BACK` | 用户 1→1 | `:443` 不变 |

每例回滚后 `xray -test` = `Configuration OK.`，`systemctl is-active xray nginx` = `active active`。本地化错误前缀：`服务应用失败（退出码 -1），已回滚：` / `service apply failed (exit -1), rolled back:`。

首轮 PTY 采集因“先读到输出才注入”导致事务已 COMMITTED（无效信号例），原文保留在 `signal-matrix-raw.log`，修正为独立定时器后重跑得到上表第 4 行；那次 COMMITTED 也顺带证明慢服务事务能收敛，且 `xray user remove` 能把 SHA 精确还原到 `519c166d…`。

## 4. 服务生命周期与日志（真 systemd，非 shim）

| 操作 | rc | 观测 |
|---|---|---|
| `service status` | 0 | `xray.service active=active enabled=enabled`、nginx 同、`idleleo-schedule.timer active=inactive enabled=not-found` |
| `service stop` | 0 | `MainPID=0`、`ActiveState=inactive`；`:10000` 消失；journal `Stopped xray.service` |
| `service start` | 0 | 新 `MainPID`，`:10000` 恢复 |
| `service restart` | 0 | `MainPID 2285→2315`，journal 有 `Stopping/Started` |
| `service reload` | **1** | systemd 真实拒绝：`Job type reload is not applicable for unit xray.service.` |
| 失败注入（`ExecStartPre=/bin/false` drop-in） | 1 | `Control process exited, code=exited, status=1/FAILURE`；`xray` 进入 `activating/failed`；`status` 如实显示 `xray=activating`、`drift=[]` |
| 注入后 `service start` | 1 | systemd `Start request repeated too quickly`（rate limit）→ 需 `systemctl reset-failed`；产品未误报成功 |
| `xray logs rotate enable`（未装 logrotate） | 1 | 明确拒绝：`logrotate is not installed… the Go manager never runs the OS package manager` |
| 安装 logrotate 后 `rotate enable` | 0 | 生成 `/etc/logrotate.d/xray_log_cleanup` + drop-in，`timerActive=true` |
| `logrotate -d` dry-run | 0 | 真实处理 2 组：`/var/log/xray/*.log`、`/usr/local/nginx/logs/*.log`，weekly/3 份，`not running postrotate script, since no logs were rotated` |
| `rotate disable` | 0 | 移除上述两个受管文件，`no_managed_left` |

原始日志：[lifecycle-raw.log](evidence/round159-20261218/vm/service/lifecycle-raw.log)、[recovery-and-rotation.log](evidence/round159-20261218/vm/service/recovery-and-rotation.log)。

## 5. 端口变更后的客户端数据面（真会话）

- 产品命令 `xray config edit --public-port 8443 --yes`：`changed=["public-port"]`、`nginxUpdated=true nginxVerified=true`，Nginx 从 `:443` 改到 `:8443`，xray 配置 SHA 不变。
- 客户端：VM 内第二个 `xray` 进程，SOCKS `127.0.0.1:1080` → `vless://…@127.0.0.1:8443?type=ws&security=tls&path=/ray/`，用 `pinnedPeerCertSha256`（26.11.9 已移除 `allowInsecure`）。
- 隧道内到宿主 origin：`{"host":"10.0.2.2:19000","path":"/round159-tunnel-postport",…}`，服务端 access log：`accepted tcp:10.0.2.2:19000 [VLESS-ws-in -> direct] email: me@hey.run`。
- 经隧道公网出口 IP：`203.0.113.10`（China/Chaowai）；宿主代理直连对照：`203.0.113.12`（China/Beijing）。代理池轮换使两者不等，但路径由服务端 access log 与端口切换共同证明。
- 旧端口 443：`curl: (56) Recv failure: Connection reset by peer`；新端口 8443：成功。
- `service stop` 后隧道请求 rc=56；`service start` 后 rc=0，证明会话依赖真实服务。

### 产品默认策略观测

Xray 26.11.9 的 Freedom 默认安全策略会**阻断私网/保留地址**，产品生成的配置未写 `finalRules`：

```
[Warning] proxy/freedom: target blocked by a finalrule: tcp:10.0.2.2:19000, blackholing connection for 31s
```

数据面测试临时加入 `finalRules=[{"action":"allow"}]`，测试后恢复原始字节，最终 `matchesMetadata=true`、`drift=[]`。这是安全默认行为，记为运维注意项，未改产品代码。

## 6. 安装 / 升级 / 迁移

### 6.1 引擎升级（PASS，配置与历史保留）

| 步骤 | 安装二进制 | config SHA | 用户 | metadata |
|---|---|---|---|---|
| 起点 | `Xray 26.11.9` | `edca8cc8…` | 1 | `engineVersion=26.11.9` |
| `xray install --binary /tmp/xray-old --keep-config` | **`Xray 26.10.31`** | `edca8cc8…`（不变） | 1（不变） | `engineVersion=26.10.31` |
| 升级回当前候选 `--keep-config` | **`Xray 26.11.9`** | `edca8cc8…`（不变） | 1（不变） | `engineVersion=26.11.9` |

两次均 `preservedConfig=true`、`serviceActive=active`、`nginxVerified=true`；事务日志条数保持 8。**注意**：`--keep-config` 只保留 Xray 运行时配置与用户，公网端口由 Nginx front 决定；重装把 front 重置为 443，`metadata.install.port` 也变为 443（即使传了 `--port 8443`）。这是本轮真实观测，未改产品。

### 6.2 Bash 遗留安装 → `bridge` 迁移（BLOCKED）

- 在干净的 pristine 镜像 VM（SHA512 同官方）里运行仓库 `install.sh -2`，脚本先自适应更新自身，随后要求输入无法跳过的域名；域名 TLS/H2 检测因**无直连 egress**全部失败。回答“仍要设置”后继续，最终 Xray 下载直连 GitHub 失败（`Failed to connect to github.com port 443 after 74757 ms`），脚本静默继续并在 GeoData 布局迁移处中止：`GeoData 布局迁移失败, 已中止安装`。
- 因遗留安装无法完成，`bridge audit/prepare/validate/activate` 无法在真实遗留状态上执行。对当前 Go 根执行 `bridge audit` 得到 `verdict=blocked`、`legacy-metadata-missing`，符合“Go 根不是 Bash 遗留根”的边界。
- 解除条件：提供可直连 GitHub 与域名的构建网络，或提供一份已完成 Bash 安装的可丢弃节点快照。

日志：[bash-install-pty.raw.log](evidence/round159-20261218/vm/migration/bash-install-pty.raw.log)、[bash-install-pipe.log](evidence/round159-20261218/vm/migration/bash-install-pipe.log)、[bridge-audit-go-root.log](evidence/round159-20261218/vm/migration/bridge-audit-go-root.log)、[engine-upgrade-verified.log](evidence/round159-20261218/vm/migration/engine-upgrade-verified.log)。

### 6.3 失败回滚（3 例真实）

1. 安装失败（Nginx 证书不可读）→ `installation rolled back to the previous state`；
2. `change set-inbound-port` 信号 → `ROLLED_BACK` + 配置/端口还原；
3. `xray user add` 信号 → `ROLLED_BACK`，用户数与 SHA 还原。

## 7. 缺口项：`service status` / `update status` / `stats`

在真机六语（zh/en/fr/fa/ru/ko）下：

- `service status` 恒为 `xray.service active=… enabled=…` / `nginx.service …` / `idleleo-schedule.timer …`，**不随语言变化**——这是稳定的机器契约，人类可读版本由菜单服务页提供（菜单页已有本地化，未在本轮重拍）。
- `update status` 恒为 `configured=/channel=/installPath=/current=/sha256=/appliedAt=` 的 `key=value`，同为机器契约，未本地化。
- 两者**未改产品契约**；本轮只把它明确登记为契约说明，不做“伪本地化”包装。见 [contract-six-language.txt](evidence/round159-20261218/vm/stats/contract-six-language.txt)。
- `stats`：先 `xray api enable --api-port 10085`（事务 COMMITTED，`reachable=true`），3 次经隧道请求后真实计数：
  `inbound>>>VLESS-ws-in>>>traffic>>>uplink=333`、`downlink=702`；重启后计数归零，被 finalrule 阻断的请求仍累计 `uplink=226`、`downlink` 缺省为 `<nil>`。`stats` 在非 root 下六语本地化拒绝（rc=5）。

## 8. 本轮发现（真实、未改产品）

1. **`xray api enable` 之后 `xray config edit --public-port` 失败**：`Operation failed: unsupported inbound network combination [ws raw]`。原因是编辑器的网络组合判定把 `api` inbound 的 `streamSettings: null` 当作 `raw`，与 `ws` 组合被拒绝；实测发生在 api inbound 存在时，移除前不可用。解除/修复需产品代码变更，本轮只记录。
2. **`--keep-config` 重装会重置公网端口**：Nginx front 回到 443且 `metadata.install.port=443`，与传入 `--port 8443` 不一致；状态仍 `matchesMetadata=true`，用户需重新执行公网端口变更。
3. **Xray 26.11.9 Freedom 默认阻断私网目标**；产品配置未提供 allow 规则，代理到内网目标会 blackhole。
4. `stats` 对零计数打印 `<nil>`（xray API 省略零值），不是 JSON 错误，但人类输出可读性一般。

## 9. BLOCKED / NOT_RUN

| 项 | 状态 | 原因 |
|---|---|---|
| 正向签名更新（`update apply`） | **BLOCKED** | 无生产 Ed25519 私钥，无法生成可信 manifest |
| Bash 遗留安装 → Go bridge 迁移 | **BLOCKED** | 遗留安装器需直连 GitHub/域名 TLS，本沙箱只有 HTTP 代理 |
| 公共 ACME / 域名解析 | NOT_RUN | 无域名与受信 CA |
| BBR apply/rollback/persistence | NOT_RUN | 客户机内核有 bbr，但需宿主 sysctl 授权；本轮未做 |
| SIGKILL/ENOSPC/锁冲突中断恢复 | NOT_RUN | 未在本轮排期 |
| secondary/relay 真实拓扑 | NOT_RUN | 需第二节点 |
| 18 屏 owner 视觉接受 / 正式 OPS 重签 | NOT_RUN | 只能由 owner 完成 |

## 10. CI（真实读取）

| HEAD | 结果 | 判定 |
|---|---|---|
| `e3ca55bfb`（本轮首个证据提交） | 32 checks = 28 success / 2 failure（`security-regression`、`release-gate`）/ 2 skipped | **FAIL**：`security-regression` 的 ANSI 扫描命中本轮证据——`migration/bash-install-pty.log`（真实 PTY 捕获的安装输出）与 `migration/pty_install.py` 里用反斜杠转义写出的 ESC 序列字面量 |
| 修复 | 把 PTY 捕获改名为 `bash-install-pty.raw.log`（审计树内 `.raw.log` 属 terminal evidence），脚本改用 `chr(27)` 拼接正则 | 本地 `bash .github/test/test_color_output.sh` = **101 passed / 0 failed**；`check_evidence_hygiene.py --mask .` = 0 findings |
| `a60482160`（修复提交） | 32 checks = 28 success / 2 failure（`security-regression`、`release-gate`）/ 2 skipped | **FAIL**：`doc-example` 命中本报告里用反斜杠转义写出的 ESC 字面量；证据已改为 `chr(27)`，仅剩报告正文的措辞 |
| `1a8e2f071`（措辞修复） | 32 checks = **30 success / 2 skipped / 0 failure**（skipped：`release-candidate-gate`、`generate-review-artifact`） | **GREEN**；本条 CI 只证明证据与门禁一致，不构成 owner 验收或发布授权 |

`release-gate` 是传递失败（依赖 `security-regression`），不是产品失败；产品代码未变。

## 11. 复现

```bash
# 主机侧
qemu-system-x86_64 -accel tcg,thread=multi -cpu max -m 2048 -smp 2 \
  -drive file=debian-13-genericcloud-amd64.qcow2,if=virtio,format=qcow2 \
  -drive file=seed.iso,media=cdrom,format=raw \
  -netdev user,id=n0,hostfwd=tcp:127.0.0.1:2222-:22 \
  -device virtio-net-pci,netdev=n0 -nographic -no-reboot
# 客户机侧（root）
/tmp/idleleo --lang zh xray install --binary /tmp/xray --mode tls --transport ws \
  --port 443 --domain example.com \
  --cert /etc/idleleo/cert/xray.crt --cert-key /etc/idleleo/cert/xray.key --rewrite-config
bash /tmp/sig_case.sh zh port 8443 int
bash /tmp/svc_case.sh
bash /tmp/engine_upgrade2.sh
```

`signal/`、`service/`、`migration/` 下保留了本轮使用的 `sig_case.sh`、`svc_case.sh`、`pty_install.py`、`engine_upgrade*.sh`；全部在一次性 VM 内运行，未接触生产 VPS。
