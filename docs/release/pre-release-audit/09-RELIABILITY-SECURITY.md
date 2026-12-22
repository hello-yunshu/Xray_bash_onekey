# 09 — 可靠性与安全审计


> **2026-12-22 独立复核补充**：新增 P1 `SEC-01`（Nginx 组件发布清单无 Ed25519 验签，`internal/nginx/artifact.go:230-258,288-307`）及 P2 SEC-02..12；本轮已修 SEC-05..10（DNS hook 校验、路径注入、证书路径、备份恢复权限、组件重启回滚、下载重定向降级），其余 SEC-01/02/03/04/11/12 与 P3 SEC-13..24 未修。详见 `evidence/round-20261222/audit-security.md` 与 `16-INDEPENDENT-REAUDIT-20261222.md` §2.1/§3。

> 角色：独立安全/可靠性审计（F 角色源码+沙箱验证）与本轮集中修复复测。完整问题表见 `evidence/review-issues.md`；实测 `evidence/scenario.json/.txt`、`evidence/fix-tests.txt`、`evidence/perf.json`（失败回滚）。
> 环境限制：容器内 uid=1000 + sudo，无 systemd/nginx/Docker/真实 fail2ban/netfilter；未触碰生产服务器、未使用生产签名私钥。

## 1. 本轮已修复的安全/可靠性缺陷（提交 `17453135c`）

1. **非法监听地址**：`xray generate --listen not-an-ip` 现在 rc=2 且零写入（此前 rc=0 生成坏配置；Bash 会校验）。`validListenAddress` 仅接受 IPv4/IPv6 字面量，拒绝域名、带 zone、括号异常。
2. **证书成对校验**：仅 `--cert` 或仅 `--cert-key` 被拒绝（rc=2 零写入），避免生成指向默认 key 的错误 Nginx 配置。
3. **Reality shortId 熵对齐**：自动生成从 4 字节（8 hex）改为 8 字节（16 hex），与 Bash `openssl rand -hex 8` 一致。
4. **分享链接拓扑泄露/错误**：Reality 额外传输（ws/gRPC/xHTTP/ws+xhttp）分享不再继承 Reality 公共端口/security，改为自身端口 + `security=none`；raw 主入站保持 reality + 安装端口。`ApplyShareMetadataDefaults` 有 3 组单测。
5. **重装 adopt 拓扑丢失**：`classifyConfig` 支持 Reality/TLS/None 的 ws+xhttp 与 multi 组合，重装不把 transport 退化为 raw。
6. **`--` 确认绕过**：`hasFlag`/`flagValue` 遇裸 `--` 停止扫描；`xray logs clean -- --yes` 实测 rc=2 仍要求 `--yes`；单测 `TestDoubleDashStopsFlagScanning`。（注：仅对使用 `hasFlag` 的确认有效；`backup restore` 本身未实现确认，另列 P1。）
7. **备份恢复跨文件系统失败**：`applyRestoreFile` 遇 EXDEV 自动回退为同目录临时文件（0600）+ sync + close + rename + 删除源；非 EXDEV 错误不吞，保留故障注入语义；单测 `TestMoveRestoreFileFallsBackAcrossFilesystems`。
8. **恢复 Nginx 校验路径**：仅当托管 Nginx 二进制存在时执行 `<root>/usr/local/nginx/sbin/nginx -t -c <root>/usr/local/nginx/conf/nginx.conf`，避免误用宿主机 `/usr/sbin/nginx` 或对沙箱 root 误校验。
9. **ACME 账号交接路径**：bridge 目标从 `etc/idleleo/acme/acme/account.*` 修正为 `etc/idleleo/acme/account.*`，防止原生 ACME 读取不到迁移账号；`internal/backup` 同步纳入 `etc/idleleo/acme`、`etc/idleleo/schedule`。
10. **菜单 40 列溢出**：warning/muted 行自动换行，216 例 PTY 0 溢出。
11. **Docker 状态卷**：镜像/Compose 补 `/etc/idleleo/{v1,acme,alerts,schedule,backup}`、`/var/lib/idleleo`（静态，未构建）。
12. **ws+xhttp 传输**：支持 Bash 菜单 4 组合（TLS/None/Reality），减少迁移时功能缺失与错误拓扑。

## 2. 权限、文件保护与敏感数据

| 检查项 | 结果 | 证据 |
|---|---|---|
| 生成运行配置权限 | 0600（场景安装后 stat 验证） | `evidence/scenario.json` `configMode=0o600` |
| 备份归档/事务 journal | 0600（源码 `transaction.go:103`、`backup.go`；单测/沙箱） | `internal/backup`、`go-test.txt` |
| 备份路径安全 | 清单+SHA256+路径白名单+拒绝符号链接/设备（单测） | `internal/backup` 单测；篡改 verify rc=1 |
| 非法输入零写入 | 非法 listen、缺 cert 对、重复 email 拒绝且不写目标文件；decoy 非托管根记录 lstat 失败/rc=1；`logs clean -- --yes` rc=2 且配置仍存在（`configStillPresent=true`） | `scenario.json`；`fix-tests.txt` |
| 密钥脱敏 | Reality 私钥不明文打印（分享只含公钥/URI）；`--private-key-file` 避免 argv 暴露；EAB/TSIG 相关注释与单测存在（本轮未逐项复跑） | 源码/单测；`03` |
| 自定义证书保护 | **未通过**：不自动写 `.user-managed`，续期/调度可能覆盖用户证书（`internal/cli/cert.go:183,411`、`schedule.go:791`） | O-01，P1 阻断 |
| 证书权限分层 | 目录 750 / key 640 / `root:idleleo-nginx` 逻辑存在；真实 host 未验证 | T13，UNVERIFIED |
| 恢复权限下限 | **不足**：恢复不强制对敏感文件重加固下限（仅保留/恢复记录 mode） | O-08，P1 |
| 备份确认 | **不足**：`backup restore` 无 `--yes` 确认 | O-08/M17，P1 |
| 下载/更新信任根 | Go 自更新 Ed25519 清单+sha256/size 逻辑与单测存在；真实签名发布未验证；Bash 侧 release manifest 未验证；Rill pin 组合不一致 | GO05/T02/W15，UNVERIFIED/P1 |
| 沙箱/容器写入 | `--root` 需 `.idleleo-phase01-sandbox` marker；`--container` 写入门禁与容器检测存在；容器内真实验证未做 | 源码/场景；R01–R03 UNVERIFIED |

## 3. 事务、锁、回滚与失败处理

- **事务性变更**：安装/用户/端口/配置编辑/恢复均有预写 journal/snapshot、失败回滚与恢复命令；本轮实测失败回滚：`user add --validator /bin/false` 10 次，rc=8，配置 SHA 前后一致（`evidence/perf.json` failure_rollback，中位 36.4ms）。
- **更新锁**：`/run/lock/idleleo-update.lock`、`idleleo-hot.lock` 等互斥锁存在；真实并发/崩溃场景仅单测。
- **备份恢复事务**：EXDEV 回退 + 非 EXDEV 错误透传；恢复失败保留快照并可由 `backup recover` 回滚（单测覆盖）。
- **部分失败/退出码**：场景中 `stats` rc=3（未配置）、`user add` 重复 rc=2、篡改 verify rc=1、非法 listen rc=2、`logs clean -- --yes` rc=2；JSON 输出在失败时仅输出安全字段（如 `writeJSONNoExit`）。
- **未验证**：真实断电/进程 kill 崩溃恢复、systemd 重启持久化、Nginx reload 失败回滚、ACME 失败保留旧证书在真实 CA 上的表现（单测/F12 历史证据非本 head）。

### 3.1 信任面与命令执行补充（本轮未修复/需关注）

- **DNS-01 `exec` 钩子**：`xray cert issue --challenge dns-01 --dns-provider exec` 会按用户配置执行外部 `present/cleanup` 命令并传 FQDN/TXT 值；属显式本机管理能力，但存在参数经进程表/日志暴露、钩子路径被篡改即命令执行的风险。源码保留 hook 超时/失败保留旧证书逻辑与脱敏单测，但本轮未做真实钩子权限/进程参数泄露验证（13 L-09）。
- **`--root` 沙箱 marker / `--container` 检测**：marker 文件（`.idleleo-phase01-sandbox`）是写入放行条件之一；若攻击者已能写目标根目录即可伪造 marker，因此它只防误操作而非安全边界。`--container` 依赖运行时检测/显式标志，真实容器内权限降级与写入门禁本轮未验证（R01–R03/13 L-06）。
- **私钥/敏感值**：Reality 私钥仅在生成结果/配置内，分享 URI 不包含私钥；EAB HMAC/TSIG secret 相关测试存在，但日志/错误路径脱敏未做全量动态扫描（依赖 `testdata`/单测）。

## 4. 开放安全/可靠性风险（不得计为通过）

- **P1（发布阻断）**：自定义证书被覆盖风险（O-01）；Rill pin/trust 与卸载两阶段协议缺失（O-07）；备份范围不含 Nginx/二进制/unit/cron/scripts + restore 无确认/权限下限（O-08）；默认固定路径指纹（O-09）；自动更新仅 Go（O-10）；stats 缺失（O-03）；Reality 每用户 shortId/spiderX 缺失（O-04）；UUIDv5 缺失（O-05）；首启向导/RillML 缺失（O-02/O-06）；Nginx/SNI Guard 真实部署未验证（O-12）。
- **P2**：bridge audit 项目外 fragments 误判待验证（O-13）；GeoData 迁移/版本校验（O-14）；fail2ban 模块/自定义规则缺失、流量拦截仅 cn/卸载残留（O-15）；Docker/真实服务/内核/公网 ACME/Rill 真运行时等未验证（O-16）。
- **P3**：Go 1.27.4 vs 画像 1.23 基线差异（O-17）。
- 结论：**无 P0（未发现直接可被远程利用的默认配置注入/RCE/明文密钥泄露）**；但存在多项 P1 数据保护/供应链/迁移缺口，不能宣布安全验收通过。
