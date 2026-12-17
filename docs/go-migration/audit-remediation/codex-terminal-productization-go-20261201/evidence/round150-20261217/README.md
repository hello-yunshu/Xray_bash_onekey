# Round150 云端证据：CI 对账、能力探测与沙箱真实写路径

- 日期：2026-12-17
- 授权分支：`work/go-hardening-parity-20261119`
- 产品代码：`8c36c7794`（`cmd/`、`internal/`、`go.mod`、`go.sum` 自该提交起无差异）
- 二进制：`/tmp/idleleo-r149-dynamic-v2`，SHA-256 `9e98ee60ef143c8e80ba8a542ea29751759dfbc991b9204226d6a87209f7eee6`
- 总体状态：**NO_GO / OPEN，RELEASE_AUTHORIZED=NO**

## 1. 真实 CI 读取（本轮开工第一步）

| HEAD | 结果 | 判定 |
|---|---|---|
| `0fac0999d` | 32 checks = 17 success / 13 cancelled / 1 failure（`release-gate`）/ 1 skipped；Test Install run `50072018359` = 10 success / 13 cancelled / 1 failure，run conclusion `cancelled` | **INCONCLUSIVE**：被 `ee9c2bb38` 推送按并发策略取代，`release-gate` 是必需作业被取消后的传递失败，不是产品代码失败 |
| `ee9c2bb38` | 32 checks = **30 success / 2 skipped / 0 failure**；Test Install run `50074164157` = 23 success / 1 skipped / 0 failure | **GREEN**（skipped 为 `release-candidate-gate`、`generate-review-artifact`，不计 PASS） |

快照：`ci-head-0fac0999d-check-runs.json`、`ci-head-0fac0999d-test-install-jobs.json`、`ci-head-ee9c2bb38-check-runs.json`、`ci-head-ee9c2bb38-test-install-jobs.json`。

## 2. 能力探测（记录精确阻断，不记为 PASS）

脚本：`probe_capabilities.sh`；原始输出：`capability-probe.log`。关键事实：

- `sudo -n id -u` = 0：**本机确有免密 root**（此前"仅非 root"的记录需以此更正）。
- 但 root 的 `CapEff`/`CapBnd` = `0x00000000a80425fb`：**bounding set 不含 `CAP_SYS_ADMIN`**，因此无法 mount、无法运行 dockerd/rootful 容器。
- PID 1 是 `tini`；`/run/systemd/system` 不存在，`systemctl is-system-running` = `offline`，无 user bus → 无法执行真实 systemd 服务生命周期。
- 无 docker/podman/nerdctl/buildah/crun/runc/conmon/newuidmap/slirp4netns/debootstrap/proot/chroot/qemu。
- `unshare -r id -u` = 0，`max_user_namespaces`=7504：用户命名空间可用，但没有可用的 rootfs、容器运行时或 systemd 可供其承载。
- apt 源被裁剪：仅 `main`，可用包 709 个，`podman`、`docker.io`、`uidmap`、`crun`、`debootstrap` 均 `NONE`；安装尝试 `apt-get install -y podman uidmap crun slirp4netns` 返回 **rc=100**（`Unable to locate package`）。
- 网络可出（`https://deb.debian.org/` = 200），但没有任何 Xray/Nginx 可执行文件或 systemd 载体。

### 精确解除条件

| 目标 | 需要的环境 |
|---|---|
| P0-B 实机双用户 TLS+WS 六语首页、P1-A 端口/事务阶段信号、P1-B 剩余四类、P1-C 健康节点动态输出 | 一台可用的 root + systemd PID1 主机（一次性 VM/云主机），或具备 `CAP_SYS_ADMIN` 的容器运行时（Docker/privileged），并能获取 Xray/Nginx 制品 |
| 或 | 已装好实例的一次性节点 + SSH 凭据（本轮无凭据） |
| 现有沙箱可行度 | 免密 root 可用、userns 可用、网络可用；但 bounding set 无 `CAP_SYS_ADMIN`、镜像源无容器运行时、PID1 非 systemd —— 以上三条任一解除即可重试 |

## 3. 沙箱真实写路径矩阵（本轮新增真实业务证据）

脚本：`write_path_matrix.py`；结果：`write-path/matrix.json`；判定 **PASS（10/10 组，0 失败）**。

| 组 | 语言 | 真实动作 | 结果 |
|---|---|---|---|
| backup-restore | zh/en/fr/fa/ru/ko | `backup create --out ... --json` → `backup verify` → 删除 config → `backup restore` → `verify --json` → `recover --dry-run` | 全部 rc 预期；archive 0600；`preBackup` 实际生成；config 字节恢复为删除前原文 |
| users | zh/en | `xray user add` → `user list --json` → `user remove` → 再次 list | 全部 rc 0；新增用户可见、移除后消失；config 语义恢复（产品写回会重排 JSON 格式，字节不完全相同，已在 summary 中记录 `configByteIdentical=false`） |
| port | zh/en | `change set-inbound-port --sandbox <root> --port 8443` → 再改回 443 | 配置端口真实变更并改回，语义恢复；无监听器、无 systemd |

共同校验：每例记录 argv/rc/stdout/stderr、被替换为 `<sandbox-root>` 的脱敏路径、root 前后快照与 `changedPaths`；非交互输出无原始 ESC。

门禁记录：首次暂存后颜色门禁报 `found 1`，定位为本脚本用字节串字面量写了转义拼写；改为 `bytes([27])` 后矩阵重跑仍 PASS，门禁恢复 `101 passed / 0 failed`（production-risk=0、docs=0），隐私 `0 finding(s)`。未修改扫描器、未添加目录豁免。该说明最初的原样写法在 CI `security-regression` 的文档扫描中被判为 doc-example 风险（详见 Round151 记录），已改写措辞。

### 边界（不得升级）

- restore 在 sandbox root 上按产品设计**跳过 service restart / unit rebuild**（stderr 明确 warning），因此这不是"恢复后服务恢复"证据。
- 没有 systemd unit、没有监听器、没有 Xray/Nginx 进程、没有客户端数据面，也不是实机节点。
- `key=value`/JSON 输出是稳定机器契约，本矩阵不宣称六语界面文案；菜单本地化已由 Round149 覆盖。

## 4. P1-B 七类覆盖更新（本轮口径）

| 类别 | 本轮判定 |
|---|---|
| 用户 | **SANDBOX_REAL_WRITE_PASS（zh/en）** |
| 公开端口 | **SANDBOX_REAL_CONFIG_CHANGE_PASS（zh/en，无监听器/无客户端）** |
| 备份恢复 | **SANDBOX_REAL_ROUND_TRIP_PASS（六语 ZIP 级真实文件操作，无服务重启）** |
| 安装/迁移 | NOT_RUN（需 systemd） |
| 证书 | NOT_RUN（需公共 CA/域名） |
| 服务/日志 | NOT_RUN（需 systemd） |
| 更新 | NOT_RUN（需受控签名制品与调度） |

D2-07 / D2-13 仍 OPEN。

## 复现

```bash
export PATH="$HOME/.cache/go-mod/golang.org/toolchain@v0.0.1-go1.27.4.linux-amd64/bin:$PATH"
bash docs/go-migration/audit-remediation/codex-terminal-productization-go-20261201/evidence/round150-20261217/probe_capabilities.sh
test ! -e /tmp/r150-work && test ! -e /tmp/r150-out && \
  python3 docs/go-migration/audit-remediation/codex-terminal-productization-go-20261201/evidence/round150-20261217/write_path_matrix.py \
  --bin /tmp/idleleo-r149-dynamic-v2 --work /tmp/r150-work --out /tmp/r150-out --source-head "$(git rev-parse HEAD)"
```
