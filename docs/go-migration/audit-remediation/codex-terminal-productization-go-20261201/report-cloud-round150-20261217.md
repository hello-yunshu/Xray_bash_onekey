# Round150 云端报告：CI 对账、能力探测与沙箱真实写路径

- 日期：2026-12-17
- 授权分支：`work/go-hardening-parity-20261119`
- 产品代码：`8c36c7794b1de73f10088b73b29aa4a6bc503ef9`（自该提交起 `cmd/`、`internal/`、`go.mod`、`go.sum` 无差异）
- 候选二进制：`idleleo-r149-dynamic-v2` / `9e98ee60ef143c8e80ba8a542ea29751759dfbc991b9204226d6a87209f7eee6`
- 总体状态：**NO_GO / OPEN，RELEASE_AUTHORIZED=NO**

## 1. 上一轮两个 HEAD 的真实 CI

| HEAD | 真实结果 | 判定 |
|---|---|---|
| `0fac0999d`（CI 归档提交） | 32 checks = **17 success / 13 cancelled / 1 failure（`release-gate`）/ 1 skipped**；Test Install run `50072018359` = 10 success / 13 cancelled / 1 failure，run conclusion `cancelled` | **INCONCLUSIVE**：13 个作业（含必需门禁）被随后 `ee9c2bb38` 的推送按并发策略取消，`release-gate` 为传递失败。不是产品代码失败，因此**无需最小修复**；原始快照保留 |
| `ee9c2bb38`（收尾记录提交） | **已完成**：32 checks = **30 success / 2 skipped / 0 failure**；Test Install run `50074164157` = **23 success / 1 skipped（`release-candidate-gate`）/ 0 failure**；`generate-review-artifact` 同样 skipped | **GREEN**（skipped 两项不计 PASS） |

快照：`evidence/round150-20261217/ci-head-0fac0999d-check-runs.json`、`ci-head-0fac0999d-test-install-jobs.json`、`ci-head-ee9c2bb38-check-runs.json`、`ci-head-ee9c2bb38-test-install-jobs.json`。

## 2. 能力探测：阻断原因与精确解除条件

脚本与原始日志：`evidence/round150-20261217/probe_capabilities.sh`、`capability-probe.log`。

关键更正与事实：

- **本机确有免密 root**（`sudo -n id -u` = 0），此前"仅非 root"的结论不完整；但 root 的 `CapEff/CapBnd = 0x00000000a80425fb`，**bounding set 不含 `CAP_SYS_ADMIN`**，仍无法 mount 或运行 dockerd。
- PID 1 为 `tini`，`/run/systemd/system` 不存在，`systemctl is-system-running` = `offline`，无 user bus → 真实 systemd 服务生命周期不可执行。
- 无 docker/podman/nerdctl/buildah/crun/runc/conmon/newuidmap/slirp4netns/debootstrap/proot/chroot/qemu；apt 源仅 `main`、可用包 709 个，`podman`/`docker.io`/`uidmap`/`crun`/`debootstrap` 均无候选；安装尝试 rc=100。网络可出（Debian 镜像 200），但没有 Xray/Nginx 制品或 systemd 载体。
- `unshare -r` 可用（`max_user_namespaces`=7504），但缺少 rootfs、容器运行时与 systemd，无法据此构造真实节点。

**精确解除条件**：提供 (a) root + systemd PID1 的一次性 VM/云主机，或 (b) 具备 `CAP_SYS_ADMIN` 的容器运行时（Docker/privileged），并允许获取 Xray/Nginx 制品；或 (c) 已装好实例的一次性节点 + SSH 凭据（本轮无凭据）。上述任一满足即可重跑 P0-B、P1-A 与 P1-C 的实机部分。

## 3. 本轮新增真实业务证据：沙箱写路径矩阵

`evidence/round150-20261217/write-path/matrix.json`，判定 **PASS（10/10 组，0 失败）**：

- **备份恢复（六语 zh/en/fr/fa/ru/ko）**：真实执行 `backup create --json` → `backup verify` → 删除 config → `backup restore` → `verify --json` → `recover --dry-run`。archive 权限 0600、文件数 >0、`preBackup` 实际生成、被删 config 按原文恢复；每例记录 argv/rc/输出/脱敏路径/root 前后快照与 `changedPaths`，非交互输出无 ESC。
- **用户（zh/en）**：真实 `xray user add` → `user list --json` → `user remove` → 再 list；新增用户可见、移除后消失；配置语义恢复（产品写回会重排 JSON，`configByteIdentical=false` 已如实记录）。
- **公开端口（zh/en）**：真实 `change set-inbound-port` 443→8443→443，配置端口真实变更并改回，语义恢复。

边界：sandbox root 上产品按设计跳过 service restart/unit rebuild（stderr 有明确 warning）；**无 systemd unit、无监听器、无 Xray/Nginx 进程、无客户端数据面**，不是实机节点；`key=value`/JSON 是稳定机器契约，不宣称六语界面文案。

## 4. P1-B 七类覆盖（本轮口径）

| 类别 | 判定 |
|---|---|
| 用户 | SANDBOX_REAL_WRITE_PASS（zh/en） |
| 公开端口 | SANDBOX_REAL_CONFIG_CHANGE_PASS（zh/en，无监听器/无客户端） |
| 备份恢复 | SANDBOX_REAL_ROUND_TRIP_PASS（六语真实文件操作，无服务重启） |
| 安装/迁移、证书、服务/日志、更新 | NOT_RUN（分别需 systemd、公共 CA/域名、systemd、受控签名制品与调度） |

D2-07 / D2-13 仍 OPEN；P0-B 实机首页、P1-A 事务阶段信号、P1-C 健康节点动态输出仍 BLOCKED（原因同第 2 节）。

## 5. 门禁与状态

- 最终暂存后复跑：颜色扫描、隐私扫描（见提交前日志与 `gates/` 记录）。
- 未合并 main、未打 tag、未发布、未接触生产 VPS。
- 状态：**NO_GO / OPEN；RELEASE_AUTHORIZED=NO；Goal 保持 active**。

## 6. 下一动作（需用户再次授权）

1. 读取本轮收尾提交与 `ee9c2bb38` 的真实 CI 最终结果；失败则保留原始日志并最小修复。
2. 资源满足第 2 节解除条件时，优先 P0-B 实机双用户 TLS+WS 六语首页，其次 P1-A 事务阶段信号与 P1-C 健康节点动态输出。
3. 继续在沙箱可执行范围内补 P1-B 未覆盖类别中不依赖 systemd 的部分（如证书所有权保护、更新预检只读路径），并维持 NOT_RUN 分类。
4. owner 18 屏视觉签收与正式 OPS 重签未取得，不由云端 Agent 自行批准。
