# 13 — 剩余限制、未验证项与已确认裁决

产品代码提交：`3e95f7a67a6103c7ee4b046829c9a5a9ce7a9c31`（备份恢复权限/daemon-reload 修复），测试提交 `4af02b77136`；分支 `fix/final-deep-audit-20261224-closure`，已推送 PR #254（OPEN，未合并）。以下区分已关闭门禁、真实外部阻塞与用户已确认事项，不把未运行写成通过。

## 1. 已关闭门禁

- **GATE-01（DEF-D-001）已关闭并在最终代码提交重跑（2026-12-24，.223 Ubuntu 26.04.1 LTS，真实 systemd PID 1）**：F01–F28 `28/28 PASS`（含当前 20 个 P0；历史 P0 17/17 为旧口径），L0 `83/83 MATCH`（Bash oracle v3.3.7 固定提交），Go real-root change acceptance `8/8 PASS`。最终验收制品 `idleleo` SHA256 `5022185f5aef746f589f1a6e2ebf52d95b9144cf53de94b32eeded913f9199f3`（产品源码提交 `3e95f7a67`），Xray v26.11.9 SHA256 `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`；完整日志与逐项证据见 `closure-evidence/real-systemd-223-final/`（每个 `run.json` 绑定最终 commit 与二进制 SHA）。前序 `313acefcb` 验收留痕保留在 `real-systemd-223/`。
- **GATE-02（DEF-E-001）已关闭（2026-12-24，`.87` WSL2 内 QEMU/KVM 独立 Ubuntu 24.04.5 x86_64 VM，真实 systemd PID 1）**：完成 Bash v3.3.7 安装 → 迁移前快照 → Go `--keep-config` 迁移 → `backup create/verify` → `backup restore` → 回滚迁移前快照 → 二次 Go 迁移幂等重跑。UUID `f76cd161-0732-5adc-9d85-303d38d71ddc`、端口 443、配置与服务连续；`install_config.shell_version` 3.3.7→`0.3.0-rc.3-closure`→3.3.7→`0.3.0-rc.3-closure`；`metadata.Install` 快照保留。首轮真实复测发现并修复 `backup restore` 将 0640 Xray 配置强制为 0600、未 daemon-reload 导致 `User=xray` 启动失败（`3e95f7a67`，回归 `TestRestoreFileModeNeverWidensSensitiveFiles`、`TestRestorePreservesXrayConfigGroupRead`）；修复后复测 xray active。证据 `closure-evidence/gate02-vm87/`，验收二进制 SHA256 `5022185f5aef746f589f1a6e2ebf52d95b9144cf53de94b32eeded913f9199f3`。**环境偏差说明**：用户点名 `.223`，但 `.223` 根盘仅余约 773MB、无法容纳 cloud image VM，故独立 VM 建在 `.87`（WSL2 KVM）；未复用 `.223` 宿主根环境。
- **GATE-03（DEF-D-002）已关闭（2026-12-24，.223 本机 Docker Pebble 隔离 ACME v2 CA）**：`result=PASS passed=51 failed=0`，覆盖 EAB 必需/拒绝、HTTP-01 签发、DNS-01 wildcard 签发、续签 skip/force、续签失败保留旧证书对；未使用生产 CA 凭据、未连接生产服务器。证据 `closure-evidence/acme-local-pebble/`。

## 2. 真实外部阻塞/待完成

| ID | 级别 | 现状 / 影响 | 已尝试证据 | 最小人工操作 |
|---|---|---|---|---|
| GATE-05（最终 CI） | P1 门禁 | **已关闭（`ecfc5f5c4` 上全部关键 workflow success，PR #254 OPEN 未合并）**：Test Install `51568804001`、production parity `51568804005`、real-root `51568804008`、parity stage `51568803994`、preview qualification `51568803997`、Go CLI catalog（go-i18n）`51568804044`、Privacy Guard `51568804095`；`recompute_stats.py` 本地 `MATCHES`；早期 F14 downgrade 夹具已由 `4af02b771` 改为 `0.0.0-0` | PR #254 checks；`ecfc5f5c4` 证据 | 最终文档提交触发的新一轮 PR checks 仍需在结束时确认 success；不得合并 PR |
| GATE-04（DEF-F-001） | P1 外部运维 | 线上 `v2026.12.22.7918` manifest Ed25519 验签通过且资产 SHA256 与 SHA256SUMS 一致；未来持续有效签名取决于外部仓库流水线，属于外部发布流水线职责，建议发布前门禁重跑 | `closure-evidence/sec01-live/verify.log`、`release-manifest.json`、`SHA256SUMS` | 外部发布流水线保持签名步骤；每次发布前重跑 `preflight_manifest_signature.sh` 并比对 SHA256SUMS，或增加外部监控门禁 |
| arm64 完整运行验收 | 环境（QEMU TCG 性能） | **部分完成**：`.87` WSL2 QEMU `virt` aarch64（TCG `-cpu max`，Ubuntu 24.04.5，4 vCPU/3GB）上最终制品 SHA256 一致，`idleleo --version`、`zh/en --help`、`recover -h` 通过；进一步沙箱/恢复执行在纯 TCG 下超时无响应，完整 F01–F28/安装/迁移未运行 | `closure-evidence/arm64-qemu-87/{smoke.txt,summary.md}`；arm64 制品 SHA256 `0a4e05fe…` / recover `5274d783…`（仅原生二进制冒烟，非完整功能验收） | 在 arm64 实机或 KVM/硬件加速 QEMU 完成完整 F01–F28、安装与迁移验收；在此之前生产 GO 保持 NO-GO，不得宣称完整 arm64 功能通过 |

## 3. 用户已确认事项（非阻塞）

- **ISSUE-02 / F25**：用户 2026-12-24 明确确认接受“不执行未固定远端 `tcp.sh`，改为本地、显式 `--confirm`、事务式 sysctl/BBR 配置与失败回滚”的安全语义差异。矩阵 `C-053` 记录为 `INTENTIONAL_DIFFERENCE`（`Decision Ref=USER-APPROVED-20261224`），`F25_test.py` 80/80 通过；未自行扩大批准范围。
- **F20**：Fail2ban 安装已补齐真实 root 自动/可选系统包安装（`--no-install-package` 可关闭），不再弱于 Bash 正常安装流程。

## 4. 其他未完成/未覆盖（非阻塞但如实记录）

- **性能对比**：仅完成 Go `--version` 启动 20 次采样（中位 33.91 ms）与制品数据；Bash 安装器无 `--version`，未做同机端到端安装/配置生成/状态查询对照，见 `10-PERFORMANCE.md`。
- **PTY**：6 语言 × 6 宽度 36 例 + 2 降级例 + 已安装态 24 例已覆盖；未逐组合截图 6 语言已安装态全部页面。
- **历史审计文件**：`docs/release/pre-release-audit/01..19` 与 `final-deep-audit-20261222/` 未改动。

## 5. 实测覆盖率补齐后的剩余边界（2026-12-24，分支 `fix/final-deep-audit-20261224-measured-coverage`）

- **矩阵静态推断 0**：297 条原静态推断均已在隔离环境实际运行并转为实测，适用项覆盖率 447/447 = 100.0%，证据 `closure-evidence/measured-coverage-20261224/<ID>.log`（均绑定 `eb23164f5`）；未发现仍无法测得的矩阵项。此前列出的 arm64 完整运行验收、GATE-04 外部持续签名等真实环境/外部发布边界仍按原表保留，不因本轮隔离实测而宣称关闭。
- **隔离模拟边界（如实界定）**：探针在临时 root 与私有用户/挂载/网络命名空间中运行；systemd 生命周期用隔离 fake `systemctl` / 真实 unit 文件检查，logrotate 用隔离 fake、`iptables-save` 用转调真实 `iptables -S` 的 shim、ACME 用本地 Pebble 测试 CA、公网 IP 用本地 HTTPS echo fixture、证书和 DNS 使用测试域名与测试证书。未修改宿主机真实系统配置、未占用真实生产端口、未连接生产服务器、未使用生产 CA 凭据或付费云资源。需要真实 systemd/VM/Pebble 的历史验收证据见 `real-systemd-223-final/`、`gate02-vm87/`、`acme-local-pebble/`。
- **C-253 措辞与实现边界**：矩阵 Feature/Go Behavior 历史写“DNS 解析（DoH）/DoH 解析（miekg/dns vendor）”，本轮探针 `C-253.log` 实测证明的是系统 `net dns` 双栈解析（`resolved4/resolved6/mode=dual`）以及生成配置含 DoH 上游 `https+local://dns.google/dns-query` 等字段；未发现产品缺陷，也未因此改动 Result 或新增已批准差异。若需要把“DoH resolver 行为”作为独立差异裁决，应由用户另行确认，本轮不自行扩大批准范围。
- **验证脚本边界**：297 条实测由主 agent 在隔离环境统一编写并执行 `run_measured_probes.py`，每条保留真实命令/退出码/输出；原任务若要求多子 agent 独立分片，其“子 agent 声明”未作为通过依据，主 agent 已独立逐条重跑复核（`PASS=297 FAIL=0`）。
