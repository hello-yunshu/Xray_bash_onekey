# arm64 原生环境补验总结（2026-12-28）

本目录把 `final-deep-audit-20261224` 中因 QEMU TCG 软件模拟过慢而降级为 **PARTIAL** 的 arm64 验收，改在 Apple M5（arm64）宿主机的 OrbStack 原生 arm64 Ubuntu 24.04 环境中重新执行。验证对象为仓库 `main` 提交 `0d3bb445af87f0230f3c0193e17982c3cb6d6572` 的源码构建制品（版本 `0.3.0-rc.3+arm64-audit.20261228`，Go 1.27.4），Bash 基线为 `v3.3.7`（`380175139a0cae4bcad6f4ce4e0bd3b9006a87fc`）。

## 1. 结论

- **原生 arm64 执行路径本身可用**：旧 PARTIAL 的直接阻断（`systemctl daemon-reload` 52.7–79.8 s 超 30 s 硬超时）未再出现；原生 arm64 VM 实测 `daemon-reload` 为 46–48 ms，真实 root `backup restore` rc=0、8 个文件恢复、xray 保持 active。
- **arm64 覆盖面已补齐**：F01–F28 `28/28 PASS`、L0 `83/83 MATCH`、real-root `8/8 PASS`、真实 root 备份/校验/恢复 rc=0、防火墙 `FIREWALL_CHECKS_OK`、fail2ban `ALL_FAIL2BAN_CHECKS_PASSED`、用户态断言 `NATIVE_ARM64_USER_EQUIV_OK`、真实 Xray 26.11.9 安装 `validatorExit=0/serviceActive=active`、`doctor --client-probe` 为 `REAL_CLIENT_PASS`（`healthy=true`）。
- **GATE-02（Bash v3.3.7 ↔ Go 迁移往返）在原生 arm64 上发现 2 个真实缺陷（F1/F2），不能判定“全绿”**：
  - **F1（P1，迁移入口阻断）**：默认中文 locale 的全新 Bash 主机上没有 `/etc/idleleo/language.conf`，Go CLI 的 `version` 输出 `idleleo 0.3.0-rc.3+arm64-audit.20261228（Go）`（`（Go）` 紧贴版本号），`bridge prepare` 的候选版本比对得到带全角后缀的版本串，rc=2 拒绝迁移。设置主机语言为 `en` 后输出 `... (Go)`（有空格），比对通过。
  - **F2（P1，服务可用性）**：在 Bash v3.3.7 存量主机（`xray.service` 为 `User=nobody`，配置 `nobody:nogroup 0600`）上，`backup create/verify/restore` 三步命令均 rc=0，但 restore 后 `/etc/idleleo/conf/xray/config.json` 变为 `root:root 0600`，xray 以 `nobody` 启动报 `open /usr/local/etc/xray/config.json: permission denied`（exit 23），服务 `failed`；随后 `metadata export` + `bridge deactivate` rc=0（`ROLLED_BACK`，入口回到 Bash），xray 仍 `failed`。手工恢复 `chown nobody:nogroup` + `chmod 600` + `systemctl restart xray` 后才恢复 `active`，再做 takeover2。
- **归因**：F1/F2 都不是 arm64 架构特有——F1 是 locale 输出格式解析问题，F2 是备份恢复归属/权限落地与 Bash unit 运行用户不匹配的问题（同等条件下 x86_64 同版本代码同样会触发）。本轮按审计约束**未修改任何产品代码与测试断言**，只留证与给修复建议（见 `05-GATE-02.md`）。
- 因此本轮 arm64 结论为：**除 GATE-02 服务健康项外全部补齐并通过；GATE-02 命令面 6 步 rc=0，但存在 F1/F2 两个真实迁移缺陷，arm64 不计为“完全无缺陷通过”**。在 F1/F2 修复前，不宜宣称 Go 版已在所有存量主机上完整替代 Bash 版；发布动作（tag/Release/合并/默认入口切换）本轮均未执行。

| 验收项 | 旧 `.87` QEMU TCG（c1f76783f） | 本轮原生 arm64（0d3bb445a） | 证据 |
|---|---|---|---|
| 环境/systemd、daemon-reload | `52.7–79.8 s`，超 30 s 超时 | `46–48 ms`（6 次探针），restore 610 ms | `vm-a/realroot/backup-restore-run.log`、`vm-b/gate02/4-restore-elapsed.txt` |
| F01–F28 | 未跑 | `28/28 PASS`（2540 PASS 行、0 FAIL） | `vm-a/gates/release-gate.log` |
| L0 基线 | 未跑 | `83/83 MATCH; SOURCE_BUILT_NATIVE_GO_L0` | `vm-a/gates/release-gate.log` 第 1 行 |
| real-root | 真实 root restore 超时失败 | `PASS (8 passed, 0 failed)` | `vm-a/realroot/realroot-result.json`、`realroot.log` |
| 真实 root 备份/恢复 | 失败 | create/verify/restore rc=0，恢复 8 文件，xray active | `vm-a/realroot/backup-*.json`、`backup-restore-run.log` |
| 防火墙/fail2ban | 未跑 | `FIREWALL_CHECKS_OK`；`ALL_FAIL2BAN_CHECKS_PASSED` | `vm-a/gates/firewall.log`、`fail2ban.log` |
| 用户态断言/真实 Xray 安装/客户端探测 | 未跑 | `NATIVE_ARM64_USER_EQUIV_OK`；`REAL_CLIENT_PASS` | `vm-a/logs/user_mode_checks.log`、`xray-install.json`、`doctor-client-probe.json` |
| GATE-02 六步迁移往返 | 记录六步 rc=0（post-restore xray active） | 六步 rc=0，但 **restore/rollback 后 xray failed（F2）**，默认 zh locale prepare rc=2（F1） | `vm-b/gate02/` |
| 性能采样 | 仅 Go `--version` 中位 19.68 ms | 同机 20 次中位：Go `--version` 7.09 ms、Go help 6.13 ms、Go status 6.27 ms（rc=0，VM-c）vs Bash `--help` 36.68 ms；RSS 与安装耗时见 `06-PERFORMANCE.md` | `vm-b/perf/perf.json`、`vm-c/perf-go-status.json` |

## 2. 复现要点

- 宿主机：macOS 27.3（26C62），Apple M5（arm64，10 核，32 GiB），OrbStack 2.3.2；`systemd-detect-virt=lxc`（OrbStack 原生 arm64 虚拟化，不是 QEMU TCG）。
- 三台 VM：`xray-arm64-a`（4 vCPU/6 GiB，门禁与 real-root）、`xray-arm64-b`（4 vCPU/4 GiB，真实 Bash v3.3.7 → GATE-02 与性能）、`xray-arm64-c`（2 vCPU/2 GiB，全新 Go 安装计时与 Go `status` 采样）。宿主已运行的 `audit-vm` 未改动。
- 首次门禁在 `/root` 下运行导致 non-root 探针无权限读，F15/F22/F25 共 7 条 FAIL；换到世界可读的 `/opt/audit` 后全过（详见 `01-ENVIRONMENT.md` 与 `02-F01-F28-L0.md`）。
- 原始 13 MB/18.8 MB 备份归档与 42 MB 测试二进制未入库（含测试私钥），入库的是文字日志、JSON 与逐文件 SHA256 清单；清单与脱敏记录见 `evidence/EVIDENCE-MANIFEST.json`。

## 3. 发布动作声明

本轮只做验收、取证与文档归档：**未改产品代码/测试断言，未创建 tag 或 Release，未合并 PR，未切换 Bash v3.3.7 默认入口，未触碰生产服务器或生产凭据**。分支 `audit/arm64-native-20261228` 仅提交本目录、`13`/`14` 末尾的指向行及证据清单。

## 4. 后续修复与复验（2026-12-28，PR #258）

F1/F2 已由 PR #258 修复并合并到 `main`（修复提交 `fc22536fadb778fccdbad3f3418af5c37a79be7b`，合并提交 `790851ac451a1e7abc32aaac1c8ea4d937fe9596`）。修复内容与原始失败记录见 `05-GATE-02.md` 第 5 节；原始 F1/F2 失败证据保留在 `evidence/vm-b/gate02/`，不改写历史结论。

- 修复后 **arm64 干净 VM**：GATE-02 复验 `FAILS=0`、`GATE02_FIX_ALL_PASS`（细节见 PR #258）。
- 修复后 **x86_64 `.223`**（Ubuntu 26.04.1 LTS，systemd 259）：全新 Bash v3.3.7 Reality 节点上，默认 zh `bridge prepare` rc=0、takeover1、backup create/verify/restore、模拟 `root:root 0600` 后 `metadata export` + `bridge deactivate` 恢复 `nobody:nogroup 0600` 且 xray active、takeover2 全部通过；`FAILS=0`、`GATE02_FIX_ALL_PASS`。证据见 `evidence/vm-x86_64-223/`，执行脚本见 `evidence/scripts/gate02_fix_x86.sh`，清单见 `evidence/EVIDENCE-MANIFEST.json` 与 `evidence/SHA256SUMS`。
- 复验后 `.223` 已恢复测试前 Go 管理态并清理临时文件。

在本轮已复验拓扑上，F1/F2 不再构成迁移阻塞；本轮仍未创建 tag/Release，未切换默认入口或执行发布动作。