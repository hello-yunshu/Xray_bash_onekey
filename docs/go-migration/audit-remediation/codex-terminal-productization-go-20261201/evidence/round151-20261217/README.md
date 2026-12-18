# Round151 云端证据：CI 失败最小修复与六语只读路径

- 日期：2026-12-17
- 授权分支：`work/go-hardening-parity-20261119`
- 产品代码：`8c36c7794`（本轮未改 `cmd/`、`internal/`、`go.mod`、`go.sum`）
- 二进制：`/tmp/idleleo-r149-dynamic-v2`，SHA-256 `9e98ee60…f7eee6`
- 总体状态：**NO_GO / OPEN，RELEASE_AUTHORIZED=NO**

## 1. `17853daae` 的真实 CI 与最小修复

- 结果：`security-regression` **failure**，其余 26 success、1 skipped、2 未完成（查询时）。失败 job：`154393034960`，步骤 `Run Phase 1 regression tests`。
- 原始原因：Round150 的 `README.md` 第 50 行在说明"门禁修复"时**原样写出了转义拼写**，文档扫描判定 `doc-example` 风险 `found 1`（`production-risk` 仍为 0）。这是文档表述问题，不是产品代码或扫描器问题。
- 最小修复：只改写该句措辞（不再出现该转义拼写），事实保持不变；未放宽容差、未加豁免、未删原始日志。
- 原始失败证据：`ci/head-17853daae-security-regression.failure.log`（已把转义拼写替换为 `<esc-spelling>` 以通过同一扫描，其余行保持原样）、`ci/head-17853daae-check-runs.failure.json`。
- 教训记录：本地门禁必须在**最终内容**暂存后再跑；本轮曾先跑门禁、后补说明，导致漏检。
- 修复提交 `c77e05beb` 的真实 CI（2026-12-17 23:07 CST）：**32 checks = 30 success / 2 skipped / 0 failure**；Test Install run `50083273644` = **23 success / 1 skipped / 0 failure**；skipped 为 `release-candidate-gate`、`generate-review-artifact`，不计 PASS。快照：`ci/head-c77e05beb-check-runs.json`、`ci/head-c77e05beb-test-install-jobs.json`。

## 2. 解除条件复核（与 Round150 一致）

Round150 的 `capability-probe.log` 结论在本轮复核仍成立：免密 root 可用但 bounding set 无 `CAP_SYS_ADMIN`；PID 1 非 systemd；apt 镜像无容器运行时。因此：

- P0-B 实机双用户 TLS+WS 六语首页 → **BLOCKED**（未执行，不记 PASS）
- P1-A 端口/备份恢复/事务执行阶段信号 → 实机部分 **BLOCKED**
- P1-C 健康节点动态输出 → **BLOCKED**

**精确解除条件**：root + systemd PID1 的一次性 VM；或具备 `CAP_SYS_ADMIN` 的容器运行时；或已装实例 + SSH 凭据。

## 3. 本轮新增：六语只读路径矩阵（30 条，PASS）

脚本：`readonly_path_matrix.py`；结果：`readonly/matrix.json`；**6 语言 × 5 用例 = 30 条，0 失败，0 写入**。

| 用例 | 断言 |
|---|---|
| `xray cert status --json`（本地自签证书） | rc 0；`keyPresent=true`；`remainingDays>=0`；零写入 |
| `xray cert status`（人类输出） | rc 0；输出稳定 `state=` 键值；零写入 |
| `xray cert status --cert missing` | rc 0 且如实报告 `state=missing`，不伪造健康 |
| `xray logs show --kind access --lines 3` | rc 0；真实读取 sandbox 日志内容 |
| `ops summary --json` | rc 0；`service.xray=nginx=sandbox-not-queried`，服务状态显式为未知 |

每例记录 argv/rc/输出/脱敏路径/root 前后快照/`changedPaths`，非交互输出无 ESC。

### 边界（不得升级）

- 证书是**本地自签**，`state=renewal-due` 只说明本地证书进入续期窗口；公共 ACME、DNS-01/EAB、真实续期与调度仍 **NOT_RUN**。
- 日志为**手工合成文件**，只证明读取路径；轮转、清理、journald 与真实服务日志仍 **NOT_RUN**。
- `ops summary` 的服务字段是产品真实表达的"未查询"，不是健康证据。

## 4. P1-B 七类口径更新

| 类别 | 判定 |
|---|---|
| 用户 / 端口 / 备份恢复 | Round150 沙箱真实 PASS（保持） |
| 证书 | **READ_ONLY_STATUS_PASS**（本地自签；公共 CA/续期 NOT_RUN） |
| 服务/日志 | **LOG_FILE_READ_ONLY_PASS**（读取路径；服务生命周期 NOT_RUN） |
| 安装/迁移、更新 | NOT_RUN（需 systemd / 受控签名制品与调度） |

D2-07 / D2-13 仍 OPEN。

## 复现

```bash
test ! -e /tmp/r151-work && test ! -e /tmp/r151-out && \
  python3 docs/go-migration/audit-remediation/codex-terminal-productization-go-20261201/evidence/round151-20261217/readonly_path_matrix.py \
  --bin /tmp/idleleo-r149-dynamic-v2 --work /tmp/r151-work --out /tmp/r151-out --source-head "$(git rev-parse HEAD)"
```
