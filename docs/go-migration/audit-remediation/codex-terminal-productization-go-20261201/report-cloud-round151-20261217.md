# Round151 云端报告：CI 失败最小修复与六语只读路径

- 日期：2026-12-17
- 授权分支：`work/go-hardening-parity-20261119`
- 产品代码：`8c36c7794b1de73f10088b73b29aa4a6bc503ef9`（本轮未改产品源码）
- 二进制：`idleleo-r149-dynamic-v2` / `9e98ee60ef143c8e80ba8a542ea29751759dfbc991b9204226d6a87209f7eee6`
- 总体状态：**NO_GO / OPEN，RELEASE_AUTHORIZED=NO**

## 1. `17853daae` 真实 CI 与修复

`17853daae` 的 `security-regression` 失败：Round150 的 `README.md` 在记录门禁修复时原样写出了转义拼写，文档扫描判为 `doc-example` 风险（`found 1`），`production-risk` 仍为 0。job `154393034960` 的 `Run Phase 1 regression tests` 因此失败。

最小修复：只改写该句措辞，不再出现该拼写，事实不变；未放宽扫描器、未新增豁免、未删除原始日志。原始失败证据保留在 `evidence/round151-20261217/ci/`（转义拼写已替换为 `<esc-spelling>` 以适配同一扫描，其余保持原样）。同时修正流程：本地门禁必须在**最终内容**暂存之后再跑。

修复提交 `c77e05beb` 的真实 CI 已完成：**32 checks = 30 success / 2 skipped / 0 failure**；Test Install run `50083273644` = **23 success / 1 skipped / 0 failure**；skipped 仍为 `release-candidate-gate` 与 `generate-review-artifact`，不计 PASS。快照：`evidence/round151-20261217/ci/head-c77e05beb-check-runs.json`、`head-c77e05beb-test-install-jobs.json`。

## 2. 解除条件复核

Round150 探测结论不变：有免密 root，但 bounding set 无 `CAP_SYS_ADMIN`、PID 1 非 systemd、apt 镜像无容器运行时。因此 P0-B 实机首页、P1-A 事务阶段信号、P1-C 健康节点动态输出仍 **BLOCKED**，本轮没有执行、也没有记 PASS。精确解除条件：root + systemd PID1 的一次性 VM；或具备 `CAP_SYS_ADMIN` 的容器运行时；或已装实例 + SSH 凭据。

## 3. 新增六语只读路径矩阵（30/30 PASS）

`evidence/round151-20261217/readonly/matrix.json`：

- 证书状态（本地自签）：JSON 与人类输出均 rc 0，`keyPresent=true`、`remainingDays>=0`；缺证书时如实 `state=missing`。
- 日志读取：`xray logs show --kind access --lines 3` 真实读出 sandbox 日志。
- `ops summary --json`：服务字段为 `sandbox-not-queried`，显式未知，不伪造健康。
- 6 语言 × 5 用例 = 30 条，全部零写入、无非交互 ESC。

边界：本地自签证书不等于公共 CA/真实续期；合成日志只证读取，不证轮转/journald；服务状态"未查询"不是健康证据。

## 4. P1-B 口径

用户/端口/备份恢复沿用 Round150 沙箱真实 PASS；证书新增只读状态 PASS；服务/日志新增文件读取 PASS；安装迁移与更新仍 NOT_RUN。D2-07/D2-13 仍 OPEN。

## 5. 状态与下一动作（需再次授权）

- 未合并 main、未打 tag、未发布、未接触生产 VPS。
- 状态：**NO_GO / OPEN；RELEASE_AUTHORIZED=NO；Goal 保持 active**。
- 下一动作：① 读取本轮 CI 快照归档提交的新 HEAD 真实 CI；② 若资源满足解除条件，优先 P0-B 实机首页，其次 P1-A/P1-C 实机部分；③ 继续补沙箱可执行的只读类别（如证书所有权保护预览、更新预检只读路径）；④ owner 视觉签收与正式 OPS 重签仍不由云端 Agent 批准。
