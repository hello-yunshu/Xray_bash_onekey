# Round152 云端报告：CI 复核、解除条件再探测与拒绝路径

- 日期：2026-12-18
- 授权分支：`work/go-hardening-parity-20261119`
- 产品代码：`8c36c7794b1de73f10088b73b29aa4a6bc503ef9`（本轮未改产品源码）
- 候选二进制：`idleleo-r152-clean` / `c3ee155fd1aa2c0b83f9916ab42e6577a75c792ef26719928a531dd2e78260ec`（干净 worktree，`vcs.modified=false`）
- 总体状态：**NO_GO / OPEN，RELEASE_AUTHORIZED=NO**

## 1. `de7ebd4fe` 真实 CI

32 checks = **30 success / 2 skipped / 0 failure**（skipped：`release-candidate-gate`、`generate-review-artifact`，不计 PASS）；Test Install run `50085040996` = **23 success / 1 skipped / 0 failure**。快照：`evidence/round152-20261218/ci/`。

## 2. 解除条件再探测

本轮继续尝试解锁实机能力，全部失败并已记录：apt 安装 podman/crun/uidmap/slirp4netns rc=100（镜像仅 709 包）；qemu 无候选；`deb.debian.org`、`cloud.debian.org` 均不可达（000）；仅 GitHub 通道可用；root 仍无 `CAP_SYS_ADMIN`，PID 1 非 systemd。

因此 P0-B 实机首页、P1-A 事务阶段信号、P1-C 健康节点动态输出仍 **BLOCKED**，未执行、未记 PASS。解除条件：root + systemd PID1 的一次性 VM；或具备 `CAP_SYS_ADMIN` 的容器运行时；或已装实例 + SSH 凭据。

## 3. 新增篡改/缺失归档拒绝矩阵（18/18 PASS）

`evidence/round152-20261218/refusal/matrix.json`：六语 × 3 用例。产品自建归档翻转一字节后，`backup verify` 与 `restore --dry-run` 均 rc=1 且拒绝执行，保留 `flate: corrupt input` 或 `archive/tar:` 原始诊断；缺失归档保留 `no such file or directory`；外层失败前缀六语本地化；归档 SHA 与 root 快照不变，零写入，无 ESC。

边界：真实校验路径，但不是实机备份健康、定时任务或异地恢复。

## 4. 翻译自动化已取消

用户 2026-12-18 决定停用 `Update Translations` 工作流及自动分支/PR。相关记录统一标记 `CANCELLED_BY_OWNER`，不再作为门禁；不重开、不触发，不依赖 `i18n/auto-translations` 分支；后续翻译按需人工完成。已同步修改 Round149 报告、`p1c/README.md`、`p2/BLOCKED.md` 与覆盖账本对应条目。

## 5. 状态与下一动作（需再次授权）

- 未合并 main、未打 tag、未发布、未接触生产 VPS。
- 状态：**NO_GO / OPEN；RELEASE_AUTHORIZED=NO；Goal 保持 active**。
- 下一动作：① 读取本轮提交的真实 CI；② 资源满足解除条件时优先 P0-B 实机首页，其次 P1-A/P1-C；③ 继续补沙箱只读类别（更新预检只读路径、证书所有权保护预览）；④ owner 视觉签收与 OPS 重签不由云端 Agent 批准。
