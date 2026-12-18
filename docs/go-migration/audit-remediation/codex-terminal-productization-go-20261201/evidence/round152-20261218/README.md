# Round152 云端证据：CI 复核、解除条件再探测与拒绝路径矩阵

- 日期：2026-12-18
- 授权分支：`work/go-hardening-parity-20261119`
- 产品代码：`8c36c7794`（`cmd/`、`internal/`、`go.mod`、`go.sum` 自该提交起无差异）
- 本轮候选二进制：`idleleo-r152-clean` / `c3ee155f…8260ec`，从 `de7ebd4fe` 的临时干净 worktree 构建，Go metadata `vcs.revision=de7ebd4fe`、`vcs.modified=false`
- 总体状态：**NO_GO / OPEN，RELEASE_AUTHORIZED=NO**

## 1. `de7ebd4fe` 的真实 CI

- 32 checks = **30 success / 2 skipped / 0 failure**；skipped 为 `release-candidate-gate`、`generate-review-artifact`，不计 PASS。
- Test Install run `50085040996` = **23 success / 1 skipped / 0 failure**。
- 快照：`ci/head-de7ebd4fe-check-runs.json`、`ci/head-de7ebd4fe-test-install-jobs.json`。

## 2. 解除条件再探测（本轮新增尝试）

| 尝试 | 结果 |
|---|---|
| `apt-get install -y podman uidmap crun slirp4netns` | rc=100，镜像仅 709 包，四者均无候选 |
| `apt-cache policy qemu-system-x86 qemu-utils` | 无候选（无法用 TCG 起 VM） |
| `curl https://deb.debian.org/debian/dists/trixie/Release` | `000`（不可达；Round150 曾观察到 200，现已阻断） |
| `curl https://cloud.debian.org/images/cloud/trixie/latest/` | `000`（无法下载云镜像） |
| `curl https://github.com` / `https://api.github.com` | 200 / 403（仅 GitHub 通道可用，不足以安装运行时或镜像） |
| root `CapEff/CapBnd` | `0x…a80425fb`，仍无 `CAP_SYS_ADMIN`；PID 1 非 systemd |

结论：**P0-B 实机首页、P1-A 事务阶段信号、P1-C 健康节点动态输出仍 BLOCKED**，本轮未执行、未记 PASS。精确解除条件不变：root + systemd PID1 的一次性 VM；或具备 `CAP_SYS_ADMIN` 的容器运行时；或已装实例 + SSH 凭据。

## 3. 本轮新增：篡改/缺失归档拒绝矩阵（18/18 PASS）

脚本：`corrupt_archive_matrix.py`；结果：`refusal/matrix.json`；**6 语言 × 3 用例 = 18 条，0 失败，0 写入**。

| 用例 | 断言 |
|---|---|
| 产品自建归档翻转一个字节后 `backup verify` | rc=1；保留 `flate: corrupt input` 或 `archive/tar:` 原始诊断；外层失败前缀六语本地化 |
| 同一归档 `backup restore --dry-run` | rc=1；拒绝执行；零写入 |
| 不存在的归档 `backup verify` | rc=1；保留 `no such file or directory` 诊断 |
| 全部用例 | 归档 SHA 与 root 快照不变；非交互输出无 ESC |

六语外层前缀实测：`操作失败` / `Operation failed` / `Échec de l’opération` / `عملیات ناموفق بود` / `Не удалось выполнить операцию` / `작업에 실패했습니다`，原始 Go 诊断保持英文不翻译。

### 边界

- 归档由产品在 sandbox root 中真实创建后再篡改，属真实校验路径；但仍不是实机备份健康、定时任务或异地恢复证据。
- 未运行 `backup create` 之外的写操作；无 systemd、无监听器、无客户端数据面。

## 4. 翻译自动化状态（用户 2026-12-18 决定）

`Update Translations` 工作流及自动开分支/PR 机制**已取消**：本仓库文档中相关记录标记为 `CANCELLED_BY_OWNER`，不再作为可用门禁，不重开、不触发，也不依赖 `i18n/auto-translations` 分支。后续翻译按需人工完成。

## 5. P1-B 口径

用户/端口/备份恢复（Round150）、证书与日志读取（Round151）、归档拒绝路径（Round152）均已覆盖；安装/迁移、更新仍 NOT_RUN（需 systemd / 受控签名制品）。D2-07 / D2-13 仍 OPEN。

## 复现

```bash
test ! -e /tmp/r152-work && test ! -e /tmp/r152-out && \
  python3 docs/go-migration/audit-remediation/codex-terminal-productization-go-20261201/evidence/round152-20261218/corrupt_archive_matrix.py \
  --bin /tmp/idleleo-r152-clean --work /tmp/r152-work --out /tmp/r152-out --source-head "$(git rev-parse HEAD)"
```
