# 01 — 审计基线、冻结快照与环境

- 审计日期：2026-12-24（Asia/Shanghai）
- 审计标识：`final-deep-audit-20261224`
- 仓库：`hello-yunshu/Xray_bash_onekey`
- 审计工作树：`/home/user/Doubao/chats/38461855363056898/Xray_bash_onekey`
- 审计分支：`audit/final-deep-audit-20261224`（从冻结 `origin/main` 创建；不修改 main）
- 模板：用户随本轮提供的《全量审计通用提示词（v2 · 通用模板）》；启动参数以本轮启动词为准。

## 1. 开始时远端状态（已核验）

| 项目 | 查询结果 | 与参考快照对比 |
|---|---|---|
| `origin/main` | `2a446f6dd750ad51943a55d31895597069a59afc`，2026-12-24 03:17:11 +08:00，PR #253 合并提交 | 参考 `2a446f6dd`，已核验一致 |
| 最新正式 Release / Bash 默认入口 | `v3.3.7`，commit `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc`，tag 时间 2026-12-21 14:50:17 +08:00；Release 页面标记 Latest | 已核验一致 |
| 最新 Go 预发布 | `go-v0.3.0-rc.3`，commit `71b81185de159c36d7e4590a651b58a7a5d169ec`，tag 时间 2026-12-24 03:04:21 +08:00；Release 页面标记 Pre-release，发布时间 2026-12-23 19:08:02 UTC | 已核验一致 |
| 开放 PR | Pull requests 页面显示无开放 PR（“No pull requests”） | 已核验一致 |
| 最近合并 PR | #249、#250、#251、#252、#253 全部为 Merged；#252 为 rc.3 产品/审计收口，#253 为 rc.3 文档与默认版本号同步 | 已核验一致 |
| 远端分支 | `main` 之外保留多条历史/审计分支，无独立长期 Go 开发分支 | 已核验 |
| Actions（最新） | main `2a446f6` 的 Privacy Guard、Test Install 成功；#253 触发的 Go real-root change acceptance、Go production parity release qualification、Go preview qualification、Go parity stage gate、Privacy Guard、Test Install 均 SUCCESS；`Publish Go bridge assets` #51414260352 SUCCESS；`Sync Rill Canonical` #51416533(51427416533) SUCCESS | 已核验；不将 workflow success 等同业务门禁通过，另做真实性审计 |

主要远端查询证据：`work/evidence/remote-state.md`、`git ls-remote`、GitHub Releases/Pull requests/Actions 页面。GitHub REST API 匿名配额在开始时为 0/60，因此使用公开 Git 协议与 GitHub HTML 页面交叉核验；未使用生产签名私钥或真实生产服务器。

## 2. 冻结的三个基线

| 基线 | 角色 | 冻结版本 | Commit SHA | 冻结方式 |
|---|---|---|---|---|
| Baseline A | 稳定基准（用户实际使用） | Bash `v3.3.7` + 其 Release 资产 | `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc` | tag + Release `install.sh` |
| Baseline B | 最新开发基准 | `origin/main` + 无开放 PR + 近期已合并 PR #249–#253 | `2a446f6dd750ad51943a55d31895597069a59afc` | 独立 worktree，已冻结 |
| Baseline C | 被审计新实现 | Go `go-v0.3.0-rc.3` 及其后仅文档/版本号变更的 main | tag `71b81185de159c36d7e4590a651b58a7a5d169ec`；main `2a446f6dd750ad51943a55d31895597069a59afc` | tag 与 main 代码对照 |

**C 的口径**：`git diff --stat 71b81185..2a446f6d` 仅涉及 7 个文件、27 insertions / 16 deletions：`CHANGELOG.md`、`README.md`、`docker/Dockerfile`、`docs/release/GO_RELEASE_CANDIDATE.md`、`docs/release/RC_ACCEPTANCE.md`、`docs/release/signing-handoff.md`、`packaging/build-go-release.sh`，均非 Go 产品逻辑；因此 rc.3 tag 与 main 的 Go 行为等价。最终修复与回归必须绑定最终候选 commit 和重新构建的二进制 SHA256。

### 2.1 冻结检查

- 开始时 `origin/main` = `2a446f6dd...`，无漂移。
- `v3.3.7` tag 解出的 `install.sh`、Release 下载的 `install.sh` 与本地 `work/evidence/install.v3.3.7.git.sh` SHA256 均为 `9341cd58e5656fe6a16f73e6ab2caafff1771c9b78d3ee43047f585c09c6cc22`。
- Baseline B/C 关键文件 SHA256：
  - `install.sh`: `9341cd58e5656fe6a16f73e6ab2caafff1771c9b78d3ee43047f585c09c6cc22`
  - `go.mod`: `9baa01505441ba19c6263cff3d8315bd032fce210ca6d35b6aa6620900c16390`
  - `go.sum`: `b37e72ec1ef65a456f592d711314add8179945e374ed76d890e782904cb3b54e`
- 冻结前 `install.sh` 哈希在 A/B 相同；不修改 Baseline A 代码来迁就 C。

### 2.2 Release 资产

- `v3.3.7`：`install.sh`、`release-manifest.json`、`rill-xray-agent-install-{aarch64-linux-musl,arm-linux-musleabihf,x86_64-linux-musl}`、`rill-xray-agent-xray-bundle.tar.gz`、`SHA256SUMS`、`xray_stats.sh`。
- `go-v0.3.0-rc.3`：`bridge-asset-linux-{amd64,arm64}.json`、`idleleo-linux-{amd64,arm64}`、`idleleo-recover-linux-{amd64,arm64}`、`manifest.json`、`SHA256SUMS`、`SHA256SUMS.sig`。

## 3. 既有成果保护

`docs/release/pre-release-audit/` 下 01–19 号文档、`final-deep-audit-20261222/`、`evidence/`、`recompute_stats.py` 全部只读，不覆盖、删除或重命名；本轮新建 `docs/release/pre-release-audit/final-deep-audit-20261224/`，编号在子目录内从 01 重新开始。上轮结论只作线索，逐项重查；上轮自称的批准状态不自动继承。

## 4. 发布政策与执行授权

- 对外口径：仅允许 RC 预发布；严禁创建 Go 正式 tag / Release / 正式版；Bash v3.3.7 保持默认安装入口；不得覆盖 API 仓库稳定 bridge 清单。
- 本轮仅审计与修复：不推 tag、不创建 Release、不合并 PR、不切换安装渠道、不修改真实生产服务器、不使用生产签名私钥。
- 允许：独立审计分支、本地 commit、编写测试与修复代码、隔离环境验证；如远端凭据不可用，不绕过授权，审计分支保留本地 commit 并明确说明未推送。

## 5. 已裁决事项

仅启动词明确列出的 **N11 / R11 维持“不做”** 属于本轮已裁决 `INTENTIONAL_DIFFERENCE`，只核对实现与批准记录一致，不重开为缺陷。其他历史自称“已批准”的差异不在本轮 §0 授权清单内：必须按 §5.3 重新审查并记为 `DESIGN_DIFFERENCE_PENDING`，除非可证明行为等价、非用户可见内部项或确有其他符合模板的裁决依据。

## 6. 环境与平台范围

- 本机：Linux amd64 云主机，2 vCPU / 3.9 GiB RAM，go1.27.4，Python 3.12；Docker 不可用；当前用户无 root 实际宿主 systemd，未连接真实生产服务器。
- 计划验证等级：本地单测/竞态/构建；隔离根目录/受控夹具运行；Bash 行为/Go 行为对照；可用的本地 ACME/DNS/客户端仿真。无法达到真实公网、物理 arm64、真实 root/systemd 的项如实列入限制，不伪造通过。
- 历史验收清单逐项反向复审：28/28、P0 17/17、L0 83/83、双机中转 6/6、F01、F20、F25、DNS-01/EAB、arm64、Go production parity qualification、Go preview qualification、Go real-root change acceptance、rc.3 相关证据、关键 Actions。

## 7. 交付与环境说明

- 新建交付目录：`docs/release/pre-release-audit/final-deep-audit-20261224/`。
- 原始日志与辅助数据：`work/evidence/`、`work/agents/{abch,def,gi}/`（不纳入最终 Git 提交的临时缓存/大二进制除外）。
- 已重写统计脚本 `recompute_stats.py`（仅新目录内；旧脚本只读未改），字段兼容启动词要求并新增 `pendingDecision`，重算输出 `MATCHES 05-FEATURE-PARITY-STATS.json`。
- 本轮最终修复 HEAD：`8f51de4c4db07b43271857e3ae39bb8fe1b139db`（在冻结 `2a446f6dd` 之上 3 个本地审计提交：`ab4b9d7e3`、`f93a185ec`、`8f51de4c4`）；未推送远端。
- 最终本地构建：`VERSION=0.3.0-rc.3-audit.20261224`，`work/final-build/manifest.json` 的 `sourceCommit` 绑定 `8f51de4c4...`；amd64 二进制 SHA256 `7746953f3f10ddedc80b33586276422480bd7583a119704378c6a5bf35a60f30`，arm64 交叉编译 SHA256 `800ed82216351aa752fdf00c89c7488fa220376971fed2be386d7f7016ea1a60`。
- 说明：审计期间本地修复提交尚未存在于冻结基线，故矩阵行的 `Executed against` 以冻结 `2a446f6dd` 加本地修复回归证据分别标注；最终候选 CI 证据仍需按 14 号文档条件重绑。

## 8. 交付文件清单

`01-BASELINE.md`、`02-BASELINE-FEATURE-INVENTORY.md`、`02-INVENTORY-RECONCILIATION.json`、`03-NEW-FEATURE-INVENTORY.md`、`04-FEATURE-PARITY-MATRIX.csv/.json`、`05-FEATURE-PARITY-MATRIX.md`、`05-FEATURE-PARITY-STATS.json`、`06-REGRESSIONS.md`、`07-UX-I18N-AUDIT.md`、`08-MIGRATION-DATA-INTEGRITY.md`、`09-RELIABILITY-SECURITY.md`、`10-PERFORMANCE.md`、`11-TEST-INTEGRITY.md`、`12-FIXES-AND-RETEST.md`、`13-REMAINING-LIMITATIONS.md`、`14-RELEASE-READINESS.md`、`recompute_stats.py`、`finalize_matrix.py`。