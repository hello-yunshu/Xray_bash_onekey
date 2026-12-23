# REVIEW.md — P2/P3 全量收口独立复核记录（最终）

## 第六轮独立复核（最终矩阵与候选）

- 独立复核代理：`o_000Qlb0KUBB`（只读，未修改任何文件/未提交/未推送；复核快照 2026-12-23 23:21–23:28 CST）
- 复核基线：主 worktree `audit/final-deep-audit-20261223`，HEAD `2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea`；最终矩阵 `parity-matrix.csv` sha256 前缀 `cfd3ac6a…`；干净候选 `p2p3-r8`；二进制 `/tmp/gates-r8-idleleo`（SHA256 `b1c50a9e4080e3720f9335788e40001942c2fb7fa5494b1773109f8aac860888`，`vcs.revision=2a161ed4d`，`modified=false`）

### 复核结论

- **代码、测试、矩阵统计、门禁证据：通过**；上轮 12 个 `NEEDS_FIX` 逐项解决（8 个 `FULL_EQUIVALENT`：C-035、C-088、C-097、C-125、C-126、C-146、C-155、C-173；4 个 `INTENTIONAL_DIFFERENCE`：C-158、C-256、C-288、C-315）。
- **残留未解决措辞：0 命中**（非 `INTENTIONAL_DIFFERENCE` 行六列均无“未发现/未见/未确认/部分/无等价/无对应入口/待确认”等；仅 ID 行 Go入口保留“（无等价…）”，属正确设计差异）。
- **测试名 332 处全部存在（0 missing）；源码路径 0 missing；提交-路径匹配通过**。
- **406 行、open_total=0、MATCHES 成立**：FULL_EQUIVALENT 315 / FULL_BETTER 15 / INTENTIONAL_DIFFERENCE 76；A 434/434；04/05/stats 副本一致。
- **红线检查通过**：F 夹具相对 `c3b24bdb8` 零差异；120 条关闭行无模板“源码核对通过”；i18n 183 源 0 findings、1707 条 catalog 通过；未见 allowlist 滥用（新增 88 条为 machine/internal-error/localized-usage/raw-diagnostic 分类，删除 2 条 stale）。
- **复核代理最终判定：`NEEDS_FIX`（仅字段/文档级，代码与门禁结论成立；补齐 4 项后可常规 push）**。4 项整改与落实情况如下。

### 复核指出的 4 项文档/交付整改及落实

| # | 复核问题 | 落实结果 |
|---|---|---|
| 1 | 最终矩阵/统计/01/05/06/11–14/VM7 均为未提交工作区内容，`p2p3-r8`（detached 2a161）仍是旧矩阵 open=54；需先常规 docs-only 提交并记录候选与文档关系 | 已以常规 docs-only 提交落在 `audit/final-deep-audit-20261223`（不 force-push、代码树不变）；01/14/STATUS/binary.txt 明确记录“产品候选 `2a161ed4d` + 后续 docs-only 提交”，并验证 `git diff 2a161ed4d..HEAD -- internal cmd tests docker i18n go.mod go.sum` 为空 |
| 2 | C-185/C-186/C-189 的 `Go源码位置` 指向 `internal/runtime/systemd_xray.go`/`internal/runtime`，实际生成器在 `internal/deploy/deploy.go:1529 unitContent` | 已将三行 `Go源码位置` 改为 `internal/deploy/deploy.go:unitContent`，保留 `TestXraySystemdUnitRunsAsDedicatedUserGroupWithMinimalCapabilities` 证据 |
| 3 | `REVIEW.md` 仍为旧轮次“独立审核未启用/54 未关闭”内容 | 已用本文件替换为第六轮独立复核结论、12 项逐项状态与 4 项整改记录 |
| 4 | 旧失败目录 `VM6/` 未跟踪可能误读；`VM7/` 与 `test-output-full-clean.log` 需随提交纳入 | `VM6/` 已移出工作区（保留于 `/tmp/p2p3-VM6-old-failed`，不提交、不宣称通过）；`VM7/`、`test-output-full-clean.log`、`test-output.log` 与最终矩阵/文档全部纳入 docs-only 提交 |

### 附带说明

- C-097 行名由基线“stats 入站状态注册”修正为“stats 开关（status_config 兼容）”，已核对 `install.sh:11587 xray_status_add` 与 Go `stats enable/disable/repair-listen`，并在 `12-FIXES-AND-RETEST.md` 留修正说明。
- 复核确认：F10/F16/F21/F24 原夹具未修改，产品适配均在 Go 代码侧；F01–F28 28/28 PASS、L0 83/83 MATCH、Go 33 包 ok/0 FAIL 与 `VM7/` 日志及二进制 provenance 一致。

## 历史复核（第五轮，背景）

- 代理 `o_000Qlb0KUBB` 对 `159c74cc7`/`6ea92373e` 的 54 条关闭行复核：3 PASS、39 PASS_WITH_NOTE、12 NEEDS_FIX（C-035、C-088、C-097、C-125、C-126、C-146、C-155、C-158、C-173、C-256、C-288、C-315）；指出描述列陈旧、提交归因失真、F10/F16/F24 夹具冲突与文档滞后。
- 整改链：`71784ec3e`（恢复原 F 夹具 + 新增/补强 12 项及 F 适配测试）、`b3b8788a2`（删除 stale i18n allowlist）、`2a161ed4d`（F14 文案满足原夹具且不声称旧 cron 保留）；最终矩阵重新分类/改写描述/校验引用后由第六轮复核确认代码与证据通过。

## 最终独立意见

- 独立复核确认：**P2/P3 全量收口（本地可验证范围）通过，具备常规 push 审计分支条件**；4 项文档级整改已按复核要求完成。
- **正式稳定版/RC 发布仍需人工批准**：不打 tag、不创建 Release、不合并 main；真实公网/多环境/外部 bundle 边界见 `13-REMAINING-LIMITATIONS.md`；正式稳定版保持 **NO-GO**。
