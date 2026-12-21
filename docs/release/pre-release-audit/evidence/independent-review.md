# 独立复审报告（角色 J，只读）

- 时间：2026-12-20（Asia/Shanghai）
- 复审对象：`/workspace/audit-wt/go-rc` 分支 `audit/pre-release-20261220`，代码/测试修复提交 `17453135c8331ce985564912f43a2d1f00a09e6b`（基于 PR #201 head `f4a9e73d11168db06bdf080adccdfbf833aaf720`），候选二进制 `/tmp/idleleo-fix`（`1760e37bf97e695be38afc24cec1c6eef9d32fbcbf42df2c44f56d5e74943171`）。
- 复审方式：只读检查 git diff、183 行矩阵 CSV/JSON、05 统计、14 份交付文档、全部 evidence 文件与源码行号；未修改文件、未提交、未联网。

## 1. 独立复审结论（原始）

**PASS WITH ISSUES** — **NO-GO 实质结论成立**；交付物存在必须修正的统计口径/证据引用/编号/一致性/复审文件问题，修正前不应定稿。

## 2. 复审提出且已由主审修正的阻断项

| 编号 | 问题 | 处理结果 |
|---|---|---|
| B1 | `05-FEATURE-PARITY-STATS.json` 的 P1 未关闭分项之和 45≠39（把全部 P1 的 32/2 当成了 39 的分项）；且 6 个 P1 行标了修复提交但结果仍 PARTIAL/REGRESSION，“已修复 19”会被误读为 19 项关闭 | 已重定义：`修复提交` 仅记**完全关闭**条目（9 项：I03/I08/I10/I11/I14/P05/N04/GO08/GO11）；10 个仍非 FULL 的条目（M01/M07/M17/U11/P04/T03/G12/G13/R01/R03）修复提交记 `-`，复测结果注明“部分修复 17453135c”。统计更新：P1 未解决 **45**（PARTIAL 32 / MISSING 5 / UNVERIFIED 6 / REGRESSION 2），P2 未解决 97，完全关闭 9，部分修复 10；已同步 05/06/12/14 并重算校验 |
| B2 | 悬空引用 `evidence/pty-firstrun.txt`（M03/M04 及 05/06） | 已用最终二进制在全新空 root（80×24 PTY，无输入 / `I\n` / `R\n`）实拍首启菜单与节点类型并落盘 `evidence/pty-firstrun.txt`（含 timestamp/binary SHA256/commit/command/input）；引用真实存在 |
| B3 | `13` 缺 L-10，L-01–L-17 实际 16 条 | 已补 L-10（CI artifact 与 `check_preview_gate --only` 实际入参/断言强度核验），现 L-01–L-17 共 17 条 |
| B4 | 工作流数量 8（01/baseline）vs 9（11/14） | 已统一为 8 个相关运行（Test Install、Privacy Guard、Go CLI catalog、real-root、Rill Xray Agent、production parity qualification、parity stage gate、preview qualification），与 `01-BASELINE.md`/`baseline.json` 一致 |
| B5 | 14 引用不存在的 `evidence/independent-review.md` | 已落盘本文件，并在 14 §6 写入复审结论与修正项 |
| B6 | `retested=129` 混入 2 个 UNVERIFIED 行 | 已改为 `retested=127`（结果≠UNVERIFIED；含未修复确认项），并重命名表述为“复测覆盖条目（不等于通过）” |

## 3. 非阻断建议处理

- 05 P1 表头后插入计数行导致 Markdown 表格断开 → 计数移到表前；`FULL_BETTER` 增加“本地单测/沙箱验证，公网/宿主未验证见 13”说明。
- 12 “29 项新增测试”表述 → 改为“定向回归测试（含既有与新增）29 项 PASS”；`gofmt` 输出归档为 `evidence/gofmt.txt`。
- `go-test.txt` 原为 `(cached)` → 已用 `go test -count=1 ./...` 新鲜重跑并落盘。
- 夹具 `F02/F03/F07` 输出增加 provenance 头（时间、commit、二进制 SHA256、命令、输入/退出）。
- 修复前行为缺日志 → 构建 PR #201 head 二进制 `/tmp/idleleo-pre`（SHA256 `51f05ac9…`）生成 `evidence/prefix-probes.txt`：invalid listen rc=0→rc=2、ws+xhttp rc=2→rc=0、shortId 8hex→16hex、40 列菜单溢出 en 1/fr 3/ru 2 → 0、share/重装/备份等由单测与场景覆盖。
- 09 补 DNS-01 exec 钩子信任面、`--root` marker/`--container` 可伪造性与边界、场景字段按实测措辞修正。
- 13 补 L-10；03 源文件数改为“122 个 .go 文件（69 源 + 53 测试）”；14 证据路径改为精确 `evidence/fixture-F02.out` 等。

## 4. 复审确认通过项（节选）

1. `git show --stat 17453135c` = 23 文件 +778/-117，与 12 列出的修改一一对应；`git status --short` 当时仅 `?? docs/release/pre-release-audit/`；HEAD/分支正确。
2. 候选二进制 `/tmp/idleleo-fix`=`/tmp/idleleo-fix2`=`1760e37b…`，`final-hashes.txt` 8 个工作树文件 SHA256 与实算一致。
3. CSV/JSON 183 行、18 列、183 唯一编号，结果/严重级别/修复提交/Go独有枚举合法；Bash 171 + Go-only 12；02 的 171 个编号集合与分类计数与 CSV 一致。
4. 统计复算：总行 183、Bash 171、Go-only 12、byResult(13/29/10/73/2/56)、bySeverity(30/45/99/9)、goParityAchieved 30、verifiedRows 42 等一致（修正后 total/result/severity/fixed/partialFixed/p1Open 全部与 `recompute_stats.py` 校验 MATCH）。
5. 06/09/12/13/14 无“可发布/全部通过/已完全对齐”等与 NO-GO 矛盾措辞；维持 NO-GO。
6. 抽查 `fix-tests.txt` 29 PASS、F02 183/0、F03 160/0、F07 94/0、`scenario.json`、`ux-full.json` 216 例 0 溢出、`i18n-audit.json` 1582 条、`perf.json` 中位数/p95/RSS 与 10 表一致、`checksums.sha256` 511 行缺 65 文件、`F20_test.py:353 check(True)`、`F06_test.py:614 not-implemented`、gate 仅判 returncode、Pebble `:latest`、P1-15 nginx alive=false 等均属实。
7. 09 源码引用抽查（`transaction.go:103`、`users.go:388-390`、`menu.go:393`、`schedule.go:785`、`cert.go:182-183,410-411` 等）与 O-01/O-04/O-06/O-07 描述一致；13/14 覆盖宿主/公网/工具链/未修复功能/外部 PR 同步。

## 5. 复审后最终意见

- 上述阻断项已全部修正；核心事实（无 P0、45 个 P1 未解决、大量真实宿主/公网 UNVERIFIED、历史证据不可沿用）不变。
- 最终裁决维持 **NO-GO**（不可发布/不可替换 Bash 默认入口）；仅在全部 P1 修复/正式接受、真实宿主/公网专项完成、证据与门禁重建并绑定最终候选提交后，才可重新评估 GO WITH CONDITIONS。

## 6. 复审跟进确认（第二轮只读）

- 主审修正 B1–B6 后再次只读复核：`recompute_stats.py` 与 `05-FEATURE-PARITY-STATS.json` 全字段 MATCH；CSV 183 行/18 列/唯一编号；`修复提交` 仅 9 项完全关闭、10 项部分修复为 `-` 且复测含“部分修复（17453135c）”；05/06/12/14 的 45=32/5/6/2、9/10/127/97 全部同步；B2/B3/B6 证据存在且与叙述一致；14 §6 与本报告一致。
- 跟进发现 2 处收尾项：14 残留一处“9 workflows”（已改 8）、`evidence/CHECKSUMS.sha256` 尚未生成（已在最终 evidence 定稿后生成并自校验）。
- 第二轮结论：**修正上述两处后即可定稿 PASS；NO-GO 裁决与证据链保持不变。**（主审已完成，最终校验见 `CHECKSUMS.sha256`。）
