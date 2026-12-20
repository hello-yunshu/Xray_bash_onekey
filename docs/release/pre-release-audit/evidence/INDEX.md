# 证据索引（Evidence Index）

> 统一口径：所有本轮证据由本地审计分支 `audit/pre-release-20261220`（代码/测试提交 `17453135c8331ce985564912f43a2d1f00a09e6b`）产生；最终候选二进制 `/tmp/idleleo-fix`（= `/tmp/idleleo-fix2`）SHA256 `1760e37bf97e695be38afc24cec1c6eef9d32fbcbf42df2c44f56d5e74943171`。
> 证据类型区分：`真实沙箱运行`（隔离 `--root`、真实 Go 二进制、真实 Xray `-test`）、`夹具运行`（root，部分为提取函数/模拟依赖）、`单测/静态`、`环境受限未验证`。原始输出位于本目录，随文档提交固定；本目录文件校验和见 `CHECKSUMS.sha256`（若与文档提交不一致，以 git 提交内容为准）。未将大二进制/敏感数据/临时根目录提交入仓（仅记录哈希与原始命令/输出）。

| 文件 | 类型 | 产生命令/方式 | 关键字段/说明 |
|---|---|---|---|
| `baseline.json` / `environment.txt` | 静态+查询 | 基线/环境采集（见 01） | 三基准 commit/SHA、PR/CI 查询、主机工具链；timestamp 字段 |
| `final-hashes.txt` | 静态 | 本轮最终哈希汇总 | 分支/提交、二进制、go.mod/catalog/pin/HOST_CONTRACT/bundle、Bash 基线、Xray test binary |
| `go-test.txt` | 单测 | `go test ./...`（commit `17453135c`） | 命令/提交/时间戳 + 全部包 PASS/无测试包；stdout/stderr 原始 |
| `go-vet.txt` | 静态 | `go vet ./...` | 退出 0、无诊断 |
| `gofmt.txt` | 静态 | `gofmt -l cmd internal tests` | 无输出（0 行），退出 0；含提交/时间戳 |
| `prefix-probes.txt` | 真实运行（对比） | 修复前二进制 `/tmp/idleleo-pre`（PR #201 head `f4a9e73d1`，SHA256 `51f05ac9…`）与修复后 `/tmp/idleleo-fix` 同输入探针 | invalid listen、ws+xhttp、shortId 8hex vs 16hex、40 列菜单 en/fr/ru 溢出修复前/后；share 探针；含 binary/commit/timestamp/argv/rc/stdout/stderr |
| `pty-firstrun.txt` | 真实 PTY 运行 | `/tmp/idleleo-fix --root /tmp/firstrun-root --lang zh`（80×24，全新空 root+marker），输入 none / `I\n` / `R\n` | 首启菜单 I/R/M/D 与节点类型仅 3 项实拍；含 timestamp/binary SHA/commit/command/input |
| `fix-tests.txt` | 单测 | 针对本轮修复的 `go test ... -v -run '...'` | 29 PASS / 0 FAIL，含每个测试名与耗时 |
| `scenario.json` / `scenario.txt` | 真实沙箱运行 | `python3 /tmp/run_audit_scenario.py`（root，隔离 root `/tmp/scn-final`，sandbox marker） | 每条命令含 timestamp/argv/rc/stdout/stderr；安装/分享/用户/guard/负例/备份/重装/`-- --yes`/stats；二进制 SHA 记录 |
| `help-probe.txt` / `legacy-flags.txt` | 真实沙箱运行 | 同一场景脚本的子集输出 | 子命令 `--help` 字节数/首行；`-1/-2/-3/-uu/--backup/--restore` rc/输出头 |
| `fixture-F02.out` / `fixture-F03.out` / `fixture-F07.out` | 夹具运行（root，xray v26.11.9） | `IDLELEO_PREVIEW_EVIDENCE=... python3 -I tests/.../Fxx_test.py --go-bin /tmp/idleleo-fix --bash-repo /workspace/audit-wt/bash-main --xray-bin /tmp/xraybin/xray` | F02 183/0、F03 160/0、F07 94/0；含 PASS/FAIL 明细、baseline-compare 证据目录 |
| `fixture-selected-summary.txt` 与 `fixture-Fxx-result.json` | 夹具运行（root） | 本轮较早复跑选定夹具（`/tmp/audit-ev/sel/`） | F06/F16/F17/F19/F22/F25/F27 结果；F22 10 环境失败、F21 超时未列通过；详见 `fixture-notes.md` |
| `fixture-notes.md` | 说明 | 人工汇总 | 本地环境限制、夹具结果界定、沙箱场景摘要、新增单测列表 |
| `ux-full.json` | 真实 PTY 运行 | `/tmp/ux_matrix3.py`（最终二进制；216 例 + 特殊终端） | matrix 每例 lang/cols/rows/screen/lines/maxwidth/overflow/format/replacement/rendered；special no_color/ascii；脚本/二进制信息见 07/12 |
| `i18n-audit.json` | 静态审计 | 解析 `internal/i18n/catalog.json`（1582 条×6 语言） | missing/empty/rawKey/placeholder 统计；同源技术术语抽样；显式参数索引等价统计 |
| `perf.json` / `perf-summary.txt` | 真实运行（wait4/PTY） | `/tmp/perf_audit.py`（root；隔离临时目录） | meta（binary SHA、host、timestamp、缺失工具）；每次/汇总墙钟、user/sys、RSS、p95；规模 1/10/50/200/1000 与 1/10/50/200；失败回滚；菜单 PTY；Bash help/menu；unavailable 项 |
| `review-issues.md` | 审计记录 | F 角色源码/沙箱 findings + 修复复核 | 已修复 12 类、OPEN P1/P2/P3 清单（O-01–O-17）与位置/处置 |
| `independent-review.md` | 独立复审 | 角色 J 只读复审（见 14） | 原始结论 PASS WITH ISSUES、B1–B6 阻断项及修正结果、非阻断建议处理、已核验通过项 |
| `CHECKSUMS.sha256` | 校验 | `sha256sum` 本目录全部证据文件 | 供复核证据未被篡改；与 git 提交共同固定 |

## 不可篡改性与局限

- 本目录随 git 提交固定并与 `04/05/12/14` 中的提交 SHA/二进制 SHA 绑定；运行环境无只读挂载/透明日志服务，因此“不可篡改”依赖 git 历史 + `CHECKSUMS.sha256` 复核，而非硬件/远端存证。
- 历史证据目录 `tests/go-parity/evidence/rc-final-20261220/` 绑定旧提交且 `checksums.sha256` 缺 65 个文件；本轮未复用其作为当前候选通过依据（详见 11）。
- 未验证/环境受限项见 `13-REMAINING-LIMITATIONS.md`；本索引不对未运行项提供“通过”证据。
