# Round149 云端门禁记录（P0-A）

- 日期：2026-12-17
- 源码：`3834a40bd`（HEAD `7eff6b32` 仅 docs）；仅修改 Round147 harness 两个 Python 文件
- 环境：Linux amd64，uid 1000 非 root；Go 1.27.4（`go1.27.4 linux/amd64`）；Python 3.13；bundled GCC 14（仅 race 需要的 cgo）；无 Docker/systemd/根权限
- 二进制：`idleleo-r149` `4a6b3c58…aa1f`；`idleleo-recover-r149` `6f0ceb4f…c34f`（见 `binaries.sha256`）

| 命令 | 结果 | rc | 日志 |
|---|---|---|---|
| `gofmt -l cmd internal` | 无输出 | 0 | `fmt-vet.log` |
| `go vet ./...` | 通过 | 0 | `fmt-vet.log` |
| `go test ./... -count=1` | 29 个包 ok，无 FAIL | 0 | `full-test.log` |
| `CGO_ENABLED=1 CC=<bundled gcc> go test -race ./internal/cli ./internal/deploy ./internal/xraycfg -count=1` | 三包 ok | 0 | `race.log` |
| `python3 .github/test/test_color_output.py` | `101 passed, 0 failed`；production-risk=0 | 0 | `color-output-r149.log` |
| `python3 tests/go-parity/parity/scripts/check_evidence_hygiene.py --mask .` | `0 finding(s)`（提交前，94053 files） | 0 | `privacy-hygiene-pre-commit.log` |
| i18n 56 tests / 用户消息扫描 / catalog | OK；151 sources；1564 messages | 0 | `i18n-python.log` |
| `python3 -m py_compile` 两个 harness | 通过 | 0 | 本地命令，见报告 |
| P1-C 当前 SHA 语言偏好真实进程矩阵 | 14/14 用例 PASS；17 个真实 PTY 会话；业务事务 NOT_RUN | 0 | `p1c-language-preference.log` |
| P1-C 默认动态输出 harness 与六语矩阵 | 6 个 harness 测试 PASS；108/108（54 CLI + 54 PTY）；0 沙箱写入 | 0 | `p1c-dynamic-output.log` |
| `8c36c7794` 翻译精度与全量 Go 门禁 | ru/ko 回归先红后绿；go vet/test 全过；i18n 56 tests；catalog 1564；151 sources | 0 | `p1c-dynamic-product-gates.log` |
| P1-C 动态输出最终**暂存后**颜色/隐私门禁 | 颜色 101 passed / 0 failed；隐私 0 findings | 0 | `p1c-dynamic-final-gates.log` |

## 说明

- `race` 需要 cgo；系统无 gcc，使用仓库外的 bundled GCC 14 wrapper（绝对路径不入库）仅用于本机验证，不改变仓库或 CI。
- 默认中文 locale 的 1 个 i18n 断言失败属于环境差异，CI 英文 locale 通过；详见 `../p1c/README.md`。
- 颜色扫描修复前的 CI 失败原样保留在 `../ci/head-3834a40bd-security-regression.sanitized.log`。
- 语言偏好补证后复跑：颜色 `101 passed, 0 failed`、隐私 `0 finding(s)`；3 个相关 Go 语言偏好回归均 PASS。日志：`p1c-language-color.log`、`p1c-language-privacy.log`、`p1c-language-go-test.log`。
- 首次暂存时原始流命名为普通 `.log`，颜色门禁正确报 `found 316`；失败保留为 `p1c-language-color-staged-failure.log`。随后仅将原始流改为扫描器既有的 `.pty.log` 终端证据类型，没有修改扫描器或新增豁免。
- 默认动态输出证据也先精确暂存再跑最终颜色门禁，避免只扫 tracked baseline 而漏掉新增文件。首次 pyte/ZWNJ 失败和修复前矩阵分别原样保留在 `../p1c/dynamic-output-attempt1-failed-zwnj/`、`../p1c/dynamic-output-attempt2-pre-translation-fix/`；没有为它们新增目录豁免。

## 推送后 CI 尝试记录

- 首次推送 `b18256e31`：production-risk 已为 0（原 3 处修复生效），但本报告一句说明包含反例转义字面量，触发 `docs=1`；失败 job 日志归档为 `../ci/head-b18256e31-attempt1-security-regression.sanitized.log`，随后改写措辞并复跑本地 `101 passed / docs=0`。
- 第二次推送 `f179c993f`：8/8 workflow success，32 checks 中 30 success / 2 skipped / 0 failure；Test Install 23 success / 0 failure / 1 skipped，security-regression 与 release-gate 均 success；CI 日志明确 `found 0` 与 `101 passed, 0 failed`。证据：`../ci/head-f179c993f-*`。
- 3834a40bd 原始失败日志（`found 3` 与三处 DETAIL）已归档为 `../ci/head-3834a40bd-security-regression.sanitized.log`，未改写原始流。
- P1-A 可重放：`python3 .../p1a/replay_signal_matrix.py --bin /tmp/idleleo-r149 --root /tmp/r149-fakeroot --out /tmp/replay-p1a --all`，18/18 与归档一致；日志 `p1a-replay.log`。
- `8c36c7794` 真实 CI：8/8 workflow success，32 checks = 30 success / 2 skipped / 0 failure；Test Install run `50062486726` = 23 success / 1 skipped / 0 failure。API 快照：`../ci/head-8c36c7794-*`。
- `605c271a7`（P1-C 证据提交）真实 CI：8/8 workflow runs success（Test Install run `50067534113`），32 checks = 30 success / 2 skipped / 0 failure，Test Install 23 success / 1 skipped / 0 failure；skipped 为 `release-candidate-gate` 与 `generate-review-artifact`，未计为 PASS。API 快照：`../ci/head-605c271a7-*`。
- 随后的 `11d889578` 为文档/索引集成提交，未继承 `605c271a7` 的结果。真实 CI：7 success / 23 cancelled / 1 failure（`release-gate`）/ 1 skipped；cancelled 由紧随其后的 `0fac0999d` 推送按并发策略取代，`release-gate` 因必需作业被取消而失败，故判定 **INCONCLUSIVE**，不是 PASS，也不当作产品代码失败。快照：`../ci/head-11d889578-check-runs.json`。
- `0fac0999d`（CI 归档提交）在收尾时 CI 仍在运行（30 checks：12 success、0 failure、其余未完成、1 skipped），最终结果留待下一轮读取。
