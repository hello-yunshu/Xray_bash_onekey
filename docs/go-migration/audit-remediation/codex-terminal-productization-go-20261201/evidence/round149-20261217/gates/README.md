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

## 说明

- `race` 需要 cgo；系统无 gcc，使用仓库外的 bundled GCC 14 wrapper（绝对路径不入库）仅用于本机验证，不改变仓库或 CI。
- 默认中文 locale 的 1 个 i18n 断言失败属于环境差异，CI 英文 locale 通过；详见 `../p1c/README.md`。
- 颜色扫描修复前的 CI 失败原样保留在 `../ci/head-3834a40bd-security-regression.sanitized.log`。

## 推送后 CI 尝试记录

- 首次推送 `b18256e31`：production-risk 已为 0（原 3 处修复生效），但本报告一句说明包含反例转义字面量，触发 `docs=1`；失败 job 日志归档为 `../ci/head-b18256e31-attempt1-security-regression.sanitized.log`，随后改写措辞并复跑本地 `101 passed / docs=0`。
- 第二次推送 `f179c993f`：8/8 workflow success，32 checks 中 30 success / 2 skipped / 0 failure；Test Install 23 success / 0 failure / 1 skipped，security-regression 与 release-gate 均 success；CI 日志明确 `found 0` 与 `101 passed, 0 failed`。证据：`../ci/head-f179c993f-*`。
- 3834a40bd 原始失败日志（`found 3` 与三处 DETAIL）已归档为 `../ci/head-3834a40bd-security-regression.sanitized.log`，未改写原始流。
- P1-A 可重放：`python3 .../p1a/replay_signal_matrix.py --bin /tmp/idleleo-r149 --root /tmp/r149-fakeroot --out /tmp/replay-p1a --all`，18/18 与归档一致；日志 `p1a-replay.log`。
