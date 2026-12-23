# P2/P3 全量收口 — 最终验证记录

## 最终候选

- 代码候选提交：`2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea`（`audit/final-deep-audit-20261223` 分支；矩阵/文档在后续审计文档提交落盘，`internal/ cmd/ tests/ docker/ i18n/ go.mod go.sum` 与候选一致）
- 干净候选 worktree：`/Users/yunshu/Doubao/chats/2026-12-23/new-chat-19/p2p3-r8`（detached，`git status` 干净）
- 最终二进制：VM `/tmp/gates-r8-idleleo`，SHA256 `b1c50a9e4080e3720f9335788e40001942c2fb7fa5494b1773109f8aac860888`，`vcs.revision=2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea`，`vcs.modified=false`，Linux arm64 go1.27.4
- 构建命令：`CGO_ENABLED=0 go build -mod=vendor -trimpath -o /tmp/gates-r8-idleleo ./cmd/idleleo`
- L0 adapter 二进制 SHA256：`1ca61188a1926a08fa45e8f5efc64acd423035cdb8b6b28463332996c433bf08`（`productCommit=2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea`）
- Bash oracle：`/tmp/bashpin` @ `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc`（v3.3.7），`install.sh` SHA256 `9341cd58e5656fe6a16f73e6ab2caafff1771c9b78d3ee43047f585c09c6cc22`

## 最终门禁（全部在最终候选/干净树实跑）

| 门禁 | 结果 | 证据 |
|---|---|---|
| `gofmt -l internal cmd` | 无输出通过 | VM 实跑 |
| `go vet ./cmd/... ./internal/...` | 通过 | VM 实跑 |
| `python3 i18n/tools/check_go_user_messages.py` | 通过，183 product Go sources / 0 findings | `b3b8788a2` 删除 nginxtls stale allowlist 条目 |
| `go test ./internal/... ./cmd/... -count=1 -v`（root 隔离命名空间、空 `/etc/idleleo`、xray passwd/group 过滤） | **33 包 ok / 0 FAIL**，rc=0 | `test-output-full-clean.log`、`test-output.log` |
| Native L0 (`run_parity.py --require-live --native-go-dir p2p3-r8 ... --require-native-l0`) | **LIVE_PINNED_CLEAN: 83/83 MATCH; SOURCE_BUILT_NATIVE_GO_L0; release_certified=False** | `VM7/l0.log`、`VM7/l0/functional_parity.json`（`productCommit=2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea`、`goBinSha256=1ca61188a1926a08fa45e8f5efc64acd423035cdb8b6b28463332996c433bf08`） |
| F01–F28 (`run_gate_inventory.py --go-bin /tmp/gates-r8-idleleo --product-commit ...`) | **PASS=28 FAIL=0 BLOCKED=0** | `VM7/f.log`、`VM7/f-inventory/summary.json`（`productCommit=2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea`、manager sha256=`b1c50a9e4080e3720f9335788e40001942c2fb7fa5494b1773109f8aac860888`） |
| 矩阵统计 `python3 recompute_stats.py --verify` | **MATCHES**；406 行，FULL_EQUIVALENT 315 / FULL_BETTER 15 / INTENTIONAL_DIFFERENCE 76，open_total=0 | `stats.json`、`05-FEATURE-PARITY-STATS.json` |
| F 夹具完整性 | `tests/go-parity/parity/features` 相对 `c3b24bdb8` 零差异 | `git diff --stat` 为空 |
| 测试名/路径/提交引用 | 全部引用 `Test*` 0 missing；源码路径 0 missing；引用提交与路径匹配 | 自动核对 + 独立复核 |

## 关键修复与复测

- 上轮 `e9310bf52` 被退回的 120 项收口目标：已全部关闭（`120/120`），不再采用统一 `FULL_EQUIVALENT` 或模板证据。
- 上轮独立复核 `o_000Qlb0KUBB` 的 12 个 `NEEDS_FIX`：C-035、C-088、C-097、C-125、C-126、C-146、C-155、C-158、C-173、C-256、C-288、C-315 已逐项在代码/测试/描述/证据/分类中落实（明细见 `12-FIXES-AND-RETEST.md` 与 `REVIEW.md`）。
- 39 行 `PASS_WITH_NOTE` 与全部关闭行已按复核意见清理旧缺口/未解决措辞；新核对中发现的 15 行矛盾措辞（C-050/C-082/C-083/C-095/C-098/C-123/C-139/C-140/C-180/C-183/C-185/C-186/C-189/C-295/C-377）与 15 处失效源码/证据路径、C-164 提交归因一并修正；C-295 按事实归为 `INTENTIONAL_DIFFERENCE`（Go 不调用系统包管理器）。
- F10 `nginxtls.go` 缺 `--version` 恢复 usage + exit 2；F16 GeoData 资产清单迁至 `etc/idleleo/conf/xray/geo_assets.json`；F21 公网 share host 探测失败静默回退本地地址；F24 Docker 入口默认 `exec idleleo container supervise --container` 并保留固定契约兼容函数与 `fake-systemctl` shim。
- 全量 Go 测试隔离清理、单测实跑与 F 门禁均在最终候选完成；未修改 F 夹具期望，未放宽任何门禁。

## 边界

- 真实公网 ACME/入站、物理 arm64/VPS、多发行版、生产签名/外部 native bundle 内部行为等仍为外部验证边界；详 `13-REMAINING-LIMITATIONS.md`。正式稳定版仍 NO-GO，本轮未打 tag/Release、未改 main、未 force-push。
