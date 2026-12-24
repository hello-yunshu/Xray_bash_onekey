# 12 修复与复测（实测覆盖返工）

- 分支：`fix/final-deep-audit-20261224-measured-rework`；最终产品代码提交：`427025bc9de928e8dbfc4969c16a9bad9cd06367`；相对共同基线 `2e3ea25b0` 新增 `427025bc9`（前序 `eb23164f5`、`1113bdb4b`、`5f24f2356` 保留；相对旧 HEAD `5f24f2356` 新增 1 个产品修复提交）。
- 本轮修复：
  - C-107：`internal/cli/traffic.go` + `flags.go`：真实 root 缺 iftop 时自动安装，支持 `--no-install-package`，沙箱/非 root 拒绝且不调用包管理器，安装失败 rc=1，已有 iftop 直接运行；新增/更新 `traffic_install_test.go` 等；行为实测 `C-107.log`，`go test ./internal/cli ./internal/schedule -count=1` 通过。
  - N-14：`internal/schedule/schedule.go`：`geodata-refresh` 版本+资产校验相同则跳过重写/服务重启，校验失败保留旧文件，真实 root 重启失败或非 active 恢复上一代版本/资产并 best-effort 重启 xray；新增 `geodata_rework_test.go`；行为实测 `N-14.log`、`C-084.log`、`C-085.log`、`C-258.log`。
- 语义不匹配探针重写并复测通过：7 个发布/CI 脚本行 C-318..C-326（其中 C-321 非脚行按矩阵）、C-160、N-04/N-05/N-06、N-13/N-14/N-15、C-311；证据为同名日志。
- 旧 155 条证据重跑：`run_test_backlog.py --all` 于 2026-12-25 在最终产品提交上重放，155/155 PASS、0 FAIL，日志 `tests/<ID>.log`；297 条探针全量重跑合并 `PASS=297 FAIL=0`，统一注入版本后二进制 SHA256 为 idleleo `00c421539a44fcf6cc41554d4777276882d4a06f3a9d9a579177b665f2735a05`、recover `113efc99f995e88a177c513ae91c2e224d537e4cc8d587b66edcfa8ed2ee22ca`、candidate `e06dcf9dca8c4064727f61c87181ba8952a555e7d7dee06e22560381d5d468ca`、parity-adapter `425fb15dd6bb216315066956426380a281510f5955c2928ba4b168849d17e5e1`。
- 统计：`recompute_stats.py --write` 后无参运行 `MATCHES 05-FEATURE-PARITY-STATS.json`；`matrixRows=452`、`notApplicable=5`、`verifiedRows=447`、`behaviorVerifiedCoveragePct=100.0`、`evidenceLevel={"实测":447,"未验证":5}`、`pendingDecision=0`、P0–P3 未解决 0。未新增已批准差异（49 项范围不变）。
- 额外补强：G-01/G-09 真实恢复/拒绝、G-02 精确版本比较、C-264 本地 SOCKS5 成功路径、C-311 独立退出码、C-303 固定版本构建；SEC-01 实拉最新外部签名单验证通过（`sec01-live/verify.log`）。
- 最终制品：`work/final-build-rework-20261224/`，`manifest.json` `sourceCommit=427025bc9de928e8dbfc4969c16a9bad9cd06367`、`version=0.3.0-rc.3-measured-rework-20261224`、`goVersion=go1.27.4`；amd64/arm64 主二进制与 recover 二进制 SHA256 见 `manifest.json`/`SHA256SUMS`（例：linux-amd64 `3b621490a28331f6cfb1c265584be050f657f9f53e3e06b77b7214397796be80`，linux-arm64 `638215313c0a86dc28bf31ea6c2c3453416dfb829d16d9ba5e7d3bfff64ca135`）。
