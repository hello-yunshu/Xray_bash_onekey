# 06 回归记录（实测覆盖返工）

- 分支：`fix/final-deep-audit-20261224-measured-rework`；最终产品代码提交：`427025bc9de928e8dbfc4969c16a9bad9cd06367`（基于 `5f24f2356`，共同基线 `2e3ea25b0`）。
- 本轮新增产品修复 `427025bc9`：
  - `internal/cli/traffic.go`：`xray traffic` 缺 iftop 时在真实 root（`--root /`、euid 0）自动调用系统包管理器安装；`--no-install-package` 禁用自动安装；沙箱/非 root 返回 2 且不调用包管理器；安装失败 rc=1；已有 iftop 直接运行；`flags.go` 增加 flag；新增/更新 `traffic_install_test.go`、`traffic_test.go`、`menu_traffic_iftop_test.go`。
  - `internal/schedule/schedule.go`：`geodata-refresh` 比较 `geo_version.json` 与双资产字节，同版本且校验匹配时跳过重写/服务重启；校验失败保留旧文件；真实 root 服务重启失败或重启后非 active 时恢复旧版本/资产并 best-effort 重启 xray；新增 `geodata_rework_test.go`。
- 定向回归：`go test ./internal/cli ./internal/schedule -count=1` 通过；逐条行为重测见 `closure-evidence/measured-rework-20261224/C-107.log`、`N-14.log`、`N-04.log`、`N-05.log`、`N-06.log`、`N-15.log`、`C-160.log`、`C-311.log`、C-318..C-326 同名日志。
- 上一轮 `eb23164f5` 的 `cert.go` 缺失 `schedule/jobs.json` 修复与 C-315、Nginx 菜单/upstream/回滚、F20、F25、端口隔离、备份恢复、无 ldflags 版本等修复保留；对应测试型行已在最终产品提交上定向重跑（`tests/C-037.log`/`C-388.log`/`C-315.log` 等按矩阵 Evidence）。
- 全量探针 `PASS=297 FAIL=0`（统一版本注入构建二进制 SHA：idleleo `00c42153…`、recover `113efc99…`、candidate `e06dcf9d…`、parity `425fb15d…`）；155 条定向测试于 2026-12-25 全部重放，155/155 PASS；矩阵结果未变：`EQUIVALENT 381`、`BETTER 17`、`INTENTIONAL_DIFFERENCE 49`、`NOT_APPLICABLE 5`，`PARTIAL/DESIGN_DIFFERENCE_PENDING/UNVERIFIED` 均 0。
- 语义/宽松断言补强：G-01、G-09 改为真实 `idleleo-recover`/bridge PREPARED→ROLLED_BACK 与 COMMITTED 拒绝；G-02 精确断言 `version_compare` 输出 `-1`；C-264 用本地 SOCKS5 shim 实测 doctor 完成 SOCKS 握手+HTTP GET 并报告 `REAL_CLIENT_PASS`；C-311 独立记录每条 stats 退出码并精确断言；C-303 探针构建注入固定版本。
- SEC-01：2026-12-25 实拉最新 `v2026.12.22.7918`，Ed25519 验签与两个架构资产/清单 SHA256 全过（`sec01-live/verify.log`）。
- 尚未在本云主机重跑的真实外部环境门禁（`.223` 真实 systemd F01–F28、`.87` QEMU/KVM 存量迁移、QEMU arm64 完整验收、远端 GitHub CI）因无对应主机/虚拟化/凭据无法执行，列为待补真实环境门禁，不伪称通过；详见 `13-REMAINING-LIMITATIONS.md`。
