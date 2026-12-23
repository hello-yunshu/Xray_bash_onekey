# 12 — 修复、矩阵收口与复测（第八轮审计退回修正）

- 本轮产品候选：`4be66828eced67b47cfac8ca1037d09e042b9f95`；二进制：`/tmp/gates-r9-idleleo`，SHA256 `2cb4efa8e41f4b4c3613541e0f137a246fcc534b4a86c92913372432541ac1ad`
- 矩阵：406 行；`FULL_EQUIVALENT 322` / `FULL_BETTER 16` / `INTENTIONAL_DIFFERENCE 68` / `PARTIAL 0`；`open_total=0`（P0–P3 均为 0）
- 120 项目标行真实状态：**118 项 `FULL_EQUIVALENT`/`FULL_BETTER`**（FE 117 + FB 1 C-304）+ **2 项已批准 `INTENTIONAL_DIFFERENCE`**（C-256、C-315，2026-12-24 用户批准）；**open=0**。
- 基线既有 66 项 `INTENTIONAL_DIFFERENCE` 保留原有批准状态；**2026-12-24 用户明确批准 C-256、C-315 按 Go 现有设计作为 `INTENTIONAL_DIFFERENCE`（新增批准 2 项）**，当前 ID 合计 68 项；批准依据记录于 `docs/release/pre-release-audit/15-P2-P3-FINAL-DISPOSITIONS.md`，不改代码、不发布。
- 未整体回退此前 114 个已通过项；此前 C-035/C-088/C-097/C-125/C-126/C-146/C-155 等整改保留；本轮未修改任何 F 夹具期望。

## 10 项未批准 INTENTIONAL_DIFFERENCE 逐项处置

| C-ID | 级别 | 返工前错误状态 | 本轮最终结果 | 修复提交 | 关键行为与证据 |
|---|---|---|---|---|---|
| C-158 | P2 | INTENTIONAL_DIFFERENCE | **FULL_EQUIVALENT** | `4be66828eced67b47cfac8ca1037d09e042b9f95` | 新增 `internal/rill/static.go:StaticVerify` 与 `idleleo rill verify-static`：检查 13 个必需文件、`var/spool/rill-xray-agent-apply`、`bash -n` manager 脚本、native manage 可执行，并设 `RILL_XRAY_AGENT_VERIFY_REQUIRE_CONFIG=1` 调用 `verify-static <root>`；`rill verify` 仍转发 `verify-live`，F22 保持 PASS。测试：`TestStaticVerifyRunsSyntaxAndNativeVerifyStatic`、`TestStaticVerifyRejectsMissingFilesAndStaging`、`TestStaticVerifyPropagatesCommandFailures`、`TestRillStaticVerifyRequiresCompleteTree`、`TestRillManagerSubcommandsForwardToNativeManager`、`TestRillManagerArgsMapsVerifyToLiveVerify` |
| C-256 | P3 | INTENTIONAL_DIFFERENCE | **INTENTIONAL_DIFFERENCE（2026-12-24 用户批准）** | `ab66a64422b1e36c6da5e656a80e402567dd9846` | Go 发布物为签名 JSON manifest + 二进制（`internal/release/release.go:Apply`、`signature.go`），不复刻 Bash shell 发布包；2026-12-24 用户批准按 Go 现有设计作为设计差异处理，批准依据见 `15-P2-P3-FINAL-DISPOSITIONS.md`；保留 release apply/验签/回滚测试证据，不改代码、不发布 |
| C-274 | N/A | INTENTIONAL_DIFFERENCE | **FULL_EQUIVALENT** | `4be66828eced67b47cfac8ca1037d09e042b9f95` | 扩展 `internal/xraycfg/camouflage.go:ProbeCamouflage`：完成 TLS 握手、10 秒总超时、`InsecureSkipVerify`、TLS1.3/X25519/ALPN HTTP2 与 HEAD 3xx redirect 探测；新增 `idleleo xray target-probe --host <host> [--port 443] [--json]`。测试：`TestProbeCamouflageRequiresHost`、`TestProbeCamouflageReachesLocalTLSFront`、`TestProbeCamouflageReportsRedirectAsDegraded`、`TestProbeCamouflageRejectsUnreachableFront`、`TestXrayTargetProbeCommandJSON` |
| C-288 | P3 | INTENTIONAL_DIFFERENCE | **FULL_EQUIVALENT** | `4be66828eced67b47cfac8ca1037d09e042b9f95` | 新增 `internal/netcfg/public.go:DetectPublicNetworkCapabilities` 与 `idleleo net public [--json]`：IPv4/IPv6 分别探测 `https://ip.me`、`https://ip.im`，校验返回 IP 与地址族，推导 `dual/ipv4/ipv6/none`；保留本地枚举视图。测试：`TestDetectPublicNetworkCapabilitiesModes`、`TestProbePublicIPValidatesAndFallsBackAcrossEndpoints`、`TestFetchPublicIPRejectsNon200AndInvalidURL`、`TestNetPublicCommandJSONAndText` |
| C-295 | N/A | INTENTIONAL_DIFFERENCE | **FULL_EQUIVALENT** | `58a6b01fbedf5c6622a74038adde600e22f9c57c` | 核对 `internal/cli/deps.go` 确有 `deps check/install`：映射 apt-get/dnf/yum/apk/zypper，`install` 要求 `--yes`、拒绝非 root/sandbox、5 分钟超时并重查；此前“Go 不调用包管理器”表述错误，已纠正。测试：`TestDepsInstallRequiresYesBeforeRunningPackageManager`、`TestDepsInstallInvokesWhitelistedPackageManagerWithYes`、`TestDepsInstallRefusesNonRoot`、`TestDepsCheckLooksForDbusDaemonBinary` |
| C-296 | N/A | INTENTIONAL_DIFFERENCE | **FULL_EQUIVALENT** | `46e44cb4934bcd271992d560bc462214a725c35c` | `internal/cli/deps.go:depsInstall` 为真实包管理助手，复用包管理器映射、确认门、root 检查与超时保护；测试同 C-295（`deps_flow_test.go`） |
| C-304 | P3 | INTENTIONAL_DIFFERENCE | **FULL_BETTER** | `c0006395a10669f0c2d25087366ad323d59c5ddc` | Bash `install.sh:maintain@14467` 实为打印“该选项暂时无法使用”并 exit 0 的禁用占位；Go 提供真实 `idleleo doctor` / `idleleo repair`（`internal/cli/doctor.go`、`repair.go`、`internal/doctor`、`internal/repair`）。测试：`TestDoctorHealthySandbox`、`TestRepairFixesModesAndReports`、`TestRepairCreatesDirsAndRestrictsModes` |
| C-315 | P3 | INTENTIONAL_DIFFERENCE | **INTENTIONAL_DIFFERENCE（2026-12-24 用户批准）** | `71784ec3e84c6fba2db38462a41dab7144e0d40e` | Bash 同步 `install_config.shell_version`；Go 无 `shell_version` 字段，改用 `internal/store/metadata.go:InstallSnapshot` 与 `internal/deploy/deploy.go:Install` 记录实际 EngineVersion/Port/Target 快照；2026-12-24 用户批准按 Go 现有设计作为设计差异处理，批准依据见 `15-P2-P3-FINAL-DISPOSITIONS.md`；保留 `TestInstallMetadataSnapshot` 等测试证据，不改代码、不发布 |
| C-380 | N/A | INTENTIONAL_DIFFERENCE | **FULL_EQUIVALENT** | `46e44cb4934bcd271992d560bc462214a725c35c` | `internal/cli/service.go:serviceCommand` 已有 `service enable|disable --unit <unit> [--container]`；`internal/service/service.go:Apply` 经真实 root 写门禁调用 `systemctl enable|disable <unit>.service`，受管单元由 `CheckUnit` 约束，sandbox root 拒绝。测试：`TestApplyAcceptsEnableDisable`、`TestApplyRejectsSandboxRootAndUnsupportedAction` |
| C-391 | P3 | INTENTIONAL_DIFFERENCE | **FULL_EQUIVALENT** | `7433f3cc124df209731ed428bdc240813b6f29cf` | `ModeTLSDirect` 仅作编辑期分类，不写入持久化 metadata；`internal/deploy/edit.go:updateMetadataAfterEdit` 在 direct TLS 编辑时保留安装期可加载 TLS 标签，落盘配置/元数据仍为标准 TLS 语义。测试：`TestEditConfigDirectTLSKeepsMetadataLabel`、`TestUpdateMetadataAfterEditKeepsLoadableTLSLabel` |

## 证据锚点与逐行索引修复

- `work/P2P3-final/VERIFICATION.md` 已扩展为 124 个 `### C-xxx` 小节：120 个目标行 + 4 个恢复行（C-274、C-295、C-296、C-380）；每节包含状态、功能、代码位置、测试名/命令、断言要点、真实复测结果、修复提交、证据路径。
- 矩阵中所有 `work/P2P3-final/VERIFICATION.md#C-xxx` 引用均由对应的 `### C-xxx` 解析；120 个目标行全部追加自身锚点并保留原有测试/证据引用；`C-034` 的旧 `docs/.../15-P2-P3-FINAL-DISPOSITIONS.md` 省略路径已改为仓库真实路径 `docs/release/pre-release-audit/15-P2-P3-FINAL-DISPOSITIONS.md`。
- 新增只读核对脚本 `work/P2P3-final/verify_refs.py`：实测 `anchors_defined=124`、`anchor_refs=124`、`targets=120`、`distinct_tests=172`、`source_paths=137`、`errors=0`。

## 最终复测

- Go 全量：33 包 ok / 0 FAIL，rc=0，4321 行日志（`test-output-full-clean.log`）
- gofmt 无输出；`go vet ./cmd/... ./internal/...` 通过；`check_go_user_messages.py` 186 sources / 0 findings；`translate_go.py --check` 1707 messages 通过
- Native L0：83/83 MATCH，`productCommit=4be66828eced67b47cfac8ca1037d09e042b9f95`，adapter sha256 `78a0751305770ef91b95e8c7499bd4940b6075e0fdac28d11f9348dd04f2e91b`（`VM8/l0.log`、`VM8/l0/functional_parity.json`）
- F01–F28：28/28 PASS，`productCommit=4be66828eced67b47cfac8ca1037d09e042b9f95`，manager sha256 `2cb4efa8e41f4b4c3613541e0f137a246fcc534b4a86c92913372432541ac1ad`（`VM8/f.log`、`VM8/f-inventory/summary.json`）
- `recompute_stats.py --verify`：`MATCHES`；406 行，FE 322 / FB 16 / ID 68 / PARTIAL 0，open_total=0（P0–P3 均为 0）
- 待批准项：无（C-256、C-315 已于 2026-12-24 经用户批准为 `INTENTIONAL_DIFFERENCE`）；真实环境/发布边界见 `13-REMAINING-LIMITATIONS.md`
