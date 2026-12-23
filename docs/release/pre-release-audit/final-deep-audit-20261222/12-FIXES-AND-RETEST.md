# 12 — 修复、矩阵收口与复测（最终）

- 最终代码候选：`2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea`；二进制 SHA256：`b1c50a9e4080e3720f9335788e40001942c2fb7fa5494b1773109f8aac860888`
- 矩阵：406 行；FULL_EQUIVALENT 315 / FULL_BETTER 15 / INTENTIONAL_DIFFERENCE 76；open_total=0（P2=52、P3=134 全部关闭）
- 上轮 120 项收口目标全部关闭：`120/120`（上轮退回的 12 个 `NEEDS_FIX` 与 39 个 `PASS_WITH_NOTE` 逐项落实到代码/测试/描述/证据；其余关闭行同步清理旧缺口措辞并修正提交归因）
- 未修改任何 F 夹具期望；F10/F16/F21/F24 已恢复为 `b111ce6b6^`/`c3b24bdb8` 原始内容，产品适配做在 Go 代码中。

## 上轮 12 个 NEEDS_FIX 逐项收口

| C-ID | 级别 | 最终结果 | 修复提交 | 关键行为/证据 |
|---|---|---|---|---|
| C-035 | P2 | FULL_EQUIVALENT | `2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea` | `autoUpdateJob` 统一更新 manager/Xray/Nginx，签名 channel、按组件失败抑制与显式 degraded；`TestAutoUpdateJobAppliesConfiguredXrayChannelEndToEnd`、`TestAutoUpdateJobReportsExplicitDegradationWithoutChannels`；F14 degradation 文案含 `retained` 且不声称旧 cron 保留 |
| C-088 | P2 | FULL_EQUIVALENT | `71784ec3e` | Fail2ban 提供模块/规则/信任/封禁管理；新增 `Fail2banRegexSelfCheck` 与 `TestValidIPOrCIDRAcceptsIPv4IPv6AndRejectsMalformed`、`TestFail2banRegexSelfCheckRunsForNonEmptyLogsAndReportsFailure`、`TestFail2banTrustPersistsAndRollsBackOnReloadFailure`；描述如实说明 Bash 无手动 banip |
| C-097 | P3 | FULL_EQUIVALENT | `159c74cc7` | 修正映射：Bash `xray_status_add` 是 stats/api/policy 配置写入；Go `stats enable|disable|repair-listen` 对应实现，`TestStatsEnableDisableAndRepairCLI`、`TestStatsEnableRemovesLegacyStatusConfig` |
| C-125 | P2 | FULL_EQUIVALENT | `71784ec3e` | Bash 位置修正 `install.sh:relay_uninstall@12711`；新增 `TestUninstallRelayRemovesFrontAndMisinstalledXrayResidue` 验证 `relay-stream.conf` 与 include 移除 |
| C-126 | P3 | FULL_EQUIVALENT | `71784ec3e` | Bash 位置修正 `install.sh:relay_clean_xray_residue@12699`；同一新测试验证误装 xray 二进制/config/unit 与 nginx 残留清理 |
| C-146 | P3 | FULL_EQUIVALENT | `71784ec3e` | `rill reload-manager` 新增 `TestReloadManagerInvokesSystemctlTryRestart` 与 `TestRillReloadManagerCLIForwardsTryRestart` 验证 `systemctl try-restart` 转发 |
| C-155 | P2 | FULL_EQUIVALENT | `71784ec3e` | 5 个 RillML 动作参数转发测试、rooted 路径测试、符号链接拒绝测试（`RillML` 改为 `os.Lstat` fail-closed）与 CLI 转发测试 |
| C-158 | P2 | INTENTIONAL_DIFFERENCE | `19a3150fd` | Bash 文件修正为 `scripts/rill_xray_agent_verify.sh`；Go 校验 manager 后转发 live verify，DESTDIR 静态包检查归属外部 native bundle，`TestRillManagerSubcommandsForwardToNativeManager` 覆盖转发 |
| C-173 | P3 | FULL_EQUIVALENT | `ab66a6442` | 修正为 `internal/release/release.go`/`signature.go` 的 manifest 加载、验签、防篡改与失败保留旧二进制；引用 release/signature 真实测试 |
| C-256 | P3 | INTENTIONAL_DIFFERENCE | `ab66a6442` | 发布物为 Go 二进制+签名 JSON manifest，不再分发 Bash shell 发布包；去掉“Rill 发布包映射”，改引 `internal/release` apply 测试 |
| C-288 | P3 | INTENTIONAL_DIFFERENCE | `8251a4eee` | Go 只枚举本机 global unicast 地址、读取配置模式并做 DNS 校验，不依赖公网回显探测；不再宣称 `TestLocalPublicIPsTypes` 等价于公网能力探测 |
| C-315 | P3 | INTENTIONAL_DIFFERENCE | `71784ec3e` | Go 无 `shell_version` 字段；安装时把实际 EngineVersion/Port/Target 写入 metadata 快照供后续读取，`TestInstallMetadataSnapshot` 覆盖 |

## 其他关键修复与清理

- F 夹具适配：`F10`（`nginxtls.go` 恢复缺 `--version` 打印 usage + exit 2，删除自创默认只读测试）、`F16`（GeoData 资产清单移至 `etc/idleleo/conf/xray/geo_assets.json`，资产目录只保留两资产）、`F21`（公网 share host 探测失败静默回退本地地址，不追加 warning）、`F24`（Docker 入口默认 Go supervisor，同时保留 F24 固定契约兼容函数与 `fake-systemctl` 低权限 shim；测试改为 `TestDockerAssetsUseGoSupervisorWithCompatibilityShim`）。
- 验收红线清理：关闭行旧“部分/未确认/外部承担/无对应/待确认”等措辞全部改写为事实描述；`C-097` 错配证据、C-125/126 过时行号、C-146/C-155 缺测试、C-158 文件名、C-173/256 发布证据、C-288 公网探测、C-315 版本同步均已按独立复核意见修正。
- 矩阵引用测试名全量校验 0 missing；`修复提交` 按引用路径最近提交重算（无代码改动的 R11/基线行保留 `—` 或真实实现提交）。
- 行名修正说明：C-097 原基线名为“stats 入站状态注册”，核对 `install.sh:11587 xray_status_add` 后确认为 stats/api/policy 配置写入，故行名修正为“stats 开关（status_config 兼容）”，与 Go `stats enable|repair-listen|disable` 实测对应。
- i18n 门禁：`i18n/go/user_messages.json` 删除已不存在输出字面量对应的 stale allowlist 条目（`b3b8788a2`），`check_go_user_messages.py` 183 sources 通过。

## 最终复测

- Go 全量：33 包 ok / 0 FAIL（`test-output-full-clean.log`）
- Native L0：83/83 MATCH，`productCommit=2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea`，adapter sha256 `1ca61188a1926a08fa45e8f5efc64acd423035cdb8b6b28463332996c433bf08`
- F01–F28：28/28 PASS，`productCommit=2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea`，go-bin sha256 `b1c50a9e4080e3720f9335788e40001942c2fb7fa5494b1773109f8aac860888`
- `recompute_stats.py --verify`：`MATCHES`；矩阵 406 行，open=0
