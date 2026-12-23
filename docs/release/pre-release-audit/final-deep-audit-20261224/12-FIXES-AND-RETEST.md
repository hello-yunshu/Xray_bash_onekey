# 12 — 修复记录与回归证据

最终本地审计分支：`audit/final-deep-audit-20261224`；最终 HEAD：`8f51de4c4db07b43271857e3ae39bb8fe1b139db`，基于冻结 `origin/main` `2a446f6dd`。未推送、未创建 PR、未打 tag/Release、未切渠道。

## 1. 修复清单

### FIX-01 — 自动更新失败状态被错误覆盖为 degraded
- 提交：`ab4b9d7e30f9f67a7c9a8b10bb60f9c69782755b`（`fix(audit): preserve failed auto-update status and classify supervisor marker`）。
- 根因：`internal/schedule/schedule.go:autoUpdateJob` 只有 manifest 成功加载才把 `anyConfigured` 置 true；组件清单 404/Go 通道 JSON 损坏时 `upgradeFailed` 已为 `failed`，结尾 `if !anyConfigured { result="degraded" }` 又覆盖真实失败并追加“未配置通道”。
- 修复：URL 非空即视为已配置；仅 `!anyConfigured && result!="failed"` 才降级，仅 `anyConfigured && result=="degraded"` 才改 ok。
- 回归：新增 `internal/schedule/auto_update_failure_status_test.go` 两用例。修复前 `work/evidence/repro-schedule-failure-before.log` 实测 `degraded`；修复后 `repro-schedule-failure-after.log` PASS；`go test ./internal/schedule ./internal/componentupdate` 通过。
- 矩阵行：C-035、C-060（N-07/N-08 对应项）。

### FIX-02 — 用户变更后分享信息落盘失败静默
- 提交：`f93a185ec7aaaae057b33e3a5980d32a49a7b1ba`（`fix(audit): surface share-info refresh failures on user mutations`）+ `8f51de4c4`。
- 根因：`xray user add/remove/uuid` 直接丢弃 `persistShareInfo` 错误，email 路径未刷新；install/edit 已有警告，处理不一致。
- 修复：`internal/cli/shareinfo.go` 新增 `refreshShareInfo`；user add/remove/uuid/email 提交成功后统一调用，失败返回 `share-info:` 警告（JSON `warnings`，文本直接输出），不把已成功提交的事务误报为失败。
- 回归：新增 `internal/cli/shareinfo_warning_test.go:TestUserAddReportsShareInfoWriteFailure`（把 `etc/idleleo/info` 占成普通文件强制落盘失败；验证 rc=0、warnings 有 `share-info:`、新用户已写入配置）。`work/evidence/shareinfo-warning-test.log` PASS；`go test ./internal/cli ./internal/schedule` 通过。

### FIX-03 — i18n 用户消息门禁未分类字面量（两处来源）
- 冻结 main：`internal/cli/container.go:108` 新增 supervisor 生命周期机器标记未分类。`ab4b9d7e3` 在 `i18n/go/user_messages.json` 加精确 `kind=machine` 白名单并说明用途；新增 `i18n/tests/test_go_public_messages_inventory.py` 直接对真实仓库跑 `check()`。
- `f93a185ec` 初次引入 3 处 `warning: ` 文本字面量导致门禁红灯（GI/ABCH 复测发现）；`8f51de4c4` 去除字面量改直接输出 `share-info:` 前缀。
- 回归：最终 HEAD `check_go_user_messages.py` 通过（186 个产品 Go 源，1707 条消息）；Python 回归测试见 `work/evidence/final-gates-8f51.log`。

## 2. 最终构建与冒烟

- 构建脚本：`packaging/build-go-release.sh`，Go 1.27.4，vendor 离线，CGO_ENABLED=0，双架构，`VERSION=0.3.0-rc.3-audit.20261224`；`manifest.json` 绑定 `sourceCommit=8f51de4c4db07b43271857e3ae39bb8fe1b139db`。
- SHA256：

| 资产 | SHA256 |
|---|---|
| `idleleo-linux-amd64` | `7746953f3f10ddedc80b33586276422480bd7583a119704378c6a5bf35a60f30` |
| `idleleo-linux-arm64`（交叉编译，未执行） | `800ed82216351aa752fdf00c89c7488fa220376971fed2be386d7f7016ea1a60` |
| `idleleo-recover-linux-amd64` | `d8fb61245f213cec8d5513c1258125dd6b8104d5f6767075f6dd0548bb8729b3` |
| `idleleo-recover-linux-arm64` | `aa672dfd8b2e669f5a2899138e0f6b26c531cadd33330419ef996e6cb95bd062` |

- 冒烟：`idleleo-linux-amd64 --version` 显示 `0.3.0-rc.3-audit.20261224（Go）`；隔离根 `xray generate --mode reality --transport raw` rc=0、配置 0600（`work/evidence/final-smoke.log`，需以最终哈希重建后的复跑为准）。
- `work/final-build/` 为临时构建产物，不提交 Git。

## 3. 回归范围与未完成项

- 已通过：定向 Go 包（cli/schedule/componentupdate 等）、gofmt、go vet、i18n 门禁与 Python 回归、隐私门禁、矩阵重算 MATCHES。
- 受环境限制未完整通过/未执行：`go test ./...` 中依赖宿主端口的 `internal/xraycfg`/`internal/deploy` 用例（宿主 8080/10080 被占）；真实 root/systemd/Docker、真实公网 ACME、真实存量迁移、物理 arm64。
- 这些未完成项不写成通过，进入 13 号文档与最终裁决条件。