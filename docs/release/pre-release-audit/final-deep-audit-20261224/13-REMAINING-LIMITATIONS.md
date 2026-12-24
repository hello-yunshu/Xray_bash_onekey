# 13 — 剩余限制、未验证项与待裁决事项

最终代码提交：`313acefcb0185f76bd0e526ae0e6a58bfc68b266`。以下均为当前环境无法完成或需用户裁决的事项，不计为产品等价/更优证据，也不伪装通过。

## 1. 真实外部阻塞门禁

| ID | 级别 | 现状 / 影响 | 已尝试证据 | 最小人工操作 |
|---|---|---|---|---|
| GATE-01（DEF-D-001） | P1 门禁 | 当前容器 PID 1 非 systemd；F01–F28、P0 17/17、L0 83/83、Go real-root change acceptance 未在最终提交重跑；真实 Xray/Nginx 服务与通信未验收 | `closure-evidence/real-systemd-blocker.log`（PID 1、systemctl 输出、uid/root 能力）；arm64 仅交叉编译，无实机/QEMU 运行 | 在隔离 Ubuntu/Debian VM（真实 systemd，root）检出分支，重跑 F01–F28、P0、L0、real-root acceptance；记录 commit + 制品 SHA256；arm64 另用实机或 QEMU 标明 |
| GATE-02（DEF-E-001） | P1 门禁 | 未在真实 Bash v3.3.7 存量主机做“备份→迁移→回滚→幂等重跑”，服务连续性/证书/UUID/端口/真实 systemd 未验证；C-315 字段部分仅有隔离根/单测 | `closure-evidence/30-unverified-and-fixes.log`（C-315 往返/回滚测试）；`internal/legacybridge` 单测 | 在隔离旧版 VM 安装 Bash v3.3.7，执行迁移、回滚、幂等重跑并保留配置/证书/UUID/端口/服务连续性日志 |
| GATE-03（DEF-D-002） | P1 门禁 | 未用测试域名或本地 ACME 完成真实 HTTP-01/DNS-01/EAB 签发、续签、失败回滚；未触碰生产 CA 凭据/服务器 | 隔离单测通过（DNS-01/EAB 校验、hook、RFC2136、证书替换与 reload 回滚）见 `closure-evidence/30-unverified-and-fixes.log` | 提供测试域名与隔离 ACME（如 Pebble/staging 环境，禁止生产凭据），在 VM 跑签发/续签/失败回滚并留日志 |
| GATE-04（DEF-F-001） | P1 外部运维 | 当前线上 `v2026.12.22.7918` manifest Ed25519 验签通过且资产 SHA256 与 SHA256SUMS 一致；未来是否持续有效签名取决于外部仓库流水线 | `closure-evidence/sec01-live/verify.log`、`release-manifest.json`、`SHA256SUMS`；GitHub API `releases/latest` 返回 403 | 在外部发布流水线保持签名步骤，发布前重跑 `preflight_manifest_signature.sh` 并比对 SHA256SUMS；可增加外部监控/门禁 |
| GATE-05（最终 CI） | P1 门禁 | 本地分支未推送、未建 PR；无当前会话明确推送授权/GitHub 写凭据，无法触发最终提交绑定的 go-i18n、privacy-guard、real-root acceptance、production parity、preview qualification、parity stage、Test Install、recompute stats | `git status` / 本地门禁日志；历史 SUCCESS 属于旧提交 | 用户明确授权后推送收口分支并创建 PR（不得合并），等待全部关键 workflow 成功并保存绑定最终 commit 的 run/artifact |

## 2. 待用户裁决（不得自行新增批准）

- **ISSUE-02 / F25**：Go 不下载执行未固定远端 `tcp.sh`，改为本地、显式 `--confirm`、事务式 sysctl/BBR 配置与回滚；`F25_test.py` 80/80 通过。能力与安全边界已实测，但“拒绝执行远端脚本”与 Bash 存在语义差异；按规则未写成已批准。请用户书面选择：接受该安全差异，或要求增加兼容入口。
- **F20** 已补齐自动/可选安装 fail2ban 包流程（`--no-install-package` 可关闭），不再需要以“缺省不装包”为差异项；如用户要求严格复刻 Bash 仅 apt 行为，可另行提出。

## 3. 其他未完成/未覆盖

- **性能对比**：仅完成 Go `--version` 启动 20 次采样（中位 33.91 ms）与制品数据；Bash 安装器无 `--version`，未做同机端到端安装/配置生成/状态查询对照，见 `10-PERFORMANCE.md`。
- **完整 preview gate**：本轮重跑 F25/F27 与 Go 全量测试，未重跑 F01–F28 全部夹具/完整 preview gate。
- **PTY**：6 语言 × 6 宽度及已安装态三语关键屏幕已覆盖；未逐组合截图 6 语言已安装态全部页面。
- **arm64**：仅有交叉编译产物（SHA256 `bcb8c2e9…f4292807`），未在实机或 QEMU 上运行。
- **历史审计文件**：`docs/release/pre-release-audit/01..19` 与 `final-deep-audit-20261222/` 未改动。