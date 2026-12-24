# 13 — 剩余限制、未验证项与待裁决事项

产品代码提交：`313acefcb0185f76bd0e526ae0e6a58bfc68b266`（后续测试/文档提交 `00fee20b4` 及本证据提交）。真实 root/systemd 门禁已在局域网 Ubuntu 主机（192.168.3.223）验证并关闭；以下为当前环境仍无法完成或需用户裁决的事项，不计为产品等价/更优证据，也不伪装通过。

## 1. 已关闭门禁

- **GATE-01（DEF-D-001）已关闭（2026-12-24，.223 Ubuntu 26.04.1 LTS，真实 systemd PID 1）**：F01–F28 `28/28 PASS`（含当前 20 个 P0；历史 P0 17/17 为旧口径），L0 `83/83 MATCH`（Bash oracle v3.3.7 固定提交），Go real-root change acceptance `8/8 PASS`。制品 `idleleo` SHA256 `68f805a6e8a96db565b09e91eac882a0714cdbd049f485973d7ff6379a4576c3`，Xray v26.11.9 SHA256 `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`；完整日志与逐项证据见 `closure-evidence/real-systemd-223/`。arm64 仍仅交叉编译，无实机/QEMU 运行（单列，不等于 GATE-01 的 x86_64 运行验收）。

- **GATE-03（DEF-D-002）已关闭（2026-12-24，.223 本机 Docker Pebble 隔离 ACME v2 CA）**：以 `BIN=/work/bin/idleleo` 运行 `tests/go-parity/acme/run_pebble_local.sh`，`result=PASS passed=51 failed=0`，覆盖 EAB 必需/拒绝、HTTP-01 签发、DNS-01 wildcard（exec hook + 本地 challtestsrv DNS）签发、续签 skip/force、续签失败保留旧证书对；证书链经本地 CA 校验。未使用生产 CA 凭据、未连接生产服务器。证据 `closure-evidence/acme-local-pebble/`（`run.log`、`summary.json`、`console.log`、Pebble/challtestsrv 日志）。

## 2. 真实外部阻塞门禁

| ID | 级别 | 现状 / 影响 | 已尝试证据 | 最小人工操作 |
|---|---|---|---|---|
| GATE-02（DEF-E-001） | P1 门禁 | 未在真实 Bash v3.3.7 存量主机做“备份→迁移→回滚→幂等重跑”，服务连续性/证书/UUID/端口/真实 systemd 未验证；C-315 字段部分仅有隔离根/单测 | `closure-evidence/30-unverified-and-fixes.log`（C-315 往返/回滚测试）；`internal/legacybridge` 单测 | 在隔离旧版 VM 安装 Bash v3.3.7，执行迁移、回滚、幂等重跑并保留配置/证书/UUID/端口/服务连续性日志 |
| GATE-04（DEF-F-001） | P1 外部运维 | 当前线上 `v2026.12.22.7918` manifest Ed25519 验签通过且资产 SHA256 与 SHA256SUMS 一致；未来是否持续有效签名取决于外部仓库流水线 | `closure-evidence/sec01-live/verify.log`、`release-manifest.json`、`SHA256SUMS`；GitHub API `releases/latest` 返回 403 | 在外部发布流水线保持签名步骤，发布前重跑 `preflight_manifest_signature.sh` 并比对 SHA256SUMS；可增加外部监控/门禁 |
| GATE-05（最终 CI） | P1 门禁 | 本地分支未推送、未建 PR；无当前会话明确推送授权/GitHub 写凭据，无法触发最终提交绑定的 go-i18n、privacy-guard、real-root acceptance、production parity、preview qualification、parity stage、Test Install、recompute stats | `git status` / 本地门禁日志；历史 SUCCESS 属于旧提交 | 用户明确授权后推送收口分支并创建 PR（不得合并），等待全部关键 workflow 成功并保存绑定最终 commit 的 run/artifact |

## 3. 待用户裁决（不得自行新增批准）

- **ISSUE-02 / F25**：Go 不下载执行未固定远端 `tcp.sh`，改为本地、显式 `--confirm`、事务式 sysctl/BBR 配置与回滚；`F25_test.py` 80/80 通过。能力与安全边界已实测，但“拒绝执行远端脚本”与 Bash 存在语义差异；按规则未写成已批准。请用户书面选择：接受该安全差异，或要求增加兼容入口。
- **F20** 已补齐自动/可选安装 fail2ban 包流程（`--no-install-package` 可关闭），不再需要以“缺省不装包”为差异项；如用户要求严格复刻 Bash 仅 apt 行为，可另行提出。

## 4. 其他未完成/未覆盖

- **性能对比**：仅完成 Go `--version` 启动 20 次采样（中位 33.91 ms）与制品数据；Bash 安装器无 `--version`，未做同机端到端安装/配置生成/状态查询对照，见 `10-PERFORMANCE.md`。
- **完整 preview gate 的 CI 封装**：F01–F28 夹具已在 .223 逐项通过，但未通过 GitHub Actions preview qualification 工作流（依赖最终提交 CI 与容器/凭据）。
- **PTY**：6 语言 × 6 宽度及已安装态三语关键屏幕已覆盖；未逐组合截图 6 语言已安装态全部页面。
- **arm64**：仅有交叉编译产物（SHA256 `bcb8c2e9…f4292807`），未在实机或 QEMU 上运行。
- **历史审计文件**：`docs/release/pre-release-audit/01..19` 与 `final-deep-audit-20261222/` 未改动。