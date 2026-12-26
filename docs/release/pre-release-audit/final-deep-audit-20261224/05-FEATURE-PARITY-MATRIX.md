# 05 功能对等矩阵与统计（实测覆盖返工收口）

机器可读真源：`04-FEATURE-PARITY-MATRIX.csv` / `.json`（452 行、452 唯一 ID）；统计：`05-FEATURE-PARITY-STATS.json`，`python3 recompute_stats.py` 输出 **MATCHES**。

## 1. 当前最终统计

- 分支：`fix/final-deep-audit-20261224-measured-rework`
- 候选提交（CANDIDATE_COMMIT，F）：`c1f76783f817581d439bc4c2b35e58788dcba9c2`（source tree `b475048561a31d546684a72f1c54b2319dec5c45`）
- 证据提交（EVIDENCE_COMMIT，E）：包含本文档与全部最终证据的提交（分支 `fix/final-deep-audit-20261224-measured-rework` 的 HEAD，`git rev-parse HEAD`；E 只改文档与证据）
- 产品行为修复提交：`427025bc9de928e8dbfc4969c16a9bad9cd06367`、`3047db05d73320edc38f1852d74ed1f41563ead3`（CANDIDATE_COMMIT 相对其仅新增/更新回归测试、严格重放脚本与证据计划；产品行为代码未改）
- 证据目录：`closure-evidence/measured-rework-20261224/`（探针日志 297 个 + `tests/` 精准定向重放日志 155 个 + `gates/` 门禁日志 + `environment.txt` + `measurement-results.json`）

| 项目 | 数值 |
|---|---:|
| 矩阵总行数 | 452 |
| NOT_APPLICABLE | 5（C-250、C-260、C-305、C-307、C-311） |
| 适用项 / 统计分母 | 447 |
| EQUIVALENT | 381 |
| BETTER | 17 |
| INTENTIONAL_DIFFERENCE | 49 |
| PARTIAL / PENDING / UNVERIFIED / REGRESSION / MISSING / BROKEN | 0 |
| Evidence Level = 实测 | 447 |
| Evidence Level = 静态推断 | 0 |
| Evidence Level = 未验证（仅 NOT_APPLICABLE 说明行） | 5 |
| 适用项实测覆盖率 | 447/447 = 100.0% |
| 未解决 P0 / P1 / P2 / P3 | 0 / 0 / 0 / 0 |

说明：5 条 `NOT_APPLICABLE` 行不计入 447 适用项和覆盖率分母，矩阵中标记为“未验证”而非机械标“实测”，但仍保留 `Difference` 中的不适用理由、对照日志与 `candidate_commit=c1f76783f817581d439bc4c2b35e58788dcba9c2` / `source_tree_hash=b475048561a31d546684a72f1c54b2319dec5c45` 绑定。

## 2. 本轮返工内容

- 7 个发布/CI 脚行（C-318、C-319、C-320、C-322、C-324、C-325、C-326）删除 help-only 证据，改用真实 Ed25519 签名夹具、本地 Git/HTTP/gh mock、最小 ELF 夹具与临时 repo 执行主要逻辑并断言退出码、输出与文件变更；日志见同名 `<ID>.log`。
- 语义不匹配行已修复/重测：C-160 构造 legacy/Go-owned/损坏/缺失 metadata 四种 bridge root；C-107 产品新增真实 root 自动安装、`--no-install-package`、沙箱/非 root 拒绝、安装失败、已有 iftop 路径与回归测试；N-04/N-05/N-06 使用真实隔离 Nginx + `nginx -t`/reload 失败回滚；N-13/N-14/N-15 覆盖规则启停/apply/status/off、GeoData 确认/版本比较/校验失败保留与重启失败回滚；C-311 用本地 StatsService 夹具验证两个计数器、文本输出、`--reset --yes` 顺序和无 listener rc=3。
- 删除了硬编码 `True`、`"iftop" in output` 放行、仅检查 `privateKey` 文本等自证/过宽断言；`p_permissions` 改为检查实际 mode/owner/group。
- 33 个 shell-only 环境变量行改写为 `p_env_behavior`：按变量分组走真实 bridge/rill/firewall/container/logrotate/backup/doctor/update/install 命令路径，日志 notes 与矩阵 Verification 均写明具体命令范围和“未声称全链路忽略”，不再仅比较 status/help。
- 额外清理了 G-01（不再仅 `--help`，改为独立 `idleleo-recover` 真实 PREPARED→ROLLED_BACK/幂等/COMMITTED 拒绝）、G-09（真实 bridge PREPARED 暂存清理与 COMMITTED 拒绝）、G-02（`version_compare` 精确输出 `-1`）、C-264（本地 SOCKS5 shim 下 doctor 真实完成 SOCKS 握手 + HTTP GET，断言 `REAL_CLIENT_PASS`/`HTTP/1.1 200 OK, 2 body bytes`）、C-311（本地 stats listener 的独立退出码与精确诊断）、C-303（探针构建显式注入版本）等宽泛断言。
- 155 条测试型行于 2026-12-25（UTC）在 CANDIDATE_COMMIT `c1f76783f817581d439bc4c2b35e58788dcba9c2` 上由 `run_test_backlog.py --all` 严格重放（每条日志记录 `candidate_commit` 与 `source_tree_hash`）：全部命令改为全锚定 `-run '^(TestX|TestY)$'` 精确过滤（35 条原无 `-run` 的定向测试行 + C-053 的 `go test ./internal/tcpcfg` 非锚定命令均整改；多包命令按实际测试所在包拆分，禁止无匹配测试包与 SKIP），155/155 PASS、0 FAIL、0 SKIP、0 unfiltered、`targeted_filter_coverage=155/155`。297 条探针全量重跑，合并结果 `PASS=297 FAIL=0`（`measurement-results.json`、`full-run.log`）；探针日志统一绑定构建二进制（idleleo `1e144b0c…`、candidate `a9ff144b…`、recover `36b04c24…`、parity-adapter `425fb15d…`、pebble `6556c775…`），`environment.txt` 记录 `candidate_commit=c1f76783f817581d439bc4c2b35e58788dcba9c2`、`source_tree_hash=b475048561a31d546684a72f1c54b2319dec5c45`、Go 1.27.4、Bash 5.1.16、Nginx 1.18.0。
- 已批准差异范围未变：原 N11/R11、C-169、C-256、C-257、C-316–C-326、C-053（F25/ISSUE-02，Decision Ref=`USER-APPROVED-20261224`），合计 49；未自行新增任何已批准差异。

## 3. 覆盖边界

- 矩阵统计口径与行为证据分别核验：447 条适用项均有绑定 CANDIDATE_COMMIT `c1f76783f817581d439bc4c2b35e58788dcba9c2` / `source_tree_hash=b475048561a31d546684a72f1c54b2319dec5c45` 的独立日志；单元/定向测试只用于原先 155 条测试型行，不能替代 297 条探针行为证据。
- SEC-01 外部 Nginx 最新 release 已于 2026-12-25T18:43:45Z 在 CANDIDATE_COMMIT 上重新实拉实测验签与资产哈希（`sec01-live/verify.log`，绑定 F）。
- 真实环境复测（**均在 F `c1f76783f817581d439bc4c2b35e58788dcba9c2` 上重新执行**）：`.223` 真实 Ubuntu 26.04.1 LTS / systemd 259：F01–F28 `PASS=28 FAIL=0 BLOCKED=0`、L0 `83/83 MATCH`（`SOURCE_BUILT_NATIVE_GO_L0`）、real-root `PASS (8 passed, 0 failed)`，证据 `closure-evidence/real-systemd-223-c1f7678/`（inventory generated 2026-12-26T06:46:56Z、L0 generated 2026-12-26T06:48:24Z，使用 F 源码重新构建的 amd64 制品 `0e6b3755…` 与 F manifest 一致）；`.87` WSL2 内 QEMU/KVM 独立 Ubuntu 24.04 VM GATE-02 六步全 rc=0（takeover1、backup create、backup verify、backup restore、rollback-to-bash、takeover2），证据 `closure-evidence/gate02-vm87-c1f7678/`（captured_at 2026-12-26T07:05:14Z，binary SHA F `0e6b3755…`，source commit F）；`.87` QEMU TCG arm64 Ubuntu 24.04.5 验收 **PARTIAL**：`--version/--help` rc=0、未安装 `status --json` rc=3、真实 root `backup create/verify/dry-run` rc=0、隔离 sandbox `backup restore --yes` rc=0（stale prune=yes、托管 share symlink 保留）、`idleleo-recover` 无 journal rc=2；真实 root `backup restore --yes --no-pre-backup` 在纯 TCG 下仍 `service apply failed: command timed out after 30s`（rc=1，事务回滚，数据保持 changed），`systemctl daemon-reload` 探针三次运行 79.8s/60.3s/52.7s 超过 F 固定 30s 超时，证据 `closure-evidence/arm64-qemu-87-c1f7678/`（F arm64 制品 `7773450f…`/`7bceb93f…`）；arm64 不计入 447/447。
