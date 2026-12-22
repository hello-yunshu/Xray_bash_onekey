# 11 — 历史测试与 CI 真实性审计


> **2026-12-22 独立复核补充**：22 workflows 无 `continue-on-error`、无吞异常/硬编码 PASS；但 `tests/go-parity/parity/features/F02_test.py:772` 与 `F20_test.py:353` 有无条件 `check(True)`（F20 为非容器分支），F02 baseline-compare 的 divergent/gap/not-implemented 行不会使夹具失败；历史证据 `f01f28`/`rc-final-20261220`/`e2e-diff` 均绑定旧提交或旧二进制、未绑定当前 HEAD；ledger 中 F20(P0)/F25(P1) 两条 `APPROVED_SAFE_DIVERGENCE` 缺批准人/接受损失/缓解记录；当前 P0=20、P1=8（旧称 17）。详见 `16-INDEPENDENT-REAUDIT-20261222.md` §2.5。

> 审计角色 H 独立检查 + 负责人逐条复核。原则：**不把固定/简化断言、环境跳过、旧提交证据、只判退出码的门禁、工作流绿灯当作业务通过证明；不伪造结果。**
> 行号基于本地分支 `audit/pre-release-20261220`（已含本轮对 F02/F03/F07 的断言修正）；历史证据目录 `tests/go-parity/evidence/rc-final-20261220/` 与文档 `docs/release/RC_ACCEPTANCE.md`、`MIGRATION_E2E_RESULTS.md`、`KNOWN_LIMITATIONS.md`、`tests/go-parity/evidence/rc-final-20261220/README.md`。

## 1. 历史关键验收声明逐项反向检查

| 历史声明/证据 | 实际验证了什么 | 真实代码/候选二进制？ | 过度模拟/跳过/硬编码/旧证据？ | 与当前候选一致性 | 判定 |
|---|---|---|---|---|---|
| 28/28 功能验收、P0 17/17、L0 83/83（`RC_ACCEPTANCE.md:7-10,26,71-87`） | 记录隔离 VM 上的 gate/F01–F27、L0 适配器与 P0 表 | 记录 product commit `1c05b26a8`、二进制 `88c683fb`；**非当前 PR #201 head `f4a9e73d1`** | 证据绑定旧提交/旧 oracle（v3.3.6 `a8e4d850`，当前 main `588e3ee5`）；checksums 511 条缺 65 文件 | 不一致（旧候选证据） | **过期，不能作为本轮通过依据** |
| L0 83/83 MATCH | 粗粒度适配器对照（出站/范围/作者/路径），不是 171 项细粒度行为等价 | 是（历史构建） | 旧证据；本轮独立 171 项显示仅 30/171 等价或更优 | 不一致 | **覆盖不足；不可外推** |
| 双机中转 6/6（P0-16；`relay-two-node/`，README:25） | 两台 QEMU VM + 宿主 SSH + 受管 relay 的 HTTP 200/中断/恢复/reload 6 步 | 历史构建，非当前 head | 本轮无 QEMU/多机未重跑；旧证据 | 仅历史；当前 head 无新证据 | **UNVERIFIED（本轮）** |
| F01 Reality 端到端握手（P0-03） | 记录原站恰好 1 次命中、负向控制拒绝 | 历史构建 | `checksums.sha256` 中 `gate/F01/client.log`、`commands.log` 等缺失；当前 head 无新 F01；本地无 systemd/真实服务，历史 runner 曾超时 | 证据不完整 | **UNVERIFIED；历史也不完整** |
| F20 fail2ban/幂等（P0-11；F20 重复安装/二次卸载） | 记录真实容器/suite 39/0（P1-15 类似） | 历史构建/容器 | `F20_test.py:353` 存在 `f.check(True, "S7 ... container-only")` 无条件 PASS；`summary.json` 重启后 nginx `alive=false`/`warning: nginx pid file is stale` 未导致失败；本轮无 systemd/fail2ban 未复跑 | 历史弱断言 | **历史 PASS 不可靠；本轮 UNVERIFIED** |
| F25 TCP/测速（P0-08/P1-09） | 记录 `tcp apply/reboot/rollback` 与 BBR 持久化；`RC_ACCEPTANCE.md:31` 标 `APPROVED_SAFE_DIVERGENCE` | 历史构建 | 本轮本地夹具 F25 78/0 通过（模拟/计划），真实内核 sysctl/重启未验证 | 仅夹具 | **夹具通过；真实内核 UNVERIFIED** |
| DNS-01 / EAB（F12、P1-16 Pebble 51/0） | 进程内 ACME v2 CA + Pebble 容器验证 HTTP-01、DNS-01 通配符、EAB 缺失/错误拒绝、失败保留旧证书 | 历史构建 | `run_pebble_local.sh:18-19`、`run_acme_container.sh:14` 使用 `:latest` 未固定；EXT-01 公网 CA 文档自认 DEFERRED；旧证据非当前 head | 镜像漂移+旧证据 | **本地单测/F12 可信有限；Pebble/公网未绑定当前 head，EXT-01 未验证** |
| arm64 验收（P1-04） | 仅 QEMU user-mode 模拟（README）；证据目录 `p1-04-arm64/` 只有 `arm64-backup*.tar.gz`、`artifacts.sha256`、`file.txt`，**缺承诺的 `arm64-run.log`** | 非 arm64 实机；历史构建 | 模拟 + 缺日志 | 无当前 head 证据 | **不能算实机通过；UNVERIFIED** |
| Go production parity qualification（`.github/workflows/go-release-qualification.yml`） | CI 运行本地门禁并上传 evidence artifact | 工作流在 #201 head success | `check_release_gate.py:59-69` 仅按 fixture `returncode`；artifact 未随仓库/本轮不可得；qualification 不代表 171 项等价 | 流程绿灯 ≠ 业务通过 | **弱门禁；不能替代本轮审计** |
| Go preview qualification（`check_preview_gate.py`、工作流） | 运行 preview/release gate 并校验映射/产物 | #201 head success | gate `PASS/FAIL` 仍 `rc==0`（`check_preview_gate.py:200-216`）；支持 `--only` 子集参数（line 123,158-163），若 CI 传入子集会跳过夹具；本轮未取得实际 artifact 逐项核验 | 流程绿灯 ≠ 全量通过 | **需核对 CI 实际参数与断言；不可等同业务通过** |
| Go real-root change acceptance（`.github/workflows/go-realroot-container.yml`） | 容器内 real-root 变更验收工作流存在 | #201 head 相关 8 个工作流 success | 本地 `rc-final-20261220/` **无 real-root 证据目录/日志**；历史 P1 表未列其独立结果 | 无法核验 | **UNVERIFIED/证据缺失** |
| GitHub Actions 全部关键工作流 | #201 head `f4a9e73d1` 的 8 个相关运行于 2026-12-20T06:24:23Z success；main `Sync Rill Canonical` 自 2026-12-19T06:58:48Z 连续 failure | 是（CI 执行） | 无 `continue-on-error` 配置匹配；但门禁只判退出码、环境跳过/弱断言存在；历史 `KNOWN_LIMITATIONS.md:150-173` 仍写 pending/queued/P1-12 BLOCKED（与查询矛盾）；P1-02 文档互相矛盾（`RC_ACCEPTANCE.md:94` PASS vs `MIGRATION_E2E_RESULTS.md:140-145` DEFERRED） | CI 绿仅说明流程执行 | **禁止将工作流成功等同于业务门禁通过** |
| P1-15 Docker 镜像 39/0 | 容器镜像内安装/重启/卸载 39 项 | 历史构建/镜像 | `after_restart` nginx `alive=false` + stale pid warning 未计入失败；镜像未在本轮无 Docker 环境复跑 | 弱断言 | **历史 PASS 不充分；本轮 UNVERIFIED** |

## 2. 证据链与门禁缺陷（文件:行）

1. **只判退出码**：`check_release_gate.py:59-69`（L0 与各 fixture 仅 `returncode`）；`check_preview_gate.py:200-216`（PASS/FAIL=`rc==0`）。夹具内 `baseline-compare`/`contracts` 语义、缺失/跳过/硬编码未做自动失败门禁。
2. **无条件 PASS**：`F20_test.py:353` `f.check(True, ...)`。
3. **缺口标签化而非失败**：`F06_test.py:614` `"goStatus":"not-implemented"`（UUIDv5）；`F19_test.py:612,618` `not-implemented`；`F21_test.py:485-493` 列 `gap`（非 443 探测/预设国家/Bash 交互/uninstall 残留/client 数据面）；F16 夹具自认旧迁移/预校验/元数据缺口；历史 F02/F03/F07 将 gap/divergent 记录而不失败（本轮已修正 F02/F03/F07 为真实断言）。
4. **环境跳过/失败混入**：`fixture_support.py` `need()` 以 `UNSUPPORTED_ENVIRONMENT`/rc=2 退出（本轮 F04）；汇总若只看 `failed=0` 会误读；本地 F22 64 pass/10 fail（环境）、F21 60s 超时 rc=124（无有效结果）均未当作通过。
5. **过度模拟**：F22 假 Rill manager；F07/F06 合成配置/假 validator；F01/F02 部分依赖提取的 Bash 函数片段；F25 夹具为计划/sysctl 模拟。逻辑单测有效，但不能外推真实 systemd/nginx/fail2ban/netfilter/Rill/acme.sh 端到端。
6. **历史证据解耦与缺失**：证据绑定 product commit `1c05b26a8`、binary `88c683fb`、oracle `3b2a5045`；当前 head `f4a9e73d1`、main install.sh `588e3ee5`、v3.3.6 `a8e4d850` 均不同；`rc-final-20261220/checksums.sha256` 511 条中 **65 个文件不存在**（含 `gate/F01/client.log`、`commands.log` 等）；`p1-04-arm64/` 缺 `arm64-run.log`；无 real-root 目录。
7. **依赖未固定**：Pebble/challtestsrv 使用 `:latest`（`run_pebble_local.sh:18-19`、`run_acme_container.sh:14`）。
8. **告警不阻断**：`p1-15-docker-image/summary.json` 重启后 nginx `alive=false`、`nginx pid file is stale` 但 `passed=39, failed=0`。
9. **文档矛盾/过期**：P1-02 PASS vs DEFERRED；P1-12 BLOCKED vs CI success；`KNOWN_LIMITATIONS.md:150-173` 的排队状态已过期。
10. **本轮已做的测试改进与负向验证**：见 §4。

## 3. 逐项回答任务书 15 个问题

1. **该测试真正验证了什么？** 历史 gate 实际验证的是旧提交 `1c05b26a8` 在隔离 VM/容器上的命令退出码与部分日志契约；L0 仅粗粒度适配器匹配；P1-15 验证容器内脚本但忽略 nginx alive=false；F20 至少 1 项为 `check(True)`。
2. **是否执行了实际产品代码？** 多数 gate 执行了当时构建的 Go 二进制/脚本（旧提交）；本轮 F02/F03/F07/沙箱场景执行了当前修复提交构建的 `/tmp/idleleo-fix`；单测执行当前源码。
3. **是否使用了真实构建的候选二进制？** 历史用的是 `88c683fb…`（`1c05b26a8`），不是当前 head `f4a9e73d1`+`17453135c` 的 `1760e37b…`；因此历史结果不能直接沿用。
4. **是否只验证了命令存在？** 部分是：L0/适配器与部分 CLI 用例偏向命令/输出匹配；但 F02 等包含 JSON/字段断言；本轮 F02 增加 inbounds/Nginx/`xray -test` 真断言。
5. **是否只验证了输出关键词？** 部分夹具用关键词/标签（如 `baseline:` 中的 `aligned`/`gap`）判断；F02 历史 ws+xhttp 仅标签 `aligned` 无真实断言（本轮修复）。`F20_test.py:353` 无任何条件。
6. **是否使用了过度模拟的依赖？** 是：F22 假 manager、F25 模拟 BBR 计划、F07/F06 合成配置、F01/F02 提取函数片段；F01 真实握手历史证据缺日志且非当前 head。
7. **是否存在异常被吞掉？** 未发现明确 `try/except pass` 式吞异常把失败转成功；但 `p1-15` 的 nginx `alive=false`/warnings 不进入失败计数属于“告警被忽略”的软吞。
8. **是否存在失败后仍返回成功？** 未见显式覆盖失败为成功；但缺口被标 `not-implemented`/`gap` 且不置失败、`passed=39 failed=0` 忽略 warning，等价于把已知问题计为成功。
9. **是否存在 continue-on-error？** 仓库 `.github/workflows` 中未匹配到 `continue-on-error`；测试脚本中“条件跳过/UNSUPPORTED_ENVIRONMENT”以 rc=2 失败，但汇总/门禁是否严格区分需核对实际 CI artifact（本轮不可得）。
10. **是否存在不满足条件时直接跳过？** 是：`fixture_support.need()` 在环境缺失时退出 rc=2；`check_preview_gate.py` 支持 `--only`（若传入会跳过其他夹具）；F20/F01 在本轮环境无法运行即跳过。
11. **是否存在旧证据被重复使用？** 是：历史 rc-final 证据绑定 `1c05b26a8`，当前 head 已变化；`checksums` 缺 65 文件仍被引用为“SHA 全部 OK”；本轮未复用（仅作历史核验对象）。
12. **是否存在硬编码 PASS？** 是：`F20_test.py:353` `f.check(True, ...)`。
13. **是否存在从未执行的测试分支？** 历史证据缺 real-root 目录/arm64 日志/F01 日志；当前声明 8 个相关 workflows success 但 artifacts 本轮不可获取，无法确认每个分支实际执行；`--only` 子集可能跳过。
14. **当前测试是否能在产品行为错误时正确失败？** 本轮已加强：修复前非法 listen 返回 rc=0/8hex/错误端口等被新夹具识别为失败（F03/F07/F02 现为真实失败断言）；`go test` 新单测对错误 listen/缺 cert 对/EXDEV/裸 `--` 等可失败；但 `check(True)`、标签式 `gap`、仅 rc 门禁仍需修复才能保证整体测试会因业务错误而失败。
15. **测试结果是否与最终准备发布的提交一致？** 历史结果不一致（旧 commit/binary/oracle）；本轮结果与当前候选提交 `17453135c` 和二进制 `1760e37b…` 一致（`evidence/go-test.txt`、`fix-tests.txt`、`fixture-F02/F03/F07.out`、`scenario.json`、`ux-full.json`、`perf.json` 均记录对应提交/二进制），但未覆盖真实宿主/公网项已标 UNVERIFIED。

## 4. 新增负向验证（证明测试能识别预期业务失败）

| 负向场景 | 预期失败 | 实测结果 | 证据 |
|---|---|---|---|
| `xray generate --listen not-an-ip --allow-non-loopback` | rc=2、报错、不写文件 | 修复前 rc=0 写坏配置；修复后 rc=2、`badWrote=false`；F03 160 pass | `scenario.json`、`fixture-F03.out`、`fix-tests.txt` |
| 仅 `--cert` 缺 `--cert-key` | rc=2、不写文件 | 修复后 rc=2、`certOnlyWrote=false`；`TestGenerateRequiresCertAndKeyTogether` PASS | `scenario.json`、`fix-tests.txt`、`fixture-F02.out` |
| `xray user add` 重复 email | 非 0、明确错误 | rc=2，`email already exists at index 1`，用户未重复写入 | `scenario.json` |
| `backup verify` 篡改归档内容 | 非 0、报告不一致 | rc=1，`archive content does not match its manifest` | `scenario.json` |
| `xray logs clean -- --yes`（裸 `--` 绕过） | rc=2、仍要求 `--yes` | rc=2，未清理；`TestDoubleDashStopsFlagScanning` PASS | `scenario.json`、`fix-tests.txt` |
| `xray user add --validator /bin/false` | 校验失败并回滚 | 10/10 rc=8，配置 SHA 前后一致 | `perf.json`、`scenario.json` |
| `xray guard set --policy decoy` 非托管根 | rc=1 拒绝 | 实测 rc=1（`frontend not managed…`） | `scenario.json` |
| `backup restore` 跨文件系统移动（EXDEV 注入单测） | 不再因 EXDEV 失败且非 EXDEV 错误不被吞 | `TestMoveRestoreFileFallsBackAcrossFilesystems` PASS；全套 `go test` PASS | `fix-tests.txt`、`go-test.txt` |
| `F02` ws+xhttp / `--port` 契约 | 不符合生成拓扑/端点则夹具失败 | 当前 183/0；修复前 ws+xhttp rc=2、额外传输端口 8443/security=reality 会被新断言捕获 | `fixture-F02.out`、`scenario.json` |

## 5. 发布前必须完成的测试体系改进

- `check_release_gate.py`/`check_preview_gate.py` 不得只判 `rc==0`：解析 fixture `baseline-compare`/`contracts`，发现 `gap/not-implemented/divergent/UNSUPPORTED_ENVIRONMENT` 或缺失文件即 RED；禁止 `--only` 在发布门禁生效。
- 清除所有 `check(True)`/无条件 PASS；把 service alive/warnings（如 P1-15 nginx stale pid）纳入断言。
- 证据全量绑定 `GITHUB_SHA`、候选二进制 SHA256、Bash oracle SHA256；生成并验证完整 `checksums.sha256`（0 缺失）后才允许 gate 通过。
- 固定 Pebble/challtestsrv 镜像版本/digest；arm64 需实机或明确降级并保存完整日志；重建 F01/F20/F25/DNS-01/EAB/real-root/迁移证据于最终候选提交。
- 对每个 P1 缺口增加“产品行为错误则夹具变红”的负向断言（自定义证书覆盖、stats 新装、Reality 每用户 shortId、UUIDv5、Rill pin/卸载、备份范围/恢复确认等）。
