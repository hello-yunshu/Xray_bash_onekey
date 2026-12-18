# 第十九轮增量验收账本 · 2026-12-07

本账本承接第十八轮的完整账目；下方 Round18 基线表及更早轮次作为历史快照保留。当前增量以本页顶部状态为准，详见[第十九轮报告](report-round19-20261207.md)与[第十九轮证据索引](evidence-index-round19-20261207.json)。完整 Goal 继续 **NO_GO / OPEN**。

## 第十九轮当前增量

| ID | 当前判定 | 本轮证据 / 边界 |
| --- | --- | --- |
| D2-07 | BLOCKED / OPEN | 新增 `UpdateLock.Holds` 与 `componentupdate.ApplyWithLock` 内部复用接口；host/componentupdate 普通测试、race、vet、构建及 smoke 通过。scheduler 尚未接入，Bash-owned writer/cron 未 handoff，未改变 Guard、cadence 或 retry 语义。完整 `go test ./...` 因 `.223` 主机磁盘满未完成，不计通过。见 [lock plumbing 包](evidence/business/schedule-lock-plumbing-round19-20261207/README.md)。 |
| D2-14 | PARTIAL | 新增 Go-owned 一次性 root 的 Pebble HTTP-01 签发、Go ownership marker、普通菜单确认删除孤儿证书，并核验 Xray/Nginx、TLS/Xray 客户端和 cron 前后状态。不是 Bash-owned same-root handoff，不是公网 CA，不移除续期 cron；Bridge audit `needs-fix` 仍保留。见 [孤儿证书清理包](evidence/business/cert-go-owned-orphan-round19-20261207/README.md)。 |
| D2-13 | PARTIAL | 未发现可用高于 26.11.9 的官方 Xray 版本，正向更新/Bash-Go apply 对照仍缺；本轮没有伪造更高版本。 |
| GOAL-OVERALL | NO_GO / OPEN | D2-07、D2-13、D2-14 与在线翻译凭据、原生 RTL/bidi、Windows/PuTTY、手机端等仍未关闭。局部 API 测试、隔离证书清理和负责人视觉签收不能替代完整契约。 |

本轮 Go 全量测试失败属于基础设施容量限制：`.223` `/dev/sda1` 达 100%，Docker 编译临时输出遇到 `no space left on device`；记录在 `evidence/business/schedule-lock-plumbing-round19-20261207/logs/full-go-r01-no-space-summary.txt`，该文件明确为摘要而非原始完整输出。没有清理不属于本轮的共享数据。提交后 CI 的精确 SHA 结果另行追加，不预设通过。

首个推送 SHA `376f3a3d375f3c3a8df215c44fd9589aadbb9dae` 的 Test Install 因 ANSI scanner 误判新 PTY redactor helper 而失败；第二推送 SHA `d9a869f57d65d712c01142fd5d237033aa46780f` 再因扫描器自身的 Round19 输出日志（含故意展示的转义反例）被归入 production-risk 而失败。两次均未放宽门槛；对 helper 与精确测试产物分别增加 test-fixture/test-evidence 分类和自检。本地最终颜色回归 86/0，输出见证据包 `logs/ansi-regression-final.log`。两轮失败保留于 `ci-round19-test-install-r01.txt` 与 `ci-round19-test-install-r02.txt`。最终修复 SHA `e6f4e753efabe6a36a101424da3754f6cdaa183c` 的 CI **8/8 success**；精确 run IDs 与 URL 见 `logs/ci-round19-final-sha-e6f4.txt`。

## 第十八轮基线账目（历史快照）

| ID | 契约项 | 判定 | 可复核证据 / 依据 |
| --- | --- | --- | --- |
| D2-01 | 产品代码/分支状态核对 | PASS | 产品行为验收基线 `28b7316a62c0e865372db0c4603a6ae5d8972e95`；D2 证据隐私修正已推送至 `ef2bfc4d2525807415d8dfe295364289f7ceaaac`，八条 CI 均通过。仅有文档证据更改，候选源码未变；授权分支 `work/go-hardening-parity-20261119` 已推送，旧未跟踪产物未纳入 |
| D2-02 | Bash v3.3.6 实际安装 | PASS | `clean-sequence/bash-install/runtime.json`、PTY 安装任务菜单与 Xray 配置测试；source commit `0fa7052e51b9bd7e6ffb46bc86befb006034da3c` |
| D2-03 | Go migration 在不漂移的顺序下实际激活 | PASS | `clean-sequence/go/pty/go-migration-stage-clean-zh-80x24.screen.log`、`...validate...`、`...activate...`；service active。首次混合顺序 drift 失败另存且仍保留 |
| D2-04 | Bash 用户增删 | PASS（隔离 Reality 夹具范围） | `evidence/business/bash-user-add-remove-20261207/pty/bash-add-user.screen.log` 与 `bash-remove-user.screen.log` 为真实冻结 Bash 菜单操作；新增用户真实 Reality 客户端返回 HTTP 301 / 167 字节，删除后相同凭据返回 HTTP 000 / curl 56，且 Xray 配置已无该用户、服务 active。汇总见 `logs/user-add-remove-data-plane.json`。初次遗漏辅助脚本的夹具失败另存并排除，完整复跑通过。
| D2-05 | Go 用户增删 | PASS（隔离 Reality 夹具范围） | `evidence/business/go-user-add-remove-20261207/pty/go-add-user.screen.log` 与 `go-remove-user.screen.log` 为当前 Go 候选真实菜单操作；新增用户的真实 Reality 客户端返回 HTTP 301 / 167 字节；删除后同一凭据返回 HTTP 000 / curl 52 / 0 字节。配置确认用户已移除、Xray active、删除后配置测试通过。汇总见 `logs/user-add-remove-data-plane.json`；三类无效 runner 尝试另存 `attempts/` 并排除。
| D2-06 | Bash 端口变更与恢复 | PASS（隔离 Reality 夹具范围） | `evidence/business/bash-service-update-20261207/pty/bash-port-to-8443.screen.log` 与 `bash-port-back-to-443.screen.log` 为真实 Bash 菜单操作 443→8443→443；对应监听记录分别为 `*:8443` 与恢复后的 `*:443`，Xray active 且两次配置测试 `Configuration OK`。真实 Reality 客户端在 8443 和恢复后的 443 均经 SOCKS 返回 HTTP 301 / 167 字节，见 `logs/port-data-plane.json`、`client-8443.log`、`client-443-restored.log`。两次无效夹具尝试另存 `attempts/`，不纳入产品判定。
| D2-07 | Go 端口变更与 writer handoff | BLOCKED / 未通过 | 端口变更仍被 Go 核心正确拒绝 Bash-owned config，本轮没有放松 Guard。本轮新增 signed component channel 子项通过定向检查（见 D2-07-COMPONENT），但没有 Go 定时 Xray/Nginx apply、证书 writer handoff 或同根迁移证据；Bash cron 继续保留。完整 D2-07 仍未通过。 |
| D2-07-COMPONENT | Go Xray/Nginx signed component channel | PASS（定向范围） | Ed25519 签名拒绝负例、channel CLI configure/status、F13 60/0、真实 Xray 26.11.9 健康检查与备份复核、Go 关键包 race/vet 与六语 catalog 校验见 [signed channel evidence](evidence/business/go-component-signed-channel-20261207/README.md)。实际 Xray 动作是同版本 reinstall；未证明安全上游正向升级、独立组件签名 key rotation、定时 writer handoff。 |
| D2-08 | Bash/Go 备份恢复同任务比较 | PASS（Go 完成度优于冻结 Bash；当前 Bash 修复另有独立通过证据） | `evidence/business/bash-go-task-comparison-20261207/clean-sequence/README.md`：同一真实任务序列中冻结 Bash v3.3.6 在 active Xray 上 restore 报 `Text file busy`，仅部分回写配置；迁移后的 Go 菜单完成六文件预览/验证/恢复、服务 active、配置检查 exit 0，真实 Reality 客户端 HTTP 301/167 bytes。Round17 复核两级 SHA256SUMS 全部通过。当前分支 Bash 的 `cp --remove-destination` 活跃服务恢复独立通过证据见 `evidence/business/bash-restore-active-current-20261207/README.md`；这不覆盖冻结基线失败。
| D2-09 | Go 备份/验证/恢复 | PASS（事务/文件/服务/配置及恢复后真实客户端数据面） | `go-backup-create-clean...screen.log`、`go-backup-verify-result-clean...screen.log`、`go-backup-restore-preview...screen.log`、`go-backup-restore-apply...screen.log`；6 文件创建/校验/恢复，服务 active/config test 0；`go/go-after-restore-client-probe.json` 与同目录 `.log` 保留 UTC 时间、脱敏命令和 curl 原始 stdout；恢复后真实 Reality 客户端经 SOCKS 得到 HTTP 301 / 167 字节 |
| D2-10 | Go 服务状态与日志 | PASS（只读） | `go-service-status-clean...screen.log`、`go-error-logs-clean...screen.log`；Xray active/enabled、Nginx absent、timer active；显示启动记录 |
| D2-11 | Bash 服务状态与日志同任务对照 | PASS（服务状态与错误日志只读动作） | `evidence/business/bash-service-update-20261207/pty/bash-service-status.screen.log` 实际显示 `xray.service active (running)`；`bash-xray-error-log.screen.log` 实际显示 Xray 启动事件。隔离容器、冻结 Bash 3.3.6、真实 Xray 26.11.9；更新只读检查后真实 Xray Reality 客户端经 SOCKS 返回 HTTP 301 / 167 字节；修正夹具 `transport_mode=None` 后首页正确显示 Reality。
| D2-12 | Go 更新检查 | PASS（隔离签名通道；只读检查） | `evidence/business/go-update-menu-20261207/`：当前候选在真实 Docker PTY 中分别以中/英文从维护菜单执行 update check；临时 Ed25519 manifest 与资产摘要均验证，报告可用版本且未安装。候选二进制、通道配置、Xray 配置操作前后 SHA-256 相同。正式发行通道仍未发布，本项不代表 apply/发布验收。此前未配置通道的 OPEN 运行保留为有效负例。 |
| D2-13 | Bash 更新检查/应用同任务对照 | PARTIAL / 未通过 | 本轮在冻结 Bash 3.3.6 菜单中实走 `5→2`，真实显示在线 `26.10.31` 低于当前 `26.11.9` 并拒绝降级；同一运行前后脚本、Xray、安装元数据、运行配置、systemd 与 cron SHA 一致，Xray active/config-test 通过，Reality 客户端 HTTP 301/167 字节。因没有安全可用的新版本，未执行正向更新；Bash/Go update-apply 同任务对照仍缺。证据：`evidence/business/bash-update-menu-20261207/`。
| D2-14 | Bash/Go TLS 证书同任务 | PARTIAL（同根状态/cleanup dry-run 已实测；孤儿删除与 renewal handoff 未完成） | Round18 新证据 `evidence/business/bash-go-cert-same-root-round17-20261207/`：固定 Bash 状态页 → Go Bridge PREPARED/VALIDATED/COMMITTED → Go 普通证书状态和 cleanup PTY dry-run；同一 cert pair SHA 与 cron SHA 前后不变，TLS 迁移前后 HTTP 200/verify=0，Xray-over-WS 经 Nginx 101 到隔离 origin HTTP 200/46 bytes，Xray/Nginx active。cleanup 计划 remove 0/keep 4；未伪造 Go-owned orphan，未执行删除；schedule task no、未续期，Bash `ssl_update.sh` cron 保留。Bridge audit 初始 verdict needs-fix（nginx unit missing、key mode 0640→0640），不可写作 audit clean。Go-owned Pebble lifecycle/cleanup 既有证据仍参考 `go-cert-menu-cleanup-fix-20261207/` 与 `bash-go-cert-lifecycle-20261207/`，但不是同根 handoff。完整结论见[Round18 报告](report-round18-20261207.md)。
| VIS-OWNER | d036074 实际终端界面负责人签收 | PASS | 用户明确回复“接受当前界面”；仅关闭该候选视觉签收，不代表整体 Goal 通过 |
| D2-PORT-GUARD | Go 端口拒写保护 | PASS（拒写行为） | 真 PTY 显示拒绝原因；端口 443 不变，Xray active，config test exit 0。任务本身仍未通过 |
| D2-PORT-GUARD-UX | Bash 所有权拒写后的用户指引 | PASS（窄范围 UI 修复） | 本轮 Docker PTY 80×24 显示管理权接管指引、不再给换端口重试、保留诊断/返回；Bash 标记、Xray 配置、Go metadata 哈希均未改变。该夹具未运行 Xray，不能关闭 D2-07 |
| PRIVACY | clean-sequence evidence redaction | PASS（复验后） | `clean-sequence/SHA256SUMS` 全部校验；本轮验收包与报告文件的隐私扫描无命中（全仓扫描另外命中两条既有未跟踪旧日志的家目录路径，不纳入本次提交） |
| GOAL-OVERALL | 完整终端产品化 Goal | NO_GO / OPEN | D2-07 Bash ownership Guard 仍拒绝 Bash-owned 端口变更，完整 Bash cron 写者 handoff 未完成；D2-13 缺正向安全更新及 Bash/Go apply 对照；D2-14 虽有同根状态/清理预览及数据面证据，但实际孤儿删除和 Go renewal writer handoff 仍缺。D2-08 比较项已在 Round17 按已复核的同任务真实证据判 PASS。Actions 在线翻译凭据、原生 bidi、Windows 与手机端覆盖仍开放或受环境阻断。不得把局部回归升级为整体 GO。

候选视觉与真实 Docker 业务资格分开判定。任何一行的 PASS 不自动传播到同任务矩阵或整体 DoD。


## 第七轮增量（2026-12-07）

冻结 Bash 更新菜单的降级拒绝路径已在 `.223` 一次性 Docker/systemd/Xray 环境实测，结果与严格边界见 [D2-13 增量证据](evidence/business/bash-update-menu-20261207/README.md)。该补测没有执行降级或更新应用，不改变本行 PARTIAL 判定。独立源码复核确认 D2-07 目前没有安全 ownership handoff：保留的 Bash 自动更新/证书 cron 没有已验收的 Go 等价写入方，必须继续保持 Guard fail-closed。

## 第八轮增量（2026-12-07）

在 `.223` 的一次性 systemd Docker 容器中，冻结 Bash 菜单完成备份→停服→恢复→服务重启，并通过 Xray 配置自检、严格配置/二进制 SHA 对比及真实 Reality 客户端 HTTP 301/167 字节探测。证据入口：[D2-08 条件恢复补充实测](evidence/business/bash-restore-stopped-20261207/README.md)。这只证明停服后的条件路径可用；原活动服务下 `Text file busy` 失败仍然存在，因此 D2-08 与整体 Goal 均不关闭。PTY 捕获和严格状态断言中的无效尝试均如实保留在 `attempts/chronology.md`。


## 第九轮增量（2026-12-07）

D2-14 在 r15 增补真实 Xray TLS/WebSocket 客户端：同字节证书、Nginx TLS 客户端 HTTP 200/verify 0、Xray VLESS-over-WS 经 Nginx 到隔离 origin HTTP 200/46 bytes，且 Nginx 记录 WS 101。Go 交互入口在 Bash-owned 系统仍显示迁移门禁，不将其假装为普通维护菜单；完整签发/续期/清除/失败回滚同任务对照仍未跑，因此本行 PARTIAL，整体 NO_GO。r12-r14 失败及 r15 有效运行的边界见[尝试时间线](evidence/business/bash-go-cert-status-20261207/attempts/chronology.md)。

## 第十一轮增量（2026-12-07）

Go r16 的 33/0 与冻结 Bash 的 acme.sh 菜单续期/CA 失败恢复均为本轮实测，详见 `evidence/business/bash-go-cert-lifecycle-20261207/README.md`。由于 Go 迁移后普通证书页和安全清理对照仍缺，更新后的 D2-14 维持 PARTIAL，整体仍 NO_GO。

## 第十二轮增量（2026-12-07）

`componentupdate.Apply` 新增共享 `UpdateLock` 串行化。一次性 Ubuntu systemd Docker/Xray PTY 回归 **24 PASS / 0 FAIL**，包含真实组件更新/备份和“竞争事务持锁时菜单零写入、服务与客户端持续可用”的负例；`go test -race` 与 `go vet` 覆盖 `componentupdate`、`host`、`schedule`、`cli` 全部通过。该改动只加固 Go 内部并发写入，不建立 Bash ownership handoff、不解除 Bash-owned 配置拒写，也不关闭 D2-07/D2-14。证据入口：[组件更新锁实测](evidence/business/component-update-lock-20261207/README.md)。


## 第十三轮增量（2026-12-07）

提交 `0854b88f0` 的精确 SHA CI 首次发现 F13 “rejected manifests leave the tree unchanged” 失败。组件更新器先执行只读 manifest/asset preflight，再获取共享锁，并在锁内重新读取已安装版本；报告 action 也在 preflight 后立即填充。回归没有通过改测试断言处理。修正后 pinned Go 1.27.4 的 F13 **58 PASS / 0 FAIL**，目标包 `go test -race` / `go vet` 通过，真实 Docker/systemd/Xray/Reality Phase E/F **24 PASS / 0 FAIL**。完整失败与复验日志、候选哈希和索引见[修正复核证据包](evidence/business/component-update-lock-followup-20261207/final/README.md)。D2-07、D2-08、D2-13、D2-14 及整体 Goal 状态不变；不得以该单项修复宣布 Goal 完成。


## 第十四轮增量（2026-12-07）

针对 D2-08 账本使用冻结 Bash `0fa7052e` 而当前分支源码已包含恢复修复的时间差，主 Agent 在 `.223` 一次性 Docker 中使用当前 HEAD `025a9d6d` 的真实 Bash 文件重跑了活跃服务恢复。当前脚本在 Xray active 时通过 PTY 备份恢复菜单；二进制和运行配置 SHA 与备份值相同，Xray 服务恢复后仍 active，实际 Reality 客户端恢复后立即及菜单停启后都得到 HTTP 301 / 167 bytes。证据见 [当前源码恢复复核](evidence/business/bash-restore-active-current-20261207/README.md)。

这只证明当前分支 Bash 修复有效。任务契约要求的固定 Bash 历史对照仍对应 `0fa7052e`，该版本源码没有 `--remove-destination` 且之前有效复现失败的记录未被覆盖；因此 D2-08 仍 PARTIAL，整体 NO_GO。D2-07/13/14 等未关闭项和外部环境阻断均保持原判。


## 第十六轮增量（2026-12-07）

新增 Go Xray/Nginx 独立组件通道，并对组件 manifest 实施 fail-closed Ed25519 验签。Go 1.27.4 关键包 race 测试、vet、646 项六语目录校验通过；F13 真实候选 60/0；Xray 26.11.9 容器实际健康检查通过，tampered manifest 在零写入下拒绝。实现复用现有 release 验签公钥；线上组件签名发行/独立 key rotation 仍未配置。此项不接管 Bash cron、不解除 Bash-owned Guard，不关闭 D2-07。证据：[signed component channel](evidence/business/go-component-signed-channel-20261207/README.md)。


## Round 16 精确提交 CI（2026-12-07）

产品与证据提交 `1d77766e00ef5a97c2c5acae1e19b4f7c929a7e9` 已推送；push 触发的 Privacy Guard run `47795182793` 完成并成功。此提交未通过该 push 查询触发其他 CI；不得将其表述为全部 release/PR workflow 通过。摘要与边界见 [CI 结果记录](evidence/business/go-component-signed-channel-20261207/build/ci-product-commit.json)。


## 第十七轮增量（2026-12-07）

D2-08 已重新对照固定历史 Bash v3.3.6 与迁移后 Go 菜单在真实恢复任务的结果，见 [Round17 裁定](report-round17-20261207.md)。这一状态变更不修改第十六轮的历史记录，不改变完整 Goal 的 NO_GO。

Round17 精确提交 `a9bafc646d99c523106e8daea6896b2114e1fce4` 的 7 条 PR workflow 与 push Privacy Guard 共 8 条记录均 success；逐项 run ID 见[报告](report-round17-20261207.md)。官方 Releases API 当日仍返回 Xray `v26.11.9`，故没有可用于 D2-13 的真实更高版本正向更新目标。


## 第十八轮增量（2026-12-07）

D2-14 新增真实同 root Bash→Go Bridge、Go certificate status 与 cleanup dry-run、TLS 与 Xray 数据面证据，D2 行仍为 PARTIAL。详细结果与未覆盖边界见[第十八轮报告](report-round18-20261207.md)及[证据包](evidence/business/bash-go-cert-same-root-round17-20261207/README.md)。
