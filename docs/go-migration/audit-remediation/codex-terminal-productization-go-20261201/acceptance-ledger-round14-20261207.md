# 第十四轮增量验收账本 · 2026-12-07

本账本沿用第十三轮全量条目，新增当前分支 Bash 活跃服务备份恢复实测。提交 `0854b88f0` 的 release qualification 首次失败 F13，发现锁文件污染拒绝路径；修正后再发现并修复 JSON action 字段回归。最终版本在 Ubuntu `.223` pinned Go 1.27.4、一次性 Docker/systemd/Xray/Nginx 环境完成 F13 **58/0**、Phase E/F **24/0**，并通过目标包 race/vet。D2-07 仍未关闭，D2-14 仍 PARTIAL。主报告见 [第十四轮验收报告](report-round14-20261207.md)，本轮复核见 [D2-08 当前源码活跃恢复](evidence/business/bash-restore-active-current-20261207/README.md)，共享锁修正证据见[共享锁回归复核包](evidence/business/component-update-lock-followup-20261207/final/README.md)。

| ID | 契约项 | 判定 | 可复核证据 / 依据 |
| --- | --- | --- | --- |
| D2-01 | 产品代码/分支状态核对 | PASS | 产品行为验收基线 `28b7316a62c0e865372db0c4603a6ae5d8972e95`；D2 证据隐私修正已推送至 `ef2bfc4d2525807415d8dfe295364289f7ceaaac`，八条 CI 均通过。仅有文档证据更改，候选源码未变；授权分支 `work/go-hardening-parity-20261119` 已推送，旧未跟踪产物未纳入 |
| D2-02 | Bash v3.3.6 实际安装 | PASS | `clean-sequence/bash-install/runtime.json`、PTY 安装任务菜单与 Xray 配置测试；source commit `0fa7052e51b9bd7e6ffb46bc86befb006034da3c` |
| D2-03 | Go migration 在不漂移的顺序下实际激活 | PASS | `clean-sequence/go/pty/go-migration-stage-clean-zh-80x24.screen.log`、`...validate...`、`...activate...`；service active。首次混合顺序 drift 失败另存且仍保留 |
| D2-04 | Bash 用户增删 | PASS（隔离 Reality 夹具范围） | `evidence/business/bash-user-add-remove-20261207/pty/bash-add-user.screen.log` 与 `bash-remove-user.screen.log` 为真实冻结 Bash 菜单操作；新增用户真实 Reality 客户端返回 HTTP 301 / 167 字节，删除后相同凭据返回 HTTP 000 / curl 56，且 Xray 配置已无该用户、服务 active。汇总见 `logs/user-add-remove-data-plane.json`。初次遗漏辅助脚本的夹具失败另存并排除，完整复跑通过。
| D2-05 | Go 用户增删 | PASS（隔离 Reality 夹具范围） | `evidence/business/go-user-add-remove-20261207/pty/go-add-user.screen.log` 与 `go-remove-user.screen.log` 为当前 Go 候选真实菜单操作；新增用户的真实 Reality 客户端返回 HTTP 301 / 167 字节；删除后同一凭据返回 HTTP 000 / curl 52 / 0 字节。配置确认用户已移除、Xray active、删除后配置测试通过。汇总见 `logs/user-add-remove-data-plane.json`；三类无效 runner 尝试另存 `attempts/` 并排除。
| D2-06 | Bash 端口变更与恢复 | PASS（隔离 Reality 夹具范围） | `evidence/business/bash-service-update-20261207/pty/bash-port-to-8443.screen.log` 与 `bash-port-back-to-443.screen.log` 为真实 Bash 菜单操作 443→8443→443；对应监听记录分别为 `*:8443` 与恢复后的 `*:443`，Xray active 且两次配置测试 `Configuration OK`。真实 Reality 客户端在 8443 和恢复后的 443 均经 SOCKS 返回 HTTP 301 / 167 字节，见 `logs/port-data-plane.json`、`client-8443.log`、`client-443-restored.log`。两次无效夹具尝试另存 `attempts/`，不纳入产品判定。
| D2-07 | Go 端口变更 | BLOCKED / 未通过 | `go-node-menu-clean...screen.log` 原始入口禁用；`go-port-to-8443-fixed...screen.log` 受控显示试验后核心拒绝 Bash-owned config。`logs/go-port-guard-result.log` 记录拒绝及未写入 postcondition。第十二、十三轮 Go Xray/Nginx 组件更新共享锁与 F13 拒绝零写入复核见 `evidence/business/component-update-lock-20261207/` 和 `evidence/business/component-update-lock-followup-20261207/final/`；F13 58/0、Phase E/F 24/0 不将端口 Guard 拒写变为可用，也不关闭此行。禁止降级 ownership Guard。 |
| D2-08 | Bash 备份/恢复 | PARTIAL（固定历史 Bash 仍失败；当前分支源码活跃恢复已通过） | 固定比较基线 `0fa7052e51b9bd7e6ffb46bc86befb006034da3c` 的旧活动服务失败记录继续有效。新增 `evidence/business/bash-restore-active-current-20261207/`：当前 HEAD `025a9d6d` 的 Bash `install.sh`（SHA `b754d9d9…`，含 `cp --remove-destination`）在真实 PTY/Docker/Xray/Reality 客户端下 active 时恢复成功，服务恢复前后 active，配置/二进制 SHA 精确恢复，HTTP 301/167 bytes；真实 Bash 菜单停启后客户端仍通过。该证据是当前源码回归，不替代固定历史 Bash 与 Go 的同任务对照，所以此契约行仍 PARTIAL。停服条件历史路径见 `bash-restore-stopped-20261207/`。
| D2-09 | Go 备份/验证/恢复 | PASS（事务/文件/服务/配置及恢复后真实客户端数据面） | `go-backup-create-clean...screen.log`、`go-backup-verify-result-clean...screen.log`、`go-backup-restore-preview...screen.log`、`go-backup-restore-apply...screen.log`；6 文件创建/校验/恢复，服务 active/config test 0；`go/go-after-restore-client-probe.json` 与同目录 `.log` 保留 UTC 时间、脱敏命令和 curl 原始 stdout；恢复后真实 Reality 客户端经 SOCKS 得到 HTTP 301 / 167 字节 |
| D2-10 | Go 服务状态与日志 | PASS（只读） | `go-service-status-clean...screen.log`、`go-error-logs-clean...screen.log`；Xray active/enabled、Nginx absent、timer active；显示启动记录 |
| D2-11 | Bash 服务状态与日志同任务对照 | PASS（服务状态与错误日志只读动作） | `evidence/business/bash-service-update-20261207/pty/bash-service-status.screen.log` 实际显示 `xray.service active (running)`；`bash-xray-error-log.screen.log` 实际显示 Xray 启动事件。隔离容器、冻结 Bash 3.3.6、真实 Xray 26.11.9；更新只读检查后真实 Xray Reality 客户端经 SOCKS 返回 HTTP 301 / 167 字节；修正夹具 `transport_mode=None` 后首页正确显示 Reality。
| D2-12 | Go 更新检查 | PASS（隔离签名通道；只读检查） | `evidence/business/go-update-menu-20261207/`：当前候选在真实 Docker PTY 中分别以中/英文从维护菜单执行 update check；临时 Ed25519 manifest 与资产摘要均验证，报告可用版本且未安装。候选二进制、通道配置、Xray 配置操作前后 SHA-256 相同。正式发行通道仍未发布，本项不代表 apply/发布验收。此前未配置通道的 OPEN 运行保留为有效负例。 |
| D2-13 | Bash 更新检查/应用同任务对照 | PARTIAL / 未通过 | 本轮在冻结 Bash 3.3.6 菜单中实走 `5→2`，真实显示在线 `26.10.31` 低于当前 `26.11.9` 并拒绝降级；同一运行前后脚本、Xray、安装元数据、运行配置、systemd 与 cron SHA 一致，Xray active/config-test 通过，Reality 客户端 HTTP 301/167 字节。因没有安全可用的新版本，未执行正向更新；Bash/Go update-apply 同任务对照仍缺。证据：`evidence/business/bash-update-menu-20261207/`。
| D2-14 | Bash/Go TLS 证书同任务 | PARTIAL（真实续期与 CA 失败保留已分别通过；迁移后 Go 普通菜单及清理对照仍缺） | 新增 `evidence/business/bash-go-cert-lifecycle-20261207/`：Go 当前源码 Phase G r16 **33 PASS / 0 FAIL**，真实 HTTP-01、dry-run、续期、not-due、CA 失败保留、Xray/TLS/客户端；冻结 Bash 菜单实际调用 acme.sh `--cron` 续期，证书指纹/serial 变化，Nginx TLS HTTP 200 / verify 0，Xray pinned client 经 Nginx `/ws` 101 到 origin HTTP 200 / 70 bytes。Bash 菜单 CA 失败显示失败，保留 cert/key SHA 与 serial 并恢复 Xray active。尚未在 Bash-owned 安装完成 Go 迁移后普通证书菜单/清理同任务，未覆盖公网上游或客户端 pin 轮换；不得以不同独立安装的两侧运行冒充完全迁移对照。旧 r15 状态读证据仍见 `bash-go-cert-status-20261207/`。
| VIS-OWNER | d036074 实际终端界面负责人签收 | PASS | 用户明确回复“接受当前界面”；仅关闭该候选视觉签收，不代表整体 Goal 通过 |
| D2-PORT-GUARD | Go 端口拒写保护 | PASS（拒写行为） | 真 PTY 显示拒绝原因；端口 443 不变，Xray active，config test exit 0。任务本身仍未通过 |
| D2-PORT-GUARD-UX | Bash 所有权拒写后的用户指引 | PASS（窄范围 UI 修复） | 本轮 Docker PTY 80×24 显示管理权接管指引、不再给换端口重试、保留诊断/返回；Bash 标记、Xray 配置、Go metadata 哈希均未改变。该夹具未运行 Xray，不能关闭 D2-07 |
| PRIVACY | clean-sequence evidence redaction | PASS（复验后） | `clean-sequence/SHA256SUMS` 全部校验；本轮验收包与报告文件的隐私扫描无命中（全仓扫描另外命中两条既有未跟踪旧日志的家目录路径，不纳入本次提交） |
| GOAL-OVERALL | 完整终端产品化 Goal | NO_GO / OPEN | D2-07 Bash ownership Guard 拒绝 Bash-owned 端口变更；组件更新共享锁已补并实测，但完整 Bash 更新 writer handoff 仍缺。D2-08 原活动服务下 Bash restore 失败仍未修复（停服条件路径通过不替代原路径）；D2-13 仅确认真实 Bash 菜单安全拒绝降级，正向更新与 Bash/Go 同任务 apply 对照仍未完成；D2-14 双方证书续期、not-due/失败保留和真实 TLS/WS 数据面已有增量证据，但迁移后 Go 普通菜单/清理对照仍缺。i18n 在线 Actions、原生 bidi、Windows/移动端仍开放或受环境阻断。D2-04 Bash 与 D2-05 Go 用户增删、D2-06 Bash 端口变更/恢复均已有真实客户端数据面验证；D2-12 Go 更新检查已在隔离签名通道真实菜单中复验通过，但正式发行通道与 apply 仍不在该项范围内。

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
