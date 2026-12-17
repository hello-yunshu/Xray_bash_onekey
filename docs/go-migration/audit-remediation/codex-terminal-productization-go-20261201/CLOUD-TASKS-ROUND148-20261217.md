# 云端续作任务包：终端产品化 Round148 交接

- 日期：2026-12-17
- 授权分支：`work/go-hardening-parity-20261119`
- 代码/CI 交接基线：`3834a40bdeff03e55e71d2dbacacbd6c2dc378bd`（上一份交接文档提交为 `2dee31671f717f9c15ad53069afbd052541aa914`；云端以最新远端 HEAD 为准）
- 产品基线：`df8db2579a62eb6f5703178c2b8824ca91532416`
- Round148 候选：`idleleo-r148a`，SHA-256 `2788d9ea2741e6aeae94fc01388efce16d3e0b883e06c236e3051bf5f634c8a4`
- 总体状态：**NO_GO / OPEN，RELEASE_AUTHORIZED=NO，Goal 保持 active**

## 0. 云端 Agent 必读与硬约束

唯一主契约：

`docs/go-migration/audit-remediation/codex-terminal-productization-20261129/source-contracts/GOAL.md`

同时阅读同目录 `SCREEN_SPEC.md`、`screens.json`、`preview.html`、`07-menu-audit.md`，以及：

- 当前报告：`docs/go-migration/audit-remediation/codex-terminal-productization-go-20261201/report.md` 顶部 Round147/148
- UX01–13 表：同目录 `tasks.md` 约 338–355 行
- 最新覆盖账本：`menu-coverage-round147.json`
- 最新 CI 证据：`evidence/round147-20261217/ci/head-ba6470a0f-ci-final.json`
- Round148 门禁：`evidence/round148-20261217/gates/full-gates.log`
- 六语复核：`evidence/round148-20261217/six-language-review.json`

禁止：

1. 合并 `main`、打 tag、正式发布、操作生产 VPS。
2. 降低测试/安全/隐私/ledger 门禁，删除失败记录，把 skipped/queued/未执行写成 PASS。
3. 另建业务核心或复制一套 Xray/Nginx/事务逻辑；菜单只复用现有 Go CLI/core。
4. 把 typed-state 显示夹具当真实事务证据；把设计 HTML/样例当截图；把 VT 重建图当物理终端或原生 RTL 证明。
5. 重签历史 OPS、D2 或 owner 批准。OPS-14/27 的既有差异批准只覆盖其原始指纹和范围。
6. 提交真实邮箱、UUID、分享 URI、公网 IP、个人目录、私钥、证书或运行态配置。
7. 使用会话前就存在的本地未提交文件；尤其不要误提交 Round80 的 `ci-runs.json` 或历史未跟踪材料。

推送前必须 `git status --short` 精确暂存。每个产品改动都要重新绑定候选 SHA、测试和证据；文档提交产生新 HEAD 后需读取该 HEAD 的实际 CI，不能沿用旧 SHA 绿色。

---

## P0-A：最终候选 CI 对账与 Docker Hub 阻断

**最新进展（交接审计时已核实）**：`3834a40bd` 已不是此前的 7 个镜像失败。7 个 workflow 成功，real-root 成功；Test Install 为 **21 success / 1 skipped / 1 security-regression failure + release-gate 传递失败**。唯一颜色断言为 `no production output path carries a literal ANSI escape (found 3)`，本地同复现，3 个具体位置均在 Round147 归档 harness：

- `evidence/round147-20261217/harness/run_nav_matrix.py:32`
- `evidence/round147-20261217/harness/validate_vt.py:17`
- `evidence/round147-20261217/harness/validate_vt.py:52`

详见 `evidence/round148-20261217/ci-3834-security-color-failure.json`。这些是脱敏/VT 校验脚本中的 ESC 正则或清屏分隔，不是菜单运行时输出。云端应优先把 ESC 改为 `chr(27)`/`bytes([27])` 构造，或对这些精确声明做窄分类；**不能豁免整个证据目录、删除原始证据或放宽扫描器**。修复后重跑 `.github/test/test_color_output.py`，再处理新 HEAD CI。

**历史背景**：上一 HEAD `422b881ed` 为 6 workflow success / 2 failure；Test Install 的 7 个底层 job 曾在镜像 pull 阶段 exit 125，real-root 也曾因 `golang:1.27.4` 认证/限流未进入测试。这些失败与当前颜色扫描失败分开保留，不得混写。

**执行**：

1. 用 `gh run list --commit 3834a40bd...` 和 `gh run view <run-id> --json status,conclusion,jobs` 取最终结果。
2. 若仍有失败，逐个读取失败 job 日志并分类：镜像获取、apt/网络、真实测试断言、其他。不要只看 workflow 结论。
3. 仅在确认 registry 限流已恢复后，可对同一 SHA 的失败 job 做一次受控 rerun；保留 attempt 1/2、job id、原始脱敏日志。不要连续机械重试，不要改镜像源、CI 或测试来制造绿色。
4. 若云端 runner 网络正常，可在新环境重跑对应 job；明确“不同 runner/attempt”，不要覆盖 GitHub 原始失败。
5. 将结果写入新的 `evidence/round149-*/ci/`，更新报告与覆盖账本后提交。

**完成标准**：最终 HEAD 每个可见 workflow/run 有实际结论；失败根因有日志证据；未执行的测试明确标 NOT_RUN；没有把 registry 阻断改写成产品 PASS。若仍阻断，状态保持 CI_BLOCKED。

---

## P0-B：把 Round147/148 证据重绑定到最终产品 SHA

Round147 的 252 个真实 PTY 和 108 个 typed 结果页绑定 `df8db2579` / `6a683bd7…be9c4`。Round148 只改证书天数单复数及测试，新候选为 `2788d9ea…c8a4`；全量 Go test/vet/race/catalog/build 已过，但没有重拍全部画面。

**执行**：

1. 用 Round147 harness 在一次性双用户 TLS+WS 节点重拍受影响的六语首页（至少 6 语 × 40×24 与 80×24），确认 `Cert 1 day` / `Certificat : 1 jour`，且 0/2 天仍为复数。
2. 比较除证书行外的页面 hash/结构；若产品 diff 证明其他页面不受影响，可按影响分析复用其余 Round147 证据，但必须保留原 SHA 和“未在新候选重拍”字段。
3. 不要求 360 组合无差别重跑；只有共享页头/组件/i18n 或路由变化才扩大重测。
4. 更新 `design-screen-matrix-round133.json`、`menu-coverage.json`、`evidence-index.json` 的候选绑定与 supersession。

**完成标准**：不存在把 `6a683bd7` 的帧标成 `2788d9ea` 的情况；复用项有影响分析，新拍项有真实 PTY 原始日志和 SHA。

---

## P1-A：UX06/UX09 输入、确认、信号与非交互负例

现有基础：多流程 Cancel/EOF、UUID 可选步骤、端口/备份/卸载/服务/防火墙取消与零写入已有测试；Round68 只覆盖闲置首页 EOF/SIGINT。**不要重复已有用例，也不要仅凭静态推断声称发现竞争 bug。**

本轮曾假设 `menuReadLine` 的 ctx/read 同时就绪可能误接受 `1`，但最小 Go select 实验 10,000 次均为 ctx 优先，未稳定复现，已删除该实验测试、未改读取逻辑。云端应从真实进程行为取证，而不是继续这个假设。

**优先场景**：

1. 添加用户：用户名输入页、高级 UUID 输入页、最终确认页分别发送 SIGINT。
2. 删除非 primary 用户：对象选择、删除确认页分别 SIGINT/EOF/Ctrl-C。
3. 端口修改：端口值输入、预览确认、事务执行前取消。
4. 备份恢复：归档选择、恢复预览、最终确认的 0/EOF/SIGINT，验证零写入。
5. 非交互：`/dev/null`、pipe、stdin/stdout redirect、单独 `--json`、非法/超长行、EOF、TTY idle SIGINT。

**每轮记录**：

- 完整二进制 SHA、容器/OS、TERM、columns/rows、TTY/NO_COLOR。
- 发送信号时所在页面的可见 marker、输入序列、进程 rc、stdout/stderr。
- 操作前后配置及受管文件 SHA/mode/uid/gid、用户列表、服务 active、事务 journal。
- 若事务已开始，不能要求“零写入”，应验证真实状态为 COMMITTED/ROLLED_BACK/partial 且提示准确。

**完成标准**：每个阶段标 PASS/FAIL/NOT_RUN；任何确认竞争或取消后 dispatch 必须 red→green，补真实回归。不能用 harness 杀死宿主进程后留下菜单进程；使用独立 PID/进程组并清理。

---

## P1-B：D2 固定历史 Bash 与当前 Go 的同任务对照

固定历史 Bash：v3.3.6 / `0fa7052e`，`install.sh` blob `6b259f326e311a672779596ac454f027c7731924`。先索引已有可信历史证据，只补缺失项，不重跑 34 OPS。

至少覆盖主契约列出的 7 类：

1. 安装/迁移（按安全环境适用）
2. 添加/移除用户
3. 公开端口
4. 证书
5. 服务/日志
6. 更新
7. 备份恢复

**每项必须记录**：菜单选择路径与步数、必填输入、是否需外部命令、实际 rc、配置/权限/服务变化、合法客户端数据面（适用时）、取消/回滚/未恢复状态、证据来源 SHA。

**分类必须分开**：

- `HISTORICAL_BASH_PARITY`：固定历史独立 Bash。
- `CURRENT_DUAL_ENTRY`：当前 Bash/wrapper，可能委托 Go。
- `GO_ONLY` / `GO_INDEPENDENT`：Go 独立入口。
- `BASH_DELEGATES_GO`：不得冒充独立 Bash 对照。

**当前已知缺口**：D2-07 计划任务更新接管、D2-13 可信正向组件更新及 Bash/Go 对照仍 OPEN；D2-14 仅有 Round26 特定 Bash-owned HTTP-01 handoff 的历史 PASS，不能转移到当前 SHA。迁移执行、secondary、正向签名更新、公共 ACME、BBR 真实 apply/rollback 也未关闭。

**完成标准**：形成 7 类任务对照表和影响复用清单；未执行项写明环境阻断，不签整体 D2 通过。

---

## P1-C：六语动态消息与在线 Actions

Round147 已覆盖关键导航和 typed 结果页；独立只读复核 252 nav + 108 result，仅发现 `Cert 1 days`，已在 `3834a40bd` 修复。不要重复做这批评测。

**剩余**：

1. 建立真实人类可见消息清单，区分必须翻译的菜单/状态/错误摘要与允许保留的 JSON、flag、URI、字段、第三方原始诊断。
2. 对 doctor/service/update/stats/logs/backup/restore 的默认人类输出补六语语义检查；不能只断言“没有英文 fallback”或字符串非空。
3. 检查语言切换会话生效、重开持久化、`--lang` 不持久化、历史 `language.conf` 迁移、异常偏好。
4. 在有受控翻译 API 凭据和受保护 Actions 上下文时，验证真实新增/修改两类增量生成、缓存复用、人工 override 优先、失败不覆盖、第二次无变化、翻译 PR 不自动合并。
5. 无凭据时只能跑离线 fake provider 和 workflow 安全测试，明确 `ONLINE_ACTIONS_BLOCKED_NO_CREDENTIALS`。

**完成标准**：机器契约/JSON schema 不因语言改变；格式 token、`%%`、换行、控制字符受保护；在线结果与离线测试分开记录。

---

## P2-A：真实业务与拓扑缺口

按云端资源选做，每项独立交付，避免一次改多个共享 core：

1. **迁移/secondary**：真实旧 Bash 安装发现→预览→迁移；primary/secondary 安全身份同步、加入、停机恢复、SNI/明文隔离。历史 balance 证据不能替代首次部署向导。
2. **公开端口/传输**：补 direct Reality、Nginx TLS+WS/gRPC 之外的代表拓扑；旧/新端口真实客户端、完整新连接、metadata、Nginx/Xray 状态、失败回滚。旧会话何时断开必须实测，不能承诺立即断开。
3. **证书**：公共 ACME/DNS-01/EAB 需域名与受信 CA；无资源时保留 BLOCKED。可在 Pebble/本地 CA 继续验证续期、计划变动拒绝、第三方证书 canary 和所有权保护，但不得称公共受信证书。
4. **BBR/TCP**：在支持 `net.core.default_qdisc` 的真实 VM 验证 apply/rollback/persistence；普通容器 unsupported 只能证明安全阻止。不得操作生产或宿主 sysctl，除非另有明确授权。
5. **更新**：使用受控 manifest、可信签名的正向组件制品，验证 check/apply/失败/回滚/客户端复验；D2-07 的 scheduler 接管需单独设计与授权，不得默认自动更新。
6. **恢复中断**：注入进程中断/SIGKILL、锁冲突、ENOSPC，检查 journal、快照和重启后的恢复决策；不要把 Round147 的“Xray restart 失败自动回滚”扩大为断电/中断恢复。
7. **relay**：验证真实转发 verdict 回写首页/状态；relay 无 Xray 用户凭据时，HTTP 转发不能称 VLESS 会话验证。

---

## P2-B：外部终端、视觉与 owner 签收

这些不能由云端 Agent 自行批准：

1. Windows Terminal/ConPTY、真实手机 SSH、物理终端需要实际设备或 VM；不可得就列 NOT_TESTED。
2. 波斯语需原生终端验证 shaping/bidi；VT 字体逐格重建不能证明原生阅读顺序。
3. 对最终候选的 18 屏按 `SCREEN_SPEC.md` 逐图复核，保留 before/after、目标差异、实际截图来源和每项 PASS/PARTIAL/FAIL。
4. 最终 owner 必须明确接受当前实际界面。云端 Agent 只能给 `READY_FOR_OWNER_VISUAL_REVIEW`，不能写 owner accepted。
5. 最新独立六语复核不是整体设计签收；CI 全绿也不能替代视觉/交互验收。

---

## P2-C：正式 OPS / 账本一致性

1. 核对 `tests/e2e-diff/ledger.json`、`tests/go-parity/parity/cases/feature_contracts.json`、`docs/go-evolution/hardening/acceptance.json` 与最新菜单报告。
2. 保持 34 OPS 分母及 32 DUAL + OPS-14/27 已批准差异的历史口径；新增来源/范围字段，不擅自改分母。
3. OPS-14/27 批准记录：`docs/go-migration/audit-remediation/codex-i18n-menu-20261128/evidence/owner-ops-difference-approvals-20261129.json`，只覆盖其中 fingerprint 和范围。
4. 按 Git impact map 建立复用清单：旧 run、候选 SHA、证据路径、影响理由、是否重跑、 supersession。
5. 正式 ledger/matrix/acceptance 三份一致后，才可讨论菜单资格；发布授权仍独立。

---

## 建议云端执行顺序与并行边界

1. **先做 P0-A**：修复已定位的 3 个 harness ANSI 扫描问题，取得新 HEAD CI 的可信状态。
2. **P0-B + P1-A 可并行**：一个只做证据/截图，一个只做信号负例；不要同时改 `menu.go`。
3. **P1-B + P1-C 可并行**：分别使用隔离容器和 i18n 文件；catalog 由主 Agent 统一集成，避免覆盖共享 JSON。
4. P2 按资源分配，每项使用独立一次性容器/VM 和独立证据目录。
5. 主 Agent 统一处理共享文件：`menu.go`、catalog、`tasks.md`、`report.md`、`menu-coverage.json`、`evidence-index.json`。
6. 每个工作包单独提交；提交信息写实际变化，不写“完成 Goal”。

## 可直接粘贴给云端总控的提示词

```text
继续 Xray_bash_onekey 终端产品化 Goal。先读 docs/go-migration/audit-remediation/codex-terminal-productization-20261129/source-contracts/GOAL.md 和 docs/go-migration/audit-remediation/codex-terminal-productization-go-20261201/CLOUD-TASKS-ROUND148-20261217.md。先 fetch 并以 origin/work/go-hardening-parity-20261119 最新 HEAD 为准；代码基线为 3834a40bd，交接文档见 2dee31671 及其后续提交。严格遵守不合并 main、不打 tag、不发布、不操作生产 VPS、不降门禁、不伪造证据。先完成 P0-A 的最终 CI 对账，再按 P0-B/P1-A/P1-B/P1-C 推进；每项先索引已有证据，只补真实缺口。所有业务操作仅在一次性 Docker/VM，记录候选 SHA、rc、配置/权限/服务/客户端事实和隐私脱敏。共享 menu.go/catalog/报告由总控统一集成。遇到 Docker Hub 限流只记录并有限重试，不改 CI 或测试规避。最终提交到同一授权分支，读取新 HEAD CI，给出每项 PASS/FAIL/PARTIAL/NOT_RUN/BLOCKED 和证据路径；不得自行宣布 Goal 完成或 owner 签收。
```

## 当前明确不能宣布完成的事项

- 最终 HEAD CI 全绿；当前已知直接阻断是 Round147 harness 的 3 处 literal ANSI 扫描失败及 release-gate，需在新提交修复并重新验证。
- 全任务 × 六语 × 尺寸；现有 360 组合只是关键导航 + typed 结果。
- 每个输入/确认/事务阶段的 SIGINT/EOF/Ctrl-C 与零写入/真实回滚矩阵。
- 固定历史 Bash 与当前 Go 的 7 类任务独立对照及 D2-07/13。
- 全部动态人类消息、在线 Actions 增量翻译和第二次无变化。
- 迁移/secondary、正向签名更新、公共 ACME、BBR、完整拓扑/旧会话、中断恢复。
- Windows/手机/物理终端、原生 RTL、18 屏最终独立复核和 owner 视觉接受。
- 正式 OPS 重签、D2/OPS/CI/候选证据完全一致、独立发布授权。
