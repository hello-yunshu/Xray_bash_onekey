# Round149 云端报告：P0-A 颜色门禁修复与后续任务包执行

- 日期：2026-12-17
- 授权分支：`work/go-hardening-parity-20261119`
- 交接基线：`3834a40bd`；云端 HEAD 起点 `7eff6b32`（仅 docs）
- 产品基线：`df8db2579`（Round147/148），Round148 候选 `idleleo-r148a` / `2788d9ea…c8a4`
- 本轮云端二进制：`idleleo-r149` / `4a6b3c58…aa1f`；`idleleo-recover-r149` / `6f0ceb4f…c34f`；P1-C 语言偏好补证另用当前 HEAD 干净构建 `idleleo-r149-lang` / `1265007a…7ce9`
- P1-C 默认动态输出续作：`8c36c7794` 干净构建 `idleleo-r149-dynamic-v2` / `9e98ee60…f7eee6`（Go metadata `vcs.modified=false`）
- GitHub 账号：`hello-yunshu`（token 仅用于推送授权分支与读取 Actions；未合并 main、未打 tag、未发布）
- 总体状态：**NO_GO / OPEN，RELEASE_AUTHORIZED=NO，Goal 保持 active**

## 0. 交接材料与环境说明

云端沙箱**没有收到附件 zip**（`/workspace/.uploads` 不存在，全盘未找到 `Xray_Goal_Cloud_Handoff_20261217.zip`），也没有 `scripts/bootstrap-cloud.sh` / `scripts/check-cloud-env.sh`。为不中断任务，已从授权分支 `work/go-hardening-parity-20261119` 读取等价材料并手工执行 bootstrap 等价步骤：

- `docs/.../codex-terminal-productization-go-20261201/CLOUD-TASKS-ROUND148-20261217.md`
- `docs/.../codex-terminal-productization-20261129/source-contracts/GOAL.md`（唯一主契约）、`SCREEN_SPEC.md`、`screens.json`、`design-preview.html`
- `report.md` 顶部 Round147/148、`tasks.md` UX01–13、Round147 证据与 CI 快照
- `git fetch origin work/go-hardening-parity-20261119`，checkout 到该分支
- Go 1.27.4 工具链（`go1.27.4 linux/amd64`）；PTY Python 依赖 `pyte`/`wcwidth` 安装到 `/tmp/pty-venv`（PEP 668 限制，未污染系统 Python）
- 环境盘点：非 root（uid 1000）、无 Docker/Podman、无 systemd、无 KVM、无域名/CA、无翻译 API 凭据、无 SSH 跳板；有 GitHub 凭据

因此本报告不以“已读原 zip”自称；文档内容以远端分支为准，zip 缺失本身作为交付环境问题记录。

## 1. P0-A：颜色门禁修复与 CI 对账

### 1.1 交接事实复核（真实 GitHub）

`3834a40bd` 的可见 CI：**7 个 workflow success，Test Install failure**；Test Install 为 **21 success / 1 skipped / 1 failure（security-regression）+ 1 传递失败（release-gate）**，real-root success。与交接文档一致。证据：`evidence/round149-20261217/ci/head-3834a40bd-*.json`。

security-regression 失败断言：
`no production output path carries a literal ANSI escape (found 3)`，`100 passed, 1 failed`；三处均在 Round147 归档 harness：
`run_nav_matrix.py:32`、`validate_vt.py:17`、`validate_vt.py:52`。release-gate 为必需 job 失败的传递失败。

### 1.2 修复（窄修复，不放宽扫描器）

- `run_nav_matrix.py:32`：URI 正则改为 `rb"vless://[^\s" + bytes([27]) + rb"]+"`
- `validate_vt.py:17`：新增 `ESC = chr(27)`，`ANSI_RE = re.compile(ESC + r"\[[0-?]*[ -/]*[@-~]")`
- `validate_vt.py:52`：`raw.split(ESC + "[2J" + ESC + "[H")[-1]`

未豁免整个证据目录、未删除原始证据、未放宽扫描器；原始失败日志保留在 `ci/head-3834a40bd-security-regression.sanitized.log`。正则语义已用真实 ESC 字节验证，行为等价。

另有一处必要的**精确文件**分类：本轮归档的两份 CI 抓取日志本身包含扫描器反例转义拼写或 GitHub Actions 原生 SGR 字节，因此把这两个确切路径加入 `.github/test/test_color_output.py` 的 `CAPTURED_TEST_EVIDENCE_FILES`；不是目录豁免，Round149 其他文件仍按生产输出规则扫描。

### 1.3 本地门禁

`test_color_output.py`：**101 passed, 0 failed**，`production-risk=0`（修复前本地同复现 found 3）。隐私扫描：**0 findings**。Go 全量 test/vet/gofmt/race/build、i18n 56 tests、用户消息扫描、catalog 1564 均通过。详见 `gates/README.md` 与 `gates/` 日志。

### 1.4 新 HEAD CI（真实 Actions）

首次推送 `b18256e31` 的 security-regression：**原始 3 处 production-risk 已修复为 0**，但本报告自身一句说明包含反例转义字面量，触发 `docs=1`；该失败 job 日志已脱敏归档为 `ci/head-b18256e31-attempt1-security-regression.sanitized.log`，未删除或改写。改写措辞并复跑本地 `101 passed / docs=0` 后推送 `f179c993f`。

`f179c993f` 真实结果（2026-12-17，GitHub Actions）：

- 8/8 workflow **success**；32 个 check：**30 success、2 skipped、0 failure**。
- 2 个 skipped 为 `generate-review-artifact`（需受保护 ref + 翻译凭据）与 `release-candidate-gate`（条件未满足），未写成 PASS。
- Test Install：**23 success / 0 failure / 1 skipped**；`security-regression` **success**，`release-gate` **success**（不再传递失败）。
- security-regression 实际日志：`no production output path carries a literal ANSI escape (found 0)`、`no README/doc example carries a literal ANSI escape (found 0)`、`Result: 101 passed, 0 failed`。证据：`ci/head-f179c993f-security-regression.sanitized.log`、`ci/head-f179c993f-test-install-jobs.json`、`ci/head-f179c993f-runs.json`。

这是 3834a40bd 红测之后第一个全绿 HEAD；它只证明颜色/文档扫描回绿与既有 Test Install 矩阵通过，**不**代表主契约完成或允许发布。后续提交 `f11dfa88f`（P1-A 重放脚本与原始失败日志归档）读取结果同为 **30 success / 2 skipped / 0 failure**，Test Install **23 success / 0 failure / 1 skipped**。

## 2. P0-B：Round147/148 证据重绑定

Round148 只改 `menuCertificateRow` 的证书天数单复数（`RemainingDays == 1` 用 `menu.summary.certDay` / `menu.home.compact.certDay`），影响面仅首页证书行；其他页面与业务逻辑未变。

- **真实 PTY 显示证据（合成 TLS sandbox root，不是实机节点）**：6 语 × 40×24 / 80×24，另加 en/fr 120×24，证书剩余 1 天；en 另拍 0 天与 2 天复数。实际渲染：
  - en：`Cert 1 day`；fr：`Cert. 1 j`；zh：`证书 1 天`；fa：`گواهی 1 روز`；ru：`Серт. 1 дн.`；ko：`인증서 1일`
  - en 0/2：`Cert 0 days` / `Cert 2 days`
  - 首页在 40/80/120 均使用 compact 证书行；catalog 全量串 `Certificate: 1 day` / `Certificat : 1 jour` 由 Go 回归测试覆盖，不冒充布局实拍。
- **未执行**：在一次性双用户 TLS+WS **实机节点**重拍六语首页。原因：云端无 Docker/root/systemd → `BLOCKED_NO_DOCKER_NO_ROOT_SYSTEMD`。
- 复用规则：Round147 的 252 nav + 108 typed result 帧仍绑定 `df8db2579` / `6a683bd7…`；除“证书恰好剩余 1 天”的首页外可按影响分析复用，但保留原 SHA，不标成 `2788d9ea` 或本轮二进制。

证据：`p0b/summary.json`、`p0b/one|two|zero/*.pty.log|*.screen.log`、`p0b/make_fixture.sh`。

## 3. P1-A：输入、确认、信号与非交互负例

真实二进制 + 真实 PTY，在合成 sandbox root（双用户、Reality/raw）上执行；停在输入/确认页，不进入 dispatch。每例前后对 root 做 SHA-256/mode/uid/gid 快照。

| 用例 | rc | 结果 |
|---|---|---|
| home 闲置 SIGINT | 130 | PASS，0 写入 |
| home 闲置 EOF | 0 | PASS，0 写入 |
| users 页 SIGINT | 130 | PASS，0 写入 |
| 添加用户-用户名 SIGINT / Ctrl-C / EOF | 130 / 130 / 0 | 全 PASS，0 写入 |
| 添加用户-确认页 SIGINT | 130 | PASS，0 写入 |
| 添加用户-确认页 0 取消 | 结果态 | PASS，显示 `no changes were made`，0 写入 |
| 添加用户-高级 UUID 页 SIGINT / EOF | 130 / 0 | PASS，0 写入 |
| 删除非 primary-确认页 SIGINT / Ctrl-C / EOF | 130 / 130 / 0 | 全 PASS，0 写入 |
| 删除非 primary-确认页 0 取消 | 结果态 | PASS，显示 `no changes were made`，0 写入 |
| `/dev/null`、pipe、`--json`、stdout/stderr redirect | 2 | 不进入菜单、不等待、stdout/stderr 0 ESC |

共 **14/14 PTY + 4/4 非交互 PASS**。为让矩阵可复核，本轮新增 `p1a/replay_signal_matrix.py`：先校验候选二进制 SHA-256，再读取归档 `signal-matrix.json` 的 `inputs`/`action` 在真实 PTY 重放；本次 18/18 的 rc / marker / result 与归档一致，且 0 沙箱写入（`gates/p1a-replay.log`、`p1a/replay-signal-matrix.json`）。边界：sandbox root 不是已安装节点，未执行真实事务；0 写入只证明该沙箱未被写，不证明活动事务回滚。端口修改、备份恢复、事务执行阶段 SIGINT 仍 **NOT_RUN**（需要 root/systemd 一次性节点）。证据：`p1a/signal-matrix.json`、`p1a/replay-signal-matrix.json`、`p1a/pty/`、`p1a/noninteractive/`、`gates/p1a-signal-matrix.log`、`gates/p1a-replay.log`。

## 4. P1-B：D2 七类任务对照索引

未新跑真实业务（无 Docker/root/systemd）；只读索引已有可信证据，并分开标注分类。七类结论：安装/迁移、添加/移除用户、备份恢复有历史 Bash+Go 实测；公告端口 Go 被所有权保护安全阻断（非 PASS）；证书仅 D2-14 handoff 历史 PASS；服务/日志 Bash 侧对照缺失；更新 D2-07 BLOCKED、D2-13 PARTIAL。所有历史 PASS 绑定候选 `d036074b`，不转移到当前 SHA。详见 `p1b/README.md`。

## 5. P1-C：六语动态消息与在线 Actions

离线：`Ran 56 tests → OK`；`check_go_user_messages` 151 product sources 通过；`translate_go --check` 1564 messages 通过。默认中文 locale 的 1 个断言失败是 git 本地化导致的环境差异，CI 英文 locale 通过；未改测试。

续作补充了当前 SHA 的语言偏好真实进程矩阵：干净构建 `0fa413d5d` / `1265007a…7ce9`，在独立合成 root 上用真实 CLI + 80×24 PTY 完成 **14 用例 / 17 会话，14/14 PASS**。覆盖会话内语言切换及重开持久化、`--lang` 下交互选择也只限当次、五种合法历史 `language.conf` 与默认中文读取、五类异常文件安全回退中文、恢复中文时删除偏好文件。每例保留原始 PTY、输入/marker/rc、root 文件 SHA/mode/uid/gid 前后快照；除预期的 `language.conf` 变更外无其他写入，未启动服务或执行业务事务。证据：`p1c/language-preference/`、`gates/p1c-language-preference.log`。

续作又完成七类命令的**默认只读动态输出子集**：`8c36c7794` 干净构建 `idleleo-r149-dynamic-v2` / `9e98ee60…f7eee6`，六语共 **108/108 PASS**（54 个非交互默认人类 CLI + 54 个 80×24 真实 PTY 默认菜单页），24 个实际遇到的翻译 key 与 7 组稳定 CLI/第一方固定错误/原始诊断均显式分类。每例记录 argv/rc/可见文本/快照，204 个翻译或稳定合同标记通过，108 例及整个合成 root 均 0 写入。备份使用手工单文件合法归档做真实 verify/dry-run，恢复菜单预览后取消；未运行 backup create、真实 restore/recover、服务生命周期、更新配置/应用或客户端数据面。证据：`p1c/dynamic-output/`。

独立只读 QA 复核 24 个翻译条目和 54 组 PTY，未发现状态反转；指出 ru“解析成功”被弱化为“可读取”和 ko 缺词间空格两项低严重度问题。先添加失败 Go 回归，再在 `8c36c7794` 仅修正这两条译文，随后以该提交新二进制重拍 108 例；同一 Agent 复审两项与 service 分类均 PASS。首次 pyte/ZWNJ 失败与修复前矩阵分别保留在 `p1c/dynamic-output-attempt1-failed-zwnj/`、`p1c/dynamic-output-attempt2-pre-translation-fix/`，没有覆盖原始失败证据。波斯语仍只证明逻辑文本与 VT 网格，不证明原生 shaping/bidi。

`8c36c7794` 的真实 GitHub Actions 已完成：**8/8 workflow success；32 checks = 30 success / 2 skipped / 0 failure**。Test Install run `50062486726` 为 **23 success / 1 skipped / 0 failure**，skipped 仅 `release-candidate-gate`。证据：`ci/head-8c36c7794-check-runs.json`、`ci/head-8c36c7794-runs.json`、`ci/head-8c36c7794-test-install-jobs.json`。

P1-C 证据提交 `605c271a7` 的真实 CI 同样完成：**8/8 workflow runs success**（含 Test Install run `50067534113`）；**32 checks = 30 success / 2 skipped / 0 failure**；Test Install 为 **23 success / 1 skipped / 0 failure**。两个 skipped 分别是 `release-candidate-gate`（条件未满足）与 `generate-review-artifact`（需受保护 ref 与翻译凭据），按 skipped 记录，**不写成 PASS**。证据：`ci/head-605c271a7-check-runs.json`、`ci/head-605c271a7-runs.json`、`ci/head-605c271a7-test-install-jobs.json`。

随后的索引集成提交 `11d889578` 只改文档（`menu-coverage-round149.json`、根 `menu-coverage.json`、两份 `evidence-index.json`、`design-screen-matrix-round133.json` 的 Round149 补充与本报告），未改 `cmd/`、`internal/`、`go.mod` 或 `go.sum`。按新 HEAD 规则，它**不继承** `605c271a7` 的结果。其真实 CI 结果为：**7 success / 23 cancelled / 1 failure（`release-gate`）/ 1 skipped**。23 个 cancelled 是该 HEAD 被紧随其后的 `0fac0999d` 推送以并发策略取代，`release-gate` 因必需作业被取消而失败。因此 `11d889578` 判定为 **INCONCLUSIVE（被后续提交取代）**，既不算 PASS，也不作为产品代码失败。快照：`ci/head-11d889578-check-runs.json`。

`0fac0999d`（本轮 CI 归档提交）在本轮收尾时仍在运行：当时 30 个 check 中 12 success、0 failure、其余 queued/in_progress、1 skipped（`generate-review-artifact`）。该 HEAD 的最终结果按新 HEAD 规则在获得下一轮授权后重新读取，不在本轮写成通过。

七类命令的真实健康节点、写操作和事务阶段动态输出仍未穷尽；本矩阵只关闭默认只读状态子集。service 直接 CLI 的第一方安全错误保持固定英文，菜单提供本地化安全摘要与固定英文详情，未冒称完整六语化。在线 Actions：**CANCELLED_BY_OWNER（2026-12-18）**——原记录为 `BLOCKED_NO_CREDENTIALS`（无 `AI_API_KEY` / `LIBRETRANSLATE_*` / provider chain，且 workflow 需受保护 ref）；用户已决定停用 `Update Translations` 工作流及自动分支/PR，本项不再作为可用门禁，也不再重开或触发。详见 `p1c/README.md`。

## 6. P2 与整体状态

P2 全部按资源标记 BLOCKED / NOT_TESTED / NOT_RUN，见 `p2/BLOCKED.md`。未合并 main、未打 tag、未发布、未操作生产 VPS。

P2-C 只读账本一致性核对（不改正式账本、不重签）：`ledger.json`、`acceptance.json` 与 `feature_contracts.json` 均保持 **34 OPS = 32 DUAL + OPS-14/27 APPROVED_DIFF**，无缺失/未知 OPS，fail/blocked/notRun 均为 0；OPS-14/27 的授权指纹与 `fingerprintOf` 证据文件 SHA-256 完全一致，批准记录 provenance 对原始审批文件的 SHA-256 也一致。原始扫描见 `p2/ledger-consistency.json`，其中把部分 stale 当前指针定位到 `menu-coverage-round147.json` 的表述不准确；主 Agent 复核后确认实际字段位于规范指针 `menu-coverage.json`，原始扫描作为历史证据保留、不回写。

主 Agent 随后完成索引集成：新增 `menu-coverage-round149.json` 与 `evidence/round149-20261217/evidence-index.json`，将规范 `menu-coverage.json` / `evidence-index.json` 的当前轮次、`catalogMessages=1564`、产品 HEAD `8c36c7794`、证据 HEAD `605c271a7` 和对应 CI 快照路径重绑定；在 `design-screen-matrix-round133.json` 仅追加 `round149Supplement`。Round149 多个真实 candidate 分别登记，没有伪造统一二进制 SHA；Round147 的 `6a683bd7…` 与 Round133 每屏原始 candidate/hash 均未改写。

### UX01–13 当前判定（本轮未升级）

| 项 | 判定 | 本轮影响 |
|---|---|---|
| UX01 首页与层级 | PARTIAL | 证书单复数显示补拍（合成 fixture）；实机 18 屏签收仍未完成 |
| UX02 页面/返回/结果留存 | PARTIAL | 未改产品逻辑 |
| UX03 安装/旧版/故障/relay | PARTIAL | 无实机重跑 |
| UX04 常用任务可达性 | PARTIAL | 无实机重跑 |
| UX05 普通用户输入 | PARTIAL | 添加/删除输入页信号负例补强 |
| UX06 取消/EOF/Ctrl-C | PARTIAL | 14 个真实 PTY 负例 PASS，但无真实事务阶段 |
| UX07 公开端口与数据面 | PARTIAL | 未执行 |
| UX08 更新状态/检查/应用 | PARTIAL | 未执行 |
| UX09 TTY/非交互/信号 | PARTIAL | `/dev/null`、pipe、`--json`、redirect 补证 |
| UX10 结果/错误/敏感数据 | PARTIAL | 取消结果页零写入补证 |
| UX11 六语与 Actions | PARTIAL | 离线通过；语言偏好 14/14；默认只读动态输出 108/108 与独立语义复核通过；真实事务/健康状态动态输出与在线 Actions 未完成 |
| UX12 布局/降级/外部终端 | PARTIAL | 证书行 6 语 40/80 实拍；原生 RTL/Windows/手机未测 |
| UX13 独立产品验收 | PARTIAL | 无 owner 签收；本轮最多 `READY_FOR_OWNER_VISUAL_REVIEW`（仅证书显示子集） |
| D2-07 / D2-13 | OPEN | 未关闭 |
| 34 OPS | 历史口径保留 | 未重签、未改分母 |
| 整体 Goal | **NO_GO / OPEN** | `RELEASE_AUTHORIZED=NO` |

### 本轮 Agent 记录

- 主云端 Agent（开发工程师）完成门禁修复、证据 harness、两条 catalog 语义修正和报告集成；未派生写代码子 Agent，未并行修改共享 `menu.go` / catalog / `report.md` / `tasks.md` / 正式账本。
- 只读 Explore Agent 梳理七类命令的写操作边界；独立只读 QA Agent `0808be50-9f44-4c26-a0d2-490d6ddb9736` 复核 24 个翻译条目、54 组 PTY 和关键六语屏幕，提出两项低严重度译文问题并在 `8c36c7794` 新矩阵上复审 PASS。Agent 均未获 owner/OPS 批准权限，未把合成证据当实机事务。
- 主 Agent 已统一集成共享报告与索引；新增 Round149 增量覆盖/证据索引并更新规范指针，未并行修改 `menu.go`、正式 `report.md` / `tasks.md` 或 OPS 账本。
- 未使用会话前本地未提交文件；提交范围限制在 `.github/test/test_color_output.py` 注释分类、两条 `internal/i18n/` 译文及其回归、`round149-20261217/`、本报告和明确的 Round149 索引/设计补充，未带入 Round80 或历史未跟踪材料。

### 剩余 BLOCKED / NOT_RUN

1. 实机双用户 TLS+WS 六语首页重拍：BLOCKED_NO_DOCKER_NO_ROOT_SYSTEMD。
2. 端口/备份恢复/事务执行阶段信号与真实回滚：NOT_RUN。
3. D2 七类当前 SHA 实机重跑、D2-07/D2-13：BLOCKED/OPEN。
4. 公共 ACME/DNS-01/EAB、BBR、secondary/迁移激活、签名正向更新、中断恢复、完整拓扑：BLOCKED。
5. Windows/手机/物理终端、原生波斯语 RTL：NOT_TESTED。
6. owner 18 屏视觉签收与正式 OPS 重签：未取得，NO_GO。
7. 在线翻译 Actions：CANCELLED_BY_OWNER（2026-12-18 用户停用该自动化；原记录 BLOCKED_NO_CREDENTIALS 仅作历史，不再作为门禁）。
8. 七类命令默认只读子集之外的真实健康状态、写操作与事务阶段动态输出：NOT_RUN/BLOCKED；service 第一方 CLI 安全错误仍按固定英文合同记录。

### 可复现命令（摘要）

```bash
git fetch origin work/go-hardening-parity-20261119
git checkout work/go-hardening-parity-20261119
# Go 1.27.4 已在 toolchain cache；避免从仓库内触发下载锁：
export PATH="$HOME/.cache/go-mod/golang.org/toolchain@v0.0.1-go1.27.4.linux-amd64/bin:$PATH"
gofmt -l cmd internal && go vet ./... && go test ./... -count=1
CGO_ENABLED=1 CC="$BUNDLED_CC" go test -race ./internal/cli ./internal/deploy ./internal/xraycfg -count=1
go build -o /tmp/idleleo-r149 ./cmd/idleleo
go build -o /tmp/idleleo-recover-r149 ./cmd/idleleo-recover
python3 .github/test/test_color_output.py
python3 tests/go-parity/parity/scripts/check_evidence_hygiene.py --mask .
bash docs/go-migration/audit-remediation/codex-terminal-productization-go-20261201/evidence/round149-20261217/p0b/make_fixture.sh 1d "30 hours"
go build -o /tmp/idleleo-r149-lang ./cmd/idleleo
# work 必须是一个不存在的新目录；脚本拒绝复用已有 root。
test ! -e /tmp/r149-language-repro-work && python3 -u docs/go-migration/audit-remediation/codex-terminal-productization-go-20261201/evidence/round149-20261217/p1c/language_preference_matrix.py \
  --bin /tmp/idleleo-r149-lang --work /tmp/r149-language-repro-work --out /tmp/r149-language-repro-out --source-head "$(git rev-parse HEAD)"
python3 -u docs/go-migration/audit-remediation/codex-terminal-productization-go-20261201/evidence/round149-20261217/p1a/replay_signal_matrix.py \
  --bin /tmp/idleleo-r149 --root /tmp/r149-fakeroot --out /tmp/replay-p1a --all
# 默认动态输出矩阵：从确切产品提交干净构建，避免证据工作树产生 dirty metadata。
test ! -e /tmp/r149-dynamic-repro-src && git worktree add --detach /tmp/r149-dynamic-repro-src 8c36c7794b1de73f10088b73b29aa4a6bc503ef9
go -C /tmp/r149-dynamic-repro-src build -o /tmp/idleleo-r149-dynamic-v2 ./cmd/idleleo
IDLELEO_BIN=/tmp/idleleo-r149-dynamic-v2 /tmp/pty-venv/bin/python \
  docs/go-migration/audit-remediation/codex-terminal-productization-go-20261201/evidence/round149-20261217/p1c/dynamic_output_matrix_test.py -v
test ! -e /tmp/r149-dynamic-repro-work && test ! -e /tmp/r149-dynamic-repro-out && \
  /tmp/pty-venv/bin/python docs/go-migration/audit-remediation/codex-terminal-productization-go-20261201/evidence/round149-20261217/p1c/dynamic_output_matrix.py \
  --bin /tmp/idleleo-r149-dynamic-v2 --work /tmp/r149-dynamic-repro-work --out /tmp/r149-dynamic-repro-out \
  --source-head 8c36c7794b1de73f10088b73b29aa4a6bc503ef9
git worktree remove /tmp/r149-dynamic-repro-src
```

最终状态：**NO_GO / OPEN；RELEASE_AUTHORIZED=NO；云端最多给出 READY_FOR_OWNER_VISUAL_REVIEW，不宣布 Goal 完成、不代替 owner 签收。**

## 7. Round149 收尾记录（等待用户授权后进入下一轮）

| 项 | 记录 |
|---|---|
| 本轮范围 | P0-A 颜色门禁窄修复与 CI 对账；P0-B/P1-A/P1-B/P1-C/P2-C 在云端资源允许范围内取证；共享索引与报告集成 |
| 授权分支 | `work/go-hardening-parity-20261119`（远端已同步至本轮收尾提交） |
| 产品提交 | `8c36c7794b1de73f10088b73b29aa4a6bc503ef9`（ru/ko doctor 语义修复） |
| 证据提交 | `605c271a75cab0ee01ef500c23082f437cf31978`（真实 CI：8/8 runs success；32 checks = 30 success / 2 skipped / 0 failure；Test Install 23/1/0） |
| 索引集成提交 | `11d88957804438a2f4d09ff4a980e7d01701ec7d`（CI INCONCLUSIVE：7 success / 23 cancelled / 1 release-gate failure / 1 skipped，被后续推送取代） |
| CI 归档提交 | `0fac0999d018529f36e921d8c60f96c0487cf5b0`（收尾时 CI 运行中，0 failure；最终结果留待下一轮重新读取） |
| 二进制候选 | `idleleo-r149` `4a6b3c58…aa1f`；`idleleo-r149-lang` `1265007a…7ce9`；`idleleo-r149-dynamic-v2` `9e98ee60…f7eee6`（三个候选分别绑定各自工作包，不合并为同一 SHA） |
| 证据索引 | `menu-coverage-round149.json`、`evidence/round149-20261217/evidence-index.json`；根 `menu-coverage.json` / `evidence-index.json` 已重绑定；历史 Round133/147 绑定未改写 |
| 门禁（本轮最终暂存后） | 颜色 `101 passed / 0 failed`（93632 tracked files，production-risk=0、docs=0）；隐私 `0 finding(s)`（94461 files） |
| 整体状态 | **NO_GO / OPEN；RELEASE_AUTHORIZED=NO；Goal 保持 active** |

下一动作（**未获用户明确授权前不执行**）：

1. 读取 `0fac0999d` 及本轮收尾提交的真实 GitHub Actions 最终结果；若失败则保留原始日志并修复。
2. 资源允许时推进 P0-B 实机双用户 TLS+WS 六语首页重拍；当前仍为 `BLOCKED_NO_DOCKER_NO_ROOT_SYSTEMD`。
3. P1-A 端口/备份恢复/事务执行阶段信号、P1-B 当前 SHA 七类真实业务、P1-C 健康节点与写操作动态输出仍为 NOT_RUN/BLOCKED。
4. owner 18 屏视觉签收与正式 OPS 重签未取得，任何情况下不由云端 Agent 自行批准。
