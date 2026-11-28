# 六语与菜单交付账本（2026-11-28）

当前分支：`work/go-hardening-parity-20261119`  
本轮基线 HEAD：`cda24fb64a89a6947f61c54485beb957c0489043`  
实现提交：`cb4b025f196668298357fce8bf0caf4a970dbfdc`（本地工作分支，未推送）。
历史 Bash：commit `0fa7052e51b9bd7e6ffb46bc86befb006034da3c`，`install.sh` blob `6b259f326e311a672779596ac454f027c7731924`。

## S0 → A → B → C → D 状态

| ID | 工作 | 状态 | 本轮证据 / 限制 |
|---|---|---|---|
| S0-1 | 基线、分支、工具链、固定 Bash pin | 完成 | 初始 HEAD 与 Docker Go 1.27.4 见 E001–E003；历史脚本 GitHub ref、完整 commit 与 blob SHA 见 E011 |
| S0-2 | 阅读任务包、两份专项审计和旧任务书 | 完成 | 附件解压于 `/tmp/xray-goal-20261128`；探针结论 E004–E005 |
| S0-3 | 用户目标→CLI→菜单→机器字段覆盖表 | 完成（仅映射） | `coverage.md`；未映射到菜单不等于已交付 |
| S0-4 | 修改前 Go 首页 PTY 缺陷基线 | 未完成 | 本轮开始前没有可复核 Go 基线 transcript；历史 Bash 菜单另行实际运行 |
| A1 | 嵌入式六语目录、键覆盖、Go fmt 检查 | 部分完成 | 116 个目录键覆盖 6 语；本轮补入 8 个菜单子选项/失败反馈键；完整性/格式/UTF-8/控制符校验；未覆盖全部 Go 人类输出，翻译均标 `unreviewed` |
| A2 | TTY、ANSI、列宽、输入边界与非交互路径 | 部分完成 | 18 个六语×三宽度 PTY、纯文本、状态夹具与宽度单测；非 UTF-8、Windows/SSH、Ctrl-C 边界未实测 |
| A3 | 命令帮助、状态、人类错误与交互消息 | 部分完成 | 帮助、菜单与公共状态/错误键已接目录；若干命令的人类说明/错误仍未纳入，机器字段保持原样 |
| B1 | 用户目标信息架构与真实状态首页 | 部分完成 | 7 个固定类别；未安装/已安装 metadata 状态读取通过；无安装/旧版迁移建议区，首页信息少于任务书要求 |
| B2 | 菜单复用统一 Go 命令核心、确认与取消 | 部分完成 | 菜单调用同包 `dispatch`；失败时显示本地化退出码；删除用户预览实际默认取消；没有实际执行新增/删除/安装/备份等变更 |
| B3 | 常用任务可达、危险操作及状态场景 | 未完成 | PTY 覆盖用户菜单与删除取消；多数菜单路由、故障状态和代表性业务变更未在隔离 Xray/Nginx 容器验证 |
| C1 | 复用翻译后端、glossary、overrides、增量 cache | 部分完成 | 增加源语言参数、Go 目录适配器、源/上下文/格式合同缓存哈希、原子生成和 fake-provider 测试；没有真实 provider 调用 |
| C2 | Go fmt 参数顺序、token 与内容安全门禁 | 部分完成 | Go/Python 合同校验支持索引、星号宽精度、转义百分号；负例覆盖；CLI 机器 token allowlist 和人工语义审查仍不完整 |
| C3 | PR 离线门禁、手动翻译候选 artifact | 部分完成 | 新工作流只读验证 + 手动候选 artifact；本地回归通过，GitHub Actions 未触发，真实 API/凭据链未跑 |
| D1 | 实际菜单 PTY 与终端状态验证 | 部分完成 | 18/18 六语×40/80/120 PTY 均退出码 0，含用户移除默认取消；持久/临时语言、NO_COLOR、TERM=dumb 通过；未证明 RTL 字体 shaping |
| D2 | Go / 固定历史 Bash 独立入口对照 | 部分完成 | 固定 Bash 源 blob 已校验；隔离容器实际调用历史 `menu()` 并退出，也执行 `--help`；未比较历史业务任务、语言持久化或变更结果 |
| D3 | OPS-14/16/27/30、旧契约负例与影响映射 | 未完成 | 正式 ledger 仍绑定旧 codeSha，34 项为 30 DUAL / 4 FAIL（OPS-14/16/27/30）；本轮未更新正式验收摘要或改变 PASS 口径 |
| D4 | 全量构建、报告、严格签收、提交 | 部分完成 | vet、race、build、Python、目录门禁及最终重跑全量 Go 通过；首次全量测试保留一次部署时序失败。严格业务 ledger、CI 和完整签收仍缺；实现已本地提交 |

## 本轮继续推进（2026-11-28）

- 修复负载均衡与日志二级菜单残留英文选项；六种语言分别使用独立词条，业务参数仍为原固定 upstream/log kind token。
- 菜单 dispatch 不再静默丢弃非零退出码；失败时在 stderr 给出本地化退出码提示，保持底层命令原始输出与退出状态。
- `go test ./internal/cli ./internal/i18n`（固定 `golang:1.27.4-bookworm`）rc=0；`python3 i18n/tools/translate_go.py --check` rc=0，116 条目录消息。
- 最新代码构建为 Darwin/arm64 临时候选，SHA-256 `ab8b3e4fa6205bb341250d6535a726d99d31b7a83b6ffb950585de4d0338d728`。PTY 实际运行 6 语 × 2 个二级菜单（负载均衡与日志）共 12 次，全部 rc=0；验证本族标签、真实选项输入、返回与退出，使用 80 列、`TERM=dumb`、`NO_COLOR=1`。转录已脱敏，证据见 `evidence/menu-submenu-*.log` 与对应 `.rc`。
- PTY 的业务状态是空临时 root；负载均衡列表为未安装状态，日志路径读取产生实际错误。本证据只证明菜单路由、localized labels、失败反馈与返回，不证明服务业务成功。
- 这次修复不改变三项 OPS 既有 FAIL，也没有完成全部 CLI 人类输出清单、翻译审校、业务变更菜单路径、真实 provider/Actions 或历史 Bash 业务对照。
- 按 D3 修复验收器剩余弱谓词：OPS-08 现在要求已知 SNI 握手成功、未知 SNI 的实际握手/拒绝结果，并显式拒绝 timeout、DNS 和连接错误假阳性；旧证据若缺新摘要字段，则从同一 ops 目录的真实 OpenSSL 输出/rc 读取补证。OPS-20 要求 1 MiB HTTP 响应 rc/hash/长度一致，以及 Reality inbound 前后计数和 delta 内部一致；仅有 `trafficBytes > 0` 不再通过，允许实际协议开销与 payload 不相等。
- `python3 tests/e2e-diff/collect/test_build_ledger.py -q` rc=0（45 tests）；含 SNI 正/负例、正常/decoy 成功条件、DNS/errno=104/timeout 与未知握手矛盾负例，以及 OPS-20 缺 HTTP、坏 hash、API-only、错 delta、任意正数负例。`bash -n tests/e2e-diff/run_p2_matrix.sh` rc=0。
- 对既有真实证据逐文件复核：`guard-ops08-final-bc409b5d-20261127` 的 OPS-08 双端握手拒绝响应均可通过新谓词；`ops-core-7d3e19d9-20261127` 的 Go 未知 SNI 只捕获 `write:errno=104`，按新规则正确阻断，不把连接重置当作策略拒绝。`ops-core-7d3e19d9-20261127` 与 `ops20-23fa585f-20261127` 的 OPS-20 均由真实 1 MiB HTTP/hash 和 Reality inbound 增量满足新谓词。
- 正式 ledger、matrix、hardening acceptance 未刷新或改写；D3 谓词修复不等于 OPS-08 当前所有历史 run 通过，也不授权扩大 OPS 差异。
- 更新并重跑 F23 旧六语探针：把“四语回退英文、仅 zh/en 完整、菜单英文状态优先、法国语 fallback”等已过时预期替换为当前合同，修复 help 中漏列 `help`/`version`/`change set-inbound-port` 的真实问题。当前 Darwin/arm64 候选实跑 F23：161 passed、0 failed。六种 help/version、无 TTY、持久语言偏好、无效语言码、45 列真实 PTY 菜单与显式 help、Bash PO/MO 样本文案均覆盖；ZWNJ 的错误计宽诊断与更正后转录均已保留。
- F23 测得非 TTY 管道 help 最大行宽 zh=104、en=164、fr=193、fa=161、ru=172、ko=144 列；该输出保持原文以兼容管道/脚本。交互式 help 已在真实 45 列 PTY 按显示列折行，段落与命令 token 保持完整。F23 读取的是仓库六份 Bash `.mo` 样例，不是历史 Bash 业务运行对照。
- TTY help 修改后 `go vet ./...`、`go test -count=1 ./...`、构建、Python i18n 14 tests、Go catalog check、ledger predicate 45 tests、acceptance artifact guard 43 tests 全部 rc=0；详见 `*-tty-help-continuation` 原始日志与退出码。

## 验证结果

- `go vet ./...`：rc 0。
- `go test -count=1 ./...`：第一次 rc 1，唯一失败为 `internal/deploy/TestNginxWorkerGenerationRequiresANewDirectChild` 的 1 秒 worker-generation timeout；单测重跑通过，之后全量重跑 rc 0。两次原始日志均保留。
- `go test -race -count=1 ./internal/...`：rc 0。
- `go build ./cmd/idleleo ./cmd/idleleo-recover`：rc 0。
- `python3 -m unittest discover -s i18n/tests -p 'test_*.py'`：rc 0，14 tests。
- `python3 i18n/tools/translate_go.py --check`：rc 0，107 个消息键。
- PTY：6 语×3 宽度 18/18 rc 0；用户移除操作实际到达删除风险说明并默认取消，没有触发变更；另测持久法语偏好重开生效、`--lang` 不写偏好、`NO_COLOR` 与 `TERM=dumb` 无 ANSI。
- 历史 Bash 只读隔离 smoke：固定 blob SHA 匹配，运行 `bash -n`、`--help` 和实际历史 `menu()` 入口选择 `0` 退出；通过 `_TEST_MODE=1` 加载函数并用 gettext shim，无网络/只读文件系统。它不是历史业务变更对照。
- ledger artifact guard：43 tests 通过，三份正式验收文件字节未变。

## 强制缺口与结论

1. 六语目录目前是 107 个静态键，不能代表所有 Go CLI 人类输出覆盖；全部 translation `reviewStatus=unreviewed`，没有母语者审校或真实 provider 翻译证据。
2. 菜单仍缺安装/迁移向导和多项历史常用任务的直接入口；只有用户移除默认取消做了真实菜单风险路径交互。没有真实 Xray/Nginx 业务变更或服务结果验证。
3. GitHub PR workflow 未运行；手动翻译 artifact 和密钥提供商调用未验证。
4. OPS-14/16/27/30 未按当前候选重新裁定，原 34 项正式 ledger 仍旧 SHA 且 rc=1；本轮没有足够真实业务证据或外部授权将其改绿。
5. 本地当前候选仍未提交。历史 Bash 只做了菜单退出与 help smoke，未完成同任务的历史版本比较。

```text
DOCKER_DEVELOPMENT_QUALIFICATION = NO_GO
RELEASE_AUTHORIZED = NO
```
