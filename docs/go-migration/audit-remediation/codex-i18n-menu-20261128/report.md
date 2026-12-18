# Go 六语菜单候选交付报告

日期：2026-11-28；最后复核：14:40 UTC
分支：`work/go-hardening-parity-20261119`  
基线：`cda24fb64a89a6947f61c54485beb957c0489043`  
实现与续作位于现有工作分支；首轮提交 `cb4b025f196668298357fce8bf0caf4a970dbfdc`，菜单重绘提交 `b9da1bff55fddf414502e45eacda40266d328796`，翻译管线提交 `7f1c6e0d042cd151ce0579c42e80daf9d0963365` 已推送到草稿 PR #182。帮助文案、测试断言、终端转义与证据路径卫生修复已提交至 PR #182；正式账本绑定代码候选 `91fd33f26afd346255e8b707aefb70a39c6830a7`。候选仍非可签收版本：OPS 差异、菜单覆盖与人工翻译审校未完成。

## 已实现

- 将六语内置消息迁移到 `internal/i18n/catalog.json`，由 Go `embed` 编入二进制。端口菜单增补后目录含 135 个键、每键六语值；新增译文均保持 `unreviewed`，不把目录键数说成所有 Go 人类输出的完整分母。
- 增加 Go 格式合同检查：参数索引/类型、宽度和精度 `*`、`%%`、参数重排；用真实 `fmt.Sprintf` 样例拒绝 `%!` 异常。目录校验同时检查 UTF-8、命令/协议 token、控制符、bidi 控制和换行结构。
- 增加 `i18n/tools/translate_go.py`：复用现有 Qwen/LibreTranslate/Google 后端、glossary、provider terms 和 Go override；源文、上下文与格式合同共同参与缓存哈希；只翻译缺失/变化项；全批校验通过后原子写入目录与缓存。增加 fake-provider、坏格式、token、控制字符、过期源和上下文变化测试。
- 翻译后端支持显式 `source_lang`，避免 Go 英文源文本被错误交给“中文源”翻译器。新增 `i18n/glossary/zh.json`。
- 增加 `.github/workflows/go-i18n.yml`：PR 上使用只读权限做离线 Python/Go 校验；手动触发时沿用既有 provider、术语表、覆盖与 cache 生成候选 artifact。E061 已在 GitHub 成功运行 verify 与 artifact job；候选仍未审核且不自动覆盖主目录。
- 增加行式七类菜单，复用现有 `dispatch`；首页从应用状态读取安装、服务、role、transport、drift 与 alerts。用户删除在默认取消下展示对象和风险；语言支持本族名称、即时切换、旧偏好持久化与 `--lang` 临时覆盖。
- 本轮继续修复负载均衡与日志二级菜单中的英文残留，并在 `dispatch` 非零时输出本地化退出码摘要。新增六语 PTY 子菜单矩阵，验证选项选择、返回与退出；空 root 的日志错误作为错误反馈路径证据，不作业务成功结论。
- 按 D3 收紧验收器业务谓词。OPS-08 读取真实 OpenSSL 输出和 rc 验证已知握手、未知握手拒绝/允许结果；timeout、DNS 与连接错误不再被当成拒绝通过。OPS-20 需真实 1 MiB HTTP body 的 rc/长度/SHA 一致和 Reality inbound 计数 delta；API 计数、任意正数或伪造 delta 不足以通过。
- 更新 F23 旧探针，使其检查当前六语/任务菜单合同；探针发现 CLI help 遗漏 `help`、`version` 和 `change set-inbound-port`，现已补进六语帮助。现 F23 在 Darwin/arm64 候选上 161 passed、0 failed，包含六语真实 45 列菜单和 TTY help PTY。该探针只读取仓库 Bash `.mo` 样本文案，不构成历史 Bash 业务对照。
- TTY help 现在按实际终端显示列折行；管道/重定向 help 保持稳定原文，F23 测得六语最长未折行宽度 104–193 列。ZWNJ 测量修正与最终 161 项通过的 transcript 均保留。
- 修复窄屏中文连续文本不换行：按 Unicode 显示列拆分无空格长词。颜色只在 TTY 且 `TERM` 非 dumb、`NO_COLOR` 未设置时输出。
- 维护与更新菜单新增备份恢复路径：输入归档路径后先调用现有 `backup restore --dry-run` 展示实际文件差异，再说明 sandbox/真实系统的服务影响并默认取消确认；确认后仍由原 Go restore 事务执行，不在菜单实现恢复、验证、服务处理或回滚。同步修正波斯语默认取消提示中的数字为 ASCII `1`，匹配实际键盘解析器。
- 补齐修改前菜单基线：固定 `cda24fb64a89a6947f61c54485beb957c0489043` 与当前提交分别以相同 Docker Go 1.27.4 工具链构建 Darwin/arm64 二进制，并在相同 80 列 PTY、临时 root、`TERM=dumb`、`NO_COLOR=1` 下运行，看到提示后输入 `0`。基线菜单实测只有英文四项编号功能和状态标签（64 字节）；当前候选在六个 `--lang` 下均 rc 0，显示本族化的七类任务、未安装状态及一致退出/帮助/语言入口。真实 transcript、退出码、SHA-256 和运行参数见 E024。该配对证明 Go 菜单相对其修改前版本的可见结构及六语能力改善；它不是固定历史 Bash 的同任务结果对照，也未覆盖菜单业务操作成功。
- 未安装首页增加六语下一步提示；维护页增加既有 `bridge audit` 只读路径，复用 `legacybridge.AuditMigration`，不增加第二套迁移实现。最终本地实现候选（`8e34dbe8`）Darwin/arm64 SHA-256 `19a51e554a3d260e848dfc74652eb78191880497c310dfa4d3979172dd7652a7` 在 80 列 `TERM=dumb`/`NO_COLOR=1` PTY 中六语实际走 `6 → 5 → 0 → 0` 并退出 rc 0；空 root 产生真实 `blocked`，仓库 `reality-direct` 历史安装布局在法语 PTY 产生 `convertible`。未进行写操作。逐语 transcript 及阳性夹具结果见 E025–E026。审计摘要/发现内容目前仍部分为英文，因此这只证明入口和首页提示本族化，不代表该 CLI 人类输出完成六语覆盖。
- E028 单语预试曾记录菜单事务 `COMMITTED`，但其测试 fixture 私钥与真实 Xray 行为不一致；后续六语复测证明该 fixture 被 Xray 拒绝。因此不再将 E028 的 Xray 结果作为验收依据。失败路径、`REJECTED` 事务与错误原因保留于 E029。
- 使用 Xray 26.11.9 (linux/arm64, SHA-256 `c2d1e66a130556d32089adcf38202fcb6f9027e41fb456cc2cda9a5fabdc093a`) 生成一次性有效私钥，在六个独立临时 root 中由 Go 菜单实际新增并删除测试用户。六语各两笔 Go 事务均 `COMMITTED`，真实 Xray 在每种语言的最终配置上 `-test` rc=0；六份配置语义 SHA 一致且保持初始配置不变，权限均 `0640`，原有两名 fixture 用户保留且测试用户已移除。`--lang` 未写偏好； transcript 已脱敏，不含私钥。未启动服务或外部客户端流量。证据 E030。
- 六语真实 PTY 均走到用户删除风险说明并选择默认取消；风险和 default-No 文案与本族词条一致，配置语义 SHA 不变，没有创建事务 journal。证据 E032。
- “节点与分享”新增端口修改入口，读取已有 `app.Inspect` 视图展示真实入站序号、标签、协议和当前端口；输入新端口后说明共享事务将验证配置并在失败时回滚，再以 default-No 确认。确认后仅 dispatch 到现有 `change set-inbound-port`，未复制事务、权限门禁或恢复代码。六语 80 列 PTY 默认取消均无配置写入；波斯语 40 列 PTY 折行正常；英文确认操作使用独立固定 sandbox，Xray 26.11.9 实际验证通过，事务 `COMMITTED`，端口 `10086 → 2443`，metadata SHA 同步、文件权限 `0640`。证据 E049。此项未启动服务或测试公网连通性。

## 验证

所有原始日志/退出码在 `evidence/`，结构化索引见 [evidence-index.json](evidence-index.json)。

| 验证 | 结果 |
|---|---|
| `go vet ./...` | rc 0 |
| `go test -count=1 ./...` | 首次 rc 1：部署包 worker-generation 1 秒超时；目标测试重跑 rc 0，随后全量重跑 rc 0。保留首次失败和重跑 |
| 本轮 `go vet ./...` / `go test -count=1 ./...` / `go build ./cmd/idleleo ./cmd/idleleo-recover` | 全部 rc 0；日志与 rc 文件使用 `*-menu-continuation` 名称保存 |
| `go test -race -count=1 ./internal/...` | rc 0 |
| `go build ./cmd/idleleo ./cmd/idleleo-recover` | rc 0 |
| `python3 -m unittest discover -s i18n/tests -p 'test_*.py'` | rc 0，14 tests |
| `python3 i18n/tools/translate_go.py --check` | 此前回归 rc 0，116 个目录键；备份恢复增补后 124 键检查 rc 0，目录仍有 `unreviewed` 值 |
| `guard_acceptance_artifacts.sh` | rc 0，43 tests，三份正式验收文件字节未变 |
| 本轮 follow-up 全量验证 | `go vet ./...`、全量 Go tests、internal race、build、Python i18n、124 键检查、ledger 45 tests、P2 syntax、artifact guard 48 tests 均 rc 0；具体日志见 `evidence/*-followup` |
| CLI 错误本地化续作 | 新增泛化系统错误摘要及 stats 缺配置六语键；全量 Go tests/vet、CLI+i18n race、Linux/arm64 双二进制构建、126 键目录检查均 rc 0；六语 CLI 输出/JSON 稳定矩阵通过（E043–E046） |
| 端口菜单续作 | 全量 Go tests、`go vet ./...`、CLI+i18n race、Linux/arm64 双二进制构建、14 项 Python i18n 测试、135 键 catalog check 和 diff check 均 rc 0；真实六语与窄宽度 PTY、确认后的真实 Xray 校验见 E049 |
| ledger predicate suite | `python3 tests/e2e-diff/collect/test_build_ledger.py -q` rc 0，45 tests；`bash -n tests/e2e-diff/run_p2_matrix.sh` rc 0 |
| 候选摘要复核 | 候选 OPS 摘要更新后 `python3 tests/e2e-diff/collect/test_build_ledger.py -q` rc 0（45 tests，E054）；摘要一致性核对通过，`bash tests/e2e-diff/collect/guard_acceptance_artifacts.sh` rc 0（48 tests，E053）。严格账本生成器正式结果 rc=1 保留为门禁结论，见 E052 |
| F23 六语探针 | 当前候选 Darwin/arm64 PTY/CLI 实际运行，161 passed、0 failed；六语菜单和显式 help 在 45 列通过 |
| 菜单 PTY | 18/18：6 语 × 40/80/120 列；实际进入用户删除确认并以默认取消退出 |
| 终端模式 | `NO_COLOR`、`TERM=dumb` 实际 transcript 不含 ANSI；非 TTY help 验证 6 语输出及 rc=2/no-TTY 提示 |
| 语言偏好 | 一次性标记沙箱中法语设置写入并在下次启动显示；`--lang en` 会话内切法语未写入偏好文件 |
| 已安装状态 | metadata fixture 单测展示真实 role/transport 并确认首页未修改根目录 |
| 菜单子页 PTY | 12/12：六语 × balance/logs；80 列、`TERM=dumb`、`NO_COLOR=1`；成功导航并在子菜单执行选择，log 空 root 错误输出非零退出码摘要 |
| 旧版安装审计 PTY | 6/6：六语空 root 真实运行只读 `bridge audit` 后正常返回/退出（审计 verdict=blocked）；法语历史 `reality-direct` 一次性夹具 PTY 真实得到 `convertible`；没有迁移或写入 |
| 用户业务 PTY | 六语 × Linux/arm64 隔离 root：真实菜单确认新增→Xray 验证→菜单确认删除；每语两笔事务 COMMITTED，最终配置语义 SHA 与初始相同、权限 `0640`、Xray `-test` rc=0；未启动服务/客户端。无效 fixture key 的失败初测已脱敏留存，见 E029 |
| 用户删除取消 PTY | 六语 × 80 列：实际到达风险提示并默认取消；本族风险/默认 No 文案匹配，配置未改写、无事务 journal |
| 最新候选菜单错误 PTY | 六语 × 80 列从日志子菜单触发真实缺目录错误，验证本族摘要、原始 lstat 诊断、退出码提示、返回及退出（E047） |
| 端口变更菜单 PTY | 六语 × 80 列默认取消；波斯语 40 列；英文确认后复用 `change set-inbound-port` 事务；Xray 26.11.9 `-test` rc=0、事务 `COMMITTED`、端口与 metadata SHA 核验一致（E049） |
| 新端口客户端探针 | 隔离网络中的真实 Xray VLESS/WS 客户端成功认证到更新后的 2443 入站；本地 HTTP 请求被原有 Xray finalrule 阻止，curl rc=28。保留这项拒绝，不宣称完整客户端转发成功（E050） |
| 内部容器转发复测 | 仅内部 Docker 网络中的另一个 HTTP 容器也被 Xray `freedom finalrule` 拒绝；客户端会话已到达更新端口，但没有 HTTP 响应，不能签收新连接完整转发（E051） |
| CLI 六语输出矩阵 | 六语实际运行 help、status、show、证书状态、stats、update status、日志错误及 backup verify；错误摘要已本地化、原始 OS 诊断和退出码保留；证书/更新/备份 JSON 逐字节一致（E043–E046）；最新候选的日志子菜单错误路径也在六语 PTY 实测（E047–E048） |
| 证书状态菜单 PTY | 固定候选运行时源码的 Darwin/arm64 构建在 80 列 PTY 六语进入 `4 → 1`，实际显示空 root 的 `state=missing` 与 `timer=not-installed`，随后返回并退出；六次 rc=0、无 ANSI、无文件副作用（E057）。此项不证明真实证书期限或清理行为 |
| 续期计划状态菜单 PTY | 同一固定候选二进制在六语 80 列 PTY 进入 `4 → 2`，真实调用只读 `schedule status`，返回并退出；六次 rc=0、无 ANSI、空 root 无写入（E058）。仅证明空状态路由，不证明启用或失败调度生命周期 |
| 无效输入恢复 PTY | 六语 × 80 列真实输入 `99`：逐语错误文案匹配，菜单重绘后输入 `0` 正常退出，六次进程 rc=0、无配置副作用（E041） |
| 备份与恢复菜单 | 临时 sandbox 实际创建归档并用 `backup verify` 校验；默认取消时未创建归档。六语恢复 PTY 展示 dry-run 差异后默认取消、配置 SHA 不变且无 pre-restore；英文确认恢复调用共享事务，配置恢复到归档 SHA、权限 `0640`、保留 pre-restore，真实 Xray 26.11.9 `-test` rc=0 |
| 候选验收账本与保护 | 历史 E052/E053 记录候选 `1a292b52`；E060 用六段 Git 影响链刷新至 `b9da1bff`，34 项为 29 DUAL / 3 FAIL / 2 BLOCKED / 0 NOT_RUN，严格生成 rc=1；E061 后续 i18n/workflow/test 修正尚待加影响映射并绑定最终代码 SHA。
| 历史 Bash | 固定 `0fa7052e` 独立实现实际经菜单新增/删除临时用户；保留主用户、清除临时用户，真实 Xray `-test` rc=0。网络关闭 Docker PTY；服务函数 stubbed，不声称服务重启。菜单到用户操作 3 次选择，Go 为 2 次；历史删除无单独默认 No 确认，Go 有风险预览/默认取消 |
| 历史业务证据定向核验 | guard-ops08-final 的 OPS-08 两端真实 TLS alert 通过；ops-core Go 的 `write:errno=104` 被新谓词阻断；两个真实 OPS-20 run 的 body/hash/Reality delta 均满足新谓词。此项没有重跑完整 OPS matrix；严格候选 ledger 按 E052 重新生成并保留 OPS-08 BLOCKED |

F23 TTY-help 历史候选 Darwin/arm64 SHA-256：`af6a7c636d146d9f23d944c62ec0a0047901561102138a9f1a45ea0b09127293`；其后菜单审计候选 Linux/arm64 SHA-256：`a6ebe7b2e3d2349d96da439d505892e20d57012e4133b72b3c2397ef5d89d6d7`。最新 CLI 错误摘要候选为 `1071196f6f4c47083b2bde8447542fd2cdffa351`，Linux/arm64 SHA-256 `d838b65ae94a1e6c78fd8ce2e3b80daf813d7de0b0e53b7c9b1ae57bf7d681da`。均为测试产物，不代表已冻结签收候选。

## 未完成项与验收判断

1. 词库 135 键均包含六语值，目录的 `reviewStatus` 全部为 `unreviewed`；仍未完成人类文案盘点和逐语安全短语审校。E061 的 secret-backed Actions 翻译成功产出 135 条候选与五份语言缓存；抽样发现将命令标识误译为普通词，故不接纳整批、不宣称母语审校或关闭 OPS-30。
2. 菜单未提供新安装向导，复杂安装仍走既有 CLI；已增加只读旧版审计入口并对历史夹具作一次实际正向扫描，但未执行迁移激活。用户新增/删除、端口修改已在菜单实际操作并由真实 Xray 验证；客户端在新端口通过 VLESS/WS 认证，但 loopback 和内部容器 HTTP 转发都被 Xray 安全 finalrule 阻止（E050–E051），因此完整连接数据路径未验收；备份创建/验证和恢复也已实测。没有服务重启或外部客户端连通性。`xray generate/relay/config edit`、证书签发/续期/清理、卸载和其他常用任务尚未全部直达菜单；更新等菜单业务操作仍未执行。
3. 非 TTY 管道 help 保持原始稳定文本，不按宽度折行（六语最长行 104–193 显示列）；交互式 TTY help 已按 45 列验证折行。未实测 Windows Terminal、SSH 远端、非 UTF-8 字符集、真实波斯语字形 shaping、Ctrl-C/终端异常恢复。PTY transcript 不代表字体或 RTL 渲染认证。
4. 固定 Go 修改前后的 80 列 PTY 基线对照已补；另按固定历史 Bash pin 实际经独立 Bash 菜单新增/删除同类用户并由真实 Xray 校验，确认菜单可达层数和删除保护改进（E033）。历史服务停止/启动被测试 stub 拦截；未验证服务重启、连通性、历史六语持久化及其他历史操作，不能据此认定完整 parity。
5. Actions 手动 workflow 已在 7f1c6e0d 成功执行；该候选的 PR 检查中，F09/F10 断言语言不匹配、F19 help 漏列 metadata 子命令，以及新证据日志路径卫生导致资格/扫描失败。F09/F10 现改为明确 `--lang en`，F19 已六语补列 `metadata import|export` 并在容器中 136/136；PTY 与 Xray 摘要路径已脱敏并通过本地范围扫描。最终提交 `3dab229a` 的 PR 远端检查已全部结束且通过：包括 native-core F01–F28、stage parity、privacy scan、Go catalog verify、安装/启动/状态矩阵与 security-regression；详情见 E063。原 PR run 的 ANSI 扫描失败经归因与修复：626 条来自显式的彩色 PTY 采集，3 处是菜单源码 ESC 字面量，1 处为未标注测试负例。现改为动态构造 ESC、对 21 个指定 PTY 证据文件使用窄 allowlist 类别、标注测试负例。全库颜色回归 74/74、production-risk=0、未标注=0；新二进制彩色菜单 18/18 六语×40/80/120 PTY 通过。
6. 最终正式 `ledger.json`、`matrix.json` 与 `acceptance.json` 已用七段 Git 影响映射绑定代码候选 `91fd33f26afd346255e8b707aefb70a39c6830a7`。34 项为 29 DUAL、3 FAIL（OPS-14/16/27）、2 BLOCKED（OPS-08/30）、0 NOT_RUN；严格生成真实 rc=1。OPS-08 没有候选级握手证据，OPS-30 仍缺完整契约与翻译审校。无新增批准或状态放宽；详见 E062。
7. 菜单端口入口及六语文案最初在 `1a292b52ec4827a1811159e0d8ced64642a06113` 实现，只调用共享 CLI 事务；PTY、事务、Xray 校验与受限客户端探针见 E049–E051。工作分支已快进推送至草稿 PR #182 的 7f1c6e0d，E061 记录了实际 Actions 结果。没有合并、打 tag、发布或操作生产 VPS。

## 最终非沙箱复验（E063）

GitHub CLI 在非沙箱环境可访问并操作已授权的工作分支。PR #182 最新提交 `3dab229a2f9435e96243bd67307b382d1bf5a9b3` 的 Test Install、安全回归、F01–F28 native qualification、stage parity、Privacy Guard、Go catalog verify、realroot、preview 与 Rill 均通过；GitHub workflow run IDs、结论和链接收录于 [`final-pr-checks-3dab229a.json`](evidence/final-pr-checks-3dab229a.json)。release-candidate-gate 按策略跳过。严格 OPS 账本未变，仍有 3 FAIL 与 2 BLOCKED，故总体资格仍为 NO_GO、未授权发布。

```text
DOCKER_DEVELOPMENT_QUALIFICATION = NO_GO
RELEASE_AUTHORIZED = NO
```

未达标的强制项已保留，不将菜单/i18n 单元测试通过解释为整体验收通过。

## 最新增量（E059–E060）

顶部菜单现在在读取每次输入后显式换行，避免重绘依赖 terminal echo。修复后进行了 18 次真实 PTY（六语×40/80/120 列），18/18 正常完成，物理显示列均在终端宽度内；CLI/i18n 定向 Go 回归通过。两份早期观察因驱动导航错误或 PTY 回显交错被保留并明确标为 superseded，不纳入产品失败。正式 OPS 三份摘要已刷新到当前 SHA，仍为 29 DUAL、3 FAIL、2 BLOCKED，严格生成 rc=1；45 个 ledger 谓词测试及 48 个验收 artifact guard 测试通过。


## 最终续作复核（E065–E067，2026-11-28）

针对 E064 OPS-08 安装阶段未探测到公网 IP 的阻断，加入受限 RFC5737 测试 IP 覆盖与隔离 TLS 1.3 decoy fixture 后，使用真实 Bash 安装器与 Go CLI 完成了 OPS-08 严格复测。已知 SNI 两边握手成功（rc=0），未知 SNI 两边拒绝（rc=1）；无 timeout/DNS/连接错误伪装成拒绝。OPS-08 更新为 `DUAL_SIDE_VERIFIED`。此测试不声称公网可达。

OPS-30 在当前运行中真实复现了语言偏好持久化一致，但当前 Go 六语 catalog/TTY 覆盖仍不足以等价 Bash 菜单，verdict 为 `DIFF`。缺少外部审批时，验收生成器将其列为 FAIL。以 12 段连续 Git 影响映射和 16 个 matrix 源重建的 34 项正式账本绑定 `9bf99e9c3da0f3ec0f29d43840d9fe3e0a7b82fa`：30 DUAL、4 FAIL（OPS-14/16/27/30）、0 BLOCKED、0 NOT_RUN，严格生成真实 rc=1。

候选 PR #182 的 33 项远端检查有 31 SUCCESS、2 SKIPPED；安全回归、native F01–F28、stage parity、隐私扫描、Go catalog verify 和安装矩阵通过。`release-candidate-gate` 按策略跳过。检查快照见 E067。

最终结论仍为 **NO_GO**。135 条翻译仍待人工审校；菜单未覆盖全部写入/恢复/安装场景且没有完整端到端流量证据；OPS-14/16/27/30 差异未获批准。未合并主线、打 tag、发布或触碰生产 VPS。


## 最新续作（E068–E085，2026-11-29）

本轮增加六语菜单卸载路径：状态不可验证时 fail-closed，显示影响摘要并 default-No，确认后调用现有 Go CLI `xray uninstall --keep-nginx-conf` 业务核心；没有复制系统管理或回滚代码。六语 PTY 的取消/确认共 12/12 完成，确认后受管程序和 metadata 被移除，Xray 配置及 Nginx 片段保留。真实证据在 `evidence/menu-uninstall-pty-20261129/`，测试仅限临时隔离 sandbox。

Go 目录扩展到 143 个消息键，六语字段齐全，Go 格式校验通过。使用非沙箱已认证 GitHub CLI 可成功触发并下载 `Go CLI catalog` 的候选 artifact（run `46164249574`，artifact `15271256850`）。候选相对 `99d43de6` 重译 zh 82、fr 89、fa 108、ru 99、ko 87 个字段；143 项全部未审校。波斯语卸载动作翻译疑似表达“停用”而非“卸载”，故将该 artifact 留作候选，不覆盖产品词库。

以新代码候选 `a6f5c742d0a1deb10bfc1e04312aa25d1cd472d2` 重跑 OPS-30 后仍为 `DIFF`。14 段 Git 影响映射连接 16 个 matrix evidence root，正式账本及摘要绑定该代码 SHA：34 项中 30 DUAL、4 FAIL（OPS-14/16/27/30）、0 BLOCKED、0 NOT_RUN，严格生成 rc=1。该差异不因卸载菜单覆盖进步或 Actions 成功而改变。

代码提交 `a6f5c742` 与随后证据提交 `c650d390` 的 PR #182 检查均为 31 SUCCESS、2 SKIPPED、0 failures；release-candidate-gate 按策略跳过（E072）。总体验收维持 **DOCKER_DEVELOPMENT_QUALIFICATION = NO_GO**、**RELEASE_AUTHORIZED = NO**。仍缺翻译母语审校、菜单剩余业务路径与完整连接数据路径证据，以及 OPS 差异处理/审批。本轮没有合并主线、打 tag、正式发布或操作生产 VPS。


## 证书清理菜单与最新候选复核（E073–E076）

维护区证书菜单现在可安全清理未使用的受管证书。Go 菜单从共享 CLI `xray cert clear --dry-run --json` 读取计划，向操作者展示待删除路径及删除/保留计数，default-No；确认后将计划摘要传回 CLI。部署核心在获取更新锁、恢复未完成事务并重新计算计划后校验摘要；若计划变化即拒绝写入。执行仍调用原 `deploy.ClearCertificates`，没有第二套证书所有权、配置引用扫描或事务实现。

临时目录 Darwin/arm64 PTY 在六语×取消/确认共 12/12 成功；取消不改文件，确认仅删除有路径+SHA所有权证明、且不被活动配置引用的 Xray 证书/key，第三方证书留存。stale-plan 单测在预览后加入第三方材料，确认旧摘要被拒绝且无证书被删。Go 全量测试、vet、Python i18n 23 tests、目录检查及 ledger 谓词 45 tests 通过。详情与原始 transcript 在 `evidence/cert-cleanup-pty-20261129/` 和 `evidence/cert-cleanup-validation-20261129/`。

新代码候选 `01dd1891de1cf0a332deed1d54c547cf4327c49e` 的 OPS-30 实测仍为 `DIFF`：Bash 与 Go 安装、操作均 rc=0 且语言持久偏好哈希相同，但 Go 目录/TTY 覆盖仍不足。最新正式账本绑定该候选，34 项为 30 DUAL、4 FAIL（OPS-14/16/27/30）、0 BLOCKED、0 NOT_RUN，严格生成 rc=1。没有增加批准。

已认证的非沙箱 GitHub CLI 可正常访问 Actions。本轮运行 `46168611824` 的 verify 和候选生成均成功；artifact `15272657787` 下载后含 151 个目录键及六语非空字段，候选目录校验 rc=0、全部 151 项仍为 `unreviewed`。波斯语 `cert.clear.planChanged` 抽样候选把“再次检查计划”表达为“再次监督计划”，存在语义偏差，因此整个候选仍只供人工审校，没有晋升为正式目录。候选 SHA-256 与 artifact 元数据在 `evidence/actions-go-i18n-46168611824.json`。PR #182 对随后文档提交 `aba7f228` 的检查为 31 SUCCESS、2 SKIPPED、0 failures（E079）；Go catalog verify 通过。`generate-review-artifact` 仅手动触发，`release-candidate-gate` 按策略跳过，这两项不代表发布许可。整体仍为 **NO_GO**，未合并、tag、发布或访问生产 VPS。


### 后续只读实测与译文预检（E080–E081）

用临时隔离配置对六语分享菜单进行实际 PTY 操作，各语输出 URI 的哈希与直接调用共享 Go CLI 核心一致，配置文件树哈希未变化；原始 URI、UUID 和邮箱均未进入归档转录。该测试不代表真实公网连接。对新证书清理候选所作的模型辅助语义预检发现 fa/ru/ko 文案需要人工/native speaker 修订，建议仅存于审阅记录；正式 catalog 没有晋升候选，所有 151 条仍标为 `unreviewed`。

PR #182 的 `e901d756` 检查快照为 31 SUCCESS、2 SKIPPED、0 failures（E082），包括 Go catalog verify；手动 artifact job 与 release gate 的跳过不代表签收批准。


### 证书状态菜单补齐（E083–E084）

已把共享 `xray cert status --json` 的只读事实整理为本地化证书状态视图，展示证书状态、密钥存在、X.509 起止时间、已过/剩余天数、续期窗口，以及调度器/任务/定时器/上次运行/告警。实际 PTY 六语在有效/缺失 fixture 与 40/80/120 列共 24/24，通过并保持临时文件树不变；单测覆盖临期和过期，且把 `720h` 的续期窗口显示为本地化 30 天。另增续期结果与成功状态的六语本地化键。全量 Go tests、vet、Python i18n 23 项和 173 键目录检查通过。模型辅助文案预检没有发现安全语义反转，但不是母语审校；所有 173 个条目继续保持 `unreviewed`。这个视图不运行 ACME 或 systemd 写操作。OPS-16 仍要按固定历史 Bash 的实际契约重跑；不因本地 PTY 通过先行改 ledger。

模型辅助预检和候选译文限制记录在 `evidence/certificate-status-translation-preflight.json`（E085）；不作为发布/签收批准。


## 历史 Bash 独立对照与 Actions 重试（E086–E088，2026-11-29）

此前用户指出工作流访问异常后，我在非沙箱环境用已认证 GitHub CLI 重试：Actions dispatch、run 查询和 artifact 下载均成功。因此“工作流无法访问”不是当前阻断。下载的 173 键翻译候选六语非空，但全部仍是 `unreviewed`；波斯语 `menu.certStatus.resultSkipped` 把“跳过”译成“填充”，故未晋升。此处失败点是候选译文审校，不是访问权限。

固定历史 Bash v3.3.6（commit `0fa7052e51b9bd7e6ffb46bc86befb006034da3c`）与独立原生 Go 菜单完成 OPS-16 状态/期限/续期调度对照。证书 subject、有效期、证书与私钥哈希匹配，两端退出码为 0，Go 前后无写入；Go 六语×40/80/120 列 PTY 共 18/18。历史 Bash 菜单由夹具实际调用，不是 Bash 包装 Go。OPS-16 因此从 FAIL 改为 DUAL_SIDE_VERIFIED。

以候选代码 `2c61e8daadc048d97ddd8a830b13a02abd609570` 对 17 个矩阵根和 16 段连续影响链执行严格 dry run：34 项为 31 DUAL、3 FAIL（OPS-14/27/30）、0 BLOCKED、0 NOT_RUN、0 已批准，严格退出码 1。OPS-14 预期差异、OPS-27 Bash 会误删第三方证书而 Go 安全保留、OPS-30 目录/TTY 覆盖差异继续如实保留。没有补造审批、降低门槛或把 Actions 成功当成验收通过。

当前总状态仍为 **DOCKER_DEVELOPMENT_QUALIFICATION = NO_GO**、**RELEASE_AUTHORIZED = NO**。


### 正式账本刷新（E089）

正式验收账本、matrix 和 hardening acceptance 已使用相同的 17 个 matrix evidence roots、16 段连续 Git 影响映射及当前候选 SHA 重新生成。三份文件均绑定 `2c61e8daadc048d97ddd8a830b13a02abd609570`，34 项为 31 DUAL、3 FAIL（OPS-14/27/30）、0 BLOCKED、0 NOT_RUN、0 approved。严格生成 rc=1，表明仍有未批准差异。Actions 工作流本身已能在非沙箱认证环境运行；其候选译文质量和人工审校状态继续独立列为未完成项。


### 当前远端 PR 检查（E090）

草稿 PR #182 的最新 head `68e7dda00f9f10bfe3eca5164baa462eb38c7437` 有 33 项检查：31 SUCCESS、2 SKIPPED、0 failures。release-candidate-gate 按策略跳过；翻译候选 artifact 生成仅由手动 dispatch 触发，PR 事件中跳过属预期。该检查快照不改变 OPS 严格账本结论，也不构成发布授权。


### 最新候选 PR 检查（E091）

在正式账本与证据更新提交 `68e7dda0` 后，PR #182 head `07d2146300b5bd43068d93d050c2a608708d9a19` 的 33 项检查全部完成：31 SUCCESS、2 SKIPPED、0 failures。跳过项为按策略跳过的 release-candidate-gate 与仅手动触发的翻译候选 artifact。产品代码候选仍为 `2c61e8da`；严格 OPS 账本仍有 3 FAIL，故这份远端 CI 成功记录不能替代功能差异签收。


## 用户授权与 OPS-30 修复（E092–E094，2026-11-29）

用户明确表示无需等待母语审校者确认，授权接受六语内容并由用户 issue 后续修订。当前正式 catalog 173 项状态改为 `owner-accepted`，不是 `reviewed`；翻译字符串保持现有正式值。这样保留真实审校历史，同时按产品所有者决定执行 issue-driven rollout。Actions artifact 15276468890 没有整体晋升：它把 CLI help 的命令标识翻译成当地词汇，并且 fa `menu.certStatus.resultSkipped` 将 skipped 译成“填充”。保护命令/协议 token、Go fmt 和终端控制字符等结构门禁未因该授权放宽。

OPS-30 旧证据是 Bash 菜单对 Go 直接 CLI `language set`，不能说明 Go 菜单本身。新 driver 现用隔离 root 实际打开 Go 语言菜单、选英语、退出再重开；与固定历史 Bash 菜单在同一 run 双端运行，language.conf SHA 均为 `5d09c6dfe73bbab8d74f1a283f1a35adc392265338d4bf0a6afa5af51d409303`，Go 菜单重开保持英语，双端 rc=0。OPS-30 因此 PASS。调试期间有 6 次 harness-only 尝试失败，原因依次为默认语言假设、隔离 root/容器写入标记与目录准备，以及 rc 文件接线。前六次未被计为产品失败；分类摘要见 `evidence/ops30-harness-attempt-summary-20261129.json`，最终 PASS run 单独归档。

新候选 `74765d7a35841bfaebd8ad95e61960bb95640aaa` 的严格 dry run 为 32 DUAL、2 FAIL（OPS-14/27）、0 BLOCKED、0 NOT_RUN、0 approved，rc=1。OPS-14 的 per-peer packet view 与 API rate sampling 差异和 OPS-27 Bash 误删第三方证书、Go 安全保留差异仍待维护者裁定。用户对译文流程的授权没有批准这两项运维差异。正式账本刷新将在 E095 完成；总体仍 NO_GO，未发布。


### 正式验收账本（E095）

正式 `ledger.json`、`matrix.json` 与 `acceptance.json` 已从 18 个 matrix evidence roots 和 17 段连续 Git-verified impact maps 重新生成，全部绑定候选 `74765d7a35841bfaebd8ad95e61960bb95640aaa`。34 个 OPS 为 32 DUAL、2 FAIL（OPS-14/27）、0 BLOCKED、0 NOT_RUN、0 approved；严格生成 rc=1。OPS-30 已因真实菜单操作与持久化一致更新为 PASS。OPS-14 的数据采样呈现差异、OPS-27 的证书目录安全差异仍需独立维护者裁定；译文授权不视为 OPS 批准。


### 用户授权后的最终 CI 复核（E096–E097）

- E096：手动 `Go CLI catalog` workflow run `46187736283` 在 head `aa56d85d84fa230a678b59b2d74762f356736b29` 完成，`verify` 与 `generate-review-artifact` 均成功。artifact `15280621152` 下载后与正式目录逐字节相同，SHA-256 为 `a10bad85e9d3fa81ec8dd5045ab7a3a49474712c6e4d1619c1a9e606ed20f355`；173 项均为 `owner-accepted`，workflow 没有改写任何文案。母语审校已按用户授权解除，后续问题由使用者开 issue 跟进。
- E097：PR #182 保持 draft，当前 head `aa56d85d` 的远端检查为 31 SUCCESS、2 SKIPPED、0 failures。两个 skip 是策略性 `release-candidate-gate` 和仅手动触发的 `generate-review-artifact`；后者已由 E096 手动运行并成功。
- 语言确认已完成，不构成运维差异裁定。正式账本仍为 32 DUAL、2 FAIL（OPS-14/27），所以开发资格仍为 NO_GO，未授权合并、发布或生产操作。


### OPS 差异获用户批准并重建账本（E098，2026-11-29）

用户明确批准 OPS-14 和 OPS-27 按 Go 的实现接受差异。批准只认定这是可接受的产品差异，不将两边记为等价，也没有修改 Go 行为。用户原话、证据文件指纹及来源摘要分别归档于 `evidence/owner-ops-difference-approval-20261129.json` 和 `evidence/owner-ops-difference-approvals-20261129.json`。

正式 `ledger.json`、`matrix.json` 与 `acceptance.json` 已由严格生成器重新生成，均绑定产品代码候选 `74765d7a35841bfaebd8ad95e61960bb95640aaa`：34 项中 32 项 `DUAL_SIDE_VERIFIED`、OPS-14/27 两项 `APPROVED_DIFF`，0 FAIL、0 BLOCKED、0 NOT_RUN、0 unresolved，严格账本 rc=0。OPS 账本阻塞已解除；Docker 候选的总体资格仍为 **NO_GO**，原因是 Final Audit 列出的独立资格缺口（如独立 VM、ACME/公网环境及未完成候选覆盖项），不是这两项已批准差异。正式发布仍未获授权。


### OPS 裁定后的 PR 检查（E099）

PR #182 在包含正式批准与账本刷新的 head `cc30e083ec0ba39406d9b3fc872419724366b98a` 上仍为 draft。检查结果：31 SUCCESS、2 SKIPPED、0 failures。两个 skip 为策略性 release gate 与只在手动 dispatch 时运行的翻译 artifact job；Go CLI catalog 手动 workflow 已另行通过。此 CI 结果不代表其他 Docker 资格条件或发布授权已满足。原始检查快照见 `evidence/final-pr-checks-cc30e083.json`。
