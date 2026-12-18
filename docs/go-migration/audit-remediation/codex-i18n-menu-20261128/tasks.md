# 六语与菜单交付账本（2026-11-28）

当前分支：`work/go-hardening-parity-20261119`；Go 代码候选：`2c61e8daadc048d97ddd8a830b13a02abd609570`；证据提交：`68e7dda00f9f10bfe3eca5164baa462eb38c7437`
本轮基线 HEAD：`cda24fb64a89a6947f61c54485beb957c0489043`  
首轮实现提交：`cb4b025f196668298357fce8bf0caf4a970dbfdc`；菜单重绘代码候选：`b9da1bff55fddf414502e45eacda40266d328796`；翻译管线候选：`7f1c6e0d042cd151ce0579c42e80daf9d0963365`；当前代码候选：`74765d7a35841bfaebd8ad95e61960bb95640aaa`（现有草稿 PR #182 工作分支）。菜单/help/ANSI/测试修复已提交 `91fd33f26afd346255e8b707aefb70a39c6830a7` 并推送至 PR #182；账本见 E062；最终提交远端复验见 E063。
历史 Bash：commit `0fa7052e51b9bd7e6ffb46bc86befb006034da3c`，`install.sh` blob `6b259f326e311a672779596ac454f027c7731924`。

## S0 → A → B → C → D 状态

| ID | 工作 | 状态 | 本轮证据 / 限制 |
|---|---|---|---|
| S0-1 | 基线、分支、工具链、固定 Bash pin | 完成 | 初始 HEAD 与 Docker Go 1.27.4 见 E001–E003；历史脚本 GitHub ref、完整 commit 与 blob SHA 见 E011 |
| S0-2 | 阅读任务包、两份专项审计和旧任务书 | 完成 | 附件解压于 `/tmp/xray-goal-20261128`；探针结论 E004–E005 |
| S0-3 | 用户目标→CLI→菜单→机器字段覆盖表 | 完成（仅映射） | `coverage.md`；未映射到菜单不等于已交付 |
| S0-4 | 修改前 Go 首页 PTY 缺陷基线 | 完成 | 后补固定基线 `cda24fb` 与当前候选同机 Darwin/arm64、80列、TERM=dumb、NO_COLOR PTY 配对；基线英文单行 4 项，当前六语实测；E024 |
| A1 | 嵌入式六语目录、键覆盖、Go fmt 检查 | 已完成（用户授权 owner-accepted / issue-driven） | 当前正式目录 173 键×6语非空，Go fmt 与 protected-token 门禁通过；用户明确免除母语者签字并接受 issue 驱动修正，目录状态标 `owner-accepted`（不是 `reviewed`）。候选 artifact 不整体晋升，因为它翻译了 CLI 命令标识且波斯语有误；详见 E092。未纳入菜单的其他 CLI 人类输出仍列为 A3 缺口 |
| A2 | TTY、ANSI、列宽、输入边界与非交互路径 | 部分完成 | 18 个六语×40/80/120 三宽度 prompt-synchronized PTY，另有本轮 E059 修复后重跑 18/18 并测量终端显示列；纯文本、状态夹具与宽度单测通过；非 UTF-8、Windows/SSH、Ctrl-C 边界未实测 |
| A3 | 命令帮助、状态、人类错误与交互消息 | 部分完成 | 帮助、菜单与公共状态/错误键已接目录；若干命令的人类说明/错误仍未纳入，机器字段保持原样 |
| B1 | 用户目标信息架构与真实状态首页 | 部分完成 | 7 个固定类别；未安装状态显示本族下一步提示；维护区直达只读旧版 Bash 审计；历史夹具实测 convertible、空 root 实测 blocked；无可执行新安装向导，其他异常状态建议仍不完整 |
| B2 | 菜单复用统一 Go 命令核心、确认与取消 | 部分完成 | 菜单调用同包 `dispatch`；六语无效输入真实 PTY 后可恢复导航并退出；用户删除与恢复风险确认默认取消均无写入；六语 add/remove 复用统一 Go 事务；恢复 dry-run 与确认执行均调用现有 backup restore 核心；未测试真实 systemd 恢复/重启 |
| B3 | 常用任务可达、危险操作及状态场景 | 部分完成 | 既有用户/恢复/端口/证书状态路径；E068 六语卸载、E073 受管证书清理、E080 分享读路径；E086 对固定历史 Bash 3.3.6 实际状态/期限/调度菜单与 Go 菜单完成真实对照。仍缺完整端口 HTTP 数据路径、证书签发/续期/外部 canary、更新业务、服务失败回滚等代表性验证。 |
| C1 | 复用翻译后端、glossary、overrides、增量 cache | 部分完成 | 增加源语言参数、Go 目录适配器、源/上下文/格式合同缓存哈希、原子生成和 fake-provider 测试；E055 曾遇 quota，E061 的 GitHub Actions secret-backed provider 后续成功生成候选和 cache，但结果均未审校/晋升。
| C2 | Go fmt 参数顺序、token 与内容安全门禁 | 部分完成 | Go/Python 合同校验支持索引、星号宽精度、转义百分号；负例覆盖；CLI 机器 token allowlist 和人工语义审查仍不完整 |
| C3 | PR 离线门禁、手动翻译候选 artifact | 部分完成 | E087 复用现有 Actions 后端/缓存生成 173 键六语候选并完成校验。用户已接受当前正式目录走 issue-driven，不需要母语签字；候选 artifact 未整体晋升，因为 protected CLI command tokens 被翻译。结构/格式/机器 token 门禁仍生效 |
| D1 | 实际菜单 PTY 与终端状态验证 | 部分完成 | 既有首页/取消/恢复/卸载/分享 PTY 证据继续有效；E086 在本轮固定 Linux/arm64 构建的 Go 二进制上实测六语×40/80/120，证书状态文本、期限、续期状态均 18/18，且同一 OPS16 run 中实际进入状态与 schedule 菜单。E083 的缺失证书 6 语 PTY 24/24 仅作为旧候选补充，不冒称当前提交重建。仍缺 RTL shaping、Windows/SSH、Ctrl-C、临期/过期 PTY 场景 |
| D2 | Go / 固定历史 Bash 独立入口对照 | 部分完成 | E033 用户 add/remove 与 E086 证书状态/期限/续期调度均由固定历史 Bash v3.3.6（commit `0fa7052e`、install.sh blob `6b259f…`）独立交互，Go 用独立二进制；未包装调用 Go。OPS16 两端 facts/状态一致，六语 PTY 18/18。历史 Bash 六语偏好、其他主要业务仍未逐项对照 |
| D3 | OPS-14/16/27/30、旧契约负例与影响映射 | 部分完成 | E093 追加 `2c61e8da→74765d7a` 精确影响映射并从 Go 菜单实测语言选择及持久化；OPS-30 现 PASS。E095 已刷新正式账本：32 DUAL / 2 FAIL（OPS-14/27）/ 0 BLOCKED / 0 NOT_RUN，严格 rc=1；未批准或降级 OPS-14/27 |
| D4 | 全量构建、报告、严格签收、提交 | 部分完成 | 代码候选 `74765d7a` 与其正式账本证据位于现有工作分支；E086 固定历史 Bash/Go OPS16 原始证据仍有效。E095 正式账本 32 DUAL / 2 FAIL（OPS-14/27）/ 0 BLOCKED / 0 NOT_RUN，rc=1。新代码候选远端 CI 尚待本次推送后验证。NO_GO 与 RELEASE_AUTHORIZED=NO 保持；剩余差异门禁未达签收要求 |

## 本轮继续推进（2026-11-28）

- 修复负载均衡与日志二级菜单残留英文选项；六种语言分别使用独立词条，业务参数仍为原固定 upstream/log kind token。
- 菜单 dispatch 不再静默丢弃非零退出码；失败时在 stderr 给出本地化退出码提示，保持底层命令原始输出与退出状态。
- `go test ./internal/cli ./internal/i18n`（固定 `golang:1.27.4-bookworm`）rc=0；`python3 i18n/tools/translate_go.py --check` rc=0，116 条目录消息。
- 最新代码构建为 Darwin/arm64 临时候选，SHA-256 `ab8b3e4fa6205bb341250d6535a726d99d31b7a83b6ffb950585de4d0338d728`。PTY 实际运行 6 语 × 2 个二级菜单（负载均衡与日志）共 12 次，全部 rc=0；验证本族标签、真实选项输入、返回与退出，使用 80 列、`TERM=dumb`、`NO_COLOR=1`。转录已脱敏，证据见 `evidence/menu-submenu-*.log` 与对应 `.rc`。
- PTY 的业务状态是空临时 root；负载均衡列表为未安装状态，日志路径读取产生实际错误。本证据只证明菜单路由、localized labels、失败反馈与返回，不证明服务业务成功。
- 这次修复不改变三项 OPS 既有 FAIL，也没有完成全部 CLI 人类输出清单、翻译审校、业务变更菜单路径、真实 provider/Actions 或历史 Bash 业务对照；本地实际 provider 探测因缺少 deep-translator 与 sandbox DNS 阻断失败，记录见 E040。
- 按 D3 修复验收器剩余弱谓词：OPS-08 现在要求已知 SNI 握手成功、未知 SNI 的实际握手/拒绝结果，并显式拒绝 timeout、DNS 和连接错误假阳性；旧证据若缺新摘要字段，则从同一 ops 目录的真实 OpenSSL 输出/rc 读取补证。OPS-20 要求 1 MiB HTTP 响应 rc/hash/长度一致，以及 Reality inbound 前后计数和 delta 内部一致；仅有 `trafficBytes > 0` 不再通过，允许实际协议开销与 payload 不相等。
- `python3 tests/e2e-diff/collect/test_build_ledger.py -q` rc=0（45 tests）；含 SNI 正/负例、正常/decoy 成功条件、DNS/errno=104/timeout 与未知握手矛盾负例，以及 OPS-20 缺 HTTP、坏 hash、API-only、错 delta、任意正数负例。`bash -n tests/e2e-diff/run_p2_matrix.sh` rc=0。
- 对既有真实证据逐文件复核：`guard-ops08-final-bc409b5d-20261127` 的 OPS-08 双端握手拒绝响应均可通过新谓词；`ops-core-7d3e19d9-20261127` 的 Go 未知 SNI 只捕获 `write:errno=104`，按新规则正确阻断，不把连接重置当作策略拒绝。`ops-core-7d3e19d9-20261127` 与 `ops20-23fa585f-20261127` 的 OPS-20 均由真实 1 MiB HTTP/hash 和 Reality inbound 增量满足新谓词。
- 正式 ledger、matrix、hardening acceptance 未刷新或改写；D3 谓词修复不等于 OPS-08 当前所有历史 run 通过，也不授权扩大 OPS 差异。
- 更新并重跑 F23 旧六语探针：把“四语回退英文、仅 zh/en 完整、菜单英文状态优先、法国语 fallback”等已过时预期替换为当前合同，修复 help 中漏列 `help`/`version`/`change set-inbound-port` 的真实问题。当前 Darwin/arm64 候选实跑 F23：161 passed、0 failed。六种 help/version、无 TTY、持久语言偏好、无效语言码、45 列真实 PTY 菜单与显式 help、Bash PO/MO 样本文案均覆盖；ZWNJ 的错误计宽诊断与更正后转录均已保留。
- F23 测得非 TTY 管道 help 最大行宽 zh=104、en=164、fr=193、fa=161、ru=172、ko=144 列；该输出保持原文以兼容管道/脚本。交互式 help 已在真实 45 列 PTY 按显示列折行，段落与命令 token 保持完整。F23 读取的是仓库六份 Bash `.mo` 样例，不是历史 Bash 业务运行对照。
- TTY help 修改后 `go vet ./...`、`go test -count=1 ./...`、构建、Python i18n 14 tests、Go catalog check、ledger predicate 45 tests、acceptance artifact guard 43 tests 全部 rc=0；详见 `*-tty-help-continuation` 原始日志与退出码。
- 补做 S0-4 基线实测：使用固定 `cda24fb64a89a6947f61c54485beb957c0489043` 源码、同一 `golang:1.27.4-bookworm` 交叉构建 Darwin/arm64，与当前提交以真实 80 列 PTY、临时 root、`TERM=dumb`、`NO_COLOR=1`、输入 `0` 配对启动。两边均观察到提示后输入，均 rc=0。基线界面只有英文状态/配置/帮助四项编号选项，字节数 64；当前候选分别实际运行 zh/en/fr/fa/ru/ko，显示本族化的 7 类目标任务、实际“未安装”状态与退出/帮助/语言快捷键。测试二进制 SHA 和逐次 transcript 见 E024。此项是固定 Go 基线前后测量，不等于历史 Bash 业务 parity，也不证明未安装建议向导或完整业务可达性。
- 未安装菜单现给出六语下一步提示；“维护与更新”新增真实只读 `bridge audit` 入口。实际 Darwin/arm64 80列 PTY 六语按 `6 → 5 → 0 → 0` 导航，全部 rc=0；空 root 被真实分类为 `blocked`，而使用仓库 `reality-direct` 历史安装夹具的法语菜单 PTY 得到 `convertible`。两种结果均未执行迁移或写入；证据 E025–E026。旧审计的命令结果字段/发现消息仍部分为英文，不把入口本族化等同于整条输出六语完成。
- 本轮菜单/i18n 定向 Go tests 与 vet rc=0；完整 Go `vet ./...`、`go test -count=1 ./...`、`go test -race -count=1 ./internal/...`、双命令构建通过。Python i18n 14 tests、118 键 catalog check（最新错误摘要增补后 126 键见 E039）、ledger predicate 45 tests、P2 shell syntax 与 artifact guard 48 tests 均 rc=0；原始日志/退出码见 follow-up evidence。
- 先保留了六语用户业务初测失败：仓库 `reality-direct` 单测用私钥不被实际 Xray 26.11.9 接受；事务正确拒绝新增，随后删除因用户不存在而失败。该测试过程的菜单本身返回 0，但两笔业务事务并未成功；见 E029，绝不记为通过。
- 随后使用 Xray 26.11.9 生成的一次性有效密钥重建六个独立 sandbox。六语 PTY 均由菜单确认新增/删除，真实 Go change journal 两笔皆 `COMMITTED`；每种语言最终均由真实 Xray `-test` rc=0。原有两个用户保留、测试用户已移除，六份配置语义 SHA 完全相同并与初始状态相同，权限 `0640`，`--lang` 没有创建持久偏好。生成 UUID 与私钥都没有写入 transcript/账本；只记录临时密钥 SHA。未启动 Xray/systemd 服务或产生外部客户端流量；见 E030。
- 六语各再实际走一次删除风险预览，并选择默认取消；本族风险说明和默认 No 提示齐全，配置语义 SHA 保持不变，未创建事务 journal。证据 E032。
- 固定 Bash `0fa7052e` 的独立实现从 GitHub 固定 commit 只读 fetch，并校验 `install.sh` blob SHA。网络关闭 Docker PTY 实际从历史首页进入配置/用户菜单，新增并删除一个测试用户；主用户保留、临时用户消失，真实 Xray 26.11.9 `-test` rc=0。服务 stop/start 与主页外部状态函数被 harness stubbed，没有调用系统服务。该历史流程 3 次菜单选择，Go 同类操作为 2 次；Bash 选用户后没有单独删除确认，Go 的风险预览/default-No 保护见 E032。证据 E033；初次 Expect 驱动回车转义错误单列 E034，不算产品失败或通过。
- 按菜单缺口增加“从备份恢复”入口，复用 `backup restore --dry-run` 作只读预览，并由既有 CLI 恢复事务完成确认后的修改；真实系统和 sandbox 分别显示服务重启影响，确认默认取消。Go 单元测试覆盖 default-No 零写入和确认后共享核心恢复。Linux/arm64 80列 `TERM=dumb` 实际六语恢复 PTY 全部默认取消且 rc=0，文件未改、没有 pre-restore 备份；同一隔离根用英文实际确认恢复，最终配置回到归档语义 SHA、权限 0640、产生 pre-restore 备份，恢复后真实 Xray 26.11.9 `-test` rc=0。见 E035–E037。
- 校正 Farsi 默认取消提示中的数字为 ASCII `1`，与菜单解析器接受的输入一致；六语恢复 PTY 直接观察了波斯语 `1`/`0` 数字提示和 ASCII 输入路径。目录检查提升到 124 条，新增字符串仍为 `unreviewed`，未宣称人工审校。
- 继续补齐 S0/D2 中的端口修改任务：在节点与分享菜单新增“更改入站端口”，用 `app.Inspect` 展示实际入站与当前端口，显示变更影响和共享事务验证/回滚说明，default-No 后只 dispatch 到既有 `change set-inbound-port`，不复制业务、安全或事务代码。输入拒绝、default-No 零写入、确认后共享事务均有单测。新目录为 135 键；九条端口文案在六语目录完整、哈希校验通过，但均 `unreviewed`，本轮没有成功 provider 调用或母语者审校。
- 以最终 Linux/arm64 候选 SHA `ff3f841ef0456c244799e29822fa4ca029e09b954d6fb2a7fcc08997c7bc4534` 实际运行 Docker PTY：六语分别在 80 列打开、选择入站并到达确认后默认取消，配置 SHA 不变且无事务 journal；Farsi 40 列也完成取消路径，`TERM=dumb`、`NO_COLOR=1`，数字输入提示保持 ASCII。另在一次性英文 sandbox 确认 `10086 → 2443`，Go 事务 `COMMITTED`；独立 Xray 26.11.9 `-test` 输出 `Configuration OK.`，文件权限 `0640`，runtime metadata SHA 同步。E049 保存所有 PTY transcripts 与 Xray 输出；未重启服务或触碰生产根。
- 在更新后端口执行隔离真实客户端探针：Xray 26.11.9 client/server 配置都通过 `-test`，客户端通过 VLESS/WS 在 2443 入站认证成功（access log 有真实入站记录）；转发到同一容器的 loopback 与另一临时内部网 HTTP 目标均被 Xray freedom `finalrule` 阻止，curl rc=28，无 HTTP 成功响应。保留原安全保护，不把入站握手写成完整数据转发通过；E050–E051。

## 验证结果

- `go vet ./...`：rc 0。
- `go test -count=1 ./...`：第一次 rc 1，唯一失败为 `internal/deploy/TestNginxWorkerGenerationRequiresANewDirectChild` 的 1 秒 worker-generation timeout；单测重跑通过，之后全量重跑 rc 0。两次原始日志均保留。
- `go test -race -count=1 ./internal/...`：rc 0。
- `go build ./cmd/idleleo ./cmd/idleleo-recover`：rc 0。
- `python3 -m unittest discover -s i18n/tests -p 'test_*.py'`：rc 0，14 tests。
- `python3 i18n/tools/translate_go.py --check`：此前历史回归 rc 0，107 键、118 键和 124 键对应 E017/E027/E039；最新 126 键目录检查 rc=0，见 E045。
- CLI 本地化续作（E043–E045）：该候选全量 Go tests、vet、CLI+i18n race、Linux/arm64 双二进制构建、126 键目录校验全部 rc 0；六语非 TTY CLI 实机矩阵验证错误摘要、退出码与 JSON 稳定性。菜单 dispatch 的六语本地化错误和正常退出见 E047。
- 端口菜单续作：全量 `go test -count=1 ./...`、`go vet ./...`、CLI+i18n race、双二进制 Linux/arm64 build、Python i18n 14 tests、135 键 `translate_go.py --check`、`git diff --check` 均 rc 0；交互 PTY/真实 Xray 证据见 E049。
- PTY：6 语×3 宽度 18/18 rc 0；用户移除操作实际到达删除风险说明并默认取消，没有触发变更；另测持久法语偏好重开生效、`--lang` 不写偏好、`NO_COLOR` 与 `TERM=dumb` 无 ANSI。
- 历史 Bash 只读隔离 smoke：固定 blob SHA 匹配，运行 `bash -n`、`--help` 和实际历史 `menu()` 入口选择 `0` 退出；通过 `_TEST_MODE=1` 加载函数并用 gettext shim，无网络/只读文件系统。它不是历史业务变更对照。
- ledger artifact guard：43 tests 通过，三份正式验收文件字节未变。

## 强制缺口与结论

1. 六语目录目前有 173 个静态键，但仍不能代表所有 Go CLI 人类输出覆盖；全部 translation `reviewStatus=unreviewed`，没有母语者审校。旧 Actions 候选有命令标识被翻译的问题，不予晋升；E077 的 151 键 Actions 候选已生成并通过结构检查，但正式目录当前为 173 键，仍未完成新候选生成和人工审校，不能解除 OPS-30。
2. 菜单尚无新安装向导；复杂安装继续使用既有 CLI。已新增未安装提示和只读旧版 Bash 审计入口并在临时历史夹具上实测 `convertible`，但未执行迁移激活。用户 add/remove 已在六语菜单中完成真实临时事务并以真实 Xray 验证；端口修改已 COMMITTED、配置校验通过，客户端在改后端口认证成功，但 loopback 和内部容器 HTTP 转发均被 Xray finalrule 阻止（E050–E051），因此未证明完整请求转发；备份创建、验证、六语取消、英文确认恢复也已实测。没有服务重启或外部客户端连通性。菜单已有证书状态、stats、日志、service status、Guard 等只读入口；`xray generate/relay/config edit`、证书签发/续期及高级流程仍缺菜单向导/真实运行证据；清理和卸载已由菜单实跑；更新业务结果仍未执行。
3. 手动 Actions 与 PR checks 已在 E061 实际运行；翻译候选保持未审核，原 PR workflow 的 F09/F10/F19、证据卫生和 ANSI 扫描错误已在本地定向修正，新的远端 CI 待提交触发。
4. 当前正式账本绑定 `01dd1891`：34 项为 30 DUAL / 4 FAIL（OPS-14/16/27/30）/ 0 BLOCKED / 0 NOT_RUN，严格生成 rc=1（E074）。OPS-08 已在当前影响链通过双端握手；OPS-30 当前候选仍为 DIFF，无差异批准；OPS-14/16/27 需外部明确处理/批准。历史门禁状态保留在 E060–E066，不作为当前 ledger。
5. 当前代码候选 `01dd1891` 已推送到既有草稿 PR #182；中文审计/验收证据随当前 docs follow-up 提交。固定历史 Bash add/remove 对照仍有效，但其他历史操作和六语旧行为未完整逐项比较。

```text
DOCKER_DEVELOPMENT_QUALIFICATION = NO_GO
RELEASE_AUTHORIZED = NO
```

## 菜单重绘修复续记（2026-11-28）

- 代码提交 `b9da1bff55fddf414502e45eacda40266d328796` 在主菜单读取有效输入后显式结束提示行；新增无终端回显的单元测试。固定 Docker Go 1.27.4 下 `go test -count=1 ./internal/cli ./internal/i18n` rc=0。
- 修复后新构建 Darwin/arm64 SHA-256 `1d747827172cf5a62e962de20355b434494282c46f2b0d8388a9f979351e0fa8`，Linux/arm64 SHA-256 `230dbf62f3eb095ccf8da418efa8bd84aa09bb0e47f4da3a76b09a2355de1866`。真实 PTY 六语×40/80/120 共 18/18，状态/语言 picker/取消导航/证书子菜单/返回/退出、宽度、无 ANSI/bidi 和无文件写入均通过（E059）；风险预览全宽度矩阵、RTL 字体成形和 Windows/SSH 仍未验证。
- 用 Git 精确 diff 与六段复用链把正式 ledger、matrix、hardening acceptance 刷新到新候选，34 项仍为 29 DUAL / 3 FAIL / 2 BLOCKED / 0 NOT_RUN。严格生成 rc=1，保留未决门禁；artifact guard 48 tests 与 ledger predicate 45 tests 通过（E060）。


## 非沙箱 Actions 与 follow-up（E061）

- 使用已认证 GitHub CLI 在现有工作分支执行 `Go CLI catalog` workflow_dispatch，head `7f1c6e0d042cd151ce0579c42e80daf9d0963365`。`verify` 与 `generate-review-artifact` 均成功；secret-backed 翻译运行约 12 分钟，产出 artifact `go-i18n-review-candidate`（ID `15266933451`，77,523 bytes）与 zh/fr/fa/ru/ko 五份缓存。
- artifact 覆盖 135 个消息键和六语非空字段；相对该提交，重译字段数：zh 81、fr 87、fa 108、ru 99、ko 86。135 项仍全部标记 `unreviewed`。抽样发现帮助中命令标识与菜单选项有被翻成普通词的候选；因此保留 artifact 作为审校候选，不覆盖产品词库、不宣称母语审校或解除 OPS-30。哈希及 artifact 运行链接见 `evidence/actions-go-i18n-46154488285.json`。
- 远端 release qualification 原候选的 F09/F10 环境断言语言不一致，现测试显式指定 `--lang en`；无 nginx 的固定容器中两个 metadata 错误片段均实测 rc=3 且匹配英文标记（`evidence/f09-f10-language-gates.log`），完整带 nginx F09/F10 待新 CI 复验。F19 揭示 help 漏列 metadata 子命令；六语 help 已明确列出并更新 sourceHash。固定 Go 1.27.4 离线容器复测 F19 `136 passed, 0 failed`；91fd33f2 的完整 native-core release qualification（F01–F28）已远端通过。
- PR run 隐私扫描发现 18 个 PTY 汇总行携带本机绝对路径，另 2 个 Xray 摘要含临时 root 路径；归档日志仅对绝对路径作规范化，逐项结果不变，前后 SHA 见 `evidence/redaction-manifest.json`。范围路径扫描为 0 findings。ANSI 全库扫描还揭示 626 个 ANSI 序列来自 21 份真实 PTY 采集、3 处菜单源码 ESC 字面量和 1 个测试负例未标注。现在菜单动态构造 ESC，扫描器仅以逐文件白名单把 21 个 PTY 采集归类为 `terminal-evidence`，负例测试补注释。完整颜色测试 74/74、production-risk=0、unannotated=0；新彩色菜单 18/18 PTY（六语×40/80/120）通过。所有门禁保持严格，没有 blanket `.log` 排除。

- 复测彩色 PTY 后一版驱动的初次执行因 bytes/string regex 混用中断；修正驱动后 18/18 实测通过，失败属于 harness，不计为产品输出。


## 最终候选 ledger 与远端资格（E062）

- 代码候选 `91fd33f26afd346255e8b707aefb70a39c6830a7` 已推送到 PR #182。重新计算 Git 二进制影响摘要；为 `b9da1bff → 91fd33f2` 增加第七段受影响映射，保留 14 个历史 matrix 源目录。最终 `ledger.json`、`matrix.json` 与 `acceptance.json` 均绑定 91fd33f2，34 项为 29 DUAL / 3 FAIL（OPS-14/16/27）/ 2 BLOCKED（OPS-08/30）/ 0 NOT_RUN。严格账本 rc=1；没有新增批准或降级门槛。
- 验收器谓词 45/45、formal artifact guard 48/48、路径卫生 0 findings。Darwin/arm64 候选 SHA `8b322550d18f4dfdd7ab5217bbaf4539122a0913f44215153fb3c4b0d43f4d3a` 实际 PTY 彩色菜单 18/18（六语×40/80/120）；Linux/arm64 `idleleo` SHA `4b8af438866825037b7a51eddeda47fbe7015187adcd55a3a2e3c2a40c9c574c`。
- PR 上 91fd33f2 的 F01–F28 qualification、stage parity、privacy scan、Go catalog verify 和安装/引导/状态矩阵已通过。security-regression 仅因被提交的扫描报告自己含三条转义示例而失败；报告副本现省去这些展示行，检查逻辑与数值结果没有改动。新文档提交后的远端复验仍待结果。

## 非沙箱重试与最终 PR 检查（E063）

- 在非沙箱环境重新使用已认证 GitHub CLI，确认现有工作分支可读取、推送并触发 Actions；最终提交为 `3dab229a2f9435e96243bd67307b382d1bf5a9b3`，位于现有草稿 PR #182。
- 该 SHA 的 Test Install（含安装模式、bootstrap、stats、安全回归）、native-core release qualification、stage parity、Privacy Guard、Go CLI catalog verify、realroot acceptance、preview qualification 与 Rill integration 均 completed/success。运行 ID、URL 与 GitHub 返回状态记录于 `evidence/final-pr-checks-3dab229a.json`。release-candidate-gate 为 skipped；不得将其解释为获准发布。
- （历史 E063 状态，已由 E065–E069 更新。）非沙箱 GitHub CLI 访问有效；最新账本的四个 FAIL 项为 OPS-14/16/27/30，未取得任何外部差异批准。
- 最终判断维持 `DOCKER_DEVELOPMENT_QUALIFICATION = NO_GO` 与 `RELEASE_AUTHORIZED = NO`。本轮未合并、打 tag、发布或操作生产 VPS。
- E064：尝试在隔离容器中只跑当前候选 OPS-08。Bash 安装器无法探测公网 IP 后回滚，驱动停在菜单提示；没有运行 Go 侧或 SNI 探测。测试容器已清理，部分日志与哈希保存在 `tests/e2e-diff/evidence/go-menu-final-ops08-3dab229a-20261128/p2/`，尝试摘要为 `attempt.json`。该 harness 阻断未计为产品失败，也没有解除 OPS-08 BLOCKED。


## 当前最终复核（E065–E067）

- OPS-08 定向复测在隔离 Docker 内真实运行 Bash 安装器与 Go CLI；RFC5737 地址仅作测试输入，TLS 1.3 本地 decoy 提供 Reality fallback。已知 SNI 两端握手成功，未知 SNI 两端拒绝；OPS-08 现为 `DUAL_SIDE_VERIFIED`。该结果不代表公网连通性。早前 E064 的探测失败尝试被这次成功的严格候选级复测 supersede。
- OPS-30 最新运行确认持久语言偏好文件一致，但 Go 的目录/TTY 覆盖仍比 Bash 不完整，实际 verdict 为 `DIFF`。未得到外部批准，严格账本按规则标记 FAIL，不把它解释成等价通过。
- 正式账本和两个摘要现绑定测试/证据候选 `9bf99e9c3da0f3ec0f29d43840d9fe3e0a7b82fa`：34 项为 30 DUAL、4 FAIL（OPS-14/16/27/30）、0 BLOCKED、0 NOT_RUN；严格生成器真实 rc=1。OPS-14/16/27 的明确差异仍需外部审批。
- 该候选 PR 远端检查 33 项中 31 成功、2 跳过（release-candidate-gate 按策略跳过，翻译候选 job 未在该事件中触发）；`security-regression`、native-core F01–F28、stage parity、Privacy Guard、Go catalog verify 和安装矩阵均通过，原始快照见 E067。
- 本轮新增原始运行证据完成用户路径、UUID 与 Reality 公钥脱敏；仓库 evidence hygiene 对两个 run 根目录扫描 324 个文件，0 findings。
- 总体验收仍为 `DOCKER_DEVELOPMENT_QUALIFICATION = NO_GO`、`RELEASE_AUTHORIZED = NO`。143 条多语母语审校、菜单业务覆盖/完整连接路径及四项 OPS 差异仍未完成或批准；本轮没有降低门禁，也未合并、打 tag、发布或操作生产 VPS。


## 当前续作（E068–E085）

- E068：新增维护菜单“卸载受管 Xray（保留配置）”。先读取共享 `app.Status`，状态不可读时 fail-closed；显示影响摘要后 default-No 确认，再 dispatch 到现有 `xray uninstall --keep-nginx-conf`（容器夹具附加 `--container`），没有复制卸载/回滚业务实现。Darwin/arm64 PTY，`TERM=dumb`、`NO_COLOR=1`、80 列；中文、英文、法语、波斯语、俄语、韩语各执行取消及确认，共 12 次 rc=0。取消无写入；确认移除受管程序/metadata 并保留 Xray 配置和 Nginx 片段。二进制 SHA 与逐次 transcript 见 `evidence/menu-uninstall-pty-20261129/summary.json`。
- 卸载新增 8 个目录键，目录现有 143 条、六语均非空；全量 `reviewStatus=unreviewed`。`python3 i18n/tools/translate_go.py --check`、`go test -count=1 ./...`、`go vet ./...`、Python i18n 23 tests 与 ledger predicate 45 tests 均通过；Actions 没有把待审候选晋升到产品目录。
- E069：候选 `a6f5c742d0a1deb10bfc1e04312aa25d1cd472d2` 的 OPS-30 定向重测仍为 `DIFF`。严格 ledger 使用 16 个 matrix 根及 14 段 Git 影响映射生成并写入正式 ledger/matrix/acceptance：34 项为 30 DUAL、4 FAIL（OPS-14/16/27/30）、0 BLOCKED、0 NOT_RUN，生成器 rc=1。OPS-30 持久语言偏好一致，但 Bash 菜单覆盖仍领先；没有批准，故保留 FAIL。
- E070：上一版非沙箱手动 `Go CLI catalog` workflow，run `46164249574` 产生 143 条 artifact；候选未人工审校、不晋升产品目录。
- E073：证书管理菜单新增受管证书清理入口。dry-run 经现有 `xray cert clear --json` 生成计划，逐项显示待删除路径、数量和风险说明；确认前显示 default-No；确认调用同一 CLI 清理核心。用预览 `planSha256` 在写锁内校验当前计划，计划改变则拒绝任何写入。新增七个六语菜单键和一个六语 stale-plan 错误。测试专用 Darwin/arm64 SHA-256 `0eeb7f7193644ce202dd8f05d47b533bb216c113f6ea1c311318e995e4ef8bdf`，80列 PTY 六语×取消/确认 12/12：取消零写入；确认仅删除哈希所有权绑定、无活动引用的受管证书对，第三方文件保留。部署层新增计划变化负例测试；证据见 `evidence/cert-cleanup-pty-20261129/` 与 `evidence/cert-cleanup-validation-20261129/`。
- E074：候选 `01dd1891de1cf0a332deed1d54c547cf4327c49e` 重跑 OPS-30，真实 Bash/Go `bothInstallRc=0`、`opsRc=0`，语言偏好 sha 一致，但契约仍检出 Go TTY/catalog 覆盖不足，verdict `DIFF`。15 段 Git 影响链、16 个矩阵证据根下重建正式 34 项账本：30 DUAL、4 FAIL（OPS-14/16/27/30）、0 BLOCKED、0 NOT_RUN，rc=1；未扩大批准。证据目录 `tests/e2e-diff/evidence/go-menu-cert-cleanup-ops30-01dd1891-20261129/`。
- E075/E077：在非沙箱已认证 CLI 手动触发 `Go CLI catalog`，run `46168611824`、head `01dd1891`；verify 与翻译生成均成功。artifact `15272657787`（89,427 bytes）已下载，候选 SHA-256 `9e2027f028511e3fd27377fb29e059a295c7eeb9e4cf3d5709583807e517d710`，151 键六语完整，`translate_go.py --check` rc=0。八条本轮新增键都有译文，但全体 151 条仍未审校；抽样发现波斯语 `cert.clear.planChanged` 中“检查计划”候选用词偏向“监督/监视”，保留为待审稿、未晋升。详情见 `evidence/actions-go-i18n-46168611824.json`。

- E071：代码提交 `a6f5c742` 的 PR #182 检查快照 31 SUCCESS、2 SKIPPED。E072：文档/证据提交 `c650d390` 检查同样为 31 SUCCESS、2 SKIPPED、0 failures。E076：代码提交 `01dd1891` 检查 31 SUCCESS、2 SKIPPED。E078：证据提交 `562a521f` 检查 31 SUCCESS、2 SKIPPED、0 failures；`release-candidate-gate` 与手动触发专用的 `generate-review-artifact` 按策略/事件跳过，不能视为发布许可。完成 CI 不能覆盖严格 OPS 账本 FAIL。
- 总体验收仍为 `DOCKER_DEVELOPMENT_QUALIFICATION = NO_GO`、`RELEASE_AUTHORIZED = NO`。本轮未合并、打 tag、发布或操作生产 VPS。

- E080：Go/Darwin arm64 分享菜单在一次性测试配置中六语实跑 6/6，80 列、`TERM=dumb`、`NO_COLOR=1`。每语生成的 VLESS URI SHA-256 与直接 `xray share --json` 一致，配置根目录文件树前后 SHA 一致。转录中的 UUID、邮箱与 URI 已脱敏；证据卫生 0 findings。该证据只覆盖临时配置读取，不证明外部连接或真实 root。
- E081：对 E077 八条新证书清理译文作非母语模型语义预检，发现波斯语“复核计划”词义偏差、俄语数量表达不自然、韩语数字助词错误及波斯语活动引用术语不一致。建议见 `evidence/actions-go-i18n-candidate-review.json`；这不构成母语审校，产品目录仍全部 `unreviewed`，没有晋升自动译文。

- E082：evidence/docs head `e901d756` 的 PR 检查 31 SUCCESS、2 SKIPPED、0 failures。跳过项为按策略门禁和仅手动触发的 artifact 生成；不改变 OPS FAIL 或 NO_GO。

- E083：将既有 `xray cert status --json` 包装为本地化菜单状态摘要，菜单只消费共享 CLI/deploy 状态对象，不复制证书解析或调度逻辑。实际 PTY 六语共 24/24：有效证书在每语 40/80/120 列，缺失证书在每语 80 列；测试目录树未变化。六语单测还覆盖 renewal-due 与 expired；未执行签发、续期、服务重启或 ACME 网络调用。
- E084：代码后全量 `go test -count=1 ./...` rc=0、`go vet ./...` rc=0、Python i18n 23 tests rc=0、Go catalog check rc=0（173 keys）。日志与 rc 在 `evidence/cert-status-validation-20261129/`。
- E085：证书状态 13 条新译文经过模型辅助语义预检，波斯语/法语/俄语/韩语没有发现安全含义反转；俄语“未记录”和续期窗口单位已调整。所有 173 个键仍 `unreviewed`，这不是母语审校或 RTL shaping 证明。详情见 `evidence/certificate-status-translation-preflight.json`。


## 最新提交验收状态（E086–E090，2026-11-29）

- E086：固定历史 Bash v3.3.6 菜单与独立 Go 原生菜单完成 OPS-16 只读证书状态/期限/续期调度对照；状态事实与证书/私钥哈希一致，两端 rc=0，Go 六语×40/80/120 列 PTY 18/18。OPS-16 已从当前账本 FAIL 改为 DUAL_SIDE_VERIFIED。
- E087：已在非沙箱认证 GitHub CLI 环境验证 Actions 可访问，run `46177470206` 和 artifact `15276468890` 成功。173 键六语候选完整，但全部 `unreviewed`；波斯语“skipped”译文有误，未晋升。
- E089：正式 ledger/matrix/acceptance 全部绑定代码候选 `2c61e8da`，34 项为 31 DUAL、3 FAIL（OPS-14/27/30）、0 BLOCKED、0 NOT_RUN，严格 rc=1。OPS-14 未获外部差异批准；OPS-27 保留 Go 对第三方证书的安全保护，不复制 Bash 的整目录误删行为；OPS-30 的菜单/TTY 契约差异没有被偏好文件相同所掩盖。
- E090：草稿 PR #182 head `68e7dda0` 的远端检查 33 项为 31 SUCCESS、2 SKIPPED、0 failures。跳过项是按策略的 release-candidate-gate 与仅手动 dispatch 的翻译候选生成；此结果不是发布批准。
- 交付判断继续为 `DOCKER_DEVELOPMENT_QUALIFICATION = NO_GO` 和 `RELEASE_AUTHORIZED = NO`。母语译文审校、OPS-14/27/30 的裁定，以及若要解除 OPS-30 所需的受控契约/双端验证仍未完成。


## 用户授权与 OPS-30 菜单实测续作（E092–E094，2026-11-29）

- E092：用户明确授权不等待母语审校，按“先采用、使用者 issue 反馈后修订”处理当前正式 173 键六语目录。实现以 `owner-accepted` 标记所有当前产品条目，避免伪称 `reviewed`；翻译生成只重刷 `unreviewed`。Go 格式、受保护命令/协议 token、终端控制字符和行为安全门禁不豁免。Actions artifact `15276468890` 未整体晋升，因为该候选会翻译 CLI 命令标识且存在波斯语错译。
- E093：更新 OPS-30 driver，让 Go 侧实际通过菜单热键 `L` 选英语，退出并重开菜单检查持久化；Bash 继续走固定历史菜单。Go 运行 rc=0，语言选择器出现且重开为英语；Bash/Go 的 `language.conf` SHA-256 相同，配置内容均为 `LANG=en_US.UTF-8` 和 `LC_MESSAGES=en_US.UTF-8`。在相同测试夹具中双端实际运行成功，OPS-30 verdict PASS。
- E094：以固定证据链作严格 dry run，34 个 OPS 当前为 32 DUAL / 2 FAIL（OPS-14/27）/ 0 BLOCKED / 0 NOT_RUN，严格 rc=1。正式 ledger/matrix/acceptance 已刷新并归档于 E095。

用户对母语审校的明确授权已解除该项外部依赖；OPS-14 与 OPS-27 的产品差异批准尚未得到，不能从该语言授权推定。总体仍 NO_GO。


## 最终 CI 核验（E096–E097）

- E096：用户授权接受当前六语目录后，手动 `Go CLI catalog` run `46187736283` 的 verify 和候选 artifact 生成均通过。下载目录与仓库正式目录逐字节相同，173 项为 `owner-accepted`；不再把母语审校列作阻塞项。
- E097：PR #182 head `aa56d85d` 检查结束为 31 SUCCESS、2 SKIPPED、0 failures。跳过的是策略性 release gate 和仅手动触发的 artifact job（已单独手动成功）。
- 正式账本仍有 OPS-14/27 两项 FAIL，严格 rc=1，NO_GO 保持；它们是独立运维行为差异，不属于翻译授权范围。


## OPS-14/27 用户裁定与正式重签收（E098）

- 用户明确批准保留 Go 的特色行为：OPS-14 接受 Go 的有界 Xray API 速率采样与 Bash iftop 交互流量视图不同；OPS-27 接受 Go 只清理受管证书并保留第三方证书。没有把差异改记为等价，也没有修改产品实现。
- 批准已按仓库规则绑定用户消息来源摘要及两项具体差异 evidence 的 SHA-256 指纹。严格账本现为 32 DUAL / 2 APPROVED_DIFF / 0 FAIL / 0 BLOCKED / 0 NOT_RUN / 0 unresolved，rc=0。
- OPS 差异门禁已解除。更广泛 Docker 候选仍 NO_GO，Final Audit 的独立 VM/ACME/外部网络与其他未完成覆盖项仍未闭合；正式发布仍未授权。


- E099：PR #182 head `cc30e083ec0ba39406d9b3fc872419724366b98a` 对正式批准和账本更新完成 CI，31 项成功、2 项策略性跳过、0 失败。PR 保持 draft；未授权发布。
