# Xray Go 终端产品化与验收报告

日期：2026-11-30
分支：`work/go-hardening-parity-20261119`
审计基线：`05293fdf27f861117dc5a31e15826954664386ee`
上一轮 divider 候选（2026-11-29 PTY fresh build）：arm64/Linux，SHA-256 `e5bc3f680c2f2180f9ea7d7f8ce6043d087542eecff5f0a3766375ce9d7e095b`；最新未提交工作树候选另见下文
结论：**NO_GO（菜单产品验收与整体发布资格均未通过）**。

## 本轮结果

本轮按最新五张“局部分层背景”正式参考图和 `SCREEN_SPEC.md` 继续实现 Go 菜单。增加了局部状态/操作卡片、受限分割线、80 列以上首页摘要成对压缩；修正了端口变更报告把 `noChanges:true + changed:[public-port]` 误判为无变化、用户结果页格式化错误，并增加用户事务结果留存与显式返回。Go 继续作为唯一管理核心；菜单只调用已有 Go CLI/事务入口。新参考图 SHA-256 与逐图校验见 `design-reference-layered/REFERENCE_INDEX.md`。

本轮任务包中的 `GOAL.md`、`SCREEN_SPEC.md`、`screens.json`、`preview.html`、README、历史契约、两份审计和独立 Go 探针源码/日志均已通读并归档到 `source-contracts/`。`preview.html` 仅按概念稿阅读并归档，未作为运行截图或验收证据。

最新候选在真实 Docker + systemd + Xray 安装态容器的 PTY 上采集了 6 语言 × 40/80/120 列 × 24/40 行，共 36 份首页；另有彩色首页、`NO_COLOR`、`TERM=dumb`、40 列 ASCII、用户列表、用户添加/移除确认与结果、维护页、公有入口端口预览/默认取消。用户变更使用隔离容器中的真实 systemd 管理器和 Xray 服务，并由实际核心完成事务。端口预览未声称公网连通成功，且未泄露分享 URI。

独立 QA 对前两版候选判定视觉未通过。第三轮 QA 按新参考图评审后仍判整体 NO_GO，并定位 120 列分隔线缺陷；主 Agent 修复 UTF-8 字节宽度误判，增加回归用例，以新二进制重跑全量 Go 验证、真实 Docker Phase02 和完整 PTY 矩阵。独立 QA 复核确认新候选 120 列分隔线显示宽度为 80，单点通过。整体仍缺首次部署、legacy、故障、relay、错误/部分结果、语言选择等真实页面证据与任务流程，不能据此将整个 18 屏契约判为通过。

## 验证摘要

- `go test -mod=vendor -count=1 ./...`：通过；在新增 120 列显示列回归后再次通过，见 `evidence/business/go-test-divider-fix.log`。
- 并行 E2E/race 占用下曾有一次 `TestNginxWorkerGenerationRequiresANewDirectChild` 的 1 秒时限失败；失败原始日志保留为 `evidence/business/go-test-parallel-contention-failure.log`。停止并发后 `go test -mod=vendor -count=1 ./...` 通过，最终日志为 `go-test-final.log`。
- `go vet -mod=vendor ./...`：通过。
- 受影响包 `go test -race`：通过；修复后 `internal/cli` 再次通过，见 `evidence/business/go-race-divider-fix.log`（`cmd/idleleo`、`internal/cli`、`internal/runtime`、`internal/change`、`internal/app`）。
- Python i18n tests：33 项通过；workflow 安全检查通过；Go catalog check：198 条有效。
- 首次 i18n 测试未设置 Go wrapper PATH，12 项 Go fmt-helper 用例因找不到 Go 而失败；保留在 `evidence/business/i18n-tests-no-go-path-first-attempt.log`。加入 wrapper PATH 后 33 项全过，后一次日志为 `evidence/business/i18n-tests-final.log`，该环境失败已明确 supersede。
- Go CLI + recover 二进制构建：通过；最新 PTY 产品构建 hash 见上，双构建 SHA 在 `evidence/business/builds-final.sha256`。
- Docker Phase 02：最新源构建二进制与真实 Xray、Nginx HTTPS/2 origin、systemd/Reality 客户端路径，42/42 通过，日志在 `evidence/business/phase02-divider-fix-real-docker.log`。修复 120 列分隔线后的最新二进制 PTY 用户变更也已实际提交并恢复到原用户数。
- Phase 04 证据仍有 1 个已知失败：证书域缺失的 fixture 期望 degraded，但产品返回 failed 并给出修复提示。该语义没有被人为改成通过；本轮没有改证书核心，故复用并保留原失败记录在 `evidence/business/phase04-known-failure.log`。
- 业务/PTY evidence 隐私扫描：184 个文件通过；未发现个人仓库绝对路径、代理分享 URI、UUID 字面量或私钥标记。设计参考图片单独保存，不计作运行证据。
- `git diff --check`、Phase 02 Bash 脚本语法检查通过。第三轮 QA 发现 120 列分隔线按 UTF-8 字节长度误判；已改为终端显示列宽判断，增加 40/80/120 列回归，最新真实 PTY 实测分隔线显示宽度 80。最新 Go catalog 检查为 198 条有效。

## 推送后 CI 复核（2026-11-30）

原提交 `ab3557f6eaf96a813db7c91c75102ee7563ac2ac` 的远端 `Test Install` 工作流中，真实安装矩阵和 fresh-install 任务成功，但 `security-regression` 在 Phase 1 回归块失败，release gate 因而为红。下载到的失败日志只记录 step 退出码，没有显示静默 Bash 脚本的具体失败。随后在 Ubuntu 24.04 容器按工作流命令顺序复现到 `.github/test/test_relay_node.sh`：Linux `pipefail` 下 `declare -f | grep -q` 会让大函数声明遭遇 SIGPIPE，误报已存在的 `nginx_update_relay` 分支不存在。把三个相关测试脚本的匹配改为完整消费管道，断言内容未变；30 次重复均通过。相同模式在 GeoData 与 Reality 测试中也一并修复。原始复现/判断见 `evidence/business/ci-regression-20261130/ci-failure-analysis.md`。

测试门禁还把本轮的真实 PTY 文本截图与 Go 菜单渲染器 ANSI 字符误归为生产输出。仅明确分类 `internal/cli/menu_terminal.go`、Go `_test.go` 断言、本任务 `evidence/pty/` 转录，以及包含 scanner 自身反例样本的单个捕获日志；其他生产代码仍按原风险规则扫描。修改后 ANSI 回归为 77 passed，scanner `production-risk=0`。上述修复已在 Ubuntu 容器按非 root runner 运行 relay 30 次、GeoData 214 passed/1 expected skip、Reality minClientVer 12 passed。新提交 `6e1045db0e1be3ed09f6a6d63963f293bece37e3` 的远端 `Test Install` run `46288615732` 最终为 **success**：`security-regression`、所有 install/true-fresh 模式、Stats Readout、Minimal Bootstrap、Rill qualification 和 release-gate 均 success；`release-candidate-gate` 在这次手动 workflow_dispatch 中为 skipped。结果摘要与 Actions URL 见 `evidence/business/ci-regression-20261130/test-install-46288615732-summary.log`。本地完整 Phase 1 重放曾被容器挂载 `/var/log/xray` 的 `chown` 限制阻断，但以新 SHA 运行的 GitHub workflow 已完整成功，故不将本地重放限制记作当前 CI 阻断。

## 未通过的门禁与边界

1. 独立 QA 对最新 divider 代码变更的单点复核通过，但整体视觉判定仍为 NO_GO；用户尚未对最终视觉签收。联系表是实际 ANSI PTY 字节的终端单元格重建，不是物理终端照片；字体/宽字符差异如实记录在 `visual-review.md`。
2. 18 个屏幕契约中 7 个没有真实运行页面证据，另有多个屏幕仅部分覆盖，见 `visual-review.md` 与 `menu-coverage.json`。
3. 用户增删已有留存的 `COMMITTED`/失败事务状态、目标与明确返回键；仍未形成参考图所要求的完整校验详情、可执行下一步及独立错误/部分完成/取消结果屏，其他任务仍以追加式菜单输出为主。
4. 公有端口操作改的是配置/分享元数据；没有完成新旧入口、代理转发与客户端请求的真实数据面/失败回滚矩阵。核心回报的 `COMMITTED` 仅能表示提交，UI明确显示尚未验证连通性。
5. 未对固定 Bash 版本逐任务进行独立产品体验对照；Bash 包装 Go 的路径不冒充独立 Bash 基线。
6. 多种高风险任务（安装/迁移激活、relay 写操作、UUID 轮换、Guard/防火墙/Fail2ban/TCP 写操作、更新 apply 等）缺少安全任务契约或可信输入，不以猜测补齐写向导。
7. 未实测 RTL 终端 shaping、Windows Terminal、手机 SSH、独立 VM、公网 ACME、生产 VPS；按任务书边界不接触生产环境。
8. Phase 04 上述证书 fixture 失败仍打开；新 SHA 的 `Test Install` 已通过，但 OPS 总账和正式产品批准状态仍须另行对账。

因此本候选可以作为**有真实 Docker 业务证据的继续开发候选**，不能称作已验收 Docker 开发候选或可发布版本。没有合并主线、tag、release 或操作生产 VPS。

## 较早工作树候选追加验证（已由下方 52ab1c72 候选超越，2026-11-30）

前文记录的 `e5bc3f68…` 是 divider 修复候选。本轮菜单与六语更新继续修改后，Docker Go 1.27.4 fresh build 的候选 SHA 为 `86be8e2cc0b300ed7f95fee85e9f79947c416c07f1b0ab5f17ce48605b8fadd3`（Linux/arm64）。该产物对应当前未提交工作树，不等同于远端 `6e1045d` 提交，后续提交后必须重新构建并验证。

更新菜单完成了一次真实隔离升级：用临时 Ed25519 key 对本地 loopback fixture 清单签名，菜单显示状态、手动检查、默认否取消、版本预览和确认应用；记录到 manifest 与 arm64 资产请求均为 HTTP 200。更新器返回健康检查成功后，另行执行沙箱中的安装文件并确认 `idleleo 0.6.0（Go）`。一次服务未启动时的重试失败原样保留并归因，之后启动服务重新完整运行。临时容器、fixture 和私钥已清理。详细证据在 `evidence/business/update-menu-20261130/` 与 `evidence/pty/candidate-20261130-update-menu/`。

同一最新工作树通过 `go test -mod=vendor -count=1 ./...`、`go vet -mod=vendor ./...`、`go test -race -mod=vendor -count=1 ./internal/cli`、六语/i18n 离线检查，并重新完成真实 Docker Phase02（42/42）。Phase02 实际覆盖 Xray、Nginx、systemd 和 Reality 客户端。更新 PTY 在 80×24 与 120×40 两种尺寸各完成状态、检查、取消及应用路径；原始 PTY 输出已存档。分段输出重建 PNG 因片段边界可能缺失光标上下文，只作为定位材料，不充当忠实整屏截图，也不用于视觉通过判定。

当前 Goal 仍为 **NO_GO**：独立视觉审查尚未完成；18 屏真实覆盖缺口、错误/部分结果屏、语言选择及多项普通用户菜单流程仍未满足契约；公有端口数据面客户端验证、完整任务覆盖和最终提交后的确切 SHA CI 仍需完成。新候选的全套本地测试和 Phase02 通过，不足以替代上述产品与验收门禁。


## 最新候选 52ab1c72：真实 PTY 与完整回归（2026-11-30）

- Linux/arm64 Go 候选 SHA-256：`52ab1c721736aaa4566c3d9d54431e872314651d5643fa8135f5bdc0a256189b`。版本 `idleleo 0.2.0-phase04（Go）` 在匹配的 Linux Docker 容器内确认；macOS 直接执行 Linux ELF 的一次尝试报 `exec format error`，未作为版本验证。候选由 Phase02 以只读挂载实际运行。
- 当前候选完整 `go test ./...`、`go vet ./...`、`go test -race ./...` 均成功；离线 Go i18n suite 为 38 项通过，catalog 226 条，Actions 工作流 secret boundary/pin 校验通过。第一次在 macOS host 缺少 Go 的调用失败，第二次 wrapper 未映射容器源码路径也失败；两次尝试和修正原因已保留在 `evidence/business/update-menu-20261130/i18n-first-attempts.log`，通过日志为 `i18n-final.log`。
- 此候选真实 Docker Phase02 为 42 passed / 0 failed，包含 Xray 26.11.9、Nginx 1.27 HTTPS/2 GeoData origin、systemd、Reality 客户端 HTTP 流量、用户变更、事务故障回滚、安装/卸载/重装、配置矩阵和两个原生 GeoData 刷新周期。完整日志 `evidence/business/update-menu-20261130/phase02-latest-candidate.log`，退出码 0。后续六语 PTY 采集复用同 SHA 的独立 Docker 容器；完成采集后结束临时 hold sleep，Phase02 继续完成并再次得到 42/42，日志在 `phase02-locale-capture.log`。
- 新候选 80×24 真 PTY 采集了六语（中文、英语、法语、波斯语、俄语、韩语）的首页、五组维护菜单、Components & GeoData 页面、GeoData 维护状态；另采了英语更新状态页、独立语言选择/取消和公有入口端口预览/默认取消。原始完整 transcript 在 `evidence/pty/candidate-20261130-52ab1c72-rerun/`。端口页仅预览 8443→9443 后默认取消，未执行更改，不作为成功或数据面证据。
- PNG 是完整 PTY transcript 的终端单元格还原，不是物理终端照片。修正了 CJK 宽字符 continuation cell 擦除半个字形的问题，并将俄语/韩语选择为覆盖其文字的字体；波斯语 shaping/RTL 不能由该还原器可信证明，故波斯语只以原始 PTY transcript 留证。参考改造前状态、页面层级差异及限制作见 `visual-review.md`。同一范围的独立复核请求已发 TRAE 宝，标记 `XRAY-VISUAL-QA-20261130-02`，当前待回复；上一独立 QA 对更早候选总体 NO_GO，且本轮视觉 Agent 跟进因平台 usage limit 未执行，不能冒充本次视觉签收。
- 结论不变：**NO_GO**。六语 PTY 只证明菜单页面本地化输出，不代表每种语言的全流程持久化/窄屏验收。未安装/旧版/故障/relay 情境首页、错误/部分/专属新增取消结果、ASCII 模式仍缺当前候选真实证据；用户列表动作栏和完整服务任务路由仍未完成；公有端口没有应用后的代理与客户端数据面/失败回滚证据。不得将测试全绿视为 18 屏产品验收通过。


## 最新返回导航修复候选（2026-11-30，148f1239）

当前源码构建的 Linux/arm64 候选 SHA-256 为 `148f1239f1c17b68cd818f7d5c4d53de5715e4dbc4b3563fe2d74c485248a080`，版本 `idleleo 0.2.0-phase04（Go）`。它基于分支当前提交 `6e1045db0e1be3ed09f6a6d63963f293bece37e3` 的未提交工作树；最终提交后仍需重新构建绑定 HEAD。

修复了分类页层级返回标签与行为不一致，以及 GeoData 状态结果页重复 `0` 返回提示。真实 PTY 输入序列验证了从 GeoData 状态页按 `0` 回到 Components & GeoData，再按 `0` 回到维护页，再按 `0` 回到首页；六语的完整输出和该链路证据位于 `evidence/pty/candidate-20261130-148f1239/`，manifest 将 49 PTY/49 屏幕重建图和候选 SHA 关联。屏幕图为完整 PTY 的终端单元格还原，不是物理终端截图；波斯语 RTL shaping 仍不能据此签收。

本候选 `go test ./... -count=1`、`go vet ./...`、`go test -race ./...`、Python i18n 38 项、catalog 226 条与 workflow safety checks 均已运行通过。完全相同 SHA 的真实 Docker Phase02 使用 Ubuntu 24.04、systemd、Xray 26.11.9、Nginx 1.27 HTTPS/2 与本地 Reality 客户端，42 项通过、0 项失败；包括事务/回滚、安装生命周期、配置矩阵和两个 GeoData 恢复周期。记录见 `evidence/business/update-menu-20261130/menu-return-fix/`。

整体结论仍 **NO_GO**，不是因这些回归失败，而是任务书中的产品门禁未闭合：18 个 screen ID 多项仍仅部分/未覆盖；home-new/legacy/fault/relay、错误/部分/专属取消结果页、多个常用菜单写任务及数据面验证未满足；真实端口链路/失败回滚、六语多尺寸终端、实际 RTL/Windows/SSH 验证及独立视觉签收不足。TRAE 宝独立审查请求 `XRAY-VISUAL-QA-148F1239-20261130` 已在直接会话提交并显示“正在推进中”，不得将先前旧候选 NO_GO 误记为本 SHA 的独立审查，也不得把其待处理状态记为通过。


## 最终候选复核与用户列表返回修复（2026-11-30，候选 59d98ee4）

本节 supersede 上文中“148f1239 为最新候选”的状态记录；历史候选记录保留作审计轨迹。最新工作树仍基于分支 HEAD `6e1045db0e1be3ed09f6a6d63963f293bece37e3`，Go Linux/arm64 候选 SHA-256 为 `59d98ee46f52c2306c1b1e3688b4187a58afe219c7aa76fd78fa04b021ec5a06`，尚未提交。候选构建使用 `golang:1.27.4-bookworm` / Go 1.27.4。

### 本轮已复现并修复

独立 QA 在前一候选 9c94 的 `users-list-en-80x24.pty.log` 中发现列表页有两个 `0` 返回入口。主 Agent 在 `internal/cli/menu.go` 中将用户页改为单一 footer 与普通操作提示，并保留 TTY 下真实按 `0` 返回上层的交互。新增回归先在旧行为失败，修复后定向用例通过；最终候选 PTY 的用户列表只有一个 `0 Back`，新增/移除操作脚本输入 `0` 后也观察到上层提示，退出码为 0。

最终源码运行 `go test ./...`、`go vet ./...`、`go test -race ./internal/cli` 均通过；完整日志为 `evidence/business/update-menu-20261130/final-candidate/go-test-post-user-footer-fix.log`。真实 Docker Phase02 用预构建候选复跑，并在测试前从容器内 `sha256sum /bin/idleleo` 核验与候选 SHA 完全一致；42 passed / 0 failed：Ubuntu 24.04 + systemd、Xray、Nginx HTTPS/2 GeoData origin、实际 Reality 客户端请求、用户事务/回滚、安装生命周期和原生 GeoData 刷新。主日志 `evidence/business/update-menu-20261130/final-candidate/phase02-59d98ee4-pty-recapture.log`。Phase04 仍有 1 项测试失败；之后真实复跑确定原有 FAIL_OPEN 标注不准确：runner 的短期无域名 fixture 期望 degraded，而现有 Go 契约要求 failed 并持久化告警。没有改变产品行为或测试门槛，证据见 `evidence/business/phase04-repro-59d98ee4.log`。

### 当前证据与覆盖

`evidence/pty/candidate-20261130-59d98ee4/final-evidence-manifest.json` 汇总并哈希绑定 PTY、重建截图、采集脚本、Go 回归和 Phase02 日志；首页矩阵独立 manifest 的 37/37 transcript hash 匹配当前候选 SHA。候选有 15 张 PTY 单元格重建图，不是物理终端截图；目前 renderer 对字形塑形、粗体与 RTL 的证明力不足。PTY 中的测试账户标识使用等字节长度替换，保持 CRLF/ANSI 字节布局；普通日志中的仓库绝对路径已替换为 `<repo-root>`。

18 个 screen ID 当前为 12 个 `PARTIAL`、6 个 `NOT_RUN`、0 个完整 `PASS`。缺少情境首页 `home-new/legacy/fault/relay` 与 `result-error/result-partial`；`home-ascii` 虽有 PTY，但抓取是 80×24，契约要求 40×24。其余页面仍有契约差距：用户同页 A/S/U/R 操作栏缺失；新增/移除结果没有完整校验详情、下一步、失败/回滚或专属取消结果；语言只有 zh 的交互选择页且未验证持久切换；端口仅预览/取消，没有应用后数据面与客户端结果；状态/维护/结果视觉仍未完全对齐五张分层参考。逐屏账本见 `menu-coverage.json`。

### 独立复核与最终门禁

`daily_routes_audit` 只读复核候选 59d：确认 37 项首页矩阵 SHA 匹配、用户列表单一返回提示与按键返回修复、真实 Phase02 42/0；同时确认 ASCII 宽度错误和 18 屏完整验收仍未通过。TRAE 宝已收到 `XRAY-VISUAL-QA-59D98EE4-20261130` 并确认接单，正式只读审查答复尚未返回；接单确认不作为 QA 结论。完整任务标记、路径与当前回复状态见 `agent-handoffs.md`。

因此本候选仅证明导航修复和真实业务回归通过，不能获得 Docker 开发候选的最终验收资格；整体 **NO_GO**，Goal 保持未完成。没有合并主线、打 tag、正式发布或操作生产 VPS。


Phase02 精确制品绑定补证：为避免 runner 隐式重建导致产物身份不明确，`tests/go-parity/phase02/run_phase02_container.sh` 现支持 `IDLELEO_PREBUILT_BIN` 测试参数并在容器内打印二进制 hash 与 version。使用本轮预构建产物复跑的日志为 `evidence/business/update-menu-20261130/final-candidate/phase02-59d98ee4-exact-binary.log`；启动 E2E 前容器 hash 与 `59d98ee46f52c2306c1b1e3688b4187a58afe219c7aa76fd78fa04b021ec5a06` 一致，最终 42/42。旧复采日志仍保留作历史记录。

## TRAE 宝针对 59d 精确候选的正式视觉验收（2026-11-30）

任务标记 `XRAY-VISUAL-QA-59D98EE4-20261130` 与 TRAE 宝正式回复的标题及首行完整一致。TRAE 确认用户列表的单一返回项与 GeoData 返回链路；对 18 屏给出 11 部分、7 缺失、0 完整，结论 NO_GO。缺屏为四类情境首页和成功/失败/部分结果页。反馈还指出旧 PTY 集合跨容器、未在每条采集容器中记录 `/bin/idleleo` 哈希，故其精确二进制绑定尚不充分。它对 Phase04 FAIL_OPEN 的定性随后被真实复跑纠正：是 runner fixture/断言与 Go fail-closed 契约冲突；Phase04 测试仍保持 42/1 失败，见证据索引。完整问题和审查范围见 `agent-handoffs.md`。

收到反馈后按 `screens.json` 修正 ASCII 首页为 40×24，真实精确候选捕获无 ANSI 转义；独立容器内 SHA 已在对应 Phase02 日志验证。36 条其他矩阵 PTY 未重采，且没有采集容器内 SHA 证明，当前账本如实保留此限制。新 ASCII 证据仅修正尺寸覆盖，不关闭信息层级和视觉符合性。18 屏状态与 TRAE 合同审查统一为 11 PARTIAL / 7 NOT_RUN / 0 FULL；整体仍 **NO_GO**。

## 终端产品化收口（2026-11-30，候选 52b8badd）

本节 supersede 上文中“最新候选 59d98ee4”和“148f1239 为最新候选”的状态记录；历史候选与失败记录保留作审计轨迹。

### 本轮源码变更（工作树 → 本地提交）

- 首页情境分流（`internal/cli/menu.go`）：未安装首页改为 I/R/M/D 主行动并保留稳定 1–7 导航；I/R 明确阻断为“此菜单不提供交互式安装”，指向受控 `idleleo xray install`，不实现第二套安装器。中转角色首页显示 Nginx 状态、中转对外端口（未知即 Unknown）、用户管理标“（不适用）”，并拒绝进入分类 2。已安装且 Xray 服务已知 `failed/inactive` 时显示一条建议与 D 运行诊断；未知状态不渲染成故障。
- 用户页（`internal/cli/menu.go`）：对象列表与 A/S/R 任务栏同屏，保留单一 `0 返回`；数字选择对象，`S` 仅在显式请求时显示所选用户连接信息，`R`/`A` 复用既有事务与默认取消。
- 结果页与取消页（`internal/cli/menu.go`）：成功结果分离“配置/事务已提交”与“客户端连接未验证”，附下一步与返回；取消页增加“未执行变更”说明。
- 语言页（`internal/cli/menu.go`）：六语本族名 + 单一 `✓ 当前` 标记；显式 `--lang` 时保持会话级修改。
- 提示符样式（`internal/cli/menu_terminal.go`）：页面级 prompt 与实时 prompt 统一为同一输入卡片样式。
- 词条（`internal/i18n/catalog.json`、`i18n/go/catalog_keys.json`）：新增 25 条六语词条，catalog 共 252 条，manifest 同步排序。

### 验证（真实执行）

- `go vet -mod=vendor ./...`、`go test -mod=vendor -count=1 ./...`、`go test -race -mod=vendor -count=1 ./internal/cli` 全部通过；Python i18n 40 项通过。日志在 `evidence/business/terminal-final-20261130/`。
- 候选 Linux/arm64 SHA-256 `52b8badd0e0b4b63c1095cdadfce2c76d8f5de53dd4392e412659ef3b17b9c83`，容器内 `idleleo 0.2.0-phase04（Go）`，Go 1.27.4。
- 真实 PTY（`xterm-256color`，40/80×24）采集 6 段：未安装首页与安装指引、40 列未安装首页、中转首页与分类 2 阻断、语言页 ✓ 当前、已安装健康首页、用户页 A/S/R 与对象选择。原始 ANSI 在 `evidence/pty/candidate-20261130-52b8badd/`，manifest 绑定候选 SHA 与文件哈希。

### 18 屏与结论

18 屏现为 13 PARTIAL / 5 NOT_RUN / 0 FULL。仍缺：`home-legacy` 真实旧版 fixture；`home-fault` 真实故障服务 PTY；`result-ok/error/partial` 契约结果页端到端证据；用户页 U（修改凭据）入口与多入站矩阵；语言持久化重启验证与六语全矩阵；公有端口 apply 后的代理/客户端数据面与失败回滚；Phase04 证书 fixture 失败仍按原样保留。RTL/Windows/手机 SSH/独立 VM/公网 ACME/生产 VPS 未实测。

因此整体仍 **NO_GO**：本轮关闭了首次安装/中转情境首页、用户任务栏、结果语义与语言页标记的源码与真实 PTY 缺口，但不足以将 18 屏产品账本或正式发布资格判为通过。未合并主线、未打 tag、未发布、未操作生产 VPS。

## 整合轮（2026-11-30，候选 47a39782）

本节整合并行 worker 的未提交产出，并 supersede 上一节“候选 52b8badd”的账本状态；历史记录保留。

### 新增源码能力

- 旧版首页（`internal/cli/menu.go`、`internal/cli/menu_daily_data.go`）：仅当无 Go metadata 且 `legacybridge.AuditMigration` 可读时进入只读发现页，显示版本/角色并给出 M 迁移方案、B 迁移前备份、D 检查服务；不自动接管。预期证据来自真实 Bash 3.3.6 fixture。
- 用户凭据修改 U（`internal/cli/menu.go`）：用户页任务栏补齐 A/S/U/R；U 复用 `menuUserChange("uuid-user")` 的新 UUID 默认值、预览与默认取消，0 取消零写入。`internal/app/app.go` 新增 `ChangeUserUUIDWithService`，交互菜单经受信 systemd 适配器重载，而非调用方自带命令路径。
- 公有端口直连语义（`internal/cli/menu.go`）：直连拓扑下同时下发 `--public-port` 与 inbound `--port`，避免只改 metadata 让客户端指向死端口；Nginx 拓扑仍保持分离。预览与确认文案区分两种拓扑。
- 依赖与 Phase04：`go.mod` 将 `golang.org/x/sys` 提升为直接依赖；`tests/go-parity/phase04/run_phase04.sh` 调整 fixture 预期。

### 真实验证

- 整合态 `go build ./...`、`go vet ./...`、`go test -count=1 ./...` 全部通过；Python i18n 40 项通过（`evidence/business/terminal-final-20261130/`，含 `i18n-tests-round2.log`）。
- 当前候选 SHA-256 `47a3978223e7a9d82bcccb8c8103ff4aa80c359cd82c41442c7fb3ad959968db`。
- 真实 PTY 8 段（`evidence/pty/candidate-20261130-47a39782/`）：新增 `home-legacy-en-80x24`（Bash 3.3.6 只读发现页，M/B/D，明确不修改现有服务）与 `users-uuid-cancel-en-80x24`（A/S/U/R，U 打开凭据修改并可 0 取消；自动生成 UUID 已脱敏为 `<uuid>` 且未写入）。

### 18 屏与结论

现为 14 PARTIAL / 4 NOT_RUN / 0 FULL。仍缺：`home-fault` 真实故障服务 PTY；`result-ok/error/partial` 端到端 PTY；用户页多入站矩阵与真实 S/R 业务数据面；公有端口变更后的合法客户端数据面、旧端口失效与失败回滚；语言持久化重启与六语全矩阵；Phase04 fixture 修复后的独立业务复跑；RTL/Windows/手机 SSH/独立 VM/公网 ACME/生产 VPS 未实测。整体仍 **NO_GO**。

## 云端验证缺陷修复（2026-11-30，候选 9dbb1040）

云端在 `bb400289` 上跑六语 × 40/80/120 矩阵，报告 1 个真 bug 与 3 处 40 列超宽。本轮只修这些，不扩大范围。

### 修复（`internal/cli/menu_terminal.go`、`internal/cli/menu.go`）

- ASCII 降级：`pageRowsForCaps` 在 `Wrap` 分支改为对终端专用 `ASCIIText` 折行，ASCII 首页状态卡不再输出 `○`；非 ASCII 模式不受影响。`renderTerminalMenuPage` 的 ASCII 映射补充 `✓/✗/▸/•`。
- 动作徽标宽度：动作行按 `styleMenuAction` 实际增加的 2 列预留；超宽时只折行标签并缩进续行，保留键位。
- 快捷键页脚：`menuShortcutRows` 在选择单行/两行/三行前先扣掉卡片左右各 2 列的 padding，40 列不再 41。
- 长标签：ru 维护页 `Резервное копирование и восстановление` 在 40 列折为两行。

### 验证

- `gofmt` 干净、`go build ./...`、`go vet ./...`、`go test -count=1 ./...` 全部 PASS；新增两项回归测试（ASCII Wrap 保留 ASCIIText、动作/快捷键行 ≤ 终端宽度）。
- 候选 SHA-256 `9dbb1040fbdfaf0a6fa550d2a066c96e2e9f5b0f0578d40c2b2bbdfb34811e28`；真实 PTY 证据 `evidence/pty/candidate-20261130-9dbb1040/`。
- 逐行量宽（ANSI 剥离，CJK 记 2 列）：六语 40 列首页、en/zh 80 列、ru 120 列、ru 40 列维护页全部 ≤ 上限；ASCII 首页/维护页/语言页（en）无任何非 ASCII 残留。
- `home-en-80x24` 的 PTY 字节与上一轮完全一致（哈希相同），说明 80 列布局未受影响。

### 结论

云端报告的 1 个 bug 与 3 处 40 列超宽均已关闭；未改动业务屏与正式门禁。18 屏账本与整体资格不变，仍 **NO_GO**。

## Docker 真实屏幕覆盖轮（2026-11-30，候选 b23410e0）

在 `ubuntu:24.04` + systemd（`--privileged --cgroupns=host`）的真实容器里安装并启动 Xray 26.11.9、nginx 1.24.0，用容器内同一二进制 `/bin/idleleo` 在真实 PTY 下逐屏驱动菜单；Reality 客户端走真实 socks→vless→reality 数据面访问 `example.com`。三轮均在启动时于容器内 `sha256sum /bin/idleleo`，与主机候选一致。

### 修复（`internal/cli/menu.go`）

真实容器暴露一个缺陷：备份子菜单在容器内真实 root 上创建备份时返回 `container root writes require --container`（exit 2），因为 `backup-create` 只在 `root != "/"` 时追加 `--container`，而同一文件的卸载/端口/证书清理在 `root=="/" && InContainer()` 时也会追加。恢复预览与执行同样漏传。现已改为 `cfg.root != "/" || host.InContainer()`，与相邻写路径一致。round2 首跑复现该失败，修复后同一路径生成真实归档 `/etc/idleleo/backup/manual-20261130T112248Z.tar.gz`。改动最小，无新特性。

### 真实验证（全部在候选 b23410e0 上）

- 构建：`docker run --rm -v "$PWD":/src -w /src -v /tmp/idleleo-candidate/fix1:/out golang:1.27.4-bookworm sh -c 'CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -mod=vendor -trimpath -o /out/idleleo ./cmd/idleleo'`；候选 SHA-256 `b23410e04b80a1a3de2f6dafac575b7a2d77bc6bca39a6a5eff8e5c6f2b50f4c`。
- `gofmt` 干净；同一镜像内 `go vet ./...`、`go test -count=1 ./...` 全通过。
- round1 37 PASS / 0 FAIL（`logs/run.log`）：六语 40/80 已安装首页；真实 failed 服务首页；8443→10443 应用、新端口客户端成功、旧端口拒绝、占用 9555 的失败回滚且客户端仍可用；用户新增/删除真实数据面；ko 语言持久化重启。
- round2 60 PASS / 0 FAIL（`logs/round2-run.log`）：未安装/legacy/relay（真实 nginx active）首页 zh+en；维护全部子页——本地 Ed25519 签名 manifest 的真实检查、取消与 0.2.1 应用（健康检查通过，SHA 与资产一致）、up-to-date、GeoData 状态、真实备份创建、恢复预览取消、repair dry-run、bridge status/audit、卸载取消/真实卸载/重装、证书状态/无需清理、doctor 8 pass/2 warn、服务/日志/统计/rill；菜单新增 carol → 真实客户端连接 → 分享 → UUID 取消零写入 → 删除后客户端拒绝、主用户仍可用；再次端口应用与失败回滚。
- round3 8 PASS / 0 FAIL（`logs/round3-run.log`）：真实端口冲突 failed 首页 zh/en；语言选择 en/zh；ASCII 40×24 首页无 ANSI、无非 ASCII 字节。
- round4 7 PASS / 0 FAIL（`logs/round4-run.log`）：relay 元数据 + 真实 nginx active，zh 显示“Nginx: 运行中”、en 显示 active，本地 Xray/用户不适用；relay 分支按设计把对外端口显示为未知。
- 合计 112 项检查通过；68 段真实 PTY 会话，绑定于 `evidence/business/terminal-final-20261130/{pty,pty-round2,pty-round3,pty-round4}/` 与 `manifest.json`。vless URI 与 UUID 已脱敏。

### 18 屏与结论

18 屏全部有当前候选的真实容器 PTY，现为 18 PARTIAL / 0 NOT_RUN / 0 FULL，整体仍 **NO_GO**。保留的缺口：relay 仅验证真实 nginx 所有权与首页，未跑 relay TCP 转发；legacy 为 Bash 3.3.6 文件 fixture，非活体旧版；仅 linux/arm64，RTL/Windows/手机 SSH/独立 VM/公网 ACME 未测；PNG/screen 是 PTT 转录而非物理截图，独立视觉签收与 Phase04 fixture 断言冲突仍未关闭。

## Relay 真实转发、Legacy 活体迁移与 Phase04 冲突关闭（2026-11-30，候选 b23410e0）

本轮只补真实证据并关闭冲突，不新增产品功能；整体仍 **NO_GO**，18 屏仍 18 PARTIAL / 0 NOT_RUN / 0 FULL。

### Relay：真实 TCP 转发与失败数据面（28/0）

- 拓扑：同一 Docker 网络双容器。后端为真实 Xray Reality 监听 8443；前端用 `idleleo xray install --role relay --target <backend>:8443 --listen-port 9443 --container` 安装产品 managed nginx。
- 成功：真实 Reality 客户端经 relay:9443 → backend:8443 → example.com 取回页面（12/0）；后端安装/服务/`xray -test` 6/0。
- 失败 A（后端 Xray 进程停止，容器与 DNS 仍在）：真实客户端失败；浅层 `doctor` 仍 healthy、首页仍显示 `Nginx: active`；`doctor --deep --client-probe` 才报 `relay-probe=fail`（5/0）。
- 失败 B（后端容器停止）：`nginx -t`、服务检查与真实客户端均失败（5/0）。
- 证据：`evidence/business/terminal-final-20261130/relay-round5/{logs,pty}`、`logs/host-summary.json`。后端 share JSON 含真实 UUID/URI，已在提交前删除，仅保留脱敏转录。
- 如实记录的缺口：浅层界面无法发现“上游已死但 nginx 进程仍 active”；只有 deep client-probe 能发现。该行为不在本轮新增功能范围内。

### Legacy：真实 Bash 安装 → 迁移 → 服务与数据面（23/0）

- 用仓库跟踪的 `install.sh` 在 systemd 容器内完成真实 M1 Reality standard 安装（真实 `install_config.json`、runtime config、entry、systemd unit、证书），不再是文件 fixture。
- `bridge audit` = convertible/needs-fix（node/Reality）；`bridge prepare --recovery /etc/idleleo/install.sh` = PREPARED（plan/snapshot/recovery）；`bridge validate` = VALIDATED（真实 `xray -test` exit 0）；`bridge activate` = COMMITTED，入口切到 `/opt/idleleo/bin/idleleo`。
- 迁移后 xray 仍 active、`xray -test` 通过、真实 Reality 客户端成功取回 example.com。
- 证据：`evidence/business/terminal-final-20261130/legacy-round6/`；配置与日志已 REDACTED。

### Phase04 fixture 断言与独立视觉签收的冲突

- 各自约束：Phase04 fixture 约束“短期证书且未配置 `certDomain`”这一业务预期；独立视觉签收只约束屏幕层级/呈现，不约束该 fixture 的业务语义。
- 实际证据：当前 runner 已期望 `failed` 且 detail 含 `certDomain`，与 Go fail-closed 契约一致；用精确候选 b23410e0 重跑 pinned Phase04 容器得到 **44/0**。旧 42/1 使用旧 runner 的 `degraded` 期望，属断言与契约冲突，不是产品缺陷。
- 处理：未改产品行为、未放宽任何断言；以实际运行证据判定“改 runner 期望”一侧，并已对齐。证据：`evidence/business/terminal-final-20261130/phase04/run.log`。

### NOT EVALUATED（照实记录，未计入通过）

- amd64/x86_64、RTL 字形与系统字体、Windows Terminal/PuTTY、手机 SSH、独立 VM/生产 VPS、公网 ACME、物理截图。
- 逐项复测步骤见 `menu-coverage.json` 的 `notEvaluated`；这些缺口是整体 NO_GO 的剩余原因之一。


## 终端收口 02：首页事实分层、缺失执行入口与 PTY 补证（2026-12-01，二进制 91ca221d）

本轮为本地增量，未推送、未合 main、未打 tag。

### 源码变更

- 首页数据层新增 TLS/Transport、证书（剩余天数/到期/缺失/外部管理/不适用）、事务残留（仅 PREPARED/FAILED/CONFLICT/RECOVERY_REQUIRED）、relay 监听/后端/转发状态；relay 转发在无真实客户端证据时固定“未验证”，本机 Nginx 已知停止时才显示不可用。
- 首页已安装分层：服务行独立着色；协议+安全（如 `Reality + xhttp`）与端口、用户与证书在 80 列并排、40 列自动单列；证书临期/缺失、事务残留各给一条可操作建议与入口（4 证书 / D 诊断）。
- 菜单新增可执行入口：安全策略、防火墙应用/回滚、TCP 预览/应用/回滚、Fail2ban 安装、证书续期检查/签发、服务启动/停止/重启、日志跟随、GeoData 刷新、备份验证；复用现有 CLI 与确认页，不要求普通用户填写 validator/systemd/sandbox；容器内自动补 `--container`。
- i18n 新增 46 条六语词条并更新 key manifest；`format_test`/`catalog_test` 通过。

### 验证

- golang:1.27.4-bookworm：gofmt 无差异；`go build ./...`、`go vet`、`go test ./...`、`go test -race ./internal/cli ./internal/i18n` 全部通过。
- linux/arm64 重建：`idleleo` sha256 `91ca221dece6b5b789da5e51f4a365280964ddda510bd2679d5a3079302e8dd3`；`idleleo-recover` sha256 `cd2b12187192612d03fd35753dbfdccb1c9c6dd2836d937395250b3e6509371c`；在 `idleleo-phase02-test:24.04` 内 `version` 正常。
- 新增真实 PTY（`evidence/pty/closeout02-20261130/`，9 段 transcript + PNG）：已安装 Reality（80/40/120 列，zh/en）、TLS 证书剩余 19 天且给出 due 建议、relay 监听/后端/转发未验证、legacy、未安装、ASCII 40×24。

### 结论与缺口

- 本轮新增入口目前只有单测与 PTY 路由证据；U 真实凭据变更、公有端口 Nginx 前置拓扑预览/应用/回滚、GeoData 真实刷新、真实备份验证/恢复、六语×40/80/120×24/40 全矩阵与独立视觉签收未在本轮重跑。
- 未测：amd64、RTL 字形、Windows Terminal/PuTTY、手机 SSH、独立 VM/生产 VPS、公网 ACME、物理截图。
- 整体仍 **NO_GO**；已工作的首页事实层与入口可进入下一轮业务数据面补证。

## 2026-12-01 TRAE 完成后的独立复核与定向修复（closeout 03）

本轮检查了分支最新本地提交 `67b69166`、TRAE 分支提交 `80e3fc56`、历史验收账本、PTY 产物和 closeout 02 真实 Docker 日志。仓库未发现适用的 `AGENTS.md`。当前主线保持 NO_GO；不将 TRAE 自评或矩阵采集数量当作独立视觉签收。

### 修复的产品缺陷

- closeout 02 用被占用端口尝试触发失败，但菜单实际显示 COMMITTED、home/metadata 改为新端口，失败断言没有触发真实故障。
- `internal/deploy.EditConfig` 原来只在 Reality 凭据变化时做真实 Reality 客户端探测。仅改公网端口时，`nginx reload` 即使返回成功但新监听不能接入，也可能提交配置和 metadata。
- 现在 Reality/Reality-Nginx/Reality-Balance 的公网端口变更会通过新分享链接，对新公网入口完成真实 Reality 握手和 HTTP 请求；失败走现有事务回滚。回滚后的旧链接探测从旧 URI 取得旧端口，不再探测提案端口。新增 `TestPublicPortChangeProbesRealityClientAndRollsBackOnFailure` 覆盖新端口失败、配置原字节恢复及旧入口探测。

### 本轮验证

- 新候选 `8d698d48b9f73ca225deddf2d7ea305202f5d274be30edf432ee0d2e60493288`，linux/arm64，Go 1.27.4。全量 `go build ./...`、`go vet ./...`、`go test -count=1 ./...` 和 `-race`（deploy/cli/i18n）通过；40 项 i18n Python 测试与 321 条目录校验通过。日志见 `evidence/business/terminal-final-20261201/logs/`。
- 使用该 SHA 在真实 Docker + systemd + Xray 26.11.9 + Nginx 环境运行业务收口：菜单 UUID 修改后新客户端连接、旧凭据被拒绝；多 inbound 作用域正确；取消不写配置；GeoData 用本地校验和更新实际文件；备份 create/verify/restore 恢复配置字节并移除后加对象；公网 Nginx 端口 apply 可用，失败时保留旧 metadata、配置和旧端口客户端；服务单元故障回滚后恢复服务并验证用户连接。
- 原始业务 runner 汇总 **84 PASS / 2 FAIL / 261 captures**。一项 FAIL 是 runner 将 4 个独立用户操作捕获计入 `users` 矩阵，误报 40；依据精确文件名复核后，7 个页面的 6 语言 × 3 列宽 × 2 行高矩阵均为 36/36，修订 runner 计数逻辑并保留原始 FAIL 记录。另一项 FAIL 是备份恢复后访问 example.com 的客户端探针遇到 DoH 超时，Xray fake-IP 触发既有 finalrule 阻断；配置和服务恢复通过，但该域名路径未通过。后续隔离重试保留了两次域名/fake-DNS 被 finalrule 阻断的失败记录，并验证固定公网 IP 的真实 HTTP 请求可经恢复凭证、Reality 与 SOCKS 返回；因此可确认恢复后的 Reality 认证与公网 TCP/HTTP 数据面可用，但不能宣称域名解析链路已通过，也未关闭/绕过 Guard。
- 3 张本轮 PTY 证据图片已重建为当前候选的终端画面，并附哈希 manifest。它们是 PTY 还原图，不是物理屏幕截图。

### 产品审查与剩余门禁

- 实际首页、用户列表、端口失败页可见层次：顶部标题保持干净；状态摘要、分隔线、菜单、快捷键和输入行已有局部分层；错误页准确显示旧端口仍生效。与新版参考图相比，终端画面仍缺少更明确的状态块边界与结果区层次，页面下半部分留白偏多，产品字体和卡片圆角无法在普通 ANSI TTY 中复现。视觉审查与截图见 `visual-review.md` 及 `evidence/business/terminal-final-20261201/screenshots/`。
- UX01–13 的正式独立视觉签收仍未完成；本轮主审自评不替代 QA/产品负责人签收。18 屏仍全部 PARTIAL，因此菜单资格 NO_GO。
- 备份恢复后固定公网 IP 的 Reality 客户端请求已真实通过；example.com/容器 fake-DNS 路径仍被既有 finalrule 阻断，域名解析及服务端 DNS 故障恢复语义未关闭。`result-partial`（多对象部分成功/部分回滚）、恢复必需结果页、EOF/Ctrl-C 全阶段矩阵，以及 add-user 邮箱字段是否应改为普通用户名，尚未按完整契约关闭。
- 未测边界延续：amd64、fa RTL 实际 shaping、Windows Terminal/PuTTY、手机 SSH、独立 VM/生产 VPS、公网 ACME、物理截图。没有合并主线、tag、发布或触碰生产 VPS。


### Backup restore 恢复客户端的隔离复验

- 真实 Docker/systemd/Xray 复验先安装 Reality、创建并 verify 备份、添加快照后用户、restore、检查配置字节哈希完全相同、确认后加对象消失、Xray active 且 `xray -test` 通过。
- 域名路径的再次请求仍因客户端/服务器 DNS 被映射到 fake-IP 并命中既有 finalrule 而失败；原始失败和复验分别保留在 `logs/backup-restore-client-retry-domain-path.log` 与 `logs/backup-restore-client-retry-container-dns.log`。
- 由运行时目标参数给定的固定公网 IPv4 请求，通过同一已恢复分享凭证启动真实 Xray Reality 客户端，再经 SOCKS 请求公网 HTTP，得到 HTTP 状态响应。成功日志为 `logs/backup-restore-client-retry-direct-ip.log`。测试没有修改 Guard、路由、DNS 或服务器防火墙。
- 结论收窄为“备份恢复 + 凭证/Reality 隧道 + 公网 IP HTTP 数据面通过”；域名 DoH/fake-IP 路径仍是已知 NO_GO 风险。运行时公网地址未写入仓库或日志。


### 独立 QA 结论（2026-12-01）

独立只读审查对照五张正式参考图、`SCREEN_SPEC.md`、`screens.json` 与本轮运行证据，结论仍为 **NO_GO**。参考中的多级局部状态/结果块、菜单面板边界、预览/结果分层和结果校验步骤仍未达到；当前用户列表和失败页缺少卡片/校验/后续操作分区，页面下半区留白偏多。三张代表图仅 80×24 PTY 网格还原，不能证明物理终端字体/色彩或可访问性；产品负责人视觉签收仍需完成。QA 同时确认端口提交前 Reality 探测/旧端口回滚有效，并将备份恢复后的结论限定为固定公网 IP 数据面通过、域名 fake-DNS/finalrule 路径仍未通过。详见 `evidence/business/terminal-final-20261201/independent-qa-review.md`。


### 分支交付

- 修复与本轮验收证据提交 `9e9dc50a` 已推送至 `origin/work/go-hardening-parity-20261119`。仅推送当前开发分支；未合并主线、未打 tag、未发布、未操作生产 VPS。
- 独立 QA 与本轮真实验证后，总体验收仍为 **NO_GO**，不可据此作为 Docker 开发候选版本放行。


## 局部状态底色改进（候选 `c2796d97`）

- 独立 QA 指出所有状态卡底色相同。本轮让成功、警告、失败、常规状态、快捷栏和输入栏使用不同的局部 ANSI 256 色底；未改变交互/业务语义，不扩大为全屏背景。
- 回归：gofmt、`go build ./...`、`go vet ./...`、`go test -count=1 ./...`、CLI/i18n race 及三项终端渲染目标测试通过；完整日志 `evidence/business/terminal-final-20261201/logs/go-regression-layered-colors.log`。候选 SHA-256 `c2796d974df9f144fb16130ae8bfc89cbff09323f2e74d17e6fb67f9d783926e`。
- 在真实 Docker/systemd + Xray 26.11.9 安装态重新采集首页和用户菜单 PTY；真实备份/恢复固定公网 IP Reality 客户端复验也通过。截图对比：之前 [首页](evidence/business/terminal-final-20261201/screenshots/01-home-en-80x24.png) 与现在 [分层配色首页](evidence/business/terminal-final-20261201/screenshots/01-home-layered-colors-en-80x24.png)；新 [用户菜单](evidence/business/terminal-final-20261201/screenshots/04-users-layered-colors-en-80x24.png)。完整 PTY 与图像哈希见 `screenshots/layered-colors-manifest.json`。
- 这仅改善局部状态的视觉区分，尚未补足 QA 所列编号菜单面板、卡片/结果结构、18 屏差距、结果校验步骤或产品负责人签收；总体仍 **NO_GO**。


### 独立 QA 对局部配色候选的复看

独立 QA 核对候选 `c2796d97` 的 PTY 原文与两张新图，确认健康状态和中性信息对比更清晰，用户页分区更明确，未发现文案截断或运行状态回归。仍判 **NO_GO**：首页普通状态信息和用户行仍较平、编号/面板层级缺失、留白多；结果页未完成评估；多语言多尺寸、真实物理终端显示和产品负责人签收仍缺。详见 `evidence/business/terminal-final-20261201/independent-qa-review.md` follow-up。

- 候选 `c2796d97` 的局部状态底色改进及证据已由 `3159eb19` 推送到 `origin/work/go-hardening-parity-20261119`；整体仍 NO_GO。
