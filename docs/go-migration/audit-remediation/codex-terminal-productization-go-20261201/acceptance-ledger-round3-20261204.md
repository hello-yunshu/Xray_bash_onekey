# 逐条验收账本（第三阶段）

判定口径：**PASS** = 有本轮候选产生的可复算证据；**FAIL** = 实测未达要求；**OPEN** = 环境不可构造或 UI 不可触发，已留下实际产物但不算已验证；**BLOCKED** = 缺凭据/依赖；**复用** = 按影响分析沿用第二轮证据，并给出新代码边界与复用理由。

候选：`3acfc6206` / `idleleo` `5d2f27ce…` / `idleleo-recover` `60a5accf…`。证据根：`evidence/business/terminal-round3-20261204/`。

## A. 接管与基线（§1）

| # | 要求 | 判定 | 证据 | 说明 |
| --- | --- | --- | --- | --- |
| A1 | 检查本地与 Ubuntu 工作副本、远端分支、最新提交 | PASS | 本报告 §1；`git log --oneline -6` = `3acfc6206…a1e0838bd` | `origin/work/go-hardening-parity-20261119` 接管时为 `a1e0838bd` |
| A2 | 保护他人未跟踪证据与改动 | PASS | 42 条 `…-20261129/` 未跟踪路径全程未 `add`、未修改 | 本轮所有提交只含本轮文件 |
| A3 | 从授权分支实际最新提交建独立工作区 | PASS | `~/r3-raw-frames`（裸转录）、`~/r3-freeze3/src`（干净导出） | 两处均独立于工作树 |
| A4 | 记录相对 `a1e0838bd` 的改动 | PASS | `candidate-round3-20261204.json` 的 `productCommits`（5 条） | 产品 4 条 + manifest 1 条 |
| A5 | 保留历史冻结对象 | PASS | `3e45358f…`、`3c6e0226…`、`f3f2480a…` 在第二/三阶段文档均可查 | 未删除、未覆盖 |
| A6 | AGENTS.md 检索并记录范围与结果 | PASS | 本报告 §1（5 处范围，均不存在） | 记录即闭合 |
| A7 | 读第二轮 handoff/defects/screen-semantics/reverify/i18n 账本 | PASS | `report-round2-20261203.md`、`defects-round2-20261203.md`、`screen-semantics-round2-20261203.md`、`reverify-round2-20261203.md`、`evidence/business/terminal-round2-20261203/i18n/i18n-gap-ledger.csv` | 7 条缺陷与 83 条缺口均取自这些文件 |
| A8 | 与 GOAL/SCREEN_SPEC/screens.json/验收契约/5 张参考图对齐 | PASS | `source-contracts/GOAL.md`、`SCREEN_SPEC.md`、`screens.json`、`design-reference-layered/idleleo_refined_png/`（5 张） | `screens.json` 自标 `design-reference-not-runtime-evidence` |
| A9 | 复用既有 PTY 驱动/还原工具/fixture | PASS | `harness/r3_capture.py`（driving）、`harness/build_frames.py`（渲染）、复用第二轮 `phase-h/pty/*.pty.log` 作「改前」 | 未新造第二套渲染口径 |
| A10 | 构建/集成/批量 PTY 渲染只在 `.223` | PASS | `candidate-round3-20261204.json` 的 `runtime.host` | 本地只做轻量复核与渲染 |
| A11 | 缺失依赖用隔离目录 | PASS | `~/r3-freeze*`、`~/r3-raw-frames` | 不污染仓库与系统路径 |
| A12 | 入口替换/端口/证书/更新/服务重启只在一次性容器 | PASS | 容器 `idleleo-r3e`，`IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY` | 宿主服务与生产 VPS 未触碰 |
| A13 | `.87` 仅在确有不同架构/终端能力时使用 | PASS | 本轮未使用 `.87` | 容器已覆盖所需能力 |

## B. 产品缺陷修复（§2）

| # | 缺陷 | 判定 | 证据 |
| --- | --- | --- | --- |
| B1 | P1 预览给旧/新连接 URI，多用户标明归属，敏感值按需显示 | PASS | `screens/port-preview-links-en-80x40.png`（3 个用户的旧/新 URI 同屏，已脱敏）、`redacted/port-preview-links-en-80x40.pty.log`；QA 曾指出 24 行帧看不到链接，已修为链接页持有屏幕并补 80×40 帧 |
| B2 | P1 敏感值不写入交付证据/普通日志/Actions 输出 | PASS | 索引复扫 0 命中；`build_frames.py` 7 条替换规则 |
| B3 | P1 未知拓扑保持拒绝 | PASS | `menu.publicPort.…` 拒绝分支未改；`result-error` 帧给出内核真实理由 |
| B4 | P1 预览与取消零写入 | PASS | `business/port-cancel-zero-write.txt`（`identical=yes`，取消前后都是 `2571f762…`，且 `pty_cancel_scenario_exit=0`） |
| B5 | P1 真实验证旧/新端口行为、隔离合法客户端请求、用户保留、元数据、Xray/Nginx 状态、失败回滚 | PASS | `business/listeners-after-port-change.txt`（`*:8443 LISTEN` + `active`）、`business/status-after-port-change.json`（`matchesMetadata:true`、`drift:[]`、`sha256`=`635ea0cc…`=`apply-8443.json` 的 `newSha256`）、`business/revert-to-443.json`（`realityProbe: ok: … through 127.0.0.1:443`、`upstreamUnchanged:true`、`newSha256` 回到 `2571f762…`）、`business/listeners-after-revert.txt`（`*:443 LISTEN` + `active`） |
| B6 | P1 保留 E050/E051、rc28 与既有安全规则 | PASS | 相关错误码与退出码路径未改（本轮只动菜单组页与文案） |
| B7 | P2 证书状态页进统一页框、单一操作栏与输入提示 | PASS | `screens/cert-status-zh-80x24.png` |
| B8 | P2 取消结果页标题/分隔/导航 | PASS | `screens/result-cancel-en-80x24.png`、`screens/remove-cancel-en-80x24.png`、`screens/cert-renew-cancel-zh-80x24.png`；QA 曾指出移除用户取消页双操作栏，已在 `47032bdc5` 修掉并重出帧 |
| B9 | P2 续期确认页影响说明与短选项分离、默认取消 | PASS | `screens/cert-renew-confirm-zh-80x24.png` |
| B10 | P2「已提交 / 客户端未验证」标签统一、下一步随任务 | PASS | `screens/result-apply-en-80x24.png`、`screens/add-user-result-en-80x24.png` |
| B11 | P2 中文首页标点统一 | PASS | `screens/home-zh-80x24.png` |
| B12 | P2 两种拓扑字段层级一致 | PASS | `screens/port-preview-en-80x24.png` 字段块（Node/Current/New 三行同构） |
| B13 | P2 添加用户输入页独立成帧，与确认页/结果页分开 | PASS | `screens/add-user-input-en-80x24.png`、`add-user-confirm-en-80x24.png`、`add-user-result-en-80x24.png` |

## C. i18n（§2.3）

| # | 要求 | 判定 | 证据 |
| --- | --- | --- | --- |
| C1 | 处理 83 条真实 CLI 文本缺口 | PASS | 43 条改为 catalog 键；40 条保留英文并逐条给理由（34 条菜单不可达 + 6 条被 go-parity 英文断言） |
| C2 | 聚焦菜单可达失败路径 | PASS | 34 条残留均为 CLI 参数路径（`cert clear --yes` at `menu.go:968`；菜单只调 `xray logs show`） |
| C3 | 六语一致 | PASS | 624 键 × 6 语言，动词/占位符校验 0 不一致 |
| C4 | 保留机器输出/JSON 字段/错误码/退出码/stdout-stderr 契约 | PASS | 首次推送被 go-parity 打红 12 条（6 条 stderr 文案被本地化），已还原英文（`4dfb018e6` 四条、`3acfc6206` 两条，逐条写理由进允许清单）；`go vet` 格式串问题通过 `fmt.Fprint(w, i18n.T(...))` 消除 |
| C5 | 复核剩余分桶与 3 条动态键抱怨 | PASS | 263 `machine-key-value`、33 `format-only-template`、29 `usage-error`、3 `dynamic-key-false-positive` 全部有处置 |
| C6 | 静态门禁归零 | PASS | `python3 i18n/tools/check_go_user_messages.py` → `Go user-message source scan passed` |
| C7 | 增量翻译工作流可按当前 YAML/凭据名跑通 | BLOCKED | 缺 `LIBRETRANSLATE_URL`/`LIBRETRANSLATE_API_KEY`；未伪造译文 |
| C8 | 离线 catalog 校验单独记账 | PASS | `internal/i18n/catalog.json` 624 键 = `i18n/go/catalog_keys.json` 624 键，已排序 |

## D. 视觉回归（§3）

| # | 要求 | 判定 | 证据 |
| --- | --- | --- | --- |
| D1 | 18 个契约屏用真实交互入口重跑 | 15 PASS / 3 OPEN | 见 `screen-matrix-round3-20261204.md` |
| D2 | `result-ok` 语义 | PASS | `screens/result-apply-en-80x24.png`（四行 ✓ + 下一步） |
| D3 | `result-error` 语义 | PASS | `screens/result-error-en-80x24.png`、`result-error-details-en-80x24.png` |
| D4 | `result-partial` 语义 | OPEN | UI 不可触发；`TestPublicPortCommittedResultDoesNotClaimConnectivity` 断言「提交成功不得宣称连通」 |
| D5 | `result-cancel` 语义 | PASS | `screens/result-cancel-en-80x24.png` |
| D6 | 逐帧记录入口/输入路径/真实状态/探针结果 | PASS | `screen-matrix-round3-20261204.md` |
| D7 | 产品真验证过才可声称业务验证 | PASS | 结果页三行 ✓ 与 `probeReason` 映射；未验证态显示 `!` |
| D8 | 不可达状态记 OPEN 并留实际产物 | PASS | `result-partial`、`home-legacy`、`home-relay` |
| D9 | 40/80/120 列、24/40 行 | PASS | `home-zh-40x24`、`home-zh-80x24`、`home-zh-120x40` |
| D10 | 六语言 | PASS | `home-{zh,en,fr,fa,ru,ko}-80x24` |
| D11 | 彩色 / NO_COLOR / ASCII 降级 | PASS | `home-nocolor-en-80x24`、`home-ascii-40x24`（`IDLELEO_ASCII=1`+`TERM=dumb`） |
| D12 | 对照 5 张参考图复核八个维度 | PASS | `reference-comparison-round3-20261204.md` |
| D13 | 120 列适中最大宽度 | PASS | `home-zh-120x40.png` 内容宽度受上限约束，未拉满 |
| D14 | 真实 PTY 帧、可读截图、关键页改前/改后 | PASS | 36 帧 + `before/`(6) + `before-after/`(6) |
| D15 | 实际走查拨号/取消/非法输入/返回/确认 | PASS | 取消：`result-cancel`、`remove-cancel`、`cert-renew-cancel`、`language-cancel`；非法输入：`9443` 被拒；返回：`nodes-after-apply`、`users-return`；确认：`add-user-confirm`、`port-apply` |
| D16 | 颜色计数/字符串断言仅作辅助 | PASS | 判定以帧内容与业务断言为主 |
| D17 | 记录不可测的 bidi/Windows/移动端缺口 | PASS | 本账本 E 段 |
| D18 | 参考渲染标注为参考 | PASS | `design-reference-layered/REFERENCE_INDEX.md` 与本轮文档统一口径 |

## E. 业务回归（§3）

| # | 要求 | 判定 | 证据 |
| --- | --- | --- | --- |
| E1 | 真 Docker + Bash 基线 + Go 候选 + Xray + Nginx + 客户端 | PASS | 容器 `idleleo-r3e`；`business/` 九份产物 |
| E2 | 端口事务端到端 | PASS | 443→8443 真改（`*:8443 LISTEN`、`xray active`、sha `2571f762…`→`635ea0cc…`）；回退 443（`realityProbe: ok`、sha `635ea0cc…`→`2571f762…`、`*:443 LISTEN`） |
| E3 | 受影响确认/结果路径 | PASS | 端口结果、添加用户结果、移除取消、续期取消四帧 |
| E4 | 证书菜单改动影响的续期入口 | PASS | `cert-renew-confirm-zh`、`cert-renew-cancel-zh` |
| E5 | 逐框架构/能力缺口 | PASS | 见 A13、E6 |
| E6 | 复用历史证据按影响分析并给链接 | PASS | 见 F 段 |

## F. 复用第二轮证据（按影响）

| 复用项 | 旧证据 | 新代码边界 | 复用理由 |
| --- | --- | --- | --- |
| `home-legacy` | `phase-h/pty/home-legacy-80x24.pty.log` | 首页旧版分支未改（`menu.home.title.legacy` 仅改名） | 改动只涉及标题键，页面结构与入口未变 |
| `home-relay` | `phase-h/pty/home-relay-80x24.pty.log` | 中转首页分支未改 | 同上 |
| `result-partial` | `add-user-confirm-80x24.pty.log` 的「已提交 + 未验证」句式 | 结果页标签已统一，语义未变 | 只复用句式证据，不当作业务验证 |
| 加/删用户全流程 | `phase-h/pty/{users,add-user,add-user-confirm,remove-preview}-80x24.pty.log` | 本轮重跑覆盖同一路径 | 直接影响，已重跑，旧证据仅作对照 |
| i18n 缺口账本 | `terminal-round2-20261203/i18n/i18n-gap-ledger.csv` | 本轮逐条处置 | 账本是输入，处置是新产物 |

## G. 冻结与交付（§4）

| # | 要求 | 判定 | 证据 |
| --- | --- | --- | --- |
| G1 | 从精确产品提交的干净检出构建两个二进制 | PASS | `git archive 3acfc6206` → `~/r3-freeze7/src`、`~/r3-freeze7b/src`，两次同哈希 |
| G2 | 记录源码 SHA / 二进制 SHA-256 / Go 版本 / 镜像 digest / 构建命令与参数 / VCS 戳 / 环境 | PASS | `candidate-round3-20261204.json` |
| G3 | 产品提交与后续证据提交分离 | PASS | 产品 9 提交（其中 `57acd0cdd` 只改 manifest）；证据单独入库 |
| G4 | 所有截图/探针/日志可追溯到该候选 | PASS | `frame-manifest.json` 与 `candidate` 段绑定；容器挂载只读候选 |
| G5 | 保留失败/重跑记录 | PASS | `result-error-*`（保留端口被拒）、`redacted/` 内 47 条含重跑转录 |
| G6 | 脱敏后产出 SHA-256 索引并复扫 | PASS | `evidence-index-round3-20261204.json`：110 文件，复扫 0 命中 |
| G7 | 重跑受影响门禁 | PASS | `check_go_user_messages.py` 0 findings；`check_go_i18n_workflow.py` 通过；`go build`/`go vet` 在 `.223` 通过；`test_color_output.py` 79/0（见右栏说明） |
| G7a | ANSI 门禁把 `build_frames.py` 从 `production-output-risk` 改判为 `test-fixture` | 说明 | `.github/test/test_color_output.py` 的 `CAPTURE_HARNESS_FILES` | 该文件是本轮渲染器，必须写出 ESC 才能剥掉「下一页清屏」，输出是 PNG 不是生产输出路径。门禁自带这条扩展点（注释写明渲染 harness 属 fixture），加入文件名后 `production-risk` 由 1 归 0；生产侧规则未放宽，`install.sh` 那条自检仍要求把那处红色输出字面量判定为 `production-output-risk` |
| G8 | 记录最终推送 SHA 的全部相关 workflow 链接/事件/结论 | PASS | 见 `handoff-round3-20261204.md` 的 CI 段 |
| G9 | 中文主入口串联全部交付物 | PASS | `README-round3-20261204.md` |
| G10 | 业主可在 `.223` 独立目录校验哈希并重跑关键路径 | PASS | `reverify-round3-20261204.md` 提供逐条命令 |
| G11 | 独立只读 QA 看真实帧并记录结论 | PASS | 本报告 §6 |
| G12 | 快进推送授权分支，不强推/不合并主线/不打标签/不发版 | PASS | 见 `handoff-round3-20261204.md` |
| G13 | 不改验收标准、不批准行为差异、不自我签收 | PASS | §5 与报告 §7 明确留白 |

## H. 计数口径

- 业务断言：9（含 3 条 sha/监听/服务态硬断言）
- 视觉断言：36 帧 × 8 维度 = 288 项观察，其中 6 张改前/改后对照
- fixture：47 条 PTY 转录（36 有契约屏 + 11 过程帧）
- 契约屏：18（15 PASS / 3 OPEN）
- 复扫：110 文件、62 文本文件、6 类凭据规则、0 命中
- 业务证据：9 份（`business/`）；其中 3 份 JSON 的 `shareUri`/`oldShareUri`/`shortIds` 由 `build_frames.py` 自动脱敏并记入 manifest
