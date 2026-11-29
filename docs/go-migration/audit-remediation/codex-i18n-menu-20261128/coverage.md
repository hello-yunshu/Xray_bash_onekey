# 命令、用户任务与输出契约覆盖清单

本清单区分用户目标、当前 CLI、候选 Go 菜单路径、历史独立 Bash 和机器输出。命令路径以 `internal/cli/cli.go` dispatch 与各命令文件为源；入口目录修改后需同步更新。菜单入口是产品实现目标，不能将“可在 CLI 执行”误记成“菜单已覆盖”。

| 用户任务 / Bash 能力 | 当前 Go CLI | 目标菜单路径 | 风险 / 当前数据契约 | 现有证据 / 缺口 |
|---|---|---|---|---|
| 安装、旧版检测、迁移与回退 | `xray install`、`bridge audit/prepare/validate/activate/deactivate/recover/status`、`metadata import/export` | 维护与更新 → 旧版安装审计（只读）；迁移执行仍使用已有安全 CLI 流程 | 写系统文件、服务接管、事务和回滚；JSON/状态枚举不翻译 | 本轮六语 PTY 空 root blocked；历史 `reality-direct` 夹具的法语菜单审计 convertible；尚未执行迁移 |
| 运行状态、配置摘要、健康诊断 | `status`、`show`、`config inspect`、`doctor`、`ops summary`、`repair` | 首页显示状态；运行与诊断 → status、ops summary、doctor、repair --dry-run | `--json` schema、配置值、路径、哈希、枚举保留；未知状态不能展示为正常 | 状态/诊断/repair 预览菜单路由已接入；实际 PTY 重点验证路由与失败反馈，尚未对每项执行健康业务断言 |
| 节点、分享、传输、端口 | `xray generate/share/relay/config edit`、`change set-inbound-port` | 节点与分享 → 分享链接读取（调用 `xray share`）与更改入站端口；端口先列配置对象/当前值，再展示新值和事务影响并走统一命令 | UUID、私钥、分享 URI、路径、端口及协议值不翻译；分享链接只显示在用户主动选择后 | 分享菜单六语临时配置 PTY 与共享 CLI 输出相同（E080）；六语端口 PTY 默认取消零写入，英文确认后事务 `COMMITTED`、真实 Xray `-test` 通过、模式 `0640`、metadata SHA 同步（E049）。新端口 VLESS/WS 客户端认证成功；内部 HTTP 转发被 Xray finalrule 拒绝，未证明完整数据路径（E050–E051）；其他节点/传输仍缺 |
| 用户、UUID 和 Reality shortId | `xray user list/add/remove/uuid`、`xray config edit --short-id-*` | 用户管理 | 高风险用户移除/UUID 轮换确认默认取消；共享/未知 shortId 保留 | 六语真实菜单 add/remove 每语两笔 COMMITTED；Xray -test rc=0、初始配置语义 SHA 不变、配置 0640；服务未重启，UUID/shortId 高级路径未测 |
| relay、负载均衡与 Guard | `xray relay`、`xray config edit --relay-*`、`xray balance list/add/remove`、`xray guard show/set` | 网络与安全 → balance 列表、Guard 状态；relay 修改和 upstream 变更使用 `?`/CLI help 引导至现有 CLI | relay 写配置和 reload 有事务门禁；菜单不提供 relay 修改向导，也不将 relay 状态占位成可修改入口；状态必须区分 configured/runtime-unverified | balance、Guard 只读入口直达；relay / balance 写入只在 CLI 可达，未做历史独立 Bash 同任务对照；OPS-18/23 是当前双入口证据 |
| TLS、阻断、防火墙、Fail2ban、TCP | `xray tls`、`xray block *`、`net firewall *`、`fail2ban *`、`tcp *` | 网络与安全分类存在；上述类别仅 status/list 路由已注明，TLS/block/firewall/Fail2ban 无专用菜单向导，使用帮助引导 | 系统级破坏操作、真实 root/container 门禁不变；命令/JSON 字段保留 | 既有 OPS/BBR/安全证据按影响复用；这些写操作及多数状态操作没有菜单业务验收 |
| 证书与续期计划 | `xray cert status/issue/renew/clear`、`schedule *` | 证书管理 → status、schedule status、受管证书清理（预览+确认）；签发/续期与计划写入仍由 CLI 提供 | 只清理哈希证明归属且没有活动引用的证书；用户/未知/被引用文件保留；default-No；预览摘要绑定执行计划 | 证书状态/续期基础路径六语有 PTY（E057–E058）；清理路径六语取消/确认 12/12（E073）。E086 在固定历史 Bash 菜单和独立 Go 菜单上实测状态、期限、调度，facts 和证书/私钥 hash 一致，OPS-16 PASS。手动签发/续期及自动计划写入仍未菜单实测；OPS-27 保留安全语义差异且未批准 |
| 服务、流量、日志、测速 | `service *`、`stats`、`stats --watch`、`xray logs *`、`speedtest`、`container *` | 运行与诊断 → status、ops summary、doctor、stats、logs、service status、Rill status；watch/follow/speedtest/container 操作用 `?`/CLI help 引导 | 日志原文、服务状态、单位和值保持真实；JSON/退出码不变；持续输出需由用户主动启动和停止 | 状态/诊断/统计/日志/服务状态项目已直达菜单；六语 logs 子菜单错误路由已真实运行（E047）；服务实态、watch/follow、speedtest、容器操作未做菜单运行验收 |
| 备份、恢复、更新、GeoData、卸载 | `backup *`、`update *`、`xray uninstall/recover`、`xray update`、`component update` | 维护与更新 → update status、backup create/restore、repair 预览、旧版审计、bridge 状态直达和卸载 | 卸载/恢复 default-No；卸载保留配置与 Nginx 片段；不自动安装更新 | 本轮六语 PTY 实测卸载默认取消与确认；确认路径调用共享 `xray uninstall --keep-nginx-conf`，移除受管资源并保留配置/Nginx 片段；更新安装和真实服务失败回滚仍未实测。见 E068 |
| 语言、Rill 和帮助 | `language show/set`、`rill status`、`help` | 系统设置 → 六语；帮助从所有层可达 | 语言选择即时刷新；持久偏好沿既有安全写入；`--lang` 临时覆盖；机器输出不受影响 | F23 历史持久化证据不能代表六语/菜单质量；当前 135 个目录键全部未审校，且未代表全部 Go 人类输出 |

## 本轮候选：实际菜单路由与证据范围

以下路径来自 `internal/cli/menu.go`。入口存在或 PTY 渲染成功，不代表底层业务变更已验收；逐项只记录已实际操作的路径。

| 首页编号 | 二级菜单 / CLI 路由 | 本轮实际验证 | 未覆盖的契约 |
|---|---|---|---|
| 1 节点与分享 | `show`、`xray share`、`config inspect`、`change set-inbound-port` | 六语 80 列 PTY 进入分享项并真实生成 URI；各语 URI 哈希与直调共享 CLI 一致，临时配置目录读前/读后 SHA 一致（E080）；端口确认经真实 Xray 校验且事务 COMMITTED（E049） | `xray generate/relay/config edit`、真实 root/service reload 和外部连通性；分享链接含凭据且当前无二次显示确认，仅在隔离一次性 fixture 验证，不操作生产 root |
| 2 用户管理 | `xray user list/add/remove` | Go：六语 PTY 实际确认新增与删除；真实 Xray 校验、每语两笔事务 COMMITTED、初始配置语义 SHA 不变、原用户保留；另六语删除风险提示默认取消、零写入。历史 Bash：固定 `0fa7052e` 独立菜单新增并删除同类用户，Xray -test 通过；Bash 3 次菜单选择，Go 2 次；Bash 无独立 default-No 删除确认 | 真实服务重启与存活连接、失败回滚、UUID/shortId；历史 Bash 六语偏好验证 |
| 3 网络与安全 | `xray guard show`、`net firewall status`、`tcp status`、`fail2ban status`、`xray balance list --upstream` | 实际 PTY 六语到达 balance upstream 子选项，输入 Reality 并返回；空 root 返回未安装状态，未验证真实 upstream | 各命令真实成功/拒绝、balance 四种 upstream、网络变更预览 |
| 4 证书管理 | `xray cert status`、`schedule status`、`xray cert clear` | 证书状态菜单复用 `xray cert status --json` 并本地化呈现证书状态、私钥存在、有效期、剩余天数、续期窗口（720h 显示为本地化 30 天）、调度器/任务/定时器/上次执行/告警；旧候选 E083 为 24/24；本轮 E086 fresh build 实际六语×40/80/120 状态 PTY 18/18，并在同一 run 完成固定历史 Bash v3.3.6 与 Go 独立菜单 OPS16 对照，状态/期限/调度和证书/key hashes 一致，判为 PASS。签发/续期、服务失败回滚、外部 canary、schedule 写入边界仍未实测 |
| 5 运行与诊断 | `status`、`ops summary`、`doctor`、`stats`、`xray logs show`、`service status`、`rill status` | 已安装/未安装首页状态通过单测；菜单项在 18 组 PTY 首页可见；实际 PTY 六语到达日志种类选项并输入 access；空 root 的路径错误已显示本地化非零退出码提示 | 各命令真实业务输出、服务状态、日志原文和 JSON 消费者 |
| 6 维护与更新 | `update status`、`backup create`（确认）、`backup restore`（dry-run+确认）、`repair --dry-run`、`bridge audit`、`bridge status` | 六语真实 PTY 到达旧版审计；历史 `reality-direct` 夹具得到 convertible。菜单实测创建备份并验证归档；六语恢复预览后默认取消、原配置不变；英文确认恢复经 Xray 26.11.9 验证且保留恢复前备份 | 新安装向导、迁移激活、权限拒绝、卸载安全结果；未运行真实 systemd service restart |
| 7 系统设置 | 语言菜单、`help`、`version` | 六个本族名称、即刻切换、持久化/临时覆盖通过；六语直接 CLI help 均有实际输出 | 语言保存失败恢复、每条 CLI 错误和命令输出完整本地化 |

## 菜单界面文案基调

| 维度 | 约定 |
|---|---|
| 声音 | 中性、直接、面向管理员；技术词准确，不插入玩笑或营销语 |
| 标签 | 先写动作，再写对象；同一任务六语使用独立完整句，不拼接英文回退 |
| 高风险确认 | 写明将替换/删除的内容与可验证后果；默认取消；接受的数字使用 CLI 实际解析的 ASCII `1`/`0` |
| 值与协议 | 路径、文件名、命令、协议 token 保持原值；只翻译面向人的说明 |
| RTL 与终端 | 不插入方向控制符；以单列行式提示呈现混合路径和 ASCII 数字 |

## 菜单状态与显示边界

- 首页通过 `app.Status` 读取 installed、Xray/Nginx 服务状态、metadata role/transport、drift/alerts；不合成端口、用户数、证书期限或 Guard 正常状态。状态为未知/不可用时文字显示未知；未安装时显示六语建议：新装沿用现有 CLI，旧版先到维护区运行只读 `bridge audit`。
- 测试状态包括 metadata 缺失（未安装）和 `cli_test.go` 现有真实 metadata fixture（已安装配置摘要）；没有真实运行服务、旧 Bash 安装、证书临期、事务残留、Guard 未验证等首页场景。
- 分享仅由用户选择进入；但当前未执行分享操作来证明敏感值展示时机。
- 终端宽度覆盖由 Go 列宽单测和 18 个实际 PTY transcripts 支撑；测试不证明字体覆盖、波斯语 shaping 或 SSH/Windows Terminal 表现。

## 入口证据分类

E016 是菜单交互/路由证据：Darwin/arm64 候选在 80 列 `TERM=dumb`/`NO_COLOR` PTY 中实际运行 6 语 × 两类子菜单，全部返回 0；它不构成日志或 upstream 业务成功证据。失败命令现在由菜单在 stderr 显示本地化退出码摘要，底层输出保持原样。

- **固定历史 Bash**：GitHub 只读 fetch 固定 `0fa7052e51b9bd7e6ffb46bc86befb006034da3c` 并核实 `install.sh` blob `6b259f326e311a672779596ac454f027c7731924`。网络关闭 Docker PTY 实际运行历史独立菜单新增/删除临时用户，真实 Xray 验证通过；服务函数由 harness stubbed，不代表服务重启。与 Go 对照实测发现 Go 少一层菜单选择并有单独 default-No 删除确认。见 E033。历史六语偏好、其他业务操作仍缺证据。
- **当前双入口**：当前 `install.sh` 可能调用 Pebble/Go。其实跑只记 `CURRENT_DUAL_ENTRY` / `BASH_DELEGATES_GO`，不作独立 Bash 实现比较。
- **Go 独立入口**：`idleleo` CLI 或它的菜单直接调用同包 `dispatch`，记 `GO_ONLY`。
- **尚未证实的菜单路径**：上表“目标菜单路径”暂为设计映射，需实际 PTY 导航并执行对应动作后才能标完成。


## 本轮补充（E086–E088，候选 2c61e8da）

- OPS-16 由固定历史 Bash 菜单与独立 Go 二进制实际运行，历史 Bash source 固定为 commit `0fa7052e51b9bd7e6ffb46bc86befb006034da3c` 的 `install.sh`；sha256 为 `a8e4d850da40295303785d17bc3ee629574932b56aef9ae3905baf4e6797358c`（Git blob SHA-1 `6b259f326e311a672779596ac454f027c7731924`）。两端分别显示状态、期限和续期调度，运行码均 0；证书 subject/expiry/cert/key hash 一致，Go status 前后 cert/key hashes 未变化。Go 菜单对六语×40/80/120 列 18/18 成功，状态菜单复用只读 CLI 核心。完整 Docker evidence：`tests/e2e-diff/evidence/ops16historic-2c61e8da/p2/`。
- 固定历史 Bash 与 Go 的差异方向是真实实现差异；对本次状态场景，Go 用 compact status summary 取代 Bash 的三个分别选择项，并单独提供 schedule status。两个入口的状态事实一致。没有改 Bash 入口去调用 Go。
- Actions run `46177470206`、artifact `15276468890` 成功生成和校验 173 个六语候选；六语各 173/173 非空，但全部保持 `unreviewed`。候选 fa `menu.certStatus.resultSkipped` 把 skipped 译成“被填充”，因此只保留候选，不覆盖正式目录；没有母语者审校。
- 严格 ledger 对当前产品候选 `2c61e8da` 以 16 个历史 matrix roots、OPS16 当前证据和 Git 验证影响链重建：31 DUAL、3 FAIL（OPS-14/27/30）、0 BLOCKED、0 NOT_RUN、0 approved；严格生成 rc=1。未复用差异批准、未调整门槛。当前资格仍为 `DOCKER_DEVELOPMENT_QUALIFICATION = NO_GO`、`RELEASE_AUTHORIZED = NO`。


## 用户授权续记（E092–E094）

用户已明确授权本轮六语目录采用 issue-driven 接受策略，无需母语审校签字。正式目录 173 条均设为 `owner-accepted`，这不声称做过母语人工审阅；使用者可报告译文问题，由维护者通过 issue 修复。翻译候选 artifact 不整体覆盖正式目录，因为它翻译了 CLI 命令标识；机器 token、fmt、terminal-control 与安全行为门禁仍保留。相关授权及边界见 `evidence/translation-owner-acceptance-20261129.json`。

OPS-30 已由固定历史 Bash 菜单与 Go 原生菜单实际选择英语并重开验证，双方语言配置 SHA 相同，Go 的六语菜单能力也已有六语 PTY 证据。新 verdict PASS；正式账本 E095 已为 32 DUAL、2 FAIL（OPS-14/27），不包含母语审校作为待解决项。


## 用户授权与远端验证（E096–E097）

当前六语目录由用户授权按 issue-driven 方式接受，母语者确认不再是交付条件。手动 Actions workflow 验证通过，产出的 catalog 与仓库版本 SHA-256 完全一致，173 项均 `owner-accepted`。PR head 检查为 31 成功、2 策略性跳过、0 失败。OPS-14/27 的行为差异仍需单独维护决策；该项维持 NO_GO。


## OPS 差异裁定（E098）

用户明确批准 OPS-14/27 按 Go 实现接受。当前 34 项正式账本为 32 项双端验证、2 项用户批准差异、无 FAIL/BLOCKED/NOT_RUN/unresolved，严格账本生成 rc=0。批准绑定了当前差异 evidence 与用户消息来源；状态仍是 `APPROVED_DIFF`，不声称两端等价。总体 Docker 候选仍 NO_GO 的原因转为独立资格缺口，正式发布未授权。


PR #182 在含用户差异批准的 head `cc30e083ec0ba39406d9b3fc872419724366b98a` 上检查 31 项成功、2 项策略性跳过、0 失败（E099）。账本裁定已闭合，但 wider Docker qualification/release gates 仍按 Final Audit 保持 NO_GO。
