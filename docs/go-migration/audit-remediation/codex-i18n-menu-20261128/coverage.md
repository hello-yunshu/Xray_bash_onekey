# 命令、用户任务与输出契约覆盖清单

本清单区分用户目标、当前 CLI、候选 Go 菜单路径、历史独立 Bash 和机器输出。命令路径以 `internal/cli/cli.go` dispatch 与各命令文件为源；入口目录修改后需同步更新。菜单入口是产品实现目标，不能将“可在 CLI 执行”误记成“菜单已覆盖”。

| 用户任务 / Bash 能力 | 当前 Go CLI | 目标菜单路径 | 风险 / 当前数据契约 | 现有证据 / 缺口 |
|---|---|---|---|---|
| 安装、旧版检测、迁移与回退 | `xray install`、`bridge audit/prepare/validate/activate/deactivate/recover/status`、`metadata import/export` | 维护与更新 → 旧版安装审计（只读）；迁移执行仍使用已有安全 CLI 流程 | 写系统文件、服务接管、事务和回滚；JSON/状态枚举不翻译 | 本轮六语 PTY 空 root blocked；历史 `reality-direct` 夹具的法语菜单审计 convertible；尚未执行迁移 |
| 运行状态、配置摘要、健康诊断 | `status`、`show`、`config inspect`、`doctor`、`ops summary`、`repair` | 首页状态；运行与诊断 | `--json` schema、配置值、路径、哈希、枚举保留；未知状态不能展示为正常 | 当前菜单 status/show/config；doctor/ops/repair 未连入菜单 |
| 节点、分享、传输、端口 | `xray generate/share/relay/config edit`、`change set-inbound-port` | 节点与分享 → 更改入站端口；先列只读配置中的对象/当前端口，再展示新值与事务影响并走统一命令 | UUID、私钥、分享 URI、路径、端口及协议值不翻译；分享材料仅用户主动查看 | 本轮六语 80 列 PTY 默认取消均零写入；英文确认后共享事务 `COMMITTED`、真实 Xray 26.11.9 `-test` 通过、模式 `0640`、metadata SHA 同步（E049）；其他节点/传输路径仍缺 |
| 用户、UUID 和 Reality shortId | `xray user list/add/remove/uuid`、`xray config edit --short-id-*` | 用户管理 | 高风险用户移除/UUID 轮换确认默认取消；共享/未知 shortId 保留 | 六语真实菜单 add/remove 每语两笔 COMMITTED；Xray -test rc=0、初始配置语义 SHA 不变、配置 0640；服务未重启，UUID/shortId 高级路径未测 |
| relay、负载均衡与 Guard | `xray relay`、`xray balance list/add/remove`、`xray guard show/set` | 网络与安全 → 中转/后端/Guard | 写配置、`nginx -t`、reload/回滚结果；状态必须 distinguish configured/runtime-unverified | OPS-18/23 仅双入口；完整历史 Bash 独立证据另核 |
| TLS、阻断、防火墙、Fail2ban、TCP | `xray tls`、`xray block *`、`net firewall *`、`fail2ban *`、`tcp *` | 网络与安全 | 系统级破坏操作、真实 root/container 门禁不变；命令/JSON 字段保留 | 既有 OPS/BBR/安全证据按影响复用；菜单无入口 |
| 证书与续期计划 | `xray cert status/issue/renew/clear`、`schedule *` | 证书管理 | 状态只读；签发/清理/计划变更有确认；保留外部 ACME、用户托管和未知证书 | OPS-16/27 差异待严格授权与证据绑定；菜单无入口 |
| 服务、流量、日志、测速 | `service *`、`stats`、`stats --watch`、`xray logs *`、`speedtest`、`container *` | 运行与诊断 | 日志原文、服务状态、单位和值保持真实；JSON/退出码不变 | OPS-12/13/14/20/23 历史双端证据；当前菜单无入口 |
| 备份、恢复、更新、GeoData、卸载 | `backup *`、`update *`、`xray uninstall/recover`、`xray update`、`component update` | 维护与更新；更新状态、备份创建/恢复、repair 预览、旧版审计和 bridge 状态直达 | 恢复/卸载/更新默认 No；真实预览与回滚反馈；不自动安装更新 | 本轮真实菜单创建、验证备份；六语恢复 dry-run 后默认取消零写入；英文确认恢复共享 CLI 事务，权限 `0640`、保留 pre-restore，真实 Xray 校验通过。更新/卸载仍未验证 |
| 语言、Rill 和帮助 | `language show/set`、`rill status`、`help` | 系统设置 → 六语；帮助从所有层可达 | 语言选择即时刷新；持久偏好沿既有安全写入；`--lang` 临时覆盖；机器输出不受影响 | F23 历史持久化证据不能代表六语/菜单质量；当前 135 个目录键全部未审校，且未代表全部 Go 人类输出 |

## 本轮候选：实际菜单路由与证据范围

以下路径来自 `internal/cli/menu.go`。入口存在或 PTY 渲染成功，不代表底层业务变更已验收；逐项只记录已实际操作的路径。

| 首页编号 | 二级菜单 / CLI 路由 | 本轮实际验证 | 未覆盖的契约 |
|---|---|---|---|
| 1 节点与分享 | `show`、`xray share`、`config inspect`、`change set-inbound-port` | 六语端口项在 80 列 PTY 打开并默认取消；真实 Xray 校验下英文确认端口 `10086 → 2443`，共享事务写入并更新 metadata（E049） | `xray generate/relay/config edit`、敏感分享值主动查看、真实 root/service reload 和外部连通性 |
| 2 用户管理 | `xray user list/add/remove` | Go：六语 PTY 实际确认新增与删除；真实 Xray 校验、每语两笔事务 COMMITTED、初始配置语义 SHA 不变、原用户保留；另六语删除风险提示默认取消、零写入。历史 Bash：固定 `0fa7052e` 独立菜单新增并删除同类用户，Xray -test 通过；Bash 3 次菜单选择，Go 2 次；Bash 无独立 default-No 删除确认 | 真实服务重启与存活连接、失败回滚、UUID/shortId；历史 Bash 六语偏好验证 |
| 3 网络与安全 | `xray guard show`、`net firewall status`、`tcp status`、`fail2ban status`、`xray balance list --upstream` | 实际 PTY 六语到达 balance upstream 子选项，输入 Reality 并返回；空 root 返回未安装状态，未验证真实 upstream | 各命令真实成功/拒绝、balance 四种 upstream、网络变更预览 |
| 4 证书管理 | `xray cert status`、`schedule status` | 子菜单路由静态检查 | 证书状态、续期、用户托管证书和调度读写边界 |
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
