# 命令、用户任务与输出契约覆盖清单

本清单区分用户目标、当前 CLI、候选 Go 菜单路径、历史独立 Bash 和机器输出。命令路径以 `internal/cli/cli.go` dispatch 与各命令文件为源；入口目录修改后需同步更新。菜单入口是产品实现目标，不能将“可在 CLI 执行”误记成“菜单已覆盖”。

| 用户任务 / Bash 能力 | 当前 Go CLI | 目标菜单路径 | 风险 / 当前数据契约 | 现有证据 / 缺口 |
|---|---|---|---|---|
| 安装、旧版检测、迁移与回退 | `xray install`、`bridge audit/prepare/validate/activate/deactivate/recover/status`、`metadata import/export` | 维护与更新 → 安装/迁移；高风险步骤仅展示真实预检并转统一 CLI 参数/确认 | 写系统文件、服务接管、事务和回滚；JSON/状态枚举不翻译 | M1–M10、R1/R2 历史材料需按影响复用；本轮 PTY 可达性未测 |
| 运行状态、配置摘要、健康诊断 | `status`、`show`、`config inspect`、`doctor`、`ops summary`、`repair` | 首页状态；运行与诊断 | `--json` schema、配置值、路径、哈希、枚举保留；未知状态不能展示为正常 | 当前菜单 status/show/config；doctor/ops/repair 未连入菜单 |
| 节点、分享、传输、端口 | `xray generate/share/relay/config edit`、`change set-inbound-port` | 节点与分享；更改必须展示对象/值/影响后走统一命令 | UUID、私钥、分享 URI、路径、端口及协议值不翻译；分享材料仅用户主动查看 | OPS-04/配置矩阵；当前菜单无入口 |
| 用户、UUID 和 Reality shortId | `xray user list/add/remove/uuid`、`xray config edit --short-id-*` | 用户管理 | 高风险用户移除/UUID 轮换确认默认取消；共享/未知 shortId 保留 | OPS-03 专项流程证据；当前菜单无入口 |
| relay、负载均衡与 Guard | `xray relay`、`xray balance list/add/remove`、`xray guard show/set` | 网络与安全 → 中转/后端/Guard | 写配置、`nginx -t`、reload/回滚结果；状态必须 distinguish configured/runtime-unverified | OPS-18/23 仅双入口；完整历史 Bash 独立证据另核 |
| TLS、阻断、防火墙、Fail2ban、TCP | `xray tls`、`xray block *`、`net firewall *`、`fail2ban *`、`tcp *` | 网络与安全 | 系统级破坏操作、真实 root/container 门禁不变；命令/JSON 字段保留 | 既有 OPS/BBR/安全证据按影响复用；菜单无入口 |
| 证书与续期计划 | `xray cert status/issue/renew/clear`、`schedule *` | 证书管理 | 状态只读；签发/清理/计划变更有确认；保留外部 ACME、用户托管和未知证书 | OPS-16/27 差异待严格授权与证据绑定；菜单无入口 |
| 服务、流量、日志、测速 | `service *`、`stats`、`stats --watch`、`xray logs *`、`speedtest`、`container *` | 运行与诊断 | 日志原文、服务状态、单位和值保持真实；JSON/退出码不变 | OPS-12/13/14/20/23 历史双端证据；当前菜单无入口 |
| 备份、恢复、更新、GeoData、卸载 | `backup *`、`update *`、`xray uninstall/recover`、`xray update`、`component update` | 维护与更新 | 恢复/卸载/更新默认 No；真实预览与回滚反馈；不自动安装更新 | OPS-17/24/25/26 既有证据需受影响映射；菜单无入口 |
| 语言、Rill 和帮助 | `language show/set`、`rill status`、`help` | 系统设置 → 六语；帮助从所有层可达 | 语言选择即时刷新；持久偏好沿既有安全写入；`--lang` 临时覆盖；机器输出不受影响 | F23 历史持久化证据不能代表六语/菜单质量；本轮静态目录只覆盖 107 个键，全部未审校 |

## 本轮候选：实际菜单路由与证据范围

以下路径来自 `internal/cli/menu.go`。入口存在或 PTY 渲染成功，不代表底层业务变更已验收；PTy 矩阵实际只走到用户删除确认并默认取消。

| 首页编号 | 二级菜单 / CLI 路由 | 本轮实际验证 | 未覆盖的契约 |
|---|---|---|---|
| 1 节点与分享 | `show`、`xray share`、`config inspect` | 首页与编号导航渲染；没有真实配置根的分享输出 | `xray generate/relay/config edit`、敏感分享值主动查看、操作失败反馈 |
| 2 用户管理 | `xray user list/add/remove` | 实际走到 `remove` 参数、目标摘要、风险说明和默认取消；未调用变更命令 | list/add 成功、remove 确认执行与失败回滚、UUID/shortId |
| 3 网络与安全 | `xray guard show`、`net firewall status`、`tcp status`、`fail2ban status`、`xray balance list --upstream` | 实际 PTY 六语到达 balance upstream 子选项，输入 Reality 并返回；空 root 返回未安装状态，未验证真实 upstream | 各命令真实成功/拒绝、balance 四种 upstream、网络变更预览 |
| 4 证书管理 | `xray cert status`、`schedule status` | 子菜单路由静态检查 | 证书状态、续期、用户托管证书和调度读写边界 |
| 5 运行与诊断 | `status`、`ops summary`、`doctor`、`stats`、`xray logs show`、`service status`、`rill status` | 已安装/未安装首页状态通过单测；菜单项在 18 组 PTY 首页可见；实际 PTY 六语到达日志种类选项并输入 access；空 root 的路径错误已显示本地化非零退出码提示 | 各命令真实业务输出、服务状态、日志原文和 JSON 消费者 |
| 6 维护与更新 | `update status`、`backup create`（确认）、`repair --dry-run`、`bridge status` | 首页与子菜单结构可达；未执行备份/恢复/迁移/更新 | default-No 备份确认、取消/权限拒绝、恢复/卸载安全结果、安装引导 |
| 7 系统设置 | 语言菜单、`help`、`version` | 六个本族名称、即刻切换、持久化/临时覆盖通过；六语直接 CLI help 均有实际输出 | 语言保存失败恢复、每条 CLI 错误和命令输出完整本地化 |

## 菜单状态与显示边界

- 首页通过 `app.Status` 读取 installed、Xray/Nginx 服务状态、metadata role/transport、drift/alerts；不合成端口、用户数、证书期限或 Guard 正常状态。状态为未知/不可用时文字显示未知。
- 测试状态包括 metadata 缺失（未安装）和 `cli_test.go` 现有真实 metadata fixture（已安装配置摘要）；没有真实运行服务、旧 Bash 安装、证书临期、事务残留、Guard 未验证等首页场景。
- 分享仅由用户选择进入；但当前未执行分享操作来证明敏感值展示时机。
- 终端宽度覆盖由 Go 列宽单测和 18 个实际 PTY transcripts 支撑；测试不证明字体覆盖、波斯语 shaping 或 SSH/Windows Terminal 表现。

## 入口证据分类

E016 是菜单交互/路由证据：Darwin/arm64 候选在 80 列 `TERM=dumb`/`NO_COLOR` PTY 中实际运行 6 语 × 两类子菜单，全部返回 0；它不构成日志或 upstream 业务成功证据。失败命令现在由菜单在 stderr 显示本地化退出码摘要，底层输出保持原样。

- **固定历史 Bash**：远程读取并核实 Git `0fa7052e51b9bd7e6ffb46bc86befb006034da3c` 的 `install.sh` blob `6b259f326e311a672779596ac454f027c7731924`，随后在仅挂载该脚本、无网络、只读 Docker 容器中实际调用历史 `menu()` 并退出；该证据仅涵盖菜单启动/退出和帮助，不覆盖历史业务变更。
- **当前双入口**：当前 `install.sh` 可能调用 Pebble/Go。其实跑只记 `CURRENT_DUAL_ENTRY` / `BASH_DELEGATES_GO`，不作独立 Bash 实现比较。
- **Go 独立入口**：`idleleo` CLI 或它的菜单直接调用同包 `dispatch`，记 `GO_ONLY`。
- **尚未证实的菜单路径**：上表“目标菜单路径”暂为设计映射，需实际 PTY 导航并执行对应动作后才能标完成。
