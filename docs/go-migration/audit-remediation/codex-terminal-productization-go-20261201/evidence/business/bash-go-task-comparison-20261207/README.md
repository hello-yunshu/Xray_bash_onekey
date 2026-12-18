# Bash / Go 菜单任务对照 · 2026-12-07

## 范围与结论

> **Latest clean-sequence addendum (2026-12-07):** the clean rerun advances several rows that were OPEN in the initial mixed-order experiment. See [clean-sequence/README.md](clean-sequence/README.md) and [its task summary](clean-sequence/logs/task-comparison-clean-summary.json). The initial mixed-order drift/RECOVERY_REQUIRED failure remains preserved below as a separate failed attempt. The latest comparison is still partial: Go port is safely blocked by Bash-owned metadata, Bash service/log and update parity are open, and certificate comparison needs a TLS fixture.


本目录记录在 `.223` Ubuntu 的一次性 `idleleo-e2e:24.04` Docker/systemd 容器中，对冻结 Bash v3.3.6 与 Go 候选 `d036074b` 的真实菜单任务对照。容器同时运行真实 Xray 26.11.9；没有操作主机服务或生产 VPS。日志、配置摘要、候选哈希及探测结果均在 [task-comparison-summary.json](logs/task-comparison-summary.json)。

这是一轮有边界的实测，**不是完整的 D2 对照矩阵，也不构成整体 Goal 通过**。

| 任务 | Bash v3.3.6 | Go d036074 | 当前结论 |
|---|---|---|---|
| 安装与迁移 | 冻结安装脚本实际安装；Xray active；原始脱敏配置有 1 个用户 | 迁移前备份成功；补齐哈希匹配的恢复入口后，准备计划成为 `PREPARED`。配置在准备后被 Bash/Go 菜单任务改动，验证按契约拒绝激活；清理也按契约拒绝删除后续写入的管理器元数据 | Bash 安装 PASS；Go 迁移只到准备，未激活；漂移拒绝和恢复拒绝均保留为失败证据 |
| 添加用户 | 通过 `2 → 1 → 2` 完成；生成 UUID/Reality shortId；Xray 停止、启动正常；配置验证通过 | 通过 `2 → 2` 进入独立输入页和显式确认页；结果为 `COMMITTED`。Xray 配置检查通过，真实客户端 SOCKS 探测返回 HTTP 301、167 字节 | 两边添加任务均有真实结果；Go 多有结构化结果页及客户端数据面证据 |
| 删除用户 | 通过 `2 → 1 → 3` 删除非主用户行；服务重启、配置检查通过 | Bash 修改配置后 Go 菜单把用户管理标为“当前状态不可读取”，未执行 Go 删除；只读 CLI 仍能列出 3 个用户 | Go 删除仍 OPEN；未把不可读状态冒充为通过 |
| 证书 | 本容器为 Reality/raw，没有 TLS 证书任务 | 同左 | 仅此夹具不适用；整体证书任务仍需独立对照 |
| 备份 | 本次未完成 Bash 对照 | Go 备份仅在确认页选择 `1` 后创建，4 个文件、4190 字节，SHA-256 见摘要 | Go 单边 PASS；同任务对照 OPEN |
| 端口、服务/日志、更新、恢复 | 本次未完成同任务对照 | 本次未完成同任务对照；已有 Go 侧历史实测不代替 Bash/Go 对照 | D2 OPEN |

## 迁移失败事实

第一次检查因容器缺少独立恢复程序 `/opt/idleleo/recovery/idleleo-recover` 而安全停止：没有替换配置或切换服务。随后从冻结配套件安装恢复程序，SHA-256 为 `f3f2480a…`，第二次准备计划报告 `PREPARED · convertible` 和精确候选 SHA-256 `d0aa6bfd…`。

准备之后，测试继续在旧 Bash 与 Go 菜单之间交错执行用户添加/删除。Go 验证检测到 `runtime config drifted since prepare` 并拒绝激活。随后尝试“回退到旧版入口”时，因管理器元数据已在准备之后被写入而拒绝自动删除，桥接状态变成 `RECOVERY_REQUIRED`。容器内 Xray 始终 active，最终 `xray run -test` 退出码为 0，用户配置仍可读。

这是一项保留的失败证据，不计入 PASS。测试过程顺序不满足迁移契约要求的“准备后不再从另一入口写配置”；最终一次性容器在本目录证据回拉后销毁，不会用其恢复状态代表产品修复。

## 证据与隐私

- `pty/` 保存 Bash/Go 的真实 80×24 PTY 转录，包括输入页、确认页、提交结果、迁移失败及删除可用性状态。
- 测试邮箱、UUID、分享 URI、Reality 映射字符串、shortId、spiderX 和公钥均在导出前替换或删除；客户端配置及 share URI 只在容器 `/tmp` 短暂存在，探测结束即删除。
- Bash 任务转录的捕获边界明确标注为“任务完成后停在返回菜单”，没有声称进程完整退出。
- 真实客户端结果另见 [go-client-probe.json](logs/go-client-probe.json)。
- 文件完整性见 [SHA256SUMS](SHA256SUMS) 与 [evidence-index.json](evidence-index.json)。

## 后续必须完成

1. 在干净的一次性容器按契约顺序重跑迁移：完整准备、校验、激活与回滚；候选需绑定可信 manifest。
2. 在未发生迁移配置漂移的 Go 管理状态中完成删除用户与恢复操作的真实菜单对照。
3. 完成端口、服务/日志、更新、备份/恢复的 Bash 与 Go 同任务比较，并记录输入、外部命令、错误和恢复路径。
4. 将结果纳入主账本与 18 屏清单；当前整体验收仍为 NO_GO。

## 2026-12-07 clean-sequence evidence

The latest same-task clean run is documented in [clean-sequence/README.md](clean-sequence/README.md). It supersedes the earlier mixed-order attempt for Go migration activation, Go user deletion and both sides of backup/restore, but preserves that earlier drift failure. Current remaining D2 gaps include Go port ownership handoff, Bash service/log and update comparison, TLS fixture for certificate comparison, plus the explicitly unprobed client data-plane checks listed in the clean-sequence ledger. The user accepted the d036074b visual interface; overall Goal remains NO_GO.
