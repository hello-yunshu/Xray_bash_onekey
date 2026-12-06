# Xray Go 终端产品化验收报告（第五轮增量）· 2026-12-07

## 结论

**当前终端界面已获负责人签收；整体 Goal 仍为 NO_GO / OPEN。** 负责人答复“接受当前界面”，对应候选 d036074b。D2 实际对照在干净一次性 Ubuntu Docker 中向前推进：Bash 安装与 Go 迁移、增删用户、Bash 端口往返、双方备份恢复和 Go 服务/日志已有运行证据。Go 端口操作仍被核心的 Bash 所有权保护拒绝；更新通道未配置；Bash 服务/日志、更新对照和 TLS 证书同任务对照尚未完成；Bash 端口与 Bash 恢复后的数据面、Go 删除用户的负向数据面仍未探测；Go 备份恢复后的真实客户端探测已补跑并归档。其余 i18n 在线 Actions、原生 bidi、Windows/移动端限制也仍在总账中。

没有将测试顺序错误导致的失败覆盖掉，也没有把安全拒绝记作通过。对 Go 端口做过一次 UI 可用性试验，结果证实简单推导端口会把用户送入必然失败的变更流程，因此已撤回该试验代码。

## 分支 CI

产品代码验收基线 `28b7316a6` 上，七条 PR workflow 与 push Privacy Guard 均通过（run：`47687709202`、`47687709138`、`47687709154`、`47687709366`、`47687709180`、`47687709198`、`47687709134`、`47687694048`）。D2 证据首次提交 `0d5df7bf0` 因三张 Bash 端口 PTY 中残留公网 IPv6 未通过隐私门禁；脱敏与口径修订提交 `ef2bfc4d2` 已重新通过七条 PR workflow 和 push Privacy Guard（run：`47690238255`、`47690238253`、`47690238357`、`47690238304`、`47690238332`、`47690238240`、`47690238268`、`47690223910`）。本报告所列 Docker/PTy 产品行为仍以代码基线 `28b7316a6` 为准，`ef2bfc4d2` 及本次后续提交仅改审计证据与文档。

## 候选与分支

- 授权开发分支：`work/go-hardening-parity-20261119`
- 产品代码验收 HEAD：`28b7316a62c0e865372db0c4603a6ae5d8972e95`（候选代码没有随文档修订改变）
- D2 证据隐私与范围修订已推送至 `ef2bfc4d2525807415d8dfe295364289f7ceaaac`；该提交的七条 PR workflow 和 push Privacy Guard 均通过
- 产品候选仍冻结为 `d036074b1c8bb1cbc500ef106c32b3848cf7a140`，`idleleo` SHA-256 `d0aa6bfd86c76c155644b7c43e6dffe7891abc78325c02e3c7a57b5d80ad58a7`
- Go 1.27.4 固定镜像中曾构建并实际运行一项窄范围探针提交 `acea72ab9`（二进制 `2811373a…`）。该探针只推导端口以显示菜单入口；核心真实拒写后按安全边界撤回，`28b7316a6` 为显式 revert。它没有替代冻结候选或改变菜单签收对象。

## D2 同任务复验

在 Ubuntu `.223` 的一次性 `idleleo-e2e:24.04` Docker/systemd 容器中，Xray 26.11.9 实际运行。没有操作宿主服务或生产 VPS。

| 任务 | 真实结果 | 判定 |
| --- | --- | --- |
| Bash 安装 / Go 迁移 | Bash v3.3.6 实际安装；Go 菜单迁移按 PREPARED → VALIDATED → COMMITTED 完成，入口切换到 Go，Xray 保持 active、配置摘要校验通过 | 两侧具备真实执行证据 |
| 添加 / 删除用户 | Bash 菜单用户数 1→2→1，服务与配置测试通过；Go 菜单 1→2→1、事务 `COMMITTED`。Go 添加后真实 Reality 客户端经 SOCKS 请求返回 HTTP 301、167 字节。删除后 bridge audit 记录 1 个用户、COMMITTED、Xray active/config-test 0；没有对已删除凭据做负向客户端探测，也不声称字节级恢复 | 两侧真实执行；数据面证据仅对 Go 添加后有记录 |
| Bash 端口 | 菜单将 443→8443→443，Xray 配置测试均为 exit 0、服务 active；备份恢复也把 8443 恢复至 443，配置 SHA 回到初始值；本轮未在变更前后端口执行真实客户端探测 | PARTIAL（菜单/配置/服务；数据面 OPEN） |
| Go 端口 | 原候选因 Go 安装端口元数据缺失而禁用入口。受控探针显示入口后，Go 核心因 `/etc/idleleo/conf/install_config.json` 仍属 Bash 管理而拒绝编辑。端口未改变，保持 443；Xray active 且配置测试 exit 0 | BLOCKED / 未通过；保护有效，迁移所有权交接未闭合 |
| Bash 备份恢复 | 菜单创建备份，并恢复端口改动前配置；端口 443、配置摘要恢复到原 SHA、Xray active、配置测试 exit 0；恢复后未重测客户端数据面 | PARTIAL（操作/服务配置通过；客户端数据面 OPEN） |
| Go 备份恢复 | Go 菜单创建并验证 6 文件、4306 字节备份；增加测试用户后预览并确认恢复 6 个文件，自动另存 pre-restore 备份；用户数回到 1、Xray active、配置测试 exit 0。恢复后真实 Xray Reality 客户端经本地 SOCKS 返回 HTTP 301、167 字节，运行 ID `go-after-restore-probe-20261207-rerun01` 的脱敏原始输出见 `go/go-after-restore-client-probe.log` | PASS（事务/文件/服务/配置及恢复后数据面） |
| Go 服务 / 日志 | 菜单显示 Xray active/enabled、Nginx absent/inactive、调度 timer active/enabled；错误日志页显示 Xray 启动事件 | 只读 PASS |
| 更新 | Go 菜单检查明确报告“尚未配置更新通道”，未安装更新。Bash 同任务检查尚无安全实测 | OPEN；未声称更新可用 |
| 证书 | 本轮夹具是 Reality/raw，无 TLS 证书；既有真实 ACME 证据属于 Go，不是 Bash/Go 同任务对照 | 本夹具 N/A；总 D2 项 OPEN |

详细真实终端转录与日志见 [clean-sequence 对照包](evidence/business/bash-go-task-comparison-20261207/clean-sequence/README.md)。首次交错 Bash/Go 写入造成的迁移漂移拒绝和 `RECOVERY_REQUIRED` 保留在[初始失败包](evidence/business/bash-go-task-comparison-20261207/README.md)，没有被 clean-sequence 覆盖。

## 新发现及产品判断

旧版 Bash 安装的 `install_config.json` 在 Go bridge 激活后继续作为 Bash 所有权标记；同时迁移仍保留旧脚本自动更新任务。当前 Go 菜单读取到真实运行端口，但 Go 业务核心拒绝只改 Go 元数据副本，这是合理的安全拒写。必须先设计并验证完整的元数据与遗留 cron 所有权交接/镜像事务，才可允许端口变更。没有移除 Guard、改写 Bash 所有权文件或把失败路径伪装成成功。

## 视觉与其他资格

- 负责人已接受 d036074b 的当前实际界面。18 屏独立审查 17 PASS / 1 PARTIAL；唯一部分项为无原生 bidi shaping 的终端 Persian 布局。视觉详情见 [18 屏复核](visual-review-d036074-20261207.md)。
- 当前候选已有真实 Phase H 18 屏矩阵和 Docker/Xray/Nginx 数据面记录；此轮没有更改视觉代码。负责人签收不等于所有业务任务、六语和平台资格通过。
- 六语目录离线检查沿用已记录的 PASS；Actions 在线增量翻译服务尚未具备/配置。Windows 和移动终端未实测。
- 具体 UX/i18n/安全与发布边界继续以本轮唯一 `GOAL.md` 和前序验收账本为准；本报告只追加 D2 新实测，不重标外部阻断为通过。

## 下一步必须关闭

1. 明确 Go bridge 对旧 `install_config.json` 与保留 Bash cron 的所有权交接方案；不得削弱现有写保护。交接后重测 Go 菜单端口变更、旧/新端口客户端、元数据、服务和失败回滚。
2. 在隔离的 pre-migration Bash 容器完成服务/日志与安全的更新检查对照；不可控更新不得执行。
3. 配置 TLS/Nginx 夹具，完成 Bash/Go 证书状态/续期/清理同任务比较。
4. 配置可信更新通道/manifest，再证明 Go 的 status/check/apply 流程；不以当前“未配置”代替更新资格。
5. 外部缺口仍包括 Actions 在线翻译、原生 bidi 终端、Windows/移动终端实测。保持 OPEN/BLOCKED 并等待实际环境/凭据，不通过更改验收口径关闭。

未合并主线、未打 tag、未发布、未操作生产 VPS。**当前结论是候选视觉可签收，但完整 Goal 未完成。**
