# Xray Go 终端产品化验收报告（第六轮增量）· 2026-12-07

## 结论

**本轮修复并验证了一项端口拒写结果页的误导性指引；完整 Goal 仍为 NO_GO / OPEN。** 不再建议用户通过更换端口绕过 Bash 所有权保护；Guard 保持拒写，Go 端口任务仍 BLOCKED / 未通过。用户此前对 d036074 界面的签收状态保留。

## 变更与证据

- 在 Go 端口结果页识别已确认的 `managed by the Bash installer` 拒绝原因，显示六语“先完成 Go 管理权接管”的指引；移除该特定错误下必然失败的重试快捷键，只留诊断与返回。
- 真实运行环境：Ubuntu `.223` 上 Go 1.27.4 Docker 构建；本轮验证二进制 `idleleo` SHA-256 为 `29c0fffa842ad6600602db9aaeedc834ffb5ce19ebd161ffe6b64df1b6f89410`。使用 `idleleo-e2e:24.04`、`--network none`、Docker PTY 80×24 实际走“节点→修改对外端口→8443→拒绝结果”。退出码 0；原始 PTY 和可读屏幕归档于[证据目录](evidence/business/menu-ownership-guidance-20261207/README.md)。
- Bash 所有权标记、Xray 配置和 Go metadata 的操作前后 SHA-256 逐一相同；没有发生写入。此夹具用于结果页/Guard 复验，不运行 Xray，不作为端口连通或迁移验收。
- `go test -count=1 ./internal/cli ./internal/i18n` 均通过；离线六语目录与 Go 格式校验通过，共 646 条。完整日志、验证二进制摘要和 SHA256SUMS 均随证据归档。
- 授权开发分支提交：`edc263d4bdd40799cfea44ec098cb35b79abc14a`。没有合并主线、打 tag、发布或操作生产 VPS。本提交 GitHub PR checks 复核为 30 SUCCESS / 2 SKIPPED / 0 FAIL；push Privacy Guard run `47696557800` success。

## 整体验收未关闭项

第六轮后续使用全新隔离容器补做了 Bash 服务与日志实际动作：D2-11 现为 PASS（真实 Bash 服务子菜单显示 Xray active 状态，并读取到 Xray 实际启动事件）；操作后真实 Xray Reality 客户端经本地 SOCKS 返回 HTTP 301 / 167 字节。第一次复跑夹具把 `transport_mode` 写成 `Reality`，导致首页提示和客户端探测不可信；按冻结 Bash 约定修正为 `None` 后重新运行，首页显示 Reality，后续证据仅引用修正后的完整运行。对 D2-13 仅调用生产 `read_version` 元数据读取：返回 0、跟踪文件哈希未变、无更新应用，但上游 Xray 在线元数据版本 `26.10.31` 低于运行版本 `26.11.9`；没有验证 Bash 更新菜单/更新动作，因此只记 PARTIAL / 未通过。影响分析后复用了未受当前 Go 修改影响的 Phase BCD Bash 实测：添加用户后的新/旧用户客户端，以及 443→8443 和占用端口拒绝后的 8443 客户端均 HTTP 301 / 167 字节（原始记录 27/0）。因此 D2-04、D2-06 已有部分数据面证据，但仍缺删除用户后的负向探测、恢复 443 后客户端探测。D2-08 的 Bash 备份创建成功，但恢复菜单因活动中的 `/usr/local/bin/xray` 被 `Text file busy` 拒绝；配置已回到 443、服务仍 active 且配置检查通过，但完整恢复事务与恢复后客户端尚未通过。Go 侧恢复事务及恢复后客户端已 PASS。D2-07 仍缺 Bash 遗留文件/cron 到 Go 的安全事务性交接；D2-13、D2-14 仍开放。六语 Actions 在线翻译、原生 bidi 终端、Windows/移动终端的环境/资格项也未关闭。完整证据见[追加实测目录](evidence/business/bash-service-update-20261207/README.md)。总体仍是 **NO_GO / OPEN**。

所有权交接不能通过删除 Guard、伪造 `Provenance=native` 或只同步 `install.port` 完成。需要覆盖旧自动更新与证书任务、cron/锁、metadata 原子切换、失败/崩溃恢复，再用全新隔离 Docker 进行实测。
