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

第六轮后续使用隔离 Ubuntu Docker 夹具补做了 Bash 实际动作。D2-11 PASS：服务子菜单显示 Xray active，日志菜单读取到实际启动事件；操作后真实 Reality 客户端经 SOCKS 返回 HTTP 301 / 167 字节。D2-04 现 PASS（冻结 Bash 与 Reality 夹具范围）：实际菜单新增用户后真实客户端返回 HTTP 301 / 167 字节；通过菜单删除该用户后相同凭据返回 HTTP 000 / curl 56，配置中用户记录消失且服务保持 active。D2-06 亦 PASS（隔离夹具范围）：真实 Bash 菜单将端口从 443 改至 8443，确认 Xray 监听 `*:8443`、服务 active、配置测试 OK；真实客户端在 8443 返回 HTTP 301 / 167 字节；之后通过 Bash 菜单恢复至 443，确认监听 `*:443`，恢复端口客户端亦返回 HTTP 301 / 167 字节。两个早期不完整端口夹具尝试和一次缺冻结辅助脚本的用户夹具尝试均保存于 `attempts/`，明确排除出产品判定。第一次服务夹具将 `transport_mode` 写成 `Reality`，导致首页状态不可信；按冻结 Bash 约定修正为 `None` 后才引用有效运行。D2-13 仅调用生产 `read_version` 元数据读取：返回 0、跟踪文件哈希未变、无更新应用，但上游 Xray 在线元数据版本 `26.10.31` 低于运行版本 `26.11.9`；没有验证 Bash 更新菜单/更新动作，因此只记 PARTIAL / 未通过。一度考虑复用 Phase BCD 的客户端证据，但复核 `phase_bcd_inside.sh` 与摘要确认该运行执行 `/opt/candidate/idleleo` Go 候选（哈希 `3c6e...`），并非冻结 Bash；已撤回该证据复用，并保留拒绝复用的来源记录。D2-05 Go 删除后的负向客户端探测仍待补。D2-08 Bash 备份创建成功，但恢复菜单因活动中的 `/usr/local/bin/xray` 被 `Text file busy` 拒绝；配置已回到 443、服务仍 active 且配置检查通过，但完整恢复事务与恢复后客户端尚未通过。Go 侧恢复事务及恢复后客户端已 PASS。D2-07 仍缺 Bash 遗留文件/cron 到 Go 的安全事务性交接；D2-13、D2-14 仍开放。六语 Actions 在线翻译、原生 bidi 终端、Windows/移动终端的环境/资格项也未关闭。完整证据见[追加实测目录](evidence/business/bash-service-update-20261207/README.md)及[用户增删实测目录](evidence/business/bash-user-add-remove-20261207/README.md)。总体仍是 **NO_GO / OPEN**。

所有权交接不能通过删除 Guard、伪造 `Provenance=native` 或只同步 `install.port` 完成。需要覆盖旧自动更新与证书任务、cron/锁、metadata 原子切换、失败/崩溃恢复，再用全新隔离 Docker 进行实测。
