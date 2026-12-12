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

补充复验 D2-12：当前 Go 候选在真实隔离 Docker PTY 中先配置临时 Ed25519 签名通道，再由中/英文菜单实际检查更新；签名和资产摘要验证成功，显示存在可用版本且未安装任何内容。二进制、通道配置和 Xray 配置检查前后哈希均不变。该项现为 PASS（仅受控签名通道只读检查），正式发布通道和 apply 资格不由此推定。详见 [Go 更新菜单实测](evidence/business/go-update-menu-20261207/README.md)。此前未配置更新通道的 OPEN PTY 记录继续作为负例保留。

第六轮后续使用隔离 Ubuntu Docker 夹具补做了 Bash 与 Go 用户的真实业务操作。D2-11 PASS：服务子菜单显示 Xray active，日志菜单读取到实际启动事件；操作后真实 Reality 客户端经 SOCKS 返回 HTTP 301 / 167 字节。D2-04 PASS（冻结 Bash 与 Reality 夹具范围）：真实菜单新增用户后客户端返回 HTTP 301 / 167 字节；通过菜单删除该用户后相同凭据返回 HTTP 000 / curl 56，配置记录消失且服务保持 active。D2-05 PASS（当前 Go 候选与 Reality 夹具范围）：Go 菜单新增用户后的真实客户端返回 HTTP 301 / 167 字节；菜单删除并确认后同一客户端返回 HTTP 000 / curl 52 / 0 字节，配置记录消失、Xray active、配置测试通过。对应证据分别在 Bash 与 Go 的用户增删实测目录，均保存真实 PTY、客户端日志和夹具清理信息。各自早期夹具脚本错误保存在 `attempts/`，明确排除出产品判定。D2-06 亦 PASS（Bash 隔离夹具范围）：真实菜单将端口从 443 改至 8443，确认监听 `*:8443`、Xray active、配置测试 OK；客户端在 8443 返回 HTTP 301 / 167 字节；再通过 Bash 菜单恢复至 443，确认监听 `*:443`，恢复端口客户端也返回 HTTP 301 / 167 字节。第一次服务夹具将 `transport_mode` 写成 `Reality`，按冻结 Bash 约定修正为 `None` 后才引用有效运行。对 D2-13 只调用生产 `read_version` 元数据读取：返回 0、跟踪文件哈希未变、未应用更新，但上游 Xray 在线版本 `26.10.31` 低于运行版本 `26.11.9`；Bash 更新菜单/应用动作尚未实测，因此仍 PARTIAL / 未通过。一度考虑复用 Phase BCD 的数据面证据，但审计确认该运行执行 Go 候选而不是冻结 Bash，已撤回并记录。D2-08 Bash 备份创建成功，但恢复菜单因活动中的 `/usr/local/bin/xray` 被 `Text file busy` 拒绝；配置已回到 443、服务仍 active 且配置检查通过，但完整恢复事务与恢复后客户端尚未通过。Go 侧恢复事务及恢复后客户端已 PASS。D2-07 仍缺 Bash 遗留文件/cron 到 Go 的安全事务性交接；D2-13、D2-14 仍开放。六语 Actions 在线翻译、原生 bidi 终端、Windows/移动终端的环境/资格项也未关闭。完整证据见 [Bash 服务与端口实测](evidence/business/bash-service-update-20261207/README.md)、[Bash 用户增删实测](evidence/business/bash-user-add-remove-20261207/README.md)及[Go 用户增删实测](evidence/business/go-user-add-remove-20261207/README.md)。总体仍是 **NO_GO / OPEN**。

所有权交接不能通过删除 Guard、伪造 `Provenance=native` 或只同步 `install.port` 完成。需要覆盖旧自动更新与证书任务、cron/锁、metadata 原子切换、失败/崩溃恢复，再用全新隔离 Docker 进行实测。
