# Round22 · 2026-12-09

## 结论

整体 Goal 仍为 **NO_GO / OPEN**。本轮修复并实测了一个真实证书续期失败路径：Go scheduler 现在把服务重载作为 ACME 原子换证事务的一部分；Xray 重载失败时，ACME 恢复旧证书和私钥。它关闭了“续期签发成功但服务拒绝新证书后仍留新证书”的缺陷，但没有完成 Bash SSL cron 的所有权交接。

## 本轮实现与验证

- 当前候选基于工作 HEAD `33be8a004f07dd97084bae9fbba31b869fa561bf`，含未提交菜单文案和本轮代码。Go 1.27.4 Linux/amd64 构建命令、模块信息和摘要见[Round22 证据](evidence/business/schedule-cert-reload-rollback-round22-20261209/README.md)。`idleleo` SHA-256：`ff6db2da464f17b906f998176e147d68f9086bd85c6315ca1aadd7c0349f8665`。
- 在 Ubuntu `.223` 的 Go 1.27.4 容器中，`go test ./internal/acme ./internal/schedule ./internal/cli -count=1` 通过。
- 一次性 systemd Docker + Xray 26.11.9 + Nginx + 隔离 Pebble 的最终真实流程 **61 PASS / 0 FAIL**。Pebble 实际验证了 HTTP-01；续期后的证书指纹、序列号、签发者均变化，Xray TLS 和 Nginx 实际服务端均呈现新证书，TLS 验证返回 `Verify return code: 0 (ok)`，Xray 客户端请求 HTTP 301 / 167 bytes。
- “未到期”运行保持证书和服务启动时间不变；不可达 CA 失败保持旧证书/序列号并写告警。
- 部分重载失败场景在 Pebble 已签发新证书后，先允许 Xray 成功重启，再注入第一次 `systemctl reload nginx` exit 42。scheduler 如实报 failed；ACME 恢复旧证书/私钥后再次重载两项服务，Nginx 服务端握手指纹与恢复后的磁盘证书指纹相同；Xray 仍 active，客户端仍 HTTP 301 / 167 bytes。
- 第一轮夹具顺序错误以 `57 PASS / 1 FAIL` 保留在 `attempt1-harness-ordering/`；唯一失败是把“未到期”断言放在主动老化证书之后。修正顺序后，第二轮完整跑完 58/0。没有删除或覆盖第一次失败记录。
- 字体要求已按系统默认策略验证：Go 产品没有字体选择、字体包或 CJK 专用依赖。本轮 PNG 渲染器使用宿主默认 `monospace`（Ubuntu 返回 DejaVu Sans Mono）；中文回退帧的独立 QA 结论继续有效，没有安装字体包。

## 尚未关闭

| 工作项 | 状态 | 仍缺内容 |
|---|---|---|
| D2-14 Bash 证书写入方交接 | PARTIAL | Bridge 未把 Bash `install_config.json.host` 与有效生产 ACME directory 传入 Go scheduler；Go 默认 staging。`ssl_update.sh` cron 仍保留。缺安全唯一写入方切换、配置与 cron 回滚及同根 Bash↔Go handoff。不得仅因 Go renewal 现在可运行就移除旧 writer。 |
| D2-07 定时 Xray/Nginx 更新 | BLOCKED / OPEN | Go scheduler 仍未接入签名组件更新、Bash 每日节奏/重试及可回滚 writer handoff。 |
| D2-13 正向上游更新 | PARTIAL | 当前 Xray 已是审计时的最新官方版本，无法证明更高 Xray 版本的真实正向更新；NGINX 新稳定版的真实更新和生产信任链未完成。 |
| 完整视觉签收 | OPEN | 当前证书重载代码不改变菜单布局；Round21 的独立 QA 只复核了五张定向帧。完整 18 屏没有在最终候选上重跑，最新候选仍待负责人签收。 |
| 交付门禁 | OPEN | 当前代码未提交/推送；此候选尚无 CI 结果。 |
| 外部终端/翻译 | BLOCKED / OPEN | Actions 翻译凭据、原生 bidi 终端、Windows/PuTTY 和移动 SSH 环境仍不可用。 |

未联系公开 CA，未改 Bash cron，未操作生产 VPS；未合并主线、打 tag 或发布。完整验收账本见[Round22 ledger](acceptance-ledger-round22-20261209.md)，文件摘要见[Round22 evidence index](evidence-index-round22-20261209.json)。
