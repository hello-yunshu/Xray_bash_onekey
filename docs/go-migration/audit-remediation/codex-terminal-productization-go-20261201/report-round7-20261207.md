# Xray Go 终端产品化验收报告（第七轮增量）· 2026-12-07

## 结论

**总体仍为 NO_GO / OPEN。** 本轮完成 Bash 真实更新菜单的拒绝降级复验并归档完整日志；它证明了安全负向路径，但在线清单版本低于当前版本，无法安全构造或执行正向更新。D2-13 仍 PARTIAL。未修改产品代码、Guard 或验收口径。

## 本轮实际工作

- 在 Ubuntu `.223` 使用冻结 Bash `0fa7052e51b9bd7e6ffb46bc86befb006034da3c`、`idleleo-e2e:24.04`、systemd、真实 Xray 26.11.9、Docker PTY 重走更新向导 `5→2`。在线清单返回 Xray 26.10.31；菜单明确拒绝降级。没有调用更新 apply。
- 同一 PTY 进程在菜单操作前后对管理脚本、旧 Bash 定时脚本、Xray 二进制、安装元数据、运行配置、systemd unit、cron 做 SHA-256 对比；严格 `diff` 为空。Xray 保持 active，配置测试通过；真实 Reality 客户端通过本地 SOCKS 返回 HTTP 301 / 167 字节。
- 初始 PTY 夹具多次失败，原因分别是遗漏 `read_version`、旧提示误匹配和启动时漏调 `harden_config_permissions_if_needed`。失败尝试均在证据目录明确记录并排除；最终捕获器等待新提示，同一会话取哈希，且仅存配置摘要、不存密钥内容。容器和 `.223` 临时目录已清理。
- 独立源码审查确认 D2-07 的 Guard 不能移除：迁移激活保留 Bash 配置所有权及仍被 cron 调用的 Bash 更新/证书任务，当前没有完整、事务性 Go handoff。不得伪造 `provenance=native`。审查只给出实现边界，没有修改产品或账本之外的验收规范。

证据与回放说明见 [Bash 更新菜单拒绝降级证据](evidence/business/bash-update-menu-20261207/README.md)，逐项状态见 [第七轮完整账本](acceptance-ledger-round7-20261207.md) 和 [第七轮证据索引](evidence-index-round7-20261207.json)。

## 仍未完成

1. **D2-07 Go ownership handoff / 端口编辑**：安全交接仍不存在；需先解决 Bash 自动更新与证书 cron 的等价执行或安全退役，再按受锁定、可回滚的事务归档活动 Bash 配置并原子转换 provenance。Guard 继续 fail-closed。
2. **D2-08 冻结 Bash 恢复行为**：活动 Xray 上替换二进制触发 `Text file busy`；不能修改冻结 Bash，也不能把停服务后恢复冒充已修复原缺陷。恢复后真实客户端验证仍缺。
3. **D2-13 正向更新及 Bash/Go 对照**：本轮真实菜单只证明安全拒绝降级。当前上游 Xray 26.10.31 低于运行 26.11.9，未执行 apply；需等待真实的非降级版本或受控、可信的签名更新渠道。Go 隔离签名通道 check 证据不等于 Bash 同任务 apply。
4. **D2-14 Bash/Go TLS 同任务**：现有 Reality/raw 对照不适用证书；Go 的历史 ACME 续期不能替代 Bash 实测。尚未执行受控 TLS fixture。
5. 外部资格仍开放：真实 Actions 自动翻译凭据/受控通道、原生 bidi 终端、Windows/移动终端。负责人已接受 d036074 实际界面，视觉签收保持 PASS，但不替代这些任务。

此前 D2-04/05 用户增删、D2-06 Bash 端口切换、D2-09 Go 备份恢复、D2-10/11 服务日志、D2-12 Go 隔离签名通道只读检查的原始结论均沿用 round6，未机械重跑。唯一更新项是 D2-13 的安全负向子路径；其总体状态仍 PARTIAL。
