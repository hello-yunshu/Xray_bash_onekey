# Xray Go 终端产品化验收报告（第八轮增量）· 2026-12-07

## 结论

**总体 NO_GO / OPEN。** 本轮只补验 D2-08 Bash 备份恢复的停服条件路径。真实冻结 Bash 菜单、Docker/systemd、真实 Xray 与 Reality 客户端完成备份、停服、恢复、启动和外网请求；所有严格状态摘要一致。但先前活动 Xray 下覆盖运行中二进制触发的 `Text file busy` 仍未修复，这次条件化通过不能替代原失败，也不关闭 D2-08。

## 本轮执行与证据

- 在 Ubuntu `.223` 的一次性 `idleleo-e2e:24.04` 容器中，以冻结 Bash `0fa7052e51b9bd7e6ffb46bc86befb006034da3c`（`install.sh` SHA-256 `a8e4d850da40295303785d17bc3ee629574932b56aef9ae3905baf4e6797358c`）和真实 Xray 26.11.9 执行。实际业务操作全部经 PTY 菜单完成：备份 `7→1`、停服 `4→1→3`、恢复 `7→2`、重启 `4→1→2`。
- 服务菜单停止后观察到 Xray inactive、443 监听消失。恢复菜单返回成功；备份前后安装配置摘要与 Xray 二进制 SHA-256 严格相同，两个 diff 文件为空。恢复配置经 Xray `run -test` 得到 `Configuration OK`。
- 再通过 Bash 菜单启动服务，Xray 回到 active 且 443 监听恢复。真实 Reality 客户端经本机 SOCKS 发出请求，curl exit 0、HTTP 301、167 字节。
- 逐项证据、重放命令入口、哈希清单及无效尝试记录见 [D2-08 停服恢复证据包](evidence/business/bash-restore-stopped-20261207/README.md)。临时容器与远端工作目录均已清理，没有保留备份压缩包、配置正文或私钥。

## 保留的未完成项

1. **D2-07**：Bash-owned 配置与旧 cron 写入方的安全 ownership handoff 尚未完成；Go Guard 继续 fail-closed。
2. **D2-08**：活动服务下恢复的 `Text file busy` 原失败仍未处理。停服路径的增量结果只限定验证停服后可恢复，不能擅自把该条件解释为已批准的产品契约。
3. **D2-13**：在线 Bash 更新版本低于已安装版本，仅证明拒绝降级；没有真实新版本可供正向 apply，也缺 Bash/Go 同任务 apply 对照。
4. **D2-14**：Bash/Go TLS 同任务验证仍未执行。
5. 外部/设备资格仍受阻或开放：Actions 在线翻译凭据、具备 bidi 的终端、Windows 与移动终端。

逐项完整状态沿用 [第八轮验收账本](acceptance-ledger-round8-20261207.md)。用户已经签收 d036074 界面；这不替代上述业务、跨平台或外部依赖门槛。
