# 第十三轮增量验收报告 · 2026-12-07

## 结论

**完整 Goal 仍为 NO_GO / OPEN。** 本轮追踪并修复提交 `0854b88f0` CI 的 F13 失败，修正共享锁时序及拒绝路径 JSON 报告字段。最终源树版本通过真实 F13、目标 Go race/vet 和 Docker Phase E/F 回归。D2-07 ownership handoff 仍未建立，D2-08 Bash 活动服务恢复、D2-13 正向 Bash 更新对照、D2-14 迁移后的 Go 普通证书菜单/清理对照仍未闭合。

## CI 失败和产品修复

推送提交 `0854b88f02807d27d44ffadb7c76b8977f048e99` 后，绑定该 SHA 的 8 条 workflow 中 7 条成功；[Go production parity release qualification](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47748282251) 因 F13 `rejected manifests leave the tree unchanged` 失败。原因是新加的共享锁在 manifest 校验前创建 sandbox lock 文件。

修复将只读 manifest 校验、候选下载和基础版本判断放在锁之前；然后获取共享锁、重新读取当前版本并在锁内重新判断，之后才创建备份或替换文件。这样并发版本变化仍由锁内检查捕获，坏摘要/降级/无效 manifest 的普通拒绝路径不创建锁文件或改变根目录。测试新增拒绝后锁文件不存在的断言。

第二次真实 F13 复测还发现：若 action 仅在获取锁后设置，坏摘要 JSON 报告缺少 `action`，破坏版本比较夹具。现已在只读预检时设置该字段，并在锁内二次更新。此项用例没有被豁免或放宽。中间 **57/1** 失败记录保存在证据包 `attempts/`，最终 F13 **58/0**。

## 最终版本真实验证

- Ubuntu `.223` pinned `golang:1.27.4` 构建，候选 `idleleo` SHA-256：`5bca0bb2b9f1f966f74847d10dc90f7bd359fe19511f3256d8f7398b60b1cc53`。
- `go test -race -mod=vendor` 与 `go vet -mod=vendor`：`internal/componentupdate`、`internal/host`、`internal/schedule`、`internal/cli` 全部通过。
- 在一次性 Docker 中安装 Nginx 后运行完整 F13：**58 PASS / 0 FAIL**，覆盖组件更新、备份、健康失败回滚、摘要/降级/入口拒绝零写入、Go/Bash 版本比较。
- 在一次性 Docker/systemd/Xray 环境运行 Phase E/F：**24 PASS / 0 FAIL**。真实 Reality 客户端基线、GeoData 更新后、Xray 组件重装后及锁竞争拒写后均返回 HTTP 301 / 167 bytes；服务保持 active，锁竞争未改二进制或备份。
- 最终构建来源、脱敏日志、PTy、屏幕还原及 35 文件 SHA-256 索引见[共享锁回归复核包](evidence/business/component-update-lock-followup-20261207/final/README.md)。

## 尚未完成

1. **D2-07**：Go 端口变更仍被 Bash-owned config Guard 正确拒绝；没有受信签名的 Xray/Nginx 发布通道和完整定时 writer handoff；不得删除 Bash cron 或放宽 Guard。
2. **D2-08**：Bash 活动服务下恢复的 `Text file busy` 仍开放，停服条件路径不替代原缺陷修复。
3. **D2-13**：Bash 降级拒绝已验证，缺真实可安全应用的新版本及 Bash/Go 同任务 apply 对照。
4. **D2-14**：续期、CA 失败保留和 TLS/WS 数据面有增量证据；迁移后 Go 普通菜单/证书安全清理同根对照仍缺。
5. **环境项**：在线 Actions 翻译凭据、原生 bidi、Windows 与手机 SSH 终端仍开放或受环境阻断。

本轮没有合并主线、打 tag、正式发布或触碰生产 VPS。完整账本见[第十三轮账本](acceptance-ledger-round13-20261207.md)。新提交推送后仍须按新 SHA 读取所有 workflow；不得沿用 `0854b88f0` 的结果。
