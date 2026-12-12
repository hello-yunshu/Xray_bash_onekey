# 第十二轮增量验收报告 · 2026-12-07

## 结论

**整体仍为 NO_GO / OPEN。** 本轮修复了 Go 手动 Xray/Nginx 组件替换未使用共享事务锁的问题，并在 Ubuntu `.223` 的一次性 Docker/systemd/Xray 节点进行了完整真实回归。D2-07 的 Bash-owned 端口变更依旧由 Guard 正确拒写；本轮加固不解除所有权门禁，也不等同于 Bash→Go 完整 handoff。D2-14 的证书清理比较仍依赖该 handoff，因此未关闭。

## 本轮产品改动和验证

- `componentupdate.Apply` 在加载 manifest 前获取项目共享 `UpdateLock`，并持有到组件替换、健康检查和服务重启结束；竞争写入时返回可识别的锁错误，未触碰组件和备份目录。
- 新增实际锁占用负例；Go Component 菜单显示 `another change transaction holds the lock`，Xray 二进制 SHA-256 不变、备份计数不变、服务 active，Reality 客户端保持 HTTP 301 / 167 字节。
- 使用真实 Go 二进制、Xray 26.11.9、systemd 容器运行完整 Phase E/F 回归，**24 PASS / 0 FAIL**：GeoData 刷新与坏摘要拒绝、Xray 组件更新及备份、锁竞争拒写、组件坏摘要拒绝、降级拒绝。所有运行后客户端数据面均返回 HTTP 301 / 167 字节。
- 在 pinned Go 1.27.4 容器中，对 `componentupdate`、`host`、`schedule`、`cli` 运行 `go test -race` 和 `go vet`，全部通过。完整构建来源、实际 PTY、原始日志、失败断言及成功复跑记录见[共享锁实测证据包](evidence/business/component-update-lock-20261207/README.md)。

首次运行的唯一失败是测试脚本匹配了错误的锁错误英文短语；实际 PTY 已显示正确锁拒绝，且服务、二进制、备份与客户端均符合安全后置条件。该运行没有被删除，修正断言后由新容器复跑为 24/0。

## D2-07 为什么仍未通过

Go 手动组件替换现已串行化，但移交给 Go 的完整自动更新责任仍未建立：Xray/Nginx 组件缺少独立受信发布通道，`schedule.auto-update` 只更新 Go 管理器；迁移仍保留 Bash Xray/Nginx 更新 cron。独立源码审查确认当前 `componentupdate` manifest 仅校验 HTTPS/大小/SHA-256，没有 Ed25519 验签；该能力也没有自动任务配置。直接删除 Bash cron 或放宽 Guard 会丢失更新覆盖或引入竞态，因此不做。

D2-07 仍然是 Go 端口修改在 Bash-owned 配置上被 Guard 拒绝；D2-14 的 Bash-owned 安装迁移后 Go 证书菜单/安全清理同根对照不可执行，直到安全 ownership handoff 建立。新增共享锁解决的是 Go 内部组件写入竞态，不改变这两项判定。

## 其它开放项

- **D2-08**：冻结 Bash 在活动服务下恢复仍有 `Text file busy`；Go 备份/恢复证据不替代 Bash 路径或未经批准的差异。
- **D2-13**：无安全可用的真实较新版本，正向 Bash 更新与 Bash/Go apply 对照仍缺。
- **六语/终端环境**：在线 Actions 翻译凭据缺失；原生 bidi、Windows 与手机 SSH 终端仍不可实测。
- **视觉**：负责人已接受 d036074 界面；18 屏仍为 17 PASS / 1 PARTIAL（原生 bidi）。

完整历史账本见[第十二轮验收账本](acceptance-ledger-round12-20261207.md)；各子 Agent 的只读审计范围见[工作记录](agent-handoffs.md)。

本轮开始于授权分支 `work/go-hardening-parity-20261119`、HEAD `a38b96def7c0998213d5f1482de857e85346899f`。产品代码、测试和本报告提交后，必须对最终推送 SHA 重新读取所有 CI；不能沿用此前绿色结果。没有合并主线、打 tag、正式发布或操作生产 VPS。
