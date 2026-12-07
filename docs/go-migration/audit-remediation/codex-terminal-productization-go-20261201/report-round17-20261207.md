# 第十七轮增量验收裁定 · 2026-12-07

## 结论

**完整 Goal 继续 NO_GO / OPEN。** 本轮没有改产品源码。复核现有真实 Bash/Go 备份恢复同任务序列后，D2-08 可从“缺少固定历史 Bash 与 Go 对照”提升为**比较项 PASS：Go 在冻结 Bash 的活跃服务恢复失败场景中完成了迁移后的事务恢复，且有更强的数据面证据**。冻结 Bash 的失败记录仍保留；当前分支 Bash 后续 `--remove-destination` 修复也有独立运行证据，未拿后续代码覆盖历史失败。

用户已明确接受 `d036074` 的当前终端界面；`visual-review-d036074-20261207.md` 和 Round16 账本已有记录。本轮不重复登记。

## D2-08 证据复核

复核目录：[`bash-go-task-comparison-20261207/clean-sequence`](evidence/business/bash-go-task-comparison-20261207/clean-sequence/README.md)。该记录按冻结 Bash v3.3.6 → Go 迁移 PREPARED/VALIDATED/COMMITTED 的实际顺序，在 Ubuntu `.223` 一次性 Docker/systemd 容器和 Xray 26.11.9 上运行，并保持同一测试任务序列。

- 冻结 Bash 菜单成功创建备份；在 Xray active 时恢复，真实菜单报告 `Text file busy`/失败。恢复只部分写回配置，Xray 仍 active 且配置检查为 0，但不能当作完整恢复，也没有为这个失败分支声称客户端可用。
- Go 迁移并激活后，菜单创建并验证六文件归档；添加测试用户后预览并执行恢复，另建恢复前备份，用户数回到 1，Xray active、配置检查为 0；迁移后真实 Reality 客户端请求返回 HTTP 301、167 字节。
- 两级 `SHA256SUMS` 本轮复核均逐项通过；摘要和逐项事实位于 `logs/task-comparison-clean-summary.json`。未重跑业务操作，也未修改或删除原始失败。
- 当前开发分支 Bash 使用 `cp -a --remove-destination` 的活跃服务恢复单独实测也通过，见 [`bash-restore-active-current-20261207`](evidence/business/bash-restore-active-current-20261207/README.md)。这证明后续 Bash 修复有效，不改变冻结 v3.3.6 的历史对照结果。

据此，D2-08 的目标是比较 Go 独立管理入口与固定历史 Bash 的备份/恢复任务；现有证据已证明 Go 完成了任务并补足恢复后的客户端数据面，而冻结 Bash 当时未完成恢复。判定只覆盖该恢复任务及该真实夹具，不传播为全部任务或整体 PASS。

## 仍未完成

1. **D2-07**：端口更改与 Bash-owned writer handoff 仍被 Guard 正确阻止。签名组件通道目前是手动更新；缺双组件签名目录、按日调度/重试保持、显式无人值守授权、可恢复 cron handoff 和真实较新官方制品验证。自动更新及证书 Bash cron 继续保留。
2. **D2-13**：冻结 Bash 的降级拒绝已通过，但缺真实较新安全 Xray 上游版本下的正向更新及 Bash/Go apply 对照。不能用伪造版本或测试私钥替代正式更新资格。
3. **D2-14**：证书状态/清理与真实生命周期分别有证据；Bash-owned root 迁移后的 Go 普通菜单和清理同根对照仍缺。不得因共享锁将其判为单一 writer handoff。
4. 外部项：Actions 在线翻译需要组织密钥；原生 bidi 终端、Windows/PuTTY、手机 SSH 缺可执行运行环境。

完整验收仍为 **NO_GO / OPEN**。没有更改 Go ownership Guard、验收口径、冻结 Bash 代码或外部发布状态；没有合并主线、打 tag、发布或操作生产 VPS。
