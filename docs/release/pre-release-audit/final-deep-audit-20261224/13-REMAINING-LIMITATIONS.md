# 13 — 剩余限制、未验证项与待裁决事项

## 1. 必须由人工/外部环境完成的最小事项

| ID | 级别 | 现状/影响 | 建议下一步 / 关闭标准 | 是否需用户裁决 |
|---|---|---|---|---|
| GATE-01（ABCH-H-01/DEF-D-001） | P1 门禁 | 仓库内 VM8 28/28、L0 83/83 绑定旧提交 `4be66828`；最终 HEAD `8f51de4c4` 未在真实 root/systemd 重跑。真实 root 安装/服务/通信未验证 | 将审计修复合并到候选 PR 后，在隔离真实 root+systemd VM（amd64，另 arm64 实机）重跑 F01–F28、P0 17/17、L0 83/83、Go real-root change acceptance；产物记录 commit+二进制 SHA256 | 否（授权后执行） |
| GATE-02（DEF-E-001） | P1 门禁 | 未在真实 Bash v3.3.7 存量主机执行端到端迁移与前后语义比对 | 构造/使用隔离旧版主机夹具做迁移、回滚、失败注入，验证配置/证书/UUID/端口/服务连续 | 否 |
| GATE-03（DEF-D-002） | P1 门禁 | 真实公网 ACME（HTTP-01/DNS-01/EAB）未实测 | 使用测试域名/本地 ACME 或隔离公网测试环境跑签发/续签/失败回滚；不触碰生产凭据 | 否 |
| GATE-04（DEF-F-001） | P1 外部 | 当前线上 `v2026.12.22.7918` 清单实测有效；但未来外部仓库持续正确签名不可由本仓保证 | 发布流水线持续监控/门禁；发布前再次验签最新 release manifest 与 SHA256SUMS | 否 |
| GATE-05 | P1 测试真实性 | 最终 HEAD 未推送，无 GitHub 写凭据，无法触发新 CI；历史 Actions SUCCESS 属于远端 `2a446f6dd` | 在最终候选分支推 PR，复跑全部关键 workflow 并保存 run/artifact 证据 | 用户/有权限者批准推送与 PR |
| ISSUE-01 | P2 待裁决 | Nginx 片段文件管理：Go 有 `xray nginx-files` CLI 但主菜单无入口，缺交互式 host/port/weight 引导与附加 iptables（N-01/N-03/N-17） | 用户决定接受 CLI-only 并增加菜单入口，或补引导向导/防火墙步骤 | 是 |
| ISSUE-02 | P2 待裁决 | F20（不再自动 apt 安装 fail2ban，提示先装）与 F25（不跑远端 tcp.sh，改显式 `--confirm` 事务式 sysctl）账本旧称批准，不在本轮 §0 授权 | 用户明确接受安全取舍，或改回兼容入口；矩阵记待裁决 | 是 |

## 2. 15 项 DESIGN_DIFFERENCE_PENDING（待用户书面裁决）

`C-169` Xray 安装器 URL；`C-256` 脚本发布包；`C-257` Xray 官方安装器路径；`C-315` Shell 版本配置同步；其余 11 项构建/发布/验证脚本分发差异（`C-316`–`C-338` 中未批准行）。这些多为运维/CI 资产不在 Go 运行时内，不影响已声明的核心能力，但在用户明确接受前保持待裁决，**阻塞 PRODUCTION GO**；RC 可仅在书面披露后给条件式结论。

## 3. 已批准、不重开

- **N11**：SNI Guard 默认值回填维持不做（`C-034`，`INTENTIONAL_DIFFERENCE`）。原裁决：`docs/release/pre-release-audit/13-REMAINING-LIMITATIONS.md` §6、`15-P2-P3-FINAL-DISPOSITIONS.md`；2026-12-22 用户确认按推荐方案维持不做。代码核对 `xray guard show/set` 覆盖 isolate/reject/decoy。
- **R11**：环境变量行为开关（33 行，`INTENTIONAL_DIFFERENCE`）由 Go `--root/--container/--json/--lang` 与显式环境变量替代；同一原裁决记录。其它历史自称批准不在本轮 §0 范围，未继承。

## 4. 已披露但非本次修复范围

- 性能对比 UNVERIFIED（10 号文档）。
- 全量 PTY/已安装态/多语言 RTL/窄列矩阵 UNVERIFIED（07 号文档）。
- 测试夹具端口不密闭（宿主 8080/10080）、F25 模拟内核、gap 记录计 PASS 风险（11 号文档）；真实宿主应复核。
- 备份恢复叠加合并、8 个固定清理候选（DEF-E-003）。
- 源码未注入 ldflags 时回退版本 `0.2.0-phase04`（DEF-F-003，P3）。
- 生产签名私钥、真实生产服务器、付费云、真实域名/CA 凭据本轮均未接触，按要求不构成本轮前置条件，但正式发布前必须单独审批。