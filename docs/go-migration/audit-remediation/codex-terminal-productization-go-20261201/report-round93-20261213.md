# Round93：端口失败建议按阶段、回滚状态和冲突类型分流

日期：2026-12-13。

产品提交 `a046458374121eca01a0c3fcb4b21403a209523f`，候选 `idleleo-r93c` SHA-256 `30f923917da79766479b837e120fbdab812d32122fac63cd673651d25a8dd60f`。catalog **1,292** 条，137 源消息扫描通过；最终产品 SHA 的 **7/7 PR 检查及 push Privacy Guard 全部 success**。

**结论：端口失败页不再对所有失败笼统建议“换端口”。真实 `failurePoint` 被提取到结果模型，握手、Nginx/Xray、事务阶段分别给出下一步；reserved、busy、管理权、恢复未证实和已验证回滚各有优先级。全仓 Go 门禁通过，六语七组组件 PTY 与独立审查复核通过。未进行新的真实端口故障注入或数据面 E2E，整体 Goal 仍 NO_GO / OPEN。**

## 实际修正

- 主结果页显示稳定阶段说明，不再重复裸 `reality-handshake`；原始 probe、备份路径和 IP 仍只在既有“详细诊断”中保留，不在主页展开。
- `reality-handshake`：只有 `ROLLED_BACK + rollbackOK` 才提示检查 DNS、防火墙/安全组、监听和客户端探测；其他状态优先要求验证回滚/服务，不暗示换端口即可修复。
- `nginx-test/reload`、`xray-test/restart`：先检查对应服务与配置；事务/备份/写入阶段先检查事务、备份和当前配置。
- 建议优先级明确为 ownership → reserved → busy → recovery unverified → stage。reserved 保持“选择其他端口”，busy 使用独立的端口占用处理建议，不再被阶段建议覆盖。
- 已验证事务回滚使用“检查服务与数据面”，不再同时出现“回滚已验证”和“回滚状态未知”的矛盾文案。
- apply 路径的 reserved 分支先调用 `deploy.EditRollbackStatus`：只有未进入回滚时才按普通失败处理；一旦进入回滚，`ROLLED_BACK` 或 `RECOVERY_REQUIRED` 不被 reserved 覆盖。`nil` 错误的非零退出仍保守视为恢复未知，没有全局放松为“未提交”。

## 验证与边界

`r93c` 通过 gofmt、全量 `go test ./... -count=1`、`go vet ./...`、CLI race、catalog check 和 137 源扫描。新增测试覆盖阶段映射、未知阶段、reserved/busy 优先级、恢复优先、已验证 reality/事务回滚、六语 40 列主页文案及原始 IP/路径不出现在主页。

独立审查最初提出两个 MAJOR（reserved 覆盖恢复状态、reserved/busy 优先级）和回滚文案矛盾等 MINOR；修复后逐项复核 **CLOSED**，限定范围无新 BLOCKER/MAJOR。审查为静态只读，未运行测试。

真实 PTY 证据使用**临时组件测试程序**调用同一个 `menuNewPortResult` 与 `menuShowPublicPortResult`，输入明确为 `failurePoint=reality-handshake`、`state=ROLLED_BACK`、`realityRollbackProbe=ok` 的受控报告。覆盖 zh 80×24、zh 40×24、en/fr/fa/ru/ko 80×24，均 rc=0。文件名和本报告均标注 `failure-fixture`，**不是生产 CLI 的真实故障注入，也不是新的客户端数据面证明**。真实端口成功、旧/新端口探测和回滚业务仍以 Round77–81 等既有证据为准。

真实 apply 中 reserved/busy 与恢复状态同时出现的组合尚未动态复现；本次通过调用链审查和单元条件覆盖，不能声称已完成该故障注入。详情页继续保留技术备份/probe 字段供恢复审查，本轮没有把它宣称为全页脱敏。

完整端口拓扑、真实失败回滚、六语全矩阵、其他报告、18 屏 owner、secondary、全拓扑、旧会话、原生终端、在线翻译和 OPS 继续 OPEN。整体 **NO_GO / OPEN**。
