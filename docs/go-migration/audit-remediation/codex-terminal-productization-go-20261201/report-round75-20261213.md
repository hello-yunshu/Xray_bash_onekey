# Round75：balance 结果警告六语化

日期：2026-12-13。产品提交 `83d4872bfbab53d066688af67c6fe17142709ccd`。

**结论：balance 添加/删除结果页的两条已知英文核心警告已在菜单展示层完成六语映射；未知诊断仍原样保留。`83d4872bf` 8/8 可见 CI success。整体 Goal 仍 NO_GO / OPEN。**

## 修复内容

Round72 的真实中文菜单结果页仍直接显示：

- `no liveness probe was run; nginx removes a dead backend passively...`
- `managed nginx service is not managed on this root; reload skipped...`

本轮没有修改核心 CLI/JSON 的稳定英文警告，而是在 `menuNetworkWarningText` 展示边界识别这两条固定文本：

- 未执行后端连通性探测、连续失败后由 Nginx 被动摘除；
- 当前 root 不管理 Nginx 服务、已跳过重载，需检查配置后手动重载。

新增 `menu.network.balance.warning.noProbe` 与 `menu.network.balance.warning.reloadSkipped`，zh/en/fr/fa/ru/ko 均有翻译，catalog **1,113** 条。未知外部诊断不做猜测性翻译，继续原文显示。没有改变业务事务、参数、JSON schema 或退出码。

## 验证

1. 六个语言逐一调用完整 `menuNetworkShowResult`，注入两条已知警告和一条未知诊断；确认已知英文原句不泄漏、本地化文本经去空白后完整出现、未知诊断保留。
2. 单独验证 helper 对六种语言均返回非空 catalog 文本。
3. `go test ./... -count=1`、`go vet ./...`、`go test -race ./internal/cli` 通过。
4. `translate_go.py --check` 通过；干净 Git worktree 中 `check_go_user_messages.py` 对 **131** 个产品 Go 源通过。
5. `83d4872bf` 的 parity stage、production parity/release qualification、real-root、Test Install、CLI catalog、preview、Privacy 共 8 项可见运行全部 success。

## 采集事故与边界

尝试在 r49 的临时 root 重拍真实添加结果时，初始化脚本多次覆盖 runtime SHA、遗漏 Xray 目录，随后又发现菜单快照仍不可用。采集停留在 balance 家族页，**没有进入 host/port 输入，更没有执行添加**。这些帧以 `harness-did-not-reach-add` 命名保留，未计为产品通过或失败证据。最终结论来自完整结果渲染函数的六语测试、Go 门禁和真实 core 既有证据，不把这次失败采集写成真实 PTY 成功。

本轮只关闭两条已知警告的展示缺口，不代表 doctor/service/stats/ops 等全部动态报告已完成六语化，也不等于在线 Actions 翻译已经运行。新词条为 unreviewed，继续走现有翻译审查体系。

## 证据

- [最终定向测试与 catalog](evidence/round75-20261213/gates/final-targeted.log)
- [全量 Go 测试/vet/race](evidence/round75-20261213/gates/go-all-pre-catalog-reorder.log)
- [用户消息扫描](evidence/round75-20261213/gates/user-message-scan.txt)
- [失败采集说明](evidence/round75-20261213/pty/)
- CI：`83d4872bf` 8/8 success。

未合并 main、未打 tag、未发布、未操作生产 VPS。
