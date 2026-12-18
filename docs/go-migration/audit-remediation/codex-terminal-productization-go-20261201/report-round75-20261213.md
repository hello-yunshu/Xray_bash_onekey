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

## 后续 CI 证据分类修正

证据提交 `ad930f60c` 的 Test Install / security-regression 曾失败：ANSI 门禁把上述两份不含 `.pty.log` 后缀的原始采集帧归为 `production-output-risk`，共报告 150 项；没有修改扫描器或豁免规则。Round76 将两份文件原样改名为 `harness-did-not-reach-add.en.pty.log` 与 `harness-did-not-reach-add.zh.pty.log`，保留全部终端控制序列，并同步更新本报告、覆盖清单和 SHA256SUMS。

本地同一颜色回归随后为 **101 passed / 0 failed**，ANSI 盘点为 `production-risk=0`；证据卫生检查 0 findings。`ad930f60c` 的失败记录继续保留，不改写成该提交 8/8 通过；修正后的最终 CI 以新 HEAD 实时结果为准。

## 证据

- [最终定向测试与 catalog](evidence/round75-20261213/gates/final-targeted.log)
- [全量 Go 测试/vet/race](evidence/round75-20261213/gates/go-all-pre-catalog-reorder.log)
- [用户消息扫描](evidence/round75-20261213/gates/user-message-scan.txt)
- [失败采集说明](evidence/round75-20261213/pty/)
- [Round76 颜色门禁复跑](evidence/round76-20261213/gates/color-output.log)
- [Round76 证据卫生](evidence/round76-20261213/gates/evidence-hygiene.txt)
- CI：`83d4872bf` 8/8 success；`ad930f60c` 的 Test Install 因上述证据命名失败，已由 Round76 修正，最终以新 HEAD 为准。

未合并 main、未打 tag、未发布、未操作生产 VPS。
