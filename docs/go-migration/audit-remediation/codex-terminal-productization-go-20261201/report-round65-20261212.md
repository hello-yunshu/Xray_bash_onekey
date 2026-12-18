# Round65：长本地化标题在 40 列正确换行

日期：2026-12-12。产品提交 `bbc385cc7`，候选 `r65`，SHA-256 `212f2cf9ca34b9b61a4ee8aca88e2ef978a8d97ff2b07a3cc05daf1b3bf6f2a0`。

**独立审查发现的法文 UUID 结果标题越界已修复。整体 Goal 仍 NO_GO / OPEN。**

## 问题与修复

法文 `Modifier les identifiants de l’utilisateur` 加两列缩进后约 44 个显示列，而页面标题此前不换行，40 列终端会发生横向裁切/溢出。独立审查同时指出旧测试只检查删除页 `NeedsScroll`，没有逐行测宽。

现在页面标题与面包屑和其他内容行一样按终端宽度换行，续行保持标题样式；没有缩短或删除翻译语义。新增 `TestUserMutationResultTitlesAndRowsFit40Columns` 覆盖：

- add / remove / UUID 三类结果；
- zh / en / fr / fa / ru / ko；
- 40×24；
- 不出现 `NeedsScroll`；
- 每一行（去除 ANSI 后）显示宽度不超过 40；
- 首行“已提交；验证未完成”和操作对应的下一步文案仍存在。

18/18 子测试通过。`r65` 全仓 `go test ./...`、`go vet ./...` 和 host/runtime/change/cli race 通过，见 `gates/full-test-vet-race.log`。

## 证据边界

`fr-uuid-result-40x24` 是由临时 Go 测试调用真实 `menuUserMutationResultPage` 和渲染器生成的 render-harness 画面，**没有执行真实 UUID 轮换**。输出仅做 CRLF 规范化以便 VT 重建；原始产品文本未改。临时测试文件已从远端工作树删除。真实 add/remove 流程已由 Round60/61/63/64 的 PTY 覆盖，不能把这张 UUID 图当成凭据变更事务证据。

同时更正两处记录：Round63 的 curl 2 是无效新连接命令，已标为失败 harness 尝试；有效补测为 `post-delete-new-connection.json` 的 curl 52。Round62 明确 ASCII 独立模式只替换字符，“ASCII 零 ESC”证据同时使用了 NO_COLOR 和 TERM=dumb。

## 入口

`evidence/round65-20261212/`：法文 40 列渲染、宽度门禁、候选哈希、全量测试日志和 SHA256SUMS。
