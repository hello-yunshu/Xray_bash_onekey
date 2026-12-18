# Round61：结果页文案、ASCII/NO_COLOR 与高度补测

日期：2026-12-12。产品提交 `a740f4000`，候选 `r61`，SHA-256 `c0891a71d57c70752bdab5d43740728fa6991443f697ef61e4768654bf2404d1`。

**本轮发现并修复“COMMITTED 像业务成功”的文案问题；NO_COLOR 追加滚动缺陷由 Round62 继续修复。整体仍 NO_GO / OPEN。**

## 产品修复

独立 QA 指出，用户增删结果页首行绿色“Change committed / 变更已提交”容易被理解为业务成功，尽管下文有“客户端未验证”。本轮将首行改为：

- en：`Committed; verification incomplete`
- zh：`已提交；验证未完成`
- fr：`Validé ; vérification incomplète`
- fa：`ثبت شد؛ تأیید کامل نشده است`
- ru：`Выполнено; проверка не завершена`
- ko：`커밋됨; 검증 미완료`

首行 tone 从 success 改为 warning，保留 `Transaction state: COMMITTED`、配置已提交行和具体客户端/旧会话说明。catalog 仍为 1110 条，离线 i18n 检查通过。

## 真实 PTY 与业务执行

用户增删共 11 个最终结果帧：

- 六语 × 80×24 彩色；
- zh/en × 40×24 彩色；
- en × 80×24 ASCII；
- en × 80×24 NO_COLOR；
- en × 80×40 彩色。

每场均真实添加并删除 `r61*` 用户，核对删除专属译文。`gates/user-semantic-check.json` 为 11/11 PASS。

端口结果共 9 个场景（含恢复迁移）：

- partial：真实 none/ws `127.0.0.1`，ASCII 80×24、NO_COLOR 80×24、zh 80×40；
- ok：真实 direct Reality，ASCII 80×24、NO_COLOR 80×24、zh 80×40，新端口客户端成功；
- error：真实 `127.0.0.1:<new>` OUTPUT REJECT，客户端探测失败后事务回滚，en 40×24 NO_COLOR；
- 两次恢复迁移：Reality `18445→8443`、none/ws `18133→18128`。

`gates/layout-check.json` 记录 20 个最终帧、0 几何异常。全仓 `go test ./...`、`go vet ./...` 和指定包 race 通过，见 `gates/full-test-vet-race.log`。首次全仓误把远端临时同步目录 `r61-sync` 当作 Go package，移出仓库后重跑通过；该目录未提交。

## 被 Round62 取代的部分

Round61 的 NO_COLOR 帧暴露：`NO_COLOR` 同时关闭了屏幕控制，页面不清屏而追加；40×24 故障结果顶部残留上一页的链接/确认操作。因此：

- 彩色与 ASCII 帧仍可作为本轮真实证据；
- **Round61 NO_COLOR 结果不作为最终布局 PASS，仅保留为修复前对照**；
- 修复和重拍见 [Round62 报告](report-round62-20261212.md)。

## 最终状态与边界

Reality 配置恢复 `49cb9b46…6d64d`、监听 `*:8443`；none/ws 恢复 `6badccfd…84fb`、监听 `127.0.0.1:18128`；两服务 active，OUTPUT 无临时 REJECT，无 `r61*` 残留用户。

这不是六语 × 所有尺寸/模式的完整矩阵，也不是原生 RTL、Windows、手机或全部拓扑验收。波斯语仍只验证逻辑文案与网格，不证明 bidi/shaping。
