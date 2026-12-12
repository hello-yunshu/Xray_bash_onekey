# Round60：六语 UUID 暂存页与删除结果 80/40 矩阵

日期：2026-12-12。候选 `r56b`，SHA-256 `afce7dd5d1fee7cb98665165d4f858f16f5c71bbce08e9642a4350b370fdda7d`。

**24/24 份最终屏完成真实采集、渲染和分类语义检查；配置精确恢复。整体 Goal 仍 NO_GO / OPEN。**

## 真实业务流程

在一次性 `idleleo-r43-partial`（none/ws，`127.0.0.1:18128`）中，对六种语言分别执行 80×24 和 40×24：

1. 添加 `r60<lang><cols>`，进入确认页和高级 UUID 页。
2. 输入固定测试 UUID，返回确认页，再次进入高级页，确认“已暂存自定义 UUID”且最终页面不显示完整 UUID。
3. 选择 `0` 返回，确认暂存值保留；再明确选择 `1`，通过既有 Go 事务真实添加。
4. 返回用户分类和列表，按实际编号选择该测试用户，进入删除预览并确认删除。
5. 删除结果必须包含 `menu.result.verify.removed` 与 `menu.result.nextStep.remove` 的对应译文，并核对目标用户名。

每语/尺寸均有完整流程记录；`flow-results.json` 记录 12 个流程组合。最终只选取每轮的高级暂存页和删除结果页作为 24 份正式屏，其他添加/确认/列表/预览记录保留在 `flow-pty/`。

## 门禁与最终状态

- `gates/layout-check.json`：24 张 PNG，0 几何异常。
- `gates/visible-semantic-check.json`：24 屏、0 失败。完整译文在逻辑输出流核对；非波斯语同时核对最终 VT 文本；波斯语不把视觉 cell 顺序误当逻辑阅读顺序。
- 删除结果核对目标对象；UUID 暂存页核对完整测试 UUID 未出现在最终可见屏；未解析的 `menu.*` key 为 0。
- 最终 Xray active；配置 SHA-256 为 `6badccfd30e5c002a8f87efbbc6624dce7cee3f1d0dbf8ba009215063d6c84fb`，与本轮前基线一致；没有 `r60*` 残留用户。
- 采集器关闭 PTY 后留下的两个空闲测试菜单进程已按 PID 精确结束，清理后候选菜单进程为 0；未重启或修改 Xray 来“清理”进程。

## 采集器事故与限制

早期脚本出现过重复返回 `0`、按原始字节位置截断 Unicode 文本、40 列连续译文等待，以及一次韩语会话等待超时。相关失败原始记录保存在 `harness-failures/`，不计入 24 个通过屏；修正后中文/韩文等均重新执行完整添加和删除。曾有一个测试用户在导航误判后由明确列表编号删除，未直接编辑配置。

这些事故不证明产品存在对应缺陷，也不证明所有取消、EOF、Ctrl-C、事务中断或旧会话行为均已覆盖。波斯语仍是逻辑文本和网格证据，不是原生 bidi/shaping 验收；24 行以外高度、ASCII/NO_COLOR 和真实 Windows/移动终端继续开放。

## 证据入口

`evidence/round60-20261212/`：`pty/`、`sanitized/`、`rendered/`、`screenshots/`、`flow-pty/`、`gates/`、`harness-failures/` 和 `SHA256SUMS`。本轮没有新产品代码或新提交。
