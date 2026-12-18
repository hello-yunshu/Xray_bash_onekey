# Round48：result-partial 六语 120×24 宽屏矩阵

日期：2026-12-12。候选 `c988c838…`，对应提交 `7709a08d3` 代码树。

在独立 `idleleo-r43-partial`（none/ws loopback）逐语言真实提交端口变更，采集六种语言的 120×24 结果页。全部使用完整标题与指导句，无未解析 key 或纵向溢出。

| 语言 | 端口变化 | 截图 |
|---|---|---|
| en | 18103 → 18104 | [PNG](evidence/round48-20261212/screenshots/port-partial-result-en-120x24.png) |
| zh | 18104 → 18105 | [PNG](evidence/round48-20261212/screenshots/port-partial-result-zh-120x24.png) |
| fr | 18105 → 18106 | [PNG](evidence/round48-20261212/screenshots/port-partial-result-fr-120x24.png) |
| fa | 18106 → 18107 | [PNG](evidence/round48-20261212/screenshots/port-partial-result-fa-120x24.png) |
| ru | 18107 → 18108 | [PNG](evidence/round48-20261212/screenshots/port-partial-result-ru-120x24.png) |
| ko | 18108 → 18109 | [PNG](evidence/round48-20261212/screenshots/port-partial-result-ko-120x24.png) |

每页均明确配置已提交、配置校验通过、Xray active、客户端未验证及无探测结论。最终 Xray active，监听 `127.0.0.1:18109`。波斯语仍不据此宣称原生 RTL shaping。

至此 result-partial 有六语 80×24、40×24、120×24 真实证据；result-error 仍只有中英文 80×24，其六语与尺寸矩阵、ASCII/RTL 和 owner 签收继续开放。整体 Goal 仍 **NO_GO / OPEN**。
