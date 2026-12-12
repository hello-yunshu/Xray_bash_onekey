# Round28 独立视觉 QA 原始复核记录

复核方式：只读子 Agent，对照 `SCREEN_SPEC.md`、`screens.json`、Round28 既有 PTY/PNG 与 `ff6db2d` 旧 18 屏证据；未修改产品或证据，未运行新的真实业务操作。

范围限制：以下 `CURRENT_PASS` / `CURRENT_PARTIAL` 是对 Round28 当时既有最佳帧的判断，**不是对最终 `55c7e7635` / `8a26746f…` 的最终签收**。其中部分结论仅凭 render/PTY 文本；只有明确看过 PNG 的项目才可称为图像复核。

| ID | 判定 | 证据与差距 |
|---|---|---|
| home-healthy | CURRENT_PASS | 七类导航与真实摘要齐；zh 缺 Nginx 行的疑问需以最终帧重新核对。 |
| home-narrow | CURRENT_PASS | 40 列完整；页脚折行与局部底色偏重。 |
| home-new | NOT_RECHECKED | 仅有旧候选证据。 |
| home-legacy | NOT_RECHECKED | 仅有旧候选证据。 |
| home-fault | NOT_RECHECKED | 仅有旧候选证据。 |
| home-relay | NOT_RECHECKED | 仅有旧 supplemental relay 证据。 |
| users | CURRENT_PARTIAL | 凭据隐藏合格；多用户未选时 S/C/U/R 语义不清，缺节点上下文。 |
| add-user | CURRENT_PARTIAL | 输入、自动 UUID、取消合格；高级入口仍需核对。 |
| remove-preview | NOT_RECHECKED | Round28 其他任务的取消不能替代删除预览。 |
| port-preview | CURRENT_PASS | 真实 443→8443、拓扑与默认取消；通用说明偏多。 |
| result-ok | CURRENT_PASS | 真实校验、新端口探测及下一步。 |
| result-error | NOT_RECHECKED | 旧帧是“回滚待验证”，不能写成已验证回滚。 |
| result-partial | NOT_RECHECKED | 旧 supplemental 端口页不能由其他用户结果替代。 |
| result-cancel | CURRENT_PASS | 明确未写入并可返回用户页。 |
| maintenance | CURRENT_PASS | 任务分组与更新源状态；仍需最终候选复核。 |
| language | CURRENT_PARTIAL | 六语和当前项齐；未在选择前区分持久保存与 `--lang` 临时生效。 |
| home-en | CURRENT_PASS | 七类路由与状态完整。 |
| home-ascii | CURRENT_PARTIAL | ASCII/`[OK]` 合格，但 40×24 尺寸绑定不足。 |

合计：**7 CURRENT_PASS / 4 CURRENT_PARTIAL / 7 NOT_RECHECKED**。

QA 提出的五项主要改进：

1. 首页降噪：减弱大块底色、青色标题/编号、分隔线和多层页脚的竞争，状态与摘要保持更安静的层级。
2. 状态说人话且一致：减少 direct Nginx、调度器 `not-installed`、`3600 seconds`、job ID 和长段降级文本的机器感。
3. 先选用户再操作：未选对象时突出选择提示，并弱化 S/C/U/R。
4. 风险预览聚焦：端口页突出旧→新端口、拓扑、客户端影响和默认取消，把通用事务说明移入详情。
5. 结果页给下一步：区分已提交、已验证和未验证；备份校验等结果提供继续操作，而不只是返回。

主 Agent 已针对第 3 项和语言持久化说明做小范围修复；其他项没有被标记为关闭。最终候选的全尺寸矩阵和逐屏复核结果须另行记录，不得沿用本表的 7/4/7 作为最终数量。
