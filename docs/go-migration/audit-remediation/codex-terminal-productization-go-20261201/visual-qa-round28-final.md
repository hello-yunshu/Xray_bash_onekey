# Round28 最终独立视觉 QA 复核

复核方式：独立只读子 Agent，对照 `SCREEN_SPEC.md`、`screens.json`、既有报告及远端真实 PTY/PNG。未运行新的业务写操作，未修改产品代码。部分 PNG 读取被内容检查拦截，因此这些项只按 render/日志判定，不冒充目视图片。

## 结论

**11 PASS / 5 PARTIAL / 2 REUSED / 0 NOT_VERIFIED。**

| ID | 判定 | 证据方式 |
|---|---|---|
| home-healthy | PASS | 文本 |
| home-narrow | PASS | PNG |
| home-new | PASS | PNG |
| home-legacy | PASS | PNG |
| home-fault | PARTIAL | 文本 |
| home-relay | REUSED（旧 `ff6db2d`） | 旧 PNG，非最终候选 |
| users | PARTIAL | PNG |
| add-user | PARTIAL | 文本 |
| remove-preview | PARTIAL | PNG |
| port-preview | PASS | 文本 |
| result-ok | PASS | 文本 |
| result-error | PARTIAL | PNG |
| result-partial | REUSED（旧 `ff6db2d`） | 旧 PNG，非最终候选 |
| result-cancel | PASS | 文本 |
| maintenance | PASS | 文本 |
| language | PASS | PNG |
| home-en | PASS | 文本 |
| home-ascii | PASS | PNG |

该结论不宣布整体 Goal 通过。288/288 是 216 个非确认场景加 72 个最终确认帧的合并语义/渲染检查，不等于 18 屏视觉全 PASS。

## 仍未关闭的产品问题

1. 低高度删除确认保留了目标、入站、删除影响和默认 No，但按设计完整风险语义，仍缺“其他用户/shared short ID 不变”和既有会话影响的可见说明；这些目前只在全高度页面完整显示。
2. `result-error` 显示“回滚请求已发出但未验证/待恢复验证”，不能写成已验证回滚。
3. 用户页仍缺明确节点上下文；添加用户页的高级 UUID 入口未获独立确认。
4. relay 与 result-partial 没有最终候选帧，只能保留历史复用。
5. 首页灰底、横线和长预览说明墙仍显繁杂；波斯语原生塑形、Windows Terminal、手机 SSH 未验证。

## 隐私发现与更正

QA 发现 `final-bdaaad207/screenshots/users-selected-r28-80x24.png` 仍含未脱敏测试邮箱（本记录不复述原值）。该图错误取自更早的 `84e43525` 候选，且不在已扫描的压缩 PTY/render 包中；此前“所有精选 PNG 均已脱敏”的声明因此不成立。

主 Agent 已用 `602ec568f` 同一用户任务页的脱敏 PNG 替换：页面显示 `<user>`，并含主用户保护说明；对应 render 无邮箱。其余精选 PNG 的 render 邮箱扫描为 0。当前 Round28 最终精选包已移除该未脱敏图片，但仓库其他早期审计日志也存在同一安装器默认账户文本；本轮没有批量改写全部历史证据，不能声称全仓历史已清零。已推送历史提交中的旧 PNG 同样不能通过普通新增提交消除，如需彻底清理 Git 历史必须另行获得授权；本轮不擅自重写已推送分支。

后续若继续关闭视觉项，优先级是：完整且紧凑的删除风险语义、节点上下文、最终 relay/partial 帧、真实已验证回滚证据、首页/预览降噪，然后再申请负责人最终目视签收。
