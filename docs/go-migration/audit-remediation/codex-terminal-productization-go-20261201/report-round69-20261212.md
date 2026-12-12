# Round69：针对性视觉修复、r69 真实重拍与 CI 全绿

日期：2026-12-12。产品提交 `f8eb96449`，候选 `r69`，SHA-256 `e1fe0b7e0d634366de2a114c2bcc1ff2d3ff81b9931fa0155b2ffc8ee0a0f625`。

**五项针对性问题关闭，remove-preview 独立目视未完成；整体 Goal 继续 NO_GO / OPEN。**

## 一、独立视觉发现与处理

Round68 独立 QA 实际逐张查看 18 张 PNG，初评 **12 PASS / 5 PARTIAL / 1 FAIL**：

- PASS：home-healthy、home-narrow、home-new、home-legacy、home-fault、remove-preview、port-preview、result-error、result-partial、result-cancel、home-en、home-ascii。
- PARTIAL：home-relay、users、add-user、result-ok、maintenance。
- FAIL：language，原因是波斯语在证据 PNG 中断裂错位、难辨认。

本轮产品修复：

1. relay 不适用分类在原有 muted 文本和路由阻断之外增加 `[x]`，无色终端也能识别。
2. 添加用户页删除重复的“用户名称”标签，只保留底部输入提示和 UUID 自动生成说明。
3. 用户页选择提示改为“先选择用户编号，再对该用户使用 S、C、U 或 R”，明确操作对象关系。
4. 维护首页首项改为“更新：状态 / 检查 / 确认后应用”，避免看起来像直接安装；子菜单仍保留三个完整操作。
5. 新增一个六语短词条，更新既有选择提示的六语译文；catalog 为 **1,111** 条，`translate_go.py --check` 通过。

r69 独立复核确认 home-relay、users、add-user、maintenance、result-ok **CLOSED**；未见新溢出或明显层级倒退。remove-preview 因图片内容服务拦截未能由该 Agent 目视，只核对了同一真实转录的完整文本，因此保持 **PARTIAL / 未独立目视**，不冒充 PASS。

## 二、波斯语 FAIL 的准确归因

`language.render.txt` 中逻辑文本完整为 `فارسی`，但旧证据渲染器按终端单元格逐字符绘制，未做阿拉伯文连写和 shaping，导致 PNG 断裂。Round67 的字符级字体回退解决了“方框缺字”，没有解决连写与阅读顺序。

因此当前结论是：**证据渲染器不能证明波斯语视觉质量，原生终端 RTL/shaping 也仍未实测**。不能把渲染器缺陷直接说成产品翻译损坏，也不能用该 PNG 宣称 RTL 验收通过。

## 三、真实运行与恢复

- r69 全仓 `go test ./... -count=1`、`go vet ./...`、`go test -race ./internal/host ./internal/runtime ./internal/change ./internal/cli` 全部通过。
- 真实 none/ws 容器完成两轮 r69 添加/删除，取得用户列表、输入页和删除预览；配置精确恢复 `6badccfd…84fb`，Xray active、`127.0.0.1:18128`。
- Reality 完成 `8443→18445` 的 **80×24** 成功结果页采集，再恢复 8443；配置精确恢复 `49cb9b46…6d64d`，Xray active。成功页“新端口客户端请求通过”来自该事务的真实菜单探针，本轮没有另跑第二个独立客户端。
- relay 首页使用真实只读 relay root 夹具验证 `[x]`，不是新一轮 relay 安装。
- 早期采集器等待错误确认文本导致一次添加流程超时，配置未变；随后用经过验证的逻辑文本等待重跑。另有一次维护页文件实际保存的是首页，已通过文本复核发现并重新进入 `6` 采集替换。
- 多轮 harness 关闭宿主进程后留下容器内闲置菜单进程，已精确清理并记录；正常退出和信号测试见 Round68。

## 四、18 屏与 CI

[Round69 矩阵](design-screen-matrix-round69.json)的 **18/18 原始 PTY 均来自同一 r69 候选**：

- 首轮重拍 home-relay、users、add-user、remove-preview、maintenance、result-ok。
- 随后补拍其余 home/language/port/error/partial/cancel 等 12 屏，完成统一候选覆盖；不再是 r65/r69 混合矩阵。
- 18/18 文件存在，显示宽度检查 0 溢出；这只是机器检查，不是设计签收。
- home-new/legacy 仍为发现/只读夹具，home-relay 为只读 relay root，不能据此扩大业务结论。

`f8eb96449` 的 **8 个可见 CI 运行全部 success**，包括 Test Install、stage、real-root、release qualification、preview、catalog 和 Privacy。Round67 记录的 `af9b82d87` Microsoft apt 403 失败及 release-gate failure 不删除、不改写。

### 统一 r69 后的最终视觉复核

独立 Agent 对统一后的 18 屏给出 **9 PASS / 1 FAIL / 8 NOT_VIEWED**：

- PASS：home-legacy、home-relay、users、add-user、result-error、result-partial、result-cancel、maintenance、home-ascii。
- FAIL：language，仅指波斯语证据图断裂难读，不断言翻译字节损坏。
- NOT_VIEWED：home-healthy、home-narrow、home-new、home-fault、remove-preview、port-preview、result-ok、home-en。图片查看路径被内容服务拦截，Agent 没有根据文本猜评。
- 结论：**暂不宜提交 owner 最终视觉接受**。记录见 [visual-review-round69-final.json](visual-review-round69-final.json)。

因此，“18/18 同候选重拍完成”只关闭证据来源统一性，不关闭视觉质量或 owner 验收。

## 五、仍未关闭

1. 统一 r69 18 屏的整体独立设计终审、remove-preview 独立目视、owner 最新视觉接受。
2. 原生波斯语 RTL/shaping、Windows/ConPTY、真实手机 SSH；证据渲染器需要可靠 shaping 或真实终端截图才能继续改善视觉证据。
3. 完整六语业务结果矩阵、剩余动态消息与在线 Actions 翻译。
4. 每一输入/确认/事务阶段的取消、EOF、Ctrl-C 与零写入；删除用户旧会话即时断开。
5. reality-balance primary/secondary 菜单增删、两后端轮询、SNI/非 TLS 隔离与真实客户端；TLS/WS 只读列表不能替代。
6. DNS/域名、其他传输、迁移、正向更新、多拓扑备份/恢复/失败回滚、公共 CA/证书轮换。
7. D2-07、D2-13 与正式 OPS 34 类重签。

## 六、证据

- [逐屏矩阵](design-screen-matrix-round69.json)
- [独立复核](visual-review-round69.json)
- [证据索引](evidence/round69-20261212/evidence-index.json)
- [布局检查](evidence/round69-20261212/gates/layout-check.json)
- [完整测试日志](evidence/round69-20261212/gates/go-test-all.log)
- [CI 原始列表](evidence/round69-20261212/ci-f8eb96449.json)
- [菜单覆盖](menu-coverage-round69.json)

未合并 main、未打 tag、未发布、未操作生产 VPS。
