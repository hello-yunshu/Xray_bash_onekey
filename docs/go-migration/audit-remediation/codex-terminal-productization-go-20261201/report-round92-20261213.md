# Round92：用户页先选对象再显示动作，修复大写快捷键回归

日期：2026-12-13。

产品提交 `f38c850bcb643a55294869d2a80a2a9a0643a5ef`，候选 `idleleo-r92c` SHA-256 `bfb3fcb0041b2040d8466f3bf69eb15f373ced7f564de0437981787a75baaf81`。catalog **1,284** 条，137 源消息扫描通过。

**结论：多用户工作区未选时只显示 `A 添加` 和“输入编号”提示；选中后才展开 S/C/U/R 与“已选对象”。单用户继续自动选中。真实单用户、隔离多用户中英文 80×24 和中文 40×24 流程通过。独立审查发现的大写输入失效已修复并复核关闭。未执行真实分享、UUID 或删除变更；整体 Goal 仍 NO_GO / OPEN。**

## 实际改善

- 未选多用户不再显示一排置灰的 S/C/U/R，也不再重复“先选择再使用 S/C/U/R”的长提示；只保留添加与编号输入。
- 选择后显示 `已选：<用户>`、列表 `▸` 和该对象的分享、二维码、UUID、移除动作；主用户的移除仍显示“受保护”。
- 动作继续把当前 `users[selected].DisplayName` 传给原 `menuUsersShare` / `menuUserChange`，没有新增第二套用户管理逻辑，也没有绕过确认或 primary 保护。
- 非交互 `menuRenderUsers` 同步补齐选择提示、已选状态、列表光标和 primary 保护，避免静态/追加流与交互页语义不一致。
- 新增六语 `menu.users.chooseObject`。旧 `selectFirst` 保留给帮助等既有上下文。

## 审查驱动的修复

独立只读审查最初发现一个 **MAJOR**：合并动作分支后，外层按小写分发，内层却使用原始大小写，导致界面标示的大写 `S/C/U/R` 进入分支后不执行。已在 switch 前统一 `ToLower(TrimSpace)`，并把主用户拦截测试改为大写 `R`、未选分享测试改为大写 `S`。

同时修复：非交互单用户 R 不检查 primary、非交互页缺少选择/已选信息、测试用未格式化 `Selected:` 译文导致的弱断言，以及波斯语新提示的重复谓语。复核确认原 MAJOR 和相关 MINOR **CLOSED**，未见新的 BLOCKER/MAJOR。审查仍指出选中后各动作的目标用户名、刷新缩短和完整六语尺寸矩阵缺少动态覆盖，这些边界继续保留。

## 验证与真实状态

`r92c` 通过 gofmt、全量 `go test ./... -count=1`、`go vet ./...`、`CGO_ENABLED=1 go test -race ./internal/cli -count=1` 和 catalog check。

真实 PTY：

| 环境 | 画面/流程 | 结果 |
|---|---|---|
| `idleleo-r34-visual` 真实配置，1 个用户 | zh 80×24 自动选中、动作栏、干净退出 | PASS |
| 同一容器 `/tmp/r92-root` 一次性双用户副本 | zh/en 80×24 未选、大写 R 零 dispatch、选择后动作、干净退出 | PASS |
| 同一多用户副本 | zh 40×24 同流程 | PASS |

多用户副本只复制真实配置和 metadata、添加第二个测试 client，并同步副本 metadata SHA；没有修改真实 `/etc` 用户。采集后删除副本，真实配置 SHA 前后均为 `49cb9b46abd07d630ab1b527ea9928d4e2ab92e51b28bfc1bf2c9fc956e6d64d`，且不含 `r92-second`。

证据含 10 张实际 ANSI 渲染 PNG、10 份对应文本及各阶段脱敏 transcript。邮箱经既有 sanitizer 替换为 `user-00001`，UUID 被移除；设计样例没有混入真实截图。多用户图明确属于 disposable fixture，不能称为真实新增用户 E2E。

## 未关闭边界

本轮没有实际执行分享主机输入、二维码输出、UUID 更新或用户删除；这些动作的事务/取消/恢复证据仍主要来自既有轮次和单元测试。选中后目标用户名、数据刷新缩短的专门动态测试、六语全矩阵和更多高度仍需补。端口失败原因化建议、其他原始报告、18 屏 owner、secondary、全拓扑、旧会话、原生终端、在线翻译、真实业务写入与 OPS 继续 OPEN。整体 **NO_GO / OPEN**。
