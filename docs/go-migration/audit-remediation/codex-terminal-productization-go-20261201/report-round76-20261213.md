# Round76：证据分类修复与 balance 错误原因六语化

日期：2026-12-13。证据修复 `aa9ba72ca`，初版产品提交 `8566f0645`，独立审查后的参数修复 `97fa1913f`。最终产品候选 `/tmp/idleleo-r76b` SHA-256 `9ac38f95c3b98fc00d9c226fce41761105e9e2581cc1321167e906d877e71c9d`。

**结论：Round75 的 Test Install 证据分类失败已修复，`aa9ba72ca` 8/8 CI success；`8566f0645` 的 8 个可见运行全部 success。12 类 balance 稳定错误已在菜单展示层六语化。独立审查发现数字主机被误判为 `%s` 的 int 参数及 `%q` 二次转义风险，`97fa1913f` 已修复并补回归，r76b 全量门禁和真实六语 PTY 通过。`97fa1913f` 的 8 个可见 CI 运行全部 success。整体 Goal 仍 NO_GO / OPEN。**

## 一、CI 失败的真实原因与修复

`ad930f60c` 的 Test Install / security-regression 报告 150 项 `production-output-risk`，全部来自 Round75 两份原始 PTY 帧。它们是终端输出，却使用普通 `.log` 后缀，未被扫描器识别为 `terminal-evidence`。

本轮只把文件改名为：

- `harness-did-not-reach-add.en.pty.log`
- `harness-did-not-reach-add.zh.pty.log`

逐字节哈希与 HEAD 原文件一致，未删除控制序列、未修改扫描器、未增加豁免。Round75 的 SHA256SUMS、报告和覆盖清单同步更新。本地颜色回归 **101 passed / 0 failed**，`production-risk=0`，证据卫生 0 findings。

`aa9ba72ca` 的 Test Install、parity stage、real-root、production parity/release qualification、preview、CLI catalog、Privacy 共 8 个可见运行全部 success。`ad930f60c` 的失败历史继续保留。

## 二、balance 错误展示修复

此前即使“操作失败 / 详细信息”的外壳已翻译，核心原因仍直接显示英文，例如：

- 非法主机、端口、权重与保留端口；
- 同主机后端已存在；
- 拒绝删除受管 `127.0.0.1`；
- 拒绝删除最后一个后端；
- 所选后端片段已消失；
- Reality/TLS 上游不适用、当前节点不是 reality-balance primary。

本轮新增 12 个 `menu.network.balance.error.*` 词条，catalog 从 **1,113 增至 1,125**。映射集中在 `menuNetworkBalanceErrorText`，只用于 `balance-add` / `balance-remove` 的预检和执行结果：

- 支持带参数的主机、端口、上游和 TLS mode；
- 识别 CLI 已添加的本地化 `operation_failed` 前缀；
- 未知 Nginx、文件系统及外部诊断原样保留；
- 非 balance 网络任务不套用这些规则；
- 不改 core 错误、CLI/JSON、退出码、事务、锁或回滚。

新增测试覆盖 12 种原文 × 六语、裸错误和带前缀错误、未知诊断保留、非 balance 隔离，以及完整失败结果页。第一次全仓测试暴露的是新测试把折行后的英文与整串直接比较，改为去空白比较后通过；失败日志保留为 `go-all-first-harness-fail.log`，没有改写成产品缺陷。

最终在 golang:1.27.4 容器完成：gofmt 检查、`go test ./... -count=1`、`go vet ./...`、`go test -race ./internal/cli -count=1`、`translate_go.py --check`（1,125 messages）及 Linux 二进制构建。干净 Git worktree 中 `check_go_user_messages.py` 对 **131** 个产品 Go 源通过。

### 独立审查后的参数修复

只读代码审查确认 dispatch 和 ListBalance 两条错误路径均进入映射，同时发现初版把所有纯数字捕获自动转成 `int`：若主机名为 `123`，重复主机译文的 `%s` 会产生 `%!s(int=123)`。此外，`%q` 捕获没有按 Go 引号语法解码，含引号或反斜杠的主机可能二次转义或无法匹配。

`97fa1913f` 改为每个正则捕获显式声明 int/string，并对带引号的参数执行 `strconv.Unquote`；解码失败时保留原文。新增数字主机、`bad"host`、`bad\host` 和 `menuNetworkTaskError` 预检整链回归。r76b 全仓 test/vet/cli race、catalog 和构建再次通过。

提交记录边界：`97fa1913f` 同时包含主 Agent 此前已暂存的 Round76 证据文件，实际是“参数修复 + 证据快照”，不是纯代码提交；已推送，未通过强推改写历史。最终账本由后续文档提交绑定到该 HEAD。

## 三、真实 PTY 与无写入证据

在 `.223` 的一次性容器 `idleleo-r49-error-matrix`（普通 Reality，Xray active，`*:8443`）运行最终 `/tmp/idleleo-r76b`（初版 r76 的同路径证据作为中间迭代保留）：

- 中文、英文、法文、波斯文、俄文、韩文均经 `3 → B → 2 → 1` 到达“不是 reality-balance primary”的真实预检失败页；
- 中文、英文另经 `3 → B → 2 → 2` 验证 Reality 节点选择 `ws` 的不适用错误；
- 所有路径都在 `ListBalance` 阶段被拒绝，未进入主机/端口输入，未确认添加或删除；
- 操作前后配置 SHA-256 均为 `49cb9b46abd07d630ab1b527ea9928d4e2ab92e51b28bfc1bf2c9fc956e6d64d`，Xray active，8443 监听不变。

原始 PTY、VT 文本、六语 PNG 和语义摘要在 [Round76 evidence](evidence/round76-20261213/)。图片由真实 PTY 字节经 pyte 重建，不是设计稿。英/中/法/俄/韩/波斯字符可显示；**波斯语原生 bidi/shaping、阅读顺序仍未验收**，这些图片也不是完整 18 屏最终视觉签收。

## 四、尚未关闭的产品问题

1. **首次 reality-balance 部署向导仍 OPEN**。primary/secondary 之间需要一致的 UUID、Reality 密钥对、shortId、SNI/target 和 backend 身份；现有核心没有安全加入码或身份同步协议。仅增加两个角色选项并让用户手填底层密钥，会制造不完整或互不兼容的部署，因此本轮没有把它冒充为已关闭。
2. 本轮失败页仍有“操作失败 / 详细信息 / 操作无法开始”的语义叠加，长段落和下一步层级也不够精炼；这是下一步结果页信息架构改进点，不是最终设计接受。
3. 其他 doctor/service/stats/ops/UsageError 动态消息、在线 Actions 增量翻译、第二次无变化验证仍开放。12 个新词条均为 `unreviewed`，继续走现有翻译审查，不冒充 owner-accepted。
4. 最终统一 SHA 的 18 屏独立终审、owner 接受、Windows 原生、真实手机、全拓扑、旧会话时序、D2-07/D2-13 和正式 OPS 仍按原账本 OPEN。

## 五、子 Agent 记录

- 只读搜索 Agent 定位了 balance 错误产生位置和渲染入口；其建议“直接改 core”未被采用，主 Agent 选择保持 CLI/JSON 稳定的展示层映射。
- 第二个只读安装调查返回了若干未核实的文件/符号描述；主 Agent 直接读码确认 `menu_install.go`、`xrayInstall`、`specFromFlags` 和 `deploy.Install`，未采用其中关于 secondary backend 必填等错误推测，也未让 Agent 修改文件。
- 第三个独立视觉审查已发起；返回后只采纳能由实际截图和源码复核的具体问题，不替代 owner 签收。
- 代码审查 Agent `d05e3ad6-b56f-4fb7-86de-c67ae5a92b36` 发现数字主机 int/`%s` 与 `%q` 转义缺口；主 Agent 已在 `97fa1913f` 修复并补回归，未让 Agent 修改或批准最终代码。详见 [子 Agent 记录](agent-handoffs-round76.md)。

未合并 main、未打 tag、未发布、未操作生产 VPS。
