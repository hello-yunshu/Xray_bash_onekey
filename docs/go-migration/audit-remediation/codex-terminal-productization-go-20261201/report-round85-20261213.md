# Round85：旧版迁移审计改为可判断、可追溯、可返回的结构化页面

日期：2026-12-13。

本轮从 Round84 远端 HEAD `171d13d4b` 继续。最终产品提交 `63a03ab5ac1cb055c2434e0d11d3df7c2476c591`，候选 `idleleo-r85d` SHA-256：`8dcf778279836b26816a127cc4a69170968847b32947475f3b0dada0fe407308`。catalog **1,209** 条，用户消息扫描 **135** 个产品 Go 源。

**结论：`6 → 4 → 3` 和未安装首页 `M` 的旧版审计已不再倾倒 `verdict:`、`finding[...]`、运行时 SHA、证书域名和原始 message。页面直接复用 `legacybridge.AuditMigration`，给出迁移结论、拓扑、阻断/修复/警告计数、自定义项、续期清单与权限修复数量；详情只显示白名单化的稳定代码。六语 40/80 列七组真实 PTY 全部完成并干净退出。该路由的安全与信息层级得到实质改善，但整体 Goal 仍 NO_GO / OPEN。**

## 1. 实际前后变化

改造前使用同一真实节点上的 `r84b` 二进制、中文 80×24、`6 → 4 → 3` 采集：屏幕依次出现 `verdict: blocked`、空泛 role/tls/transport、`runtime:`、`entry:`、`certRenewalInventory:`、`customItems:` 和 `finding[block]: ... no install_config.json ...`，随后是通用暂停。原始帧保存在 `evidence/round85-20261213/before-r84b/`。

改造后：

- 首屏明确区分“可转换”“需先修复”“被阻断”“未知”，未知/空 verdict 使用警示色，不再默认绿色。
- 拓扑只显示真实用户数及封闭枚举中的角色、TLS、传输；损坏配置中的非枚举路径或额外文本统一为“未知”，不直接回显。
- 计数区显示 block/fix/warn、自定义 DNS/路由/出站/外部项、证书续期清单是否完整，以及计划权限修复数。
- `2` 进入发现详情。详情保留结论与计数，但不重复整张拓扑和自定义项摘要；40 列首屏即可看到第一个 finding，数量多时按真实终端高度分页。
- finding 只显示 severity 与经过边界检查的稳定 code。权限类动态 code 统一为 `permissions-managed-path`，其他非白名单/超长值归为 `unclassified-finding`；不显示 `Finding.Message`、宿主路径、SHA、证书域名、cron 或 stderr。
- `M` 只打开既有迁移阶梯；是否允许 prepare/validate/activate 仍由原 journal、审计与核心门禁决定。`R` 重新只读审计，`D` 进入既有诊断，`0` 返回。
- 共享 `menuShowResult` 的操作键改为大小写不敏感，与分页及全局快捷键一致；小写 `r`/`d` 不再被误判为无效输入。该共享变化由全仓测试和 repair/network/public-port 定向回归覆盖。
- 审计失败或 schema 不支持时显示安全不可用说明，不猜测“可迁移”，也不展开原始错误。

`bridge audit` CLI、JSON schema、迁移 journal、权限计划、activation 安全门禁均未改变。本轮没有实现第二套迁移管理逻辑，也没有执行迁移激活。

## 2. 门禁与真实运行证据

最终 `r85d` 代码在 Go 1.27.4 容器通过：

- `gofmt -l cmd internal` 无输出；
- `go test ./... -count=1`；
- `go vet ./...`；
- `CGO_ENABLED=1 go test -race ./internal/cli -count=1`；
- `translate_go.py --check`：**1,209 messages**；
- 全新 detached worktree 中 `check_go_user_messages.py`：**135 product Go sources**。

真实二进制通过 `docker exec` PTY：

1. `idleleo-r34-visual` Reality，中文 80×24；
2. `idleleo-r55-nginx` TLS+WS+Nginx，中文 40×24；
3. `idleleo-r34-visual` Reality，英文 80×24；
4. 同一 Reality 容器，fr/fa/ru/ko 各中文以外语言的 40×24 摘要与详情。

七组均执行 `6 → 4 → 3`、查看详情、返回、重查（前三组显式小写 `r`）、逐级返回并等待进程 `rc=0`。最终渲染 **22 张 PNG**（含一张改造前对照）及对应 VT 文本，均来自真实 PTY 转录的 ANSI 还原，不是 `design/preview.html`。波斯语图只证明当前渲染器能还原其采集文本，不证明原生 RTL 终端 shaping、bidi 或手机体验已验收。

两个节点审计为 blocked/未知，是因为它们不是可识别的旧版安装；没有把该结果伪装成“真实旧版可迁移”。Xray 与 Nginx 在采集后仍为原有 active/inactive 状态和监听端口。本轮未确认任何修复、迁移或激活写入。

## 3. 独立审查与迭代，不掩盖失败

- 只读搜索 Agent 曾报告“当前端口页仍要求 validator/systemd”。主 Agent 追踪当前 `menuActions` 后确认 `change-port` 已无当前入口，公开端口走专用向导；该说法只适用于残留兼容函数，未作为用户可见修复或成果。
- 第一位独立审查 Agent 发现：未知 verdict 默认成功色、权限 code 含受管相对路径。修复后补了未知状态、动态权限 code 和敏感信息回归。
- 第二位审查 Agent 进一步发现 TLS/transport 非枚举原文可回显，以及导航测试不足。随后增加封闭枚举、恶意拓扑值测试和 `2/r/d/M/EOF` 全导航测试；复核结论为所指问题 **CLOSED（静态）**，未运行构建或 PTY。
- 法语 40 列首次详情采集只看到重复摘要。没有把它归为“测试通过”，而是压缩详情摘要并新增六语首屏 finding 回归。
- 小写 `r` 的导航测试发现只接受大写；修复为 `EqualFold`。此前“重查成功”的肉眼断言被明确降级，最终以无 stderr、实际路由测试和新 PTY 为准。
- 采集器还出现过返回键数量不足及等待退出造成的超时。最终脚本使用完整返回序列并等待真实进程退出；所有最终七组通过。旧 `r84b` 对照的通用暂停退出未成功自动完成，已如实保留，不宣称旧流程退出通过。

详细机器记录见 `agent-review.json`、`menu-coverage-round85.json`、`gates/` 和 `SHA256SUMS`。

## 4. CI 与提交边界

产品提交序列：

- `368390c64`：结构化审计页；
- `9c54fbd64`：未知 verdict 与 finding code 边界；
- `0cb1b3092`：topology 封闭枚举、导航测试、快捷键大小写；
- `63a03ab5a`：缩短详情面包屑。

`368390c64` 与 `9c54fbd64` 均取得 **7/7 PR 检查 success + push Privacy Guard success**；`0cb1b3092` 同样取得 **7/7 + push Privacy Guard success**。最终 `63a03ab5a` 的 CI 在报告生成时仍有运行中项目，见 `ci-product-head.json` 的早期快照；最终证据提交后必须再次读取该 SHA 和证据 SHA 的真实结论，不得沿用前一 SHA 的绿色。

未合并 main、未打 tag、未正式发布、未操作生产 VPS；仅推送授权开发分支 `work/go-hardening-parity-20261119`。

## 5. 尚未完成，不能扩大解释

- 本轮只覆盖 bridge audit 及共享结果快捷键；`rill status`、部分网络/维护/高级报告、其他错误与帮助页仍需逐路由结构化。
- 六语真实 PTY 只覆盖该路由和 40/80 列代表尺寸；完整六语 × 40/80/120 × 24/40、完整任务矩阵、真实手机 SSH 和原生 RTL 未完成。
- r81e 的 18/18 真实帧和提示符证据仍在，但独立视觉为 17 PASS / 1 项静态硬件光标限制，owner 尚未接受；本轮新增页面也不等于 18 屏签收。
- 真实旧版 prepare/validate/activate/rollback、证书续期、权限修复、secondary 安全身份同步与完整数据面没有在本轮执行。
- 全拓扑、公共 CA/域名与证书轮换、旧会话强断时序、Windows 原生 amd64、在线真实翻译生成、D2-07/D2-13 和正式 OPS 重签继续 OPEN。

因此，本轮是一个具体路由的可核验产品改进，不是 Goal 完成，也不是发布资格。整体结论维持 **NO_GO / OPEN**。
