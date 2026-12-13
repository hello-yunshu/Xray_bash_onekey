# Round84：目录与权限修复从原始输出改为预览、确认和结果页

日期：2026-12-13。

基线：Round83 账本提交 `06435f9b6`。最终候选 `idleleo-r84b` SHA-256：`b85ed387521514a43c97649d8081ac8003b2d16ecca32d2a37ec0258a99a5756`。catalog **1,187** 条。最终产品提交：`31dd8c63ccbcc7512cdf6cf2cfa64c82893b4a4c`；该 SHA 的 CLI catalog、Privacy Guard、preview、real-root、Test Install、production parity qualification、parity stage **7/7 PR 检查 success**，同 SHA push Privacy Guard 亦成功。证据提交 `d09a134ba` 的 7/7 PR 检查与 push Privacy Guard 同样全部成功。

**结论：`6 → 4 → 2` 的“预览目录与权限修复”已不再输出原始 `action:/remaining:/summary` 行，改为结构化 dry-run 摘要、本地化动作分类、显式确认执行和真实结果。取消不会写入；确认后的模式修复由既有 `repair.Run` 完成。全仓 Go 门禁、1,187 catalog、134 源消息扫描和三组真实 PTY 通过。该关闭仅限 repair 预览/执行这一路由，整体 Goal 仍 NO_GO / OPEN。**

## 1. 范围核对：没有重复实现已有能力

本轮先追踪当前 `menuActions` 与专用 `runMenuMaintenanceTask`，确认：

- 公开端口已有 `public-port` 专用向导，不经过旧 `change set-inbound-port` 提问。
- 备份验证/恢复已有受管目录归档列表和显式“高级路径”入口。
- 证书签发/续期检查已有域名、调度配置和默认 webroot 处理。
- 用户添加默认自动 UUID，validator/service 由受管路径与运行时适配器决定。
- stats、更新状态/检查、证书状态与备份结果已有 typed JSON 展示。

因此，旧 `menuChangePort` 的 validator/service 提问和旧 `menuArgs` 的 archive/webroot 分支虽然仍在源码中，但不是当前通用菜单的可达路径；本轮没有把修改这些死分支冒充用户可见成果，也没有重复创建备份选择器。

实际缺口是 `6 → 4 → 2` repair：它仍走通用 CLI 输出，且菜单没有明确的确认后执行入口。

## 2. 实际交互变化

- 预览首屏显示：计划动作数、修复范围、未解决检查数，以及 `1 执行`、`2 分类详情`、`R 重新检查`、`D 诊断`、`0 返回`。
- 修复范围明确限定为受管目录、文件模式、Xray 组和过期更新暂存；不改写配置内容或用户数据。
- `2` 显示本地化分类计数：创建目录、修正权限、恢复 Xray 组、清理过期锁/暂存、其他受管动作。原始英文动作和路径不进入普通正文。
- `1` 后还有独立影响确认；确认才调用不带 `--dry-run` 的现有 `repair` 核心。`0`/EOF 在 dispatch 前退出。
- 执行结果区分 `healthy=true` 与仍有 `remaining`：有动作不等于全部健康。`remaining` 只显示数量，原始文件系统错误留给 CLI 报告；`D` 可进入既有 doctor。
- 无效 JSON 或命令失败显示安全不可用说明，不推断修复成功，也不展开可能含绝对路径的 stderr。
- `repair` CLI、`repair.Report` JSON schema、退出码、更新锁、sandbox/container 写入门禁和核心修复算法均未改变。

## 3. 验证证据

最终代码在 Go 1.27.4 容器通过：

- `gofmt -l cmd internal` 无输出；
- `go test ./... -count=1`；
- `go vet ./...`；
- `CGO_ENABLED=1 go test -race ./internal/cli -count=1`；
- `translate_go.py --check`：1,187 messages；
- 干净 detached worktree 用户消息扫描：**134 product Go sources**。扫描曾发现动态拼接 `menu.repair.action.*` 键，已改为 5 个显式完整键；最终 `r84b` 在该修复后重新构建并重拍 PTY。

真实二进制通过 `docker exec` PTY：

1. `idleleo-r34-visual` Reality，中文 80×24：预览、分类详情、返回；
2. `idleleo-r55-nginx` TLS+WS+Nginx，中文 40×24：同样流程，无滚动截断；
3. `idleleo-r34-visual` Reality，英文 80×24：同样流程。

两个真实节点只做 dry-run，没有确认执行 repair。r34 报告的 1 项 remaining 被显示为警告，未被隐藏或解释为健康；其底层原因本轮未调查。

真实 core 沙箱回归 `TestMenuRepairCancelLeavesModeAndConfirmUsesCore`：将备份目录故意设为 `0755`，取消后仍为 `0755`；显式确认后由既有 core 恢复为 `0700`。另有 mock dispatch 测试验证取消只产生 dry-run 调用、确认才产生非 dry-run 调用，以及六语 40 列摘要、敏感 remaining 不显示、清洁/未解决结果区分和主菜单 `6 → 4 → 2` 路由。

## 4. 子 Agent 记录

- 只读底层输入审计：因首次结果未能区分旧函数和当前可达路径，主 Agent 重新直接追踪，未采用其“修改备份/证书”建议。
- 独立 repair 安全审查：子 Agent 最终被运行环境停止，未返回审查结论，状态如实记为 `STOPPED_WITHOUT_RESULT`；不宣称独立审查通过，也不把主 Agent 自测替代独立审计。后续需以新的明确任务重新审查。
- 主 Agent 负责范围核对、实现、测试、构建、真实 PTY、证据和最终验收。

## 5. 未关闭 / 不得扩大解释

- 本轮只有 zh/en 真实 PTY；fr/fa/ru/ko 是 catalog 与布局单元测试，不是六语真实终端签收。
- 未在真实节点执行 chmod/chown、锁或暂存清理；这些核心路径只有既有单元/沙箱测试及本轮目录模式证据。
- `bridge audit` 等其他维护/迁移报告、部分网络/证书/更新页面仍需逐路由审计，不能宣称全部菜单已结构化。
- 18 屏最终视觉/owner 接受、secondary 安全加入、全拓扑与公共 CA、旧会话断开、原生 RTL/Windows/手机、在线翻译、D2-07/D2-13 和 OPS 继续 OPEN。
- CI 全绿只覆盖代码与仓库门禁，不替代上述产品验收。

未合并 main、未打 tag、未发布、未操作生产 VPS；仅推送授权开发分支。
