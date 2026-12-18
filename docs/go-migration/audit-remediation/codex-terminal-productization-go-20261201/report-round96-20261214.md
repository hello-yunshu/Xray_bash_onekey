# Round96：Fail2ban 安装/卸载结果真实性与可达性

日期：2026-12-14（会话跨 2026-12-13 夜间）。

产品提交：`5ec05fa3b46898da1330bc477e7647d717600031`（结果与 core 状态）、`686c10f9add87bec55e3d22284986a9418b52846`（注册卸载路由与六语标签）。最终候选 `r96c` SHA-256 `b29bb029ee7a321237c899cbc5e9742016cbb0dca610b11c4ecfffc365cba515`。catalog **1,330**。

**工作包结论：Fail2ban 安装/卸载现在有类型校验、数量摘要、第三方保留与服务重启状态；卸载入口已真实注册到 `3 → F → 6`。整体 Goal 仍 NO_GO / OPEN。**

## 本轮修复

- 安装不再走原始 stdout + 暂停，改为捕获 typed JSON 和统一分页结果页；显示写入/跳过 jail、文件数和是否重启。
- 安装/卸载即使退出码为 0，只要缺少必要数组或布尔字段，也不显示“操作成功”，而是报告结果无法验证。
- 卸载显示删除数、第三方保留数和重启状态；`NeedForce` 的第二次明确确认及固定文件删除边界不变。
- 未知路径诊断、额外 stderr 和 raw JSON 不再从这两个模式直接进入摘要；稳定缺包/无 manifest/文件操作失败使用六语下一步。
- core 修正真实状态：未覆盖的第三方同名文件不再把对应 jail 计为 `Written`，并清空 LogPath；sshd 未写入时不再生成 TrustHint。
- 无 manifest 的强制清理会把未删除的未知 `.local` 加入 `Preserved`，不再出现“保留 0”与实际不符。
- 独立审查的 5 个 MINOR 均已复核 CLOSED；额外发现的 sshd TrustHint 相邻问题也已修复并测试。
- PTY 审计发现卸载任务此前**没有注册到 `menuActions`**，只有直接调用任务函数的测试，因此用户实际不可达。已将它追加到网络类旧数字顺序末尾并加入防火墙分组，不移动既有编号；新增六语 `menu.action.fail2banUninstall`。

## 验证

- `r96c`：全量 `go test ./... -count=1`、`go vet ./...`、CLI+deploy race、catalog check 通过，见 `gates/full-gates-r96c.log`。
- `5ec05fa3b` 的 7/7 PR + push Privacy Guard 已全部成功。`686c10f9a` 的最终 CI 状态以 `ci-product-head.json` 为准，不提前宣称全绿。
- 真实 r34 使用 `r96c` 从无命令 TTY 入口完成 `3 → F → 6`，到达中文卸载确认页，无 `menu.action.*` 裸键；随后选 `0`，未执行删除。Xray 配置 SHA-256 仍为 `49cb9b46abd07d630ab1b527ea9928d4e2ab92e51b28bfc1bf2c9fc956e6d64d`，Fail2ban manifest 仍不存在。
- 组件 PTY 覆盖安装中英文、卸载中文/法语 40 列、损坏报告；全部标记 `fixture=true`，未执行真实安装或卸载。法语 40 列采集进程退出 TIMEOUT，但结果帧完整，未记为干净退出。
- 真实节点 Fail2ban 已安装、0 jail 的既有状态未被本轮修改；没有执行封禁、解封、trust 或服务重启。

## 未关闭

- 未做真实安装/卸载事务、活跃 jail、重启失败、无 manifest force 的完整菜单故障注入；core 单元测试和组件夹具只覆盖相应逻辑。
- 法语 40 列长标题仍有不自然断词，需与全局标题/标签排版一起继续改善。
- trust/unban/jail toggle 等高级操作不属于本轮已注册菜单闭环；其他原始报告、18 屏 owner、完整六语矩阵、secondary、全拓扑、旧会话、原生终端、在线翻译和 OPS 继续 OPEN。

整体 **NO_GO / OPEN**。
