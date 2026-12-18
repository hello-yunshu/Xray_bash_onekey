# 第三阶段独立复验 · 2026-12-05

在 授权的 Ubuntu 验收主机 的一次性容器内运行，候选产品提交为
`3acfc620692a8e38d0c4458a0e1fee1d27fd357f`。独立核算远端两份既有构建，
`idleleo` 均为 `5d2f27ce573d05e8acc8274cdda44ab6c9a6333b50d0d234cf96db992e091c9a`，
`idleleo-recover` 均为 `60a5accf141405bd88169270277238693f27c040bb72900f4b5efe4e1faf0739`。
本次直接运行校验过的候选。第三阶段的 110 项索引校验与凭据复扫通过，
Go 文案和翻译工作流静态门禁通过。

以下是对第三阶段 18 屏矩阵的增量对账。原矩阵与历史结论保留。

| 契约状态 | 结论与运行证据 |
| --- | --- |
| 发现旧版安装 | 通过。将仓库中的 Bash 安装入口放入隔离根目录并布置识别标记，启用冻结候选的真实菜单。页面识别 Bash 安装并提供迁移预检、备份和诊断，保持在只读首页。此次夹具验证发现路径；完整接管沿用阶段 A 证据。[画面](evidence/business/terminal-final-20261205/home-legacy.png) |
| 中转节点首页 | 通过。在干净容器安装 Go 管理的 Nginx TCP 中转，真实 HTTP 客户端经 18443 收到本地后端标记。页面显示中转角色、监听端口和用户管理不适用。外部客户端验证与首页自身的未验证状态分别记录。[画面](evidence/business/terminal-final-20261205/home-relay.png) |
| 配置已提交、业务未验证 | 通过。在干净容器真实安装 TLS/WS 节点，经菜单将 Nginx 对外端口从 443 改到 8443。Xray 后端监听仍在 10000，两个服务均 active。页面明确说明未获得客户端探针结果，并提供诊断和详情。独立 OpenSSL 验证确认了新端口的 TLS 握手，完整代理转发仍由页面如实标为未验证。[画面](evidence/business/terminal-final-20261205/result-partial.png) |
| 成功结果复核 | 通过。Reality 直连经真实菜单从 443 改为 8443，产品显示新端口客户端请求成功。回退至 443 时真实 Reality 握手及请求再次通过。取消前后及回退后的配置 SHA-256 与起点一致。[画面](evidence/business/terminal-final-20261205/result-ok.png) |

补齐的是三个缺失场景的运行证据。实际 PTY 转录、终端还原、监听与握手日志均在
[复验证据目录](evidence/business/terminal-final-20261205/)，附 [校验和](evidence/business/terminal-final-20261205/SHA256SUMS)。

详情页快捷键、剩余英文文案、在线翻译凭据、RTL 终端及 Windows/移动端覆盖继续沿用原账本状态。
最终视觉签收状态仍为未签署。

---

# 第四阶段复验 · 2026-12-05（补充，上文保留）

上面那段“继续沿用原账本状态”是第三阶段收尾时的写法。第四阶段已经把其中四项推进到新状态，
这里按同一口径补一遍，历史矩阵不删不改。

候选换成 **`516489b63`**：`idleleo` `3af6995e9b35abf68adb80a9db198891b677afdf64e59ec135bf7f9ec7317c2a`，
`idleleo-recover` `60a5accf…`。证据根 `evidence/business/terminal-round4-20261205/`
（206 个文件、复扫 0 命中，附 [校验和](evidence/business/terminal-round4-20261205/SHA256SUMS)）。

| 项 | 第三阶段状态 | 第四阶段结论 |
| --- | --- | --- |
| 详情页快捷键 | 只认 `0`，页脚却写 `?`/`L` | 已修：导航级只读页支持 `0 ? L`，确认页不再宣传不可执行的键；帮助返回原位、切语言后同一任务页整页同语、`0` 回到正确上级、非法输入局部重试、只读页零写入，均有真实 PTY 六格链路（`flows/`） |
| 剩余英文 CLI 文案 | 40 条保留英文 | 18 条已本地化（12 个新键 / 22 处调用点，退出码不变），6 族仍按 go-parity 英文断言保留并经真实二进制复核（`cli-i18n/`） |
| 在线增量翻译 | BLOCKED（缺凭据） | 仍 BLOCKED；本轮补齐了工作流触发条件、凭据名与安全边界的离线核查，未伪造译文 |
| RTL 终端 | 未取得画面 | 已取得：`Xvfb` + `mlterm 3.9.3` 下 3 张波斯语真实帧 + 1 张英文对照。文本层通过（连写、RTL 顺序、混合文本）；版面层未镜像，记 OPEN 交负责人裁定（`rtl/NOTES.md`） |
| Windows / 移动端 | 未覆盖 | 仍 BLOCKED，但记下了实测事实：`.87` 为 `OpenSSH_for_Windows_9.5`、RDP 开、WinRM 关，两处均无可用凭据；`.17` 为 Android 17 `arm64-v8a`，无终端客户端、无 `ssh`，候选为 `linux/amd64` |
| 视觉签收 | 未签署 | 仍为未签署；新增 6 项需负责人裁定，列在 [report-round4-20261205.md](report-round4-20261205.md) 第七节 |

逐条判定见 [acceptance-ledger-round4-20261205.md](acceptance-ledger-round4-20261205.md)，
独立复验步骤见 [reverify-round4-20261205.md](reverify-round4-20261205.md)。
