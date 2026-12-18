# Round35：取消/输入上下文、诊断消息与真实客户端探测

日期：2026-12-11

分支：`work/go-hardening-parity-20261119`

产品提交：`fecb70a2b499d060d3bb813c76d9a9e9f21ab328`

最终候选 `idleleo` SHA-256：`1538cb8caccf9278f3ba3d9cb3f26ff256ec70fe0ce790c709a74f48870aefde`

结论：**ROUND35_SCOPED_UX_AND_REAL_PROBE_INCREMENT / GOAL_NO_GO_OPEN**

## 1. 本轮实际解决的问题

### 备份确认与取消

Round34 视觉复核指出：备份创建确认页使用泛化标题，取消反馈可能被下一次清屏立即覆盖。现在：

- 标题保持“创建备份（包含密钥）…”；
- 明确默认取消及 `1 继续 / 0 取消`；
- 取消后停留在“已取消，未执行更改”结果页，必须再次 `0` 返回；
- `TestMenuBackupCancelKeepsTaskTitleAndWaitsForReturn` 用 io.Pipe 验证第二次返回前不会退出，且不创建备份。

真实 PTY：[确认](evidence/round35-20261211/screenshots/backup-confirm-zh.png) · [取消停留](evidence/round35-20261211/screenshots/backup-cancelled-zh.png)。这两张来自 `e81d4a332`，不冒充最终 `fecb70a2b` 截图。

### 安装输入页上下文与局部重试

端口、域名和 SNI 输入改为带标题、面包屑、默认值说明的页面。端口非法时就地显示 `Enter a port between 1 and 65535.` 并重新读取，不再中止整个安装流程；`0`/EOF 取消且不进入事务。

真实 PTY：[端口上下文](evidence/round35-20261211/screenshots/install-port-context-en.png) · [非法值重试](evidence/round35-20261211/screenshots/install-port-invalid-en.png)。这两张同样来自 `e81d4a332`；最终候选另有输入逻辑回归，但没有重拍完整菜单安装。

### 诊断消息与证据语义

- 新增并接入 30 条检查消息及 service-access、client-probe、relay 等固定消息映射；catalog 最终 **1042** 条。
- 探测详情区分：**请求已成功完成 / 已尝试但未通过 / 未运行**。不再把总体最高证据等级直接贴到失败探测项。
- JSON 契约保持兼容：已启动但失败的请求仍可带历史枚举 `REAL_CLIENT_PASS`，它表示真实客户端路径执行过，**不是成功**；预检、临时配置、进程 Start 或 relay 拨号失败现在使用 `NOT_RUN`。
- 成功消息和两类固定 Cause 均有六语映射；原始技术 Detail 继续保留。

### 普通用户可从菜单执行真实探测

此前 `doctor --client-probe` 只能从 CLI 传 `--probe-url`。现在诊断摘要提供：

`D → 3 运行真实客户端 / 转发探测 → HTTP origin URL → 可选响应标记`

- URL 仅接受不带用户信息的 `http://` 地址；非法值局部重试。
- 留空 marker 只要求非空响应；填写后必须包含精确文本。
- `0`/EOF 在任一步取消，不发起请求。
- 结果页显示状态、本地化原因、完整 Detail 和单项证据；`1` 查看包含本次探测的全部检查，`2` 再次探测，`0` 返回。
- 业务执行仍只有既有 `doctor.RunWith` / `clientprobe.Probe` / `ProbeForward`，没有第二套 Xray 管理或网络业务核心。

最终4真实 PTY：[摘要入口](evidence/round35-20261211/screenshots/doctor-summary-final-zh.png) · [URL](evidence/round35-20261211/screenshots/probe-url-final-zh.png) · [非法 URL](evidence/round35-20261211/screenshots/probe-invalid-url-final-en.png) · [marker](evidence/round35-20261211/screenshots/probe-marker-final-zh.png) · [失败结果](evidence/round35-20261211/screenshots/probe-failed-final4-zh.png) · [完整详情](evidence/round35-20261211/screenshots/probe-detail-final4-zh.png) · [成功结果](evidence/round35-20261211/screenshots/probe-success-final4-zh.png)。

以上图片均由真实 ANSI PTY 转录经 VT100/pyte 重建，不是设计 HTML、模拟界面或物理终端照片。15 份 PTY 对应 15 份可见文本和 15 张 PNG；11 组关键可见语义断言全部通过。

## 2. 真实客户端根因与数据面证据

测试环境为 `.223` 上的一次性 `idleleo-r34-visual` 容器：systemd、Xray `26.11.9`、VLESS-Reality raw、`*:443`、一个主用户；未触碰生产 VPS。

### 默认安全策略下：失败是真实且正确的结果

命令经最终候选执行，目标为容器回环临时 HTTP origin。结果：

- `client-probe=fail`，总体 `evidenceLevel=FILE_AND_SERVICE`；
- 客户端 SOCKS 与 VLESS/Reality 会话已建立，服务端 access log 出现 `accepted tcp:127.0.0.1:18080 [VLESS-Reality-in -> direct]`；
- error log 明确：`freedom: target blocked by a finalrule: tcp:127.0.0.1:18080, blackholing connection`；
- origin 无请求，客户端最终 i/o timeout。

因此不能把它误写成 Reality 公钥/SNI 失败，也不能为了“绿灯”删除或放宽产品的私网/回环安全规则。原始报告和脱敏服务端日志保留在 `evidence/round35-20261211/logs/`。

### 一次性测试夹具最小放行：完整 HTTP 通过

为证明数据面本身可用，仅在该 disposable 容器的测试配置中临时加入：

`freedom.settings.finalRules: allow tcp 127.0.0.1/32 port 18080`

`xray -test` 通过，随后同一最终候选得到：

- `client-probe=ok`；
- `HTTP/1.0 200 OK, 31 body bytes`；
- marker 匹配；
- 总体 `evidenceLevel=REAL_CLIENT_PASS`。

每个放行窗口结束后都恢复原配置并重启 Xray。最终4记录：

`before=after=4eff4b9ad00e116e53df556211d846f8364ce85dad4cec749b4664dd6252e4ca`，`active=active`。

**该成功是“测试夹具最小放行条件下的真实 HTTP 数据面通过”，不是默认安全策略允许私网 origin，也不是 Nginx/TLS、域名 DNS、relay 或全部拓扑通过。**

## 3. 安全与并发修复

独立审查发现 stderr 尾部可能携带 UUID/私钥，且预检失败可能被误称为真实请求。已修复并经第三轮只读复审确认无余留 P0/P1：

- Xray stderr 使用 mutex-protected bounded buffer，只保留最新 8 KiB，进入错误前再截断至 400 字符；
- 复用 host 私钥块/字段规则，额外脱敏标准 UUID 和 `pbk/sid` 查询参数；
- canary 测试确保 UUID、privateKey、publicKey、shortId 不出现在错误中；
- `ErrNotStarted` 覆盖 origin 解析、端口/临时配置准备、进程 Start，以及 relay origin/拨号；
- 成功探测不输出客户端日志；
- `go test -race` 覆盖 `cli/doctor/clientprobe/host/xraycfg` 并通过。

模式化脱敏不能承诺识别任意格式的秘密，因此公开证据另做了 UUID、VLESS URI、私钥、邮箱、主机路径和 evidence hygiene 扫描。

## 4. 门禁与异常记录

- 最终4定向：`clientprobe/doctor/host/cli` 测试通过；catalog **1042** 通过；127 个 Go 产品源扫描通过。
- final3 全仓：首次 `go test -count=1 ./...` 在并行负载下遇到既有 `internal/deploy TestNginxWorkerGenerationRequiresANewDirectChild` 的 1 秒 worker-generation 时序失败；该包单独重跑通过，随后全仓复跑 **rc=0**。首次失败和两次重跑日志均保留。
- final3：`go vet ./...` rc=0、关键包 race rc=0、gofmt rc=0、1040 catalog 当时通过、56 项 Python i18n 通过。
- `fecb70a2b` 的 8 条可见 workflow 记录全部 success：Go parity stage gate、CLI catalog、real-root acceptance、Test Install、preview qualification、production parity release qualification 及两条 Privacy Guard，详见 `ci-runs.json`。这些 CI 结果不替代菜单设计、六语产品能力或完整真实拓扑验收。
- 颜色门禁 **97 passed / 0 failed**；证据暂存后再复跑。evidence hygiene 初次 93 文件 **0 findings**，最终目录另跑并记录。
- PTY 采集遗留进程曾耗尽一次性容器 fork/线程；已按精确测试菜单 PID 清理，Xray 保持 active。没有操作其他容器或生产服务。

## 5. 改造前后对照

| 场景 | 改造前 | 本轮后 | 证据边界 |
|---|---|---|---|
| 备份取消 | 泛化标题，反馈可能一闪而过 | 任务标题、默认取消、停留结果页、明确返回 | `e81d4a332` PTY + 最终单元测试；未重跑成功备份/恢复 |
| 安装端口输入 | 裸提示，缺上下文，非法值可能中止 | 面包屑/默认值/局部重试 | `e81d4a332` PTY + 最终测试；未重拍完整安装 |
| 诊断失败项 | 动态英文较多，单项可能显示总体等级 | 固定消息/Cause 六语化，按本项结果显示证据 | 映射项通过；未映射动态 Detail 仍可含英文 |
| 真实客户端诊断 | 只有 CLI flag，菜单只重跑普通检查 | D→3 URL/marker、持久结果、再次探测/全部检查 | 默认失败与夹具成功均实测；不是全拓扑验收 |
| 预检失败 | 可能称真实客户端已尝试 | `FAIL + NOT_RUN`，独立原因，不抬高总体证据 | client/relay 都有回归；JSON 历史枚举兼容 |

## 6. 子 Agent 与底层路径审计

只读审计报告的 5 个 validator/service 输入主要位于不可达的 `menuChangePort`；主流程核实当前没有可达 change-port 路由。通用 backup-verify/cert-issue 分支也被前置 typed maintenance task 接管。没有据此删除业务逻辑或声称所有死代码已清理。

详细审查、修复往返和授权边界见 [子 Agent 记录](agent-handoffs-round35.md)。

## 7. 仍未关闭，不能宣布 Goal 完成

1. 全部 18 屏在最终候选上的独立签收、完整尺寸矩阵和 owner 最新视觉接受仍未取得；本轮新增 0 个“18 屏无条件签收”。
2. 未在最终候选重跑 Nginx/TLS、relay、域名/DNS、端口变更、迁移、更新、成功备份/恢复和完整用户增删流程。
3. doctor 未映射动态消息、技术 Detail、其他 service/stats/ops 报告及 UsageError 未全部六语化；在线 Actions 翻译生成未运行。
4. Windows Terminal/ConPTY、原生 RTL 塑形、手机 SSH、六语 × 全尺寸组合仍未验证。
5. D2-07、D2-13、正式 OPS 34 类重签及差异批准保持原状态。
6. 不合并 main、不打 tag、不正式发布、不操作生产 VPS；`RELEASE_AUTHORIZED=NO`。

**整体仍为 NO_GO / OPEN。CI 全绿、真实探针成功或本轮截图改善，都不等于主契约最终验收完成。**
