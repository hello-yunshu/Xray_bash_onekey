# Round41：端口占用预检修复与真实提交前错误页

日期：2026-12-12。分支：`work/go-hardening-parity-20261119`。

**整体仍 NO_GO / OPEN。** 本轮修复“编辑运行中配置时全局跳过端口 bind 检查”的缺口，取得真实六语端口占用 `preflight-error` 页面，并证明拒绝发生在写盘前。按 `SCREEN_SPEC.md` 的严格定义，契约 `result-error` 要求“失败已回滚且校验通过”，所以本页**不能作为该契约屏的签收证据**；它也不是 `result-partial`。实际删除、提交后失败/部分成功、其他拓扑和 18 屏最终签收仍未关闭。

## 根因与改动

- `EditRuntime` 原先设置 `Spec.SkipPortProbe=true`，使新增传输端口跳过检查；Reality 主端口和 Nginx 公网端口原本也不经过 `picker.pick`，因此改成占用端口时 dry-run 仍可能返回成功。
- 现在仅当 Reality/none 的 Xray 主端口实际变化时重新探测；Nginx/TLS/Balance 的公网端口实际变化时在 `0.0.0.0` 探测。未变化的旧监听不会被自己的 Xray/Nginx 进程误判。
- 后加的 WS/gRPC/XHTTP 入站同样豁免编辑前配置已拥有的端口，避免运行中的 Xray 自身造成误报；生成器的重复端口检查仍先执行，因此与保留入站冲突的新主端口/传输端口会被拒绝。旧传输被删除后，其端口可以安全复用；全新端口仍执行冲突检查。
- direct TLS 的窄端口编辑补上同一预检。
- 菜单识别本次请求端口的 `already in use`，主原因复用现有六语 `menu.install.portBusy`，原始技术错误保留在诊断详情；未新增 catalog key，catalog 仍为 1099 条。

修改范围仅六个已跟踪文件：`internal/xraycfg/{edit.go,xraycfg.go,directtls.go,edit_test.go}`、`internal/cli/{menu_port.go,menu_task_flows_test.go}`。没有改变事务计划、备份、回滚或用户管理实现。

## 自动化验证

验证在 `.223` 的 `golang:1.27.4` 容器内执行：

1. 新增回归在未修复代码上连续 **3/3 失败**；最终反向还原三个实现文件后再次失败，恢复修复后通过。
2. `go test ./internal/xraycfg -count=1`：PASS。
3. `go test ./internal/xraycfg ./internal/cli -count=1`：PASS。
4. `go test -race ./internal/xraycfg ./internal/cli -count=1`：PASS。
5. `go vet ./...`：PASS。
6. 最终实现 `go test -count=1 ./...`：补齐仓库既有测试 fixture 后 **全部 PASS，rc=0**。最小归档首次漏带 fixture 的失败日志也已保留，未将其冒充代码回归。
7. `translate_go.py --check`：PASS，`Go catalog validated: 1099 messages`。

独立只读审查首轮发现 P1：仅修改监听地址时清空传输端口豁免，会使未变化的 WS/gRPC 入站被自身 Xray 误判占用。该问题已修复并增加四个边界回归（监听变化、删除旧传输后复用、旧端口升主入口、与保留入站冲突仍拒绝）；最终相关包、race、vet 与全仓测试均在修复后重跑。原审查代理只读复审结论为 **P1_CLOSED，未见本次引入的新 P0/P1**；审查记录在 `gates/independent-review.json`，不替代 CI 或 owner 视觉验收。

日志位于 `evidence/round41-20261212/gates/`。这些结果证明本轮回归和既有 Go 测试未退化，不等于真实全拓扑或 18 屏验收。

## 真实 before/after 与状态保持

- 最终实测候选 SHA-256：`dbc88d01b40684f11184b4bfc42a8eac7b5c2263c6938f2e8a909acaf80c1e18`。
- 从 `cc4932f8a` 的 `HEAD` 加本次六个文件的干净归档，并包含仓库 `vendor/` 重建；最终候选由该树构建。早期候选 `50fc56ac…45e0` 的调查帧已被最终候选证据替换，不作为最终 HEAD 证据。
- 容器：`.223` 上一次性 `idleleo-r34-visual`；direct Reality/raw，Xray active，当前 `*:8443`。临时 Python 监听绑定 `0.0.0.0:18443`，仅用于冲突夹具。
- 同一监听条件、同一参数 `xray config edit --public-port 18443 --port 18443 --dry-run --json --container`：
  - Round39 旧候选 `3ead119f…855e`：**rc=0**，`dryRun=true`、`changed=[port,public-port]`，接受占用端口。
  - Round41 新候选：**rc=1**，明确 `port 18443 is already in use on 0.0.0.0`。
- 保留当前值的 `--public-port 8443 --port 8443 --dry-run --json --container`：成功，`noChanges=true`，没有把运行中的 Xray 误报为冲突。
- 所有前后对照均未执行 apply。配置 SHA-256 始终为 `4dbcde6f5bb99ca804f8c02b6f95a39b86446ebdd3499e9c478be7f2f9e6b921`，Xray 始终 active，`8443` 监听不变。
- 随后独立 `doctor --client-probe` 仍为 **ok / REAL_CLIENT_PASS**：经 `127.0.0.1:8443`，HTTP/1.1 200、589 bytes；完整报告 9 OK / 2 WARN / 0 FAIL / 2 SKIP，WARN 仍是 stale update lock 与缺失 GeoData。该探针证明现有 8443 数据面未受预检影响，不是 18443 新端口验证。

## 真实截图

同一真实菜单路径 `1 → 4 → 18443`，只经历输入、核心 dry-run 和结果页，没有进入确认或写入：

- [中文 80×24](evidence/round41-20261212/screenshots/port-busy-error-zh-80x24.png)
- [英文 80×40](evidence/round41-20261212/screenshots/port-busy-error-en-80x40.png)
- [英文 40×24](evidence/round41-20261212/screenshots/port-busy-error-en-40x24.png)
- [法文 80×24](evidence/round41-20261212/screenshots/port-busy-error-fr-80x24.png)
- [波斯文 80×24](evidence/round41-20261212/screenshots/port-busy-error-fa-80x24.png)
- [俄文 80×24](evidence/round41-20261212/screenshots/port-busy-error-ru-80x24.png)
- [韩文 80×24](evidence/round41-20261212/screenshots/port-busy-error-ko-80x24.png)

原始 PTY、等长脱敏 PTY、渲染文本和 PNG 均保留；截图不是设计样例。

## 新发现的窄屏问题

英文 40×24 错误页没有截断主要操作，但面包屑 `Change public entry port` 在单词 `entry` 中间换行。记为后续 P2 排版问题；本轮没有扩大改动范围去重排通用面包屑，也不据此宣称 40 列设计验收通过。

## 仍未关闭

1. Round41 结束时未实际删除 `r40-preview`；该操作已在随后 Round42 完成，见 Round42 记录。删除成功仍不等于已验证该用户的断开时刻或全部会话影响。
2. 本轮 `preflight-error` 是**提交前冲突拒绝**；没有取得契约 `result-error` 所需的“回滚后原配置和服务已验证恢复”，也没有取得 `ROLLED_BACK` 或 `RECOVERY_REQUIRED` 的新真实样本。
3. 没有取得同一路由真实 `result-partial`（已提交但客户端未验证）。
4. 真实业务只覆盖 direct Reality；Nginx/TLS、Balance/relay、域名/DNS、其他传输和备份恢复仍需最终候选复验。相关端口分支目前只有单元测试。
5. 六语只覆盖本错误页；18 屏 × 六语 × 尺寸/ASCII/RTL 矩阵和在线 Actions 翻译仍未完成。
6. 18 屏没有最终全部签收；首页 new/legacy/fault/relay、维护更新及 owner 视觉接受继续开放。

因此不能因全仓测试和本轮真实错误页而宣布 Goal 完成。
