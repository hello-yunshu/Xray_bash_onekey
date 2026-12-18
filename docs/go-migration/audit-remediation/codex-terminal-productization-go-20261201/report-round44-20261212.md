# Round44：真实 result-partial（配置已提交，客户端未验证）

日期：2026-12-12。分支：`work/go-hardening-parity-20261119`。

**整体仍 NO_GO / OPEN。** 本轮在独立一次性容器中以 `none/ws` 回环拓扑完成真实端口提交，取得中英文 80×24 `result-partial`：配置校验和 Xray 服务检查通过，但没有客户端探测结论，页面明确显示警告而非绿色“连接成功”。这关闭了 partial 的核心页面证据，不代表六语/尺寸、Reality 超时场景或 18 屏整体已签收。

## 环境与真实操作

- 候选：`ef1cb9e67bd06df0f37335541a918f659e187985f5ef4f0710e7639c4095989c`（Round43 最终二进制）。
- 新容器 `idleleo-r43-partial`，镜像 `idleleo-e2e:24.04`，privileged/systemd；未改动 `idleleo-r34-visual` 的 Reality 节点。
- 通过真实 CLI 安装 `--mode none --transport ws --listen 127.0.0.1 --port 10086`；安装 rc=0，Xray active，初始配置 SHA-256 `8c144660f1485e0ce9fd477a78426c64bf6be40e38a30d4b70b73295b94de1fa`。
- 英文菜单执行 `1 → 4 → 18086 → 1`：`10086 → 18086`，配置提交，Xray active，监听变为 `127.0.0.1:18086`。
- 中文菜单随后执行 `1 → 4 → 18087 → 1`：`18086 → 18087`，这是第二次真实提交，不是同一事务的翻译截图。最终配置 SHA-256 `202160fcbf4e15949b4c625bac64e913342e405c71f38e2da050511f4aa32eb7`，Xray active，监听 `127.0.0.1:18087`。

## 页面语义

两张结果页均显示：

- `Configuration committed; business check incomplete` / `配置已提交，业务验证未完成`；
- 端口箭头；
- `✓ Configuration validated` / `✓ 配置校验通过`；
- `✓ Xray service is running` / `✓ Xray 服务运行中`；
- `! Client connection was not verified` / `! 尚未验证客户端连接`；
- `Reason: no probe verdict was reported` / `原因：未返回探测结论`；
- 运行诊断与执行详情操作。

这是 **NOT_RUN / 未报告探测结论**，不是“客户端请求超时”或“REAL_CLIENT_FAIL”。`none` 拓扑没有 Reality 探针；本轮没有在提交后补做客户端验证并倒填结果。配置提交、服务 active 与业务数据面通过被严格区分。

## 截图

- [英文 80×24：10086 → 18086](evidence/round44-20261212/screenshots/port-partial-result-en-80x24.png)
- [中文 80×24：18086 → 18087](evidence/round44-20261212/screenshots/port-partial-result-zh-80x24.png)
- [英文确认预览](evidence/round44-20261212/screenshots/port-partial-preview-en-80x24.png)
- [中文确认预览](evidence/round44-20261212/screenshots/port-partial-preview-zh-80x24.png)

PNG 来自真实 PTY 的终端单元格渲染；原始/脱敏转录、文本与 SHA256SUMS 一并保存。

## 采集问题

- 首次 CLI 安装误加 `--yes`，被未知参数拒绝，未执行安装；去掉后成功。
- 中文准备命令中的清理循环出现 shell 语法错误，未执行采集，也未改端口。
- 中文采集脚本首次未生成，随后单独生成并执行成功；最终状态与第二次端口变更一致。

## 仍未关闭

1. partial 只有中英文 80×24；其他四语、40/120 列、ASCII/RTL 与 owner 视觉接受未完成。
2. 未取得 Reality/Nginx 端口“客户端请求超时但配置保留”的 partial；当前 Reality 探针失败会回滚，不能把本页冒充该场景。
3. 没有对 `none/ws` 的 `18087` 做独立真实客户端请求，因此不声明其业务可达。
4. Nginx/TLS、relay/balance、DNS/域名、其他传输、备份恢复、首页异常/维护状态及 18 屏整体签收继续开放。
