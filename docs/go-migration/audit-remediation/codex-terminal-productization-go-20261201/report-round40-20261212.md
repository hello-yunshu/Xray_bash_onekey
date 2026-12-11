# Round40：真实用户添加、删除取消与端口预览

日期：2026-12-12。分支：`work/go-hardening-parity-20261119`。

**整体仍 NO_GO / OPEN。** 本轮补齐用户/端口任务的一段真实闭环，但没有执行端口迁移，也没有取得新的 `result-ok/error/partial` 全业务证据。

## 候选与环境

- 使用真实 `/tmp/idleleo-r39` 候选，SHA-256 `3ead119f455099a10213bcfde2c239a315d953a51c0250a060b0ef4b787f855e`；该二进制已证明与 `5fa64fb9c` 干净归档构建一致。
- `.223` 一次性 `idleleo-r34-visual`，Xray active，直接 VLESS-Reality/raw，443；无 Nginx 前端。
- 未操作生产 VPS，未合并 main、未打 tag、未发布。

## 实际执行

1. `2 → 2` 添加 `r40-preview`：输入页显示目标节点，确认页显示对象、443、真实 root 写入与服务重启影响；确认后核心返回 `COMMITTED`，结果页明确 **Client connection was not verified**。随后只读用户列表确认新增非主用户。
2. `2 → 3` 删除：选择页只列非主用户，选择 `r40-preview`，显示对象、443、其他用户/shared short ID 保持不变及会话影响；输入 `0` 后停留在 `Cancelled; no changes were made.`。用户仍存在，配置 SHA-256 仍为 `d68b120a…5293`。
3. `1 → 4` 端口预览：显示当前 443、新 8443、直连 listener 拓扑、冲突/事务检查和 S 显示链接；输入 `0` 后取消。配置哈希不变，443 继续监听，8443 未启用。

## 真实截图

- [添加输入](evidence/round40-20261212/screenshots/add-user-input-en-80x24.png)
- [添加确认](evidence/round40-20261212/screenshots/add-user-confirm-en-80x24.png)
- [COMMITTED 但客户端未验证](evidence/round40-20261212/screenshots/add-user-result-en-80x24.png)
- [删除预览](evidence/round40-20261212/screenshots/remove-preview-en-80x24.png)
- [删除已取消](evidence/round40-20261212/screenshots/remove-cancelled-en-80x24.png)
- [443→8443 预览](evidence/round40-20261212/screenshots/port-preview-443-8443-en-80x24.png)
- [端口变更已取消](evidence/round40-20261212/screenshots/port-cancelled-en-80x24.png)

## 采集失败保留

- 初次删除脚本把非主用户序号写成 2，实际选择页只列 `r40-preview`，序号为 1；超时后修正，未执行删除。
- 端口脚本等待 `Confirm action`，实际预览提示符为 `Confirm ›`；产生一张 `port-preview-timeout` 帧。画面本身是完整预览，已明确标注为 harness 同步失败，而非产品错误。
- 多轮失败未被当作目标成功证据；最终成功采集使用修正后的等待条件。

## 未完成 / 不能声称

- 未实际删除 `r40-preview`，未验证删除成功结果或真实会话断开语义。
- 未确认 443→8443，因此没有新的端口成功、失败回滚、部分成功或客户端请求证据。
- 未建立新的真实客户端/origin 验证；`COMMITTED` 只代表事务提交，不代表客户端可用。
- 只覆盖英文 80×24；添加/删除/端口六语与窄屏矩阵仍需最终候选复验。
- 18 屏仍全部未最终签收；首页异常/relay/legacy/new、维护更新、result-ok/error/partial 和 owner 视觉接受继续开放。
