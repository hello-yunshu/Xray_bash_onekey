# Round40：真实用户添加、删除取消与端口预览

日期：2026-12-12。分支：`work/go-hardening-parity-20261119`。

**整体仍 NO_GO / OPEN。** 本轮补齐用户添加、删除取消、端口预览/取消及一次真实 443→8443 成功迁移；取得 direct Reality 拓扑的 `result-ok` 和独立真实客户端复验，但没有取得新的 `result-error/partial`，也没有完成全部任务与18屏验收。

## 候选与环境

- 使用真实 `/tmp/idleleo-r39` 候选，SHA-256 `3ead119f455099a10213bcfde2c239a315d953a51c0250a060b0ef4b787f855e`；该二进制已证明与 `5fa64fb9c` 干净归档构建一致。
- `.223` 一次性 `idleleo-r34-visual`，Xray active，直接 VLESS-Reality/raw，443；无 Nginx 前端。
- 未操作生产 VPS，未合并 main、未打 tag、未发布。

## 实际执行

1. `2 → 2` 添加 `r40-preview`：输入页显示目标节点，确认页显示对象、443、真实 root 写入与服务重启影响；确认后核心返回 `COMMITTED`，结果页明确 **Client connection was not verified**。随后只读用户列表确认新增非主用户。
2. `2 → 3` 删除：选择页只列非主用户，选择 `r40-preview`，显示对象、443、其他用户/shared short ID 保持不变及会话影响；输入 `0` 后停留在 `Cancelled; no changes were made.`。用户仍存在，配置 SHA-256 仍为 `d68b120a…5293`。
3. `1 → 4` 端口预览：显示当前 443、新 8443、直连 listener 拓扑、冲突/事务检查和 S 显示链接；输入 `0` 后取消。配置哈希不变，443 继续监听，8443 未启用。
4. 随后确认执行 443→8443：事务提交，Xray 配置校验通过、服务 active，监听变为 `*:8443`，配置 SHA-256 为 `4dbcde6f…b921`。结果页显示新端口客户端请求成功。独立执行 `doctor --client-probe --probe-url http://example.com/ --probe-expect "Example Domain"` 返回 **ok / REAL_CLIENT_PASS**：经 `127.0.0.1:8443`，HTTP/1.1 200、589 bytes；完整报告 9 OK / 2 WARN / 0 FAIL / 2 SKIP，WARN 为 stale update lock 与缺失 GeoData，不能据此称整机无警告。

## 真实截图

- [添加输入](evidence/round40-20261212/screenshots/add-user-input-en-80x24.png)
- [添加确认](evidence/round40-20261212/screenshots/add-user-confirm-en-80x24.png)
- [COMMITTED 但客户端未验证](evidence/round40-20261212/screenshots/add-user-result-en-80x24.png)
- [删除预览](evidence/round40-20261212/screenshots/remove-preview-en-80x24.png)
- [删除已取消](evidence/round40-20261212/screenshots/remove-cancelled-en-80x24.png)
- [443→8443 预览](evidence/round40-20261212/screenshots/port-preview-443-8443-en-80x24.png)
- [端口变更已取消](evidence/round40-20261212/screenshots/port-cancelled-en-80x24.png)
- [443→8443 成功结果](evidence/round40-20261212/screenshots/port-apply-result-en-80x40.png)
- [成功前确认页](evidence/round40-20261212/screenshots/port-apply-preview-en-80x40.png)

## 采集失败保留

- 初次删除脚本把非主用户序号写成 2，实际选择页只列 `r40-preview`，序号为 1；超时后修正，未执行删除。
- 端口脚本等待 `Confirm action`，实际预览提示符为 `Confirm ›`；产生一张 `port-preview-timeout` 帧。画面本身是完整预览，已明确标注为 harness 同步失败，而非产品错误。
- 多轮失败未被当作目标成功证据；最终成功采集使用修正后的等待条件。

## 未完成 / 不能声称

- 未实际删除 `r40-preview`，未验证删除成功结果或真实会话断开语义。
- 443→8443 只代表 direct Reality 单一拓扑；未覆盖 Nginx/TLS、relay、DNS/域名和其他传输。没有新的失败回滚或部分成功样本。
- 回环 `127.0.0.1:18080` 自定义 origin 探针仍失败；这不否定经公网 `example.com` 的成功证据，但说明不能把该回环夹具当作通用业务可达性证明。临时放行尝试后原配置已逐字节恢复，随后端口迁移使用的是恢复后的配置。
- 添加 `r40-preview` 后未单独验证该新用户的客户端会话；其 `COMMITTED` 只代表事务提交。端口迁移后的真实客户端复验使用既有主用户配置，不冒充新用户验证。
- 只覆盖英文 80×24；添加/删除/端口六语与窄屏矩阵仍需最终候选复验。
- 18 屏仍全部未最终签收；首页异常/relay/legacy/new、维护更新、result-ok/error/partial 和 owner 视觉接受继续开放。
