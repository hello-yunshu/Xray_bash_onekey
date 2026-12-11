# Round42：真实删除非主用户与删除后复验

日期：2026-12-12。分支：`work/go-hardening-parity-20261119`。

**整体仍 NO_GO / OPEN。** 本轮使用 Round41 最终候选实际删除 `r40-preview`，补齐 Round40 未完成的删除成功结果与删除后用户列表。该事务已提交，但没有独立验证该用户既有 TCP 会话的断开时刻，因此不能宣称“全部会话影响已验证”。端口契约 `result-error`（已回滚并验证）与 `result-partial`（端口配置已提交、业务未验证）仍未取得。

## 候选与真实环境

- 候选 SHA-256：`dbc88d01b40684f11184b4bfc42a8eac7b5c2263c6938f2e8a909acaf80c1e18`，对应 Round41 代码 `0f6c7a298`。
- `.223` 一次性容器 `idleleo-r34-visual`，direct Reality/raw，Xray `8443`。
- 删除前用户：主用户 `me@hey.run` 与非主用户 `r40-preview`；只删除后者。
- 删除前配置 SHA-256：`4dbcde6f5bb99ca804f8c02b6f95a39b86446ebdd3499e9c478be7f2f9e6b921`。
- 删除后配置 SHA-256：`49cb9b46abd07d630ab1b527ea9928d4e2ab92e51b28bfc1bf2c9fc956e6d64d`。
- 删除后 Xray active，`8443` 仍由 Xray 监听。

## 实际菜单路径与画面

`2 → 3 → 1(r40-preview) → 1(Continue)`：

1. 选择页只列非主用户，目标编号 1。
2. 预览明确对象、Reality `8443`、其他用户与 shared short ID 不变、既有会话可能中断、新连接将失败，默认操作是取消。
3. 确认后结果页显示 `Change committed`、`Transaction state: COMMITTED`、`✓ Configuration committed`，同时显示 `! Client connection was not verified`。
4. 返回后重新进入 `2 → 1`，用户页显示 `Reality · 8443 · Users: 1`，只剩 `me@hey.run · Primary`，删除操作受保护。

真实截图：

- [删除预览](evidence/round42-20261212/screenshots/remove-preview-r40-en-80x24.png)
- [删除已提交、客户端未验证](evidence/round42-20261212/screenshots/remove-result-r40-en-80x24.png)
- [删除后只剩主用户](evidence/round42-20261212/screenshots/users-list-after-remove-en-80x24.png)
- [删除对象选择](evidence/round42-20261212/screenshots/remove-user-select-r40-en-80x24.png)

## 删除后独立复验

- 直接读取用户列表（仅保存邮箱与 primary，不保存 UUID）：`2 → 1` 个用户，删除后为 `1 → 0` 个非主用户。
- 独立 `doctor --client-probe --probe-url http://example.com/ --probe-expect "Example Domain" --json`：rc=0，`client-probe=ok`，经 `127.0.0.1:8443`，HTTP/1.1 200、589 bytes，`REAL_CLIENT_PASS`。
- 完整报告：9 OK / 2 WARN / 0 FAIL / 2 SKIP；WARN 仍是 stale update lock 与缺失 GeoData。
- 该探针使用保留的主用户，证明现有服务与主用户数据面仍可用；**不证明 `r40-preview` 的旧会话何时断开，也不证明其所有客户端都已收到断开反馈**。

## 未关闭项

1. 没有为被删用户建立删除前的独立活跃会话，因此没有“旧连接被切断 / 新连接被拒绝”的时序证据。
2. 只覆盖英文 80×24；删除成功页的六语、40 列和 120 列矩阵仍需最终候选复验。
3. 本次是用户路由的 `COMMITTED + client unverified`，不能替代 18 屏中“端口修改”上下文的 `result-partial`。
4. 端口 apply 在真实探针失败时会进入回滚；菜单未传 `--no-probe`。不得为了制造 partial 画面绕过探针或伪造成交。
5. Nginx/TLS、relay/balance、DNS/域名、其他传输、备份恢复、首页异常状态、维护更新及 18 屏 owner 视觉签收继续开放。
