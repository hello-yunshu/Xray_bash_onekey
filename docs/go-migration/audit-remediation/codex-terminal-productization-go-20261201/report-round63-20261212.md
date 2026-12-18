# Round63：旧会话最终关闭时序仍非“立即强断”（PARTIAL）

日期：2026-12-12。候选 `r62`，SHA-256 `c9c96f22…bea4c`；环境为一次性 `idleleo-r43-partial`，none/ws loopback，真实 Xray 26.11.9。

**结论：旧 UUID 新连接再次被拒绝；一个已建立的长下载在删除后约 39–41 秒异常关闭，但没有证明所有既有会话被立即强制断开。整体继续 NO_GO / OPEN。**

## 有效观察

1. 通过真实菜单添加 `r63session`，删除前用同一 UUID 的 Xray SOCKS 客户端请求 `http://example.com/`，返回 `Example Domain`，确认凭据和数据面可用。
2. 经同一客户端启动 Cloudflare 限速长下载。curl 在容器内运行，外层 shell 记录自然退出码；没有在观察窗口内由采集器 kill。
3. 通过真实用户列表选择 `r63session` 并确认删除。确认时刻 `1797050209.779540`，结果页 COMMITTED 时刻 `1797050211.604175`，事务约 1.82 秒。
4. curl 最终退出码 **18**：`transfer closed with 14986496 bytes remaining to read`；HTTP 200、已下载 **5,013,504** bytes、总耗时 48.63 秒。观察到退出时刻 `1797050250.803880`，即确认后 **41.02 秒**、COMMITTED 后约 **39.20 秒**。
5. 删除后配置只剩 `me@hey.run`，Xray active，配置 SHA-256 恢复 `6badccfd30e5c002a8f87efbbc6624dce7cee3f1d0dbf8ba009215063d6c84fb`。
6. 原客户端停止后，使用保存的同一旧 UUID 客户端配置重新启动，再发新请求：`curl: (52) Empty reply from server`，HTTP `000`、0 bytes。该客户端随后停止，临时配置仅保留在一次性容器供审计。

## 不能扩大的结论

- 删除前两次 `/proc/<curl>/io` 采样均为 `rchar=210772`，没有证明采样瞬间仍在增长；因此严格说，本样本证明的是“删除前已建立且收到过 5,013,504 字节响应的长请求”，不是“删除瞬间仍活跃增长的连接”。
- 0.25 秒轮询看到退出的时间是观察者时间，不是内核 FIN/RST 的精确时刻；没有 socket 级 tcpdump/ss 时间线。
- 约 39–41 秒延迟可能来自代理、源站、WS 读超时或其他连接生命周期，不能全部归因于删除事务。
- 只覆盖一个 none/ws 客户端和一个外部 HTTPS 源；不证明 Reality、Nginx/TLS、relay/balance 或其他客户端行为一致。

因此产品中“旧会话断开时刻尚未验证；新连接应被拒绝”的文案仍然准确，不需要改成“立即断开”。

## 证据

`evidence/round63-20261212/`：添加/列表/删除预览/删除结果 PTY、删除确认与 COMMITTED 时间、curl 退出与采样摘要、新连接结果、配置哈希。完整逐次 I/O 采样保留在 `summary.json`；失败的首次 PID 识别尝试不作为有效样本。

要关闭“立即强断”验收，仍需删除前持续字节增长、受控外部 origin、tcpdump/内核 socket 事件和删除时刻统一时钟，并覆盖至少一种 WS 与一种 Reality/TLS 拓扑。
