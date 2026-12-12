# Round51：最终候选 result-ok 六语 80/40 列与真实新端口客户端验证

日期：2026-12-12。候选：`idleleo-r50d`，SHA-256 `2396cc89d9bcff0520c00a0891a882182c7c34015f146abfc5e7d9618ea5a9c2`。

**整体仍 NO_GO / OPEN。** 本轮在独立 Reality 副本上完成真实 `8443→18445`、`8443↔18446` 端口迁移，取得 24 份最终 `result-ok` 转录：六语 × 80/40 列 × 去程/回程。每份最终可见屏幕均保留成功标题、端口变化和“新端口客户端请求通过”。这只关闭 direct Reality 拓扑下的最终成功结果核心证据，不关闭 Nginx/TLS、全部尺寸/ASCII/RTL、18 屏 owner 签收或全拓扑复验。

## 真实业务证据

环境为 `.223` 上由 Round49 使用的独立一次性容器 `idleleo-r49-error-matrix`：VLESS-Reality/raw、直连 `*:8443`、一个主用户；未操作原节点或生产 VPS。

- 首次 `8443→18445` 后，配置校验通过、Xray active、监听变为 `*:18445`。菜单显示“端口修改成功 / 8443 → 18445 / ✓ 配置校验通过 / ✓ Xray 服务运行中 / ✓ 新端口客户端请求通过”。
- 独立执行最终候选 `doctor --json --client-probe --probe-url http://example.com/ --probe-expect "Example Domain"`：rc=0；`validator=ok`、`services=ok`、`client-probe=ok`，经 `127.0.0.1:18445` 返回 **HTTP/1.1 200、589 bytes、REAL_CLIENT_PASS**。完整汇总 9 OK / 2 WARN / 0 FAIL / 2 SKIP；WARN 与历史 stale update lock、缺失 GeoData 有关，不能宣称整机无警告。
- `18445→8443` 回程成功；随后每种语言/宽度均执行 `8443→18446` 和 `18446→8443`，并核对新端口实际监听。
- 全部结束后配置 SHA-256 精确恢复为 `49cb9b46abd07d630ab1b527ea9928d4e2ab92e51b28bfc1bf2c9fc956e6d64d`，Xray active，仅 `*:8443` 监听。没有残留 `18445/18446` 监听或故障规则。

端口迁移没有使用 `--no-probe`。菜单结果来自核心事务 JSON 的明确 `realityProbe=ok:`，不是仅凭 `COMMITTED`、端口监听或 TCP 连通推断业务成功。独立 doctor 使用保留的主用户，不证明本轮没有新建过的其他用户。

## 证据与自动核对

- `pty/`：完整原始 PTY 会话，包括首页、节点菜单、端口输入、预览和结果。
- `sanitized/`：等长脱敏副本；分享 URI 未被主动展示，原始转录仍按仓库隐私流程检查。
- `rendered/`、`screenshots/`：VT100/pyte 与 CJK 字体重建的文本和 PNG，不是设计样例或物理终端照片。
- `gates/client-probe-18445.json` 与 `.err`：独立真实客户端报告。
- `SHA256SUMS`：本目录文件完整性清单。

24 份结果屏逐份从最终渲染文本断言：当前语言的 `menu.port.result.okTitle` 与 `clientOK` 均存在， old/new 端口均存在，且没有未解析的 `menu.*`。24/24 通过。该断言证明最终屏幕语义和标题未被滚出可视区，不替代独立视觉设计审查或 owner 签收。

代表画面：

- [中文 80×24：8443→18445 成功](evidence/round51-20261212/screenshots/port-result-zh-8443-18445-80x24.png)
- [英文 80×24：8443→18446 成功](evidence/round51-20261212/screenshots/port-result-en-8443-18446-80x24.png)
- [中文 40×24：8443→18446 成功](evidence/round51-20261212/screenshots/port-result-zh-8443-18446-40x24.png)
- [波斯语 80×24：18446→8443 成功](evidence/round51-20261212/screenshots/port-result-fa-18446-8443-80x24.png)

## 采集限制与事故

- 40 列首次脚本等待未换行的完整输入提示，超时且未提交；改为等待通用输入提示符后成功。失败帧不计结果。
- 批量 PNG 重建时，波斯语**预览**遇到渲染器 `east_asian_width` 收到长度 2 的组合字符异常；波斯语结果 PNG 已成功生成，全部原始/脱敏转录与渲染文本保留。该异常属于证据重建工具的字符处理限制，不据此宣称原生 RTL 已经通过。
- 渲染器首次从文件名提取列数的 shell 替换有误，未生成图片；修正为 Python 正则后重新生成，不影响 PTY 原始证据或业务状态。
- 每次迁移均真实重启 Xray；没有为了截图复用旧结果或伪造 `ok:`。

## 仍未关闭

1. `port-preview` 已有 direct Reality 六语 80/40 列真实预览，但 Nginx/TLS“对外端口≠内部 Xray 端口”的双端口拓扑仍未在最终候选实证。
2. `result-ok` 尚无 120 列、24 行以外高度、ASCII、NO_COLOR、原生 RTL/Windows/移动端矩阵。
3. `result-error` 仍缺 fa/ru/ko 40×24 和六语 120 列等；`result-partial` 仍需最终候选全矩阵。
4. 18 屏最终独立设计复核、前后对照、owner 视觉接受和最终 SHA CI/OPS 对账未完成。
5. relay/balance、DNS/域名、其他传输、更新、备份恢复、迁移、旧会话断开、D2-07/D2-13 与正式 OPS 继续开放。
