# Round46：端口结果页 40 列紧凑布局与六语实测

日期：2026-12-12。分支：`work/go-hardening-parity-20261119`。

**整体仍 NO_GO / OPEN。** 本轮修复英文 40 列 partial 页在面包屑、标题和指导句中间断词的问题，并取得六语真实 40×24 partial 结果页。result-error 的 40 列与其余四语 80×24、120 列矩阵、原生 RTL、18 屏最终签收仍未完成。

## 产品改动

- 端口结果页接收实际终端列数；`≤60` 列使用短面包屑 `Port / 端口 / …`。
- partial 标题和下一步增加专用紧凑六语文案，保留“已提交、客户端未验证”和“先查服务与数据面”两个事实；80 列以上继续使用原完整文案。
- 新增 `menu.port.breadcrumb`、`menu.port.result.partialTitle.compact`、`menu.port.result.partialNext.compact`，catalog/manifest 从 1099 增至 **1102**。
- 新增六语 40×24 回归：页面不得需要滚动，必须包含短面包屑、紧凑标题、客户端未验证和下一步；并禁止未解析的 `menu.*` key 直接出现在页面。

真实采集曾发现误用不存在的 `menu.install.publicPort`，画面直接显示 key。该错误帧没有作为通过证据；改为真实 `menu.port.breadcrumb` 后，新增的未解析 key 断言可防止同类问题。

## 验证

- `go test ./internal/cli ./internal/i18n`：PASS。
- 六语 `TestPublicPortPartialCompact40x24KeepsStateAndFits`：PASS。
- `go test -race ./internal/cli -count=1`：PASS。
- `go vet ./...`：PASS。
- `go test -count=1 ./...`：PASS。
- `translate_go.py --check`：`Go catalog validated: 1102 messages`。
- `check_go_user_messages.py`：PASS。
- 最终候选 SHA-256：`c988c8386da7e1ef1e766034102a12cb1d7d0ddc923d231712bbe078592d5067`。

## 真实 40×24 截图

在独立 `idleleo-r43-partial`（none/ws loopback）逐语言执行真实端口提交：

- [English：18097 → 18098](evidence/round46-20261212/screenshots/port-partial-result-en-40x24.png)
- [中文：18098 → 18099](evidence/round46-20261212/screenshots/port-partial-result-zh-40x24.png)
- [fr：18099 → 18100](evidence/round46-20261212/screenshots/port-partial-result-fr-40x24.png)
- [fa：18100 → 18101](evidence/round46-20261212/screenshots/port-partial-result-fa-40x24.png)
- [ru：18101 → 18102](evidence/round46-20261212/screenshots/port-partial-result-ru-40x24.png)
- [ko：18102 → 18103](evidence/round46-20261212/screenshots/port-partial-result-ko-40x24.png)

六张图均未出现未解析 key，核心状态与操作在 24 行内可见。英文长句仍按单词换行，不再从 `entry/business/plane` 等单词中间断裂。波斯语只证明字符/PTY 与终端单元格渲染，不证明原生 RTL shaping 或阅读顺序。

最终 Xray active，监听 `127.0.0.1:18103`，配置 SHA-256 见 `gates/config-final.sha256`。这些连续端口迁移只发生在独立一次性容器，不影响 Reality `8443` 节点。

## 采集纠错

- 第一批“40×24”脚本因尺寸替换未命中，实际以 80×24 运行；该批文件作废，未纳入本轮证据。
- 第二批真实 40 列暴露缺失 i18n key，修复后重拍。
- 最终入库只包含 `r46b` 候选的六语真实 40×24 帧；原始/脱敏 PTY、文本和校验单均保留。

## 未关闭

- result-error 六语/40 列与 partial/result-error 120 列、ASCII、原生 RTL；
- 首页 new/legacy/fault/relay、维护更新和其他 18 屏最终签收；
- Nginx/TLS、relay/balance、DNS/域名、备份恢复、迁移、旧用户断开、在线翻译、Windows/手机、D2-07/D2-13 和正式 OPS。
