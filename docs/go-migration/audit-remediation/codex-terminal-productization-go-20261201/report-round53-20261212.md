# Round53：result-partial 六语 × 40/80/120 列最终候选矩阵

日期：2026-12-12。候选：`idleleo-r50d`，SHA-256 `2396cc89d9bcff0520c00a0891a882182c7c34015f146abfc5e7d9618ea5a9c2`。

**整体仍 NO_GO / OPEN。** 本轮在独立 `none/ws` loopback 容器取得六语 × 40/80/120 列 × 24 行共 **18 份 result-partial**，全部绑定最终候选。每页明确“配置已提交、业务验证未完成/客户端未验证”，没有显示成功标题，也没有把 `COMMITTED` 冒充连接成功。

## 真实执行与环境

容器 `idleleo-r43-partial`：VLESS + WebSocket、security=none、Xray 仅监听 `127.0.0.1`。该传输不属于核心 Reality 客户端探针支持范围，正常 apply 后报告“未返回探测结论”，因此形成真实 partial；没有使用 `--no-probe`、手工改状态或伪造结果。

端口序列：

- 40 列：`18110→18111` 至 `18115→18116`，依次 zh/en/fr/fa/ru/ko；
- 80 列：`18116→18117` 至 `18121→18122`；
- 120 列：`18122→18123` 至 `18127→18128`。

每次均真实执行 dry-run、预览确认、配置写入、Xray 校验和重启；最终 Xray active、监听 `127.0.0.1:18128`，用户仅 `me@hey.run`，配置 SHA-256 为 `6badccfd30e5c002a8f87efbbc6624dce7cee3f1d0dbf8ba009215063d6c84fb`。这是专用一次性容器，本轮没有把端口恢复到 18086/18109；状态以 `gates/runtime-state.txt` 为准。

## 可见屏检查

`gates/visible-screen-check.json`：**18/18 PASS**。逐份检查最终渲染文本中的 partial 标题（40 列使用 compact 标题）、`Client connection was not verified` 的当前语言文案、old/new 端口；禁止出现 `result-ok` 成功标题和未解析 `menu.*` key。

证据按 `pty40/80/120`、`sanitized40/80/120`、`rendered40/80/120`、`screenshots40/80/120` 分组，含预览与结果。PNG 是 PTY/VT100 重建，不是设计样例或物理终端照片。

代表画面：[中文 40 列](evidence/round53-20261212/screenshots40/port-partial-result-zh-18110-18111-40x24.png)、[英文 80 列](evidence/round53-20261212/screenshots80/port-partial-result-en-18117-18118-80x24.png)、[韩语 120 列](evidence/round53-20261212/screenshots120/port-partial-result-ko-18127-18128-120x24.png)。

## 归档纠错

首次试拍 `18086→18110` 的目录随后被 zh 80 正式序列覆盖，归档清单却仍沿用旧文件名，导致一次端口断言失败。核对实际屏幕为 `18116→18117` 后，删除重复的试拍清单项，只保留 18 个独立、文件名与内容一致的正式样本。该问题是归档清单重复，不是产品显示错误；被覆盖的首次试拍不计入 18 份。

## 未关闭项

- 三类结果页的 ASCII/NO_COLOR、其他高度、原生 RTL、Windows/移动端未覆盖；波斯语文本通过不代表 shaping/阅读顺序通过。
- `result-ok` 只有 direct Reality；`result-error` 是 direct Reality 故障回滚；`result-partial` 是 none/ws loopback。三者不能互相替代，也不能扩大为 Nginx/TLS、relay/balance 或其他传输全通过。
- 18 屏最终独立设计复核、前后对照、owner 签收、Nginx/TLS 双端口、旧会话断开、全拓扑、D2-07/D2-13 与 OPS 继续开放。整体 **NO_GO / OPEN**。
