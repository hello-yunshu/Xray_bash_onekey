# Round52：result-error 六语 × 40/80/120 列最终候选矩阵

日期：2026-12-12。候选：`idleleo-r50d`，SHA-256 `2396cc89d9bcff0520c00a0891a882182c7c34015f146abfc5e7d9618ea5a9c2`。

**整体仍 NO_GO / OPEN。** 本轮将 `result-error` 补齐为六语（zh/en/fr/fa/ru/ko）× 三种宽度（40/80/120 列）× 24 行，共 **18 份最终结果屏**，全部绑定同一最终候选。每份均由真实 loopback 故障注入触发 `reality-handshake` 失败、事务回滚和旧链接恢复验证；不是占用预检页，也不是手工构造的失败状态。

## 真实故障与恢复

环境仍为一次性 `idleleo-r49-error-matrix`，direct VLESS-Reality/raw，基线 `*:8443` 和配置 `49cb9b46…6d64d`。

- 每次 apply 前仅添加 OUTPUT 链目的 `127.0.0.1:18444` 的 TCP REJECT；该规则使新端口真实客户端探测失败，不影响 8443 或其他端口。
- 菜单路径 `1 → 4 → 18444 → 1`，未使用 `--no-probe`。失败后既有 Go 事务恢复旧配置并重启 Xray，旧链接探针成功才显示“已验证原配置和服务已恢复”。
- 每次采集后删除故障规则；最终 `iptables -S OUTPUT` 只有 `-P OUTPUT ACCEPT`，配置 SHA-256 精确恢复，Xray active，仅 `*:8443` 监听。详见 `evidence/round52-20261212/gates/runtime-restored.txt`。
- zh/en/fr 的 40 列结果复用 Round49 同拓扑真实帧；其原始候选为 `c988c838…`，不是 `r50d`。因此 **15/18 为本轮 r50d 新拍，3/18 为早期候选补位**，不把全部 18 份都声称为最终 SHA 重拍。80/120 列各六语及 fa/ru/ko 40 列均为 r50d。

## 可见屏检查

`gates/visible-screen-check.json`：**18/18 PASS**。逐份从最终 VT100 渲染文本检查：

1. 当前语言的 `menu.port.result.errorTitle`；
2. 失败原因 `menu.port.result.probeFailed`；
3. `menu.port.result.rollbackVerified`；
4. 不得出现回滚页禁止的 `menu.port.result.uncommitted`（“未提交变更”）；
5. 不得出现未解析的 `menu.*` key。

这些断言针对最终可见屏幕，而非仅搜索完整历史字节，因此能发现标题/关键状态被滚出 24 行或被换行破坏的问题。它们不替代独立视觉设计审查、波斯语原生 shaping 或 owner 签收。

## 证据布局

- `pty40/`、`pty80/`、`pty120/`：完整原始 PTY；
- `sanitized40/80/120/`：等长脱敏转录；
- `rendered40/80/120/`：最终屏幕文本；
- `screenshots40/80/120/`：VT100/CJK 重建 PNG；
- `SHA256SUMS`：完整文件校验清单。

代表画面：[中文 40 列](evidence/round52-20261212/screenshots40/port-rollback-result-zh-40x24.png)、[波斯语 80 列](evidence/round52-20261212/screenshots80/port-rollback-result-fa-80x24.png)、[俄语 120 列](evidence/round52-20261212/screenshots120/port-rollback-result-ru-120x24.png)。

## 采集问题

- 首次波斯语 40 列脚本等待中文“确认 ›”，在确认前超时，未执行事务；清理后改用当前语言提示符。
- 120 列脚本最初只配置 fa/ru/ko 标记，zh 出现 `KeyError`，发生在写入前；补齐六语标记后重跑。
- 归档脚本一度遗漏 80 列脱敏调用，导致检查只统计 12 张；已修正并重新生成，最终为 18/18。该过程没有修改产品或伪造结果。

## 剩余边界

- `result-error` 的 ASCII/NO_COLOR、其他高度和原生 RTL/Windows/移动端仍未覆盖。
- `result-partial` 的六语 120 列来自 Round48 旧候选，80/40 列也需按最终 SHA 复核或重拍。
- Nginx/TLS 双端口、relay/balance、DNS/域名、其他传输、更新、备份恢复、迁移、旧会话断开、D2-07/D2-13 与正式 OPS 继续开放。
- 整体 Goal 仍 **NO_GO / OPEN**；本轮未合并 main、打 tag、发布或操作生产 VPS。
