# Round45：partial 六语 80×24 与采集事故复盘

日期：2026-12-12。分支：`work/go-hardening-parity-20261119`。

**整体仍 NO_GO / OPEN。** `result-partial` 已补齐六种语言的真实 80×24 结果页；`result-error` 的法/波斯/俄/韩扩展因采集器失误未完成，不能计为覆盖。两次错误采集曾让 Reality 节点实际迁移到 `18444`，均已通过正式 `config edit` 事务恢复到 `8443`，最终配置哈希、服务和独立客户端探针正常。

## result-partial 六语完成

使用独立 `idleleo-r43-partial`（`none/ws`，loopback）和候选 `ef1cb9e6…`，每次输入新端口并确认提交，确认监听后才继续：

| 语言 | 真实端口变化 | 结果 |
|---|---|---|
| fr | 18087 → 18088 | COMMITTED / 无客户端探针结论 |
| fa | 18088 → 18089 | COMMITTED / 无客户端探针结论 |
| ru | 18089 → 18090 | COMMITTED / 无客户端探针结论 |
| ko | 18090 → 18091 | COMMITTED / 无客户端探针结论 |

加上 Round44 的英文 `10086 → 18086` 和中文 `18086 → 18087`，六种语言均有真实 80×24 partial 页面。四语新端口均实际监听，Xray active；最终 `127.0.0.1:18091` 监听中，配置 SHA-256 `3f43945c631a1673417408b84a68a716208c7de4531daedb111e7599c76c579b`。

截图：

- [fr](evidence/round45-20261212/partial-screenshots/port-partial-result-fr-80x24.png)
- [fa](evidence/round45-20261212/partial-screenshots/port-partial-result-fa-80x24.png)
- [ru](evidence/round45-20261212/partial-screenshots/port-partial-result-ru-80x24.png)
- [ko](evidence/round45-20261212/partial-screenshots/port-partial-result-ko-80x24.png)

所有页面均显示“配置已提交/配置验证通过/Xray 运行中”与“客户端未验证、未返回探测结论”的警告。波斯语只证明原始转录和终端渲染内容，不证明原生 RTL shaping。40/120 列、ASCII、物理终端和 owner 视觉签收仍开放。

## r45 result-error 采集事故

为补四语回滚页，新采集器出现两次同步/编程错误：

1. 第一版在发送确认前没有重置 PTY 读取位置，误把旧主菜单的通用提示符当作结果，提前关闭本地 PTY；远端菜单继续执行。过早删除 `18444` 故障规则后，新端口探针成功，事务实际提交到 `18444`。
2. 第二版等待结果时误用不存在的 `m.os.read` 属性，采集中断；同样在清理后实际提交到 `18444`。

两次都没有把残缺帧作为回滚证据。发现后停止采集，终止遗留菜单进程，并执行正式事务：

```text
xray config edit --public-port 8443 --port 8443 --yes --json --container
```

两次均 rc=0，`newSha256=49cb9b46…6d64d`，`realityProbe=ok: … through 127.0.0.1:8443`。最终：

- 配置 SHA-256 恢复为 `49cb9b46abd07d630ab1b527ea9928d4e2ab92e51b28bfc1bf2c9fc956e6d64d`；
- Xray active，监听 `*:8443`；
- 无残留 `/tmp/idleleo-r43b` 菜单进程，无 `18444` iptables 规则；
- 独立 doctor 客户端探针 rc=0，HTTP/1.1 200、589 bytes、REAL_CLIENT_PASS；9 OK / 2 WARN / 0 FAIL / 2 SKIP。

事故说明“等待通用提示符 + 清理故障规则”不能作为事务完成判据。Round43 已验证的中英文回滚证据不受影响，但法/波斯/俄/韩 result-error 仍为 **NOT_COVERED**，需要后续使用结果独有标记、读取位置推进和配置状态闭环重新采集。

## 未关闭

- result-error 其余四语及两结果页的 40/120 列、ASCII/RTL、owner 签收；
- 旧用户断开证据、Nginx/TLS、relay/balance、DNS/域名、其他传输、更新、备份恢复与迁移；
- 18 屏最终审计、动态消息、在线翻译、Windows/手机、D2-07/D2-13、正式 OPS。
