# Round156：证书所有权预览与交付索引收口

- 日期：2026-12-18
- 产品代码：`8c36c7794`（未改）；本轮候选从当前 HEAD 干净构建 `/tmp/r156-idleleo`
- 总体状态：**NO_GO / OPEN，RELEASE_AUTHORIZED=NO**

## 1. CI

| HEAD | 结果 |
|---|---|
| `2820a6597` | 31 checks = 18 success / 11 cancelled / 1 queued / 1 skipped / 0 failure → **INCONCLUSIVE**（被 `d98e37e41` 推送并发取消，非产品失败） |
| `d98e37e41` | 读取时仍在运行（3 success / 2 in progress / 2 queued / 1 skipped / 0 failure），**不写成通过** |

## 2. 证书所有权预览（P1-B，真实拒绝）

合成 sandbox root + 本地 2 天自签证书，执行 `xray cert clear --dry-run`（zh 人类输出 + en JSON）：

- `removed=0 kept=2`、`plan action=keep owner=unknown inUse=false`；
- 原因逐文件输出：`ownership is not proven by the manager's ownership record; not removed`；
- rc=0，`xray.crt`/`xray.key` 仍在，哈希不变（`7a2596cd…` 前缀）。

结论：所有权未证明时产品**拒绝删除**并给出可核对原因；这只覆盖 dry-run 预览，**不证明真实删除的确认门禁或回滚**。

## 3. 本轮未完成（无资源阻断，下轮优先）

- P1-A：端口输入/预览、备份归档选择/恢复预览的 0/EOF/SIGINT 矩阵。
- P1-C：用户添加/端口变更/备份创建成功结果页的六语实拍。
- P1-B：更新预检只读路径。
- VM 侧：客户端 VLESS 数据面与事务执行阶段信号。

## 4. 交付索引

`report.md` 顶部新增 Round149–156 汇总（不改历史结论与账本分母）；`tasks.md` 顶部新增 Round156 状态段。EVIDENCE 索引与 `menu-coverage.json` 已更新到本轮。
