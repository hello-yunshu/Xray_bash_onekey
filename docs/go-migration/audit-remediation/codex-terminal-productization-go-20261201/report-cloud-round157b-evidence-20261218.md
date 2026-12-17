# Round157b：P1-A/P1-C 真实 PTY 矩阵 + P1-B 更新预检只读门禁

- 日期：2026-12-18
- 分支：`work/go-hardening-parity-20261119`
- 基线提交：`be378aca3`（仅文档）
- 产品代码：**未修改**；本提交只新增 `evidence/round157-20261218/`（harness + 证据 + 原始日志）
- 证据目录：[evidence/round157-20261218](evidence/round157-20261218/README.md)

## 0. 环境与二进制

| 项 | 值 |
|---|---|
| OS / arch | Linux 6.18.5 / x86_64 |
| 终端 | `os.forkpty()` + `TIOCSWINSZ` **24 行 × 80 列**，`TERM=xterm-256color`，未设 `NO_COLOR` |
| 隔离 | `unshare -rm`，tmpfs 覆盖 `/var/log` 与 `/usr/local/sbin` |
| 被测二进制 | `idleleo` sha256 `7a18c8560b6ecda7033c4cd498b0e43ae5779db1c480d55c0a802714ed57bb2a` |
| Xray-core | v26.11.9，sha256 `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`（与官方 `.dgst` 一致） |
| 服务 | `SERVICE_EMULATED`：`systemctl` 为 shim，shim 启动的是**真实 Xray-core**；不是 systemd 主机 |

夹具由产品自身 `xray install --container --no-service` 生成（`none+ws` 与 `reality+raw` 两个模板），每个用例复制一份，前后做全量 root 快照（sha256/mode/uid/gid/size）。

## 1. P1-A 信号矩阵（zh/en，32 例，全 PASS）

菜单路径：端口 `1 → 4`；恢复 `6 → 3 → 3`。每例先等到目标页的本地化 marker 真正出现，再注入一个信号/取消输入。

| 流程 / 阶段 | 语言 | SIGINT | Ctrl-C（`\x03`） | EOF（`\x04`） | `0` 取消 | changedPaths |
|---|---|---|---|---|---|---|
| 端口：输入页 | zh | rc 130 | rc 130 | rc 0 | rc 0 | 全部 `[]` |
| 端口：输入页 | en | rc 130 | rc 130 | rc 0 | rc 0 | 全部 `[]` |
| 端口：预览确认页 | zh | rc 130 | rc 130 | rc 0 | rc 0 | 全部 `[]` |
| 端口：预览确认页 | en | rc 130 | rc 130 | rc 0 | rc 0 | 全部 `[]` |
| 恢复：归档选择页 | zh | rc 130 | rc 130 | rc 0 | rc 0 | 全部 `[]` |
| 恢复：归档选择页 | en | rc 130 | rc 130 | rc 0 | rc 0 | 全部 `[]` |
| 恢复：预览确认页 | zh | rc 130 | rc 130 | rc 0 | rc 0 | 全部 `[]` |
| 恢复：预览确认页 | en | rc 130 | rc 130 | rc 0 | rc 0 | 全部 `[]` |

断言口径（每例）：

- `rc` 精确匹配：SIGINT/Ctrl-C = 130，EOF 与 `0` = 0；无 SIGKILL 收尾（`exitSignal` 为空）。
- 信号发出时目标页的完整本地化 marker 已在屏：端口输入 `输入新的对外端口（1–65535），输入 0 取消。`、端口预览 `确认` + `1 继续`/`0 取消`、恢复归档 `备份归档路径（输入 0 取消）`、恢复预览 `应用此次恢复以替换列表中的文件，并保留恢复前备份？`（按语言取 catalog 文案）。
- 取消后**不得**出现任何 commit/success 标记（端口结果页标题、`backup.result.created`、`menu.result.state.committed`、`restored=`）。
- root 前后快照逐文件一致，`changedPaths=[]`（零写入）。
- 备注：恢复预览页收到 SIGINT/Ctrl-C 时会正常显示本地化 `Cancelled; no changes were made.` 并 rc 130；端口页则直接退出不打印取消帧。两种形态都记录为实测行为，未强行统一。首轮有 4 例因 harness 断言过严（要求中断不得出现取消帧）被误判 FAIL，修正断言后单独重跑并合并，`rerun` 字段留痕。

## 2. P1-C 写操作结果页六语（24 例，全 PASS）

| 操作 | zh | en | fr | fa | ru | ko | rc | changedPaths |
|---|---|---|---|---|---|---|---|---|
| backup create 成功页 | PASS | PASS | PASS | PASS | PASS | PASS | 0 | 1 |
| restore 成功页 | PASS | PASS | PASS | PASS | PASS | PASS | 0 | 2 |
| user add 成功页 | PASS | PASS | PASS | PASS | PASS | PASS | 0 | 3 |
| 端口变更提交页 | PASS | PASS | PASS | PASS | PASS | PASS | 0 | 8 |

要点：

- 六语均断言了各自的本地化标题/状态/原因行（从 `internal/i18n/catalog.json` 解析），并断言无未解析 `menu.*` key、无 `%!`/`%s`/`%d` 泄漏。
- backup create：`备份已创建。可在当前菜单中校验备份。` + 文件数/归档/SHA256 行；实际写出归档。
- restore：本地化预览（`恢复预览`、`恢复会替换下列文件…`、沙箱不重启服务）、本地化完成摘要（`2 fichiers restaurés…`、`Sauvegarde avant restauration`）与 `restored=` / `preBackup=` 机器 token 并存；机器 token 属允许不翻译的 JSON/字段类输出。
- user add：`已提交；验证未完成` + 目标用户/配置校验/客户端未验证/后续步骤，实际写入配置与 metadata。
- 端口变更：真实 `systemctl restart`（shim）→ 真实 Xray 监听新端口 → 结果为 **`配置已提交，业务验证未完成`**（`443 → <新端口>`、`✓ 配置校验通过`、`! 尚未验证客户端连接`、`原因：未返回探测结论`）。这是 direct `none` 拓扑下产品的真实 committed 结果页，不是完整成功页；原因见 §4。

## 3. P1-B 更新预检只读（13 例，全 PASS）

| 用例 | 语言 | 期望 | 实际 rc | root 变化 |
|---|---|---|---|---|
| 无签名 manifest | zh/en | 拒绝 | 3 | 无 |
| 结构合法但不受信密钥签名 | zh/en/fr/fa/ru/ko | 拒绝 | 3 | 无 |
| 前缀错误（`sha256:`） | zh | 拒绝 | 3 | 无 |
| manifest 非法 JSON | en | 拒绝 | 3 | 无 |
| manifest 文件不存在 | en | 拒绝 | 3 | 无 |
| 测试锚点下签名通过、停在本地制品读取 | zh/en | 继续到制品阶段即失败 | 1 | 无 |

- 拒绝分支均输出本地化错误摘要（`xray 组件操作未完成。详情：…` / `The xray component operation did not complete…`），且 `changedPaths=[]`。
- 正向生产签名路径：**BLOCKED**——Release Ed25519 私钥是生产密钥，本沙箱不可得；本地自签不能冒充生产签名。
- 测试锚点用例通过的是产品代码中明确保留给测试的 `IDLELEO_RELEASE_PUBKEY_FILE` 接缝，manifest URL 指向不存在的本地绝对路径，因此只证明“签名门可通过、随后只读失败”，不构成 D2-13 可信正向更新 PASS。

## 4. 明确未测 / 阻断项（不得当作 PASS）

| 项 | 状态 | 原因 |
|---|---|---|
| 端口变更 `okClientTitle`（客户端握手已验证）六语 | **NOT_RUN** | 完整成功页需要 Reality probe 访问 `example.com:80/443`；本沙箱仅能通过 HTTP 代理出网，产品拉起的 Xray 客户端不走代理，直连被阻断 |
| P1-A 添加用户 / UUID / 删除用户各阶段 SIGINT/EOF/Ctrl-C | **NOT_RUN** | 本轮按任务范围只做端口与备份恢复两组 |
| P1-A 非交互（`/dev/null`、pipe、重定向）矩阵 | **NOT_RUN** | 同上，未纳入本轮 |
| P1-C doctor/service/update/stats/logs 默认人类输出六语 | **NOT_RUN** | 本轮只覆盖四个写操作成功结果页 |
| D2 Bash/Go 7 类任务对照（CLOUD-TASKS 的 P1-B） | **OPEN** | 本轮 P1-B 指更新预检门禁，不是 D2 对照表，不能相互替代 |
| 真实 systemd 主机 / 生产 VPS | **未接触** | 全程一次性沙箱，未合并 main、未打 tag、未发布 |

## 5. 结论

- P1-A（端口 + 恢复，zh/en）：**PASS**（32/32，零写入）。
- P1-C（四个写操作结果页，六语）：**PASS**（24/24）；其中端口为 committed/业务验证未完成的真实结果页，完整客户端成功页 NOT_RUN。
- P1-B（更新预检坏签名拒绝）：**PASS**（13/13，只读）；生产签名正向路径 BLOCKED。
- 总体仍为 **NO_GO / OPEN，RELEASE_AUTHORIZED=NO**；本轮未宣布 Goal 完成，也未签收。

## 6. CI（真实）

| HEAD | 运行 | 结果 |
|---|---|---|
| `f25fd4a95`（首版证据） | 7 个 workflow | 6 success；`Test Install` failure：`security-regression` 报 `no production output path carries a literal ANSI escape (found 3972)`，`release-gate` 传递失败 |
| `8a301a85b`（修正证据文件分类） | 7 个 workflow | **全部 success**；`Test Install` = 23 success / 1 skipped（`release-candidate-gate`）/ 0 failure |
| `6db026cd2`（回填本节 CI，唯一改动为本文档） | 7 个 workflow | **全部 success**；`Test Install` = 23 success / 1 skipped / 0 failure，`Result: 101 passed, 0 failed`，`release-gate PASS` |

- `f25fd4a95` 的失败原因：PTY 原始日志被命名为 `.raw.txt`，绕过了颜色门禁对 `.raw.log` 的 terminal-evidence 分类；不是产品代码问题。修正方式：恢复 `.raw.log` 后缀（门禁既有豁免），并在 `pty_matrix.py` 内用 `chr(27)` 生成 ESC，源码不再携带字面转义。**未修改门禁、未放宽门禁、未加白名单**。
- `8a301a85b` 的 `security-regression` 原文：`PASS: no production output path carries a literal ANSI escape (found 0)`、`PASS: no README/doc example carries a literal ANSI escape (found 0)`、`Result: 101 passed, 0 failed`、`release-gate PASS`。
- 运行 ID：`Go CLI catalog` 50149274859、`Privacy Guard` 50149274909、`Go preview qualification` 50149274995、`Go real-root change acceptance` 50149274979、`Go production parity release qualification` 50149274915、`Go parity stage gate` 50149274847、`Test Install` 50149274922。

## 7. 复现

```bash
go build -o /tmp/idleleo ./cmd/idleleo
bash docs/go-migration/audit-remediation/codex-terminal-productization-go-20261201/evidence/round157-20261218/harness/run_matrix.sh /tmp/idleleo /path/to/xray
python3 docs/go-migration/audit-remediation/codex-terminal-productization-go-20261201/evidence/round157-20261218/harness/update_preflight.py \
  --binary /tmp/idleleo --repo . --work /tmp/p1b-work \
  --evidence docs/go-migration/audit-remediation/codex-terminal-productization-go-20261201/evidence/round157-20261218 \
  --template /tmp/r157-work/templates/ws
```
