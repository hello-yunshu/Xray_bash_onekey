# 第十五轮增量验收报告 · 2026-12-07

## 结论

**完整 Goal 继续 NO_GO / OPEN。** 本轮继续推进 D2-14，真实 Go 证书页及清理菜单首次在 Ubuntu 一次性 Docker/systemd/Xray + Pebble ACME 场景走完：实际 HTTP-01、真实 PTY 状态页、清理 dry-run、默认 No 取消、确认删除、Xray/客户端清理后验证，52 PASS / 0 FAIL。流程暴露并修复了一处产品缺陷：Xray-only 安装中未安装 Nginx，却把不存在的可选 Nginx 配置目录当成证书引用扫描失败，阻止了全部清理。新回归同时守住“若 managed Nginx 已安装但配置缺失，继续 fail-closed”。

该运行是在全新 Go-owned Xray-only root 上完成，**不是** Bash-owned 安装迁移后的同根证书对照，D2-14 仍 PARTIAL，整体 Goal 不通过。

## 本轮修复与证据

- 改动：`internal/deploy/certclear.go`；新增两条边界回归在 `internal/deploy/certclear_test.go`。未放松所有权校验、路径扫描、错误 include 或已有 Nginx 缺配置时的 fail-closed 规则。
- 复现边界：修复前真实 dry-run 返回不安全/不完整计划，runner 退出 42；没有执行菜单确认或删除。首次 runner 原日志被后续同目录重跑覆盖，这一证据缺口已在补充包中明确记录，不伪装为可复验原始 log。
- 修复后目标 Go 回归：6 PASS / 0 FAIL，Go 1.27.4；包含新正向边界、managed Nginx 缺配置负向边界，以及保留活动证书、未用证书可删、外部 include 与多 Xray 配置扫描。
- 构建候选 `idleleo` SHA-256：`c2e8e90814e072af1efe81ab18964b7c759bcb248278e185c6658efbf29dc55e`；`idleleo-recover` SHA-256：`60a5accf141405bd88169270277238693f27c040bb72900f4b5efe4e1faf0739`。
- Docker 真运行：Go PTY 菜单和 Xray 26.11.9；隔离 Pebble CA 真正获取 HTTP-01 challenge 并签发/续期；Not-due 不改文件；CA 不可达保留之前证书；新证书由 CA 根验证的 TLS 握手 `Verify return code: 0 (ok)`。
- 清理菜单：新的真实签发 `qa-orphan` pair 被明确计划删除；活动 `xray.crt`/`.key` 标记 in-use 并 keep；默认 No 后孤儿 pair SHA 不变；显式 Yes 后只删除孤儿 pair，活动证书/key SHA 不变，Xray 仍 active，真实 Reality 客户端返回 curl 0、HTTP 301、167 bytes。扩展 Phase G 与菜单共 52 PASS / 0 FAIL。
- PTY 真实屏幕转录、清理计划、构建信息和日志索引位于 [证据包](evidence/business/go-cert-menu-cleanup-fix-20261207/README.md)。它们是实际 PTY 捕获，不是设计样例或伪造截图。

## 对验收账本的影响

D2-14 从“缺迁移后 Go 普通证书菜单/清理实测”推进为“Go-owned Xray-only 状态/安全清理功能实测通过”，但**仍 PARTIAL**：缺同一个 Bash-owned root 上的经过验证 ownership handoff，随后再跑 Go 菜单与清理；Bash 无等价证书安全清理动作可做完全成对比较。既有 D2-07 ownership Guard、D2-08 固定历史 Bash 比较、D2-13 正向安全更新 apply 等仍未完成。Actions 在线翻译、真实 bidi shaping、Windows/手机终端也仍开放或受外部环境限制。

完整逐项判定继承并增补于[第十五轮完整验收账本](acceptance-ledger-round15-20261207.md)。不得把本轮 52/0 或视觉负责人已签收升级为整体验收通过。

## 边界

本轮仅修改 Go 证书扫描边界、增加对应回归并增补证据。真实环境只使用 Ubuntu `.223` 上的一次性 Docker/Pebble 夹具；容器与网络已清理。没有合并主线、打 tag、正式发布或操作生产 VPS。产品与证据提交 `358b25927a9026bbdef7e498f8d7fa573ca1ac8b` 已推送至当前授权开发分支；该 SHA 的 8 条 GitHub Actions workflow run（Privacy Guard push/PR、Go parity stage gate、preview qualification、CLI catalog、Go real-root、production parity qualification、Test Install）均已 success。此状态只验证该提交的工程门禁，不改变 NO_GO 判定。
