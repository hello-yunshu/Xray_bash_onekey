# 第十九轮增量验收报告 · 2026-12-07

## 结论

**完整 Goal 仍为 NO_GO / OPEN。** 本轮新增一项真实 `.223` Docker/Go ACME 与菜单证书孤儿清理运行，并在 Go 锁/组件更新层加入可供未来调度器复用的 held-lock API。两项均有明确范围：孤儿清理实测证明 Go 自有证书可安全识别并从隔离 Go-owned root 清理，不能证明 Bash-owned root 迁移后的续期 writer handoff；锁接口通过目标包测试、race、vet 和实际构建，不能证明 scheduler 已调用接口或 Bash cron 已交接。

开始时已 `fetch` 授权开发分支 `work/go-hardening-parity-20261119`；远程与本地均为 `c2df37284089f1d570a6556afa67073cab39eb49`，工作树保留历史未跟踪审计产物，未清理或一并暂存。仓库内没有 `AGENTS.md`。本轮只准备提交四个 Go 源/测试文件、Round19 证据及验收文档。

## 本轮实际完成

### D2-14：Go-owned 证书孤儿删除（局部通过，整体仍 PARTIAL）

在 Ubuntu `.223` 的一次性 Ubuntu 24.04 systemd Docker 环境，Go `xray cert issue` 通过 Pebble 本地 CA 执行 HTTP-01 验证并签发；Go 自身生成绑定证书/私钥路径和摘要的 ownership marker。随后普通 Go 证书菜单给出 cleanup preview，显示 `remove=1 / keep=4`；PTY 显式确认后删除孤儿目录。删除前重查 marker、Xray/Nginx 引用、服务、HTTPS、Xray 客户端连通性并在隔离容器内备份。删除后孤儿已不存在、cleanup plan 不再包含该目录；Xray/Nginx 保持 active，TLS HTTP 200、Xray-over-WS 客户端 HTTP 200/46 bytes，活动证书与 Bash cron 哈希未变。

此 CA 是本地 Pebble、域名为隔离测试域，不是公网 CA。运行没有在 Bash-owned 迁移 root 上执行，未测试 Bash renewal account/domain/webroot 的移交，也未改/删 `ssl_update.sh` cron。Bridge 审计结果为 `needs-fix`，原因仍保留，不能写成 audit clean。证据入口：[Round19 证书孤儿清理包](evidence/business/cert-go-owned-orphan-round19-20261207/README.md)。

### D2-07：held-lock 接口准备（不构成 writer handoff）

`UpdateLock` 现在可确认其仍持有指定规范化路径上的同一 live lock inode；`componentupdate.ApplyWithLock` 在调用方持有正确 root 的锁时复用现有事务，并把锁释放权留给调用方。常规 `Apply` 仍自行 acquire/release，未暴露 CLI 开关。新增测试覆盖路径匹配、路径替换、释放、锁复用及 nil/错误 root 的零写入拒绝。

固定 Go 1.27.4 镜像下，`internal/host` 和 `internal/componentupdate` 的普通测试与 race 均通过，`go vet` 退出 0；两份当前开发 delta 二进制构建成功并通过版本/help smoke。证据入口：[Round19 锁接口与构建包](evidence/business/schedule-lock-plumbing-round19-20261207/README.md)。

完整 `go test ./...` 已尝试但因 `.223` 主机 `/` 100% 满、Docker 构建临时文件 `no space left on device` 而未完成。该运行明确不计通过，也没有删除共享主机或 Docker 数据来腾空间。日志摘要注明原始完整 stdout 未留存。需由提交后的 CI 提供全量门禁结果。

独立只读 Round19 QA 未发现阻止本轮提交的实现、范围或索引问题；同时指出 held-lock API 的调用方必须保证 `ApplyWithLock` 执行期间不并发调用 `Release`。该生命周期前提已写入 API 注释；并发释放不属于本轮已验证用法。

首个提交 `376f3a3d375f3c3a8df215c44fd9589aadbb9dae` 的 8 条 CI 中 7 条通过，Test Install 失败：Phase 1 ANSI scanner 将新 PTY redaction helper 的两条 regex 字面量误判为 production output risk（`capture_go_menu_base.py`）。第二提交为该 helper 增加精确 test-fixture 分类后，Test Install 再次发现归档的扫描器测试日志中故意展示的转义反例被当作生产输出（83/1）。主 Agent 对 helper 与两份精确测试产物分别设置 test-fixture/test-evidence 分类及自检，没有 `.log` 全局豁免。最终本地 `python3 .github/test/test_color_output.py` **86/0**，原始输出见 `ansi-regression-final.log`；两次 CI 失败均保留。最终修复 SHA `e6f4e753efabe6a36a101424da3754f6cdaa183c` 的 7 条 PR workflow 与 push Privacy Guard **8/8 success**，run IDs 见[Round19 最终 CI 记录](evidence/business/schedule-lock-plumbing-round19-20261207/logs/ci-round19-final-sha-e6f4.txt)。

此 API 尚未接入 Go scheduler。Xray/Nginx 更新仍无定时 apply、合格的双组件签名 feed、Bash 更新 cron 的无损回滚交接、原有每日 cadence/retry 语义覆盖或上游发布。Guard 保持 fail-closed。D2-07 仍 BLOCKED/OPEN。

## 当前状态与停止边界

- **D2-14：PARTIAL。** 新增了 Go-owned 隔离根的实际孤儿删除与双服务/客户端前后验证；同一 Bash-owned root 的 Go renewal handoff、失败保留、ACME 状态转移及 Bash writer 移除仍未完成。
- **D2-07：BLOCKED/OPEN。** 新增锁复用的内部接口和目标包验证；调度器、定时组件写者与 Bash cron handoff 仍未做，Guard 不变。
- **D2-13：PARTIAL。** 仍缺安全可用的高于 Xray 26.11.9 的官方版本，不能伪造正向更新对照。
- **其余未关闭项不变：** Actions 在线翻译凭据、原生 bidi/RTL 终端、Windows/PuTTY 与移动端 SSH 覆盖等依赖仍开放或受环境阻断。负责人对当前菜单界面的签收已记录，但不等价于整体验收。

未合并主线、未打 tag、未发布、未访问生产 VPS。提交后的 CI 结果仅对其精确提交 SHA 记账；即使 CI 全绿，完整 Goal 也不能越过上述业务验收缺口。

## 证据入口

- [第十九轮完整验收账本](acceptance-ledger-round19-20261207.md)
- [第十九轮证据索引](evidence-index-round19-20261207.json)
- [证书孤儿清理运行](evidence/business/cert-go-owned-orphan-round19-20261207/README.md)
- [held-lock 定向测试、构建及全量测试环境限制](evidence/business/schedule-lock-plumbing-round19-20261207/README.md)
