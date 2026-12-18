# Round94：移除不可达的底层端口路径输入，核对常用用户流程

日期：2026-12-13。

产品提交 `16254ea3e6c1450aecc92ad8513ead87455df769`，候选 `idleleo-r94a` SHA-256 `1e71199af3f7c25a5f1e5f48bb164ef924f38547749b7529f56b9519753611c5`。catalog 保持 **1,292**。

**结论：当前菜单的用户增删/UUID 已自动使用受管 validator 和 systemd/sandbox 参数，服务操作只选择 Xray/Nginx，不要求普通用户填写路径。唯一直接询问 validator 与 service 名称的 `change-port` 是未注册的遗留死路由，已删除其交互函数和主循环分支。全量 Go test/vet、CLI race 通过。高级 CLI 的显式 `--validator/--service` 保留。整体 Goal 仍 NO_GO / OPEN。**

## 审计发现

- `menuUserChange` 自动设置受管 validator；root 使用 `/usr/local/bin/xray`，非 root 从 cfg.root 推导，并按环境附加 `--managed-systemd`、`--sandbox`、`--container`。普通添加流程只询问名称，高级选项仅用于自定义 UUID。
- 服务启动/停止/重启通过 `1=Xray / 2=Nginx` 选择受管 unit，不要求 systemd 可执行文件或服务管理器路径。
- 迁移验证使用 `menuMigrationValidator` 自动探测；缺少组件时显示阻断原因和预期受管路径，不提供自由文本路径输入。
- `menuChangePort` 仍保留旧的 validator/service 提问，但 `menuActions` 没有注册 `change-port` 或 `change set-inbound-port`，当前公开端口任务走 `public-port`。因此它是不可达遗留代码，不是当前用户可见的新阻断。本轮删除该死路由，避免未来误挂回普通菜单；没有修改 `change set-inbound-port` 高级 CLI 或业务 core。

新增回归检查所有 `menuActions` 不含该路由，并确保 `menu.go` 不重新出现 `menu.prompt.validator`、`menu.prompt.service` 或 `selected.mode == "change-port"`。

## 真实验证与采集限制

全量 `go test ./... -count=1`、`go vet ./...`、`CGO_ENABLED=1 go test -race ./internal/cli -count=1` 和 catalog check 通过。

在真实 `idleleo-r34-visual` 上运行 `r94a`，通过 `2 → A → r94cancel` 到达添加用户确认页。实际画面只有目标、入站节点、事务影响、默认取消、继续和高级 UUID；未出现 validator、`--validator`、service path 或服务管理器提问。确认页转录和实际 ANSI 渲染图已归档。真实配置 SHA-256 前后均为 `49cb9b46abd07d630ab1b527ea9928d4e2ab92e51b28bfc1bf2c9fc956e6d64d`，`r94cancel` 出现次数为 0，未新增用户。

采集器在随后的取消/多层返回与进程退出等待中超时，因此**没有把这次运行记为干净退出或完整取消 E2E**；确认页证据只证明到该阶段没有底层输入。另以 stdin `/dev/null` 验证非 TTY 调用按既有契约 rc=2 拒绝进入菜单。既有 Round81 六语添加/删除取消矩阵仍覆盖零写入取消，但不被误称为本轮重新执行。

## 未关闭

本轮没有执行真实用户添加、UUID 更新或删除事务，也没有重新验证分享/二维码。其他维护/备份归档路径输入属于对象选择或高级恢复流程，需另行核对是否应改为列表选择。完整六语矩阵、18 屏 owner、secondary、全拓扑、旧会话、原生终端、在线翻译和 OPS 继续 OPEN。整体 **NO_GO / OPEN**。

CI 已在产品提交 `16254ea3e6c1450aecc92ad8513ead87455df769` 核对：7/7 个 `pull_request` 检查及 push Privacy Guard 均为 success，详见 `evidence/round94-20261213/ci-product-head.json`。
