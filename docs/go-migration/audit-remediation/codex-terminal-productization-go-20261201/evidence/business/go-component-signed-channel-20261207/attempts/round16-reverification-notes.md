# Round 16 复验尝试记录

以下命令包装/环境尝试均未作为产品通过证据：

- 第一次 SSH 命令的引号边界错误，`go test` 实际在 Go 容器外启动，输出 `bash: line 1: go: command not found`。未运行产品测试；随后改为 Docker 内执行。
- 第一次 Docker race 复跑未挂载 Ubuntu 已有 Go module cache，下载 `golang.org/x/text v0.43.0` 返回 `unexpected EOF`；`componentupdate` 与 `release` 包通过，`cli` setup failed。挂载缓存后，三个包 race、vet 与构建均通过。
- 使用 `CGO_ENABLED=1` 构建得到另一份 candidate SHA-256 `cf9c6272000c77e4a4d82ffc0410715542deaa38767ece437aeade78d260c950`；该构建 race/vet 通过，F13 在正确加入 Nginx 搜索路径后为 60/0。此候选不是本轮固定交付构建。最终按 `CGO_ENABLED=0` 的固定构建命令复现 SHA-256 `c3ee3259da81a4a309e6d7ac7ecf709c91db3e286e42e7d882acdbc534820aaf`，race/vet 通过；原始 F13 60/0 证据针对同一 c3ee 候选。
- 首次 F13 重跑错误传入不支持的 `--evidence` 参数，退出 2；之后移除该参数。未计通过。
- F13 正确参数但镜像默认 PATH 未含 `/usr/local/nginx/sbin`，获得 30 PASS / 0 FAIL 后明确报 `UNSUPPORTED_ENVIRONMENT: nginx must be installed in the container` 并退出 2。该 partial run 被排除；将真实 Nginx 所在目录加入 PATH 后，另一候选 cf9c 的 F13 为 60 PASS / 0 FAIL。
- 尝试将新构建复制覆盖 the previously prepared output directory 时因目录权限拒绝；没有覆盖或改动旧产物。之后使用独立的 `build-final` 和 `round16-build` 目录。
- 本机 i18n 检查因本机没有 Go 而拒绝运行；Ubuntu 侧第一次 Docker-backed Go helper 未保持 stdin，报告 `Go fmt validator produced no result`。将 wrapper 改为 `docker run -i` 后，pinned Go 1.27.4 环境输出 `Go catalog validated: 646 messages`。

所有可复验的尝试输出按类别保存在同目录 `attempts/`；只有 c3ee 固定候选构建及既有精确候选 F13 进入本轮主要通过结论。
