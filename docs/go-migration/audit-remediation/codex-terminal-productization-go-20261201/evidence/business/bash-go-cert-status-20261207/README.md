# D2-14 Bash/Go TLS 证书同任务实测（局部）

## 判定

**PARTIAL；D2-14 未关闭，整体 Goal 继续 NO_GO / OPEN。** r15 是当前唯一有效的完整运行。它证明了同一张测试证书在 Bash 状态菜单与 Go 状态命令中的读取、Nginx TLS 客户端校验，以及真实 Xray TLS/WebSocket 客户端经 Nginx 到隔离 HTTP origin 的请求；不证明 Go 普通管理菜单可在 Bash-owned 状态直接访问，也不证明证书签发、续期、清除与失败回滚的 Bash/Go 生命周期等价。

## 候选与环境

- Go 产品源码：`edc263d4bdd40799cfea44ec098cb35b79abc14a`（当前开发分支最新产品代码；主分支无合并）。只打包 `go.mod`、`go.sum`、`cmd/`、`internal/`、`vendor/`，避免包含审计产物。归档 SHA-256 见 `logs/source-archive.sha256`。
- Go：固定 `golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5` 构建；二进制 SHA-256 `cced1ee3eae47e0ac3b74c56a3e6c33e0806384d86d5cf329db89cb19129f150`，见 `logs/go-build.log`。
- Bash：冻结 `0fa7052e51b9bd7e6ffb46bc86befb006034da3c`，`install.sh` SHA-256 `a8e4d850da40295303785d17bc3ee629574932b56aef9ae3905baf4e6797358c`。
- 运行位置：Ubuntu `.223` 上一次性 `idleleo-e2e:24.04` systemd 容器；镜像和容器 ID 见 `logs/docker-*-id.txt`。容器外没有操作服务或 VPS。Xray 26.11.9 的二进制摘要与版本见日志；Nginx 实际安装并 active。

## r15 实际验证

1. 本地测试 CA 签发 90 天的 `cert-qa.invalid` 证书。该证书仅在临时容器使用，CA 私钥在签发后删除，没有私钥纳入仓库。证书放在 Go 路径 `/etc/idleleo/cert/xray.crt` 与 Bash acme.sh 约定目录。`logs/artifact-and-cert-hashes.sha256` 和 `logs/bash-go-cert-files-equal.txt` 证明两边读到的证书及私钥逐字节一致。`openssl verify` 返回 `OK`。
2. Bash 冻结菜单真实 PTY 进入 Xray/TLS → 证书相关 → 证书状态，实际显示生成日期、已生成 0 天、剩余 90 天。原始脱敏帧：`pty/bash-cert-status.pty.log.gz`。它按文件修改时间和固定 90 天估算剩余日数。
3. 同一已安装 Bash 管理状态下，Go PTY 显示“检测到 Bash 管理的安装”，提供迁移方案/备份/检查入口并安全退出；不能把该状态冒充成 Go 普通管理菜单。真实入口帧：`pty/go-migration-entry.pty.log.gz`。Go 状态通过真实 `xray cert status --json` 命令读取同一证书，报告实际 `notAfter`、续期日期、`remainingDays=89`、`due=false`，且续期 timer 未安装；原始 JSON：`logs/go-cert-status.json`。
4. Nginx 配置同一张证书并监听隔离容器 `127.0.0.1:9443`。真实客户端 `curl --cacert` 严格验证证书链、HTTPS 请求返回 `httpStatus=200`、`sslVerify=0`；证书链独立验证输出见 `logs/cert-chain-verify.txt`。
5. Xray 26.11.9 实际运行，服务端和客户端 `xray run -test` 均返回 `Configuration OK`；Xray 与 Nginx 都为 `active`。Xray 客户端以本轮 leaf 证书 SHA-256 pin 连接 Nginx TLS，再经 `/ws` 到 Xray VLESS inbound，通过 SOCKS 请求隔离 origin，得到 HTTP 200、46 bytes。Nginx access log 同时记录 `/ws` 的 HTTP 101；探测结果、客户端日志、服务端日志和响应体见 `logs/xray-tls-client-*` 与 `logs/r15-*`。
6. 完整 runner `logs/runner-r15.log` 返回 exit 0；容器镜像 ID、容器 ID、构建摘要、证书事实、PTY、服务和哈希都纳入本目录索引。r12-r14 的失败原因仍按尝试历史保留，不计入通过数。

## 为什么仍为 PARTIAL

- Go 管理菜单在 Bash-owned 状态下正确呈现迁移门禁。要对比 Go 的普通证书菜单，需要在隔离实例中先完成实际 Go migration/activation；本轮没有将 Bash 标记移除来伪造“已接管”。
- 本轮只对照状态读取，未跑 Bash 与 Go 的证书签发/续期/清除、失败保留旧证书、定时器或重启恢复同任务。
- 本次 Xray 客户端 probe 只证明隔离 Docker 内指定测试证书 pin、测试 VLESS 用户、Nginx WS 反代与本地 HTTP origin 的数据通路；未验证公网上游、完整生产配置或证书轮换后客户端 pin 的更新流程。
- Bash 的 90 天基于文件 mtime 估算，Go 按证书 `NotAfter` 精算为 89 天。此差异已记录，未擅自批准为等价；Go 展示实际到期与续期时间是本次状态命令观察到的行为。

## 重放入口

在具备本轮隔离 seed 的 Ubuntu `.223` 上，以同版本 Go 二进制、冻结 Bash seed、真实 Xray seed 和 `run_inside.sh` 运行。准确 runner、PTY helper、脚本与所有原始日志均已纳入索引。尝试历史及排除原因见 [`attempts/chronology.md`](attempts/chronology.md)。逐文件哈希与脱敏结果见 [`evidence-index.json`](evidence-index.json)，可重验的文件清单见 [`SHA256SUMS`](SHA256SUMS)。
