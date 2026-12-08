# Round 26：证书续期写入者交接验收

日期：2026-12-09
分支：`work/go-hardening-parity-20261119`
本轮基线：`7138d99b32baa7d986797f15e02e0c8267c526c1`
验证位置：隔离 Ubuntu 主机上的一次性 Docker 容器；未在本机运行 Docker，未操作生产 VPS。

## 结论

**Round 26 证书续期写入者交接：PASS。整份终端产品化 Goal：仍不能据此宣告完成。**

旧 Bash/acme.sh 证书账户已通过真实签发与续期建立，Go 导入并复用同一账户，成功完成后续真实 ACME HTTP-01 续期。证书序列号及指纹变化，TLS 校验和经过 Xray/Nginx 的客户端请求均通过。事务记录现覆盖导入的 key/state；导入失败且有残留时不再清空回滚账本。

完整门禁和原始运行摘要在本目录 `logs/`。历史整份 Goal 台账中仍有外部阻断/平台范围项；本报告仅关闭本轮证书交接，不覆盖那些记录。

## 本轮产品修改

- ACME 账户导入支持 EC SEC1、RSA PKCS#1、PKCS#8 私钥，验证 acme.sh `ACCOUNT_URL` 与目录 authority 一致，并按 acme.sh 实际算法验证 `CA_KEY_HASH`（密钥 PEM 原始字节的 SHA-256、标准 Base64）。
- 账户 key/state 以私有权限、独占创建、文件与目录同步的方式写入。状态创建失败会清理部分导入；若清理后仍有残留，bridge 保留 staged 账本并进入回滚/恢复流程，不把未知文件当作自己的内容删除。
- bridge 仅在确认账户材料可用并完成 Go 接管时删除 `ssl_update.sh` 项目 cron；保留无关/管理员 cron 和未接管的 `auto_update.sh`。提交事务记录 account key/state 摘要，回滚只移除与账本摘要一致的导入物。
- systemd 清点适配 Ubuntu usr-merge 的 `/lib` 别名；只允许指向扫描范围内 unit 或 `/dev/null` 的安全 alias。
- 按维护者的字体要求：程序不指定、不打包、也不要求安装 CJK 或其他语言字体；终端使用主机默认字体及其正常 fallback。本轮没有安装字体包。Round22 六语真实 PTY 图使用 Ubuntu 默认 `monospace` fallback，依据见 `../../pty/candidate-ff6db2d-20261209/README.md` 与 `system-default-font.txt`。字体是终端/宿主能力，不作为应用依赖。

## 测试和真实运行结果

- Ubuntu 上 Go 1.27.4 容器内：gofmt、`go test -mod=vendor ./...`、`go test -race -mod=vendor ./internal/acme ./internal/legacybridge`、`go vet -mod=vendor ./...` 全通过。完整逐包输出在 `logs/go-gates.log`。
- 最新 `idleleo` SHA-256：`2a9f7c3612c4f050135f80ead56f0430a790ef43a49bcd90e365bc8b958aa58b`；`idleleo-recover`：`7ab2d72c3b9398cb90b7afdc8af8477ae9a24422b5ea9f24825890dcbd1debec`；Xray fixture：`e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`。本轮候选二进制是在隔离源码树中构建，使用 `-trimpath -buildvcs=false`；这些 SHA 与之前冻结的候选不同，不能混用旧哈希。
- 隔离 Pebble CA 记录到 1 次账户注册、3 次成功 HTTP-01 challenge。Bash/acme.sh 初始签发与强制续期后，bridge 清点无续期 blocker，导入账户 URL/KID 与源账户匹配。
- Bridge 审计显示需修正私钥权限；预检/确认后 Go activation 执行权限修复、保留服务在线并安装原生证书续期任务。管理器更新锁串行化遵循锁的 Idleleo/Bash 写入流程。activation JSON 报告 writer handoff 已提交并移除 1 条 `ssl_update.sh` 项目 cron。
- Go 续期真实请求 Pebble 并取得新证书：serial 从 `710A680E6FB2A6DE` 变为 `22289EE3EDEB3C59`，SHA-256 指纹变化；续期结果 `issued=true`、`reloaded=true`、`accountUrlMatchesLegacy=true`。
- 续期前后 TLS 探测均为 HTTP 200、`sslVerify=0`；真实 Xray 客户端通过 Nginx 到 HTTP upstream 返回 HTTP 200、46 bytes。Xray/Nginx 运行状态为 active。Pebble、业务容器和本轮 network 均已清理。
- Ubuntu 主机磁盘验收前后可用空间均约 4.6 GB，超过脚本 2.5 GB 的启动门槛。本机没有启动 Docker。
- 所有权边界：文件 digest 与设备/inode/ctime 校验，加上共享更新锁，可保护协作的 Idleleo/Bash 写入流程；标准路径删除的最后一个系统调用窗口不是对不遵守锁的恶意 root 进程的绝对防护。该受信任 root/宿主级并发攻击不属于本次 Docker 业务夹具所覆盖的威胁场景；不同内容或身份立即拒绝并进入人工恢复。

## 失败尝试与纠正记录

- 初次测试同步把三个 Go 文件放到隔离树根目录，全仓测试发现混包；移动到各自包目录后重跑，全仓测试通过。
- 首次本机调用找不到 Go 工具；改为按约定在 Ubuntu 的 Go 容器执行，不改产品工具链。
- 容器构建出的二进制归 root 所有；通过已缓存 Go 容器内 chmod 后继续，没有放宽目录权限。
- Bridge 审计的 `needs-fix` 是真实发现：源私钥权限不符合 Go 运行要求。真实 activation 执行修正后完成交接，不把审计结果伪报为无问题。
- 旧失败运行留下本任务前缀的容器/network；核对名称、镜像和容器状态后仅清理本轮专属资源。最终运行日志和资源清理复核均已保存；旧 `failure-summary.txt` 未作为成功证据交付。

## Goal 总体状态与边界

负责人先前已接受实际终端界面。当前可复用的 Round22 证据包含 18 屏独立 QA、六语、40/80/120 列、24/40 行、默认终端字体，并已记录真实 PTY 与客户端证据。本轮没有更改菜单渲染或翻译目录。

早先总报告仍列出需按最新状态另行复核的范围：Actions 真实增量翻译凭据/权限、无 bidi 终端中的 RTL shaping、Windows Terminal/手机 SSH 等未执行平台，以及仓库 `AGENTS.md` 流程项。Round 26 不虚构这些环境，不降低契约门槛，也不以本轮证书 PASS 替代整份 Goal 验收。详细来源与状态见上级目录 `report-round2-20261203.md`、`handoff-round2-20261203.md` 和本轮冻结分支最新台账。

## 复验入口

在有相同授权 Ubuntu Docker 环境、已缓存 `idleleo-e2e:24.04` 与 Pebble 镜像时，可先检查候选摘要，再运行本目录的 `run_host.sh`；脚本只创建 `idleleo-cert-handoff-r26-*` 临时网络和容器，并在成功时清理。实际验收产物为 `logs/real-docker-e2e.log`、`logs/pebble-summary.txt`、`logs/tls-before.txt`、`logs/tls-after.txt`、`logs/xray-client-probe.txt`、`logs/services-final.txt`。
