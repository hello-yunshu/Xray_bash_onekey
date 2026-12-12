# D2-14 实跑尝试时间线

仅 r15 为本目录当前有效完整运行。r11 是有效但范围更窄的先前运行；其他失败尝试都保留为排除项，不计入通过范围。

| 轮次 | 结果 | 排除原因 / 修正 |
|---|---|---|
| r1 | 失败 | Nginx `try_files` 夹具把 `/` 返回 404；修改静态站点路由后重测。保存 `r1-nginx-index-miss/`。 |
| r2 | 失败 | PTY helper 在吞掉初始首页提示后又等待同一提示，Bash 会话超时；重写为基于提示边界的输入序列。保存 `r2-pty-initial-prompt/`。 |
| r3 | 失败 | 自签 leaf 被真实客户端拒绝；改用测试 CA 签发 leaf。Xray 数据面尝试未通过，不作成功声明。保存 `r3-untrusted-leaf/`。 |
| r4 | 部分 | Bash/Nginx/Xray 已启动且 Nginx TLS 探测通过；Xray 客户端仍报 unknown authority，runner 因该客户端退出。排查后没有关闭验证，而是保留该次失败并重新设计隔离客户端验证。保存 `r4-xray-client-unknown-authority/`。 |
| r5 | 失败 | Go CLI 不支持 `menu` 子命令，错误调用只显示帮助。检查真实入口后确认交互菜单由 TTY 且无业务子命令进入。保存 `r5-go-menu-command/`。 |
| r6 | 失败 / 诊断 | 初版 PTY 在父进程设置窗口大小，Go 的早期 TTY 检测先于该设置而判为非 TTY。将窗口大小设置移到子进程 exec 前；随后真实发现 Bash-owned 安装会进入迁移门禁，不能直接按普通主页编号操作。保存 `r6-pty-not-tty.failed.log`。 |
| r7 | 失败 | helper 只同步到容器子目录，但 runner 使用挂载根目录的旧副本。修正为同步到容器实际读取路径。保存 runner。 |
| r8 | 运行通过但候选无效 | PTY 与证书探测通过，但 Go 二进制基于较早源码 `c2c7146`，早于当前产品菜单代码；明确排除。原始日志保存在 `excluded-r8-stale-c2c714-source/`。 |
| r9 | 运行通过但重放包不合格 | 使用了当前 `edc263d` 构建；检查发现测试脚本把固定 UUID 写入源文本，违反证据脱敏规则。改为运行时随机 UUID 并重跑。保存 runner。 |
| r10 | 运行通过但重放路径不够干净 | 同候选运行通过，测试脚本中容器内 acme 路径用了 `/root` 字面值；改为 `$HOME` 后以同一候选重新跑。runner 保留在 `excluded-r10-absolute-test-path/`。 |
| r11 | 有效但范围较窄 | 当前产品提交 `edc263d4bdd40799cfea44ec098cb35b79abc14a` 的源码子集，在 Go 1.27.4 固定容器构建；真实 Bash/Go PTY、Go 证书状态 JSON、同字节证书/私钥、可信 TLS 客户端 HTTP 200、Xray 配置测试及服务 active 全部完成。结果保留在主目录日志中，后续 r15 扩展了 Xray TLS/WebSocket 客户端探测。 |
| r12 | 失败 | Xray 客户端配置通过，但容器内缺少 `cert-qa.invalid` hosts 映射，TLS 客户端连接未建立。保存 `r12-xray-client-dns-missing/`。 |
| r13 | 失败 | hosts 映射已修正，Nginx 记录 WS 101；Xray Freedom 默认安全规则阻止测试客户端访问私网 origin。保存 `r13-xray-default-private-target-block/`。 |
| r14 | 探测通过，runner 不完整 | 按 Xray 默认策略加入仅限 `127.0.0.1:8080/tcp` 的隔离测试 allow 规则后，客户端请求成功；但 runner 调用 PTY helper 的挂载路径错误，未完成全程验收。保存 `r14-successful-probe-runner-mount-error/`。 |
| r15 | 当前有效运行 | 修正 runner/helper 路径后，以 `edc263d4bdd40799cfea44ec098cb35b79abc14a` 产品源码子集构建。Bash 状态菜单与 Go 迁移门禁 PTY、Go 状态 JSON、相同 cert/key、Nginx 可信 TLS 客户端、Xray 服务端/客户端配置测试、Xray TLS+WS 客户端通过 Nginx 到本地 HTTP origin（HTTP 200、46 bytes）、两个服务 active 均完成；`logs/runner-r15.log` exit 0。 |

最终 r15 使用运行时从测试 leaf 计算出的 pin 验证 Xray 客户端 TLS 对端，并独立保留 Nginx `curl --cacert` 的 CA 信任验证。探测仅限隔离测试拓扑；最终验收仍未关闭 Go 普通维护菜单的迁移后页面，以及 Bash/Go 证书签发、续期、清除和失败回滚生命周期对照。

证据隐私复核：CI Privacy Guard 将 Nginx User-Agent 中的 Chrome 版本四段数字误判为公网 IPv4；已在 r13/r14/r15 access log 将浏览器版本替换为 `<version-redacted>`，保留请求路径、状态码、字节数与时间。User-Agent 版本不属于数据面判定依据。
