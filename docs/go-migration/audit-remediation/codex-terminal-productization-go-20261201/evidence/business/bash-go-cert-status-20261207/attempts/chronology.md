# D2-14 实跑尝试时间线

仅 r11 为本目录最终有效运行。其他尝试都保留为排除项，不计入 PASS。

| 轮次 | 结果 | 排除原因 / 修正 |
|---|---|---|
| r1 | 失败 | Nginx `try_files` 夹具把 `/` 返回 404；修改静态站点路由后重测。保存 `r1-nginx-index-miss/`。 |
| r2 | 失败 | PTY helper 在吞掉初始首页提示后又等待同一提示，Bash 会话超时；重写为基于提示边界的输入序列。保存 `r2-pty-initial-prompt/`。 |
| r3 | 失败 | 自签 leaf 被真实客户端拒绝；改用测试 CA 签发 leaf。Xray 数据面尝试未通过，不作成功声明。保存 `r3-untrusted-leaf/`。 |
| r4 | 部分 | Bash/Nginx/Xray 已启动且 Nginx TLS 探测通过；Xray 客户端仍报 unknown authority，runner 因该客户端退出。为避免关闭验证或掩盖问题，最终范围只记录 Nginx TLS 客户端与 Xray 服务/配置，不声称 Xray 隧道数据面通过。保存 `r4-xray-client-unknown-authority/`。 |
| r5 | 失败 | Go CLI 不支持 `menu` 子命令，错误调用只显示帮助。检查真实入口后确认交互菜单由 TTY 且无业务子命令进入。保存 `r5-go-menu-command/`。 |
| r6 | 失败 / 诊断 | 初版 PTY 在父进程设置窗口大小，Go 的早期 TTY 检测先于该设置而判为非 TTY。将窗口大小设置移到子进程 exec 前；随后真实发现 Bash-owned 安装会进入迁移门禁，不能直接按普通主页编号操作。保存 `r6-pty-not-tty.failed.log`。 |
| r7 | 失败 | helper 只同步到容器子目录，但 runner 使用挂载根目录的旧副本。修正为同步到容器实际读取路径。保存 runner。 |
| r8 | 运行通过但候选无效 | PTY 与证书探测通过，但 Go 二进制基于较早源码 `c2c7146`，早于当前产品菜单代码；明确排除。原始日志保存在 `excluded-r8-stale-c2c714-source/`。 |
| r9 | 运行通过但重放包不合格 | 使用了当前 `edc263d` 构建；检查发现测试脚本把固定 UUID 写入源文本，违反证据脱敏规则。改为运行时随机 UUID 并重跑。保存 runner。 |
| r10 | 运行通过但重放路径不够干净 | 同候选运行通过，测试脚本中容器内 acme 路径用了 `/root` 字面值；改为 `$HOME` 后以同一候选重新跑。runner 保留在 `excluded-r10-absolute-test-path/`。 |
| r11 | 有效运行 | 当前产品提交 `edc263d4bdd40799cfea44ec098cb35b79abc14a` 的源码子集，在 Go 1.27.4 固定容器构建；真实 Bash/Go PTY、Go 证书状态 JSON、同字节证书/私钥、可信 TLS 客户端 HTTP 200、Xray 配置测试及服务 active 全部完成。`logs/runner-r11.log` exit 0。 |

外部尝试 Xray-over-WebSocket 客户端因为未知 CA 没有通过；最终验收范围没有关闭该验证，也没有关闭客户端证书续期/清除生命周期。
