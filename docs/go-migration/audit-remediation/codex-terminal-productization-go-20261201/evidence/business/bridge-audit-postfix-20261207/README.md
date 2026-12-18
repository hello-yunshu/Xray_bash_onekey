# Bridge audit 修复后复验

本包记录 `963a6f841305762b9fdf47e4cb6d734b9e082fe0` 上，在 Ubuntu `.223` disposable Docker systemd 环境里对同一 Bash-owned TLS root 的真实复验。`recheck/` 保存首轮运行；`finalrun/` 保存修正日志目录权限后的复跑产物。两轮均未操作宿主服务或生产环境。

## 验证结果

- bridge audit 识别发行版 Nginx unit；prepare 从审核后的 `/usr/lib/systemd/system/nginx.service` 路径建立快照；prepare 返回 `PREPARED`，activate 返回 `COMMITTED`。
- root Xray 私钥从 `0640` 收紧到 `0600`；证书和私钥 SHA-256 在迁移前后相同；root crontab SHA-256 不变。
- Xray 与 Nginx 在迁移后均为 active；Xray 与 Nginx 配置检查通过；TLS 客户端前后均 HTTP 200 且证书验证结果为 0。
- Xray-over-WebSocket 客户端迁移后 HTTP 200、46 bytes；PTY 捕获了 Bash 与 Go 普通证书状态、Go cleanup 预览。清理预览没有执行删除，未运行证书续期，也未移除 Bash SSL cron writer。
- 最终 runner 的业务日志与脚本末尾后置检查均已落盘，SSH/host wrapper 没有留下可核验的 `runner-exit.txt`。因此本包不声称有独立捕获的最终容器退出码；以逐项结果日志、脚本末尾状态及 Docker 容器已销毁作为运行证据。

## 文件布局

- `recheck/`：首轮业务运行日志、PTY 和运行脚本。首轮 wrapper 未能由宿主用户写入退出码标记。
- `finalrun/`：可写日志目录条件下的复跑脚本、PTY 与全部业务结果日志；未伪造缺失的退出码。
- 日志中的示例证书只存在于一次性容器中；证书密钥、连接 URI 和原始配置未收录。

Round20 根级证据索引记录本包文件的长度和 SHA-256；隐私扫描覆盖 `recheck/` 与 `finalrun/`。
