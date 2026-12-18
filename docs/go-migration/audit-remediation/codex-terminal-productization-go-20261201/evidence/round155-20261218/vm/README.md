# Round155：VM 内 TLS+WS 实机模拟首页六语实拍

- 日期：2026-12-18
- 主机：QEMU TCG Debian 13（`EMULATED_SYSTEMD_HOST`，pid1=systemd），Xray + Nginx 真实 systemd unit
- 分类：模拟主机上的真实服务；**不是真实 VPS、无公共 CA、无客户端数据面、非 owner 验收**
- 总体状态：**NO_GO / OPEN，RELEASE_AUTHORIZED=NO**

## 1. 出口打通（此前失败的根因）

- 宿主代理只在 `127.0.0.1:18080` 监听，QEMU slirp 无法访问；在宿主以 `0.0.0.0:18082` 起 CONNECT 转发到该代理后，VM 内 `curl -x http://10.0.2.2:18082` 返回 **200**。
- 安装时给产品命令注入 `https_proxy/http_proxy=http://10.0.2.2:18082`，Nginx 版本清单获取成功，`nginxVerified=true`。

## 2. TLS+WS 安装（核过 mode，不信 rc）

| 尝试 | 结果 |
|---|---|
| 保留配置 + `--rewrite-config`（xray 仍在 443） | 失败：`systemctl start nginx failed (exit 1)`，产品回滚到原状态 |
| 先 `xray uninstall` 再装（保留配置） | rc=0 但 `mode=reality`、`preservedConfig=true` → **不是模式切换** |
| `xray uninstall` → `--rewrite-config --binary /tmp/xray --cert/--cert-key` | **成功**：`mode=tls`、`transport=ws`、`tls=TLS`、`nginxVerified=true`、xray/nginx 均 `active`、nginx 监听 443 |

受管证书：安装未自动复制，手动把 2 天自签证书放入 `/etc/idleleo/cert/xray.{crt,key}` 后 `cert status` = `state=renewal-due keyPresent=true remainingDays=1`。

## 3. 六语 PTY 首页（真实服务状态）

此前 `未检测到 TTY` 的根因是 **pty 窗口尺寸为 0x0**；`os.forkpty()` 后设置 `TIOCSWINSZ 24x80` 即可进入菜单。六语全部成功（`pty-home-summary.json`）：

| 语言 | 实测首页关键行 |
|---|---|
| zh | `● Xray 运行中 ● Nginx 运行中 TLS + ws 端口 443 用户 1 证书 1 天` |
| en | `● Xray active ● Nginx active TLS + ws Public port 443 Users 1 Cert 1 day` |
| fr | `… Port public 443 Utilisateurs 1 Cert. 1 j` |
| fa | `… درگاه عمومی 443 کاربران 1 گواهی 1 روز` |
| ru | `… Порт 443 Пользователи 1 Серт. 1 дн.` |
| ko | `… 공용 포트 443 사용자 1 인증서 1일` |

每语另有 `证书即将到期或已过期，请检查续期。` 对应本地化提示（renewal-due）。

## 4. 边界与未完成

- 证书为本地自签（2 天），`renewAt` 已过 → renewal-due 属真实状态，但公共 ACME/续期未验证。
- 无客户端 VLESS 会话、无公网域名解析、无外部可达性验证。
- R154 顺延的沙箱项（P1-A 端口/备份阶段信号、P1-C 写操作成功结果页、P1-B 更新预检与证书所有权预览、交付文档第一批）本轮因 VM 收尾仍未做，无资源阻断。

## 证据

`pty-{zh,en,fr,fa,ru,ko}-home-80x24.raw.log`、`pty-home-summary.json`、`/tmp/pty_capture.py`（原始脚本，含 winsize 修复）。
