# 当前分支 Bash 活跃服务备份恢复复核 · 2026-12-07

## 判定

**当前分支源码路径 PASS；历史固定 Bash 对照 D2-08 仍 PARTIAL。** 本轮在当前开发分支源码上复现了先前认定的 `Text file busy` 场景：真实 Bash 菜单在 Xray 服务 active 时恢复备份，菜单显示成功；被执行中的 Xray 保持 active，运行配置和磁盘二进制恢复到备份 SHA；恢复后通过真实 Reality 客户端访问得到 HTTP 301 / 167 bytes。随后经真实 Bash 菜单停服、启动，服务从 active→inactive→active，重启后的客户端探测仍为 HTTP 301 / 167 bytes。

这不是历史对照基线的复验替代。任务包固定的 Bash v3.3.6 提交 `0fa7052e51b9bd7e6ffb46bc86befb006034da3c` 仍使用普通 `cp -a`；当前分支 `025a9d6d1901169718946938c2eba5d992c327fc` 的 `install.sh` 已含 `cp -a --remove-destination`（修复提交 `99997da0f`）。因此本次只证明**当前分支 Bash 已修复**，不删除或覆盖冻结基线曾经失败的证据，也不关闭契约要求的历史 Bash/Go 同任务比较。

## 环境与精确对象

- Ubuntu `.223` 上的一次性 `idleleo-e2e:24.04` Docker 容器；systemd 实际运行。未在本机运行 Docker。
- 当前分支/源码 HEAD：`work/go-hardening-parity-20261119` / `025a9d6d1901169718946938c2eba5d992c327fc`。
- 当前 `install.sh` SHA-256：`b754d9d98f1506388490776ee0445b6c0eb6b9c5d4d969ad5eac58ca2f6bb373`；源代码及工作区未因该复核而改动。
- 真实 Xray 26.11.9，Linux/amd64；复核后 Xray SHA-256 与备份值一致：`e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`。
- 真实 PTY 驱动 Bash 菜单，执行创建备份、活跃服务中恢复、菜单停服、菜单启动。服务不是测试替身；真实 Xray Reality client 通过 SOCKS 访问公网 HTTP endpoint。

## 结果证据

`active-r2/summary.json` 汇总了结果；`active-r2/logs/` 保存环境、菜单 runner exit、服务状态、监听、运行配置与二进制摘要、Xray 配置校验及三个客户端 probe。关键结果：

- 活跃服务恢复：`xray-active-pre-restore.txt=active`，`xray-active-after-restore.txt=active`；listener 443 保持。
- 配置与二进制：恢复前后归档基线 SHA 完全相同；`xray-test-restored.log` 为 `Configuration OK`。
- Reality 客户端：恢复前、服务未重启的恢复后、菜单停启后的三次探测均 `curlExit=0, HTTP 301, 167 bytes`。
- 菜单停启：`xray-stopped-after-restore.txt=inactive`，`xray-active-after-restart.txt=active`，重启后 443 listener 恢复。
- `active-r2/pty/*.pty.log.gz` 与 `*.screen.log.gz` 是真实 PTY transcript；已脱敏 UUID/share URI，可用 `active-r2/pty` 日志重现所见菜单反馈。
- 尝试和 supersession 如实记在 `attempts/chronology.md`；只把 active-r2 作为完整权威运行。

## 边界

这是当前分支 Bash 脚本功能回归，并非 Go 菜单恢复流程，也不证明 Bash/Go 迁移后的同根对照已完成。D2-08 继续 PARTIAL；整体验收仍 NO_GO。没有修改产品代码、冻结历史源、恢复语义、验收口径或生产环境。
