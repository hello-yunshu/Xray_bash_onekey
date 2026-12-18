# Go 用户新增与删除的真实数据面验收（2026-12-07）

## 结论

**D2-05：PASS（Go 业务核心、隔离 Reality 夹具范围）**。产品源码取自 `edc263d4bdd40799cfea44ec098cb35b79abc14a`，在 `.223` 的 `golang:1.27.4` Docker 中使用 vendor modules 构建，二进制 SHA-256 见 `build/candidate-sha256.txt`。运行环境为新建的 `idleleo-r3-base:20261204` 容器，Xray 26.11.9，无宿主机端口映射。

通过 Go 菜单新增 `qa-go-added@example.test` 后，使用 Go `xray share` 生成的该用户 Reality 客户端配置，经真实 Xray 客户端和本地 SOCKS 访问 HTTP 目标，返回 **HTTP 301 / 167 字节**。随后通过 Go 菜单删除该用户并确认事务；配置确认用户已不存在，Xray 服务仍 active，配置检查通过。同一客户端配置再次探测返回 **HTTP 000 / curl 52 / 0 字节**。探测汇总见 `logs/user-add-remove-data-plane.json`，真实菜单画面见 `pty/`。

## 复验对象

- `build/` 记录源码提交、Docker 构建镜像、运行镜像、候选二进制摘要和无端口映射证明。
- `run_go_user_add_remove_inside.sh` 是成功复跑的完整菜单与客户端脚本；`pty_capture.py` 为实际 PTY 捕获器。
- `logs/` 保存 add/remove 客户端运行日志、listener、Xray 配置测试、服务状态和配置前后计数。
- 所有容器均为本轮专用临时容器，已删除；`.223` 的构建临时目录在证据回拉后清理；既有常驻容器未改动。

## 被排除的尝试

`attempts/` 保留客户端别名/PTY 输入错误、菜单可删除用户编号偏移、以及客户端配置输出文件冲突三类夹具错误。它们均未被计为产品失败或通过；最终 PASS 来自修正后全新容器的完整运行。
