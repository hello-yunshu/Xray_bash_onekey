# Bash 用户新增与删除数据面实测（2026-12-07）

## 结论

**D2-04：PASS（隔离 Ubuntu Docker Reality 夹具范围）**。在 `.223` 上新建一次性 `idleleo-e2e:24.04` 容器，使用冻结 Bash `install.sh`（SHA-256 `a8e4d850da40295303785d17bc3ee629574932b56aef9ae3905baf4e6797358c`）及真实 Xray 26.11.9（SHA-256 `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`）。

实际从 Bash 菜单新增 `qa-added@example.test` 后，使用新 UUID 与独立 Reality shortId 启动 Xray 客户端，经 SOCKS 访问外部 HTTP 目标得到 **HTTP 301 / 167 字节**。随后通过 Bash 删除菜单移除该用户；相同凭据再次探测得到 **HTTP 000 / curl 56**，Xray 配置确认该用户记录已不存在，服务仍为 `active`。记录见 `logs/user-add-remove-data-plane.json`，真实菜单画面见 `pty/`。

## 夹具与失败尝试

第一次运行因未复制冻结 Bash 必需的 `scripts/auto_update.sh` 和 `scripts/ssl_update.sh`，在测试数据面之前进行只读哈希盘点时退出；日志保存在 `../bash-service-update-20261207/attempts/missing-frozen-scripts/`，不计入产品判定。补齐两份与冻结提交一致的脚本后，在全新容器完整重跑并通过。成功运行后的容器已删除，Ubuntu 主机临时测试目录已清理；既有容器未被更改。

## 文件

- `pty/*.screen.log`：菜单可读帧；`pty/*.pty.log.gz`：脱敏后的原始 PTY 字节流。
- `logs/client-added-user.log` / `logs/client-removed-user.log`：真实 Xray 客户端运行日志。
- `logs/xray-test-after-443-restore.log`：删除用户后服务配置校验；`logs/xray-active-final.txt`：服务状态。
- `source-sha256.txt`、`container-image.txt`、`xray-version.txt`：验证对象摘要及容器来源。
- `run_fixture_inside.sh`：复验 runner（共享 Bash 服务与端口夹具的完整 runner，其中包含本项新增/删除客户端步骤）。
