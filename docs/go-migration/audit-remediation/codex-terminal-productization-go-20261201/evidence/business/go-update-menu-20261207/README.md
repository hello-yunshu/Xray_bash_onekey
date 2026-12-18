# Go 菜单真实更新检查（2026-12-07）

## 结论

D2-12：PASS（仅受控签名更新通道的菜单检查；不代表正式发布通道已发布或 `update apply` 已验收）。使用当前分支构建的 Go 二进制进入真实 Docker PTY，分别以中文和英文从“维护与更新 → 检查更新”访问；菜单验证临时 Ed25519 签名清单与资产摘要，明确显示可用更新且“未安装任何内容”。整个过程没有执行 apply。

## 环境与可复现信息

- 源码提交：`57f47e75b`（代码路径从该 HEAD 导出；本轮只新增审计文档/证据）。
- 构建：Ubuntu `.223` 上 `golang:1.27.4` 容器，`go build -mod=vendor -trimpath -buildvcs=false -o /out/idleleo ./cmd/idleleo`。构建镜像 ID 见 `image-ids.txt`。
- 实际候选 SHA-256：见 `candidate-sha256.txt`（与同一候选的用户增删实测一致）。
- 运行：真实 Docker disposable `idleleo-r3-base:20261204`，网络隔离；镜像 ID 见 `image-ids.txt`。容器等待现有 Xray 服务 active 后运行菜单。
- 隔离签名夹具：容器内生成临时 Ed25519 密钥、候选资产副本及 `channel=go` 的版本 `0.2.1-phase04` manifest；通过 `IDLELEO_RELEASE_PUBKEY_FILE` 仅覆盖本次容器验证公钥，在本机 HTTP 服务提供测试 manifest。菜单查询收到的签名和资产摘要均验证通过。临时私钥没有导出到证据目录。
- `captured/updates-navigation-{zh,en}-80x24.pty.log.gz` 与 `captured/updates-check-{zh,en}-80x24.pty.log.gz` 为真实 PTY 原始记录。`captured/configure.txt` 记录夹具通道初始化结果；`captured/before.txt` / `after.txt` 对比候选二进制、通道配置、Xray 配置 SHA-256，三项完全一致。
- `recheck-run.log` 是执行回执；用于本轮的临时目录路径已脱敏。

## 边界

这次只证明已配置可信通道后的 Go 菜单 `update check` 可实际校验签名清单并保持只读。产品正式发布通道尚未建立/发布，因此不以测试公钥或示例版本替代正式发行验收；更新安装由单独的 D2 更新 apply/发布资格覆盖。
