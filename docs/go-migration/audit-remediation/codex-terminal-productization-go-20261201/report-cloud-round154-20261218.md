# Round154 云端报告：VM 内 TLS 重装排查与计划顺延

- 日期：2026-12-18
- 授权分支：`work/go-hardening-parity-20261119`
- 前序 HEAD `a9a953306`：真实 CI **32 checks = 30 success / 2 skipped / 0 failure**
- 产品代码仍 `8c36c7794`；本轮未改产品源码
- 总体状态：**NO_GO / OPEN，RELEASE_AUTHORIZED=NO**

## 1. 结果摘要

| 目标 | 结果 |
|---|---|
| 读取 `a9a953306` CI | 完成：30 success / 2 skipped / 0 failure |
| VM 内卸载并重装 TLS+WS | **未完成**：产品 TLS 分支需拉取 Nginx 版本清单，VM 出口到 `raw.githubusercontent.com` 超时；重装回 Reality 后节点 `active`、`installed=true` |
| P0-B 六语首页 | **NOT_RUN**（TLS 未切换成功；PTY 捕获仍被 TTY 判定拒绝） |
| R154 沙箱项（P1-A/P1-C/P1-B/交付文档） | **顺延**（本轮时间用于 VM 排查，无资源阻断） |

## 2. 关键事实（避免误判）

- `xray install` 的 `--binary` 必填；缺省时打印顶层用法并 rc=2，**不能当作成功**。
- 安装返回 rc=0 但报告 `mode=reality`、`preservedConfig=true`，说明既有配置被保留；必须 `--rewrite-config` 才进入目标模式。
- TLS 分支失败原文：`操作失败：Nginx build version unavailable: Get "https://raw.githubusercontent.com/.../xray_shell_versions.json": dial tcp 185.199.108.133:443: i/o timeout`。
- VM 内 DNS 只返回 IPv6，QEMU slirp 为 IPv4：已加 IPv4 hosts 仍超时；宿主代理仅在 `127.0.0.1` 监听，VM 不可达。两者均保留原文。

## 3. 下一轮（需授权）

1. 读本轮收尾提交的真实 CI。
2. 打通 VM 出口（宿主 CONNECT 代理监听 `0.0.0.0` 或在 VM 预置 Nginx 清单缓存），再用 `--rewrite-config --binary` 完成 TLS+WS 重装，拍六语首页。
3. 用 `expect`/`socat` 在 VM 内直接分配 pty，解决 `未检测到 TTY`。
4. 完成顺延的 R154 沙箱项：P1-A 端口/备份阶段信号、P1-C 写操作成功结果页、P1-B 更新预检与证书所有权预览、交付文档第一批。

状态：**NO_GO / OPEN；RELEASE_AUTHORIZED=NO**；未合并 main、未打 tag、未发布、未接触生产 VPS。
