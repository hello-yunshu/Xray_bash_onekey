# Round154：VM 内 TLS+WS 重装尝试与 PTY 捕获

- 日期：2026-12-18
- 主机：Round153 的 QEMU TCG Debian 13（`EMULATED_SYSTEMD_HOST`，pid1=systemd）
- 前序 HEAD：`a9a953306`，真实 CI **30 success / 2 skipped / 0 failure**
- 总体状态：**NO_GO / OPEN，RELEASE_AUTHORIZED=NO**

## 1. 做了什么

1. 在 VM 内执行 `xray uninstall`（移除 unit、binary、metadata，保留配置）。
2. 生成 2 天期自签证书（`CN=example.test`，SAN=example.test），尝试 `xray install --mode tls --transport ws`：
   - 首次失败：`unknown flag: --sandbox`（install 无该参数，沙箱靠 marker）；
   - 再失败：`unknown flag: --service`；
   - 随后发现 `--binary` 为**必填**，缺省会打印顶层用法 rc=2（不是模式切换成功）；
   - 用 `--binary /tmp/xray` 安装返回 rc=0，但报告 `mode=reality`、`preservedConfig=true`——**rc=0 不代表模式已切换**；
   - 加 `--rewrite-config` 后进入 TLS 分支，但产品需要拉取 Nginx 版本清单，VM 内到 `raw.githubusercontent.com` 超时（`i/o timeout`，含强制 IPv4 hosts 与宿主 CONNECT 代理转发尝试均失败）。
3. 现状：节点已重新装回 **Reality+raw**，unit `active`，`status.installed=true`、`tls=Reality`、`matchesMetadata` 一致（`status-after-reinstall.json`）；证书 `state=missing`（TLS 分支未走完，未安装证书）。
4. 六语 PTY 首页捕获再次失败：`ssh -tt` / `script` / `TERM=xterm-256color` 组合下仍输出 `未检测到 TTY：不进入交互菜单`，六份原始输出保留在 `pty-*.raw.log`，**不作为 PASS、不作为首页证据**。

## 2. 结论与边界

- **P0-B TLS+WS 六语首页：NOT_RUN**。原因不是产品缺陷证据，而是模拟主机出口被限制（产品 TLS 路径依赖 GitHub raw 的 Nginx 清单）。
- 精确解除：宿主代理改为对 QEMU 网段可达（如监听 `0.0.0.0` 的 CONNECT 代理并在 VM 设置 `https_proxy`）、或在 VM 内预置 Nginx 构建版本缓存、或改用可直连 GitHub 的宿主；随后 `xray install --mode tls --transport ws --rewrite-config --binary <xray>`。
- PTY 捕获解除：在 VM 内用 `expect`/`socat` 直接分配 pty（而不是嵌套 ssh `-tt`），或把二进制放到本地 sandbox root 用已验证的 pty 夹具拍摄。
- 保持不变：`EMULATED_SYSTEMD_HOST`，不是真实 VPS、无公共 CA、无客户端数据面、非 owner 验收。

## 3. 本轮未完成的沙箱项（下轮继续，非资源阻断）

- P1-A 端口/备份阶段信号、P1-C 写操作成功结果页、P1-B 更新预检与证书所有权预览、交付文档第一批：因本轮上下文与时间用于 VM 排查而顺延，无资源阻断。

## 4. 证据

- `tls-install-error.log`（真实失败原文）
- `status-after-reinstall.json`
- `pty-{zh,en,fr,fa,ru,ko}-home-80x24.raw.log`（TTY 判定失败的原始输出）
