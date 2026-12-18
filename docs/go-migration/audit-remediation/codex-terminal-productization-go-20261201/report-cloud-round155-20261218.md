# Round155 云端报告：VM 出口打通与 TLS+WS 六语首页实拍

- 日期：2026-12-18
- 授权分支：`work/go-hardening-parity-20261119`
- 产品代码：`8c36c7794`；候选二进制 `c3ee155f…8260ec`
- 总体状态：**NO_GO / OPEN，RELEASE_AUTHORIZED=NO**

## 1. CI

`2820a6597` 查询时为 queued（1 个），未写成通过；本轮收尾提交需下轮读取。

## 2. 结果

- **P0-B：六语 TLS+WS 首页已在模拟主机实拍**（`EMULATED_SYSTEMD_HOST`）。安装经核验为 `mode=tls`、`transport=ws`、`nginxVerified=true`、xray/nginx 均 active、443 由 nginx 监听。
- PTY 失败根因解决：`os.forkpty()` 后必须设置 `TIOCSWINSZ 24x80`，否则产品判定为非 TTY。
- 首页六语证书单数显示均为 “1 天/1 day/1 j/1 روز/1 дн./1일”，与 Round148 修复一致。
- VM 出口：宿主 CONNECT 转发监听 `0.0.0.0:18082`，VM 设 `https_proxy` 后可达 GitHub raw（200）。

## 3. 边界

模拟主机、自签证书、无客户端数据面、无公网域名；不构成真实 VPS 证据，也不构成 owner 验收。

## 4. 未完成（下轮）

- 读取本轮收尾提交的真实 CI。
- R154 顺延的沙箱项：P1-A 端口/备份阶段信号、P1-C 写操作成功结果页、P1-B 更新预检与证书所有权预览、交付文档第一批。
- 客户端数据面、公共 ACME、BBR、中断恢复、secondary：仍需真实资源。
