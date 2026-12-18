# 第二十五轮：默认字体要求与证书来源盘点

## 默认字体要求

用户明确要求中文及其他语言都依赖宿主终端的默认字体，不得要求用户额外安装专用字体。Go 产品没有字体选择、捆绑字体或运行时字体包依赖；程序只输出 Unicode 文本。PTY 图像重建使用宿主已有的 `monospace` 与正常系统 fallback，不会安装字体。终端能否显示某个字形仍由宿主字体栈决定；缺少 bidi/shaping 的终端限制继续单独标为未覆盖。

较早证据中安装 `fonts-noto-core` 或指定 Noto 字体路径的步骤属于历史 RTL 终端/旧渲染器实验，不能作为产品运行依赖，也不替代当前默认字体证据。Round24 的默认字体记录仍是本轮字体口径依据。

## 本轮代码与定向验证

在 `legacybridge.AuditMigration` 增加只读 `certRenewalInventory` 投影，并在 CLI audit/summary 中展示完整性、域名、额外 writer 数量及阻断原因。它扫描根 crontab、cron drop-in/周期目录、其他用户 crontab 与标准 systemd unit 目录；路径含 symlink、不可读或超限时 fail closed。它不会改写任何续期来源，也不改变 migration verdict。

Ubuntu `.223` 的 `golang:1.27.4` 容器实测：

- `go test ./internal/legacybridge ./internal/cli -count=1`：两个包通过；完整输出在 [go-test.log](evidence/business/cert-renewal-inventory-round25-20261209/go-test.log)。
- 从当前源码构建 Linux 二进制，SHA-256 见 [binary.sha256](evidence/business/cert-renewal-inventory-round25-20261209/binary.sha256)。
- 真实执行该二进制的 `bridge audit --json` 与 `--summary`：单一 Bash cron + 单域名 ACME 配置被准确盘点；加入额外 systemd `acme.sh --cron` writer 后盘点变为不完整并指出文件路径。详细输出见 [single-writer audit](evidence/business/cert-renewal-inventory-round25-20261209/audit-single-writer.json)、[multiple-writer audit](evidence/business/cert-renewal-inventory-round25-20261209/audit-multiple-writers.json) 与 [CLI summary](evidence/business/cert-renewal-inventory-round25-20261209/audit-summary.txt)。
- 增加 writer 前后迁移 verdict 相同；root crontab 和 account key SHA-256 前后相同，见 [verdict对照](evidence/business/cert-renewal-inventory-round25-20261209/verdict-single.txt)、[文件哈希](evidence/business/cert-renewal-inventory-round25-20261209/before.sha256) 和 [after.sha256](evidence/business/cert-renewal-inventory-round25-20261209/after.sha256)。
- 本轮证据逐文件 SHA-256 见 [Round25 证据索引](evidence-index-round25-cert-inventory.json)，包内校验清单为 `evidence/business/cert-renewal-inventory-round25-20261209/SHA256SUMS`。
- 夹具使用合成域名与合成 account key，未访问 CA、未签发证书、未重载服务，也未触碰生产 VPS。

## 验收边界

这一步只补足可审阅的来源盘点能力。没有执行 Bash→Go 唯一 writer 原子交接、timer 预备/停止/恢复、真实 Pebble HTTP-01 续期或同一运行根上的端到端客户端往返。因此 **D2-14 仍 PARTIAL，整体 Goal 仍 NO_GO / OPEN**。不得把本轮 Go 包回归当成容器全量、Xray/Nginx 业务验收或完整 writer handoff。

曾有一轮测试夹具因 shell 路径拼错而中止；该运行未用于验收。修正夹具后，单 writer/多 writer CLI 运行和完整定向回归均已重跑通过。
