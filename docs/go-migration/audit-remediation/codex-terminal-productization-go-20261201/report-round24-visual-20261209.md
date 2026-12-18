# 第二十四轮：Round22 候选终端矩阵与 Ubuntu 空间清理（2026-12-09）

## 结论

最新冻结候选 `idleleo` SHA-256 为 `ff6db2da464f17b906f998176e147d68f9086bd85c6315ca1aadd7c0349f8665`。本轮在 Ubuntu `.223` 的 disposable Docker 中复跑实际 PTY/业务矩阵，主矩阵 **66 PASS / 0 FAIL、38 captures**；并补拍实际 relay、中文窄屏及端口变更 partial-result 帧。独立 QA 对 18 个 contract ID 的最终判定为 **18 PASS / 0 PARTIAL / 0 FAIL**。该 partial-result 的实际 TLS-mode 原因是“未返回客户端 probe verdict”，不是参考样例中的“客户端请求超时”；页面准确显示“客户端未验证”，没有宣称业务通过。完整 Goal 仍 **NO_GO / OPEN**。

本轮没有修改产品源码、业务逻辑或验收门槛；新增 PTY/视觉证据与报告。分支为 `work/go-hardening-parity-20261119`，开始检查时 HEAD 与 origin 一致于 `6c1654c3b961d4239f0fb9e96114ddba015d6f0b`。

## 实际矩阵

- Round22 候选在隔离 `idleleo-e2e:24.04` privileged 容器中通过菜单实际安装 Xray，检查 active 状态，并用 SOCKS 客户端完成 HTTP 请求（301 / 167 bytes）。
- 用户添加后核验实际配置；取消新增前后配置哈希相同。占用端口触发真实失败时保留旧端口并由旧客户端继续出网；成功切换 443→8443 后新客户端在新端口再次返回 HTTP 301 / 167 bytes。
- 六语、宽高尺寸、ASCII、`NO_COLOR`、健康/故障/新装/旧装、用户、端口、证书、维护与结果页真实 PTY 捕获共38帧，像素背景检查 0 失败。
- 补拍 `home-narrow` 中文 40×24，以及菜单安装的真实 Nginx relay 首页。relay 容器通过 `127.0.0.1:18443` 到 `127.0.0.1:19443` 的真实 HTTP 请求得到后端内容。
- 独立 QA 对照正式5张局部分层背景参考、SCREEN_SPEC、screens.json、PTY 转录与 PNG；详细意见见[Round22 独立视觉复核](visual-review-round22-20261209.md)，逐屏帧及复验脚本见[证据包 README](evidence/pty/candidate-ff6db2d-20261209/README.md)。
- `result-partial` 补充帧：真实菜单执行对外端口 443→8443；配置校验、Xray/Nginx 状态与新端口 TLS 握手有原始证据，menu PTY 清楚显示客户端未验证。离开结果页查看帮助的前后配置哈希相同。独立 QA 确认该帧覆盖“已提交、业务未验证”的 contract screen。

relay 首页的捕获在外部 HTTP 探测之前，因此屏幕诚实地显示“转发未验证”；其后单独的真实探测返回 HTTP 200。当前菜单未吸收这一外部探测状态，证据没有把它冒称为已验证。

## 字体要求

Go 产品没有字体选择、捆绑字体或专用 CJK/其他语言字体包依赖。PTY 还原只使用 Ubuntu 系统默认 `monospace` 字体匹配；记录为 DejaVu Sans Mono。本轮没有安装字体包。程序输出以真实终端原始字节为准，PNG 是基于宿主默认字体的观察还原，不代表物理终端照片或 bidi 能力。

## Ubuntu `.223` 磁盘

- 清理前根盘约 95%（96 GB 总量，约 4.9 GB 可用）；复核发现约 52 GB 在 `<HOST_HOME>`、约 24 GB 在 `/srv`。Docker build cache 为0；活跃容器包含其他项目，不触碰。
- 只删除了 `<HOST_HOME>/xray-go-work/baseline` 这个干净、无活动容器挂载的旧检出（约2.1 GB）。删除前确认它的旧 Git commit 可在同机仓库对象中重建，`tests/e2e-diff` 逐文件 SHA 与保留的 `<HOST_HOME>/xray-go-work/clean` 完全相同。
- 删除后根盘约 93%，可用约7.0 GB。保留其他冻结检出、未提交工作树、独有证据、`/srv/xray-test`、其他项目数据与所有活动容器；没有执行 Docker 全局 prune。

## 尚未完成

| 项目 | 状态 | 未完成内容 |
|---|---|---|
| 18 屏 contract coverage | PARTIAL | 17 PASS；`result-partial` 缺少端口变更/客户端请求超时同一路由的真实帧。现有 add-user `COMMITTED`/client-unverified 帧只作语义参考。 |
| D2-14 Bash→Go 证书 writer handoff | PARTIAL | 同根 Bash 域名及真实 CA 配置、安全唯一 writer 事务、SSL cron 可恢复移交与 Pebble/客户端完整往返仍未完成。 |
| D2-07 定时 Xray/Nginx 更新 | BLOCKED / OPEN | Go scheduler 未接管签名组件更新、每日/重试语义及可回滚 writer handoff。 |
| D2-13 上游正向更新 | PARTIAL | 更高 Xray 版本与 NGINX 新稳定版信任链下的真实正向升级证据仍不足。 |
| 外部终端/服务 | BLOCKED / OPEN | 在线翻译凭据、真实 bidi 终端、Windows/PuTTY、移动 SSH 当前不可用。 |

没有合并主线、打 tag、正式发布或访问生产 VPS。Round22 证书续期/失败回滚与 CI 结论仍以[Round23报告](report-round23-delivery-20261209.md)为准。
