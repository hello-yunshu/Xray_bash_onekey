# 第十八轮增量验收报告 · 2026-12-07

## 结论

**完整 Goal 继续 NO_GO / OPEN。** 在同一个隔离 Bash-owned 安装 root 上，最新源码构建的 Go 候选实际完成 Bridge `PREPARED → VALIDATED → COMMITTED`，并运行 Go 证书状态页和清理预览。迁移前后 TLS、Xray-over-WebSocket 客户端、Xray/Nginx 服务、证书文件和 cron 均已检查。D2-14 从“缺 Go 菜单同根证据”提升到**同根状态查看与清理 dry-run 部分通过**；没有执行证书删除或 Bash renewal cron handoff，因此该 D2 行仍为 PARTIAL。

本轮未改产品代码。源提交 `6886f2b019e254673637ca69a99db339bba9a69d` 的非文档产品树与 `1d77766e00ef5a97c2c5acae1e19b4f7c929a7e9` 相同（`git diff --quiet ... -- . ':!docs'` 返回 0）。临时二进制 SHA-256 为 `680c4c8da90c745247d1591ad525078b03481550348f5d3b2498a6a72e730a07`；构建镜像摘要未完整保留，不能声称 pinned digest 已核实，见证据包 `build-provenance.json`。

## 实际同根运行

证据：[同根 Bash→Go 证书验收包](evidence/business/bash-go-cert-same-root-round17-20261207/README.md)。运行位于 Ubuntu `.223` 上一次性 Ubuntu 24.04 Docker/systemd 容器；使用冻结 Bash v3.3.6、Xray 26.11.9、真实 Nginx、Go 候选和 PTY。R01–R04 失败尝试保留，唯一完整运行 R05 的 `inside_exit=0`。

- 冻结 Bash 状态页查看真实测试证书；随后 Go Bridge 完成准备、Xray/Nginx/候选校验与激活。Go ordinary menu 状态页读取同一张证书，显示有效、剩余 89 天、scheduler/timer 活动。OpenSSL/curl 在迁移前后经临时测试 CA 严格验证 Nginx TLS，均 HTTP 200、`sslVerify=0`。
- Go 普通菜单证书清理页调用真实 cleanup plan dry-run，显示 `remove=0 / keep=4`：正在被调度配置引用的证书/私钥保留、无 ownership 证明的测试 CA 保留、第三方 acme.sh 状态保留。没有所有权证明的孤儿对，因此没有执行删除；不将 dry-run 说成删除验收。
- Xray 26.11.9 客户端使用当轮证书 SHA-256 pin，经 Nginx `/ws` 建立 WebSocket 101，再到隔离 HTTP origin 得到 HTTP 200、46 字节。迁移前后 Xray/Nginx 均 active，Xray 与 Nginx 配置检查通过。
- 证书 pair 的前后 SHA-256 完全相同。原始 root crontab 中两条 Bash 项目任务（`auto_update.sh`、`ssl_update.sh`）和无关运维行前后哈希完全相同；Bridge 确实保留了它们。这不是 Go renewal writer handoff 证据。
- Bridge status 是 `COMMITTED`，但初始审计 verdict 为 `needs-fix`：报告缺 `nginx.service` unit，以及证书 key mode `0640→0640` 的权限 finding。实测 Nginx 进程/配置可用、activation 与数据面成功；这不抹去审计 finding，也不升级为“audit clean”。Go schedule 显示 task 未配置；本轮没有实际 ACME renewal。

## D2-14 判定边界与剩余项

本轮真实覆盖 Bash 与迁移后 Go 对**同一 root、同一证书 pair**的状态查看、Go cleanup dry-run、服务与客户端数据面。与 Go-owned Phase G / cleanup 的既有证据合并后，仍不足以关闭 D2-14：没有实际同根 Go-owned 孤儿证书删除，没有 Bash-owned root 上 Go schedule 的同根 Pebble renewal，没有 ACME account/domain/webroot 移交及失败保留对照；Bash `ssl_update.sh` cron 仍然存在。不得手改 marker 或剪除 cron 来补造 ownership handoff。

其他未完成项保持：

1. **D2-07**：Go 端口 Guard 继续 fail-closed；手动 signed component channel 未形成 Xray/Nginx 定时 writer 与 Bash cron 可回滚交接。
2. **D2-13**：官方 [Xray Releases](https://github.com/XTLS/Xray-core/releases/latest) 当日最新正式版仍为 `v26.11.9`，与隔离节点版本相同，没有真实更高版本用于冻结 Bash 正向更新和 Go apply 对照。不能构造假上游版本。
3. 外部项：Actions 在线翻译密钥、原生 bidi、Windows/PuTTY、手机 SSH 测试终端仍不可用。

完整 Goal 仍 **NO_GO / OPEN**。本轮没有合并主线、打 tag、发布、修改验收口径或操作生产 VPS。

## 完整性与门禁

同根证据包包含 200 项文件索引与 `SHA256SUMS`；独立复核 `sha256sum -c SHA256SUMS`、`python3 verify_index.py` 均返回 0。runner 和菜单 helper 语法检查及隐私扫描通过；哈希绑定见[第十八轮索引](evidence-index-round18-20261207.json)。 首轮新提交 CI 发现两项归档问题：公网地址扫描把 UA 中形似 IP 的浏览器版本字段 误识别为 IPv4；颜色回归把 3 个 `.pty.log.failed.log` 文件误分类为生产输出。修正只遮蔽 UA 版本字段，并将失败捕获重命名为 `.failed.pty.log`（捕获字节/ANSI 原样保留）；另为两支只解析 PTY 输入的 replay helper 增加精确文件名 fixture 分类与自检，没有改门禁阈值、跳过检查或改变实际结果。Round18 原始证据及索引已重算；本地颜色回归 **83/0**。修正提交 `95eefbf0a39d987ec75a0b95d6f47e41886c769a` 的 7 条 PR workflow 与 push Privacy Guard 均 success：preview `47808570245`、production parity `47808570134`、CLI catalog `47808570036`、Test Install `47808570126`、parity stage gate `47808570039`、real-root `47808570052`、PR Privacy Guard `47808570055`、push Privacy Guard `47808541741`。该轮次的首个提交失败记录仍保留为 `8b2cc82d` 的历史运行；最终门禁采用修正 SHA 的结果，不覆盖失败。`6886f2b019e254673637ca69a99db339bba9a69d` 的 7 条 PR workflow 与 push Privacy Guard 均 success（IDs 见其提交记录）；这些是本轮证据/账本变更之前的精确 SHA 门禁，不冒充 R05 业务运行，也不推断新文档提交尚未运行的 CI。
