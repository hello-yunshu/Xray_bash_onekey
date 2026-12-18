# Xray Go 终端产品化验收报告（第十轮增量）· 2026-12-07

## 结论

**总体 NO_GO / OPEN；D2-14 有限子集推进为 PARTIAL。** 本轮从分支产品提交 `edc263d4bdd40799cfea44ec098cb35b79abc14a` 的源码子集构建，并在 Ubuntu `.223` 的一次性真实 Docker/systemd 环境完成 r15 实跑。除 Bash/Go 证书状态读取、同字节 cert/key、Nginx TLS 客户端外，真实 Xray TLS/WebSocket 客户端也经 Nginx 连到隔离 HTTP origin，HTTP 200 / 46 bytes，Nginx 记录 WS 101。证据已保留失败尝试和独立复验材料。

本轮没有宣称 Bash/Go 证书生命周期同任务通过：Go 管理菜单在 Bash-owned 安装上停留于迁移门禁；未执行签发、续期、清除和失败回滚的双方对照；Xray TLS/WebSocket 数据面仅在隔离容器和本地测试 origin 通过，不等同于生产客户端、外部上游或证书轮换后的 pin 更新验收。

## 可复核结果

- **当前候选构建**：固定 Go 1.27.4 镜像构建，Go 二进制 SHA-256 `cced1ee3eae47e0ac3b74c56a3e6c33e0806384d86d5cf329db89cb19129f150`；源码提交与构建记录见 [D2-14 实测包](evidence/business/bash-go-cert-status-20261207/README.md)及[逐文件证据索引](evidence/business/bash-go-cert-status-20261207/evidence-index.json)。早先 c2c7146 构建被标记排除，没有混入最终判定。
- **Bash 菜单**：冻结 Bash v3.3.6 的真实 PTY 证书状态页面显示签发日期、已生成 0 天和剩余 90 天。
- **Go 状态命令**：读取同一个 `/etc/idleleo/cert/xray.crt`，报告具体 NotAfter、renewAt、remainingDays 89、`due=false`，renewal timer 未安装。Go 交互 PTY 显示 Bash-owned 迁移门禁，故不把命令 JSON 当作 Go 普通菜单已可访问的证明。
- **TLS 与服务**：Bash/Go 两处证书及私钥 SHA 完全相同；`openssl verify` 返回 `OK`；curl 使用测试 CA 严格验证 Nginx TLS，HTTP 200、verify 0。Xray 服务端和客户端配置测试均为 `Configuration OK`；Xray/Nginx 均 active。Xray 客户端通过 TLS leaf pin、Nginx `/ws` (101)、VLESS 入站及本地 origin，得到 HTTP 200、46 bytes。
- **完整 runner**：r15 exit 0。构建/运行摘要、真实 PTY、证书事实、服务日志、Xray 客户端响应、失败尝试及 SHA-256/隐私索引均在证据目录内。

## 仍未完成

1. **D2-07** Bash-owned 配置/旧 cron 的安全 Go 接管条件仍未具备；Guard 继续 fail-closed。
2. **D2-08** 活动 Xray 下 Bash restore 的 `Text file busy` 原失败仍未修复；停服后条件路径通过不能替代原操作语义。
3. **D2-13** 没有安全可用的新版本，未做 Bash 正向 apply，也未做 Bash/Go apply 同任务对照。
4. **D2-14** Go 菜单需在真实隔离迁移后才能对照普通证书页；续期/签发/清除/失败保留旧证书的 Bash/Go 同任务对照仍未闭合。Xray TLS 客户端本地隔离数据面已通过，但外部上游、生产配置与证书轮换后的 pin 更新未覆盖。
5. Actions 在线翻译缺凭据、原生 bidi、Windows/移动终端实测仍开放或受环境阻断。

完整继承账本见 [第九轮验收账本](acceptance-ledger-round10-20261207.md)。历史有效证据按影响分析复用；本轮仅新增/修正 D2-14。视觉负责人已签收当前界面，该签收不替代运行资格和整体 DoD。
