# Round71：reality-balance 菜单边界与真实 Nginx stream 数据面

日期：2026-12-12。运行候选：r70，SHA-256 `bb8552190191b599693d607081273883ee2c457238638998ee414c1ff70b93f0`。

**结论：Reality 后端菜单添加与受管主后端保护有真实 PTY 证据；真实 Nginx stream/SNI 轮询与未知 SNI/非 TLS 隔离通过，但只是两个普通 TCP 计数后端的容器仿真。完整 primary/secondary 安装、Reality 客户端、菜单删除确认完成帧仍 OPEN，整体 Goal 继续 NO_GO / OPEN。**

## 实际完成

1. 在一次性 privileged/systemd 容器中，以 r70 `xray generate --mode reality-balance --role primary` 生成真实配置和 Nginx fragments。为读取真实状态补齐运行时路径与 metadata；初始 SHA 占位导致 `runtime-config-sha-mismatch`，更新为实际配置哈希后家族页 `[!]` 消失。该步骤是部署夹具，不冒充完整安装。
2. 真实 PTY 完成 `3→B→2`：选择 Reality、添加 `10.0.0.2:8443 weight=60`、确认并看到成功结果。结果同时明确未做 liveness probe，以及该 root 不受 service 管理、reload skipped。
3. 删除流程显示排序后的 `1 10.0.0.2:8443`、`2 127.0.0.1:9443`。采集器误选 `2`，核心正确拒绝删除受管 `127.0.0.1`，没有删除主后端。随后选择 `1` 到达确认页，但确认输入与最终结果采集超时；**没有把该序列记为菜单删除成功**。
4. CLI 删除 `10.0.0.2:8443` 成功，列表只剩受管主后端。另添加 `127.0.0.2:19443`、`127.0.0.3:19444` 两个普通 TCP 计数后端。
5. 移走临时主后端 fragment 后启动独立 Nginx，监听 `0.0.0.0:443`，合法 SNI 为 `example.com`。6 次合法 TLS ClientHello 连接后两个后端各 3 次；3 个未知 SNI 和 1 个非 TLS 连接后计数不变。结论仅为 `PASS_ROUND_ROBIN_AND_ISOLATION_AT_NGINX_STREAM_LAYER`。
6. 清理时停止独立 Nginx 与计数后端、恢复 primary 行。CLI 删除 `127.0.0.2` 成功；随后只剩 `127.0.0.3` 时的清理命令留下零值 JSON，原始 rc/stderr 未留存，因此“最后后端拒绝”只保留为前序操作记录，不作为本轮独立证实的门禁。容器随后删除，剩余 fragment 随容器销毁，不声称两个测试后端都经产品成功删除。
7. 既有 `idleleo-r55-nginx`、`idleleo-r49-error-matrix`、`idleleo-r43-partial` 未受本轮清理影响；未操作生产 VPS。

## 证据边界

- [数据面汇总](evidence/round71-20261212/gates/dataplane.json)明确写出 `notProven`：没有 Reality 握手或真实客户端流量、没有完整 primary/secondary 安装、没有公网 DNS/证书、没有容器删除后的持久服务。
- `pty/` 与 `gates/*.txt` 保留 14 个阶段，包括超时前最后一个确认页；没有补造缺失的最终结果帧。
- `cli/r71-generate.sanitized.json` 已去除测试 UUID、私钥、公钥、分享 URI 和 Clash 身份字段；其余 JSON 仅含测试地址、路径和权重。
- 隐私扫描：37 个文件 0 findings；校验清单：`evidence/round71-20261212/SHA256SUMS`。

## 下一轮直接输入

Round72 已建立两个独立 systemd 节点并开始正式 primary/secondary 安装。首次 primary 尝试暴露同版本 Nginx 修复时缺少 include 占位的问题，失败原始输出归档于 round72；该问题及事务修复在 round72 报告中单独记录，不能倒填为 r70 通过。
