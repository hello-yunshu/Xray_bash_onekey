# Round56：TLS 客户端探针对 Xray 26.11.9 的证书固定兼容修复

日期：2026-12-12。最终候选 `idleleo-r56b`，SHA-256 `afce7dd5d1fee7cb98665165d4f858f16f5c71bbce08e9642a4350b370fdda7d`。

**整体仍 NO_GO / OPEN。** 本轮修复真实 TLS 探针配置中已被 Xray 26.11.9 移除的 `allowInsecure` 字段，并以真实 TLS inbound + 外部 HTTP origin 验证 doctor `REAL_CLIENT_PASS`。这是客户端诊断兼容修复，不是全拓扑验收。

## 问题与范围

Round55 的独立 WS/TLS 客户端首次启动失败，Xray 明确报告：

> The feature "allowInsecure" has been removed and migrated to "pinnedPeerCertSha256" and "verifyPeerCertByName".

代码核对确认 `internal/clientprobe` 的 TLS 设置仍生成 `allowInsecure:true`。同时收窄结论：Nginx/TLS 节点的 Xray 后端是 `security=none`，现有 doctor 直连 `10000` 不经过该 TLS 分支，因此该缺陷不影响 Round55 的内部 WS 探针；它影响 TLS inbound 的真实客户端诊断。

## 最小实现

- `clientprobe.Link` 新增 `PinnedPeerCertSHA256`；
- TLS 客户端设置仅在有固定值时写 `pinnedPeerCertSha256`，不再生成 `allowInsecure`；没有固定值时使用正常系统 CA/SNI 校验；
- `doctor.probeLink` 读取 inbound `tlsSettings.certificates[].certificateFile`，从实际证书 DER 计算 SHA-256；
- 沙箱路径通过既有 `host.Paths.Join` 做越界和符号链接防护，同时兼容“配置记录 `/etc/...`”和“测试配置已记录 `<root>/etc/...`”两种形式；
- 证书缺失/不可读不硬失败，保留正常 CA 路径；
- 新增回归：禁止 `allowInsecure`、固定值写入、两种沙箱证书路径均得到预期 pin。

## 验证

- `go test ./internal/clientprobe ./internal/doctor -count=1` 通过；
- 全仓 `go test -count=1 ./...`、`go vet ./...`、`go test -race -count=1 ./internal/clientprobe ./internal/doctor ./internal/cli` 最终通过；
- 首次全仓运行遇到已知 `TestShowLogSnapshotCancellationStopsLargeRead` 1 秒时序失败；该用例单独连续 5 次通过，完整门禁重跑通过。首次失败和最终日志均保留，未修改断言。
- 在 `idleleo-r55-nginx` 临时加入仅监听 `127.0.0.1:18443` 的 TLS inbound，证书复制到 Xray 服务账户可读目录；执行真实 doctor 后明确经 **127.0.0.1:18443** 返回 HTTP/1.1 200、589 bytes、`REAL_CLIENT_PASS`。
- 原 WS `10000` 探针回归同样通过。随后删除临时 inbound 并恢复原配置，Xray/Nginx active，Nginx 仍监听 `8443`，临时 inbound 计数为 0。

## 失败夹具与无效尝试

- 最初 direct TLS 沙箱夹具因证书相对路径、VLESS `decryption`/`encryption` 字段和旧服务进程占用端口连续失败，均未计为通过。
- 路径映射一度对已是 `<root>/etc/...` 的证书再次拼接 root，导致 pin 未加载和 `bad certificate`；修正后由两种路径回归覆盖。
- 回环 origin 又被该 Xray 构建的 `finalrule` 安全策略黑洞；没有为继续测试而修改真实节点安全策略，改为在真实 Nginx 副本的临时 TLS inbound 上使用外部 HTTP origin。
- 一次脚本因缺少 `docker exec -i` 未真正插入 inbound，doctor 实际仍走 `10000`；随后加入 `18443` 地址断言，最终证据满足该断言才计入。

证据位于 `evidence/round56-20261212/gates/`：真实 TLS 与 WS doctor JSON、完整门禁日志、首次时序失败日志、候选哈希和可复核的临时 inbound 脚本。脚本包含一次性容器名与路径，不应在生产执行。

## 未关闭

公共 CA/域名、证书轮换、relay/balance、其他传输、完整菜单安装/迁移、18 屏最终签收和全拓扑复验继续开放。整体 **NO_GO / OPEN**。
