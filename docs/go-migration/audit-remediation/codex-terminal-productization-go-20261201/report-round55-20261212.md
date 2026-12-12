# Round55：Nginx/TLS 对外端口与内部 Xray 端口分离的真实菜单证据

日期：2026-12-12。菜单候选 `r54`，SHA-256 `04ae8493a7ba625b128623b9041f641f0f667ea5ed182049780e719faec4ea25`。

**整体仍 NO_GO / OPEN。** 本轮关闭 `port-preview` 长期缺少的 Nginx/TLS 双端口实证：真实 TLS/WS 节点经菜单将 Nginx 对外端口 `443→8443`，Xray 后端始终为 `127.0.0.1:10000`，Nginx 与 Xray 均 active。它只覆盖单一 TLS/WS 拓扑，不代表 relay/balance、DNS/域名或全部传输通过。

## 安装与初始拓扑

在 `.223` 新建一次性 `idleleo-r55-nginx`，使用既有 `idleleo-e2e:24.04`、真实 Xray `26.11.9`、Nginx 缓存和自签 `node.local` 证书。通过正式 `xray install --mode tls --transport ws --public-port 443 --port 9000` 安装；安装器内部使用后端池端口 `10000`。

初始监听与配置：

- Nginx：`0.0.0.0:443`、`[::]:443`，另有 `80`；
- Xray：`127.0.0.1:10000`；
- `00-xray.conf`：`listen 443 ssl`，WS `proxy_pass http://xray-ws-server`；
- 安装候选复核为 `04ae8493…ea25`。安装日志生成瞬间曾读到不同哈希，随后独立复核宿主文件、挂载内文件和 candidate.txt 均为 `04ae8493…`，以复核值为准。

## 菜单迁移与结果

真实 PTY：`1 → 4 → 8443`。预览显示当前 `443`、新 `8443`、客户端更新提醒、预检和事务说明；确认后执行既有 Go 事务。

结果页为 **result-partial**，不是 result-ok：

- `Configuration committed; business check incomplete`；
- `443 → 8443`；
- 配置校验通过、Xray 服务运行中；
- `Client connection was not verified`；
- `no probe verdict was reported`。

迁移后：

- Nginx 配置变为 `listen 8443 ssl`，WS upstream 不变；
- Xray 配置仍为 `listen 127.0.0.1`、`port 10000`；
- Xray/Nginx 均 active；
- OpenSSL 使用 `node.local`、CA 和主机名校验连接 `127.0.0.1:8443`，返回 `Verify return code: 0 (ok)`；
- 独立 doctor 经内部 `127.0.0.1:10000` 启动真实 Xray 客户端，HTTP 200、589 bytes、`REAL_CLIENT_PASS`，Nginx 配置和服务检查 ok；完整汇总 11 OK / 2 WARN / 0 FAIL / 0 SKIP。

## 额外公网入口 WS/TLS 验证

另用临时 Xray 客户端经 Nginx `127.0.0.1:8443` 完成 VLESS/WS/TLS 请求，访问 `http://example.com/` 返回 **HTTP/1.1 200、577 bytes、Example Domain**。客户端使用当前 Xray 支持的 `pinnedPeerCertSha256`，临时配置与进程随后清理；该客户端验证是迁移后独立执行，**不回写为菜单当时已显示的探针结论**。

证据：`evidence/round55-20261212/` 的 `pty/`、`sanitized/`、`rendered/`、`screenshots/`、`listeners-*.txt`、`xray-port-*.txt`、`nginx-config-*.txt`、`tls-handshake-8443.txt`、`ws-tls-client-probe.json` 和 `SHA256SUMS`。

## 采集问题

- 首次 PTY 启动找不到 `/tmp/idleleo-r54`，因为候选只挂载在 `/opt/candidate/idleleo`；复制到 `/tmp` 后重跑，未执行任何菜单写入。
- 自签证书的 OpenSSL 校验通过不等于公共 CA/DNS 验证；本例只证明隔离夹具的证书链和主机名。
- 后续为验证 TLS 探针兼容性临时加入的第二个 inbound 与清理记录见 Round56；最终配置恢复为原 WS 节点，临时 inbound 计数为 0。

## 未关闭

Nginx/TLS 的菜单结果仍是 partial，不能改称为 result-ok；完整公共域名、可信证书、relay/balance、其他传输和最终 18 屏 owner 签收继续开放。整体 **NO_GO / OPEN**。
