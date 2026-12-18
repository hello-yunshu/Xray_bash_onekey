# Round79：primary 菜单真实安装与边界

日期：2026-12-13。产品 `01d57b26f`，安装二进制 r78b SHA-256 `a521df672de4f549b399a25093db48c335caf9d1ba4b803850c7b032b62b3330`。

**结论：首次 reality-balance primary 菜单已在一次性容器完成真实安装，Xray/Nginx active/enabled、`matchesMetadata=true`、`drift=[]`、18443/9443 监听和受管 reality upstream 均通过。安装后的真实客户端 HTTP 探测因回环 origin 超时而失败，不能宣称数据面通过；安装结果页因采集器提前断开未留存，也不能宣称结果 UI 已 E2E 验证。整体 Goal 仍 NO_GO / OPEN。**

## 环境与操作

- 新容器 `idleleo-r79-primary-install`，从 `idleleo-e2e:24.04` 启动。
- 仅从 r55 复制 Nginx 可执行文件和 Xray 可执行文件，以及通用 Nginx systemd unit；未复制旧 `/usr/local/nginx/conf`、证书、metadata、站点或 Xray 配置。
- 创建普通 `idleleo-nginx` 系统用户和日志目录，由 Go 安装器生成全新配置。
- 真实菜单：`I → 3`，端口 `18443`，SNI `www.example.com`，初始后端留空，预览后显式确认 `1`。没有输入 UUID、私钥或 shortId。

## 已核实结果

`status --json`：

- `installed=true`、`tls=Reality`、`transport=raw`；
- 配置 SHA-256 `d7984b41a8aa2039e59f0fb7adff6dd88cf61f180b11eaa8ecfcedd945756103`，`matchesMetadata=true`；
- Xray/Nginx 均 active、enabled；
- `drift=[]`；
- 保留 `custom-dns-present`、`custom-routing-present` 两条警告，未将其隐藏为无警告。

`xray balance list --upstream reality --json`：仅有受管 `127.0.0.1:9443`、weight 50，无额外后端。

新首页 PTY 显示双服务运行、Reality + raw、对外端口 18443、用户数 1、证书不适用。

## 未通过/未证明

1. **真实客户端 HTTP 探测 FAIL**：临时本地 origin 返回固定标记，`doctor --client-probe --probe-url http://127.0.0.1:18080/r79 --probe-expect R79_CLIENT_PASS` 的 client-probe 为 fail，detail 为 origin response empty / i/o timeout。Nginx 配置检查为 ok。历史同类环境存在 Reality finalrule 将回环 origin 导向黑洞的问题；本轮没有修改安全规则，也没有把该失败改写为通过。需要受控外部 origin 才能完成数据面资格。
2. **安装结果页未采集**：采集器在“正在安装”后提前结束并关闭 PTY；实际事务继续并成功完成，但最终结果帧缺失。因此只证明安装事务和服务状态，不证明安装结果页在真实成功路径上的呈现。
3. 初始 secondary 留空，未验证带 `--backend` 的真实安装；secondary 身份同步/自动加入仍 OPEN。
4. 这是私有容器和测试 SNI，不是公网 DNS/CA、双 VPS 或生产网络验收。

## 证据

- [status.json](evidence/round79-20261213/gates/status.json)
- [balance.json](evidence/round79-20261213/gates/balance.json)
- [client-probe 失败报告](evidence/round79-20261213/gates/doctor-client-probe.json)
- [安装过程 PTY](evidence/round79-20261213/pty/02-install-result.pty.log)
- [安装后首页](evidence/round79-20261213/pty/03-home.pty.log)

未合并 main、未打 tag、未发布、未操作生产 VPS。
