# 虚拟环境外部专项（EXT-01..06）与 Rill 真实资产验证证据（2026-12-21）

本目录记录 2026-12-21 在维护者授权下，用虚拟/替身环境完成的 P2 外部专项等价验证，
以及用真实 Rill v1.0.1 发布资产在沙箱根完成的安装链路验证。

> 性质声明：本目录不是真实公网验收。未使用真实 VPS、运营商线路、
> 云厂商安全组、公网瓶颈链路或公网 CA 域名。结果只证明受控虚拟环境中的行为等价，
> 不能冒充 EXT-01..06 的真实环境验收（真实公网复核仍待需要时执行）。

## 执行环境

- 带 `sudo` 的 Ubuntu 测试主机（私网地址已隐藏，内核 7.0.0-48，6 vCPU），具备 `ip netns`、
  `veth`、`tc netem`、`iptables`、Docker 与宿主 NAT 出网。
- 真实 Xray 26.11.9 二进制、`iperf3`、`curl`。
- 待验收制品：`dist/rc-1c05b26a8/`（已生产签名的 Go 构建，`idleleo-linux-amd64`）。
- 运行时间：2026-12-20T20:49Z 至 2026-12-20T21:02Z（UTC）。

## 子目录

### ext01-pebble/ — EXT-01 等价：本地 Pebble ACME

- 方法：`tests/go-parity/acme/run_pebble_local.sh` 在 Docker 中启动 Pebble + challtestsrv
  （`ACME_LOCAL_PEBBLE`，EAB 必需），用 RC 签名构建产出的二进制重跑。
- 结果：**PASS，51 passed / 0 failed**（`summary.json`、`run.out`）。覆盖 EAB 缺失/错误拒绝、
  HTTP-01、DNS-01 通配符、续期跳过/强制续期、钩子失败保留旧证书对。
- 边界：Pebble 是自签测试根，不是公网 CA；未验证真实域名签发与公网 DNS 传播。

### ext-virtual/ — EXT-02/03/04/05/06 等价：网络命名空间虚拟外网

- 拓扑（`run_ext_virtual.sh` 可复现）：`xv-cli`(10.77.10.2) — `xv-srv`(10.77.10.1 /
  203.0.113.1 / 10.77.20.2) — `xv-org`(203.0.113.2)，均以 `veth` 相连；源站是 `xv-org`
  内本地 HTTP 服务；WAN 损伤用 `tc netem`，防火墙用 `iptables INPUT DROP tcp/8443`；
  Reality 服务端 `dest=www.microsoft.com:443` 经宿主 NAT 访问真实公网 TLS 站点，客户端用
  真实 Xray SOCKS5 访问源站，并设错误 publicKey 的负向客户端作对照。
- 结果：**`SUMMARY pass=10 fail=0`**（`summary.json`、`run.log`、`steps.tsv`）：
  - EXT-06：正常握手 200 且源站 token 命中；错误 publicKey 客户端 curl rc=56 被拒；
  - EXT-02：三组线路档案（8ms/0.1%/100mbit、80ms/2%/20mbit、150ms/5%/10mbit）均 200；
  - EXT-03：tcp/8443 被 INPUT DROP 时 curl rc=28，移除规则后恢复 200；
  - EXT-04：跨站点 iperf3 成功，ping RTT min/avg/max = 25.181/25.242/25.422 ms；
  - EXT-05：瓶颈 50mbit/30ms/1% 丢包下 cubic 6.66 Mbps、bbr 5.61 Mbps
    （仅测量；本次虚拟链路未出现 BBR 增益）。
- 边界：单一内核的命名空间共享协议栈，不是真实网卡、云网络或运营商策略；`8.8.4.4`
  仅作被访问的虚拟源站地址（Xray finalrule 会黑洞 10.x 与 203.0.113.x），不代表真实主机。

### rill-real/ — Rill 真实发布资产（沙箱根）

- 资产：GitHub Release `hello-yunshu/rill-xray-agent v1.0.1`（bundle 压缩包 SHA-256
  `11d08427…`、zip、SHA256SUMS，`shasum -c` 全部 OK）；安装走内置 pin：bundle SHA-256
  `2c2cb8c3e688e642561b5c3ff15aff6417eb46bc1921f3a104f8b7629f67c580`，helper SHA-256 `88620828…`。
- 结果（`*.json` / `*.err` / `verify-script.log`）：
  - 安装 rc=0，状态 `installed`，写入 42 个文件；官方 `rill_xray_agent_verify.sh`
    （`DESTDIR` 指向沙箱）rc=0：“Rill Xray AI 运维助手静态安装校验通过”；
  - 重复安装识别为 `upgrade:true`、rc=0；`status` 由 `absent` 变为 `installed-unobserved`；
  - 负向：篡改 bundle rc=8（SHA-256 mismatch）；缺 pin/helper rc=8；
  - 原生 manager `verify` rc=8（沙箱无运行中运行时）；`uninstall --yes` rc=8
    “Xray 主程序卸载失败；已保留 Rill AI 判断记录与诊断数据”，42 个文件保留；
    卸载逻辑由 F22 单测覆盖。
- 边界：沙箱根安装，非系统级 systemd 部署；未验证真实宿主 uninstall 完成态。

## 脱敏与清理

- 本目录不含私钥或口令；`webroot-http.log` 中 `::ffff:127.0.0.1` 已归一化为 `127.0.0.1`，
  `check_evidence_hygiene.py` 扫描 0 命中。
- 测试主机上的临时安装树、篡改包未入库。
