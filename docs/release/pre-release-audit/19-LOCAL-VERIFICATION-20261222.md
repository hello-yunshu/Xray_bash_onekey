# 19 — 本机公网/OrbStack 补验证记录（2026-12-22）

## 结论

本轮在 macOS 本机 + OrbStack 独立 Ubuntu 24.04 arm64 systemd 虚拟机范围内，补做了此前受环境限制的验证，并如实更新矩阵：

- **真实 root + systemd 功能门禁**：在 OrbStack Linux VM（Ubuntu 24.04.5 arm64，systemd `running`）以真实 root 运行完整 release gate，F01–F28 全 PASS，2538 条 PASS / 0 FAIL，退出码 0；使用真实 Xray 26.11.9、真实固定版 Loyalsoldier GeoData、固定提交 Bash 基线，并在 F01 中完成真实本地 Reality TLS/HTTP 握手与客户端代理流量验证。
- **OrbStack Docker 特权 systemd realroot 变更验收**：`run_realroot_container.sh` 10 项全 PASS，退出码 0。
- **T05/T06 真实公网 DNS/外部 IP 探测**：本机 UDP/TCP 53 被路由器/透明代理改写为 fake-ip（198.18/15），因此通过 Cloudflare DoH 获取真实公网 A/AAAA 记录并驱动 CLI 验证；CLI 的 dual/ipv4-only/不匹配/NXDOMAIN 行为符合预期，外部 echo 观察到 NAT 出口 IP。
- **R07**：`go-v0.3.0-rc.2` 预发布与产物校验闭环（见 `18-RC2-RELEASE-EVIDENCE-20261222.md`），由 PARTIAL 更新为 FULL_EQUIVALENT（仍仅 RC 预发布，不发布 stable）。
- **G08**：在 VM 用真实 `qrencode 4.1.1` 实测多入站 share/Clash/QR，确认 rc.2 对多入站中 xHTTP 的 `clash-xhttp-unsupported` 警告未向上汇总（附加项无 warning，顶层 warnings 为空）；已在 main 分支修复（`internal/cli/xray.go` 透传附加分享警告 + 回归测试），VM 重建二进制复测通过。**2026-12-22 后续提交 27c5926fd**：新增 `internal/cli/shareinfo.go`，install/edit/user 及 `xray share --write-info` 将多入站 URI 与合并去重 Clash YAML 落盘 `etc/idleleo/info/xray_info.inf`/`xray_info_clash.yaml`（均 0600），修复 identity 重绑定丢 additionalShares；VM 沙箱 install 实测 shares=4 / proxies=3 / xhttp warning 且 `show` 可解析。**审计修复 e8e7755eb**：Reality 无 `--domain` 时 metadata 主机改为检测到的本机 IP（不再回落伪装 serverName/target 或回环监听），补自动推断与缺失 host 拒绝测试。Go info 为 key=value 清单、Bash 为装饰化文本块，路径/权限/URI/YAML 内容对等但非逐字节同格式。G08 保持 FULL_EQUIVALENT。
- **I09**：在 VM 以真实 CLI 对“已安装中转（含 `role=relay` 元数据与托管 nginx.json）夹具”执行默认卸载与 `--purge`：默认卸载移除 xray/nginx unit、binary、metadata、nginx.json、整个 `conf/nginx`（含 `relay-stream.conf`）；`--purge` 再移除 xray config、日志与 backup；第二次 purge 幂等；无残留。I09 更新为 FULL_EQUIVALENT。
- **N02/L04 与 W03/L03**：27c5926fd 实现 Nginx 三层恢复（本地备份→`tested_version` 验签安装→停止诊断）与按组件持久化失败记录（`etc/idleleo/alerts/components/<component>.json`、递增尝试次数、retryHint/manualRetry，status/JSON 展示）；**审计修复 e8e7755eb** 补齐 layer1 重启失败纳入恢复链、恢复改为复制备份不消耗原件、layer1 回滚保留 health=false/restarted=false（F13 契约），layer2 恢复成功保留既有 health=true 标记、自定义 tested_version manifest 源目录解析；W03 同组件+同版本+同 manifest 身份失败抑制重复 Apply/下载且不递增 attempts，手动 update 成功清理记录，manifest 加载失败使用真实 URL 作为 manualRetry 并仍允许下次重试（版本未知）。两项保持 FULL_EQUIVALENT；证据 `evidence/round-20261222/rc2-local/remaining-fixes.txt` 与 `audit-findings-closure.txt`。**边界**：N02 重启失败通过沙箱可注入 restart seam 单测覆盖，未在真实生产 systemd 故障注入；W03 的同步触发重试抑制为单测 + VM Go 沙箱测试。
- **SEC-01 外部 Nginx 清单签名**：PR #246 与外部仓库 PR #3 合并；run `51012636374` 的 `sign` job 用 Xray 仓库正式 Ed25519 secret 签名成功，下载后 `preflight_manifest_signature.sh` 通过，已将签名后的 `release-manifest.json`/`SHA256SUMS` 覆盖上传到 `v2026.10.15.7679`（仅 manifest 摘要变化），重新下载远端资产后 preflight 与 Go `nginx.FetchManifest` 内嵌公钥验签均通过（`ok tag=v2026.10.15.7679 build=2026.10.15.7679 assets=2`）。同 run 的 `provision-secret` job 因 `RELEASE_AUTOMATION_TOKEN` 返回 403（缺外部仓库 actions:secrets 写权限）失败；已改为手动为 `hello-yunshu/Xray_bash_onekey_Nginx` 配置 `IDLELEO_RELEASE_ED25519_KEY`，`gh secret list` 于 2026-12-22T09:26:18Z 确认存在，且本地备份私钥对应公钥 SPKI SHA-256 为 `de1375e3089313fab6f4cf9ee6eebd43ad9b0811a50746f3c21e0c3d6199c524`、与仓库 `release-ed25519.pub.pem` 一致；外部仓库 PR #4 修复 zlib 下载（404→GitHub Release 资产），PR #5 为发布 job 补 checkout 使签名脚本与公钥锚点可达；主分支 run `51035394431`（`f9d6dcd`）双臂构建、签名、上传、回写 previous_versions 全部成功，自动发布 `v2026.12.22.7918`（Nginx 1.31.10，zlib 1.3.2）。下载远端 `release-manifest.json`/`SHA256SUMS`/两个 tarball，用仓库 `release-ed25519.pub.pem` 对 canonical JSON 验签成功，`shasum -a 256 -c SHA256SUMS` 三个文件 OK。`RELEASE_AUTOMATION_TOKEN` 权限仍待补（不影响已完成的手动 secret 自动签名）。证据 `evidence/round-20261222/rc2-local/sec01-nginx-signing.txt`。
- **仍不能凭本机完成（如实保留）**：T03 真实公网 ACME（本机处于多层 NAT，无公网 80/443 入站与可解析域名，故保持 PARTIAL）；物理 arm64、真实 VPS、多发行版、真实公网数据面/双机等未测；`RELEASE_AUTOMATION_TOKEN` 自动写外部仓库 secret 仍为 403（目标 secret 已手动配置，不阻塞签名构建）；stable 继续 **NO-GO**。

## 1. 本轮新增证据

证据目录：`evidence/round-20261222/rc2-local/`

| 证据文件 | 内容 |
|---|---|
| `vm-realroot-gate-notes.txt` | VM 环境、真实资产 sha256、固定 Bash 基线、完整门禁命令与结果摘要 |
| `vm-realroot-gate.log` | 真实 root/systemd VM 完整门禁输出（6292 行，2538 PASS / 0 FAIL，F01–F28 全 PASS，rc=0） |
| `orbstack-realroot-result.json` | OrbStack Docker 特权 systemd 容器 realroot 10 项变更/回滚/拒绝写入验收结果（10 PASS / 0 FAIL） |
| `vm-netcfg-real-doh.txt` | DoH 取得真实公网 A/AAAA 记录后，`idleleo net dns` 对 dual/ipv4/ipv4only/不匹配/NXDOMAIN/auto 的实测输出与外部 echo IP |
| `vm-g08-share-multi.txt` | 多入站（Reality raw + ws + xhttp + grpc）share JSON/文本、Clash YAML、真实 qrencode QR；含 rc.2 原始输出与修复后复测对比 |
| `vm-i09-relay-uninstall.txt` | 中转安装态夹具卸载前文件清单、默认卸载 JSON 与移除结果、`--purge` 及二次 purge 幂等结果 |
| `remaining-fixes.txt` | 27c5926fd 的 G08 info/Clash 落盘、N02/L04 三层回滚、W03/L03 按组件失败记录与重试提示：定向单测与 G08 VM 沙箱真实 install 落盘证据 |
| `audit-findings-closure.txt` | e8e7755eb 全面审计修复的 VM Go 单测/定向 CLI 测试输出：G08 Reality host、N02 layer1 重启/Health/备份保留、W03 同目标抑制/手动清理/真实重试 URL 与 i18n 扫描 |
| `sec01-nginx-signing.txt` | SEC-01 外部 Nginx 清单签名、线上 release 补签验签、自动构建 secret 手动配置记录 |

## 2. 环境边界（不冒充）

- OrbStack VM 是**独立 Linux arm64 systemd 虚拟机**，不是物理 VPS，也不是物理 arm64 主机；可作为独立 Linux root/systemd 证据，但不能替代物理机/多发行版验证。
- 本机是 NAT 后主机：LAN `192.168.3.176` → 路由/IGD `192.168.2.2`（私网）→ 出口公网 IP 已观测（真实值已脱敏，证据中仅保留文档保留地址 `203.0.113.22` / `203.0.113.140` 表示）；无公网 80/443 入站映射。
- 本机 53 端口 DNS 被代理解析为 fake-ip；本轮真实 DNS 记录通过 Cloudflare DoH 获得，属于“真实公网 DNS 记录”，但不宣称公网 UDP/TCP 53 直连或通过真实公网权威 DNS 完成 ACME DNS-01。
- G08 修复提交属于 rc.2 之后 main 分支修复；`go-v0.3.0-rc.2` 已发布二进制仍为修复前版本（仅缺少附加 xHTTP 分享的警告汇总，不影响 URI 生成）。如需带该修复的预发布产物，应另行发布新 RC，不覆盖已发布 rc.2 资产。
- N02/W03 的剩余层已由 PR #247（实现提交 `27c5926fd`）与审计修复 `e8e7755eb` 补齐；单测在 OrbStack Ubuntu 24.04 arm64 VM 的 Go 1.27.4 下运行，G08 另有 VM 沙箱真实 install 落盘证据；N02 未做真实生产 systemd 重启故障注入。本文件不通过文档改写掩盖仍存在的真实公网/物理宿主限制。
