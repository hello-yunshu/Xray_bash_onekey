# 13 — 剩余限制与未验证项（Remaining Limitations）

> **2026-12-22 本机公网/OrbStack 补验证更新（优先于下文）**：已新增 `19-LOCAL-VERIFICATION-20261222.md` 与 `evidence/round-20261222/rc2-local/`：独立 Ubuntu 24.04 arm64 systemd VM 以真实 root 跑完 F01–F28 release gate（2538 PASS / 0 FAIL，rc=0），OrbStack 特权 systemd 容器 realroot 验收 10/10 PASS；T05/T06 通过 Cloudflare DoH 获取真实公网记录完成实测（本机 53 被代理为 fake-ip，且有 NAT 无公网 80/443 入站）；I09 中转卸载残留定向实测无残留并更新为 FULL_EQUIVALENT；R07 随 rc.2 发布更新为 FULL_EQUIVALENT；**27c5926fd 补齐 G08 info/Clash 文件落盘、N02/L04 tested_version 三层回滚、W03/L03 按组件持久失败记录与重试提示层，三项更新为 FULL_EQUIVALENT（证据 `evidence/round-20261222/rc2-local/remaining-fixes.txt`）**。**2026-12-22 全面审计修复 e8e7755eb**：G08 Reality 分享主机改为检测到的本机 IP（不再回落伪装 SNI/target），N02 layer1 重启失败纳入恢复链且备份不再被消耗，W03 同目标失败抑制/手动成功清理/真实重试 URL 落地；证据 `evidence/round-20261222/rc2-local/audit-findings-closure.txt` 与更新后的矩阵。SEC-01 当前线上 Nginx release `v2026.10.15.7679` 的 `release-manifest.json` 已用正式 Ed25519 密钥补签并更新 SHA256SUMS，远端 Go `FetchManifest` 内嵌锚点验签通过（证据 `evidence/round-20261222/rc2-local/sec01-nginx-signing.txt`）；外部仓库 `hello-yunshu/Xray_bash_onekey_Nginx` 的 `IDLELEO_RELEASE_ED25519_KEY` 已于 2026-12-22T09:26:18Z 手动配置（`gh secret list` 确认存在，公钥指纹与仓库 `release-ed25519.pub.pem` 一致），`RELEASE_AUTOMATION_TOKEN` 仍缺 actions:secrets 写权限（403）但不再阻塞签名构建；外部仓库 Nginx 自动构建 zlib 1.3.2 404 已由 PR #4 改用 GitHub Release 资产修复，发布 job 缺少 checkout 导致签名脚本不可达已由 PR #5 修复；主分支 run `51035394431` 双臂构建与签名上传成功，发布 `v2026.12.22.7918`，下载后用仓库公钥验签 `Signature Verified Successfully`，`SHA256SUMS` 三文件全部 OK，关闭“仅手动补签”缺口（证据 `evidence/round-20261222/rc2-local/sec01-nginx-signing.txt` 追加段）。仍保留：T03 真实公网 ACME、物理 arm64/真实 VPS/多发行版；stable 仍 NO-GO。

> **2026-12-22 rc.2 修复轮更新（优先于下文）**：`17-RC2-FIX-ROUND-20261222.md` 记录已关闭缺陷与 vm 真实 `xray 26.11.9` / 项目自带 `nginx 1.30.6`（安装器同源制品，`v2026.10.15.7679`）证据（Reality/ws/TLS 配置 `xray -test` 均通过；TLS+WS Nginx 站点配置用项目 Nginx 1.30.6 `nginx -t` 成功 rc=0，见 `real-nginx-project-1.30.6-evidence.txt`；此前 nginx 1.18 的 `quic` 报错系取证误用发行版旧 Nginx，已更正）。仍未验证/环境限制：真实公网 ACME、真实 VPS、物理 arm64、真实 systemd root 宿主门禁、生产私钥签名 Release（等待 rc.2 CI）、Nginx 制品仓库清单签名（SEC-01 强制验签要求外部仓库补签）；Rill/acme.sh 脚本对 `bash` 的依赖为文档化外部依赖。



> **2026-12-22 独立复核补充（优先于下文）**：R11/N11 已于 2026-12-22 经用户确认维持“不做”，作为用户批准的设计差异/已决事项记录（矩阵结果统一为 `INTENTIONAL_DIFFERENCE`）；新增/确认限制与未验证：无 Docker/systemd/nginx/xray/真实 root 宿主，本轮未运行 GitHub Actions 真实 root 门禁；历史门禁证据绑定旧提交 `82ecb1ac7`，不绑定修复后 `cc7b9813e`；真实公网 ACME/数据面、物理 arm64、真实 VPS、真实 Bash 存量迁移仍未测；F02/F20 夹具存在无条件 `check(True)` 不严点；F20/F25 批准记录缺失；迁移 M-02/M-04/M-05/M-06/M-07 待处置（M-01/M-03 已核实为误报/非缺口）；UX 的已安装菜单/RTL/长域名为 UNVERIFIED；发布 PR #199–#201、#203–#236 未逐条核对。另见 `16-INDEPENDENT-REAUDIT-20261222.md` §4/§8。

> 更新时间：2026-12-21（RC 预发布完成轮，main `82ecb1ac7` + 最终文档/证据/矩阵同步提交；RC run `50865502795` 已成功发布 `go-v0.3.0-rc.1` 预发布，stable 仍 NO-GO）。
> 口径：本文件只列**真实未验证/环境条件/设计边界/用户豁免**项；仿真/虚拟环境验证结论已在证据和 15 中明确标注，不冒充真实公网或物理宿主。矩阵 `UNVERIFIED=0` 表示每条均已复测或明确豁免，不等于真实公网数据面全部跑过。
> 证据：`evidence/round-20261221-*.txt`；证据内容不含宿主 `宿主用户目录` 路径，校验见 `evidence/CHECKSUMS.sha256`。

## 1. 仿真环境豁免（非真实公网）

| 项目 | 证据 | 已覆盖 | 限制 / 豁免原因 |
|---|---|---|---|
| T02 ACME 全闭环、GO03 EAB | `round-20261221-t02-acme-sim.txt` | **仿真环境** Pebble + 自建 CA + 本地 DNS：EAB 缺/错拒绝、HTTP-01 签发/自动续期/强制续期、拒绝覆盖 custom/user-managed、`--takeover`、独立 `cert revoke`/二次 `alreadyRevoked`、`clear` dry/apply/幂等、DNS-01 exec `*.acme.test` 签发/强制续期；PASS=29 FAIL=0 | 无真实公网域名/公共 CA/公网 80/443 入站；用户已确认真实公网类外部项豁免，不阻塞 RC。真实公网 CA 需隔离 VPS + 可解析域名另行复测。 |
| GO01 DNS-01 exec 超时/清理 | `round-20261221-t02-acme-sim.txt`、`round-20261221-remaining-runtime.txt` | exec hook 60s 超时、`WaitDelay=1s`、present/cleanup/失败清理/诊断透传；Pebble DNS-01 exec 路径 rc0 | 本地钩子与 Pebble 仿真，不调用真实 DNS 服务商 API。 |
| GO02 RFC2136 TSIG/zone/resolver | `round-20261221-go02-rfc2136-sim.txt` | **仿真环境**（虚拟容器）真实 BIND9 9.18.39 + 真实 dnsmasq 2.91 + 本地 Pebble：自动 zone/TSIG、错误 secret、无 TSIG REFUSED、不支持算法、不可达 resolver/nameserver、显式 zone、不泄露 secret；PR #235 修复 `hmac-sha256` 规范化；PASS=16 FAIL=0 | dnsmasq 不支持 RFC2136 SOA 查询（REFUSED/NOTIMP），Go 明确报错并提示 `--dns-zone`，但 dnsmasq 作为权威服务器仍不支持更新（rc=1）；真实 BIND 路径通过。真实公网权威 DNS 未测试。 |
| W01 签名脚本自更新 | `round-20261221-remaining-runtime.txt`、`round-20261221-rc-release.txt` | 本地临时 Ed25519 密钥签发 manifest（未入库、用后清理）：channel configure、apply rc0 SHA/state 校验、健康失败回滚 rc1、篡改签名拒签 rc1、无频道 rc3；生产签名通道已由 RC run `50865502795` fail-closed 校验且与内嵌公钥匹配 | 本地测试用临时密钥不等于生产私钥；生产签名仅在 RC 发布流水线真实执行并校验（见 §4）。 |

## 2. 虚拟容器真实资产验证（非公网/非物理宿主）

| 项目 | 证据 | 真实资产 | 仍有限制 |
|---|---|---|---|
| N06 自定义 redirect-port/listen | `round-20261221-n06-guard.txt` | 虚拟 arm64 Ubuntu 24.04 systemd 容器；真实 Nginx 1.30.6；真实 Xray 26.11.9 | 真实 `nginx -t`/reload/ss/metadata/故障注入回滚/端口冲突均通过；未观察公网流量与真实 CA 证书（自签测试证书）。 |
| N07/N08 SNI Guard isolate/reject/decoy | `round-20261221-n06-guard.txt` | 同上；decoy 自签证书 + 真实 HTML，curl 验证 | 容器 `/etc/hosts` 映射 `decoy.test`；未测试公网 DNS/浏览器信任链。曾发现 decoy webroot 目录校验缺陷，已在 PR #229 修复并复测。 |
| N12/N13/C08/M11 nginx-files | `round-20261221-nginx-files.txt` | 虚拟容器真实 Nginx 1.30.6，真实 `nginx -t` 通过 | `remove` 需完整片段文件名（含 `.serverNames` 后缀），否则 fail-closed rc1；M11 未新增三级菜单，使用 CLI 子命令等价（导航差异）。 |
| S13/S14 流量拦截/国家预设 | `round-20261221-s13-s14-block.txt` | 虚拟容器真实 Loyalsoldier GeoData（geoip sha256 `ccffaf79…`、geosite sha256 `31d02d84…`）+ 真实 Xray 26.11.9；PASS=36 FAIL=0 | **上游数据同源限制**：当前真实 `geosite.dat` 只有 `cn`/`category-ads-all` 等标签，`geosite:ru/ir/kp/gb/au/tr` 不存在，真实 `xray -test` rc23；Go 与 Bash `traffic_blocker.sh` 同样生成 `geosite:<cc>`，因此仅 `cn` 预设可 apply，其余 6 预设与任意两字母（如 `zz`）fail-closed 且配置 hash 不变。`geoip` 预设可用；非 cn 拦截需自定义规则或上游数据更新。 |
| G14 Rill 两阶段卸载/RillML | `round-20261221-remaining-runtime.txt` | 虚拟容器真实 Rill 1.10.0 canonical bundle（sha256 `acc3c7a5…`、commit `9dc3dabb7588`） | 原生 `rill rillml uninstall` 在此 bundle 返回 rc2 unsupported（如实记录，由 Go 两阶段 intent+purge 覆盖）；未在物理机/跨发行版测试；真实 Bash 存量 Rill 主机迁移见 §3。 |
| G08 终端二维码/share | `round-20261221-remaining-runtime.txt`；**2026-12-22 补测** `evidence/round-20261222/rc2-local/vm-g08-share-multi.txt`、`remaining-fixes.txt`、`audit-findings-closure.txt` | 真实 qrencode 4.1.1；VM 多入站（Reality raw+ws+xhttp+grpc）share/Clash/QR；沙箱 install 落盘 0600 info/Clash（4 URI、3 proxies、xhttp warning）；Reality 无 --domain 时用检测到的本机 IP 而非伪装 SNI | xHTTP 的 Clash 渲染按设计不伪造渲染，输出 `clash-xhttp-unsupported` warning；27c5926fd/e8e7755eb 已补 `/etc/idleleo/info/xray_info.inf` 与 `xray_info_clash.yaml`（0600）落盘、修复 identity 重绑定丢附加项与 Reality host 推断；Go info 为 key=value 清单，Bash 为装饰化文本块，二者路径/权限/URI/YAML 内容对等但不承诺逐字节同格式；G08 保持 FULL_EQUIVALENT。 |
| P04 `--add-transport` | `round-20261221-p04.txt` | PR #232 分支生成/share/apply/回滚单测（`t.TempDir` 隔离根、xray -test 桩） | 使用本地 xray -test 桩模拟失败；未跑真实公网数据面握手。真实 xray -test 在 S13/N06 等虚拟容器路径已覆盖。 |

## 3. 环境条件与设计边界（非功能缺口）

| 项目 | 当前状态/依据 | 限制 / 说明 |
|---|---|---|
| R12 真实 Bash 存量→Go 迁移 | 合成夹具 `tests/fixtures/legacy/reality-direct` 注入 idc/reality_clients/sni_guard；容器审计 `metadata/identity` 落盘与 legacy bridge 映射通过 | 无真实旧版 Bash 安装态（含 acme.sh/Rill/cron）主机；真实存量环境属环境条件。限制已如实标注，不伪造真实迁移端到端。字段落盘（idc/reality_clients/sni_guard、无 secret）由单测+容器验证覆盖。 |
| T05/T06 真实公网 DNS/外部 IP | `round-20261221-netcfg-t05-t06.txt` 本地单测 PASS；**2026-12-22 补测** `evidence/round-20261222/rc2-local/vm-netcfg-real-doh.txt` | 经 Cloudflare DoH 取得真实公网 A/AAAA（example.com、ipv4only.arpa）并实测 CLI dual/ipv4/不匹配/NXDOMAIN/auto 行为；本机 UDP/TCP 53 被代理为 fake-ip 且处于 NAT 后（无公网 80/443 入站），auto 模式本机接口地址与外网 echo IP 不一致属环境事实；不宣称公网 53 直连或公网入站验证。 |
| S04 Fail2ban 依赖安装 | CI network run 50645574799 真实 jail/封禁/解封/trust/卸载通过；Go 配置/启动/回滚逻辑完整 | Go 不执行 `apt` 安装依赖，缺包时输出明确系统安装提示（安全边界），不算未修复；新机需先自行安装 fail2ban。 |
| 真实公网数据面/双机/物理 arm64 | 本地/虚拟容器 + CI QEMU TCG（arm64 整机模拟）验证配置与部分服务；公网握手/VLESS/Reality 真实客户端/CDN/netem 弱网未测 | 无公网节点/物理 arm64/双公网主机；属用户豁免的真实公网类范围，不阻塞 RC，不影响本地/托管配置等价性结论。 |
| 生产签名私钥长期托管 | 用户确认不再作为阻塞；`internal/release/signature.go` 内嵌公钥；RC run `50865502795` 已实测 secret 与内嵌公钥匹配并签发有效 manifest 签名 | 长期托管方式由用户后续决定；若后续轮换 secret 与内嵌公钥不匹配，RC 流水线仍 fail-closed，不伪造通过。 |
| R10 上游 Rill canonical 资产 | main 已并入 #200/#202，pin/bundle/HOST_CONTRACT 一致，P1Open=0 | 无剩余 R10 阻断。 |
| 真实 Nginx/证书/GeoData 公网生产资产 | 本轮虚拟容器真实 Nginx 1.30.6 / Xray 26.11.9 / Loyalsoldier GeoData 已实测；RC gate 使用真实 Loyalsoldier GeoData | 未在生产 VPS 上运行真实公网证书与流量；真实公网证书/数据面仍按用户豁免记录，不宣称公网实测。 |

## 4. RC 发布链路限制与 fail-closed

- `publish-go-bridge.yml` 仅 `workflow_dispatch` 手动触发；rc 渠道传 `channel=rc`，实际版本形如 `0.3.0-rc.1`，创建 `go-v<version>` **预发布** Release（`--prerelease`），不覆盖 API 仓库稳定 bridge 清单（`if inputs.channel != 'rc'` 才发布稳定 manifest），不改 Bash v3.3.7 默认入口，不创建 Go 正式 tag/Release。
- Phase 04 release gate 必须真实运行：F01–F28 feature ledger 全部 `VERIFIED_GO_PARITY`/`APPROVED_SAFE_DIVERGENCE`，执行 L0 差分与全部 fixture；任何 fixture 失败/环境不满足均 exit 2 fail-closed。**不允许跳过/降低断言**。
- 生产签名步骤要求 `IDLELEO_RELEASE_ED25519_KEY` 存在、为 Ed25519 私钥、能对 manifest 签名且与仓库内嵌公钥匹配；不匹配或缺失即失败，不发布。**实测结果**：run `50865502795` 签名成功且 fail-closed 验证输出 `preflight: manifest carries a valid ed25519 signature`（rc0）。
- **RC 最终实测结果（run `50865502795`，main `82ecb1ac7`）**：Phase 04 gate 以 root 运行，F01–F28 全 PASS；构建、生产签名/验签、预发布 Release `go-v0.3.0-rc.1`（`prerelease=true`）全部成功；`SHA256SUMS` 4/4 OK；rc 渠道跳过 API 仓库发布步骤，稳定 bridge 清单未覆盖；未创建 Go 正式 tag/Release；Bash v3.3.7 默认入口未改。证据 `evidence/round-20261221-rc-release.txt`。
- 历史 RC 阻塞及修复（均 fail-closed 未产生 tag/Release，不写成通过）：`50810587525` 非 root gate exit 2（改为 root 运行并透传 CI 身份，#238）；`50857362569` sudo env 丢 CI 身份 exit 3（#238）；`50859688365` 缺真实依赖/GeoData/rootless 权限/Bash baseline 不可读，14 fixtures 失败（#239/#240）；`50863519643` 仅 F15/F21 失败（#240）。所有修复未删除/跳过断言。
- 临时资源清理：远端仅 `main` + `audit/pre-release-20261220`，本地仅 `main`，无旧 worktree/分支/陈旧 PR refs，临时日志/下载资产/容器网络/测试密钥已清理；证据 `evidence/round-20261221-cleanup.txt`。

## 5. 静态检查与回归环境限制

- Linux 容器 `golang:1.27.4-bookworm`（Go 1.27.4）全量：`gofmt -l cmd internal` 无输出、`go vet ./...`、`go build ./...`、`go test ./...`、`go test -race ./...` 全部 rc0（无 DATA RACE）；i18n `check_go_user_messages.py` 与 `translate_go.py --check` rc0。证据 `evidence/round-20261221-static-checks.txt`。
- 本机 macOS 使用 Go 1.26.2 跑定向回归时，Linux-only 的 `TestLegacyUpdateScriptAllowMajorCLIExitCodes` 自动 skip；已在 Linux 容器补跑 PASS（见 `evidence/round-20261221-remaining-runtime.txt`）。
- 真实公网/物理宿主/生产私钥/真实 Bash 存量主机等无法在本机复现的环境限制，均按 §1–§3 如实豁免与记录，不伪造。

## 6. N11 / R11 维持“不做”的不影响功能依据（2026-12-22 用户已确认：已批准设计差异）

| 编号 | 功能 | 不做理由与不影响功能的依据 |
|---|---|---|
| N11 | SNI Guard 默认值回填 | Bash 仅每次可变启动时回填默认值；Go 新装/沿用旧配置不写默认回填，但 `guard show/set` 已覆盖 `isolate/reject/decoy` 三策略并与真实 nginx 联动验证（`round-20261221-n06-guard.txt`）。用户可见功能无缺失；迁移/升级时按当前配置显式选择策略即可。不写隐藏默认值更安全、可预测，不影响 SNI 防护正确性，保持现有默认不构成 RC 阻塞。2026-12-22 用户已明确确认按推荐方案维持“不做”，接受 Go 现有设计，作为已批准设计差异（`INTENTIONAL_DIFFERENCE`）关闭；不再属于待决事项。 |
| R11 | 环境变量行为开关 | Bash 的 `DESTDIR`/`_TEST_MODE`/缓存目录等是 Bash 外壳实现细节；Go 用 `--root`（含 sandbox marker）、`--container` 写门闩、`--json`、`--lang` 及显式环境变量提供隔离/测试/输出控制。配置、安装、更新、卸载、菜单、证书、Rill 等核心路径不依赖这些 Bash 变量；自动化脚本迁移时改写为参数即可。维持不做不影响功能、安全或可测试性。2026-12-22 用户已明确确认按推荐方案维持“不做”，接受 Go 现有设计，作为已批准设计差异（`INTENTIONAL_DIFFERENCE`）关闭；不再属于待决事项。 |