# 证据索引（Evidence Index）

> 统一口径：本轮证据由本地审计分支 `audit/pre-release-20261220` 的实现修复提交 `41db2b30bc4d2f2f0adbb563d27540e0bcf18594` + 测试稳定性提交 `be628ecbd4e4018abefc20975df0982805bd90d6` 产生；最终候选二进制 `/tmp/idleleo-p1` SHA256 `728d2f2ecb45b6f51354baf34f594978158bc4abb73006a7465bd6cf9cd17673`。
> 证据类型区分：`真实沙箱运行`（隔离 `--root`、真实 Go 二进制、真实 Xray `-test`）、`夹具运行`（root，部分为提取函数/模拟依赖）、`单测/静态`、`环境受限未验证`。原始输出位于本目录，随文档/证据提交固定；本目录文件校验和见 `CHECKSUMS.sha256`。未将大二进制/敏感数据/临时根目录提交入仓（仅记录哈希与原始命令/输出）。
> 说明：`prefix-probes.txt`、`scenario.json/.txt`、`pty-firstrun.txt`、`perf.json`、`fixture-notes.md`、`fixture-selected-summary.txt`、`fixture-Fxx-result.json`、`review-issues.md`、`independent-review.md` 等为上一轮（`17453135c`）历史证据，保留用于对照；本轮以带 `# commit: be628ecb…` 头的文件及 `04/05/12/13/14` 为准。

| 文件 | 类型 | 产生命令/方式 | 关键字段/说明 |
|---|---|---|---|
| `baseline.json` / `environment.txt` | 静态+查询 | 基线/环境采集（见 01）并追加本轮环境说明 | 三基准 commit/SHA、PR/CI 查询、主机工具链；追加 gcc/nginx/docker/race 阻断说明 |
| `final-hashes.txt` | 静态 | 本轮最终哈希汇总 | 分支/提交 `41db2b30b`、二进制 `/tmp/idleleo-p1`、go.mod/catalog/pin/HOST_CONTRACT/bundle/docker、提交 stat、只读查阅的上游 ref、Xray 二进制 |
| `go-test.txt` | 单测 | `go test -count=1 ./...`（commit `41db2b30b`） | 命令/提交/时间戳 + 全部包 PASS/无测试包；`test_exit=0` |
| `go-vet.txt` | 静态 | `go vet ./...` | 退出 0、无诊断 |
| `gofmt.txt` | 静态 | `gofmt -l internal cmd` | 无输出（0 行），退出 0 |
| `fix-tests.txt` | 单测 | `go test -count=1 -v -run '<P1 回归测试>'` 9 个包 | **32 PASS / 0 FAIL**：证书所有权、备份/恢复、UUIDv5/identity、Reality shortId/删除、stats、Rill pin/两阶段/RillML、auto-update/cron、legacy flags/menu/acme 引导 |
| `race-blocker.txt` | 环境阻断 | `go test -race` 尝试 + 工具链检查 | 默认 `-race requires cgo`；`CGO_ENABLED=1` 报 `gcc not found`；`gcc/clang/nginx/docker` 不存在；systemd 不可用；状态 **UNVERIFIED** |
| `rill-contract.txt` | 静态校验 | `python3 scripts/verify_rill_host_contract.py` + `sha256sum` | `PASS: Rill host contract matches install.sh source`；pin canonical 1.0.1 `e41f6fc`；bundle SHA `11d08427…` 与 pin 一致；注明 #200 未合并 |
| `fixture-F02.out` / `F03` / `F07` / `F06` | 夹具运行（root，xray v26.11.9） | `IDLELEO_PREVIEW_EVIDENCE=/tmp/fx-ev python3 -I tests/go-parity/parity/features/Fxx_test.py --go-bin /tmp/idleleo-p1 --bash-repo /workspace/Xray_bash_onekey-f68j4l4o --xray-bin /tmp/xraybin/xray` | F02 **173/0**、F03 **160/0**、F07 **95/0**、F06 **135/0**；含 `# commit/# binary/# xray/# command` 头与 PASS/FAIL 明细 |
| `ux-full.json` | 真实 PTY 运行 | UX 216 例脚本（最终二进制；6 语言×6 尺寸×6 屏 + 特殊终端） | matrix/special 每例 lang/cols/rows/screen/lines/maxwidth/overflow/format/replacement/rendered；**216 例 0 溢出 / 0 替换符 / 0 格式残留** |
| `i18n-audit.json` | 静态审计 | 解析 `internal/i18n/catalog.json`（**1639** 条×6=9834 单元） | `ok=true`：missingCount/emptyCount/formatErrors/sourceHashErrors/unresolvedSourceKeys 全 0；含 `usedLiteralKeys=1091` |
| `i18n-gates.txt` | 静态门禁 | `translate_go.py --check`、`check_go_user_messages.py`、`LC_ALL=C python3 -m unittest discover -s i18n/tests -q` | 1639 messages validated；157 product Go sources passed；56 tests OK |
| `scenario.json` / `scenario.txt`、`help-probe.txt`、`legacy-flags.txt`、`pty-firstrun.txt`、`prefix-probes.txt` | 历史真实沙箱/PTY/探针 | 上一轮（`17453135c`）场景脚本与探针 | 保留作修复前/历史对照；本轮 P1 复测以 `fix-tests.txt`、F02/F03/F06/F07、`ux-full.json`、`i18n-audit.json`、`rill-contract.txt` 为准 |
| `perf.json` / `perf-summary.txt` | 历史性能基准 | 上一轮 `perf_audit.py` | 历史数据，见 10；本轮未重跑性能基准 |
| `fixture-notes.md`、`fixture-selected-summary.txt`、`fixture-Fxx-result.json` | 历史夹具汇总 | 上一轮较早夹具复跑 | 历史记录；F06 本轮已改为真实 UUIDv5 断言并 135/0 |
| `review-issues.md` / `independent-review.md` | 审计/复审记录 | 上一轮角色 F/J 输出 | 历史发现与结论；本轮修复状态见 `12/14` |
| `CHECKSUMS.sha256` | 校验 | `sha256sum` 本目录全部证据文件 | 供复核证据未被篡改；与 git 提交共同固定 |

## 不可篡改性与局限

- 本目录随 git 提交固定并与 `04/05/12/13/14` 中的提交 SHA/二进制 SHA 绑定；运行环境无只读挂载/透明日志服务，因此“不可篡改”依赖 git 历史 + `CHECKSUMS.sha256` 复核，而非硬件/远端存证。
- 历史证据目录 `tests/go-parity/evidence/rc-final-20261220/` 绑定旧提交且 `checksums.sha256` 缺 65 个文件；本轮未复用其作为当前候选通过依据（详见 11）。
- 未验证/环境受限项见 `13-REMAINING-LIMITATIONS.md`；本索引不对未运行项提供“通过”证据。


## P2 / P1 复验补充证据（HEAD 985e3b12）

- `p2-fix-tests.txt` / `final-fix-tests.txt`：P2 与 P1 定向回归测试 verbose 输出（19 PASS/0 FAIL）。
- `p1-native-nginx-verification.log`：原生宿主真 nginx 1.26.3 + 真 xray 26.11.9 复验 I01/I04/I05/I06/N01/N05（`ALL P1 NATIVE NGINX CHECKS PASSED`）。
- `p1-virtual-env-blocked.txt`：QEMU/KVM 虚机矩阵探测结果（`STATUS: BLOCKED`，缺 qemu/镜像/systemd/Docker；未伪造）。
- `final-hashes.txt`：最终 HEAD/二进制/verification 工具哈希与 diffstat。
- `fixture-F02/F03/F06/F07/F16.out`、`ux-full.json`、`go-test.txt`、`go-vet.txt`、`gofmt.txt`、`i18n-gates.txt`、`i18n-audit.json` 已按最终二进制复核刷新。

## 未验证项补齐轮补充证据（2026-12-20，HEAD 4d0ec907）

- `local-unverified-verification.log`：本地隔离根实测日志（离线 managed-Nginx cache + 真实 Xray v26.11.9），**32 PASS / 0 FAIL**（含 SETUP 2 项），覆盖 30 个原 UNVERIFIED 矩阵行：C07 C08 C09 C11 C12 C18 C20 C21 C23 I09 U08 U10 P03 N02 N09 T07 T09 T12 T13 T14 S17 G03 G07 G09 G11 G15 W04 W05 W06 W17。
- `ci-audit-verify-runs.txt`：GitHub Actions 6 类真实 run 汇总（run ID/URL/commit/结论、每类断言、镜像固定版本/digest、失败迭代修正记录、仍阻断项）。
  - systemd 50645574809（debian-12/ubuntu-24.04/centos-stream-9，systemd PID1）success
  - network 50645574799（firewall+fail2ban 真实拦截/清理）success
  - bbr 50645574823（真实内核 BBR/fq 持久化/回滚）success
  - relay 50645574829（双容器中转/主备/异常节点/重启恢复）success
  - arm64 50645574802（qemu-aarch64-static 用户态 + qemu-system-aarch64 TCG 整机模拟）success
  - docker 50645574793（真实 build/entrypoint/容器生命周期/compose up-down）success
- `audit-go-test.txt`：定向回归 `go test -count=1 ./internal/cli ./internal/nginx ./internal/deploy ./internal/schedule ./internal/acme` 全部 ok（配合 legacy --purge、schedule install flags、install.sh 相对路径修复）。
- `final-hashes.txt`：更新为最终候选二进制 SHA256、代码提交 `4d0ec907`、最终 CI run 与剩余 UNVERIFIED 列表。
- 仍 UNVERIFIED（不计通过）：T02（公网 ACME/域名/CA）、W02（生产签名发布通道/密钥/资产）、W08/W09/W13/W14/W16（真实 Rill runtime/bundle/kit/systemd 资产）；详见 `13-REMAINING-LIMITATIONS.md` §10.3。

## 2026-12-21 收尾轮补充证据

| 文件 | 类型 | 产生方式 | 关键字段/说明 |
|---|---|---|---|
| `round-20261221-t02-w02-rill.txt` | 仿真/虚拟环境运行 | Pebble 仿真 + 单 Ed25519 临时密钥闭环 + arm64 systemd 容器真实 Rill 1.10.0 资产 | T02 签发/renew/skip；W02 applied/tampered 拒签/rolled-back/refused-downgrade；W08/W09/W13/W14/W16 真实 runtime mode/verify/diagnose/timeline/route-stage/upgrade/uninstall/reinstall；均标注仿真/虚拟环境，密钥指纹 59221067…97bf，密钥未入库已清理 |
| `round-20261221-nginx-geodata.txt` | 虚拟容器运行 | 真实 nginx 1.30.9 + xray 26.11.9 + 真实 Loyalsoldier GeoData + iftop | 真实 nginx 安装 nginxVerified=True（TLS ws 与 reality-nginx）；isolate 03-isolate.conf 生成；decoy 需托管 prefix 未通过；真实 GeoData 17 规则 dry-run，geosite:cc 限制与 Bash 同源；iftop 已安装无 Go 集成 |
| `../15-P2-P3-FINAL-DISPOSITIONS.md` | 文档 | P2(83)/P3(9) 逐项结论汇总 | 已关闭 50（含 6 仿真/虚拟）/需条件 11/需用户决策 4/不做 18；P3：需条件 3、已关闭 4、不做 2 |
| `round-20261221-p11-race.txt` | 本地容器验证 | P11 修复回归 + `go test -race` 容器通过 + recompute MATCHES | P11 68cb216ad；gofmt/vet/deploy+cli 测试通过；race exit 0 无 DATA RACE；矩阵 136/13/30/4，p1Open 0，p2Open 82 |

- `round-20261221-p2-batch1-2.txt`：PR #225/#226/#227 实现审计；隔离根单测/编译通过，明确标注未关闭项（仿真/虚拟环境与 RC 待补）。

- `round-20261221-p3-and-remaining-code.txt`：P3 GO01/GO02/GO03 本地仿真单测通过；PR #231 安装风险提示、#232 `--add-transport` TLS/None 主入站保留、#230 fail2ban/iftop 菜单回归与 i18n 扫描通过；明确标注仿真环境与未关闭项。

## 2026-12-21 RC 前收尾轮补充证据（PR #237 / 基线 main aca33d6fc）

| 文件 | 类型 | 环境标注 | 关键字段/说明 |
|---|---|---|---|
| `round-20261221-n06-guard.txt` | 虚拟容器运行 | **虚拟容器 + 真实资产** | 真实 Nginx 1.30.6 + 真实 Xray 26.11.9：N06 自定义 `--redirect-port 8080→8085` reload、冲突 8443/占用 8087 拒绝、`--fp/--public-port` 保留 redirectPort、故障注入回滚、`InstallSnapshot.redirectPort` 一致；N07/N08 isolate(9403)/reject(9404)/decoy(9444 decoy.test 自签+真实 HTML)/清理/再启用 rc0；修复 decoy webroot 目录校验。 |
| `round-20261221-p04.txt` | 隔离根单测审计 | 本地隔离根（PR #232 分支；已合入 main `e6c477157`） | `--add-transport` TLS/None 保留主入站并追加 ws/grpc/xhttp、Reality 保留 raw 主入站、重复/未知拒绝、share 默认主入站、apply 成功/重启失败回滚、xray -test 失败无残留；PR #232 已正常合并（CI run 50831550722）。 |
| `round-20261221-t02-acme-sim.txt` | 仿真环境运行 | **仿真环境（非公网）** | Pebble + 自建 CA + 本地 DNS：PASS=29 FAIL=0；EAB 缺/错拒绝、HTTP-01 签发/自动/强制续期、拒绝覆盖 custom/user-managed、`--takeover`、独立 `cert revoke`/二次 `alreadyRevoked`、`clear` dry/apply/幂等、DNS-01 exec `*.acme.test` 签发/强制续期；含 GO01 超时/清理。 |
| `round-20261221-go02-rfc2136-sim.txt` | 仿真环境运行 | **仿真环境（虚拟容器）** | 真实 BIND9 9.18.39 + 真实 dnsmasq 2.91 + 本地 Pebble：PASS=16 FAIL=0；PR #235 `hmac-sha256` 规范化；自动 zone/TSIG、错误 secret、无 TSIG REFUSED、不支持算法、不可达 resolver/nameserver、显式 zone、dnsmasq SOA REFUSED/NOTIMP 限制、不泄露 secret。 |
| `round-20261221-s13-s14-block.txt` | 虚拟容器运行 | **虚拟容器 + 真实资产** | 真实 Loyalsoldier GeoData（geoip sha256 `ccffaf79…` / geosite `31d02d84…`）+ 真实 Xray 26.11.9：PASS=36 FAIL=0；geoip/geosite:cn/category-ads-all/private、四类规则、cn/jp 规范化、7 预设（仅 cn apply 成功，ru/ir/kp/gb/au/tr/zz fail-closed 且 hash 不变）、联合规则/order/domainStrategy/sniffing/off 基线；PR #236 修复 Reality probe 缺 host 回滚；非 cn geosite 不存在与 Bash 同源限制如实记录。 |
| `round-20261221-remaining-runtime.txt` | 虚拟容器综合审计 + 定向单测 | **虚拟容器 + 本地隔离根** | `SUMMARY PASS=28 FAIL=0`：R12 metadata import idc/reality_clients/sni_guard（decoy/decoy.example.invalid，无 secret）；P09 share sid/路径；G08 QR rc0 6511 bytes（真实 qrencode 4.1.1）；G14 真实 Rill 1.10.0 bundle（sha256 `acc3c7a5…`/commit `9dc3dabb7588`）NDJSON intent、原生 rillml uninstall rc2、非 purge 保留、purge 清 RillML、故障注入 `prepared,aborted` 保数据重试清空；W01 签名 manifest/SHA/回滚/篡改拒绝；C23 allow-major rc4/带方案 rc0/无频道 rc3/非TTY rc2/purge rc0；C24 8 个隐藏别名 --help 映射；包含 U09 目标探测测试与 Linux allow-major 定向通过记录；未关闭项：真实 Bash 存量主机迁移/真实公网/生产签名由 RC 流水线校验。 |
| `round-20261221-static-checks.txt` | 全量静态/回归 | Linux 容器 `golang:1.27.4`（最终 merged tree `acf979e6d`，含 #226/#229/#232/#235/#236） | `gofmt -l cmd internal` 无输出；`gofmt -l .` 仅列出两个既有非产品工件；`go vet ./...`、`go build ./...`、`go test ./...`、`go test -race ./...` 全 rc0；i18n 两门禁 rc0（164 product Go sources；1683 messages）；目标单测全 PASS。 |
| `round-20261221-nginx-files.txt` | 虚拟容器运行 | **虚拟容器 + 真实 Nginx 1.30.6** | PR #226 `xray nginx-files`：list rc0、add-server-name 写入 `nf-realcheck.example.serverNames` + 真实 `nginx -t` rc0、remove 完整文件名删除并恢复原文件集、再 `nginx -t` rc0；`remove` 未带后缀 fail-closed rc1；单测覆盖路径穿越/nginx -t 失败回滚。 |
| `round-20261221-checksums-verify.txt` | 证据完整性校验 | Linux 容器临时副本 | `sha256sum -c CHECKSUMS.sha256` rc0，全部证据文件 OK；写入后重新生成并再次校验；无宿主绝对路径。 |
| `round-20261221-netcfg-t05-t06.txt` | 本地单测 | 本地隔离根（真实公网 DNS/IP 豁免） | `go test -count=1 -v ./internal/netcfg` rc0：Validate 13 组表驱动 + Classify literal/顺序 + LocalPublicIPs 类型/空结果 + lookup/family/policy/apply/rollback；不宣称真实公网解析。 |

> 本轮矩阵统计（历史记录，2026-12-21 轮；已被 2026-12-22 复核更新）：当时 total 183；FULL_EQUIVALENT 167 / FULL_BETTER 13 / PARTIAL 3（含 R07）/ UNVERIFIED 0；p3Open 2。**2026-12-22 最终**：FULL_EQUIVALENT 162 / FULL_BETTER 13 / PARTIAL 5 / UNVERIFIED 1 / INTENTIONAL_DIFFERENCE 2（R11/N11 经用户确认维持“不做”，作为已批准设计差异关闭），p3Open 0，`MATCHES 05-FEATURE-PARITY-STATS.json`；详见 `../16-INDEPENDENT-REAUDIT-20261222.md`。
> 未关闭项：正式版（stable 当前 NO-GO，仍为正式版阻断）是否另行审批；R11/N11 已于 2026-12-22 经用户确认维持不做并关闭（`INTENTIONAL_DIFFERENCE`）。（#226/#228/#229/#230/#231/#232/#233/#234/#235/#236/#237/#238/#239/#240 均已正常 squash 合入 main；RC 预发布 `go-v0.3.0-rc.1` 已通过真实 run 50865502795 发布。）

## 2026-12-21 RC 预发布与最终收尾证据

| 文件 | 类型 | 环境标注 | 关键字段/说明 |
|---|---|---|---|
| `round-20261221-rc-release.txt` | 真实 CI 发布审计 | **真实 GitHub Actions ubuntu-24.04 + 真实生产签名 secret（值不记录）+ 真实公开预发布 Release** | run `50865502795`（main `82ecb1ac7`）success；F01–F28 全 PASS；生产 Ed25519 签名/验签 PASS；`SHA256SUMS` 4/4 OK；`go-v0.3.0-rc.1` `prerelease=true`；API 稳定 bridge 清单未覆盖；无 Go 正式 tag/Release；Bash v3.3.7 默认入口未改。历史失败 run 如实记录。 |
| `round-20261221-cleanup.txt` | 清理证据 | 本地工作副本 + GitHub 远端 | 远端仅 `main` + `audit/pre-release-20261220`；本地仅 `main`；旧 worktree/分支/131 条 stale PR refs 删除；临时日志/下载资产/容器网络/测试密钥已清理；工作树干净；仅 `go-v0.3.0-rc.1` 标签。 |
| `round-20261221-checksums-verify.txt` | 证据完整性校验 | 最终证据集 | `sha256sum -c CHECKSUMS.sha256` rc0，58 个证据文件全部 OK；不含宿主绝对路径。 |
