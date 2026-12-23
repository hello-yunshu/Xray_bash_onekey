# 15 — P2/P3 最终去向表（2026-12-21 RC 预发布完成轮）

> **2026-12-24 用户批准补充（优先于下文）**：用户明确批准 **C-256、C-315 按 Go 现有设计作为 `INTENTIONAL_DIFFERENCE` 处理**，要求记录批准依据并同步文档与统计，不改代码、不发布。批准记录：C-256（P3，脚本发布包）——Go 采用签名 JSON manifest + 二进制资产发布（`internal/release/release.go:Apply`、`signature.go`），不复刻 Bash shell 发布包，具备签名、摘要、原子替换与失败回滚测试；C-315（P3，Shell 版本配置同步）——Go 无 `shell_version` 字段，使用 `internal/store/metadata.go:InstallSnapshot` 与 `internal/deploy/deploy.go:Install` 记录实际 EngineVersion/Port/Target 安装快照，不新增 `shell_version` 字段；Go 安装/更新逻辑不依赖 shell_version 字段。二者均不要求代码改动；批准后矩阵结果由 `PARTIAL` 改为 `INTENTIONAL_DIFFERENCE`，当前统计为 406 行：FULL_EQUIVALENT 322 / FULL_BETTER 16 / INTENTIONAL_DIFFERENCE 68 / PARTIAL 0，`open_total=0`。


> **2026-12-22 独立复核更正（优先于下文）**：下文“P2 已无未修复项/仅余 3 PARTIAL”不再成立。新增/复核出 P1 SEC-01（未修）、P2 多项（GO-B-01/02/03/04/05/10、SEC-02/03/04/11/12、D-01/I-01、L01/L03/L04/L06/L11 等均未修）；已在 `cc7b9813e` 修复 14 项并更新矩阵 5 行（T03/W03/N02/G08→PARTIAL，I09→UNVERIFIED）。2026-12-22 用户确认 R11/N11 维持“不做”，二者结果统一记为 `INTENTIONAL_DIFFERENCE`（用户批准的设计差异/已决事项）；最终统计 FULL_EQUIVALENT 162 / FULL_BETTER 13 / PARTIAL 5 / UNVERIFIED 1 / INTENTIONAL_DIFFERENCE 2，p3Open 0。完整去向见 `16-INDEPENDENT-REAUDIT-20261222.md` §3–§4；下文为历史轮记录。

> 口径：本轮以 `04-FEATURE-PARITY-MATRIX.csv` 的 `结果/修复提交/严重级别` 为准；`recompute_stats.py` 重算输出 `MATCHES 05-FEATURE-PARITY-STATS.json`。
> 统计：total 183；FULL_BETTER 13 / FULL_EQUIVALENT 167 / PARTIAL 3 / MISSING 0 / UNVERIFIED 0；verifiedRows 180（98.4%），bashImplemented 171/171，goParityAchieved 168/171；p0Open 0、p1Open 0、p2Open 0、p3Open 2。
> 仿真/虚拟环境结论均明确标注，不冒充真实公网/物理宿主。历史轮“P2 已无未修复项”已被 2026-12-22 独立复核推翻（见 16 §4）；P3 N11/R11 已于 2026-12-22 经用户确认维持“不做”，记为 `INTENTIONAL_DIFFERENCE`（已批准设计差异）。

## 1. P2 汇总（99 项）

### 1.1 已关闭/已验证（98 项 FULL_EQUIVALENT 或 FULL_BETTER）

- **菜单/导航与旧参数**：M01 M02 M05 M11 M12 M16 M19 C01 C06 C07 C08 C09 C11 C12 C15 C16 C18 C20 C21 C22 C23 C24 I09 I12 U08 U09 U10 P03 P04 P09 P10 P11。
  - M11/M12/M16/C08/C15/C22/C23/C24/S07/S08/S11/G08/G10/P04/N06/N07/N08/N12/N13/T02/S13/S14/G14/W01/R12 本轮新增或补证：见 `evidence/round-20261221-{nginx-files,n06-guard,p04,t02-acme-sim,go02-rfc2136-sim,s13-s14-block,remaining-runtime,static-checks,netcfg-t05-t06}.txt`。
  - `M11` 三级 Nginx 菜单未复制到 Go 菜单树，功能由 `xray nginx-files` CLI 子命令等价提供（导航差异与既有 7 组 IA 同口径，已在矩阵与 13 如实说明）。
- **Reality/TLS/Nginx/ACME 配置**：N02 N03 N06 N07 N08 N09 N12 N13 T02 T05 T06 T07 T09 T10 T12 T13 T14。
  - N06：自定义 `--redirect-port 8080→8085` 真实 `nginx -t`/reload、端口冲突/占用拒绝、关联编辑保留、故障注入回滚、`InstallSnapshot.redirectPort` 一致（PR #229，虚拟容器真实 Nginx 1.30.6）。
  - N07/N08：`isolate(9403)/reject(9404)/decoy(9444 decoy.test)` 策略切换、清理、再启用均 rc0；真实自签证书/HTML 经 curl 验证；修复 decoy webroot 目录校验缺陷（PR #229）。
  - N12/N13/C08/M11：`xray nginx-files` 通用片段管理器 + 路径穿越拒绝 + nginx -t 回滚；虚拟容器真实 nginx add/list/remove 验证通过（PR #226）。
  - T02/GO03：**仿真环境** Pebble + 自建 CA + 本地 DNS 全闭环 PASS=29 FAIL=0（EAB 缺/错拒绝、HTTP-01/DNS-01 exec 签发、自动/强制续期、拒绝覆盖、`--takeover`、独立 `cert revoke`/二次 `alreadyRevoked`、`clear` dry/apply/幂等）。真实公网 CA 属用户豁免条件，见 13。
  - T05/T06：`internal/netcfg` 校验/族风险/类型检测 + `xray net dns` 本地单测通过；真实公网 DNS/外部 IP 服务未调用（豁免，见 13）。
- **Fail2ban / 防火墙 / 流量拦截 / iftop**：S01–S17（含 S04/S07/S08/S11/S13/S14）、G07 G09 G10 G11；S04 为“不执行 apt、缺包明确提示”的设计边界，CI network run 50645574799 已实测 jail/封禁/解封/trust/卸载；S07/S08/S11/C15/M12/M16/G10 由 PR #230 补菜单与 CLI 回归。
  - S13/S14：**虚拟容器真实 Loyalsoldier GeoData + 真实 Xray 26.11.9** PASS=36 FAIL=0：`geoip`、`geosite:cn`、`geosite:category-ads-all`、private 可用；四类规则与联合规则/顺序/domainStrategy/sniffing/off 基线恢复通过；`cn/ru/ir/kp/gb/au/tr` 预设与任意两字母输入覆盖，仅 `cn` apply 成功，其余 fail-closed 且配置 hash 不变。非 cn `geosite` 标签在当前真实数据不存在，与 Bash `geosite:<cc>` 同源限制，见 13。
- **Rill / 更新 / 卸载 / 持久化**：W02 W04 W05 W06 W08 W09 W13 W14 W16 W17 G14 W01 R12 R01 R02 R03 C01 C06 C16 G01 G02 G03 G04 G15 G16。
  - G14：**虚拟容器真实 Rill 1.10.0 canonical bundle**（sha256 `acc3c7a5…`、commit `9dc3dabb7588`）复核：原生 `rillml uninstall` 不支持 rc2；非 purge 两阶段 NDJSON `prepared,committed` 保留 config/rillml；`--purge` 清理 `/opt/rill-xray-agent`、`/etc/rill-xray-agent`、runtime/root/xray/RillML；故障注入 `prepared,aborted` 保数据、重试 purge 清空。
  - W01：`-u/--update` 映射 `update apply --script` 走签名 manifest（本地临时 Ed25519 密钥，用后清理未入库）：SHA/state 校验 rc0、健康失败回滚 rc1、篡改签名拒绝 rc1、无频道 rc3。
  - R12：合成夹具 + 容器审计验证 `metadata/identity` 落盘 idc/reality_clients/sni_guard（无 secret），legacy bridge 映射 legacy idc/reality_clients/sni_guard（off/on+policy/decoy domain）；真实 Bash 存量主机迁移属环境条件，见 13。
- **Go 独有增强**：GO05 GO06 GO07 GO08 GO11（FULL_BETTER）。

### 1.2 仍为 PARTIAL（1 项，发布边界，不是功能缺口）

| 编号 | 功能名称 | 结论 | 理由 |
|---|---|---|---|
| R07 | Go 打包/发布引导 | PARTIAL（RC 预发布已实测成功；stable 发布边界按用户决策未执行） | 用户决策**不发 Go 正式版、仅发 RC 预发布**。RC 全链路已于真实 GitHub Actions run `50865502795`（main `82ecb1ac7`）实测成功：F01–F28 全 PASS、生产 Ed25519 签名与内嵌公钥校验 PASS、SHA256SUMS 4/4 OK、创建 `go-v0.3.0-rc.1`（`prerelease=true`）、API 仓库稳定 bridge 清单未覆盖、无 Go 正式 tag/Release、Bash v3.3.7 默认入口未改（证据 `evidence/round-20261221-rc-release.txt`）。因只发 RC、未执行 stable 发布边界，保持 PARTIAL，不提前写 GO；正式版审批须另行进行（2026-12-22 用户仅确认 R11/N11 维持不做，不改变 stable 裁决）。 |

## 2. P3 逐项结论（9 项）

| 编号 | 功能名称 | 结论 | 理由 |
|---|---|---|---|
| GO01 | DNS-01 exec 钩子 | FULL_BETTER（仿真环境） | ACME exec hook 增加 60s 超时 + `WaitDelay=1s`，覆盖 present/cleanup/超时/失败后清理/诊断透传；Pebble DNS-01 exec 签发与强制续期 rc0（证据 `round-20261221-t02-acme-sim.txt`、`round-20261221-remaining-runtime.txt`）。 |
| GO02 | RFC2136 动态更新 | FULL_BETTER（仿真环境） | 真实 BIND9 9.18.39 + dnsmasq 2.91 + 本地 Pebble PASS=16 FAIL=0；PR #235 修复 TSIG `hmac-sha256` 规范化；覆盖自动 zone/TSIG、错误 secret/无 TSIG REFUSED/不支持算法/不可达 resolver 拒绝、显式 zone、dnsmasq SOA REFUSED/NOTIMP 限制、不泄露 secret（证据 `round-20261221-go02-rfc2136-sim.txt`）。 |
| GO03 | ACME EAB | FULL_BETTER（仿真环境） | Pebble EAB 缺失/错误 HMAC 均 rc=1 且不生成证书；EAB 正常签发/续期与 DNS-01 exec 路径通过；不宣称真实公网 CA。 |
| GO04 | 事务日志/更新锁/崩溃恢复 | FULL_BETTER | 已有实现，本轮全量单测/race 复测通过。 |
| GO09 | 机器可读 JSON 输出与统一退出码 | FULL_BETTER | 已有实现，本轮全量单测/CLI 回归复测通过。 |
| GO10 | doctor / ops summary / status 诊断聚合 | FULL_BETTER | 已有实现，本轮全量单测复测通过。 |
| GO12 | 容器根目录/沙箱安全模式 | FULL_BETTER | 已有实现，本轮全量单测/容器审计复测通过。 |
| N11 | SNI Guard 默认值回填 | INTENTIONAL_DIFFERENCE（2026-12-22 用户确认维持“不做”，已批准设计差异） | **不影响功能的依据**：Bash 仅在每次可变启动时回填 SNI Guard 默认值；Go 新装/沿用旧配置不写默认回填，但 `xray guard show/set` 与真实 nginx 的 isolate/reject/decoy 三策略切换/清理均已验证（`round-20261221-n06-guard.txt`）。用户可见功能无缺失；迁移/升级时按当前配置显式选择策略即可，Go 不写隐藏默认值更安全、可预测，保持现有默认不构成阻塞；2026-12-22 用户已明确确认维持不做并接受该设计。 |
| R11 | 环境变量行为开关 | INTENTIONAL_DIFFERENCE（2026-12-22 用户确认维持“不做”，已批准设计差异） | **不影响功能的依据**：Bash 的 `DESTDIR/_TEST_MODE`/缓存目录等环境变量是 Bash 外壳实现细节；Go 以 `--root/--container/--json/--lang` 及显式环境变量提供隔离/测试/输出控制，配置/安装/更新/卸载/菜单/证书/Rill 核心路径均不依赖这些 Bash 变量。旧自动化脚本迁移时改写为参数即可；Go 自有 `--root` marker/`--container` 门闩模型更明确、更安全，因此维持不做不影响任何核心功能；2026-12-22 用户已明确确认维持不做并接受 Go 现有参数/沙箱模型。 |

## 3. 人工审批与已决事项

1. **是否批准 Go 正式版（stable）**：当前裁决为 **NO-GO for stable**（未宣布 GO）；RC 预发布 `0.3.0-rc.1` 已完成全链路实测并发布（run `50865502795`，`prerelease=true`），未创建 Go 正式 tag/Release，API 稳定 bridge 清单未覆盖，Bash v3.3.7 仍为默认入口。若批准正式版，另按正常流程以 `channel=stable` 触发流水线。
2. **已决（2026-12-22）：N11/R11 维持“不做”**：用户明确确认按推荐方案接受 Go 现有设计（参数/沙箱模型替代 Bash 外壳环境变量；不写 SNI Guard 隐藏默认值、按当前配置显式设置策略），矩阵结果统一为 `INTENTIONAL_DIFFERENCE`，作为用户批准的设计差异关闭；不再属于待决事项，如未来要求实现另开后续 PR。
3. **已决（2026-12-24）：C-256/C-315 按 Go 现有设计作为已批准 `INTENTIONAL_DIFFERENCE`**：用户明确批准两者不再等待实现等价；C-256 接受签名 JSON manifest + 二进制发布形态（不复刻 Bash shell 发布包），C-315 接受以 `metadata.Install` 实际安装快照替代 `shell_version` 字段同步（不新增兼容字段）。批准依据为上述 Go 现有实现与既有测试证据；本轮不改代码、不发布。矩阵结果已由 `PARTIAL` 同步为 `INTENTIONAL_DIFFERENCE`，`open_total=0`；不再作为待决事项，如未来要求兼容另开后续 PR。

## 4. 验证环境声明

- **仿真环境（非公网）**：T02/GO03 Pebble + 自建 CA + 本地 DNS；GO01 exec hook 本地模拟；GO02 真实 BIND9 9.18.39 + dnsmasq 2.91 + 本地 Pebble；W01 本地临时 Ed25519 单密钥签名 manifest（密钥用后清理未入库）。
- **虚拟容器（真实资产）**：N06/N07/N08/N12/N13 使用真实 Nginx 1.30.6 + 真实 Xray 26.11.9；S13/S14 使用真实 Loyalsoldier GeoData（geoip sha256 `ccffaf79…` / geosite sha256 `31d02d84…`）+ 真实 Xray 26.11.9；G14/Rill 使用真实 Rill 1.10.0 canonical bundle/native helper；G08 使用真实 qrencode 4.1.1；R12 使用合成夹具（明确非真实 Bash 存量主机）。
- **本地单测/静态检查**：T05/T06 netcfg 单测；P04 生成/share/apply 单测；U09/P09/G14/W01/C23/C24/GO01 回归单测；Linux 容器 `golang:1.27.4-bookworm` 全量 gofmt/vet/build/test/race 与 i18n 门禁见 `evidence/round-20261221-static-checks.txt`。
- **真实 CI/公网**：systemd/network/BBR/relay/arm64/Docker 见历史 `evidence/ci-audit-verify-runs.txt`；RC 预发布全链路为真实 GitHub Actions runner + 真实生产签名 + 真实公开预发布 Release（`evidence/round-20261221-rc-release.txt`）；真实公网 ACME/公网数据面/真实 Bash 存量迁移属用户已接受的豁免范围；临时资源与 Git 引用清理见 `evidence/round-20261221-cleanup.txt`。