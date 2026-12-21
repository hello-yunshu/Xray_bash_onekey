# 14 — 发布就绪裁决（Release Readiness）

> **2026-12-22 rc.2 修复轮（优先于下文）**：用户已授权发布新 RC `go-v0.3.0-rc.2`（仅 Pre-release，不发布 stable、不改 Bash v3.3.7 默认入口、不手工签名）。当前分支已关闭 SEC-01/I-01、SEC-02/03/04/11/12、GO-B-01/02/04/05/10、D-01/L06、迁移 M-02/M-04/M-05/M-07、F02/F20 夹具与门禁、F20/F25 批准记录等；详见 `17-RC2-FIX-ROUND-20261222.md`。**正式版裁决仍为 NO-GO**；RC 预发布需由 MainAgent 推送分支后经受保护 `publish-go-bridge.yml` 生产签名通道完成，当前尚无 rc.2 CI 发布结果，不得把修复轮当作已发布。



> **2026-12-22 独立复核更正（优先于下文）**：正式版仍 **NO-GO**；默认入口仍 Bash `v3.3.7`。`go-v0.3.0-rc.1` 仅维持 Pre-release 测试候选，不得提升为正式版/重打新 RC。本轮确认 P1 `SEC-01`（Nginx 清单无 Ed25519 验签）、GO-B-04/05 信任根与故障钩子、历史门禁不绑定当前 HEAD、F02/F20 夹具过松、F20/F25 批准记录缺失、迁移 M-02/M-04/M-05 等残余阻断；矩阵修正为 FULL_EQUIVALENT 162 / FULL_BETTER 13 / PARTIAL 5 / UNVERIFIED 1 / INTENTIONAL_DIFFERENCE 2（goParityAchieved 163/171，verifiedRows 175/183，p3Open 0）。R11/N11 已于 2026-12-22 经用户确认维持“不做”，作为用户批准的设计差异统一记为 `INTENTIONAL_DIFFERENCE`（不影响正式版仍 NO-GO 的裁决）。本轮已在分支 `audit/pre-release-20261222` 提交 `cc7b9813e` 修复 14 项并全量单测/race 通过，但未运行真实 root 门禁、未改 main/未推远端/未发 Release。详见 `16-INDEPENDENT-REAUDIT-20261222.md`；下文为 2026-12-21 历史记录，与本节冲突处以本节为准。

更新：2026-12-21（最终收尾；main `82ecb1ac7`，#240 合并后；最终文档/证据/矩阵同步提交见本文件所在提交）。

## 0. 当前状态与裁决

- **Go 正式版裁决：NO-GO for stable（不发布正式版，不宣布 GO）**。用户授权并实际完成 **RC 预发布 `0.3.0-rc.1`**；未创建任何 Go 正式 tag/Release，未覆盖 API 仓库稳定 bridge 清单，Bash v3.3.7 仍为默认入口。
- **RC 预发布全链路：PASS（真实 GitHub Actions run `50865502795`，main `82ecb1ac7`）**：
  - Phase 04 release gate 以 root 运行，真实 Xray 26.11.9 + 真实 nginx/stream/qrencode/fail2ban + 真实 Loyalsoldier GeoData + 可读 Bash baseline，F01–F28 全 PASS；
  - 构建 pinned 二进制与 per-arch bridge 清单成功；
  - 生产 Ed25519 签名成功，fail-closed 校验与仓库内嵌公钥匹配成功（`preflight: manifest carries a valid ed25519 signature`）；
  - 发布 `go-v0.3.0-rc.1` 预发布 Release（`prerelease=true`、`isDraft=false`），8 个资产齐全；发布后下载验证 `SHA256SUMS` 4/4 OK、manifest 签名 OpenSSL 3 preflight rc0、Linux amd64 二进制 `--version`/`--help` rc0；
  - rc 步骤 `Publish per-arch manifests to the API repository` 被 `if: inputs.channel != 'rc'` 条件跳过；API 仓库 main 仍为 `494c26e7`（Bash 3.3.7），稳定 bridge 清单未被覆盖；
  - 证据：`evidence/round-20261221-rc-release.txt`。
- 矩阵（`recompute_stats.py` → `MATCHES 05-FEATURE-PARITY-STATS.json`）：total 183；FULL_EQUIVALENT 167 / FULL_BETTER 13 / PARTIAL 3 / MISSING 0 / UNVERIFIED 0；verifiedRows 180/183（98.4%）；bashImplemented 171/171；goParityAchieved 168/171；p0Open 0、p1Open 0、p2Open 0、p3Open 2；fixed 158。
- 3 个 PARTIAL：
  - `R07`（发布边界）：RC 预发布全链路已实测成功；因用户决策只发 RC、不发 Go 正式版，stable 发布边界未执行，故**不把 PARTIAL 写成 FULL/GO**，仍保持 PARTIAL 并如实记录 RC 成功。
  - `N11`/`R11`（2026-12-22 用户已确认维持“不做”，记为 `INTENTIONAL_DIFFERENCE` 已批准设计差异；不影响功能依据见 13 §6 / 15 §2 / 16 §0）。
- P2 99 项已无“不做/未修复”：98 项 FULL_EQUIVALENT/FULL_BETTER（含虚拟容器/仿真/设计边界豁免），R07 为 RC 发布边界。P3 9 项：7 项 FULL_BETTER（GO01/02/03 仿真环境 + GO04/09/10/12），N11/R11 已于 2026-12-22 经用户确认维持不做并记为 `INTENTIONAL_DIFFERENCE`（已批准设计差异）。
- 生产签名：`internal/release/signature.go` 内嵌公钥 SPKI SHA256 `de1375e3089313fab6f4cf9ee6eebd43ad9b0811a50746f3c21e0c3d6199c524`；GitHub secrets `IDLELEO_RELEASE_ED25519_KEY` / `IDLELEO_VERSIONS_ED25519_KEY` 已配置且本次 RC 实测与内嵌公钥匹配。生产签名长期托管不再作为阻塞。
- 清理：远端仅保留 `main` 与必要审计分支 `audit/pre-release-20261220`；本地仅 `main`、无旧 worktree/分支/`refs/remotes/pr/*`；临时日志/下载资产/虚拟容器网络/测试密钥已清理，工作树干净。证据：`evidence/round-20261221-cleanup.txt`。

## 1. 本轮收口内容与合并记录

已全部经全量 CI 通过后正常 squash 合并（无 admin 绕过、无 force push、未降低断言）：

| PR | 内容 | Merge commit | CI run |
|---|---|---|---|
| #225 | P2 第一批（fail2ban、iftop、cert revoke、update apply --allow-major） | `6832f7e66` | 已通过 |
| #226 | nginx-files 通用片段管理器 | `d3fec918fe1efd130e56191ecbcc50c71f36d3f4` | `50851136617` |
| #227 | `--add-transport` 别名 | `c0c411cc0` | 已通过 |
| #229 | TLS 自定义 redirect-port + decoy webroot | `0b00c63ee5f213be99c1254096818a1d013c0bf4` | `50844310844` |
| #232 | `--add-transport` TLS/None 保留主入站并追加请求传输 | `e6c47715792a2ab2785b4ba34ad3165fa87566cc` | `50831550722` |
| #235 | GO02 RFC2136 TSIG `hmac-sha256` 规范化 | `674bbbc0c` | `50832689485` |
| #236 | Reality block control probe 缺 host 回滚 | `60de8621c` | `50833448784` |
| #237 | R12/G14/GO01/W01/C23/C24 修复 + 虚拟/仿真证据 + 矩阵/文档 | `fe15312c258c7ec2fa6b92a4349c005f56a8d914` | `50855830143` |
| #238 | RC gate sudo 透传 CI 身份 | `1562250cdb9b74a57213414aa96e62de012f21c4` | `50857787986` |
| #239 | RC gate 真实依赖安装 + rootless fixture 临时根可遍历 | `1bef3f4ac3e70a6d3b8dd8796eae88d96f46f1ec` | `50861614392` |
| #240 | RC gate 真实 Loyalsoldier GeoData + 可读 Bash baseline | `82ecb1ac73f4cfe14785c8237a0519aaf6db6cb7` | `50864620758` |

> #228/#230/#231/#233/#234 等更早 PR 已在此前正常合并入 main（记录见 `evidence/` 与 git 历史）。

### 代码与虚拟/仿真审计摘要

- R12：`internal/legacybridge/bridge.go` legacy SNI Guard 映射，单测覆盖 idc/reality_clients/sni_guard 落盘、identity mode 600、无 secret。
- G14：`internal/rill/uninstall.go` 兼容真实 Rill 1.10 NDJSON intent，覆盖 Prepare/Commit/purge/失败保留；真实 Rill 1.10.0 bundle 容器审计通过。
- GO01：`internal/acme/dns.go` exec hook 60s 超时 + `WaitDelay=1s`，覆盖超时/失败清理/诊断透传。
- W01/C23/C24：旧参数映射、`-u`/非 TTY/`--allow-major`/错误签名回滚/退出码回归测试；W01 生产签名通道由本次 RC 实测校验。
- 静态与回归（Linux 容器 `golang:1.27.4`，最终 merged tree `acf979e6d`）：`gofmt -l cmd internal` 无输出、`go vet ./...`、`go build ./...`、`go test ./...`、`go test -race ./...`（无 DATA RACE）全部 rc0；i18n 两门禁 rc0（164 product Go sources / 1683 messages）。证据 `evidence/round-20261221-static-checks.txt`。
- 虚拟容器/仿真环境证据：
  - N06/N07/N08/N12/N13：真实 Nginx 1.30.6 + 真实 Xray 26.11.9 全通过（`round-20261221-n06-guard.txt`、`nginx-files.txt`）。
  - P04：TLS/None 主入站保留、追加生成/share、重复/未知拒绝、apply 成功/回滚、xray -test 失败无残留（`round-20261221-p04.txt`）。
  - T02/GO03：**仿真环境** Pebble + 自建 CA + 本地 DNS PASS=29 FAIL=0（`t02-acme-sim.txt`）。
  - GO02：**仿真环境**真实 BIND9 9.18.39 + dnsmasq 2.91 + 本地 Pebble PASS=16 FAIL=0（`go02-rfc2136-sim.txt`）。
  - S13/S14：**虚拟容器**真实 Loyalsoldier GeoData + 真实 Xray 26.11.9 PASS=36 FAIL=0；非 cn geosite 标签不存在与 Bash 同源限制如实记录（`s13-s14-block.txt`）。
  - R12/G14/W01/C23/C24/G08/P09/GO01：虚拟容器综合审计 `SUMMARY PASS=28 FAIL=0`；Rill 真实 1.10.0 bundle provenance/NDJSON intent/purge/失败恢复、qrencode 4.1.1 均通过（`remaining-runtime.txt`）。
  - T05/T06：`internal/netcfg` 本地单测全 PASS（`netcfg-t05-t06.txt`）。

## 2. 离 GO 还差什么

**（历史记录，与顶部 2026-12-22 独立复核冲突处以顶部更正与 16 §4 为准；“已全部完成/无未关闭阻塞”不再成立。）** 原轮记录的剩余边界为正式版审批与已决设计差异：

1. **正式版审批：是否批准 Go 正式版（stable）**。当前裁决 **NO-GO for stable**；本轮受硬约束只发布 RC。若用户批准正式版，需另按正常流程以 `channel=stable` 触发 `publish-go-bridge.yml`（届时才会执行 API 仓库稳定 bridge 清单发布步骤并创建正式 `go-v` Release）；在此之前不创建正式 tag/Release、不覆盖 API 仓库。
2. **已决（2026-12-22）：N11/R11 维持“不做”**。用户明确确认按推荐方案接受 Go 现有设计（参数/沙箱模型替代 Bash 外壳环境变量；不写 SNI Guard 隐藏默认值、按当前配置显式设置策略），矩阵结果统一为 `INTENTIONAL_DIFFERENCE`，作为用户批准的设计差异关闭，不再属于待决事项。
3. 用户已接受的仿真/虚拟环境豁免继续按 13 记录，不冒充真实公网/物理宿主；若批准正式版前需升级为真实 VPS/公网 CA/真实 Bash 存量迁移验证，另行安排。
4. 生产签名长期托管不再是阻塞；若后续轮换 secret，须保持与仓库内嵌公钥匹配并由流水线 fail-closed 校验。

## 3. 仿真/虚拟/设计边界豁免摘要

- 仿真环境：T02/GO03 Pebble + 自建 CA + 本地 DNS；GO01 本地 exec hook；GO02 真实 BIND9/dnsmasq + 本地 Pebble；W01 本地临时 Ed25519 单密钥签名 manifest（密钥用后清理未入库）。
- 虚拟容器真实资产：Nginx 1.30.6 / Xray 26.11.9 / Loyalsoldier GeoData（geoip `ccffaf79…`, geosite `31d02d84…`）/ Rill 1.10.0 bundle（`acc3c7a5…`, commit `9dc3dabb7588`）/ qrencode 4.1.1；S13/S14 非 cn geosite 与 Bash 同源上游限制。
- 设计边界/环境条件：S04 不执行 apt 安装依赖（缺包明确提示）；R12 真实 Bash 存量主机迁移（合成夹具已验证字段落盘/映射）；M11 CLI 等价（不复制三级菜单）；T05/T06 未调用真实公网 DNS/外部 IP 服务；真实公网数据面与物理 arm64 未测。
- RC 流水线实测为**真实 GitHub Actions ubuntu-24.04 runner + 真实生产签名 secret + 真实公开预发布 Release**（非仿真）。

## 4. RC 预发布尝试历史（全部记录，失败不写成通过）

- `50810587525`（`0.3.0-rc.1`，main `6832f7e66`）：Phase 04 gate 以非 root 运行，F01–F06/F09–F22/F25–F28 报 `UNSUPPORTED_ENVIRONMENT: fixture must run as root`，exit 2；未创建 tag/Release。
- `50857362569`（main `fe15312c2`）：sudo env 丢失 CI 身份，gate exit 3 `RELEASE BLOCKED: only a checked CI runner may issue a release qualification result`；未创建 tag/Release。由 #238 修复。
- `50859688365`（main `1562250cd`）：gate 真实运行但缺少 xray/nginx stream/qrencode/fail2ban/GeoData、rootless fixture 父目录权限与 Bash baseline 不可读，14 个 fixture 失败；未创建 tag/Release。由 #239/#240 修复。
- `50863519643`（main `1bef3f4ac`）：26/28 fixtures 通过，仅 F15（rc=126）与 F21（`IDLELEO_GEO_DIR` 未设置）失败；未创建 tag/Release。由 #240 修复。
- `50865502795`（main `82ecb1ac7`）：**全链路成功**，F01–F28 全 PASS，签名/SHA/预发布 Release 完成，API 稳定 bridge 清单未覆盖。证据 `evidence/round-20261221-rc-release.txt`。