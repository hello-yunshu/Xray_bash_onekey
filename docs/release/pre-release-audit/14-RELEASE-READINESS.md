# 14 — 发布就绪裁决（Release Readiness）

更新：2026-12-21（RC 前收尾轮，分支 `fix/rc-remaining-audit` / PR #237，基于 main `d3fec918f`，含 #226 合入）。

## 0. 当前状态与裁决

- **Go 正式版裁决：NO-GO（不发布 stable，不宣布 GO）**；用户已授权仅发 **RC 预发布版**（如 `0.3.0-rc.1`），不创建 Go 正式 tag/Release，不覆盖 API 仓库稳定 bridge 清单，Bash v3.3.7 仍为默认入口。
- 矩阵（`recompute_stats.py` → `MATCHES 05-FEATURE-PARITY-STATS.json`）：total 183；FULL_EQUIVALENT 167 / FULL_BETTER 13 / PARTIAL 3 / MISSING 0 / UNVERIFIED 0；verifiedRows 180/183（98.4%）；bashImplemented 171/171；goParityAchieved 168/171；p0Open 0、p1Open 0、p2Open 0、p3Open 2；fixed 158。
- 3 个 PARTIAL：`R07`（发布边界，仅 RC 预发布，待 RC 流水线实测收口）、`N11`/`R11`（按任务授权维持“不做”，最终待用户拍板；不影响功能依据见 13 §6 / 15 §2）。
- P2 99 项已无“不做/未修复”：98 项 FULL_EQUIVALENT/FULL_BETTER（含虚拟容器/仿真/设计边界豁免），R07 按用户决策走 RC 预发布。P3 9 项：7 项 FULL_BETTER（GO01/02/03 仿真环境 + GO04/09/10/12），N11/R11 维持不做待拍板。
- 生产签名：`internal/release/signature.go` 内嵌公钥 SPKI SHA256 `de1375e3089313fab6f4cf9ee6eebd43ad9b0811a50746f3c21e0c3d6199c524`；GitHub secrets `IDLELEO_RELEASE_ED25519_KEY` / `IDLELEO_VERSIONS_ED25519_KEY` 已配置（用户确认长期托管不再作为阻塞）。RC 流水线会 fail-closed 校验 secret、Ed25519 格式、manifest 签名与内嵌公钥匹配；若失败如实记录，不伪造通过。

## 1. 本轮收口内容（PR #237 + 已合入 P2 PR）

- 已合入 main：P11 `--rewrite-config`（#220，`68cb216ad`）、RC 发布门禁拆分（#223/#224）、P2 第一批（#225，`6832f7e66`，fail2ban modules/rules、traffic iftop、cert revoke、update apply --allow-major）、`--add-transport` 别名（#227，`c0c411cc0`）、#230 fail2ban/iftop 菜单（`bf740a2d7`）、#231 I12 风险提示（`5747149be`）、#233 C23 allow-major 回归（`bf9d9e9e8`）、#234 S13/S14 国家预设回归（`c220b4447`）、#228 审计文档/证据同步（`aca33d6fc`）。
- PR #237（`a3acadbf4` + 后续矩阵/文档提交）：
  - R12：`internal/legacybridge/bridge.go` 新增 legacy SNI Guard 映射（off/on+policy/decoy domain），单测验证 idc/reality_clients/sni_guard 落盘、identity mode 600、无 secret；
  - G14：`internal/rill/uninstall.go` 兼容真实 Rill 1.10 NDJSON intent 账本，修复非 purge 校验误报；测试覆盖 Prepare/Commit/purge/失败保留；
  - GO01：`internal/acme/dns.go` exec hook 增加 60s 超时 + `WaitDelay=1s`，测试覆盖超时/失败清理/诊断透传；
  - W01/C23：新增 `internal/cli/legacy_update_consistency_test.go` 覆盖 `-u`/非 TTY/`--allow-major`/错误签名保留旧 binary/退出码；
  - C24：`internal/cli/legacy.go` 新增 8 个隐藏旧参数映射 + p1 回归断言；
  - 证据：新增 `round-20261221-{n06-guard,p04,t02-acme-sim,go02-rfc2136-sim,s13-s14-block,remaining-runtime,static-checks,nginx-files,netcfg-t05-t06}.txt`。
- 已全部合入 main（均经全量 CI 通过后正常 squash 合并，无 admin/绕过）：
  - #232 add-transport TLS/None：merge `e6c477157`，CI run `50831550722`；
  - #235 GO02 TSIG hmac-sha256 规范化：merge `674bbbc0c`，CI run `50832689485`；
  - #236 Reality block probe 缺 host 回滚：merge `60de8621c`，CI run `50833448784`；
  - #229 TLS redirect-port + SNI Guard decoy webroot：merge `0b00c63ee`，CI run `50844310844`；
  - #226 nginx-files 通用片段管理器：merge `d3fec918f`，CI run `50851136617`（含 i18n union 冲突解决与重跑）。
- 本分支 #237（`a3acadbf4` + 文档/矩阵/workflow/合并提交）：待最终推送后全量 CI 与 squash 合并；合并后在最终记录补充 merge commit/run id。
- 静态与回归验证（Linux 容器 `golang:1.27.4-bookworm`）：`gofmt -l` 无输出、`go vet ./...`、`go build ./...`、`go test ./...`、`go test -race ./...`（无 DATA RACE）全部 rc0；i18n 两门禁 rc0；证据 `evidence/round-20261221-static-checks.txt`。
- 虚拟容器/仿真审计结论：
  - N06/N07/N08/N12/N13：虚拟容器真实 Nginx 1.30.6 + 真实 Xray 26.11.9 全通过（`round-20261221-n06-guard.txt`、`nginx-files.txt`）。
  - P04：PR #232 独立测试覆盖 TLS/None 主入站保留、追加生成/share、重复/未知拒绝、apply 成功/回滚、xray -test 失败无残留（`round-20261221-p04.txt`）。
  - T02/GO03：**仿真环境** Pebble+自建 CA+本地 DNS PASS=29 FAIL=0（`t02-acme-sim.txt`）。
  - GO02：**仿真环境**真实 BIND9 9.18.39 + dnsmasq 2.91 + 本地 Pebble PASS=16 FAIL=0（`go02-rfc2136-sim.txt`）。
  - S13/S14：**虚拟容器**真实 Loyalsoldier GeoData + 真实 Xray 26.11.9 PASS=36 FAIL=0；非 cn geosite 标签不存在与 Bash 同源限制如实记录（`s13-s14-block.txt`）。
  - R12/G14/W01/C23/C24/G08/P09/GO01：虚拟容器综合审计 `SUMMARY PASS=28 FAIL=0`；Rill 真实 1.10.0 bundle provenance、NDJSON intent、purge/失败恢复、G08 真实 qrencode 4.1.1 均通过（`remaining-runtime.txt`）。
  - T05/T06：`internal/netcfg` 本地单测全 PASS（`netcfg-t05-t06.txt`）。

## 2. 离 GO 还差什么

1. **完成待合并 PR 与本分支的 CI/正常合并**（不绕过规则集/检查/断言）；记录每个 PR 的 CI run id 与 merge commit。
2. **RC 预发布全链路实测通过**：`publish-go-bridge.yml` rc 渠道（如 `0.3.0-rc.1`）需 Phase 04 release gate 全绿（含 root 权限运行 F01–F28 fixtures）、构建、生产签名（secret 与内嵌公钥匹配）、SHA 校验、创建 `go-v<version>` 预发布 Release；同时确认未覆盖 API 仓库稳定 bridge 清单、未创建 Go 正式 tag/Release、Bash v3.3.7 仍默认入口。若签名/fixture 失败按 fail-closed 记录真实失败，不伪造通过。
3. **清理临时资源并保持工作树干净**：临时容器/网络/worktree/临时分支/临时密钥/日志/缓存清理，远端仅保留 main 与必要审计分支。
4. **用户拍板**：①是否批准 Go 正式版（当前 NO-GO for stable）；②N11/R11 是否维持“不做”（当前按任务授权保留并已写清不影响功能依据）。
5. 真实公网/物理宿主/真实 Bash 存量迁移等属用户已接受的仿真/环境豁免（见 13），不作为 RC 阻塞；正式版发布前仍需确认豁免记录。

## 3. 仿真/虚拟/设计边界豁免摘要

- 仿真环境：T02/GO03 Pebble + 自建 CA + 本地 DNS；GO01 本地 exec hook；GO02 真实 BIND9/dnsmasq + 本地 Pebble；W01 本地临时 Ed25519 密钥（用后清理未入库）。
- 虚拟容器真实资产：Nginx 1.30.6 / Xray 26.11.9 / Loyalsoldier GeoData（geoip `ccffaf79…`, geosite `31d02d84…`）/ Rill 1.10.0 bundle（`acc3c7a5…`, commit `9dc3dabb7588`）/ qrencode 4.1.1；S13/S14 非 cn geosite 与 Bash 同源上游限制。
- 设计边界/环境条件：S04 不执行 apt 安装依赖（缺包明确提示）；R12 真实 Bash 存量主机迁移（合成夹具已验证字段落盘/映射）；M11 CLI 等价（不复制三级菜单）；T05/T06 未调用真实公网 DNS/外部 IP 服务；真实公网数据面与物理 arm64 未测。

## 4. 历史记录

- 更早审计轮（P1 修复、原 45 项 P1 关闭、R10 合并、W02/W08/W09/W13/W14/W16 虚拟环境验证、T02 首次 Pebble 仿真、P11 race 容器通过等）保留于 git 历史与 `evidence/` 旧文件；以本轮 `04/05/12/13/14/15` 与 `evidence/round-20261221-*.txt` 为准。
- 之前 RC run 50810587525（`0.3.0-rc.1`，main `6832f7e66`）在 Phase 04 gate 因 ubuntu-24.04 非 root 运行导致 F01–F06/F09–F22/F25–F28 报 `UNSUPPORTED_ENVIRONMENT: fixture must run as root` 而 exit 2；未创建 tag/Release。该问题属 CI 运行身份前置条件，本轮以 root 运行 gate 复测，不通过删除/跳过断言绕过。