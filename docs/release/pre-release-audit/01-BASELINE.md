# 01 — 审计基准（Baseline）

> 采集时间：2026-12-20 17:53 +08:00（远程状态为查询当时状态，不作永久结论）。
> 本轮审计不沿用历史 28/28、P0 17/17、L0 83/83 或 CI 全绿结论；所有 PR/工作流状态均重新查询。

## 1. 审计对象与三套基准

| 基准 | 含义 | 引用 | Commit | 日期 | install.sh SHA256（前 16 位） |
|---|---|---|---|---|---|
| A | 最新正式 Bash 稳定版 | tag `v3.3.6`（PR #179 合并提交） | `fc0db5a9ec1edef921eb8821eba5a15310fc6a88` | 2026-11-07 | `a8e4d850da402953` |
| B | 最新 Bash 开发基线 | `origin/main` | `4b69b607cc29bbd19b1a24530283a36d1da7742c` | 2026-12-19 | `588e3ee58975aff7` |
| B+（未合并 Bash 更新） | PR #200 `codex/rill-1.10` | `origin/rill-1.10` | `e9a8fc7a5a517698bf8bb6923423db6cbf9b5a1d` | 2026-12-19 | `9341cd58e5656fe6`（`shell_version="3.3.7"`） |
| B+（未合并 canonical） | PR #202 `chore/rill-canonical-1.0.1-20261220` | `origin/rill-canonical` | `9837611f7c0641d17d9789526b90f993a6fe4b96` | 2026-12-20 | `588e3ee58975aff7` |
| C | 被审计 Go 发布候选 | PR #201 `work/go-hardening-parity-20261119`（**draft / open**） | `f4a9e73d11168db06bdf080adccdfbf833aaf720` | 2026-12-20 | `588e3ee58975aff7` |

- 所有对照均在独立 worktree 完成：`/workspace/audit-wt/{bash-v336,bash-main,rill-110,rill-canonical,go-rc}`；未修改任何 Bash 基准文件。
- 本地审计/修复分支：`audit/pre-release-20261220`（基于 `origin/go-parity` = `f4a9e73d11168…`）。未修改 main、未合并 PR、未发布 Release、未打 tag、未使用生产签名私钥。
- C 相对 main：928 files changed, +43780 / -643；相对稳定版 v3.3.6，Bash `install.sh` 已变化 1480 行（主因是 PR #198 合入的 Go 桥接、原生 ACME 路由、Rill 原生 payload、证书所有权逻辑）。

## 2. 远程状态快照（重新查询）

| PR | 状态 | Head → Base | 说明 |
|---|---|---|---|
| #198 | closed / merged 2026-12-18T21:15Z | `c7b42f3bf` → main | Go hardening parity 主体合入 main |
| #199 | closed / merged 2026-12-18T21:58Z | `f311b44b0` → main | 恢复 publish-shell-version push 触发 |
| #200 | **open**, non-draft | `codex/rill-1.10:e9a8fc7a5` → `main:4b69b607c` | Bash 3.3.7 + RillML 1.10 支持（尚未合入） |
| #201 | **open, draft** | `work/go-hardening-parity-20261119:f4a9e73d1` → `main:4b69b607c` | 被审计 Go 候选（本轮独立分支基于此） |
| #202 | **open**, non-draft | `chore/rill-canonical-1.0.1-20261220:9837611f7` → `main:4b69b607c` | 同步 Rill canonical 1.0.1 `e41f6fc` 并刷新 HOST_CONTRACT（8 files / ~8 MB bundle） |

最新正式 Release：`v3.3.6`（2026-11-07），资产仅含 Bash 生态文件：`install.sh`、`release-manifest.json`、`rill-xray-agent-xray-bundle.tar.gz`、`SHA256SUMS`、`xray_stats.sh`；**尚无 Go 二进制发布资产**。

### GitHub Actions（查询时）

- PR #201 head `f4a9e73d1`：8 个相关运行（Test Install、Privacy Guard、Go CLI catalog、Go real-root change acceptance (container)、Rill Xray Agent、Go production parity release qualification、Go parity stage gate、Go preview qualification）在 `2026-12-20T06:24:23Z` 均为 `completed/success`；前一提交 `40b100bc1` 的 `Go CLI catalog` 曾 `failure`。
- `main` head `4b69b607c`：`Sync Rill Canonical` 自 2026-12-19T06:58:48Z 起连续 **failure**（对应未合入的 PR #202）；`Cleanup Workflow Runs` 成功。
- 说明：CI 成功仅代表工作流通过；Agent H 的测试真实性审计发现门禁只检查 fixture 退出码、证据与候选 head/产物不一致等问题，不能等同业务门禁全部通过（详见 `11-TEST-INTEGRITY.md`）。

## 3. 构建环境与构建参数

| 项 | 实际值 | 说明 |
|---|---|---|
| OS / 内核 | Debian 13 (trixie), Linux 6.18.5 x86_64 | 容器，非 VM |
| CPU / 内存 | 5 vCPU / 未采集到可靠内存上限 | 共享构建机 |
| Go | `go1.27.4 linux/amd64` | **与团队画像中的 Go 1.23 基线不一致**；`go.mod` 声明 `go 1.27.4`，CI 也固定 1.27.4。需要基线负责人确认（见 13） |
| Python / Node / Bash | Python 3.13.5 / Node v22.23.4 / Bash 5.2.37 | 与画像所列 3.14.7 / 26.14.0 不同，仅影响本机验证脚本 |
| 权限 | uid=1000，`sudo -n` 可用 | 沙箱安装用 `--no-service` + marker root；未改动宿主机真实服务 |
| systemd / Docker / nginx / qrencode | offline / absent / absent / absent | 本轮无法本地跑真实 systemd、Docker、nginx、二维码矩阵 |
| Xray 二进制 | 临时下载 Xray-core `v26.11.9` linux/amd64（`/tmp/xraybin/xray`） | 仅用于 `xray -test` 与真实验证；不入仓 |
| 构建命令 | `go build -o idleleo ./cmd/idleleo` | 最终候选二进制 SHA256 记录在 12 与 14 |

关键文件哈希（前 16 位，完整值见 `evidence/baseline.json` 与 `evidence/final-hashes.txt`）：

- `go-rc/install.sh`: `588e3ee58975aff7`（= main）
- `go-rc/go.mod`: `9baa01505441ba19`
- `go-rc/internal/i18n/catalog.json`: `f2abc6a459b544ce`
- `go-rc/repository_files/rill_integration/RILL_CANONICAL_PIN.json`: `fde23e50cfc25dae`
- `go-rc/repository_files/rill_integration/HOST_CONTRACT.json`: `847bac47e586a5fa`
- `go-rc/assets/rill-xray-agent-xray-bundle.tar.gz`: `d8d09d2620486afa`

## 4. 基准边界与特别说明

1. **Baseline A 与 B 差异必须分开**：v3.3.6 没有 Go 桥接、原生 ACME 路由、Rill 原生 payload 等能力；main（B）领先 1480 行。本轮矩阵对每项标注 `stable v3.3.6` 还是 `B-only（main/3.3.7 新增）`，避免把未发布能力混同稳定版基准。
2. **未合并 Bash 更新**：
   - PR #200（3.3.7 / RillML 1.10）：`install.sh` 版本 3.3.7，Bash 侧 Rill canonical pin 为 `c70f86bc`（待确认值见 03/06），Go 候选仍为旧 pin `cb84023a`。
   - PR #202（canonical 1.0.1 / `e41f6fc`）：修复 main `Sync Rill Canonical` 失败；Go 候选 `rill_payload` / `RILL_CANONICAL_PIN.json` / `HOST_CONTRACT.json` 仍为 pre-#202 版本。
   - 上述属于 **B+ 集成风险**，在 06/13 单列，不与 A 稳定版功能混计。
3. **历史验收证据**（`tests/go-parity/evidence/rc-final-20261220`）声称 product commit `1c05b26a`、binary `88c683fb…`、oracle `3b2a5045`（install.sh `a8e4d850…`）；与当前候选 head `f4a9e73d1`（`catalog.json` 已变更）、当前工作树和 main `install.sh`（`588e3ee5…`）不一致，且 511 项校验清单中有 65 项文件缺失。因此历史证据不能用于宣布本轮候选通过。
4. 原始机器可读数据见 `docs/release/pre-release-audit/evidence/baseline.json` 与 `environment.txt`。
