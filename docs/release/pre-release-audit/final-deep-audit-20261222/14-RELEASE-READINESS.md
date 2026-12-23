# 14 — 发布就绪结论

## 结论：**NO-GO（当前不得发布新的 RC 或正式版）**

H 的独立测试真实性审计判定 NO-GO，本轮接受该结论：历史 release gate/28 项/L0/双机中转/六类 CI 证据绑定旧提交（`1c05b26a8`、`a9e856467`、`4d0ec907` 等），不等于候选 HEAD `50a277cbb`；审计期间工作树包含本轮未提交修复（现已提交为审计分支候选 `3d047cffe6cf`），但**尚未在该冻结提交上重跑 release gate/六类验收**，认证证据仍不成立。rc.2 制品同样不包含 rc.2 后 17 提交/41 文件的修复。因此**不能把 rc.2 或本轮工作树直接放行**。

### 已取得的进展

- 独立 A/B 盘点完成：Bash 434 条、Go 183 条；C 矩阵 406 行且 A 434/434 全覆盖。
- 本轮关闭了可本地确认的多项缺陷：OWN-01（公网分享 host）、OWN-02（手动 Nginx layer2）、D-01/D-04、E-01..E-04、F-01/F-04、G-01、I-01；并移除不可达的 `schedule install-legacy` 白名单。
- H 验证门禁框架本身 fail-closed：负向注入 7 例全部按设计失败，未发现硬编码 PASS/吞异常/失败仍成功。

### 放行前必须完成（缺一不可）

1. **冻结干净候选提交**：已完成候选提交 `3d047cffe6cf`；仍需确认审计产物之外的工作树 clean 并以此 SHA 重跑全部证据。
2. **在冻结提交上重跑完整证据链**：release gate、L0、六类 audit-verify、Docker/arm64/systemd/relay/network 等；run.json/ledger 必须绑定 commit SHA、二进制 SHA 与时间戳。当前沙箱无真实 root/systemd/xray/docker，不能在本地补跑替代。
3. **对齐或书面裁决 L0 基线**：`run_parity.py` 等仍 pin v3.3.6；需对齐 v3.3.7 或明确记录冻结理由，并写明 83 条纯函数≠全量对等。
4. **重算对等矩阵**：当前 C 矩阵为 50a277cbb 修复前基线，open 132（P0 0/P1 4/P2 59/P3 69）；本轮 P1 已修但未重跑/重分类。不得对外宣称“全量对等”。
5. **处理或书面接受剩余缺口**：B-R2 调度 tested 版本来源、依赖安装缺失、全量卸载/自启开关、Rill 外部脚本边界、Docker/供应链 P2/P3，以及无真实 xray/ACME/root/systemd/容器/捆绑 nginx 的未验证边界。
6. **不得创建正式 Go tag/Release**；即使后续放行，也只允许 RC prerelease，Bash v3.3.7 保持默认入口，且 `publish-go-bridge.yml` 的 RC-only fail-closed 必须保持有效。

### 判定口径

- **正式稳定版：NO-GO（硬禁止）。**
- **新 RC 预发布：当前 NO-GO；待上述 1–3 完成、证据绑定干净候选 SHA 后重新评审，评审通过才可 RC。**
- **Bash↔Go 全量对等：未证明（严格口径 193 FULL_EQUIVALENT + 15 FULL_BETTER / 406，另有 128 PARTIAL、3 MISSING、1 UNVERIFIED、66 INTENTIONAL_DIFFERENCE）。**


---

# 第二轮更新（候选提交 `46e44cb4934bcd271992d560bc462214a725c35c`）

## 新统计（recompute_stats.py --verify MATCHES）

- 406 行：FULL_EQUIVALENT 204、FULL_BETTER 15、INTENTIONAL_DIFFERENCE 66、PARTIAL 119、MISSING 1、UNVERIFIED 1。
- 开放项 121：P0 0、**P1 0**、P2 53、P3 68；A 434/434 映射。
- 已重分类 11 行（C-003/004/047/059/060/065/274/292/295/296/380），固定提交 `46e44cb4934bcd271992d560bc462214a725c35c`。

## 新裁决

- **正式稳定版：NO-GO（硬禁止，沿用）。**
- **新 RC 预发布：产品/静态/虚拟证据已收口，可进入 RC 候选评审；但受保护 CI（release gate、六类 audit-verify、F01-F28 真机夹具）尚未在冻结提交 `46e44cb4934bcd271992d560bc462214a725c35c` 上实际重跑，按 H 的 fail-closed 口径仍为 NO-GO，待 CI 通过并绑定该 SHA/二进制 SHA 后放行。**
- 剩余开放 121 行中 119 为 PARTIAL（多数是只读/真机未演练）与 1 MISSING（包管理助手之外的剩余依赖场景，见 13）、1 UNVERIFIED；不再存在 P1。
- 环境边界：真实公网 ACME、真实 root/systemd PID1、arm64/VPS、gRPC/XHTTP 客户端中继、qrencode 渲染、Docker daemon、nginx QUIC/HTTP3、D-02/D-03 deploy 侧消费尚未完整验证；不得宣称完全对等。


---

# 第三轮更新（最终候选 `6b0a2e977b880a5ed75d5d0bab37ca2d9b2d2d62`，二进制 `50326796a67adc13454106a7aec67485c818da49524c1373a3e778512f11386d`）

## 最终统计

- 矩阵 406 行：FULL_EQUIVALENT 205、FULL_BETTER 15、INTENTIONAL_DIFFERENCE 66、PARTIAL 118、MISSING 1、UNVERIFIED 1；开放 120（P0=0、P1=0、P2=52、P3=68）；A 434/434。
- 第三轮回写 C-010（unshare root 卸载默认/purge 实测）；`recompute_stats.py --verify` → MATCHES。

## 最终裁决

- **正式稳定版：NO-GO（硬禁止，保持不变）。**
- **新 RC 预发布：当前仍 NO-GO，但仅剩受保护 CI/干净 checkout 证据链重跑这一放行条件；产品 P0/P1 为 0，本地/虚拟场景已尽量补齐。** 需在 `6b0a2e977b880a5ed75d5d0bab37ca2d9b2d2d62` 干净检出上重跑 release gate、六类 audit-verify、F01–F28 真机并绑定 commit/二进制 SHA/UTC，之后才可 RC。
- 不得宣称全量对等：仍有 118 PARTIAL、1 MISSING、1 UNVERIFIED；环境外部边界见 13。


---

# 第四轮更新（最终候选 `58a6b01fbedf5c6622a74038adde600e22f9c57c`，二进制 `89cf76c0f3f8f8717318c725ebd5d4bd9ae368a98af80470b342de32a762f234`）

- 修复：i18n 门禁在干净树的真实失败（manifest/catalog/user-message allowlist）已修；D-02/D-03 补齐托管 nginx 运行期探测、编辑/CLI 重渲染 stream 闸门与 post-install 重写；未探测 profile 改为 Bash 对等现代默认（F02 通过）；deps 探测 `dbus-daemon` 修复真实 apt 后仍报缺 `dbus`。
- 干净候选门禁：L0 83/83；F01–F28 PASS=26/FAIL=2（两项均为环境边界：ip.im 403 告警、缺 zig rill 管理器二进制）；`go vet`、gofmt、i18n 1699、矩阵 `recompute_stats.py --verify` MATCHES（数字不变：406 行、开放 120、P0=0/P1=0）。
- 虚拟实测：qrencode 二维码渲染、真实 systemd PID1 启停、apt `deps install`、nginx mainline 1.31.11 真实 HTTP/3 握手、Docker `gobuild` 阶段构建通过；完整 Docker 运行时构建受 apt 源网络超时未完成。

## 最终裁决

- **正式稳定版：NO-GO（硬禁止）。**
- **新 RC 预发布：当前仍 NO-GO；本地/虚拟可做项已尽量收口（P0=0、P1=0），仅剩受保护 CI 在干净 `58a6b01fbedf5c6622a74038adde600e22f9c57c` 上重跑 release gate / 六类 audit-verify / F01–F28 并绑定 commit+二进制 SHA+UTC，以及 F21/F22 两项环境边界在 CI 预览镜像复核。**
- 不得宣称 Bash↔Go 全量对等（118 PARTIAL、1 MISSING、1 UNVERIFIED；N11/R11 维持已批准 INTENTIONAL_DIFFERENCE）；Bash v3.3.7 保持默认入口。


---

# 第五轮 P2/P3 返工记录（2026-12-23，审计分支）

- 基线恢复提交：`d18f3daaa5cd673a2c7e14300142fbe4d1debdf8`（常规提交，从 `c3b24bdb8` 恢复 `04`/`parity-matrix`/`05`/`stats`；未 force-push）
- i18n 修复提交：`6cb17db55`、`3a1ee9834`（补齐新诊断 allowlist、8 条 usage catalog 六语言条目与 `usageMessageKeys`）
- **最终候选（product_commit）：`c68165865837b17f4a6e9bed92b0299d0f9eb5d2`**
- 候选二进制（Linux arm64，`go build -trimpath -o /tmp/idleleo-p2p3-r5 ./cmd/idleleo`，`go version -m` mod 版本含 `c68165865837`）SHA256：`11a9fb4ca8d0728bc24f2ab27f590b882600af08aedc4c4e025a86510f539755`
- 本轮关闭 **66 / 120** 项（均有独立源码位置、测试名、命令与断言并在 Linux audit-vm 实跑 PASS）；**54 项仍开放**（P2=26、P3=28：PARTIAL 52 / MISSING 1 / UNVERIFIED 1），未宣称全部完成。
- 最终结论：**未完成 / NO-GO**（未满足 120 项全部关闭、独立审核 120 PASS、干净候选 L0 与 F01–F28 重跑）；Bash v3.3.7 仍为默认入口，未改 main、未打 tag、未发 Release。


---

# 第五轮 P2/P3 返工裁决（候选 `c68165865837b17f4a6e9bed92b0299d0f9eb5d2`，二进制 `11a9fb4ca8d0728bc24f2ab27f590b882600af08aedc4c4e025a86510f539755`）

- 本轮关闭 66 / 120，仍开放 54（P2=26、P3=28）；`recompute_stats.py --verify` → MATCHES（406 行，FULL_EQUIVALENT 271、FULL_BETTER 15、INTENTIONAL_DIFFERENCE 66、PARTIAL 52、MISSING 1、UNVERIFIED 1）。
- i18n 两项检查通过；gofmt/vet 通过；定向包测试通过；全量测试环境性失败与 L0/F01–F28 未重跑已如实记录。
- **最终裁决：NO-GO（未完成 P2/P3 全量收口；不允许宣称 Bash↔Go 全量对等；正式稳定版硬禁止；新 RC 亦不放行）。**
- 交付仅常规提交到审计分支；未改 main、未打 tag、未发 Release、未使用生产私钥；Bash v3.3.7 保持默认入口。
