# I_RELEASE — 发布与运维独立审计报告

- 审计角色：Agent I（发布与运维）
- 仓库：`/home/user/Doubao/chats/38461603898436866/Xray_bash_onekey`
- HEAD：`50a277cbb4a10ba5f1359d65e9439b02073cfa6a`（短 `50a277cbb`），工作树只读
- 基线：Bash `v3.3.7` = `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc`；Go 最新预发布 tag `go-v0.3.0-rc.2` = `cf6d5b6e62cf9cc3fb3e10350a252c00fd257b35`；`go-v0.3.0-rc.1` = `82ecb1ac73f4cfe14785c8237a0519aaf6db6cb7`
- 范围：发布制品/打包脚本、签名信任根、更新通道隔离、systemd/容器/卸载/跨架构/外部资产、文档与产品行为一致性
- 约束：未发版、未打 tag、未改远程、未改产品代码；仅在 `work/I_RELEASE/` 写入结论与证据
- 结论分级：**P0 阻断 / P1 重大 / P2 中等 / P3 轻微观察**；本次未发现 P0/P1

## 1. 总体结论

1. **Bash 默认入口保持 v3.3.7，通道隔离成立。** 正常安装、`-u`、菜单、`auto_update`、cron 均不探测/提示/下载 Go 资产；Go 桥接仅由显式 `--internal-bridge-offer` 触发，且需通过非自动更新、非 assume-yes、TTY、两次 y/N 确认、清单校验、sha256+ELF 检查后才进入 prepare/validate/activate。
2. **Go 发布签名链 fail-closed：** manifest 携带 Ed25519 签名，发布前用 `preflight_manifest_signature.sh` 对照 `internal/release/signature.go` 内置信任锚验签；该锚点与 `install.sh` 版本元数据公钥为同一把（证据 `anchor.txt` MATCH）。recover 二进制已纳入双架构构建、manifest 与 SHA256SUMS。
3. **本地交叉编译可复现：** amd64/arm64 的 idleleo 与 idleleo-recover 四件制品 ELF 架构正确；同源码两次构建 amd64 idleleo 摘要一致；版本输出 `idleleo 0.3.0-rc.2（Go）`。
4. **主要差距集中在发布治理与容器/外部资产信任面：** 发布工作流的 channel 选项未限定 RC（I-01）；HEAD 相对已发布 rc.2 漂移 17 提交/41 文件，文档未明确区分“已发布 rc.2 制品”与“HEAD 未发布修复”（I-02）；Dockerfile 未注入版本 ldflags、未分发 recover（I-03）；容器构建未验 Nginx manifest 签名（I-04）；bridge 清单无独立签名（I-05）；另有若干 P3 文档/日志/外部引用项（I-06 ~ I-10）。
5. **未发现** Go 通道在未确认情况下切换、未签名 manifest 进入发布路径、recover 漏打包、跨架构产物架构错误、Rill/GeoData 固定摘要不一致等问题。

## 2. 发布链路图

### 2.1 Bash（稳定默认）通道

```
push main(install.sh) / workflow_dispatch
  └─ publish-shell-version.yml
       ├─ release-intent: 检测 shell_version 是否提升（check_shell_release_intent.py）
       ├─ candidate: bash -n / 测试 / 读取 RILL_CANONICAL_PIN.json / 校验 canonical 清单与 bundle 摘要 / 三架构 nativeHelpers 摘要
       ├─ qualify: 复用 test-install.yml（candidate + canonical commit/digest/bundle sha256）
       ├─ release: 断言资格输出一致 → 生成 SHA256SUMS + release-manifest.json → gh release create/verify v<VERSION>，断言 tag 指向候选提交
       └─ promote: API 元数据配对 → IDLELEO_VERSIONS_ED25519_KEY 签名 xray_shell_versions.json → preflight 验签 → 开 API PR 合并 → CDN/raw 收敛校验
```
- 入口脚本 `install.sh`：`shell_version="3.3.7"`（install.sh:286）；`RILL_NATIVE_HELPER_MIN_VERSION="3.3.7"`（install.sh:13325）。
- 版本元数据签名字段 `metadata_signature`；cutover `versions_signature_required_from="3.6.0"`（install.sh:407）；运行时验签见 install.sh:611-652。

### 2.2 Go（RC 候选）通道

```
workflow_dispatch（publish-go-bridge.yml，不随 push/tag 触发）
  ├─ 版本输入正则校验
  ├─ checkout 当前 + 固定 legacy 基线 3b2a5045…（F15 对照）
  ├─ 安装门禁依赖（固定 Xray v26.11.9 + sha256；固定 GeoData tag 202612212203 + sha256）
  ├─ Phase 04 门禁 check_release_gate.py（特性台账/parity/必需包；不校验发布通道）
  ├─ packaging/build-go-release.sh
  │     ├─ CGO_ENABLED=0 GOOS=linux GOARCH=amd64|arm64，-trimpath -buildvcs=false -ldflags -s -w -X cli.Version=$VERSION
  │     ├─ 构建 idleleo + idleleo-recover × 2 架构
  │     ├─ 写 SHA256SUMS + manifest.json（schemaVersion/channel=go/version/sourceCommit/goVersion/assets）
  │     └─ 有 BRIDGE_BASE_URL 时由 bridge_asset.py 生成 per-arch bridge-asset 清单（https 来源 fail-closed）
  ├─ 签名：IDLELEO_RELEASE_ED25519_KEY 缺失即拒绝；sign_json_ed25519.sh 写 signature 字段；另对 SHA256SUMS 出 detached Ed25519（SHA256SUMS.sig）
  ├─ preflight_manifest_signature.sh：从 signature.go 提取信任锚验签，失败即停
  ├─ gh release create go-v$VERSION（仅 channel=rc 加 --prerelease）
  └─ channel != rc 时：推 per-arch 清单到 API 仓库 bridge/（rc 跳过，不覆盖稳定桥接清单）
```
- Go 自更新侧：`internal/release` 仅接受 `channel == "go"`（release.go:224-226）；无通道配置时返回 `ErrNotConfigured`，明确降级，不猜 URL（release.go:116-145, 861-869）。
- 资格/预览工作流（go-release-qualification.yml、go-preview-qualification.yml、go-native-artifacts.yml）均 `contents: read`，不打 tag、不发 Release、不写桥接清单。

### 2.3 外部资产与容器

- **Rill：** `RILL_CANONICAL_PIN.json` 固定 canonicalCommit/canonicalDigest/bundleSha256 + 三架构 nativeHelpers；本地 bundle 摘要 `c1122311…` 与 pin 一致（证据 `external-assets.txt`）。`sync-rill-canonical.yml` 由 `.github/sync-interlock.json` 互锁控制，malformed 即 fail-closed，漂移时只开分支 PR。
- **GeoData：** CI 固定 Loyalsoldier/v2ray-rules-dat tag `202612212203` 与 geoip/geosite sha256（publish-go-bridge.yml:89-94）；运行时 `geo_update.sh` 取上游 `.sha256sum` 校验。
- **Nginx：** 外部仓库 `Xray_bash_onekey_Nginx` 的 release-manifest.json 由 `sign-nginx-manifest.yml` 签名；Go 侧 `internal/nginx/artifact.go` 加载时 `release.VerifyManifest` fail-closed 验签（artifact.go:250-260, 378）。
- **容器：** `docker/Dockerfile` 多阶段构建；entrypoint 区分 Go 容器模式与 systemd 模式；compose 日志 json-file `max-size 10m / max-file 3`。

## 3. 逐项核对表

### 3.1 制品 / 打包 / 签名信任根

| # | 核对项 | 结论 | 证据 / 位置 |
|---|---|---|---|
| 1 | manifest 字段完整性（schemaVersion/channel/version/sourceCommit/goVersion/assets） | 通过 | packaging/build-go-release.sh:67-75；release.go:84-90, 216-252 |
| 2 | Ed25519 信任根与 install.sh 元数据公钥一致 | 通过（MATCH） | internal/release/signature.go:32-35；install.sh:399-403；evidence/anchor.txt |
| 3 | 签名 fail-closed：缺密钥/缺签名/验签失败拒绝发布 | 通过 | publish-go-bridge.yml:157-212；preflight_manifest_signature.sh:21-66 |
| 4 | 规范化字节与验签一致（去 signature、键排序、无尾随换行） | 通过 | signature.go:45-72；sign_json_ed25519.sh:23-38；preflight:36-38 |
| 5 | SHA256 覆盖四件制品（idleleo/recover × amd64/arm64） | 通过 | build-go-release.sh:50-54；release.go:244-249 |
| 6 | recover 二进制纳入发布清单且键名/命名被校验 | 通过 | build-go-release.sh:40-44, 61-66；release.go:234-239；bridge.go:253-264 |
| 7 | 版本号一致性（构建 ldflags 注入；回退值） | 部分问题 | build-go-release.sh:38,42；cli.go:28（内置回退 0.2.0-phase04，见 I-06） |
| 8 | 交叉编译与可复现性 | 通过 | evidence/build-verify.txt：ELF machine 正确；两次构建摘要一致 |
| 9 | vendor 离线构建（GOPROXY=off，依赖 vendored） | 通过 | go.mod；vendor/modules.txt；build-go-release.sh:17-26；本地 `go test ./internal/release/...` ok |
| 10 | 未签名 manifest 不得进入发布输入 | 通过 | assets/go/README.md；assets_manifest_guard_test.go:27-96 |
| 11 | SHA256SUMS.sig detached 签名有消费方 | 通过 | internal/cli/rill.go:420-431；signature.go:164-184 |
| 12 | packaging/install.sh Go bootstrap 安装器 | 部分问题 | 读本地 bootstrap manifest 的 url/sha256+ELF 魔数；清单无签名、未校验 arch/version；仓库内无该 manifest 生成器、未入发布资产（dormant，关联 I-03/I-05）；evidence/bootstrap-packaging-install.txt |

### 3.2 更新通道隔离

| # | 核对项 | 结论 | 证据 / 位置 |
|---|---|---|---|
| 13 | Bash v3.3.7 仍是默认安装入口 | 通过 | install.sh:286；evidence/env.txt；publish-shell-version.yml:395-408 |
| 14 | install.sh/Go bridge 不会未经确认切到 Go | 通过 | install.sh:14211-14339；evidence/channel-isolation.txt |
| 15 | 正常安装/更新/菜单/auto_update/cron 不请求 bridge 清单 | 通过 | install.sh:14595-14600, 17579-17586；bridge 调用点仅两处且均在开关后 |
| 16 | API 仓库稳定 bridge 清单不被 rc 覆盖 | 通过 | publish-go-bridge.yml:243-272（`if: inputs.channel != 'rc'`）；证据 18：rc 轮 API `bridge/` 未发布 |
| 17 | rc/stable 边界：Go 清单只认 channel=go；版本比较 SemVer 预发布序 | 通过 | release.go:224-226, 718-816；rc.1 < rc.2 < stable 比较正确 |
| 18 | 历史 rc.1/rc.2 与 HEAD 关系 | 通过（线性） | evidence/env.txt：rc.1→rc.2→HEAD 祖先链；rc.2..HEAD 17 提交 |
| 19 | 发布通道是否限定 RC | **问题 I-01** | publish-go-bridge.yml:15-23, 214-238；门禁不校验 channel |

### 3.3 运维面

| # | 核对项 | 结论 | 证据 / 位置 |
|---|---|---|---|
| 20 | systemd unit/timer（Rill agent 与 Go schedule） | 通过（静态） | systemd/*；internal/schedule/schedule.go:58-62, 306-431（Install/Remove） |
| 21 | 日志轮转 | 部分问题 | install.sh:9770-9791 仅覆盖 xray/nginx 日志；/var/log/idleleo、/etc/idleleo/logs 未覆盖（I-09） |
| 22 | 容器 Dockerfile/entrypoint | 部分问题 | Dockerfile:6-8, 87-88；entrypoint 模式区分；版本 ldflags 与 recover 缺失（I-03）；Nginx manifest 未验签（I-04） |
| 23 | 卸载/恢复路径 | 通过 | scripts/rill_xray_agent_uninstall.sh；internal/schedule/schedule.go:412-431；bridge.go Recover；cli.go xray uninstall 委托 |
| 24 | 跨架构（amd64/arm64 交叉构建实测） | 通过 | evidence/build-verify.txt；bridge_asset.py:70 架构枚举；release.go:448-470 ELF 架构校验 |
| 25 | 外部资产版本一致性（Nginx 清单、Rill pin、GeoData、acme.sh） | 部分问题 | Rill/GeoData 固定一致；Nginx Go 侧验签；acme.sh 安装器未固定摘要（I-08） |

### 3.4 文档与产品行为一致性

| # | 核对项 | 结论 | 证据 / 位置 |
|---|---|---|---|
| 26 | README/CHANGELOG 版本、入口、平台、功能声明 vs 代码 | 部分问题 | README.md:169-184；CHANGELOG.md:3-26；陈旧快照指向（I-10）；rc.2 发布状态措辞（I-02） |
| 27 | go-v0.3.0-rc.2 tag 与 HEAD 差异是否导致已发布制品/main 声明不一致 | **问题 I-02** | 证据 18：已发布 manifest sourceCommit=cf6d5b6；HEAD=50a277cbb，41 文件/9394 插入未入制品 |
| 28 | README 所列资产与发布工作流实际上传资产一致 | 通过 | README.md:173-174；publish-go-bridge.yml:229-238（9 资产：4 二进制 + SHA256SUMS + .sig + manifest + bridge×2） |
| 29 | 平台支持声明（Debian/Ubuntu/CentOS/Rocky，linux amd64/arm64） | 通过 | README.md:33-40；bridge_asset_arch install.sh:14078-14084；release.go 平台键 |

## 4. 缺陷与边界

### 4.1 缺陷汇总（详见 `findings.json`）

| ID | 级别 | 标题 | 状态 |
|---|---|---|---|
| I-01 | P2 | 发布工作流 channel 未限定 RC，缺 fail-closed “仅预发布”守卫，可创建正式 tag/Release | CONFIRMED |
| I-02 | P2 | HEAD 相对已发布 rc.2 漂移 17 提交/41 文件；文档未区分已发布制品与 HEAD 未发布修复 | BOUNDARY |
| I-03 | P3 | Dockerfile 未注入版本 ldflags、未分发 recover；镜像内 Go 回退到 0.2.0-phase04 | CONFIRMED |
| I-04 | P3 | Dockerfile Nginx 下载未验 release-manifest.json Ed25519 签名 | CONFIRMED |
| I-05 | P3 | bridge-asset 清单无独立签名，摘要由同一清单自证 | CONFIRMED |
| I-06 | P3 | 编译内置 cli.Version 回退 0.2.0-phase04 与发布线不符 | CONFIRMED |
| I-07 | P3 | legacy 固定提交 3b2a5045… 本地对象不可用，基线关系待核验 | UNVERIFIED |
| I-08 | P3 | legacy acme.sh 引导未固定 SHA256；CHANGELOG 措辞与调用点不一致 | CONFIRMED |
| I-09 | P3 | 迁移审计日志/产品日志未纳入 logrotate | CONFIRMED |
| I-10 | P3 | 历史快照文档记录旧基线 v3.3.6/0.2.0-phase04，README 指向为现行状态，有误读风险 | CONFIRMED |

**级别分布：** P0 = 0，P1 = 0，P2 = 2，P3 = 8。

### 4.2 已核验的正向控制（无缺陷）

- **V-01 通道隔离**：仅 `--internal-bridge-offer` 入口；非 auto_update/非 assume-yes/TTY/两次确认/清单校验/sha256+ELF 后才切换。
- **V-02 签名链**：manifest Ed25519 + preflight 对照内置锚 fail-closed；锚点与 install.sh 公钥 MATCH；componentupdate/Nginx 复用同一验签。
- **V-03 recover 纳入**：双架构构建、入 manifest/SHA256SUMS、Go 侧校验键名摘要、桥接 Prepare 暂存并记录 RecoverySHA256。
- **V-04 交叉编译可复现**：四件制品 ELF 架构正确；同源码两次构建摘要一致；版本输出正确。
- **V-05 外部资产固定**：Rill bundle 摘要与 pin 一致；GeoData 标签+摘要固定；资格/预览工作流只读。
- **V-06 Bash 默认入口**：shell_version 3.3.7，助手下限 3.3.7，未被 Go 通道替换。

### 4.3 边界与未核验项

- 未访问远端 GitHub Release / API 仓库 / CDN 核对线上资产与传播；结论基于本地源码、工作流与既有审计证据文档。
- `3b2a5045…` legacy pin 本地对象不可用（I-07），身份与基线关系待 CI/远端核对。
- 未在真实 systemd/容器环境启动服务；unit/timer、entrypoint 行为基于静态阅读与既有 CI 证据。
- N11/R11 按用户裁决维持“不做”，记为已批准 `INTENTIONAL_DIFFERENCE`，本报告不重开为缺陷。
- 既有历史审计的 28/28、P0 17/17、L0 83/83、全绿 CI 未作为本轮通过依据；本轮判断均以当前源码/命令/输出为准。

## 5. 证据索引（`evidence/`）

| 文件 | 内容 |
|---|---|
| `env.txt` | HEAD、tag 提交、rc.2..HEAD 提交数、Go 版本、install.sh 版本与助手下限 |
| `build-verify.txt` | 四件制品 ELF Class/Type/Machine、sha256、两次构建可复现性、版本输出 |
| `anchor.txt` | install.sh 与 signature.go 信任锚 PEM 提取与 base64 比对（MATCH） |
| `channel-isolation.txt` | bridge offer 守卫、两次确认、清单校验、sha256+ELF、dispatch 入口摘录 |
| `external-assets.txt` | Rill bundle 摘要 vs pin、nativeHelpers、GeoData pin、只读工作流权限 |
| `bootstrap-packaging-install.txt` | packaging/install.sh Go bootstrap 安装器全文（manifest 读取/校验/安装/exec） |

> 交叉编译产物未随证据留存（遵循仓库“大二进制只留 sha256 侧车”约定）；ELF 架构、sha256、体积、版本输出与两次构建可复现性均记录在 `build-verify.txt`，可按 `packaging/build-go-release.sh` flags 本地复现。

## 6. 发布建议（GO / NO-GO）

- **GO（当前 rc 候选继续评审）：** 签名链、recover 纳入、通道隔离、交叉编译可复现性、Rill/GeoData 固定均通过；Bash 默认入口未被改动。
- **NO-GO 前置项（正式 Go 发布前必须关闭）：**
  1. I-01：把发布通道硬限定为 rc，移除/拒绝 stable/beta，门禁增加 RC-only 断言。
  2. I-02：下一次发布 bump 版本（如 rc.3），核对 tag→commit→manifest→资产摘要一致；文档明确 rc.2 制品绑定 cf6d5b6。
  3. I-03/I-04：容器构建注入版本 ldflags、分发 recover；Nginx manifest 在镜像构建路径验签或标注信任假设。
  4. I-05 ~ I-10：按 P3 排期关闭（bridge 清单签名、回退版本占位、legacy pin 核验、acme 摘要固定、日志轮转、快照文档标注）。
