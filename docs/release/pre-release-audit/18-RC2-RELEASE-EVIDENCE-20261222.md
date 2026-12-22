# Go 管理器 v0.3.0-rc.2 发布记录（2026-12-22）

## 结论

- `go-v0.3.0-rc.2` 已作为 **pre-release（rc）** 发布，来源提交 `cf6d5b6e62cf9cc3fb3e10350a252c00fd257b35`（`main`，包含 PR #242 审计修复与 PR #243 发布工作流固定 GeoData 版本）。
- 发布工作流：<https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/50988698989>，结论 `success`。
- Release：<https://github.com/hello-yunshu/Xray_bash_onekey/releases/tag/go-v0.3.0-rc.2>（`prerelease=true`、`draft=false`）。
- stable 仍维持 NO-GO；本次只发布 rc 预发布，未改动 API 仓库稳定桥接清单，也未替换 Bash v3.3.7 默认入口。
- 外部 Nginx 制品仓库的 `release-manifest.json` 仍缺少 `signature`（SEC-01），在其补齐 Ed25519 签名前，Go 管理器在线 TLS 安装仍会按 fail-closed 拒绝；这不影响本次 rc 制品发布。

## 发布前 CI 修复

PR #242（<https://github.com/hello-yunshu/Xray_bash_onekey/pull/242>，squash 合并 `ab66a6442`）完成并全绿：

- `verify`：补齐新增 `fmt.Errorf`/直接输出/UsageError 的 i18n 分类与目录键，清理 4 条失效白名单，审计探针加入非产品源码排除。
- `stage-parity`：预览门禁负向测试改为在隔离副本上验证“非最终 ledger 被拒绝”，匹配 rc.2 门禁语义。
- `native-core-release-qualification`：F13/F14 与其它活动夹具在使用测试公钥覆盖时显式设置 `IDLELEO_ALLOW_TEST_PUBKEY=1`；F14 版本解析只截取 semver token，避免中文本地化括号污染。
- `realroot`：服务失败夹具改为首次失败、回滚重载成功；测试环境禁用 systemd 启动突发限流，避免连续重启触发 `start-limit-hit`。
- `security-regression`：审计证据中的 PTY 原始捕获归类为终端证据；审计脚本与文档移除会被误判为生产输出的 ANSI 字面量。

PR #243（<https://github.com/hello-yunshu/Xray_bash_onekey/pull/243>，squash 合并 `cf6d5b6e6`）全绿：

- 发布工作流原先从 `/releases/latest/download` 下载 GeoData 却固定旧校验和，上游更新后阻塞 rc.2 发布；现固定 Loyalsoldier/v2ray-rules-dat 标签 `202612212203` 并校验其资产摘要（geoip `ccffaf79…0eeef`、geosite `a5cb3b92…4c376`）。

## 发布产物校验

9 个资产均存在：`idleleo-linux-amd64`、`idleleo-linux-arm64`、`idleleo-recover-linux-amd64`、`idleleo-recover-linux-arm64`、`SHA256SUMS`、`SHA256SUMS.sig`、`manifest.json`、`bridge-asset-linux-amd64.json`、`bridge-asset-linux-arm64.json`。

`manifest.json`：

- `version=0.3.0-rc.2`、`channel=go`、`goVersion=go1.27.4`、`sourceCommit=cf6d5b6e62cf9cc3fb3e10350a252c00fd257b35`
- `assets.linux-amd64.sha256=836c6a8bfd40a31e197b1e19a3b9c765f9be40dae4e647e6de5b23603a8b7675`（16,343,200 bytes）
- `assets.linux-arm64.sha256=c8fea84e3f3643b943b3c349afb72110b3a5740d0264ad3dbcb9c4c6f76c9813`（14,876,832 bytes）
- `assets.linux-amd64-recover.sha256=f4b2eb9e5dc05be161e0339ea378f19d3a58e2cdd10a5b1b20c2f9c0ab147978`（6,070,432 bytes）
- `assets.linux-arm64-recover.sha256=f45bdd84d57c6c2de9134818766470afe311b3436271e8372daa80ac5048df71`（5,701,792 bytes）
- `signature=ed25519:wr…BAw==`；本地使用 OpenSSL 3 运行 `scripts/preflight_manifest_signature.sh` 校验通过：`preflight: manifest carries a valid ed25519 signature`。
- 本地 `shasum -a 256 -c SHA256SUMS` 四个二进制全部 `OK`。
- 两个 `bridge-asset-linux-*.json` 的 `version=0.3.0-rc.2`、`channel=go`、`sourceCommit` 与上述一致，并指向对应 rc.2 资产 URL。

## 未改变项确认

- Release 列表：`Go manager v0.3.0-rc.2 (rc)` 为 Pre-release；`Xray 3.3.7` 仍为 Latest。
- Git tag：新增 `go-v0.3.0-rc.2` → `cf6d5b6e62cf9cc3fb3e10350a252c00fd257b35`；`v3.3.7` 仍指向 `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc`。
- API 仓库 `hello-yunshu/Xray_bash_onekey_api` 的 `bridge/` 目录仍不存在（本次 rc 工作流按 `inputs.channel != 'rc'` 跳过稳定桥接清单发布）。
