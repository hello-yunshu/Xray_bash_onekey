# assets/go — 未签名模板，不是发布输入

`assets/go/` 里的文件**不参与发布**。`publish-go-bridge.yml` 每次都在 runner 的
`$RUNNER_TEMP/go-release/` 里由 `packaging/build-go-release.sh` 重新构建产物与
`manifest.json`，随后用 `scripts/sign_json_ed25519.sh` 签名、再用
`scripts/preflight_manifest_signature.sh` 对着 `internal/release/signature.go`
的信任锚点复核，缺签名或验签失败都会让发布 job 失败。

因此：

- `manifest.unsigned.template.json` 只是历史候选物的字段样例（`go1.24.0`、
  `sourceCommit a1e00850…`、`0.2.0-phase04`），**没有 `signature` 字段**，
  不能被当作发布输入。对它执行预检会得到 `rc=1`。
- 真正的 manifest 只存在于签名后的 Release 资产里（`go-v<version>` 的
  `manifest.json`），由 API 仓库的 `bridge/asset-linux-*.json` 消费。
- `SHA256SUMS` 同理只是当时的候选产物校验和，不是当前构建的校验和。

守卫：`internal/release/assets_manifest_guard_test.go` 会在测试期扫描
`assets/`，一旦出现名为 `manifest.json` 的未签名文件即失败；同时把
"未签名 manifest 进 preflight 必须 `rc=1`" 固化为负例测试。
