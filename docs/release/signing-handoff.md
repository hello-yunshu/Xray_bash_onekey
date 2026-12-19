# 发布签名交接（Ed25519，本机执行）

本文件把生产签名这一步交给持有生产私钥的人执行。仓库里的门禁、脚本、阈值没有任何改动；
本文件不包含生产私钥，也不假装生产签名已经完成。

- 待签制品包：`dist/rc-e4067146c/`
- 产品提交：`e4067146c68209cdecdb0e1487bb92daa69c7261`（分支 `work/go-hardening-parity-20261119`）
- 版本：`0.2.0-phase04`；通道：`channel=go`；构建 Go：`go1.27.4`
- 生产信任锚点：`internal/release/signature.go` 的 `releasePublicKeyPEM`，与 `install.sh`
  的版本元数据锚点为同一把 Ed25519 公钥（单密钥策略），DER SHA-256 指纹
  `de1375e3089313fab6f4cf9ee6eebd43ad9b0811a50746f3c21e0c3d6199c524`
- 签名算法：Ed25519（`openssl pkeyutl -sign -rawin`）
- 签名位置：manifest 顶层的 `signature` 字段，值形如 `ed25519:<base64>`
- 规范化契约：签名覆盖的字节 = `jq -cS 'del(.signature)' manifest.json` 的输出，
  **无尾随换行**（即 shell 中必须用 `$(...)` 捕获后再 `printf '%s'` 写入，不能直接
  `jq ... > file`，后者会多一个 `\n` 导致验签失败）

## 1. 制品清单

| 文件 | 作用 | 摘要（sha256） | Size (bytes) |
|---|---|---|---|
| `idleleo-linux-amd64` | 发布二进制 | `a89cf2e6d0d8f2d2415f625d1948b1bcd19014ad8afb63022c253bf35e9fc5a9` | 14766240 |
| `idleleo-linux-arm64` | 发布二进制（交叉编译） | `b74dc9ef390149c6f10224c1d2d5d7a007ac32a7360b7943b18f6695a91b776f` | 13435040 |
| `idleleo-recover-linux-amd64` | 恢复器二进制 | `01086ba51bdcc035cb835aec7c5fa93d12ac0b04f7fbdb34bb9049192fc70e36` | 6058144 |
| `idleleo-recover-linux-arm64` | 恢复器二进制（交叉编译） | `db63ee7405610a95f045f0c739cafa53bd9f3ddef741a23da98c157a38ecffb7` | 5701792 |
| `manifest.json` | **未签名**发布 manifest（待生产签名） | `d84523f368019629346c5ea4674ca4439ab70ee81c597b5cefae235fb767d7ca` | 525 |
| `SHA256SUMS` | 四个二进制的摘要清单 | `01eb9c90251943dd47d8f04fdaba933b508857332f8df9700fa9d9cbeb69145c` | 360 |

`manifest.json` 内容（`signature` 字段尚不存在）：

```json
{
  "assets": {
    "linux-amd64": {"name": "idleleo-linux-amd64", "sha256": "a89cf2e6d0d8f2d2415f625d1948b1bcd19014ad8afb63022c253bf35e9fc5a9", "size": 14766240},
    "linux-arm64": {"name": "idleleo-linux-arm64", "sha256": "b74dc9ef390149c6f10224c1d2d5d7a007ac32a7360b7943b18f6695a91b776f", "size": 13435040}
  },
  "channel": "go",
  "goVersion": "go1.27.4",
  "schemaVersion": 1,
  "sourceCommit": "e4067146c68209cdecdb0e1487bb92daa69c7261",
  "version": "0.2.0-phase04"
}
```

## 2. 本机正式签名步骤（可复制）

在仓库根目录执行（密钥放在制品包外或本机安全位置，**不要提交**）：

```bash
# 0. 制品包与校验
cd dist/rc-e4067146c
sha256sum -c SHA256SUMS

# 1. 使用已有生产私钥（首次才生成；已有生产私钥不要覆盖）
#    openssl genpkey -algorithm ed25519 -out ~/release-signing-key.pem
#    chmod 600 ~/release-signing-key.pem
KEY=~/release-signing-key.pem
openssl pkey -in "$KEY" -pubout -out /tmp/release-signing-key.pub
echo -n "pubkey fingerprint: "
openssl pkey -pubin -in /tmp/release-signing-key.pub -outform DER | sha256sum
# 必须等于生产锚点指纹：de1375e3089313fab6f4cf9ee6eebd43ad9b0811a50746f3c21e0c3d6199c524

# 2. 先生成未签名副本并确认 preflight 拒绝未签名 manifest（rc=1）
cp manifest.json manifest.unsigned.json
bash ../../scripts/preflight_manifest_signature.sh manifest.unsigned.json ../../internal/release/signature.go
# 期望：preflight: manifest has no signature（rc=1）

# 3. 生成签名 manifest
bash ../../scripts/sign_json_ed25519.sh manifest.unsigned.json "$KEY" signature > manifest.signed.json

# 4. 仅凭公钥验签（注意 canonical 消息不能带尾随换行）
printf '%s' "$(jq -cS 'del(.signature)' manifest.signed.json)" > /tmp/manifest.message
jq -r '.signature' manifest.signed.json | sed 's/^ed25519://' | base64 -d > /tmp/manifest.sig
openssl pkeyutl -verify -pubin -inkey /tmp/release-signing-key.pub -rawin \
  -in /tmp/manifest.message -sigfile /tmp/manifest.sig
# 期望：Signature Verified Successfully

# 5. 用仓库的正式预检（内部读取 signature.go 的生产锚点）再验一次，必须 rc=0
bash ../../scripts/preflight_manifest_signature.sh manifest.signed.json ../../internal/release/signature.go
# 期望：preflight: manifest carries a valid ed25519 signature

# 6. 篡改必须验不过（负向自检）
jq '.assets["linux-amd64"].size += 1' manifest.signed.json > /tmp/tampered.json
bash ../../scripts/preflight_manifest_signature.sh /tmp/tampered.json ../../internal/release/signature.go
# 期望：does not verify against the signature.go trust anchor（rc=1）

# 7. 发布前把签好的文件就位
mv manifest.signed.json manifest.json
# manifest.unsigned.json 可保留为审计副本，不要随 Release 上传为 manifest.json
```

## 3. 验证侧行为（只需公钥）

`internal/release.VerifyManifest` 与上述第 2 节步骤 4/5 完全等价：先 `del(.signature)`、
按键排序、去掉尾随换行，再用 Ed25519 验签。缺签名、前缀不是 `ed25519:`、截断、
非法 JSON、任一字节被改都会失败（见 `internal/release/signature.go` 与 `signature_test.go`）。
`idleleo update check` 在验签之后还会比对当前平台资源的 `sha256` 与 `size`。

`IDLELEO_RELEASE_PUBKEY_FILE` 只用于测试/应急覆盖，生产默认使用内置锚点；
把它指向测试公钥不会改变发布锚点，也不能把测试签名带进正式发布。

## 4. 本轮已执行的临时测试密钥验证（不进入生产信任链）

证据：`tests/go-parity/evidence/rc-20261220/signing/`（只有日志/公钥/测试签名副本，
**不含私钥**）。使用一次性测试密钥（公钥指纹
`0b4bd14e7e2cf75e63ef4636f5cf4c665836c7476e25b5f2ffbbf4e09a419227`）对当前
`manifest.json` 得到的真实结果：

| 检查 | 结果 |
|---|---|
| `sha256sum -c SHA256SUMS` | 4 个制品全部 OK |
| manifest 与制品 `sha256`/`size`/`version`/`sourceCommit` | 一致（`manifest-consistency.txt`：`ALL_OK: True`） |
| 未签名 `manifest.json` → `preflight_manifest_signature.sh`（生产锚点） | 拒绝：`manifest has no signature`，`rc=1` |
| 临时密钥签名 → `preflight_manifest_signature.sh`（**生产**锚点） | 拒绝：`does not verify against the signature.go trust anchor`，`rc=1` |
| 临时密钥签名 → preflight 使用**仅存在于 `/tmp` 的测试锚点副本** | 通过：`manifest carries a valid ed25519 signature`，`rc=0` |
| 篡改 `size` / `sha256` / `version`（同一测试签名） | 全部拒绝，`rc=1` |
| `openssl pkeyutl -verify`（正确 canonical 消息 / 篡改消息） | `Signature Verified Successfully` / `Signature Verification Failure` |
| `internal/release.VerifyManifest`（`IDLELEO_RELEASE_PUBKEY_FILE=test-pub.pem`） | 签名 ACCEPT；未签名与三种篡改 REJECT；同一签名在生产锚点下 REJECT |

结论：签名/验签/拒绝篡改/拒绝未签名的机制可用；临时密钥不在生产信任链；生产锚点未改。
正式发布仍需由持生产私钥的人按第 2 节执行。

## 5. 签名之后必须回填的内容

1. 将签好的 `manifest.json` 与四个二进制、`SHA256SUMS` 一起上传（`sourceCommit` 对应
   `e4067146c`；不要上传测试密钥或测试签名副本）；
2. 把生产公钥指纹写进发布记录；
3. `homebrew-mira` 的 Cask 版本与 `sha256` 仍由主仓 CI 注入，**不要手改**；
4. 签名属于本文件之外的人工动作：不签名时门禁不会变绿，也不会因为本文件存在而变绿。
