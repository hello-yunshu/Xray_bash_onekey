# 发布签名交接（Ed25519，本机执行）

本文件把签名这一步交给持有生产私钥的人执行。仓库里的门禁、脚本、阈值没有任何改动；
本文件不包含私钥，也不假装签名已经完成。

- 待签制品包：`dist/signing-handoff-2f25ba3/`
- 源码提交：`2f25ba36133ef709cb9e045eaa1a1670fc756a44`（分支 `work/go-hardening-parity-20261119`）
- 签名算法：Ed25519（`openssl pkeyutl -sign -rawin`）
- 签名位置：manifest 顶层的 `signature` 字段，值形如 `ed25519:<base64>`
- 规范化契约：签名覆盖的字节 = `jq -cS 'del(.signature)' manifest.json` 的输出（无尾随换行）。

## 1. 制品清单

| 文件 | 作用 | 命名规则 | 摘要（sha256） |
|---|---|---|---|
| `idleleo-linux-amd64` | 发布二进制（本机实测所用） | `idleleo-linux-amd64` | `5a02bff17ff07e76e6fdfc1c1cb35d670b2c7d2bd3d0da92c6f9c03c60fcfebf` |
| `idleleo-linux-arm64` | 发布二进制（交叉编译） | `idleleo-linux-arm64` | `2cc1d872eb8e10cc65a76cbad8f8791da7fac40620eac4a9d09ab09fc0b904ca` |
| `manifest.unsigned.json` | 待签 manifest | `manifest.unsigned.json` | 由签名者计算 |
| `manifest.signed.json` | 签完的发布 manifest（**尚不存在**） | `manifest.json`（上传时改名） | — |
| `SHA256SUMS` | 二进制摘要清单 | 固定名 | — |

manifest 结构（与 `internal/release.Manifest` 一致）：

```json
{
  "schemaVersion": 1,
  "channel": "go",
  "version": "0.2.0-phase04",
  "goVersion": "go1.27.4",
  "sourceCommit": "2f25ba36133ef709cb9e045eaa1a1670fc756a44",
  "assets": {
    "linux-amd64": {"name": "idleleo-linux-amd64", "sha256": "5a02…febf", "size": 20440164},
    "linux-arm64": {"name": "idleleo-linux-arm64", "sha256": "2cc1…04ca", "size": 18745166}
  }
}
```

## 2. 本机签名步骤（可复制）

在制品包目录内执行，全程离线也可以：

```bash
cd dist/signing-handoff-2f25ba3

# 2.1 首次使用才需要生成密钥（已有生产私钥就跳过，且不要覆盖旧钥）
openssl genpkey -algorithm ed25519 -out release-signing-key.pem
chmod 600 release-signing-key.pem
openssl pkey -in release-signing-key.pem -pubout -out release-signing-key.pub

# 2.2 记录公钥指纹（写进发布记录，供下游核对）
openssl pkey -pubin -in release-signing-key.pub -outform DER | sha256sum

# 2.3 校验制品未被动过
sha256sum -c SHA256SUMS

# 2.4 生成签名 manifest（字段名必须是 signature）
bash ../../scripts/sign_json_ed25519.sh \
  manifest.unsigned.json release-signing-key.pem signature > manifest.signed.json

# 2.5 只凭公钥验签（不接触私钥）
jq -cS 'del(.signature)' manifest.signed.json > /tmp/manifest.message
jq -r '.signature' manifest.signed.json | sed 's/^ed25519://' | base64 -d > /tmp/manifest.sig
openssl pkeyutl -verify -pubin -inkey release-signing-key.pub -rawin \
  -in /tmp/manifest.message -sigfile /tmp/manifest.sig
# 期望输出：Signature Verified Successfully

# 2.6 篡改必须验不过（负向自检）
jq '.assets["linux-amd64"].size += 1' manifest.signed.json > /tmp/tampered.json
jq -cS 'del(.signature)' /tmp/tampered.json > /tmp/tampered.message
openssl pkeyutl -verify -pubin -inkey release-signing-key.pub -rawin \
  -in /tmp/tampered.message -sigfile /tmp/manifest.sig || echo "tamper rejected"
```

## 3. 验证侧命令（只需公钥）

自动化验证器与上面的 2.5 完全等价：`internal/release.VerifyManifest` 也是先
`del(.signature)`、按键排序、去掉尾随换行，再用 Ed25519 验签；`signature` 缺失、
前缀不是 `ed25519:`、或任一字节被改都会失败（见 `internal/release/signature.go`）。
仓库自带的回归：

```bash
go test ./internal/release/ -run 'TestVerifyManifest' -v
```

发布校验（`idleleo update check`）还会在验签之后比对当前平台资源的 `sha256` 与
`size`，所以改动二进制而保留签名同样会被拒绝。

## 4. 签名之后必须回填的内容

1. `manifest.signed.json` 改名为 `manifest.json`，与两个二进制、`SHA256SUMS` 一起上传；
2. 把公钥指纹写进发布记录；
3. `homebrew-mira` 的 Cask 版本与 `sha256` 仍由主仓 CI 注入，**不要手改**；
4. 签名本身属于本文件之外的人工动作：本次交付只包含未签名包与可复制的命令，
   门禁不应因为“签名人未到”而变绿，也不会因为本文件存在而变绿。
