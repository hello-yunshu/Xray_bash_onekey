#!/usr/bin/env bash
# 08-manifest-verify.sh — 离线校验 dist/ 各 RC 制品包：
#   1) 产品自带 preflight：ed25519 签名 + 内嵌信任锚（与 internal/release/signature.go 一致）
#   2) SHA256SUMS 与包内二进制逐一核对
# 不改产品源码；只读 dist/，结果写到 ../evidence/。
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EV="$HERE/../evidence"
REPO="$HERE/../../../../../.."
DIST="$REPO/dist"
mkdir -p "$EV"

: > "$EV/08-preflight-manifest.txt"
: > "$EV/08-sha256sums.txt"

shopt -s nullglob
for d in "$DIST"/*/; do
  name="$(basename "$d")"
  echo "== $name" >> "$EV/08-preflight-manifest.txt"
  if [[ -f "$d/manifest.json" ]]; then
    bash "$REPO/scripts/preflight_manifest_signature.sh" \
      "$d/manifest.json" "$REPO/internal/release/signature.go" >> "$EV/08-preflight-manifest.txt" 2>&1
    echo "preflight-rc=$?" >> "$EV/08-preflight-manifest.txt"
  else
    echo "no manifest.json (unsigned handoff)" >> "$EV/08-preflight-manifest.txt"
  fi

  echo "== $name" >> "$EV/08-sha256sums.txt"
  if [[ -f "$d/SHA256SUMS" ]]; then
    (cd "$d" && sha256sum -c SHA256SUMS) >> "$EV/08-sha256sums.txt" 2>&1
  fi
done

cat "$EV/08-preflight-manifest.txt"
