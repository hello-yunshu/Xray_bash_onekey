#!/usr/bin/env bash
# Rebuild the synthetic TLS sandbox roots used by the Round149 P0-B display
# check. These are NOT a live node: no systemd, Xray or Nginx process runs.
# The certificate is self-signed and local, so the rendered rows prove display
# text for the singular/plural branch, not public CA or client data-plane.
set -eu

# usage: make_fixture.sh <name> <validity-offset-for-GNU-date>
name="$1"
offset="$2"
root="/tmp/r149-tls-$name"
rm -rf "$root"
mkdir -p "$root/etc/idleleo/conf/xray" "$root/etc/idleleo/v1" "$root/etc/idleleo/cert"
not_after=$(date -u -d "+$offset" +%Y%m%d%H%M%SZ)
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$root/etc/idleleo/cert/xray.key" \
  -out "$root/etc/idleleo/cert/xray.crt" \
  -subj "/CN=localhost" -not_after "$not_after" >/dev/null 2>&1

python3 - "$root" <<'PY'
import hashlib
import json
import os
import sys

root = sys.argv[1]
config = {
    "inbounds": [{
        "tag": "front",
        "port": 443,
        "protocol": "vless",
        "settings": {"clients": [
            {"id": "11111111-1111-4111-8111-111111111111", "email": "user01"},
            {"id": "22222222-2222-4222-8222-222222222222", "email": "user02"},
        ]},
        "streamSettings": {"network": "ws", "security": "tls"},
    }],
    "outbounds": [{"protocol": "freedom", "tag": "direct"}],
}
raw = json.dumps(config, separators=(",", ":")).encode()
with open(os.path.join(root, "etc/idleleo/conf/xray/config.json"), "wb") as handle:
    handle.write(raw)
metadata = {
    "schemaVersion": 1,
    "activeEngine": "xray",
    "role": "node",
    "tls": "TLS",
    "transport": "ws",
    "runtimeConfigPath": "etc/idleleo/conf/xray/config.json",
    "runtimeSha256": hashlib.sha256(raw).hexdigest(),
    "ownedResources": [],
    "updatedAt": "2026-11-29T00:00:00Z",
    "install": {"port": 443},
}
with open(os.path.join(root, "etc/idleleo/v1/metadata.json"), "w") as handle:
    handle.write(json.dumps(metadata))
PY

printf '%s %s\n' "$root" "$not_after"
