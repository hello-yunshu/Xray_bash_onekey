#!/usr/bin/env bash
# Sandbox-context PTY captures with the same candidate binary. Runs in the
# golang image (no systemd); service state is honestly Unknown, never healthy.
set -uo pipefail

BIN=/out/idleleo2
PTY=/final-e2e/pty_capture.py
EVID=/evid
OUT=/evid/pty
PASS=0
FAIL=0
ok() { echo "PASS $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL $1"; FAIL=$((FAIL + 1)); }
sha() { sha256sum "$1" | cut -d' ' -f1; }

mkdir -p "$OUT"

wfile() { # root rel content mode
    local p="$1/$2"
    mkdir -p "$(dirname "$p")"
    printf '%s' "$3" >"$p"
    chmod "${4:-600}" "$p"
}

fixture_node() {
    local root=$1
    local cfg
    cfg='{"inbounds":[{"tag":"reality-a","port":443,"protocol":"vless","settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"alice"},{"id":"22222222-2222-4222-8222-222222222222","email":"bob"}],"decryption":"none"},"streamSettings":{"network":"raw","security":"reality","realitySettings":{"serverNames":["example.com"]}}},{"tag":"ws-b","port":8443,"protocol":"vless","settings":{"clients":[{"id":"33333333-3333-4333-8333-333333333333","email":"carol"}],"decryption":"none"},"streamSettings":{"network":"ws","security":"none","wsSettings":{"path":"/ws"}}}],"outbounds":[{"protocol":"freedom","tag":"direct"}]}'
    wfile "$root" ".idleleo-phase01-sandbox" "I_ACCEPT_DISPOSABLE_SANDBOX"
    wfile "$root" "etc/idleleo/conf/xray/config.json" "$cfg"
    local hash
    hash=$(printf '%s' "$cfg" | sha256sum | cut -d' ' -f1)
    local meta
    meta=$(printf '{"schemaVersion":1,"activeEngine":"xray","role":"node","tls":"Reality","transport":"raw","runtimeConfigPath":"etc/idleleo/conf/xray/config.json","runtimeSha256":"%s","ownedResources":["etc/idleleo/conf/xray/config.json"],"updatedAt":"2026-11-30T00:00:00Z","install":{"port":443}}' "$hash")
    wfile "$root" "etc/idleleo/v1/metadata.json" "$meta"
}

fixture_relay() {
    local root=$1
    wfile "$root" ".idleleo-phase01-sandbox" "I_ACCEPT_DISPOSABLE_SANDBOX"
    wfile "$root" "etc/idleleo/v1/metadata.json" '{"schemaVersion":1,"activeEngine":"xray","role":"relay","tls":"None","transport":"","runtimeConfigPath":"","runtimeSha256":"","ownedResources":[],"updatedAt":"2026-11-30T00:00:00Z"}'
}

fixture_legacy() {
    local root=$1
    wfile "$root" ".idleleo-phase01-sandbox" "I_ACCEPT_DISPOSABLE_SANDBOX"
    wfile "$root" "etc/idleleo/conf/install_config.json" '{"shell_version":"3.3.6","xray_version":"25.0","port":443,"role":"node","tls":"Reality"}' 700
    wfile "$root" "usr/bin/idleleo" '#!/bin/sh
' 700
    wfile "$root" "etc/idleleo/install.sh" '#!/bin/sh
' 700
}

echo "sandbox candidate=$(sha "$BIN")"
echo "sandbox version=$("$BIN" version 2>&1 | head -1)"

UNINST=$(mktemp -d)
NODE=$(mktemp -d)
RELAY=$(mktemp -d)
LEGACY=$(mktemp -d)
fixture_node "$NODE"
fixture_relay "$RELAY"
fixture_legacy "$LEGACY"

python3 "$PTY" --bin "$BIN" --name "home-new-en-80x24" --root "$UNINST" --lang en --cols 80 --rows 24 --inputs $'0\n' --outdir "$OUT" >/dev/null
python3 "$PTY" --bin "$BIN" --name "home-new-zh-40x24" --root "$UNINST" --lang zh --cols 40 --rows 24 --inputs $'0\n' --outdir "$OUT" >/dev/null
python3 "$PTY" --bin "$BIN" --name "home-legacy-en-80x24" --root "$LEGACY" --lang en --cols 80 --rows 24 --inputs $'0\n' --outdir "$OUT" >/dev/null
python3 "$PTY" --bin "$BIN" --name "home-relay-en-80x24" --root "$RELAY" --lang en --cols 80 --rows 24 --inputs $'2\n0\n0\n' --outdir "$OUT" >/dev/null
python3 "$PTY" --bin "$BIN" --name "home-ascii-en-40x24" --root "$NODE" --lang en --cols 40 --rows 24 --ascii --inputs $'0\n' --outdir "$OUT" >/dev/null
python3 "$PTY" --bin "$BIN" --name "users-multi-inbound-select-en-80x24" --root "$NODE" --lang en --cols 80 --rows 24 --inputs $'2\n1\n0\n0\n' --outdir "$OUT" >/dev/null
python3 "$PTY" --bin "$BIN" --name "users-multi-inbound-reality-en-80x24" --root "$NODE" --lang en --cols 80 --rows 24 --inputs $'2\n1\n1\n0\n0\n0\n' --outdir "$OUT" >/dev/null
python3 "$PTY" --bin "$BIN" --name "users-multi-inbound-ws-en-80x24" --root "$NODE" --lang en --cols 80 --rows 24 --inputs $'2\n1\n2\n0\n0\n0\n' --outdir "$OUT" >/dev/null
python3 "$PTY" --bin "$BIN" --name "maintenance-en-80x24" --root "$NODE" --lang en --cols 80 --rows 24 --inputs $'6\n0\n0\n' --outdir "$OUT" >/dev/null

[[ -f "$OUT/home-new-en-80x24.pty.log" ]] && ok "home-new captured" || bad "home-new captured"
[[ -f "$OUT/home-legacy-en-80x24.pty.log" ]] && ok "home-legacy captured" || bad "home-legacy captured"
[[ -f "$OUT/home-relay-en-80x24.pty.log" ]] && ok "home-relay captured" || bad "home-relay captured"
[[ -f "$OUT/home-ascii-en-40x24.pty.log" ]] && ok "home-ascii captured" || bad "home-ascii captured"
grep -q "vless · raw · 443" "$OUT/users-multi-inbound-select-en-80x24.screen.log" && ok "multi-inbound selector lists both inbounds" || bad "multi-inbound selector"
grep -q "carol" "$OUT/users-multi-inbound-ws-en-80x24.screen.log" && ok "second inbound shows its own user" || bad "second inbound users"
if grep -q $'\x1b' "$OUT/home-ascii-en-40x24.pty.log"; then bad "ASCII capture contains ESC"; else ok "ASCII capture has no ESC"; fi

python3 - "$EVID" "$(sha "$BIN")" <<'PY'
import hashlib, json, os, sys
evid, cand = sys.argv[1], sys.argv[2]
files = []
base = os.path.join(evid, 'pty')
for name in sorted(os.listdir(base)):
    path = os.path.join(base, name)
    files.append({"name": name, "sha256": hashlib.sha256(open(path, 'rb').read()).hexdigest()})
manifest = {
    "candidateSha256": cand,
    "environment": "golang:1.27.4-bookworm (no systemd; service state Unknown)",
    "files": files,
}
json.dump(manifest, open(os.path.join(evid, 'manifest.json'), 'w'), indent=2)
PY

echo "sandbox pass=$PASS fail=$FAIL"
[[ "$FAIL" -eq 0 ]]
