#!/usr/bin/env bash
# QEMU user-mode arm64 command/config generation verification.
set -euo pipefail

idleleo_arm64=${1:?usage: arm64_user_checks.sh <idleleo-arm64> <xray-arm64>}
xray_arm64=${2:?usage: arm64_user_checks.sh <idleleo-arm64> <xray-arm64>}
QEMU=${QEMU_AARCH64:-qemu-aarch64-static}
command -v "$QEMU" >/dev/null
assert() { local d=$1; shift; if "$@"; then echo "PASS $d"; else echo "FAIL $d: $*" >&2; exit 1; fi; }
QEMU_LD=""
if [ -d /usr/aarch64-linux-gnu ]; then QEMU_LD="-L /usr/aarch64-linux-gnu"; fi
q() { "$QEMU" $QEMU_LD "$@"; }

file "$idleleo_arm64" | tee /tmp/arm64-file.txt
assert "idleleo binary is aarch64" grep -Eq 'ARM aarch64|aarch64' /tmp/arm64-file.txt
file "$xray_arm64" | tee /tmp/arm64-xray-file.txt
assert "xray binary is aarch64" grep -Eq 'ARM aarch64|aarch64' /tmp/arm64-xray-file.txt

WORK=$(mktemp -d)
q "$idleleo_arm64" --lang en --json xray generate --mode reality \
    --domain example.com --port 8443 --listen 127.0.0.1 --out "$WORK/reality.json" \
    > "$WORK/generate-real.json"
cat "$WORK/generate-real.json" | head -c 600; echo
assert "generated reality config exists" test -f "$WORK/reality.json"
assert "reality config has VLESS inbound" grep -q '"protocol": "vless"' "$WORK/reality.json"
assert "reality config has realitySettings" grep -q '"realitySettings"' "$WORK/reality.json"
assert "reality config serverNames" grep -q '"example.com"' "$WORK/reality.json"
assert "generated config mode 600" bash -c '[ "$(stat -c %a "'"$WORK"'/reality.json")" = 600 ]'

XRAY_VER=$(q "$xray_arm64" version | sed -n "1p")
echo "arm64 xray: $XRAY_VER"
assert "arm64 xray version output" grep -qi 'Xray' <<<"$XRAY_VER"
python3 - "$WORK/reality.json" "$WORK/reality-test.json" <<'PYLOG'
import json, sys
d = json.load(open(sys.argv[1]))
log = d.setdefault("log", {})
log["access"] = sys.argv[2].replace("reality-test.json", "access.log")
log["error"] = sys.argv[2].replace("reality-test.json", "error.log")
open(sys.argv[2], "w").write(json.dumps(d))
PYLOG
q "$xray_arm64" run -test -config "$WORK/reality-test.json" > /tmp/arm64-xray-test.log 2>&1
cat /tmp/arm64-xray-test.log | tail -5
assert "arm64 xray -test accepts generated config" grep -q 'Configuration OK' /tmp/arm64-xray-test.log

SHARE=$(q "$idleleo_arm64" --lang en --json xray share --path "$WORK/reality.json" --host example.com)
echo "$SHARE" | head -c 500; echo
python3 - "$SHARE" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert "vless://" in d.get("shareUri", ""), d
PY
echo "PASS arm64 share generation"

# Reality+Nginx config/fragments generation without needing nginx installed.
q "$idleleo_arm64" --lang en --json xray generate --mode reality-nginx \
    --domain example.com --port 8443 --public-port 8443 --listen 127.0.0.1 \
    --out "$WORK/reality-nginx.json" --nginx-out "$WORK/nginx.conf" \
    --fragments-out "$WORK/fragments" > "$WORK/generate-nginx.json"
assert "generated nginx main conf" test -f "$WORK/nginx.conf"
grep -q 'stream' "$WORK/nginx.conf"
assert "generated serverNames fragment" grep -q 'example.com reality;' "$WORK/fragments/example.com.serverNames"

# Relay fragment generation via the CLI.
q "$idleleo_arm64" --lang en --json xray relay --target 127.0.0.1:9000 \
    --listen-address 127.0.0.1 --listen-port 18443 --out "$WORK/relay.conf" \
    > "$WORK/relay.json"
grep -q 'listen 127.0.0.1:18443' "$WORK/relay.conf"
grep -q 'proxy_pass 127.0.0.1:9000' "$WORK/relay.conf"
echo "PASS arm64 nginx/reality fragment generation"

# Invalid invocation returns a clean usage error (non-zero, no panic).
set +e
q "$idleleo_arm64" --lang en --json xray generate --mode reality --domain example.com \
    --port 8443 --listen 127.0.0.1 --out "$WORK/bad.json" --bogus-flag >"$WORK/bad.out" 2>"$WORK/bad.err"
RC=$?
set -e
[ "$RC" != "0" ]
grep -qi 'unknown flag' "$WORK/bad.err"
echo "PASS arm64 bad flag exit code=$RC"
echo "ALL_ARM64_USER_CHECKS_PASSED"
