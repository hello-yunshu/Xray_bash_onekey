#!/usr/bin/env bash
# In-container verification for the menu-driven relay install.
#
# A relay is a managed Nginx stream forwarder: no local Xray, no users. The
# real-client proof is therefore a plain TCP client hitting the relay's public
# port and receiving the upstream's bytes.
set -uo pipefail
BIN=/opt/idleleo/bin/idleleo
EV=/evid
PTY=/final-e2e/pty_capture.py
PASS=0
FAIL=0

say() { printf '%s\n' "$*"; }
ok()  { PASS=$((PASS + 1)); say "PASS $*"; }
bad() { FAIL=$((FAIL + 1)); say "FAIL $*"; }
check() { local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }

# Upstream the relay should forward to.
mkdir -p /srv/backend && printf 'relay-backend-ok\n' >/srv/backend/index.html
( cd /srv/backend && python3 -m http.server 19443 --bind 127.0.0.1 >"$EV/logs/backend.log" 2>&1 & )
for _ in $(seq 1 30); do ss -ltn | grep -q ':19443 ' && break; sleep 0.2; done

say "=== step 1: menu relay install (listen 18443 -> 127.0.0.1:19443) ==="
python3 "$PTY" --bin "$BIN" --name install-relay \
    --root / --lang en --cols 80 --rows 24 \
    --inputs $'r\n127.0.0.1:19443\n18443\n1' --settle 150 --outdir "$EV/pty" | sed 's/^/pty: /'

say "=== step 2: relay facts ==="
check "metadata written" test -s /etc/idleleo/v1/metadata.json
python3 - <<'PY' | sed 's/^/metadata: /'
import json
d = json.load(open('/etc/idleleo/v1/metadata.json'))
print({k: d.get(k) for k in ('schemaVersion', 'activeEngine', 'role', 'tls', 'transport')})
print('runtimeConfigPath=', repr(d.get('runtimeConfigPath')))
print('hasRuntimeSha=', bool(d.get('runtimeSha256')))
PY
check "nginx unit active" systemctl is-active --quiet nginx
check "no local xray unit on a relay" bash -c '! systemctl is-active --quiet xray'
check "relay listener on 18443" bash -c 'ss -ltn | grep -q ":18443 "'
check "no local xray config on a relay" test ! -e /etc/idleleo/conf/xray/config.json

"$BIN" --root / --lang en status --json >"$EV/logs/status-relay.json" 2>&1 \
    && ok "status --json returns for relay" || bad "status --json returns for relay"
python3 - <<'PY' | sed 's/^/status: /'
import json
d = json.load(open('/evid/logs/status-relay.json'))
print({k: d.get(k) for k in ('installed', 'role', 'tls', 'transport')})
print('serviceNginx=', (d.get('service') or {}).get('nginx'))
print('warnings=', d.get('warnings'))
PY

say "=== step 3: a real TCP client reaches the upstream through the relay ==="
relay_ok=fail
if curl -s --max-time 20 http://127.0.0.1:18443/ >/tmp/relay-curl.out 2>/dev/null \
    && grep -q 'relay-backend-ok' /tmp/relay-curl.out; then
    relay_ok=pass
fi
[[ "$relay_ok" == pass ]] && ok "client reached the upstream through the relay" \
    || bad "client reached the upstream through the relay"
{ echo "relay=$relay_ok"; echo "bytes=$(wc -c </tmp/relay-curl.out 2>/dev/null || echo 0)";
  head -3 /tmp/relay-curl.out 2>/dev/null; } >"$EV/logs/relay-client-probe.txt"

say "=== step 4: traffic sample is not applicable on a relay ==="
python3 "$PTY" --bin "$BIN" --name relay-traffic-sample \
    --root / --lang en --cols 80 --rows 24 \
    --inputs $'5\n12' --settle 10 --outdir "$EV/pty" | sed 's/^/pty: /'
if grep -qi 'not applicable' "$EV/pty/relay-traffic-sample.pty.log" 2>/dev/null; then
    ok "menu refuses traffic sample on a relay"
else
    bad "menu refuses traffic sample on a relay"
fi

say "=== summary ==="
cat >"$EV/summary.json" <<JSON
{"pass": $PASS, "fail": $FAIL, "candidateSha256": "$(sha256sum $BIN | cut -d' ' -f1)",
 "xraySha256": "$(sha256sum /opt/xray/xray | cut -d' ' -f1)",
 "xrayVersion": "/opt/xray/xray $(/opt/xray/xray version | head -1)"}
JSON
say "PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" -eq 0 ]]
