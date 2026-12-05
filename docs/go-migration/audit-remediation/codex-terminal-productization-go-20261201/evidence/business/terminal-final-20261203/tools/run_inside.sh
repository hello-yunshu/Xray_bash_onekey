#!/usr/bin/env bash
# In-container verification for the menu-driven first install.
#
# 1. Run the proxy install through a real PTY with only I/1/port/confirm inputs.
# 2. Prove the node exists: metadata, unit state, listener, config validator.
# 3. Add a user through the menu, then let a second Xray instance dial the node
#    over Reality and fetch a page through its SOCKS front.
# 4. Prove the uninstall confirmation defaults to cancel and writes nothing.
set -uo pipefail
BIN=/opt/idleleo/bin/idleleo
EV=/evid
PTY=/final-e2e/pty_capture.py
CFG_DEFAULT=/etc/idleleo/conf/xray/config.json
CFG=$CFG_DEFAULT
PASS=0
FAIL=0

say() { printf '%s\n' "$*"; }
ok()  { PASS=$((PASS + 1)); say "PASS $*"; }
bad() { FAIL=$((FAIL + 1)); say "FAIL $*"; }

check() { # name, condition-command
    local name=$1
    shift
    if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi
}

cp /opt/xray/xray /usr/local/bin/xray-client
chmod 755 /usr/local/bin/xray-client
CLIENT_XRAY=/usr/local/bin/xray-client
"$CLIENT_XRAY" version | head -1 | sed 's/^/runtime: /'

say "=== step 1: menu install (Reality, port 443) ==="
python3 "$PTY" --bin "$BIN" --name install-proxy-reality \
    --root / --lang en --cols 80 --rows 24 \
    --inputs $'i\n1\n443\n\n1' --settle 150 --outdir "$EV/pty" | sed 's/^/pty: /'

say "=== step 2: installed node facts ==="
check "metadata written" test -s /etc/idleleo/v1/metadata.json
if [[ -s /etc/idleleo/v1/metadata.json ]]; then
    python3 - <<'PY' | sed 's/^/metadata: /'
import json
d = json.load(open('/etc/idleleo/v1/metadata.json'))
print({k: d.get(k) for k in ('schemaVersion', 'activeEngine', 'role', 'tls', 'transport')})
print('runtimeConfigPath=', d.get('runtimeConfigPath'))
print('installPort=', (d.get('install') or {}).get('port'))
PY
    # The runtime config path is authoritative from metadata, not assumed.
    if rel=$(python3 -c "import json;print((json.load(open('/etc/idleleo/v1/metadata.json')).get('runtimeConfigPath') or '').strip())"); then
        if [[ -n "$rel" ]]; then CFG="/${rel#/}"; fi
    fi
fi
say "config: $CFG"
check "runtime config present" test -s "$CFG"
check "xray unit active" systemctl is-active --quiet xray
check "xray listener on 443" bash -c 'ss -ltn | grep -q ":443 "'
if [[ -x /usr/local/bin/xray ]]; then
    if /usr/local/bin/xray run -test -c "$CFG" >"$EV/logs/xray-test.log" 2>&1; then
        ok "installed config passes xray -test"
    else
        bad "installed config passes xray -test"
        tail -3 "$EV/logs/xray-test.log" | sed 's/^/xray-test: /'
    fi
else
    bad "installed xray binary missing"
fi
"$BIN" --root / status --json >"$EV/logs/status-after-install.json" 2>&1 \
    && ok "status --json returns after install" || bad "status --json returns after install"
python3 - <<'PY' | sed 's/^/status: /'
import json
d = json.load(open('/evid/logs/status-after-install.json'))
print({k: d.get(k) for k in ('installed', 'role', 'tls', 'transport')})
print('serviceXray=', (d.get('service') or {}).get('xray'))
PY

say "--- home after install ---"
python3 "$PTY" --bin "$BIN" --name home-after-install \
    --root / --lang en --cols 80 --rows 24 \
    --inputs $'0' --settle 3 --outdir "$EV/pty" | sed 's/^/pty: /'

say "=== step 3: add a user through the menu ==="
python3 "$PTY" --bin "$BIN" --name add-user-menu \
    --root / --lang en --cols 80 --rows 24 \
    --inputs $'2\n2\ne2e-first-user\n1' --settle 20 --outdir "$EV/pty" | sed 's/^/pty: /'

if jq -e '(.inbounds[].settings.clients // [])[] | select(.email == "e2e-first-user")' "$CFG" >/dev/null 2>&1; then
    ok "menu added the user to the runtime config"
else
    bad "menu added the user to the runtime config"
fi

"$BIN" --root / xray user list --path "$CFG" --json >"$EV/logs/users.json" 2>"$EV/logs/users.err"
if [[ -s "$EV/logs/users.json" ]] && jq -e '.[] | select(.email == "e2e-first-user")' "$EV/logs/users.json" >/dev/null 2>&1; then
    ok "user list reports the new user"
else
    bad "user list reports the new user"
    head -3 "$EV/logs/users.err" | sed 's/^/users.err: /'
fi

say "=== step 4: real client through the installed node ==="
"$BIN" --root / xray share --path "$CFG" --host 127.0.0.1 --inbound 0 \
    --user e2e-first-user --json >"$EV/logs/share.json" 2>"$EV/logs/share.err"
if [[ -s "$EV/logs/share.json" ]] && jq -e '.shareUri' "$EV/logs/share.json" >/dev/null 2>&1; then
    ok "share report produced"
else
    bad "share report produced"
    head -5 "$EV/logs/share.err" | sed 's/^/share.err: /'
fi

python3 - <<'PY'
import json
from urllib.parse import parse_qs, urlparse
report = json.load(open('/evid/logs/share.json'))
uri = report['shareUri']
q = parse_qs(urlparse(uri).query)
print('share: security=', q.get('security'), 'type=', q.get('type'), 'flow=', q.get('flow'))
assert q['security'] == ['reality'], 'installed node is not Reality'
network = (q.get('type') or ['raw'])[0]
cfg = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"listen": "127.0.0.1", "port": 10808, "protocol": "socks",
                  "settings": {"auth": "noauth", "udp": False}}],
    "outbounds": [{
        "protocol": "vless",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": 443, "users": [
            {"id": urlparse(uri).username, "encryption": "none", "flow": q.get('flow', [''])[0]}]}]},
        "streamSettings": {
            "network": network,
            "security": "reality",
            "realitySettings": {
                "serverName": q['sni'][0], "fingerprint": q['fp'][0],
                "publicKey": q['pbk'][0], "shortId": q['sid'][0], "spiderX": "/"}},
    }],
}
json.dump(cfg, open('/tmp/client.json', 'w'))
PY

"$CLIENT_XRAY" run -c /tmp/client.json >"$EV/logs/client.log" 2>&1 &
CLIENT_PID=$!
for _ in $(seq 1 40); do
    ss -ltn 2>/dev/null | grep -q ':10808 ' && break
    sleep 0.3
done
client_ok=fail
if curl -s --max-time 20 --socks5-hostname 127.0.0.1:10808 http://example.com/ >/tmp/curl.out 2>/dev/null \
    && grep -q 'Example Domain' /tmp/curl.out; then
    client_ok=pass
fi
kill "$CLIENT_PID" 2>/dev/null || true
[[ "$client_ok" == pass ]] && ok "real client fetched a page through the node" \
    || bad "real client fetched a page through the node"
{
    echo "client=$client_ok"
    echo "curlBytes=$(wc -c </tmp/curl.out 2>/dev/null || echo 0)"
    tail -5 "$EV/logs/client.log" 2>/dev/null
} >"$EV/logs/client-probe.txt"

say "=== step 5: uninstall cancels by default ==="
python3 "$PTY" --bin "$BIN" --name uninstall-default-cancel \
    --root / --lang en --cols 80 --rows 24 \
    --inputs $'6\n5\n0\n0' --settle 5 --outdir "$EV/pty" | sed 's/^/pty: /'
check "uninstall cancel kept the installation" test -s /etc/idleleo/v1/metadata.json
check "uninstall cancel kept the runtime config" test -s "$CFG"
check "uninstall cancel kept the unit active" systemctl is-active --quiet xray

say "=== summary ==="
cat >"$EV/summary.json" <<JSON
{"pass": $PASS, "fail": $FAIL, "candidateSha256": "$(sha256sum $BIN | cut -d' ' -f1)",
 "xraySha256": "$(sha256sum /opt/xray/xray | cut -d' ' -f1)",
 "xrayVersion": "$("$CLIENT_XRAY" version | head -1)",
 "runtimeConfig": "$CFG"}
JSON
say "PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" -eq 0 ]]
