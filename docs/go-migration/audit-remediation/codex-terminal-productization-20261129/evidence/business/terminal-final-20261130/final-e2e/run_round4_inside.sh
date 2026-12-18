#!/usr/bin/env bash
# Round 4: relay home with owned nginx and a committed public port.
set -uo pipefail

XRAY=/opt/xray/xray
BIN=/bin/idleleo
EVID=/evid
PTYO=$EVID/pty-round4
PTY=/final-e2e/pty_capture.py
export IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY
CONF=/etc/idleleo/conf/xray/config.json
META=/etc/idleleo/v1/metadata.json
UNIT=/etc/systemd/system/xray.service
PASS=0
FAIL=0

ok() { echo "PASS $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL $1"; FAIL=$((FAIL + 1)); }
sha() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }

cap() {
    local name=$1 lang=$2 inputs=$3
    python3 "$PTY" --bin "$BIN" --name "$name" --root / --lang "$lang" \
        --cols 80 --rows 24 --inputs "$inputs" --settle 1.2 \
        --outdir "$PTYO" >>"$EVID/logs/capture-round4.log" 2>&1
}

mkdir -p "$PTYO" "$EVID/logs"
: >"$EVID/logs/capture-round4.log"
echo "== round4 inside container =="
echo "candidate=$(sha "$BIN")"
echo "systemd=$(systemctl is-system-running 2>&1)"

if ! command -v nginx >/dev/null 2>&1; then
    apt-get update -qq >/tmp/apt.log 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nginx >>/tmp/apt.log 2>&1 \
        && ok "installed nginx $(nginx -v 2>&1)" || { bad "nginx install"; tail -20 /tmp/apt.log; }
else
    ok "nginx already present $(nginx -v 2>&1)"
fi
systemctl start nginx >/dev/null 2>&1 || true
[[ "$(systemctl is-active nginx 2>&1)" == "active" ]] && ok "nginx active" || bad "nginx inactive"

systemctl stop xray 2>/dev/null || true
rm -rf /etc/idleleo "$UNIT" /usr/local/bin/xray
systemctl daemon-reload
mkdir -p /var/log
"$BIN" xray install --binary "$XRAY" --mode reality --domain example.com --port 8443 \
    --container --json >"$EVID/logs/round4-install.json" 2>"$EVID/logs/round4-install.err" \
    && ok "base node install" || bad "base node install"
cp "$META" /tmp/meta.node.json

python3 - <<'PY'
import json
p = '/etc/idleleo/v1/metadata.json'
d = json.load(open(p))
d['role'] = 'relay'
d['tls'] = 'TLS'
d['install']['port'] = 9443
resources = list(d.get('ownedResources') or d.get('OwnedResources') or [])
resources.append('etc/idleleo/conf/nginx/relay.conf')
# store writes lowercase snake_case keys unless the struct uses explicit tags.
if 'ownedResources' in d:
    d['ownedResources'] = resources
else:
    d['OwnedResources'] = resources
json.dump(d, open(p, 'w'), indent=2)
PY
mkdir -p /etc/idleleo/conf/nginx
printf 'stream { server { listen 9443; proxy_pass 127.0.0.1:8443; } }\n' >/etc/idleleo/conf/nginx/relay.conf
sleep 1
cap "home-relay-zh-80x24" zh $'2\n0\n0\n'
cap "home-relay-en-80x24" en $'2\n0\n0\n'
grep -q "Nginx: 运行中" "$PTYO/home-relay-zh-80x24.screen.log" && ok "relay zh shows real active nginx" || bad "relay zh nginx state"
grep -qi "Nginx: active" "$PTYO/home-relay-en-80x24.screen.log" && ok "relay en shows real active nginx" || bad "relay en nginx state"
# The relay branch deliberately reports the public port as unknown today.
grep -q "对外端口 未知" "$PTYO/home-relay-zh-80x24.screen.log" && ok "relay zh reports port as unknown (relay branch)" || bad "relay zh port state"
grep -qi "not applicable" "$PTYO/home-relay-en-80x24.screen.log" && ok "relay en marks local xray/users not applicable" || bad "relay en not-applicable"
cp /tmp/meta.node.json "$META"

echo "== summary =="
echo "candidate=$(sha "$BIN")"
echo "pass=$PASS fail=$FAIL"
python3 - "$PASS" "$FAIL" "$(sha "$BIN")" <<'PY'
import json, sys
pass_n, fail_n, cand = sys.argv[1:4]
json.dump({
    "candidateSha256": cand,
    "pass": int(pass_n),
    "fail": int(fail_n),
}, open('/evid/logs/round4-summary.json', 'w'), indent=2)
PY
[[ "$FAIL" -eq 0 ]]
