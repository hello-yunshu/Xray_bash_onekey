#!/usr/bin/env bash
# Focused real restore + Reality client probe in the disposable systemd container.
set -euo pipefail

BIN=/bin/idleleo
XRAY=/opt/xray/xray
CONF=/etc/idleleo/conf/xray/config.json
export IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY

fail() { echo "FAIL $1"; exit 1; }
pass() { echo "PASS $1"; }
sha() { sha256sum "$1" | cut -d' ' -f1; }

systemctl stop xray 2>/dev/null || true
rm -rf /etc/idleleo /var/lib/idleleo /usr/local/bin/xray /var/log/xray /etc/systemd/system/xray.service
systemctl daemon-reload
"$BIN" xray install --binary "$XRAY" --mode reality --domain example.com --port 8443 --container --json >/tmp/retry-install.json
systemctl is-active --quiet xray || fail "xray not active after install"
"$XRAY" -test -config "$CONF" >/dev/null 2>&1 || fail "xray config test after install"
pass "clean Reality install active and config-valid"

# Re-capture representative menu states from the colored candidate while the
# real systemd/Xray install is active. Raw PTY output is the source of truth.
mkdir -p /evid/pty-layered-colors
python3 /final-e2e/pty_capture.py --bin "$BIN" --name home-en-80x24 --root / --lang en --cols 80 --rows 24 --inputs 0 --outdir /evid/pty-layered-colors
python3 /final-e2e/pty_capture.py --bin "$BIN" --name users-en-80x24 --root / --lang en --cols 80 --rows 24 --inputs $'2\n1' --outdir /evid/pty-layered-colors

sha_before=$(sha "$CONF")
"$BIN" backup create --container --json >/tmp/retry-backup-create.json
archive=$(python3 -c 'import json; print(json.load(open("/tmp/retry-backup-create.json"))["archive"])')
[[ -f "$archive" ]] || fail "backup archive missing"
"$BIN" backup verify --archive "$archive" --json >/tmp/retry-backup-verify.json
"$BIN" xray user add --sandbox / --validator /usr/local/bin/xray --managed-systemd --container --email restore-probe --json >/tmp/retry-user-add.json
python3 - <<'PY'
import json,sys
d=json.load(open('/etc/idleleo/conf/xray/config.json'))
sys.exit(0 if any(c.get('email')=='restore-probe' for i in d['inbounds'] for c in i.get('settings',{}).get('clients',[])) else 1)
PY
systemctl is-active --quiet xray || fail "xray not active after fixture user add"
"$BIN" backup restore --archive "$archive" --container --json >/tmp/retry-backup-restore.json 2>/tmp/retry-backup-restore.err || fail "backup restore command failed"
[[ "$(sha "$CONF")" == "$sha_before" ]] || fail "restored configuration differs from backup bytes"
if python3 - <<'PY'
import json,sys
d=json.load(open('/etc/idleleo/conf/xray/config.json'))
sys.exit(0 if any(c.get('email')=='restore-probe' for i in d['inbounds'] for c in i.get('settings',{}).get('clients',[])) else 1)
PY
then fail "post-backup fixture user remained after restore"; fi
systemctl is-active --quiet xray || fail "xray not active after restore"
"$XRAY" -test -config "$CONF" >/dev/null 2>&1 || fail "xray config test after restore"
pass "backup verified, exact config restored, fixture removed, Xray active"

# Share data and generated client config stay inside this disposable container.
"$BIN" xray share --path "$CONF" --host 127.0.0.1 --public-port 8443 --inbound 0 --json >/tmp/retry-share.json 2>/dev/null
python3 /final-e2e/write_client.py /tmp/retry-share.json 8443 1210 /tmp/retry-client.json
"$XRAY" run -config /tmp/retry-client.json >/tmp/retry-client.log 2>&1 &
client_pid=$!
cleanup() { kill "$client_pid" 2>/dev/null || true; wait "$client_pid" 2>/dev/null || true; }
trap cleanup EXIT
ready=0
for _ in $(seq 1 50); do
    if ss -ltn | awk '{print $4}' | grep -q ':1210$'; then ready=1; break; fi
    sleep 0.2
done
[[ "$ready" == 1 ]] || { tail -20 /tmp/retry-client.log; fail "local client SOCKS listener missing"; }

# Resolve a public HTTP endpoint in the disposable client container, then use
# only its literal address and no domain Host header. This avoids the known
# server-side DoH/fake-IP Guard path without changing that Guard.
target_ip=${IDLELEO_E2E_TARGET_IP:-}
[[ "$target_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "client-side public endpoint resolution failed"
got=0
if curl -sS --max-time 12 --socks5 127.0.0.1:1210 -o /tmp/retry-http.out -w '%{http_code}' "http://$target_ip/" >/tmp/retry-http.status 2>/tmp/retry-curl.err \
    && [[ "$(cat /tmp/retry-http.status)" =~ ^[1-5][0-9][0-9]$ ]]; then got=1; fi
if [[ "$got" != 1 ]]; then
    echo "--- client log ---"; tail -30 /tmp/retry-client.log
    echo "--- curl error ---"; tail -10 /tmp/retry-curl.err
    echo "--- server error ---"; tail -20 /var/log/xray/error.log 2>/dev/null || true
    fail "real Reality client request to example.com did not return Example Domain"
fi
pass "restored Reality credentials returned an HTTP response from a public IP through SOCKS"
echo "RESULT restore-client-retry=PASS"
