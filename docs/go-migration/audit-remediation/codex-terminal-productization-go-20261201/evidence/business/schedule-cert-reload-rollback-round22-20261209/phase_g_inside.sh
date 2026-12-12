#!/usr/bin/env bash
# Phase G: a real certificate renewal driven from the menu.
#
#   G1  an ageing self-signed certificate sits on disk (inside the 30 day
#       renewal window) and the menu entry proves it is due, without touching
#       the file: `--dry-run` reports due and is never reported as a renewal.
#   G2  the menu renewal performs a real ACME order against the isolated Pebble
#       CA over HTTP-01 (Pebble actually fetches the challenge from the
#       webroot), installs the new pair, restarts Xray, and the new certificate
#       is proven by fingerprint, serial, issuer, TLS handshake and a live data
#       plane probe.
#   G3  running the same entry again on a fresh 90 day certificate must report
#       "not due" and must not change the fingerprint or restart the service.
#   G4  an unreachable ACME directory must be reported as a failure and must
#       leave the previous certificate in place.
set -uo pipefail
BIN=/opt/candidate/idleleo
EV=/evid
PTY=/final-e2e/pty_capture.py
CERT=/etc/idleleo/cert/xray.crt
KEY=/etc/idleleo/cert/xray.key
WEBROOT=/var/www/acme
WEBROOT_REL=var/www/acme
DOMAIN=node.local
DIRURL=https://pebble:14000/dir
DEADDIR=https://127.0.0.1:1/dir
PORT=5002

PASS=0
FAIL=0
say() { printf '%s\n' "$*"; }
ok()  { PASS=$((PASS + 1)); say "PASS $*"; }
bad() { FAIL=$((FAIL + 1)); say "FAIL $*"; }
check() { local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }

install -m0755 /opt/xray/xray /usr/local/bin/xray
if ! command -v nginx >/dev/null 2>&1; then
    apt-get update >"$EV/logs/nginx-apt-update.log" 2>&1
    DEBIAN_FRONTEND=noninteractive apt-get install -y nginx >"$EV/logs/nginx-install.log" 2>&1
fi
say "runtime: $(/usr/local/bin/xray version | head -1)"

cap() {
    local name=$1; shift
    python3 "$PTY" --bin "$BIN" --name "$name" --root / --outdir "$EV/pty" "$@" | sed 's/^/pty: /'
}

probe() {
    local out=$1 code
    code=$(curl -s --max-time 25 --socks5-hostname 127.0.0.1:10808 -o "$out" -w '%{http_code}' http://1.1.1.1/ 2>/dev/null)
    say "probe: http=$code bytes=$(wc -c <"$out" 2>/dev/null || echo 0)"
    case "$code" in 200|301|302|307|308) ;; *) return 1 ;; esac
    [[ -s "$out" ]] && [[ $(wc -c <"$out") -gt 50 ]]
}

cert_sha()  { openssl x509 -in "$CERT" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2 | tr -d ':'; }
nginx_cert_sha() { openssl s_client -connect 127.0.0.1:9443 -servername "$DOMAIN" </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2 | tr -d ':'; }
cert_serial() { openssl x509 -in "$CERT" -noout -serial 2>/dev/null | cut -d= -f2; }
cert_issuer() { openssl x509 -in "$CERT" -noout -issuer 2>/dev/null | cut -d= -f2-; }
cert_notafter() { openssl x509 -in "$CERT" -noout -enddate 2>/dev/null | cut -d= -f2; }
xray_restarts() { systemctl show -p NRestarts --value xray 2>/dev/null; }
xray_started() { systemctl show -p ActiveEnterTimestamp --value xray 2>/dev/null; }

# aging_cert <days> writes a self-signed pair that looks like a certificate
# close to expiry, which is exactly what a node in the renewal window holds.
aging_cert() {
    mkdir -p "$(dirname "$CERT")"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout "$KEY" -out "$CERT" -days "$1" -subj "/CN=$DOMAIN" \
        -addext "subjectAltName=DNS:$DOMAIN" >/dev/null 2>&1
    chmod 600 "$KEY"; chmod 644 "$CERT"
}

## ---------------------------------------------------------------- install
say "=== step 0: install a node so a certificate has an owner ==="
cap install-node --cols 80 --rows 24 --lang en --inputs $'i\n1\n443\n\n1' --settle 60
check "manager metadata written" test -s /etc/idleleo/v1/metadata.json
check "xray active" systemctl is-active --quiet xray
CFG=/etc/idleleo/conf/xray/config.json
SNI=$(python3 -c "import json;print(json.load(open('$CFG'))['inbounds'][0]['streamSettings']['realitySettings']['serverNames'][0])")
USER_MAIL=$(python3 -c "import json;print(json.load(open('$CFG'))['inbounds'][0]['settings']['clients'][0]['email'])")
"$BIN" --root / --lang en xray share --path "$CFG" --host 127.0.0.1 --inbound 0 --user "$USER_MAIL" --json >"$EV/logs/share.json" 2>&1
python3 - "$SNI" <<'PY'
import json, sys
from urllib.parse import parse_qs, urlparse
rep = json.load(open('/evid/logs/share.json'))
uri = rep['shareUri']
q = parse_qs(urlparse(uri).query)
cfg = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": {"auth": "noauth", "udp": False}}],
    "outbounds": [{"protocol": "vless",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": 443, "users": [
            {"id": urlparse(uri).username, "encryption": "none", "flow": q.get('flow', [''])[0]}]}]},
        "streamSettings": {"network": (q.get('type') or ['raw'])[0], "security": "reality",
            "realitySettings": {"serverName": sys.argv[1], "fingerprint": q.get('fp', ['chrome'])[0],
                "publicKey": q['pbk'][0], "shortId": q['sid'][0], "spiderX": "/"}}}],
}
json.dump(cfg, open('/tmp/client.json', 'w'))
PY
bash -c '/usr/local/bin/xray run -c /tmp/client.json >/evid/logs/client.log 2>&1 & echo $! > /tmp/cpid'
for _ in $(seq 1 40); do ss -ltn 2>/dev/null | grep -q ':10808 ' && break; sleep 0.3; done
if probe /tmp/base.out; then ok "baseline: client carries traffic"; else bad "baseline: client carries traffic"; fi

## -------------------------------------------------------------- webroot + CA
say "=== step 1: HTTP-01 webroot and CA trust ==="
mkdir -p "$WEBROOT"
printf 'ready\n' >"$WEBROOT/health"
(cd "$WEBROOT" && nohup python3 -m http.server "$PORT" --bind 0.0.0.0 >"$EV/logs/webroot.log" 2>&1 &)
for _ in $(seq 1 25); do ss -ltn 2>/dev/null | grep -q ":$PORT " && break; sleep 0.2; done
check "the HTTP-01 webroot answers" curl -sf "http://127.0.0.1:$PORT/health"
curl -sk --max-time 20 "https://pebble:15000/roots/0" -o /tmp/pebble-root.pem \
    && ok "the isolated CA publishes its root" || bad "the isolated CA publishes its root"
check "the CA root is a usable certificate" openssl x509 -in /tmp/pebble-root.pem -noout -subject

say "=== step 2: an ageing certificate is on disk ==="
aging_cert 20
cat >/etc/nginx/sites-available/default <<'NGINX'
server {
    listen 127.0.0.1:9443 ssl;
    server_name node.local;
    ssl_certificate /etc/idleleo/cert/xray.crt;
    ssl_certificate_key /etc/idleleo/cert/xray.key;
    location / { return 200 "certificate fixture\\n"; }
}
NGINX
nginx -t >"$EV/logs/nginx-config-test.log" 2>&1
systemctl enable --now nginx.service >/dev/null
for _ in $(seq 1 30); do systemctl is-active --quiet nginx && break; sleep 0.25; done
check "nginx is active for the certificate handoff" systemctl is-active --quiet nginx
OLD_SHA=$(cert_sha); OLD_SERIAL=$(cert_serial); OLD_ISSUER=$(cert_issuer); OLD_NOTAFTER=$(cert_notafter)
RESTARTS_BEFORE=$(xray_restarts); STARTED_BEFORE=$(xray_started)
say "old cert: sha=${OLD_SHA:0:16} serial=$OLD_SERIAL issuer=$OLD_ISSUER notAfter=$OLD_NOTAFTER"
say "old cert: xray restarts=$RESTARTS_BEFORE started=$STARTED_BEFORE"

"$BIN" --root / --lang en schedule install --container --interval 3600 \
    --cert-domain "$DOMAIN" --cert-webroot "$WEBROOT_REL" \
    --acme-directory "$DIRURL" --acme-email "admin@$DOMAIN" >"$EV/logs/schedule-install.log" 2>&1 \
    && ok "the scheduler is configured for a native ACME renewal" || bad "the scheduler is configured for a native ACME renewal"
check "the renewal job is enabled" grep -q 'cert-renew' /etc/idleleo/schedule/jobs.json
check "the ACME directory is the isolated CA" grep -q 'pebble:14000' /etc/idleleo/schedule/jobs.json

## ------------------------------------------------------- G1 dry run / due
say "=== step 3: a dry run reports due and is not a renewal ==="
BEFORE_DRY=$(cert_sha)
"$BIN" --root / --lang en xray cert renew --dry-run --domain "$DOMAIN" --webroot "$WEBROOT" \
    --cert-out "$CERT" --key-out "$KEY" >"$EV/logs/cert-renew-dry-run.log" 2>&1
say "dry run: $(grep -h 'cert renew (dry-run)' "$EV/logs/cert-renew-dry-run.log" | head -1)"
check "the dry run reports the certificate as due" grep -q 'state=due' "$EV/logs/cert-renew-dry-run.log"
check "the dry run left the certificate untouched" test "$(cert_sha)" = "$BEFORE_DRY"
cap cert-due-page --cols 100 --rows 30 --lang en --inputs $'4\n1\n0\n0\n' --settle 5

## ------------------------------------------------------------- G2 renewal
say "=== step 4: renewal from the menu ==="
cap cert-renew --cols 100 --rows 30 --lang en --inputs $'4\n6\n1\n0\n' --settle 90
NEW_SHA=$(cert_sha); NEW_SERIAL=$(cert_serial); NEW_ISSUER=$(cert_issuer); NEW_NOTAFTER=$(cert_notafter)
RESTARTS_AFTER=$(xray_restarts); STARTED_AFTER=$(xray_started)
say "new cert: sha=${NEW_SHA:0:16} serial=$NEW_SERIAL issuer=$NEW_ISSUER notAfter=$NEW_NOTAFTER"
say "new cert: xray restarts=$RESTARTS_AFTER started=$STARTED_AFTER"

check "the certificate fingerprint changed" test "$NEW_SHA" != "$OLD_SHA"
check "the certificate serial changed" test "$NEW_SERIAL" != "$OLD_SERIAL"
check "the new certificate was issued by the isolated CA" bash -c "openssl x509 -in '$CERT' -noout -issuer | grep -q 'Pebble Intermediate'"
check "the new certificate is not self-signed any more" bash -c "test \"\$(openssl x509 -in '$CERT' -noout -issuer)\" != \"\$(openssl x509 -in '$CERT' -noout -subject)\""
check "the new certificate is valid for about 90 days" bash -c "openssl x509 -in '$CERT' -noout -checkend 2592000"
check "the issuer changed from the local self-signed CN" test "$NEW_ISSUER" != "$OLD_ISSUER"
check "the managed certificate marker records ownership" test -s /etc/idleleo/cert/.managed-by-idleleo
check "xray was restarted by the renewal" bash -c "test '${RESTARTS_AFTER:-0}' -gt '${RESTARTS_BEFORE:-0}' || test '$STARTED_AFTER' != '$STARTED_BEFORE'"
check "xray is active after the renewal" systemctl is-active --quiet xray
if probe /tmp/after.out; then ok "client still carries traffic after the renewal"; else bad "client still carries traffic after the renewal"; fi

say "=== step 5: the renewed pair really serves TLS ==="
python3 - <<'PY'
import json
uuid = json.load(open('/etc/idleleo/conf/xray/config.json'))['inbounds'][0]['settings']['clients'][0]['id']
cfg = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"listen": "127.0.0.1", "port": 8443, "protocol": "vless",
        "settings": {"clients": [{"id": uuid, "flow": ""}], "decryption": "none"},
        "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {
            "certificates": [{"certificateFile": "/etc/idleleo/cert/xray.crt",
                              "keyFile": "/etc/idleleo/cert/xray.key"}]}}}],
    "outbounds": [{"protocol": "freedom"}],
}
json.dump(cfg, open('/tmp/tls-inbound.json', 'w'))
PY
bash -c '/usr/local/bin/xray run -c /tmp/tls-inbound.json >/evid/logs/tls-inbound.log 2>&1 & echo $! > /tmp/tpid'
for _ in $(seq 1 30); do ss -ltn 2>/dev/null | grep -q ':8443 ' && break; sleep 0.3; done
if openssl s_client -connect 127.0.0.1:8443 -servername "$DOMAIN" -CAfile /tmp/pebble-root.pem \
        -verify_return_error </dev/null >"$EV/logs/tls-client.log" 2>&1; then
    ok "the renewed pair completes a verified TLS handshake"
else
    bad "the renewed pair completes a verified TLS handshake"
fi
served=$(openssl s_client -connect 127.0.0.1:8443 -servername "$DOMAIN" </dev/null 2>/dev/null \
    | openssl x509 -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2 | tr -d ':')
say "served fingerprint: ${served:0:16} expected: ${NEW_SHA:0:16}"
check "the served certificate is the renewed one" test "$served" = "$NEW_SHA"
check "the handshake verified against the isolated CA root" grep -q 'Verify return code: 0 (ok)' "$EV/logs/tls-client.log"
check "nginx serves the renewed certificate" test "$(nginx_cert_sha)" = "$NEW_SHA"
kill "$(cat /tmp/tpid)" 2>/dev/null || true

## -------------------------------------------------------------- G3 not due
say "=== step 6: renewal when it is not due must not renew ==="
NOTDUE_SHA=$(cert_sha)
cap cert-not-due --cols 100 --rows 30 --lang en --inputs $'4\n6\n1\n0\n' --settle 60
check "an unnecessary renewal left the certificate alone" test "$(cert_sha)" = "$NOTDUE_SHA"
check "an unnecessary renewal did not restart xray" test "$(xray_restarts)" = "$RESTARTS_AFTER"
check "xray is still active" systemctl is-active --quiet xray

## ----------------------------------------------- scheduler reload failure rollback
say "=== step 5a: scheduler renewal with rejected service reload ==="
aging_cert 20
RELOAD_FAIL_SHA=$(cert_sha); RELOAD_FAIL_SERIAL=$(cert_serial)
RELOAD_FAIL_PAIR=$(sha256sum "$CERT" "$KEY" | sha256sum | awk '{print $1}')
cat >/usr/local/bin/systemctl <<'SYSTEMCTL'
#!/bin/sh
if [ "${1:-}" = reload ] && [ "${2:-}" = nginx ] && [ ! -e /tmp/idleleo-injected-nginx-reload ]; then
    touch /tmp/idleleo-injected-nginx-reload
    printf 'injected first systemctl reload nginx failure\n' >&2
    exit 42
fi
exec /usr/bin/systemctl "$@"
SYSTEMCTL
chmod 0755 /usr/local/bin/systemctl
set +e
"$BIN" --root / --lang en schedule run --jobs cert-renew --json >"$EV/logs/schedule-reload-failure.json" 2>"$EV/logs/schedule-reload-failure.err"
RELOAD_FAIL_RC=$?
printf 'schedule_exit=%s\n' "$RELOAD_FAIL_RC" >"$EV/logs/schedule-reload-failure-exit.txt"
rm /usr/local/bin/systemctl
rm -f /tmp/idleleo-injected-nginx-reload
check "the scheduler reports the injected service reload failure" grep -qi 'reload failed' "$EV/logs/schedule-reload-failure.json" "$EV/logs/schedule-reload-failure.err"
check "the rejected renewal preserved the old fingerprint" test "$(cert_sha)" = "$RELOAD_FAIL_SHA"
check "the rejected renewal preserved the old serial" test "$(cert_serial)" = "$RELOAD_FAIL_SERIAL"
check "the rejected renewal preserved both certificate files" test "$(sha256sum "$CERT" "$KEY" | sha256sum | awk '{print $1}')" = "$RELOAD_FAIL_PAIR"
check "xray stayed active after reload rejection" systemctl is-active --quiet xray
NGINX_RESTORED_SHA=""
for _ in $(seq 1 30); do
    NGINX_RESTORED_SHA=$(nginx_cert_sha)
    [[ "$NGINX_RESTORED_SHA" == "$RELOAD_FAIL_SHA" ]] && break
    sleep 0.2
done
say "rollback cert: file=${RELOAD_FAIL_SHA:0:16} nginx=${NGINX_RESTORED_SHA:0:16}"
check "nginx stayed active and reloaded the restored certificate" test "$NGINX_RESTORED_SHA" = "$RELOAD_FAIL_SHA"
if probe /tmp/after-reload-failure.out; then ok "client carries traffic after the rejected renewal"; else bad "client carries traffic after the rejected renewal"; fi

## ------------------------------------------------------------- G4 failure
say "=== step 7: an unreachable CA must be reported, not hidden ==="
aging_cert 20
FAILED_SHA=$(cert_sha); FAILED_SERIAL=$(cert_serial)
"$BIN" --root / --lang en schedule install --container --interval 3600 \
    --cert-domain "$DOMAIN" --cert-webroot "$WEBROOT_REL" \
    --acme-directory "$DEADDIR" --acme-email "admin@$DOMAIN" >"$EV/logs/schedule-install-dead.log" 2>&1
check "the renewal window is reached again" bash -c "'$BIN' --root / --lang en xray cert renew --dry-run --domain '$DOMAIN' --webroot '$WEBROOT' --cert-out '$CERT' --key-out '$KEY' | grep -q state=due"
cap cert-renew-failed --cols 100 --rows 30 --lang en --inputs $'4\n6\n1\n0\n' --settle 90
check "the failed renewal kept the previous certificate" test "$(cert_sha)" = "$FAILED_SHA"
check "the failed renewal kept the previous serial" test "$(cert_serial)" = "$FAILED_SERIAL"
check "xray is still active after the failed renewal" systemctl is-active --quiet xray
check "the failure was recorded as an alert" test -s /etc/idleleo/alerts/cert-renew.json

"$BIN" --root / --lang en schedule install --container --interval 3600 \
    --cert-domain "$DOMAIN" --cert-webroot "$WEBROOT_REL" \
    --acme-directory "$DIRURL" --acme-email "admin@$DOMAIN" >"$EV/logs/schedule-install-restored.log" 2>&1
check "the ACME directory is restored" grep -q 'pebble:14000' /etc/idleleo/schedule/jobs.json

## --------------------------------------------- current Go ordinary menu cleanup
say "=== step 8: current Go certificate status and safe cleanup menu ==="
ACTIVE_CERT_SHA=$(sha256sum "$CERT" | awk '{print $1}')
ACTIVE_KEY_SHA=$(sha256sum "$KEY" | awk '{print $1}')
cap cert-status-after-renewal --cols 100 --rows 30 --lang en --inputs $'4\n1\n0\n0\n' --settle 5
check "current Go certificate status menu frame captured" test -s "$EV/pty/cert-status-after-renewal.pty.log"

ORPHAN_CERT=/etc/idleleo/cert/qa-orphan.crt
ORPHAN_KEY=/etc/idleleo/cert/qa-orphan.key
"$BIN" --root / --lang en xray cert issue --domain "$DOMAIN" --webroot "$WEBROOT" \
    --cert-out "$ORPHAN_CERT" --key-out "$ORPHAN_KEY" --directory "$DIRURL" \
    --ca-cert /tmp/pebble-root.pem --email "qa@$DOMAIN" --json > /tmp/orphan-issue.json
python3 - <<'PY'
import json
r=json.load(open('/tmp/orphan-issue.json'))
json.dump({k:r.get(k) for k in ('domain','issued','certificate','key','notAfter')},open('/evid/logs/orphan-issue-summary.json','w'),indent=2)
PY
check "second real HTTP-01 cert pair issued" test -s "$ORPHAN_CERT" -a -s "$ORPHAN_KEY"
check "ownership marker binds the orphan pair" grep -q 'qa-orphan.crt' /etc/idleleo/cert/.managed-by-idleleo
check "ownership marker binds the orphan key" grep -q 'qa-orphan.key' /etc/idleleo/cert/.managed-by-idleleo

"$BIN" --root / --lang en xray cert clear --container --dry-run --json --include-plan-sha256 >"$EV/logs/cleanup-plan-before-menu.json"
python3 - <<'PY'
import json
r=json.load(open('/evid/logs/cleanup-plan-before-menu.json'))
planned=r.get('planned',[])
deletes={x['path'] for x in planned if x.get('action')=='delete'}
want={'/etc/idleleo/cert/qa-orphan.crt','/etc/idleleo/cert/qa-orphan.key'}
assert deletes==want, f'unexpected delete plan: {deletes!r}'
for path in ('/etc/idleleo/cert/xray.crt','/etc/idleleo/cert/xray.key'):
 e=next((x for x in planned if x.get('path')==path),None)
 assert e and e.get('action')!='delete' and e.get('inUse') is True, f'live cert not explicitly kept: {e!r}'
assert r.get('planSha256'), 'missing plan digest'
print('plan_scope=expected; active_pair=kept_in_use; orphan_pair=delete; plan_sha256=present')
PY
plan_rc=$?
if [[ $plan_rc -ne 0 ]]; then bad "cleanup plan was unsafe or unexpected; apply was not attempted"; exit 42; fi
ORPHAN_CERT_SHA=$(sha256sum "$ORPHAN_CERT" | awk '{print $1}')
ORPHAN_KEY_SHA=$(sha256sum "$ORPHAN_KEY" | awk '{print $1}')
cap cert-cleanup-default-no --cols 100 --rows 30 --lang en --inputs $'4\n5\n0\n\n0\n0\n' --settle 5
check "default-No cleanup PTY frame captured" test -s "$EV/pty/cert-cleanup-default-no.pty.log"
check "default-No cleanup displayed planned removal" grep -Fq 'Planned for removal: /etc/idleleo/cert/qa-orphan.crt' "$EV/pty/cert-cleanup-default-no.pty.log"
check "default-No cleanup displayed cancellation" grep -Fq 'Cancelled' "$EV/pty/cert-cleanup-default-no.pty.log"
check "default-No menu confirmation preserves orphan certificate" test "$(sha256sum "$ORPHAN_CERT" | awk '{print $1}')" = "$ORPHAN_CERT_SHA"
check "default-No menu confirmation preserves orphan key" test "$(sha256sum "$ORPHAN_KEY" | awk '{print $1}')" = "$ORPHAN_KEY_SHA"
check "default-No menu confirmation preserves active certificate" test "$(sha256sum "$CERT" | awk '{print $1}')" = "$ACTIVE_CERT_SHA"
check "default-No menu confirmation preserves active key" test "$(sha256sum "$KEY" | awk '{print $1}')" = "$ACTIVE_KEY_SHA"

cap cert-cleanup-apply --cols 100 --rows 30 --lang en --inputs $'4\n5\n1\n\n0\n0\n' --settle 5
check "cleanup apply PTY frame captured" test -s "$EV/pty/cert-cleanup-apply.pty.log"
check "cleanup result reports two removed files" grep -Fq 'Certificate cleanup finished: removed 2 item(s)' "$EV/pty/cert-cleanup-apply.pty.log"
check "menu cleanup removed only orphan certificate" test ! -e "$ORPHAN_CERT"
check "menu cleanup removed only orphan key" test ! -e "$ORPHAN_KEY"
check "active certificate survived menu cleanup byte-identical" test "$(sha256sum "$CERT" | awk '{print $1}')" = "$ACTIVE_CERT_SHA"
check "active key survived menu cleanup byte-identical" test "$(sha256sum "$KEY" | awk '{print $1}')" = "$ACTIVE_KEY_SHA"
check "Xray remained active after menu cleanup" systemctl is-active --quiet xray
if probe /tmp/after-cert-cleanup.out; then ok "Reality client carries traffic after certificate cleanup"; else bad "Reality client carries traffic after certificate cleanup"; fi

cat >"$EV/summary.json" <<JSON
{"phase": "G", "pass": $PASS, "fail": $FAIL,
 "candidateSha256": "$(sha256sum "$BIN" | cut -d' ' -f1)",
 "domain": "$DOMAIN", "acmeDirectory": "$DIRURL",
 "oldCertificate": {"sha256": "$OLD_SHA", "serial": "$OLD_SERIAL", "issuer": "$OLD_ISSUER", "notAfter": "$OLD_NOTAFTER"},
 "newCertificate": {"sha256": "$NEW_SHA", "serial": "$NEW_SERIAL", "issuer": "$NEW_ISSUER", "notAfter": "$NEW_NOTAFTER"},
 "xrayRestartsBefore": "${RESTARTS_BEFORE:-}", "xrayRestartsAfter": "${RESTARTS_AFTER:-}"}
JSON
say "PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" -eq 0 ]]
