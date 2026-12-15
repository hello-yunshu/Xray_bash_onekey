#!/usr/bin/env bash
set -euo pipefail
E=/evidence
BIN=/usr/local/bin/idleleo
mkdir -p "$E/logs" "$E/pty" /etc/idleleo/cert /etc/idleleo/conf/xray /etc/idleleo/info /var/log/xray
apt-get update >"$E/logs/apt-update.log" 2>&1
DEBIAN_FRONTEND=noninteractive apt-get install -y nginx >"$E/logs/nginx-install.log" 2>&1
install -m0755 /seed/xray/xray /usr/local/bin/xray
install -m0755 /seed/go/idleleo /usr/local/bin/idleleo
install -m0755 /seed/go/idleleo-recover /usr/local/bin/idleleo-recover
cp -a /seed/bash/. /etc/idleleo/
mkdir -p /etc/idleleo/tmp
openssl req -x509 -newkey rsa:2048 -nodes -days 90 \
  -keyout /etc/idleleo/cert/qa-ca.key -out /etc/idleleo/cert/qa-ca.crt \
  -subj /CN=Idleleo-QA-Root -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  >"$E/logs/openssl-cert-generation.log" 2>&1
openssl req -new -newkey rsa:2048 -nodes \
  -keyout /etc/idleleo/cert/xray.key -out /tmp/cert-qa.csr \
  -subj /CN=cert-qa.invalid >>"$E/logs/openssl-cert-generation.log" 2>&1
cat >/tmp/cert-qa.ext <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:cert-qa.invalid
EXT
openssl x509 -req -in /tmp/cert-qa.csr -CA /etc/idleleo/cert/qa-ca.crt \
  -CAkey /etc/idleleo/cert/qa-ca.key -CAcreateserial -out /etc/idleleo/cert/xray.crt \
  -days 90 -sha256 -extfile /tmp/cert-qa.ext >>"$E/logs/openssl-cert-generation.log" 2>&1
rm -f /etc/idleleo/cert/qa-ca.key /etc/idleleo/cert/qa-ca.srl /tmp/cert-qa.csr /tmp/cert-qa.ext
chmod 0644 /etc/idleleo/cert/qa-ca.crt
chmod 0600 /etc/idleleo/cert/xray.key
openssl x509 -in /etc/idleleo/cert/xray.crt -noout -subject -issuer -dates >"$E/logs/cert-facts.log"
cat >/etc/idleleo/conf/install_config.json <<'JSON'
{"shell_mode":"Nginx+ws+TLS","transport_mode":"onlyws","host":"cert-qa.invalid","ip_version":"4","network_mode":"ipv4","ipv4_address":"127.0.0.1","port":9443,"email":"qa-cert","tls":"TLS","net":"ws","ws_port":18080,"ws_path":"qa","serverNames":"cert-qa.invalid","shell_version":"3.3.6","xray_version":"26.11.9"}
JSON
chmod 0600 /etc/idleleo/conf/install_config.json
ACME_FIXTURE_DIR="$HOME/.acme.sh/cert-qa.invalid_ecc"
mkdir -p "$ACME_FIXTURE_DIR"
cp /etc/idleleo/cert/xray.crt "$ACME_FIXTURE_DIR/cert-qa.invalid.cer"
cp /etc/idleleo/cert/xray.key "$ACME_FIXTURE_DIR/cert-qa.invalid.key"
chmod 0600 "$ACME_FIXTURE_DIR/cert-qa.invalid.key"
FIXTURE_UUID="$(python3 -c 'import uuid; print(uuid.uuid4())')"
cat >/etc/idleleo/conf/xray/config.json <<JSON
{"log":{"loglevel":"warning","error":"/var/log/xray/error.log"},"inbounds":[{"listen":"127.0.0.1","port":18080,"protocol":"vless","settings":{"clients":[{"id":"$FIXTURE_UUID","email":"qa-cert"}],"decryption":"none"},"streamSettings":{"network":"ws","wsSettings":{"path":"/ws"}}}],"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":"8080"}]}}]}
JSON
chmod 0600 /etc/idleleo/conf/xray/config.json
cat >/etc/systemd/system/xray.service <<'UNIT'
[Unit]
Description=Xray Service
After=network.target
[Service]
User=root
ExecStart=/usr/local/bin/xray run -config /etc/idleleo/conf/xray/config.json
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now xray.service >/dev/null
for _ in $(seq 1 40); do systemctl is-active --quiet xray && break; sleep .25; done
systemctl is-active xray >"$E/logs/xray-active.log"
/usr/local/bin/xray run -test -c /etc/idleleo/conf/xray/config.json >"$E/logs/xray-config-test.log" 2>&1
mkdir -p /var/www/html
printf 'certificate fixture served by Nginx\n' >/var/www/html/index.html
cp /etc/idleleo/cert/qa-ca.crt /usr/local/share/ca-certificates/idleleo-cert-qa-root.crt
update-ca-certificates >"$E/logs/trust-store-update.log" 2>&1
cat >/etc/nginx/sites-available/default <<'NGINX'
server {
    listen 127.0.0.1:9443 ssl;
    server_name cert-qa.invalid;
    ssl_certificate /etc/idleleo/cert/xray.crt;
    ssl_certificate_key /etc/idleleo/cert/xray.key;
    root /var/www/html;
    location /ws {
        proxy_pass http://127.0.0.1:18080;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
    }
    location / { try_files $uri $uri/ =404; }
}
NGINX
nginx -t >"$E/logs/nginx-config-test.log" 2>&1
systemctl enable --now nginx.service >/dev/null
for _ in $(seq 1 40); do systemctl is-active --quiet nginx && break; sleep .25; done
systemctl is-active nginx >"$E/logs/nginx-active.log"
curl --fail --silent --show-error --cacert /etc/idleleo/cert/qa-ca.crt \
  --resolve cert-qa.invalid:9443:127.0.0.1 \
  -o "$E/logs/https-body.txt" -w 'curlExit=0\nhttpStatus=%{http_code}\nsslVerify=%{ssl_verify_result}\n' \
  https://cert-qa.invalid:9443/ >"$E/logs/tls-client-probe.txt"
grep -qx 'httpStatus=200' "$E/logs/tls-client-probe.txt"
grep -qx 'sslVerify=0' "$E/logs/tls-client-probe.txt"
mkdir -p /var/www/upstream
printf 'Xray TLS client reached the local HTTP origin\n' >/var/www/upstream/index.html
python3 -m http.server 8080 --bind 127.0.0.1 --directory /var/www/upstream \
  >"$E/logs/upstream-http.log" 2>&1 &
UPSTREAM_PID=$!
sleep 0.5
CERT_PIN="$(openssl x509 -in /etc/idleleo/cert/xray.crt -outform DER | sha256sum | cut -d' ' -f1)"
export CERT_PIN
printf '127.0.0.1 cert-qa.invalid\n' >>/etc/hosts
python3 - <<'PY'
import json, os
with open('/etc/idleleo/conf/xray/config.json', encoding='utf-8') as f:
    server = json.load(f)
user_id = server['inbounds'][0]['settings']['clients'][0]['id']
client = {
    'log': {'loglevel': 'warning'},
    'inbounds': [{'listen': '127.0.0.1', 'port': 10809, 'protocol': 'socks', 'settings': {'udp': False}}],
    'outbounds': [{
        'protocol': 'vless',
        'settings': {'vnext': [{'address': 'cert-qa.invalid', 'port': 9443, 'users': [{'id': user_id, 'encryption': 'none'}]}]},
        'streamSettings': {
            'network': 'ws', 'security': 'tls',
            'tlsSettings': {'serverName': 'cert-qa.invalid', 'pinnedPeerCertSha256': os.environ['CERT_PIN']},
            'wsSettings': {'path': '/ws', 'host': 'cert-qa.invalid'},
        },
    }, {'protocol': 'freedom'}],
}
with open('/tmp/xray-client-qa.json', 'w', encoding='utf-8') as f:
    json.dump(client, f)
PY
/usr/local/bin/xray run -test -c /tmp/xray-client-qa.json >"$E/logs/xray-client-config-test.log" 2>&1
/usr/local/bin/xray run -c /tmp/xray-client-qa.json >"$E/logs/xray-client.log" 2>&1 &
CLIENT_PID=$!
for _ in $(seq 1 40); do
  ss -ltn 2>/dev/null | grep -q ':10809 ' && break
  sleep 0.25
done
curl --fail --silent --show-error --proxy socks5h://127.0.0.1:10809 \
  -o "$E/logs/xray-tls-client-body.txt" \
  -w 'curlExit=0\nhttpStatus=%{http_code}\nbytes=%{size_download}\n' \
  http://127.0.0.1:8080/ >"$E/logs/xray-tls-client-probe.txt"
grep -qx 'httpStatus=200' "$E/logs/xray-tls-client-probe.txt"
kill "$CLIENT_PID" 2>/dev/null || true
wait "$CLIENT_PID" 2>/dev/null || true
kill "$UPSTREAM_PID" 2>/dev/null || true
wait "$UPSTREAM_PID" 2>/dev/null || true
cat >/usr/local/bin/bash-menu-test <<'MENU'
#!/usr/bin/env bash
_TEST_MODE=1
source /etc/idleleo/install.sh
init_package_manager
init_language offline
judge_mode
check_program
read_version || exit 1
check_xray_local_connect
harden_config_permissions_if_needed || exit 1
menu
MENU
chmod 0755 /usr/local/bin/bash-menu-test
python3 /final-e2e/pty_capture.py --side bash --out "$E/pty/bash-cert-status.pty.log"
ln -sfn /etc/idleleo/install.sh /usr/bin/idleleo
mkdir -p /var/spool/cron/crontabs
cat >/var/spool/cron/crontabs/root <<'CRON'
# Unrelated administrator entry preserved by the test.
17 3 * * * /usr/local/sbin/admin-health-check
0 1 * * * bash /etc/idleleo/scripts/auto_update.sh >/dev/null 2>&1
0 4 * * * bash /etc/idleleo/scripts/ssl_update.sh >/dev/null 2>&1
CRON
chmod 0600 /var/spool/cron/crontabs/root
sha256sum /var/spool/cron/crontabs/root >"$E/logs/cron-before.sha256"
sha256sum /etc/idleleo/cert/xray.crt /etc/idleleo/cert/xray.key >"$E/logs/cert-pair-before.sha256"
systemctl is-active xray nginx >"$E/logs/services-before-bridge.txt"
curl --fail --silent --show-error --cacert /etc/idleleo/cert/qa-ca.crt \
  --resolve cert-qa.invalid:9443:127.0.0.1 -o "$E/logs/https-body-before.txt" \
  -w 'curlExit=0\nhttpStatus=%{http_code}\nsslVerify=%{ssl_verify_result}\n' \
  https://cert-qa.invalid:9443/ >"$E/logs/tls-client-before.txt"
grep -qx 'httpStatus=200' "$E/logs/tls-client-before.txt"
grep -qx 'sslVerify=0' "$E/logs/tls-client-before.txt"

"$BIN" --root / --lang en bridge audit --json >"$E/logs/bridge-audit.json"
set +e
"$BIN" --root / --lang en bridge prepare --candidate /usr/local/bin/idleleo \
  --recovery /usr/local/bin/idleleo-recover --container --json >"$E/logs/bridge-prepare.json" 2>"$E/logs/bridge-prepare.err"
PREPARE_RC=$?
set -e
printf 'prepare_exit=%s\n' "$PREPARE_RC" >"$E/logs/bridge-prepare-exit.txt"
if [[ "$PREPARE_RC" != 0 ]]; then exit "$PREPARE_RC"; fi
"$BIN" --root / --lang en bridge validate --xray /usr/local/bin/xray \
  --nginx /usr/sbin/nginx --container --json >"$E/logs/bridge-validate.json"
"$BIN" --root / --lang en bridge activate --container --json >"$E/logs/bridge-activate.json"
stat -c "mode=%a uid=%u gid=%g" /etc/idleleo/cert/xray.key >"$E/logs/key-mode-after-bridge.txt"
test "$(stat -c "%a" /etc/idleleo/cert/xray.key)" = "600"
"$BIN" --root / --lang en bridge status --json >"$E/logs/bridge-status.json"

python3 /final-e2e/capture_go_menu.py status "$E/pty/go-cert-status.pty.log"
python3 /final-e2e/capture_go_menu.py cleanup "$E/pty/go-cert-cleanup.pty.log"
"$BIN" --root / --lang en xray cert status --json >"$E/logs/go-cert-status.json"
"$BIN" --root / --lang en xray cert clear --dry-run --json --include-plan-sha256 >"$E/logs/go-cert-cleanup-plan.json"

sha256sum /var/spool/cron/crontabs/root >"$E/logs/cron-after.sha256"
sha256sum /etc/idleleo/cert/xray.crt /etc/idleleo/cert/xray.key >"$E/logs/cert-pair-after.sha256"
diff -u "$E/logs/cron-before.sha256" "$E/logs/cron-after.sha256"
diff -u "$E/logs/cert-pair-before.sha256" "$E/logs/cert-pair-after.sha256"
systemctl is-active xray nginx >"$E/logs/services-after-bridge.txt"
/usr/local/bin/xray run -test -c /etc/idleleo/conf/xray/config.json >"$E/logs/xray-config-after-bridge.txt" 2>&1
nginx -t >"$E/logs/nginx-config-after-bridge.txt" 2>&1
curl --fail --silent --show-error --cacert /etc/idleleo/cert/qa-ca.crt \
  --resolve cert-qa.invalid:9443:127.0.0.1 -o "$E/logs/https-body-after.txt" \
  -w 'curlExit=0\nhttpStatus=%{http_code}\nsslVerify=%{ssl_verify_result}\n' \
  https://cert-qa.invalid:9443/ >"$E/logs/tls-client-after.txt"
grep -qx 'httpStatus=200' "$E/logs/tls-client-after.txt"
grep -qx 'sslVerify=0' "$E/logs/tls-client-after.txt"

python3 -m http.server 8080 --bind 127.0.0.1 --directory /var/www/upstream \
  >"$E/logs/upstream-http-after.log" 2>&1 &
UPSTREAM_PID=$!
sleep 0.5
/usr/local/bin/xray run -c /tmp/xray-client-qa.json >"$E/logs/xray-client-after.log" 2>&1 &
CLIENT_PID=$!
for _ in $(seq 1 40); do ss -ltn 2>/dev/null | grep -q ':10809 ' && break; sleep 0.25; done
curl --fail --silent --show-error --proxy socks5h://127.0.0.1:10809 \
  -o "$E/logs/xray-tls-client-body-after.txt" \
  -w 'curlExit=0\nhttpStatus=%{http_code}\nbytes=%{size_download}\n' \
  http://127.0.0.1:8080/ >"$E/logs/xray-tls-client-after.txt"
grep -qx 'httpStatus=200' "$E/logs/xray-tls-client-after.txt"
kill "$CLIENT_PID" "$UPSTREAM_PID" 2>/dev/null || true
wait "$CLIENT_PID" "$UPSTREAM_PID" 2>/dev/null || true
tail -n 20 /var/log/nginx/access.log >"$E/logs/nginx-access-after.log"
systemctl is-active xray nginx >"$E/logs/services-after-menu.txt"

# Round21: on this Bash-installed, Bridge-activated root, issue a separate
# disposable Go-owned certificate, verify the manager-created marker, then
# delete only that unused pair through the normal Go menu.
export EVIDENCE_DIR="$E"
mkdir -p /var/www/round21-challenge/.well-known/acme-challenge
python3 -m http.server 5002 --bind 0.0.0.0 --directory /var/www/round21-challenge \
  >"$E/logs/acme-webroot-http.log" 2>&1 &
ACME_HTTP_PID=$!
for _ in $(seq 1 40); do
  curl --silent --output /dev/null http://127.0.0.1:5002/ && break
  sleep .25
done
mkdir -p /etc/idleleo/cert/round21-orphan
set +e
"$BIN" --root / --lang en xray cert issue \
  --domain acme.local --webroot /var/www/round21-challenge \
  --cert-out /etc/idleleo/cert/round21-orphan/fullchain.pem \
  --key-out /etc/idleleo/cert/round21-orphan/key.pem \
  --directory https://pebble:14000/dir --ca-cert /test/certs/pebble.minica.pem \
  --account-dir /tmp/round21-acme-account --account-key /tmp/round21-acme-account/account.key \
  --state /tmp/round21-acme-account/account.json --json \
  >"$E/logs/go-cert-issue.json" 2>"$E/logs/go-cert-issue.err"
ISSUE_RC=$?
set -e
printf 'go_cert_issue_exit=%s\n' "$ISSUE_RC" >"$E/logs/go-cert-issue.exit"
if [[ "$ISSUE_RC" != 0 ]]; then exit "$ISSUE_RC"; fi
if [[ ! -s /etc/idleleo/cert/round21-orphan/.managed-by-idleleo ]]; then
  echo 'ownership_marker_missing=1' >"$E/logs/issue-assertion.txt"; exit 1
fi
cp /etc/idleleo/cert/round21-orphan/.managed-by-idleleo "$E/logs/manager-created-ownership-marker.txt"
sha256sum /etc/idleleo/cert/round21-orphan/fullchain.pem /etc/idleleo/cert/round21-orphan/key.pem \
  /etc/idleleo/cert/round21-orphan/.managed-by-idleleo >"$E/logs/orphan-before.sha256"
openssl x509 -in /etc/idleleo/cert/round21-orphan/fullchain.pem -noout -subject -issuer -serial -dates \
  >"$E/logs/orphan-cert-facts.txt"
"$BIN" --root / --lang en xray cert clear --dry-run --json --include-plan-sha256 \
  >"$E/logs/orphan-cleanup-preview.json"
python3 - "$E/logs/orphan-cleanup-preview.json" <<'PY'
import json,sys
x=json.load(open(sys.argv[1]))
target='/etc/idleleo/cert/round21-orphan'
rows=[r for r in x['planned'] if r.get('path')==target]
assert len(rows)==1, rows
r=rows[0]
assert r.get('action')=='delete' and r.get('owner')=='project' and not r.get('inUse'), r
assert x.get('dryRun') is True and x.get('planSha256'), x
print('preview_assertion=PASS target=Go-owned orphan action=delete inUse=false')
PY
# Renewal-handoff assessment only: collect state; do not install a job, invoke
# renew, remove cron, alter ownership records, or remove the external acme.sh fixture.
"$BIN" --root / --lang en schedule status --json >"$E/logs/schedule-status-before-delete.json" 2>"$E/logs/schedule-status-before-delete.err" || true
"$BIN" --root / --lang en bridge status --json >"$E/logs/bridge-status-round21.json"
"$BIN" --root / --lang en xray cert status --json >"$E/logs/cert-status-round21.json"
sha256sum /var/spool/cron/crontabs/root >"$E/logs/cron-before-round21.sha256"
# Keep a live, legal Xray-over-WS client and direct TLS client active across the deletion.
python3 -m http.server 8080 --bind 127.0.0.1 --directory /var/www/upstream \
  >"$E/logs/upstream-http-round21.log" 2>&1 &
UPSTREAM_PID=$!
sleep .4
/usr/local/bin/xray run -c /tmp/xray-client-qa.json >"$E/logs/xray-client-round21.log" 2>&1 &
CLIENT_PID=$!
for _ in $(seq 1 40); do ss -ltn 2>/dev/null | grep -q ':10809 ' && break; sleep .25; done
systemctl is-active xray nginx >"$E/logs/services-preconfirm.txt"
nginx -t >"$E/logs/nginx-test-preconfirm.txt" 2>&1
/usr/local/bin/xray run -test -c /etc/idleleo/conf/xray/config.json >"$E/logs/xray-test-preconfirm.txt" 2>&1
curl --fail --silent --show-error --cacert /etc/idleleo/cert/qa-ca.crt \
  --resolve cert-qa.invalid:9443:127.0.0.1 -o "$E/logs/https-preconfirm-body.txt" \
  -w 'curlExit=0\nhttpStatus=%{http_code}\nsslVerify=%{ssl_verify_result}\n' \
  https://cert-qa.invalid:9443/ >"$E/logs/https-preconfirm.txt"
curl --fail --silent --show-error --proxy socks5h://127.0.0.1:10809 \
  -o "$E/logs/xray-client-preconfirm-body.txt" \
  -w 'curlExit=0\nhttpStatus=%{http_code}\nbytes=%{size_download}\n' \
  http://127.0.0.1:8080/ >"$E/logs/xray-client-preconfirm.txt"
python3 /final-e2e/menu_confirm_delete.py
if [[ -e /etc/idleleo/cert/round21-orphan ]]; then echo 'orphan_still_exists=1' >"$E/logs/delete-assertion.txt"; exit 1; fi
printf 'orphan_directory_absent=1\n' >"$E/logs/delete-assertion.txt"
"$BIN" --root / --lang en xray cert clear --dry-run --json --include-plan-sha256 \
  >"$E/logs/orphan-cleanup-after.json"
python3 - "$E/logs/orphan-cleanup-after.json" <<'PY'
import json,sys
x=json.load(open(sys.argv[1]))
assert not any('/etc/idleleo/cert/round21-orphan' in r.get('path','') for r in x.get('planned',[])), x
print('post_delete_preview=PASS orphan absent from cleanup plan')
PY
curl --fail --silent --show-error --cacert /etc/idleleo/cert/qa-ca.crt \
  --resolve cert-qa.invalid:9443:127.0.0.1 -o "$E/logs/https-postdelete-body.txt" \
  -w 'curlExit=0\nhttpStatus=%{http_code}\nsslVerify=%{ssl_verify_result}\n' \
  https://cert-qa.invalid:9443/ >"$E/logs/https-postdelete.txt"
curl --fail --silent --show-error --proxy socks5h://127.0.0.1:10809 \
  -o "$E/logs/xray-client-postdelete-body.txt" \
  -w 'curlExit=0\nhttpStatus=%{http_code}\nbytes=%{size_download}\n' \
  http://127.0.0.1:8080/ >"$E/logs/xray-client-postdelete.txt"
grep -qx 'httpStatus=200' "$E/logs/https-postdelete.txt"
grep -qx 'sslVerify=0' "$E/logs/https-postdelete.txt"
grep -qx 'httpStatus=200' "$E/logs/xray-client-postdelete.txt"
systemctl is-active xray nginx >"$E/logs/services-postdelete.txt"
sha256sum /etc/idleleo/cert/xray.crt /etc/idleleo/cert/xray.key >"$E/logs/active-cert-after-round21.sha256"
diff -u "$E/logs/cert-pair-before.sha256" "$E/logs/active-cert-after-round21.sha256"
sha256sum /var/spool/cron/crontabs/root >"$E/logs/cron-after-round21.sha256"
diff -u "$E/logs/cron-before-round21.sha256" "$E/logs/cron-after-round21.sha256"
kill "$CLIENT_PID" "$UPSTREAM_PID" "$ACME_HTTP_PID" 2>/dev/null || true
wait "$CLIENT_PID" "$UPSTREAM_PID" "$ACME_HTTP_PID" 2>/dev/null || true
cat >"$E/logs/round21-result.txt" <<'RESULT'
issue=Go CLI xray cert issue on a Bash-installed root migrated by current Go candidate
ownership=Go-created content-bound .managed-by-idleleo marker
cleanup=ordinary Go menu preview; pre-confirm safety check; explicit Continue; actual removed=1
postdelete=orphan absent; active certificate unchanged; Xray/Nginx/client/TLS remain healthy
cron=before/after SHA-256 unchanged
renewal-handoff=NOT RUN: Bash writer remains, Go cert task/domain not safely handed off
RESULT
