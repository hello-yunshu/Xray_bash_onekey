#!/usr/bin/env bash
set -euo pipefail
E=/evidence
BIN=/usr/local/bin/idleleo
DOMAIN=cert-qa.invalid
ACME_HOME=/root/.acme.sh
ACME_URL=https://pebble:14000/dir
ACME_CA=/test/certs/pebble.minica.pem
STEP=initialization
on_exit() {
  rc=$?
  if [[ $rc -ne 0 ]]; then
    printf 'failed_step=%s\nexit=%s\n' "$STEP" "$rc" >"$E/logs/failure-summary.txt"
    for log in /tmp/acme-register.log /tmp/acme-issue.log /tmp/acme-install.log /tmp/acme-bash-renew.log /tmp/acme-install-after-renew.log /tmp/go-renew.err; do
      [[ -f $log ]] || continue
      printf '\n[%s]\n' "${log##*/}" >>"$E/logs/failure-summary.txt"
      grep -Ei 'error|fail|invalid|unauthorized|problem|verify|challenge|timeout|denied|unsupported' "$log" | tail -20 | sed -E 's#https?://[^[:space:]<>"'"'"']+#<url>#g; s/"token"[[:space:]]*:[[:space:]]*"[^"]*"/"token":"<redacted>"/Ig; s/[A-Za-z0-9_-]{24,}/<opaque-id>/g; s/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+/<email>/g' >>"$E/logs/failure-summary.txt" || true
    done
    if [[ -f "$ACME_HOME/acme.sh.log" ]]; then
      printf '\n[acme-client-debug]\n' >>"$E/logs/failure-summary.txt"
      tail -100 "$ACME_HOME/acme.sh.log" | sed -E 's#https?://[^[:space:]<>\"'"'"']+#<url>#g; s/"token"[[:space:]]*:[[:space:]]*"[^"]*"/"token":"<redacted>"/Ig; s/[A-Za-z0-9_-]{24,}/<opaque-id>/g; s/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+/<email>/g; s/(account(key|url)?|kid|token|authorization)([^: =]*[: =])[^ ]+/\1\3<redacted>/Ig' >>"$E/logs/failure-summary.txt"
    fi
  fi
  return "$rc"
}
trap on_exit EXIT
mkdir -p "$E/logs" /etc/idleleo/cert /etc/idleleo/conf/xray /var/log/xray /var/www/acme/.well-known/acme-challenge /var/www/html /var/www/upstream
apt-get update >"$E/logs/apt-update.log" 2>&1
DEBIAN_FRONTEND=noninteractive apt-get install -y nginx curl >"$E/logs/packages.log" 2>&1
install -m0755 /seed/xray/xray /usr/local/bin/xray
install -m0755 /seed/go/idleleo /usr/local/bin/idleleo
install -m0755 /seed/go/idleleo-recover /usr/local/bin/idleleo-recover
cp -a /seed/bash/. /etc/idleleo/
getent group idleleo-nginx >/dev/null || groupadd --system idleleo-nginx
usermod -a -G idleleo-nginx www-data
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout /etc/idleleo/cert/xray.key -out /etc/idleleo/cert/xray.crt -subj "/CN=$DOMAIN" -addext "subjectAltName=DNS:$DOMAIN" >"$E/logs/openssl.log" 2>&1
chmod 0600 /etc/idleleo/cert/xray.key
cat >"/etc/idleleo/conf/install_config.json" <<JSON
{"shell_mode":"Nginx+ws+TLS","transport_mode":"onlyws","host":"$DOMAIN","ip_version":"4","network_mode":"ipv4","ipv4_address":"127.0.0.1","port":9443,"email":"qa-cert","tls":"TLS","net":"ws","ws_port":18080,"ws_path":"qa","serverNames":"$DOMAIN","shell_version":"3.3.6","xray_version":"26.11.9"}
JSON
chmod 0600 /etc/idleleo/conf/install_config.json
FIXTURE_UUID="$(python3 -c 'import uuid; print(uuid.uuid4())')"
cat >"/etc/idleleo/conf/xray/config.json" <<JSON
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
cat >/etc/nginx/sites-available/default <<'NGINX'
server {
    listen 80;
    listen 5002;
    server_name cert-qa.invalid;
    root /var/www/acme;
    location /.well-known/acme-challenge/ { try_files $uri =404; }
}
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
printf 'Xray TLS client reached the local HTTP origin\n' >/var/www/upstream/index.html
printf 'Nginx serves the active certificate\n' >/var/www/html/index.html
nginx -t >"$E/logs/nginx-before-acme.txt" 2>&1
systemctl daemon-reload
systemctl enable --now xray nginx >/dev/null
for _ in $(seq 1 60); do systemctl is-active --quiet xray && systemctl is-active --quiet nginx && break; sleep .25; done
systemctl is-active xray nginx >"$E/logs/services-before-acme.txt"
xray run -test -c /etc/idleleo/conf/xray/config.json >"$E/logs/xray-before-acme.txt" 2>&1

# Let the real certificate issuance register its acme.sh account, then renew it.
mkdir -p "$ACME_HOME"
STEP=download-acme-client
curl --fail --silent --show-error https://raw.githubusercontent.com/acmesh-official/acme.sh/3f3e0b45fe322fe075e1bf3608d039ce445b88a9/acme.sh -o "$ACME_HOME/acme.sh"
chmod 0700 "$ACME_HOME/acme.sh"
printf 'source_commit=3f3e0b45fe322fe075e1bf3608d039ce445b88a9\n' >"$E/logs/acme-sh-source.txt"
sha256sum "$ACME_HOME/acme.sh" | awk '{print $1}' >"$E/logs/acme-sh.sha256"
"$ACME_HOME/acme.sh" --version >"$E/logs/acme-sh.version"
STEP=acme-issue-certificate
"$ACME_HOME/acme.sh" --issue --home "$ACME_HOME" --server "$ACME_URL" --ca-bundle "$ACME_CA" -d "$DOMAIN" --webroot /var/www/acme --keylength ec-256 --force --debug 2 >/tmp/acme-issue.log 2>&1
STEP=acme-install-certificate
"$ACME_HOME/acme.sh" --install-cert --home "$ACME_HOME" -d "$DOMAIN" --ecc --key-file /etc/idleleo/cert/xray.key --fullchain-file /etc/idleleo/cert/xray.crt >/tmp/acme-install.log 2>&1
STEP=bash-force-renewal
"$ACME_HOME/acme.sh" --renew --home "$ACME_HOME" -d "$DOMAIN" --ecc --force --ca-bundle "$ACME_CA" >/tmp/acme-bash-renew.log 2>&1
STEP=acme-install-certificate
"$ACME_HOME/acme.sh" --install-cert --home "$ACME_HOME" -d "$DOMAIN" --ecc --key-file /etc/idleleo/cert/xray.key --fullchain-file /etc/idleleo/cert/xray.crt >/tmp/acme-install-after-renew.log 2>&1
systemctl reload nginx
chown -R root:idleleo-nginx /etc/idleleo/cert
chmod 0750 /etc/idleleo/cert
chmod 0640 /etc/idleleo/cert/xray.crt /etc/idleleo/cert/xray.key
openssl x509 -in /etc/idleleo/cert/xray.crt -noout -serial -issuer -dates >"$E/logs/bash-acme-renewed-cert.txt"

ln -sfn /etc/idleleo/install.sh /usr/bin/idleleo
mkdir -p /var/spool/cron/crontabs
cat >"/var/spool/cron/crontabs/root" <<CRON
17 3 * * * /usr/local/sbin/admin-health-check
HOME=/root
IDLELEO_ACME_HOME=$ACME_HOME
IDLELEO_ACME_DIRECTORY=$ACME_URL
IDLELEO_ACME_LEGACY=1
0 1 * * * /bin/bash /etc/idleleo/scripts/auto_update.sh >/dev/null 2>&1
0 4 * * * /bin/bash /etc/idleleo/scripts/ssl_update.sh >/dev/null 2>&1
CRON
chmod 0600 /var/spool/cron/crontabs/root
STEP=legacy-ssl-update
HOME=/root IDLELEO_ACME_HOME="$ACME_HOME" IDLELEO_ACME_DIRECTORY="$ACME_URL" IDLELEO_ACME_LEGACY=1 /bin/bash /etc/idleleo/scripts/ssl_update.sh >"$E/logs/bash-ssl-update.stdout" 2>"$E/logs/bash-ssl-update.stderr"
openssl x509 -in /etc/idleleo/cert/xray.crt -noout -serial -issuer -dates >"$E/logs/bash-writer-cert.txt"
curl --fail --silent --show-error --cacert "$ACME_CA" https://pebble:15000/roots/0 -o "$E/logs/pebble-root.pem"
openssl x509 -in "$E/logs/pebble-root.pem" -noout -subject -fingerprint -sha256 >"$E/logs/pebble-root-summary.txt"
cp "$E/logs/pebble-root.pem" /usr/local/share/ca-certificates/pebble-root.crt
update-ca-certificates >"$E/logs/trust-update.txt" 2>&1
sha256sum /root/.acme.sh/ca/pebble/dir/account.key /etc/idleleo/cert/xray.crt /etc/idleleo/cert/xray.key >"$E/logs/bash-source-hashes.txt"
sha256sum /var/spool/cron/crontabs/root >"$E/logs/cron-before.sha256"
systemctl is-active xray nginx >"$E/logs/services-before-bridge.txt"
tls_probe() {
  local label=$1 attempts=0
  for attempt in $(seq 1 30); do
    attempts=$attempt
    if curl --fail --silent --show-error --cacert "$E/logs/pebble-root.pem" --resolve "$DOMAIN:9443:127.0.0.1" -o "$E/logs/${label}-body.txt" -w 'httpStatus=%{http_code}\nsslVerify=%{ssl_verify_result}\n' "https://$DOMAIN:9443/" >"$E/logs/${label}.txt" 2>"$E/logs/${label}-curl.err"; then
      printf 'attempts=%s\n' "$attempts" >"$E/logs/${label}-attempts.txt"
      grep -qx 'httpStatus=200' "$E/logs/${label}.txt"
      grep -qx 'sslVerify=0' "$E/logs/${label}.txt"
      return 0
    fi
    if [[ $attempt -eq 1 ]]; then cp "$E/logs/${label}-curl.err" "$E/logs/${label}-first-error.txt"; fi
    sleep .5
  done
  printf 'attempts=%s\n' "$attempts" >"$E/logs/${label}-attempts.txt"
  return 1
}
tls_probe tls-before

STEP=bridge-audit
set +e
"$BIN" --root / --lang en bridge audit --json >"$E/logs/bridge-audit.json"
AUDIT_RC=$?
set -e
printf 'bridge_audit_exit=%s\n' "$AUDIT_RC" >"$E/logs/bridge-audit-exit.txt"
python3 - "$E/logs/bridge-audit.json" <<'PY'
import json,sys
report=json.load(open(sys.argv[1],encoding='utf-8'))
inventory=report['certRenewalInventory']
assert inventory['inventoryComplete'] and inventory['domain']=='cert-qa.invalid' and not inventory['blockers'], inventory
assert report['verdict'] in ('convertible','needs-fix'), report['verdict']
print('inventory=PASS domain=PASS blockers=0 audit_verdict='+report['verdict'])
PY
[[ "$AUDIT_RC" == 0 || "$AUDIT_RC" == 1 ]]
"$BIN" --root / --lang en bridge prepare --candidate "$BIN" --recovery /usr/local/bin/idleleo-recover --container --json >"$E/logs/bridge-prepare.json"
"$BIN" --root / --lang en bridge validate --xray /usr/local/bin/xray --nginx /usr/sbin/nginx --container --json >"$E/logs/bridge-validate.json"
STEP=bridge-activate
"$BIN" --root / --lang en bridge activate --container --json >"$E/logs/bridge-activate.json"
python3 - "$E/logs/bridge-activate.json" <<'PY'
import json,sys
x=json.load(open(sys.argv[1],encoding='utf-8'))
assert x['certRenewalWriterHandedOff'] is True, x
assert not any('ssl_update.sh' in s for s in x['retainedCronLines']), x
print('go_writer_handoff=PASS bash_ssl_cron_removed=PASS')
PY
! grep -q 'ssl_update.sh' /var/spool/cron/crontabs/root
grep -q 'auto_update.sh' /var/spool/cron/crontabs/root
grep -q 'admin-health-check' /var/spool/cron/crontabs/root
sha256sum /var/spool/cron/crontabs/root >"$E/logs/cron-after.sha256"
"$BIN" --root / --lang en xray cert status --json >"$E/logs/cert-status-after-handoff.json"
python3 - "$E/logs/cert-status-after-handoff.json" <<'PY'
import json,sys
x=json.load(open(sys.argv[1],encoding='utf-8'))['renewal']
assert x['jobEnabled'] is True, x
print('native_cert_renew_job=enabled')
PY
python3 - <<'PY' >"$E/logs/account-import-assertion.txt"
import hashlib,json
h=lambda b: hashlib.sha256(b).hexdigest()
src='/root/.acme.sh/ca/pebble/dir/account.key'; dst='/etc/idleleo/acme/acme/account.key'
ca='/root/.acme.sh/ca/pebble/dir/ca.conf'; state='/etc/idleleo/acme/acme/account.json'
source_key=open(src,'rb').read(); assert h(source_key)==h(open(dst,'rb').read())
kid=next(x.split('=',1)[1].strip().strip("'\"") for x in open(ca,encoding='utf-8') if x.startswith('ACCOUNT_URL='))
assert json.load(open(state,encoding='utf-8'))['accounts']['https://pebble:14000/dir']==kid
print('source_key_matches_go_key=PASS'); print('source_account_url_matches_go_state=PASS')
print('account_key_sha256='+h(source_key)); print('account_url_sha256='+h(kid.encode()))
PY
openssl x509 -in /etc/idleleo/cert/xray.crt -noout -serial -fingerprint -sha256 >"$E/logs/cert-before-go.txt"

# Force a real Go ACME renewal with the imported key and account URL.
STEP=go-force-renewal
"$BIN" --root / --lang en xray cert renew --domain "$DOMAIN" --webroot /var/www/acme --cert-out /etc/idleleo/cert/xray.crt --key-out /etc/idleleo/cert/xray.key --directory "$ACME_URL" --ca-cert "$ACME_CA" --account-dir /etc/idleleo/acme/acme --force --cert-group idleleo-nginx --reload-command 'systemctl reload nginx && systemctl restart xray' --json >/tmp/go-renew.json 2>/tmp/go-renew.err
python3 - <<'PY'
import json
r=json.load(open('/tmp/go-renew.json',encoding='utf-8'))
kid=next(x.split('=',1)[1].strip().strip("'\"") for x in open('/root/.acme.sh/ca/pebble/dir/ca.conf',encoding='utf-8') if x.startswith('ACCOUNT_URL='))
assert r.get('accountUrl')==kid and r.get('issued') and r.get('reloaded'), r
r.pop('accountUrl',None); r.pop('orderUrl',None); r['accountUrlMatchesLegacy']=True
open('/evidence/logs/go-renew-result.redacted.json','w',encoding='utf-8').write(json.dumps(r,indent=2)+'\n')
print('go_account_url_matches_legacy=PASS')
PY
printf 'renew_exit=0\n' >"$E/logs/go-renew-exit.txt"
openssl x509 -in /etc/idleleo/cert/xray.crt -noout -serial -fingerprint -sha256 >"$E/logs/cert-after-go.txt"
! diff -q "$E/logs/cert-before-go.txt" "$E/logs/cert-after-go.txt" >/dev/null
tls_probe tls-after
xray run -test -c /etc/idleleo/conf/xray/config.json >"$E/logs/xray-after.txt" 2>&1
nginx -t >"$E/logs/nginx-after.txt" 2>&1
systemctl is-active xray nginx >"$E/logs/services-after-go.txt"
CERT_PIN="$(openssl x509 -in /etc/idleleo/cert/xray.crt -outform DER | sha256sum | cut -d' ' -f1)"
export CERT_PIN DOMAIN FIXTURE_UUID
python3 - <<'PY'
import json,os
x={'log':{'loglevel':'warning'},'inbounds':[{'listen':'127.0.0.1','port':10809,'protocol':'socks','settings':{'udp':False}}],
 'outbounds':[{'protocol':'vless','settings':{'vnext':[{'address':'127.0.0.1','port':9443,'users':[{'id':os.environ['FIXTURE_UUID'],'encryption':'none'}]}]},
 'streamSettings':{'network':'ws','security':'tls','tlsSettings':{'serverName':os.environ['DOMAIN'],'pinnedPeerCertSha256':os.environ['CERT_PIN']},'wsSettings':{'path':'/ws','host':os.environ['DOMAIN']}}},{'protocol':'freedom'}]}
json.dump(x,open('/tmp/xray-client-after-go.json','w'))
PY
python3 -m http.server 8080 --bind 127.0.0.1 --directory /var/www/upstream >"$E/logs/upstream-after.log" 2>&1 & UP_PID=$!
xray run -test -c /tmp/xray-client-after-go.json >"$E/logs/xray-client-config-test.txt" 2>&1
xray run -c /tmp/xray-client-after-go.json >"$E/logs/xray-client-after.log" 2>&1 & CLIENT_PID=$!
for _ in $(seq 1 60); do ss -ltn 2>/dev/null | grep -q ':10809 ' && break; sleep .25; done
curl --fail --silent --show-error --proxy socks5h://127.0.0.1:10809 -o "$E/logs/xray-client-body.txt" -w 'curlExit=0\nhttpStatus=%{http_code}\nbytes=%{size_download}\n' http://127.0.0.1:8080/ >"$E/logs/xray-client-probe.txt"
grep -qx 'httpStatus=200' "$E/logs/xray-client-probe.txt"
kill "$CLIENT_PID" "$UP_PID" 2>/dev/null || true
wait "$CLIENT_PID" "$UP_PID" 2>/dev/null || true
systemctl is-active xray nginx >"$E/logs/services-final.txt"
