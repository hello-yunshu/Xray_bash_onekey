#!/usr/bin/env bash
set -euo pipefail
E=/evidence/bash
XRAY=/usr/local/bin/xray
mkdir -p /var/www/upstream
printf 'Bash renewed certificate served through Xray TLS and Nginx WebSocket.\n' >/var/www/upstream/index.html
python3 -m http.server 8080 --bind 127.0.0.1 --directory /var/www/upstream >"$E/logs/upstream-http.log" 2>&1 &
ORIGIN_PID=$!
trap 'kill "$ORIGIN_PID" 2>/dev/null || true' EXIT
sed -i '\|access_log /var/log/nginx/access.log;|d' /etc/nginx/sites-available/default
sed -i '/server_name node.local;/a\ access_log /var/log/nginx/access.log;' /etc/nginx/sites-available/default
nginx -t >"$E/logs/nginx-config-ws.log" 2>&1
systemctl reload nginx
grep -q '^127\.0\.0\.1 node\.local$' /etc/hosts || printf '127.0.0.1 node.local\n' >>/etc/hosts
python3 - <<'PY'
import json
p='/etc/idleleo/conf/xray/config.json'
cfg=json.load(open(p))
cfg['outbounds'][0].setdefault('settings', {})['finalRules']=[{'action':'allow','network':'tcp','ip':['127.0.0.1/32'],'port':'8080'}]
json.dump(cfg,open(p,'w'))
PY
/usr/local/bin/xray run -test -c /etc/idleleo/conf/xray/config.json >"$E/logs/xray-config-data-plane-test.log" 2>&1
systemctl restart xray
UUID=$(python3 -c 'import json; print(json.load(open("/etc/idleleo/conf/xray/config.json"))["inbounds"][0]["settings"]["clients"][0]["id"])')
CERT_PIN=$(openssl x509 -in /etc/idleleo/cert/xray.crt -outform DER | sha256sum | cut -d' ' -f1)
cat >/tmp/xray-bash-qa-client.json <<JSON
{"log":{"loglevel":"warning"},"inbounds":[{"listen":"127.0.0.1","port":10809,"protocol":"socks","settings":{"udp":false}}],"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"node.local","port":443,"users":[{"id":"$UUID","encryption":"none"}]}]},"streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"node.local","pinnedPeerCertSha256":"$CERT_PIN"},"wsSettings":{"path":"/ws","headers":{"Host":"node.local"}}}}]}
JSON
"$XRAY" run -test -c /tmp/xray-bash-qa-client.json >"$E/logs/xray-ws-client-config-test.log" 2>&1
"$XRAY" run -c /tmp/xray-bash-qa-client.json >"$E/logs/xray-ws-client.log" 2>&1 &
CLIENT_PID=$!
for _ in $(seq 1 40); do ss -ltn 2>/dev/null | grep -q ':10809 ' && break; sleep .25; done
curl --fail --silent --show-error --max-time 30 --proxy socks5h://127.0.0.1:10809 -o "$E/logs/xray-ws-body.txt" -w 'http=%{http_code}\nbytes=%{size_download}\n' http://127.0.0.1:8080/ >"$E/logs/xray-ws-client-probe.txt"
kill "$CLIENT_PID" 2>/dev/null || true
wait "$CLIENT_PID" 2>/dev/null || true
grep -q 'http=200' "$E/logs/xray-ws-client-probe.txt"
grep -q '"GET /ws HTTP/1.1" 101' /var/log/nginx/access.log
tail -n 20 /var/log/nginx/access.log >"$E/logs/nginx-ws-access-tail.log"
sha256sum /etc/idleleo/cert/xray.crt /etc/idleleo/cert/xray.key >"$E/logs/cert-before-ca-outage.sha256"
openssl x509 -in /etc/idleleo/cert/xray.crt -noout -serial -fingerprint -sha256 >"$E/logs/cert-before-ca-outage.txt"
CONF=/home/<user>/node.local_ecc/node.local.conf
sed -i "s|^Le_API=.*|Le_API='https://127.0.0.1:1/dir'|" "$CONF"
sed -i "s/^Le_NextRenewTime=.*/Le_NextRenewTime='1'/; s/^Le_NextRenewTimeStr=.*/Le_NextRenewTimeStr='1970-01-01T00:00:01Z'/" "$CONF"
touch -d '91 days ago' /home/<user>/node.local_ecc/node.local.cer
set +e
python3 /final-e2e/pty_capture.py --bin /usr/local/bin/bash-menu-test --name bash-cert-ca-unreachable --root / --lang zh --cols 100 --rows 30 --outdir "$E/pty" --inputs $'4\n2\n1\ny\n0\n0\n0' --settle 180 >"$E/logs/ca-outage-capture.log" 2>&1
CAPTURE_RC=$?
set -e
printf 'captureExit=%s\n' "$CAPTURE_RC" >"$E/logs/ca-outage-result.txt"
sha256sum /etc/idleleo/cert/xray.crt /etc/idleleo/cert/xray.key >"$E/logs/cert-after-ca-outage.sha256"
openssl x509 -in /etc/idleleo/cert/xray.crt -noout -serial -fingerprint -sha256 >"$E/logs/cert-after-ca-outage.txt"
systemctl is-active xray nginx >"$E/logs/services-after-ca-outage.txt"
systemctl show -p ActiveEnterTimestamp --value xray nginx >"$E/logs/service-start-times-after-ca-outage.txt"
diff -u "$E/logs/cert-before-ca-outage.sha256" "$E/logs/cert-after-ca-outage.sha256" >"$E/logs/ca-outage-cert-hashes.diff" || true
systemctl is-active --quiet xray
systemctl is-active --quiet nginx
rm -f /tmp/xray-bash-qa-client.json
