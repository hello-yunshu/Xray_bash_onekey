#!/usr/bin/env bash
set -euo pipefail
E=/evidence
mkdir -p "$E/logs" "$E/pty" /etc/idleleo/cert /etc/idleleo/conf/xray /etc/idleleo/info /var/log/xray
apt-get update >"$E/logs/apt-update.log" 2>&1
DEBIAN_FRONTEND=noninteractive apt-get install -y nginx >"$E/logs/nginx-install.log" 2>&1
install -m0755 /seed/xray/xray /usr/local/bin/xray
install -m0755 /seed/go/idleleo /usr/local/bin/idleleo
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
{"log":{"loglevel":"warning","error":"/var/log/xray/error.log"},"inbounds":[{"listen":"127.0.0.1","port":18080,"protocol":"vless","settings":{"clients":[{"id":"$FIXTURE_UUID","email":"qa-cert"}],"decryption":"none"},"streamSettings":{"network":"ws","wsSettings":{"path":"/ws"}}}],"outbounds":[{"protocol":"freedom"}]}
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
python3 /final-e2e/pty_capture.py --side go --out "$E/pty/go-migration-entry.pty.log"
/usr/local/bin/idleleo --root / --lang zh xray cert status --json >"$E/logs/go-cert-status.json"
sha256sum /etc/idleleo/cert/xray.crt /etc/idleleo/cert/xray.key >"$E/logs/cert-pair.sha256"
systemctl is-active xray nginx >"$E/logs/services-after-menu.txt"
