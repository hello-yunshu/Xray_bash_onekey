#!/usr/bin/env bash
set -euo pipefail
E=/evidence/bash
mkdir -p /tmp/frozen-bash
mkdir -p "$E/logs" "$E/pty" /etc/idleleo/conf/xray /etc/idleleo/cert /etc/idleleo/info /var/log/xray /var/www/acme/.well-known/acme-challenge
apt-get update >"$E/logs/apt-update.log" 2>&1
DEBIAN_FRONTEND=noninteractive apt-get install -y nginx git ca-certificates curl jq >"$E/logs/apt-install.log" 2>&1
tar -xzf /seed/frozen-bash-seed.tar.gz -C /tmp/frozen-bash
install -m0755 /seed/xray/xray /usr/local/bin/xray
cp -a /tmp/frozen-bash/. /etc/idleleo/
ln -sfn /etc/idleleo/install.sh /usr/bin/idleleo
groupadd --system idleleo-nginx 2>/dev/null || true
useradd --system --gid idleleo-nginx --shell /usr/sbin/nologin --no-create-home idleleo-nginx 2>/dev/null || true
mkdir -p /usr/local/nginx/sbin /usr/local/nginx/html /usr/local/nginx/logs
ln -sfn /usr/sbin/nginx /usr/local/nginx/sbin/nginx
ln -sfn /etc/nginx /usr/local/nginx/conf
ln -sfn /var/www/html /usr/local/nginx/html
ln -sfn /var/log/nginx /usr/local/nginx/logs
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 90 \
  -keyout /etc/idleleo/cert/xray.key -out /etc/idleleo/cert/xray.crt -subj /CN=node.local \
  -addext 'subjectAltName=DNS:node.local' >"$E/logs/bootstrap-cert.log" 2>&1
chmod 0600 /etc/idleleo/cert/xray.key
cat >/etc/idleleo/conf/install_config.json <<'JSON'
{"shell_mode":"Nginx+ws+TLS","transport_mode":"onlyws","host":"node.local","ip_version":"4","network_mode":"ipv4","ipv4_address":"127.0.0.1","port":443,"email":"qa-cert","tls":"TLS","net":"ws","ws_port":18080,"ws_path":"ws","serverNames":"node.local","shell_version":"3.3.6","xray_version":"26.11.9"}
JSON
uuid="$(/usr/local/bin/xray uuid)"
cat >/etc/idleleo/conf/xray/config.json <<JSON
{"log":{"loglevel":"warning","error":"/var/log/xray/error.log"},"inbounds":[{"tag":"vless-tls-ws","listen":"127.0.0.1","port":18080,"protocol":"vless","settings":{"clients":[{"id":"$uuid","email":"qa-cert"}],"decryption":"none"},"streamSettings":{"network":"ws","wsSettings":{"path":"/ws"}}}],"outbounds":[{"protocol":"freedom"}]}
JSON
chmod 0600 /etc/idleleo/conf/install_config.json /etc/idleleo/conf/xray/config.json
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
 listen 80 default_server;
 server_name node.local;
 root /var/www/acme;
 location /.well-known/acme-challenge/ { try_files $uri =404; }
 location / { return 404; }
}
server {
 listen 443 ssl;
 server_name node.local;
 ssl_certificate /etc/idleleo/cert/xray.crt;
 ssl_certificate_key /etc/idleleo/cert/xray.key;
 location /ws { proxy_pass http://127.0.0.1:18080; proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection upgrade; proxy_set_header Host $host; }
}
NGINX
nginx -t >"$E/logs/nginx-config-before.log" 2>&1
systemctl enable --now xray nginx >/dev/null
for _ in $(seq 1 40); do systemctl is-active --quiet xray && systemctl is-active --quiet nginx && break; sleep .25; done
systemctl is-active xray nginx >"$E/logs/services-before.txt"
/usr/local/bin/xray run -test -c /etc/idleleo/conf/xray/config.json >"$E/logs/xray-config-before.log" 2>&1
python3 -m http.server 5002 --bind 0.0.0.0 --directory /var/www/acme >"$E/logs/http01-webroot.log" 2>&1 &
HTTP01_PID=$!
trap 'kill "$HTTP01_PID" 2>/dev/null || true' EXIT
for _ in $(seq 1 30); do curl -sf http://127.0.0.1:5002/ >/dev/null && break; sleep .2; done
if [[ ! -d /home/<user>/.git ]]; then git clone -q --depth 1 https://github.com/acmesh-official/acme.sh.git /home/<user>; fi
git -C /home/<user> rev-parse HEAD >"$E/logs/acme-source-commit.txt"
chmod +x /home/<user>/acme.sh
/home/<user>/acme.sh --issue --force --server https://pebble:14000/dir -d node.local --webroot /var/www/acme --keylength ec-256 --accountemail <email> >"$E/logs/acme-initial-issue.log" 2>&1
/home/<user>/acme.sh --install-cert -d node.local --ecc --fullchainpath /etc/idleleo/cert/xray.crt --keypath /etc/idleleo/cert/xray.key >"$E/logs/acme-initial-install.log" 2>&1
chmod 0600 /etc/idleleo/cert/xray.key
nginx -t >"$E/logs/nginx-config-after-initial-cert.log" 2>&1
systemctl restart xray nginx
systemctl restart xray nginx
curl -sk --max-time 10 https://pebble:15000/roots/0 -o /tmp/pebble-actual-root.pem
openssl x509 -in /tmp/pebble-actual-root.pem -noout -subject >"$E/logs/pebble-root-subject.txt"
install -m0644 /tmp/pebble-actual-root.pem /usr/local/share/ca-certificates/pebble-root.crt
update-ca-certificates >"$E/logs/trust-store-update.log" 2>&1
printf "NO_ARI='1'\n" >>/home/<user>/account.conf
printf '127.0.0.1 node.local\n' >>/etc/hosts
curl --silent --show-error --fail --resolve node.local:443:127.0.0.1 --cacert /tmp/pebble-actual-root.pem -o "$E/logs/tls-body-before.txt" -w 'http=%{http_code}\nverify=%{ssl_verify_result}\n' https://node.local/ >"$E/logs/tls-before.txt"
openssl x509 -in /etc/idleleo/cert/xray.crt -noout -fingerprint -sha256 -serial -issuer -dates >"$E/logs/cert-before.txt"
sha256sum /etc/idleleo/cert/xray.crt /etc/idleleo/cert/xray.key >"$E/logs/pair-before.sha256"

# Force only the ACME fixture's renewal schedule into the past. The menu's
# expiry prompt is independently driven by the frozen product's documented
# .cer mtime check; acme.sh still performs a real Pebble HTTP-01 order.
CONF=/home/<user>/node.local_ecc/node.local.conf
test -s "$CONF"
grep -n 'Le_NextRenewTime' "$CONF" >"$E/logs/renewal-field-before.txt" || true
sed -i "s/^Le_NextRenewTime=.*/Le_NextRenewTime='1'/" "$CONF"
touch -d '91 days ago' /home/<user>/node.local_ecc/node.local.cer
cat >/usr/local/bin/bash-menu-test <<'MENU'
#!/usr/bin/env bash
_TEST_MODE=1
source /etc/idleleo/install.sh
init_package_manager
init_language offline
judge_mode
check_program
check_xray_local_connect
menu
MENU
chmod 0755 /usr/local/bin/bash-menu-test
python3 /final-e2e/pty_capture.py --bin /usr/local/bin/bash-menu-test --name bash-cert-renew-confirm --root / --lang zh --cols 100 --rows 30 --outdir "$E/pty" --inputs $'4\n2\n1\ny\n0\n0\n0' --settle 120
openssl x509 -in /etc/idleleo/cert/xray.crt -noout -fingerprint -sha256 -serial -issuer -dates >"$E/logs/cert-after.txt"
sha256sum /etc/idleleo/cert/xray.crt /etc/idleleo/cert/xray.key >"$E/logs/pair-after.sha256"
systemctl is-active xray nginx >"$E/logs/services-after.txt"
/usr/local/bin/xray run -test -c /etc/idleleo/conf/xray/config.json >"$E/logs/xray-config-after.log" 2>&1
nginx -t >"$E/logs/nginx-config-after.log" 2>&1
curl --silent --show-error --fail --resolve node.local:443:127.0.0.1 --cacert /tmp/pebble-actual-root.pem -o "$E/logs/tls-body-after.txt" -w 'http=%{http_code}\nverify=%{ssl_verify_result}\n' https://node.local/ >"$E/logs/tls-after.txt"
systemctl show -p ActiveEnterTimestamp --value xray nginx >"$E/logs/service-start-times.txt"
sha256sum /home/<user>/node.local_ecc/node.local.cer /etc/idleleo/cert/xray.crt /etc/idleleo/cert/xray.key >"$E/logs/final-cert-hashes.sha256"
cat "$E/logs/cert-before.txt" "$E/logs/cert-after.txt"
cat "$E/logs/tls-before.txt" "$E/logs/tls-after.txt"
