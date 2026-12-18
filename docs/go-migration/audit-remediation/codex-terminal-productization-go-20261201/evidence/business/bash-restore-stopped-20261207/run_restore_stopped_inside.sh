#!/usr/bin/env bash
set -euo pipefail

EVID=/evidence
XRAY=/usr/local/bin/xray
CLIENT=/usr/local/bin/xray-client
mkdir -p "$EVID/logs" "$EVID/pty"

install -m0755 /seed/xray/xray "$XRAY"
install -m0755 /seed/xray/xray "$CLIENT"
mkdir -p /etc/idleleo /etc/idleleo/conf/xray /var/log/xray /var/spool/cron/crontabs
mkdir -p /etc/idleleo/info
: > /etc/idleleo/info/xray_info.inf
: > /etc/idleleo/info/xray_info_clash.yaml
chmod 0600 /etc/idleleo/info/xray_info.inf /etc/idleleo/info/xray_info_clash.yaml
cp -a /seed/bash/. /etc/idleleo/
mkdir -p /etc/idleleo/tmp

keys=$("$XRAY" x25519)
private_key=$(printf '%s\n' "$keys" | sed -n 's/^PrivateKey: *//p' | head -1)
public_key=$(printf '%s\n' "$keys" | sed -n 's/^Password (PublicKey): *//p' | head -1)
uuid=$("$XRAY" uuid)
short_id=abababababababab
test -n "$private_key" && test -n "$public_key" && test -n "$uuid"

cat >/etc/idleleo/conf/install_config.json <<JSON
{
  "shell_mode":"Reality","transport_mode":"None","host":"127.0.0.1",
  "ip_version":"4","network_mode":"ipv4","ipv4_address":"127.0.0.1",
  "port":443,"email":"qa-user","idc":"abababab","id":"$uuid","net":"raw",
  "tls":"Reality","target":"www.microsoft.com:443","serverNames":"www.microsoft.com",
  "privateKey":"$private_key","publicKey":"$public_key","password":"$public_key",
  "shortIds":"$short_id","spiderx_path":"/","reality_add_nginx":"off",
  "reality_add_balance":"off","reality_add_more":"off","shell_version":"3.3.6",
  "xray_version":"26.11.9"
}
JSON

cat >/etc/idleleo/conf/xray/config.json <<JSON
{
  "log":{"access":"/var/log/xray/access.log","error":"/var/log/xray/error.log","loglevel":"warning"},
  "inbounds":[{"tag":"VLESS-Reality-in","listen":"0.0.0.0","port":443,"protocol":"vless",
    "settings":{"clients":[{"id":"$uuid","email":"qa-user","flow":""}],"decryption":"none"},
    "streamSettings":{"network":"raw","security":"reality","realitySettings":{
      "target":"www.microsoft.com:443","serverNames":["www.microsoft.com"],
      "privateKey":"$private_key","shortIds":["$short_id"],"spiderX":"/"}}}],
  "outbounds":[{"protocol":"freedom","tag":"direct"}]
}
JSON
chmod 0600 /etc/idleleo/conf/install_config.json /etc/idleleo/conf/xray/config.json

cat >/etc/systemd/system/xray.service <<'UNIT'
[Unit]
Description=Xray Service
After=network.target nss-lookup.target
[Service]
User=root
ExecStart=/usr/local/bin/xray run -config /etc/idleleo/conf/xray/config.json
Restart=on-failure
LimitNOFILE=1000000
[Install]
WantedBy=multi-user.target
UNIT

cat >/var/spool/cron/crontabs/root <<'CRON'
17 4 * * * bash /etc/idleleo/geo_update.sh >/dev/null 2>&1
*/30 * * * * bash /etc/idleleo/auto_update.sh >/dev/null 2>&1
5 3 * * * bash /etc/idleleo/ssl_update.sh >/dev/null 2>&1
*/5 * * * * bash /etc/idleleo/xray_stats.sh >/dev/null 2>&1
CRON
chmod 0600 /var/spool/cron/crontabs/root
ln -sfn /etc/idleleo/install.sh /usr/bin/idleleo

systemctl daemon-reload
systemctl enable --now xray.service >/dev/null
for _ in $(seq 1 40); do systemctl is-active --quiet xray && break; sleep 0.25; done
systemctl is-active --quiet xray
"$XRAY" run -test -c /etc/idleleo/conf/xray/config.json >"$EVID/logs/xray-test.log" 2>&1
ss -ltn >"$EVID/logs/listeners-before.txt"
systemctl is-enabled xray >"$EVID/logs/xray-enabled.txt"
systemctl is-active xray >"$EVID/logs/xray-active-before.txt"

# Produce a real malformed-client event so tail -f reads the actual Xray error log.
python3 - <<'PY'
import socket
s=socket.create_connection(("127.0.0.1", 443), timeout=2)
s.sendall(b"GET / HTTP/1.0\r\n\r\n")
s.close()
PY
sleep 1
test -s /var/log/xray/error.log
tail -n 20 /var/log/xray/error.log >"$EVID/logs/xray-error-tail.txt"

cat >/usr/local/bin/bash-menu-test <<'MENU'
#!/usr/bin/env bash
_TEST_MODE=1
source /etc/idleleo/install.sh
init_package_manager
init_language offline
judge_mode
check_program
check_xray_local_connect
read_version || exit 1
harden_config_permissions_if_needed || exit 1
menu
MENU
chmod 0755 /usr/local/bin/bash-menu-test
hashes() {
  sha256sum /etc/idleleo/install.sh /etc/idleleo/scripts/auto_update.sh /etc/idleleo/scripts/ssl_update.sh \
    /usr/local/bin/xray /etc/idleleo/conf/install_config.json /etc/idleleo/conf/xray/config.json \
    /etc/systemd/system/xray.service /var/spool/cron/crontabs/root
}
json_sha() { sha256sum "$1" | awk '{print $1}'; }
# Create the real Bash menu backup before stopping the service.
python3 /final-e2e/interactive_capture.py --bin /usr/local/bin/bash-menu-test --name backup-create --outdir "$EVID/pty"
backup=$(find /etc/idleleo -maxdepth 1 -type f -name 'xray_bash_*.tar.gz' -printf '%T@ %p\n' | sort -nr | head -1 | cut -d' ' -f2-)
test -n "$backup" && test -s "$backup"
printf '%s\n' "$backup" >"$EVID/logs/backup-path.txt"
tar -tzf "$backup" >"$EVID/logs/backup-listing.txt"
# The menu bootstrap normalizes legacy install metadata before the backup
# action. Take the comparison baseline after that actual product startup path.
json_sha /etc/idleleo/conf/install_config.json >"$EVID/logs/config-before.sha256"
sha256sum /usr/local/bin/xray >"$EVID/logs/xray-before.sha256"
# Stop Xray through the actual Bash service menu, not systemctl from the runner.
python3 /final-e2e/interactive_capture.py --bin /usr/local/bin/bash-menu-test --name service-stop --outdir "$EVID/pty"
systemctl is-active xray >"$EVID/logs/xray-stopped-before-restore.txt" && exit 31 || true
! ss -ltn | grep -q ':443 ' || exit 32
json_sha /etc/idleleo/conf/install_config.json >"$EVID/logs/config-pre-restore.sha256"
sha256sum /usr/local/bin/xray >"$EVID/logs/xray-pre-restore.sha256"
# Restore while stopped; the real Bash restore menu and its confirmation are used.
python3 /final-e2e/interactive_capture.py --bin /usr/local/bin/bash-menu-test --name backup-restore-stopped --outdir "$EVID/pty"
json_sha /etc/idleleo/conf/install_config.json >"$EVID/logs/config-after-restore.sha256"
sha256sum /usr/local/bin/xray >"$EVID/logs/xray-after-restore.sha256"
diff -u "$EVID/logs/config-before.sha256" "$EVID/logs/config-after-restore.sha256" >"$EVID/logs/config-restore.diff"
diff -u "$EVID/logs/xray-before.sha256" "$EVID/logs/xray-after-restore.sha256" >"$EVID/logs/xray-restore.diff"
"$XRAY" run -test -c /etc/idleleo/conf/xray/config.json >"$EVID/logs/xray-test-restored.log" 2>&1
# Restart Xray through the actual Bash service menu after successful restore.
python3 /final-e2e/interactive_capture.py --bin /usr/local/bin/bash-menu-test --name service-start-after-restore --outdir "$EVID/pty"
systemctl is-active xray >"$EVID/logs/xray-active-after.txt"
ss -ltn >"$EVID/logs/listeners-after.txt"
ss -ltn | grep -q ':443 '
"$XRAY" run -test -c /etc/idleleo/conf/xray/config.json >"$EVID/logs/xray-test-after-start.log" 2>&1
cat >/tmp/bash-restore-client-config.json <<JSON
{"log":{"loglevel":"warning"},"inbounds":[{"listen":"127.0.0.1","port":10808,"protocol":"socks","settings":{"auth":"noauth","udp":false}}],"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":443,"users":[{"id":"$uuid","encryption":"none","flow":""}]}]},"streamSettings":{"network":"raw","security":"reality","realitySettings":{"serverName":"www.microsoft.com","fingerprint":"chrome","publicKey":"$public_key","shortId":"$short_id","spiderX":"/"}}}]}
JSON
"$CLIENT" run -c /tmp/bash-restore-client-config.json >"$EVID/logs/client.log" 2>&1 & client_pid=$!
for _ in $(seq 1 40); do ss -ltn 2>/dev/null | grep -q ':10808 ' && break; sleep 0.25; done
set +e
http_code=$(curl -s --max-time 25 --socks5-hostname 127.0.0.1:10808 -o /tmp/bash-restore-client.out -w '%{http_code}' http://1.1.1.1/cdn-cgi/trace 2>/dev/null); curl_rc=$?
set -e
bytes=0; [[ -f /tmp/bash-restore-client.out ]] && bytes=$(wc -c </tmp/bash-restore-client.out)
printf 'curlExit=%s\nhttpStatus=%s\nresponseBytes=%s\n' "$curl_rc" "${http_code:-000}" "$bytes" >"$EVID/logs/client-probe.txt"
kill "$client_pid" 2>/dev/null || true; wait "$client_pid" 2>/dev/null || true
rm -f /tmp/bash-restore-client-config.json /tmp/bash-restore-client.out
