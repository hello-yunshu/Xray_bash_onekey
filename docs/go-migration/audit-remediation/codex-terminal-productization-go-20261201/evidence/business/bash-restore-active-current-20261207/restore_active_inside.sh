#!/usr/bin/env bash
set -euo pipefail
EVID=${EVID:-/evidence}
XRAY=/usr/local/bin/xray
CLIENT=/usr/local/bin/xray-client
mkdir -p "$EVID/logs" "$EVID/pty" /etc/idleleo/conf/xray /var/log/xray /var/spool/cron/crontabs /etc/idleleo/info
install -m0755 /seed/xray/xray "$XRAY"
install -m0755 /seed/xray/xray "$CLIENT"
cp -a /seed/bash/. /etc/idleleo/
mkdir -p /etc/idleleo/tmp
: >/etc/idleleo/info/xray_info.inf
: >/etc/idleleo/info/xray_info_clash.yaml
chmod 0600 /etc/idleleo/info/xray_info.inf /etc/idleleo/info/xray_info_clash.yaml
keys=$("$XRAY" x25519)
private_key=$(printf '%s\n' "$keys" | sed -n 's/^PrivateKey: *//p' | head -1)
public_key=$(printf '%s\n' "$keys" | sed -n 's/^Password (PublicKey): *//p' | head -1)
uuid=$("$XRAY" uuid)
short_id=abababababababab
test -n "$private_key" && test -n "$public_key" && test -n "$uuid"
cat >/etc/idleleo/conf/install_config.json <<JSON
{"shell_mode":"Reality","transport_mode":"None","host":"127.0.0.1","ip_version":"4","network_mode":"ipv4","ipv4_address":"127.0.0.1","port":443,"email":"qa-user","idc":"abababab","id":"$uuid","net":"raw","tls":"Reality","target":"www.microsoft.com:443","serverNames":"www.microsoft.com","privateKey":"$private_key","publicKey":"$public_key","password":"$public_key","shortIds":"$short_id","spiderx_path":"/","reality_add_nginx":"off","reality_add_balance":"off","reality_add_more":"off","shell_version":"3.3.6","xray_version":"26.11.9"}
JSON
cat >/etc/idleleo/conf/xray/config.json <<JSON
{"log":{"access":"/var/log/xray/access.log","error":"/var/log/xray/error.log","loglevel":"warning"},"inbounds":[{"tag":"VLESS-Reality-in","listen":"0.0.0.0","port":443,"protocol":"vless","settings":{"clients":[{"id":"$uuid","email":"qa-user","flow":""}],"decryption":"none"},"streamSettings":{"network":"raw","security":"reality","realitySettings":{"target":"www.microsoft.com:443","serverNames":["www.microsoft.com"],"privateKey":"$private_key","shortIds":["$short_id"],"spiderX":"/"}}}],"outbounds":[{"protocol":"freedom","tag":"direct"}]}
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
systemctl is-active xray >"$EVID/logs/xray-active-before.txt"
ss -ltn >"$EVID/logs/listeners-before.txt"
"$XRAY" run -test -c /etc/idleleo/conf/xray/config.json >"$EVID/logs/xray-test-before.log" 2>&1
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
capture() { python3 /final-e2e/interactive_capture.py --bin /usr/local/bin/bash-menu-test --name "$1" --outdir "$EVID/pty"; }
sha() { sha256sum "$1" | awk '{print $1}'; }
capture backup-create
backup=$(find /etc/idleleo -maxdepth 1 -type f -name 'xray_bash_*.tar.gz' -printf '%T@ %p\n' | sort -nr | head -1 | cut -d' ' -f2-)
test -n "$backup" && test -s "$backup"
printf '%s\n' "$backup" >"$EVID/logs/backup-path.txt"
tar -tzf "$backup" >"$EVID/logs/backup-listing.txt"
sha /etc/idleleo/conf/install_config.json >"$EVID/logs/config-before.sha256"
sha /etc/idleleo/conf/xray/config.json >"$EVID/logs/runtime-config-before.sha256"
sha "$XRAY" >"$EVID/logs/xray-before.sha256"
systemctl is-active xray >"$EVID/logs/xray-active-before-restore.txt"
# A client process runs against the live service through the entire file restore.
cat >/tmp/client-config.json <<JSON
{"log":{"loglevel":"warning"},"inbounds":[{"listen":"127.0.0.1","port":10808,"protocol":"socks","settings":{"auth":"noauth","udp":false}}],"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":443,"users":[{"id":"$uuid","encryption":"none","flow":""}]}]},"streamSettings":{"network":"raw","security":"reality","realitySettings":{"serverName":"www.microsoft.com","fingerprint":"chrome","publicKey":"$public_key","shortId":"$short_id","spiderX":"/"}}}]}
JSON
"$CLIENT" run -c /tmp/client-config.json >"$EVID/logs/client.log" 2>&1 & client_pid=$!
for _ in $(seq 1 40); do ss -ltn 2>/dev/null | grep -q ':10808 ' && break; sleep 0.25; done
probe() {
  local label=$1 code rc bytes
  set +e
  code=$(curl -s --max-time 25 --socks5-hostname 127.0.0.1:10808 -o "/tmp/${label}.body" -w '%{http_code}' http://1.1.1.1/ 2>/dev/null); rc=$?
  set -e
  bytes=0; [[ -f "/tmp/${label}.body" ]] && bytes=$(wc -c <"/tmp/${label}.body")
  printf 'curlExit=%s\nhttpStatus=%s\nresponseBytes=%s\n' "$rc" "${code:-000}" "$bytes" >"$EVID/logs/${label}-probe.txt"
  [[ $rc -eq 0 && ( "$code" == 200 || "$code" == 301 || "$code" == 302 ) && $bytes -gt 50 ]]
}
probe client-before
# Mutate the on-disk state atomically while the live server keeps its old inode/config.
cp -a "$XRAY" /tmp/xray-mutated
printf '\nfixture mutation\n' >>/tmp/xray-mutated
chmod 0755 /tmp/xray-mutated
mv -f /tmp/xray-mutated "$XRAY"
python3 - <<'PY'
import json, os
p='/etc/idleleo/conf/xray/config.json'; d=json.load(open(p)); d['inbounds'][0]['port']=8444
q=p+'.fixture'; json.dump(d,open(q,'w')); os.chmod(q,0o600); os.replace(q,p)
PY
sha "$XRAY" >"$EVID/logs/xray-mutated.sha256"
sha /etc/idleleo/conf/xray/config.json >"$EVID/logs/runtime-config-mutated.sha256"
systemctl is-active xray >"$EVID/logs/xray-active-pre-restore.txt"
ss -ltn >"$EVID/logs/listeners-pre-restore.txt"
# Restore through the real Bash menu while the real Xray process remains active.
capture backup-restore-active
sha /etc/idleleo/conf/install_config.json >"$EVID/logs/config-after-restore.sha256"
sha /etc/idleleo/conf/xray/config.json >"$EVID/logs/runtime-config-after-restore.sha256"
sha "$XRAY" >"$EVID/logs/xray-after-restore.sha256"
systemctl is-active xray >"$EVID/logs/xray-active-after-restore.txt"
grep -qx active "$EVID/logs/xray-active-after-restore.txt"
ss -ltn >"$EVID/logs/listeners-after-restore.txt"
grep -q ":443 " "$EVID/logs/listeners-after-restore.txt"
"$XRAY" run -test -c /etc/idleleo/conf/xray/config.json >"$EVID/logs/xray-test-restored.log" 2>&1
probe client-after-restore
# Apply the restored on-disk image to the running service using the real menu.
capture service-stop
if systemctl is-active --quiet xray; then systemctl is-active xray >"$EVID/logs/xray-stopped-after-restore.txt"; exit 41; else systemctl is-active xray >"$EVID/logs/xray-stopped-after-restore.txt" 2>&1 || true; fi
capture service-start-after-restore
systemctl is-active xray >"$EVID/logs/xray-active-after-restart.txt"
grep -qx active "$EVID/logs/xray-active-after-restart.txt"
ss -ltn >"$EVID/logs/listeners-after-restart.txt"
grep -q ":443 " "$EVID/logs/listeners-after-restart.txt"
"$XRAY" run -test -c /etc/idleleo/conf/xray/config.json >"$EVID/logs/xray-test-after-restart.log" 2>&1
probe client-after-restart
cat >"$EVID/summary.json" <<JSON
{"sourceInstallSha256":"$(sha256sum /seed/bash/install.sh | awk '{print $1}')","xraySha256":"$(sha256sum "$XRAY" | awk '{print $1}')","restoreMenu":"active service","passConditions":{"restoreFrame":"$(grep -Fq '恢复 成功' "$EVID/pty/backup-restore-active.screen.log" && echo true || echo false)","activeBefore":"$(cat "$EVID/logs/xray-active-pre-restore.txt")","activeAfter":"$(cat "$EVID/logs/xray-active-after-restore.txt")","configRestored":"$(cmp -s "$EVID/logs/runtime-config-before.sha256" "$EVID/logs/runtime-config-after-restore.sha256" && echo true || echo false)","binaryRestored":"$(cmp -s "$EVID/logs/xray-before.sha256" "$EVID/logs/xray-after-restore.sha256" && echo true || echo false)"}}
JSON
kill "$client_pid" 2>/dev/null || true; wait "$client_pid" 2>/dev/null || true
rm -f /tmp/client-config.json /tmp/client-before.body /tmp/client-after-restore.body /tmp/client-after-restart.body /tmp/xray-mutated
cat "$EVID/summary.json"
