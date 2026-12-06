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
menu
MENU
chmod 0755 /usr/local/bin/bash-menu-test
python3 /final-e2e/pty_capture.py --bin /usr/local/bin/bash-menu-test --name bash-service-status --root / --lang zh --cols 80 --rows 24 --outdir "$EVID/pty" --inputs $'4\n1\n4\n0\n0\n0' --settle 1.5
python3 /final-e2e/pty_capture.py --bin /usr/local/bin/bash-menu-test --name bash-xray-error-log --root / --lang zh --cols 80 --rows 24 --outdir "$EVID/pty" --inputs $'3\n3\n<CTRL-C>\n0\n0' --settle 1.5

printf 'xray_active_after=' >"$EVID/logs/postconditions.txt"
systemctl is-active xray >>"$EVID/logs/postconditions.txt"
printf 'xray_enabled=' >>"$EVID/logs/postconditions.txt"
systemctl is-enabled xray >>"$EVID/logs/postconditions.txt"
printf 'listen_443=' >>"$EVID/logs/postconditions.txt"
ss -ltn | grep -q ':443 ' && echo yes >>"$EVID/logs/postconditions.txt"
"$XRAY" run -test -c /etc/idleleo/conf/xray/config.json >"$EVID/logs/xray-test-after.log" 2>&1

# The real Bash version-metadata reader is read-only; never enter the update menu.
hashes() {
  sha256sum /etc/idleleo/install.sh /etc/idleleo/scripts/auto_update.sh /etc/idleleo/scripts/ssl_update.sh \
    /usr/local/bin/xray /etc/idleleo/conf/install_config.json /etc/idleleo/conf/xray/config.json \
    /etc/systemd/system/xray.service /var/spool/cron/crontabs/root
}
hashes >"$EVID/logs/update-check-hashes-before.txt"
set +e
_TEST_MODE=1 bash -c 'source /etc/idleleo/install.sh; read_version; rc=$?; printf "read_version_rc=%s\nshell_current=%s\nshell_online=%s\nxray_current=%s\nxray_online=%s\nnginx_current=%s\nnginx_online=%s\n" "$rc" "$shell_version" "$shell_online_version" "$(/usr/local/bin/xray version 2>/dev/null | head -1)" "$xray_online_version" "absent" "$nginx_build_version"; exit "$rc"' >"$EVID/logs/bash-read-version.log" 2>&1
read_rc=$?
set -e
printf 'captured_exit=%s\n' "$read_rc" >>"$EVID/logs/bash-read-version.log"
hashes >"$EVID/logs/update-check-hashes-after.txt"
if diff -u "$EVID/logs/update-check-hashes-before.txt" "$EVID/logs/update-check-hashes-after.txt" >"$EVID/logs/update-check-hashes.diff"; then
  echo "tracked_files_unchanged=yes" >>"$EVID/logs/bash-read-version.log"
else
  echo "tracked_files_unchanged=no" >>"$EVID/logs/bash-read-version.log"
fi

systemctl is-active xray >"$EVID/logs/update-check-xray-active-after.txt"
"$XRAY" run -test -c /etc/idleleo/conf/xray/config.json >"$EVID/logs/update-check-xray-test-after.log" 2>&1
runtime_config_sha=$(sha256sum /etc/idleleo/conf/xray/config.json | awk '{print $1}')
python3 - "$read_rc" "$runtime_config_sha" >"$EVID/logs/update-check-final.json" <<'PY'
import json,sys
print(json.dumps({"readVersionExit":int(sys.argv[1]),"runtimeConfigSha256":sys.argv[2]},indent=2))
PY

# Verify that the read-only metadata check left the real Reality service usable.
cat >/tmp/bash-client-config.json <<JSON
{
  "log":{"loglevel":"warning"},
  "inbounds":[{"listen":"127.0.0.1","port":10808,"protocol":"socks","settings":{"auth":"noauth","udp":false}}],
  "outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":443,"users":[{"id":"$uuid","encryption":"none"}]}]},
    "streamSettings":{"network":"raw","security":"reality","realitySettings":{"serverName":"www.microsoft.com","fingerprint":"chrome","publicKey":"$public_key","shortId":"$short_id","spiderX":"/"}}}]
}
JSON
"$CLIENT" run -c /tmp/bash-client-config.json >"/tmp/bash-client.log" 2>&1 &
client_pid=$!
for _ in $(seq 1 40); do ss -ltn 2>/dev/null | grep -q ':10808 ' && break; sleep 0.25; done
set +e
http_code=$(curl -s --max-time 25 --socks5-hostname 127.0.0.1:10808 -o /tmp/bash-client-probe.out -w '%{http_code}' http://1.1.1.1/cdn-cgi/trace 2>/dev/null)
probe_rc=$?
set -e
probe_bytes=0
if [[ -f /tmp/bash-client-probe.out ]]; then
  probe_bytes=$(wc -c </tmp/bash-client-probe.out)
fi
python3 - "$probe_rc" "${http_code:-000}" "$probe_bytes" >"$EVID/logs/client-after-update-check.json" <<'PY'
import json,sys
print(json.dumps({"curlExit":int(sys.argv[1]),"httpStatus":sys.argv[2],"responseBytes":int(sys.argv[3])},indent=2))
PY
kill "$client_pid" 2>/dev/null || true
wait "$client_pid" 2>/dev/null || true
rm -f /tmp/bash-client-config.json /tmp/bash-client-probe.out
systemctl is-active xray >"$EVID/logs/xray-active-after-client.txt"
"$XRAY" run -test -c /etc/idleleo/conf/xray/config.json >"$EVID/logs/xray-test-after-client.log" 2>&1

# Exercise the actual Bash port-change menu and prove clients on both the
# changed port and the restored port. All state remains inside this container.
python3 /final-e2e/pty_capture.py --bin /usr/local/bin/bash-menu-test --name bash-port-to-8443 --root / --lang zh --cols 80 --rows 24 --outdir "$EVID/pty" --inputs $'2\n2\n2\n8443\n1\n\n0\n0' --settle 45
ss -ltn >"$EVID/logs/listeners-after-8443.txt"
systemctl is-active xray >"$EVID/logs/xray-active-after-8443.txt"
"$XRAY" run -test -c /etc/idleleo/conf/xray/config.json >"$EVID/logs/xray-test-after-8443.log" 2>&1
python3 - "$uuid" "$public_key" "$short_id" 8443 > /tmp/bash-port-8443-client.json <<'PY'
import json,sys
uid,pub,sid,port=sys.argv[1],sys.argv[2],sys.argv[3],int(sys.argv[4])
cfg={"log":{"loglevel":"warning"},"inbounds":[{"listen":"127.0.0.1","port":10808,"protocol":"socks","settings":{"auth":"noauth","udp":False}}],"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":port,"users":[{"id":uid,"encryption":"none","flow":""}]}]},"streamSettings":{"network":"raw","security":"reality","realitySettings":{"serverName":"www.microsoft.com","fingerprint":"chrome","publicKey":pub,"shortId":sid,"spiderX":"/"}}}]}
print(json.dumps(cfg))
PY
set +e
"$CLIENT" run -c /tmp/bash-port-8443-client.json >"$EVID/logs/client-8443.log" 2>&1 & client_pid=$!
for _ in $(seq 1 40); do ss -ltn 2>/dev/null | grep -q ':10808 ' && break; sleep 0.25; done
code_8443=$(curl -s --max-time 25 --socks5-hostname 127.0.0.1:10808 -o /tmp/bash-port-8443.out -w '%{http_code}' http://1.1.1.1/cdn-cgi/trace 2>/dev/null); rc_8443=$?
bytes_8443=0; [[ -f /tmp/bash-port-8443.out ]] && bytes_8443=$(wc -c </tmp/bash-port-8443.out)
kill "$client_pid" 2>/dev/null; wait "$client_pid" 2>/dev/null
set -e
python3 /final-e2e/pty_capture.py --bin /usr/local/bin/bash-menu-test --name bash-port-back-to-443 --root / --lang zh --cols 80 --rows 24 --outdir "$EVID/pty" --inputs $'2\n2\n2\n443\n1\n\n0\n0' --settle 45
ss -ltn >"$EVID/logs/listeners-after-443-restore.txt"
systemctl is-active xray >"$EVID/logs/xray-active-after-443-restore.txt"
"$XRAY" run -test -c /etc/idleleo/conf/xray/config.json >"$EVID/logs/xray-test-after-443-restore.log" 2>&1
python3 - "$uuid" "$public_key" "$short_id" 443 > /tmp/bash-port-443-client.json <<'PY'
import json,sys
uid,pub,sid,port=sys.argv[1],sys.argv[2],sys.argv[3],int(sys.argv[4])
cfg={"log":{"loglevel":"warning"},"inbounds":[{"listen":"127.0.0.1","port":10808,"protocol":"socks","settings":{"auth":"noauth","udp":False}}],"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":port,"users":[{"id":uid,"encryption":"none","flow":""}]}]},"streamSettings":{"network":"raw","security":"reality","realitySettings":{"serverName":"www.microsoft.com","fingerprint":"chrome","publicKey":pub,"shortId":sid,"spiderX":"/"}}}]}
print(json.dumps(cfg))
PY
set +e
"$CLIENT" run -c /tmp/bash-port-443-client.json >"$EVID/logs/client-443-restored.log" 2>&1 & client_pid=$!
for _ in $(seq 1 40); do ss -ltn 2>/dev/null | grep -q ':10808 ' && break; sleep 0.25; done
code_443=$(curl -s --max-time 25 --socks5-hostname 127.0.0.1:10808 -o /tmp/bash-port-443.out -w '%{http_code}' http://1.1.1.1/cdn-cgi/trace 2>/dev/null); rc_443=$?
bytes_443=0; [[ -f /tmp/bash-port-443.out ]] && bytes_443=$(wc -c </tmp/bash-port-443.out)
kill "$client_pid" 2>/dev/null; wait "$client_pid" 2>/dev/null
set -e
python3 - "$rc_8443" "${code_8443:-000}" "$bytes_8443" "$rc_443" "${code_443:-000}" "$bytes_443" >"$EVID/logs/port-data-plane.json" <<'PY'
import json,sys
keys=('curlExit8443','httpStatus8443','responseBytes8443','curlExit443Restored','httpStatus443Restored','responseBytes443Restored')
vals=(int(sys.argv[1]),sys.argv[2],int(sys.argv[3]),int(sys.argv[4]),sys.argv[5],int(sys.argv[6]))
d=dict(zip(keys,vals)); d['port8443ClientPass']=d['curlExit8443']==0 and d['httpStatus8443']=='301' and d['responseBytes8443']>50; d['restored443ClientPass']=d['curlExit443Restored']==0 and d['httpStatus443Restored']=='301' and d['responseBytes443Restored']>50
print(json.dumps(d,indent=2))
PY
rm -f /tmp/bash-port-8443-client.json /tmp/bash-port-8443.out /tmp/bash-port-443-client.json /tmp/bash-port-443.out

# Exercise Bash add/remove through the actual menu and test the resulting
# credential against the live Reality data plane. The post-removal probe must
# fail for the deleted credential while the owner credential remains usable.
python3 /final-e2e/pty_capture.py --bin /usr/local/bin/bash-menu-test --name bash-add-user --root / --lang zh --cols 80 --rows 24 --outdir "$EVID/pty" --inputs $'2\n1\n2\ny\nqa-added@example.test\nn\nn\n\n0\n0\n0' --settle 20
added_uuid=$(jq -r '.inbounds[] | select(.tag == "VLESS-Reality-in") | .settings.clients[] | select(.email == "qa-added@example.test") | .id' /etc/idleleo/conf/xray/config.json)
added_short_id=$(jq -r --arg id "$added_uuid" '.reality_clients[$id].shortIds // empty' /etc/idleleo/conf/install_config.json)
test -n "$added_uuid" && test "$added_uuid" != null
test -n "$added_short_id"
python3 - "$added_uuid" "$public_key" "$added_short_id" > /tmp/bash-user-added-client.json <<'PY'
import json,sys
uid,pub,sid=sys.argv[1:]
cfg={"log":{"loglevel":"warning"},"inbounds":[{"listen":"127.0.0.1","port":10808,"protocol":"socks","settings":{"auth":"noauth","udp":False}}],"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":443,"users":[{"id":uid,"encryption":"none","flow":"xtls-rprx-vision"}]}]},"streamSettings":{"network":"raw","security":"reality","realitySettings":{"serverName":"www.microsoft.com","fingerprint":"chrome","publicKey":pub,"shortId":sid,"spiderX":"/"}}}]}
print(json.dumps(cfg))
PY
set +e
"$CLIENT" run -c /tmp/bash-user-added-client.json > "$EVID/logs/client-added-user.log" 2>&1 & added_client_pid=$!
for _ in $(seq 1 40); do ss -ltn 2>/dev/null | grep -q ':10808 ' && break; sleep 0.25; done
added_code=$(curl -s --max-time 25 --socks5-hostname 127.0.0.1:10808 -o /tmp/bash-added-user.out -w '%{http_code}' http://1.1.1.1/cdn-cgi/trace 2>/dev/null); added_rc=$?
added_bytes=0; [[ -f /tmp/bash-added-user.out ]] && added_bytes=$(wc -c </tmp/bash-added-user.out)
kill "$added_client_pid" 2>/dev/null; wait "$added_client_pid" 2>/dev/null
set -e

python3 /final-e2e/pty_capture.py --bin /usr/local/bin/bash-menu-test --name bash-remove-user --root / --lang zh --cols 80 --rows 24 --outdir "$EVID/pty" --inputs $'2\n1\n3\n2\nn\n\n0\n0\n0' --settle 20
removed_present=$(jq -r '[.inbounds[] | select(.tag == "VLESS-Reality-in") | .settings.clients[] | select(.email == "qa-added@example.test")] | length' /etc/idleleo/conf/xray/config.json)
test "$removed_present" = 0
set +e
"$CLIENT" run -c /tmp/bash-user-added-client.json > "$EVID/logs/client-removed-user.log" 2>&1 & removed_client_pid=$!
for _ in $(seq 1 40); do ss -ltn 2>/dev/null | grep -q ':10808 ' && break; sleep 0.25; done
removed_code=$(curl -s --max-time 15 --socks5-hostname 127.0.0.1:10808 -o /tmp/bash-removed-user.out -w '%{http_code}' http://1.1.1.1/cdn-cgi/trace 2>/dev/null); removed_rc=$?
removed_bytes=0; [[ -f /tmp/bash-removed-user.out ]] && removed_bytes=$(wc -c </tmp/bash-removed-user.out)
kill "$removed_client_pid" 2>/dev/null; wait "$removed_client_pid" 2>/dev/null
set -e

python3 - "$added_rc" "${added_code:-000}" "$added_bytes" "$removed_rc" "${removed_code:-000}" "$removed_bytes" "$removed_present" > "$EVID/logs/user-add-remove-data-plane.json" <<'PY'
import json,sys
add_rc,add_code,add_bytes,del_rc,del_code,del_bytes,still_present=sys.argv[1:]
d={"addClient":{"curlExit":int(add_rc),"httpStatus":add_code,"responseBytes":int(add_bytes)},"removedClient":{"curlExit":int(del_rc),"httpStatus":del_code,"responseBytes":int(del_bytes)},"removedCredentialPresentInConfig":int(still_present)>0}
d["addClientPass"]=d["addClient"]["curlExit"]==0 and d["addClient"]["httpStatus"]=="301" and d["addClient"]["responseBytes"]>50
d["removedClientRejected"]=not (d["removedClient"]["curlExit"]==0 and d["removedClient"]["httpStatus"]=="301" and d["removedClient"]["responseBytes"]>50)
d["pass"]=d["addClientPass"] and d["removedClientRejected"] and not d["removedCredentialPresentInConfig"]
print(json.dumps(d,indent=2))
PY
rm -f /tmp/bash-user-added-client.json /tmp/bash-added-user.out /tmp/bash-removed-user.out
exit 0
