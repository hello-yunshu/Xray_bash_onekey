#!/usr/bin/env bash
set -euo pipefail
EVID=/evidence
BIN=/usr/local/bin/idleleo
XRAY=/usr/local/bin/xray
CLIENT=$XRAY
CFG=/etc/idleleo/conf/xray/config.json
mkdir -p "$EVID/logs" "$EVID/pty"

systemctl is-active xray > "$EVID/logs/xray-active-before.txt"
"$XRAY" run -test -c "$CFG" > "$EVID/logs/xray-test-before.log" 2>&1
python3 - "$CFG" > "$EVID/logs/state-before.json" <<'PY'
import json,sys
x=json.load(open(sys.argv[1]))
print(json.dumps({'inbounds':[{'tag':i.get('tag'),'port':i.get('port'),'users':len(i.get('settings',{}).get('clients',[]))} for i in x.get('inbounds',[])]},indent=2))
PY
python3 /final-e2e/pty_capture.py --bin "$BIN" --root / --lang en --cols 80 --rows 24 --outdir "$EVID/pty" --name go-add-user --inputs $'2\n2\nqa-go-added@example.test\n1\n0\n0\n0' --settle 20
user_present=$(jq -r '[.inbounds[] | .settings.clients[] | select(.email == "qa-go-added@example.test")] | length' "$CFG")
test "$user_present" = 1
user_index=$(jq -r '[.inbounds[] | .settings.clients[] | .email] | to_entries[] | select(.value == "qa-go-added@example.test") | .key' "$CFG" | head -1)
"$BIN" --root / --lang en xray share --path "$CFG" --host 127.0.0.1 --inbound 0 --user qa-go-added@example.test --json > /tmp/go-added-share.json
python3 - /tmp/go-added-share.json <<'PY'
import json,sys
from urllib.parse import parse_qs,urlparse
r=json.load(open(sys.argv[1])); uri=r['shareUri']; u=urlparse(uri); q=parse_qs(u.query)
network=(q.get('type') or ['raw'])[0]; security=(q.get('security') or ['reality'])[0]
stream={'network':network,'security':security}
if security=='reality':
 stream['realitySettings']={'serverName':q.get('sni',[''])[0],'fingerprint':q.get('fp',['chrome'])[0],'publicKey':q['pbk'][0],'shortId':q['sid'][0],'spiderX':q.get('spx',['/'])[0]}
else:
 stream['tlsSettings']={'serverName':q.get('sni',[''])[0],'fingerprint':q.get('fp',['chrome'])[0]}
cfg={'log':{'loglevel':'warning'},'inbounds':[{'listen':'127.0.0.1','port':10808,'protocol':'socks','settings':{'auth':'noauth','udp':False}}],'outbounds':[{'protocol':'vless','settings':{'vnext':[{'address':'127.0.0.1','port':int(u.port or 443),'users':[{'id':u.username,'encryption':'none','flow':q.get('flow',[''])[0]}]}]},'streamSettings':stream}]}
json.dump(cfg,open('/tmp/go-added-client.json','w'))
print(json.dumps({'userResolved':bool(u.username),'port':int(u.port or 443),'security':security,'network':network}))
PY
"$XRAY" run -test -c /tmp/go-added-client.json > "$EVID/logs/client-config-test.log" 2>&1
set +e
"$CLIENT" run -c /tmp/go-added-client.json > "$EVID/logs/client-added-user.log" 2>&1 & client_pid=$!
for _ in $(seq 1 40); do ss -ltn 2>/dev/null | grep -q ':10808 ' && break; sleep .25; done
sleep 2
ss -ltn > "$EVID/logs/listeners-during-add-probe.txt"
grep -q ':10808 ' "$EVID/logs/listeners-during-add-probe.txt"
add_code=$(curl -s --max-time 25 --socks5-hostname 127.0.0.1:10808 -o /tmp/go-added-user.out -w '%{http_code}' http://1.1.1.1/cdn-cgi/trace 2>/dev/null); add_rc=$?
add_bytes=0; [[ -f /tmp/go-added-user.out ]] && add_bytes=$(wc -c </tmp/go-added-user.out)
kill "$client_pid" 2>/dev/null; wait "$client_pid" 2>/dev/null
set -e

python3 /final-e2e/pty_capture.py --bin "$BIN" --root / --lang en --cols 80 --rows 24 --outdir "$EVID/pty" --name go-remove-user --inputs $'2\n3\n'"${user_index}"$'\n1\n0\n0\n0' --settle 20
remove_present=$(jq -r '[.inbounds[] | .settings.clients[] | select(.email == "qa-go-added@example.test")] | length' "$CFG")
test "$remove_present" = 0
systemctl is-active xray > "$EVID/logs/xray-active-after-remove.txt"
"$XRAY" run -test -c "$CFG" > "$EVID/logs/xray-test-after-remove.log" 2>&1
set +e
"$CLIENT" run -c /tmp/go-added-client.json > "$EVID/logs/client-removed-user.log" 2>&1 & client_pid=$!
for _ in $(seq 1 40); do ss -ltn 2>/dev/null | grep -q ':10808 ' && break; sleep .25; done
sleep 2
ss -ltn > "$EVID/logs/listeners-during-remove-probe.txt"
grep -q ':10808 ' "$EVID/logs/listeners-during-remove-probe.txt"
remove_code=$(curl -s --max-time 15 --socks5-hostname 127.0.0.1:10808 -o /tmp/go-removed-user.out -w '%{http_code}' http://1.1.1.1/cdn-cgi/trace 2>/dev/null); remove_rc=$?
remove_bytes=0; [[ -f /tmp/go-removed-user.out ]] && remove_bytes=$(wc -c </tmp/go-removed-user.out)
kill "$client_pid" 2>/dev/null; wait "$client_pid" 2>/dev/null
set -e
python3 - "$add_rc" "${add_code:-000}" "$add_bytes" "$remove_rc" "${remove_code:-000}" "$remove_bytes" "$remove_present" > "$EVID/logs/user-add-remove-data-plane.json" <<'PY'
import json,sys
arc,acode,abytes,rrc,rcode,rbytes,present=sys.argv[1:]
d={'addClient':{'curlExit':int(arc),'httpStatus':acode,'responseBytes':int(abytes)},'removedClient':{'curlExit':int(rrc),'httpStatus':rcode,'responseBytes':int(rbytes)},'removedCredentialPresentInConfig':int(present)>0}
d['addClientPass']=d['addClient']['curlExit']==0 and d['addClient']['httpStatus']=='301' and d['addClient']['responseBytes']>50
d['removedClientRejected']=d['removedClient']['curlExit']!=0 and d['removedClient']['httpStatus']!='301' and d['removedClient']['responseBytes']==0
d['pass']=d['addClientPass'] and d['removedClientRejected'] and not d['removedCredentialPresentInConfig']
print(json.dumps(d,indent=2))
PY
jq -e '.pass == true' "$EVID/logs/user-add-remove-data-plane.json" >/dev/null
systemctl is-active xray > "$EVID/logs/xray-active-final.txt"
python3 - "$CFG" > "$EVID/logs/state-after.json" <<'PY'
import json,sys
x=json.load(open(sys.argv[1]))
print(json.dumps({'inbounds':[{'tag':i.get('tag'),'port':i.get('port'),'users':len(i.get('settings',{}).get('clients',[]))} for i in x.get('inbounds',[])]},indent=2))
PY
rm -f /tmp/go-added-share.json /tmp/go-added-client.json /tmp/go-added-user.out /tmp/go-removed-user.out
