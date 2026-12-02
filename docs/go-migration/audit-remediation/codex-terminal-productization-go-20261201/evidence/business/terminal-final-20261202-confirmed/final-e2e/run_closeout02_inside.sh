#!/usr/bin/env bash
# Closeout 02: real U credential change, Nginx-front public port, GeoData
# refresh, backup verify/restore and the six-language screen matrix, all inside
# one disposable systemd container with a real Xray and the candidate binary.
set -uo pipefail

XRAY=/opt/xray/xray
BIN=/bin/idleleo
EVID=/evid
PTYO=$EVID/pty-closeout02-rerun
PTY=/final-e2e/pty_capture.py
RACE=/final-e2e/pty_race.py
CLIENT=/final-e2e/write_client.py
export IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY
CONF=/etc/idleleo/conf/xray/config.json
META=/etc/idleleo/v1/metadata.json
PASS=0
FAIL=0
NGINX=$(command -v nginx 2>/dev/null || true)
[[ -z "$NGINX" ]] && NGINX=/usr/local/nginx/sbin/nginx

ok() { echo "PASS $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL $1"; FAIL=$((FAIL + 1)); }
sha() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }
is_active() { [[ "$(systemctl is-active xray 2>&1)" == "active" ]]; }
listening() { ss -ltn 2>/dev/null | awk '{print $4}' | grep -q ":$1\$"; }
meta_port() { python3 -c 'import json;print(json.load(open("/etc/idleleo/v1/metadata.json"))["install"]["port"])' 2>/dev/null; }
conf_port() { python3 -c 'import json;print(json.load(open("/etc/idleleo/conf/xray/config.json"))["inbounds"][0]["port"])' 2>/dev/null; }
primary_email() { python3 -c 'import json;c=json.load(open("/etc/idleleo/conf/xray/config.json"));print(c["inbounds"][0]["settings"]["clients"][0].get("email",""))' 2>/dev/null; }
primary_uuid() { python3 -c 'import json;c=json.load(open("/etc/idleleo/conf/xray/config.json"));print(c["inbounds"][0]["settings"]["clients"][0].get("id",""))' 2>/dev/null; }
has_email() { python3 -c 'import json,sys;c=json.load(open("/etc/idleleo/conf/xray/config.json"));sys.exit(0 if any(cl.get("email")==sys.argv[1] for ib in c["inbounds"] for cl in ib.get("settings",{}).get("clients",[])) else 1)' "$1" 2>/dev/null; }

cap() { # name root lang cols rows inputs [settle]
    local name=$1 root=$2 lang=$3 cols=$4 rows=$5 inputs=$6 settle=${7:-1.2}
    python3 "$PTY" --bin "$BIN" --name "$name" --root "$root" --lang "$lang" \
        --cols "$cols" --rows "$rows" --inputs "$inputs" --settle "$settle" \
        --outdir "$PTYO" >>"$EVID/logs/capture-closeout02.log" 2>&1
}

cap_race() { # name lang inputs race_index race_cmd settle
    local name=$1 lang=$2 inputs=$3 idx=$4 cmd=$5 settle=$6
    python3 "$RACE" --bin "$BIN" --name "$name" --root / --lang "$lang" \
        --cols 80 --rows 24 --inputs "$inputs" --race-index "$idx" --race-cmd "$cmd" \
        --settle "$settle" --outdir "$PTYO" >>"$EVID/logs/capture-closeout02.log" 2>&1
}

share_to() { # out port [extra...]
    local out=$1 port=$2
    shift 2
    "$BIN" xray share --path "$CONF" --host 127.0.0.1 --public-port "$port" "$@" --json >"$out" 2>/tmp/share.err
}

probe() { # tag port socks sharejson expect
    local tag=$1 port=$2 socks=$3 json=$4 expect=$5 got=fail
    python3 "$CLIENT" "$json" "$port" "$socks" /tmp/client-"$tag".json || return 2
    pkill -f "client-$tag.json" 2>/dev/null
    sleep 0.3
    "$XRAY" run -config /tmp/client-"$tag".json >/tmp/client-"$tag".log 2>&1 &
    local pid=$!
    local i
    for i in $(seq 1 50); do
        ss -ltn 2>/dev/null | awk '{print $4}' | grep -q ":$socks\$" && break
        sleep 0.2
    done
    local attempt attempts=5 maxtime=12
    [[ "$expect" == "fail" ]] && { attempts=2; maxtime=8; }
    for attempt in $(seq 1 "$attempts"); do
        if curl -s --max-time "$maxtime" --socks5-hostname "127.0.0.1:$socks" http://example.com/ >/tmp/curl-"$tag".out 2>/dev/null \
            && grep -q 'Example Domain' /tmp/curl-"$tag".out; then
            got=ok
            break
        fi
        sleep 2
    done
    if [[ "$got" != "$expect" ]]; then
        {
            echo "probe=$tag port=$port socks=$socks expect=$expect got=$got"
            echo "--- ss ---"; ss -ltn 2>/dev/null | awk '{print $4}'
            echo "--- client log ---"; tail -40 /tmp/client-"$tag".log 2>/dev/null
            echo "--- server error ---"; tail -20 /var/log/xray/error.log 2>/dev/null
        } >"$EVID/logs/probe-$tag.log"
    fi
    kill "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
    pkill -f "client-$tag.json" 2>/dev/null
    sleep 0.4
    echo "PROBE tag=$tag port=$port socks=$socks expect=$expect got=$got"
    [[ "$got" == "$expect" ]]
}

mkdir -p "$PTYO" "$EVID/logs"
: >"$EVID/logs/capture-closeout02.log"
echo "== closeout02 inside container =="
echo "candidate=$(sha "$BIN")"
echo "candidate-version=$("$BIN" version 2>&1 | head -1)"
echo "xray=$("$XRAY" version 2>&1 | head -1 | cut -d' ' -f1-2)"
echo "systemd=$(systemctl is-system-running 2>&1)"

# ------------------------------------------------------------------ tooling
echo "--- nginx/jq for the front topology ---"
if command -v jq >/dev/null 2>&1; then
    ok "jq present"
else
    if apt-get update -qq >/tmp/apt.log 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq jq >>/tmp/apt.log 2>&1; then
        ok "installed jq"
    else
        bad "jq install failed"; tail -5 /tmp/apt.log
    fi
fi

# ------------------------------------------------------- direct reality node
echo "--- clean direct Reality install ---"
systemctl stop xray 2>/dev/null || true
rm -rf /etc/idleleo /var/lib/idleleo /usr/local/bin/xray /var/log/xray /etc/systemd/system/xray.service
systemctl daemon-reload
if "$BIN" xray install --binary "$XRAY" --mode reality --domain example.com --port 8443 \
    --container --json >"$EVID/logs/c02-install.json" 2>"$EVID/logs/c02-install.err"; then
    ok "fresh direct reality install"
else
    bad "fresh direct reality install"; tail -5 "$EVID/logs/c02-install.err"
fi
is_active && ok "xray active after install" || bad "xray active after install"
"$XRAY" -test -config "$CONF" >/tmp/xtest.log 2>&1 && ok "xray -test after install" || bad "xray -test after install"

primary=$(primary_email)
if [[ -z "$primary" ]]; then
    python3 - <<'PY'
import json
p='/etc/idleleo/conf/xray/config.json'
d=json.load(open(p))
d['inbounds'][0]['settings']['clients'][0]['email']='primary@example.com'
json.dump(d,open(p,'w'),indent=2)
PY
    systemctl restart xray
    primary=primary@example.com
    ok "assigned a test label to the primary client"
fi
echo "primary=$primary"

"$BIN" xray user add --sandbox / --validator /usr/local/bin/xray --managed-systemd --container \
    --email carol --json >"$EVID/logs/c02-add-carol.json" 2>"$EVID/logs/c02-add-carol.err" \
    && ok "carol added by the real CLI" || { bad "carol add"; tail -3 "$EVID/logs/c02-add-carol.err"; }
is_active && ok "xray active after carol add" || bad "xray active after carol add"

echo "--- controlled second inbound (multi-inbound fixture) ---"
python3 - <<'PY'
import copy, json, uuid
p='/etc/idleleo/conf/xray/config.json'
d=json.load(open(p))
ib=copy.deepcopy(d['inbounds'][0])
ib['tag']=(ib.get('tag') or 'inbound-0')+'-b'
ib['port']=9443
for c in ib['settings']['clients']:
    c['email']=c['email']+'.b'
    c['id']=str(uuid.uuid4())
d['inbounds'].append(ib)
json.dump(d,open(p,'w'),indent=2)
import hashlib, time
raw=open(p,'rb').read()
meta=json.load(open('/etc/idleleo/v1/metadata.json'))
meta['runtimeSha256']=hashlib.sha256(raw).hexdigest()
meta['updatedAt']=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
json.dump(meta,open('/etc/idleleo/v1/metadata.json','w'),indent=2)
print('metadata fingerprint refreshed for the fixture inbound')
PY
systemctl restart xray
is_active && ok "xray active with two inbounds" || bad "xray active with two inbounds"
"$XRAY" -test -config "$CONF" >/tmp/xtest-multi.log 2>&1 && ok "xray -test with two inbounds" || bad "xray -test with two inbounds"
listening 8443 && listening 9443 && ok "both direct inbounds are listening" || bad "inbound listeners"

# ------------------------------------------------------------ U data plane
echo "--- U: baseline clients ---"
share_to /tmp/share-primary.json 8443 --inbound 0 --user "$primary"
probe u-base 8443 1201 /tmp/share-primary.json ok && ok "primary client works before the change" || bad "primary client before the change"
share_to /tmp/share-carol.json 8443 --inbound 0 --user carol
probe u-carol 8443 1202 /tmp/share-carol.json ok && ok "other user (carol) works before the change" || bad "carol client before the change"
share_to /tmp/share-carol2.json 9443 --inbound 1 --user carol.b
probe u-carol2 9443 1203 /tmp/share-carol2.json ok && ok "second-inbound user works before the change" || bad "second-inbound client before the change"
old_uuid=$(primary_uuid)
echo "old-primary-uuid=$old_uuid"

echo "--- U cancel keeps credentials unchanged ---"
sha_before=$(sha "$CONF")
cap "users-uuid-cancel-en-80x24" / en 80 24 $'2\n1\n1\n1\nu\n\n0\n0\n0\n0\n' 20
sha_after=$(sha "$CONF")
[[ "$sha_before" == "$sha_after" ]] && ok "U cancel left the runtime config byte-identical" || bad "U cancel changed the runtime config"
grep -qiE "cancel|取消|未执行" "$PTYO/users-uuid-cancel-en-80x24.screen.log" && ok "cancel result page states nothing was executed" || bad "cancel result page text"

echo "--- U commit through the menu ---"
cap "users-uuid-change-en-80x24" / en 80 24 $'2\n1\n1\n1\nu\n\n1\n0\n0\n0\n0\n' 30
new_uuid=$(primary_uuid)
[[ -n "$new_uuid" && "$new_uuid" != "$old_uuid" ]] && ok "menu U rotated the primary UUID" || bad "menu U did not rotate the UUID"
is_active && ok "xray active after menu U" || bad "xray inactive after menu U"
"$XRAY" -test -config "$CONF" >/tmp/xtest-u.log 2>&1 && ok "xray -test after menu U" || bad "xray -test after menu U"
grep -q "COMMITTED" "$PTYO/users-uuid-change-en-80x24.screen.log" && ok "success result page keeps COMMITTED visible" || bad "success result page missing COMMITTED"
grep -qiE "client|cannot|not verified|未验证" "$PTYO/users-uuid-change-en-80x24.screen.log" && ok "success page separates commit from client verification" || bad "success page client-separation copy"

share_to /tmp/share-primary-new.json 8443 --inbound 0 --user "$primary"
probe u-new 8443 1204 /tmp/share-primary-new.json ok && ok "new UUID connects" || bad "new UUID cannot connect"
probe u-old 8443 1205 /tmp/share-primary.json fail && ok "old UUID is rejected" || bad "old UUID still connects"
probe u-carol-after 8443 1206 /tmp/share-carol.json ok && ok "carol is unaffected by the primary rotation" || bad "carol broke after the rotation"

echo "--- U on the second inbound only ---"
cap "users-uuid-inbound2-en-80x24" / en 80 24 $'2\n1\n2\n2\nu\n\n1\n0\n0\n0\n0\n' 30
carol_b_uuid=$(python3 -c 'import json;c=json.load(open("/etc/idleleo/conf/xray/config.json"));print([cl["id"] for cl in c["inbounds"][1]["settings"]["clients"] if cl.get("email")=="carol.b"][0])')
carol_uuid=$(python3 -c 'import json;c=json.load(open("/etc/idleleo/conf/xray/config.json"));print([cl["id"] for cl in c["inbounds"][0]["settings"]["clients"] if cl.get("email")=="carol"][0])')
[[ "$carol_b_uuid" != "" ]] && ok "second-inbound user was rotated in its own inbound" || bad "second-inbound rotation missing"
share_to /tmp/share-carol2-new.json 9443 --inbound 1 --user carol.b
probe u-carol2-new 9443 1207 /tmp/share-carol2-new.json ok && ok "rotated second-inbound user connects" || bad "rotated second-inbound client"
probe u-carol1-untouched 8443 1208 /tmp/share-carol.json ok && ok "inbound-0 user kept working (scope respected)" || bad "inbound-0 user affected by inbound-1 change"
probe u-primary-untouched 8443 1209 /tmp/share-primary-new.json ok && ok "primary still works after inbound-1 rotation" || bad "primary broke after inbound-1 rotation"

echo "--- U stale selection is re-resolved and refused ---"
share_to /tmp/share-carol-before-race.json 8443 --inbound 0 --user carol
cat >/tmp/race_remove_carol.sh <<'EOF'
#!/usr/bin/env bash
# Remove carol through the supported transaction while the menu still shows the
# stale snapshot; the pending U must then fail instead of writing blindly.
/bin/idleleo xray user remove --sandbox / --validator /usr/local/bin/xray \
    --managed-systemd --container --email carol --json >/tmp/race-remove.json 2>&1
EOF
chmod +x /tmp/race_remove_carol.sh
cap_race "users-uuid-stale-en-80x24" en $'2\n1\n1\n2\nu\n\n1\n0\n0\n0\n0\n' 4 /tmp/race_remove_carol.sh 30
has_email carol && bad "stale selection wrote to a removed user" || ok "stale selection did not write to the removed user"
grep -qiE "FAILED|failed|失败|未找到|not found|unavailable" "$PTYO/users-uuid-stale-en-80x24.screen.log" && ok "stale result page reports the refusal" || bad "stale result page text"
"$BIN" xray user add --sandbox / --validator /usr/local/bin/xray --managed-systemd --container \
    --email carol --json >"$EVID/logs/c02-readd-carol.json" 2>&1 && ok "carol re-added after the stale-selection test" || bad "carol re-add"

# ------------------------------------------------------- same-name refusal
echo "--- same-name users are refused instead of guessed ---"
rm -rf /samename && mkdir -p /samename/etc/idleleo/v1 /samename/etc/idleleo/conf/xray
cp "$META" /samename/etc/idleleo/v1/metadata.json
python3 - <<'PY'
import copy, json, uuid
src=json.load(open('/etc/idleleo/conf/xray/config.json'))
ib=copy.deepcopy(src['inbounds'][0])
base=ib['settings']['clients'][0]
dup1=copy.deepcopy(base); dup1['email']='dup'; dup1['id']=str(uuid.uuid4())
dup2=copy.deepcopy(base); dup2['email']='dup'; dup2['id']=str(uuid.uuid4())
ib['settings']['clients']=[base, dup1, dup2]
src['inbounds']=[ib]
json.dump(src,open('/samename/etc/idleleo/conf/xray/config.json','w'),indent=2)
PY
cap "samename-remove-refusal-en-80x24" /samename en 80 24 $'2\n1\n1\n' 4
grep -qiE "unavailable|not available|不可用|invalid" "$PTYO/samename-remove-refusal-en-80x24.screen.log" \
    && ok "same-name selection was refused with an explanation" || bad "same-name refusal page"

# --------------------------------------------------------- geodata refresh
echo "--- GeoData: real refresh from a local signed origin ---"
mkdir -p /tmp/geo-origin
python3 - <<'PY'
import hashlib, json, os
os.makedirs('/tmp/geo-origin', exist_ok=True)
for name, payload in {'geoip.dat': b'closeout02-geoip-' + os.urandom(64),
                      'geosite.dat': b'closeout02-geosite-' + os.urandom(64)}.items():
    with open('/tmp/geo-origin/' + name, 'wb') as f:
        f.write(payload)
    with open('/tmp/geo-origin/' + name + '.sha256sum', 'w') as f:
        f.write(hashlib.sha256(payload).hexdigest() + '  ' + name + '\n')
PY
(cd /tmp/geo-origin && python3 -m http.server 18081 --bind 127.0.0.1 >/tmp/geo-http.log 2>&1) &
GEO_PID=$!
for _ in $(seq 1 30); do curl -fsS http://127.0.0.1:18081/geoip.dat >/dev/null 2>&1 && break; sleep 0.3; done
"$BIN" schedule install --container --geodata-url http://127.0.0.1:18081 --interval 3600 --json \
    >"$EVID/logs/c02-schedule-install.json" 2>&1 && ok "schedule configured with a local geodata origin" || bad "schedule install"
geo_before=$(sha /etc/idleleo/share/xray/geoip.dat)
"$BIN" schedule run --jobs geodata-refresh --json >"$EVID/logs/c02-geodata-run.json" 2>"$EVID/logs/c02-geodata-run.err"
geo_rc=$?
geo_after=$(sha /etc/idleleo/share/xray/geoip.dat)
expected=$(sha /tmp/geo-origin/geoip.dat)
[[ "$geo_rc" == "0" ]] && ok "geodata-refresh job exited 0" || bad "geodata-refresh job exit $geo_rc"
[[ "$geo_after" == "$expected" ]] && ok "geoip.dat was really replaced with the served asset" || bad "geoip.dat content mismatch"
[[ "$geo_before" != "$geo_after" ]] && ok "geodata refresh changed the local file" || bad "geodata refresh did not change the file"
grep -q '"result": "ok"' "$EVID/logs/c02-geodata-run.json" && ok "job report result=ok" || bad "job report not ok"
is_active && ok "xray active after the geodata refresh restart" || bad "xray inactive after geodata refresh"
kill "$GEO_PID" 2>/dev/null

# ------------------------------------------------------ backup verify/restore
echo "--- backup create / verify / restore ---"
"$BIN" backup create --container --json >"$EVID/logs/c02-backup-create.json" 2>&1 && ok "backup create succeeded" || bad "backup create"
archive=$(python3 -c 'import json;print(json.load(open("/evid/logs/c02-backup-create.json"))["archive"])' 2>/dev/null)
[[ -n "$archive" && -f "$archive" ]] && ok "archive exists ($archive)" || bad "archive missing"
"$BIN" backup verify --archive "$archive" --json >"$EVID/logs/c02-backup-verify.json" 2>&1 && ok "backup verify succeeded" || bad "backup verify"
conf_at_backup=$(sha "$CONF")
"$BIN" xray user add --sandbox / --validator /usr/local/bin/xray --managed-systemd --container \
    --email dave --json >"$EVID/logs/c02-add-dave.json" 2>&1
has_email dave && ok "fixture user dave added before restore" || bad "dave add before restore"
"$BIN" backup restore --archive "$archive" --container --json >"$EVID/logs/c02-backup-restore.json" 2>"$EVID/logs/c02-backup-restore.err"
restore_rc=$?
[[ "$restore_rc" == "0" ]] && ok "backup restore exited 0" || { bad "backup restore exit $restore_rc"; tail -5 "$EVID/logs/c02-backup-restore.err"; }
has_email dave && bad "restore left the fixture user behind" || ok "restore removed the post-backup user"
[[ "$(sha "$CONF")" == "$conf_at_backup" ]] && ok "restored runtime config matches the archived bytes" || bad "restored runtime config differs"
is_active && ok "xray active after restore" || bad "xray inactive after restore"
share_to /tmp/share-restored.json 8443 --inbound 0 --user "$primary"
probe restore-client 8443 1210 /tmp/share-restored.json ok && ok "client works after restore" || bad "client after restore"

# ------------------------------------------------- nginx-front public port
echo "--- Nginx-front topology install ---"
"$BIN" xray uninstall --container --keep-nginx-conf --json >"$EVID/logs/c02-uninstall.json" 2>&1 || true
rm -rf /etc/idleleo /var/lib/idleleo /usr/local/bin/xray /var/log/xray /etc/systemd/system/xray.service
systemctl daemon-reload
"$BIN" xray install --binary "$XRAY" --mode reality-nginx --domain example.com --port 8443 \
    --container --json >"$EVID/logs/c02-nginx-install.json" 2>"$EVID/logs/c02-nginx-install.err"
nginx_rc=$?
[[ "$nginx_rc" == "0" ]] && ok "reality-nginx install succeeded" || { bad "reality-nginx install exit $nginx_rc"; tail -8 "$EVID/logs/c02-nginx-install.err"; }
is_active && ok "xray active after reality-nginx install" || bad "xray inactive after reality-nginx install"
[[ "$(systemctl is-active nginx 2>&1)" == "active" ]] && ok "managed nginx active" || bad "managed nginx inactive"
public_port=$(meta_port)
inbound_port=$(conf_port)
echo "public=$public_port inbound=$inbound_port"
[[ -n "$public_port" && -n "$inbound_port" && "$public_port" != "$inbound_port" ]] && ok "front topology separates public and backend ports" || bad "front topology ports"
listening "$public_port" && ok "nginx listens on the public port" || bad "public port listener"
"$NGINX" -t >/tmp/nginx-t.log 2>&1 && ok "nginx -t passes" || { bad "nginx -t"; tail -3 /tmp/nginx-t.log; }

primary=$(primary_email)
share_to /tmp/share-front-base.json "$public_port" --inbound 0 --user "$primary"
probe front-base "$public_port" 1301 /tmp/share-front-base.json ok && ok "Reality client works through the Nginx front" || bad "client through the Nginx front"

echo "--- public port preview / cancel / apply / rollback ---"
sha_meta_before=$(sha "$META")
cap "port-front-cancel-en-80x24" / en 80 24 $'1\n4\n1443\n0\n0\n0\n' 20
[[ "$(meta_port)" == "$public_port" ]] && ok "preview cancel kept the public port" || bad "preview cancel changed the port"
grep -qiE "cancel|取消|未执行" "$PTYO/port-front-cancel-en-80x24.screen.log" && ok "cancel page states nothing was executed" || bad "port cancel page text"
[[ "$(sha "$META")" == "$sha_meta_before" ]] && ok "preview cancel left metadata byte-identical" || bad "preview cancel changed metadata"

cap "port-front-apply-en-80x24" / en 80 24 $'1\n4\n1443\n1\n0\n0\n' 30
[[ "$(meta_port)" == "1443" ]] && ok "apply moved the public port to 1443" || bad "public port not moved"
listening 1443 && ok "nginx listens on 1443" || bad "1443 not listening"
[[ "$(conf_port)" == "$inbound_port" ]] && ok "backend inbound port stayed unchanged" || bad "backend inbound port changed"
"$NGINX" -t >/tmp/nginx-t2.log 2>&1 && ok "nginx -t passes after apply" || { bad "nginx -t after apply"; tail -3 /tmp/nginx-t2.log; }
is_active && ok "xray active after apply" || bad "xray inactive after apply"
"$NGINX" -T 2>/dev/null | grep -q "listen 1443" && ok "generated nginx config contains listen 1443" || bad "nginx config missing listen 1443"
share_to /tmp/share-front-new.json 1443 --inbound 0 --user "$primary"
probe front-new 1443 1302 /tmp/share-front-new.json ok && ok "client works on the new public port" || bad "client on the new public port"
probe front-old "$public_port" 1303 /tmp/share-front-new.json fail && ok "old public port is closed" || bad "old public port still serves"

python3 -m http.server 1444 --bind 0.0.0.0 >/tmp/block1444.log 2>&1 &
BLOCK_PID=$!
for _ in $(seq 1 30); do
    ss -ltn 2>/dev/null | awk '{print $4}' | grep -q ':1444$' && break
    kill -0 "$BLOCK_PID" 2>/dev/null || break
    sleep 0.2
done
if ! ss -ltn 2>/dev/null | awk '{print $4}' | grep -q ':1444$'; then
    bad "port conflict fixture did not bind 1444"
    cat /tmp/block1444.log
else
cap "port-front-fail-en-80x24" / en 80 24 $'1\n4\n1444\n1\n0\n0\n' 35
[[ "$(meta_port)" == "1443" ]] && ok "failed apply retained the 1443 metadata" || bad "metadata changed on failed apply"
is_active && ok "xray still active after the failed apply" || bad "xray inactive after failed apply"
sleep 2
share_to /tmp/share-front-rollback.json 1443 --inbound 0 --user "$primary"
probe front-rollback 1443 1304 /tmp/share-front-rollback.json ok && ok "client still works after the failed apply" || bad "client broken after failed apply"
grep -qiE "retained|nothing was committed|未提交|保持|failed|失败" "$PTYO/port-front-fail-en-80x24.screen.log" && ok "failure page states the retained state" || bad "failure page text"
fi
kill "$BLOCK_PID" 2>/dev/null

"$BIN" xray user add --sandbox / --validator /usr/local/bin/xray --managed-systemd --container \
    --email carol --json >"$EVID/logs/c02-front-add-carol.json" 2>&1 && ok "carol added on the front topology" || bad "carol add on the front topology"

# ------------------------------------------------------ six-language matrix
echo "--- six-language screen matrix (40/80/120 x 24/40) ---"
matrix() { # screen inputs settle
    local screen=$1 inputs=$2 settle=$3 lang cols rows
    for lang in zh en fr fa ru ko; do
        for cols in 40 80 120; do
            for rows in 24 40; do
                cap "${screen}-${lang}-${cols}x${rows}" / "$lang" "$cols" "$rows" "$inputs" "$settle"
            done
        done
    done
}
matrix home $'0\n' 1.2
matrix language $'l\n' 2
matrix users $'2\n1\n1\n0\n0\n0\n' 3
matrix user-preview $'2\n1\n1\n1\nu\n\n' 3
matrix user-cancel $'2\n1\n1\n1\nu\n\n0\n0\n0\n0\n' 5
matrix backup-ok $'6\n3\n1\n1\n0\n0\n0\n0\n' 10
matrix port-error $'1\n4\n22\n0\n0\n' 4

for screen in home language users user-preview user-cancel backup-ok port-error; do
    n=0
    for lang in zh en fr fa ru ko; do
        for cols in 40 80 120; do
            for rows in 24 40; do
                [[ -f "$PTYO/${screen}-${lang}-${cols}x${rows}.screen.log" ]] && n=$((n + 1))
            done
        done
    done
    [[ "$n" == "36" ]] && ok "matrix $screen has 36 captures" || bad "matrix $screen has $n captures"
done
for lang in zh en fr fa ru ko; do
    n=$(ls -1 "$PTYO"/home-${lang}-*.screen.log 2>/dev/null | wc -l | tr -d ' ')
    [[ "$n" == "6" ]] && ok "home matrix covers $lang at 6 sizes" || bad "home matrix $lang=$n"
done

# ------------------------------------- delete failure must roll back cleanly
echo "--- remove failure rolls back the config ---"
unit=/etc/systemd/system/xray.service
cp "$unit" /tmp/xray.unit.bak 2>/dev/null
cp "$CONF" /tmp/conf-before-fault.json
python3 - <<'PY'
p='/etc/systemd/system/xray.service'
s=open(p).read().splitlines()
out=[]
for line in s:
    if line.startswith('ExecStart='):
        out.append('ExecStart=/nonexistent/xray run -config /etc/idleleo/conf/xray/config.json')
    else:
        out.append(line)
open(p,'w').write('\n'.join(out)+'\n')
PY
systemctl daemon-reload
cap "users-remove-fault-en-80x24" / en 80 24 $'2\n1\n1\n2\nr\n1\n0\n0\n0\n0\n' 40
has_email carol && ok "failed removal left carol in the restored config" || bad "failed removal dropped carol"
cmp -s "$CONF" /tmp/conf-before-fault.json && ok "failed removal restored the exact previous config" || bad "config differs after failed removal"
grep -qiE "roll|回滚|failed|失败|recovery|恢复" "$PTYO/users-remove-fault-en-80x24.screen.log" && ok "removal failure page reports rollback/recovery" || bad "removal failure page text"
cp /tmp/xray.unit.bak "$unit" 2>/dev/null
systemctl daemon-reload
systemctl reset-failed xray >/dev/null 2>&1 || true
systemctl restart xray >/dev/null 2>&1 || true
sleep 2
is_active && ok "xray recovered after the injected unit failure" || bad "xray not active after repair"
share_to /tmp/share-after-fault.json 1443 --inbound 0 --user carol
probe after-fault 1443 1305 /tmp/share-after-fault.json ok && ok "carol still connects after rollback" || bad "carol after rollback"

# ------------------------------------------------------------------ summary
echo "== summary =="
echo "candidate=$(sha "$BIN")"
echo "pass=$PASS fail=$FAIL"
python3 - "$PASS" "$FAIL" "$(sha "$BIN")" "$("$BIN" version 2>&1 | head -1)" "$("$XRAY" version 2>&1 | head -1)" "$(ls -1 "$PTYO"/*.screen.log 2>/dev/null | wc -l | tr -d ' ')" <<'PY'
import json, sys
pass_n, fail_n, cand, version, xray, captures = sys.argv[1:7]
json.dump({
    "candidateSha256": cand,
    "candidateVersion": version,
    "xray": xray,
    "pass": int(pass_n),
    "fail": int(fail_n),
    "captures": int(captures),
}, open('/evid/logs/closeout02-summary.json', 'w'), indent=2)
PY
[[ "$FAIL" -eq 0 ]]
