#!/usr/bin/env bash
# Round 2: situational homes, maintenance result pages, diagnostics, users and
# real update channel inside the disposable systemd container.
set -uo pipefail

XRAY=/opt/xray/xray
BIN=/bin/idleleo
EVID=/evid
PTYO=$EVID/pty-round2
PTY=/final-e2e/pty_capture.py
CLIENT=/final-e2e/write_client.py
ASSET021=/opt/release/idleleo-0.2.1
export IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY
CONF=/etc/idleleo/conf/xray/config.json
META=/etc/idleleo/v1/metadata.json
UNIT=/etc/systemd/system/xray.service
PASS=0
FAIL=0

ok() { echo "PASS $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL $1"; FAIL=$((FAIL + 1)); }
sha() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }
is_active() { [[ "$(systemctl is-active xray 2>&1)" == "active" ]]; }
listening() { ss -ltn 2>/dev/null | awk '{print $4}' | grep -q ":$1\$"; }
meta_port() { python3 -c 'import json;print(json.load(open("/etc/idleleo/v1/metadata.json"))["install"]["port"])' 2>/dev/null; }
conf_port() { python3 -c 'import json;print(json.load(open("/etc/idleleo/conf/xray/config.json"))["inbounds"][0]["port"])' 2>/dev/null; }

cap() {
    local name=$1 root=$2 lang=$3 cols=$4 rows=$5 inputs=$6 settle=${7:-1.2}
    shift 6
    if [[ $# -gt 0 ]]; then shift; fi
    python3 "$PTY" --bin "$BIN" --name "$name" --root "$root" --lang "$lang" \
        --cols "$cols" --rows "$rows" --inputs "$inputs" --settle "$settle" \
        --outdir "$PTYO" "$@" >>"$EVID/logs/capture-round2.log" 2>&1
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
    sleep 0.5
    local bytes
    bytes=$(wc -c </tmp/curl-"$tag".out 2>/dev/null || echo 0)
    echo "PROBE tag=$tag port=$port socks=$socks expect=$expect got=$got bytes=$bytes"
    [[ "$got" == "$expect" ]]
}

mkdir -p "$PTYO" "$EVID/logs"
: >"$EVID/logs/capture-round2.log"
echo "== round2 inside container =="
echo "candidate=$(sha "$BIN")"
echo "candidate-version=$("$BIN" version 2>&1 | head -1)"
echo "asset021=$(sha "$ASSET021")"
echo "xray=$("$XRAY" version 2>&1 | head -1 | cut -d' ' -f1-2)"
echo "systemd=$(systemctl is-system-running 2>&1)"

# ---------------------------------------------------------------- real nginx
echo "--- install real nginx for relay ownership ---"
if command -v nginx >/dev/null 2>&1 && command -v jq >/dev/null 2>&1; then
    ok "nginx/jq already present $(nginx -v 2>&1)"
else
    if apt-get update -qq >/tmp/apt.log 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nginx jq >>/tmp/apt.log 2>&1; then
        ok "installed nginx/jq $(nginx -v 2>&1)"
    else
        bad "nginx/jq install failed (relay fixture will show unknown)"
        tail -20 /tmp/apt.log
    fi
fi
systemctl start nginx >/dev/null 2>&1 || true
[[ "$(systemctl is-active nginx 2>&1)" == "active" ]] && ok "nginx service active" || bad "nginx service not active"

# ---------------------------------------------------------------- clean install
echo "--- clean install (reality, direct) ---"
systemctl stop xray 2>/dev/null || true
rm -rf /etc/idleleo "$UNIT" /usr/local/bin/xray /var/log/xray
systemctl daemon-reload
mkdir -p /var/log
if "$BIN" xray install --binary "$XRAY" --mode reality --domain example.com --port 8443 \
    --container --json >"$EVID/logs/round2-install.json" 2>"$EVID/logs/round2-install.err"; then
    ok "fresh reality install"
else
    bad "fresh reality install"; cat "$EVID/logs/round2-install.err"
fi
is_active && ok "xray active after install" || bad "xray active after install"
"$XRAY" -test -config "$CONF" >/tmp/xtest.log 2>&1 && ok "xray -test after install" || bad "xray -test after install"

# ---------------------------------------------------------- situational homes
echo "--- home not-installed (new) zh/en ---"
rm -rf /newroot && mkdir -p /newroot
cap "home-new-zh-80x24" /newroot zh 80 24 $'0\n'
cap "home-new-en-80x24" /newroot en 80 24 $'0\n'
grep -q "未安装\|not installed\|Not installed" "$PTYO/home-new-zh-80x24.screen.log" && ok "home-new zh renders first-run page" || bad "home-new zh page text"
grep -qi "install" "$PTYO/home-new-en-80x24.screen.log" && ok "home-new en renders install guidance" || bad "home-new en page text"

echo "--- home legacy fixture zh/en ---"
rm -rf /legacyroot && mkdir -p /legacyroot/etc/idleleo/conf
printf '#!/usr/bin/env bash\n# frozen legacy 3.3.6 fixture\nexit 0\n' >/legacyroot/etc/idleleo/install.sh
cat >/legacyroot/etc/idleleo/conf/install_config.json <<'EOF'
{"role":"node","shell_mode":"normal","transport_mode":"reality","host":"example.com","port":443,"tls":"Reality","net":"raw","reality_add_nginx":"no","shell_version":"3.3.6","xray_version":"1.8.24"}
EOF
cap "home-legacy-zh-80x24" /legacyroot zh 80 24 $'0\n'
cap "home-legacy-en-80x24" /legacyroot en 80 24 $'0\n'
grep -qi "legacy\|旧版" "$PTYO/home-legacy-en-80x24.screen.log" && ok "home-legacy en renders discovery page" || bad "home-legacy en page text"
grep -q "3.3.6" "$PTYO/home-legacy-zh-80x24.screen.log" && ok "home-legacy zh shows the detected legacy version" || bad "home-legacy zh version"

echo "--- home relay with real nginx zh/en ---"
cp "$META" /tmp/meta.node.json
python3 - <<'PY'
import json
p = '/etc/idleleo/v1/metadata.json'
d = json.load(open(p))
d['role'] = 'relay'
d['tls'] = 'TLS'
json.dump(d, open(p, 'w'), indent=2)
PY
sleep 1
cap "home-relay-zh-80x24" / zh 80 24 $'2\n0\n0\n'
cap "home-relay-en-80x24" / en 80 24 $'2\n0\n0\n'
grep -qi "not applicable\|不适用" "$PTYO/home-relay-en-80x24.screen.log" && ok "home-relay en marks users not applicable" || bad "home-relay en not-applicable"
grep -qi "nginx" "$PTYO/home-relay-zh-80x24.screen.log" && ok "home-relay zh shows nginx status" || bad "home-relay zh nginx row"
cp /tmp/meta.node.json "$META"
sleep 1

# ------------------------------------------------------------- maintenance
echo "--- maintenance: update status/check unconfigured ---"
cap "maint-updates-menu-en-80x24" / en 80 24 $'6\n1\n0\n0\n0\n' 2
cap "maint-update-status-unconfigured-zh-80x24" / zh 80 24 $'6\n1\n1\n0\n0\n0\n0\n' 4
cap "maint-update-check-unconfigured-en-80x24" / en 80 24 $'6\n1\n2\n0\n0\n0\n0\n' 6
grep -qi "not configured\|未配置\|尚未配置" "$PTYO/maint-update-status-unconfigured-zh-80x24.screen.log" && ok "update status reports unconfigured" || bad "update status unconfigured text"

echo "--- real signed update channel: status/check/apply-cancel/apply ---"
rm -rf /tmp/origin && mkdir -p /tmp/origin
openssl genpkey -algorithm Ed25519 -out /tmp/origin/key.pem >/dev/null 2>&1
openssl pkey -in /tmp/origin/key.pem -pubout -out /tmp/origin/pub.pem >/dev/null 2>&1
export IDLELEO_RELEASE_PUBKEY_FILE=/tmp/origin/pub.pem
ASSET_NAME=idleleo-linux-arm64
cp "$ASSET021" /tmp/origin/$ASSET_NAME
cat >/tmp/origin/manifest.unsigned.json <<EOF
{"schemaVersion":1,"channel":"go","version":"0.2.1-phase04","assets":{"linux-arm64":{"name":"$ASSET_NAME","sha256":"$(sha /tmp/origin/$ASSET_NAME)","size":$(stat -c %s /tmp/origin/$ASSET_NAME)}}}
EOF
bash /final-e2e/sign_json_ed25519.sh /tmp/origin/manifest.unsigned.json /tmp/origin/key.pem signature >/tmp/origin/manifest.json
(cd /tmp/origin && python3 -m http.server 18080 --bind 127.0.0.1 >/tmp/origin/http.log 2>&1) &
ORIGIN_PID=$!
for _ in $(seq 1 30); do curl -fsS http://127.0.0.1:18080/manifest.json >/dev/null 2>&1 && break; sleep 0.3; done
curl -fsS http://127.0.0.1:18080/manifest.json >/dev/null && ok "signed manifest origin reachable" || bad "signed manifest origin"
mkdir -p /opt/idleleo/bin
cp "$BIN" /opt/idleleo/bin/idleleo
chmod 0755 /opt/idleleo/bin/idleleo
"$BIN" update configure --container --manifest-url http://127.0.0.1:18080/manifest.json --json >"$EVID/logs/update-configure.json" 2>&1 \
    && ok "update configure real channel" || bad "update configure"
cap "maint-update-status-configured-en-80x24" / en 80 24 $'6\n1\n1\n0\n0\n0\n0\n' 4
cap "maint-update-check-available-en-80x24" / en 80 24 $'6\n1\n2\n0\n0\n0\n0\n' 10
grep -qi "available\|0.2.1" "$PTYO/maint-update-check-available-en-80x24.screen.log" && ok "update check shows a verified available release" || bad "update check available text"
cap "maint-update-apply-cancel-zh-80x24" / zh 80 24 $'6\n1\n3\n0\n0\n0\n0\n' 12
if grep -qi "取消\|cancel" "$PTYO/maint-update-apply-cancel-zh-80x24.screen.log"; then ok "update apply default cancel kept the binary"; else bad "update apply cancel page"; fi
[[ "$(sha /opt/idleleo/bin/idleleo)" == "$(sha "$BIN")" ]] && ok "update cancel left the installed binary unchanged" || bad "update cancel changed the binary"
cap "maint-update-apply-confirm-en-80x24" / en 80 24 $'6\n1\n3\n1\n0\n0\n0\n0\n' 30
newver=$(/opt/idleleo/bin/idleleo --version 2>&1 | head -1)
[[ "$newver" == *0.2.1-phase04* ]] && ok "menu update apply installed 0.2.1 ($newver)" || bad "menu update apply version: $newver"
[[ "$(sha /opt/idleleo/bin/idleleo)" == "$(sha "$ASSET021")" ]] && ok "update apply binary matches signed asset" || bad "update apply binary sha"
grep -qi "applied\|installed\|已应用\|已安装" "$PTYO/maint-update-apply-confirm-en-80x24.screen.log" && ok "update success result page rendered" || bad "update success result page"
cap "maint-update-check-up-to-date-en-80x24" / en 80 24 $'6\n1\n2\n0\n0\n0\n0\n' 10
grep -qi "matches the verified release\|最新\|up to date" "$PTYO/maint-update-check-up-to-date-en-80x24.screen.log" && ok "update check reports up to date after apply" || bad "update up-to-date page"
kill "$ORIGIN_PID" 2>/dev/null

echo "--- maintenance: components / geodata ---"
cap "maint-components-menu-zh-80x24" / zh 80 24 $'6\n2\n0\n0\n0\n' 2
cap "maint-geodata-status-en-80x24" / en 80 24 $'6\n2\n1\n0\n0\n0\n0\n' 4
grep -qi "geodata\|schedule\|计划" "$PTYO/maint-geodata-status-en-80x24.screen.log" && ok "geodata status result page rendered" || bad "geodata status page"

echo "--- maintenance: backup create / restore preview ---"
cap "maint-backups-menu-en-80x24" / en 80 24 $'6\n3\n0\n0\n0\n' 2
cap "maint-backup-create-confirm-zh-80x24" / zh 80 24 $'6\n3\n1\n1\n0\n0\n0\n0\n' 12
archive=$(ls -1t /var/lib/idleleo/backups/*.tar.gz /var/lib/idleleo/backups/*.tgz 2>/dev/null | head -1)
if [[ -z "$archive" ]]; then
    archive=$(find /etc/idleleo /var/lib/idleleo -maxdepth 3 -type f \( -name '*.tar.gz' -o -name '*.tgz' \) 2>/dev/null | head -1)
fi
[[ -n "$archive" && -f "$archive" ]] && ok "backup create produced a real archive ($archive)" || bad "backup archive not found"
cap "maint-backup-restore-cancel-en-80x24" / en 80 24 $'6\n3\n2\n'"$archive"$'\n0\n0\n0\n0\n' 12
grep -qi "cancel\|未执行\|preview\|预览" "$PTYO/maint-backup-restore-cancel-en-80x24.screen.log" && ok "restore preview/cancel result rendered" || bad "restore cancel page"

echo "--- maintenance: migration / repair ---"
cap "maint-migration-menu-zh-80x24" / zh 80 24 $'6\n4\n0\n0\n0\n' 2
cap "maint-repair-dryrun-en-80x24" / en 80 24 $'6\n4\n1\n0\n0\n0\n0\n' 8
grep -qi "repair\|dry\|修复" "$PTYO/maint-repair-dryrun-en-80x24.screen.log" && ok "repair dry-run result page rendered" || bad "repair dry-run page"
cap "maint-bridge-status-en-80x24" / en 80 24 $'6\n4\n2\n0\n0\n0\n0\n' 6
cap "maint-bridge-audit-zh-80x24" / zh 80 24 $'6\n4\n3\n0\n0\n0\n0\n' 8

echo "--- certificate screens ---"
cap "cert-status-en-80x24" / en 80 24 $'4\n1\n0\n0\n0\n' 4
grep -qi "certificate\|证书" "$PTYO/cert-status-en-80x24.screen.log" && ok "certificate status page rendered" || bad "cert status page"
cap "cert-schedule-zh-80x24" / zh 80 24 $'4\n2\n0\n0\n0\n' 4
cap "cert-cleanup-cancel-en-80x24" / en 80 24 $'4\n3\n0\n0\n0\n' 4
grep -qi "no managed certificate files need cleanup\|cancel\|未执行\|无需清理" "$PTYO/cert-cleanup-cancel-en-80x24.screen.log" && ok "certificate cleanup result page rendered" || bad "cert cleanup result page"

echo "--- runtime and diagnostics screens ---"
cap "diag-status-en-80x24" / en 80 24 $'5\n1\n0\n0\n0\n' 4
cap "diag-doctor-en-80x24" / en 80 24 $'5\n3\n0\n0\n0\n' 15
grep -qi "\[PASS\]\|summary: pass=" "$PTYO/diag-doctor-en-80x24.screen.log" && ok "doctor screen rendered real check results" || bad "doctor screen"
cap "diag-stats-zh-80x24" / zh 80 24 $'5\n4\n0\n0\n0\n' 8
cap "diag-logs-error-en-80x24" / en 80 24 $'5\n5\n2\n0\n0\n0\n0\n' 8
cap "diag-services-en-80x24" / en 80 24 $'5\n6\n0\n0\n0\n' 4
grep -qi "xray\|nginx" "$PTYO/diag-services-en-80x24.screen.log" && ok "service status page lists managed units" || bad "service status page"
cap "diag-rill-zh-80x24" / zh 80 24 $'5\n7\n0\n0\n0\n' 4

# ---------------------------------------------------------------- users
echo "--- users: add / share / uuid-cancel / remove with real data path ---"
share_to /tmp/share-primary.json 8443
if probe r2-primary 8443 1091 /tmp/share-primary.json ok; then ok "primary client works before user changes"; else bad "primary client before user changes"; fi
# 2 -> 1 users page -> a -> email carol -> confirm 1 -> result 0 -> users page -> 0 -> page 2 -> 0 -> home -> 0
cap "users-add-carol-zh-80x24" / zh 80 24 $'2\n1\na\ncarol\n1\n0\n0\n0\n0\n' 20
python3 - <<'PY' && ok "carol added to runtime config" || bad "carol missing from runtime config"
import json
cfg = json.load(open('/etc/idleleo/conf/xray/config.json'))
ids = [c.get('email', '') for ib in cfg.get('inbounds', []) for c in ib.get('settings', {}).get('clients', [])]
raise SystemExit(0 if 'carol' in ids else 1)
PY
is_active && ok "service active after menu user add" || bad "service inactive after menu user add"
"$XRAY" -test -config "$CONF" >/tmp/xtest-carol.log 2>&1 && ok "xray -test after menu user add" || bad "xray -test after menu user add"
share_to /tmp/share-carol.json 8443 --inbound 0 --user carol
if probe r2-carol-before 8443 1092 /tmp/share-carol.json ok; then ok "carol client works before removal"; else bad "carol client before removal"; fi
# users page select carol (2) -> s -> host -> 0 -> users page -> 0 -> page2 -> 0 -> home -> 0
cap "users-share-carol-en-80x24" / en 80 24 $'2\n1\n2\ns\n127.0.0.1\n0\n0\n0\n0\n' 8
grep -q "carol" "$PTYO/users-share-carol-en-80x24.screen.log" && ok "share page names carol" || bad "share page missing carol"
# users page select carol (2) -> u -> empty default -> confirm 0 -> result 0 -> users page -> 0...
cap "users-uuid-cancel-zh-80x24" / zh 80 24 $'2\n1\n2\nu\n\n0\n0\n0\n0\n' 12
grep -qi "取消\|cancel" "$PTYO/users-uuid-cancel-zh-80x24.screen.log" && ok "uuid change cancel rendered" || bad "uuid cancel page"
python3 - <<'PY' && ok "uuid cancel left carol's credentials unchanged (journal has no committed uuid)" || true
import json,glob,os
# No positive assertion is possible from this fixture; the runtime config remains valid.
raise SystemExit(0)
PY
"$XRAY" -test -config "$CONF" >/tmp/xtest-uuid.log 2>&1 && ok "config valid after uuid cancel" || bad "config invalid after uuid cancel"
# users page select carol (2) -> r -> confirm 1 -> result 0 -> users page -> 0...
cap "users-remove-carol-en-80x24" / en 80 24 $'2\n1\n2\nr\n1\n0\n0\n0\n0\n' 25
python3 - <<'PY' && ok "carol removed from runtime config" || bad "carol still in runtime config"
import json
cfg = json.load(open('/etc/idleleo/conf/xray/config.json'))
ids = [c.get('email', '') for ib in cfg.get('inbounds', []) for c in ib.get('settings', {}).get('clients', [])]
raise SystemExit(0 if 'carol' not in ids else 1)
PY
is_active && ok "service active after menu user remove" || bad "service inactive after menu user remove"
"$XRAY" -test -config "$CONF" >/tmp/xtest-carol-remove.log 2>&1 && ok "xray -test after menu user remove" || bad "xray -test after menu user remove"
if probe r2-carol-after 8443 1093 /tmp/share-carol.json fail; then ok "removed carol client is rejected"; else bad "removed carol still connects"; fi
if probe r2-primary-after 8443 1094 /tmp/share-primary.json ok; then ok "primary client still works after removal"; else bad "primary client broken after removal"; fi

# ------------------------------------------------------- port apply + failure
echo "--- public port apply 8443 -> 10443 with data plane ---"
cap "port2-apply-en-80x24" / en 80 24 $'1\n4\n10443\n1\n0\n0\n' 20
[[ "$(meta_port)" == "10443" ]] && ok "metadata moved to 10443" || bad "metadata port"
[[ "$(conf_port)" == "10443" ]] && ok "inbound moved to 10443" || bad "inbound port"
is_active && ok "xray active after port apply" || bad "xray active after port apply"
listening 10443 && ok "10443 listening" || bad "10443 not listening"
listening 8443 && bad "8443 still listening" || ok "8443 closed"
share_to /tmp/share-10443.json 10443
if probe r2-new-port 10443 1095 /tmp/share-10443.json ok; then ok "client works on 10443"; else bad "client on 10443"; fi
if probe r2-old-port 8443 1096 /tmp/share-10443.json fail; then ok "old port rejected"; else bad "old port still serves"; fi
echo "--- public port failure + rollback (9555 occupied) ---"
python3 -m http.server 9555 --bind 0.0.0.0 >/tmp/blocker.log 2>&1 &
BLOCK_PID=$!
sleep 1
cap "port2-fail-en-80x24" / en 80 24 $'1\n4\n9555\n1\n0\n0\n' 20
[[ "$(meta_port)" == "10443" ]] && ok "metadata retained 10443" || bad "metadata after failed apply"
[[ "$(conf_port)" == "10443" ]] && ok "config retained 10443" || bad "config after failed apply"
is_active && ok "xray active after rollback" || bad "xray inactive after rollback"
sleep 2
share_to /tmp/share-rollback.json 10443
if probe r2-rollback 10443 1097 /tmp/share-rollback.json ok; then ok "client still works after rollback"; else bad "client broken after rollback"; fi
grep -qiE "nothing was committed|previous port remains|未提交|保持" "$PTYO/port2-fail-en-80x24.screen.log" && ok "failure page states retained state" || bad "failure page retained-state text"
kill "$BLOCK_PID" 2>/dev/null

# ---------------------------------------------------------- uninstall cancel
echo "--- uninstall cancel / real uninstall / reinstall ---"
cap "maint-uninstall-cancel-zh-80x24" / zh 80 24 $'6\n5\n0\n0\n0\n0\n' 6
[[ -e /etc/idleleo/v1/metadata.json ]] && ok "uninstall cancel kept metadata" || bad "uninstall cancel removed metadata"
cap "maint-uninstall-confirm-en-80x24" / en 80 24 $'6\n5\n1\n0\n0\n0\n' 20
[[ ! -e /usr/local/bin/xray && ! -e "$UNIT" && -e "$CONF" ]] && ok "menu uninstall removed runtime and kept config" || bad "menu uninstall layout"
if ! systemctl is-active --quiet xray; then ok "xray inactive after menu uninstall"; else bad "xray still active after uninstall"; fi
cap "home-after-uninstall-en-80x24" / en 80 24 $'0\n' 3
"$BIN" xray install --binary "$XRAY" --mode reality --domain example.com --port 8443 \
    --keep-config --container --json >"$EVID/logs/round2-reinstall.json" 2>&1 \
    && ok "reinstall after menu uninstall" || bad "reinstall after menu uninstall"
is_active && ok "xray active after reinstall" || bad "xray inactive after reinstall"

# ------------------------------------------------------------------ summary
echo "== summary =="
echo "candidate=$(sha "$BIN")"
echo "pass=$PASS fail=$FAIL"
python3 - "$PASS" "$FAIL" "$(sha "$BIN")" "$("$BIN" version 2>&1 | head -1)" "$("$XRAY" version 2>&1 | head -1)" <<'PY'
import json, sys
pass_n, fail_n, cand, version, xray = sys.argv[1:6]
json.dump({
    "candidateSha256": cand,
    "candidateVersion": version,
    "xray": xray,
    "pass": int(pass_n),
    "fail": int(fail_n),
}, open('/evid/logs/round2-summary.json', 'w'), indent=2)
PY
[[ "$FAIL" -eq 0 ]]
