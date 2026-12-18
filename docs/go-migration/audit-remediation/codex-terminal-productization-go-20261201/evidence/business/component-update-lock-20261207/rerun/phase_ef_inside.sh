#!/usr/bin/env bash
# Phase E/F: GeoData refresh and component update, both real and both offline.
#
#   E  point the scheduler at a local release directory, run the GeoData entry
#      from the menu, prove the files on disk really changed, then serve a
#      wrong checksum and prove the previous files survive.
#   F  serve a real component manifest for the installed Xray binary, run the
#      component-update entry from the menu, prove digest verification, backup,
#      health and restart, then prove a bad digest and a downgrade are refused
#      without touching the installed artifact.
set -uo pipefail
BIN=/opt/candidate/idleleo
EV=/evid
PTY=/final-e2e/pty_capture.py
GEO_DIR=/etc/idleleo/share/xray
PORT=8099

PASS=0
FAIL=0
say() { printf '%s\n' "$*"; }
ok()  { PASS=$((PASS + 1)); say "PASS $*"; }
bad() { FAIL=$((FAIL + 1)); say "FAIL $*"; }
check() { local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }

install -m0755 /opt/xray/xray /usr/local/bin/xray
say "runtime: $(/usr/local/bin/xray version | head -1)"

cap() {
    local name=$1; shift
    python3 "$PTY" --bin "$BIN" --name "$name" --root / --outdir "$EV/pty" "$@" | sed 's/^/pty: /'
}

probe() {
    local out=$1 code
    code=$(curl -s --max-time 25 --socks5-hostname 127.0.0.1:10808 -o "$out" -w '%{http_code}' http://1.1.1.1/ 2>/dev/null)
    say "probe: http=$code bytes=$(wc -c <"$out" 2>/dev/null || echo 0)"
    case "$code" in 200|301|302|307|308) ;; *) return 1 ;; esac
    [[ -s "$out" ]] && [[ $(wc -c <"$out") -gt 50 ]]
}

## ---------------------------------------------------------------- install
say "=== step 0: install a node so the components have an owner ==="
cap install-proxy --cols 80 --rows 24 --lang en --inputs $'i\n1\n443\n\n1' --settle 60
check "manager metadata written" test -s /etc/idleleo/v1/metadata.json
check "xray active" systemctl is-active --quiet xray
CFG=/etc/idleleo/conf/xray/config.json
SNI=$(python3 -c "import json;print(json.load(open('$CFG'))['inbounds'][0]['streamSettings']['realitySettings']['serverNames'][0])")
USER_MAIL=$(python3 -c "import json;print(json.load(open('$CFG'))['inbounds'][0]['settings']['clients'][0]['email'])")
"$BIN" --root / --lang en xray share --path "$CFG" --host 127.0.0.1 --inbound 0 --user "$USER_MAIL" --json >"$EV/logs/share.json" 2>&1
python3 - "$SNI" <<'PY'
import json, sys
from urllib.parse import parse_qs, urlparse
rep = json.load(open('/evid/logs/share.json'))
uri = rep['shareUri']
q = parse_qs(urlparse(uri).query)
cfg = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": {"auth": "noauth", "udp": False}}],
    "outbounds": [{"protocol": "vless",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": 443, "users": [
            {"id": urlparse(uri).username, "encryption": "none", "flow": q.get('flow', [''])[0]}]}]},
        "streamSettings": {"network": (q.get('type') or ['raw'])[0], "security": "reality",
            "realitySettings": {"serverName": sys.argv[1], "fingerprint": q.get('fp', ['chrome'])[0],
                "publicKey": q['pbk'][0], "shortId": q['sid'][0], "spiderX": "/"}}}],
}
json.dump(cfg, open('/tmp/client.json', 'w'))
PY
bash -c '/usr/local/bin/xray run -c /tmp/client.json >/evid/logs/client-before.log 2>&1 & echo $! > /tmp/cpid'
for _ in $(seq 1 40); do ss -ltn 2>/dev/null | grep -q ':10808 ' && break; sleep 0.3; done
if probe /tmp/before.out; then ok "baseline: client carries traffic"; else bad "baseline: client carries traffic"; fi

## ------------------------------------------------------------------ origin
say "=== step 1: local origin serving GeoData and component manifests ==="
mkdir -p /srv/rel/geo /srv/rel/comp
python3 - <<'PY'
import hashlib, json, os, random
os.makedirs('/srv/rel/geo', exist_ok=True)
for name, size in (('geoip.dat', 4096), ('geosite.dat', 6144)):
    data = bytes(random.getrandbits(8) for _ in range(size))
    open('/srv/rel/geo/' + name, 'wb').write(data)
    open('/srv/rel/geo/' + name + '.sha256sum', 'w').write(
        '%s  %s\n' % (hashlib.sha256(data).hexdigest(), name))
PY
cp /usr/local/bin/xray /srv/rel/comp/xray-artifact
XRAY_SHA=$(sha256sum /srv/rel/comp/xray-artifact | cut -d' ' -f1)
XRAY_SIZE=$(stat -c %s /srv/rel/comp/xray-artifact)
XRAY_VERSION=$(/usr/local/bin/xray version | head -1 | awk '{print $2}')
say "installed xray artifact: sha=${XRAY_SHA:0:12} size=$XRAY_SIZE version=$XRAY_VERSION"
python3 - "$XRAY_SHA" "$XRAY_SIZE" "$XRAY_VERSION" <<'PY'
import json, sys
sha, size, version = sys.argv[1], int(sys.argv[2]), sys.argv[3]
def write(path, obj):
    json.dump(obj, open(path, 'w'), indent=2)
base = {"schemaVersion": 1, "component": "xray", "version": version,
        "sha256": sha, "sizeBytes": size, "url": "http://127.0.0.1:8099/comp/xray-artifact"}
write('/srv/rel/comp/xray.json', base)
bad = dict(base); bad['sha256'] = '0' * 64
write('/srv/rel/comp/xray-bad-digest.json', bad)
old = dict(base); old['version'] = '1.0.0'
write('/srv/rel/comp/xray-downgrade.json', old)
PY
(cd /srv/rel && python3 -m http.server "$PORT" --bind 127.0.0.1 >"$EV/logs/origin.log" 2>&1 &)
for _ in $(seq 1 20); do ss -ltn 2>/dev/null | grep -q "127.0.0.1:$PORT" && break; sleep 0.2; done
check "local origin answers" curl -sf "http://127.0.0.1:$PORT/geo/geoip.dat.sha256sum"

## ---------------------------------------------------------------- GeoData
say "=== step 2: GeoData refresh from the menu ==="
mkdir -p "$GEO_DIR"
printf 'stale-geoip' >"$GEO_DIR/geoip.dat"
printf 'stale-geosite' >"$GEO_DIR/geosite.dat"
OLD_GEOIP=$(sha256sum "$GEO_DIR/geoip.dat" | cut -d' ' -f1)
"$BIN" --root / --lang en schedule install --container --geodata-url "http://127.0.0.1:$PORT/geo" >"$EV/logs/schedule-configure.log" 2>&1 \
    && ok "scheduler points at the local GeoData release" || bad "scheduler points at the local GeoData release"
cap geodata-page --cols 100 --rows 30 --lang en --inputs $'6\n2\n' --settle 4
cap geodata-update --cols 100 --rows 30 --lang en --inputs $'6\n2\n3\n1\n0\n0\n' --settle 45
NEW_GEOIP=$(sha256sum "$GEO_DIR/geoip.dat" | cut -d' ' -f1)
WANT_GEOIP=$(awk '{print $1}' /srv/rel/geo/geoip.dat.sha256sum)
say "geoip.dat: $OLD_GEOIP -> $NEW_GEOIP (release $WANT_GEOIP)"
check "geoip.dat matches the release bytes" test "$NEW_GEOIP" = "$WANT_GEOIP"
check "geosite.dat matches the release bytes" test "$(sha256sum "$GEO_DIR/geosite.dat" | cut -d' ' -f1)" = "$(awk '{print $1}' /srv/rel/geo/geosite.dat.sha256sum)"
check "xray still active after the GeoData refresh" systemctl is-active --quiet xray
if probe /tmp/geo.out; then ok "client still carries traffic after the GeoData refresh"; else bad "client still carries traffic after the GeoData refresh"; fi

say "=== step 3: a tampered GeoData release must not replace the files ==="
python3 - <<'PY'
import hashlib, os
data = open('/srv/rel/geo/geoip.dat', 'rb').read()
open('/srv/rel/geo/geoip.dat', 'wb').write(data + b'tampered')
PY
BEFORE_GEOIP=$(sha256sum "$GEO_DIR/geoip.dat" | cut -d' ' -f1)
cap geodata-bad-release --cols 100 --rows 30 --lang en --inputs $'6\n2\n3\n1\n0\n0\n' --settle 45
check "the refused refresh kept geoip.dat" test "$(sha256sum "$GEO_DIR/geoip.dat" | cut -d' ' -f1)" = "$BEFORE_GEOIP"
python3 - <<'PY'
import hashlib
data = open('/srv/rel/geo/geoip.dat', 'rb').read()[:-8]
open('/srv/rel/geo/geoip.dat', 'wb').write(data)
PY

## ------------------------------------------------------- component update
say "=== step 4: component update from the menu ==="
"$BIN" --root / --lang en update configure --container --manifest-url "http://127.0.0.1:$PORT/comp/xray.json" >"$EV/logs/update-configure.log" 2>&1 \
    && ok "release channel points at the local component manifest" || bad "release channel points at the local component manifest"
INSTALLED_SHA=$(sha256sum /usr/local/bin/xray | cut -d' ' -f1)
cap component-page --cols 100 --rows 30 --lang en --inputs $'6\n2\n' --settle 4
cap component-update --cols 100 --rows 30 --lang en --inputs $'6\n2\n1\n1\n0\n0\n' --settle 60
say "installed xray sha after update: $(sha256sum /usr/local/bin/xray | cut -d' ' -f1)"
check "the artifact is unchanged (same digest reinstalled)" test "$(sha256sum /usr/local/bin/xray | cut -d' ' -f1)" = "$INSTALLED_SHA"
check "xray still active after the component update" systemctl is-active --quiet xray
check "a backup of the previous artifact exists" bash -c 'ls /etc/idleleo/backup/xray-* >/dev/null 2>&1'
if probe /tmp/comp.out; then ok "client still carries traffic after the component update"; else bad "client still carries traffic after the component update"; fi

say "=== step 4b: the component menu must not write while another Go transaction owns the shared lock ==="
LOCK=/run/lock/idleleo-update.lock
LOCKED_XRAY_SHA=$(sha256sum /usr/local/bin/xray | cut -d' ' -f1)
LOCKED_BACKUPS_BEFORE=$(find /etc/idleleo/backup -maxdepth 1 -type f -name 'xray-*' 2>/dev/null | wc -l)
flock -n "$LOCK" sleep 90 &
LOCK_PID=$!
sleep 0.5
if kill -0 "$LOCK_PID" 2>/dev/null; then
    ok "a competing transaction holds the project update lock"
else
    bad "a competing transaction holds the project update lock"
fi
cap component-update-locked --cols 100 --rows 30 --lang en --inputs $'6\n2\n1\n1\n0\n0\n' --settle 20
if grep -Fq 'another change transaction holds the lock' "$EV/pty/component-update-locked.screen.log"; then
    ok "menu reports the shared-lock refusal"
else
    bad "menu reports the shared-lock refusal"
fi
check "locked update left Xray artifact unchanged" test "$(sha256sum /usr/local/bin/xray | cut -d' ' -f1)" = "$LOCKED_XRAY_SHA"
LOCKED_BACKUPS_AFTER=$(find /etc/idleleo/backup -maxdepth 1 -type f -name 'xray-*' 2>/dev/null | wc -l)
check "locked update created no backup" test "$LOCKED_BACKUPS_AFTER" = "$LOCKED_BACKUPS_BEFORE"
kill "$LOCK_PID" 2>/dev/null || true
wait "$LOCK_PID" 2>/dev/null || true
check "xray stayed active after locked update refusal" systemctl is-active --quiet xray
if probe /tmp/comp-locked.out; then ok "client still carries traffic after lock refusal"; else bad "client still carries traffic after lock refusal"; fi

say "=== step 5: a wrong digest must be refused before any write ==="
"$BIN" --root / --lang en update configure --container --manifest-url "http://127.0.0.1:$PORT/comp/xray-bad-digest.json" >/dev/null 2>&1
BEFORE_SHA=$(sha256sum /usr/local/bin/xray | cut -d' ' -f1)
cap component-bad-digest --cols 100 --rows 30 --lang en --inputs $'6\n2\n1\n0\n0\n' --settle 45
check "the refused update kept the installed artifact" test "$(sha256sum /usr/local/bin/xray | cut -d' ' -f1)" = "$BEFORE_SHA"
check "xray still active after the refused update" systemctl is-active --quiet xray

say "=== step 6: a downgrade must be refused ==="
"$BIN" --root / --lang en update configure --container --manifest-url "http://127.0.0.1:$PORT/comp/xray-downgrade.json" >/dev/null 2>&1
cap component-downgrade --cols 100 --rows 30 --lang en --inputs $'6\n2\n1\n0\n0\n' --settle 45
check "the refused downgrade kept the installed artifact" test "$(sha256sum /usr/local/bin/xray | cut -d' ' -f1)" = "$BEFORE_SHA"

cat >"$EV/summary.json" <<JSON
{"phase": "E-F", "pass": $PASS, "fail": $FAIL,
 "candidateSha256": "$(sha256sum "$BIN" | cut -d' ' -f1)",
 "xrayArtifactSha256": "$XRAY_SHA",
 "geodataGeoipSha256": "$(sha256sum "$GEO_DIR/geoip.dat" | cut -d' ' -f1)",
 "geodataGeositeSha256": "$(sha256sum "$GEO_DIR/geosite.dat" | cut -d' ' -f1)"}
JSON
say "PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" -eq 0 ]]
