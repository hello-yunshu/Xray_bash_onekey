#!/usr/bin/env bash
# Phase B/C/D: real daily tasks on an installed node.
#
#   B  add a user through the simplified page, prove the new user and the
#      existing user both carry traffic, and prove cancel / EOF / Ctrl-C write
#      nothing.
#   C  edit the Reality camouflage name through the menu, prove the new name
#      works and the old one is rejected, and prove the default answer cancels.
#   D  change the public port, prove the listener and the client follow it, then
#      force a busy port and prove the failure keeps the old port.
set -uo pipefail
BIN=/opt/candidate/idleleo
EV=/evid
PTY=/final-e2e/pty_capture.py
CFG=/etc/idleleo/conf/xray/config.json
META=/etc/idleleo/v1/metadata.json
PASS=0
FAIL=0

say() { printf '%s\n' "$*"; }
ok()  { PASS=$((PASS + 1)); say "PASS $*"; }
bad() { FAIL=$((FAIL + 1)); say "FAIL $*"; }
check() { local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }

install -m0755 /opt/xray/xray /usr/local/bin/xray
CLIENT=/usr/local/bin/xray-client
install -m0755 /opt/xray/xray "$CLIENT"
say "runtime: $("$CLIENT" version | head -1)"

cap() {
    local name=$1; shift
    python3 "$PTY" --bin "$BIN" --name "$name" --root / --outdir "$EV/pty" "$@" | sed 's/^/pty: /'
}

probe() { # out -> pass/fail through an already-running client on :10808
    local out=$1 code
    code=$(curl -s --max-time 25 --socks5-hostname 127.0.0.1:10808 -o "$out" -w '%{http_code}' http://1.1.1.1/ 2>/dev/null)
    say "probe: http=$code bytes=$(wc -c <"$out" 2>/dev/null || echo 0)"
    case "$code" in 200|301|302|307|308) ;; *) return 1 ;; esac
    [[ -s "$out" ]] && [[ $(wc -c <"$out") -gt 50 ]]
}

# client_for <user> <port> <sni> <outfile> -> writes a client config
client_for() {
    local user=$1 port=$2 sni=$3 out=$4
    "$BIN" --root / --lang en xray share --path "$CFG" --host 127.0.0.1 --inbound 0 \
        --user "$user" --json >"$EV/logs/share-$user.json" 2>"$EV/logs/share-$user.err" || return 1
    python3 - "$EV/logs/share-$user.json" "$port" "$sni" "$out" <<'PY'
import json, sys
from urllib.parse import parse_qs, urlparse
report = json.load(open(sys.argv[1]))
uri = report["shareUri"]
q = parse_qs(urlparse(uri).query)
port, sni, out = int(sys.argv[2]), sys.argv[3], sys.argv[4]
network = (q.get("type") or ["raw"])[0]
cfg = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"listen": "127.0.0.1", "port": 10808, "protocol": "socks",
                  "settings": {"auth": "noauth", "udp": False}}],
    "outbounds": [{
        "protocol": "vless",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": port, "users": [
            {"id": urlparse(uri).username, "encryption": "none", "flow": q.get("flow", [""])[0]}]}]},
        "streamSettings": {
            "network": network,
            "security": q["security"][0],
            "realitySettings": {
                "serverName": sni, "fingerprint": q.get("fp", ["chrome"])[0],
                "publicKey": q["pbk"][0], "shortId": q["sid"][0], "spiderX": "/"}},
    }],
}
if q["security"][0] != "reality":
    cfg["outbounds"][0]["streamSettings"] = {"network": network, "security": q["security"][0],
        "tlsSettings": {"serverName": sni, "fingerprint": q.get("fp", ["chrome"])[0]}}
json.dump(cfg, open(out, "w"))
PY
}

run_client() { # cfgfile logfile -> start, probe, stop
    local cfg=$1 log=$2 out=${3:-/tmp/probe.out}
    "$CLIENT" run -c "$cfg" >"$log" 2>&1 &
    local pid=$!
    for _ in $(seq 1 40); do ss -ltn 2>/dev/null | grep -q ':10808 ' && break; sleep 0.3; done
    probe "$out"
    local rc=$?
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    return $rc
}

# ------------------------------------------------------------------ install
say "=== step 0: install a Reality node through the menu ==="
cap install-proxy --cols 80 --rows 24 --lang en --inputs $'i\n1\n443\n\n1' --settle 60
check "manager metadata written" test -s "$META"
check "xray active" systemctl is-active --quiet xray
check "listener on 443" bash -c 'ss -ltn | grep -q ":443 "'
SNI=$(python3 -c "import json;d=json.load(open('$CFG'));print(d['inbounds'][0]['streamSettings']['realitySettings']['serverNames'][0])")
say "installed SNI: $SNI"
FIRST_USER=$(python3 -c "import json;d=json.load(open('$CFG'));print(d['inbounds'][0]['settings']['clients'][0]['email'])")
say "installed user: $FIRST_USER"
if client_for "$FIRST_USER" 443 "$SNI" /tmp/client-first.json; then ok "share report for the installed user"; else bad "share report for the installed user"; fi
if run_client /tmp/client-first.json "$EV/logs/client-first.log" /tmp/first.out; then
    ok "installed user carries traffic"
else
    bad "installed user carries traffic"
fi

# ---------------------------------------------------------- B: add a user
say "=== step B1: the add-user page is its own simplified input page ==="
cap add-user-page-100x30 --cols 100 --rows 30 --lang en --inputs $'2\n2\n' --settle 4
cap add-user-page-80x24 --cols 80 --rows 24 --lang en --inputs $'2\n2\n' --settle 4

say "=== step B2: cancel keeps the config byte-identical ==="
BEFORE_SHA=$(sha256sum "$CFG" | cut -d' ' -f1)
cap add-user-cancel --cols 100 --rows 30 --lang en --inputs $'2\n2\ne2e-cancel\n0\n0\n' --settle 12
check "cancel left the runtime config untouched" test "$(sha256sum "$CFG" | cut -d' ' -f1)" = "$BEFORE_SHA"

say "=== step B3: Ctrl-C at the name prompt writes nothing ==="
cap add-user-ctrlc --cols 100 --rows 30 --lang en --inputs $'2\n2\n<CTRL-C>' --settle 12
check "Ctrl-C left the runtime config untouched" test "$(sha256sum "$CFG" | cut -d' ' -f1)" = "$BEFORE_SHA"

say "=== step B4: EOF at the name prompt writes nothing ==="
cap add-user-eof --cols 100 --rows 30 --lang en --inputs $'2\n2\n<CTRL-D>' --settle 12
check "EOF left the runtime config untouched" test "$(sha256sum "$CFG" | cut -d' ' -f1)" = "$BEFORE_SHA"

say "=== step B5: add e2e-bob for real ==="
cap add-user-confirm --cols 100 --rows 30 --lang en --inputs $'2\n2\ne2e-bob\n1\n0\n0\n' --settle 30
if python3 -c "
import json,sys
d=json.load(open('$CFG'))
sys.exit(0 if any(c.get('email')=='e2e-bob' for i in d['inbounds'] for c in i.get('settings',{}).get('clients',[])) else 1)"; then
    ok "the menu added e2e-bob to the runtime config"
else
    bad "the menu added e2e-bob to the runtime config"
fi
BOB_UUID=$(python3 -c "
import json
d=json.load(open('$CFG'))
for i in d['inbounds']:
    for c in i.get('settings',{}).get('clients',[]):
        if c.get('email')=='e2e-bob': print(c['id']); break
")
say "e2e-bob uuid: ${BOB_UUID:0:8}…"
if client_for e2e-bob 443 "$SNI" /tmp/client-bob.json; then ok "share report for the new user"; else bad "share report for the new user"; fi
if run_client /tmp/client-bob.json "$EV/logs/client-bob.log" /tmp/bob.out; then
    ok "the new user carries traffic"
    BOB_OK=yes
else
    bad "the new user carries traffic"
    BOB_OK=no
fi
if run_client /tmp/client-first.json "$EV/logs/client-first-after.log" /tmp/first-after.out; then
    ok "the existing user is unaffected by the new user"
else
    bad "the existing user is unaffected by the new user"
fi

# ------------------------------------------- C: edit the camouflage name
say "=== step C1: the edit page names the object and the fields ==="
cap config-edit-page --cols 100 --rows 30 --lang en --inputs $'1\n5\n' --settle 4
cap config-edit-fields --cols 100 --rows 30 --lang en --inputs $'1\n5\n1\n' --settle 4

say "=== step C2: default answer cancels the edit ==="
CFG_SHA_BEFORE=$(sha256sum "$CFG" | cut -d' ' -f1)
cap config-edit-cancel --cols 100 --rows 30 --lang en \
    --inputs $'1\n5\n2\nstaticview.microsoft.com\n0\n0\n' --settle 15
check "cancelled edit left the runtime config untouched" test "$(sha256sum "$CFG" | cut -d' ' -f1)" = "$CFG_SHA_BEFORE"

say "=== step C3: change the camouflage name for real ==="
cap config-edit-apply --cols 100 --rows 30 --lang en \
    --inputs $'1\n5\n2\nstaticview.microsoft.com\n1\n0\n0\n' --settle 40
NEW_SNI=$(python3 -c "import json;d=json.load(open('$CFG'));print(d['inbounds'][0]['streamSettings']['realitySettings']['serverNames'][0])")
say "camouflage name now: $NEW_SNI"
check "the runtime config records the new camouflage name" test "$NEW_SNI" = "staticview.microsoft.com"
check "xray still active after the edit" systemctl is-active --quiet xray
if client_for "$FIRST_USER" 443 "$NEW_SNI" /tmp/client-new-sni.json; then ok "share report with the new name"; else bad "share report with the new name"; fi
if run_client /tmp/client-new-sni.json "$EV/logs/client-new-sni.log" /tmp/new-sni.out; then
    ok "a client using the new camouflage name carries traffic"
else
    bad "a client using the new camouflage name carries traffic"
fi
if run_client /tmp/client-first.json "$EV/logs/client-old-sni.log" /tmp/old-sni.out; then
    bad "a client still using the old camouflage name is rejected"
else
    ok "a client still using the old camouflage name is rejected"
fi

# --------------------------------------------------- D: change the port
say "=== step D1: port change prompt and preview ==="
cap port-page --cols 100 --rows 30 --lang en --inputs $'1\n4\n' --settle 4
cap port-noop --cols 100 --rows 30 --lang en --inputs $'1\n4\n443\n0\n0\n' --settle 15

say "=== step D2: move 443 -> 8443 ==="
cap port-apply --cols 100 --rows 30 --lang en --inputs $'1\n4\n8443\n1\n0\n0\n' --settle 45
check "listener follows the new port" bash -c 'ss -ltn | grep -q ":8443 "'
check "the old port is closed" bash -c '! ss -ltn | grep -q ":443 "'
check "xray still active after the port change" systemctl is-active --quiet xray
if client_for "$FIRST_USER" 8443 "$NEW_SNI" /tmp/client-8443.json; then ok "share report for the new port"; else bad "share report for the new port"; fi
if run_client /tmp/client-8443.json "$EV/logs/client-8443.log" /tmp/8443.out; then
    ok "a client on the new port carries traffic"
else
    bad "a client on the new port carries traffic"
fi

say "=== step D3: a busy port must fail without changing anything ==="
python3 -m http.server 9443 --bind 0.0.0.0 >"$EV/logs/blocker.log" 2>&1 &
BLOCKER=$!
for _ in $(seq 1 20); do ss -ltn 2>/dev/null | grep -q ':9443 ' && break; sleep 0.2; done
CFG_SHA_BEFORE=$(sha256sum "$CFG" | cut -d' ' -f1)
cap port-busy-apply --cols 100 --rows 30 --lang en --inputs $'1\n4\n9443\n1\n0\n0\n' --settle 45
kill "$BLOCKER" 2>/dev/null || true
check "the failed change kept the runtime config" test "$(sha256sum "$CFG" | cut -d' ' -f1)" = "$CFG_SHA_BEFORE"
check "the node is still listening on 8443" bash -c 'ss -ltn | grep -q ":8443 "'
check "xray still active after the failed change" systemctl is-active --quiet xray
if run_client /tmp/client-8443.json "$EV/logs/client-after-busy.log" /tmp/after-busy.out; then
    ok "the client still carries traffic after the failed change"
else
    bad "the client still carries traffic after the failed change"
fi

cat >"$EV/summary.json" <<JSON
{"phase": "B-C-D", "pass": $PASS, "fail": $FAIL,
 "candidateSha256": "$(sha256sum "$BIN" | cut -d' ' -f1)",
 "runtimeConfigSha256": "$(sha256sum "$CFG" | cut -d' ' -f1)",
 "finalPort": "8443", "finalCamouflage": "$NEW_SNI",
 "newUser": "e2e-bob", "newUserTraffic": "$BOB_OK"}
JSON
say "PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" -eq 0 ]]
