#!/usr/bin/env bash
# Terminal-final business + PTY run inside a disposable systemd container.
# Real Xray 26.x, real systemd unit, real Reality client data path.
set -uo pipefail

XRAY=/opt/xray/xray
BIN=/bin/idleleo
EVID=/evid
PTY=/final-e2e/pty_capture.py
CLIENT=/final-e2e/write_client.py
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
    local name=$1 root=$2 lang=$3 cols=$4 rows=$5 inputs=$6
    shift 6
    python3 "$PTY" --bin "$BIN" --name "$name" --root "$root" --lang "$lang" \
        --cols "$cols" --rows "$rows" --inputs "$inputs" "$@" >>"$EVID/logs/capture.log" 2>&1
}

share_to() { # out port [extra...]
    local out=$1 port=$2
    shift 2
    "$BIN" xray share --path "$CONF" --host 127.0.0.1 --public-port "$port" "$@" --json >"$out" 2>/tmp/share.err
}

probe() { # tag port socks sharejson expect
    local tag=$1 port=$2 socks=$3 json=$4 expect=$5 got=fail
    python3 "$CLIENT" "$json" "$port" "$socks" /tmp/client-"$tag".json || return 2
    "$XRAY" run -config /tmp/client-"$tag".json >/tmp/client-"$tag".log 2>&1 &
    local pid=$!
    # Wait for the local SOCKS listener instead of assuming a fixed startup time.
    local i
    for i in $(seq 1 50); do
        ss -ltn 2>/dev/null | awk '{print $4}' | grep -q ":$socks\$" && break
        sleep 0.2
    done
    local attempt attempts=3 maxtime=12
    [[ "$expect" == "fail" ]] && { attempts=1; maxtime=8; }
    for attempt in $(seq 1 "$attempts"); do
        if curl -s --max-time "$maxtime" --socks5-hostname "127.0.0.1:$socks" http://example.com/ >/tmp/curl-"$tag".out 2>/dev/null \
            && grep -q 'Example Domain' /tmp/curl-"$tag".out; then
            got=ok
            break
        fi
        sleep 2
    done
    kill "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
    pkill -f "client-$tag.json" 2>/dev/null
    sleep 0.5
    local bytes
    bytes=$(wc -c </tmp/curl-"$tag".out 2>/dev/null || echo 0)
    echo "PROBE tag=$tag port=$port socks=$socks expect=$expect got=$got bytes=$bytes"
    [[ "$got" == "$expect" ]]
}

mkdir -p "$EVID/pty" "$EVID/logs"
: >"$EVID/logs/capture.log"
echo "== terminal-final inside container =="
echo "candidate=$(sha "$BIN")"
echo "candidate-version=$("$BIN" version 2>&1 | head -1)"
echo "xray=$("$XRAY" version 2>&1 | head -1 | cut -d' ' -f1-2)"
echo "systemd=$(systemctl is-system-running 2>&1)"

# ---------------------------------------------------------------- clean install
echo "--- clean install (reality, direct) ---"
systemctl stop xray 2>/dev/null || true
rm -rf /etc/idleleo "$UNIT" /usr/local/bin/xray /var/log/xray
systemctl daemon-reload
mkdir -p /var/log
if "$BIN" xray install --binary "$XRAY" --mode reality --domain example.com --port 8443 \
    --container --json >"$EVID/logs/install.json" 2>"$EVID/logs/install.err"; then
    ok "fresh reality install"
else
    bad "fresh reality install"
    cat "$EVID/logs/install.err"
fi
[[ "$(meta_port)" == "8443" ]] && ok "metadata public port 8443" || bad "metadata public port"
is_active && ok "xray active after install" || bad "xray active after install"
"$XRAY" -test -config "$CONF" >/tmp/xtest.log 2>&1 && ok "xray -test after install" || bad "xray -test after install"

# ---------------------------------------------------------------- baseline data
share_to /tmp/share-8443.json 8443
if probe baseline 8443 1081 /tmp/share-8443.json ok; then ok "reality data path via 8443"; else bad "reality data path via 8443"; fi

# ------------------------------------------------------- home six-language matrix
echo "--- six-language home matrix 40/80 ---"
for lang in zh en fr fa ru ko; do
    for cols in 40 80; do
        cap "home-$lang-${cols}x24" / "$lang" "$cols" 24 $'0\n'
    done
done
[[ $(ls "$EVID/pty"/home-??-40x24.pty.log 2>/dev/null | wc -l) -eq 6 ]] && ok "six-language 40x24 home captured" || bad "six-language 40x24 home captured"
[[ $(ls "$EVID/pty"/home-??-80x24.pty.log 2>/dev/null | wc -l) -eq 6 ]] && ok "six-language 80x24 home captured" || bad "six-language 80x24 home captured"

# ------------------------------------------------------------- real fault state
echo "--- home-fault: real failed service state ---"
systemctl stop xray >/dev/null 2>&1 || true
sleep 1
python3 -m http.server 8443 --bind 0.0.0.0 >/tmp/fault-listener.log 2>&1 &
FAULT_PID=$!
sleep 1
if listening 8443; then
    ok "fault fixture owns 8443 while xray is stopped"
else
    bad "fault fixture could not bind 8443"
fi
systemctl start xray >/tmp/fault-restart.log 2>&1 || true
sleep 2
if [[ "$(systemctl is-active xray 2>&1)" == "failed" ]]; then
    ok "service is failed (port conflict, real state)"
else
    echo "service state=$(systemctl is-active xray 2>&1) restart=$(cat /tmp/fault-restart.log)"
    bad "service did not reach failed state"
fi
cap "home-fault-en-80x24" / en 80 24 $'0\n'
grep -q "failed to start" "$EVID/pty/home-fault-en-80x24.screen.log" && ok "fault home renders the recovery advice" || bad "fault home advice missing"
kill "$FAULT_PID" 2>/dev/null
wait "$FAULT_PID" 2>/dev/null
systemctl reset-failed xray >/dev/null 2>&1 || true
systemctl start xray >/dev/null 2>&1 || true
sleep 1
is_active && ok "service active after fault fixture cleanup" || bad "service did not recover"

# --------------------------------------------------------- port success + data
echo "--- public port apply 8443 -> 10443 (direct topology) ---"
cap "port-apply-success-en-80x24" / en 80 24 $'1\n4\n10443\n1\n0\n0\n' --settle 18
[[ "$(meta_port)" == "10443" ]] && ok "metadata public port moved to 10443" || bad "metadata public port after apply"
[[ "$(conf_port)" == "10443" ]] && ok "xray inbound port moved to 10443" || bad "xray inbound port after apply"
is_active && ok "xray active after port apply" || bad "xray active after port apply"
listening 10443 && ok "new port 10443 is listening" || bad "new port 10443 is listening"
listening 8443 && bad "old port 8443 still listening" || ok "old port 8443 no longer listening"
share_to /tmp/share-10443.json 10443
if probe new-port 10443 1082 /tmp/share-10443.json ok; then ok "real client works on new port 10443"; else bad "real client on new port 10443"; fi
if probe old-port 8443 1083 /tmp/share-10443.json fail; then ok "real client on old port 8443 is rejected"; else bad "old port 8443 still serves the client"; fi
grep -q "10443" "$EVID/pty/port-apply-success-en-80x24.screen.log" && ok "success result page shows the new port" || bad "success result page missing new port"

# ------------------------------------------------------- port failure + rollback
echo "--- public port failure + rollback (target 9555 occupied) ---"
python3 -m http.server 9555 --bind 0.0.0.0 >/tmp/blocker.log 2>&1 &
BLOCK_PID=$!
sleep 1
cap "port-apply-rollback-en-80x24" / en 80 24 $'1\n4\n9555\n1\n0\n0\n' --settle 18
listening 9555 && ok "target port blocker still owns 9555" || bad "target port blocker lost 9555"
[[ "$(meta_port)" == "10443" ]] && ok "metadata stayed on 10443 after failure" || bad "metadata changed after failed apply"
[[ "$(conf_port)" == "10443" ]] && ok "config stayed on 10443 after failure" || bad "config changed after failed apply"
is_active && ok "xray active after rollback" || bad "xray not active after rollback"
share_to /tmp/share-after-rollback.json 10443
if probe rollback 10443 1084 /tmp/share-after-rollback.json ok; then ok "real client still works after rollback"; else bad "client broken after rollback"; fi
grep -qE "Nothing was committed|Nothing was changed|previous port remains|not committed" "$EVID/pty/port-apply-rollback-en-80x24.screen.log" \
    && ok "failure result page states nothing was committed" || bad "failure result page does not state the retained state"
kill "$BLOCK_PID" 2>/dev/null
wait "$BLOCK_PID" 2>/dev/null
systemctl reset-failed xray >/dev/null 2>&1 || true
systemctl start xray >/dev/null 2>&1 || true

# ------------------------------------------------------------ cancel result page
echo "--- cancel result page ---"
cap "port-cancel-en-80x24" / en 80 24 $'1\n4\n0\n0\n'
grep -qi "cancel" "$EVID/pty/port-cancel-en-80x24.screen.log" && ok "cancel result page rendered" || bad "cancel result page missing"

# --------------------------------------------------------- users: real S and R
echo "--- users: multi-user share/remove real data path ---"
if "$BIN" xray user add --email bob --flow xtls-rprx-vision --validator "$XRAY" \
    --managed-systemd --sandbox / --container --json >/tmp/user-add-bob.json 2>"$EVID/logs/user-add-bob.err"; then
    ok "added second user via managed systemd adapter"
    python3 - >"$EVID/logs/user-add-bob.summary" <<'PY'
import json
report = json.load(open('/tmp/user-add-bob.json'))
cfg = json.load(open('/etc/idleleo/conf/xray/config.json'))
count = sum(len(ib.get('settings', {}).get('clients', [])) for ib in cfg.get('inbounds', []))
print('entryState=%s' % report.get('entry', {}).get('state', ''))
print('userCount=%d' % count)
PY
else
    bad "added second user"
fi
is_active && ok "service active after user add" || bad "service inactive after user add"
share_to /tmp/share-bob.json 10443 --inbound 0 --user bob
if probe bob-before 10443 1085 /tmp/share-bob.json ok; then ok "second user client works before removal"; else bad "second user client before removal"; fi

# home 2 -> Users menu -> 1 List users -> select bob (2) -> s -> dial host -> 0 -> 0 -> 0
cap "users-share-bob-en-80x24" / en 80 24 $'2\n1\n2\ns\n127.0.0.1\n0\n0\n0\n' --settle 4
grep -q "email=bob" "$EVID/pty/users-share-bob-en-80x24.screen.log" && ok "share page names the selected user" || bad "share page missing selected user"

# home 2 -> Users menu -> 1 List users -> select bob (2) -> r -> confirm 1 -> result 0 -> 0 -> 0
cap "users-remove-bob-en-80x24" / en 80 24 $'2\n1\n2\nr\n1\n0\n0\n0\n' --settle 18
python3 - <<'PY' && ok "bob removed from runtime config" || bad "bob still in runtime config"
import json
cfg = json.load(open('/etc/idleleo/conf/xray/config.json'))
ids = [c.get('email', '') for ib in cfg.get('inbounds', []) for c in ib.get('settings', {}).get('clients', [])]
raise SystemExit(0 if 'bob' not in ids else 1)
PY
is_active && ok "service active after user removal" || bad "service inactive after user removal"
"$XRAY" -test -config "$CONF" >/tmp/xtest-remove.log 2>&1 && ok "xray -test after user removal" || bad "xray -test after user removal"
if probe bob-after 10443 1086 /tmp/share-bob.json fail; then ok "removed user's client is rejected"; else bad "removed user still connects"; fi
share_to /tmp/share-primary.json 10443
if probe primary-after 10443 1087 /tmp/share-primary.json ok; then ok "primary client still works after removal"; else bad "primary client broken after removal"; fi

# ---------------------------------------------- language persistence across restarts
echo "--- language persistence across restarts ---"
python3 "$PTY" --bin "$BIN" --name "language-persist-select-ko-80x24" --root / --no-lang \
    --cols 80 --rows 24 --inputs $'l\n6\n0\n0\n' --settle 3 >>"$EVID/logs/capture.log" 2>&1
saved=$("$BIN" language show 2>&1 | head -1)
[[ "$saved" == "ko" ]] && ok "language choice persisted as ko" || bad "language choice not persisted (got '$saved')"
python3 "$PTY" --bin "$BIN" --name "language-persist-restart-ko-80x24" --root / --no-lang \
    --cols 80 --rows 24 --inputs $'0\n' --settle 2 >>"$EVID/logs/capture.log" 2>&1
grep -q "관리자" "$EVID/pty/language-persist-restart-ko-80x24.screen.log" \
    && ok "restarted menu without --lang renders the saved Korean UI" || bad "saved language not used after restart"
"$BIN" language set en >/dev/null 2>&1 || true

# ------------------------------------------------------------------------ summary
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
}, open('/evid/logs/summary.json', 'w'), indent=2)
PY
[[ "$FAIL" -eq 0 ]]
