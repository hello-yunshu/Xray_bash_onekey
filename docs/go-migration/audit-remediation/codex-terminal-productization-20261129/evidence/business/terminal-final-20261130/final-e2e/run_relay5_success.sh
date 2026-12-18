#!/usr/bin/env bash
# Round 5 relay success: verify the installed product relay and prove a real
# Reality client reaches the origin THROUGH the relay (relay:9443 -> backend:8443).
# Runs inside the relay container after the host performed the install.
set -uo pipefail

XRAY=/opt/xray/xray
BIN=/bin/idleleo
EVID=/evid
OUT=$EVID/relay-round5
PTYO=$OUT/pty
PTY=/final-e2e/pty_capture.py
CLIENT=/final-e2e/write_client.py
META=/etc/idleleo/v1/metadata.json
RELAY=/etc/idleleo/conf/nginx/relay-stream.conf
export IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY
PASS=0
FAIL=0

ok() { echo "PASS $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL $1"; FAIL=$((FAIL + 1)); }
sha() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }
listening() { ss -ltn 2>/dev/null | awk '{print $4}' | grep -q ":$1\$"; }

cap() {
    local name=$1 lang=$2 inputs=$3
    python3 "$PTY" --bin "$BIN" --name "$name" --root / --lang "$lang" \
        --cols 80 --rows 24 --inputs "$inputs" --settle 1.2 \
        --outdir "$PTYO" >>"$OUT/capture.log" 2>&1
}

probe_relay() { # tag socks expect
    local tag=$1 socks=$2 expect=$3 got=fail
    python3 "$CLIENT" "$OUT/backend-share.json" 9443 "$socks" /tmp/client-"$tag".json || return 2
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
        if curl -s --max-time "$maxtime" --socks5-hostname "127.0.0.1:$socks" http://example.com/ \
            >/tmp/curl-"$tag".out 2>/dev/null && grep -q 'Example Domain' /tmp/curl-"$tag".out; then
            got=ok
            break
        fi
        sleep 2
    done
    kill "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
    pkill -f "client-$tag.json" 2>/dev/null
    sleep 0.4
    local bytes
    bytes=$(wc -c </tmp/curl-"$tag".out 2>/dev/null || echo 0)
    echo "PROBE tag=$tag socks=$socks expect=$expect got=$got bytes=$bytes"
    [[ "$got" == "$expect" ]]
}

mkdir -p "$PTYO"
echo "== relay5 relay success =="
echo "candidate=$(sha "$BIN")"
echo "systemd=$(systemctl is-system-running 2>&1)"

python3 -c 'import json,sys;d=json.load(open("/etc/idleleo/v1/metadata.json"));print(d["role"],d.get("tls"),d.get("transport"))' 2>/dev/null \
    | grep -q '^relay ' && ok "metadata role=relay" || bad "metadata role"
[[ -f "$META" ]] && ok "manager metadata present" || bad "manager metadata missing"
[[ -f "$RELAY" ]] && ok "managed relay-stream.conf present" || bad "relay-stream.conf missing"
grep -q 'listen 0.0.0.0:9443;' "$RELAY" 2>/dev/null && ok "relay listens on 9443" || bad "relay listen directive"
grep -q 'proxy_pass .*:8443;' "$RELAY" 2>/dev/null && ok "relay forwards to backend:8443" || bad "relay proxy_pass"
[[ -e /etc/idleleo/conf/xray/config.json ]] && bad "relay unexpectedly owns an Xray config" || ok "relay has no local Xray config"
[[ "$(systemctl is-active nginx 2>&1)" == "active" ]] && ok "managed nginx active" || bad "managed nginx inactive"
listening 9443 && ok "9443 is listening" || bad "9443 is not listening"

# Doctor (shallow) is the in-product interface for this state.
"$BIN" doctor --json >"$OUT/success-doctor-shallow.json" 2>"$OUT/success-doctor-shallow.err"
echo "doctor-shallow-rc=$?" | tee -a "$OUT/success-doctor-shallow.rc"
python3 - "$OUT/success-doctor-shallow.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
for c in d["checks"]:
    print("check %s=%s evidence=%s" % (c["id"], c["status"], c.get("evidence")))
PY
grep -q '"id": "relay-config"' "$OUT/success-doctor-shallow.json" && ok "doctor reports relay-config" || bad "doctor relay-config missing"

# Real client: Reality handshake terminates at the backend; bytes traverse nginx.
if probe_relay relay-success 1091 ok; then ok "real Reality client reached origin through relay"; else bad "real client through relay failed"; fi

cap "home-relay-en-80x24" en $'0\n'
cap "home-relay-zh-80x24" zh $'0\n'
grep -qi "Nginx: active" "$PTYO/home-relay-en-80x24.screen.log" && ok "relay home shows active nginx" || bad "relay home nginx state"
grep -q "Nginx: 运行中" "$PTYO/home-relay-zh-80x24.screen.log" && ok "relay zh home shows active nginx" || bad "relay zh nginx state"

python3 - "$OUT/success-summary.json" "$PASS" "$FAIL" "$(sha "$BIN")" <<'PY'
import json, sys
path, p, f, cand = sys.argv[1:5]
json.dump({"candidateSha256": cand, "pass": int(p), "fail": int(f)},
          open(path, "w"), indent=2)
PY
echo "== relay success pass=$PASS fail=$FAIL =="
[[ "$FAIL" -eq 0 ]]
