#!/usr/bin/env bash
# Round 5 relay failure A: the backend container is alive and its DNS name
# resolves, but its Xray listener is stopped. This isolates the interface's
# blindness to a dead upstream from the DNS failure exercised next.
set -uo pipefail

XRAY=/opt/xray/xray
BIN=/bin/idleleo
EVID=/evid
OUT=$EVID/relay-round5
PTYO=$OUT/pty
PTY=/final-e2e/pty_capture.py
CLIENT=/final-e2e/write_client.py
export IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY
PASS=0
FAIL=0

ok() { echo "PASS $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL $1"; FAIL=$((FAIL + 1)); }
listening() { ss -ltn 2>/dev/null | awk '{print $4}' | grep -q ":$1\$"; }

cap() {
    local name=$1 lang=$2 inputs=$3
    python3 "$PTY" --bin "$BIN" --name "$name" --root / --lang "$lang" \
        --cols 80 --rows 24 --inputs "$inputs" --settle 1.2 \
        --outdir "$PTYO" >>"$OUT/capture.log" 2>&1
}

probe_relay_fail() { # tag socks
    local tag=$1 socks=$2 got=fail
    python3 "$CLIENT" "$OUT/backend-share.json" 9443 "$socks" /tmp/client-"$tag".json || return 2
    "$XRAY" run -config /tmp/client-"$tag".json >/tmp/client-"$tag".log 2>&1 &
    local pid=$!
    local i
    for i in $(seq 1 50); do
        ss -ltn 2>/dev/null | awk '{print $4}' | grep -q ":$socks\$" && break
        sleep 0.2
    done
    if curl -s --max-time 8 --socks5-hostname "127.0.0.1:$socks" http://example.com/ \
        >/tmp/curl-"$tag".out 2>/dev/null && grep -q 'Example Domain' /tmp/curl-"$tag".out; then
        got=ok
    fi
    kill "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
    pkill -f "client-$tag.json" 2>/dev/null
    sleep 0.4
    local bytes
    bytes=$(wc -c </tmp/curl-"$tag".out 2>/dev/null || echo 0)
    echo "PROBE tag=$tag socks=$socks expect=fail got=$got bytes=$bytes"
    [[ "$got" == "fail" ]]
}

mkdir -p "$PTYO"
echo "== relay5 relay failure A (backend process down, DNS still resolves) =="

[[ "$(systemctl is-active nginx 2>&1)" == "active" ]] && ok "nginx still active" || bad "nginx not active"
listening 9443 && ok "9443 still accepts connections" || bad "9443 stopped listening"
if probe_relay_fail relay-upstream-down 1093; then ok "real client is rejected while the backend listener is down"; else bad "real client still succeeded"; fi

"$BIN" doctor --json >"$OUT/upstream-down-doctor-shallow.json" 2>"$OUT/upstream-down-doctor-shallow.err"
shallow_rc=$?
"$BIN" doctor --deep --client-probe --probe-url http://example.com/ --probe-expect "Example Domain" --json \
    >"$OUT/upstream-down-doctor-clientprobe.json" 2>"$OUT/upstream-down-doctor-clientprobe.err"
probe_rc=$?
echo "doctor-shallow-rc=$shallow_rc doctor-clientprobe-rc=$probe_rc"

python3 - "$OUT/upstream-down-doctor-shallow.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print("shallow healthy=%s summary=%s evidence=%s" % (d["healthy"], d["summary"], d.get("evidenceLevel")))
for c in d["checks"]:
    if c["id"] in ("nginx", "services", "relay-config", "relay-probe"):
        print("  %s=%s evidence=%s detail=%s" % (c["id"], c["status"], c.get("evidence"), (c.get("detail") or "")[:120]))
PY

python3 - "$OUT/upstream-down-doctor-shallow.json" "$OUT/upstream-down-doctor-clientprobe.json" <<'PY' && ok "shallow doctor stays healthy while the deep probe catches the dead upstream" || bad "expected shallow=healthy and deep relay-probe=fail"
import json, sys
shallow = json.load(open(sys.argv[1]))
deep = json.load(open(sys.argv[2]))
probe = [c for c in deep["checks"] if c["id"] == "relay-probe"]
raise SystemExit(0 if shallow["healthy"] and probe and probe[0]["status"] == "fail" else 1)
PY

cap "home-relay-upstream-down-en-80x24" en $'0\n'
grep -qi "Nginx: active" "$PTYO/home-relay-upstream-down-en-80x24.screen.log" \
    && ok "home still shows nginx active while forwarding is dead" || bad "home did not show nginx active"

python3 - "$OUT/upstream-down-summary.json" "$PASS" "$FAIL" "$shallow_rc" "$probe_rc" <<'PY'
import json, sys
path, p, f, shallow, probe = sys.argv[1:6]
json.dump({"pass": int(p), "fail": int(f), "doctorShallowRc": int(shallow),
           "doctorClientProbeRc": int(probe)}, open(path, "w"), indent=2)
PY
echo "== relay upstream-down pass=$PASS fail=$FAIL shallow=$shallow_rc clientprobe=$probe_rc =="
[[ "$FAIL" -eq 0 ]]
