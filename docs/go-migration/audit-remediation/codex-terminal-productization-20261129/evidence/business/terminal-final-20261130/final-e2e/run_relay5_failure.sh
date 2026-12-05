#!/usr/bin/env bash
# Round 5 relay failure: the backend container has been stopped. Record what the
# data plane and the in-product interfaces actually show when forwarding breaks.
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
echo "== relay5 relay failure (backend stopped) =="
echo "candidate=$("$BIN" version 2>&1 | head -1)"

[[ "$(systemctl is-active nginx 2>&1)" == "active" ]] && ok "nginx still active (it only forwards)" || bad "nginx not active"
listening 9443 && ok "9443 still accepts connections" || bad "9443 stopped listening"

# Data plane: a real client can no longer pass through the relay.
if probe_relay_fail relay-down 1092; then ok "real client is rejected while backend is down"; else bad "real client still succeeded with backend down"; fi

# Interface: shallow doctor cannot see the broken backend; deep relay probe can.
"$BIN" doctor --json >"$OUT/fail-doctor-shallow.json" 2>"$OUT/fail-doctor-shallow.err"
shallow_rc=$?
echo "doctor-shallow-rc=$shallow_rc"
"$BIN" doctor --deep --json >"$OUT/fail-doctor-deep.json" 2>"$OUT/fail-doctor-deep.err"
deep_rc=$?
echo "doctor-deep-rc=$deep_rc"
"$BIN" doctor --deep --client-probe --probe-url http://example.com/ --probe-expect "Example Domain" --json \
    >"$OUT/fail-doctor-clientprobe.json" 2>"$OUT/fail-doctor-clientprobe.err"
probe_rc=$?
echo "doctor-clientprobe-rc=$probe_rc"
python3 - "$OUT/fail-doctor-shallow.json" "$OUT/fail-doctor-deep.json" "$OUT/fail-doctor-clientprobe.json" <<'PY'
import json, sys
for path in sys.argv[1:4]:
    d = json.load(open(path))
    print("== %s healthy=%s evidence=%s" % (path.rsplit("/", 1)[-1], d.get("healthy"), d.get("evidenceLevel")))
    for c in d["checks"]:
        if c["id"] in ("relay-config", "relay-probe", "services", "xray-config"):
            print("  %s=%s evidence=%s detail=%s" % (c["id"], c["status"], c.get("evidence"), c.get("detail", "")[:160]))
PY
python3 - "$OUT/fail-doctor-clientprobe.json" <<'PY' && ok "deep client probe reports relay-probe failure" || bad "deep client probe did not report failure"
import json, sys
d = json.load(open(sys.argv[1]))
probe = [c for c in d["checks"] if c["id"] == "relay-probe"]
raise SystemExit(0 if probe and probe[0]["status"] == "fail" else 1)
PY
python3 - "$OUT/fail-doctor-shallow.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print("shallow-healthy=%s" % d.get("healthy"))
PY

cap "home-relay-down-en-80x24" en $'0\n'
cap "home-relay-down-zh-80x24" zh $'0\n'
grep -qi "Nginx: active" "$PTYO/home-relay-down-en-80x24.screen.log" \
    && ok "relay home still renders nginx active (backed by a real but blind probe)" \
    || bad "relay home did not report nginx active"

python3 - "$OUT/fail-summary.json" "$PASS" "$FAIL" "$shallow_rc" "$deep_rc" "$probe_rc" <<'PY'
import json, sys
path, p, f, shallow, deep, probe = sys.argv[1:7]
json.dump({"pass": int(p), "fail": int(f), "doctorShallowRc": int(shallow),
           "doctorDeepRc": int(deep), "doctorClientProbeRc": int(probe)},
          open(path, "w"), indent=2)
PY
echo "== relay failure pass=$PASS fail=$FAIL shallow=$shallow_rc deep=$deep_rc clientprobe=$probe_rc =="
[[ "$FAIL" -eq 0 ]]
