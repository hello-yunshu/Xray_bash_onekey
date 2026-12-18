#!/usr/bin/env bash
# Round 5 backend: a real Xray Reality node that the product relay forwards to.
# Runs inside its own disposable systemd container on the shared relay network.
set -uo pipefail

XRAY=/opt/xray/xray
BIN=/bin/idleleo
EVID=/evid
OUT=$EVID/relay-round5
CONF=/etc/idleleo/conf/xray/config.json
META=/etc/idleleo/v1/metadata.json
export IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY
PASS=0
FAIL=0

ok() { echo "PASS $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL $1"; FAIL=$((FAIL + 1)); }
sha() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }
is_active() { [[ "$(systemctl is-active xray 2>&1)" == "active" ]]; }
listening() { ss -ltn 2>/dev/null | awk '{print $4}' | grep -q ":$1\$"; }

mkdir -p "$OUT"
echo "== relay5 backend =="
echo "candidate=$(sha "$BIN")"
echo "xray=$("$XRAY" version 2>&1 | head -1)"
echo "systemd=$(systemctl is-system-running 2>&1)"

systemctl stop xray 2>/dev/null || true
rm -rf /etc/idleleo /etc/systemd/system/xray.service /usr/local/bin/xray /var/log/xray
systemctl daemon-reload
mkdir -p /var/log

if "$BIN" xray install --binary "$XRAY" --mode reality --domain example.com --port 8443 \
    --container --json >"$OUT/backend-install.json" 2>"$OUT/backend-install.err"; then
    ok "backend reality install"
else
    bad "backend reality install"
    tail -20 "$OUT/backend-install.err"
fi
[[ "$(python3 -c 'import json;print(json.load(open("/etc/idleleo/v1/metadata.json"))["role"])' 2>/dev/null)" == "node" ]] \
    && ok "backend metadata role=node" || bad "backend metadata role"
is_active && ok "backend xray active" || bad "backend xray active"
listening 8443 && ok "backend listens on 8443" || bad "backend listens on 8443"
"$XRAY" -test -config "$CONF" >/tmp/backend-xtest.log 2>&1 && ok "backend xray -test" || bad "backend xray -test"

# The client keeps the backend's Reality identity and only changes address/port
# to the relay listener (9443). The share URI itself never leaves the container.
"$BIN" xray share --path "$CONF" --host 127.0.0.1 --public-port 9443 --json \
    >"$OUT/backend-share.json" 2>"$OUT/backend-share.err" \
    && ok "backend share report" || bad "backend share report"

python3 - "$OUT/backend-summary.json" "$PASS" "$FAIL" "$(sha "$BIN")" <<'PY'
import json, sys
path, p, f, cand = sys.argv[1:5]
json.dump({"candidateSha256": cand, "pass": int(p), "fail": int(f)},
          open(path, "w"), indent=2)
PY
echo "== backend summary pass=$PASS fail=$FAIL =="
[[ "$FAIL" -eq 0 ]]
