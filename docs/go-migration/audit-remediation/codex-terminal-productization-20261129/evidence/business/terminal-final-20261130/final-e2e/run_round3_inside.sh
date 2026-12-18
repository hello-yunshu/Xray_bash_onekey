#!/usr/bin/env bash
# Round 3: fault home in zh, language selector and ASCII home for the same
# candidate, captured in the same disposable systemd container.
set -uo pipefail

XRAY=/opt/xray/xray
BIN=/bin/idleleo
EVID=/evid
PTYO=$EVID/pty-round3
PTY=/final-e2e/pty_capture.py
export IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY
CONF=/etc/idleleo/conf/xray/config.json
UNIT=/etc/systemd/system/xray.service
PASS=0
FAIL=0

ok() { echo "PASS $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL $1"; FAIL=$((FAIL + 1)); }
sha() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }
listening() { ss -ltn 2>/dev/null | awk '{print $4}' | grep -q ":$1\$"; }

cap() {
    local name=$1 lang=$2 cols=$3 rows=$4 inputs=$5 settle=${6:-1.2}
    local extra=()
    if [[ $# -gt 6 ]]; then shift 6; extra=("$@"); fi
    python3 "$PTY" --bin "$BIN" --name "$name" --root / --lang "$lang" \
        --cols "$cols" --rows "$rows" --inputs "$inputs" --settle "$settle" \
        --outdir "$PTYO" "${extra[@]+"${extra[@]}"}" >>"$EVID/logs/capture-round3.log" 2>&1
}

mkdir -p "$PTYO" "$EVID/logs"
: >"$EVID/logs/capture-round3.log"
echo "== round3 inside container =="
echo "candidate=$(sha "$BIN")"
echo "candidate-version=$("$BIN" version 2>&1 | head -1)"
echo "xray=$("$XRAY" version 2>&1 | head -1 | cut -d' ' -f1-2)"
echo "systemd=$(systemctl is-system-running 2>&1)"

systemctl stop xray 2>/dev/null || true
rm -rf /etc/idleleo "$UNIT" /usr/local/bin/xray /var/log/xray
systemctl daemon-reload
mkdir -p /var/log
if "$BIN" xray install --binary "$XRAY" --mode reality --domain example.com --port 8443 \
    --container --json >"$EVID/logs/round3-install.json" 2>"$EVID/logs/round3-install.err"; then
    ok "fresh reality install"
else
    bad "fresh reality install"; cat "$EVID/logs/round3-install.err"
fi

# Real failed service: occupy the committed port, then ask systemd to start.
echo "--- real failed service for fault home zh/en ---"
systemctl stop xray >/dev/null 2>&1 || true
sleep 1
python3 -m http.server 8443 --bind 0.0.0.0 >/tmp/fault-listener.log 2>&1 &
FAULT_PID=$!
sleep 1
listening 8443 && ok "fault fixture owns 8443" || bad "fault fixture could not bind 8443"
systemctl start xray >/tmp/fault-restart.log 2>&1 || true
sleep 2
[[ "$(systemctl is-active xray 2>&1)" == "failed" ]] && ok "xray is failed (real port conflict)" || bad "xray did not reach failed"
cap "home-fault-zh-80x24" zh 80 24 $'0\n'
cap "home-fault-en-80x24" en 80 24 $'0\n'
grep -q "启动失败\|恢复\|诊断" "$PTYO/home-fault-zh-80x24.screen.log" && ok "fault home zh renders recovery advice" || bad "fault home zh advice"
kill "$FAULT_PID" 2>/dev/null
wait "$FAULT_PID" 2>/dev/null
systemctl reset-failed xray >/dev/null 2>&1 || true
systemctl start xray >/dev/null 2>&1 || true
sleep 1
[[ "$(systemctl is-active xray 2>&1)" == "active" ]] && ok "xray recovered after fault fixture" || bad "xray did not recover"

# Language selector: l -> English; l -> Korean then cancel back to home.
echo "--- language selector en/zh ---"
cap "language-en-80x24" en 80 24 $'l\n2\n0\n0\n'
cap "language-zh-80x24" zh 80 24 $'l\n1\n0\n0\n'
grep -q "英文\|English" "$PTYO/language-zh-80x24.screen.log" && ok "language page zh lists native names" || bad "language page zh"

# ASCII fallback home at the contract's narrow size.
echo "--- ASCII home en 40x24 ---"
cap "home-ascii-en-40x24" en 40 24 $'0\n' 1.5 --ascii
if grep -q $'\x1b\[' "$PTYO/home-ascii-en-40x24.pty.log"; then
    bad "ASCII home still contains ANSI escapes"
else
    ok "ASCII home has no ANSI escapes"
fi
python3 - "$PTYO/home-ascii-en-40x24.screen.log" <<'PY' && ok "ASCII home has no non-ASCII bytes" || bad "ASCII home has non-ASCII bytes"
import sys
data = open(sys.argv[1], 'rb').read().decode('utf-8', 'replace')
raise SystemExit(0 if all(ord(c) < 128 for c in data) else 1)
PY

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
}, open('/evid/logs/round3-summary.json', 'w'), indent=2)
PY
[[ "$FAIL" -eq 0 ]]
