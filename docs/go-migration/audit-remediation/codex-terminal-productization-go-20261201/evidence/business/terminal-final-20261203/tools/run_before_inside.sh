#!/usr/bin/env bash
# Capture the pre-change pages from the pristine HEAD candidate so the report can
# show a real before/after pair instead of describing the old layout from memory.
set -uo pipefail
BIN=/opt/idleleo/bin/idleleo
EV=/evid
PTY=/final-e2e/pty_capture.py
PASS=0
FAIL=0
say() { printf '%s\n' "$*"; }
ok()  { PASS=$((PASS + 1)); say "PASS $*"; }
bad() { FAIL=$((FAIL + 1)); say "FAIL $*"; }

say "baseline: $("$BIN" --root / --lang en version 2>/dev/null | head -1)"

# The baseline menu has no interactive install flow, so the node is created by
# the same Go core the menu uses, then every page below is the baseline renderer.
if "$BIN" --root / --lang en xray install --mode reality --transport raw --port 443 \
    --binary /opt/xray/xray --domain www.microsoft.com --container --json \
    >"$EV/install.json" 2>"$EV/install.err"; then
    ok "baseline node installed"
else
    bad "baseline node installed"
    tail -3 "$EV/install.err"
fi

cap() {
    local name=$1 cols=$2 rows=$3
    shift 3
    python3 "$PTY" --bin "$BIN" --name "${name}-${cols}x${rows}" --root / --cols "$cols" --rows "$rows" \
        --outdir "$EV/pt" "$@" >/dev/null 2>&1 && ok "capture $name" || bad "capture $name"
}

cap home-healthy-before 120 40 --lang en --inputs $'0' --settle 3
cap home-healthy-before 80 24 --lang en --inputs $'0' --settle 3

python3 -m http.server 9443 --bind 0.0.0.0 >"$EV/blocker.log" 2>&1 &
BLOCKER=$!
for _ in $(seq 1 20); do ss -ltn | grep -q ':9443 ' && break; sleep 0.2; done
cap result-error-before 80 24 --lang en --inputs $'1\n4\n9443\n1' --settle 25
kill "$BLOCKER" 2>/dev/null || true

cat >"$EV/summary.json" <<JSON
{"pass": $PASS, "fail": $FAIL, "candidateSha256": "$(sha256sum $BIN | cut -d' ' -f1)"}
JSON
say "PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" -eq 0 ]]
