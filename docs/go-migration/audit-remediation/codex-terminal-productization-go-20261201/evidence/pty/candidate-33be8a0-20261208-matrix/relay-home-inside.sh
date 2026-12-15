#!/usr/bin/env bash
# Isolated relay-home scenario. The container root is disposable.
set -uo pipefail
BIN=/opt/idleleo/bin/idleleo
EV=/evid
PTY=/final-e2e/pty_capture.py
PASS=0
FAIL=0
ok() { PASS=$((PASS+1)); echo "PASS $*"; }
bad() { FAIL=$((FAIL+1)); echo "FAIL $*"; }

mkdir -p /srv/backend
printf 'relay-backend-ok\n' >/srv/backend/index.html
(cd /srv/backend && python3 -m http.server 19443 --bind 127.0.0.1 >"$EV/backend.log" 2>&1 &)
for _ in $(seq 1 30); do ss -ltn | grep -q ':19443 ' && break; sleep 0.2; done

python3 "$PTY" --bin "$BIN" --name relay-install-for-home --root / --lang en \
    --cols 80 --rows 24 --inputs $'r\n127.0.0.1:19443\n18443\n1' \
    --settle 150 --outdir "$EV/pty" >"$EV/relay-install-capture.log" 2>&1

systemctl is-active --quiet nginx && ok "Nginx active after relay install" || bad "Nginx active after relay install"
test -s /etc/idleleo/v1/metadata.json && ok "relay metadata present" || bad "relay metadata present"

python3 "$PTY" --bin "$BIN" --name home-relay --root / --lang en \
    --cols 80 --rows 24 --inputs '0' --settle 20 --outdir "$EV/pty" >"$EV/home-capture.log" 2>&1
python3 "$PTY" --bin "$BIN" --name home-relay-40x24 --root / --lang en \
    --cols 40 --rows 24 --inputs '0' --settle 20 --outdir "$EV/pty" >"$EV/home-40-capture.log" 2>&1

grep -qi 'relay' "$EV/pty/home-relay.pty.log" && ok "relay role rendered" || bad "relay role rendered"
grep -qi 'Nginx' "$EV/pty/home-relay.pty.log" && ok "Nginx state rendered" || bad "Nginx state rendered"
grep -qi 'not applicable' "$EV/pty/home-relay.pty.log" && ok "local Xray/user operations marked inapplicable" || bad "local Xray/user operations marked inapplicable"
grep -q . "$EV/pty/home-relay-40x24.pty.log" && ok "relay home captured at 40 columns" || bad "relay home captured at 40 columns"

cat >"$EV/summary.json" <<JSON
{"candidateSha256":"$(sha256sum "$BIN" | cut -d' ' -f1)","pass":$PASS,"fail":$FAIL}
JSON
echo "PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" -eq 0 ]]
