#!/usr/bin/env bash
# In-container capture of the relay home screen.
#
# The 18-screen contract has a dedicated home-relay entry: the home page must
# report the relay role and must not offer actions a relay cannot run. The
# relay install run captures the install flow, not the home page an operator
# sees afterwards, so this harness installs a relay and then reopens the menu.
set -uo pipefail
BIN=/opt/idleleo/bin/idleleo
EV=/evid
PTY=/final-e2e/pty_capture.py
PASS=0
FAIL=0

say() { printf '%s\n' "$*"; }
ok()  { PASS=$((PASS + 1)); say "PASS $*"; }
bad() { FAIL=$((FAIL + 1)); say "FAIL $*"; }

mkdir -p /srv/backend && printf 'relay-backend-ok\n' >/srv/backend/index.html
( cd /srv/backend && python3 -m http.server 19443 --bind 127.0.0.1 >"$EV/logs/backend-home.log" 2>&1 & )
for _ in $(seq 1 30); do ss -ltn | grep -q ':19443 ' && break; sleep 0.2; done

say "=== step 1: install a relay through the menu ==="
python3 "$PTY" --bin "$BIN" --name relay-install-for-home \
    --root / --lang en --cols 80 --rows 24 \
    --inputs $'r\n127.0.0.1:19443\n18443\n1' --settle 150 --outdir "$EV/pty" | sed 's/^/pty: /'

say "=== step 2: the home page reports the relay role ==="
python3 "$PTY" --bin "$BIN" --name home-relay \
    --root / --lang en --cols 80 --rows 24 \
    --inputs '' --settle 200 --outdir "$EV/pty" | sed 's/^/pty: /'

home="$EV/pty/home-relay.pty.log"
if grep -qi 'relay' "$home" 2>/dev/null; then
    ok "home shows the relay role"
else
    bad "home shows the relay role"
fi
if grep -qi 'Forwarding' "$home" 2>/dev/null; then
    ok "home reports forwarding state"
else
    bad "home reports forwarding state"
fi
# A relay has no local Xray and no users, so the home must not advertise a
# running Xray or a user count.
if grep -qiE 'Xray (is )?running|users [0-9]' "$home" 2>/dev/null; then
    bad "home does not claim a local Xray or user count on a relay"
else
    ok "home does not claim a local Xray or user count on a relay"
fi

say "=== step 3: the relay home at 40x24 ==="
# At 40 columns the page keeps prompting, so the capture needs an explicit exit
# key instead of an empty input stream. Wrapping the capture in `timeout` is not
# an option: it puts the child in a new process group and the capture then never
# sees the pty close, so it hangs until the timeout fires with an empty log.
python3 "$PTY" --bin "$BIN" --name home-relay-40x24 \
    --root / --lang en --cols 40 --rows 24 \
    --inputs '0' --settle 120 --outdir "$EV/pty" | sed 's/^/pty: /'
if grep -q . "$EV/pty/home-relay-40x24.pty.log" 2>/dev/null; then
    ok "the relay home renders in 40 columns"
else
    bad "the relay home renders in 40 columns"
fi

say "=== step 4: the relay home in Chinese ==="
python3 "$PTY" --bin "$BIN" --name home-relay-zh \
    --root / --lang zh --cols 80 --rows 24 \
    --inputs '' --settle 200 --outdir "$EV/pty" | sed 's/^/pty: /'
if grep -q '中转' "$EV/pty/home-relay-zh.pty.log" 2>/dev/null; then
    ok "the relay home is localized"
else
    bad "the relay home is localized"
fi

say "=== summary ==="
cat >"$EV/summary.json" <<JSON
{"pass": $PASS, "fail": $FAIL, "candidateSha256": "$(sha256sum $BIN | cut -d' ' -f1)"}
JSON
say "PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" -eq 0 ]]
