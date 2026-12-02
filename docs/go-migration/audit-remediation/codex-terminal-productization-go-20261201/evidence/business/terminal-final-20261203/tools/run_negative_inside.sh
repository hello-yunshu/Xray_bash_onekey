#!/usr/bin/env bash
# Negative cases: cancelling or ending the prompt must not touch the system.
# The menu only starts on a real TTY, so every case runs through the PTY
# harness; Ctrl-D is what a real operator presses to end input.
set -uo pipefail
BIN=/opt/idleleo/bin/idleleo
EV=/evid
CFG=/etc/idleleo/conf/xray/config.json
PTY=/final-e2e/pty_capture.py
PASS=0
FAIL=0
say() { printf '%s\n' "$*"; }
ok()  { PASS=$((PASS + 1)); say "PASS $*"; }
bad() { FAIL=$((FAIL + 1)); say "FAIL $*"; }

snapshot() {
    printf 'config=%s\nmetadata=%s\nservice=%s\n' \
        "$(sha256sum "$CFG" | cut -d' ' -f1)" \
        "$(sha256sum /etc/idleleo/v1/metadata.json | cut -d' ' -f1)" \
        "$(systemctl is-active xray 2>/dev/null)" >"$EV/snapshot-$1.txt"
}

if [[ ! -s "$CFG" ]]; then
    say "no installed config; installing through the menu first"
    python3 "$PTY" --bin "$BIN" --name preinstall --root / --lang en \
        --cols 80 --rows 24 --inputs $'i\n1\n443\n\n1' --settle 150 --outdir "$EV/pt" >/dev/null 2>&1
fi
snapshot before

say "=== cancel at the confirmation page ==="
python3 "$PTY" --bin "$BIN" --name cancel-case --root / --lang en --cols 80 --rows 24 \
    --inputs $'2\n2\ncancel-user\n0\n0' --settle 8 --outdir "$EV/pt" | sed 's/^/pty: /'
snapshot after-cancel
if diff -q "$EV/snapshot-before.txt" "$EV/snapshot-after-cancel.txt" >/dev/null; then
    ok "cancel left config, metadata and service untouched"
else
    bad "cancel left config, metadata and service untouched"
    diff "$EV/snapshot-before.txt" "$EV/snapshot-after-cancel.txt" | sed 's/^/  /'
fi
if grep -q 'Confirm action' "$EV/pt/cancel-case.pty.log"; then
    ok "the cancel case really reached the confirmation page"
else
    bad "the cancel case never reached the confirmation page"
fi

say "=== Ctrl-D at the confirmation page ==="
python3 "$PTY" --bin "$BIN" --name eof-case --root / --lang en --cols 80 --rows 24 \
    --inputs $'2\n2\neof-user\n\x04' --settle 8 --outdir "$EV/pt" | sed 's/^/pty: /'
snapshot after-eof
if diff -q "$EV/snapshot-before.txt" "$EV/snapshot-after-eof.txt" >/dev/null; then
    ok "Ctrl-D left config, metadata and service untouched"
else
    bad "Ctrl-D left config, metadata and service untouched"
fi
if grep -q 'Confirm action' "$EV/pt/eof-case.pty.log"; then
    ok "the Ctrl-D case really reached the confirmation page"
else
    bad "the Ctrl-D case never reached the confirmation page"
fi

say "=== neither name reached the config ==="
if grep -qE 'cancel-user|eof-user' "$CFG"; then
    bad "a cancelled name reached the runtime config"
else
    ok "no cancelled name reached the runtime config"
fi

say "=== a real add still works afterwards ==="
python3 "$PTY" --bin "$BIN" --name control-add --root / --lang en --cols 80 --rows 24 \
    --inputs $'2\n2\nnegative-control\n1' --settle 20 --outdir "$EV/pt" | sed 's/^/pty: /'
if grep -q 'negative-control' "$CFG"; then
    ok "the control add committed, so the negative cases were not no-ops"
else
    bad "the control add committed"
fi

cat >"$EV/summary.json" <<JSON
{"pass": $PASS, "fail": $FAIL, "candidateSha256": "$(sha256sum $BIN | cut -d' ' -f1)"}
JSON
say "PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" -eq 0 ]]
