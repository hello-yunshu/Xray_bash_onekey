#!/usr/bin/env bash
# Capture the 18 contracted screens from a real candidate binary in a real PTY.
#
# Every capture is a separate process run so a screen cannot inherit state from
# a previous one. The root is a live container with a real install, a real
# stopped service and a real legacy fixture - the data shown is runtime data.
set -uo pipefail
BIN=/opt/idleleo/bin/idleleo
EV=/evid
PTY=/final-e2e/pty_capture.py
PASS=0
FAIL=0

say() { printf '%s\n' "$*"; }
ok()  { PASS=$((PASS + 1)); say "PASS $*"; }
bad() { FAIL=$((FAIL + 1)); say "FAIL $*"; }

cap() { # name cols rows extra-args...
    local name=$1 cols=$2 rows=$3
    shift 3
    python3 "$PTY" --bin "$BIN" --name "${name}-${cols}x${rows}" --root / --cols "$cols" --rows "$rows" \
        --outdir "$EV/pt" "$@" >/dev/null 2>&1 && ok "capture $name ($cols x $rows)" || bad "capture $name"
}

say "=== fixture: install a proxy node through the menu ==="
python3 "$PTY" --bin "$BIN" --name install-proxy-reality --root / --cols 80 --rows 24 \
    --inputs $'i\n1\n443\n\n1' --settle 150 --outdir "$EV/pt" >/dev/null 2>&1 \
    && ok "install through the menu" || bad "install through the menu"

say "=== screen: home-healthy at three widths ==="
cap home-healthy 120 40 --lang en --inputs $'0' --settle 3
cap home-healthy 80 24 --lang en --inputs $'0' --settle 3
cap home-healthy 40 24 --lang en --inputs $'0' --settle 3
cap home-en 80 24 --lang en --inputs $'0' --settle 3
cap home-ascii 80 24 --lang en --ascii --inputs $'0' --settle 3
cap home-nocolor 80 24 --lang en --no-color --inputs $'0' --settle 3
for lang in zh fr fa ru ko; do
    cap "home-$lang" 80 24 --lang "$lang" --inputs $'0' --settle 3
done

say "=== screen: users, add-user confirm, remove preview ==="
cap users 80 24 --lang en --inputs $'2\n1' --settle 6
cap users-selected 80 24 --lang en --inputs $'2\n1\n1' --settle 6
cap add-user 80 24 --lang en --inputs $'2\n2\nscreen-user' --settle 6
cap remove-preview 80 24 --lang en --inputs $'2\n1\n1\nr' --settle 6

say "=== screen: port preview ==="
cap port-preview 80 24 --lang en --inputs $'1\n4\n8443' --settle 8

say "=== screen: maintenance and language ==="
cap maintenance 80 24 --lang en --inputs $'6' --settle 4
cap language 80 24 --lang en --inputs $'7\n1' --settle 4

say "=== screen: result-cancel ==="
cap result-cancel 80 24 --lang en --inputs $'6\n5\n0' --settle 6

say "=== screen: home-fault (service stopped, real state) ==="
systemctl stop xray
cap home-fault 80 24 --lang en --inputs $'0' --settle 4
systemctl start xray
for _ in $(seq 1 20); do systemctl is-active --quiet xray && break; sleep 0.3; done

say "=== screen: result-error (real failure: occupied port) ==="
python3 -m http.server 9443 --bind 0.0.0.0 >"$EV/blocker.log" 2>&1 &
BLOCKER=$!
for _ in $(seq 1 20); do ss -ltn | grep -q ':9443 ' && break; sleep 0.2; done
cap result-error 80 24 --lang en --inputs $'1\n4\n9443\n1' --settle 25
kill "$BLOCKER" 2>/dev/null || true

say "=== screen: result-ok (real successful port change) ==="
cap result-ok 80 24 --lang en --inputs $'1\n4\n8443\n1' --settle 35

say "=== screens: confirmation and result copy in every language ==="
for lang in en zh fr fa ru ko; do
    cap "result-cancel-$lang" 80 24 --lang "$lang" --inputs $'6\n5\n0' --settle 6
done

say "=== screen: home-new (after a real uninstall) ==="
"$BIN" --root / --lang en xray uninstall --container --keep-nginx-conf >"$EV/uninstall.log" 2>&1 \
    && ok "uninstall for home-new" || bad "uninstall for home-new"
cap home-new 80 24 --lang en --inputs $'0' --settle 4

say "=== screen: home-legacy (real Bash install fixture) ==="
printf '#!/usr/bin/env bash\necho "Xray Bash Onekey v1.2.3"\n' >/usr/bin/idleleo
chmod 755 /usr/bin/idleleo
mkdir -p /etc/idleleo
printf '#!/usr/bin/env bash\necho legacy\n' >/etc/idleleo/install.sh
chmod 755 /etc/idleleo/install.sh
cap home-legacy 80 24 --lang en --inputs $'0' --settle 6

say "=== summary ==="
cat >"$EV/summary.json" <<JSON
{"pass": $PASS, "fail": $FAIL, "candidateSha256": "$(sha256sum $BIN | cut -d' ' -f1)"}
JSON
say "PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" -eq 0 ]]
