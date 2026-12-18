#!/usr/bin/env bash
set -euo pipefail
BIN=/opt/candidate/idleleo
EV=/evid/supplemental
PTY=/final-e2e/pty_capture.py
mode=${1:?mode required}
install -m0755 /opt/xray/xray /usr/local/bin/xray
mkdir -p "$EV/pty"

if [[ "$mode" == relay ]]; then
    mkdir -p /srv/backend
    printf 'round22 relay backend\n' >/srv/backend/index.html
    (cd /srv/backend && python3 -m http.server 19443 --bind 127.0.0.1 >"$EV/relay-backend.log" 2>&1 &)
    for _ in $(seq 1 30); do ss -ltn | grep -q ':19443 ' && break; sleep 0.2; done
    python3 "$PTY" --bin "$BIN" --name home-relay-install --root / --lang zh \
        --cols 80 --rows 24 --inputs $'r\n127.0.0.1:19443\n18443\n1' \
        --settle 150 --outdir "$EV/pty" >"$EV/relay-install-capture.log" 2>&1
    systemctl is-active --quiet nginx
    test -s /etc/idleleo/v1/metadata.json
    python3 "$PTY" --bin "$BIN" --name home-relay-80x24 --root / --lang zh \
        --cols 80 --rows 24 --inputs '0' --settle 20 --outdir "$EV/pty"
    curl --fail --silent --show-error --max-time 5 http://127.0.0.1:18443/ -o "$EV/relay-client.out"
    grep -q 'round22 relay backend' "$EV/relay-client.out"
    grep -aFq 'Nginx' "$EV/pty/home-relay-80x24.pty.log"
    grep -aFq '中转' "$EV/pty/home-relay-80x24.pty.log"
    grep -aFq '不适用' "$EV/pty/home-relay-80x24.pty.log"
    echo 'PASS relay role, Nginx state, not-applicable user task, and HTTP forwarding'
elif [[ "$mode" == narrow ]]; then
    python3 "$PTY" --bin "$BIN" --name install-node-home-narrow --root / --lang en \
        --cols 80 --rows 24 --inputs $'i\n1\n443\n\n1' --settle 90 --outdir "$EV/pty" >/dev/null
    systemctl is-active --quiet xray
    python3 "$PTY" --bin "$BIN" --name home-narrow-zh-40x24 --root / --lang zh \
        --cols 40 --rows 24 --inputs '0' --settle 4 --outdir "$EV/pty"
    grep -aFq 'Xray' "$EV/pty/home-narrow-zh-40x24.pty.log"
    grep -aFq '节点与分享' "$EV/pty/home-narrow-zh-40x24.pty.log"
    echo 'PASS Chinese home at the contract 40x24 dimensions'
else
    echo "unknown mode: $mode" >&2
    exit 2
fi
