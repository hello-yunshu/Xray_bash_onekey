#!/usr/bin/env bash
# Host launcher: install a relay node entirely through the menu and prove it
# forwards to its upstream. Runs on the Ubuntu test host only.
set -uo pipefail
ROOT=${XRAY_WORK:-$HOME/xray-go-work}/repo
BIN=${XRAY_WORK:-$HOME/xray-go-work}/build/idleleo
EVID=${XRAY_WORK:-$HOME/xray-go-work}/evidence/screen-matrix
IMAGE=${IDLELEO_PHASE02_IMAGE:-idleleo-e2e:24.04}
XRAY_BIN=$ROOT/tests/go-parity/.cache/xray-linux-amd64/xray
NGINX_CACHE=$HOME/.cache/xray-audit/nginx/2026.10.15.7679
NAME=idleleo-screen-matrix-$$
PTY=$ROOT/docs/go-migration/audit-remediation/codex-terminal-productization-20261129/evidence/business/terminal-final-20261130/final-e2e/pty_capture.py

HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$EVID/logs" "$EVID/pt"
rm -f "$EVID/summary.json"
cp "$HERE/run_screen_matrix_inside.sh" "$EVID/run_inside.sh"

echo "host: candidate=$BIN sha256=$(sha256sum "$BIN" | cut -d' ' -f1)"
echo "host: image=$IMAGE id=$(docker image inspect "$IMAGE" --format '{{.Id}}')"

cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker run -d --name "$NAME" --privileged --cgroupns=host \
    -v "$BIN:/opt/idleleo/bin/idleleo:ro" \
    -v "$XRAY_BIN:/opt/xray/xray:ro" \
    -v "$NGINX_CACHE:/seed/nginx:ro" \
    -v "$EVID:/evid" \
    -v "$PTY:/final-e2e/pty_capture.py:ro" \
    -e IDLELEO_NGINX_CACHE=/seed/nginx \
    -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY \
    "$IMAGE" >/dev/null

state=""
for _ in $(seq 1 40); do
    state=$(docker exec "$NAME" systemctl is-system-running 2>/dev/null || true)
    [[ "$state" == "running" || "$state" == "degraded" ]] && break
    sleep 1
done
echo "host: systemd=${state:-not-ready}"
if [[ "$state" != "running" && "$state" != "degraded" ]]; then
    docker logs "$NAME" 2>&1 | tail -20
    exit 2
fi

docker exec -i "$NAME" bash /evid/run_inside.sh 2>&1 | tee "$EVID/logs/inside.log"
rc=${PIPESTATUS[0]}
echo "host: inside rc=$rc"

# Reconstruct what an operator actually saw. pty_capture.py writes the raw byte
# stream to both suffixes, so the screen must be rebuilt through a VT emulator.
VENV=$HOME/xray-go-work/venv
if [[ -x "$VENV/bin/python" && -f "$HERE/pty_render.py" ]]; then
    for f in "$EVID"/pt/*.pty.log; do
        [[ -e "$f" ]] || continue
        base=$(basename "$f" .pty.log)
        cols=80; rows=24
        if [[ "$base" =~ -([0-9]+)x([0-9]+)$ ]]; then
            cols=${BASH_REMATCH[1]}; rows=${BASH_REMATCH[2]}
        fi
        "$VENV/bin/python" "$HERE/pty_render.py" --input "$f" --cols "$cols" --rows "$rows" \
            --outdir "$EVID/pt" --name "$base" | sed 's/^/render: /'
    done
fi

exit "$rc"
