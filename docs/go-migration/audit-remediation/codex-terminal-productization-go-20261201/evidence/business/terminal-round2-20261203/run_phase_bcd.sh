#!/usr/bin/env bash
# Host launcher for phase B/C/D (users, config edit, port) on the Ubuntu test host.
set -uo pipefail
ROOT=/home/ubuntu/xray-go-work/repo
BIN=${PHASE_BIN:-/home/ubuntu/xray-go-work/build/idleleo}
REC=/home/ubuntu/xray-go-work/build/idleleo-recover
EVID=/home/ubuntu/xray-go-work/evidence/round2/phase-bcd
IMAGE=${IDLELEO_PHASE02_IMAGE:-idleleo-e2e:24.04}
XRAY_BIN=$ROOT/tests/go-parity/.cache/xray-linux-amd64/xray
HERE=$(cd "$(dirname "$0")" && pwd)
PTY=$HERE/pty_capture.py
NAME=idleleo-phase-bcd-$$

mkdir -p "$EVID/logs" "$EVID/pty"
rm -f "$EVID/summary.json"
cp "$HERE/phase_bcd_inside.sh" "$EVID/phase_bcd_inside.sh"
cp "$HERE/pty_capture.py" "$EVID/pty_capture.py"

echo "host: candidate=$BIN sha256=$(sha256sum "$BIN" | cut -d' ' -f1)"
echo "host: recovery=$REC sha256=$(sha256sum "$REC" 2>/dev/null | cut -d' ' -f1)"
echo "host: xray=$XRAY_BIN sha256=$(sha256sum "$XRAY_BIN" | cut -d' ' -f1)"

cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker run -d --name "$NAME" --privileged --cgroupns=host \
    -v "$BIN:/opt/candidate/idleleo:ro" \
    -v "$REC:/opt/candidate/idleleo-recover:ro" \
    -v "$XRAY_BIN:/opt/xray/xray:ro" \
    -v "$ROOT:/seed/repo:ro" \
    -v "$EVID:/evid" \
    -v "$HERE:/final-e2e:ro" \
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

docker exec -i "$NAME" bash /evid/phase_bcd_inside.sh 2>&1 | tee "$EVID/logs/inside.log"
rc=${PIPESTATUS[0]}
echo "host: inside rc=$rc"

VENV=$HOME/xray-go-work/venv
if [[ -x "$VENV/bin/python" ]]; then
    for f in "$EVID"/pty/*.pty.log; do
        [[ -e "$f" ]] || continue
        base=$(basename "$f" .pty.log)
        cols=$(printf '%s' "$base" | sed -n 's/.*-\([0-9]*\)x\([0-9]*\)$/\1/p')
        rows=$(printf '%s' "$base" | sed -n 's/.*-\([0-9]*\)x\([0-9]*\)$/\2/p')
        "$VENV/bin/python" "$HERE/pty_render.py" --input "$f" --cols "${cols:-100}" --rows "${rows:-30}" \
            --outdir "$EVID/pty" --name "$base" | sed 's/^/render: /'
    done
fi
exit "$rc"
