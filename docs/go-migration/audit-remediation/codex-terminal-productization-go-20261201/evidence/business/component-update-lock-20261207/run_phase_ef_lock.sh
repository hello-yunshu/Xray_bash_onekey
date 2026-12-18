#!/usr/bin/env bash
set -uo pipefail

WORK=/tmp/xray-d2-07-small
BIN=$WORK/build/idleleo
REC=$HOME/xray-go-work/build/idleleo-recover
ROOT=$HOME/xray-go-work/repo
EVID=$HOME/xray-go-work/evidence/round12/component-update-lock-rerun
IMAGE=idleleo-e2e:24.04
HERE=$(cd "$(dirname "$0")" && pwd)
NAME=idleleo-d207-component-lock-$$

mkdir -p "$EVID/logs" "$EVID/pty"
cp "$HERE/phase_ef_inside.sh" "$EVID/phase_ef_inside.sh"
cp "$HERE/pty_capture.py" "$EVID/pty_capture.py"
echo "candidate_sha256=$(sha256sum "$BIN" | cut -d' ' -f1)"
echo "source_head=a38b96def7c0998213d5f1482de857e85346899f"
echo "xray_sha256=$(sha256sum "$ROOT/tests/go-parity/.cache/xray-linux-amd64/xray" | cut -d' ' -f1)"

cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker run -d --name "$NAME" --privileged --cgroupns=host \
    -v "$BIN:/opt/candidate/idleleo:ro" \
    -v "$REC:/opt/candidate/idleleo-recover:ro" \
    -v "$ROOT/tests/go-parity/.cache/xray-linux-amd64/xray:/opt/xray/xray:ro" \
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
echo "systemd=${state:-not-ready}"
if [[ "$state" != "running" && "$state" != "degraded" ]]; then
    docker logs "$NAME" 2>&1 | tail -20
    exit 2
fi

docker exec -i "$NAME" bash /evid/phase_ef_inside.sh 2>&1 | tee "$EVID/logs/inside.log"
rc=${PIPESTATUS[0]}
echo "inside_exit=$rc"
exit "$rc"
