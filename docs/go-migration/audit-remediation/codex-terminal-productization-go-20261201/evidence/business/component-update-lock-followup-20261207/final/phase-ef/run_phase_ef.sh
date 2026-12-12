#!/usr/bin/env bash
set -euo pipefail

WORKSPACE=${WORKSPACE:-$(pwd)}
CANDIDATE=${CANDIDATE:-$WORKSPACE/build/idleleo}
IDLELEO_RECOVER_BIN=${IDLELEO_RECOVER_BIN:?set path to the paired idleleo-recover binary}
XRAY_TEST_ROOT=${XRAY_TEST_ROOT:?set path to the isolated checkout containing the cached Xray fixture}
EVIDENCE_DIR=${EVIDENCE_DIR:-$WORKSPACE/evidence/phase-ef}
IMAGE=${IMAGE:-idleleo-e2e:24.04}
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
NAME="idleleo-phase-ef-${$}"

mkdir -p "$EVIDENCE_DIR/logs" "$EVIDENCE_DIR/pty"
cp "$SCRIPT_DIR/phase_ef_inside.sh" "$EVIDENCE_DIR/phase_ef_inside.sh"
cp "$SCRIPT_DIR/pty_capture.py" "$EVIDENCE_DIR/pty_capture.py"

docker run -d --name "$NAME" --privileged --cgroupns=host \
  -v "$CANDIDATE:/opt/candidate/idleleo:ro" \
  -v "$IDLELEO_RECOVER_BIN:/opt/candidate/idleleo-recover:ro" \
  -v "$XRAY_TEST_ROOT/tests/go-parity/.cache/xray-linux-amd64/xray:/opt/xray/xray:ro" \
  -v "$EVIDENCE_DIR:/evid" -v "$SCRIPT_DIR:/final-e2e:ro" \
  -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY "$IMAGE" >/dev/null
cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

state=""
for _ in $(seq 1 40); do
  state=$(docker exec "$NAME" systemctl is-system-running 2>/dev/null || true)
  [[ "$state" == running || "$state" == degraded ]] && break
  sleep 1
done
[[ "$state" == running || "$state" == degraded ]] || { docker logs "$NAME" 2>&1 | tail -20; exit 2; }
docker exec -i "$NAME" bash /evid/phase_ef_inside.sh 2>&1 | tee "$EVIDENCE_DIR/logs/inside.log"
