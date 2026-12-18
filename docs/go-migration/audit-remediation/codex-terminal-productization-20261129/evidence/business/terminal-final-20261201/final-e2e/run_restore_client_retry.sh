#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(git -C "$HERE" rev-parse --show-toplevel)"
. "$ROOT/tests/go-parity/lib/docker_common.sh"

ARCH=$(docker_arch)
XRAY_BIN=$(ensure_xray_bin "$ARCH")
IMAGE="${IDLELEO_PHASE02_IMAGE:-idleleo-phase02-test:24.04}"
BIN="${IDLELEO_CLOSEOUT_BIN:-/tmp/idleleo-closeout03/idleleo}"
EVID="$(cd "$HERE/.." && pwd)"
LOG="$EVID/logs/backup-restore-client-retry-direct-ip.log"
NAME="idleleo-restore-retry-$$"
TARGET_IP=${IDLELEO_E2E_TARGET_IP:-}

[[ -x "$BIN" ]] || { echo "candidate binary missing: $BIN" >&2; exit 2; }
[[ "$TARGET_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "set IDLELEO_E2E_TARGET_IP to a reachable public IPv4 endpoint" >&2; exit 2; }
docker image inspect "$IMAGE" >/dev/null 2>&1 || {
    docker build -t "$IMAGE" -f "$ROOT/tests/go-parity/phase02/Dockerfile" "$ROOT/tests/go-parity/phase02"
}
mkdir -p "$EVID/logs"
echo "host: candidate sha256=$(host_sha256 "$BIN")"
echo "host: xray binary=$XRAY_BIN"
echo "host: image=$IMAGE id=$(docker image inspect "$IMAGE" --format '{{.Id}}')"

CGROUP_ARGS=()
while IFS= read -r arg; do CGROUP_ARGS+=("$arg"); done < <(cgroup_mount_args)
cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker run -d --name "$NAME" --privileged --cgroupns=host \
    "${CGROUP_ARGS[@]+"${CGROUP_ARGS[@]}"}" \
    -e IDLELEO_E2E_TARGET_IP="$TARGET_IP" \
    -v "$BIN:/bin/idleleo:ro" \
    -v "$XRAY_BIN:/opt/xray/xray:ro" \
    -v "$EVID:/evid" \
    -v "$HERE/run_restore_client_retry_inside.sh:/final-e2e/run_restore_client_retry_inside.sh:ro" \
    -v "$HERE/pty_capture.py:/final-e2e/pty_capture.py:ro" \
    -v "$HERE/write_client.py:/final-e2e/write_client.py:ro" \
    "$IMAGE" >/dev/null

state=""
for _ in $(seq 1 40); do
    state=$(docker exec "$NAME" systemctl is-system-running 2>/dev/null || true)
    [[ "$state" == "running" || "$state" == "degraded" ]] && break
    sleep 1
done
echo "host: systemd=${state:-not-ready}"
if [[ "$state" != "running" && "$state" != "degraded" ]]; then
    docker logs "$NAME" | tail -30 >&2
    exit 1
fi
echo "host: candidate version=$(docker exec "$NAME" /bin/idleleo version 2>&1 | head -1)"

set +e
docker exec "$NAME" bash /final-e2e/run_restore_client_retry_inside.sh 2>&1 | tee "$LOG"
rc=${PIPESTATUS[0]}
set -e
echo "host: focused restore-client retry rc=$rc" | tee -a "$LOG"
exit "$rc"
