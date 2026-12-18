#!/usr/bin/env bash
# Host launcher for the terminal-final container E2E (macOS/Linux).
# Builds nothing; expects the Linux candidate at $IDLELEO_FINAL_BIN.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../../../../../.." && pwd)"
# The path above is evidence/business/<task>/final-e2e -> repository root.
. "$ROOT/tests/go-parity/lib/docker_common.sh"

ARCH=$(docker_arch)
XRAY_BIN=$(ensure_xray_bin "$ARCH")
IMAGE="${IDLELEO_PHASE02_IMAGE:-idleleo-phase02-test:24.04}"
BIN="${IDLELEO_FINAL_BIN:-/tmp/term-final/out/idleleo}"
EVID="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NAME="idleleo-terminal-final-$$"

[[ -f "$BIN" && -x "$BIN" ]] || { echo "candidate binary missing: $BIN" >&2; exit 2; }
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    docker build -t "$IMAGE" -f "$ROOT/tests/go-parity/phase02/Dockerfile" "$ROOT/tests/go-parity/phase02"
fi

mkdir -p "$EVID/pty" "$EVID/logs"
echo "host: candidate=$BIN sha256=$(host_sha256 "$BIN")"
echo "host: xray=$XRAY_BIN sha256=$(host_sha256 "$XRAY_BIN")"
echo "host: image=$IMAGE id=$(docker image inspect "$IMAGE" --format '{{.Id}}')"

CGROUP_ARGS=()
while IFS= read -r arg; do CGROUP_ARGS+=("$arg"); done < <(cgroup_mount_args)

cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker run -d --name "$NAME" --privileged --cgroupns=host \
    "${CGROUP_ARGS[@]+"${CGROUP_ARGS[@]}"}" \
    -v "$BIN:/bin/idleleo:ro" \
    -v "$XRAY_BIN:/opt/xray/xray:ro" \
    -v "$EVID:/evid" \
    -v "$EVID/final-e2e/run_inside.sh:/final-e2e/run_inside.sh:ro" \
    -v "$EVID/final-e2e/pty_capture.py:/final-e2e/pty_capture.py:ro" \
    -v "$EVID/final-e2e/write_client.py:/final-e2e/write_client.py:ro" \
    "$IMAGE" >/dev/null

state=""
for _ in $(seq 1 40); do
    state=$(docker exec "$NAME" systemctl is-system-running 2>/dev/null || true)
    [[ "$state" == "running" || "$state" == "degraded" ]] && break
    sleep 1
done
echo "host: systemd=${state:-not-ready}"
if [[ "$state" != "running" && "$state" != "degraded" ]]; then
    docker logs "$NAME" | tail -20 >&2
    exit 1
fi
echo "host: container candidate sha256=$(docker exec "$NAME" sha256sum /bin/idleleo | cut -d' ' -f1)"
echo "host: container version=$(docker exec "$NAME" /bin/idleleo version 2>&1 | head -1)"

set +e
docker exec "$NAME" bash /final-e2e/run_inside.sh 2>&1 | tee "$EVID/logs/run.log"
rc=${PIPESTATUS[0]}
set -e
echo "host: run_inside rc=$rc"
exit "$rc"
