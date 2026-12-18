#!/usr/bin/env bash
# Host launcher for the round-2 terminal-final container run.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../../../../../.." && pwd)"
. "$ROOT/tests/go-parity/lib/docker_common.sh"

ARCH=$(docker_arch)
XRAY_BIN=$(ensure_xray_bin "$ARCH")
IMAGE="${IDLELEO_PHASE02_IMAGE:-idleleo-phase02-test:24.04}"
BIN="${IDLELEO_FINAL_BIN:-/tmp/idleleo-candidate/idleleo3}"
ASSET021="${IDLELEO_UPDATE_ASSET:-/tmp/idleleo-candidate/out021/idleleo}"
EVID="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NAME="idleleo-terminal-round2-$$"

[[ -f "$BIN" && -x "$BIN" ]] || { echo "candidate binary missing: $BIN" >&2; exit 2; }
[[ -f "$ASSET021" && -x "$ASSET021" ]] || { echo "update asset missing: $ASSET021" >&2; exit 2; }
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    docker build -t "$IMAGE" -f "$ROOT/tests/go-parity/phase02/Dockerfile" "$ROOT/tests/go-parity/phase02"
fi

mkdir -p "$EVID/pty-round2" "$EVID/logs"
echo "host: candidate=$BIN sha256=$(host_sha256 "$BIN")"
echo "host: update-asset=$ASSET021 sha256=$(host_sha256 "$ASSET021")"
echo "host: xray=$XRAY_BIN sha256=$(host_sha256 "$XRAY_BIN")"
echo "host: image=$IMAGE id=$(docker image inspect "$IMAGE" --format '{{.Id}}')"

CGROUP_ARGS=()
while IFS= read -r arg; do CGROUP_ARGS+=("$arg"); done < <(cgroup_mount_args)

cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker run -d --name "$NAME" --privileged --cgroupns=host \
    "${CGROUP_ARGS[@]+"${CGROUP_ARGS[@]}"}" \
    -v "$BIN:/bin/idleleo:ro" \
    -v "$ASSET021:/opt/release/idleleo-0.2.1:ro" \
    -v "$XRAY_BIN:/opt/xray/xray:ro" \
    -v "$EVID:/evid" \
    -v "$EVID/final-e2e/run_round2_inside.sh:/final-e2e/run_round2_inside.sh:ro" \
    -v "$EVID/final-e2e/pty_capture.py:/final-e2e/pty_capture.py:ro" \
    -v "$EVID/final-e2e/write_client.py:/final-e2e/write_client.py:ro" \
    -v "$ROOT/scripts/sign_json_ed25519.sh:/final-e2e/sign_json_ed25519.sh:ro" \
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
docker exec "$NAME" bash /final-e2e/run_round2_inside.sh 2>&1 | tee "$EVID/logs/round2-run.log"
rc=${PIPESTATUS[0]}
set -e
echo "host: round2 rc=$rc"
exit "$rc"
