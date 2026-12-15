#!/usr/bin/env bash
set -euo pipefail

BASE=/home/ubuntu/xray-go-work/d2-14-round17
EVID=$BASE/evidence
SEED=$BASE/seed
NET=idleleo-d214-r17-$$
NAME=idleleo-d214-r17-$$
IMAGE=idleleo-e2e:24.04

mkdir -p "$EVID/logs"
docker image inspect "$IMAGE" --format '{{.Id}}' >"$EVID/logs/docker-image-id.txt"
docker network create "$NET" >/dev/null
cleanup() {
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker run -d --name "$NAME" --privileged --cgroupns=host --network "$NET" \
    -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY \
    -v "$BASE/build/idleleo:/seed/go/idleleo:ro" \
    -v "$BASE/build/idleleo-recover:/seed/go/idleleo-recover:ro" \
    -v "$HOME/xray-go-work/repo/tests/go-parity/.cache/xray-linux-amd64/xray:/seed/xray/xray:ro" \
    -v "$SEED/bash:/seed/bash:ro" \
    -v "$EVID:/evidence" \
    -v "$BASE/tools:/final-e2e:ro" \
    "$IMAGE" >/dev/null

state=not-ready
for _ in $(seq 1 45); do
    state=$(docker exec "$NAME" systemctl is-system-running 2>/dev/null || true)
    [[ "$state" == running || "$state" == degraded ]] && break
    sleep 1
done
printf '%s\n' "$state" >"$EVID/logs/systemd-state.txt"
if [[ "$state" != running && "$state" != degraded ]]; then
    docker logs "$NAME" >"$EVID/logs/container-startup.log" 2>&1 || true
    exit 2
fi
docker inspect "$NAME" --format '{{.Id}}' >"$EVID/logs/docker-container-id.txt"
set +e
docker exec -i "$NAME" bash /evidence/run_inside.sh 2>&1 | tee "$EVID/logs/runner.log"
rc=${PIPESTATUS[0]}
set -e
printf 'inside_exit=%s\n' "$rc" | tee "$EVID/logs/runner-exit.txt"
docker logs "$NAME" >"$EVID/logs/container-stdout.log" 2>&1 || true
exit "$rc"
