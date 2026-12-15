#!/usr/bin/env bash
set -euo pipefail
BASE="$HOME/xray-go-work/bash-owned-cert-orphan-handoff-round21-20261207"
EVID="$BASE/evidence"
SRC="$HOME/xray-go-work"
NET=idleleo-bash-cert-r21-$$
NAME=idleleo-bash-cert-r21-$$
PEBBLE=idleleo-pebble-bash-r21-$$
IMAGE=idleleo-e2e:24.04
PEBBLE_IMAGE=ghcr.io/letsencrypt/pebble:latest
mkdir -p "$BASE/seed/bash" "$BASE/build" "$BASE/tools" "$EVID/logs" "$EVID/pty" "$EVID/attempts"
cp -a "$SRC/d2-14-round17/seed/bash/." "$BASE/seed/bash/"
cp "$SRC/d2-14-round20/build-16e7/idleleo" "$BASE/build/idleleo"
cp "$SRC/bash-owned-cert-orphan-round21-20261207/build/idleleo-recover" "$BASE/build/idleleo-recover"
cp "$SRC/repo/tests/go-parity/.cache/xray-linux-amd64/xray" "$BASE/build/xray"
cp "$SRC/d2-14-round17/tools/pty_capture.py" "$BASE/tools/pty_capture.py"
cp "$BASE/replay/capture_go_menu.py" "$BASE/tools/capture_go_menu.py"
cp "$BASE/replay/menu_confirm_delete.py" "$BASE/tools/menu_confirm_delete.py"
cp "$BASE/replay/run_inside.sh" "$EVID/run_inside.sh"
chmod +x "$EVID/run_inside.sh" "$BASE/tools/menu_confirm_delete.py"
sha256sum "$BASE/build/idleleo" "$BASE/build/idleleo-recover" "$BASE/build/xray" >"$EVID/logs/candidate-and-runtime.sha256"
docker image inspect "$IMAGE" --format '{{.Id}}' >"$EVID/logs/container-image-id.txt"
PEBBLE_IMAGE_ID=$(docker image inspect "$PEBBLE_IMAGE" --format '{{.Id}}')
printf '%s\n' "$PEBBLE_IMAGE_ID" >"$EVID/logs/pebble-image-id.txt"
df -h / >"$EVID/logs/disk-before-docker.txt"
free -h >"$EVID/logs/memory-before-docker.txt"
AVAIL_KB=$(df -Pk / | awk 'NR==2 {print $4}')
if [[ "$AVAIL_KB" -lt 2500000 ]]; then
    echo "disk_guard=STOP available_kb=$AVAIL_KB" | tee "$EVID/logs/disk-guard.txt"
    exit 25
fi
echo "disk_guard=PASS available_kb=$AVAIL_KB" >"$EVID/logs/disk-guard.txt"
docker network create "$NET" >"$EVID/logs/docker-network-id.txt"
cleanup() {
    docker rm -f "$NAME" "$PEBBLE" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
    df -h / >"$EVID/logs/disk-after-docker.txt" 2>/dev/null || true
}
trap cleanup EXIT
docker run -d --name "$PEBBLE" --network "$NET" --network-alias pebble \
    -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_WFE_NONCEREJECT=5 -e PEBBLE_AUTHZREUSE=0 \
    -v "$SRC/pebble-test/certs:/test/certs:ro" \
    -v "$SRC/repo/tests/go-parity/acme/pebble-config.json:/conf/pebble-config.json:ro" \
    --entrypoint /app "$PEBBLE_IMAGE_ID" -config /conf/pebble-config.json -strict >/dev/null
docker run -d --name "$NAME" --network "$NET" --network-alias acme.local \
    --privileged --cgroupns=host --cpus=2 --memory=4g \
    -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY \
    -v "$BASE/build/idleleo:/seed/go/idleleo:ro" \
    -v "$BASE/build/idleleo-recover:/seed/go/idleleo-recover:ro" \
    -v "$BASE/build/xray:/seed/xray/xray:ro" \
    -v "$BASE/seed/bash:/seed/bash:ro" -v "$EVID:/evidence" \
    -v "$BASE/tools:/final-e2e:ro" -v "$SRC/pebble-test/certs:/test/certs:ro" \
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
docker inspect "$NAME" --format '{{.Id}}' >"$EVID/logs/container-id.txt"
docker inspect "$PEBBLE" --format '{{.Id}}' >"$EVID/logs/pebble-container-id.txt"
set +e
docker exec -i "$NAME" bash /evidence/run_inside.sh 2>&1 | tee "$EVID/logs/runner.log"
rc=${PIPESTATUS[0]}
set -e
printf 'inside_exit=%s\n' "$rc" | tee "$EVID/logs/runner-exit.txt"
docker logs "$PEBBLE" >"$EVID/logs/pebble.log" 2>&1 || true
docker logs "$NAME" >"$EVID/logs/container-stdout.log" 2>&1 || true
exit "$rc"
