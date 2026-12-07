#!/usr/bin/env bash
set -euo pipefail
BASE="$HOME/xray-go-work/cert-go-owned-orphan-round19-20261207"
EVID="$BASE/evidence"
NET=idleleo-cert-orphan-r19-$$
NAME=idleleo-cert-orphan-r19-$$
PEBBLE=idleleo-pebble-orphan-r19-$$
IMAGE=idleleo-e2e:24.04
PEBBLE_IMAGE=ghcr.io/letsencrypt/pebble:latest
mkdir -p "$BASE/seed/bash" "$BASE/build" "$BASE/tools" "$EVID/logs"
cp "$HOME/xray-go-work/d2-14-round17/seed/bash/install.sh" "$BASE/seed/bash/install.sh"
cp "$HOME/xray-go-work/d2-14-round17/build/idleleo" "$BASE/build/idleleo"
cp "$HOME/xray-go-work/d2-14-round17/build/idleleo-recover" "$BASE/build/idleleo-recover"
cp "$HOME/xray-go-work/repo/tests/go-parity/.cache/xray-linux-amd64/xray" "$BASE/build/xray"
cp "$HOME/xray-go-work/d2-14-round17/tools/pty_capture.py" "$BASE/tools/pty_capture.py"
cp "$HOME/xray-go-work/d2-14-round17/tools/capture_go_menu.py" "$BASE/tools/capture_go_menu.py"
cp "$HOME/xray-go-work/d2-14-round17/tools/bash_pty_capture.py" "$BASE/tools/bash_pty_capture.py"
cp "$BASE/replay/menu_confirm_delete.py" "$BASE/tools/menu_confirm_delete.py"
cp "$BASE/replay/run_inside.sh" "$EVID/run_inside.sh"
chmod +x "$BASE/replay/run_inside.sh" "$BASE/replay/menu_confirm_delete.py"
docker image inspect "$IMAGE" --format '{{.Id}}' >"$EVID/logs/container-image-id.txt"
docker image inspect "$PEBBLE_IMAGE" --format '{{.Id}}' >"$EVID/logs/pebble-image-id.txt"
docker network create "$NET" >"$EVID/logs/network-id.txt"
cleanup() {
    docker rm -f "$NAME" "$PEBBLE" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT
docker run -d --name "$PEBBLE" --network "$NET" --network-alias pebble \
    -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_WFE_NONCEREJECT=5 -e PEBBLE_AUTHZREUSE=0 \
    -v "$HOME/xray-go-work/pebble-test/certs:/test/certs:ro" \
    -v "$HOME/xray-go-work/repo/tests/go-parity/acme/pebble-config.json:/conf/pebble-config.json:ro" \
    --entrypoint /app "$PEBBLE_IMAGE" -config /conf/pebble-config.json -strict >/dev/null
docker run -d --name "$NAME" --network "$NET" --network-alias acme.local \
    --privileged --cgroupns=host -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY \
    -v "$BASE/build/idleleo:/seed/go/idleleo:ro" \
    -v "$BASE/build/idleleo-recover:/seed/go/idleleo-recover:ro" \
    -v "$BASE/build/xray:/seed/xray/xray:ro" \
    -v "$BASE/seed/bash:/seed/bash:ro" -v "$EVID:/evidence" \
    -v "$BASE/tools:/final-e2e:ro" \
    -v "$HOME/xray-go-work/pebble-test/certs:/test/certs:ro" "$IMAGE" >/dev/null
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
