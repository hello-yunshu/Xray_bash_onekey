#!/usr/bin/env bash
set -euo pipefail
WORK=/home/ubuntu/xray-go-work/d2-14-round21/screen-matrix-33be8a0/relay-home
BIN=/home/ubuntu/xray-go-work/d2-14-round21/screen-matrix-33be8a0/build/idleleo
NGINX_CACHE=/home/ubuntu/.cache/xray-audit/nginx/2026.10.15.7679
IMAGE=idleleo-e2e:24.04
HERE=$(cd "$(dirname "$0")" && pwd)
PTY_SRC=$HERE/pty_capture.py
NAME=idleleo-relay-home-33be8a0-$$
EVID=$WORK/evidence

test "$(sha256sum "$BIN" | cut -d' ' -f1)" = dacf58d513be9efa66b2215ce3acf202d8a0b1854b92868a4d95bdadacfd3780
test -x "$PTY_SRC" && test -d "$NGINX_CACHE"
mkdir -p "$EVID/pty"
cp "$HERE/relay-home-inside.sh" "$EVID/relay-home-inside.sh"
cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT
docker run -d --name "$NAME" --privileged --cgroupns=host \
  -v "$BIN:/opt/idleleo/bin/idleleo:ro" \
  -v "$NGINX_CACHE:/seed/nginx:ro" \
  -v "$PTY_SRC:/final-e2e/pty_capture.py:ro" \
  -v "$EVID:/evid" \
  -e IDLELEO_NGINX_CACHE=/seed/nginx \
  -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY \
  "$IMAGE" >/dev/null
docker inspect "$NAME" --format '{{.Id}}' >"$EVID/container-id.txt"
docker inspect "$NAME" --format '{{.Image}}' >"$EVID/container-image-id.txt"
for _ in $(seq 1 40); do
  state=$(docker exec "$NAME" systemctl is-system-running 2>/dev/null || true)
  [[ "$state" == running || "$state" == degraded ]] && break
  sleep 1
done
[[ "$state" == running || "$state" == degraded ]]
docker exec -i "$NAME" bash /evid/relay-home-inside.sh 2>&1 | tee "$EVID/runner.log"
rc=${PIPESTATUS[0]}
exit "$rc"
