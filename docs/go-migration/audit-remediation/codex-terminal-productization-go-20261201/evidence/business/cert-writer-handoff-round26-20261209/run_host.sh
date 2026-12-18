#!/usr/bin/env bash
set -euo pipefail
SRC="$HOME/xray-go-work"
BASE="$SRC/cert-handoff-round26-codex"
EVID="$BASE/evidence"
BUILD="$BASE/build"
NET="idleleo-cert-handoff-r26-$$"
NAME="idleleo-cert-handoff-r26-$$"
PEBBLE="idleleo-pebble-cert-handoff-r26-$$"
IMAGE=idleleo-e2e:24.04
PEBBLE_IMAGE=ghcr.io/letsencrypt/pebble:latest
mkdir -p "$BASE/seed/bash" "$BUILD" "$EVID/logs"
cp -a "$SRC/d2-14-round17/seed/bash/." "$BASE/seed/bash/"
cp "$SRC/repo/tests/go-parity/.cache/xray-linux-amd64/xray" "$BUILD/xray"
cp "$BASE/run_inside.sh" "$EVID/run_inside.sh"
sha256sum "$BUILD/idleleo" "$BUILD/idleleo-recover" "$BUILD/xray" >"$EVID/logs/binaries.sha256"
docker image inspect "$IMAGE" --format '{{.Id}}' >"$EVID/logs/target-image-id.txt"
docker image inspect "$PEBBLE_IMAGE" --format '{{.Id}}' >"$EVID/logs/pebble-image-id.txt"
df -h / >"$EVID/logs/disk-before.txt"
AVAIL_KB=$(df -Pk / | awk 'NR==2 {print $4}')
if [[ "$AVAIL_KB" -lt 2500000 ]]; then
  echo "disk_guard=STOP available_kb=$AVAIL_KB" >"$EVID/logs/disk-guard.txt"
  exit 25
fi
echo "disk_guard=PASS available_kb=$AVAIL_KB" >"$EVID/logs/disk-guard.txt"
docker network create "$NET" >"$EVID/logs/network-id.txt"
cleanup() {
  rc=$?
  if [[ $rc -ne 0 ]]; then
    printf 'failed_container=%s\nfailed_pebble=%s\nfailed_network=%s\n' "$NAME" "$PEBBLE" "$NET" >"$EVID/logs/failed-resources.txt"
  else
    docker rm -f "$NAME" "$PEBBLE" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
  fi
  df -h / >"$EVID/logs/disk-after.txt" 2>/dev/null || true
}
trap cleanup EXIT
docker run -d --name "$PEBBLE" --network "$NET" --network-alias pebble \
  -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_WFE_NONCEREJECT=5 -e PEBBLE_AUTHZREUSE=0 \
  -v "$SRC/pebble-test/certs:/test/certs:ro" \
  -v "$SRC/repo/tests/go-parity/acme/pebble-config.json:/conf/pebble-config.json:ro" \
  --entrypoint /app "$PEBBLE_IMAGE" -config /conf/pebble-config.json -strict >/dev/null
docker run -d --name "$NAME" --network "$NET" --network-alias cert-qa.invalid \
  --privileged --cgroupns=host --cpus=2 --memory=4g \
  -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY \
  -v "$BUILD/idleleo:/seed/go/idleleo:ro" \
  -v "$BUILD/idleleo-recover:/seed/go/idleleo-recover:ro" \
  -v "$BUILD/xray:/seed/xray/xray:ro" \
  -v "$BASE/seed/bash:/seed/bash:ro" -v "$EVID:/evidence" \
  -v "$SRC/pebble-test/certs:/test/certs:ro" "$IMAGE" >/dev/null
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
printf 'inside_exit=%s\n' "$rc" >"$EVID/logs/runner-exit.txt"
docker logs "$NAME" >"$EVID/logs/container-stdout.log" 2>&1 || true
ACCOUNT_COUNT=$(docker logs "$PEBBLE" 2>&1 | grep -c 'POST /sign-me-up' || true)
HTTP01_COUNT=$(docker logs "$PEBBLE" 2>&1 | grep -c 'set VALID by completed challenge' || true)
printf 'new_account_requests=%s\nvalidated_http01_challenges=%s\n' "$ACCOUNT_COUNT" "$HTTP01_COUNT" >"$EVID/logs/pebble-summary.txt"
if [[ "$rc" == 0 ]]; then
  test "$ACCOUNT_COUNT" = 1
  test "$HTTP01_COUNT" -ge 2
fi
exit "$rc"
