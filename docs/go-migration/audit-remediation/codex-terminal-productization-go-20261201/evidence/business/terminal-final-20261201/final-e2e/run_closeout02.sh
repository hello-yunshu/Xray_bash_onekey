#!/usr/bin/env bash
# Host launcher for the closeout-02 container run: U credential change, Nginx
# front public port, GeoData refresh, backup verify/restore and the matrix.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../../../../../.." && pwd)"
. "$ROOT/tests/go-parity/lib/docker_common.sh"

ARCH=$(docker_arch)
XRAY_BIN=$(ensure_xray_bin "$ARCH")
IMAGE="${IDLELEO_PHASE02_IMAGE:-idleleo-phase02-test:24.04}"
BIN="${IDLELEO_CLOSEOUT_BIN:-/tmp/idleleo-closeout02/idleleo}"
REC="${IDLELEO_CLOSEOUT_RECOVER:-/tmp/idleleo-closeout02/idleleo-recover}"
EVID="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NAME="idleleo-closeout02-$$"
OUT="$EVID/closeout02"
SEED="$OUT/nginx-seed"
NGINX_BUILD="${E2E_NGINX_BUILD:-2026.10.15.7679}"
case "$ARCH" in
    x86_64|amd64) NGINX_ASSET="xray-nginx-custom-x86.tar.gz" ;;
    *) NGINX_ASSET="xray-nginx-custom-arm.tar.gz" ;;
esac
NGINX_CACHE="${E2E_NGINX_CACHE:-$HOME/.cache/xray-audit/nginx/$NGINX_BUILD}"

[[ -f "$BIN" && -x "$BIN" ]] || { echo "candidate binary missing: $BIN" >&2; exit 2; }
[[ -f "$NGINX_CACHE/release-manifest.json" && -f "$NGINX_CACHE/$NGINX_ASSET" ]] || {
    echo "nginx cache missing under $NGINX_CACHE" >&2; exit 2; }
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    docker build -t "$IMAGE" -f "$ROOT/tests/go-parity/phase02/Dockerfile" "$ROOT/tests/go-parity/phase02"
fi

mkdir -p "$OUT/logs" "$SEED"
cp "$NGINX_CACHE/release-manifest.json" "$SEED/release-manifest.json"
cp "$NGINX_CACHE/$NGINX_ASSET" "$SEED/$NGINX_ASSET"
printf '{"nginx_build_online_version":"%s"}\n' "$NGINX_BUILD" >"$SEED/versions.json"

echo "host: candidate=$BIN sha256=$(host_sha256 "$BIN")"
echo "host: recover=$REC sha256=$(host_sha256 "$REC")"
echo "host: image=$IMAGE id=$(docker image inspect "$IMAGE" --format '{{.Id}}')"
echo "host: nginx-cache=$SEED"

CGROUP_ARGS=()
while IFS= read -r arg; do CGROUP_ARGS+=("$arg"); done < <(cgroup_mount_args)

cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker run -d --name "$NAME" --privileged --cgroupns=host \
    "${CGROUP_ARGS[@]+"${CGROUP_ARGS[@]}"}" \
    -e IDLELEO_NGINX_CACHE=/seed/nginx \
    -v "$BIN:/bin/idleleo:ro" \
    -v "$REC:/bin/idleleo-recover:ro" \
    -v "$XRAY_BIN:/opt/xray/xray:ro" \
    -v "$EVID:/evid" \
    -v "$SEED:/seed/nginx:ro" \
    -v "$EVID/final-e2e/run_closeout02_inside.sh:/final-e2e/run_closeout02_inside.sh:ro" \
    -v "$EVID/final-e2e/pty_capture.py:/final-e2e/pty_capture.py:ro" \
    -v "$EVID/final-e2e/pty_race.py:/final-e2e/pty_race.py:ro" \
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
docker exec "$NAME" bash /final-e2e/run_closeout02_inside.sh 2>&1 | tee "$OUT/logs/closeout02-run.log"
rc=${PIPESTATUS[0]}
set -e
echo "host: closeout02 rc=$rc"
exit "$rc"
