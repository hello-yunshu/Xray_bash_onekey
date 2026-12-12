#!/usr/bin/env bash
# Round 5 host launcher: a real relay container forwards to a real Reality
# backend container, and evidence is captured for both the healthy and the
# backend-down states.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../../../../../.." && pwd)"
. "$ROOT/tests/go-parity/lib/docker_common.sh"

ARCH=$(docker_arch)
XRAY_BIN=$(ensure_xray_bin "$ARCH")
IMAGE="${IDLELEO_PHASE02_IMAGE:-idleleo-phase02-test:24.04}"
BIN="${IDLELEO_FINAL_BIN:-/tmp/idleleo-candidate/fix1/idleleo}"
EVID="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$EVID/relay-round5"
SEED="$OUT/nginx-seed"
NET="idleleo-relay5-$$"
BACKEND="idleleo-relay5-backend-$$"
RELAY="idleleo-relay5-front-$$"
NGINX_BUILD="${E2E_NGINX_BUILD:-2026.10.15.7679}"
NGINX_ASSET="xray-nginx-custom-arm.tar.gz"
NGINX_CACHE="${E2E_NGINX_CACHE:-$HOME/.cache/xray-audit/nginx/$NGINX_BUILD}"

[[ -f "$BIN" && -x "$BIN" ]] || { echo "candidate binary missing: $BIN" >&2; exit 2; }
[[ -f "$NGINX_CACHE/release-manifest.json" && -f "$NGINX_CACHE/$NGINX_ASSET" ]] || {
    echo "nginx cache missing under $NGINX_CACHE" >&2; exit 2; }

mkdir -p "$OUT/logs" "$SEED"
cp "$NGINX_CACHE/release-manifest.json" "$SEED/release-manifest.json"
cp "$NGINX_CACHE/$NGINX_ASSET" "$SEED/$NGINX_ASSET"
printf '{"nginx_build_online_version":"%s"}\n' "$NGINX_BUILD" >"$SEED/versions.json"

echo "host: candidate=$BIN sha256=$(host_sha256 "$BIN")"
echo "host: image=$IMAGE id=$(docker image inspect "$IMAGE" --format '{{.Id}}')"
echo "host: nginx-cache=$SEED"

CGROUP_ARGS=()
while IFS= read -r arg; do CGROUP_ARGS+=("$arg"); done < <(cgroup_mount_args)

cleanup() {
    docker rm -f "$RELAY" "$BACKEND" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker network create "$NET" >/dev/null

start() { # name inside-script [extra docker args...]
    local name=$1 script=$2
    shift 2
    docker run -d --name "$name" --network "$NET" --privileged --cgroupns=host \
        "${CGROUP_ARGS[@]+"${CGROUP_ARGS[@]}"}" \
        -v "$BIN:/bin/idleleo:ro" \
        -v "$XRAY_BIN:/opt/xray/xray:ro" \
        -v "$EVID:/evid" \
        -v "$EVID/final-e2e/$script:/final-e2e/$script:ro" \
        -v "$EVID/final-e2e/pty_capture.py:/final-e2e/pty_capture.py:ro" \
        -v "$EVID/final-e2e/write_client.py:/final-e2e/write_client.py:ro" \
        "$@" "$IMAGE" >/dev/null
}

wait_systemd() { # name
    local state="" i
    for i in $(seq 1 40); do
        state=$(docker exec "$1" systemctl is-system-running 2>/dev/null || true)
        [[ "$state" == "running" || "$state" == "degraded" ]] && break
        sleep 1
    done
    echo "host: $1 systemd=${state:-not-ready}"
    [[ "$state" == "running" || "$state" == "degraded" ]]
}

echo "--- start backend ---"
start "$BACKEND" run_relay5_backend.sh
wait_systemd "$BACKEND" || { docker logs "$BACKEND" | tail -20; exit 1; }
set +e
docker exec "$BACKEND" bash /final-e2e/run_relay5_backend.sh 2>&1 | tee "$OUT/logs/backend-run.log"
backend_rc=${PIPESTATUS[0]}
set -e
echo "host: backend rc=$backend_rc"
[[ "$backend_rc" -eq 0 ]] || exit "$backend_rc"

echo "--- start relay ---"
start "$RELAY" run_relay5_success.sh -v "$SEED:/seed/nginx:ro" \
    -v "$EVID/final-e2e/run_relay5_failure.sh:/final-e2e/run_relay5_failure.sh:ro" \
    -v "$EVID/final-e2e/run_relay5_failure_upstream.sh:/final-e2e/run_relay5_failure_upstream.sh:ro"
wait_systemd "$RELAY" || { docker logs "$RELAY" | tail -20; exit 1; }

set +e
docker exec -e IDLELEO_NGINX_CACHE=/seed/nginx \
    -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY "$RELAY" \
    /bin/idleleo xray install --role relay --target "$BACKEND:8443" \
    --listen-port 9443 --listen 0.0.0.0 --container --json \
    >"$OUT/logs/relay-install.json" 2>"$OUT/logs/relay-install.err"
install_rc=$?
set -e
echo "host: relay install rc=$install_rc"
if [[ "$install_rc" -ne 0 ]]; then
    cat "$OUT/logs/relay-install.err"
    docker exec "$RELAY" bash -c 'nginx -t 2>&1 || true; systemctl status nginx --no-pager 2>&1 | tail -30 || true' \
        >"$OUT/logs/relay-install-diagnostics.log" 2>&1 || true
    exit "$install_rc"
fi

docker exec "$RELAY" bash /final-e2e/run_relay5_success.sh 2>&1 | tee "$OUT/logs/success-run.log"
success_rc=${PIPESTATUS[0]}
echo "host: relay success rc=$success_rc"

echo "--- stop backend xray listener (container and DNS stay up) ---"
docker exec "$BACKEND" systemctl stop xray >/dev/null 2>&1 || true
sleep 3
set +e
docker exec "$RELAY" bash /final-e2e/run_relay5_failure_upstream.sh 2>&1 | tee "$OUT/logs/failure-upstream-run.log"
upstream_rc=${PIPESTATUS[0]}
set -e
echo "host: relay upstream-down rc=$upstream_rc"

echo "--- stop backend container to break forwarding ---"
docker stop "$BACKEND" >/dev/null
sleep 3
set +e
docker exec "$RELAY" bash /final-e2e/run_relay5_failure.sh 2>&1 | tee "$OUT/logs/failure-run.log"
failure_rc=${PIPESTATUS[0]}
set -e
echo "host: relay failure rc=$failure_rc"

python3 - "$OUT/logs/host-summary.json" "$backend_rc" "$success_rc" "$upstream_rc" "$failure_rc" "$(host_sha256 "$BIN")" <<'PY'
import json, sys
path, backend, success, upstream, failure, cand = sys.argv[1:7]
json.dump({"candidateSha256": cand, "backendRc": int(backend),
           "successRc": int(success), "upstreamDownRc": int(upstream),
           "failureRc": int(failure)}, open(path, "w"), indent=2)
PY
[[ "$success_rc" -eq 0 && "$upstream_rc" -eq 0 && "$failure_rc" -eq 0 ]]
