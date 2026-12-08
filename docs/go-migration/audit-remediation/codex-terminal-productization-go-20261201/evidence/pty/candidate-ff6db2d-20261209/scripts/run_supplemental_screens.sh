#!/usr/bin/env bash
# Capture contract screens omitted from the main matrix with the same frozen
# Round22 binary, disposable systemd containers, and real menu operations.
set -uo pipefail
WORK=${XRAY_MATRIX_WORK:-$HOME/xray-go-work/candidate-round22-visual-20261209}
BIN=${PHASE_BIN:-$HOME/xray-go-work/candidate-round21/out/idleleo}
ROOT=${XRAY_REPO_ROOT:-$HOME/xray-go-work/repo}
XRAY_BIN=${XRAY_BIN:-$ROOT/tests/go-parity/.cache/xray-linux-amd64/xray}
NGINX_CACHE=${IDLELEO_NGINX_CACHE:-$HOME/.cache/xray-audit/nginx/2026.10.15.7679}
IMAGE=idleleo-e2e:24.04
HERE=$(cd "$(dirname "$0")" && pwd)
EVID=$WORK/evidence

[[ "$(sha256sum "$BIN" | cut -d' ' -f1)" == ff6db2da464f17b906f998176e147d68f9086bd85c6315ca1aadd7c0349f8665 ]] || exit 3
[[ -x "$XRAY_BIN" && -d "$NGINX_CACHE" ]] || exit 4

run_case() {
    local mode=$1 name="idleleo-r22-screen-${1}-$$" state="" rc=0
    docker run -d --name "$name" --privileged --cgroupns=host \
        -v "$BIN:/opt/candidate/idleleo:ro" \
        -v "$XRAY_BIN:/opt/xray/xray:ro" \
        -v "$NGINX_CACHE:/seed/nginx:ro" \
        -v "$EVID:/evid" -v "$HERE:/final-e2e:ro" \
        -e IDLELEO_NGINX_CACHE=/seed/nginx \
        -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY \
        "$IMAGE" >/dev/null || return 2
    for _ in $(seq 1 40); do
        state=$(docker exec "$name" systemctl is-system-running 2>/dev/null || true)
        [[ "$state" == running || "$state" == degraded ]] && break
        sleep 1
    done
    if [[ "$state" != running && "$state" != degraded ]]; then
        docker logs "$name" 2>&1 | tail -20
        docker rm -f "$name" >/dev/null 2>&1 || true
        return 2
    fi
    docker exec -i "$name" bash /final-e2e/supplemental_inside.sh "$mode" 2>&1 \
        | tee "$EVID/logs/supplemental-$mode.log"
    rc=${PIPESTATUS[0]}
    docker rm -f "$name" >/dev/null 2>&1 || true
    return "$rc"
}

mkdir -p "$EVID/supplemental/pty" "$EVID/logs"
run_case relay
relay_rc=$?
run_case narrow
narrow_rc=$?
echo "relay_rc=$relay_rc narrow_rc=$narrow_rc"
[[ "$relay_rc" == 0 && "$narrow_rc" == 0 ]]
