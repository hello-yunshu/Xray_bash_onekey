#!/usr/bin/env bash
# Host launcher for phase H: the contracted visual surface.
set -uo pipefail
WORK=${XRAY_MATRIX_WORK:-$HOME/xray-go-work/candidate-round22-visual-20261209}
ROOT=${XRAY_REPO_ROOT:-$HOME/xray-go-work/repo}
BIN=${PHASE_BIN:-$WORK/build/idleleo}
EVID=$WORK/evidence
IMAGE=${IDLELEO_PHASE02_IMAGE:-idleleo-e2e:24.04}
XRAY_BIN=${XRAY_BIN:-$ROOT/tests/go-parity/.cache/xray-linux-amd64/xray}
NGINX_CACHE=${IDLELEO_NGINX_CACHE:-$HOME/.cache/xray-audit/nginx/2026.10.15.7679}
HERE=$(cd "$(dirname "$0")" && pwd)
NAME=idleleo-r2-visual-$$
VENV=${XRAY_VENV:-$HOME/xray-go-work/venv}

mkdir -p "$EVID/logs" "$EVID/pty"
rm -f "$EVID/summary.json" "$EVID"/pty/*.pty.log "$EVID"/pty/*.png 2>/dev/null
cp "$HERE/run_candidate_matrix_inside.sh" "$EVID/phase_h_inside.sh"
cp "$HERE/pty_capture.py" "$EVID/pty_capture.py"
cp "$HERE/pty_render.py" "$EVID/pty_render.py"
cp "$HERE/png_cell_check.py" "$EVID/png_cell_check.py"

echo "host: candidate=$BIN sha256=$(sha256sum "$BIN" | cut -d' ' -f1)"
echo "host: image=$IMAGE id=$(docker image inspect "$IMAGE" --format '{{.Id}}' 2>/dev/null)"
if [[ "$(sha256sum "$BIN" | cut -d' ' -f1)" != ff6db2da464f17b906f998176e147d68f9086bd85c6315ca1aadd7c0349f8665 ]]; then
    echo "host: candidate hash does not match the reviewed binary" >&2
    exit 3
fi
if [[ ! -x "$XRAY_BIN" || ! -d "$NGINX_CACHE" ]]; then
    echo "host: pinned Xray or Nginx fixture cache is missing" >&2
    exit 4
fi

cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker run -d --name "$NAME" --privileged --cgroupns=host \
    -v "$BIN:/opt/candidate/idleleo:ro" \
    -v "$XRAY_BIN:/opt/xray/xray:ro" \
    -v "${NGINX_CACHE}:/seed/nginx:ro" \
    -v "$EVID:/evid" \
    -v "$HERE:/final-e2e:ro" \
    -e IDLELEO_NGINX_CACHE=/seed/nginx \
    -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY \
    "$IMAGE" >/dev/null

state=""
for _ in $(seq 1 40); do
    state=$(docker exec "$NAME" systemctl is-system-running 2>/dev/null || true)
    [[ "$state" == "running" || "$state" == "degraded" ]] && break
    sleep 1
done
echo "host: systemd=${state:-not-ready}"
if [[ "$state" != "running" && "$state" != "degraded" ]]; then
    docker logs "$NAME" 2>&1 | tail -20
    exit 2
fi

docker exec -i "$NAME" bash /evid/phase_h_inside.sh 2>&1 | tee "$EVID/logs/inside.log"
rc=${PIPESTATUS[0]}
echo "host: inside rc=$rc"

if [[ -x "$VENV/bin/python" ]]; then
    shopt -s nullglob
    for f in "$EVID"/pty/*.pty.log; do
        base=$(basename "$f" .pty.log)
        cols=$(sed -n 's/.*-\([0-9]\+\)x\([0-9]\+\)$/\1/p' <<<"$base")
        rows=$(sed -n 's/.*-\([0-9]\+\)x\([0-9]\+\)$/\2/p' <<<"$base")
        "$VENV/bin/python" "$HERE/pty_render.py" --input "$f" \
            --cols "${cols:-80}" --rows "${rows:-24}" --outdir "$EVID/pty" --name "$base" \
            | sed 's/^/render: /'
    done
    "$VENV/bin/python" "$HERE/png_cell_check.py" --dir "$EVID/pty" --out "$EVID/png-backgrounds.json" \
        | tee "$EVID/logs/png-backgrounds.log" | tail -8
fi
exit "$rc"
