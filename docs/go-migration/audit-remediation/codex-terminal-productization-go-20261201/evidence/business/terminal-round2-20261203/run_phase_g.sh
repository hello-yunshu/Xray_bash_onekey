#!/usr/bin/env bash
# Host launcher for phase G: a real ACME renewal against an isolated Pebble CA.
#
# Pebble runs as a sidecar on its own docker network. Challenge validation is
# real: Pebble dials http://node.local:5002/.well-known/acme-challenge/... and
# the node answers from the HTTP-01 webroot, so PEBBLE_VA_ALWAYS_VALID is NOT
# set. The node gets a pinned address and Pebble gets a matching /etc/hosts
# entry, which is what lets the CA resolve the name without touching DNS.
# No public CA and no production VPS is involved.
set -uo pipefail
ROOT=/home/ubuntu/xray-go-work/repo
BIN=${PHASE_BIN:-/home/ubuntu/xray-go-work/build/idleleo}
REC=/home/ubuntu/xray-go-work/build/idleleo-recover
EVID=/home/ubuntu/xray-go-work/evidence/round2/phase-g
IMAGE=${IDLELEO_PHASE02_IMAGE:-idleleo-e2e:24.04}
XRAY_BIN=$ROOT/tests/go-parity/.cache/xray-linux-amd64/xray
PEBBLE_IMAGE=${E2E_PEBBLE_IMAGE:-ghcr.io/letsencrypt/pebble:latest}
PEBBLE_TEST=/home/ubuntu/xray-go-work/pebble-test
PEBBLE_CONFIG=$ROOT/tests/go-parity/acme/pebble-config.json
HERE=$(cd "$(dirname "$0")" && pwd)
SUFFIX=$$
NET=idleleo-r2-acme-$SUFFIX
PEBBLE=idleleo-r2-pebble-$SUFFIX
NAME=idleleo-r2-node-$SUFFIX
NODE_IP=172.31.240.10
PEBBLE_IP=172.31.240.11

mkdir -p "$EVID/logs" "$EVID/pty"
rm -f "$EVID/summary.json"
cp "$HERE/phase_g_inside.sh" "$EVID/phase_g_inside.sh"
cp "$HERE/pty_capture.py" "$EVID/pty_capture.py"

echo "host: candidate=$BIN sha256=$(sha256sum "$BIN" | cut -d' ' -f1)"
echo "host: pebble=$PEBBLE_IMAGE challenge-validation=real"

cleanup() {
    docker rm -f "$NAME" "$PEBBLE" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# Pebble ships distroless: its /test assets are extracted with docker cp.
if [[ ! -f "$PEBBLE_TEST/certs/pebble.minica.pem" ]]; then
    mkdir -p "$PEBBLE_TEST"
    cid=$(docker create "$PEBBLE_IMAGE") || exit 3
    docker cp "$cid:/test/." "$PEBBLE_TEST/" >/dev/null 2>&1 || { docker rm "$cid" >/dev/null 2>&1; exit 3; }
    docker rm "$cid" >/dev/null 2>&1 || true
fi

docker network create --subnet 172.31.240.0/24 "$NET" >/dev/null || exit 3

# The node comes up first so Pebble can point node.local at its pinned address.
docker run -d --name "$NAME" --privileged --cgroupns=host --network "$NET" --ip "$NODE_IP" \
    -v "$BIN:/opt/candidate/idleleo:ro" \
    -v "$REC:/opt/candidate/idleleo-recover:ro" \
    -v "$XRAY_BIN:/opt/xray/xray:ro" \
    -v "$PEBBLE_TEST/certs:/pebble-certs:ro" \
    -v "$EVID:/evid" \
    -v "$HERE:/final-e2e:ro" \
    -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY \
    -e SSL_CERT_FILE=/pebble-certs/pebble.minica.pem \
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

docker run -d --name "$PEBBLE" --network "$NET" --ip "$PEBBLE_IP" --network-alias pebble \
    --add-host node.local:$NODE_IP \
    -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_AUTHZREUSE=0 \
    -v "$PEBBLE_TEST/certs:/test/certs:ro" \
    -v "$PEBBLE_CONFIG:/conf/pebble-config.json:ro" \
    --entrypoint /app "$PEBBLE_IMAGE" -config /conf/pebble-config.json -strict >/dev/null

for _ in $(seq 1 30); do
    docker logs "$PEBBLE" 2>&1 | grep -q 'ACME directory available' && break
    sleep 1
done
docker logs "$PEBBLE" 2>&1 | tail -4

docker exec -i "$NAME" bash /evid/phase_g_inside.sh 2>&1 | tee "$EVID/logs/inside.log"
rc=${PIPESTATUS[0]}
echo "host: inside rc=$rc"
docker logs "$PEBBLE" >"$EVID/logs/pebble.log" 2>&1 || true

VENV=$HOME/xray-go-work/venv
if [[ -x "$VENV/bin/python" ]]; then
    for f in "$EVID"/pty/*.pty.log; do
        [[ -e "$f" ]] || continue
        base=$(basename "$f" .pty.log)
        "$VENV/bin/python" "$HERE/pty_render.py" --input "$f" --cols 100 --rows 30 \
            --outdir "$EVID/pty" --name "$base" | sed 's/^/render: /'
    done
fi
exit "$rc"
