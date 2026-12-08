#!/usr/bin/env bash
set -euo pipefail
ROOT="${HOST_HOME:?set HOST_HOME to the runner workspace parent}"/xray-go-work
RUN=$ROOT/round22-cert-reload-rollback
SRC=$ROOT/candidate-round21
IMAGE=idleleo-e2e:24.04
PEBBLE_IMAGE=ghcr.io/letsencrypt/pebble:latest
NET=idleleo-cert-r22-20261209
NODE=idleleo-cert-r22-node
PEBBLE=idleleo-cert-r22-pebble
NODE_IP=172.31.242.10
PEBBLE_IP=172.31.242.11
HERE=$RUN
mkdir -p "$RUN/evidence/logs" "$RUN/evidence/pty" "$RUN/pebble-test/certs"
cp -a "$ROOT/pebble-test/certs/." "$RUN/pebble-test/certs/"
cp "$RUN/source/pebble-config.json" "$RUN/pebble-config.json"
cp "$RUN/source/pty_capture.py" "$RUN/evidence/pty_capture.py"
cp "$SRC/out/idleleo" "$RUN/idleleo"
cp "$SRC/out/idleleo-recover" "$RUN/idleleo-recover"
cp "$ROOT/repo/tests/go-parity/.cache/xray-linux-amd64/xray" "$RUN/xray"
sha256sum "$RUN/idleleo" "$RUN/idleleo-recover" "$RUN/xray" > "$RUN/evidence/logs/candidate-and-xray-sha256.txt"
printf 'go=%s\nimage=%s\n' "$(docker run --rm golang:1.27.4 go version)" "$IMAGE" > "$RUN/evidence/logs/toolchain.txt"
docker network create --subnet 172.31.242.0/24 "$NET" >/dev/null
cleanup() { docker rm -f "$NODE" "$PEBBLE" >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; }
trap cleanup EXIT
docker run -d --name "$NODE" --privileged --cgroupns=host --network "$NET" --ip "$NODE_IP" \
  -v "$RUN/idleleo:/opt/candidate/idleleo:ro" \
  -v "$RUN/idleleo-recover:/opt/candidate/idleleo-recover:ro" \
  -v "$RUN/xray:/opt/xray/xray:ro" \
  -v "$RUN/pebble-test/certs:/pebble-certs:ro" \
  -v "$RUN/evidence:/evid" -v "$RUN/evidence:/final-e2e:ro" \
  -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY \
  -e SSL_CERT_FILE=/pebble-certs/pebble.minica.pem "$IMAGE" >/dev/null
state=""
for _ in $(seq 1 40); do state=$(docker exec "$NODE" systemctl is-system-running 2>/dev/null || true); [[ "$state" == running || "$state" == degraded ]] && break; sleep 1; done
printf 'container_systemd=%s\n' "$state" | tee "$RUN/evidence/logs/systemd-state.txt"
[[ "$state" == running || "$state" == degraded ]]
docker run -d --name "$PEBBLE" --network "$NET" --ip "$PEBBLE_IP" --network-alias pebble \
  --add-host "node.local:$NODE_IP" -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_AUTHZREUSE=0 \
  -v "$RUN/pebble-test/certs:/test/certs:ro" \
  -v "$RUN/pebble-config.json:/conf/pebble-config.json:ro" \
  --entrypoint /app "$PEBBLE_IMAGE" -config /conf/pebble-config.json -strict >/dev/null
for _ in $(seq 1 30); do docker logs "$PEBBLE" 2>&1 | grep -q 'ACME directory available' && break; sleep 1; done
docker logs "$PEBBLE" 2>&1 | grep -m1 'ACME directory available' > "$RUN/evidence/logs/pebble-ready.txt"
cp "$HERE/phase_g_inside.sh" "$RUN/evidence/phase_g_inside.sh"
set +e
docker exec -i "$NODE" bash /evid/phase_g_inside.sh 2>&1 | tee "$RUN/evidence/logs/inside.log"
rc=${PIPESTATUS[0]}
set -e
printf 'inside_exit=%s\n' "$rc" | tee "$RUN/evidence/logs/runner-result.txt"
docker logs "$PEBBLE" > "$RUN/evidence/logs/pebble.log" 2>&1 || true
exit "$rc"
