#!/usr/bin/env bash
set -euo pipefail
RUN=/tmp/idleleo-go-cert-menu-current-20261207
IMAGE=idleleo-e2e:24.04
GO_IMAGE=golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5
XRAY_SEED=/home/ubuntu/xray-go-work/repo/tests/go-parity/.cache/xray-linux-amd64/xray
PEBBLE_IMAGE=ghcr.io/letsencrypt/pebble:latest
NET=idleleo-cert-menu-current-20261207
NODE=idleleo-cert-menu-node-20261207
PEBBLE=idleleo-cert-menu-pebble-20261207
NODE_IP=172.31.242.10
PEBBLE_IP=172.31.242.11
mkdir -p "$RUN/build" "$RUN/evidence/logs" "$RUN/evidence/pty" "$RUN/pebble-test/certs"
cp -a /home/ubuntu/xray-go-work/pebble-test/certs/. "$RUN/pebble-test/certs/"
cp "$XRAY_SEED" "$RUN/xray"
chmod 755 "$RUN/xray"
{
  echo "sourceHead=$(cat "$RUN/source-head.txt")"
  echo "sourceInstallSha256=$(sha256sum "$RUN/src/install.sh" | awk '{print $1}')"
  echo "goImage=$GO_IMAGE"
  echo "nodeImage=$IMAGE"
  echo "xraySha256=$(sha256sum "$RUN/xray" | awk '{print $1}')"
} > "$RUN/evidence/logs/provenance.txt"
docker run --rm -v "$RUN/src:/src:ro" -v "$RUN/build:/out" -w /src \
  --entrypoint bash "$GO_IMAGE" -c 'set -euo pipefail; go version; CGO_ENABLED=0 go build -trimpath -buildvcs=false -mod=vendor -o /out/idleleo ./cmd/idleleo; CGO_ENABLED=0 go build -trimpath -buildvcs=false -mod=vendor -o /out/idleleo-recover ./cmd/idleleo-recover' \
  > "$RUN/evidence/logs/go-build.log" 2>&1
test -x "$RUN/build/idleleo" && test -x "$RUN/build/idleleo-recover"
sha256sum "$RUN/build/idleleo" "$RUN/build/idleleo-recover" > "$RUN/evidence/logs/candidate-sha256.txt"
docker network create --subnet 172.31.242.0/24 "$NET" >/dev/null
cleanup() { docker rm -f "$NODE" "$PEBBLE" >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; }
trap cleanup EXIT
docker run -d --name "$NODE" --privileged --cgroupns=host --network "$NET" --ip "$NODE_IP" \
  -v "$RUN/build/idleleo:/opt/candidate/idleleo:ro" \
  -v "$RUN/build/idleleo-recover:/opt/candidate/idleleo-recover:ro" \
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
  -v "$RUN/src/tests/go-parity/acme/pebble-config.json:/conf/pebble-config.json:ro" \
  --entrypoint /app "$PEBBLE_IMAGE" -config /conf/pebble-config.json -strict >/dev/null
for _ in $(seq 1 30); do docker logs "$PEBBLE" 2>&1 | grep -q 'ACME directory available' && break; sleep 1; done
docker logs "$PEBBLE" 2>&1 | grep -m1 'ACME directory available' > "$RUN/evidence/logs/pebble-ready.txt"
set +e
docker exec -i "$NODE" bash /evid/phase_g_inside.sh 2>&1 | tee "$RUN/evidence/logs/inside.log"
rc=${PIPESTATUS[0]}
set -e
echo "inside_exit=$rc" | tee "$RUN/evidence/logs/runner-result.txt"
docker logs "$PEBBLE" > "$RUN/evidence/logs/pebble.log" 2>&1 || true
exit "$rc"
