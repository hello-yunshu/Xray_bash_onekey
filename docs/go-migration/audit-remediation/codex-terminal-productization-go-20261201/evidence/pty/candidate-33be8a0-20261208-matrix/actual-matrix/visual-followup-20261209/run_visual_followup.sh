#!/usr/bin/env bash
set -euo pipefail

HOME_DIR="${HOME:?}"
ROOT="$HOME_DIR/xray-go-work"
WORK="$ROOT/candidate-round21"
EVID="$WORK/visual-followup-20261209"
BIN="$WORK/out/idleleo"
XRAY="$ROOT/repo/tests/go-parity/.cache/xray-linux-amd64/xray"
TOOLS="$WORK/tools"
IMAGE=idleleo-e2e:24.04
NAME="idleleo-visual-followup-$(date +%s)-$$"

mkdir -p "$EVID/pty" "$TOOLS"
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT

sha256sum "$BIN" > "$EVID/candidate-sha256.txt"
sha256sum "$XRAY" > "$EVID/xray-sha256.txt"
docker run -d --name "$NAME" --privileged --network bridge --cgroupns=host \
  -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY \
  -v "$BIN:/opt/candidate/idleleo:ro" -v "$XRAY:/opt/xray/xray:ro" \
  -v "$EVID:/evid" -v "$TOOLS:/tools:ro" "$IMAGE" >/dev/null
docker inspect "$NAME" --format '{{.Id}}' > "$EVID/container-id.txt"
docker inspect "$NAME" --format '{{.Image}}' > "$EVID/container-image-id.txt"
for _ in $(seq 1 40); do
  state=$(docker exec "$NAME" systemctl is-system-running 2>/dev/null || true)
  [[ "$state" == running || "$state" == degraded ]] && break
  sleep 1
done
[[ "$state" == running || "$state" == degraded ]]
docker exec "$NAME" install -m 0755 /opt/xray/xray /usr/local/bin/xray
docker exec "$NAME" /opt/candidate/idleleo --lang en xray install \
  --binary /usr/local/bin/xray --mode reality --domain example.com \
  --transport raw --port 443 --container --json >/dev/null
docker exec "$NAME" systemctl is-active xray > "$EVID/service-active.txt"
docker exec "$NAME" ss -ltn > "$EVID/listeners-before.txt"

cap() {
  docker exec "$NAME" python3 /tools/pty_capture.py \
    --bin /opt/candidate/idleleo --root / --lang en --cols 80 --rows 24 \
    --name "$1" --outdir /evid/pty --inputs "$2" --settle "${3:-4}"
}

# Stop at the real input prompt; no name is submitted and no config is changed.
cap add-user-input $'2\n2' 3

# Reveal old/new credentials only after explicit S; the PTY capturer redacts all
# URI rows are redacted in memory by the screen renderer before any frame is saved.
"$HOME_DIR/xray-go-work/venv/bin/python" "$TOOLS/capture_port_preview_expanded.py" \
  "$NAME" "$EVID" "$TOOLS/pty_render.py"

# Occupy the requested listener in this disposable container. The actual Go
# transaction then exercises failure/rollback and renders the recovery status.
docker exec -d "$NAME" python3 -m http.server 7000 --bind 0.0.0.0
for _ in $(seq 1 20); do docker exec "$NAME" ss -ltn | grep -q ':7000 ' && break; sleep 0.2; done
cap result-error-recovery $'1\n4\n7000\n1' 35
docker exec "$NAME" systemctl is-active xray > "$EVID/service-after-error.txt"
docker exec "$NAME" ss -ltn > "$EVID/listeners-after-error.txt"
docker exec "$NAME" python3 -c 'import json; print(json.load(open("/etc/idleleo/conf/xray/config.json"))["inbounds"][0]["port"])' > "$EVID/config-port-after-error.txt"

docker rm -f "$NAME" > "$EVID/container-removed.txt"
trap - EXIT
printf 'candidate='; cat "$EVID/candidate-sha256.txt"
printf 'service='; cat "$EVID/service-after-error.txt"
printf 'container_removed='; cat "$EVID/container-removed.txt"
