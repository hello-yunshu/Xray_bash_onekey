#!/usr/bin/env bash
set -euo pipefail
ROOT="${HOME:?}/xray-go-work"
WORK="$ROOT/d2-14-round21/screen-matrix-33be8a0/home-narrow"
BIN="$ROOT/d2-14-round21/screen-matrix-33be8a0/build/idleleo"
XRAY="$ROOT/repo/tests/go-parity/.cache/xray-linux-amd64/xray"
TOOLS="$ROOT/d2-14-round21/screen-matrix-33be8a0/tools"
IMAGE=idleleo-e2e:24.04
NAME=idleleo-home-narrow-33be8a0-$$
EVID="$WORK/evidence"
RAW="$WORK/raw"
mkdir -p "$EVID" "$RAW"
test "$(sha256sum "$BIN" | cut -d' ' -f1)" = dacf58d513be9efa66b2215ce3acf202d8a0b1854b92868a4d95bdadacfd3780
docker run -d --name "$NAME" --privileged --network bridge --cgroupns=host \
  -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY \
  -v "$BIN:/opt/candidate/idleleo:ro" -v "$XRAY:/opt/xray/xray:ro" \
  -v "$EVID:/evid" "$IMAGE" >/dev/null
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT
docker inspect "$NAME" --format '{{.Id}}' >"$EVID/container-id.txt"
docker inspect "$NAME" --format '{{.Image}}' >"$EVID/container-image-id.txt"
for _ in $(seq 1 40); do
  state=$(docker exec "$NAME" systemctl is-system-running 2>/dev/null || true)
  [[ "$state" == running || "$state" == degraded ]] && break
  sleep 1
done
[[ "$state" == running || "$state" == degraded ]]
docker exec "$NAME" sha256sum /opt/candidate/idleleo >"$EVID/candidate.txt"
docker exec "$NAME" sha256sum /opt/xray/xray >"$EVID/xray.txt"
docker exec "$NAME" install -m 0755 /opt/xray/xray /usr/local/bin/xray
docker exec "$NAME" /opt/candidate/idleleo --lang en xray install \
  --binary /usr/local/bin/xray --mode reality --domain example.com --transport raw \
  --port 443 --container --json >"$EVID/install.json"
docker exec "$NAME" systemctl is-active xray >"$EVID/service-active.txt"
docker exec "$NAME" ss -ltn >"$EVID/listeners.txt"
PYTHONPATH="$TOOLS" python3 "$TOOLS/capture_home_narrow.py" "$NAME" "$RAW"
python3 /home/ubuntu/sanitize_pty.py \
  "$RAW/home-narrow-zh-40x24.pty.log" \
  "$EVID/home-narrow-zh-40x24.redacted.pty.log"
python3 - "$RAW/home-narrow-zh-40x24.pty.log" <<'PY'
from pathlib import Path
import sys
Path(sys.argv[1]).unlink(missing_ok=True)
PY
sha256sum "$EVID/home-narrow-zh-40x24.redacted.pty.log" >"$EVID/capture-sha256.txt"
printf 'candidateSha256=%s\n' "$(awk '{print $1}' "$EVID/candidate.txt")" >"$EVID/summary.txt"
cat "$EVID/service-active.txt" "$EVID/capture-sha256.txt" >>"$EVID/summary.txt"
