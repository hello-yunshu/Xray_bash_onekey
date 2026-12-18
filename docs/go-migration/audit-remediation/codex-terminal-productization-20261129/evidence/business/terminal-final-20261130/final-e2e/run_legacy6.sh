#!/usr/bin/env bash
# Round 6: install a REAL Bash-managed Reality node with the tracked installer,
# then migrate it with the Go bridge and prove the post-migration data path.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../../../../../.." && pwd)"
. "$ROOT/tests/go-parity/lib/docker_common.sh"

ARCH=$(docker_arch)
XRAY_BIN=$(ensure_xray_bin "$ARCH")
IMAGE="${IDLELEO_PHASE02_IMAGE:-idleleo-phase02-test:24.04}"
BIN="${IDLELEO_FINAL_BIN:-/tmp/idleleo-candidate/fix1/idleleo}"
EVID="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$EVID/legacy-round6"
NAME="idleleo-legacy6-$$"

[[ -f "$BIN" && -x "$BIN" ]] || { echo "candidate binary missing: $BIN" >&2; exit 2; }
mkdir -p "$OUT/logs"

CGROUP_ARGS=()
while IFS= read -r arg; do CGROUP_ARGS+=("$arg"); done < <(cgroup_mount_args)

cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

echo "host: candidate=$BIN sha256=$(host_sha256 "$BIN")"
echo "host: image=$IMAGE id=$(docker image inspect "$IMAGE" --format '{{.Id}}')"

docker run -d --name "$NAME" --privileged --cgroupns=host \
    "${CGROUP_ARGS[@]+"${CGROUP_ARGS[@]}"}" \
    -v "$ROOT:/src:ro" \
    -v "$BIN:/opt/idleleo-candidate:ro" \
    -v "$XRAY_BIN:/seed/xray:ro" \
    -v "$EVID:/evid" \
    -v "$EVID/final-e2e/run_legacy6_inside.sh:/final-e2e/run_legacy6_inside.sh:ro" \
    -v "$EVID/final-e2e/pty_capture.py:/final-e2e/pty_capture.py:ro" \
    -v "$EVID/final-e2e/write_client.py:/final-e2e/write_client.py:ro" \
    "$IMAGE" >/dev/null

state=""
for _ in $(seq 1 40); do
    state=$(docker exec "$NAME" systemctl is-system-running 2>/dev/null || true)
    [[ "$state" == "running" || "$state" == "degraded" ]] && break
    sleep 1
done
echo "host: systemd=${state:-not-ready}"
[[ "$state" == "running" || "$state" == "degraded" ]] || { docker logs "$NAME" | tail -20; exit 1; }

echo "--- tools for the real Bash installer ---"
docker exec "$NAME" bash -c '
set -e
for t in expect jq gettext; do
  if ! command -v "$t" >/dev/null 2>&1; then
    apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq expect jq gettext >/tmp/apt-tools.log 2>&1
    break
  fi
done
command -v expect && command -v jq && command -v gettext
' 2>&1 | tee "$OUT/logs/tools.log"

echo "--- real Bash install (M1 reality standard) ---"
set +e
docker exec \
    -e E2E_OUT=/evid/legacy-round6/bash-install \
    -e E2E_PROFILE=reality -e E2E_SCENARIO=M1 -e E2E_ARG=-2 -e E2E_ROUND=1 \
    -e E2E_DOMAIN=example.com -e E2E_TARGET=www.cloudflare.com \
    -e E2E_PORT=8443 -e E2E_LOCAL_IP=127.0.0.1 -e E2E_TIMEOUT=600 \
    -e TERM=xterm \
    "$NAME" bash /src/tests/e2e-diff/drivers/bash_install.sh \
    2>&1 | tee "$OUT/logs/bash-install-run.log"
bash_rc=${PIPESTATUS[0]}
set -e
echo "host: bash install rc=$bash_rc"

echo "--- bridge audit/prepare/validate/activate + data plane ---"
set +e
docker exec "$NAME" bash /final-e2e/run_legacy6_inside.sh 2>&1 | tee "$OUT/logs/migration-run.log"
migration_rc=${PIPESTATUS[0]}
set -e
echo "host: migration rc=$migration_rc"

python3 - "$OUT/logs/host-summary.json" "$bash_rc" "$migration_rc" "$(host_sha256 "$BIN")" <<'PY'
import json, sys
path, bash_rc, migration_rc, cand = sys.argv[1:5]
json.dump({"candidateSha256": cand, "bashInstallRc": int(bash_rc),
           "migrationRc": int(migration_rc)}, open(path, "w"), indent=2)
PY
[[ "$bash_rc" -eq 0 && "$migration_rc" -eq 0 ]]
