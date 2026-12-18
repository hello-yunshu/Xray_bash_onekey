#!/usr/bin/env bash
# Run the pinned Phase 04 container with a pre-built exact candidate as the
# "old" binary. This avoids requiring a host Go toolchain and binds Phase 04
# to the same SHA-256 candidate as the terminal evidence.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../../../../../../.." && pwd)"
. "$ROOT/tests/go-parity/lib/docker_common.sh"
ARCH=$(docker_arch)
XRAY_BIN=$(ensure_xray_bin "$ARCH")
IMAGE=idleleo-phase04-test:24.04
BIN_DIR="${IDLELEO_PHASE04_BIN_DIR:-/tmp/idleleo-phase04-final-bin}"
EVID_DIR="${PHASE04_EVID_DIR:-$HERE/../phase04}"
CANDIDATE="${IDLELEO_FINAL_BIN:-/tmp/term-final/out/idleleo}"
NAME="idleleo-phase04-final-$$"
LDFLAGS_BASE="github.com/hello-yunshu/Xray_bash_onekey/internal/cli.Version"

mkdir -p "$BIN_DIR" "$EVID_DIR"
cp "$CANDIDATE" "$BIN_DIR/idleleo-old"
docker run --rm -v "$ROOT":/src -w /src -v "$BIN_DIR":/out \
    -e CGO_ENABLED=0 -e GOOS=linux -e GOARCH="$ARCH" golang:1.27.4-bookworm sh -c "
    go build -mod=vendor -trimpath -buildvcs=false -ldflags '-X $LDFLAGS_BASE=0.3.0-phase04' -o /out/idleleo-0.3.0 ./cmd/idleleo &&
    go build -mod=vendor -trimpath -buildvcs=false -ldflags '-X $LDFLAGS_BASE=0.4.0-phase04' -o /out/idleleo-0.4.0 ./cmd/idleleo"
docker build -t "$IMAGE" -f "$ROOT/tests/go-parity/phase04/Dockerfile" "$ROOT/tests/go-parity/phase04" >/dev/null
echo "image=$IMAGE id=$(docker image inspect "$IMAGE" --format '{{.Id}}')"
echo "candidate=$CANDIDATE sha256=$(host_sha256 "$CANDIDATE")"
for f in idleleo-old idleleo-0.3.0 idleleo-0.4.0; do
    printf '%s sha256=%s\n' "$f" "$(host_sha256 "$BIN_DIR/$f")"
done

cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT
CGROUP_ARGS=()
while IFS= read -r arg; do CGROUP_ARGS+=("$arg"); done < <(cgroup_mount_args)
docker run -d --name "$NAME" --privileged --cgroupns=host \
    "${CGROUP_ARGS[@]+"${CGROUP_ARGS[@]}"}" \
    -v "$BIN_DIR:/work/bin:ro" \
    -v "$ROOT/tests/go-parity/phase04/run_phase04.sh:/phase04/run_phase04.sh:ro" \
    -v "$ROOT/scripts/sign_json_ed25519.sh:/phase04/sign_json_ed25519.sh:ro" \
    -v "$ROOT/tests/go-parity/phase04/origin_server.py:/work/origin_server.py:ro" \
    -v "$XRAY_BIN:/usr/local/bin/xray:ro" \
    -v "$EVID_DIR:/work/evidence" \
    "$IMAGE" >/dev/null
state=""
for _ in $(seq 1 40); do
    state=$(docker exec "$NAME" systemctl is-system-running 2>/dev/null || true)
    [[ "$state" == "running" || "$state" == "degraded" ]] && break
    sleep 1
done
echo "systemd=${state:-not-ready}"
[[ "$state" == "running" || "$state" == "degraded" ]] || { docker logs "$NAME" | tail -20; exit 1; }
set +e
docker exec "$NAME" bash /phase04/run_phase04.sh 2>&1 | tee "$EVID_DIR/run.log"
rc=${PIPESTATUS[0]}
set -e
echo "phase04-exit=$rc"
exit "$rc"
