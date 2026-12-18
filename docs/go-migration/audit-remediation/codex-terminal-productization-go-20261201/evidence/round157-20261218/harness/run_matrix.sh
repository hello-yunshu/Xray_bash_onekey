#!/bin/bash
# Round157 evidence driver.
#
# Creates two disposable sandbox roots from the product's own install path,
# then runs the real-PTY matrix inside `unshare -rm` with tmpfs overlays for
# /var/log and /usr/local/sbin. The systemctl shim only bridges "no PID1": the
# Xray process it starts is the real Xray-core binary, so `xray -test` and the
# reality/client code paths are genuine. This is SERVICE_EMULATED evidence, not
# a real systemd host.
#
# Usage: bash run_matrix.sh <idleleo-binary> <xray-core-binary>
set -euo pipefail

BIN=${1:?usage: run_matrix.sh <idleleo-binary> <xray-core-binary>}
XRAY=${2:?usage: run_matrix.sh <idleleo-binary> <xray-core-binary>}
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../../../../../.." && pwd)
EVIDENCE=$(cd "$HERE/.." && pwd)
WORK=${ROUND157_WORK:-/tmp/r157-work}

rm -rf -- "$WORK"
mkdir -p "$WORK/logs" "$WORK/cases" "$WORK/templates"
# Kill any Xray left behind by an aborted run before binding sandbox ports.
pkill -f "$WORK" 2>/dev/null || true

log() { printf '[run_matrix] %s\n' "$*" >&2; }

if [ ! -x "$BIN" ]; then echo "binary not executable: $BIN" >&2; exit 2; fi
if [ ! -x "$XRAY" ]; then echo "xray not executable: $XRAY" >&2; exit 2; fi

make_template() {
  local name=$1 mode=$2 transport=$3 port=$4 domain=${5:-}
  local root="$WORK/templates/$name"
  log "creating template $name (mode=$mode transport=$transport port=$port)"
  mkdir -p "$root"
  printf 'I_ACCEPT_DISPOSABLE_SANDBOX\n' >"$root/.idleleo-phase01-sandbox"
  chmod 600 "$root/.idleleo-phase01-sandbox"
  local args=(--root "$root" xray install --binary "$XRAY" --container --no-service
              --mode "$mode" --transport "$transport" --port "$port")
  if [ -n "$domain" ]; then args+=(--domain "$domain"); fi
  unshare -rm bash -c '
    mount -t tmpfs none /var/log && mkdir -p /var/log/xray || exit 9
    exec "$@"
  ' bash "$BIN" "${args[@]}" >"$WORK/logs/template-$name.install.log" 2>&1 || {
    log "template $name install FAILED; log:"; tail -20 "$WORK/logs/template-$name.install.log" >&2; exit 3; }
  if [ ! -f "$root/etc/idleleo/v1/metadata.json" ]; then
    log "template $name has no metadata"; exit 3
  fi
  rm -f "$root/run/xray.pid"
}

make_template ws none ws 443
make_template reality reality raw 18445 www.microsoft.com

log "binary sha256 $(sha256sum "$BIN" | cut -d' ' -f1)"
log "xray   sha256 $(sha256sum "$XRAY" | cut -d' ' -f1)"

unshare -rm bash -c '
  set -e
  mount -t tmpfs none /var/log
  mkdir -p /var/log/xray
  mount -t tmpfs none /usr/local/sbin
  exec python3 "$@"
' bash "$HERE/pty_matrix.py" \
  --binary "$BIN" \
  --repo "$REPO" \
  --work "$WORK" \
  --evidence "$EVIDENCE" \
  --xray "$XRAY" \
  ${ROUND157_ONLY:+--only "$ROUND157_ONLY"}
