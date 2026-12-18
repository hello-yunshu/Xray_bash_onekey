#!/bin/bash
# Round158 evidence driver.
#
# Builds one disposable two-user root with the product's own install path, then
# runs the real-PTY user-flow signal matrix and the non-interactive / human
# output matrix inside `unshare -rm` with a tmpfs on /var/log.
#
# The second user exists so remove-user can target a non-primary object; it is
# created by the product's own `xray user add` transaction, not by editing the
# config by hand.
#
# Usage: bash run_matrix.sh <idleleo-binary> <xray-core-binary>
set -euo pipefail

BIN=${1:?usage: run_matrix.sh <idleleo-binary> <xray-core-binary>}
XRAY=${2:?usage: run_matrix.sh <idleleo-binary> <xray-core-binary>}
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../../../../../.." && pwd)
EVIDENCE=$(cd "$HERE/.." && pwd)
WORK=${ROUND158_WORK:-/tmp/r158-work}

test -n "$WORK" && test "$WORK" != "/" && rm -rf -- "$WORK"
mkdir -p "$WORK/logs" "$WORK/cases" "$WORK/templates" "$WORK/roots"

log() { printf '[run_matrix] %s\n' "$*" >&2; }

if [ ! -x "$BIN" ]; then echo "binary not executable: $BIN" >&2; exit 2; fi
if [ ! -x "$XRAY" ]; then echo "xray not executable: $XRAY" >&2; exit 2; fi

root="$WORK/templates/ws2"
mkdir -p "$root"
printf 'I_ACCEPT_DISPOSABLE_SANDBOX\n' >"$root/.idleleo-phase01-sandbox"
chmod 600 "$root/.idleleo-phase01-sandbox"

log "installing template ws2 (mode=none transport=ws port=443)"
unshare -rm bash -c '
  mount -t tmpfs none /var/log && mkdir -p /var/log/xray || exit 9
  exec "$@"
' bash "$BIN" --root "$root" xray install --binary "$XRAY" --container --no-service \
  --mode none --transport ws --port 443 >"$WORK/logs/template-ws2.install.log" 2>&1 || {
  log "template install FAILED; log:"; tail -20 "$WORK/logs/template-ws2.install.log" >&2; exit 3; }

log "adding non-primary user r158-user2 through the product CLI"
unshare -rm bash -c '
  mount -t tmpfs none /var/log && mkdir -p /var/log/xray || exit 9
  exec "$@"
' bash "$BIN" --root "$root" xray user add --email r158-user2 --inbound 0 \
  --sandbox "$root" --validator "$root/usr/local/bin/xray" --container \
  >"$WORK/logs/template-ws2.adduser.log" 2>&1 || {
  log "second user add FAILED; log:"; tail -20 "$WORK/logs/template-ws2.adduser.log" >&2; exit 3; }

if [ ! -f "$root/etc/idleleo/v1/metadata.json" ]; then
  log "template has no metadata"; exit 3
fi
rm -f "$root/run/xray.pid"

log "binary  sha256 $(sha256sum "$BIN" | cut -d' ' -f1)"
log "xray    sha256 $(sha256sum "$XRAY" | cut -d' ' -f1)"

run_py() {
  local script=$1; shift
  unshare -rm bash -c '
    set -e
    mount -t tmpfs none /var/log
    mkdir -p /var/log/xray
    exec python3 "$@"
  ' bash "$HERE/$script" --binary "$BIN" --repo "$REPO" --work "$WORK" --evidence "$EVIDENCE" "$@"
}

extra=()
if [ -n "${ROUND158_ONLY:-}" ]; then extra+=(--only "$ROUND158_ONLY"); fi
run_py pty_user_matrix.py "${extra[@]}"
cli_extra=()
if [ -n "${ROUND158_CLI_ONLY:-}" ]; then cli_extra+=(--only "$ROUND158_CLI_ONLY"); fi
run_py cli_matrix.py "${cli_extra[@]}"
