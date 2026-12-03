#!/usr/bin/env bash
# Regenerate the round-3 business evidence set against one disposable container.
# Every artefact records the actual state of that container; nothing is synthesised.
#
# Usage: business_capture.sh CONTAINER OUT_DIR
#   CONTAINER  disposable container with /opt/candidate/idleleo mounted read-only
#   OUT_DIR    target dir, usually .../terminal-round3-20261204/business
#
# The order matters: the cancel check runs first so the "no write" claim is about
# the untouched install, then the apply, the status probe and the revert each
# record the sha the previous step left behind. Run build_frames.py afterwards:
# it redacts the shareUri / oldShareUri / shortIds fields in these JSON files and
# records every substitution in frame-manifest.json.
set -uo pipefail

CONTAINER="${1:?container name}"
OUT="${2:?output dir}"
BIN=/opt/candidate/idleleo

mkdir -p "$OUT"
rm -f "$OUT"/*.json "$OUT"/*.err "$OUT"/*.txt

sha() { docker exec "$CONTAINER" sha256sum /etc/idleleo/conf/xray/config.json | awk '{print $1}'; }
run() { docker exec "$CONTAINER" "$BIN" "$@"; }

# ---- 1. preview cancel must not write -------------------------------------
BEFORE=$(sha)
TMP=$(mktemp -d)
python3 "$HOME/r3-harness/r3_capture.py" "$CONTAINER" "$TMP" port-preview >"$OUT/.cancel-run.log" 2>&1
CANCEL_RC=$?
AFTER=$(sha)
IDENT=no
[ "$BEFORE" = "$AFTER" ] && IDENT=yes
{
  echo "config_sha_before_cancel=$BEFORE"
  echo "config_sha_after_cancel=$AFTER"
  echo "identical=$IDENT"
  echo "pty_cancel_scenario_exit=$CANCEL_RC"
} >"$OUT/port-cancel-zero-write.txt"
rm -rf "$TMP" "$OUT/.cancel-run.log"

# ---- 2. real public-port change -------------------------------------------
run xray config edit --public-port 8443 --port 8443 --yes --json --container >"$OUT/apply-8443.json" 2>"$OUT/apply-8443.err"
echo "apply_exit=$?" >>"$OUT/apply-8443.err"

# ---- 3. status right after the change -------------------------------------
run status --json >"$OUT/status-after-port-change.json" 2>"$OUT/status-after-port-change.err"

# ---- 4. the socket and the service -----------------------------------------
{
  docker exec "$CONTAINER" sh -c "ss -ltnp 2>/dev/null | grep -i xray"
  docker exec "$CONTAINER" systemctl is-active xray
} >"$OUT/listeners-after-port-change.txt" 2>&1

# ---- 5. revert to the original port ---------------------------------------
run xray config edit --public-port 443 --port 443 --yes --json --container >"$OUT/revert-to-443.json" 2>"$OUT/revert-to-443.err"
echo "revert_exit=$?" >>"$OUT/revert-to-443.err"

# ---- 6. post-revert state --------------------------------------------------
{
  docker exec "$CONTAINER" sh -c "ss -ltnp 2>/dev/null | grep -i xray"
  docker exec "$CONTAINER" systemctl is-active xray
  echo "config_sha_after_revert=$(sha)"
} >"$OUT/listeners-after-revert.txt" 2>&1

echo "== summary =="
for f in "$OUT"/*.txt "$OUT"/*.json "$OUT"/*.err; do
  printf '%-38s %s bytes\n' "$(basename "$f")" "$(wc -c <"$f" | tr -d ' ')"
done
grep -h '"matchesMetadata"\|"drift"' "$OUT/status-after-port-change.json" || true
