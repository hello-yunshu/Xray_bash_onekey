#!/usr/bin/env bash
# Two-node relay executor: real bytes host -> relay node (node-b) -> origin (node-a).
#
# The topology is two QEMU guests. node-b reaches node-a through the host
# loopback forwarder named by RELAY_TARGET, so every request crosses two
# independent kernels and two nginx instances. It is NOT a public-WAN path:
# both guests are emulated (TCG), the "internet" hop is a host loopback
# forwarder, and no public CA or public IP is involved. Those limits are written
# into summary.json, never inferred away.
#
# Environment (all required):
#   SSH_A, SSH_B          e.g. "ssh -i key -p 2222 -o StrictHostKeyChecking=no qa@127.0.0.1"
#   IDLELEO_B             absolute path of idleleo on node-b
#   RELAY_TARGET          backend as seen from node-b, e.g. 10.0.2.2:18090
#   RELAY_URL             URL on the host that reaches node-b's relay port
#   OUT                   evidence directory
# Optional: ORIGIN_PORT=9001, RELAY_PORT=8443, NODE_PROXY, NGINX_PREFIX=/usr/local/nginx
set -uo pipefail

: "${SSH_A:?}" "${SSH_B:?}" "${IDLELEO_B:?}" "${RELAY_TARGET:?}" "${RELAY_URL:?}" "${OUT:?}"
ORIGIN_PORT="${ORIGIN_PORT:-9001}"
RELAY_PORT="${RELAY_PORT:-8443}"
NGINX_PREFIX="${NGINX_PREFIX:-/usr/local/nginx}"

mkdir -p "$OUT"
TOKEN="relay-token-$(date +%s)-$RANDOM"
FAILED=0
declare -A STEP=()
step() { printf '\n== %s\n' "$*" | tee -a "$OUT/operator.log"; }
note() { printf '%s\n' "$*" | tee -a "$OUT/operator.log"; }

http_code() {
  : >"$OUT/last-body.txt"; : >"$OUT/last-curl.err"
  curl -sS --noproxy '*' --max-time 6 -o "$OUT/last-body.txt" -w '%{http_code}' \
    "$RELAY_URL/index.txt" 2>"$OUT/last-curl.err" || true
}

# Poll until the relay returns the token, up to $1 seconds. Sets WAIT_CODE.
wait_relay() {
  local budget="$1" waited=0
  WAIT_CODE=000
  while [ "$waited" -lt "$budget" ]; do
    WAIT_CODE=$(http_code)
    if [ "$WAIT_CODE" = 200 ] && grep -qx "$TOKEN" "$OUT/last-body.txt"; then return 0; fi
    sleep 1; waited=$((waited + 1))
  done
  return 1
}

step "1. start origin on node-a (port $ORIGIN_PORT)"
$SSH_A "sudo fuser -k ${ORIGIN_PORT}/tcp 2>/dev/null; sleep 1; \
  sudo mkdir -p /srv/origin && echo '$TOKEN' | sudo tee /srv/origin/index.txt >/dev/null; \
  sudo setsid nohup python3 -m http.server $ORIGIN_PORT --bind 0.0.0.0 --directory /srv/origin \
    >/tmp/origin-$ORIGIN_PORT.log 2>&1 </dev/null & \
  for i in \$(seq 1 10); do curl -sS --noproxy '*' --max-time 3 http://127.0.0.1:$ORIGIN_PORT/index.txt && break; sleep 1; done" \
  >"$OUT/origin-local.txt" 2>&1
if grep -qx "$TOKEN" "$OUT/origin-local.txt"; then STEP[origin]=PASS; else STEP[origin]=FAIL; FAILED=1; fi
note "origin local read: ${STEP[origin]}"

step "2. install/refresh the managed relay on node-b"
$SSH_B "sudo env LC_ALL=C.UTF-8 http_proxy=${NODE_PROXY:-} https_proxy=${NODE_PROXY:-} \
  $IDLELEO_B xray install --role relay --target $RELAY_TARGET --listen-port $RELAY_PORT \
  --listen 0.0.0.0 --json" >"$OUT/relay-install.json" 2>"$OUT/relay-install.err"
STEP[install]=$([ $? -eq 0 ] && echo PASS || echo FAIL)
[ "${STEP[install]}" = PASS ] || FAILED=1
note "relay install: ${STEP[install]} $(head -c 240 "$OUT/relay-install.json" | tr '\n' ' ')"

step "3. real HTTP through the relay"
if wait_relay 15; then STEP[forward]=PASS; else STEP[forward]=FAIL; FAILED=1; fi
cp "$OUT/last-body.txt" "$OUT/body-first.txt" 2>/dev/null || true
note "relay forwarding: ${STEP[forward]} http=$WAIT_CODE err=$(head -c 120 "$OUT/last-curl.err")"

step "4. backend outage must be visible through the relay"
if [ "${STEP[forward]}" != PASS ]; then
  STEP[outage]=INVALID; FAILED=1
  note "outage detection: INVALID (relay never forwarded, so an outage proves nothing)"
else
  $SSH_A "sudo fuser -k ${ORIGIN_PORT}/tcp 2>/dev/null; sleep 2; ss -lnt | grep -c ':${ORIGIN_PORT} ' || true" >"$OUT/outage.txt" 2>&1
  code=$(http_code)
  cp "$OUT/last-body.txt" "$OUT/body-outage.txt" 2>/dev/null || true
  if [ "$code" = 200 ] && grep -qx "$TOKEN" "$OUT/body-outage.txt"; then
    STEP[outage]=FAIL; FAILED=1; note "outage detection: FAIL (relay served a stale 200)"
  else
    STEP[outage]=PASS; note "outage detection: PASS (http=$code)"
  fi
fi

step "5. backend recovery must be visible through the relay"
$SSH_A "sudo setsid nohup python3 -m http.server $ORIGIN_PORT --bind 0.0.0.0 --directory /srv/origin \
  >/tmp/origin-$ORIGIN_PORT.log 2>&1 </dev/null & sleep 2; \
  curl -sS --noproxy '*' --max-time 3 http://127.0.0.1:$ORIGIN_PORT/index.txt" >"$OUT/origin-recovered.txt" 2>&1
if wait_relay 15; then STEP[recovery]=PASS; else STEP[recovery]=FAIL; FAILED=1; fi
cp "$OUT/last-body.txt" "$OUT/body-recovered.txt" 2>/dev/null || true
note "recovery: ${STEP[recovery]} http=$WAIT_CODE"

step "6. relay service reload must not lose the listener"
$SSH_B "sudo $NGINX_PREFIX/sbin/nginx -t -c $NGINX_PREFIX/conf/nginx.conf 2>&1 | tail -2; \
  sudo $NGINX_PREFIX/sbin/nginx -s reload -c $NGINX_PREFIX/conf/nginx.conf 2>&1 | tail -2; sleep 2; \
  ss -lnt | grep ':${RELAY_PORT} ' || true" >"$OUT/relay-restart.txt" 2>&1
if wait_relay 15; then STEP[reload]=PASS; else STEP[reload]=FAIL; FAILED=1; fi
cp "$OUT/last-body.txt" "$OUT/body-reloaded.txt" 2>/dev/null || true
note "reload survival: ${STEP[reload]} http=$WAIT_CODE"

step "7. collect node evidence"
$SSH_B "sudo cat /etc/idleleo/conf/nginx/relay-stream.conf 2>/dev/null" >"$OUT/relay-stream.conf" 2>&1
$SSH_B "sudo tail -40 $NGINX_PREFIX/logs/error.log 2>/dev/null" >"$OUT/relay-nginx.log" 2>&1
$SSH_A "sudo tail -5 /tmp/origin-$ORIGIN_PORT.log 2>/dev/null" >"$OUT/origin.log" 2>&1

cat >"$OUT/summary.json" <<JSON
{
  "schemaVersion": 1,
  "generatedAt": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "topology": "two QEMU guests (node-a origin, node-b relay) over host slirp + loopback forwarder",
  "relayTarget": "$RELAY_TARGET",
  "relayUrl": "$RELAY_URL",
  "token": "$TOKEN",
  "steps": {
    "origin": "${STEP[origin]}",
    "install": "${STEP[install]}",
    "forward": "${STEP[forward]}",
    "outage": "${STEP[outage]}",
    "recovery": "${STEP[recovery]}",
    "reload": "${STEP[reload]}"
  },
  "failedSteps": $FAILED,
  "equivalence": {
    "real": ["two independent kernels", "kernel TCP path", "managed nginx stream relay", "real HTTP bytes"],
    "substituted": ["public WAN", "public IP", "second datacenter", "hardware NIC"],
    "notCovered": ["public internet latency/loss", "upstream ISP filtering", "real certificate on the relay"]
  },
  "note": "A simulated environment can never be reported as a public-network conclusion."
}
JSON
( cd "$OUT" && find . -type f ! -name checksums.sha256 -print0 | sort -z | xargs -0 sha256sum >checksums.sha256 )
note "two-node relay failedSteps=$FAILED"
[ "$FAILED" -eq 0 ]
