#!/usr/bin/env bash
# Controlled loopback network impairment acceptance (isolated Linux host / VM, root).
#
# Exercises deterministic delay, packet loss, client timeout and disconnect on
# the loopback interface with tc netem. Every qdisc is removed on exit and no
# non-loopback interface is touched. This proves the test harness can create
# and observe real impairment; it is NOT a public-network or WAN measurement.
set -uo pipefail

OUT=${1:?usage: run_netem_impairment.sh <out-dir>}
PORT=${PORT:-18091}
TC=${TC:-/usr/sbin/tc}
PY=${PY:-python3}
TOKEN="netem-token-$(date +%s)-$RANDOM"
mkdir -p "$OUT"
STEP_FILE="$OUT/steps.tsv"
: >"$STEP_FILE"
PASS=0
FAIL=0
SRV=""

cleanup() {
    "$TC" qdisc del dev lo root >/dev/null 2>&1 || true
    if [ -n "$SRV" ]; then
        kill "$SRV" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

check() {
    local name=$1 cond=$2 detail=$3
    if [ "$cond" = "0" ]; then
        PASS=$((PASS + 1))
        printf 'PASS\t%s\t%s\n' "$name" "$detail" | tee -a "$STEP_FILE"
    else
        FAIL=$((FAIL + 1))
        printf 'FAIL\t%s\t%s\n' "$name" "$detail" | tee -a "$STEP_FILE"
    fi
}

http_probe() {
    # prints "rc time status bytes" to stdout
    local maxt=$1
    local body="$OUT/last-body.txt" err="$OUT/last-curl.err" code time rc
    : >"$body"
    code=$(curl -sS --noproxy '*' --max-time "$maxt" -o "$body" -w '%{http_code} %{time_total}' \
        "http://127.0.0.1:$PORT/index.txt" 2>"$err")
    rc=$?
    time=$(printf '%s' "$code" | awk '{print $2}')
    code=$(printf '%s' "$code" | awk '{print $1}')
    [ -n "$code" ] || code=000
    printf '%s %s %s %s\n' "$rc" "${time:-0}" "$code" "$(wc -c <"$body" | tr -d ' ')"
}

start_server() {
    mkdir -p "$OUT/site"
    printf '%s\n' "$TOKEN" >"$OUT/site/index.txt"
    "$PY" -m http.server "$PORT" --bind 127.0.0.1 --directory "$OUT/site" \
        >"$OUT/origin.log" 2>&1 &
    SRV=$!
    for _ in $(seq 1 20); do
        if grep -q "$TOKEN" "$OUT/site/index.txt" && curl -sS --noproxy '*' --max-time 1 \
            "http://127.0.0.1:$PORT/index.txt" 2>/dev/null | grep -qx "$TOKEN"; then
            return 0
        fi
        sleep 0.2
    done
    return 1
}

[ "$(id -u)" = "0" ] || { echo "UNSUPPORTED_ENVIRONMENT: netem script must run as root" >&2; exit 2; }
command -v "$TC" >/dev/null 2>&1 || { echo "UNSUPPORTED_ENVIRONMENT: tc not found" >&2; exit 2; }
command -v ping >/dev/null 2>&1 || { echo "UNSUPPORTED_ENVIRONMENT: ping not found" >&2; exit 2; }
command -v curl >/dev/null 2>&1 || { echo "UNSUPPORTED_ENVIRONMENT: curl not found" >&2; exit 2; }
modprobe sch_netem >/dev/null 2>&1 || true
modprobe act_ct >/dev/null 2>&1 || true

"$TC" qdisc del dev lo root >/dev/null 2>&1 || true
start_server || { echo "origin failed to start" >&2; exit 1; }
(
    echo "== network impairment start $(date -u +%Y-%m-%dT%H:%M:%SZ) =="
    echo "kernel: $(uname -r)"
    echo "tc: $($TC -V 2>&1 | head -1)"
    echo "interface: lo only; no public network used"
) >"$OUT/operator.log"

echo "== 1. baseline loopback HTTP =="
read -r rc t code bytes <<<"$(http_probe 3)"
BASE_TIME=$t
check "baseline http 200 with token" "$([ "$rc" = 0 ] && [ "$code" = 200 ] && [ "$bytes" -gt 0 ] && grep -qx "$TOKEN" "$OUT/last-body.txt" && echo 0 || echo 1)" "rc=$rc code=$code time=${t}s bytes=$bytes"

echo "== 2. controlled delay (tc netem delay 50ms +/- 10ms) =="
"$TC" qdisc replace dev lo root netem delay 50ms 10ms distribution normal 2>"$OUT/tc-delay.err"
"$TC" qdisc show dev lo >"$OUT/qdisc-delay.txt"
DELAY_MIN=999
DELAY_ALL_OK=0
for i in 1 2 3; do
    read -r rc t code bytes <<<"$(http_probe 5)"
    if [ "$rc" != 0 ] || [ "$code" != 200 ]; then DELAY_ALL_OK=1; fi
    awk -v a="$DELAY_MIN" -v b="$t" 'BEGIN{exit !(b<a)}' && DELAY_MIN=$t
    printf 'delay-probe-%s rc=%s time=%s code=%s\n' "$i" "$rc" "$t" "$code" >>"$OUT/delay.log"
done
check "delay probes all 200" "$DELAY_ALL_OK" "min_time=${DELAY_MIN}s baseline=${BASE_TIME}s"
# 50ms delay on each direction of lo yields roughly 100ms; allow jitter margin.
check "delay measurably increases latency (>0.05s over baseline)" \
    "$(awk -v d="$DELAY_MIN" -v b="$BASE_TIME" 'BEGIN{print (d-b > 0.05) ? 0 : 1}')" \
    "min_time=${DELAY_MIN}s baseline=${BASE_TIME}s"

echo "== 3. controlled timeout (400ms delay, curl --max-time 0.15) =="
"$TC" qdisc replace dev lo root netem delay 400ms 2>"$OUT/tc-timeout.err"
read -r rc t code bytes <<<"$(http_probe 0.15)"
printf 'timeout-probe rc=%s time=%s code=%s err=%s\n' "$rc" "$t" "$code" "$(head -c 160 "$OUT/last-curl.err")" >>"$OUT/timeout.log"
check "short client timeout is observable under delay" "$([ "$rc" = 28 ] && echo 0 || echo 1)" "rc=$rc code=$code time=${t}s"
"$TC" qdisc del dev lo root >/dev/null 2>&1 || true
read -r rc t code bytes <<<"$(http_probe 3)"
check "path recovers after delay removed" "$([ "$rc" = 0 ] && [ "$code" = 200 ] && echo 0 || echo 1)" "rc=$rc code=$code time=${t}s"

echo "== 4. controlled packet loss (20% egress on lo) =="
"$TC" qdisc replace dev lo root netem loss 20% 2>"$OUT/tc-loss.err"
"$TC" qdisc show dev lo >"$OUT/qdisc-loss.txt"
ping -c 20 -i 0.05 -W 1 127.0.0.1 >"$OUT/ping-loss.txt" 2>&1
PING_RC=$?
LOSS=$(sed -n 's/.*, \([0-9][0-9]*\)% packet loss.*/\1/p' "$OUT/ping-loss.txt" | head -1)
[ -n "$LOSS" ] || LOSS=0
"$TC" -s qdisc show dev lo >"$OUT/qdisc-loss-stats.txt" 2>&1
HTTP_OK=0
for i in 1 2 3 4 5; do
    read -r rc t code bytes <<<"$(http_probe 5)"
    printf 'loss-probe-%s rc=%s time=%s code=%s\n' "$i" "$rc" "$t" "$code" >>"$OUT/loss.log"
    if [ "$rc" = 0 ] && [ "$code" = 200 ]; then HTTP_OK=$((HTTP_OK + 1)); fi
done
check "netem loss drops packets on lo" "$(awk -v l="$LOSS" 'BEGIN{print (l >= 5 && l <= 90) ? 0 : 1}')" "ping_loss=${LOSS}% ping_rc=$PING_RC"
check "TCP/HTTP still completes under 20% loss (retransmission)" \
    "$([ "$HTTP_OK" -ge 1 ] && echo 0 || echo 1)" "http_ok=${HTTP_OK}/5"

echo "== 5. controlled disconnect (origin down, then back) =="
kill "$SRV" >/dev/null 2>&1 || true
wait "$SRV" 2>/dev/null || true
SRV=""
read -r rc t code bytes <<<"$(http_probe 2)"
printf 'disconnect-probe rc=%s time=%s code=%s err=%s\n' "$rc" "$t" "$code" "$(head -c 160 "$OUT/last-curl.err")" >>"$OUT/disconnect.log"
check "origin down is observable as connection failure" "$([ "$rc" != 0 ] && echo 0 || echo 1)" "rc=$rc code=$code"
"$TC" qdisc del dev lo root >/dev/null 2>&1 || true
start_server
read -r rc t code bytes <<<"$(http_probe 3)"
check "origin restart restores loopback HTTP 200" "$([ "$rc" = 0 ] && [ "$code" = 200 ] && grep -qx "$TOKEN" "$OUT/last-body.txt" && echo 0 || echo 1)" "rc=$rc code=$code time=${t}s"

"$TC" qdisc del dev lo root >/dev/null 2>&1 || true
"$TC" qdisc show dev lo >"$OUT/qdisc-final.txt"
ping -c 3 -W 1 127.0.0.1 >"$OUT/ping-final.txt" 2>&1
check "loopback qdisc restored (0% loss)" "$(grep -q ' 0% packet loss' "$OUT/ping-final.txt" && echo 0 || echo 1)" "$(tail -2 "$OUT/ping-final.txt" | tr '\n' ' ')"

python3 - "$STEP_FILE" "$OUT/summary.json" "$PASS" "$FAIL" "$TOKEN" <<'PY'
import json, sys
steps_file, out, passed, failed, token = sys.argv[1:6]
names = {}
with open(steps_file, encoding="utf-8") as fh:
    for line in fh:
        parts = line.rstrip("\n").split("\t")
        if len(parts) >= 3:
            names[parts[1]] = {"status": parts[0], "detail": parts[2]}
summary = {
    "schemaVersion": 1,
    "token": token,
    "environment": "isolated Linux loopback with tc netem; not a public network",
    "passed": int(passed),
    "failed": int(failed),
    "checks": names,
    "limits": [
        "loopback impairment only",
        "does not measure public RTT/loss, ISP filtering or WAN throughput"
    ],
}
with open(out, "w", encoding="utf-8") as fh:
    json.dump(summary, fh, indent=2, sort_keys=True)
    fh.write("\n")
PY
echo "== netem: $PASS passed, $FAIL failed =="
[ "$FAIL" -eq 0 ]
