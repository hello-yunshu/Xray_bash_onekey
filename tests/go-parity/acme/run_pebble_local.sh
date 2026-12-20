#!/usr/bin/env bash
# Real ACME v2 protocol acceptance against a local Pebble CA running in Docker.
# Evidence label: ACME_LOCAL_PEBBLE. This is NOT a public-CA acceptance.
#
# Covers:
#   * EAB-required CA: missing and wrong HMAC are rejected; valid EAB succeeds
#   * HTTP-01 issuance, renew skip, forced renew, webroot failure keeps old pair
#   * DNS-01 wildcard issuance via the exec hook + local challtestsrv DNS,
#     renew skip, forced renew, hook failure keeps old pair
#   * Pebble container logs, certificate chain verification and summary.json
#
# Requires: docker, openssl, curl, python3, an idleleo binary (BIN=...).
# Containers use --network host so no docker bridge/iptables is needed.
set -uo pipefail

EVIDENCE=${1:?usage: run_pebble_local.sh <evidence-dir>}
BIN=${BIN:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)/idleleo}
PEBBLE_IMAGE=${PEBBLE_IMAGE:-ghcr.io/letsencrypt/pebble:latest}
CHALL_IMAGE=${CHALL_IMAGE:-ghcr.io/letsencrypt/pebble-challtestsrv:latest}
EAB_KID=${EAB_KID:-test-kid}
# base64url(raw) of "0123456789abcdef0123456789abcdef" (32 bytes).
EAB_HMAC=${EAB_HMAC:-MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY}
RUN_ID="idleleo-pebble-$$"
PEBBLE="${RUN_ID}-pebble"
CHALL="${RUN_ID}-chall"
WEB_PID=""

mkdir -p "$EVIDENCE"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/idleleo-pebble.XXXXXX")
mkdir -p "$WORK/webroot" "$WORK/state-http" "$WORK/state-eab-missing" "$WORK/state-eab-wrong" "$WORK/state-dns"

PASS=0
FAIL=0
FAILED=0
log() { printf '%s\n' "$*" | tee -a "$EVIDENCE/run.log"; }
ok() { PASS=$((PASS + 1)); FAILED=0; log "PASS $*"; }
bad() { FAIL=$((FAIL + 1)); FAILED=1; log "FAIL $*"; }
expect_eq() { if [ "$1" = "$2" ]; then ok "$3=$1"; else bad "$3 expected=$2 actual=$1"; fi; }
expect_contains() { case "$1" in *"$2"*) ok "$3" ;; *) bad "$3 missing '$2' in: $(printf '%s' "$1" | head -c 240)" ;; esac; }
sha() { sha256sum "$1" | awk '{print $1}'; }
json_get() { python3 - "$1" "$2" <<'PY'
import json,sys
try: d=json.load(open(sys.argv[1]))
except Exception: print(""); sys.exit(0)
v=d
for k in sys.argv[2].split('.'):
    v=v.get(k) if isinstance(v,dict) else None
print("" if v is None else (str(v).lower() if isinstance(v,bool) else v))
PY
}

cleanup() {
  [ -n "$WEB_PID" ] && kill "$WEB_PID" >/dev/null 2>&1 || true
  docker logs "$PEBBLE" >"$EVIDENCE/pebble.log" 2>&1 || true
  docker logs "$CHALL" >"$EVIDENCE/challtestsrv.log" 2>&1 || true
  docker rm -f "$PEBBLE" "$CHALL" "${RUN_ID}-extract" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

log "label=ACME_LOCAL_PEBBLE"
log "started=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
log "binary=$BIN sha256=$(sha "$BIN")"
log "pebble_image=$PEBBLE_IMAGE"
log "chall_image=$CHALL_IMAGE"
docker image inspect "$PEBBLE_IMAGE" --format 'pebble_image_id={{.Id}}' | tee -a "$EVIDENCE/run.log"
docker image inspect "$CHALL_IMAGE" --format 'chall_image_id={{.Id}}' | tee -a "$EVIDENCE/run.log"
openssl version | tee -a "$EVIDENCE/run.log"

# ---- extract Pebble test certificates from the image -----------------------
docker create --name "${RUN_ID}-extract" "$PEBBLE_IMAGE" >/dev/null || { log "result=FAIL"; exit 1; }
docker cp "${RUN_ID}-extract":/test "$WORK/test-assets" >/dev/null || { log "extract-test-assets=FAIL"; log "result=FAIL"; exit 1; }
docker rm "${RUN_ID}-extract" >/dev/null
MINICA="$WORK/test-assets/certs/pebble.minica.pem"
[ -f "$MINICA" ] || { log "missing $MINICA"; log "result=FAIL"; exit 1; }

cat >"$WORK/pebble-config.json" <<EOF
{
  "pebble": {
    "listenAddress": "0.0.0.0:14000",
    "managementListenAddress": "0.0.0.0:15000",
    "certificate": "/test/certs/localhost/cert.pem",
    "privateKey": "/test/certs/localhost/key.pem",
    "httpPort": 5002,
    "tlsPort": 5001,
    "ocspResponderURL": "",
    "externalAccountBindingRequired": true,
    "externalAccountMACKeys": {"$EAB_KID": "$EAB_HMAC"},
    "domainBlocklist": ["blocked-domain.example"],
    "retryAfter": {"authz": 1, "order": 1},
    "keyAlgorithm": "ecdsa"
  }
}
EOF
cp "$WORK/pebble-config.json" "$EVIDENCE/pebble-config.json"

# ---- start local challenge DNS server and Pebble (host network) ------------
log "--- starting challtestsrv and Pebble"
docker run -d --name "$CHALL" --network host --entrypoint /app "$CHALL_IMAGE" \
  -dnsserver 127.0.0.1:8053 -management 127.0.0.1:8055 \
  -http01 "" -https01 "" -tlsalpn01 "" -doh "" >/dev/null || { log "chall_start=FAIL"; log "result=FAIL"; exit 1; }
docker run -d --name "$PEBBLE" --network host \
  -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_WFE_NONCEREJECT=0 -e PEBBLE_AUTHZREUSE=0 \
  -v "$WORK/test-assets/certs":/test/certs:ro \
  -v "$WORK/pebble-config.json":/conf/pebble-config.json:ro \
  --entrypoint /app "$PEBBLE_IMAGE" -config /conf/pebble-config.json -dnsserver 127.0.0.1:8053 -strict >/dev/null \
  || { log "pebble_start=FAIL"; log "result=FAIL"; exit 1; }

wait_http() {
  local url=$1 tries=${2:-90} cafile=${3:-}
  for _ in $(seq 1 "$tries"); do
    if [ -n "$cafile" ]; then
      curl -fsS --max-time 3 --cacert "$cafile" "$url" >/dev/null 2>&1 && return 0
    else
      # Any HTTP response (including 404/405) proves the listener is up.
      curl -sS --max-time 3 -o /dev/null "$url" >/dev/null 2>&1 && return 0
    fi
    sleep 1
  done
  return 1
}
wait_http "http://127.0.0.1:8055/http-request-history" 60 && ok "challtestsrv_ready" || { bad "challtestsrv_ready"; exit 1; }
wait_http "https://127.0.0.1:14000/dir" 90 "$MINICA" && ok "pebble_ready" || { bad "pebble_ready"; exit 1; }
curl -fsS --cacert "$MINICA" https://127.0.0.1:15000/roots/0 -o "$WORK/roots.pem" || { bad "fetch_pebble_root"; exit 1; }
cp "$WORK/roots.pem" "$EVIDENCE/pebble-root.pem"
ok "pebble_root_fetched"

# DNS A record for acme.local -> 127.0.0.1 in the local authoritative server.
curl -fsS -X POST http://127.0.0.1:8055/add-a -H 'Content-Type: application/json' \
  -d '{"host":"acme.local.","addresses":["127.0.0.1"]}' >/dev/null && ok "dns_a_record_added" || bad "dns_a_record_added"

# HTTP-01 webroot server on Pebble's httpPort. Bind the IPv6 wildcard so the
# VA's AAAA lookup (challtestsrv answers ::1 by default) is served too.
python3 -m http.server 5002 --bind :: --directory "$WORK/webroot" >"$EVIDENCE/webroot-http.log" 2>&1 &
WEB_PID=$!
wait_http "http://127.0.0.1:5002/.well-known/acme-challenge/probe" 30 && ok "webroot_http_ready" || { bad "webroot_http_ready"; exit 1; }

cat >"$WORK/dns-hook.sh" <<EOF
#!/bin/sh
action="\$1"; fqdn="\$2"; value="\$3"
printf '%s|%s|%s\\n' "\$action" "\$fqdn" "\$value" >> "$WORK/dns-hook.log"
case "\$action" in
  present) curl -fsS -X POST http://127.0.0.1:8055/set-txt -H 'Content-Type: application/json' -d "{\\"host\\":\\"\$fqdn\\",\\"value\\":\\"\$value\\"}" >/dev/null ;;
  cleanup) curl -fsS -X POST http://127.0.0.1:8055/clear-txt -H 'Content-Type: application/json' -d "{\\"host\\":\\"\$fqdn\\"}" >/dev/null ;;
  *) exit 64 ;;
esac
EOF
chmod 700 "$WORK/dns-hook.sh"
cat >"$WORK/fail-hook.sh" <<'EOF'
#!/bin/sh
echo "dns-hook-simulated-failure" >&2
exit 3
EOF
chmod 700 "$WORK/fail-hook.sh"

COMMON=(--directory https://127.0.0.1:14000/dir --email acme@idleleo.example --ca-cert "$MINICA")

run_issue() { # run_issue <label> <expect-rc> <args...>
  local label=$1 expect=$2; shift 2
  local rc=0
  "$BIN" "$@" >"$EVIDENCE/$label.out" 2>"$EVIDENCE/$label.err" || rc=$?
  echo "$rc" >"$EVIDENCE/$label.rc"
  if [ "$rc" = "$expect" ]; then ok "$label rc=$rc"; else bad "$label rc=$rc expected=$expect ($(head -c 200 "$EVIDENCE/$label.err"))"; fi
}

verify_cert() { # verify_cert <label> <cert> <key> [domain]
  local label=$1 cert=$2 key=$3 domain=${4:-}
  python3 - "$cert" "$WORK/leaf.pem" "$WORK/chain.pem" <<'PY'
import sys
raw = open(sys.argv[1]).read()
blocks, cur = [], []
for line in raw.splitlines(True):
    if 'BEGIN CERTIFICATE' in line:
        cur = [line]
    elif cur:
        cur.append(line)
        if 'END CERTIFICATE' in line:
            blocks.append(''.join(cur)); cur = []
if not blocks: sys.exit(1)
open(sys.argv[2], 'w').write(blocks[0])
open(sys.argv[3], 'w').write(''.join(blocks[1:]))
PY
  if [ -s "$WORK/chain.pem" ]; then
    openssl verify -CAfile "$WORK/roots.pem" -untrusted "$WORK/chain.pem" "$WORK/leaf.pem" >"$EVIDENCE/$label.verify" 2>&1
  else
    openssl verify -CAfile "$WORK/roots.pem" "$WORK/leaf.pem" >"$EVIDENCE/$label.verify" 2>&1
  fi
  if grep -q ': OK' "$EVIDENCE/$label.verify"; then ok "$label chain_verifies"; else bad "$label chain_verifies ($(cat "$EVIDENCE/$label.verify"))"; fi
  if cmp -s <(openssl x509 -in "$cert" -pubkey -noout) <(openssl pkey -in "$key" -pubout); then ok "$label key_matches"; else bad "$label key_matches"; fi
  if [ -n "$domain" ]; then
    openssl x509 -in "$cert" -noout -ext subjectAltName >"$EVIDENCE/$label.san" 2>&1
    if grep -q "$domain" "$EVIDENCE/$label.san"; then ok "$label san_contains_$domain"; else bad "$label san_contains_$domain"; fi
  fi
  expect_eq "$(stat -c %a "$cert")" 644 "$label cert_mode"
  expect_eq "$(stat -c %a "$key")" 600 "$label key_mode"
}

# ---- 1) EAB enforcement ----------------------------------------------------
log "--- EAB negative and positive paths"
run_issue eab-missing-issue 1 xray cert issue --domain acme.local --webroot "$WORK/webroot" \
  --cert-out "$WORK/eab-missing.crt" --key-out "$WORK/eab-missing.key" \
  "${COMMON[@]}" --account-key "$WORK/state-eab-missing/account.key" --state "$WORK/state-eab-missing/account.json" --json
expect_contains "$(cat "$EVIDENCE/eab-missing-issue.err")" "requires external account binding" "eab_missing_hint"
[ ! -e "$WORK/eab-missing.crt" ] && ok "eab_missing_no_cert" || bad "eab_missing_no_cert"

run_issue eab-wrong-issue 1 xray cert issue --domain acme.local --webroot "$WORK/webroot" \
  --cert-out "$WORK/eab-wrong.crt" --key-out "$WORK/eab-wrong.key" \
  "${COMMON[@]}" --eab-kid "$EAB_KID" --eab-hmac "d3JvbmctaG1hYy1rZXktZm9yLXBlYmJsZS10ZXN0" \
  --account-key "$WORK/state-eab-wrong/account.key" --state "$WORK/state-eab-wrong/account.json" --json
[ ! -e "$WORK/eab-wrong.crt" ] && ok "eab_wrong_no_cert" || bad "eab_wrong_no_cert"

# ---- 2) HTTP-01 issue / renew / failure ------------------------------------
log "--- HTTP-01 issuance and renewal (EAB enabled)"
HTTP_ARGS=(xray cert issue --domain acme.local --webroot "$WORK/webroot"
  --cert-out "$WORK/http.crt" --key-out "$WORK/http.key" "${COMMON[@]}"
  --eab-kid "$EAB_KID" --eab-hmac "$EAB_HMAC"
  --account-key "$WORK/state-http/account.key" --state "$WORK/state-http/account.json"
  --reload-command "touch $WORK/reload.marker" --json)
run_issue http-issue 0 "${HTTP_ARGS[@]}"
expect_eq "$(json_get "$EVIDENCE/http-issue.out" issued)" "true" "http_issue_issued"
expect_eq "$(json_get "$EVIDENCE/http-issue.out" reloaded)" "true" "http_issue_reloaded"
[ -f "$WORK/reload.marker" ] && ok "http_reload_marker" || bad "http_reload_marker"
verify_cert http "$WORK/http.crt" "$WORK/http.key"
cp "$WORK/http.crt" "$WORK/http-initial.crt"
cp "$WORK/http.key" "$WORK/http-initial.key"

HTTP_RENEW=(xray cert renew --domain acme.local --webroot "$WORK/webroot"
  --cert-out "$WORK/http.crt" --key-out "$WORK/http.key" "${COMMON[@]}"
  --eab-kid "$EAB_KID" --eab-hmac "$EAB_HMAC"
  --account-key "$WORK/state-http/account.key" --state "$WORK/state-http/account.json" --json)
run_issue http-renew-skip 0 "${HTTP_RENEW[@]}" --renew-before 24h
expect_eq "$(json_get "$EVIDENCE/http-renew-skip.out" skipped)" "true" "http_renew_skip"
run_issue http-renew-force 0 "${HTTP_RENEW[@]}" --force
expect_eq "$(json_get "$EVIDENCE/http-renew-force.out" issued)" "true" "http_renew_force"
if [ "$(json_get "$EVIDENCE/http-issue.out" serial)" != "$(json_get "$EVIDENCE/http-renew-force.out" serial)" ]; then ok "http_serial_changed"; else bad "http_serial_changed"; fi
verify_cert http-after-renew "$WORK/http.crt" "$WORK/http.key"

cp "$WORK/http.crt" "$WORK/http-before-fail.crt"; cp "$WORK/http.key" "$WORK/http-before-fail.key"
: >"$WORK/webroot-file"
HTTP_RENEW_FAIL=(xray cert renew --domain acme.local --webroot "$WORK/webroot-file"
  --cert-out "$WORK/http.crt" --key-out "$WORK/http.key" "${COMMON[@]}"
  --eab-kid "$EAB_KID" --eab-hmac "$EAB_HMAC"
  --account-key "$WORK/state-http/account.key" --state "$WORK/state-http/account.json" --json)
run_issue http-renew-fail 1 "${HTTP_RENEW_FAIL[@]}" --force
if cmp -s "$WORK/http.crt" "$WORK/http-before-fail.crt" && cmp -s "$WORK/http.key" "$WORK/http-before-fail.key"; then ok "http_failure_kept_old_pair"; else bad "http_failure_kept_old_pair"; fi

# ---- 3) DNS-01 wildcard issue / renew / failure ----------------------------
log "--- DNS-01 wildcard issuance and renewal via exec hook + local DNS"
DNS_ARGS=(xray cert issue --domain '*.acme.local' --challenge dns-01 --dns-provider exec
  --dns-hook "$WORK/dns-hook.sh" --dns-resolver 127.0.0.1:8053
  --cert-out "$WORK/dns.crt" --key-out "$WORK/dns.key" "${COMMON[@]}"
  --eab-kid "$EAB_KID" --eab-hmac "$EAB_HMAC"
  --account-key "$WORK/state-dns/account.key" --state "$WORK/state-dns/account.json"
  --reload-command "touch $WORK/reload-dns.marker" --json)
run_issue dns-issue 0 "${DNS_ARGS[@]}"
expect_eq "$(json_get "$EVIDENCE/dns-issue.out" issued)" "true" "dns_issue_issued"
[ -f "$WORK/reload-dns.marker" ] && ok "dns_reload_marker" || bad "dns_reload_marker"
verify_cert dns "$WORK/dns.crt" "$WORK/dns.key" "*.acme.local"
if grep -q "^present|_acme-challenge.acme.local.|" "$WORK/dns-hook.log" && grep -q "^cleanup|_acme-challenge.acme.local.|" "$WORK/dns-hook.log"; then
  ok "dns_hook_present_and_cleanup"
else
  bad "dns_hook_present_and_cleanup ($(cat "$WORK/dns-hook.log" 2>/dev/null))"
fi
cp "$WORK/dns-hook.log" "$EVIDENCE/dns-hook.log"
cp "$WORK/dns.crt" "$WORK/dns-initial.crt"

DNS_RENEW=(xray cert renew --domain '*.acme.local' --challenge dns-01 --dns-provider exec
  --dns-hook "$WORK/dns-hook.sh" --dns-resolver 127.0.0.1:8053
  --cert-out "$WORK/dns.crt" --key-out "$WORK/dns.key" "${COMMON[@]}"
  --eab-kid "$EAB_KID" --eab-hmac "$EAB_HMAC"
  --account-key "$WORK/state-dns/account.key" --state "$WORK/state-dns/account.json" --json)
run_issue dns-renew-skip 0 "${DNS_RENEW[@]}" --renew-before 24h
expect_eq "$(json_get "$EVIDENCE/dns-renew-skip.out" skipped)" "true" "dns_renew_skip"
run_issue dns-renew-force 0 "${DNS_RENEW[@]}" --force
expect_eq "$(json_get "$EVIDENCE/dns-renew-force.out" issued)" "true" "dns_renew_force"
if [ "$(json_get "$EVIDENCE/dns-issue.out" serial)" != "$(json_get "$EVIDENCE/dns-renew-force.out" serial)" ]; then ok "dns_serial_changed"; else bad "dns_serial_changed"; fi
verify_cert dns-after-renew "$WORK/dns.crt" "$WORK/dns.key" "*.acme.local"

cp "$WORK/dns.crt" "$WORK/dns-before-fail.crt"; cp "$WORK/dns.key" "$WORK/dns-before-fail.key"
DNS_RENEW_FAIL=(xray cert renew --domain '*.acme.local' --challenge dns-01 --dns-provider exec
  --dns-hook "$WORK/fail-hook.sh" --dns-resolver 127.0.0.1:8053
  --cert-out "$WORK/dns.crt" --key-out "$WORK/dns.key" "${COMMON[@]}"
  --eab-kid "$EAB_KID" --eab-hmac "$EAB_HMAC"
  --account-key "$WORK/state-dns/account.key" --state "$WORK/state-dns/account.json" --json)
run_issue dns-renew-fail 1 "${DNS_RENEW_FAIL[@]}" --force
expect_contains "$(cat "$EVIDENCE/dns-renew-fail.err")" "dns hook present failed" "dns_failure_reason"
if cmp -s "$WORK/dns.crt" "$WORK/dns-before-fail.crt" && cmp -s "$WORK/dns.key" "$WORK/dns-before-fail.key"; then ok "dns_failure_kept_old_pair"; else bad "dns_failure_kept_old_pair"; fi

# ---- summary (never copy private keys into evidence) -----------------------
cp "$WORK/http.crt" "$EVIDENCE/http-renewed.pem" 2>/dev/null || true
cp "$WORK/dns.crt" "$EVIDENCE/dns-renewed.pem" 2>/dev/null || true
python3 - "$EVIDENCE" "$PASS" "$FAIL" <<'PY'
import json, pathlib, sys
ev = pathlib.Path(sys.argv[1]); passed, failed = int(sys.argv[2]), int(sys.argv[3])
def load(name):
    try: return json.loads((ev / name).read_text())
    except Exception: return {}
summary = {
  "label": "ACME_LOCAL_PEBBLE",
  "protocol": "ACME v2 (RFC 8555), Pebble local test CA, EAB required",
  "ca": "Pebble container + pebble.minica.pem self-signed root (not a public CA)",
  "scope": ["EAB required/reject", "HTTP-01", "DNS-01 wildcard via exec hook", "renew skip/force", "failure keeps old pair"],
  "result": "FAIL" if failed else "PASS",
  "checks": {"passed": passed, "failed": failed},
  "http": {"issue": load("http-issue.out"), "renew_skip": load("http-renew-skip.out"), "renew_force": load("http-renew-force.out")},
  "dns": {"issue": load("dns-issue.out"), "renew_skip": load("dns-renew-skip.out"), "renew_force": load("dns-renew-force.out")},
  "eab": {
    "missing_rejected": (ev / "eab-missing-issue.rc").read_text().strip() != "0",
    "wrong_hmac_rejected": (ev / "eab-wrong-issue.rc").read_text().strip() != "0",
  },
}
(ev / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
print(json.dumps(summary, indent=2, sort_keys=True))
PY

log "finished=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
if [ "$FAIL" -ne 0 ]; then
  log "result=FAIL passed=$PASS failed=$FAIL"
  exit 1
fi
log "result=PASS passed=$PASS failed=$FAIL"
exit 0
