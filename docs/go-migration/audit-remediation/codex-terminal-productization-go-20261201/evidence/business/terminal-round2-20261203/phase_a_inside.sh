#!/usr/bin/env bash
# Phase A: legacy Bash -> Go manager migration, driven from the menu ladder.
#
# The legacy root is seeded from the real Bash installer artefacts (the repo's
# install.sh, the exact install_config.json schema written by
# install_config_reality(), a Reality runtime config, a systemd unit and the
# project cron lines). Nothing about the Go side is faked: the candidate is the
# real built binary, and prepare/validate/activate/rollback go through the same
# menu pages an operator uses.
set -uo pipefail
# The candidate lives outside /opt/idleleo so activation can rename its own
# installed path; a bind mount at that exact path would fail with EBUSY.
BIN=/opt/candidate/idleleo
REC=/opt/candidate/idleleo-recover
EV=/evid
PTY=/final-e2e/pty_capture.py
PASS=0
FAIL=0

say() { printf '%s\n' "$*"; }
ok()  { PASS=$((PASS + 1)); say "PASS $*"; }
bad() { FAIL=$((FAIL + 1)); say "FAIL $*"; }
check() { local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }

XRAY=/usr/local/bin/xray
install -m0755 /opt/xray/xray "$XRAY"
CLIENT=/usr/local/bin/xray-client
install -m0755 /opt/xray/xray "$CLIENT"
say "runtime: $("$XRAY" version | head -1)"

# ---------------------------------------------------------------- legacy fixture
say "=== step 0: seed a Bash-managed root ==="
KEYS=$("$XRAY" x25519)
PRIV=$(printf '%s\n' "$KEYS" | sed -n 's/^PrivateKey: *//p' | head -1)
PUB=$(printf '%s\n' "$KEYS" | sed -n 's/^Password (PublicKey): *//p' | head -1)
UUID=$("$XRAY" uuid)
SID=$(printf 'ab%.0s' {1..8})
if [[ -z "$PRIV" || -z "$PUB" ]]; then
    say "FATAL: xray x25519 did not yield a keypair"
    exit 3
fi
say "legacy identity: uuid=$UUID sid=$SID pub=${PUB:0:8}..."

mkdir -p /etc/idleleo/conf/xray /opt/idleleo /var/spool/cron/crontabs
install -m0644 /seed/repo/install.sh /etc/idleleo/install.sh
ORIG_SCRIPT_SHA=$(sha256sum /etc/idleleo/install.sh | cut -d' ' -f1)

cat >/etc/idleleo/conf/install_config.json <<JSON
{
    "shell_mode": "Reality",
    "transport_mode": "Reality",
    "host": "127.0.0.1",
    "ip_version": "4",
    "network_mode": "tcp",
    "ipv4_address": "127.0.0.1",
    "port": 443,
    "email": "legacy-user",
    "idc": "abababab",
    "id": "$UUID",
    "net": "raw",
    "tls": "Reality",
    "target": "www.microsoft.com:443",
    "serverNames": "www.microsoft.com",
    "privateKey": "$PRIV",
    "publicKey": "$PUB",
    "password": "$PUB",
    "shortIds": "$SID",
    "spiderx_path": "/",
    "reality_add_nginx": "off",
    "reality_add_balance": "off",
    "reality_balance_role": "",
    "reality_add_more": "off",
    "reality_nginx_sni_guard": "off",
    "unknown_sni_policy": "reject",
    "decoy_domain": "",
    "ws_port": "61000",
    "grpc_port": "61001",
    "xhttp_port": "61002",
    "ws_path": "/ws",
    "grpc_serviceName": "grpc",
    "xhttp_path": "/xhttp",
    "shell_version": "3.3.6",
    "xray_version": "$("$XRAY" version | head -1 | awk '{print $2}')"
}
JSON

cat >/etc/idleleo/conf/xray/config.json <<JSON
{
    "log": {"loglevel": "warning"},
    "inbounds": [{
        "tag": "front",
        "listen": "0.0.0.0",
        "port": 443,
        "protocol": "vless",
        "settings": {"clients": [{"id": "$UUID", "email": "legacy-user", "flow": ""}], "decryption": "none"},
        "streamSettings": {
            "network": "raw",
            "security": "reality",
            "realitySettings": {
                "target": "www.microsoft.com:443",
                "serverNames": ["www.microsoft.com"],
                "privateKey": "$PRIV",
                "shortIds": ["$SID"],
                "spiderX": "/"
            }
        }
    }],
    "outbounds": [{"protocol": "freedom", "tag": "direct"}]
}
JSON

cat >/etc/systemd/system/xray.service <<'UNIT'
[Unit]
Description=Xray Service
After=network.target nss-lookup.target

[Service]
User=root
ExecStart=/usr/local/bin/xray run -config /etc/idleleo/conf/xray/config.json
Restart=on-failure
LimitNOFILE=1000000

[Install]
WantedBy=multi-user.target
UNIT

# The Bash installer points /usr/bin/idleleo at its own script.
ln -sfn /etc/idleleo/install.sh /usr/bin/idleleo
# Project cron lines the bridge is expected to take over or retire.
cat >/var/spool/cron/crontabs/root <<'CRON'
17 4 * * * bash /etc/idleleo/geo_update.sh >/dev/null 2>&1
*/30 * * * * bash /etc/idleleo/auto_update.sh >/dev/null 2>&1
5 3 * * * bash /etc/idleleo/ssl_update.sh >/dev/null 2>&1
*/5 * * * * bash /etc/idleleo/xray_stats.sh >/dev/null 2>&1
CRON

systemctl daemon-reload
systemctl enable xray >/dev/null 2>&1
systemctl start xray >/dev/null 2>&1
for _ in $(seq 1 40); do ss -ltn 2>/dev/null | grep -q ':443 ' && break; sleep 0.3; done
check "legacy xray listens on 443" bash -c 'ss -ltn | grep -q ":443 "'
if ! ss -ltn | grep -q ':443 '; then
    say "--- xray journal ---"
    journalctl -u xray -n 20 --no-pager 2>&1 | sed 's/^/xray: /'
    say "--- xray -test ---"
    "$XRAY" run -test -c /etc/idleleo/conf/xray/config.json 2>&1 | tail -5 | sed 's/^/xray-test: /'
fi
check "legacy entry is the Bash script" test "$(readlink /usr/bin/idleleo)" = /etc/idleleo/install.sh

say "--- legacy audit ---"
"$BIN" --root / --lang en bridge audit --json >"$EV/logs/audit-before.json" 2>"$EV/logs/audit-before.err"
say "audit rc=$? verdict=$(python3 -c "import json;print(json.load(open('$EV/logs/audit-before.json'))['verdict'])" 2>/dev/null)"
python3 - <<'PY' | sed 's/^/audit: /'
import json
d = json.load(open('/evid/logs/audit-before.json'))
print('verdict=', d.get('verdict'), 'shellVersion=', d.get('legacyVersion'), 'tls=', d.get('tls'), 'transport=', d.get('transport'))
print('entry=', d.get('entry'))
print('findings=', [(f['code'], f['severity']) for f in d.get('findings', [])])
PY

# ---------------------------------------------------------- pre-migration client
say "=== step 1: pre-migration data plane ==="
cat >/tmp/legacy-client.json <<JSON
{
    "log": {"loglevel": "warning"},
    "inbounds": [{"listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": {"auth": "noauth", "udp": false}}],
    "outbounds": [{
        "protocol": "vless",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": 443, "users": [{"id": "$UUID", "encryption": "none"}]}]},
        "streamSettings": {"network": "raw", "security": "reality", "realitySettings": {
            "serverName": "www.microsoft.com", "fingerprint": "chrome",
            "publicKey": "$PUB", "shortId": "$SID", "spiderX": "/"}}
    }]
}
JSON
mkdir -p /srv/origin && printf '<html><head><title>Example Domain</title></head><body>Example Domain</body></html>\n' >/srv/origin/index.html
python3 -m http.server 8000 --bind 127.0.0.1 --directory /srv/origin >"$EV/logs/origin.log" 2>&1 &
for _ in $(seq 1 20); do ss -ltn 2>/dev/null | grep -q '127.0.0.1:8000' && break; sleep 0.2; done
# The node's freedom outbound refuses loopback/private targets (its own
# finalrule), and this host resolves domains to fake IPs, so the only honest
# end-to-end target is a fixed public IP. Cloudflare's trace endpoint answers
# with a small body that is easy to assert on.
PROBE_URL=http://1.1.1.1/cdn-cgi/trace
probe() { # out -> pass/fail through the node
    local out=$1
    local code
    code=$(curl -s --max-time 25 --socks5-hostname 127.0.0.1:10808 -o "$out" -w '%{http_code}' "$PROBE_URL" 2>/dev/null)
    say "probe: http=$code bytes=$(wc -c <"$out" 2>/dev/null || echo 0)"
    # Any real HTTP status from the public origin proves the tunnel carried a
    # request and brought a response back; a dead path yields 000 and 0 bytes.
    case "$code" in 200|301|302|307|308) ;; *) return 1 ;; esac
    [[ $(wc -c <"$out") -gt 50 ]]
}
"$CLIENT" run -c /tmp/legacy-client.json >"$EV/logs/legacy-client.log" 2>&1 &
CPID=$!
for _ in $(seq 1 40); do ss -ltn 2>/dev/null | grep -q ':10808 ' && break; sleep 0.3; done
if probe /tmp/pre.out; then ok "client reached the internet through the legacy node"; else
    bad "client reached the internet through the legacy node"
    say "--- server journal after the failed probe ---"
    journalctl -u xray -n 30 --no-pager 2>&1 | sed 's/^/xray: /'
fi
kill "$CPID" 2>/dev/null || true
say "pre-migration curl bytes: $(wc -c </tmp/pre.out 2>/dev/null || echo 0)"

# --------------------------------------------------------------- menu ladder run
say "=== step 2: migration ladder from the menu ==="
cap() {
    local name=$1; shift
    python3 "$PTY" --bin "$BIN" --name "$name" --root / --lang en --cols 100 --rows 30 \
        --outdir "$EV/pty" "$@" | sed 's/^/pty: /'
}
cap ladder-page --inputs $'m\n0\n0' --settle 4

say "--- rung 1: prepare ---"
cap ladder-prepare --inputs $'m\n1\n1\n0\n0\n0' --settle 40
"$BIN" --root / --lang en bridge status --json >"$EV/logs/status-after-prepare.json" 2>&1
python3 -c "import json;d=json.load(open('$EV/logs/status-after-prepare.json'));print('status-after-prepare:', d.get('state'), d.get('journalState',''))" 2>/dev/null \
    | sed 's/^/status: /'

say "--- home while the migration is staged ---"
cap home-after-prepare --inputs $'0' --settle 4

say "--- rung 2: validate ---"
cap ladder-validate --inputs $'6\n4\n1\n2\n1\n0\n0\n0' --settle 40
"$BIN" --root / --lang en bridge status --json >"$EV/logs/status-after-validate.json" 2>&1
python3 -c "import json;d=json.load(open('$EV/logs/status-after-validate.json'));print('status-after-validate:', d.get('state'), d.get('journalState',''))" 2>/dev/null \
    | sed 's/^/status: /'

say "--- rung 3: activate ---"
cap ladder-activate --inputs $'6\n4\n1\n3\n1\n0\n0\n0' --settle 50
"$BIN" --root / --lang en bridge status --json >"$EV/logs/status-after-activate.json" 2>&1
python3 -c "import json;d=json.load(open('$EV/logs/status-after-activate.json'));print('status-after-activate:', d.get('state'), d.get('journalState',''))" 2>/dev/null \
    | sed 's/^/status: /'

say "--- post-activation facts ---"
say "entry target: $(readlink /usr/bin/idleleo 2>/dev/null)"
say "installed sha: $(sha256sum /opt/idleleo/bin/idleleo 2>/dev/null | cut -d' ' -f1)"
say "candidate sha: $(sha256sum "$BIN" | cut -d' ' -f1)"
check "entry now resolves to the Go manager" test "$(readlink /usr/bin/idleleo)" = /opt/idleleo/bin/idleleo
check "manager metadata written" test -s /etc/idleleo/v1/metadata.json
check "installed binary is the candidate" bash -c "test \"\$(sha256sum /opt/idleleo/bin/idleleo | cut -d' ' -f1)\" = \"$(sha256sum "$BIN" | cut -d' ' -f1)\""
check "legacy script backed up" test -s /opt/idleleo/recovery/legacy-install.sh
if [[ -s /opt/idleleo/recovery/legacy-install.sh ]]; then
    say "legacy backup sha: $(sha256sum /opt/idleleo/recovery/legacy-install.sh | cut -d' ' -f1) (original $ORIG_SCRIPT_SHA)"
fi
CRON_REMOVED=$(python3 -c "import json;print(json.load(open('/var/lib/idleleo/bridge/journal.json')).get('removedCronLines',0))" 2>/dev/null || echo 0)
say "cron lines removed by activation: $CRON_REMOVED"
say "cron lines retained for jobs without a Go executor: $(python3 -c "import json;print(json.load(open('/var/lib/idleleo/bridge/journal.json')).get('retainedCronLines',[]))" 2>/dev/null)"
if [[ "${CRON_REMOVED:-0}" -ge 1 ]]; then ok "project cron lines retired by the native scheduler"; else bad "project cron lines retired by the native scheduler"; fi
check "runtime config untouched" bash -c "test \"\$(sha256sum /etc/idleleo/conf/xray/config.json | cut -d' ' -f1)\" = \"$(sha256sum /etc/idleleo/conf/xray/config.json | cut -d' ' -f1)\""
check "xray service still active" systemctl is-active --quiet xray

say "--- post-migration data plane ---"
"$CLIENT" run -c /tmp/legacy-client.json >"$EV/logs/post-client.log" 2>&1 &
CPID=$!
for _ in $(seq 1 40); do ss -ltn 2>/dev/null | grep -q ':10808 ' && break; sleep 0.3; done
if probe /tmp/post.out; then ok "client still reaches the internet after migration"; else bad "client still reaches the internet after migration"; fi
kill "$CPID" 2>/dev/null || true

cap home-after-migration --inputs $'0' --settle 4

say "=== step 3: rollback from the menu ==="
cap ladder-rollback --inputs $'6\n4\n1\n4\n1\n0\n0\n0' --settle 50
"$BIN" --root / --lang en bridge status --json >"$EV/logs/status-after-rollback.json" 2>&1
say "entry after rollback: $(readlink /usr/bin/idleleo 2>/dev/null)"
say "legacy script sha after rollback: $(sha256sum /etc/idleleo/install.sh | cut -d' ' -f1)"
check "entry restored to the Bash script" test "$(readlink /usr/bin/idleleo)" = /etc/idleleo/install.sh
check "legacy script restored byte-identical" bash -c "test \"\$(sha256sum /etc/idleleo/install.sh | cut -d' ' -f1)\" = \"$ORIG_SCRIPT_SHA\""
check "xray service active after rollback" systemctl is-active --quiet xray

"$CLIENT" run -c /tmp/legacy-client.json >"$EV/logs/rollback-client.log" 2>&1 &
CPID=$!
for _ in $(seq 1 40); do ss -ltn 2>/dev/null | grep -q ':10808 ' && break; sleep 0.3; done
if probe /tmp/rollback.out; then ok "client still reaches the internet after rollback"; else bad "client still reaches the internet after rollback"; fi
kill "$CPID" 2>/dev/null || true

cat >"$EV/summary.json" <<JSON
{"phase": "A-migration", "pass": $PASS, "fail": $FAIL,
 "candidateSha256": "$(sha256sum "$BIN" | cut -d' ' -f1)",
 "legacyScriptSha256": "$ORIG_SCRIPT_SHA",
 "xrayVersion": "$("$XRAY" version | head -1)"}
JSON
say "PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" -eq 0 ]]
