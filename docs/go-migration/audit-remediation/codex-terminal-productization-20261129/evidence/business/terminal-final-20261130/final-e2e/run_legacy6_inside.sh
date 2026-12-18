#!/usr/bin/env bash
# Round 6 inner step: recognise the real Bash-managed root, stage the migration,
# validate it, activate it, then prove the service and the Reality data path.
set -uo pipefail

XRAY=/usr/local/bin/xray
BIN=/opt/idleleo-candidate
EVID=/evid
OUT=$EVID/legacy-round6
PTYO=$OUT/pty
PTY=/final-e2e/pty_capture.py
CLIENT=/final-e2e/write_client.py
META=/etc/idleleo/conf/install_config.json
CONF=/etc/idleleo/conf/xray/config.json
export IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY
PASS=0
FAIL=0

ok() { echo "PASS $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL $1"; FAIL=$((FAIL + 1)); }
sha() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }
is_active() { [[ "$(systemctl is-active xray 2>&1)" == "active" ]]; }

cap() {
    local name=$1 lang=$2 inputs=$3
    python3 "$PTY" --bin "$BIN" --name "$name" --root / --lang "$lang" \
        --cols 80 --rows 24 --inputs "$inputs" --settle 1.2 \
        --outdir "$PTYO" >>"$OUT/capture.log" 2>&1
}

probe() { # tag port socks expect
    local tag=$1 port=$2 socks=$3 expect=$4 got=fail
    python3 "$CLIENT" /tmp/legacy-share.json "$port" "$socks" /tmp/client-"$tag".json || return 2
    "$XRAY" run -config /tmp/client-"$tag".json >/tmp/client-"$tag".log 2>&1 &
    local pid=$!
    local i
    for i in $(seq 1 50); do
        ss -ltn 2>/dev/null | awk '{print $4}' | grep -q ":$socks\$" && break
        sleep 0.2
    done
    local attempt attempts=5 maxtime=12
    for attempt in $(seq 1 "$attempts"); do
        if curl -s --max-time "$maxtime" --socks5-hostname "127.0.0.1:$socks" http://example.com/ \
            >/tmp/curl-"$tag".out 2>/dev/null && grep -q 'Example Domain' /tmp/curl-"$tag".out; then
            got=ok
            break
        fi
        sleep 2
    done
    kill "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
    pkill -f "client-$tag.json" 2>/dev/null
    sleep 0.4
    echo "PROBE tag=$tag port=$port expect=$expect got=$got"
    [[ "$got" == "$expect" ]]
}

mkdir -p "$PTYO"
echo "== legacy6 migration =="
echo "candidate=$(sha "$BIN")"
echo "systemd=$(systemctl is-system-running 2>&1)"

# ---------------------------------------------------------------- legacy facts
[[ -f "$META" ]] && ok "real Bash install_config.json present" || bad "install_config.json missing"
[[ -f "$CONF" ]] && ok "real Bash runtime config present" || bad "runtime config missing"
if [[ -e /usr/bin/idleleo ]]; then
    ok "legacy /usr/bin/idleleo entry present"
else
    bad "legacy entry missing"
fi
ls -l /usr/bin/idleleo >"$OUT/legacy-entry.txt" 2>&1 || true
file /usr/bin/idleleo >>"$OUT/legacy-entry.txt" 2>&1 || true
[[ -f /etc/idleleo/install.sh ]] && ok "legacy install.sh present" || bad "legacy install.sh missing"
is_active && ok "legacy xray service active before migration" || bad "legacy xray service inactive before migration"
python3 - "$META" <<'PY' | tee "$OUT/legacy-facts.txt"
import json, sys
d = json.load(open(sys.argv[1]))
keep = {k: d.get(k) for k in ("role", "shell_mode", "transport_mode", "host", "port", "tls", "net", "shell_version", "xray_version")}
print(json.dumps(keep, indent=2, sort_keys=True))
PY
grep -q '"tls": "Reality"' "$OUT/legacy-facts.txt" && ok "legacy metadata classifies Reality" || bad "legacy metadata TLS"
python3 - "$META" <<'PY' && ok "legacy public port is 8443" || bad "legacy public port mismatch"
import json, sys
d = json.load(open(sys.argv[1]))
raise SystemExit(0 if int(d.get("port")) == 8443 else 1)
PY

# Recognition and preview surfaces before any write.
cap "home-legacy-real-en-80x24" en $'0\n'
cap "home-legacy-real-zh-80x24" zh $'0\n'
grep -qi "legacy\|Bash" "$PTYO/home-legacy-real-en-80x24.screen.log" && ok "home recognises the legacy install" || bad "home does not surface legacy state"

"$BIN" --root / bridge audit --json >"$OUT/audit.json" 2>"$OUT/audit.err"
audit_rc=$?
echo "bridge-audit-rc=$audit_rc"
python3 - "$OUT/audit.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print("verdict=%s role=%s tls=%s users=%d runtimeSha=%s" % (
    d.get("verdict"), d.get("role"), d.get("tls"), d.get("userCount"), (d.get("runtimeSha256") or "")[:16]))
for f in d.get("findings", []):
    print("finding=%s severity=%s" % (f["code"], f["severity"]))
PY
python3 - "$OUT/audit.json" <<'PY' && ok "audit recognises a convertible/needs-fix Reality node" || bad "audit verdict rejected the real legacy root"
import json, sys
d = json.load(open(sys.argv[1]))
raise SystemExit(0 if d.get("verdict") in ("convertible", "needs-fix") and d.get("role") == "node" and d.get("tls") == "Reality" else 1)
PY

# Preview: prepare writes the plan and snapshot but does not switch the entry.
"$BIN" --root / bridge prepare --candidate "$BIN" --recovery /etc/idleleo/install.sh --container --json >"$OUT/prepare.json" 2>"$OUT/prepare.err"
prepare_rc=$?
if [[ "$prepare_rc" -eq 6 ]]; then
    "$BIN" --root / bridge prepare --candidate "$BIN" --recovery /etc/idleleo/install.sh --acknowledge-custom --container --json \
        >"$OUT/prepare.json" 2>"$OUT/prepare.err"
    prepare_rc=$?
    echo "prepare-required-custom-ack=true"
fi
echo "bridge-prepare-rc=$prepare_rc"
python3 - "$OUT/prepare.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print("state=%s verdict=%s plan=%s snapshot=%s retainedCron=%s custom=%s recovery=%s" % (
    d.get("state"), d.get("verdict"), d.get("planPath"), d.get("snapshotPath"),
    len(d.get("retainedCronLines") or []), d.get("customItems"), d.get("recoverySha256")))
PY
python3 - "$OUT/prepare.json" <<'PY' && ok "prepare staged a plan and a recovery binary (state=prepared)" || bad "prepare did not reach prepared"
import json, sys
d = json.load(open(sys.argv[1]))
raise SystemExit(0 if str(d.get("state")).lower() == "prepared" and d.get("planPath") and d.get("snapshotPath") and d.get("recoverySha256") else 1)
PY
if [[ -e /usr/bin/idleleo ]]; then
    ok "entry object still present after prepare"
else
    bad "prepare removed the entry"
fi

# Validate against the real runtime config.
"$BIN" --root / bridge validate --xray "$XRAY" --container --json >"$OUT/validate.json" 2>"$OUT/validate.err"
validate_rc=$?
echo "bridge-validate-rc=$validate_rc"
python3 - "$OUT/validate.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print("state=%s xrayExit=%s candidateStatusExit=%s matches=%s" % (
    d.get("state"), d.get("xrayExit"), d.get("candidateStatusExit"), d.get("candidateMatchesMetadata")))
PY
python3 - "$OUT/validate.json" <<'PY' && ok "validate reached validated with the real xray -test" || bad "validate did not reach validated"
import json, sys
d = json.load(open(sys.argv[1]))
raise SystemExit(0 if str(d.get("state")).lower() == "validated" and d.get("xrayExit") == 0 else 1)
PY

# Activate: switch the entry, take over project cron, install the native timer.
"$BIN" --root / bridge activate --container --json >"$OUT/activate.json" 2>"$OUT/activate.err"
activate_rc=$?
echo "bridge-activate-rc=$activate_rc"
python3 - "$OUT/activate.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print("state=%s entry=%s removedCron=%s retainedCron=%s timer=%s serviceXray=%s" % (
    d.get("state"), d.get("entry"), d.get("removedCronLines"),
    len(d.get("retainedCronLines") or []), d.get("timer"), d.get("serviceXray")))
PY
python3 - "$OUT/activate.json" <<'PY' && ok "activate committed the migration" || bad "activate did not commit"
import json, sys
d = json.load(open(sys.argv[1]))
raise SystemExit(0 if str(d.get("state")).lower() == "committed" else 1)
PY
[[ "$(readlink /usr/bin/idleleo)" == "/opt/idleleo/bin/idleleo" ]] && ok "entry now points at the Go binary" || bad "entry was not switched"
/usr/bin/idleleo version >"$OUT/installed-version.txt" 2>&1 && ok "switched entry runs" || bad "switched entry failed"
/usr/bin/idleleo --root / status --json >"$OUT/status-after.json" 2>"$OUT/status-after.err" \
    && ok "installed binary reports status" || bad "installed binary status failed"
python3 - "$OUT/status-after.json" <<'PY' && ok "status reports installed with matching metadata" || bad "status after migration"
import json, sys
d = json.load(open(sys.argv[1]))
raise SystemExit(0 if d.get("installed") and (d.get("config") or {}).get("matchesMetadata") else 1)
PY
is_active && ok "xray service still active after migration" || bad "xray service inactive after migration"
"$XRAY" -test -config "$CONF" >/tmp/legacy-xtest.log 2>&1 && ok "xray -test accepts the preserved config" || bad "xray -test after migration"
"$BIN" --root / bridge status --json >"$OUT/bridge-status.json" 2>"$OUT/bridge-status.err"
python3 - "$OUT/bridge-status.json" <<'PY' && ok "bridge status reports committed" || bad "bridge status not committed"
import json, sys
d = json.load(open(sys.argv[1]))
raise SystemExit(0 if str(d.get("state")).lower() == "committed" else 1)
PY

# Real client on the preserved Reality data path.
"$BIN" xray share --path "$CONF" --host 127.0.0.1 --public-port 8443 --json >/tmp/legacy-share.json 2>"$OUT/share.err" \
    && ok "share report generated from the preserved config" || bad "share report failed"
if probe legacy-after 8443 1088 ok; then ok "real Reality client works after migration"; else bad "real client failed after migration"; fi

cap "home-after-migration-en-80x24" en $'0\n'
grep -qi "legacy\|Bash" "$PTYO/home-after-migration-en-80x24.screen.log" \
    && bad "post-migration home still shows legacy state" || ok "post-migration home no longer shows legacy state"

python3 - "$OUT/summary.json" "$PASS" "$FAIL" "$(sha "$BIN")" <<'PY'
import json, sys
path, p, f, cand = sys.argv[1:5]
json.dump({"candidateSha256": cand, "pass": int(p), "fail": int(f)}, open(path, "w"), indent=2)
PY
echo "== legacy6 pass=$PASS fail=$FAIL =="
[[ "$FAIL" -eq 0 ]]
