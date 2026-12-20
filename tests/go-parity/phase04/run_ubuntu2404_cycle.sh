#!/usr/bin/env bash
# P1-02: full Go manager install -> upgrade/reinstall -> uninstall chain on
# Ubuntu 24.04 with real systemd. Runs inside the disposable Ubuntu container;
# all writes stay inside that container (never the host).
set -uo pipefail

EVID=${EVID:-/work/evidence}
BIN=${BIN:-/opt/idleleo/bin/idleleo}
XRAY=${XRAY:-/opt/xray/xray}
PORT=${PORT:-18443}
export IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY
mkdir -p "$EVID"

PASS=0
FAIL=0
FAILED=0
log() { printf '%s\n' "$*" | tee -a "$EVID/run.log"; }
ok() { PASS=$((PASS + 1)); FAILED=0; log "PASS $*"; }
bad() { FAIL=$((FAIL + 1)); FAILED=1; log "FAIL $*"; }
json_get() { python3 - "$1" "$2" <<'PY'
import json,sys
try: d=json.load(open(sys.argv[1]))
except Exception: print(""); sys.exit(0)
v=d
for k in sys.argv[2].split('.'):
    v=v.get(k) if isinstance(v,dict) else None
if v is None: print("")
elif isinstance(v,bool): print(str(v).lower())
else: print(v)
PY
}
sha() { sha256sum "$1" 2>/dev/null | awk '{print $1}'; }
run_cmd() { # run_cmd <label> <expected-rc> <cmd...>
  local label=$1 expect=$2; shift 2
  local rc=0
  "$@" >"$EVID/$label.out" 2>"$EVID/$label.err" || rc=$?
  echo "$rc" >"$EVID/$label.rc"
  if [ "$rc" = "$expect" ]; then ok "$label rc=$rc"; else bad "$label rc=$rc expected=$expect ($(head -c 240 "$EVID/$label.err"))"; fi
}

log "--- environment"
cp /etc/os-release "$EVID/os-release.txt"
. /etc/os-release
log "os=$PRETTY_NAME id=$ID kernel=$(uname -r) systemd=$(systemctl --version | head -1)"
"$BIN" --version | tee "$EVID/binary-version.txt" | tee -a "$EVID/run.log"
log "binary_sha256=$(sha "$BIN") xray_sha256=$(sha "$XRAY")"
[ "$ID" = "ubuntu" ] && [ "${VERSION_ID:-}" = "24.04" ] && ok "ubuntu_24_04" || bad "ubuntu_24_04 ($PRETTY_NAME)"
log "systemd_state=$(systemctl is-system-running 2>/dev/null || true)"

log "--- install (Reality, real systemd service)"
PRIV=$("$XRAY" x25519 | awk -F': ' '/PrivateKey/{print $2; exit}')
if [ -z "$PRIV" ]; then bad "generate_reality_key"; exit 1; fi
ok "generate_reality_key"
UUID=$(cat /proc/sys/kernel/random/uuid)
run_cmd install 0 "$BIN" xray install --binary "$XRAY" --mode reality \
  --domain example.com --target www.example.com:443 --port "$PORT" \
  --uuid "$UUID" --private-key "$PRIV" --short-id abcd1234 --container --json
cp "$EVID/install.out" "$EVID/install.json"
expect_install_field() { local field=$1 want=$2; local got; got=$(json_get "$EVID/install.json" "$field"); if [ "$got" = "$want" ]; then ok "install_$field=$got"; else bad "install_$field got=$got want=$want"; fi; }
expect_install_field mode reality
expect_install_field tls Reality
expect_install_field validatorExit 0
expect_install_field serviceActive active
expect_install_field serviceEnabled enabled

CONFIG=/etc/idleleo/conf/xray/config.json
UNIT=/etc/systemd/system/xray.service
INSTALLED_BIN=/usr/local/bin/xray
[ -f "$CONFIG" ] && ok "config_exists" || bad "config_exists"
[ -f "$UNIT" ] && ok "unit_exists" || bad "unit_exists"
[ -x "$INSTALLED_BIN" ] && ok "installed_binary_exists" || bad "installed_binary_exists"
if "$XRAY" run -test -config "$CONFIG" >"$EVID/xray-test-install.log" 2>&1; then ok "xray_config_valid"; else bad "xray_config_valid"; fi
if systemctl is-active --quiet xray; then ok "xray_service_active"; else bad "xray_service_active"; fi
if systemctl is-enabled --quiet xray; then ok "xray_service_enabled"; else bad "xray_service_enabled"; fi
if ss -ltn 2>/dev/null | grep -q ":$PORT "; then ok "port_${PORT}_listening"; else bad "port_${PORT}_listening"; fi
if pgrep -f "/usr/local/bin/xray run" >/dev/null 2>&1; then ok "xray_process_running"; else bad "xray_process_running"; fi
CONFIG_SHA_INSTALL=$(sha "$CONFIG")
log "install_config_sha256=$CONFIG_SHA_INSTALL"
cp "$CONFIG" "$EVID/config-install.json"

log "--- upgrade/reinstall (--keep-config)"
run_cmd upgrade 0 "$BIN" xray install --binary "$XRAY" --mode reality \
  --domain example.com --target www.example.com:443 --port "$PORT" \
  --uuid "$UUID" --private-key "$PRIV" --short-id abcd1234 --keep-config --container --json
cp "$EVID/upgrade.out" "$EVID/upgrade.json"
expect_got=$(json_get "$EVID/upgrade.json" "serviceActive")
[ "$expect_got" = "active" ] && ok "upgrade_serviceActive=active" || bad "upgrade_serviceActive=$expect_got"
CONFIG_SHA_UPGRADE=$(sha "$CONFIG")
if [ "$CONFIG_SHA_UPGRADE" = "$CONFIG_SHA_INSTALL" ]; then ok "upgrade_kept_config_bytes"; else bad "upgrade_kept_config_bytes ($CONFIG_SHA_INSTALL -> $CONFIG_SHA_UPGRADE)"; fi
if "$XRAY" run -test -config "$CONFIG" >"$EVID/xray-test-upgrade.log" 2>&1; then ok "upgrade_config_valid"; else bad "upgrade_config_valid"; fi
if systemctl is-active --quiet xray; then ok "upgrade_service_active"; else bad "upgrade_service_active"; fi
# Idempotent second keep-config run.
run_cmd upgrade-repeat 0 "$BIN" xray install --binary "$XRAY" --mode reality \
  --domain example.com --target www.example.com:443 --port "$PORT" \
  --uuid "$UUID" --private-key "$PRIV" --short-id abcd1234 --keep-config --container --json
if [ "$(sha "$CONFIG")" = "$CONFIG_SHA_INSTALL" ]; then ok "upgrade_repeat_stable_config"; else bad "upgrade_repeat_stable_config"; fi

log "--- uninstall (--purge)"
run_cmd uninstall 0 "$BIN" xray uninstall --purge --container --json
cp "$EVID/uninstall.out" "$EVID/uninstall.json"
sleep 1
if systemctl is-active --quiet xray 2>/dev/null; then bad "uninstall_service_stopped"; else ok "uninstall_service_stopped"; fi
if [ -e "$UNIT" ]; then bad "uninstall_unit_removed"; else ok "uninstall_unit_removed"; fi
if [ -e "$CONFIG" ]; then bad "uninstall_config_removed"; else ok "uninstall_config_removed"; fi
if [ -e "$INSTALLED_BIN" ]; then bad "uninstall_binary_removed"; else ok "uninstall_binary_removed"; fi
if ss -ltn 2>/dev/null | grep -q ":$PORT "; then bad "uninstall_port_closed"; else ok "uninstall_port_closed"; fi
run_cmd uninstall-repeat 0 "$BIN" xray uninstall --purge --container --json

python3 - "$EVID" "$PASS" "$FAIL" <<'PY'
import json, pathlib, sys
ev = pathlib.Path(sys.argv[1]); passed, failed = int(sys.argv[2]), int(sys.argv[3])
def load(name):
    try: return json.loads((ev / name).read_text())
    except Exception: return {}
summary = {
  "gate": "P1-02",
  "environment": "Ubuntu 24.04 container with real systemd (Docker in QEMU VM)",
  "result": "FAIL" if failed else "PASS",
  "checks": {"passed": passed, "failed": failed},
  "os_release": (ev / "os-release.txt").read_text().strip().splitlines()[:4],
  "binary_version": (ev / "binary-version.txt").read_text().strip(),
  "install": load("install.json"),
  "upgrade": load("upgrade.json"),
  "uninstall": load("uninstall.json"),
  "config_bytes_kept_on_upgrade": (ev / "run.log").read_text().count("PASS upgrade_kept_config_bytes") == 1,
}
(ev / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
print(json.dumps(summary, indent=2, sort_keys=True))
PY

log "finished=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
if [ "$FAIL" -ne 0 ]; then log "result=FAIL passed=$PASS failed=$FAIL"; exit 1; fi
log "result=PASS passed=$PASS failed=$FAIL"
exit 0
