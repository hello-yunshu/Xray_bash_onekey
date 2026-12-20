#!/usr/bin/env bash
# P1-15: build/run acceptance for the real product image (docker/Dockerfile).
# Runs on a Docker host (the QEMU VM in this environment). It starts the image
# entrypoint in daemon mode, then drives the Go manager inside the container:
# container up -> install (Reality, --no-service) -> start -> keep-config
# upgrade -> restart via entrypoint (`start`) -> uninstall -> container down.
set -uo pipefail

EVIDENCE=${1:?usage: run_docker_product_cycle.sh <evidence-dir>}
IMAGE=${IMAGE:-idleleo-product:p1}
NAME=${NAME:-idleleo-product-cycle}
PORT=${PORT:-18444}
mkdir -p "$EVIDENCE"
GO=/opt/idleleo/bin/idleleo
XRAY=/usr/local/bin/xray
CONFIG=/etc/idleleo/conf/xray/config.json

PASS=0
FAIL=0
log() { printf '%s\n' "$*" | tee -a "$EVIDENCE/run.log"; }
ok() { PASS=$((PASS + 1)); log "PASS $*"; }
bad() { FAIL=$((FAIL + 1)); log "FAIL $*"; }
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
dexec() { docker exec -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY "$NAME" "$@"; }
run_step() { # run_step <label> <expected-rc> <docker exec cmd...>
  local label=$1 expect=$2; shift 2
  local rc=0
  dexec "$@" >"$EVIDENCE/$label.out" 2>"$EVIDENCE/$label.err" || rc=$?
  echo "$rc" >"$EVIDENCE/$label.rc"
  if [ "$rc" = "$expect" ]; then ok "$label rc=$rc"; else bad "$label rc=$rc expected=$expect ($(head -c 220 "$EVIDENCE/$label.err"))"; fi
}
port_open() {
  # docker exec needs -i for stdin scripts; pass the probe with -c instead.
  docker exec "$NAME" python3 -c "
import socket,sys
s=socket.socket(); s.settimeout(1)
try: s.connect(('127.0.0.1',$PORT)); sys.exit(0)
except OSError: sys.exit(1)
finally: s.close()"
}
wait_port_closed() {
  for _ in $(seq 1 20); do
    if ! port_open; then return 0; fi
    sleep 0.5
  done
  return 1
}

cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

log "--- building metadata"
docker image inspect "$IMAGE" >"$EVIDENCE/image-inspect.json" 2>"$EVIDENCE/image-inspect.err" || { bad "image_present"; exit 1; }
ok "image_present"
python3 - "$EVIDENCE/image-inspect.json" >"$EVIDENCE/image-summary.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))[0]
print(json.dumps({"id": d.get("Id"), "size": d.get("Size"), "created": d.get("Created"),
                  "os": d.get("Os"), "architecture": d.get("Architecture"),
                  "entrypoint": d.get("Config",{}).get("Entrypoint"), "cmd": d.get("Config",{}).get("Cmd")}, indent=2, sort_keys=True))
PY

log "--- starting product entrypoint (daemon mode: start)"
cleanup
docker run -d --name "$NAME" --network host "$IMAGE" start >"$EVIDENCE/docker-run.log" 2>&1 || true
sleep 3
if [ "$(docker inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null)" = "true" ]; then ok "container_running"; else bad "container_running"; fi
docker exec "$NAME" cat /etc/os-release >"$EVIDENCE/os-release.txt" 2>&1
if grep -q "Debian GNU/Linux 12" "$EVIDENCE/os-release.txt"; then ok "image_os_debian12"; else bad "image_os_debian12"; fi
docker exec "$NAME" "$GO" --version >"$EVIDENCE/go-version.txt" 2>&1
if grep -q "0.2.0-phase04" "$EVIDENCE/go-version.txt"; then ok "go_binary_in_image"; else bad "go_binary_in_image"; fi
for path in /usr/local/bin/xray /usr/local/nginx/sbin/nginx /etc/idleleo/install.sh /docker-entrypoint.sh; do
  if docker exec "$NAME" test -e "$path"; then ok "image_path_$path"; else bad "image_path_$path"; fi
done
if docker exec "$NAME" test -L /usr/bin/idleleo; then ok "bash_symlink_present"; else bad "bash_symlink_present"; fi

log "--- install inside the real container (--no-service, Go container mode)"
run_step health_before 0 "$GO" container status --json
cp "$EVIDENCE/health_before.out" "$EVIDENCE/container-status-before.json"
run_step install 0 "$GO" xray install --binary "$XRAY" --mode reality \
  --domain example.com --target www.example.com:443 --port "$PORT" \
  --no-service --container --json
cp "$EVIDENCE/install.out" "$EVIDENCE/install.json"
if [ "$(json_get "$EVIDENCE/install.json" serviceActive)" = "active" ]; then
  # With --no-service the install report may not claim active; validate the
  # essentials instead.
  log "install report serviceActive=$(json_get "$EVIDENCE/install.json" serviceActive)"
fi
if docker exec "$NAME" test -f "$CONFIG"; then ok "install_config_exists"; else bad "install_config_exists"; fi
if docker exec "$NAME" "$XRAY" run -test -config "$CONFIG" >"$EVIDENCE/xray-test-install.log" 2>&1; then ok "install_config_valid"; else bad "install_config_valid"; fi
CONFIG_SHA_INSTALL=$(docker exec "$NAME" sha256sum "$CONFIG" | awk '{print $1}')
log "install_config_sha256=$CONFIG_SHA_INSTALL"
docker exec "$NAME" cat "$CONFIG" >"$EVIDENCE/config-install.json" 2>/dev/null || true

log "--- start services with Go container manager"
run_step container_up 0 "$GO" container up --container
sleep 2
run_step status_after_up 0 "$GO" container status --json
cp "$EVIDENCE/status_after_up.out" "$EVIDENCE/container-status-up.json"
if [ "$(json_get "$EVIDENCE/container-status-up.json" xray.alive)" = "true" ]; then ok "xray_alive_after_up"; else bad "xray_alive_after_up"; fi
if port_open; then ok "port_${PORT}_listening"; else bad "port_${PORT}_listening"; fi
run_step container_up_repeat 0 "$GO" container up --container
sleep 1
run_step status_after_up_repeat 0 "$GO" container status --json
cp "$EVIDENCE/status_after_up_repeat.out" "$EVIDENCE/container-status-up-repeat.json"
if [ "$(json_get "$EVIDENCE/container-status-up-repeat.json" xray.alive)" = "true" ]; then ok "container_up_idempotent"; else bad "container_up_idempotent"; fi

log "--- upgrade/reinstall (--keep-config)"
run_step upgrade 0 "$GO" xray install --binary "$XRAY" --mode reality \
  --domain example.com --target www.example.com:443 --port "$PORT" \
  --keep-config --no-service --container --json
cp "$EVIDENCE/upgrade.out" "$EVIDENCE/upgrade.json"
CONFIG_SHA_UPGRADE=$(docker exec "$NAME" sha256sum "$CONFIG" | awk '{print $1}')
if [ "$CONFIG_SHA_UPGRADE" = "$CONFIG_SHA_INSTALL" ]; then ok "upgrade_kept_config_bytes"; else bad "upgrade_kept_config_bytes ($CONFIG_SHA_INSTALL -> $CONFIG_SHA_UPGRADE)"; fi
if docker exec "$NAME" "$XRAY" run -test -config "$CONFIG" >"$EVIDENCE/xray-test-upgrade.log" 2>&1; then ok "upgrade_config_valid"; else bad "upgrade_config_valid"; fi

log "--- restart container through the entrypoint (start) and verify autostart"
docker restart "$NAME" >/dev/null 2>&1
sleep 4
if [ "$(docker inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null)" = "true" ]; then ok "container_restarted"; else bad "container_restarted"; fi
run_step status_after_restart 0 "$GO" container status --json
cp "$EVIDENCE/status_after_restart.out" "$EVIDENCE/container-status-restart.json"
if [ "$(json_get "$EVIDENCE/container-status-restart.json" xray.alive)" = "true" ]; then ok "entrypoint_started_xray"; else bad "entrypoint_started_xray"; fi
if port_open; then ok "port_${PORT}_listening_after_restart"; else bad "port_${PORT}_listening_after_restart"; fi

log "--- uninstall (--purge) + container down"
run_step uninstall 0 "$GO" xray uninstall --purge --container --json
cp "$EVIDENCE/uninstall.out" "$EVIDENCE/uninstall.json"
if [ "$(json_get "$EVIDENCE/uninstall.json" serviceStopped)" = "true" ]; then ok "uninstall_stopped_container_runtime"; else bad "uninstall_stopped_container_runtime"; fi
if grep -q "xray service stop failed" "$EVIDENCE/uninstall.out"; then bad "uninstall_no_systemd_shim_warning"; else ok "uninstall_no_systemd_shim_warning"; fi
if wait_port_closed; then ok "port_${PORT}_closed_after_uninstall"; else bad "port_${PORT}_closed_after_uninstall"; fi
run_step container_down 0 "$GO" container down --container
run_step container_down_repeat 0 "$GO" container down --container
sleep 1
run_step status_after_down 0 "$GO" container status --json
cp "$EVIDENCE/status_after_down.out" "$EVIDENCE/container-status-down.json"
if [ "$(json_get "$EVIDENCE/container-status-down.json" xray.alive)" = "false" ]; then ok "xray_stopped_after_uninstall"; else bad "xray_stopped_after_uninstall"; fi
if wait_port_closed; then ok "port_${PORT}_closed"; else bad "port_${PORT}_closed"; fi
if docker exec "$NAME" test -e "$CONFIG"; then bad "uninstall_config_removed"; else ok "uninstall_config_removed"; fi
run_step uninstall_repeat 0 "$GO" xray uninstall --purge --container --json

docker logs "$NAME" >"$EVIDENCE/container.log" 2>&1 || true
if grep -q "Starting managed services (Go container mode)" "$EVIDENCE/container.log"; then ok "entrypoint_go_container_mode"; else log "note: entrypoint log marker not observed in container.log"; fi

python3 - "$EVIDENCE" "$PASS" "$FAIL" <<'PY'
import json, pathlib, sys
ev = pathlib.Path(sys.argv[1]); passed, failed = int(sys.argv[2]), int(sys.argv[3])
def load(name):
    try: return json.loads((ev/name).read_text())
    except Exception: return {}
summary = {
  "gate": "P1-15",
  "environment": "Real product image built from docker/Dockerfile and run in Docker (QEMU VM)",
  "result": "FAIL" if failed else "PASS",
  "checks": {"passed": passed, "failed": failed},
  "image": load("image-summary.json"),
  "os_release": (ev/"os-release.txt").read_text().strip().splitlines()[:3],
  "binary_version": (ev/"go-version.txt").read_text().strip(),
  "container_status": {
    "before": load("container-status-before.json"),
    "after_up": load("container-status-up.json"),
    "after_restart": load("container-status-restart.json"),
    "after_down": load("container-status-down.json"),
  },
  "install": load("install.json"),
  "upgrade": load("upgrade.json"),
  "uninstall": load("uninstall.json"),
  "config_bytes_kept_on_upgrade": "PASS upgrade_kept_config_bytes" in (ev/"run.log").read_text(),
}
(ev/"summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
print(json.dumps(summary, indent=2, sort_keys=True))
PY

log "finished=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
if [ "$FAIL" -ne 0 ]; then log "result=FAIL passed=$PASS failed=$FAIL"; exit 1; fi
log "result=PASS passed=$PASS failed=$FAIL"
exit 0
