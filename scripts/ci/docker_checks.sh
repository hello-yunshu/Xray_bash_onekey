#!/usr/bin/env bash
# Runs on a GitHub ubuntu-24.04 runner (Docker available).
# Verifies R01 image build/layout, R02 entrypoint + systemd-free Go container
# lifecycle (up/down/status, idempotency, Go supervisor restart, stop cleanup), and
# R03 docker-compose definition + real `docker compose up`.
set -euo pipefail

repo=${1:?usage: docker_checks.sh <repo-dir> [image-tag]}
image=${2:-idleleo-audit:audit}

assert() { local d=$1; shift; if "$@"; then echo "PASS $d"; else echo "FAIL $d: $*" >&2; exit 1; fi; }
log() { echo "==== $*"; }

cleanup() {
    set +e
    docker compose -p audit-compose -f "$repo/docker-compose.yml" down -v >/dev/null 2>&1
    docker rm -f audit-docker audit-docker-entry audit-docker-default audit-docker-cmd >/dev/null 2>&1
    docker volume rm audit-conf audit-cert audit-info audit-v1 audit-acme audit-alerts audit-schedule audit-backup audit-state audit-logs audit-acmesh >/dev/null 2>&1
    rm -rf /tmp/audit-docker
}
trap cleanup EXIT

cd "$repo"
mkdir -p /tmp/audit-docker
docker version --format '{{.Server.Version}}'
docker compose version

# ---------------------------------------------------------------------------
# R01: image build and static/runtime layout assertions
# ---------------------------------------------------------------------------
log "R01 build"
docker build -f docker/Dockerfile -t "$image" . 2>&1 | tee /tmp/audit-docker/build.log

IMAGE_JSON=$(docker image inspect "$image")
python3 - "$IMAGE_JSON" <<'PY'
import json, sys
cfg = json.loads(sys.argv[1])[0]["Config"]
assert cfg.get("Entrypoint") == ["/docker-entrypoint.sh"], cfg.get("Entrypoint")
assert cfg.get("Cmd") == ["idleleo"], cfg.get("Cmd")
assert cfg.get("Healthcheck", {}).get("Test"), cfg.get("Healthcheck")
ports = cfg.get("ExposedPorts") or {}
assert "443/tcp" in ports and "80/tcp" in ports, ports
vols = set(cfg.get("Volumes") or {})
expected = {"/etc/idleleo/conf", "/etc/idleleo/cert", "/etc/idleleo/info",
            "/var/log/xray", "/root/.acme.sh", "/etc/idleleo/v1",
            "/etc/idleleo/acme", "/etc/idleleo/alerts",
            "/etc/idleleo/schedule", "/etc/idleleo/backup", "/var/lib/idleleo"}
missing = expected - vols
assert not missing, ("missing image VOLUME entries", missing, sorted(vols))
PY
echo "PASS R01 image entrypoint/cmd/healthcheck/ports/volume metadata"

docker run --rm --entrypoint /bin/bash "$image" -c '
set -euo pipefail
trap "echo LAYOUT_FAIL line \$LINENO" ERR
/opt/idleleo/bin/idleleo --lang en --version | grep -q .
/usr/local/bin/xray version | head -n 1
/usr/local/nginx/sbin/nginx -v
test -f /etc/idleleo_build_versions
grep -Eq "^XRAY_VERSION=[0-9]" /etc/idleleo_build_versions
grep -Eq "^NGINX_BUILD_VERSION=[0-9]" /etc/idleleo_build_versions
grep -Eq "^XRAY_INSTALLER_REF=[0-9a-f]{40}$" /etc/idleleo_build_versions
grep -Eq "^XRAY_INSTALLER_SHA256=[0-9a-f]{64}$" /etc/idleleo_build_versions
test ! -e /etc/idleleo/install.sh
test ! -e /etc/idleleo/scripts
test ! -e /usr/bin/idleleo
test -x /usr/local/bin/systemctl
test "$(readlink /usr/local/etc/xray/config.json)" = /etc/idleleo/conf/xray/config.json
test -L /usr/local/share/xray
test "$(readlink /usr/local/share/xray)" = /etc/idleleo/share/xray
test -f /usr/local/share/xray/geoip.dat
test -f /usr/local/share/xray/geosite.dat
test -x /docker-entrypoint.sh
for d in conf cert info logs tmp v1 acme alerts schedule backup; do
    test -d "/etc/idleleo/$d" || { echo "missing /etc/idleleo/$d"; exit 1; }
done
test -d /var/lib/idleleo
test -d /var/log/xray
test -d /root/.acme.sh
echo IMAGE_LAYOUT_OK
' 2>&1 | tee /tmp/audit-docker/layout.log
grep -q IMAGE_LAYOUT_OK /tmp/audit-docker/layout.log
echo "PASS R01 image runtime layout, versions metadata, symlinks and state directories"

# ---------------------------------------------------------------------------
# R02: entrypoint modes and systemd-free Go container lifecycle
# ---------------------------------------------------------------------------
log "R02 status before configuration"
VOLARGS=(-v audit-conf:/etc/idleleo/conf -v audit-cert:/etc/idleleo/cert -v audit-info:/etc/idleleo/info
    -v audit-v1:/etc/idleleo/v1 -v audit-acme:/etc/idleleo/acme -v audit-alerts:/etc/idleleo/alerts
    -v audit-schedule:/etc/idleleo/schedule -v audit-backup:/etc/idleleo/backup
    -v audit-state:/var/lib/idleleo -v audit-logs:/var/log/xray -v audit-acmesh:/root/.acme.sh)
docker run -d --name audit-docker --cap-add NET_ADMIN -p 18444:18444 "${VOLARGS[@]}" \
    --entrypoint /bin/bash "$image" -c 'sleep infinity' >/dev/null

STATUS0=$(docker exec audit-docker /opt/idleleo/bin/idleleo --root / --lang en --json container status)
echo "$STATUS0"
python3 - "$STATUS0" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d.get("mode") == "direct", d
assert d.get("inContainer") is True, d
assert d.get("xray", {}).get("config") is False, d
assert d.get("xray", {}).get("alive") is False, d
PY
echo "PASS R02 container status reports direct mode, in-container, no config yet"

log "R02 install direct reality inside image"
docker exec -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY audit-docker \
    /opt/idleleo/bin/idleleo --root / --lang en --json xray install \
    --mode reality --domain example.com --port 18444 --listen 0.0.0.0 \
    --binary /usr/local/bin/xray --no-service --container \
    > /tmp/audit-docker/install.json 2> /tmp/audit-docker/install.err
cat /tmp/audit-docker/install.json
python3 - /tmp/audit-docker/install.json <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d.get("ok") is not False, d
PY
docker exec audit-docker test -f /etc/idleleo/conf/xray/config.json
docker exec audit-docker test -f /etc/idleleo/v1/metadata.json
docker exec audit-docker /usr/local/bin/xray run -test -config /etc/idleleo/conf/xray/config.json >/tmp/audit-docker/xray-test.log 2>&1
assert "installed config passes xray -test" grep -q 'Configuration OK' /tmp/audit-docker/xray-test.log

log "R02 write gate refuses missing acknowledgement"
if docker exec audit-docker /opt/idleleo/bin/idleleo --root / --lang en --json container up --container >/tmp/audit-docker/gate.out 2>/tmp/audit-docker/gate.err; then
    echo "FAIL container up succeeded without IDLELEO_ALLOW_SYSTEM_WRITES" >&2
    exit 1
fi
grep -q 'IDLELEO_ALLOW_SYSTEM_WRITES' /tmp/audit-docker/gate.err
echo "PASS R02 container write gate refuses missing env acknowledgement"

log "R02 container up / status / idempotent up / down"
UP1=$(docker exec -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY audit-docker \
    /opt/idleleo/bin/idleleo --root / --lang en --json container up --container)
echo "$UP1"
python3 - "$UP1" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d.get("mode") == "direct" and d.get("dryRun") is False, d
assert "xray" in d.get("started", []), d
assert d.get("pids", {}).get("xray", 0) > 0, d
PY
sleep 0.5
PORT_OK=0
for i in $(seq 1 10); do
    if docker exec audit-docker bash -c 'exec 3<>/dev/tcp/127.0.0.1/18444' 2>/dev/null; then PORT_OK=1; break; fi
    sleep 0.5
done
[ "$PORT_OK" = "1" ]
echo "PASS R02 container up started xray and reserved port 18444 accepts TCP"

STATUS1=$(docker exec audit-docker /opt/idleleo/bin/idleleo --root / --lang en --json container status)
echo "$STATUS1"
python3 - "$STATUS1" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["xray"]["alive"] is True and d["xray"]["pid"] > 0 and d["xray"]["config"] is True, d["xray"]
assert d["xray"]["source"] == "direct", d["xray"]
PY
PID1=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["xray"]["pid"])' <<<"$STATUS1")

UP2=$(docker exec -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY audit-docker \
    /opt/idleleo/bin/idleleo --root / --lang en --json container up --container)
echo "$UP2"
python3 - "$UP2" "$PID1" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert "xray" in d.get("skipped", []), d
assert d.get("started", []) == [], d
assert d.get("pids", {}).get("xray") == int(sys.argv[2]), d
PY
echo "PASS R02 second container up is idempotent and keeps the same pid"

DOWN1=$(docker exec -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY audit-docker \
    /opt/idleleo/bin/idleleo --root / --lang en --json container down --container)
echo "$DOWN1"
python3 - "$DOWN1" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert "xray" in d.get("stopped", []), d
PY
STATUS2=$(docker exec audit-docker /opt/idleleo/bin/idleleo --root / --lang en --json container status)
python3 - "$STATUS2" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["xray"]["alive"] is False, d["xray"]
PY
DOWN2=$(docker exec -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY audit-docker \
    /opt/idleleo/bin/idleleo --root / --lang en --json container down --container)
echo "$DOWN2"
python3 - "$DOWN2" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d.get("stopped", []) == [], d
PY
echo "PASS R02 container down stops xray and is idempotent"

# ---------------------------------------------------------------------------
# R02 entrypoint: Go supervisor boots managed services, restarts a killed
# service, SIGTERM stops cleanly; arbitrary command is exec'd.
# ---------------------------------------------------------------------------
log "R02 entrypoint start mode + Go supervisor restart + graceful stop"
docker rm -f audit-docker >/dev/null
docker run -d --name audit-docker-entry --cap-add NET_ADMIN -p 18444:18444 "${VOLARGS[@]}" \
    "$image" start >/dev/null
WAITED=0
for i in $(seq 1 30); do
    docker logs audit-docker-entry > /tmp/audit-docker/entry-start.log 2>&1 || true
    if grep -q 'container supervisor: services started' /tmp/audit-docker/entry-start.log; then WAITED=1; break; fi
    sleep 1
done
cat /tmp/audit-docker/entry-start.log || true
[ "$WAITED" = "1" ]
cat /tmp/audit-docker/entry-start.log
grep -q 'container supervisor: services started' /tmp/audit-docker/entry-start.log
assert "entrypoint started xray from persisted config" bash -c '
for i in $(seq 1 15); do
  if docker exec audit-docker-entry /opt/idleleo/bin/idleleo --root / --lang en --json container status | grep -q "\"alive\": true"; then exit 0; fi
  sleep 0.5
done
exit 1'
echo "PASS R02 entrypoint start mode auto-started xray via Go container mode"

log "R02 supervisor restart after killing xray"
docker exec audit-docker-entry pkill -9 -f '/usr/local/bin/xray run' || true
RESTARTED=0
for i in $(seq 1 50); do
    docker logs audit-docker-entry > /tmp/audit-docker/entry-watchdog.log 2>&1 || true
    if grep -q 'container supervisor: restarting drifted services' /tmp/audit-docker/entry-watchdog.log; then RESTARTED=1; break; fi
    sleep 1
done
[ "$RESTARTED" = "1" ]
ALIVE=0
for i in $(seq 1 15); do
    docker exec audit-docker-entry /opt/idleleo/bin/idleleo --root / --lang en --json container status > /tmp/audit-docker/status-after-watchdog.json 2>/dev/null || true
    if grep -q '"alive": true' /tmp/audit-docker/status-after-watchdog.json; then ALIVE=1; break; fi
    sleep 0.5
done
[ "$ALIVE" = "1" ]
echo "PASS R02 supervisor noticed dead xray and restarted it"

docker stop -t 45 audit-docker-entry >/dev/null
docker logs audit-docker-entry > /tmp/audit-docker/entry-stop.log 2>&1 || true
grep -q 'container supervisor: stopping services' /tmp/audit-docker/entry-stop.log
grep -q 'container supervisor: services stopped' /tmp/audit-docker/entry-stop.log
echo "PASS R02 SIGTERM stopped managed services cleanly"

log "R02 entrypoint arbitrary command passthrough"
CMD_OUT=$(docker run --rm --entrypoint /docker-entrypoint.sh "$image" /opt/idleleo/bin/idleleo --lang en --version 2>&1)
echo "$CMD_OUT"
grep -Eq 'idleleo|version' <<<"$CMD_OUT"
echo "PASS R02 entrypoint exec passthrough"

log "R02 default idleleo mode with no config stays Go-supervised without legacy installer"
docker run -d --name audit-docker-default -i "$image" >/dev/null
WAITED=0
for i in $(seq 1 20); do
    docker logs audit-docker-default > /tmp/audit-docker/entry-default.log 2>&1 || true
    if grep -q 'container supervisor: services started' /tmp/audit-docker/entry-default.log; then WAITED=1; break; fi
    sleep 1
done
cat /tmp/audit-docker/entry-default.log
[ "$WAITED" = "1" ]
docker exec audit-docker-default /opt/idleleo/bin/idleleo --root / --lang en --json container status | grep -q '"inContainer": true'
docker rm -f audit-docker-default >/dev/null
echo "PASS R02 default idleleo entrypoint runs Go supervisor on empty conf"

# ---------------------------------------------------------------------------
# R03: docker-compose definition and real compose up
# ---------------------------------------------------------------------------
log "R03 docker compose config and up"
docker compose -f docker-compose.yml config --format json > /tmp/audit-docker/compose.json
python3 - /tmp/audit-docker/compose.json <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1]))
svc = cfg["services"]["xray-onekey"]
assert svc["build"].get("context"), svc["build"]
assert svc["build"]["dockerfile"] == "docker/Dockerfile", svc["build"]
assert svc["network_mode"] == "host", svc.get("network_mode")
assert svc["cap_add"] == ["NET_ADMIN"], svc.get("cap_add")
assert "TZ=Asia/Shanghai" in svc.get("environment", {}).values() or svc.get("environment", {}).get("TZ") == "Asia/Shanghai", svc.get("environment")
targets = {v["target"] for v in svc.get("volumes", [])}
expected = {"/etc/idleleo/conf", "/etc/idleleo/cert", "/etc/idleleo/info",
            "/var/log/xray", "/root/.acme.sh", "/etc/idleleo/v1",
            "/etc/idleleo/acme", "/etc/idleleo/alerts",
            "/etc/idleleo/schedule", "/etc/idleleo/backup", "/var/lib/idleleo"}
missing = expected - targets
assert not missing, ("missing compose volume targets", missing, sorted(targets))
assert svc["logging"]["options"]["max-size"] == "10m", svc["logging"]
assert svc["logging"]["options"]["max-file"] == "3", svc["logging"]
limits = svc["deploy"]["resources"]["limits"]
assert float(limits["cpus"]) == 2.0, limits
assert str(limits["memory"]) in ("512M", "512m", "536870912"), limits
assert svc.get("stdin_open") is True and svc.get("tty") is True, svc
PY
echo "PASS R03 compose config: host network, NET_ADMIN, TZ, volumes, limits, logging, tty"

docker rm -f xray-onekey >/dev/null 2>&1 || true
docker compose -p audit-compose -f docker-compose.yml up -d --build >/tmp/audit-docker/compose-up.log 2>&1
docker compose -p audit-compose -f docker-compose.yml ps
HEALTH=""
for i in $(seq 1 60); do
    STATE=$(docker inspect -f '{{.State.Status}}' xray-onekey 2>/dev/null || true)
    HEALTH=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{end}}' xray-onekey 2>/dev/null || true)
    if [ "$STATE" = "running" ] && [ "$HEALTH" = "healthy" ]; then break; fi
    sleep 1
done
echo "compose container state=$STATE health=$HEALTH"
[ "$STATE" = "running" ]
[ "$HEALTH" = "healthy" ]
docker inspect xray-onekey > /tmp/audit-docker/compose-inspect.json
python3 - /tmp/audit-docker/compose-inspect.json <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))[0]
hc = d["HostConfig"]
assert hc["NetworkMode"] == "host", hc["NetworkMode"]
caps = set(hc.get("CapAdd", []))
assert caps & {"NET_ADMIN", "CAP_NET_ADMIN"}, hc.get("CapAdd")
assert hc.get("Memory") == 512 * 1024 * 1024, hc.get("Memory")
assert hc.get("NanoCpus") == 2_000_000_000, hc.get("NanoCpus")
assert hc.get("LogConfig", {}).get("Config", {}).get("max-size") == "10m", hc.get("LogConfig")
assert hc.get("LogConfig", {}).get("Config", {}).get("max-file") == "3", hc.get("LogConfig")
mounts = {m["Destination"] for m in d.get("Mounts", [])}
for want in ("/etc/idleleo/conf", "/etc/idleleo/cert", "/etc/idleleo/info",
             "/var/log/xray", "/root/.acme.sh", "/etc/idleleo/v1",
             "/etc/idleleo/acme", "/etc/idleleo/alerts",
             "/etc/idleleo/schedule", "/etc/idleleo/backup", "/var/lib/idleleo"):
    assert want in mounts, (want, sorted(mounts))
assert d["State"]["Running"] is True, d["State"]
assert d["State"]["Health"]["Status"] == "healthy", d["State"].get("Health")
PY
echo "PASS R03 compose container running healthy with host network, NET_ADMIN, limits, volumes"
docker compose -p audit-compose -f docker-compose.yml down -v >/tmp/audit-docker/compose-down.log 2>&1
! docker inspect xray-onekey >/dev/null 2>&1
echo "PASS R03 compose down removed container and named volumes"
echo "ALL_DOCKER_CHECKS_PASSED"
