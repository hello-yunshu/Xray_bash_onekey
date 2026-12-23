#!/usr/bin/env bash
# Two-container relay verification on a GitHub ubuntu-24.04 runner:
#   origin container: real nginx serving primary (9001) and standby (9002)
#   relay container : systemd + idleleo-managed nginx stream relay (18443)
# Verifies forwarding, primary/standby switch, doctor abnormal-node hint,
# and persistence across a full container restart (systemd auto-start).
set -euo pipefail

idleleo=${1:?usage: relay_checks.sh <idleleo-bin>}
xray_bin=${2:?usage: relay_checks.sh <idleleo-bin> <xray-bin>}
repo=${3:?usage: relay_checks.sh <idleleo-bin> <xray-bin> <repo-dir>}

assert() { local d=$1; shift; if "$@"; then echo "PASS $d"; else echo "FAIL $d: $*" >&2; exit 1; fi; }
wait_systemd() { # container
    for _ in $(seq 1 60); do
        state=$(docker exec "$1" systemctl is-system-running 2>/dev/null || true)
        case "$state" in running|degraded) return 0 ;; esac
        sleep 1
    done
    echo "systemd did not become ready in $1" >&2
    docker logs "$1" >&2 || true
    return 1
}
pipe_direct() { # cmd string; echoes status of last pipeline element via pipefail
    docker exec "$@" 2>&1
}

WORK=$(mktemp -d)
cat > "$WORK/Dockerfile" <<'EOF'
FROM ubuntu:noble-20261214
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    systemd systemd-sysv dbus nginx libnginx-mod-stream logrotate curl openssl \
    ca-certificates iproute2 procps python3 \
    && rm -f /etc/systemd/system/multi-user.target.wants/nginx.service \
    && rm -rf /var/lib/apt/lists/*
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
EOF
docker build -t audit-relay-node:local "$WORK"
docker network create audit-relay-net

# ---------------------------------------------------------------------------
# Origin container: real nginx primary/standby HTTP endpoints.
# ---------------------------------------------------------------------------
docker run -d --name audit-origin --hostname origin \
    --privileged --cgroupns=host --network audit-relay-net --network-alias origin \
    -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock \
    audit-relay-node:local
wait_systemd audit-origin
docker exec audit-origin bash -c 'cat > /etc/nginx/conf.d/zz-audit-origin.conf <<EOF
server {
    listen 9001;
    location / { default_type text/plain; return 200 "origin-primary"; }
}
server {
    listen 9002;
    location / { default_type text/plain; return 200 "origin-standby"; }
}
EOF
nginx -t && systemctl enable nginx && systemctl restart nginx'
assert "origin nginx active" bash -c '[ "$(docker exec audit-origin systemctl is-active nginx)" = active ]'
wait_origin() { # port pattern
    for _ in $(seq 1 40); do
        if docker exec audit-origin curl -fsS --max-time 2 "http://127.0.0.1:$1/" 2>/dev/null | grep -q "$2"; then
            return 0
        fi
        sleep 0.25
    done
    echo "origin endpoint :$1 did not serve $2" >&2
    docker exec audit-origin ss -ltnp >&2 || true
    docker exec audit-origin nginx -T >&2 || true
    docker exec audit-origin tail -n 100 /var/log/nginx/error.log >&2 || true
    return 1
}
wait_origin 9001 origin-primary
wait_origin 9002 origin-standby
echo "PASS origin primary/standby endpoints serve distinct bodies"

# ---------------------------------------------------------------------------
# Relay container: managed nginx stream relay installed with systemd.
# ---------------------------------------------------------------------------
docker run -d --name audit-relay --hostname relay -p 18443:18443 \
    --privileged --cgroupns=host --network audit-relay-net --network-alias relay \
    -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock \
    audit-relay-node:local
wait_systemd audit-relay
docker exec audit-relay mkdir -p /opt/audit
docker cp "$idleleo" audit-relay:/opt/audit/idleleo
docker cp "$xray_bin" audit-relay:/opt/audit/xray
docker cp "$repo/scripts/ci" audit-relay:/opt/audit/ci
docker exec audit-relay bash /opt/audit/ci/build_nginx_cache.sh /opt/audit/nginx-cache /usr/sbin/nginx
# Distro nginx has /run/nginx.pid compiled in while the managed unit runs
# `nginx -s reload` without -c; redirect that default pid lookup to the managed pid.
docker exec audit-relay ln -sfn /usr/local/nginx/logs/nginx.pid /run/nginx.pid
docker exec -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY \
    -e IDLELEO_NGINX_CACHE=/opt/audit/nginx-cache \
    -e IDLELEO_RELEASE_PUBKEY_FILE=/opt/audit/nginx-cache/manifest-test.pub.pem \
    -e IDLELEO_ALLOW_TEST_PUBKEY=1 audit-relay bash -c \
    'install -m 0755 /opt/audit/idleleo /usr/bin/idleleo && /usr/bin/idleleo --root / --json --lang en xray install --role relay --target origin:9001 --listen 0.0.0.0 --listen-port 18443 --container' \
    > /tmp/relay-install.json
cat /tmp/relay-install.json
python3 - /tmp/relay-install.json <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d.get("nginxVerified") is True, d
PY
assert "relay nginx.service enabled" bash -c '[ "$(docker exec audit-relay systemctl is-enabled nginx.service)" = enabled ]'
assert "relay nginx.service active" bash -c '[ "$(docker exec audit-relay systemctl is-active nginx.service)" = active ]'
docker exec audit-relay grep -q 'proxy_pass origin:9001' /etc/idleleo/conf/nginx/relay-stream.conf
echo "PASS relay installed with systemd service and stream fragment"

RELAY_ENV="IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY"
relay_json() { # command...
    docker exec -e "$RELAY_ENV" -e IDLELEO_NGINX_CACHE=/opt/audit/nginx-cache \
        -e IDLELEO_RELEASE_PUBKEY_FILE=/opt/audit/nginx-cache/manifest-test.pub.pem \
        -e IDLELEO_ALLOW_TEST_PUBKEY=1 audit-relay /usr/bin/idleleo --root / --json --lang en "$@"
}
fetch_local() { # url
    local body
    if ! body=$(curl --noproxy '*' -fsS --max-time 5 "$1" 2>&1); then
        echo "curl $1 failed: $body" >&2
        return 1
    fi
    printf '%s' "$body"
}

# Forwarding through published port and through doctor's real HTTP probe.
BODY1=$(fetch_local http://127.0.0.1:18443/)
echo "relay body: $BODY1"
grep -q origin-primary <<<"$BODY1"
DOCTOR1=$(relay_json doctor --client-probe --probe-url http://127.0.0.1:18443/ --probe-expect origin-primary || true)
echo "$DOCTOR1"
python3 - "$DOCTOR1" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d.get("healthy") is True, d
c = [x for x in d["checks"] if x["id"] == "relay-probe"][0]
assert c["status"] == "ok" and c["evidence"] == "REAL_CLIENT_PASS", c
PY
echo "PASS relay forwards primary traffic and doctor relay-probe is REAL_CLIENT_PASS"

# ---------------------------------------------------------------------------
# Switch relay to standby via config edit (input validation + nginx reload).
# ---------------------------------------------------------------------------
EDIT2=$(relay_json xray config edit --relay-target origin:9002 --relay-listen-port 18443 --yes --container)
echo "$EDIT2"
python3 - "$EDIT2" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert not d.get("noChanges", False), d
PY
sleep 1
BODY2=$(fetch_local http://127.0.0.1:18443/)
echo "relay body after failover: $BODY2"
grep -q origin-standby <<<"$BODY2"
DOCTOR2=$(relay_json doctor --client-probe --probe-url http://127.0.0.1:18443/ --probe-expect origin-standby || true)
echo "$DOCTOR2"
python3 - "$DOCTOR2" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d.get("healthy") is True, d
c = [x for x in d["checks"] if x["id"] == "relay-probe"][0]
assert c["status"] == "ok" and "origin:9002" in c["message"], c
PY
echo "PASS relay switched to standby origin and doctor followed"

# ---------------------------------------------------------------------------
# Abnormal node: point relay at a dead backend; doctor must report a clear
# relay-probe failure (exit 1 + healthy=false + message/cause).
# ---------------------------------------------------------------------------
EDIT3=$(relay_json xray config edit --relay-target origin:9003 --relay-listen-port 18443 --yes --container || true)
echo "$EDIT3"
sleep 1
if curl --noproxy '*' -fsS --max-time 2 http://127.0.0.1:18443/ >/tmp/relay-dead.out 2>/tmp/relay-dead.err; then
    echo "FAIL request to dead relay backend unexpectedly succeeded" >&2
    exit 1
fi
set +e
DOCTOR3=$(relay_json doctor --client-probe --probe-url http://127.0.0.1:18443/ --probe-expect origin-standby)
DOCTOR3_RC=$?
set -e
echo "doctor rc=$DOCTOR3_RC"
echo "$DOCTOR3"
[ "$DOCTOR3_RC" = "1" ]
python3 - "$DOCTOR3" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d.get("healthy") is False, d
c = [x for x in d["checks"] if x["id"] == "relay-probe"][0]
assert c["status"] == "fail", c
assert "a real request through the relay failed" in c.get("message", ""), c
assert c.get("cause") and c.get("detail"), c
PY
echo "PASS abnormal relay backend produced doctor failure with actionable cause"

# Restore standby, then restart the whole container: systemd must auto-start
# the relay and forwarding must survive the reboot.
EDIT4=$(relay_json xray config edit --relay-target origin:9002 --relay-listen-port 18443 --yes --container)
echo "$EDIT4"
docker restart audit-relay
wait_systemd audit-relay
for i in $(seq 1 30); do
    if [ "$(docker exec audit-relay systemctl is-active nginx.service 2>/dev/null || true)" = "active" ]; then break; fi
    sleep 1
done
assert "relay nginx.service active after restart" bash -c '[ "$(docker exec audit-relay systemctl is-active nginx.service)" = active ]'
assert "relay nginx.service enabled after restart" bash -c '[ "$(docker exec audit-relay systemctl is-enabled nginx.service)" = enabled ]'
BODY4=""
for i in $(seq 1 15); do
    if BODY4=$(fetch_local http://127.0.0.1:18443/ 2>/dev/null) && grep -q origin-standby <<<"$BODY4"; then break; fi
    sleep 1
done
echo "relay body after restart: $BODY4"
grep -q origin-standby <<<"$BODY4"
DOCTOR4=$(relay_json doctor --client-probe --probe-url http://127.0.0.1:18443/ --probe-expect origin-standby || true)
echo "$DOCTOR4"
python3 - "$DOCTOR4" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d.get("healthy") is True, d
c = [x for x in d["checks"] if x["id"] == "relay-probe"][0]
assert c["status"] == "ok" and c["evidence"] == "REAL_CLIENT_PASS", c
PY
echo "PASS relay forwarding and doctor survived container restart"
echo "ALL_RELAY_CHECKS_PASSED"
