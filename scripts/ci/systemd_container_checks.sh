#!/usr/bin/env bash
# Runs inside a privileged systemd container as root.
# Usage: systemd_container_checks.sh <phase> <idleleo-bin> <xray-bin> <cache-dir>
#   phase=install       install managed reality-nginx and assert systemd+rotation
#   phase=post-restart  assert services/timers recovered after docker restart
set -euo pipefail

phase=${1:?phase}
idleleo_src=${2:?idleleo-bin}
xray_src=${3:?xray-bin}
cache=${4:?cache-dir}

export IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY
export IDLELEO_NGINX_CACHE="$cache"
if [ -f "$cache/manifest-test.pub.pem" ]; then
    export IDLELEO_RELEASE_PUBKEY_FILE="$cache/manifest-test.pub.pem"
    export IDLELEO_ALLOW_TEST_PUBKEY=1
fi
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

trap 'echo "SYSTEMD_CHECK_FAIL line $LINENO (phase=$phase)" >&2' ERR
assert() { # description command...
    local desc=$1; shift
    if "$@"; then
        echo "PASS $desc"
    else
        echo "FAIL $desc: $*" >&2
        exit 1
    fi
}
assert_eq() { # description got want
    if [ "$2" = "$3" ]; then echo "PASS $1 ($2)"; else echo "FAIL $1: got '$2' want '$3'" >&2; exit 1; fi
}
assert_mode_owner() { # path mode owner group
    local path=$1 want_mode=$2 want_user=$3 want_group=$4 got
    got=$(stat -c '%a %U %G' "$path")
    if [ "$got" = "$want_mode $want_user $want_group" ]; then
        echo "PASS perm $path = $got"
    else
        echo "FAIL perm $path: got '$got' want '$want_mode $want_user $want_group'" >&2
        exit 1
    fi
}
wait_systemd() {
    for _ in $(seq 1 60); do
        state=$(systemctl is-system-running 2>/dev/null || true)
        case "$state" in running|degraded) return 0 ;; esac
        sleep 1
    done
    systemctl --failed --no-pager || true
    echo "systemd did not become ready" >&2
    exit 1
}

wait_systemd

if [ "$phase" = "install" ]; then
    install -m 0755 "$idleleo_src" /usr/local/bin/idleleo
    install -m 0755 "$xray_src" /tmp/xray
    mkdir -p /etc/idleleo/cert
    openssl req -x509 -newkey rsa:2048 -nodes -days 60 -subj /CN=example.com \
        -keyout /etc/idleleo/cert/xray.key -out /etc/idleleo/cert/xray.crt >/dev/null 2>&1
    chmod 600 /etc/idleleo/cert/xray.key

    if ! idleleo --root / --json --lang en xray install \
        --mode reality-nginx --domain example.com --port 8443 --public-port 8443 \
        --listen 127.0.0.1 --binary /tmp/xray --container \
        >/tmp/install.json 2>/tmp/install.err; then
        echo "FAIL xray install failed" >&2
        cat /tmp/install.json /tmp/install.err >&2
        exit 1
    fi
    cat /tmp/install.json
    grep -q '"nginxVerified": true' /tmp/install.json

    assert "xray.service enabled" bash -c '[ "$(systemctl is-enabled xray.service)" = enabled ]'
    assert "xray.service active" bash -c '[ "$(systemctl is-active xray.service)" = active ]'
    assert "nginx.service enabled" bash -c '[ "$(systemctl is-enabled nginx.service)" = enabled ]'
    assert "nginx.service active" bash -c '[ "$(systemctl is-active nginx.service)" = active ]'
    assert "xray internal port listening" bash -c 'ss -ltn | grep -q ":9443 "'
    assert "nginx public port listening" bash -c 'ss -ltn | grep -q ":8443 "'
    grep -q 'ExecStartPre=.*nginx -t' /etc/systemd/system/nginx.service

    # N03/T13: layered modes and root:idleleo-nginx ownership on a real root.
    assert_mode_owner /etc/idleleo/conf/nginx 750 root idleleo-nginx
    assert_mode_owner /etc/idleleo/conf/nginx/00-xray.conf 640 root idleleo-nginx
    assert_mode_owner /usr/local/nginx/conf 750 root idleleo-nginx
    assert_mode_owner /usr/local/nginx/conf/nginx.conf 640 root idleleo-nginx
    assert_mode_owner /etc/idleleo/cert 750 root idleleo-nginx
    assert_mode_owner /etc/idleleo/cert/xray.crt 640 root idleleo-nginx
    assert_mode_owner /etc/idleleo/cert/xray.key 640 root idleleo-nginx
    assert_mode_owner /usr/local/nginx/logs 750 idleleo-nginx idleleo-nginx
    assert_mode_owner /var/log/xray 750 xray xray

    # G11/C11: logrotate enable activates the timer and real rotation runs.
    idleleo --root / --json --lang en xray logs rotate enable --container >/tmp/rotate.json
    cat /tmp/rotate.json
    assert "logrotate.timer enabled" bash -c '[ "$(systemctl is-enabled logrotate.timer)" = enabled ]'
    assert "logrotate.timer active" bash -c '[ "$(systemctl is-active logrotate.timer)" = active ]'
    assert "logrotate drop-in exists" test -f /etc/systemd/system/logrotate.service.d/10-idleleo-readwrite.conf
    printf 'access-line-1\naccess-line-2\n' >> /var/log/xray/access.log
    printf 'error-line-1\n' >> /var/log/xray/error.log
    logrotate -f /etc/logrotate.d/xray_log_cleanup
    ls -l /var/log/xray/
    assert "xray access log rotated" bash -c 'ls /var/log/xray/access.log.* >/dev/null 2>&1 || [ -f /var/log/xray/access.log.1 ]'
    assert "xray.service still active after rotation" bash -c '[ "$(systemctl is-active xray.service)" = active ]'

    # T09/T14: schedule timer installed, enabled, and active.
    idleleo --root / --json --lang en schedule install \
        --cert-domain example.com --cert-webroot etc/idleleo/conf \
        --cert-out etc/idleleo/cert/xray.crt --cert-key-out etc/idleleo/cert/xray.key \
        --acme-production --interval 21600 --container >/tmp/schedule.json
    cat /tmp/schedule.json
    assert "schedule timer enabled" bash -c '[ "$(systemctl is-enabled idleleo-schedule.timer)" = enabled ]'
    assert "schedule timer active" bash -c '[ "$(systemctl is-active idleleo-schedule.timer)" = active ]'
    grep -q 'ExecStart=.*idleleo schedule run' /etc/systemd/system/idleleo-schedule.service
    idleleo --root / --json --lang en schedule run --job cert-renew >/tmp/cert-renew.json
    grep -q '"result": "ok"' /tmp/cert-renew.json

    # N03: explicit restart cycle recovers both services.
    systemctl restart xray.service nginx.service
    sleep 1
    assert "xray.service active after restart" bash -c '[ "$(systemctl is-active xray.service)" = active ]'
    assert "nginx.service active after restart" bash -c '[ "$(systemctl is-active nginx.service)" = active ]'
    assert "ports listening after restart" bash -c 'ss -ltn | grep -q ":9443 " && ss -ltn | grep -q ":8443 "'
    echo "SYSTEMD_INSTALL_OK"
else
    # post-restart (docker restart): systemd must auto-start enabled units.
    wait_systemd
    for unit in xray.service nginx.service logrotate.timer idleleo-schedule.timer; do
        assert "$unit enabled after container restart" bash -c "[ \"\$(systemctl is-enabled $unit)\" = enabled ]"
        assert "$unit active after container restart" bash -c "[ \"\$(systemctl is-active $unit)\" = active ]"
    done
    sleep 1
    assert "xray port listening after container restart" bash -c 'ss -ltn | grep -q ":9443 "'
    assert "nginx port listening after container restart" bash -c 'ss -ltn | grep -q ":8443 "'
    /usr/local/nginx/sbin/nginx -t -p /usr/local/nginx/ -c /usr/local/nginx/conf/nginx.conf
    idleleo --root / --json --lang en xray cert status | grep -q 'notAfter'
    echo "SYSTEMD_POST_RESTART_OK"
fi
