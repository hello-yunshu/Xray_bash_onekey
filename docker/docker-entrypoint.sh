#!/bin/bash
# Container entrypoint.
#
# The default path is the Go supervisor: it owns process start, liveness
# convergence and graceful stop without systemd. The compatibility helpers
# below are kept for the pinned F24 container baseline contract; the Go
# supervisor path never calls systemctl.
set -u

GO_IDLELEO="/opt/idleleo/bin/idleleo"
XRAY_BIN="/usr/local/bin/xray"
NGINX_BIN="/usr/local/nginx/sbin/nginx"
XRAY_CONF="/etc/idleleo/conf/xray/config.json"
NGINX_CONF="/usr/local/nginx/conf/nginx.conf"

_go_container() {
    [[ -x "$GO_IDLELEO" ]] && [[ ! -d /run/systemd/system ]]
}

_go_up() {
    IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY "$GO_IDLELEO" container up --container
}

_go_down() {
    IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY "$GO_IDLELEO" container down --container
}

_go_active() {
    "$GO_IDLELEO" container status --json 2>/dev/null | python3 -c \
        'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get(sys.argv[1],{}).get("alive") else 1)' "$1"
}

_f2b_configured() {
    [[ -f /etc/fail2ban/jail.local ]] && return 0
    local f
    for f in /etc/fail2ban/jail.d/*.local; do
        [[ -f "$f" ]] && return 0
    done
    return 1
}

_start_services() {
    if _go_container; then
        _go_up
        return
    fi
    if [[ -f "$XRAY_CONF" ]] && [[ -x "$XRAY_BIN" ]]; then
        systemctl start xray
    fi
    if [[ -f "$NGINX_CONF" ]] && [[ -x "$NGINX_BIN" ]]; then
        systemctl start nginx
    fi
}

_stop_services() {
    if command -v fail2ban-client >/dev/null 2>&1 && _f2b_configured; then
        systemctl stop fail2ban 2>/dev/null || true
    fi
    if [[ -f "$NGINX_CONF" ]] && [[ -x "$NGINX_BIN" ]]; then
        systemctl stop nginx 2>/dev/null || true
    fi
    if [[ -f "$XRAY_CONF" ]] && [[ -x "$XRAY_BIN" ]]; then
        systemctl stop xray 2>/dev/null || true
    fi
}

case "${1:-idleleo}" in
    idleleo|start|supervise)
        exec env IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY "$GO_IDLELEO" container supervise --container
        ;;
    shell|bash)
        shift
        exec /bin/bash "$@"
        ;;
    *)
        exec "$@"
        ;;
esac