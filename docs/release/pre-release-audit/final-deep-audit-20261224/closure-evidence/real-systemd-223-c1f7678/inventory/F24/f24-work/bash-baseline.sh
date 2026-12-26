set -u
XRAY_BIN="/tmp/evidence-final-223-c1f7678/inventory/F24/f24-work/container-root/usr/local/bin/xray"
NGINX_BIN="/tmp/evidence-final-223-c1f7678/inventory/F24/f24-work/container-root/usr/local/nginx/sbin/nginx"
XRAY_CONF="/tmp/evidence-final-223-c1f7678/inventory/F24/f24-work/container-root/etc/idleleo/conf/xray/config.json"
NGINX_CONF="/tmp/evidence-final-223-c1f7678/inventory/F24/f24-work/container-root/usr/local/nginx/conf/nginx.conf"
GO_IDLELEO=/nonexistent
STOPPING=0
systemctl() { echo "$*" >> "/tmp/evidence-final-223-c1f7678/inventory/F24/f24-work/systemctl-baseline.log"; }
command() { return 1; }
_f2b_configured() { return 1; }
_go_container() { return 1; }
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
_start_services
_stop_services
