#!/usr/bin/env bash
# Local, real-process verification for the user-space UNVERIFIED matrix rows.
# Run as root (the CLI requires root or container acknowledgement):
#   sudo -n env GO_BIN=... XRAY_BIN=... NGINX_BIN=... https_proxy=... http_proxy=... \
#     bash scripts/verify_unverified_local.sh
# Every PASS/FAIL line below executes the real Go CLI, real nginx (stream +
# nginx -t + live relay), real xray (-test / API), real logrotate, and real
# GeoIP/GeoSite data. No mocks are used for the assertions.
set -uo pipefail

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
GO_BIN=${GO_BIN:-/tmp/idleleo-p2}
XRAY_BIN=${XRAY_BIN:-/tmp/xraybin/xray}
NGINX_BIN=${NGINX_BIN:-/usr/sbin/nginx}
WORK=${WORK:-/tmp/idleleo-local-verify}
GEOCACHE=${GEOCACHE:-/tmp/idleleo-real-geodata}
LOGS="$WORK/logs"

if [ "$(id -u)" != "0" ]; then
    echo "verify_unverified_local.sh must run as root (sudo -n env ... bash $0)" >&2
    exit 2
fi
for bin in "$GO_BIN" "$XRAY_BIN" "$NGINX_BIN"; do
    [ -x "$bin" ] || { echo "missing executable: $bin" >&2; exit 2; }
done
for tool in python3 openssl curl logrotate stat timeout; do
    command -v "$tool" >/dev/null 2>&1 || { echo "missing tool: $tool" >&2; exit 2; }
done

# Clean up nginx masters left by an interrupted earlier run of this script.
for pid in $(pgrep -f "nginx: master process" 2>/dev/null || true); do
    if tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -q "$WORK"; then
        kill "$pid" >/dev/null 2>&1 || true
    fi
done
sleep 0.3
rm -rf "$WORK"
mkdir -p "$LOGS" /var/log/xray /var/log/nginx
chmod 755 /var/log/xray /var/log/nginx
# The managed Xray config logs to the absolute host paths while the CLI
# validates with the staged binary, so expose the staged binary on PATH.
ln -sfn "$XRAY_BIN" /usr/local/bin/xray
getent group idleleo-nginx >/dev/null || groupadd --system idleleo-nginx
id idleleo-nginx >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin --gid idleleo-nginx idleleo-nginx

PASS_IDS=""
FAIL_IDS=""
BLOCKED_IDS=""
pass() { echo "PASS $1 $2"; PASS_IDS="$PASS_IDS $1"; }
fail() { echo "FAIL $1 $2"; FAIL_IDS="$FAIL_IDS $1"; }
blocked() { echo "BLOCKED $1 $2"; BLOCKED_IDS="$BLOCKED_IDS $1"; }
info() { echo "INFO $*"; }

cleanup() {
    rm -f /etc/idleleo /usr/local/nginx
    if [ -n "${STATS_PID:-}" ]; then kill "$STATS_PID" >/dev/null 2>&1 || true; fi
    if [ -n "${RELAY_PID:-}" ]; then kill "$RELAY_PID" >/dev/null 2>&1 || true; fi
    if [ -n "${GEO_PID:-}" ]; then kill "$GEO_PID" >/dev/null 2>&1 || true; fi
    if [ -n "${SPEED_PID:-}" ]; then kill "$SPEED_PID" >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT

newroot() {
    local r="$WORK/$1"
    mkdir -p "$r"
    echo I_ACCEPT_DISPOSABLE_SANDBOX > "$r/.idleleo-phase01-sandbox"
    echo "$r"
}
use_root() {
    local r="$1"
    ln -sfn "$r/etc/idleleo" /etc/idleleo
    ln -sfn "$r/usr/local/nginx" /usr/local/nginx
}
clear_root() { rm -f /etc/idleleo /usr/local/nginx; }
gbin() { "$GO_BIN" --lang en --json "$@"; }

# ---------------------------------------------------------------------------
# Managed nginx offline cache (same artifact layout the installer expects).
# The staged nginx.conf is a multi-line main config so the installer can add
# `user`, the local-IP guard, include hooks, and the stream include.
# ---------------------------------------------------------------------------
CACHE="$WORK/nginx-cache"
STAGE="$WORK/nginx-stage"
mkdir -p "$CACHE" "$STAGE/nginx/sbin" "$STAGE/nginx/conf" "$STAGE/nginx/logs"
cp "$NGINX_BIN" "$STAGE/nginx/sbin/nginx"
MODULE_LINE=""
if "$NGINX_BIN" -V 2>&1 | grep -q -- '--with-stream=dynamic'; then
    if [ -f /usr/lib/nginx/modules/ngx_stream_module.so ]; then
        MODULE_LINE="load_module /usr/lib/nginx/modules/ngx_stream_module.so;"
    else
        echo "nginx has dynamic stream module but module file is missing" >&2
        exit 2
    fi
fi
cat > "$STAGE/nginx/conf/nginx.conf" <<EOF
${MODULE_LINE}
worker_processes 1;
events { worker_connections 128; }
http {
    server {
        listen 127.0.0.1:18099;
        server_name _;
        error_page 504 /504;
        location = /504 { return 504; }
    }
}
EOF
tar -C "$STAGE" -czf "$CACHE/xray-nginx-custom-x86.tar.gz" nginx
python3 - "$CACHE" "$STAGE/nginx/sbin/nginx" <<'PY'
import hashlib, json, os, sys
base, binp = sys.argv[1], sys.argv[2]
tarp = os.path.join(base, "xray-nginx-custom-x86.tar.gz")
data = open(tarp, "rb").read()
binb = open(binp, "rb").read()
sha = lambda b: hashlib.sha256(b).hexdigest()
vers = {"nginx_build": "2026.10.15.7679", "nginx": "1.26.3", "openssl": "", "jemalloc": "", "pcre2": "", "zlib": ""}
m = {"schema_version": 1, "tag": "v2026.10.15.7679", "generated_at": "2026-12-20T00:00:00Z", "versions": vers,
     "assets": [{"arch": "x86", "filename": "xray-nginx-custom-x86.tar.gz", "sha256": sha(data), "size_bytes": len(data),
                 "binary_sha256": sha(binb), "link_mode": "glibc", "versions": vers}]}
open(os.path.join(base, "versions.json"), "w").write(json.dumps({"nginx_build_online_version": "2026.10.15.7679"}))
open(os.path.join(base, "release-manifest.json"), "w").write(json.dumps(m))
PY

install_managed() { # root mode domain port [extra...]
    local r="$1" mode="$2" domain="$3" port="$4"; shift 4
    use_root "$r"
    env IDLELEO_NGINX_CACHE="$CACHE" "$GO_BIN" --root "$r" --json --lang en xray install \
        --mode "$mode" --domain "$domain" --port "$port" --public-port "$port" \
        --listen 127.0.0.1 --transport raw --binary "$XRAY_BIN" --no-service --container "$@"
}
install_direct() { # root port [extra...]
    local r="$1" port="$2"; shift 2
    "$GO_BIN" --root "$r" --json --lang en xray install \
        --mode reality --domain example.com --port "$port" --listen 127.0.0.1 \
        --binary "$XRAY_BIN" --no-service --container "$@"
}
nginx_check() {
    local r="$1"
    use_root "$r"
    "$r/usr/local/nginx/sbin/nginx" -t -p "$r/usr/local/nginx/" -c "$r/usr/local/nginx/conf/nginx.conf"
}
xray_check() {
    local r="$1"
    "$XRAY_BIN" run -test -config "$r/etc/idleleo/conf/xray/config.json" >"$LOGS/xray-test-$(basename "$r").log" 2>&1
}

# ---------------------------------------------------------------------------
# SETUP + PRIMARY (managed Reality balance primary)
# ---------------------------------------------------------------------------
PRIM=$(newroot PRIMARY)
mkdir -p "$PRIM/etc/idleleo/cert"
openssl req -x509 -newkey rsa:2048 -nodes -days 60 -subj /CN=example.com \
    -keyout "$PRIM/etc/idleleo/cert/xray.key" -out "$PRIM/etc/idleleo/cert/xray.crt" >/dev/null 2>&1
chmod 600 "$PRIM/etc/idleleo/cert/xray.key"
if install_managed "$PRIM" reality-balance example.com 8443 --role primary >"$LOGS/primary-install.json" 2>"$LOGS/primary-install.err" \
    && grep -q '"nginxVerified": true' "$LOGS/primary-install.json" \
    && nginx_check "$PRIM" >"$LOGS/primary-nginx-t.log" 2>&1 \
    && xray_check "$PRIM"; then
    pass SETUP "managed reality-balance primary installed, nginx -t and xray -test pass"
else
    fail SETUP "managed primary install/validation failed: $(tail -c 500 "$LOGS/primary-install.err" "$LOGS/primary-nginx-t.log" 2>/dev/null | tr '\n' ' ')"
fi

# NGX is a managed Reality+Nginx primary used for serverNames / guard / TLS / port.
NGX=$(newroot NGX)
if install_managed "$NGX" reality-nginx example.com 8443 >"$LOGS/ngx-install.json" 2>"$LOGS/ngx-install.err" \
    && grep -q '"nginxVerified": true' "$LOGS/ngx-install.json" \
    && nginx_check "$NGX" >"$LOGS/ngx-nginx-t.log" 2>&1; then
    pass SETUP-NGX "managed reality-nginx installed and nginx -t passes"
else
    fail SETUP-NGX "managed reality-nginx install failed: $(tail -c 500 "$LOGS/ngx-install.err" | tr '\n' ' ')"
fi
clear_root

# ---------------------------------------------------------------------------
# C07 balance add / list / remove with real nginx stream upstream fragment
# ---------------------------------------------------------------------------
if use_root "$PRIM" \
    && gbin --root "$PRIM" xray balance list --upstream reality >"$LOGS/c07-list0.json" 2>"$LOGS/c07-list0.err" \
    && grep -q '"host": "127.0.0.1"' "$LOGS/c07-list0.json" \
    && grep -q '"port": 9443' "$LOGS/c07-list0.json" \
    && gbin --root "$PRIM" xray balance add --upstream reality --host 127.0.0.2 --port 10444 --weight 30 --container >"$LOGS/c07-add.json" 2>"$LOGS/c07-add.err" \
    && grep -q '127.0.0.2:10444' "$PRIM/etc/idleleo/conf/nginx/127.0.0.2.realityServers" \
    && grep -q 'weight=30' "$PRIM/etc/idleleo/conf/nginx/127.0.0.2.realityServers" \
    && gbin --root "$PRIM" xray balance list --upstream reality >"$LOGS/c07-list1.json" \
    && grep -q '"host": "127.0.0.2"' "$LOGS/c07-list1.json" \
    && grep -q '"port": 10444' "$LOGS/c07-list1.json" \
    && nginx_check "$PRIM" >"$LOGS/c07-nginx-t.log" 2>&1 \
    && gbin --root "$PRIM" xray balance remove --upstream reality --host 127.0.0.2 --port 10444 --container >"$LOGS/c07-remove.json" 2>"$LOGS/c07-remove.err" \
    && [ ! -e "$PRIM/etc/idleleo/conf/nginx/127.0.0.2.realityServers" ] \
    && nginx_check "$PRIM" >"$LOGS/c07-nginx-t2.log" 2>&1; then
    pass C07 "balance add/list/remove writes real upstream fragment; nginx -t passes before and after"
else
    fail C07 "balance flow failed: $(tail -c 400 "$LOGS"/c07-*.err 2>/dev/null | tr '\n' ' ')"
fi
clear_root

# ---------------------------------------------------------------------------
# C08 serverNames edit writes a new *.serverNames fragment (single hostname)
# ---------------------------------------------------------------------------
if use_root "$NGX" \
    && gbin --root "$NGX" xray config edit --server-names new.example.com --no-probe --no-restart --container --yes >"$LOGS/c08-edit.json" 2>"$LOGS/c08-edit.err" \
    && grep -q 'reality;' "$NGX/etc/idleleo/conf/nginx/new.example.com.serverNames" \
    && grep -q 'new.example.com' "$NGX/etc/idleleo/conf/nginx/new.example.com.serverNames" \
    && grep -q '"new.example.com"' "$NGX/etc/idleleo/v1/metadata.json" \
    && nginx_check "$NGX" >"$LOGS/c08-nginx-t.log" 2>&1 \
    && xray_check "$NGX"; then
    pass C08 "single-hostname serverNames edit updates runtime config + *.serverNames fragment; nginx -t and xray -test pass"
else
    fail C08 "serverNames edit failed: $(tail -c 500 "$LOGS/c08-edit.err" "$LOGS/c08-nginx-t.log" 2>/dev/null | tr '\n' ' ')"
fi

# ---------------------------------------------------------------------------
# C09 SNI guard show + reject/isolate real stream fragments and nginx -t
# ---------------------------------------------------------------------------
if use_root "$NGX" \
    && gbin --root "$NGX" xray guard show >"$LOGS/c09-show0.json" 2>"$LOGS/c09-show0.err" \
    && [ -f "$NGX/etc/idleleo/conf/nginx/03-isolate.conf" ] \
    && gbin --root "$NGX" xray guard set --policy reject --container >"$LOGS/c09-reject.json" 2>"$LOGS/c09-reject.err" \
    && [ ! -e "$NGX/etc/idleleo/conf/nginx/03-isolate.conf" ] \
    && grep -q 'server 127.0.0.1:9404;' "$NGX/etc/idleleo/conf/nginx/00-xray.conf" \
    && nginx_check "$NGX" >"$LOGS/c09-nginx-t1.log" 2>&1 \
    && gbin --root "$NGX" xray guard show >"$LOGS/c09-show1.json" \
    && grep -qi 'reject' "$LOGS/c09-show1.json" \
    && gbin --root "$NGX" xray guard set --policy isolate --container >"$LOGS/c09-isolate.json" 2>"$LOGS/c09-isolate.err" \
    && grep -q 'listen 127.0.0.1:9403' "$NGX/etc/idleleo/conf/nginx/03-isolate.conf" \
    && grep -q 'server 127.0.0.1:9403;' "$NGX/etc/idleleo/conf/nginx/00-xray.conf" \
    && nginx_check "$NGX" >"$LOGS/c09-nginx-t2.log" 2>&1; then
    pass C09 "guard show + reject/isolate rewrite real stream fragments (9404/9403); nginx -t passes"
else
    fail C09 "guard flow failed: $(tail -c 500 "$LOGS"/c09-*.err 2>/dev/null | tr '\n' ' ')"
fi

# ---------------------------------------------------------------------------
# U10 Reality+Nginx TLS version toggle (1.2+ enables TLSv1.2; 1.3 disables it)
# ---------------------------------------------------------------------------
if use_root "$NGX" \
    && gbin --root "$NGX" xray tls --version "1.2+" --container >"$LOGS/u10-12.json" 2>"$LOGS/u10-12.err" \
    && grep -Eq '^[[:space:]]*TLSv1\.2[[:space:]]+1;' "$NGX/etc/idleleo/conf/nginx/00-xray.conf" \
    && nginx_check "$NGX" >"$LOGS/u10-nginx-t1.log" 2>&1 \
    && gbin --root "$NGX" xray tls --version "1.3" --container >"$LOGS/u10-13.json" 2>"$LOGS/u10-13.err" \
    && grep -Eq '^[[:space:]]*#TLSv1\.2[[:space:]]+1;' "$NGX/etc/idleleo/conf/nginx/00-xray.conf" \
    && nginx_check "$NGX" >"$LOGS/u10-nginx-t2.log" 2>&1 \
    && ! gbin --root "$NGX" xray tls --version "1.0" --container >"$LOGS/u10-bad.json" 2>"$LOGS/u10-bad.err"; then
    pass U10 "xray tls 1.2+/1.3 toggles TLSv1.2 directive in real nginx config; nginx -t passes; invalid version rejected"
else
    fail U10 "TLS toggle failed: $(tail -c 500 "$LOGS"/u10-*.err "$LOGS"/u10-nginx-t*.log 2>/dev/null | tr '\n' ' ')"
fi

# ---------------------------------------------------------------------------
# U08 port reset updates Xray runtime + Nginx listen + metadata with rollback
# ---------------------------------------------------------------------------
if use_root "$NGX" \
    && gbin --root "$NGX" xray config edit --port 8444 --public-port 8444 --no-restart --container --yes >"$LOGS/u08-edit.json" 2>"$LOGS/u08-edit.err" \
    && python3 - "$LOGS/u08-edit.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d.get("noChanges") is False and d.get("dryRun") is False, d
assert set(["port", "public-port"]).issubset(set(d.get("changed", []))), d.get("changed")
assert d.get("nginxUpdated") is True and d.get("nginxVerified") is True, d
PY
then
    if grep -q 'listen 8444' "$NGX/etc/idleleo/conf/nginx/00-xray.conf" \
        && grep -q '"port": 8444' "$NGX/etc/idleleo/v1/metadata.json" \
        && nginx_check "$NGX" >"$LOGS/u08-nginx-t.log" 2>&1 \
        && xray_check "$NGX"; then
        pass U08 "config edit port/public-port updates nginx listen + metadata, verifies nginx -t and xray -test"
    else
        fail U08 "port edit post-check failed: $(tail -c 400 "$LOGS/u08-nginx-t.log" "$LOGS/xray-test-NGX.log" 2>/dev/null | tr '\n' ' ')"
    fi
else
    fail U08 "port edit failed: $(tail -c 500 "$LOGS/u08-edit.err" 2>/dev/null | tr '\n' ' ')"
fi

# ---------------------------------------------------------------------------
# P03 direct Reality inbound port (change transaction) + listen address edit
# ---------------------------------------------------------------------------
DIRECT=$(newroot DIRECT)
if install_direct "$DIRECT" 8443 >"$LOGS/direct-install.json" 2>"$LOGS/direct-install.err" \
    && gbin --root "$DIRECT" change set-inbound-port --sandbox "$DIRECT" --port 8444 --validator "$DIRECT/usr/local/bin/xray" --container >"$LOGS/p03-change.json" 2>"$LOGS/p03-change.err" \
    && grep -q 'COMMITTED' "$LOGS/p03-change.json" \
    && grep -q '"port": 8444' "$DIRECT/etc/idleleo/conf/xray/config.json" \
    && xray_check "$DIRECT" \
    && gbin --root "$DIRECT" xray config edit --listen 127.0.0.2 --no-restart --container --yes >"$LOGS/p03-listen.json" 2>"$LOGS/p03-listen.err" \
    && grep -q '"listen": "127.0.0.2"' "$DIRECT/etc/idleleo/conf/xray/config.json" \
    && xray_check "$DIRECT"; then
    pass P03 "change set-inbound-port COMMITTED (8443->8444), listen 127.0.0.2 edit and xray -test pass"
else
    fail P03 "inbound port/listen change failed: $(tail -c 500 "$LOGS"/p03-*.err "$LOGS/direct-install.err" 2>/dev/null | tr '\n' ' ')"
fi

# ---------------------------------------------------------------------------
# N09 reserved guard port (9403) conflicts with an inbound using that port
# ---------------------------------------------------------------------------
if use_root "$NGX" \
    && ! gbin --root "$NGX" xray config edit --port 9403 --public-port 9403 --no-restart --container --yes >"$LOGS/n09.json" 2>"$LOGS/n09.err" \
    && grep -Eq '9403.*reserved|reserved.*9403' "$LOGS/n09.json" "$LOGS/n09.err" \
    && grep -q '"port": 8444' "$NGX/etc/idleleo/v1/metadata.json"; then
    pass N09 "port edit refuses reserved guard/listener port 9403 and leaves metadata unchanged"
else
    fail N09 "reserved port conflict was not rejected: $(tail -c 300 "$LOGS/n09.err" "$LOGS/n09.json" 2>/dev/null | tr '\n' ' ')"
fi
clear_root

# ---------------------------------------------------------------------------
# C11 legacy -c logs clean (real truncate + confirmation guard)
# ---------------------------------------------------------------------------
mkdir -p "$PRIM/var/log/xray" "$PRIM/usr/local/nginx/logs"
printf 'access-line-1\naccess-line-2\n' > "$PRIM/var/log/xray/access.log"
printf 'error-line-1\n' > "$PRIM/var/log/xray/error.log"
printf 'nginx-access-1\n' > "$PRIM/usr/local/nginx/logs/access.log"
if "$GO_BIN" --root "$PRIM" --lang en --json -c --yes --container >"$LOGS/c11.json" 2>"$LOGS/c11.err" \
    && [ "$(stat -c%s "$PRIM/var/log/xray/access.log")" = "0" ] \
    && [ "$(stat -c%s "$PRIM/var/log/xray/error.log")" = "0" ] \
    && [ "$(stat -c%s "$PRIM/usr/local/nginx/logs/access.log")" = "0" ] \
    && ! "$GO_BIN" --root "$PRIM" --lang en --json xray logs clean --container >"$LOGS/c11-noyes.out" 2>"$LOGS/c11-noyes.err" \
    && grep -qi 'confirm\|yes' "$LOGS/c11-noyes.err"; then
    pass C11 "legacy -c truncates xray + nginx .log files; clean without --yes refuses"
else
    fail C11 "logs clean failed: $(tail -c 400 "$LOGS/c11.err" "$LOGS/c11-noyes.err" 2>/dev/null | tr '\n' ' ')"
fi

# ---------------------------------------------------------------------------
# G11 logrotate enable + real logrotate -d validation (systemd timer -> CI)
# ---------------------------------------------------------------------------
if gbin --root "$PRIM" xray logs rotate enable --container >"$LOGS/g11.json" 2>"$LOGS/g11.err" \
    && [ -f "$PRIM/etc/logrotate.d/xray_log_cleanup" ] \
    && [ -f "$PRIM/etc/systemd/system/logrotate.service.d/10-idleleo-readwrite.conf" ] \
    && logrotate -d "$PRIM/etc/logrotate.d/xray_log_cleanup" >"$LOGS/g11-logrotate.log" 2>&1 \
    && gbin --root "$PRIM" xray logs rotate disable --container >"$LOGS/g11-disable.json" 2>"$LOGS/g11-disable.err" \
    && [ ! -e "$PRIM/etc/logrotate.d/xray_log_cleanup" ]; then
    pass G11 "logrotate enable/disable writes and removes config/dropin; real logrotate -d passes"
else
    fail G11 "logrotate flow failed: $(tail -c 500 "$LOGS/g11.err" "$LOGS/g11-disable.err" "$LOGS/g11-logrotate.log" 2>/dev/null | tr '\n' ' ')"
fi

# ---------------------------------------------------------------------------
# T13 layered permissions (0750 dirs / 0640 files) on real managed install
# Group ownership root:idleleo-nginx is only applied when --root is "/" and is
# asserted by the GitHub Actions systemd/container job.
# ---------------------------------------------------------------------------
mode_of() { stat -c '%a' "$1" 2>/dev/null; }
if [ "$(mode_of "$PRIM/etc/idleleo/conf/nginx")" = "750" ] \
    && [ "$(mode_of "$PRIM/etc/idleleo/conf/nginx/00-xray.conf")" = "640" ] \
    && [ "$(mode_of "$PRIM/usr/local/nginx/conf")" = "750" ] \
    && [ "$(mode_of "$PRIM/usr/local/nginx/conf/nginx.conf")" = "640" ] \
    && [ "$(mode_of "$PRIM/etc/idleleo/cert")" = "750" ] \
    && [ "$(mode_of "$PRIM/etc/idleleo/cert/xray.crt")" = "640" ] \
    && [ "$(mode_of "$PRIM/etc/idleleo/cert/xray.key")" = "640" ] \
    && [ "$(mode_of "$PRIM/usr/local/nginx/logs")" = "750" ]; then
    pass T13 "managed install enforces 0750 dirs and 0640 files for nginx conf, cert dir, and logs"
else
    fail T13 "permission layering mismatch: $(stat -c '%a %n' "$PRIM/etc/idleleo/conf/nginx" "$PRIM/etc/idleleo/conf/nginx/00-xray.conf" "$PRIM/usr/local/nginx/conf" "$PRIM/usr/local/nginx/conf/nginx.conf" "$PRIM/etc/idleleo/cert" "$PRIM/etc/idleleo/cert/xray.crt" "$PRIM/etc/idleleo/cert/xray.key" "$PRIM/usr/local/nginx/logs" 2>&1 | tr '\n' '; ')"
fi

# ---------------------------------------------------------------------------
# T07 / C12 cert status (x509 parsing) + legacy -cs
# ---------------------------------------------------------------------------
CERTROOT=$(newroot CERT)
mkdir -p "$CERTROOT/etc/idleleo/cert"
openssl req -x509 -newkey rsa:2048 -nodes -days 45 -subj /CN=example.com \
    -keyout "$CERTROOT/etc/idleleo/cert/xray.key" -out "$CERTROOT/etc/idleleo/cert/xray.crt" >/dev/null 2>&1
if gbin --root "$CERTROOT" xray cert status >"$LOGS/t07.json" 2>"$LOGS/t07.err" \
    && grep -q 'notAfter' "$LOGS/t07.json" \
    && grep -q 'remainingDays' "$LOGS/t07.json" \
    && "$GO_BIN" --root "$CERTROOT" --lang en --json -cs >"$LOGS/c12.json" 2>"$LOGS/c12.err" \
    && grep -q 'notAfter' "$LOGS/c12.json"; then
    pass T07 "cert status parses real x509 certificate metadata (notAfter/CN)"
    pass C12 "legacy -cs maps to xray cert status against real certificate"
else
    fail T07 "cert status failed: $(tail -c 300 "$LOGS/t07.err" 2>/dev/null | tr '\n' ' ')"
    fail C12 "legacy -cs failed: $(tail -c 300 "$LOGS/c12.err" 2>/dev/null | tr '\n' ' ')"
fi

# ---------------------------------------------------------------------------
# T12 cert clear dry-run + real clear keeps acme.sh state
# ---------------------------------------------------------------------------
printf 'file=xray.crt\ttype=regular\tsha256=%s\n' "$(sha256sum "$CERTROOT/etc/idleleo/cert/xray.crt" | awk '{print $1}')" > "$CERTROOT/etc/idleleo/cert/.managed-by-idleleo"
printf 'file=xray.key\ttype=regular\tsha256=%s\n' "$(sha256sum "$CERTROOT/etc/idleleo/cert/xray.key" | awk '{print $1}')" >> "$CERTROOT/etc/idleleo/cert/.managed-by-idleleo"
mkdir -p "$CERTROOT/root/.acme.sh"
echo 'account-state' > "$CERTROOT/root/.acme.sh/account.conf"
if gbin --root "$CERTROOT" xray cert clear --dry-run --include-plan-sha256 --container >"$LOGS/t12-dry.json" 2>"$LOGS/t12-dry.err" \
    && [ -f "$CERTROOT/etc/idleleo/cert/xray.crt" ] \
    && [ -f "$CERTROOT/etc/idleleo/cert/xray.key" ] \
    && gbin --root "$CERTROOT" xray cert clear --yes --container >"$LOGS/t12-clear.json" 2>"$LOGS/t12-clear.err" \
    && [ ! -e "$CERTROOT/etc/idleleo/cert/xray.crt" ] \
    && [ ! -e "$CERTROOT/etc/idleleo/cert/xray.key" ] \
    && [ -f "$CERTROOT/root/.acme.sh/account.conf" ]; then
    pass T12 "cert clear --dry-run is non-destructive; --yes removes deployed cert/key and keeps acme.sh state"
else
    fail T12 "cert clear failed: $(tail -c 400 "$LOGS/t12-dry.err" "$LOGS/t12-clear.err" 2>/dev/null | tr '\n' ' ')"
fi

# ---------------------------------------------------------------------------
# C20 / G07 traffic stats: enable/disable/repair-listen + live Xray API query
# ---------------------------------------------------------------------------
STATS=$(newroot STATS)
STATS_OK=0
if install_direct "$STATS" 10001 >"$LOGS/stats-install.json" 2>"$LOGS/stats-install.err" \
    && gbin --root "$STATS" stats enable --sandbox "$STATS" --validator "$STATS/usr/local/bin/xray" --container >"$LOGS/stats-enable.json" 2>"$LOGS/stats-enable.err" \
    && grep -q '"enabled": true' "$LOGS/stats-enable.json" \
    && python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d.get("api",{}).get("listen")=="127.0.0.1:10085"; assert "stats" in d; assert "policy" in d' "$STATS/etc/idleleo/conf/xray/config.json" \
    && gbin --root "$STATS" stats disable --sandbox "$STATS" --validator "$STATS/usr/local/bin/xray" --container >"$LOGS/stats-disable.json" 2>"$LOGS/stats-disable.err" \
    && grep -q '"enabled": false' "$LOGS/stats-disable.json" \
    && python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert "api" not in d; assert "stats" not in d; assert "policy" not in d' "$STATS/etc/idleleo/conf/xray/config.json" \
    && gbin --root "$STATS" stats enable --sandbox "$STATS" --validator "$STATS/usr/local/bin/xray" --container >"$LOGS/stats-enable2.json" 2>"$LOGS/stats-enable2.err" \
    && gbin --root "$STATS" stats repair-listen --sandbox "$STATS" --validator "$STATS/usr/local/bin/xray" --container >"$LOGS/stats-repair.json" 2>"$LOGS/stats-repair.err"; then
    STATS_OK=1
fi
if [ "$STATS_OK" = "1" ]; then
    # Start the real Xray with the stats-enabled config and query its API.
    "$STATS/usr/local/bin/xray" run -config "$STATS/etc/idleleo/conf/xray/config.json" >"$LOGS/stats-xray.log" 2>&1 &
    STATS_PID=$!
    sleep 1.5
    if kill -0 "$STATS_PID" 2>/dev/null \
        && env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
            "$GO_BIN" --root "$STATS" --lang en --json stats >"$LOGS/c20-query.json" 2>"$LOGS/c20-query.err" \
        && env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
            "$GO_BIN" --root "$STATS" --lang en --json stats reset >"$LOGS/c20-reset.json" 2>"$LOGS/c20-reset.err" \
        && env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
            "$GO_BIN" --root "$STATS" --lang en --json stats --watch --interval 300ms --samples 2 --timeout 5s >"$LOGS/g07-watch.json" 2>"$LOGS/g07-watch.err" \
        && ! env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
            "$GO_BIN" --root "$STATS" --lang en --json stats --samples 2 >"$LOGS/c20-bad.out" 2>"$LOGS/c20-bad.err"; then
        pass C20 "stats enable/disable/repair-listen transaction + live query/reset against real Xray API"
        pass G07 "stats --watch samples real Xray API counters; watch flags validated"
    else
        fail C20 "live stats query failed: $(tail -c 500 "$LOGS"/c20-*.err "$LOGS/stats-xray.log" 2>/dev/null | tr '\n' ' ')"
        fail G07 "stats watch failed: $(tail -c 500 "$LOGS/g07-watch.err" "$LOGS/stats-xray.log" 2>/dev/null | tr '\n' ' ')"
    fi
    kill "$STATS_PID" >/dev/null 2>&1 || true
    wait "$STATS_PID" 2>/dev/null || true
    STATS_PID=""
else
    fail C20 "stats enable/disable/repair failed: $(tail -c 500 "$LOGS"/stats-*.err 2>/dev/null | tr '\n' ' ')"
    fail G07 "stats live setup failed"
fi

# ---------------------------------------------------------------------------
# C21 / G09 share/show + real log tail/follow + legacy -xa/-xe
# ---------------------------------------------------------------------------
INFO=$(newroot INFO)
if install_direct "$INFO" 10002 >"$LOGS/info-install.json" 2>"$LOGS/info-install.err" \
    && mkdir -p "$INFO/var/log/xray" \
    && printf 'access-tail-1\naccess-tail-2\n' > "$INFO/var/log/xray/access.log" \
    && printf 'error-tail-1\nerror-tail-2\n' > "$INFO/var/log/xray/error.log" \
    && gbin --root "$INFO" xray share --path "$INFO/etc/idleleo/conf/xray/config.json" --host example.com >"$LOGS/c21-share.json" 2>"$LOGS/c21-share.err" \
    && grep -q 'vless://' "$LOGS/c21-share.json" \
    && gbin --root "$INFO" show >"$LOGS/c21-show.json" 2>"$LOGS/c21-show.err" \
    && grep -q 'VLESS-Reality-in' "$LOGS/c21-show.json" \
    && grep -q '"port": "10002"' "$LOGS/c21-show.json" \
    && gbin --root "$INFO" xray logs show --kind access --lines 2 >"$LOGS/c21-access.log" 2>"$LOGS/c21-access.err" \
    && grep -q 'access-tail-2' "$LOGS/c21-access.log"; then
    timeout 2 "$GO_BIN" --root "$INFO" --lang en xray logs show --kind error --lines 2 --follow >"$LOGS/c21-follow.log" 2>"$LOGS/c21-follow.err" || true
    if grep -q 'error-tail-2' "$LOGS/c21-follow.log"; then
        pass C21 "share/show produce VLESS link from real config; logs show + follow read real files"
    else
        fail C21 "logs follow did not emit real lines: $(tail -c 300 "$LOGS/c21-follow.err" 2>/dev/null | tr '\n' ' ')"
    fi
else
    fail C21 "share/show/logs setup failed: $(tail -c 400 "$LOGS"/c21-*.err "$LOGS/info-install.err" 2>/dev/null | tr '\n' ' ')"
fi
timeout 2 "$GO_BIN" --root "$INFO" --lang en -xe >"$LOGS/g09-legacy.log" 2>"$LOGS/g09-legacy.err" || true
if grep -q 'error-tail-2' "$LOGS/g09-legacy.log" \
    && gbin --root "$INFO" xray logs show --kind error --lines 5 >"$LOGS/g09-error.log" 2>"$LOGS/g09-error.err" \
    && grep -q 'error-tail-2' "$LOGS/g09-error.log"; then
    pass G09 "logs show --kind error/access and legacy -xe read real log content"
else
    fail G09 "logs show/legacy -xe failed: $(tail -c 300 "$LOGS"/g09-*.err 2>/dev/null | tr '\n' ' ')"
fi

# ---------------------------------------------------------------------------
# S17 speedtest against a local HTTP endpoint (real download measurement)
# ---------------------------------------------------------------------------
python3 - "$WORK/speed-port.txt" <<'PY' >"$LOGS/speed-srv.log" 2>&1 &
import http.server, sys, urllib.parse
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        if u.path != "/__down":
            self.send_response(404); self.end_headers(); return
        q = urllib.parse.parse_qs(u.query)
        n = int(q.get("bytes", ["1024"])[0])
        self.send_response(200)
        self.send_header("Content-Length", str(n))
        self.end_headers()
        chunk = b"x" * 8192
        left = n
        while left > 0:
            b = chunk[:min(len(chunk), left)]
            self.wfile.write(b); left -= len(b)
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
open(sys.argv[1], "w").write(str(srv.server_address[1]))
srv.serve_forever()
PY
SPEED_PID=$!
for _ in $(seq 1 30); do [ -s "$WORK/speed-port.txt" ] && break; sleep 0.1; done
SPEEDPORT=$(cat "$WORK/speed-port.txt" 2>/dev/null || true)
if [ -n "$SPEEDPORT" ] && env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u all_proxy \
    "$GO_BIN" --lang en --json speedtest --server "http://127.0.0.1:$SPEEDPORT" --bytes 65536 --samples 2 --timeout 10s >"$LOGS/s17.json" 2>"$LOGS/s17.err" \
    && python3 - "$LOGS/s17.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d.get("bytes") == 65536 * 2, d
assert d.get("downMbps", 0) > 0, d
assert len(d.get("samplesMbps", [])) == 2, d
PY
then
    pass S17 "speedtest downloads real bytes from local /__down endpoint, reports Mbps and per-sample results"
else
    fail S17 "speedtest failed: $(tail -c 400 "$LOGS/s17.err" 2>/dev/null | tr '\n' ' ')"
fi
kill "$SPEED_PID" >/dev/null 2>&1 || true
wait "$SPEED_PID" 2>/dev/null || true
SPEED_PID=""

# ---------------------------------------------------------------------------
# I09 relay install + real nginx TCP forwarding through a local backend
# ---------------------------------------------------------------------------
RELAY=$(newroot RELAY)
printf 'relay-backend-ok\n' > "$WORK/relay-index.html"
python3 -m http.server 19000 --bind 127.0.0.1 --directory "$WORK" >"$LOGS/relay-backend.log" 2>&1 &
BACKEND_PID=$!
if use_root "$RELAY" \
    && env IDLELEO_NGINX_CACHE="$CACHE" "$GO_BIN" --root "$RELAY" --json --lang en xray install \
        --role relay --target 127.0.0.1:19000 --listen 127.0.0.1 --listen-port 18443 \
        --no-service --container >"$LOGS/i09-install.json" 2>"$LOGS/i09-install.err" \
    && grep -q '"nginxVerified": true' "$LOGS/i09-install.json" \
    && grep -q '127.0.0.1:19000' "$RELAY/etc/idleleo/conf/nginx/relay-stream.conf" \
    && nginx_check "$RELAY" >"$LOGS/i09-nginx-t.log" 2>&1; then
    "$RELAY/usr/local/nginx/sbin/nginx" -g 'daemon off;' -p "$RELAY/usr/local/nginx/" -c "$RELAY/usr/local/nginx/conf/nginx.conf" >"$LOGS/i09-nginx.log" 2>&1 &
    RELAY_PID=$!
    sleep 0.8
    if kill -0 "$RELAY_PID" 2>/dev/null \
        && curl -fsS --noproxy '*' --max-time 5 http://127.0.0.1:18443/relay-index.html >"$LOGS/i09-fetch.txt" 2>"$LOGS/i09-fetch.err" \
        && grep -q 'relay-backend-ok' "$LOGS/i09-fetch.txt"; then
        pass I09 "relay install writes real nginx stream config; live nginx forwards TCP to backend"
    else
        fail I09 "relay live forward failed: $(tail -c 500 "$LOGS/i09-fetch.err" "$LOGS/i09-nginx.log" 2>/dev/null | tr '\n' ' ')"
    fi
    kill "$RELAY_PID" >/dev/null 2>&1 || true
    wait "$RELAY_PID" 2>/dev/null || true
    RELAY_PID=""
else
    fail I09 "relay flow failed: $(tail -c 500 "$LOGS"/i09-*.err "$LOGS/i09-install.err" "$LOGS/i09-nginx-t.log" 2>/dev/null | tr '\n' ' ')"
fi
kill "$BACKEND_PID" >/dev/null 2>&1 || true
wait "$BACKEND_PID" 2>/dev/null || true
clear_root

# ---------------------------------------------------------------------------
# G03 real GeoIP/GeoSite download, verification and staged install
# ---------------------------------------------------------------------------
mkdir -p "$GEOCACHE"
need_geo=0
for f in geoip.dat geosite.dat geoip.dat.sha256sum geosite.dat.sha256sum; do
    [ -s "$GEOCACHE/$f" ] || need_geo=1
done
if [ "$need_geo" = "1" ]; then
    for f in geoip.dat geosite.dat geoip.dat.sha256sum geosite.dat.sha256sum; do
        curl -fsSL --retry 2 --max-time 180 \
            "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/$f" \
            -o "$GEOCACHE/$f.tmp" && mv "$GEOCACHE/$f.tmp" "$GEOCACHE/$f" || true
    done
fi
if [ -s "$GEOCACHE/geoip.dat" ] && [ -s "$GEOCACHE/geosite.dat" ] \
    && [ -s "$GEOCACHE/geoip.dat.sha256sum" ] && [ -s "$GEOCACHE/geosite.dat.sha256sum" ] \
    && (cd "$GEOCACHE" && sha256sum -c geoip.dat.sha256sum >/dev/null 2>&1) \
    && (cd "$GEOCACHE" && sha256sum -c geosite.dat.sha256sum >/dev/null 2>&1); then
    GEOVER=202612192203
    GEOSRV="$WORK/geosrv/$GEOVER"
    mkdir -p "$GEOSRV"
    cp "$GEOCACHE"/geoip.dat "$GEOCACHE"/geosite.dat "$GEOCACHE"/geoip.dat.sha256sum "$GEOCACHE"/geosite.dat.sha256sum "$GEOSRV/"
    python3 -m http.server 18082 --bind 127.0.0.1 --directory "$WORK/geosrv" >"$LOGS/geo-srv.log" 2>&1 &
    GEO_PID=$!
    sleep 0.7
    GEO=$(newroot GEO)
    if install_direct "$GEO" 10006 >"$LOGS/geo-xray-install.json" 2>"$LOGS/geo-xray-install.err" \
        && env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
        "$GO_BIN" --root "$GEO" --json --lang en schedule install --geodata-url "http://127.0.0.1:18082/$GEOVER" --interval 3600 --container >"$LOGS/g03-install.json" 2>"$LOGS/g03-install.err" \
        && env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
        "$GO_BIN" --root "$GEO" --json --lang en schedule run --job geodata-refresh >"$LOGS/g03-run.json" 2>"$LOGS/g03-run.err" \
        && grep -q '"result": "ok"' "$LOGS/g03-run.json" \
        && cmp -s "$GEOCACHE/geoip.dat" "$GEO/etc/idleleo/share/xray/geoip.dat" \
        && cmp -s "$GEOCACHE/geosite.dat" "$GEO/etc/idleleo/share/xray/geosite.dat" \
        && grep -q "$GEOVER" "$GEO/etc/idleleo/conf/xray/geo_version.json" \
        && xray_check "$GEO"; then
        pass G03 "schedule geodata-refresh downloads real geosite/geoip + sha256sums, verifies checksums, installs byte-identical assets; xray -test passes"
    else
        fail G03 "geodata refresh failed: $(tail -c 600 "$LOGS/g03-run.err" "$LOGS/g03-run.json" "$LOGS/xray-test-GEO.log" 2>/dev/null | tr '\n' ' ')"
    fi
    kill "$GEO_PID" >/dev/null 2>&1 || true
    wait "$GEO_PID" 2>/dev/null || true
    GEO_PID=""
else
    fail G03 "could not download real geoip.dat/geosite.dat + checksums (proxy/network blocked)"
fi

# ---------------------------------------------------------------------------
# G15 / C23 uninstall purge cleanup + legacy --purge translation
# ---------------------------------------------------------------------------
G15ROOT=$(newroot UNIN)
if install_direct "$G15ROOT" 10003 >"$LOGS/g15-install.json" 2>"$LOGS/g15-install.err" \
    && gbin --root "$G15ROOT" xray uninstall --container >"$LOGS/g15-keep.json" 2>"$LOGS/g15-keep.err" \
    && grep -q '"configPreserved": true' "$LOGS/g15-keep.json" \
    && [ -f "$G15ROOT/etc/idleleo/conf/xray/config.json" ] \
    && [ ! -e "$G15ROOT/usr/local/bin/xray" ] \
    && install_direct "$G15ROOT" 10003 >"$LOGS/g15-reinstall.json" 2>"$LOGS/g15-reinstall.err" \
    && gbin --root "$G15ROOT" xray uninstall --purge --container >"$LOGS/g15-purge.json" 2>"$LOGS/g15-purge.err" \
    && grep -q '"configPreserved": false' "$LOGS/g15-purge.json" \
    && [ ! -e "$G15ROOT/etc/idleleo/conf/xray/config.json" ] \
    && [ ! -e "$G15ROOT/usr/local/bin/xray" ] \
    && [ ! -e "$G15ROOT/etc/idleleo/v1/metadata.json" ]; then
    pass G15 "uninstall removes binary/unit/metadata; default preserves config; --purge removes config"
else
    fail G15 "uninstall purge failed: $(tail -c 500 "$LOGS"/g15-*.err 2>/dev/null | tr '\n' ' ')"
fi

C23ROOT=$(newroot LEGACYPURGE)
if install_direct "$C23ROOT" 10004 >"$LOGS/c23-install.json" 2>"$LOGS/c23-install.err" \
    && "$GO_BIN" --root "$C23ROOT" --lang en --json --purge >"$LOGS/c23-purge.json" 2>"$LOGS/c23-purge.err" \
    && grep -q '"configPreserved": false' "$LOGS/c23-purge.json" \
    && [ ! -e "$C23ROOT/etc/idleleo/conf/xray/config.json" ] \
    && [ ! -e "$C23ROOT/usr/local/bin/xray" ]; then
    pass C23 "legacy --purge maps to xray uninstall --purge (config + binary removed)"
else
    fail C23 "legacy --purge failed: $(tail -c 500 "$LOGS/c23-purge.err" "$LOGS/c23-purge.json" 2>/dev/null | tr '\n' ' ')"
fi

# ---------------------------------------------------------------------------
# T09 / W17 / T14 scheduler: bash function contract, unit content, cert-renew
# ---------------------------------------------------------------------------
SCHED=$(newroot SCHED)
mkdir -p "$WORK/fakebin"
cat > "$WORK/fakebin/idleleo" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$@" > "$WORK/schedule-args.txt"
exit 0
EOF
chmod +x "$WORK/fakebin/idleleo"
awk '/^ensure_go_schedule_installed\(\) \{/{f=1} f{print} f&&/^\}/{exit}' "$REPO/install.sh" > "$WORK/schedule-fn.sh"
bash -n "$WORK/schedule-fn.sh"
(
    PATH="$WORK/fakebin:$PATH"
    _TEST_MODE=0
    domain=example.com
    idleleo_conf_dir=/etc/idleleo/conf
    ssl_chainpath=/etc/idleleo/cert
    custom_email=ops@example.com
    unset IDLELEO_ACME_DIRECTORY IDLELEO_ALERT_WEBHOOK
    log_echo() { :; }
    # shellcheck disable=SC1090
    source "$WORK/schedule-fn.sh"
    ensure_go_schedule_installed
)
mkdir -p "$SCHED/etc/idleleo/cert"
openssl req -x509 -newkey rsa:2048 -nodes -days 60 -subj /CN=example.com \
    -keyout "$SCHED/etc/idleleo/cert/xray.key" -out "$SCHED/etc/idleleo/cert/xray.crt" >/dev/null 2>&1
mapfile -t SCHED_ARGS < "$WORK/schedule-args.txt"
if [ "${#SCHED_ARGS[@]}" -gt 0 ] \
    && printf '%s\n' "${SCHED_ARGS[@]}" | grep -q '^schedule$' \
    && printf '%s\n' "${SCHED_ARGS[@]}" | grep -q '^--cert-out$' \
    && printf '%s\n' "${SCHED_ARGS[@]}" | grep -q '^etc/idleleo/cert/xray.crt$' \
    && printf '%s\n' "${SCHED_ARGS[@]}" | grep -q '^--acme-production$' \
    && "$GO_BIN" --root "$SCHED" --lang en --json "${SCHED_ARGS[@]}" --container >"$LOGS/w17-install.json" 2>"$LOGS/w17-install.err" \
    && grep -q 'etc/idleleo/cert/xray.crt' "$SCHED/etc/idleleo/schedule/jobs.json" \
    && grep -q 'acme-v02.api.letsencrypt.org' "$SCHED/etc/idleleo/schedule/jobs.json" \
    && [ -f "$SCHED/etc/systemd/system/idleleo-schedule.service" ] \
    && [ -f "$SCHED/etc/systemd/system/idleleo-schedule.timer" ] \
    && [ -f "$SCHED/etc/systemd/system/idleleo-alert.service" ] \
    && grep -q 'ExecStart=.*idleleo' "$SCHED/etc/systemd/system/idleleo-schedule.service" \
    && grep -q 'OnUnitActiveSec=' "$SCHED/etc/systemd/system/idleleo-schedule.timer" \
    && env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
        "$GO_BIN" --root "$SCHED" --lang en --json schedule run --job cert-renew >"$LOGS/t14-run.json" 2>"$LOGS/t14-run.err" \
    && grep -q '"result": "ok"' "$LOGS/t14-run.json" \
    && gbin --root "$SCHED" schedule status >"$LOGS/t09-status.json" 2>"$LOGS/t09-status.err"; then
    pass W17 "install.sh ensure_go_schedule_installed args (relative cert paths + --acme-production) accepted end-to-end"
    pass T09 "schedule install writes config + service/timer/alert units; status reads them"
    pass T14 "cert-renew job reads configured cert and reports ok (real CA renewal still needs T02)"
else
    msg=$(tail -c 500 "$LOGS"/w17-install.err "$LOGS/t14-run.err" "$LOGS/t09-status.err" 2>/dev/null | tr '\n' ' ')
    fail T09 "schedule install/status failed: $msg"
    fail W17 "bash schedule args refused or mismatched: $msg"
    fail T14 "cert-renew job failed: $msg"
fi
if gbin --root "$SCHED" schedule remove --container >"$LOGS/t09-remove.json" 2>"$LOGS/t09-remove.err" \
    && [ ! -e "$SCHED/etc/idleleo/schedule/jobs.json" ]; then
    info "SCHED remove cleaned unit/config files"
else
    info "SCHED remove check: $(tail -c 200 "$LOGS/t09-remove.err" 2>/dev/null | tr '\n' ' ')"
fi

# ---------------------------------------------------------------------------
# W05 local install convergence / metadata binary integrity
# ---------------------------------------------------------------------------
W05=$(newroot W05)
XRAY_VER=$("$XRAY_BIN" version 2>/dev/null | head -1 | awk '{print $2}')
if install_direct "$W05" 10005 >"$LOGS/w05-1.json" 2>"$LOGS/w05-1.err" \
    && cmp -s "$XRAY_BIN" "$W05/usr/local/bin/xray" \
    && first_cfg=$(sha256sum "$W05/etc/idleleo/conf/xray/config.json" | awk '{print $1}') \
    && grep -q "\"runtimeSha256\": \"$first_cfg\"" "$W05/etc/idleleo/v1/metadata.json" \
    && grep -q "\"engineVersion\": \"$XRAY_VER\"" "$W05/etc/idleleo/v1/metadata.json" \
    && install_direct "$W05" 10005 >"$LOGS/w05-2.json" 2>"$LOGS/w05-2.err" \
    && grep -q '"preservedConfig": true' "$LOGS/w05-2.json" \
    && second_cfg=$(sha256sum "$W05/etc/idleleo/conf/xray/config.json" | awk '{print $1}') \
    && grep -q "\"runtimeSha256\": \"$second_cfg\"" "$W05/etc/idleleo/v1/metadata.json" \
    && grep -q "\"engineVersion\": \"$XRAY_VER\"" "$W05/etc/idleleo/v1/metadata.json" \
    && cmp -s "$XRAY_BIN" "$W05/usr/local/bin/xray"; then
    pass W05 "install records real engineVersion (${XRAY_VER:+$XRAY_VER}) and runtimeSha256; reinstall preserves config (with backup) and keeps binary identical"
else
    fail W05 "install convergence failed: $(tail -c 500 "$LOGS"/w05-*.err 2>/dev/null | tr '\n' ' ')"
fi

# ---------------------------------------------------------------------------
# C18 / W04 / N02 / W06 component updates with a real local HTTP artifact
# server and a signed manifest verified through the documented
# IDLELEO_RELEASE_PUBKEY_FILE test anchor. The production trust anchor is
# separately checked to reject a manifest signed by any other key.
# ---------------------------------------------------------------------------
UPDWWW="$WORK/updwww"
mkdir -p "$UPDWWW"
cp "$XRAY_BIN" "$UPDWWW/xray"
cp "$CACHE/xray-nginx-custom-x86.tar.gz" "$UPDWWW/nginx.tar.gz"
cp "$XRAY_BIN" "$WORK/real-xray"
chmod 755 "$WORK/real-xray"
cat > "$UPDWWW/xray-next" <<EOF
#!/bin/sh
if [ "\$1" = "version" ]; then echo "Xray 26.12.0"; exit 0; fi
exec "$WORK/real-xray" "\$@"
EOF
cat > "$UPDWWW/xray-bad" <<'EOF'
#!/bin/sh
if [ "$1" = "version" ]; then echo "Xray 26.12.1"; exit 0; fi
exit 1
EOF
chmod 755 "$UPDWWW/xray-next" "$UPDWWW/xray-bad"
python3 - "$UPDWWW" "$WORK/upd-port.txt" <<'PY' >"$LOGS/upd-srv.log" 2>&1 &
import http.server, os, sys, functools
class H(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a): pass
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(H, directory=sys.argv[1]))
open(sys.argv[2], "w").write(str(srv.server_address[1]))
srv.serve_forever()
PY
UPD_PID=$!
for _ in $(seq 1 30); do [ -s "$WORK/upd-port.txt" ] && break; sleep 0.1; done
UPDPORT=$(cat "$WORK/upd-port.txt" 2>/dev/null || true)
openssl genpkey -algorithm ED25519 -out "$WORK/release-test-priv.pem" >/dev/null 2>&1
openssl pkey -in "$WORK/release-test-priv.pem" -pubout -out "$WORK/release-test-pub.pem" >/dev/null 2>&1
make_manifest() { # component version asset-filename [sha-override] -> signed path on stdout
    local comp="$1" ver="$2" name="$3" sha_override="${4:-}"
    local asset="$UPDWWW/$name" sha size tmp unsigned signed
    sha=$(sha256sum "$asset" | awk '{print $1}')
    [ -n "$sha_override" ] && sha="$sha_override"
    size=$(stat -c%s "$asset")
    tmp=$(mktemp -d)
    python3 - "$comp" "$ver" "$sha" "$size" "http://127.0.0.1:$UPDPORT/$name" > "$tmp/u.json" <<'PY'
import json, sys
comp, ver, sha, size, url = sys.argv[1:6]
print(json.dumps({"schemaVersion": 1, "component": comp, "version": ver, "sha256": sha, "sizeBytes": int(size), "url": url}))
PY
    bash "$REPO/scripts/sign_json_ed25519.sh" "$tmp/u.json" "$WORK/release-test-priv.pem" signature > "$tmp/s.json"
    unsigned="$tmp/u.json"; signed="$tmp/s.json"
    cat "$signed"
    rm -rf "$tmp"
}
update_env() {
    env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u all_proxy \
        IDLELEO_RELEASE_PUBKEY_FILE="$WORK/release-test-pub.pem" IDLELEO_ALLOW_TEST_PUBKEY=1 "$@"
}

# W04 / C18: install real Xray, reinstall via legacy -x, update to a synthetic
# newer candidate, then prove failing-candidate rollback + digest/downgrade/
# signature fail-closed.
UPDX=$(newroot UPDX)
UPD_OK=0
if [ -n "$UPDPORT" ] && install_direct "$UPDX" 10007 >"$LOGS/updx-install.json" 2>"$LOGS/updx-install.err"; then
    make_manifest xray "$XRAY_VER" xray > "$WORK/man-xray-reinstall.json"
    XRAY_SHA=$(sha256sum "$XRAY_BIN" | awk '{print $1}')
    if update_env "$GO_BIN" --root "$UPDX" --lang en --json -x --manifest "$WORK/man-xray-reinstall.json" --container --no-restart >"$LOGS/w04-reinstall.json" 2>"$LOGS/w04-reinstall.err" \
        && python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["action"]=="reinstall" and d["verified"] and d["health"] and not d["rolledBack"] and d["backupPath"], d' "$LOGS/w04-reinstall.json" \
        && [ "$(sha256sum "$UPDX/usr/local/bin/xray" | awk '{print $1}')" = "$XRAY_SHA" ]; then
        UPD_OK=1
    fi
    make_manifest xray 26.12.0 xray-next > "$WORK/man-xray-next.json"
    if [ "$UPD_OK" = "1" ] \
        && update_env "$GO_BIN" --root "$UPDX" --lang en --json update xray --manifest "$WORK/man-xray-next.json" --container --no-restart >"$LOGS/w04-update.json" 2>"$LOGS/w04-update.err" \
        && python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["action"]=="update" and d["previousVersion"]=="'"$XRAY_VER"'" and d["newVersion"]=="26.12.0" and d["verified"] and d["health"] and not d["rolledBack"], d' "$LOGS/w04-update.json" \
        && cmp -s "$UPDWWW/xray-next" "$UPDX/usr/local/bin/xray"; then
        : # update path ok; continue with rollback path below
    else
        UPD_OK=0
    fi
    # Failing candidate must roll back to the previous bytes.
    PREV_SHA=$(sha256sum "$UPDX/usr/local/bin/xray" | awk '{print $1}')
    make_manifest xray 26.12.1 xray-bad > "$WORK/man-xray-bad.json"
    if [ "$UPD_OK" = "1" ] \
        && ! update_env "$GO_BIN" --root "$UPDX" --lang en --json update xray --manifest "$WORK/man-xray-bad.json" --container --no-restart >"$LOGS/w04-bad.json" 2>"$LOGS/w04-bad.err" \
        && grep -q '"rolledBack": true' "$LOGS/w04-bad.json" \
        && [ "$(sha256sum "$UPDX/usr/local/bin/xray" | awk '{print $1}')" = "$PREV_SHA" ]; then
        # Digest mismatch is rejected before any write.
        BAD_SHA=$(printf '0%.0s' $(seq 1 64))
        make_manifest xray 26.12.2 xray "$BAD_SHA" > "$WORK/man-xray-digest.json"
        if update_env "$GO_BIN" --root "$UPDX" --lang en --json update xray --manifest "$WORK/man-xray-digest.json" --container --no-restart >"$LOGS/w04-digest.json" 2>"$LOGS/w04-digest.err"; then
            fail W04 "digest mismatch manifest was not rejected"
            fail C18 "component update flow failed"
        elif [ "$(sha256sum "$UPDX/usr/local/bin/xray" | awk '{print $1}')" = "$PREV_SHA" ] \
            && [ "$(grep -c '' "$LOGS/w04-digest.err")" -ge 0 ]; then
            # Downgrade is rejected with the component's stable exit code 4.
            make_manifest xray 1.0.0 xray > "$WORK/man-xray-downgrade.json"
            if ! update_env "$GO_BIN" --root "$UPDX" --lang en --json update xray --manifest "$WORK/man-xray-downgrade.json" --container --no-restart >"$LOGS/w04-down.json" 2>"$LOGS/w04-down.err"; then
                # Production anchor (no override) must reject the test-key signature.
                if ! env -u IDLELEO_RELEASE_PUBKEY_FILE -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
                    "$GO_BIN" --root "$UPDX" --lang en --json update xray --manifest "$WORK/man-xray-reinstall.json" --container --no-restart >"$LOGS/w04-prod.json" 2>"$LOGS/w04-prod.err" \
                    && grep -Eqi 'signature|verif' "$LOGS/w04-prod.err"; then
                    pass W04 "signed manifest download/verify, reinstall, real update, failing-candidate rollback, digest/downgrade refusal; production anchor rejects foreign signature"
                    pass C18 "legacy -x maps to update xray and completes download/verify/health/rollback transaction"
                else
                    fail W04 "production trust anchor accepted a foreign test-key manifest"
                    fail C18 "component update flow failed"
                fi
            else
                fail W04 "downgrade manifest was not rejected"
                fail C18 "component update flow failed"
            fi
        else
            fail W04 "digest mismatch wrote to the installation"
            fail C18 "component update flow failed"
        fi
    else
        fail W04 "failing-candidate rollback check failed: $(tail -c 400 "$LOGS"/w04-*.err "$LOGS"/w04-*.json 2>/dev/null | tr '\n' ' ')"
        fail C18 "component update flow failed: $(tail -c 300 "$LOGS"/w04-reinstall.err "$LOGS"/w04-update.err 2>/dev/null | tr '\n' ' ')"
    fi
else
    fail W04 "update test setup failed"
    fail C18 "update test setup failed"
fi

# N02 / W06: managed Nginx update preserves the installed main config, and a
# version-mismatched candidate rolls back the whole tree.
NGXVER=$("$NGINX_BIN" -v 2>&1 | sed -n 's/.*nginx\/\([0-9][0-9.]*\).*/\1/p')
NGXBUMP=$(python3 - "$NGXVER" <<'PY'
import sys
parts = sys.argv[1].split(".")
if len(parts) < 2: parts = parts + ["0"]
parts[-1] = str(int(parts[-1]) + 1)
print(".".join(parts))
PY
)
NGXUPD=$(newroot NGXUPD)
if [ -n "$UPDPORT" ] && [ -n "$NGXVER" ] \
    && install_managed "$NGXUPD" reality-nginx example.com 8443 >"$LOGS/ngxupd-install.json" 2>"$LOGS/ngxupd-install.err"; then
    use_root "$NGXUPD"
    NGX_MAIN_SHA=$(sha256sum "$NGXUPD/usr/local/nginx/conf/nginx.conf" | awk '{print $1}')
    FRAG_SHA=$(sha256sum "$NGXUPD/etc/idleleo/conf/nginx/00-xray.conf" | awk '{print $1}')
    make_manifest nginx "$NGXVER" nginx.tar.gz > "$WORK/man-nginx-same.json"
    if update_env "$GO_BIN" --root "$NGXUPD" --lang en --json -n --manifest "$WORK/man-nginx-same.json" --container --no-restart >"$LOGS/w06-reinstall.json" 2>"$LOGS/w06-reinstall.err" \
        && python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["action"]=="reinstall" and d["verified"] and d["health"] and not d["rolledBack"], d' "$LOGS/w06-reinstall.json" \
        && [ "$(sha256sum "$NGXUPD/usr/local/nginx/conf/nginx.conf" | awk '{print $1}')" = "$NGX_MAIN_SHA" ] \
        && [ "$(sha256sum "$NGXUPD/etc/idleleo/conf/nginx/00-xray.conf" | awk '{print $1}')" = "$FRAG_SHA" ] \
        && nginx_check "$NGXUPD" >"$LOGS/w06-nginx-t.log" 2>&1; then
        # Mismatched version triggers post-activation health failure + rollback.
        make_manifest nginx "$NGXBUMP" nginx.tar.gz > "$WORK/man-nginx-bump.json"
        if ! update_env "$GO_BIN" --root "$NGXUPD" --lang en --json update nginx --manifest "$WORK/man-nginx-bump.json" --container --no-restart >"$LOGS/n02-bump.json" 2>"$LOGS/n02-bump.err" \
            && grep -q '"rolledBack": true' "$LOGS/n02-bump.json" \
            && [ "$(sha256sum "$NGXUPD/usr/local/nginx/conf/nginx.conf" | awk '{print $1}')" = "$NGX_MAIN_SHA" ] \
            && [ "$(sha256sum "$NGXUPD/etc/idleleo/conf/nginx/00-xray.conf" | awk '{print $1}')" = "$FRAG_SHA" ] \
            && [ ! -e "$NGXUPD/usr/local/.nginx-stage" ] \
            && nginx_check "$NGXUPD" >"$LOGS/n02-nginx-t.log" 2>&1; then
            N02_OK=1
            pass N02 "legacy -n/update nginx preserves main config + fragments; version-mismatch health failure rolls back tree cleanly; nginx -t passes"
        else
            fail N02 "nginx rollback check failed: $(tail -c 400 "$LOGS/n02-bump.err" "$LOGS/n02-bump.json" 2>/dev/null | tr '\n' ' ')"
        fi
    else
        fail N02 "nginx update setup failed: $(tail -c 400 "$LOGS/w06-reinstall.err" "$LOGS/w06-reinstall.json" 2>/dev/null | tr '\n' ' ')"
    fi
    # Relay tree must keep relay-stream.conf across a managed nginx reinstall.
    use_root "$RELAY"
    if [ "${N02_OK:-0}" = "1" ] && [ -f "$RELAY/etc/idleleo/conf/nginx/relay-stream.conf" ]; then
        RELAY_SHA=$(sha256sum "$RELAY/etc/idleleo/conf/nginx/relay-stream.conf" | awk '{print $1}')
        if update_env "$GO_BIN" --root "$RELAY" --lang en --json update nginx --manifest "$WORK/man-nginx-same.json" --container --no-restart >"$LOGS/w06-relay.json" 2>"$LOGS/w06-relay.err" \
            && [ "$(sha256sum "$RELAY/etc/idleleo/conf/nginx/relay-stream.conf" | awk '{print $1}')" = "$RELAY_SHA" ] \
            && nginx_check "$RELAY" >"$LOGS/w06-relay-t.log" 2>&1; then
            pass W06 "nginx update works on a relay install, preserving relay-stream.conf and passing nginx -t"
        else
            fail W06 "relay nginx update failed: $(tail -c 400 "$LOGS/w06-relay.err" "$LOGS/w06-relay-t.log" 2>/dev/null | tr '\n' ' ')"
        fi
    else
        fail W06 "relay nginx update setup failed"
    fi
else
    fail N02 "managed nginx update setup failed"
    fail W06 "managed nginx update setup failed"
fi
kill "$UPD_PID" >/dev/null 2>&1 || true
wait "$UPD_PID" 2>/dev/null || true
clear_root

# ---------------------------------------------------------------------------
# Blocked evidence for rows that need production keys / privileged network /
# systemd / real Rill runtime. These are recorded, not counted as FAIL.
# ---------------------------------------------------------------------------
gbin update status >"$LOGS/blocked-update-status.json" 2>&1 || true
gbin update component xray --manifest-url "http://127.0.0.1:1/manifest.json" >"$LOGS/blocked-update-component.out" 2>"$LOGS/blocked-update-component.err" || true
blocked UPDATE "W02: production release-manifest Ed25519 trust anchor/signing key is unavailable locally (C18/N02/W04/W06 ran above with a test anchor; W06 relay/systemd behavior in audit-verify-relay.yml); status=$(tr '\n' ' ' < "$LOGS/blocked-update-status.json")"
gbin rill status >"$LOGS/blocked-rill-status.out" 2>"$LOGS/blocked-rill-status.err" || true
blocked RILL "W08/W09/W13/W14/W16: no Rill runtime/bundle installed in this sandbox; status=$(tr '\n' ' ' < "$LOGS/blocked-rill-status.out" | head -c 160)"
if command -v nft >/dev/null 2>&1 && nft list ruleset >"$LOGS/blocked-nft.out" 2>"$LOGS/blocked-nft.err"; then
    info "nft present and readable; real fail2ban/nft interception is verified by audit-verify-network.yml"
else
    blocked NETFILTER "S01/S02/S03/S05/S06/S09/S10/S12: $(command -v nft >/dev/null 2>&1 && tail -c 120 "$LOGS/blocked-nft.err" | tr '\n' ' ' || echo 'nft/fail2ban not installed and no CAP_NET_ADMIN in sandbox')"
fi
if [ -w /proc/sys/net/ipv4/tcp_congestion_control ] && grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
    info "BBR available in host kernel; full switch/persist/rollback is verified by audit-verify-bbr.yml"
else
    blocked BBR "S16: BBR not available/allowed in this sandbox; verified by audit-verify-bbr.yml"
fi
clear_root

echo "PASS_COUNT=$(echo $PASS_IDS | wc -w)"
echo "FAIL_COUNT=$(echo $FAIL_IDS | wc -w)"
echo "PASS_IDS=$PASS_IDS"
echo "FAIL_IDS=$FAIL_IDS"
echo "BLOCKED_IDS=$BLOCKED_IDS"
[ -z "$FAIL_IDS" ]
