#!/usr/bin/env bash
# Reproducible native verification for the six previously UNVERIFIED P1 items:
# I01 (reality-nginx), I04 (reality-nginx + transport), I05 (reality-balance primary),
# I06 (reality-balance secondary), N01 (custom prebuilt managed Nginx), N05 (Reality stream template).
# Uses a disposable sandbox root, the real nginx binary (with dynamic stream module),
# the real xray binary and the candidate idleleo binary. No systemd unit is started.
set -euo pipefail

GO_BIN=${GO_BIN:-/tmp/idleleo-p2}
XRAY_BIN=${XRAY_BIN:-/tmp/xraybin/xray}
NGINX_BIN=${NGINX_BIN:-/usr/sbin/nginx}
WORK=${WORK:-/tmp/p1-nginx-native}
RUN_AS=${RUN_AS:-}
if [ "$(id -u)" -ne 0 ]; then RUN_AS="sudo -n"; fi
OPENS_SSL=${OPENS_SSL:-openssl}
STREAM_MODULE=${STREAM_MODULE:-/usr/lib/nginx/modules/ngx_stream_module.so}

command -v "$NGINX_BIN" >/dev/null 2>&1 || [ -x "$NGINX_BIN" ] || { echo "BLOCKED: nginx binary $NGINX_BIN missing" >&2; exit 2; }
[ -x "$XRAY_BIN" ] || { echo "BLOCKED: xray binary $XRAY_BIN missing" >&2; exit 2; }
[ -x "$GO_BIN" ] || { echo "BLOCKED: idleleo binary $GO_BIN missing" >&2; exit 2; }
[ -f "$STREAM_MODULE" ] || { echo "NOTE: stream module $STREAM_MODULE not found; static-stream nginx still works" >&2; }

test -n "$WORK" && test "$WORK" != "/" && $RUN_AS rm -rf -- "$WORK"
$RUN_AS mkdir -p "$WORK"
$RUN_AS chown "$(id -u):$(id -g)" "$WORK"
# Nginx config uses the idleleo-nginx account and /etc/idleleo/conf/nginx includes.
if [ "$(id -u)" -eq 0 ]; then
  getent group idleleo-nginx >/dev/null || groupadd --system idleleo-nginx
  getent passwd idleleo-nginx >/dev/null || useradd --system --gid idleleo-nginx --no-create-home --shell /usr/sbin/nologin idleleo-nginx
fi

prepare_root() {
  local id=$1
  $RUN_AS mkdir -p "$WORK/$id"
  printf 'I_ACCEPT_DISPOSABLE_SANDBOX\n' | $RUN_AS tee "$WORK/$id/.idleleo-phase01-sandbox" >/dev/null
}

run_install() {
  local expect_nginx=$1; local id=$2; shift 2
  prepare_root "$id"
  echo "== $id: idleleo install $*"
  $RUN_AS "$GO_BIN" --root "$WORK/$id" --json --lang en xray install "$@" \
    --port 8443 --public-port 8443 --listen 127.0.0.1 \
    --binary "$XRAY_BIN" --external-nginx-managed --nginx-bin "$NGINX_BIN" \
    --no-service --container > "$WORK/$id.json" 2> "$WORK/$id.err"
  python3 - "$WORK/$id.json" "$id" "$expect_nginx" <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); ident=sys.argv[2]; expect=sys.argv[3]=="1"
ok=(d.get('validatorExit',0)==0 and (not expect or d.get('nginxVerified') is True))
print(f"RESULT {ident} rc=0 nginxRequired={expect} nginxVerified={d.get('nginxVerified')} validatorExit={d.get('validatorExit')} mode={d.get('mode')} transport={d.get('transport')}")
if not ok:
    print(d); sys.exit(1)
PY
}

run_install 1 I01 --mode reality-nginx --domain example.com --transport raw
run_install 1 I04 --mode reality-nginx --domain example.com --transport xhttp
run_install 1 I05 --mode reality-balance --domain example.com --transport raw --role primary --backend 127.0.0.2:9444
run_install 0 I06 --mode reality-balance --domain example.com --transport raw --role secondary

# N01: build an offline artifact cache from the real nginx binary, then install as managed Nginx.
CACHE="$WORK/nginx-cache"
STAGE="$WORK/nginx-stage"
mkdir -p "$CACHE" "$STAGE/nginx/sbin" "$STAGE/nginx/conf" "$STAGE/nginx/logs"
cp "$NGINX_BIN" "$STAGE/nginx/sbin/nginx"
MODULE_LINE=""
if [ -f "$STREAM_MODULE" ]; then MODULE_LINE="load_module $STREAM_MODULE;"; fi
printf '%s\nworker_processes 1;\nevents { worker_connections 128; }\nhttp {}\n' "$MODULE_LINE" > "$STAGE/nginx/conf/nginx.conf"
tar -C "$STAGE" -czf "$CACHE/xray-nginx-custom-x86.tar.gz" nginx
python3 - "$CACHE" "$STAGE/nginx/sbin/nginx" <<'PY'
import hashlib,json,os,sys
base,binp=sys.argv[1],sys.argv[2]
tar=os.path.join(base,'xray-nginx-custom-x86.tar.gz'); data=open(tar,'rb').read(); binb=open(binp,'rb').read()
sha=lambda b: hashlib.sha256(b).hexdigest()
vers={"nginx_build":"2026.10.15.7679","nginx":"1.26.3","openssl":"","jemalloc":"","pcre2":"","zlib":""}
m={"schema_version":1,"tag":"v2026.10.15.7679","generated_at":"2026-12-20T00:00:00Z","versions":vers,"assets":[{"arch":"x86","filename":"xray-nginx-custom-x86.tar.gz","sha256":sha(data),"size_bytes":len(data),"binary_sha256":sha(binb),"link_mode":"glibc","versions":vers}]}
open(os.path.join(base,'versions.json'),'w').write(json.dumps({"nginx_build_online_version":"2026.10.15.7679"}))
open(os.path.join(base,'release-manifest.json'),'w').write(json.dumps(m))
PY
prepare_root N01
cleanup_links() { $RUN_AS rm -f /etc/idleleo /usr/local/nginx; }
trap cleanup_links EXIT
$RUN_AS ln -sfn "$WORK/N01/etc/idleleo" /etc/idleleo
$RUN_AS ln -sfn "$WORK/N01/usr/local/nginx" /usr/local/nginx
$RUN_AS env IDLELEO_NGINX_CACHE="$CACHE" "$GO_BIN" --root "$WORK/N01" --json --lang en xray install \
  --mode reality-nginx --domain example.com --transport raw --port 8443 --public-port 8443 --listen 127.0.0.1 \
  --binary "$XRAY_BIN" --no-service --container > "$WORK/N01.json" 2> "$WORK/N01.err"
python3 - "$WORK/N01.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
ok=d.get('nginxVerified') is True and d.get('nginxManaged') is True and d.get('validatorExit',0)==0
print(f"RESULT N01 rc=0 nginxVerified={d.get('nginxVerified')} nginxManaged={d.get('nginxManaged')} validatorExit={d.get('validatorExit')} warnings={len(d.get('warnings') or [])}")
if not ok: print(d); sys.exit(1)
PY
$RUN_AS "$WORK/N01/usr/local/nginx/sbin/nginx" -v 2>&1 | sed 's/^/N01 installed binary: /'
cleanup_links
trap - EXIT

# N05: run real nginx with the generated stream map and prove known SNI routes to Reality
# upstream while unknown SNI is rejected by the isolate server (TLS alert 112).
N05="$WORK/N05"
mkdir -p "$N05/logs" "$N05/conf"
$RUN_AS cp "$WORK/I01/etc/idleleo/conf/nginx/"* "$N05/conf/"
$RUN_AS chown -R "$(id -u):$(id -g)" "$N05"
"$OPENS_SSL" req -x509 -newkey rsa:2048 -nodes -keyout "$N05/key.pem" -out "$N05/cert.pem" -days 1 -subj "/CN=example.com" >/dev/null 2>&1
sed -e "s#/etc/idleleo/conf/nginx#$N05/conf#g" -e "s#/usr/local/nginx/logs#$N05/logs#g" -e 's#listen 8443#listen 18443#' "$N05/conf/00-xray.conf" > "$N05/00-xray.conf"
{
  [ -f "$STREAM_MODULE" ] && echo "load_module $STREAM_MODULE;"
  echo 'worker_processes 1;'
  echo "pid $N05/nginx.pid;"
  echo "error_log $N05/logs/error.log notice;"
  echo 'events { worker_connections 128; }'
  cat "$N05/00-xray.conf"
  echo "http { include $N05/conf/03-isolate.conf; }"
} > "$N05/nginx.conf"
"$NGINX_BIN" -t -c "$N05/nginx.conf" -p "$N05"
cat > "$N05/tls_server.py" <<'PY'
import socket, ssl
import os
base=os.environ['N05_DIR']
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(base+'/cert.pem',base+'/key.pem')
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('127.0.0.1',9443)); s.listen(5)
while True:
    c,_=s.accept()
    try:
        t=ctx.wrap_socket(c,server_side=True); t.recv(1); t.close()
    except Exception: pass
PY
N05_DIR="$N05" python3 "$N05/tls_server.py" >/dev/null 2>&1 & TLS_PID=$!
$RUN_AS "$NGINX_BIN" -c "$N05/nginx.conf" -p "$N05"
sleep 1
KNOWN=$(echo | timeout 5 "$OPENS_SSL" s_client -connect 127.0.0.1:18443 -servername example.com -brief 2>&1 || true)
UNKNOWN=$(echo | timeout 5 "$OPENS_SSL" s_client -connect 127.0.0.1:18443 -servername evil.example -brief 2>&1 || true)
echo "RESULT N05 known_sni_handshake=$(echo "$KNOWN" | grep -c 'CONNECTION ESTABLISHED') unknown_sni_reject=$(echo "$UNKNOWN" | grep -c 'unrecognized name')"
echo "$KNOWN" | grep -E 'CONNECTION ESTABLISHED|Peer certificate' | sed 's/^/N05 known: /'
echo "$UNKNOWN" | grep -E 'unrecognized name|alert' | sed 's/^/N05 unknown: /'
grep -q 'CONNECTION ESTABLISHED' <<<"$KNOWN"
grep -q 'unrecognized name' <<<"$UNKNOWN"
kill "$TLS_PID" 2>/dev/null || true
$RUN_AS kill "$(cat "$N05/nginx.pid")" 2>/dev/null || true

# I06: start the real xray process with the secondary config and assert it listens.
I06_LOG="$WORK/I06-run.log"
$RUN_AS "$XRAY_BIN" run -config "$WORK/I06/etc/idleleo/conf/xray/config.json" > "$I06_LOG" 2>&1 & XRAY_PID=$!
sleep 1
if $RUN_AS ss -ltn 2>/dev/null | grep -q ':8443 ' || $RUN_AS ss -ltn 2>/dev/null | grep -q ':8443$'; then
  echo "RESULT I06 real xray process listening on 8443"
else
  echo "RESULT I06 listener check failed"; cat "$I06_LOG"; kill "$XRAY_PID" 2>/dev/null || true; exit 1
fi
kill "$XRAY_PID" 2>/dev/null || true
echo "ALL P1 NATIVE NGINX CHECKS PASSED"
