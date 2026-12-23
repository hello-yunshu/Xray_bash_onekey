#!/usr/bin/env bash
# 06b-nginx-quic.sh — 新旧 nginx 版本对照：stock 1.18（无 v3/quic）与官方 1.26.1
# （编译含 http_v3_module / stream 静态）。验证配置解析与 stream 中继；HTTP/3 仅校验
# 模块存在与配置可解析，本机 curl 无 h3 客户端，真实 QUIC 握手记为环境边界。
# 不改产品源码；1.26.1 二进制来自 nginx.org jammy deb 解压，未安装到宿主。
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EV="$HERE/../evidence"
ROOT="$HERE/../sandboxes/nginx-quic"
NG126="$HERE/../bin/nginx-1.26.1"
mkdir -p "$EV" "$ROOT/certs" "$ROOT/logs" "$ROOT/run" "$ROOT/www" "$ROOT/tmp"
echo "VIRTUAL-NGINX-MARKER" > "$ROOT/www/index.html"

# 自签证书（仅本地配置解析用，非 ACME 产物）
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$ROOT/certs/cert.key" -out "$ROOT/certs/cert.crt" \
  -days 1 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" >/dev/null 2>&1

{
  echo "## stock 1.18 版本与编译参数"
  /usr/sbin/nginx -v 2>&1
  /usr/sbin/nginx -V 2>&1 | tr ' ' '\n' | grep -iE "v3|quic|http_v2|stream" || echo "  (stock 1.18: 无 http_v3/quic 标志；stream 依赖动态模块)"
  echo
  echo "## 1.26.1 版本与编译参数"
  "$NG126" -v 2>&1
  "$NG126" -V 2>&1 | tr ' ' '\n' | grep -iE "v3|quic|http_v2|stream"
} > "$EV/06b-nginx-quic-modules.txt" 2>&1

# ---------- 1) stock 1.18：http3 指令应被拒绝 ----------
cat > "$ROOT/http3-stock.conf" <<EOF
worker_processes 1;
pid "$ROOT/run/nginx-stock.pid";
error_log "$ROOT/logs/error-stock.log";
events { worker_connections 64; }
http {
  access_log "$ROOT/logs/access-stock.log";
  server {
    listen 13470 ssl;
    http3 on;
    ssl_certificate "$ROOT/certs/cert.crt";
    ssl_certificate_key "$ROOT/certs/cert.key";
    root "$ROOT/www";
  }
}
EOF
echo "== stock 1.18 nginx -t（http3 on，预期拒绝） =="
/usr/sbin/nginx -t -c "$ROOT/http3-stock.conf" 2>&1 | tee "$EV/06b-http3-stock-reject.txt"
echo "stock-http3-test-exit=${PIPESTATUS[0]}"

# ---------- 2) 1.26.1：http3 配置解析 ----------
cat > "$ROOT/http3-new.conf" <<EOF
worker_processes 1;
pid "$ROOT/run/nginx-new.pid";
error_log "$ROOT/logs/error-new.log";
events { worker_connections 64; }
http {
  access_log "$ROOT/logs/access-new.log";
  client_body_temp_path "$ROOT/tmp/body";
  proxy_temp_path "$ROOT/tmp/proxy";
  fastcgi_temp_path "$ROOT/tmp/fastcgi";
  uwsgi_temp_path "$ROOT/tmp/uwsgi";
  scgi_temp_path "$ROOT/tmp/scgi";
  server {
    listen 13470 ssl;
    http3 on;
    ssl_certificate "$ROOT/certs/cert.crt";
    ssl_certificate_key "$ROOT/certs/cert.key";
    root "$ROOT/www";
  }
}
EOF
echo "== 1.26.1 nginx -t（http3 on，预期解析通过） =="
"$NG126" -t -c "$ROOT/http3-new.conf" 2>&1 | tee "$EV/06b-http3-new-parse.txt"
echo "new-http3-test-exit=${PIPESTATUS[0]}"

# ---------- 3) 1.26.1：stream 静态模块中继 ----------
python3 -m http.server 13461 --bind 127.0.0.1 --directory "$ROOT/www" > "$ROOT/target.log" 2>&1 &
TGT=$!

cat > "$ROOT/stream-new.conf" <<EOF
worker_processes 1;
pid "$ROOT/run/nginx-stream-new.pid";
error_log "$ROOT/logs/error-stream-new.log";
events { worker_connections 64; }
stream {
  server {
    listen 13464;
    proxy_pass 127.0.0.1:13461;
  }
}
EOF
echo "== 1.26.1 nginx -t（stream 静态中继） =="
"$NG126" -t -c "$ROOT/stream-new.conf" 2>&1 | tee "$EV/06b-stream-new-test.txt"
echo "new-stream-test-exit=${PIPESTATUS[0]}"
if [ "${PIPESTATUS[0]}" -eq 0 ]; then
  "$NG126" -c "$ROOT/stream-new.conf" 2>&1
  sleep 1
  curl -sS -m 8 -o "$ROOT/body-stream-new.txt" -w "stream-new-http=%{http_code}\n" http://127.0.0.1:13464/index.html
  echo "stream-new body: $(cat "$ROOT/body-stream-new.txt" 2>/dev/null)"
fi

kill "$TGT" 2>/dev/null
pkill -f "nginx-1.26.1: master" 2>/dev/null
echo "---- 06b done ----"
