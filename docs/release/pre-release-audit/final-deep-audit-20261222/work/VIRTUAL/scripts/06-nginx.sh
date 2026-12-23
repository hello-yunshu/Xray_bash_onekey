#!/usr/bin/env bash
# 06-nginx.sh — 系统 nginx 真实配置校验：静态站点 + stream 动态模块中继；记录版本/模块边界。
# 不改产品源码；状态写在 work/VIRTUAL/sandboxes/nginx-* 与 evidence/。
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EV="$HERE/../evidence"
mkdir -p "$EV"
ROOT="$HERE/../sandboxes/nginx-static"
rm -rf "$ROOT"; mkdir -p "$ROOT/logs" "$ROOT/tmp/body" "$ROOT/tmp/proxy" "$ROOT/www" "$ROOT/run"

# 0) 版本与模块清单
{ nginx -V 2>&1; echo "--- modules dir ---"; ls -1 /usr/lib/nginx/modules/ 2>&1; } | tee "$EV/06-nginx-modules.txt"

echo "VIRTUAL-NGINX-MARKER" > "$ROOT/www/index.html"

# 1) 静态站点配置（http，13463；避开宿主占用端口）
cat > "$ROOT/http.conf" <<EOF
worker_processes 1;
pid "$ROOT/run/nginx.pid";
error_log "$ROOT/logs/error.log";
events { worker_connections 64; }
http {
  access_log "$ROOT/logs/access.log";
  client_body_temp_path "$ROOT/tmp/body";
  proxy_temp_path "$ROOT/tmp/proxy";
  server {
    listen 13463;
    root "$ROOT/www";
    index index.html;
  }
}
EOF

echo "== nginx -t http.conf =="
nginx -t -c "$ROOT/http.conf" 2>&1 | tee "$EV/06-nginx-http-test.txt"
echo "http-test-exit=${PIPESTATUS[0]}"

nginx -c "$ROOT/http.conf" 2>&1
sleep 1
curl -sS -m 8 -o "$ROOT/body-http.txt" -w "http-http=%{http_code}\n" http://127.0.0.1:13463/index.html
echo "http body: $(cat "$ROOT/body-http.txt" 2>/dev/null)"

# 2) stream 动态模块中继配置（13464 -> 127.0.0.1:13461，目标站点由 04 场景提供；此处独立起一个 13461 目标）
python3 -m http.server 13461 --bind 127.0.0.1 --directory "$ROOT/www" > "$ROOT/target.log" 2>&1 &
TGT=$!

cat > "$ROOT/stream.conf" <<EOF
load_module /usr/lib/nginx/modules/ngx_stream_module.so;
worker_processes 1;
pid "$ROOT/run/nginx-stream.pid";
error_log "$ROOT/logs/error-stream.log";
events { worker_connections 64; }
stream {
  server {
    listen 13464;
    proxy_pass 127.0.0.1:13461;
  }
}
EOF

echo "== nginx -t stream.conf =="
nginx -t -c "$ROOT/stream.conf" 2>&1 | tee "$EV/06-nginx-stream-test.txt"
echo "stream-test-exit=${PIPESTATUS[0]}"

if [ "${PIPESTATUS[0]}" -eq 0 ]; then
  nginx -c "$ROOT/stream.conf" 2>&1
  sleep 1
  curl -sS -m 8 -o "$ROOT/body-stream.txt" -w "stream-http=%{http_code}\n" http://127.0.0.1:13464/index.html
  echo "stream body: $(cat "$ROOT/body-stream.txt" 2>/dev/null)"
fi

kill "$TGT" 2>/dev/null
pkill -f "nginx: master" 2>/dev/null
echo "---- 06 done ----"
