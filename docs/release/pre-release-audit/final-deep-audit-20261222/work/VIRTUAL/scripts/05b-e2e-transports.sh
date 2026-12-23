#!/usr/bin/env bash
# 05b-e2e-transports.sh — gRPC / XHTTP 真实端到端中继补证。
# 复用 05 生成的 sr-grpc / sr-xhttp 服务端配置；隔离 netns 内起两个服务端、
# 本地测试站、两个 xray 客户端 socks，经 grpc / xhttp 出站回连测试站并比对标记。
# 不改产品源码；状态写在 work/VIRTUAL/sandboxes/run-e2e-t/ 与 evidence/。
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EV="$HERE/../evidence"
ROOT_BASE="$HERE/../sandboxes"
RUN="$ROOT_BASE/run-e2e-t"
XRAY="${XRAY:-$HERE/../bin/xray}"
mkdir -p "$EV" "$RUN/grpc" "$RUN/xhttp" "$RUN/target"

GRPC_CONF="$ROOT_BASE/sr-grpc/etc/idleleo/conf/xray/config.json"
XHTTP_CONF="$ROOT_BASE/sr-xhttp/etc/idleleo/conf/xray/config.json"

# 从服务端配置提取出站参数
GRPC_ID="$(python3 -c "import json;print(json.load(open('$GRPC_CONF'))['inbounds'][1]['settings']['clients'][0]['id'])")"
GRPC_PORT="$(python3 -c "import json;print(json.load(open('$GRPC_CONF'))['inbounds'][1]['port'])")"
GRPC_SVC="$(python3 -c "import json;print(json.load(open('$GRPC_CONF'))['inbounds'][1]['streamSettings']['grpcSettings']['serviceName'])")"
XHTTP_ID="$(python3 -c "import json;print(json.load(open('$XHTTP_CONF'))['inbounds'][1]['settings']['clients'][0]['id'])")"
XHTTP_PORT="$(python3 -c "import json;print(json.load(open('$XHTTP_CONF'))['inbounds'][1]['port'])")"
XHTTP_PATH="$(python3 -c "import json;print(json.load(open('$XHTTP_CONF'))['inbounds'][1]['streamSettings']['xhttpSettings']['path'])")"

echo "VIRTUAL-E2E-MARKER-20261223" > "$RUN/target/index.html"

# gRPC 客户端：socks 13465 -> 127.0.0.1:$GRPC_PORT (grpc, serviceName=$GRPC_SVC)
cat > "$RUN/grpc/client.json" <<EOF
{
  "log": { "loglevel": "warning" },
  "inbounds": [{
    "tag": "socks-in", "listen": "127.0.0.1", "port": 13465,
    "protocol": "socks", "settings": { "auth": "noauth" }
  }],
  "outbounds": [{
    "protocol": "vless",
    "settings": { "address": "127.0.0.1", "port": $GRPC_PORT, "id": "$GRPC_ID", "encryption": "none" },
    "streamSettings": { "network": "grpc", "grpcSettings": { "serviceName": "$GRPC_SVC", "multiMode": true } }
  }]
}
EOF

# XHTTP 客户端：socks 13466 -> 127.0.0.1:$XHTTP_PORT (xhttp, path=$XHTTP_PATH)
cat > "$RUN/xhttp/client.json" <<EOF
{
  "log": { "loglevel": "warning" },
  "inbounds": [{
    "tag": "socks-in", "listen": "127.0.0.1", "port": 13466,
    "protocol": "socks", "settings": { "auth": "noauth" }
  }],
  "outbounds": [{
    "protocol": "vless",
    "settings": { "address": "127.0.0.1", "port": $XHTTP_PORT, "id": "$XHTTP_ID", "encryption": "none" },
    "streamSettings": { "network": "xhttp", "xhttpSettings": { "path": "$XHTTP_PATH", "mode": "auto" } }
  }]
}
EOF

cat > "$RUN/inner.sh" <<EOF
#!/usr/bin/env bash
set -u
mount -t tmpfs tmpfs /var/log
mkdir -p /var/log/xray
XRAY="$XRAY"
GRPC_CONF="$GRPC_CONF"
XHTTP_CONF="$XHTTP_CONF"
RUN="$RUN"

echo "== [1/5] xray -test 服务端配置 =="
"\$XRAY" -test -config "\$GRPC_CONF" >/dev/null 2>&1; echo "grpc-srv-test-exit=\$?"
"\$XRAY" -test -config "\$XHTTP_CONF" >/dev/null 2>&1; echo "xhttp-srv-test-exit=\$?"

echo "== [2/5] xray -test 客户端配置 =="
"\$XRAY" -test -config "\$RUN/grpc/client.json" >/dev/null 2>&1; echo "grpc-cli-test-exit=\$?"
"\$XRAY" -test -config "\$RUN/xhttp/client.json" >/dev/null 2>&1; echo "xhttp-cli-test-exit=\$?"

echo "== [3/5] 启动两个服务端 + 目标站点 =="
"\$XRAY" run -config "\$GRPC_CONF" > "\$RUN/grpc/server.log" 2>&1 &
SG=\$!
"\$XRAY" run -config "\$XHTTP_CONF" > "\$RUN/xhttp/server.log" 2>&1 &
SX=\$!
python3 -m http.server 13461 --bind 127.0.0.1 --directory "\$RUN/target" > "\$RUN/target.log" 2>&1 &
TG=\$!
sleep 2

echo "== [4/5] 启动两个客户端 =="
"\$XRAY" run -config "\$RUN/grpc/client.json" > "\$RUN/grpc/client.log" 2>&1 &
CG=\$!
"\$XRAY" run -config "\$RUN/xhttp/client.json" > "\$RUN/xhttp/client.log" 2>&1 &
CX=\$!
sleep 2

echo "== [5/5] 经 gRPC 客户端回连测试站 =="
curl -sS --socks5 127.0.0.1:13465 -m 8 http://127.0.0.1:13461/index.html -o "\$RUN/body-grpc.txt" -w "grpc-http=%{http_code}\n" 2>&1
echo "== 经 XHTTP 客户端回连测试站 =="
curl -sS --socks5 127.0.0.1:13466 -m 8 http://127.0.0.1:13461/index.html -o "\$RUN/body-xhttp.txt" -w "xhttp-http=%{http_code}\n" 2>&1

kill \$SG \$SX \$TG \$CG \$CX 2>/dev/null
EOF
chmod +x "$RUN/inner.sh"

unshare -Urm bash "$RUN/inner.sh" 2>&1 | tee "$EV/05b-e2e-transports.txt"

echo "---- grpc body ----"; cat "$RUN/body-grpc.txt" 2>/dev/null
echo "---- xhttp body ----"; cat "$RUN/body-xhttp.txt" 2>/dev/null
echo "---- grpc client log ----"; tail -15 "$RUN/grpc/client.log" 2>/dev/null
echo "---- xhttp client log ----"; tail -15 "$RUN/xhttp/client.log" 2>/dev/null
