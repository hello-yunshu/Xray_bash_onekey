#!/usr/bin/env bash
# 04-e2e-xray.sh — 真实 xray 服务端 + 客户端，隔离 netns 内端到端验证 WS 与 Reality/raw 握手与中继。
#
# 前置：03 脚本已在 $ROOT 安装好服务端配置（idleleo 生成、真实 xray -test 通过）。
# 本脚本不改产品源码；所有状态写在 work/VIRTUAL/sandboxes/ 与 evidence/。
#
# 用法：
#   ROOT=<server sandbox root> XRAY=<xray bin> IDLELEO=<idleleo bin> bash 04-e2e-xray.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EV="$HERE/../evidence"
mkdir -p "$EV"

ROOT="${ROOT:-$HERE/../sandboxes/sr-reality-ws}"
XRAY="${XRAY:-$HERE/../bin/xray}"
IDLELEO="${IDLELEO:-$HERE/../bin/idleleo}"
RUN="$HERE/../sandboxes/run-e2e"
rm -rf "$RUN"
mkdir -p "$RUN/ws" "$RUN/reality" "$RUN/target"

# 服务端参数（来自已安装的 config.json）
SRV_CONF="$ROOT/etc/idleleo/conf/xray/config.json"
CLIENT_ID="$(python3 -c "import json;print(json.load(open('$SRV_CONF'))['inbounds'][1]['settings']['clients'][0]['id'])")"
WS_PATH="$(python3 -c "import json;print(json.load(open('$SRV_CONF'))['inbounds'][1]['streamSettings']['wsSettings']['path'])")"
REALITY_SID="$(python3 -c "import json;print(json.load(open('$SRV_CONF'))['inbounds'][0]['streamSettings']['realitySettings']['shortIds'][0])")"
REALITY_SNI="$(python3 -c "import json;print(json.load(open('$SRV_CONF'))['inbounds'][0]['streamSettings']['realitySettings']['serverNames'][0])")"
REALITY_PRIV="$(python3 -c "import json;print(json.load(open('$SRV_CONF'))['inbounds'][0]['streamSettings']['realitySettings']['privateKey'])")"
# 由服务端私钥推导客户端 publicKey（真实 xray x25519）
REALITY_PUB="$("$XRAY" x25519 -i "$REALITY_PRIV" 2>/dev/null | sed -n 's/^Password (PublicKey): //p')"

# 本地目标站点：放一个标记文件，经代理取回后比对
echo "VIRTUAL-E2E-MARKER-20261223" > "$RUN/target/index.html"

# 客户端 WS 配置（socks 13460 -> 127.0.0.1:10001 WS）
# 注：Xray 26.12 的 VLESS 出站已迁移为 flat settings（address/port/id 直接在 settings 下）。
cat > "$RUN/ws/client.json" <<EOF
{
  "log": { "loglevel": "warning" },
  "inbounds": [{
    "tag": "socks-in", "listen": "127.0.0.1", "port": 13460,
    "protocol": "socks", "settings": { "auth": "noauth" }
  }],
  "outbounds": [{
    "protocol": "vless",
    "settings": { "address": "127.0.0.1", "port": 10001, "id": "$CLIENT_ID", "encryption": "none" },
    "streamSettings": { "network": "ws", "wsSettings": { "path": "$WS_PATH" } }
  }]
}
EOF

# 客户端 Reality/raw 配置（socks 13462 -> 127.0.0.1:13457 Reality）
cat > "$RUN/reality/client.json" <<EOF
{
  "log": { "loglevel": "warning" },
  "inbounds": [{
    "tag": "socks-in", "listen": "127.0.0.1", "port": 13462,
    "protocol": "socks", "settings": { "auth": "noauth" }
  }],
  "outbounds": [{
    "protocol": "vless",
    "settings": { "address": "127.0.0.1", "port": 13457, "id": "$CLIENT_ID", "flow": "xtls-rprx-vision", "encryption": "none" },
    "streamSettings": {
      "network": "raw", "security": "reality",
      "realitySettings": {
        "serverName": "$REALITY_SNI", "publicKey": "$REALITY_PUB",
        "shortId": "$REALITY_SID", "fingerprint": "chrome"
      }
    }
  }]
}
EOF

cat > "$RUN/inner.sh" <<EOF
#!/usr/bin/env bash
set -u
# 隔离 mountns：tmpfs 覆盖 /var/log，避免沙箱内缺日志目录导致 xray -test 退出 23
mount -t tmpfs tmpfs /var/log
mkdir -p /var/log/xray
XRAY="$XRAY"
SRV_CONF="$SRV_CONF"
RUN="$RUN"

echo "== [1/4] xray -test 服务端配置（隔离 ns） =="
"\$XRAY" -test -config "\$SRV_CONF" 2>&1
echo "srv-test-exit=\$?"

echo "== [2/4] 启动服务端 xray =="
"\$XRAY" run -config "\$SRV_CONF" > "\$RUN/server.log" 2>&1 &
SRV=\$!
sleep 2

echo "== [3/4] 启动本地目标站点 + 两个客户端 =="
python3 -m http.server 13461 --bind 127.0.0.1 --directory "\$RUN/target" > "\$RUN/target.log" 2>&1 &
TGT=\$!
"\$XRAY" run -config "\$RUN/ws/client.json" > "\$RUN/client-ws.log" 2>&1 &
CWS=\$!
"\$XRAY" run -config "\$RUN/reality/client.json" > "\$RUN/client-reality.log" 2>&1 &
CR=\$!
sleep 2

echo "== [4/4] 经 WS 客户端回连目标站点 =="
curl -sS --socks5 127.0.0.1:13460 -m 8 http://127.0.0.1:13461/index.html -o "\$RUN/body-ws.txt" -w "ws-http=%{http_code}\n" 2>&1
echo "== 经 Reality 客户端回连目标站点 =="
curl -sS --socks5 127.0.0.1:13462 -m 8 http://127.0.0.1:13461/index.html -o "\$RUN/body-reality.txt" -w "reality-http=%{http_code}\n" 2>&1

kill \$SRV \$TGT \$CWS \$CR 2>/dev/null
EOF
chmod +x "$RUN/inner.sh"

unshare -Urm bash "$RUN/inner.sh" 2>&1 | tee "$EV/04-e2e-run.txt"

echo "---- 取回的 WS body ----"; cat "$RUN/body-ws.txt" 2>/dev/null
echo "---- 取回的 Reality body ----"; cat "$RUN/body-reality.txt" 2>/dev/null
echo "---- server.log ----"; tail -20 "$RUN/server.log" 2>/dev/null
echo "---- client-ws.log ----"; tail -20 "$RUN/client-ws.log" 2>/dev/null
echo "---- client-reality.log ----"; tail -20 "$RUN/client-reality.log" 2>/dev/null
