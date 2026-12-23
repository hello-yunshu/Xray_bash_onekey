#!/usr/bin/env bash
# 03-install-reality-ws.sh — 在隔离沙箱用 idleleo 生成 Reality+WS 服务端配置，真实 xray -test 校验。
# 隔离 mountns 内 tmpfs 覆盖 /var/log，规避沙箱缺日志目录导致 xray 退出 23（环境边界，非产品缺陷）。
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EV="$HERE/../evidence"
mkdir -p "$EV"
ROOT="${ROOT:-$HERE/../sandboxes/sr-reality-ws}"
XRAY="${XRAY:-$HERE/../bin/xray}"
IDLELEO="${IDLELEO:-$HERE/../bin/idleleo}"

rm -rf "$ROOT"
mkdir -p "$ROOT/etc/idleleo/share/xray"
printf 'I_ACCEPT_DISPOSABLE_SANDBOX' > "$ROOT/.idleleo-phase01-sandbox"
cp "$HERE/../bin/geoip.dat" "$HERE/../bin/geosite.dat" "$ROOT/etc/idleleo/share/xray/"

IDLELEO="$IDLELEO" XRAY="$XRAY" ROOT="$ROOT" \
unshare -Urm bash -c '
  mount -t tmpfs tmpfs /var/log && mkdir -p /var/log/xray &&
  "$IDLELEO" --root "$ROOT" --lang en --json xray install \
    --binary "$XRAY" --mode reality --transport ws \
    --server-names "www.example.com" --domain "www.example.com" \
    --port 13457 --no-service --allow-non-loopback
' 2>&1 | tee "$EV/03-install-reality-ws.json"

echo "---- installed inbounds ----"
python3 -c "
import json
c=json.load(open('$ROOT/etc/idleleo/conf/xray/config.json'))
for i in c['inbounds']:
    s=i['streamSettings']
    print(i['tag'], 'port=', i['port'], 'net=', s['network'], 'sec=', s.get('security'))
"
